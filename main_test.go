package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	dbus "github.com/godbus/dbus/v5"
)

const testSender dbus.Sender = ":test.1"

func openTestSession(t *testing.T, s *server) dbus.ObjectPath {
	t.Helper()
	_, path, err := s.OpenSession("plain", dbus.MakeVariant(""), testSender)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCreateAndGetItem(t *testing.T) {
	s := newServer()
	session := openTestSession(t, s)
	s.backend = &testKeyringBackend{}
	collection := s.login
	if _, _, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}); err != nil {
		t.Fatal(err)
	}

	properties := map[string]dbus.Variant{
		itemInterface + ".Label": dbus.MakeVariant("Password for 'anon' on 'my-app'"),
		itemInterface + ".Attributes": dbus.MakeVariant(map[string]string{
			"service":  "my-app",
			"username": "anon",
		}),
	}
	secret := Secret{
		Session:     session,
		Parameters:  []byte{},
		Value:       []byte("secret"),
		ContentType: "text/plain; charset=utf8",
	}

	path, _, err := collection.CreateItem(properties, secret, true, testSender)
	if err != nil {
		t.Fatalf("CreateItem: %v", err)
	}
	if !bytes.Equal(secret.Value, make([]byte, len(secret.Value))) {
		t.Fatal("CreateItem did not erase the supplied secret")
	}

	results, err := collection.SearchItems(map[string]string{
		"service":  "my-app",
		"username": "anon",
	})
	if err != nil {
		t.Fatalf("SearchItems: %v", err)
	}
	if len(results) != 1 || results[0] != path {
		t.Fatalf("SearchItems = %v, want [%v]", results, path)
	}

	item := &itemObject{server: s, path: path}
	got, err := item.GetSecret(session, testSender)
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if string(got.Value) != "secret" {
		t.Fatalf("GetSecret value = %q, want %q", got.Value, "secret")
	}
	if len(got.Parameters) != 0 || got.ContentType != secret.ContentType {
		t.Fatalf("GetSecret parameters = %v, content type = %q", got.Parameters, got.ContentType)
	}
}

func TestCreateItemRejectsPlainSessionParameters(t *testing.T) {
	s := newServer()
	s.backend = &testKeyringBackend{}
	collection := s.login
	secret := Secret{Parameters: []byte{1}, Value: []byte("secret")}
	if _, _, err := collection.CreateItem(nil, secret, false, testSender); err == nil {
		t.Fatal("CreateItem accepted non-empty plain session parameters")
	}
	if !bytes.Equal(secret.Value, make([]byte, len(secret.Value))) {
		t.Fatal("CreateItem did not erase the supplied secret")
	}
}

func TestSecretsAreReadFromBackendAndSurviveMetadataChanges(t *testing.T) {
	backend := &testKeyringBackend{}
	s := newServer()
	session := openTestSession(t, s)
	s.backend = backend
	collection := s.login
	if _, _, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}); err != nil {
		t.Fatal(err)
	}
	path, _, err := collection.CreateItem(nil, Secret{Session: session, Value: []byte("first")}, false, testSender)
	if err != nil {
		t.Fatalf("CreateItem: %v", err)
	}
	item := &itemObject{server: s, path: path}
	if err := item.Set(itemInterface, "Label", dbus.MakeVariant("updated")); err != nil {
		t.Fatalf("Set label: %v", err)
	}
	secret, err := item.GetSecret(session, testSender)
	if err != nil || string(secret.Value) != "first" {
		t.Fatalf("GetSecret after update = %q, %v", secret.Value, err)
	}
	clear(secret.Value)
	for _, buffer := range backend.saveInputs {
		if !bytes.Equal(buffer, make([]byte, len(buffer))) {
			t.Fatal("persistence retained a temporary secret buffer")
		}
	}
	backend.getError = errors.New("factotum unavailable")
	if _, err := item.GetSecret(session, testSender); err == nil {
		t.Fatal("GetSecret succeeded without Factotum")
	}
	if _, err := s.GetSecrets([]dbus.ObjectPath{path}, session, testSender); err == nil {
		t.Fatal("GetSecrets succeeded without Factotum")
	}
}

func TestOpenSession(t *testing.T) {
	s := newServer()
	output, path, err := s.OpenSession("plain", dbus.MakeVariant(""), testSender)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	if output.Value() != "" {
		t.Fatalf("OpenSession output = %#v, want empty string", output.Value())
	}
	if path == "" {
		t.Fatal("OpenSession returned an empty session path")
	}
	if _, ok := s.sessions[path]; !ok {
		t.Fatalf("OpenSession did not register session %q", path)
	}
	for _, input := range []dbus.Variant{dbus.MakeVariant("not empty"), dbus.MakeVariant(uint32(0))} {
		if _, _, err := s.OpenSession("plain", input, testSender); err == nil || err.Name != "org.freedesktop.DBus.Error.InvalidArgs" {
			t.Fatalf("OpenSession invalid input: %v", err)
		}
	}
	if _, _, err := s.OpenSession("unknown", dbus.MakeVariant(""), testSender); err == nil || err.Name != "org.freedesktop.DBus.Error.NotSupported" {
		t.Fatalf("OpenSession unknown algorithm: %v", err)
	}
}

func TestSecretOperationsRequireLiveSession(t *testing.T) {
	s := newServer()
	backend := &testKeyringBackend{}
	s.backend = backend
	session := openTestSession(t, s)
	if _, _, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}); err != nil {
		t.Fatal(err)
	}
	path, _, err := s.login.CreateItem(nil, Secret{Session: session, Value: []byte("original")}, false, testSender)
	if err != nil {
		t.Fatal(err)
	}
	item := &itemObject{server: s, path: path}
	secrets, getErr := s.GetSecrets([]dbus.ObjectPath{path}, session, testSender)
	if getErr != nil || string(secrets[path].Value) != "original" {
		t.Fatalf("GetSecrets with valid session: %v", getErr)
	}
	clear(secrets[path].Value)
	sessionObject := s.sessions[session]
	if err := sessionObject.Close(testSender); err != nil {
		t.Fatal(err)
	}
	if err := sessionObject.Close(testSender); err == nil || err.Name != "org.freedesktop.Secret.Error.NoSession" {
		t.Fatalf("second Close: %v", err)
	}
	for _, invalid := range []dbus.ObjectPath{"/", "/missing", session} {
		input := []byte("new")
		_, _, createErr := s.login.CreateItem(nil, Secret{Session: invalid, Value: input}, false, testSender)
		if createErr == nil || createErr.Name != "org.freedesktop.Secret.Error.NoSession" || !bytes.Equal(input, make([]byte, len(input))) {
			t.Fatalf("CreateItem with invalid session: %v", createErr)
		}
		input = []byte("new")
		setErr := item.SetSecret(Secret{Session: invalid, Value: input}, testSender)
		if setErr == nil || setErr.Name != "org.freedesktop.Secret.Error.NoSession" || !bytes.Equal(input, make([]byte, len(input))) {
			t.Fatalf("SetSecret with invalid session: %v", setErr)
		}
		if _, getErr := item.GetSecret(invalid, testSender); getErr == nil || getErr.Name != "org.freedesktop.Secret.Error.NoSession" {
			t.Fatalf("GetSecret with invalid session: %v", getErr)
		}
		if _, getErr := s.GetSecrets([]dbus.ObjectPath{path}, invalid, testSender); getErr == nil || getErr.Name != "org.freedesktop.Secret.Error.NoSession" {
			t.Fatalf("GetSecrets with invalid session: %v", getErr)
		}
	}
	if len(backend.records) != 1 || string(backend.secrets[path]) != "original" {
		t.Fatal("invalid session modified stored items")
	}
}

func TestSessionOwnerEnforcementAndDisconnectCleanup(t *testing.T) {
	s := newServer()
	s.backend = &testKeyringBackend{}
	session := openTestSession(t, s)
	otherSender := dbus.Sender(":test.2")
	_, otherSession, err := s.OpenSession("plain", dbus.MakeVariant(""), otherSender)
	if err != nil {
		t.Fatal(err)
	}
	_, anotherOtherSession, err := s.OpenSession("plain", dbus.MakeVariant(""), otherSender)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}); err != nil {
		t.Fatal(err)
	}
	path, _, err := s.login.CreateItem(nil, Secret{Session: session, Value: []byte("secret")}, false, testSender)
	if err != nil {
		t.Fatal(err)
	}
	item := &itemObject{server: s, path: path}

	if _, err := item.GetSecret(session, otherSender); err == nil || err.Name != "org.freedesktop.Secret.Error.NoSession" {
		t.Fatalf("GetSecret with another owner's session: %v", err)
	}
	if _, err := s.GetSecrets([]dbus.ObjectPath{path}, session, otherSender); err == nil || err.Name != "org.freedesktop.Secret.Error.NoSession" {
		t.Fatalf("GetSecrets with another owner's session: %v", err)
	}
	input := []byte("unauthorized")
	if err := item.SetSecret(Secret{Session: session, Value: input}, otherSender); err == nil || err.Name != "org.freedesktop.Secret.Error.NoSession" {
		t.Fatalf("SetSecret with another owner's session: %v", err)
	}
	if !bytes.Equal(input, make([]byte, len(input))) {
		t.Fatal("SetSecret did not clear unauthorized input")
	}
	input = []byte("unauthorized")
	if _, _, err := s.login.CreateItem(nil, Secret{Session: session, Value: input}, false, otherSender); err == nil || err.Name != "org.freedesktop.Secret.Error.NoSession" {
		t.Fatalf("CreateItem with another owner's session: %v", err)
	}
	if !bytes.Equal(input, make([]byte, len(input))) {
		t.Fatal("CreateItem did not clear unauthorized input")
	}
	if err := s.sessions[session].Close(otherSender); err == nil || err.Name != "org.freedesktop.Secret.Error.NoSession" {
		t.Fatalf("Close with another owner: %v", err)
	}

	signal := &dbus.Signal{
		Name: "org.freedesktop.DBus.NameOwnerChanged",
		Body: []any{string(otherSender), string(otherSender), ""},
	}
	if err := s.handleNameOwnerChanged(signal); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	_, ownerSessionExists := s.sessions[session]
	_, disconnectedSessionExists := s.sessions[otherSession]
	_, anotherDisconnectedSessionExists := s.sessions[anotherOtherSession]
	s.mu.Unlock()
	if !ownerSessionExists || disconnectedSessionExists || anotherDisconnectedSessionExists {
		t.Fatalf("sessions after disconnect: owner=%v disconnected=%v/%v", ownerSessionExists, disconnectedSessionExists, anotherDisconnectedSessionExists)
	}
}

func TestLoginLifecycle(t *testing.T) {
	backend := &testKeyringBackend{}
	s := newServer()
	session := openTestSession(t, s)
	s.backend = backend
	label, err := s.login.Get(collectionInterface, "Label")
	if err != nil || label.Value() != "Login" {
		t.Fatalf("initial label = %v, %v", label, err)
	}
	if _, _, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}); err != nil {
		t.Fatal(err)
	}
	if backend.exists {
		t.Fatal("unlock created a secstore file")
	}
	if err := s.login.Set(collectionInterface, "Label", dbus.MakeVariant("Work")); err != nil {
		t.Fatal(err)
	}
	if backend.exists {
		t.Fatal("renaming an empty collection created a secstore file")
	}
	path, _, err := s.login.CreateItem(nil, Secret{Session: session, Value: []byte("secret"), ContentType: "text/plain; charset=utf8"}, false, testSender)
	if err != nil {
		t.Fatal(err)
	}
	if !backend.exists || backend.metadata.label != "Work" || backend.metadata.created == 0 || backend.metadata.modified == 0 {
		t.Fatalf("incorrect collection metadata: %+v", backend.metadata)
	}
	applies := backend.applies
	if err := s.login.Set(collectionInterface, "Label", dbus.MakeVariant("Renamed")); err != nil {
		t.Fatal(err)
	}
	if backend.applies != applies || backend.metadata.label != "Renamed" {
		t.Fatal("renaming collection unnecessarily changed Factotum keys or failed to persist")
	}
	if _, _, err := s.Lock([]dbus.ObjectPath{loginCollectionPath}); err != nil {
		t.Fatal(err)
	}
	if len(backend.items) != 0 || len(backend.secrets) != 0 {
		t.Fatal("lock left keys in Factotum")
	}
	if _, err := (&itemObject{server: s, path: path}).GetSecret(session, testSender); err == nil {
		t.Fatal("locked item returned its secret")
	}
	if _, _, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}); err != nil {
		t.Fatal(err)
	}
	if s.login.label != "Renamed" {
		t.Fatalf("label after unlock = %q", s.login.label)
	}
	secret, err := (&itemObject{server: s, path: path}).GetSecret(session, testSender)
	if err != nil || string(secret.Value) != "secret" {
		t.Fatalf("secret after unlock = %q, %v", secret.Value, err)
	}
	clear(secret.Value)
	next, _, err := s.login.CreateItem(nil, Secret{Session: session, Value: []byte("second")}, false, testSender)
	if err != nil || next != dbus.ObjectPath(string(loginCollectionPath)+"/1") {
		t.Fatalf("next item = %s, %v", next, err)
	}
}

func TestCreateCollectionRejectsAdditionalCollections(t *testing.T) {
	s := newServer()
	if _, _, err := s.CreateCollection(nil, ""); err == nil {
		t.Fatal("CreateCollection accepted an additional collection")
	}
	path, _, err := s.CreateCollection(nil, "default")
	if err != nil || path != loginCollectionPath {
		t.Fatalf("default collection = %s, %v", path, err)
	}
}

func TestFixedDefaultAlias(t *testing.T) {
	s := newServer()
	if err := s.SetAlias("default", loginCollectionPath); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		alias string
		path  dbus.ObjectPath
	}{{"default", "/"}, {"work", loginCollectionPath}, {"default", "/other"}} {
		if err := s.SetAlias(test.alias, test.path); err == nil {
			t.Fatalf("SetAlias(%q, %q) succeeded", test.alias, test.path)
		}
	}
	path, err := s.ReadAlias("default")
	if err != nil || path != loginCollectionPath {
		t.Fatalf("default alias = %q, %v", path, err)
	}
	path, err = s.ReadAlias("work")
	if err != nil || path != "/" {
		t.Fatalf("unknown alias = %q, %v", path, err)
	}
}

func TestSetSecretAndDeleteCollection(t *testing.T) {
	backend := &testKeyringBackend{}
	s := newServer()
	session := openTestSession(t, s)
	s.backend = backend
	if _, _, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}); err != nil {
		t.Fatal(err)
	}
	path, _, err := s.login.CreateItem(map[string]dbus.Variant{
		itemInterface + ".Label":      dbus.MakeVariant("Account"),
		itemInterface + ".Attributes": dbus.MakeVariant(map[string]string{"service": "example"}),
	}, Secret{Session: session, Value: []byte("old"), ContentType: "text/plain"}, false, testSender)
	if err != nil {
		t.Fatal(err)
	}
	item := &itemObject{server: s, path: path}
	before := cloneItemRecord(backend.items[path])
	input := []byte{0, 1, 255}
	if err := item.SetSecret(Secret{Session: session, Value: input, ContentType: "application/octet-stream"}, testSender); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(input, make([]byte, len(input))) {
		t.Fatal("SetSecret did not clear input")
	}
	if got := backend.items[path]; got.label != before.label || got.created != before.created || got.attributes["service"] != "example" || got.contentType != "application/octet-stream" {
		t.Fatalf("item metadata changed unexpectedly: %+v", got)
	}
	if _, _, err := s.Lock([]dbus.ObjectPath{loginCollectionPath}); err != nil {
		t.Fatal(err)
	}
	if err := item.SetSecret(Secret{Session: session, Value: []byte("ignored")}, testSender); err == nil {
		t.Fatal("SetSecret accepted a locked item")
	}
	if _, err := s.login.Delete(); err == nil {
		t.Fatal("Delete accepted a locked collection")
	}
	if _, _, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}); err != nil {
		t.Fatal(err)
	}
	secret, err := item.GetSecret(session, testSender)
	if err != nil || !bytes.Equal(secret.Value, []byte{0, 1, 255}) || secret.ContentType != "application/octet-stream" {
		t.Fatalf("secret after reload = %v, %v", secret, err)
	}
	clear(secret.Value)
	if _, err := s.login.Delete(); err != nil {
		t.Fatal(err)
	}
	if backend.exists || len(backend.records) != 0 || len(backend.items) != 0 || s.login.label != "Login" || s.login.created != 0 || s.login.modified != 0 {
		t.Fatalf("collection was not reset: %+v", s.login)
	}
	if _, err := item.GetSecret(session, testSender); err == nil {
		t.Fatal("deleted item remains accessible")
	}
	newPath, _, err := s.login.CreateItem(nil, Secret{Session: session, Value: []byte("new")}, false, testSender)
	if err != nil || newPath == path {
		t.Fatalf("new item path = %q, err = %v", newPath, err)
	}
}

func TestSetSecretRejectsParameters(t *testing.T) {
	input := []byte("secret")
	item := &itemObject{server: newServer()}
	if err := item.SetSecret(Secret{Parameters: []byte{1}, Value: input}, testSender); err == nil {
		t.Fatal("SetSecret accepted non-empty parameters")
	}
	if !bytes.Equal(input, make([]byte, len(input))) {
		t.Fatal("SetSecret did not clear rejected input")
	}
	input = []byte("secret")
	if err := item.SetSecret(Secret{ContentType: "text/plain\ninvalid", Value: input}, testSender); err == nil {
		t.Fatal("SetSecret accepted a content type containing a line break")
	}
	if !bytes.Equal(input, make([]byte, len(input))) {
		t.Fatal("SetSecret did not clear invalid input")
	}
}

func TestDeleteCollectionRemovalFailureLocksCollection(t *testing.T) {
	backend := &testKeyringBackend{}
	s := newServer()
	session := openTestSession(t, s)
	s.backend = backend
	if _, _, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.login.CreateItem(nil, Secret{Session: session, Value: []byte("value")}, false, testSender); err != nil {
		t.Fatal(err)
	}
	backend.removeError = errors.New("unavailable")
	if _, err := s.login.Delete(); err == nil {
		t.Fatal("Delete ignored secstore removal failure")
	}
	if s.loaded || len(backend.items) != 0 || !backend.exists {
		t.Fatal("failed delete did not lock or preserved file disappeared")
	}
}

func TestDBusLoginLifecycle(t *testing.T) {
	if os.Getenv("KEYRING_DBUS_INTEGRATION_TEST") != "1" {
		t.Skip("requires an isolated D-Bus session")
	}
	conn, err := dbus.SessionBus()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	reply, err := conn.RequestName(serviceName, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("request service name: %v, %v", reply, err)
	}
	s := newServer()
	s.backend = &testKeyringBackend{}
	s.conn = conn
	matchOptions := []dbus.MatchOption{
		dbus.WithMatchSender("org.freedesktop.DBus"),
		dbus.WithMatchInterface("org.freedesktop.DBus"),
		dbus.WithMatchMember("NameOwnerChanged"),
	}
	if err := conn.AddMatchSignal(matchOptions...); err != nil {
		t.Fatal(err)
	}
	dbusSignals := make(chan *dbus.Signal, 32)
	conn.Signal(dbusSignals)
	defer func() {
		conn.RemoveSignal(dbusSignals)
		if err := conn.RemoveMatchSignal(matchOptions...); err != nil {
			t.Errorf("remove NameOwnerChanged match: %v", err)
		}
	}()
	for _, entry := range []struct {
		path  dbus.ObjectPath
		obj   any
		iface string
	}{{servicePath, s, serviceInterface}, {loginCollectionPath, s.login, collectionInterface}, {defaultAliasPath, s.login, collectionInterface}} {
		if err := exportObject(conn, entry.obj, entry.path, entry.iface); err != nil {
			t.Fatal(err)
		}
	}
	service := conn.Object(serviceName, servicePath)
	var unlocked []dbus.ObjectPath
	var prompt dbus.ObjectPath
	if err := service.Call(serviceInterface+".Unlock", 0, []dbus.ObjectPath{loginCollectionPath}).Store(&unlocked, &prompt); err != nil {
		t.Fatal(err)
	}
	var output dbus.Variant
	var session dbus.ObjectPath
	if err := service.Call(serviceInterface+".OpenSession", 0, "plain", dbus.MakeVariant("")).Store(&output, &session); err != nil {
		t.Fatal(err)
	}
	collection := conn.Object(serviceName, defaultAliasPath)
	properties := map[string]dbus.Variant{
		itemInterface + ".Label":      dbus.MakeVariant("Account"),
		itemInterface + ".Attributes": dbus.MakeVariant(map[string]string{"service": "example"}),
	}
	var path dbus.ObjectPath
	if err := collection.Call(collectionInterface+".CreateItem", 0, properties, Secret{Session: session, Parameters: []byte{}, Value: []byte("secret"), ContentType: "text/plain"}, false).Store(&path, &prompt); err != nil {
		t.Fatal(err)
	}
	var found, locked []dbus.ObjectPath
	if err := service.Call(serviceInterface+".SearchItems", 0, map[string]string{"service": "example"}).Store(&found, &locked); err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0] != path || len(locked) != 0 {
		t.Fatalf("SearchItems = %v, %v", found, locked)
	}
	var secret Secret
	if err := conn.Object(serviceName, path).Call(itemInterface+".GetSecret", 0, session).Store(&secret); err != nil {
		t.Fatal(err)
	}
	if string(secret.Value) != "secret" || secret.ContentType != "text/plain" || len(secret.Parameters) != 0 {
		t.Fatalf("unexpected returned secret")
	}
	clear(secret.Value)
	if err := conn.Object(serviceName, path).Call(itemInterface+".SetSecret", 0, Secret{
		Session: session, Parameters: []byte{}, Value: []byte("updated"), ContentType: "text/plain",
	}).Err; err != nil {
		t.Fatal(err)
	}
	if err := conn.Object(serviceName, path).Call(itemInterface+".GetSecret", 0, session).Store(&secret); err != nil || string(secret.Value) != "updated" {
		t.Fatalf("GetSecret after SetSecret: %v", err)
	}
	clear(secret.Value)
	var closedSession dbus.ObjectPath
	if err := service.Call(serviceInterface+".OpenSession", 0, "plain", dbus.MakeVariant("")).Store(&output, &closedSession); err != nil {
		t.Fatal(err)
	}
	if err := conn.Object(serviceName, closedSession).Call(sessionInterface+".Close", 0).Err; err != nil {
		t.Fatal(err)
	}
	call := conn.Object(serviceName, path).Call(itemInterface+".GetSecret", 0, closedSession)
	dbusErr, ok := call.Err.(dbus.Error)
	if !ok || dbusErr.Name != "org.freedesktop.Secret.Error.NoSession" {
		t.Fatalf("GetSecret after Close: %v", call.Err)
	}
	otherConn, err := dbus.SessionBusPrivate()
	if err != nil {
		t.Fatal(err)
	}
	if err := otherConn.Auth(nil); err != nil {
		otherConn.Close()
		t.Fatal(err)
	}
	if err := otherConn.Hello(); err != nil {
		otherConn.Close()
		t.Fatal(err)
	}
	otherOwner := otherConn.Names()[0]
	var secondarySession dbus.ObjectPath
	if err := otherConn.Object(serviceName, servicePath).Call(serviceInterface+".OpenSession", 0, "plain", dbus.MakeVariant("")).Store(&output, &secondarySession); err != nil {
		otherConn.Close()
		t.Fatal(err)
	}
	foreignCall := otherConn.Object(serviceName, path).Call(itemInterface+".GetSecret", 0, session)
	foreignErr, ok := foreignCall.Err.(dbus.Error)
	if !ok || foreignErr.Name != "org.freedesktop.Secret.Error.NoSession" {
		otherConn.Close()
		t.Fatalf("GetSecret with another client's session: %v", foreignCall.Err)
	}
	foreignCall = otherConn.Object(serviceName, servicePath).Call(serviceInterface+".GetSecrets", 0, []dbus.ObjectPath{path}, session)
	foreignErr, ok = foreignCall.Err.(dbus.Error)
	if !ok || foreignErr.Name != "org.freedesktop.Secret.Error.NoSession" {
		otherConn.Close()
		t.Fatalf("GetSecrets with another client's session: %v", foreignCall.Err)
	}
	foreignCall = otherConn.Object(serviceName, session).Call(sessionInterface+".Close", 0)
	foreignErr, ok = foreignCall.Err.(dbus.Error)
	if !ok || foreignErr.Name != "org.freedesktop.Secret.Error.NoSession" {
		otherConn.Close()
		t.Fatalf("Close with another client's session: %v", foreignCall.Err)
	}
	if err := otherConn.Close(); err != nil {
		t.Fatalf("close secondary client: %v", err)
	}
	disconnected := false
	var seenSignals []string
	deadline := time.After(2 * time.Second)
	for !disconnected {
		select {
		case signal := <-dbusSignals:
			seenSignals = append(seenSignals, fmt.Sprintf("%s %#v", signal.Name, signal.Body))
			if err := s.handleNameOwnerChanged(signal); err != nil {
				t.Fatal(err)
			}
			disconnected = signal.Name == "org.freedesktop.DBus.NameOwnerChanged" &&
				len(signal.Body) == 3 && signal.Body[0] == otherOwner && signal.Body[2] == ""
		case <-deadline:
			t.Fatalf("timed out waiting for secondary client %s disconnect; signals: %v", otherOwner, seenSignals)
		}
	}
	s.mu.Lock()
	_, secondarySessionExists := s.sessions[secondarySession]
	s.mu.Unlock()
	if secondarySessionExists {
		t.Fatal("secondary client's session survived its disconnect")
	}
	if err := service.Call(serviceInterface+".Lock", 0, []dbus.ObjectPath{loginCollectionPath}).Store(&unlocked, &prompt); err != nil {
		t.Fatal(err)
	}
	if err := conn.Object(serviceName, path).Call(itemInterface+".GetSecret", 0, session).Err; err == nil {
		t.Fatal("locked item returned its secret")
	}
	if err := service.Call(serviceInterface+".Unlock", 0, []dbus.ObjectPath{loginCollectionPath}).Store(&unlocked, &prompt); err != nil {
		t.Fatal(err)
	}
	if err := collection.Call(collectionInterface+".Delete", 0).Store(&prompt); err != nil || prompt != "/" {
		t.Fatalf("Delete collection: %v, prompt %q", err, prompt)
	}
	if err := conn.Object(serviceName, path).Call(itemInterface+".GetSecret", 0, session).Err; err == nil {
		t.Fatal("deleted item remains exported")
	}
}
