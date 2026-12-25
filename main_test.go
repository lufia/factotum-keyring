package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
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

func unlockTestServer(s *server) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.backend.(*secstoreBackend); ok {
		password := []byte(os.Getenv("SECSTORE_PASSWORD"))
		promptPIN := func() (string, error) {
			pin := os.Getenv("SECSTORE_PIN")
			if pin == "" {
				return "", errors.New("SECSTORE_PIN is required by this integration test")
			}
			return pin, nil
		}
		return s.unlockWithCredentials(password, promptPIN)
	}
	return s.unlock()
}

type credentialTestBackend struct {
	*testKeyringBackend
	needsPIN             bool
	password             []byte
	pin                  string
	loadsWithCredentials int
	loadComplete         chan struct{}
}

type writePromptTestBackend struct {
	*testKeyringBackend
	secstore *secstoreBackend
}

type writeOperationTestBackend struct {
	*testKeyringBackend
	server     *server
	operations []string
}

type writeGuardTestBackend struct {
	*testKeyringBackend
	beforeWrite func() error
}

func (b *writeOperationTestBackend) Save(metadata collectionMetadata, records []*storedRecord) error {
	b.operations = append(b.operations, b.server.writeOperation.name)
	return b.testKeyringBackend.Save(metadata, records)
}

func (b *writeGuardTestBackend) Save(metadata collectionMetadata, records []*storedRecord) error {
	if b.beforeWrite != nil {
		if err := b.beforeWrite(); err != nil {
			return err
		}
	}
	return b.testKeyringBackend.Save(metadata, records)
}

func (b *writeGuardTestBackend) Remove() error {
	if b.beforeWrite != nil {
		if err := b.beforeWrite(); err != nil {
			return err
		}
	}
	return b.testKeyringBackend.Remove()
}

func (b *writePromptTestBackend) Save(metadata collectionMetadata, records []*storedRecord) error {
	return b.secstore.Save(metadata, records)
}

func TestCreateItemWritePromptDistinguishesCreateAndReplace(t *testing.T) {
	s := newServer()
	backend := &writeOperationTestBackend{testKeyringBackend: &testKeyringBackend{}, server: s}
	s.backend = backend
	s.loaded = true
	session := openTestSession(t, s)
	properties := map[string]dbus.Variant{
		itemInterface + ".Attributes": dbus.MakeVariant(map[string]string{"service": "example"}),
	}

	if _, _, err := s.login.CreateItem(properties, Secret{Session: session, Value: []byte("first")}, true, testSender); err != nil {
		t.Fatalf("create item: %v", err)
	}
	if _, _, err := s.login.CreateItem(properties, Secret{Session: session, Value: []byte("second")}, true, testSender); err != nil {
		t.Fatalf("replace item: %v", err)
	}
	want := []string{"Create item", "Replace item"}
	if !reflect.DeepEqual(backend.operations, want) {
		t.Fatalf("write operations = %v, want %v", backend.operations, want)
	}
}

func waitForClientDisconnect(t *testing.T, conn *dbus.Conn, sender string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		var owned bool
		err := conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, sender).Store(&owned)
		if err != nil {
			t.Fatal(err)
		}
		if !owned {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("client %s did not disconnect", sender)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestWriteRequesterAndSenderGuard(t *testing.T) {
	if os.Getenv("KEYRING_DBUS_INTEGRATION_TEST") != "1" {
		t.Skip("requires an isolated D-Bus session")
	}
	serverConn, err := dbus.SessionBus()
	if err != nil {
		t.Fatal(err)
	}
	clientConn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	const clientName = "org.example.FactotumKeyringPromptTest"
	reply, err := clientConn.RequestName(clientName, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("request test client name: %v, %v", reply, err)
	}
	var sender string
	if err := serverConn.BusObject().Call("org.freedesktop.DBus.GetNameOwner", 0, clientName).Store(&sender); err != nil {
		t.Fatal(err)
	}

	s := newServer()
	s.conn = serverConn
	requester := s.writeRequester(dbus.Sender(sender))
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(requester, fmt.Sprintf("%q", filepath.Base(executable))) {
		t.Fatalf("write requester = %q, want executable name %q", requester, filepath.Base(executable))
	}

	guard := s.senderWriteGuard(dbus.Sender(sender))
	if err := guard(); err != nil {
		t.Fatalf("guard for connected client: %v", err)
	}
	if err := clientConn.Close(); err != nil {
		t.Fatal(err)
	}
	waitForClientDisconnect(t, serverConn, sender)
	if err := guard(); err == nil {
		t.Fatal("guard accepted a disconnected client")
	}
}

func TestMutationsAbortWhenRequesterDisconnectsBeforeWrite(t *testing.T) {
	if os.Getenv("KEYRING_DBUS_INTEGRATION_TEST") != "1" {
		t.Skip("requires an isolated D-Bus session")
	}
	serverConn, err := dbus.SessionBus()
	if err != nil {
		t.Fatal(err)
	}
	for index, mutate := range []struct {
		name string
		call func(*server, dbus.Sender) *dbus.Error
	}{
		{
			name: "delete item",
			call: func(s *server, sender dbus.Sender) *dbus.Error {
				_, err := (&itemObject{server: s, path: loginCollectionPath + "/0"}).Delete(sender)
				return err
			},
		},
		{
			name: "delete collection",
			call: func(s *server, sender dbus.Sender) *dbus.Error {
				_, err := s.login.Delete(sender)
				return err
			},
		},
		{
			name: "set item label",
			call: func(s *server, sender dbus.Sender) *dbus.Error {
				return (&itemObject{server: s, path: loginCollectionPath + "/0"}).Set(itemInterface, "Label", dbus.MakeVariant("changed"), sender)
			},
		},
		{
			name: "set collection label",
			call: func(s *server, sender dbus.Sender) *dbus.Error {
				return s.login.Set(collectionInterface, "Label", dbus.MakeVariant("changed"), sender)
			},
		},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			clientConn, err := dbus.ConnectSessionBus()
			if err != nil {
				t.Fatal(err)
			}
			clientName := fmt.Sprintf("org.example.FactotumKeyringGuardTest%d", index)
			reply, err := clientConn.RequestName(clientName, dbus.NameFlagDoNotQueue)
			if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
				t.Fatalf("request test client name: %v, %v", reply, err)
			}
			var sender string
			if err := serverConn.BusObject().Call("org.freedesktop.DBus.GetNameOwner", 0, clientName).Store(&sender); err != nil {
				clientConn.Close()
				t.Fatal(err)
			}

			backend := &writeGuardTestBackend{testKeyringBackend: &testKeyringBackend{}}
			s := newServer()
			s.conn = serverConn
			s.backend = backend
			s.loaded, s.exists = true, true
			record := &storedRecord{itemRecord: &itemRecord{
				path:           loginCollectionPath + "/0",
				collectionPath: loginCollectionPath,
				label:          "original",
				attributes:     map[string]string{"service": "test"},
			}, value: []byte("secret")}
			if err := backend.Apply([]*storedRecord{record}); err != nil {
				clientConn.Close()
				t.Fatal(err)
			}
			if err := backend.testKeyringBackend.Save(collectionMetadata{label: "Login"}, []*storedRecord{record}); err != nil {
				clientConn.Close()
				t.Fatal(err)
			}
			backend.beforeWrite = func() error {
				if err := clientConn.Close(); err != nil {
					return err
				}
				waitForClientDisconnect(t, serverConn, sender)
				return s.writeGuard()
			}

			if err := mutate.call(s, dbus.Sender(sender)); err == nil {
				t.Fatal("mutation succeeded after its requester disconnected")
			}
			if len(backend.records) != 1 || string(backend.records[0].value) != "secret" {
				t.Fatalf("stored records changed after requester disconnect: %#v", backend.records)
			}
		})
	}
}

func TestClientDisconnectDuringWritePrompt(t *testing.T) {
	s := newPersistentServer()
	secstoreBackend := s.backend.(*secstoreBackend)
	remote := &testSecstoreSession{}
	secstoreBackend.connect = func(password []byte, _ func() (string, error)) (secstoreSession, []byte, error) {
		clear(password)
		return remote, make([]byte, 16), nil
	}
	s.backend = &writePromptTestBackend{testKeyringBackend: &testKeyringBackend{}, secstore: secstoreBackend}
	s.loaded = true
	session := openTestSession(t, s)
	started, resume := make(chan struct{}), make(chan struct{})
	s.pinentry = func(title, description, _ string) (string, error) {
		if title != "Authorize Create item" {
			t.Errorf("pinentry title = %q, want %q", title, "Authorize Create item")
		}
		if !strings.Contains(description, "Create item requested by the login keyring") {
			t.Errorf("pinentry description = %q, want operation and requester", description)
		}
		close(started)
		<-resume
		return "test password", nil
	}
	result := make(chan *dbus.Error, 1)
	go func() {
		_, _, err := s.login.CreateItem(nil, Secret{Session: session, Value: []byte("secret")}, false, testSender)
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("password prompt did not start")
	}
	disconnected := make(chan error, 1)
	go func() {
		disconnected <- s.handleNameOwnerChanged(&dbus.Signal{
			Name:   "org.freedesktop.DBus.NameOwnerChanged",
			Sender: "org.freedesktop.DBus",
			Body:   []any{string(testSender), string(testSender), ""},
		})
	}()
	select {
	case err := <-disconnected:
		if err != nil {
			close(resume)
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		close(resume)
		t.Fatal("client disconnect blocked by password prompt")
	}
	close(resume)
	select {
	case callErr := <-result:
		if callErr == nil {
			t.Fatal("write succeeded after client disconnected")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("write did not finish")
	}
	if remote.file != nil || remote.closed != 1 {
		t.Fatalf("remote file=%v, closes=%d", remote.file != nil, remote.closed)
	}
}

func (b *credentialTestBackend) LoadWithCredentials(password []byte, requestPIN func() (string, error)) (collectionMetadata, []*storedRecord, bool, error) {
	if b.loadComplete != nil {
		defer close(b.loadComplete)
	}
	b.loadsWithCredentials++
	b.password = append([]byte(nil), password...)
	if b.needsPIN {
		var err error
		b.pin, err = requestPIN()
		if err != nil {
			return collectionMetadata{}, nil, false, err
		}
	}
	return b.testKeyringBackend.Load()
}

func waitForUnlockFlow(t *testing.T, s *server) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		s.mu.Lock()
		done := s.unlockFlow == nil
		s.mu.Unlock()
		if done {
			return
		}
		select {
		case <-ticker.C:
		case <-deadline:
			t.Fatal("unlock prompt flow did not finish")
		}
	}
}

func TestLockCancelsCollectionUnlock(t *testing.T) {
	s := newServer()
	s.backend = &testKeyringBackend{}
	started, resume := make(chan struct{}), make(chan struct{})
	s.pinentry = func(_, _, _ string) (string, error) {
		close(started)
		<-resume
		return "password", nil
	}
	_, path, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}, testSender)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.prompts[path].Prompt("", testSender); err != nil {
		t.Fatal(err)
	}
	<-started
	if _, _, err := s.Lock([]dbus.ObjectPath{loginCollectionPath}); err != nil {
		close(resume)
		t.Fatal(err)
	}
	close(resume)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unlockFlow != nil || s.loaded {
		t.Fatal("collection lock did not cancel pending unlock")
	}
}

func TestLockRemovesKeysWhenListFails(t *testing.T) {
	backend := &testKeyringBackend{listError: errors.New("invalid key")}
	s := newServer()
	s.backend = backend
	s.loaded = true
	if _, _, err := s.Lock([]dbus.ObjectPath{loginCollectionPath}); err == nil {
		t.Fatal("lock did not report item listing failure")
	}
	if s.loaded || backend.applies != 1 {
		t.Fatal("lock did not attempt to remove keys")
	}
}

func TestLockCancelsWritePrompt(t *testing.T) {
	s := newPersistentServer()
	secstoreBackend := s.backend.(*secstoreBackend)
	remote := &testSecstoreSession{}
	secstoreBackend.connect = func(password []byte, _ func() (string, error)) (secstoreSession, []byte, error) {
		clear(password)
		return remote, make([]byte, 16), nil
	}
	s.backend = &writePromptTestBackend{testKeyringBackend: &testKeyringBackend{}, secstore: secstoreBackend}
	s.loaded = true
	session := openTestSession(t, s)
	started, resume := make(chan struct{}), make(chan struct{})
	s.pinentry = func(_, _, _ string) (string, error) {
		close(started)
		<-resume
		return "password", nil
	}
	writeDone := make(chan *dbus.Error, 1)
	go func() {
		_, _, err := s.login.CreateItem(nil, Secret{Session: session, Value: []byte("secret")}, false, testSender)
		writeDone <- err
	}()
	<-started
	s.mu.Lock()
	cancel := s.writeCancel
	s.mu.Unlock()
	lockDone := make(chan *dbus.Error, 1)
	go func() {
		_, _, err := s.Lock([]dbus.ObjectPath{loginCollectionPath})
		lockDone <- err
	}()
	select {
	case <-cancel:
	case <-time.After(2 * time.Second):
		close(resume)
		t.Fatal("lock did not cancel the write prompt")
	}
	close(resume)
	if err := <-writeDone; err == nil {
		t.Fatal("cancelled write succeeded")
	}
	if err := <-lockDone; err != nil {
		t.Fatal(err)
	}
	if remote.file != nil || s.loaded {
		t.Fatal("cancelled write stored a file or left the collection unlocked")
	}
}

func TestPendingLockRejectsWrites(t *testing.T) {
	tests := []struct {
		name string
		call func(*server, dbus.ObjectPath, dbus.ObjectPath) *dbus.Error
	}{
		{"create item", func(s *server, session, _ dbus.ObjectPath) *dbus.Error {
			_, _, err := s.login.CreateItem(nil, Secret{Session: session, Value: []byte("secret")}, false, testSender)
			return err
		}},
		{"delete collection", func(s *server, _, _ dbus.ObjectPath) *dbus.Error {
			_, err := s.login.Delete(testSender)
			return err
		}},
		{"rename collection", func(s *server, _, _ dbus.ObjectPath) *dbus.Error {
			return s.login.Set(collectionInterface, "Label", dbus.MakeVariant("changed"), testSender)
		}},
		{"set secret", func(s *server, session, item dbus.ObjectPath) *dbus.Error {
			return (&itemObject{server: s, path: item}).SetSecret(Secret{Session: session, Value: []byte("secret")}, testSender)
		}},
		{"delete item", func(s *server, _, item dbus.ObjectPath) *dbus.Error {
			_, err := (&itemObject{server: s, path: item}).Delete(testSender)
			return err
		}},
		{"set item property", func(s *server, _, item dbus.ObjectPath) *dbus.Error {
			return (&itemObject{server: s, path: item}).Set(itemInterface, "Label", dbus.MakeVariant("changed"), testSender)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newServer()
			s.backend = &testKeyringBackend{}
			s.loaded = true
			session := openTestSession(t, s)
			item, _, err := s.login.CreateItem(nil, Secret{Session: session, Value: []byte("original")}, false, testSender)
			if err != nil {
				t.Fatal(err)
			}
			s.pendingLocks = 1
			err = tt.call(s, session, item)
			if err == nil || err.Name != "org.freedesktop.Secret.Error.IsLocked" {
				t.Fatalf("write while lock is pending: %v", err)
			}
		})
	}
}

func TestPendingLocksTrackedUntilEachLockCompletes(t *testing.T) {
	s := newServer()
	s.backend = &testKeyringBackend{}
	s.loaded = true
	s.writeMu.Lock()
	done := make(chan *dbus.Error, 2)
	for range 2 {
		go func() {
			_, _, err := s.Lock([]dbus.ObjectPath{loginCollectionPath, defaultAliasPath})
			done <- err
		}()
	}
	deadline := time.After(2 * time.Second)
	for {
		s.mu.Lock()
		pending := s.pendingLocks
		s.mu.Unlock()
		if pending == 2 {
			break
		}
		select {
		case <-deadline:
			s.writeMu.Unlock()
			t.Fatal("lock requests did not register before waiting for writeMu")
		case <-time.After(time.Millisecond):
		}
	}
	s.writeMu.Unlock()
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-deadline:
			t.Fatal("lock request did not complete")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pendingLocks != 0 || s.loaded {
		t.Fatalf("pending locks = %d, loaded = %v", s.pendingLocks, s.loaded)
	}
}

func TestWritePromptDoesNotStartWhileLockPending(t *testing.T) {
	s := newServer()
	s.pendingLocks = 1
	s.pinentry = func(_, _, _ string) (string, error) {
		t.Error("pinentry started while a lock was pending")
		return "", nil
	}
	s.mu.Lock()
	_, err := s.requestWritePIN("description", "prompt")
	s.mu.Unlock()
	if !errors.Is(err, errPromptDismissed) {
		t.Fatalf("requestWritePIN error = %v, want prompt dismissed", err)
	}
}

func TestLockedCollectionReturnsIsLocked(t *testing.T) {
	s := newServer()
	s.backend = &testKeyringBackend{}

	if _, err := s.login.SearchItems(map[string]string{"service": "example"}); err == nil {
		t.Fatal("locked collection SearchItems succeeded")
	} else if err.Name != "org.freedesktop.Secret.Error.IsLocked" {
		t.Fatalf("locked collection SearchItems error = %q, want IsLocked", err.Name)
	}

	session := openTestSession(t, s)
	if _, _, err := s.login.CreateItem(nil, Secret{Session: session, Value: []byte("secret")}, false, testSender); err == nil {
		t.Fatal("locked collection CreateItem succeeded")
	} else if err.Name != "org.freedesktop.Secret.Error.IsLocked" {
		t.Fatalf("locked collection CreateItem error = %q, want IsLocked", err.Name)
	}

	item := &itemObject{server: s, path: dbus.ObjectPath("/org/freedesktop/secrets/collection/login/1")}
	if _, err := item.GetSecret(session, testSender); err == nil {
		t.Fatal("locked item GetSecret succeeded")
	} else if err.Name != "org.freedesktop.Secret.Error.IsLocked" {
		t.Fatalf("locked item GetSecret error = %q, want IsLocked", err.Name)
	}
}

func TestCreateAndGetItem(t *testing.T) {
	s := newServer()
	session := openTestSession(t, s)
	s.backend = &testKeyringBackend{}
	collection := s.login
	if err := unlockTestServer(s); err != nil {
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

func TestInvalidTextSecretDoesNotLockCollection(t *testing.T) {
	s := newServer()
	s.backend = &testKeyringBackend{}
	if err := unlockTestServer(s); err != nil {
		t.Fatal(err)
	}
	session := openTestSession(t, s)
	path, _, err := s.login.CreateItem(nil, Secret{
		Session: session, ContentType: "text/plain", Value: []byte("original"),
	}, false, testSender)
	if err != nil {
		t.Fatal(err)
	}
	item := &itemObject{server: s, path: path}
	if err := item.SetSecret(Secret{
		Session: session, ContentType: "text/plain", Value: []byte("line\nbreak"),
	}, testSender); err == nil {
		t.Fatal("SetSecret accepted a text secret containing a newline")
	}
	if _, _, err := s.login.CreateItem(nil, Secret{
		Session: session, ContentType: "text/plain", Value: []byte{0},
	}, false, testSender); err == nil {
		t.Fatal("CreateItem accepted a text secret containing NUL")
	}
	got, err := item.GetSecret(session, testSender)
	if err != nil || string(got.Value) != "original" {
		t.Fatalf("rejected text secret changed or locked the collection: %v", err)
	}
	clear(got.Value)
}

func TestUnlockPromptCoalescesAndRequestsOptionalPIN(t *testing.T) {
	backend := &credentialTestBackend{
		testKeyringBackend: &testKeyringBackend{},
		needsPIN:           true,
	}
	s := newServer()
	s.backend = backend
	var pinentryCalls int
	s.pinentry = func(_, _, prompt string) (string, error) {
		pinentryCalls++
		if strings.Contains(prompt, "PIN") {
			return "test-pin", nil
		}
		return "test-password", nil
	}

	_, firstPrompt, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}, testSender)
	if err != nil || firstPrompt == "/" {
		t.Fatalf("first Unlock prompt = %q, %v", firstPrompt, err)
	}
	_, duplicatePrompt, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}, testSender)
	if err != nil || duplicatePrompt != firstPrompt {
		t.Fatalf("duplicate Unlock prompt = %q, %v; want %q", duplicatePrompt, err, firstPrompt)
	}
	otherSender := dbus.Sender(":test.2")
	_, secondPrompt, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}, otherSender)
	if err != nil || secondPrompt == "/" || secondPrompt == firstPrompt {
		t.Fatalf("second client prompt = %q, %v", secondPrompt, err)
	}
	if backend.loadsWithCredentials != 0 || pinentryCalls != 0 {
		t.Fatal("Unlock started authentication before Prompt was called")
	}

	s.mu.Lock()
	first, second := s.prompts[firstPrompt], s.prompts[secondPrompt]
	s.mu.Unlock()
	if first.Prompt("", otherSender) == nil {
		t.Fatal("Prompt accepted a different client's sender")
	}
	if first.Prompt("", testSender) != nil || second.Prompt("", otherSender) != nil {
		t.Fatal("Prompt failed for an owning client")
	}
	waitForUnlockFlow(t, s)
	if !s.loaded || backend.loadsWithCredentials != 1 || pinentryCalls != 2 || backend.pin != "test-pin" {
		t.Fatalf("unlock state: loaded=%v credential loads=%d pinentry calls=%d pin=%q",
			s.loaded, backend.loadsWithCredentials, pinentryCalls, backend.pin)
	}
	if string(backend.password) != "test-password" {
		t.Fatalf("password = %q", backend.password)
	}
	if len(s.prompts) != 0 {
		t.Fatalf("completed prompts remain exported: %v", s.prompts)
	}
}

func TestUnlockSerializesIndexRecoveryDuringPIN(t *testing.T) {
	backend := &credentialTestBackend{testKeyringBackend: &testKeyringBackend{}, needsPIN: true}
	s := newServer()
	s.backend = backend
	var available bool
	s.pinentry = func(_, _, prompt string) (string, error) {
		if strings.Contains(prompt, "PIN") {
			available = s.writeMu.TryLock()
			if available {
				s.writeMu.Unlock()
			}
		}
		return "test", nil
	}
	_, path, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}, testSender)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.prompts[path].Prompt("", testSender); err != nil {
		t.Fatal(err)
	}
	waitForUnlockFlow(t, s)
	if available || !s.loaded {
		t.Fatalf("write lock available during PIN = %v; loaded = %v", available, s.loaded)
	}
}

func TestUnlockPromptFailureRequiresNewUnlockAndDismissalDoesNotAuthenticate(t *testing.T) {
	backend := &credentialTestBackend{testKeyringBackend: &testKeyringBackend{loadError: errors.New("bad credentials")}}
	s := newServer()
	s.backend = backend
	var pinentryCalls int
	s.pinentry = func(string, string, string) (string, error) {
		pinentryCalls++
		return "wrong-password", nil
	}
	_, failedPrompt, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}, testSender)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	prompt := s.prompts[failedPrompt]
	s.mu.Unlock()
	if err := prompt.Prompt("", testSender); err != nil {
		t.Fatal(err)
	}
	waitForUnlockFlow(t, s)
	if s.loaded || pinentryCalls != 1 || len(s.prompts) != 0 {
		t.Fatalf("failed unlock state: loaded=%v pinentry calls=%d prompts=%d", s.loaded, pinentryCalls, len(s.prompts))
	}

	_, retryPrompt, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}, testSender)
	if err != nil || retryPrompt == failedPrompt {
		t.Fatalf("retry prompt = %q, %v", retryPrompt, err)
	}
	s.mu.Lock()
	retry := s.prompts[retryPrompt]
	s.mu.Unlock()
	if err := retry.Dismiss(testSender); err != nil {
		t.Fatal(err)
	}
	if pinentryCalls != 1 || backend.loadsWithCredentials != 1 || s.unlockFlow != nil {
		t.Fatalf("dismissed retry started authentication: pinentry=%d loads=%d", pinentryCalls, backend.loadsWithCredentials)
	}
}

func TestDismissCanCancelPINPromptWithoutServiceLock(t *testing.T) {
	backend := &credentialTestBackend{
		testKeyringBackend: &testKeyringBackend{},
		needsPIN:           true,
		loadComplete:       make(chan struct{}),
	}
	s := newServer()
	s.backend = backend
	pinRequested := make(chan struct{}, 1)
	var flowCancel <-chan struct{}
	releasePIN := make(chan struct{})
	s.pinentry = func(_, _, prompt string) (string, error) {
		if !strings.Contains(prompt, "PIN") {
			return "test-password", nil
		}
		pinRequested <- struct{}{}
		select {
		case <-flowCancel:
			return "", errPromptDismissed
		case <-releasePIN:
			return "", errors.New("test PIN prompt released")
		}
	}
	_, promptPath, err := s.Unlock([]dbus.ObjectPath{loginCollectionPath}, testSender)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	prompt := s.prompts[promptPath]
	flowCancel = s.unlockFlow.cancel
	s.mu.Unlock()
	if err := prompt.Prompt("", testSender); err != nil {
		t.Fatal(err)
	}
	select {
	case <-pinRequested:
	case <-time.After(2 * time.Second):
		close(releasePIN)
		t.Fatal("PIN prompt was not requested")
	}

	dismissed := make(chan *dbus.Error, 1)
	go func() { dismissed <- prompt.Dismiss(testSender) }()
	select {
	case err := <-dismissed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		close(releasePIN)
		t.Fatal("Dismiss blocked while PIN entry was active")
	}
	select {
	case <-backend.loadComplete:
	case <-time.After(2 * time.Second):
		t.Fatal("unlock backend did not stop after Dismiss")
	}
	if s.loaded {
		t.Fatal("collection unlocked after its prompt was dismissed")
	}
}

func TestPinentryProcessAndCancellation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX test executable")
	}
	home := t.TempDir()
	configDir := filepath.Join(home, ".gnupg")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(home, "pinentry-test")
	script := "#!/bin/sh\nprintf 'OK ready\\n'\nwhile IFS= read -r line; do\ncase \"$line\" in\nGETPIN) printf 'D test-secret\\nOK\\n' ;;\nBYE) printf 'OK\\n'; exit 0 ;;\n*) printf 'OK\\n' ;;\nesac\ndone\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "gpg-agent.conf"), []byte("pinentry-program "+binary+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	s := newServer()
	value, err := s.getPin("Title", "Description", "Password:", make(chan struct{}))
	if err != nil || value != "test-secret" {
		t.Fatalf("getPin = %q, %v", value, err)
	}

	blockingScript := "#!/bin/sh\nprintf 'OK ready\\n'\nwhile IFS= read -r line; do\ncase \"$line\" in\nGETPIN) exec sleep 10 ;;\nBYE) printf 'OK\\n'; exit 0 ;;\n*) printf 'OK\\n' ;;\nesac\ndone\n"
	if err := os.WriteFile(binary, []byte(blockingScript), 0700); err != nil {
		t.Fatal(err)
	}
	cancel := make(chan struct{})
	go func() {
		time.Sleep(50 * time.Millisecond)
		close(cancel)
	}()
	start := time.Now()
	_, err = s.getPin("Title", "Description", "Password:", cancel)
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("cancelled getPin = %v after %v", err, time.Since(start))
	}
	writeCancel := make(chan struct{})
	go func() {
		time.Sleep(50 * time.Millisecond)
		close(writeCancel)
	}()
	start = time.Now()
	_, err = s.getPin("Title", "Description", "Password:", make(chan struct{}), writeCancel)
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("write-cancelled getPin = %v after %v", err, time.Since(start))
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
	if err := unlockTestServer(s); err != nil {
		t.Fatal(err)
	}
	path, _, err := collection.CreateItem(nil, Secret{Session: session, Value: []byte("first")}, false, testSender)
	if err != nil {
		t.Fatalf("CreateItem: %v", err)
	}
	item := &itemObject{server: s, path: path}
	if err := item.Set(itemInterface, "Label", dbus.MakeVariant("updated"), testSender); err != nil {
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
	if err := unlockTestServer(s); err != nil {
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
	if err := unlockTestServer(s); err != nil {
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
		Name:   "org.freedesktop.DBus.NameOwnerChanged",
		Sender: "org.freedesktop.DBus",
		Body:   []any{string(otherSender), string(otherSender), ""},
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

func TestHandleNameOwnerChangedIgnoresUnrelatedSignals(t *testing.T) {
	s := newServer()
	for _, signal := range []*dbus.Signal{
		nil,
		{Name: "org.freedesktop.DBus.NameAcquired", Body: []any{":1.2"}},
		{Name: "org.freedesktop.DBus.NameOwnerChanged", Sender: ":1.2", Body: []any{":1.2", ":1.2", ""}},
	} {
		if err := s.handleNameOwnerChanged(signal); err != nil {
			t.Errorf("handleNameOwnerChanged(%#v) = %v, want nil", signal, err)
		}
		for _, signal := range []*dbus.Signal{
			{Name: "org.freedesktop.DBus.NameOwnerChanged", Sender: "org.freedesktop.DBus", Body: []any{":1.2"}},
			{Name: "org.freedesktop.DBus.NameOwnerChanged", Sender: "org.freedesktop.DBus", Body: []any{":1.2", uint32(1), ""}},
		} {
			if err := s.handleNameOwnerChanged(signal); err == nil {
				t.Errorf("handleNameOwnerChanged(%#v) accepted malformed signal", signal)
			}
		}
	}
}

func TestHandleNameLost(t *testing.T) {
	for _, test := range []struct {
		name   string
		signal *dbus.Signal
		want   bool
	}{
		{
			name:   "service",
			signal: &dbus.Signal{Name: "org.freedesktop.DBus.NameLost", Sender: "org.freedesktop.DBus", Body: []any{serviceName}},
			want:   true,
		},
		{
			name:   "legacy",
			signal: &dbus.Signal{Name: "org.freedesktop.DBus.NameLost", Sender: "org.freedesktop.DBus", Body: []any{legacyServiceName}},
			want:   true,
		},
		{
			name:   "forged sender",
			signal: &dbus.Signal{Name: "org.freedesktop.DBus.NameLost", Sender: ":1.2", Body: []any{serviceName}},
		},
		{
			name:   "other name",
			signal: &dbus.Signal{Name: "org.freedesktop.DBus.NameLost", Sender: "org.freedesktop.DBus", Body: []any{"org.example.Other"}},
		},
		{
			name:   "malformed",
			signal: &dbus.Signal{Name: "org.freedesktop.DBus.NameLost", Sender: "org.freedesktop.DBus", Body: []any{}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := handleNameLost(test.signal); got != test.want {
				t.Fatalf("handleNameLost(%#v) = %v, want %v", test.signal, got, test.want)
			}
		})
	}
}

func TestStopServerClosesStopChannel(t *testing.T) {
	s := newServer()
	s.stopServer()
	s.stopServer()
	select {
	case <-s.stop:
	default:
		t.Fatal("stopServer did not close the stop channel")
	}
}

func TestUnknownPropertyVariantsDoNotContainNilVariant(t *testing.T) {
	s := newServer()
	value, err := s.Get(serviceInterface, "Unknown")
	if err == nil {
		t.Fatal("unknown service property unexpectedly succeeded")
	}
	if value.Value() != nil {
		t.Fatalf("unknown service property variant = %#v, want empty variant", value)
	}

	value, err = s.login.Get(collectionInterface, "Unknown")
	if err == nil {
		t.Fatal("unknown collection property unexpectedly succeeded")
	}
	if value.Value() != nil {
		t.Fatalf("unknown collection property variant = %#v, want empty variant", value)
	}

	item := &itemObject{server: s, path: "/org/freedesktop/secrets/collection/login/1"}
	value, err = item.Get(itemInterface, "Unknown")
	if err == nil {
		t.Fatal("unknown item property unexpectedly succeeded")
	}
	if value.Value() != nil {
		t.Fatalf("unknown item property variant = %#v, want empty variant", value)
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
	if err := unlockTestServer(s); err != nil {
		t.Fatal(err)
	}
	if backend.exists {
		t.Fatal("unlock created a secstore file")
	}
	if err := s.login.Set(collectionInterface, "Label", dbus.MakeVariant("Work"), testSender); err != nil {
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
	if err := s.login.Set(collectionInterface, "Label", dbus.MakeVariant("Renamed"), testSender); err != nil {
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
	if err := unlockTestServer(s); err != nil {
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
	if _, _, err := s.CreateCollection(nil, "", testSender); err == nil {
		t.Fatal("CreateCollection accepted an additional collection")
	}
	path, _, err := s.CreateCollection(nil, "default", testSender)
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
	if err := unlockTestServer(s); err != nil {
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
	if _, err := s.login.Delete(testSender); err == nil {
		t.Fatal("Delete accepted a locked collection")
	}
	if err := unlockTestServer(s); err != nil {
		t.Fatal(err)
	}
	secret, err := item.GetSecret(session, testSender)
	if err != nil || !bytes.Equal(secret.Value, []byte{0, 1, 255}) || secret.ContentType != "application/octet-stream" {
		t.Fatalf("secret after reload = %v, %v", secret, err)
	}
	clear(secret.Value)
	if _, err := s.login.Delete(testSender); err != nil {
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

func TestDeleteCollectionRemovalFailureKeepsCollectionLoaded(t *testing.T) {
	backend := &testKeyringBackend{}
	s := newServer()
	session := openTestSession(t, s)
	s.backend = backend
	if err := unlockTestServer(s); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.login.CreateItem(nil, Secret{Session: session, Value: []byte("value")}, false, testSender); err != nil {
		t.Fatal(err)
	}
	backend.removeError = errors.New("unavailable")
	if _, err := s.login.Delete(testSender); err == nil {
		t.Fatal("Delete ignored secstore removal failure")
	}
	if !s.loaded || len(backend.items) != 1 || !backend.exists {
		t.Fatal("failed delete did not preserve the loaded collection and file")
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
	var pinentryCalls int
	s.pinentry = func(string, string, string) (string, error) {
		pinentryCalls++
		return "test-password", nil
	}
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
	promptMatch := []dbus.MatchOption{
		dbus.WithMatchInterface(promptInterface),
		dbus.WithMatchMember("Completed"),
	}
	if err := conn.AddMatchSignal(promptMatch...); err != nil {
		t.Fatal(err)
	}
	promptSignals := make(chan *dbus.Signal, 8)
	conn.Signal(promptSignals)
	defer func() {
		conn.RemoveSignal(dbusSignals)
		conn.RemoveSignal(promptSignals)
		if err := conn.RemoveMatchSignal(matchOptions...); err != nil {
			t.Errorf("remove NameOwnerChanged match: %v", err)
		}
		if err := conn.RemoveMatchSignal(promptMatch...); err != nil {
			t.Errorf("remove Prompt.Completed match: %v", err)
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
	var cancelledUnlocked []dbus.ObjectPath
	var cancelledPrompt dbus.ObjectPath
	if err := service.Call(serviceInterface+".Unlock", 0, []dbus.ObjectPath{loginCollectionPath}).Store(&cancelledUnlocked, &cancelledPrompt); err != nil {
		t.Fatal(err)
	}
	if cancelledPrompt == "/" || len(cancelledUnlocked) != 0 {
		t.Fatalf("initial Unlock = %v, %q", cancelledUnlocked, cancelledPrompt)
	}
	if err := conn.Object(serviceName, cancelledPrompt).Call(promptInterface+".Dismiss", 0).Err; err != nil {
		t.Fatal(err)
	}
	select {
	case signal := <-promptSignals:
		if signal.Path != cancelledPrompt || len(signal.Body) != 2 || signal.Body[0] != true {
			t.Fatalf("dismissed Prompt.Completed = %#v", signal)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for dismissed Prompt.Completed")
	}
	if s.loaded || pinentryCalls != 0 {
		t.Fatalf("dismissed prompt authenticated: loaded=%v pinentry calls=%d", s.loaded, pinentryCalls)
	}
	unlockLogin := func() []dbus.ObjectPath {
		t.Helper()
		var unlocked []dbus.ObjectPath
		var promptPath dbus.ObjectPath
		if err := service.Call(serviceInterface+".Unlock", 0, []dbus.ObjectPath{loginCollectionPath}).Store(&unlocked, &promptPath); err != nil {
			t.Fatal(err)
		}
		if promptPath == "/" {
			return unlocked
		}
		if err := conn.Object(serviceName, promptPath).Call(promptInterface+".Prompt", 0, "").Err; err != nil {
			t.Fatal(err)
		}
		deadline := time.After(2 * time.Second)
		for {
			select {
			case signal := <-promptSignals:
				if signal.Path != promptPath {
					continue
				}
				if len(signal.Body) != 2 {
					t.Fatalf("Prompt.Completed body = %#v", signal.Body)
				}
				dismissed, ok := signal.Body[0].(bool)
				if !ok || dismissed {
					t.Fatalf("Prompt.Completed dismissed = %#v", signal.Body[0])
				}
				result, ok := signal.Body[1].(dbus.Variant)
				if !ok || result.Store(&unlocked) != nil {
					t.Fatalf("Prompt.Completed result = %#v", signal.Body[1])
				}
				return unlocked
			case <-deadline:
				t.Fatal("timed out waiting for Prompt.Completed")
			}
		}
	}
	unlocked := unlockLogin()
	if len(unlocked) != 1 || unlocked[0] != loginCollectionPath {
		t.Fatalf("Unlock result = %v", unlocked)
	}
	if pinentryCalls != 1 {
		t.Fatalf("pinentry calls = %d, want 1", pinentryCalls)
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
	var itemPrompt dbus.ObjectPath
	if err := collection.Call(collectionInterface+".CreateItem", 0, properties, Secret{Session: session, Parameters: []byte{}, Value: []byte("secret"), ContentType: "text/plain"}, false).Store(&path, &itemPrompt); err != nil {
		t.Fatal(err)
	}
	if itemPrompt != "/" {
		t.Fatalf("CreateItem prompt = %q", itemPrompt)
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
			if signal.Name != "org.freedesktop.DBus.NameOwnerChanged" {
				continue
			}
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
	if err := service.Call(serviceInterface+".Lock", 0, []dbus.ObjectPath{loginCollectionPath}).Store(&unlocked, new(dbus.ObjectPath)); err != nil {
		t.Fatal(err)
	}
	if err := conn.Object(serviceName, path).Call(itemInterface+".GetSecret", 0, session).Err; err == nil {
		t.Fatal("locked item returned its secret")
	}
	unlocked = unlockLogin()
	if len(unlocked) != 1 || unlocked[0] != loginCollectionPath {
		t.Fatalf("Unlock after Lock result = %v", unlocked)
	}
	var deletePrompt dbus.ObjectPath
	if err := collection.Call(collectionInterface+".Delete", 0).Store(&deletePrompt); err != nil || deletePrompt != "/" {
		t.Fatalf("Delete collection: %v, prompt %q", err, deletePrompt)
	}
	if err := conn.Object(serviceName, path).Call(itemInterface+".GetSecret", 0, session).Err; err == nil {
		t.Fatal("deleted item remains exported")
	}
}
