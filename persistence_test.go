package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"9fans.net/go/plan9"
	dbus "github.com/godbus/dbus/v5"
)

func TestKeyringRecordRoundTrip(t *testing.T) {
	record := &storedRecord{itemRecord: &itemRecord{
		path:            "/org/freedesktop/secrets/collection/login/12",
		collectionPath:  loginCollectionPath,
		collectionLabel: "Work wallet",
		label:           "Service's login",
		attributes: map[string]string{
			"username":     "alice",
			"service":      "git.example.test",
			"account type": "work=login",
		},
		parameters:  []byte{0, 2, 0xfe},
		contentType: "application/octet-stream",
		created:     123,
		modified:    456,
	}, value: []byte{0, 1, 0xff, '='}}

	encoded, err := serializeKeyring([]*storedRecord{record})
	if err != nil {
		t.Fatalf("serializeKeyring: %v", err)
	}
	if !bytes.Contains(encoded, []byte("attr='account type=work=login'")) {
		t.Fatalf("serialized keyring does not quote attribute name and value: %s", encoded)
	}
	records, err := parseKeyring(encoded)
	if err != nil {
		t.Fatalf("parseKeyring: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("parseKeyring returned %d records, want 1", len(records))
	}
	got := records[0]
	if got.path != record.path || got.collectionPath != record.collectionPath ||
		got.collectionLabel != record.collectionLabel || got.label != record.label ||
		got.created != record.created || got.modified != record.modified ||
		got.contentType != record.contentType ||
		!bytes.Equal(got.value, record.value) ||
		!bytes.Equal(got.parameters, record.parameters) ||
		!reflect.DeepEqual(got.attributes, record.attributes) {
		t.Fatalf("round-trip record mismatch:\ngot:  %#v\nwant: %#v", got, record)
	}
}

func TestFormatFactotumRecordRejectsUnsupportedFields(t *testing.T) {
	record := &storedRecord{itemRecord: &itemRecord{
		path:       "/org/freedesktop/secrets/collection/login/1",
		attributes: map[string]string{"bad=name": "value"},
	}}
	if _, err := formatFactotumRecord(record); err == nil {
		t.Fatal("formatFactotumRecord accepted an attribute name containing '='")
	}

	record.attributes = map[string]string{"name": "line\nbreak"}
	if _, err := formatFactotumRecord(record); err == nil {
		t.Fatal("formatFactotumRecord accepted a line break")
	}
	record.attributes = map[string]string{"username": "alice"}
	record.value = make([]byte, maxFactotumRPC)
	if _, err := formatFactotumRecord(record); err == nil {
		t.Fatal("formatFactotumRecord accepted a secret too large for Factotum RPC")
	}
}

func TestParseFactotumRecordErrorsDoNotExposeSecret(t *testing.T) {
	for _, line := range []string{
		"invalid !password=private-value",
		"key =private-value",
	} {
		_, err := parseFactotumRecord([]byte(line))
		if err == nil {
			t.Fatalf("parseFactotumRecord(%q) succeeded", line)
		}
		if strings.Contains(err.Error(), "private-value") {
			t.Fatalf("parseFactotumRecord error exposed input: %v", err)
		}
	}
}

type testRPC struct {
	response []byte
	buffer   []byte
}

func (rpc *testRPC) Write(p []byte) (int, error) {
	return len(p), nil
}

func (rpc *testRPC) Read(p []byte) (int, error) {
	rpc.buffer = p
	return copy(p, rpc.response), nil
}

func TestFactotumRPCPasswordResponse(t *testing.T) {
	for _, test := range []struct {
		response string
		want     []byte
		wantErr  bool
	}{
		{response: "ok 'alice''s name' 'AAH/PQ=='", want: []byte{0, 1, 0xff, '='}},
		{response: "ok '' ''", want: []byte{}},
		{response: "ok 'user' 'bad!'", wantErr: true},
		{response: "ok 'user' 'unterminated", wantErr: true},
		{response: "needkey proto=pass", wantErr: true},
	} {
		rpc := &testRPC{response: []byte(test.response)}
		got := make([]byte, maxFactotumRPC)
		n, err := factotumRPC(rpc, []byte("read "), true, got)
		got = got[:n]
		if (err != nil) != test.wantErr {
			t.Fatalf("factotumRPC(%q) error = %v", test.response, err)
		}
		if !bytes.Equal(got, test.want) {
			t.Fatalf("factotumRPC(%q) = %x, want %x", test.response, got, test.want)
		}
		if !bytes.Equal(rpc.buffer, make([]byte, len(rpc.buffer))) {
			t.Fatalf("factotumRPC(%q) did not erase its reply buffer", test.response)
		}
		clear(got)
	}
}

func TestFactotumIntegration(t *testing.T) {
	if os.Getenv("FACTOTUM_INTEGRATION_TEST") != "1" || os.Getenv("NAMESPACE") == "" {
		t.Skip("requires an isolated Factotum namespace")
	}
	fs, err := mountFactotum()
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	ctl, err := fs.Open("ctl", plan9.OWRITE)
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	collection := fmt.Sprintf("keyring_test_%d", os.Getpid())
	record := &storedRecord{itemRecord: &itemRecord{
		path:           dbus.ObjectPath("/org/freedesktop/secrets/collection/" + collection + "/1"),
		collectionPath: dbus.ObjectPath("/org/freedesktop/secrets/collection/" + collection),
		attributes:     map[string]string{"username": "Alice's name", "service": "example"},
	}, value: []byte{0, 1, 0xff, '='}}
	line, err := formatFactotumRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	line = append(line, '\n')
	if _, err := ctl.Write(line); err != nil {
		clear(line)
		t.Fatal(err)
	}
	clear(line)
	defer func() {
		cmd := []byte("delkey proto=pass service=keyring collection=" + collection + " id=1\n")
		if _, err := ctl.Write(cmd); err != nil {
			t.Errorf("remove test key: %v", err)
		}
	}()
	value, err := (secstoreBackend{}).GetSecret(record.itemRecord)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(value)
	if !bytes.Equal(value, record.value) {
		t.Fatalf("Factotum returned %x, want %x", value, record.value)
	}
}

func TestFactotumApplyIntegration(t *testing.T) {
	if os.Getenv("FACTOTUM_DESTRUCTIVE_INTEGRATION_TEST") != "1" || os.Getenv("NAMESPACE") == "" {
		t.Skip("requires an isolated Factotum namespace; deletes service=keyring keys")
	}
	backend := secstoreBackend{}
	if err := backend.Apply(nil); err != nil {
		t.Fatalf("clear empty Factotum: %v", err)
	}
	record := &storedRecord{itemRecord: &itemRecord{
		path:           "/org/freedesktop/secrets/collection/login/1",
		collectionPath: loginCollectionPath,
		attributes:     map[string]string{"username": "alice"},
	}, value: []byte("first")}
	defer func() {
		if err := backend.Apply(nil); err != nil {
			t.Errorf("clear test keys: %v", err)
		}
	}()
	if err := backend.Apply([]*storedRecord{record}); err != nil {
		t.Fatalf("apply key: %v", err)
	}
	got, err := backend.GetSecret(record.itemRecord)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(got)
	if !bytes.Equal(got, record.value) {
		t.Fatalf("Factotum returned %q, want %q", got, record.value)
	}
	empty := &storedRecord{itemRecord: &itemRecord{
		path:           "/org/freedesktop/secrets/collection/login/2",
		collectionPath: loginCollectionPath,
		attributes:     map[string]string{},
	}, value: []byte{}}
	if err := backend.Apply([]*storedRecord{record, empty}); err != nil {
		t.Fatalf("apply multiple keys: %v", err)
	}
	emptyValue, err := backend.GetSecret(empty.itemRecord)
	if err != nil || len(emptyValue) != 0 {
		t.Fatalf("read empty secret: %x, %v", emptyValue, err)
	}
	clear(emptyValue)
	if err := backend.Apply(nil); err != nil {
		t.Fatalf("delete key: %v", err)
	}
	if err := backend.Apply(nil); err != nil {
		t.Fatalf("delete keys from empty Factotum: %v", err)
	}
}

func TestSecstoreIntegration(t *testing.T) {
	if os.Getenv("SECSTORE_DESTRUCTIVE_INTEGRATION_TEST") != "1" {
		t.Skip("requires a disposable secstore account; overwrites its keyring file")
	}
	backend := secstoreBackend{}
	record := &storedRecord{itemRecord: &itemRecord{
		path:            "/org/freedesktop/secrets/collection/login/1",
		collectionPath:  loginCollectionPath,
		collectionLabel: "Login",
		attributes:      map[string]string{"username": "alice", "service": "example"},
		contentType:     "application/octet-stream",
	}, value: []byte{0, 1, 0xff, '='}}
	if err := backend.Save([]*storedRecord{record}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	records, err := backend.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer eraseRecordSecrets(records)
	if len(records) != 1 || !bytes.Equal(records[0].value, record.value) {
		t.Fatal("secstore did not return the saved secret")
	}
}

func TestPersistentServerIntegration(t *testing.T) {
	if os.Getenv("SECSTORE_DESTRUCTIVE_INTEGRATION_TEST") != "1" ||
		os.Getenv("FACTOTUM_DESTRUCTIVE_INTEGRATION_TEST") != "1" || os.Getenv("NAMESPACE") == "" {
		t.Skip("requires disposable secstore and Factotum instances")
	}
	backend := secstoreBackend{}
	if err := backend.Save(nil); err != nil {
		t.Fatal(err)
	}
	if err := backend.Apply(nil); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := backend.Apply(nil); err != nil {
			t.Errorf("clear test keys: %v", err)
		}
		if err := backend.Save(nil); err != nil {
			t.Errorf("clear test secstore: %v", err)
		}
	}()
	s := newPersistentServer()
	collection := &collectionObject{server: s, path: loginCollectionPath, label: "Login"}
	input := []byte{0, 1, 0xff, '='}
	path, _, callErr := collection.CreateItem(
		map[string]dbus.Variant{itemInterface + ".Attributes": dbus.MakeVariant(map[string]string{"service": "integration"})},
		Secret{Value: input, ContentType: "application/octet-stream"}, false)
	if callErr != nil {
		t.Fatalf("CreateItem: %v", callErr)
	}
	if !bytes.Equal(input, make([]byte, len(input))) {
		t.Fatal("input buffer was not erased")
	}
	item := &itemObject{server: s, path: path}
	if callErr := item.Set(itemInterface, "Label", dbus.MakeVariant("updated")); callErr != nil {
		t.Fatalf("Set label: %v", callErr)
	}
	restarted := newPersistentServer()
	loaded := &itemObject{server: restarted, path: path}
	result, callErr := loaded.GetSecret("/org/freedesktop/secrets/session/0")
	if callErr != nil {
		t.Fatalf("GetSecret after restart: %v", callErr)
	}
	defer clear(result.Value)
	if !bytes.Equal(result.Value, []byte{0, 1, 0xff, '='}) {
		t.Fatalf("unexpected secret after restart: %x", result.Value)
	}
	if _, callErr := loaded.Delete(); callErr != nil {
		t.Fatalf("Delete: %v", callErr)
	}
	records, err := backend.Load()
	if err != nil {
		t.Fatal(err)
	}
	defer eraseRecordSecrets(records)
	if len(records) != 0 {
		t.Fatalf("deleted item remains in secstore: %d", len(records))
	}
}

type testKeyringBackend struct {
	records    []*storedRecord
	secrets    map[dbus.ObjectPath][]byte
	saveInputs [][]byte
	loads      int
	applies    int
	loadError  error
	applyError error
	getError   error
}

func (b *testKeyringBackend) Load() ([]*storedRecord, error) {
	b.loads++
	if b.loadError != nil {
		return nil, b.loadError
	}
	records := make([]*storedRecord, 0, len(b.records))
	for _, record := range b.records {
		copy := &storedRecord{itemRecord: cloneItemRecord(record.itemRecord)}
		copy.value = append([]byte(nil), record.value...)
		records = append(records, copy)
	}
	return records, nil
}

func (b *testKeyringBackend) Save(records []*storedRecord) error {
	b.records = nil
	for _, record := range records {
		b.saveInputs = append(b.saveInputs, record.value)
		copy := &storedRecord{itemRecord: cloneItemRecord(record.itemRecord)}
		copy.value = append([]byte(nil), record.value...)
		b.records = append(b.records, copy)
	}
	return nil
}

func (b *testKeyringBackend) Apply(records []*storedRecord) error {
	b.applies++
	if b.applyError != nil {
		return b.applyError
	}
	b.secrets = make(map[dbus.ObjectPath][]byte, len(records))
	for _, record := range records {
		b.secrets[record.path] = append([]byte(nil), record.value...)
	}
	return nil
}

func (b *testKeyringBackend) GetSecret(record *itemRecord) ([]byte, error) {
	if b.getError != nil {
		return nil, b.getError
	}
	value, ok := b.secrets[record.path]
	if !ok {
		return nil, errors.New("factotum key not found")
	}
	return append([]byte(nil), value...), nil
}

func TestEnsureLoadedLoadsBackendOnce(t *testing.T) {
	record := &storedRecord{itemRecord: &itemRecord{
		path:            "/org/freedesktop/secrets/collection/login/2",
		collectionPath:  loginCollectionPath,
		collectionLabel: "Login",
		attributes:      map[string]string{"service": "example"},
	}, value: []byte("from secstore")}
	backend := &testKeyringBackend{records: []*storedRecord{record}}
	s := newServer()
	s.backend = backend
	s.loaded = false

	if err := s.ensureLoaded(); err != nil {
		t.Fatalf("first ensureLoaded: %v", err)
	}
	if err := s.ensureLoaded(); err != nil {
		t.Fatalf("second ensureLoaded: %v", err)
	}
	if backend.loads != 1 || backend.applies != 1 {
		t.Fatalf("backend calls = load %d, apply %d; want one each", backend.loads, backend.applies)
	}
	if _, ok := s.items[record.path]; !ok {
		t.Fatalf("loaded item %q is missing", record.path)
	}
	if !bytes.Equal(backend.secrets[record.path], []byte("from secstore")) {
		t.Fatal("loaded secret was not applied to Factotum")
	}
	if s.nextItem != 3 {
		t.Fatalf("nextItem = %d, want 3", s.nextItem)
	}
}

func TestEnsureLoadedReturnsBackendError(t *testing.T) {
	backend := &testKeyringBackend{loadError: errors.New("unavailable")}
	s := newServer()
	s.backend = backend
	s.loaded = false
	if err := s.ensureLoaded(); err == nil {
		t.Fatal("ensureLoaded succeeded with unavailable backend")
	}
	if s.loaded {
		t.Fatal("server marked data loaded after backend failure")
	}
}

func TestEnsureLoadedValidatesRecordsBeforeApplying(t *testing.T) {
	backend := &testKeyringBackend{records: []*storedRecord{
		{itemRecord: &itemRecord{
			path:            "/org/freedesktop/secrets/collection/login/1",
			collectionPath:  loginCollectionPath,
			collectionLabel: "Login",
		}},
		{itemRecord: &itemRecord{
			path:            "/org/freedesktop/secrets/collection/login/2",
			collectionPath:  loginCollectionPath,
			collectionLabel: "Work",
		}},
	}}
	s := newServer()
	s.backend = backend
	s.loaded = false

	if err := s.ensureLoaded(); err == nil {
		t.Fatal("ensureLoaded accepted conflicting collection labels")
	}
	if backend.applies != 0 {
		t.Fatalf("backend applied %d times, want 0", backend.applies)
	}
	if len(s.items) != 0 {
		t.Fatalf("server loaded %d items before validation failed", len(s.items))
	}
}

func TestCreateItemKeepsPersistedItemWhenFactotumApplyFails(t *testing.T) {
	backend := &testKeyringBackend{applyError: errors.New("factotum unavailable")}
	s := newServer()
	s.backend = backend
	collection := &collectionObject{
		server: s,
		path:   loginCollectionPath,
		label:  "Login",
	}

	if _, _, err := collection.CreateItem(
		map[string]dbus.Variant{itemInterface + ".Label": dbus.MakeVariant("Example")},
		Secret{Value: []byte("secret")},
		false,
	); err == nil {
		t.Fatal("CreateItem succeeded when applying Factotum keys failed")
	}
	path := dbus.ObjectPath(string(loginCollectionPath) + "/0")
	if _, ok := s.items[path]; !ok {
		t.Fatalf("persisted item %q was not added to the server", path)
	}
	if s.nextItem != 1 {
		t.Fatalf("nextItem = %d, want 1", s.nextItem)
	}
	if len(backend.records) != 1 {
		t.Fatalf("saved records = %d, want 1", len(backend.records))
	}
	if s.loaded {
		t.Fatal("server did not mark Factotum for resynchronization")
	}
	backend.applyError = nil
	item := &itemObject{server: s, path: path}
	secret, getErr := item.GetSecret("/org/freedesktop/secrets/session/0")
	if getErr != nil || string(secret.Value) != "secret" {
		t.Fatalf("GetSecret after resynchronization = %q, %v", secret.Value, getErr)
	}
	clear(secret.Value)
}
