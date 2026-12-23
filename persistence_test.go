package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"9fans.net/go/plan9"
	"github.com/forsyth/auth/secstore"
	dbus "github.com/godbus/dbus/v5"
)

func TestKeyringRecordRoundTrip(t *testing.T) {
	record := &storedRecord{itemRecord: &itemRecord{
		path:           "/org/freedesktop/secrets/collection/login/12",
		collectionPath: loginCollectionPath,
		label:          "Service's login",
		attributes: map[string]string{
			"username":     "alice",
			"service":      "git.example.test",
			"account type": "work=login",
			"token=abc==":  "value=other",
			"token%3D":     "percent",
			"token":        "separate",
		},
		contentType: "application/octet-stream",
		created:     123,
		modified:    456,
	}, value: []byte{0, 1, 0xff, '='}}

	metadata := collectionMetadata{label: "Work's wallet", created: 12, modified: 13}
	encoded, err := serializeKeyring(metadata, []*storedRecord{record})
	if err != nil {
		t.Fatalf("serializeKeyring: %v", err)
	}
	if !bytes.Contains(encoded, []byte("attr='account type=work=login'")) || !bytes.Contains(encoded, []byte("attr='token%3Dabc%3D%3D=value=other'")) {
		t.Fatal("serialized keyring does not escape attribute names")
	}
	if bytes.Contains(encoded, []byte(" parameters=")) {
		t.Fatal("serialized keyring contains session parameters")
	}
	if !bytes.Contains(encoded, []byte("label='Work''s wallet'\nctime=12\nmtime=13\n")) ||
		!bytes.Contains(encoded, []byte("mimetype='application/octet-stream'")) ||
		bytes.Contains(encoded, []byte("collection_label=")) {
		t.Fatalf("unexpected serialized metadata: %s", encoded)
	}
	gotMetadata, records, err := parseKeyring(encoded)
	if err != nil {
		t.Fatalf("parseKeyring: %v", err)
	}
	if gotMetadata != metadata {
		t.Fatalf("collection metadata = %+v, want %+v", gotMetadata, metadata)
	}
	if len(records) != 1 {
		t.Fatalf("parseKeyring returned %d records, want 1", len(records))
	}
	got := records[0]
	if got.path != record.path || got.collectionPath != record.collectionPath ||
		got.label != record.label ||
		got.created != record.created || got.modified != record.modified ||
		got.contentType != record.contentType ||
		!bytes.Equal(got.value, record.value) ||
		!reflect.DeepEqual(got.attributes, record.attributes) {
		t.Fatalf("round-trip record mismatch:\ngot:  %#v\nwant: %#v", got, record)
	}
}

func TestFactotumEncodedAttributeNames(t *testing.T) {
	record := &storedRecord{itemRecord: &itemRecord{
		path:           "/org/freedesktop/secrets/collection/login/1",
		collectionPath: loginCollectionPath,
		attributes:     map[string]string{"": "empty", "token=abc==": "value=other", "token%3D": "percent", "token": "separate"},
	}, value: []byte("secret")}
	line, err := formatFactotumRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(line)
	parsed, err := parseFactotumRecord(bytes.Clone(line))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(parsed.value)
	items, err := parseFactotumList(bytes.Clone(line))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed.attributes, record.attributes) || len(items) != 1 || !reflect.DeepEqual(items[0].attributes, record.attributes) {
		t.Fatalf("attributes not preserved in record and Factotum list")
	}
	if !matchAttributes(items[0].attributes, map[string]string{"token=abc==": "value=other"}) {
		t.Fatal("cannot search for an attribute containing equals signs")
	}
	bad := bytes.Replace(line, []byte("attr='token=separate'"), []byte("attr='token%ZZ=separate'"), 1)
	if _, err := parseFactotumRecord(bad); err == nil {
		t.Fatal("accepted invalid escaped attribute name")
	}
	duplicate := bytes.Replace(line, []byte("attr='token=separate'"), []byte("attr='token=separate' attr='token=other'"), 1)
	if _, err := parseFactotumRecord(duplicate); err == nil {
		t.Fatal("accepted duplicate attribute name")
	}
}

func TestFactotumSecretEncoding(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		value       []byte
		field       string
		encoded     bool
	}{
		{"text", "text/plain; charset=utf-8", []byte("alice's password = 日本語"), "!password='alice''s password = 日本語'", false},
		{"empty text", "text/plain", []byte{}, "!password=''", false},
		{"long text", "text/plain", bytes.Repeat([]byte("x"), 1700), "!password='" + strings.Repeat("x", 1700) + "'", false},
		{"binary", "application/octet-stream", []byte{0, 1, 0xff, '='}, "!password='AAH/PQ=='", true},
		{"unspecified", "", []byte("hello"), "!password='aGVsbG8='", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			record := &storedRecord{itemRecord: &itemRecord{
				path:        "/org/freedesktop/secrets/collection/login/1",
				attributes:  map[string]string{},
				contentType: tt.contentType,
			}, value: tt.value}
			line, err := formatFactotumRecord(record)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(line)
			if !bytes.Contains(line, []byte(tt.field)) {
				t.Fatal("secret does not use expected representation")
			}
			parsed, err := parseFactotumRecord(bytes.Clone(line))
			if err != nil {
				t.Fatal(err)
			}
			defer clear(parsed.value)
			if !bytes.Equal(parsed.value, tt.value) {
				t.Fatal("secret did not round-trip through the record")
			}
			response := append([]byte("ok '' "), []byte(strings.TrimPrefix(tt.field, "!password="))...)
			rpc := &testRPC{response: response}
			output := make([]byte, maxFactotumRPC)
			n, err := factotumRPC(rpc, []byte("read "), true, tt.encoded, output)
			if err != nil || !bytes.Equal(output[:n], tt.value) {
				t.Fatalf("secret did not round-trip through Factotum RPC: %v", err)
			}
			clear(output)
		})
	}
	for _, value := range [][]byte{[]byte("line\nbreak"), []byte("line\rbreak"), {0}, {0xff}} {
		record := &storedRecord{itemRecord: &itemRecord{
			path: "/org/freedesktop/secrets/collection/login/1", contentType: "text/plain",
		}, value: value}
		if _, err := formatFactotumRecord(record); err == nil {
			t.Fatal("accepted text that Factotum cannot safely store")
		}
	}
}

func TestFormatFactotumRecordRejectsUnsupportedFields(t *testing.T) {
	record := &storedRecord{itemRecord: &itemRecord{
		path:       "/org/freedesktop/secrets/collection/login/1",
		attributes: map[string]string{"name": "line\nbreak"},
	}}
	if _, err := formatFactotumRecord(record); err == nil {
		t.Fatal("formatFactotumRecord accepted a line break")
	}
	record.attributes = map[string]string{"name\ninvalid": "value"}
	if _, err := formatFactotumRecord(record); err == nil {
		t.Fatal("formatFactotumRecord accepted a line break in an attribute name")
	}
	record.attributes = map[string]string{"username": "alice"}
	record.contentType = "text/plain\ninvalid"
	if _, err := formatFactotumRecord(record); err == nil {
		t.Fatal("formatFactotumRecord accepted a line break in mimetype")
	}
	record.contentType = "text/plain"
	record.value = make([]byte, maxFactotumRPC)
	if _, err := formatFactotumRecord(record); err == nil {
		t.Fatal("formatFactotumRecord accepted a secret too large for Factotum RPC")
	}
}

func TestKeyringHeaderOptionalAndValidated(t *testing.T) {
	record := &storedRecord{itemRecord: &itemRecord{
		path:           "/org/freedesktop/secrets/collection/login/0",
		collectionPath: loginCollectionPath,
		attributes:     map[string]string{},
		contentType:    "text/plain; charset=utf8",
	}, value: []byte("x")}
	line, err := formatFactotumRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(line)
	metadata, records, err := parseKeyring(bytes.Clone(line))
	if err != nil {
		t.Fatal(err)
	}
	defer eraseRecordSecrets(records)
	if metadata.label != "Login" || len(records) != 1 || records[0].contentType != record.contentType {
		t.Fatalf("headerless parse: metadata=%+v records=%d", metadata, len(records))
	}
	for _, invalid := range []string{
		"label='Login'\nctime=1\n",
		"label='Login'\nctime=1\nmtime=2\nlabel='duplicate'\n",
		"ctime=bad\n",
		"key proto=other service=other\n",
	} {
		if _, records, err := parseKeyring([]byte(invalid)); err == nil {
			eraseRecordSecrets(records)
			t.Fatalf("accepted invalid keyring %q", invalid)
		}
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
		encoded  bool
	}{
		{response: "ok 'alice''s name' 'AAH/PQ=='", want: []byte{0, 1, 0xff, '='}, encoded: true},
		{response: "ok '' ''", want: []byte{}, encoded: true},
		{response: "ok 'user' 'alice''s password'", want: []byte("alice's password")},
		{response: "ok 'user' 'bad!'", wantErr: true, encoded: true},
		{response: "ok 'user' 'unterminated", wantErr: true},
		{response: "needkey proto=pass", wantErr: true},
	} {
		rpc := &testRPC{response: []byte(test.response)}
		got := make([]byte, maxFactotumRPC)
		n, err := factotumRPC(rpc, []byte("read "), true, test.encoded, got)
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

func TestValidateFactotumNamespace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Factotum namespaces use Unix sockets")
	}
	namespace, err := os.MkdirTemp("/tmp", "fk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(namespace) })
	if err := os.Chmod(namespace, 0700); err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(namespace, "factotum")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	if err := validateFactotumNamespace(namespace); err != nil {
		t.Fatalf("validate private namespace: %v", err)
	}

	if err := os.Chmod(namespace, 0755); err != nil {
		t.Fatal(err)
	}
	if err := validateFactotumNamespace(namespace); err == nil {
		t.Fatal("accepted namespace with group/other permissions")
	}
	if err := os.Chmod(namespace, 0700); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(socketPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(socketPath, []byte("not a socket"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateFactotumNamespace(namespace); err == nil {
		t.Fatal("accepted regular file as factotum socket")
	}

	target := socketPath
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	realSocket := filepath.Join(t.TempDir(), "factotum")
	realListener, err := net.Listen("unix", realSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer realListener.Close()
	if err := os.Symlink(realSocket, socketPath); err != nil {
		t.Fatal(err)
	}
	if err := validateFactotumNamespace(namespace); err == nil {
		t.Fatal("accepted symlink as factotum socket")
	}
}

func TestValidateFactotumNamespaceRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Factotum namespaces use Unix sockets")
	}
	realNamespace, err := os.MkdirTemp("/tmp", "fk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(realNamespace) })
	if err := os.Chmod(realNamespace, 0700); err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(realNamespace, "factotum")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	linkedNamespace := filepath.Join(t.TempDir(), "namespace")
	if err := os.Symlink(realNamespace, linkedNamespace); err != nil {
		t.Fatal(err)
	}
	if err := validateFactotumNamespace(linkedNamespace); err == nil {
		t.Fatal("accepted symlink as factotum namespace")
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
	tests := []struct {
		name        string
		contentType string
		value       []byte
	}{
		{"binary", "application/octet-stream", []byte{0, 1, 0xff, '='}},
		{"text", "text/plain; charset=utf-8", []byte("Alice's password = 日本語")},
	}
	for index, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id := fmt.Sprintf("%d%d", os.Getpid(), index)
			record := &storedRecord{itemRecord: &itemRecord{
				path:           dbus.ObjectPath("/org/freedesktop/secrets/collection/login/" + id),
				collectionPath: loginCollectionPath,
				contentType:    tt.contentType,
				attributes:     map[string]string{"username": "Alice's name", "service": "example", "description": strings.Repeat("x", 700), "token=abc==": "value=other", "token%3D": "percent"},
			}, value: tt.value}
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
			t.Cleanup(func() {
				cmd := []byte("delkey proto=pass service=keyring collection=login id=" + id + "\n")
				if _, err := ctl.Write(cmd); err != nil {
					t.Errorf("remove test key: %v", err)
				}
			})
			value, err := (secstoreBackend{}).GetSecret(record.itemRecord)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(value)
			if !bytes.Equal(value, record.value) {
				t.Fatal("Factotum returned an unexpected secret")
			}
			items, err := (secstoreBackend{}).List()
			if err != nil {
				t.Fatal(err)
			}
			for _, item := range items {
				if item.path == record.path {
					if !reflect.DeepEqual(item.attributes, record.attributes) {
						t.Fatalf("Factotum attributes = %v, want %v", item.attributes, record.attributes)
					}
					return
				}
			}
			t.Fatal("Factotum did not list the test item")
		})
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

func openSecstoreIntegrationBackend(t *testing.T) *secstoreBackend {
	t.Helper()
	if os.Getenv("SECSTORE_PASSWORD") == "" {
		t.Fatal("SECSTORE_PASSWORD is required by this destructive integration test")
	}
	return &secstoreBackend{
		requestPassword: func() ([]byte, error) {
			return []byte(os.Getenv("SECSTORE_PASSWORD")), nil
		},
		requestPIN: func() (string, error) {
			pin := os.Getenv("SECSTORE_PIN")
			if pin == "" {
				return "", errors.New("SECSTORE_PIN is required by this integration test")
			}
			return pin, nil
		},
	}
}

func TestSecstoreBackendRequiresAuthenticatedSession(t *testing.T) {
	backend := &secstoreBackend{}
	if _, _, _, err := backend.Load(); err == nil {
		t.Fatal("Load succeeded without interactive credentials")
	}
	if err := backend.Save(collectionMetadata{}, nil); err == nil {
		t.Fatal("Save succeeded without an authenticated secstore session")
	}
	if err := backend.Remove(); err == nil {
		t.Fatal("Remove succeeded without an authenticated secstore session")
	}
}

type testSecstoreSession struct {
	file   []byte
	closed int
	err    error
}

func (s *testSecstoreSession) Files() ([]secstore.DirEntry, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.file == nil {
		return nil, nil
	}
	return []secstore.DirEntry{{Name: keyringFileName}}, nil
}

func (s *testSecstoreSession) GetFile(string, uint64) ([]byte, error) {
	return bytes.Clone(s.file), nil
}

func (s *testSecstoreSession) PutFile(_ string, data []byte) error {
	if s.err != nil {
		return s.err
	}
	s.file = bytes.Clone(data)
	return nil
}

func (s *testSecstoreSession) Remove(string) error {
	s.file = nil
	return nil
}

func (s *testSecstoreSession) Close() { s.closed++ }

func TestSecstoreOperationsCloseConnections(t *testing.T) {
	session := &testSecstoreSession{}
	prompts, pins, connections := 0, 0, 0
	backend := &secstoreBackend{
		requestPassword: func() ([]byte, error) {
			prompts++
			return []byte("test password"), nil
		},
		requestPIN: func() (string, error) {
			pins++
			return "test PIN", nil
		},
		connect: func(password []byte, promptPIN func() (string, error)) (secstoreSession, []byte, error) {
			defer clear(password)
			connections++
			if session.closed != connections-1 {
				t.Fatal("previous connection was not closed")
			}
			if promptPIN != nil {
				if _, err := promptPIN(); err != nil {
					return nil, nil, err
				}
			}
			return session, make([]byte, 16), nil
		},
	}
	if _, _, _, err := backend.LoadWithCredentials([]byte("test password"), nil); err != nil {
		t.Fatal(err)
	}
	if err := backend.Save(collectionMetadata{label: "Login"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := backend.Remove(); err != nil {
		t.Fatal(err)
	}
	session.err = errors.New("list failed")
	if _, _, _, err := backend.LoadWithCredentials([]byte("test password"), nil); err == nil {
		t.Fatal("LoadWithCredentials succeeded after session failure")
	}
	if err := backend.Save(collectionMetadata{label: "Login"}, nil); err == nil {
		t.Fatal("Save succeeded after session failure")
	}
	if err := backend.Remove(); err == nil {
		t.Fatal("Remove succeeded after session failure")
	}
	if prompts != 4 || pins != 4 || connections != 6 || session.closed != 6 {
		t.Fatalf("password prompts=%d PIN prompts=%d connections=%d closes=%d", prompts, pins, connections, session.closed)
	}
}

func TestSecstoreAddress(t *testing.T) {
	for _, tt := range []struct {
		input, want string
	}{
		{"", "secstore:5356"},
		{"store.example", "store.example:5356"},
		{"store.example:1234", "store.example:1234"},
		{"tcp!store.example", "store.example:5356"},
		{"tcp!store.example!1234", "store.example:1234"},
		{"::1", "[::1]:5356"},
	} {
		got, err := secstoreAddress(tt.input)
		if err != nil || got != tt.want {
			t.Errorf("secstoreAddress(%q) = %q, %v; want %q", tt.input, got, err, tt.want)
		}
	}
	for _, input := range []string{"udp!host", "tcp!!1234", "tcp!host!", "host:bad:address"} {
		if _, err := secstoreAddress(input); err == nil {
			t.Errorf("secstoreAddress(%q) accepted invalid address", input)
		}
	}
}

func TestOpenSecstoreUsesLowercaseEnvironment(t *testing.T) {
	t.Setenv("SECSTORE_USER", "test")
	t.Setenv("SECSTORE", "ignored.example:1234")
	t.Setenv("secstore", "udp!invalid")
	_, _, err := openSecstoreWithCredentials([]byte("test"), nil)
	if err == nil || !strings.Contains(err.Error(), "udp!invalid") {
		t.Fatalf("openSecstoreWithCredentials did not use secstore: %v", err)
	}
}

func TestSecstoreIntegration(t *testing.T) {
	if os.Getenv("SECSTORE_DESTRUCTIVE_INTEGRATION_TEST") != "1" {
		t.Skip("requires a disposable secstore account; overwrites its keyring file")
	}
	backend := openSecstoreIntegrationBackend(t)
	record := &storedRecord{itemRecord: &itemRecord{
		path:           "/org/freedesktop/secrets/collection/login/1",
		collectionPath: loginCollectionPath,
		attributes:     map[string]string{"username": "alice", "service": "example"},
		contentType:    "application/octet-stream",
	}, value: []byte{0, 1, 0xff, '='}}
	if err := backend.Save(collectionMetadata{label: "Login"}, []*storedRecord{record}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	_, records, _, err := backend.LoadWithCredentials([]byte(os.Getenv("SECSTORE_PASSWORD")), backend.requestPIN)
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
	backend := openSecstoreIntegrationBackend(t)
	if err := backend.Save(collectionMetadata{label: "Login"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := backend.Apply(nil); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := backend.Apply(nil); err != nil {
			t.Errorf("clear test keys: %v", err)
		}
		if err := backend.Save(collectionMetadata{label: "Login"}, nil); err != nil {
			t.Errorf("clear test secstore: %v", err)
		}
	}()
	s := newPersistentServer()
	s.backend = backend
	session := openTestSession(t, s)
	collection := s.login
	if err := unlockTestServer(s); err != nil {
		t.Fatal(err)
	}
	input := []byte{0, 1, 0xff, '='}
	path, _, callErr := collection.CreateItem(
		map[string]dbus.Variant{itemInterface + ".Attributes": dbus.MakeVariant(map[string]string{"service": "integration"})},
		Secret{Session: session, Value: input, ContentType: "application/octet-stream"}, false, testSender)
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
	if callErr := item.SetSecret(Secret{Session: session, Value: []byte{2, 3, 0xff}, ContentType: "application/octet-stream"}, testSender); callErr != nil {
		t.Fatalf("SetSecret: %v", callErr)
	}
	restarted := newPersistentServer()
	restarted.backend = openSecstoreIntegrationBackend(t)
	restartedSession := openTestSession(t, restarted)
	if err := unlockTestServer(restarted); err != nil {
		t.Fatal(err)
	}
	loaded := &itemObject{server: restarted, path: path}
	result, callErr := loaded.GetSecret(restartedSession, testSender)
	if callErr != nil {
		t.Fatalf("GetSecret after restart: %v", callErr)
	}
	defer clear(result.Value)
	if !bytes.Equal(result.Value, []byte{2, 3, 0xff}) {
		t.Fatalf("unexpected secret after restart: %x", result.Value)
	}
	if _, callErr := restarted.login.Delete(); callErr != nil {
		t.Fatalf("Delete collection: %v", callErr)
	}
	verificationBackend := openSecstoreIntegrationBackend(t)
	_, records, exists, err := verificationBackend.LoadWithCredentials([]byte(os.Getenv("SECSTORE_PASSWORD")), verificationBackend.requestPIN)
	if err != nil {
		t.Fatal(err)
	}
	defer eraseRecordSecrets(records)
	if exists || len(records) != 0 {
		t.Fatalf("deleted collection remains in secstore: exists=%v records=%d", exists, len(records))
	}
}

type testKeyringBackend struct {
	records     []*storedRecord
	secrets     map[dbus.ObjectPath][]byte
	items       map[dbus.ObjectPath]*itemRecord
	metadata    collectionMetadata
	exists      bool
	saveInputs  [][]byte
	loads       int
	applies     int
	loadError   error
	applyError  error
	getError    error
	removeError error
}

func (b *testKeyringBackend) Load() (collectionMetadata, []*storedRecord, bool, error) {
	b.loads++
	if b.loadError != nil {
		return collectionMetadata{}, nil, false, b.loadError
	}
	records := make([]*storedRecord, 0, len(b.records))
	for _, record := range b.records {
		copy := &storedRecord{itemRecord: cloneItemRecord(record.itemRecord)}
		copy.value = append([]byte(nil), record.value...)
		records = append(records, copy)
	}
	return b.metadata, records, b.exists, nil
}

func (b *testKeyringBackend) Save(metadata collectionMetadata, records []*storedRecord) error {
	b.metadata, b.exists = metadata, true
	b.records = nil
	for _, record := range records {
		b.saveInputs = append(b.saveInputs, record.value)
		copy := &storedRecord{itemRecord: cloneItemRecord(record.itemRecord)}
		copy.value = append([]byte(nil), record.value...)
		b.records = append(b.records, copy)
	}
	return nil
}

func (b *testKeyringBackend) Remove() error {
	if b.removeError != nil {
		return b.removeError
	}
	b.records = nil
	b.metadata = collectionMetadata{}
	b.exists = false
	return nil
}

func (b *testKeyringBackend) Apply(records []*storedRecord) error {
	b.applies++
	if b.applyError != nil {
		return b.applyError
	}
	b.secrets = make(map[dbus.ObjectPath][]byte, len(records))
	b.items = make(map[dbus.ObjectPath]*itemRecord, len(records))
	for _, record := range records {
		b.secrets[record.path] = append([]byte(nil), record.value...)
		b.items[record.path] = cloneItemRecord(record.itemRecord)
	}
	return nil
}

func (b *testKeyringBackend) List() ([]*itemRecord, error) {
	var items []*itemRecord
	for _, item := range b.items {
		items = append(items, cloneItemRecord(item))
	}
	return items, nil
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

func TestUnlockLoadsBackendOnce(t *testing.T) {
	record := &storedRecord{itemRecord: &itemRecord{
		path:           "/org/freedesktop/secrets/collection/login/2",
		collectionPath: loginCollectionPath,
		attributes:     map[string]string{"service": "example"},
	}, value: []byte("from secstore")}
	backend := &testKeyringBackend{records: []*storedRecord{record}, exists: true, metadata: collectionMetadata{label: "Work", created: 10, modified: 20}}
	s := newServer()
	s.backend = backend
	if s.login.created != 0 || s.login.modified != 0 {
		t.Fatal("timestamps must be unknown before unlock")
	}
	if err := unlockTestServer(s); err != nil {
		t.Fatalf("first Unlock: %v", err)
	}
	if err := unlockTestServer(s); err != nil {
		t.Fatalf("second Unlock: %v", err)
	}
	if backend.loads != 1 || backend.applies != 1 {
		t.Fatalf("backend calls = load %d, apply %d; want one each", backend.loads, backend.applies)
	}
	if s.login.label != "Work" || s.login.created != 10 || s.login.modified != 20 {
		t.Fatalf("collection metadata not loaded: %+v", s.login)
	}
	if !bytes.Equal(backend.secrets[record.path], []byte("from secstore")) {
		t.Fatal("loaded secret was not applied to Factotum")
	}
	if s.nextItem != 3 {
		t.Fatalf("nextItem = %d, want 3", s.nextItem)
	}
}

func TestUnlockClearsPartialKeysOnApplyFailure(t *testing.T) {
	backend := &testKeyringBackend{applyError: errors.New("unavailable")}
	s := newServer()
	s.backend = backend
	if err := unlockTestServer(s); err == nil {
		t.Fatal("Unlock succeeded when Factotum failed")
	}
	if s.loaded || backend.applies != 2 {
		t.Fatalf("loaded=%v, apply attempts=%d", s.loaded, backend.applies)
	}
}

func TestUnlockReturnsBackendError(t *testing.T) {
	backend := &testKeyringBackend{loadError: errors.New("unavailable")}
	s := newServer()
	s.backend = backend
	if err := unlockTestServer(s); err == nil {
		t.Fatal("Unlock succeeded with unavailable backend")
	}
	if s.loaded {
		t.Fatal("server marked data loaded after backend failure")
	}
}

func TestUnlockValidatesRecordsBeforeApplying(t *testing.T) {
	backend := &testKeyringBackend{records: []*storedRecord{
		{itemRecord: &itemRecord{
			path:           "/org/freedesktop/secrets/collection/login/1",
			collectionPath: loginCollectionPath,
		}},
		{itemRecord: &itemRecord{
			path:           "/org/freedesktop/secrets/collection/login/1",
			collectionPath: loginCollectionPath,
		}},
	}}
	s := newServer()
	s.backend = backend
	if err := unlockTestServer(s); err == nil {
		t.Fatal("Unlock accepted duplicate item IDs")
	}
	if backend.applies != 0 {
		t.Fatalf("backend applied %d times, want 0", backend.applies)
	}
}

func TestCreateItemKeepsPersistedItemWhenFactotumApplyFails(t *testing.T) {
	backend := &testKeyringBackend{}
	s := newServer()
	session := openTestSession(t, s)
	s.backend = backend
	collection := s.login
	if err := unlockTestServer(s); err != nil {
		t.Fatal(err)
	}
	backend.applyError = errors.New("factotum unavailable")
	if _, _, err := collection.CreateItem(
		map[string]dbus.Variant{itemInterface + ".Label": dbus.MakeVariant("Example")},
		Secret{Session: session, Value: []byte("secret")},
		false,
		testSender,
	); err == nil {
		t.Fatal("CreateItem succeeded when applying Factotum keys failed")
	}
	path := dbus.ObjectPath(string(loginCollectionPath) + "/0")
	if len(backend.records) != 1 {
		t.Fatalf("saved records = %d, want 1", len(backend.records))
	}
	if s.loaded {
		t.Fatal("server did not mark Factotum for resynchronization")
	}
	backend.applyError = nil
	if err := unlockTestServer(s); err != nil {
		t.Fatal(err)
	}
	item := &itemObject{server: s, path: path}
	secret, getErr := item.GetSecret(session, testSender)
	if getErr != nil || string(secret.Value) != "secret" {
		t.Fatalf("GetSecret after resynchronization = %q, %v", secret.Value, getErr)
	}
	clear(secret.Value)
}
