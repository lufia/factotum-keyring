package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	dbus "github.com/godbus/dbus/v5"
)

func indexedRecord(id string, attributes map[string]string) *storedRecord {
	return &storedRecord{itemRecord: &itemRecord{
		path:           dbus.ObjectPath(string(loginCollectionPath) + "/" + id),
		collectionPath: loginCollectionPath,
		attributes:     attributes,
	}}
}

func TestIndexStoreStateDirectory(t *testing.T) {
	home := t.TempDir()
	state := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SECSTORE_USER", "index-test")
	t.Setenv("secstore", "")
	t.Setenv("XDG_DATA_HOME", t.TempDir())

	for _, tt := range []struct {
		name, value, root string
	}{
		{"absolute", state, state},
		{"unset", "", filepath.Join(home, ".local", "state")},
		{"relative", "relative", filepath.Join(home, ".local", "state")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("XDG_STATE_HOME", tt.value)
			index, err := newIndexStore()
			if err != nil {
				t.Fatal(err)
			}
			if got, want := filepath.Dir(index.dir), filepath.Join(tt.root, "factotum-keyring"); got != want {
				t.Fatalf("index directory parent = %q, want %q", got, want)
			}
		})
	}
}

func TestIndexSearchAndRecovery(t *testing.T) {
	index := &indexStore{dir: filepath.Join(t.TempDir(), "index")}
	paths, err := index.search(map[string]string{"service": "missing"})
	if err != nil || len(paths) != 0 {
		t.Fatalf("missing index: %v, %v", paths, err)
	}

	records := []*storedRecord{
		indexedRecord("1", map[string]string{"service": "example", "a%=b": ""}),
		indexedRecord("2", map[string]string{"service": "other"}),
	}
	if err := index.rebuild(records); err != nil {
		t.Fatal(err)
	}
	want := []dbus.ObjectPath{records[0].path}
	paths, err = index.search(map[string]string{"service": "example", "a%=b": ""})
	if err != nil || !reflect.DeepEqual(paths, want) {
		t.Fatalf("search: %v, %v", paths, err)
	}
	target, err := index.prepare(records[1:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := index.search(nil); !errors.Is(err, errIndexPending) {
		t.Fatalf("incomplete update = %v", err)
	}
	if err := index.finish(target); err != nil {
		t.Fatal(err)
	}
	paths, err = index.search(nil)
	if err != nil || !reflect.DeepEqual(paths, []dbus.ObjectPath{records[1].path}) {
		t.Fatalf("after removal: %v, %v", paths, err)
	}
	if _, err := index.prepare(records); err != nil {
		t.Fatal(err)
	}
	if err := index.rebuild(records[:1]); err != nil {
		t.Fatal(err)
	}
	paths, err = index.search(nil)
	if err != nil || !reflect.DeepEqual(paths, want) {
		t.Fatalf("after interrupted update recovery: %v, %v", paths, err)
	}
	if err := os.Chmod(filepath.Join(index.dir, indexName("1")), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := index.search(nil); err == nil {
		t.Fatal("accepted a non-private index")
	}
}

func TestLockedSearchAndPendingRecovery(t *testing.T) {
	record := indexedRecord("1", map[string]string{"service": "example"})
	record.value = []byte("secret")
	backend := &testKeyringBackend{records: []*storedRecord{record}, exists: true}
	s := newServer()
	s.backend = backend
	s.index = &indexStore{dir: filepath.Join(t.TempDir(), "index")}
	s.pinentry = func(_, _, _ string) (string, error) { return "password", nil }
	if err := unlockTestServer(s); err != nil {
		t.Fatal(err)
	}

	if _, _, err := s.Lock([]dbus.ObjectPath{loginCollectionPath}); err != nil {
		t.Fatal(err)
	}
	query := map[string]string{"service": "example"}
	unlocked, locked, callErr := s.SearchItems(query)
	if callErr != nil || len(unlocked) != 0 || !reflect.DeepEqual(locked, []dbus.ObjectPath{record.path}) {
		t.Fatalf("locked service search: %v, %v, %v", unlocked, locked, callErr)
	}
	paths, callErr := s.login.SearchItems(query)
	if callErr != nil || !reflect.DeepEqual(paths, locked) {
		t.Fatalf("locked collection search: %v, %v", paths, callErr)
	}
	item := &itemObject{server: s, path: record.path}
	value, callErr := item.Get(itemInterface, "Locked")
	if callErr != nil || value.Value() != true {
		t.Fatalf("item locked property: %v, %v", value, callErr)
	}
	if _, err := s.index.prepare(nil); err != nil {
		t.Fatal(err)
	}
	unlocked, locked, callErr = s.SearchItems(query)
	if callErr != nil || len(locked) != 0 || !reflect.DeepEqual(unlocked, []dbus.ObjectPath{record.path}) {
		t.Fatalf("recovered search: %v, %v, %v", unlocked, locked, callErr)
	}
}

func TestIndexedItemExportOnDBus(t *testing.T) {
	if os.Getenv("KEYRING_DBUS_INTEGRATION_TEST") != "1" {
		t.Skip("requires an isolated D-Bus session")
	}
	serverConn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()
	clientConn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	record := indexedRecord("1", map[string]string{"service": "example"})
	s := newServer()
	s.conn = serverConn
	s.backend = &testKeyringBackend{}
	s.index = &indexStore{dir: filepath.Join(t.TempDir(), "index")}
	if err := s.index.rebuild([]*storedRecord{record}); err != nil {
		t.Fatal(err)
	}
	_, paths, callErr := s.SearchItems(record.attributes)
	if callErr != nil || len(paths) != 1 {
		t.Fatalf("search: %v, %v", paths, callErr)
	}
	var locked dbus.Variant
	err = clientConn.Object(serverConn.Names()[0], paths[0]).
		Call(propertiesInterface+".Get", 0, itemInterface, "Locked").Store(&locked)
	if err != nil || locked.Value() != true {
		t.Fatalf("indexed item Locked: %v, %v", locked, err)
	}
}
