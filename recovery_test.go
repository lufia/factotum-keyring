package main

import (
	"errors"
	"path/filepath"
	"testing"

	dbus "github.com/godbus/dbus/v5"
)

type failedSaveBackend struct {
	*testKeyringBackend
	err error
}

func (b *failedSaveBackend) Save(collectionMetadata, []*storedRecord) error {
	return b.err
}

func (b *failedSaveBackend) Remove() error {
	return b.err
}

func TestUnchangedSaveFailurePreservesFactotumAndIndex(t *testing.T) {
	record := indexedRecord("1", map[string]string{"service": "original"})
	record.value = []byte("secret")
	base := &testKeyringBackend{}
	if err := base.Apply([]*storedRecord{record}); err != nil {
		t.Fatal(err)
	}
	s := newServer()
	s.backend = &failedSaveBackend{testKeyringBackend: base, err: errSecstoreUnchanged}
	s.loaded = true
	s.index = &indexStore{dir: filepath.Join(t.TempDir(), "index")}
	if err := s.index.rebuild([]*storedRecord{record}); err != nil {
		t.Fatal(err)
	}
	updated := cloneItemRecord(record.itemRecord)
	updated.attributes["service"] = "changed"
	err := s.save(map[dbus.ObjectPath]*itemRecord{record.path: updated}, "", nil, collectionMetadata{}, true)
	if !errors.Is(err, errSecstoreUnchanged) || !s.loaded {
		t.Fatalf("failed save: loaded=%v, error=%v", s.loaded, err)
	}
	if got := base.items[record.path].attributes["service"]; got != "original" {
		t.Fatalf("Factotum changed after failed save: %q", got)
	}
	paths, err := s.index.search(map[string]string{"service": "original"})
	if err != nil || len(paths) != 1 || paths[0] != record.path {
		t.Fatalf("original index after failed save: %v, %v", paths, err)
	}
}

func TestUnchangedDeleteFailurePreservesFactotumAndIndex(t *testing.T) {
	record := indexedRecord("1", map[string]string{"service": "original"})
	record.value = []byte("secret")
	base := &testKeyringBackend{}
	if err := base.Apply([]*storedRecord{record}); err != nil {
		t.Fatal(err)
	}
	s := newServer()
	s.backend = &failedSaveBackend{testKeyringBackend: base, err: errSecstoreUnchanged}
	s.loaded, s.exists = true, true
	s.index = &indexStore{dir: filepath.Join(t.TempDir(), "index")}
	if err := s.index.rebuild([]*storedRecord{record}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.login.Delete(testSender); err == nil || !s.loaded {
		t.Fatalf("failed deletion: loaded=%v, error=%v", s.loaded, err)
	}
	if base.items[record.path] == nil {
		t.Fatal("Factotum item removed after failed deletion")
	}
	paths, err := s.index.search(map[string]string{"service": "original"})
	if err != nil || len(paths) != 1 || paths[0] != record.path {
		t.Fatalf("original index after failed deletion: %v, %v", paths, err)
	}
}

func TestDelayedWriteRequiresUnlockBeforeRetry(t *testing.T) {
	record := indexedRecord("1", map[string]string{"service": "original"})
	record.value = []byte("secret")
	base := &testKeyringBackend{}
	if err := base.Save(collectionMetadata{label: "Login"}, []*storedRecord{record}); err != nil {
		t.Fatal(err)
	}
	if err := base.Apply([]*storedRecord{record}); err != nil {
		t.Fatal(err)
	}
	backend := &failedSaveBackend{testKeyringBackend: base, err: errSecstoreNeedsUnlock}
	s := newServer()
	s.backend = backend
	s.loaded, s.exists = true, true
	s.index = &indexStore{dir: filepath.Join(t.TempDir(), "index")}
	if err := s.index.rebuild([]*storedRecord{record}); err != nil {
		t.Fatal(err)
	}
	if err := s.index.writeHash(snapshotDigest(secstoreSnapshot{exists: true, data: []byte("late")})); err != nil {
		t.Fatal(err)
	}
	err := s.save(map[dbus.ObjectPath]*itemRecord{record.path: record.itemRecord}, "", nil, collectionMetadata{}, true)
	if !errors.Is(err, errSecstoreNeedsUnlock) || s.loaded || len(base.items) != 0 {
		t.Fatalf("delayed write: loaded=%v, keys=%d, error=%v", s.loaded, len(base.items), err)
	}
	if err := unlockTestServer(s); err != nil {
		t.Fatal(err)
	}
	hash, err := s.index.readHash()
	if err != nil || hash != "" || !s.loaded || base.items[record.path] == nil {
		t.Fatalf("unlock: loaded=%v, hash=%q, error=%v", s.loaded, hash, err)
	}
}
