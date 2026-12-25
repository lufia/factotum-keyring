package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/forsyth/auth/secstore"
)

type failingWriteSession struct {
	testSecstoreSession
	mode  string
	calls int
}

func (s *failingWriteSession) PutFile(name string, data []byte) error {
	s.calls++
	if s.calls == 1 {
		switch s.mode {
		case "unchanged":
			return errors.New("write interrupted")
		case "applied":
			s.file = bytes.Clone(data)
			return errors.New("reply lost")
		case "corrupt", "restore-fails":
			s.file = []byte("partial")
			return errors.New("write interrupted")
		}
	}
	if s.calls == 2 && s.mode == "restore-fails" {
		return errors.New("restore unavailable")
	}
	return s.testSecstoreSession.PutFile(name, data)
}

func TestSnapshotWriteRecovery(t *testing.T) {
	for _, mode := range []string{"applied", "unchanged", "corrupt"} {
		t.Run(mode, func(t *testing.T) {
			index := &indexStore{dir: filepath.Join(t.TempDir(), "index")}
			backend := &secstoreBackend{index: index}
			session := &failingWriteSession{testSecstoreSession: testSecstoreSession{file: []byte("old")}, mode: mode}
			before := secstoreSnapshot{exists: true, data: []byte("old")}
			after := secstoreSnapshot{exists: true, data: []byte("new")}
			started := false
			err := backend.writeSnapshot(session, before, after, &started)
			if !started {
				t.Fatal("write was not started")
			}
			if mode == "applied" {
				if err != nil || string(session.file) != "new" {
					t.Fatalf("applied write: %q, %v", session.file, err)
				}
				if hash, err := index.readHash(); err != nil || hash != "" {
					t.Fatalf("recovery state: %q, %v", hash, err)
				}
				return
			}
			if err == nil || string(session.file) != "old" {
				t.Fatalf("failed write: %q, %v", session.file, err)
			}
			if mode == "corrupt" && session.calls != 2 {
				t.Fatalf("restore attempts: %d", session.calls-1)
			}
			if mode == "unchanged" {
				if !errors.Is(err, errSecstoreUnchanged) {
					t.Fatalf("unexpected error: %v", err)
				}
				if err := backend.checkPendingHash(after); !errors.Is(err, errSecstoreNeedsUnlock) {
					t.Fatalf("delayed write not detected: %v", err)
				}
			}
		})
	}
}

type readFailureAfterWriteSession struct {
	*failingWriteSession
}

func (s *readFailureAfterWriteSession) Files() ([]secstore.DirEntry, error) {
	if s.calls > 0 {
		return nil, errors.New("connection lost")
	}
	return s.testSecstoreSession.Files()
}

func TestSnapshotReconnectsAfterVerificationFailure(t *testing.T) {
	index := &indexStore{dir: filepath.Join(t.TempDir(), "index")}
	first := &readFailureAfterWriteSession{&failingWriteSession{
		testSecstoreSession: testSecstoreSession{file: []byte("old")},
		mode:                "applied",
	}}
	second := &testSecstoreSession{file: []byte("new")}
	backend := &secstoreBackend{
		index:           index,
		requestPassword: func() ([]byte, error) { return []byte("test"), nil },
		connect: func(password []byte, _ func() (string, error)) (secstoreSession, []byte, error) {
			clear(password)
			return second, make([]byte, 16), nil
		},
	}
	started := false
	err := backend.writeSnapshot(first,
		secstoreSnapshot{exists: true, data: []byte("old")},
		secstoreSnapshot{exists: true, data: []byte("new")}, &started)
	if err != nil || !started || second.closed != 1 {
		t.Fatalf("reconnected verification: started=%v, closes=%d, error=%v", started, second.closed, err)
	}
}

func TestSnapshotRestoresAbsenceAfterPartialCreation(t *testing.T) {
	index := &indexStore{dir: filepath.Join(t.TempDir(), "index")}
	session := &failingWriteSession{mode: "corrupt"}
	backend := &secstoreBackend{index: index}
	started := false
	err := backend.writeSnapshot(session, secstoreSnapshot{},
		secstoreSnapshot{exists: true, data: []byte("new")}, &started)
	if err == nil || !started || session.file != nil {
		t.Fatalf("partial creation: started=%v, file=%q, error=%v", started, session.file, err)
	}
}

func TestSnapshotReadFailurePreservesRecoveryState(t *testing.T) {
	index := &indexStore{dir: filepath.Join(t.TempDir(), "index")}
	session := &readFailureAfterWriteSession{&failingWriteSession{
		testSecstoreSession: testSecstoreSession{file: []byte("old")},
		mode:                "unchanged",
	}}
	backend := &secstoreBackend{index: index}
	after := secstoreSnapshot{exists: true, data: []byte("new")}
	started := false
	err := backend.writeSnapshot(session, secstoreSnapshot{exists: true, data: []byte("old")}, after, &started)
	if err == nil || !started {
		t.Fatalf("unverifiable write: started=%v, error=%v", started, err)
	}

	restarted := &secstoreBackend{index: &indexStore{dir: index.dir}}
	if err := restarted.checkPendingHash(after); !errors.Is(err, errSecstoreNeedsUnlock) {
		t.Fatalf("delayed write after restart: %v", err)
	}
}

func TestSnapshotRestoreFailureIsReported(t *testing.T) {
	session := &failingWriteSession{
		testSecstoreSession: testSecstoreSession{file: []byte("old")},
		mode:                "restore-fails",
	}
	backend := &secstoreBackend{index: &indexStore{dir: filepath.Join(t.TempDir(), "index")}}
	started := false
	err := backend.writeSnapshot(session, secstoreSnapshot{exists: true, data: []byte("old")},
		secstoreSnapshot{exists: true, data: []byte("new")}, &started)
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("restore unavailable")) ||
		session.calls != 2 || string(session.file) != "partial" {
		t.Fatalf("restore failure: calls=%d, file=%q, error=%v", session.calls, session.file, err)
	}
}
