package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
)

var errSecstoreNeedsUnlock = errors.New("secstore changed after an uncertain write; unlock the keyring again")
var errSecstoreBeforeWrite = errors.New("secstore write was not started")
var errSecstoreUnchanged = errors.New("secstore write did not take effect")

type secstoreSnapshot struct {
	exists bool
	data   []byte
}

func readSecstoreSnapshot(session secstoreSession) (secstoreSnapshot, error) {
	files, err := session.Files()
	if err != nil {
		return secstoreSnapshot{}, fmt.Errorf("list secstore files: %w", err)
	}
	for _, file := range files {
		if file.Name == keyringFileName {
			data, err := session.GetFile(keyringFileName, 0)
			if err != nil {
				return secstoreSnapshot{}, fmt.Errorf("read secstore keyring: %w", err)
			}
			return secstoreSnapshot{exists: true, data: data}, nil
		}
	}
	return secstoreSnapshot{}, nil
}

func (s secstoreSnapshot) equal(other secstoreSnapshot) bool {
	return s.exists == other.exists && (!s.exists || bytes.Equal(s.data, other.data))
}

func snapshotDigest(s secstoreSnapshot) string {
	if !s.exists {
		return "absent\n"
	}
	sum := sha256.Sum256(s.data)
	return hex.EncodeToString(sum[:]) + "\n"
}

func (i *indexStore) writeHash(value string) error {
	if err := i.ensureDir(); err != nil {
		return err
	}
	file, err := os.CreateTemp(i.dir, ".hash-stage-")
	if err != nil {
		return err
	}
	path := file.Name()
	n, writeErr := file.WriteString(value)
	if writeErr == nil && n != len(value) {
		writeErr = errors.New("short write to recovery state")
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if err := errors.Join(writeErr, file.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	if err := os.Rename(path, filepath.Join(i.dir, keyringFileName+".hash")); err != nil {
		_ = os.Remove(path)
		return err
	}
	return i.syncDir()
}

func (i *indexStore) readHash() (string, error) {
	path := filepath.Join(i.dir, keyringFileName+".hash")
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("recovery state is not a regular file")
	}
	if err := validateOwnedPrivateMode(path, info); err != nil {
		return "", err
	}
	value, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if len(value) > sha256.Size*2+1 {
		return "", errors.New("invalid recovery state")
	}
	if string(value) != "absent\n" {
		if len(value) != sha256.Size*2+1 || value[len(value)-1] != '\n' {
			return "", errors.New("invalid recovery state")
		}
		if _, err := hex.DecodeString(string(value[:len(value)-1])); err != nil {
			return "", errors.New("invalid recovery state")
		}
	}
	return string(value), nil
}

func (i *indexStore) clearHash() error {
	if err := os.Remove(filepath.Join(i.dir, keyringFileName+".hash")); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	return i.syncDir()
}

func putSecstoreSnapshot(session secstoreSession, snapshot secstoreSnapshot) error {
	if snapshot.exists {
		return session.PutFile(keyringFileName, snapshot.data)
	}
	return session.Remove(keyringFileName)
}

// writeSnapshot records the intended bytes before sending them so an
// interrupted or ambiguous write can be detected after a process restart.
func (b *secstoreBackend) checkPendingHash(before secstoreSnapshot) error {
	if b.index != nil {
		pending, err := b.index.readHash()
		if err != nil {
			return fmt.Errorf("read recovery state: %w", err)
		}
		if pending != "" && pending == snapshotDigest(before) {
			return errSecstoreNeedsUnlock
		}
	}
	return nil
}

func (b *secstoreBackend) writeSnapshot(session secstoreSession, before, after secstoreSnapshot, started *bool) error {
	if err := b.checkPendingHash(before); err != nil {
		return err
	}
	if b.index != nil {
		if err := b.index.writeHash(snapshotDigest(after)); err != nil {
			return fmt.Errorf("write recovery state: %w", err)
		}
	}
	*started = true
	writeErr := putSecstoreSnapshot(session, after)
	current, readErr := readSecstoreSnapshot(session)
	if readErr != nil {
		retry, key, err := b.open()
		if err != nil {
			return errors.Join(writeErr, fmt.Errorf("reconnect to verify secstore: %w", err))
		}
		defer retry.Close()
		defer clear(key)
		current, readErr = readSecstoreSnapshot(retry)
		if readErr != nil {
			return errors.Join(writeErr, fmt.Errorf("re-read secstore: %w", readErr))
		}
		session = retry
	}
	defer clear(current.data)
	if current.equal(after) {
		if b.index != nil {
			if err := b.index.clearHash(); err != nil {
				log.Printf("secstore saved but recovery state could not be cleared: %v", err)
			}
		}
		return nil
	}
	if current.equal(before) {
		return errors.Join(errSecstoreUnchanged, writeErr)
	}
	restoreErr := putSecstoreSnapshot(session, before)
	if restoreErr != nil {
		return errors.Join(errors.New("secstore contents differ from both versions; restoration failed"), writeErr, restoreErr)
	}
	return errors.Join(errors.New("secstore contents differed from both versions; restoration attempted"), writeErr)
}
