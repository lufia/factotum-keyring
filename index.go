package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	dbus "github.com/godbus/dbus/v5"
)

var errIndexPending = errors.New("keyring index update is incomplete")

type indexStore struct {
	dir string
}

func newIndexStore() (*indexStore, error) {
	state := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(state) {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("determine home directory: %w", err)
		}
		state = filepath.Join(home, ".local", "state")
	}
	name, err := secstoreUser()
	if err != nil {
		return nil, err
	}
	address, err := secstoreAddress(os.Getenv("secstore"))
	if err != nil {
		return nil, err
	}
	identity := sha256.Sum256([]byte(address + "\x00" + name))
	return &indexStore{dir: filepath.Join(state, "factotum-keyring", hex.EncodeToString(identity[:]))}, nil
}

func (i *indexStore) ensureDir() error {
	if err := os.MkdirAll(i.dir, 0700); err != nil {
		return fmt.Errorf("create index directory: %w", err)
	}
	info, err := os.Lstat(i.dir)
	if err != nil {
		return fmt.Errorf("inspect index directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("index path is not a directory")
	}
	if err := validateOwnedPrivateMode(i.dir, info); err != nil {
		return fmt.Errorf("unsafe index directory: %w", err)
	}
	return nil
}

func (i *indexStore) syncDir() error {
	dir, err := os.Open(i.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func indexName(id string) string { return keyringFileName + "-" + id }

func validIndexID(id string) bool {
	n, err := strconv.Atoi(id)
	return err == nil && n >= 0 && n < int(^uint(0)>>1) && strconv.Itoa(n) == id
}

func (i *indexStore) files() (map[string]bool, bool, error) {
	info, err := os.Lstat(i.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]bool{}, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("inspect index directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, false, errors.New("index path is not a directory")
	}
	if err := validateOwnedPrivateMode(i.dir, info); err != nil {
		return nil, false, fmt.Errorf("unsafe index directory: %w", err)
	}
	entries, err := os.ReadDir(i.dir)
	if err != nil {
		return nil, false, fmt.Errorf("read index directory: %w", err)
	}
	ids := make(map[string]bool)
	pending := false
	prefix := keyringFileName + "-"
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		id := strings.TrimPrefix(name, prefix)
		temporary := strings.HasSuffix(id, ".tmp")
		if temporary {
			id = strings.TrimSuffix(id, ".tmp")
		}
		if !validIndexID(id) {
			return nil, false, fmt.Errorf("invalid index filename %q", name)
		}
		if !entry.Type().IsRegular() {
			return nil, false, fmt.Errorf("index %q is not a regular file", name)
		}
		if temporary {
			pending = true
		} else {
			ids[id] = true
		}
	}
	return ids, pending, nil
}

func encodeIndex(attributes map[string]string) []byte {
	keys := make([]string, 0, len(attributes))
	for key := range attributes {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out strings.Builder
	for _, key := range keys {
		escaped := strings.ReplaceAll(strings.ReplaceAll(key, "%", "%25"), "=", "%3D")
		hash := sha256.Sum256([]byte(attributes[key]))
		fmt.Fprintf(&out, "%s=%x\n", escaped, hash)
	}
	return []byte(out.String())
}

func validateIndexAttributes(attributes map[string]string) error {
	for name := range attributes {
		if strings.ContainsAny(name, "\r\n") {
			return errors.New("index attribute name contains a line break")
		}
	}
	return nil
}

func readIndex(path string) (map[string]string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("index is not a regular file")
	}
	if err := validateOwnedPrivateMode(path, info); err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	attrs := make(map[string]string)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), maxFactotumRPC*maxFactotumKeyFields)
	for scanner.Scan() {
		name, digest, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			return nil, errors.New("invalid index attribute")
		}
		name, err = url.PathUnescape(name)
		if err != nil || strings.ContainsAny(name, "\r\n") {
			return nil, errors.New("invalid index attribute name")
		}
		if _, exists := attrs[name]; exists {
			return nil, errors.New("duplicate index attribute")
		}
		decoded, err := hex.DecodeString(digest)
		if err != nil || len(decoded) != sha256.Size || digest != strings.ToLower(digest) {
			return nil, errors.New("invalid index attribute digest")
		}
		attrs[name] = digest
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return attrs, nil
}

func (i *indexStore) search(query map[string]string) ([]dbus.ObjectPath, error) {
	ids, pending, err := i.files()
	if err != nil {
		return nil, err
	}
	if pending {
		return nil, errIndexPending
	}
	hashed := make(map[string]string, len(query))
	for name, value := range query {
		hash := sha256.Sum256([]byte(value))
		hashed[name] = hex.EncodeToString(hash[:])
	}
	paths := make([]dbus.ObjectPath, 0)
	for id := range ids {
		attrs, err := readIndex(filepath.Join(i.dir, indexName(id)))
		if err != nil {
			return nil, fmt.Errorf("read index for item %s: %w", id, err)
		}
		if matchAttributes(attrs, hashed) {
			paths = append(paths, dbus.ObjectPath(string(loginCollectionPath)+"/"+id))
		}
	}
	sort.Slice(paths, func(a, b int) bool { return paths[a] < paths[b] })
	return paths, nil
}

// prepare creates all pending files before the secstore write starts.
func (i *indexStore) prepare(records []*storedRecord) (target map[string]bool, resultErr error) {
	if err := i.ensureDir(); err != nil {
		return nil, err
	}
	old, pending, err := i.files()
	if err != nil {
		return nil, err
	}
	if pending {
		return nil, errIndexPending
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, i.abort())
		}
	}()
	target = make(map[string]bool, len(records))
	recordIDs := make([]string, 0, len(records))
	recordByID := make(map[string]*storedRecord, len(records))
	for _, record := range records {
		if record == nil || record.itemRecord == nil {
			return nil, errors.New("invalid index record")
		}
		_, id, err := recordIdentifiers(record.itemRecord)
		if err != nil || !validIndexID(id) || target[id] {
			return nil, errors.New("invalid or duplicate index item ID")
		}
		target[id] = true
		if err := validateIndexAttributes(record.attributes); err != nil {
			return nil, err
		}
		recordIDs = append(recordIDs, id)
		recordByID[id] = record
	}
	for id := range old {
		if !target[id] {
			recordIDs = append(recordIDs, id)
		}
	}
	sort.Strings(recordIDs)
	for n, id := range recordIDs {
		var data []byte
		if record := recordByID[id]; record != nil {
			data = encodeIndex(record.attributes)
		}
		path := filepath.Join(i.dir, indexName(id)+".tmp")
		if err := writePendingFile(path, data); err != nil {
			return nil, fmt.Errorf("prepare item index: %w", err)
		}
		if n == 0 {
			if err := i.syncDir(); err != nil {
				return nil, fmt.Errorf("sync index update flag: %w", err)
			}
		}
	}
	if err := i.syncDir(); err != nil {
		return nil, fmt.Errorf("sync prepared indexes: %w", err)
	}
	return target, nil
}

func writePendingFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, writeErr := file.Write(data)
	if writeErr == nil && n != len(data) {
		writeErr = io.ErrShortWrite
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	return errors.Join(writeErr, file.Close())
}

func (i *indexStore) abort() error {
	entries, err := os.ReadDir(i.dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, keyringFileName+"-") || !strings.HasSuffix(name, ".tmp") {
			continue
		}
		if err := os.Remove(filepath.Join(i.dir, name)); err != nil {
			return err
		}
	}
	return i.syncDir()
}

func (i *indexStore) hasPending() (bool, error) {
	_, pending, err := i.files()
	return pending, err
}

func (i *indexStore) finish(target map[string]bool) error {
	entries, err := os.ReadDir(i.dir)
	if err != nil {
		return err
	}
	var pending []string
	for _, entry := range entries {
		name := entry.Name()
		prefix := keyringFileName + "-"
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".tmp") {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".tmp")
		if !validIndexID(id) || !entry.Type().IsRegular() {
			return errors.New("invalid pending index file")
		}
		pending = append(pending, id)
	}
	sort.Strings(pending)
	for n, id := range pending {
		if n == len(pending)-1 {
			if err := i.syncDir(); err != nil {
				return err
			}
		}
		tmp := filepath.Join(i.dir, indexName(id)+".tmp")
		final := filepath.Join(i.dir, indexName(id))
		if target[id] {
			if err := os.Rename(tmp, final); err != nil {
				return err
			}
		} else {
			if err := os.Remove(final); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			if n == len(pending)-1 {
				if err := i.syncDir(); err != nil {
					return err
				}
			}
			if err := os.Remove(tmp); err != nil {
				return err
			}
		}
	}
	return i.syncDir()
}

func (i *indexStore) rebuild(records []*storedRecord) error {
	if err := i.ensureDir(); err != nil {
		return err
	}
	entries, err := os.ReadDir(i.dir)
	if err != nil {
		return err
	}
	// Keep at least one pending file until every replacement is durable.
	target := make(map[string]bool, len(records))
	encoded := make(map[string][]byte, len(records))
	for _, record := range records {
		if record == nil || record.itemRecord == nil {
			return errors.New("invalid index record")
		}
		_, id, err := recordIdentifiers(record.itemRecord)
		if err != nil || !validIndexID(id) || target[id] {
			return errors.New("invalid or duplicate index item ID")
		}
		target[id] = true
		if err := validateIndexAttributes(record.attributes); err != nil {
			return err
		}
		encoded[id] = encodeIndex(record.attributes)
	}
	all := make(map[string]bool)
	for _, entry := range entries {
		name := entry.Name()
		prefix := keyringFileName + "-"
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".tmp")
		if !validIndexID(id) {
			return fmt.Errorf("invalid index filename %q", name)
		}
		if !entry.Type().IsRegular() {
			return errors.New("invalid index file type")
		}
		all[id] = true
	}
	for id := range target {
		all[id] = true
	}
	if len(all) == 0 {
		return nil
	}
	ids := make([]string, 0, len(all))
	for id := range all {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	anchor := filepath.Join(i.dir, indexName(ids[0])+".tmp")
	if _, err := os.Lstat(anchor); errors.Is(err, fs.ErrNotExist) {
		if err := writePendingFile(anchor, nil); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := i.syncDir(); err != nil {
		return err
	}
	for _, id := range ids {
		stage, err := os.CreateTemp(i.dir, ".index-stage-")
		if err != nil {
			return err
		}
		stageName := stage.Name()
		n, writeErr := stage.Write(encoded[id])
		if writeErr == nil && n != len(encoded[id]) {
			writeErr = io.ErrShortWrite
		}
		if writeErr == nil {
			writeErr = stage.Sync()
		}
		if err := errors.Join(writeErr, stage.Close()); err != nil {
			_ = os.Remove(stageName)
			return err
		}
		if err := os.Rename(stageName, filepath.Join(i.dir, indexName(id)+".tmp")); err != nil {
			_ = os.Remove(stageName)
			return err
		}
	}
	if err := i.syncDir(); err != nil {
		return err
	}
	return i.finish(target)
}

func (i *indexStore) cleanupStages() error {
	if err := i.ensureDir(); err != nil {
		return err
	}
	entries, err := os.ReadDir(i.dir)
	if err != nil {
		return err
	}
	removed := false
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".index-stage-") && !strings.HasPrefix(entry.Name(), ".hash-stage-") {
			continue
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("invalid staging file %q", entry.Name())
		}
		if err := os.Remove(filepath.Join(i.dir, entry.Name())); err != nil {
			return err
		}
		removed = true
	}
	if removed {
		return i.syncDir()
	}
	return nil
}
