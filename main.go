package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	dbus "github.com/godbus/dbus/v5"
	"github.com/twpayne/go-pinentry"
)

const (
	serviceName            = "org.freedesktop.secrets"
	servicePath            = dbus.ObjectPath("/org/freedesktop/secrets")
	serviceInterface       = "org.freedesktop.Secret.Service"
	collectionInterface    = "org.freedesktop.Secret.Collection"
	itemInterface          = "org.freedesktop.Secret.Item"
	sessionInterface       = "org.freedesktop.Secret.Session"
	promptInterface        = "org.freedesktop.Secret.Prompt"
	propertiesInterface    = "org.freedesktop.DBus.Properties"
	loginCollectionPath    = dbus.ObjectPath("/org/freedesktop/secrets/collection/login")
	defaultAliasPath       = dbus.ObjectPath("/org/freedesktop/secrets/aliases/default")
	legacyServiceName      = "org.lufia.factotum"
	legacyServicePath      = dbus.ObjectPath("/org/lufia/factotum")
	legacyServiceInterface = "org.lufia.factotum.Keyring"
)

var errPromptDismissed = errors.New("prompt dismissed")
var errCollectionLocked = errors.New("collection is locked")

func collectionLockedError() *dbus.Error {
	return &dbus.Error{Name: "org.freedesktop.Secret.Error.IsLocked", Body: []any{"collection is locked"}}
}

func listItemsDBusError(err error) *dbus.Error {
	if errors.Is(err, errCollectionLocked) {
		return collectionLockedError()
	}
	return dbus.MakeFailedError(err)
}

type Secret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string `dbus:"content_type"`
}

type itemRecord struct {
	path           dbus.ObjectPath
	collectionPath dbus.ObjectPath
	label          string
	attributes     map[string]string
	contentType    string
	created        uint64
	modified       uint64
}

type storedRecord struct {
	*itemRecord
	value []byte
}

type writeOperation struct {
	name   string
	sender dbus.Sender
}

type server struct {
	conn *dbus.Conn
	mu   sync.Mutex
	// writeMu serializes mutations while mu is released for interactive prompts.
	writeMu                sync.Mutex
	stop                   chan struct{}
	stopOnce               sync.Once
	writeCancel            chan struct{}
	pendingLocks           int
	writeGuard             func() error
	writeOperation         writeOperation
	backend                keyringBackend
	index                  *indexStore
	clearWriteHashOnUnlock bool
	loaded                 bool
	exists                 bool
	nextSession            int
	nextItem               int
	nextPrompt             int
	sessions               map[dbus.ObjectPath]*sessionObject
	prompts                map[dbus.ObjectPath]*unlockPrompt
	unlockFlow             *unlockFlow
	pinentry               func(title, description, prompt string) (string, error)
	login                  *collectionObject
}

func newServer() *server {
	s := &server{
		sessions:       make(map[dbus.ObjectPath]*sessionObject),
		prompts:        make(map[dbus.ObjectPath]*unlockPrompt),
		stop:           make(chan struct{}),
		writeOperation: writeOperation{name: "Update login keyring"},
	}
	s.login = &collectionObject{server: s, path: loginCollectionPath, label: "Login"}
	return s
}

func newPersistentServer() *server {
	s := newServer()
	s.backend = &secstoreBackend{
		requestPassword: func() ([]byte, error) {
			value, err := s.requestWritePIN("Enter the secstore password to authorize this operation.", "Secstore password:")
			return []byte(value), err
		},
		requestPIN: func() (string, error) {
			return s.requestWritePIN("Enter the additional secstore PIN.", "Secstore PIN:")
		},
		beforeWrite: func() error {
			select {
			case <-s.writeCancel:
				return errPromptDismissed
			default:
			}
			if s.writeGuard != nil {
				return s.writeGuard()
			}
			return nil
		},
	}
	return s
}

func (s *server) requestWritePIN(description, prompt string) (string, error) {
	if s.pendingLocks != 0 {
		return "", errPromptDismissed
	}
	operation := s.writeOperation
	cancel := s.writeCancel
	s.mu.Unlock()
	defer s.mu.Lock()
	title := "Authorize " + operation.name
	requester := s.writeRequester(operation.sender)
	requestDescription := fmt.Sprintf("%s requested by %s. %s", operation.name, requester, description)
	value, err := s.getPin(title, requestDescription, prompt, s.stop, cancel)
	select {
	case <-cancel:
		return "", errPromptDismissed
	default:
	}
	return value, err
}

func (s *server) writeRequester(sender dbus.Sender) string {
	if sender == "" || s.conn == nil {
		return "the login keyring"
	}
	var pid uint32
	if err := s.conn.BusObject().Call("org.freedesktop.DBus.GetConnectionUnixProcessID", 0, string(sender)).Store(&pid); err != nil {
		return fmt.Sprintf("unknown executable (D-Bus client %s; PID lookup failed)", sender)
	}
	executable, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return fmt.Sprintf("unknown executable (PID %d)", pid)
	}
	name := filepath.Base(executable)
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, name)
	if runes := []rune(name); len(runes) > 128 {
		name = string(runes[:128])
	}
	return fmt.Sprintf("%q (PID %d)", name, pid)
}

func (s *server) setWriteGuard(guard func() error) func() {
	previous := s.writeGuard
	s.writeGuard = guard
	return func() {
		s.writeGuard = previous
	}
}

func (s *server) beginWriteOperation(name string, sender dbus.Sender) func() {
	previous := s.writeOperation
	previousCancel := s.writeCancel
	s.writeCancel = make(chan struct{})
	s.writeOperation = writeOperation{name: name, sender: sender}
	return func() {
		s.writeOperation = previous
		s.writeCancel = previousCancel
	}
}

func (s *server) senderWriteGuard(sender dbus.Sender) func() error {
	return func() error {
		if s.conn == nil {
			return nil
		}
		var owner string
		if err := s.conn.BusObject().Call("org.freedesktop.DBus.GetNameOwner", 0, string(sender)).Store(&owner); err != nil {
			return fmt.Errorf("requesting D-Bus client %s disconnected before the write: %w", sender, err)
		}
		if owner != string(sender) {
			return fmt.Errorf("requesting D-Bus client %s no longer owns its bus name", sender)
		}
		return nil
	}
}

func pathBase(path dbus.ObjectPath) string {
	parts := strings.Split(string(path), "/")
	return parts[len(parts)-1]
}

func eraseRecordSecrets(records []*storedRecord) {
	for _, record := range records {
		if record != nil {
			clear(record.value)
			record.value = nil
		}
	}
}

func (s *server) unlock() error {
	return s.unlockWithCredentials(nil, nil)
}

func (s *server) unlockWithCredentials(password []byte, promptPIN func() (string, error)) error {
	if s.loaded {
		return nil
	}
	return s.reloadWithCredentials(password, promptPIN)
}

func (s *server) reloadWithCredentials(password []byte, promptPIN func() (string, error)) error {
	var metadata collectionMetadata
	var records []*storedRecord
	var exists bool
	var err error
	if backend, ok := s.backend.(interface {
		LoadWithCredentials([]byte, func() (string, error)) (collectionMetadata, []*storedRecord, bool, error)
	}); ok {
		metadata, records, exists, err = backend.LoadWithCredentials(password, promptPIN)
	} else {
		metadata, records, exists, err = s.backend.Load()
	}
	if err != nil {
		s.closeBackend()
		return fmt.Errorf("load login collection: %w", err)
	}
	loaded := false
	defer func() {
		if !loaded {
			s.closeBackend()
		}
	}()
	defer eraseRecordSecrets(records)
	seen := make(map[dbus.ObjectPath]bool, len(records))
	next := 0
	for _, record := range records {
		if record == nil || record.itemRecord == nil || record.collectionPath != loginCollectionPath {
			return errors.New("invalid login collection item")
		}
		if _, _, err := recordIdentifiers(record.itemRecord); err != nil {
			return err
		}
		if seen[record.path] {
			return fmt.Errorf("duplicate item path %s", record.path)
		}
		seen[record.path] = true
		id, err := strconv.Atoi(pathBase(record.path))
		if err != nil || id < 0 || strconv.Itoa(id) != pathBase(record.path) || id == int(^uint(0)>>1) {
			return fmt.Errorf("invalid item ID in %s", record.path)
		}
		if id >= next {
			next = id + 1
		}
	}
	if s.index != nil {
		if err := s.index.rebuild(records); err != nil {
			return fmt.Errorf("rebuild login index: %w", err)
		}
	}
	if err := s.backend.Apply(records); err != nil {
		s.loaded = false
		return errors.Join(fmt.Errorf("load Factotum keys: %w", err), s.backend.Apply(nil))
	}
	for _, record := range records {
		if err := s.exportItem(record.path); err != nil {
			s.loaded = false
			cleanupErr := s.backend.Apply(nil)
			return errors.Join(fmt.Errorf("export item: %w", err), cleanupErr)
		}
	}
	if exists {
		s.login.label, s.login.created, s.login.modified = metadata.label, metadata.created, metadata.modified
	} else {
		s.login.label, s.login.created, s.login.modified = "Login", 0, 0
	}
	if s.clearWriteHashOnUnlock && s.index != nil {
		if err := s.index.clearHash(); err != nil {
			s.loaded = false
			return errors.Join(fmt.Errorf("clear recovery state: %w", err), s.backend.Apply(nil))
		}
		s.clearWriteHashOnUnlock = false
	}
	s.exists, s.nextItem, s.loaded = exists, next, true
	loaded = true
	return nil
}

func (s *server) exportItem(path dbus.ObjectPath) error {
	if s.conn == nil {
		return nil
	}
	return exportObject(s.conn, &itemObject{server: s, path: path}, path, itemInterface)
}

func (s *server) listItems() (map[dbus.ObjectPath]*itemRecord, error) {
	if !s.loaded {
		return nil, errCollectionLocked
	}
	records, err := s.backend.List()
	if err != nil {
		return nil, fmt.Errorf("list Factotum keys: %w", err)
	}
	items := make(map[dbus.ObjectPath]*itemRecord, len(records))
	for _, record := range records {
		if record == nil || record.collectionPath != loginCollectionPath {
			return nil, errors.New("invalid Factotum item")
		}
		if _, exists := items[record.path]; exists {
			return nil, fmt.Errorf("duplicate Factotum item %s", record.path)
		}
		items[record.path] = record
	}
	return items, nil
}

// save obtains all existing secret values from Factotum only for the duration
// of the update. A saved but incompletely applied update leaves the collection locked.
func (s *server) save(items map[dbus.ObjectPath]*itemRecord, changed dbus.ObjectPath, value []byte, metadata collectionMetadata, updateKeys bool) error {
	if err := s.recoverPendingIndex(); err != nil {
		return err
	}
	records := make([]*storedRecord, 0, len(items))
	defer func() { eraseRecordSecrets(records) }()
	for path, item := range items {
		entry := &storedRecord{itemRecord: item}
		if path == changed {
			entry.value = append([]byte(nil), value...)
		} else {
			var err error
			entry.value, err = s.backend.GetSecret(item)
			if err != nil {
				clear(entry.value)
				return fmt.Errorf("read Factotum secret for %s: %w", path, err)
			}
		}
		records = append(records, entry)
	}
	var target map[string]bool
	if s.index != nil {
		var err error
		target, err = s.index.prepare(records)
		if err != nil {
			return fmt.Errorf("prepare login index: %w", err)
		}
	}
	if err := s.backend.Save(metadata, records); err != nil {
		if s.index != nil && (errors.Is(err, errSecstoreBeforeWrite) || errors.Is(err, errSecstoreUnchanged)) {
			err = errors.Join(err, s.index.abort())
		}
		if errors.Is(err, errSecstoreNeedsUnlock) {
			s.clearWriteHashOnUnlock = true
			s.loaded = false
			applyErr := s.backend.Apply(nil)
			s.closeBackend()
			return errors.Join(fmt.Errorf("save collection: %w", err), applyErr)
		}
		return fmt.Errorf("save collection: %w", err)
	}
	if s.index != nil {
		if err := s.index.finish(target); err != nil {
			s.loaded = false
			cleanupErr := s.backend.Apply(nil)
			s.closeBackend()
			return errors.Join(fmt.Errorf("collection saved but index update failed: %w", err), cleanupErr)
		}
	}
	s.exists = true
	s.login.label, s.login.created, s.login.modified = metadata.label, metadata.created, metadata.modified
	if updateKeys {
		if err := s.backend.Apply(records); err != nil {
			s.loaded = false
			cleanupErr := s.backend.Apply(nil)
			s.closeBackend()
			return errors.Join(fmt.Errorf("collection saved but Factotum update failed: %w", err), cleanupErr)
		}
	}
	return nil
}

// recoverPendingIndex runs with writeMu and mu held.
func (s *server) recoverPendingIndex() error {
	if s.index == nil {
		return nil
	}
	pending, err := s.index.hasPending()
	if err != nil || !pending {
		return err
	}
	password, err := s.requestWritePIN("Enter the secstore password to recover the login index.", "Secstore password:")
	if err != nil {
		return err
	}
	passwordBytes := []byte(password)
	password = ""
	defer clear(passwordBytes)
	if err := s.reloadWithCredentials(passwordBytes, func() (string, error) {
		return s.requestWritePIN("Enter the additional secstore PIN.", "Secstore PIN:")
	}); err != nil {
		return err
	}
	return errors.New("login index was recovered; retry the operation")
}

func (s *server) closeBackend() {
	if backend, ok := s.backend.(interface{ Close() }); ok {
		backend.Close()
	}
}

func (s *server) OpenSession(algorithm string, input dbus.Variant, sender dbus.Sender) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	var output dbus.Variant
	var key []byte
	switch algorithm {
	case "plain":
		if value, ok := input.Value().(string); !ok || value != "" {
			return dbus.MakeVariant(""), "", &dbus.Error{Name: "org.freedesktop.DBus.Error.InvalidArgs", Body: []any{"plain session input must be an empty string"}}
		}
		output = dbus.MakeVariant("")
	case dhAlgorithm:
		public, sessionKey, err := newDHSession(input)
		if err != nil {
			return dbus.MakeVariant(""), "", err
		}
		key = sessionKey
		output = dbus.MakeVariant(public)
	default:
		return dbus.MakeVariant(""), "", &dbus.Error{Name: "org.freedesktop.DBus.Error.NotSupported", Body: []any{fmt.Sprintf("unsupported session algorithm %q", algorithm)}}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	path := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/session/%d", s.nextSession))
	s.nextSession++
	session := &sessionObject{server: s, path: path, owner: string(sender), key: key}
	if s.conn != nil {
		if err := exportObject(s.conn, session, path, sessionInterface); err != nil {
			clear(key)
			return dbus.MakeVariant(""), "", dbus.MakeFailedError(err)
		}
	}
	s.sessions[path] = session
	return output, path, nil
}

// validateSession is called while holding s.mu.
func (s *server) validateSession(path dbus.ObjectPath, sender dbus.Sender) *dbus.Error {
	session, ok := s.sessions[path]
	if !ok || session.owner != string(sender) {
		return &dbus.Error{Name: "org.freedesktop.Secret.Error.NoSession", Body: []any{"session does not exist"}}
	}
	return nil
}

func (s *server) checkPendingLock() *dbus.Error {
	if s.pendingLocks != 0 {
		return &dbus.Error{Name: "org.freedesktop.Secret.Error.IsLocked", Body: []any{"collection is being locked"}}
	}
	return nil
}

func (s *server) Lock(paths []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	s.mu.Lock()
	pending := false
	for _, path := range paths {
		if path == loginCollectionPath || path == defaultAliasPath || strings.HasPrefix(string(path), string(loginCollectionPath)+"/") {
			s.pendingLocks++
			pending = true
			s.cancelUnlockFlowLocked()
			if s.writeCancel != nil {
				select {
				case <-s.writeCancel:
				default:
					close(s.writeCancel)
				}
			}
			break
		}
	}
	s.mu.Unlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if pending {
		defer func() { s.pendingLocks-- }()
	}
	if !s.loaded {
		result := []dbus.ObjectPath{}
		for _, path := range paths {
			if path == loginCollectionPath || path == defaultAliasPath {
				result = append(result, path)
			}
			if path == loginCollectionPath || path == defaultAliasPath || strings.HasPrefix(string(path), string(loginCollectionPath)+"/") {
				s.cancelUnlockFlowLocked()
			}
		}
		if len(result) != 0 {
			if err := s.backend.Apply(nil); err != nil {
				return nil, "/", dbus.MakeFailedError(fmt.Errorf("remove Factotum keys: %w", err))
			}
			s.closeBackend()
		}
		return result, "/", nil
	}
	items, listErr := s.listItems()
	result := []dbus.ObjectPath{}
	for _, path := range paths {
		if path == loginCollectionPath || path == defaultAliasPath || items[path] != nil ||
			(listErr != nil && strings.HasPrefix(string(path), string(loginCollectionPath)+"/")) {
			result = append(result, path)
		}
	}
	if len(result) != 0 {
		s.cancelUnlockFlowLocked()
		if err := s.backend.Apply(nil); err != nil {
			s.loaded = false
			s.closeBackend()
			return nil, "/", dbus.MakeFailedError(fmt.Errorf("remove Factotum keys: %w", err))
		}
		s.loaded = false
		s.closeBackend()
	}
	if listErr != nil {
		return result, "/", dbus.MakeFailedError(listErr)
	}
	return result, "/", nil
}

func (s *server) Unlock(paths []dbus.ObjectPath, sender dbus.Sender) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	shouldUnlock := false
	for _, path := range paths {
		if path == loginCollectionPath || path == defaultAliasPath || strings.HasPrefix(string(path), string(loginCollectionPath)+"/") {
			shouldUnlock = true
			break
		}
	}
	result := []dbus.ObjectPath{}
	if !shouldUnlock {
		return result, "/", nil
	}
	if s.loaded {
		items, err := s.listItems()
		if err != nil {
			return nil, "/", dbus.MakeFailedError(err)
		}
		return matchingUnlockPaths(paths, items), "/", nil
	}
	if s.unlockFlow == nil {
		s.unlockFlow = &unlockFlow{prompts: make(map[dbus.ObjectPath]*unlockPrompt), cancel: make(chan struct{})}
	}
	for _, prompt := range s.unlockFlow.prompts {
		if prompt.owner == string(sender) {
			prompt.paths = appendUniquePaths(prompt.paths, paths)
			return result, prompt.path, nil
		}
	}
	path := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/prompt/%d", s.nextPrompt))
	s.nextPrompt++
	prompt := &unlockPrompt{server: s, flow: s.unlockFlow, path: path, owner: string(sender), paths: append([]dbus.ObjectPath(nil), paths...)}
	if s.conn != nil {
		if err := s.conn.Export(prompt, path, promptInterface); err != nil {
			if len(s.unlockFlow.prompts) == 0 {
				s.unlockFlow = nil
			}
			return nil, "/", dbus.MakeFailedError(err)
		}
	}
	s.prompts[path] = prompt
	s.unlockFlow.prompts[path] = prompt
	return result, path, nil
}

func appendUniquePaths(destination, paths []dbus.ObjectPath) []dbus.ObjectPath {
	for _, path := range paths {
		found := false
		for _, existing := range destination {
			if existing == path {
				found = true
				break
			}
		}
		if !found {
			destination = append(destination, path)
		}
	}
	return destination
}

func matchingUnlockPaths(paths []dbus.ObjectPath, items map[dbus.ObjectPath]*itemRecord) []dbus.ObjectPath {
	result := []dbus.ObjectPath{}
	for _, path := range paths {
		if path == loginCollectionPath || path == defaultAliasPath || items[path] != nil {
			result = append(result, path)
		}
	}
	return result
}

func (s *server) CreateCollection(properties map[string]dbus.Variant, alias string, sender dbus.Sender) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	if alias != "default" {
		return "", "/", dbus.MakeFailedError(errors.New("only the default login collection is supported"))
	}
	if value, ok := properties[collectionInterface+".Label"]; ok {
		if err := s.login.Set(collectionInterface, "Label", value, sender); err != nil {
			return "", "/", err
		}
	}
	return loginCollectionPath, "/", nil
}

func (s *server) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, []dbus.ObjectPath, *dbus.Error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	unlocked, locked := []dbus.ObjectPath{}, []dbus.ObjectPath{}
	if s.index != nil {
		paths, err := s.searchIndex(attributes)
		if err != nil {
			return nil, nil, dbus.MakeFailedError(err)
		}
		if s.loaded {
			return paths, locked, nil
		}
		return unlocked, paths, nil
	}
	if !s.loaded {
		return unlocked, locked, nil
	}
	items, err := s.listItems()
	if err != nil {
		return nil, nil, dbus.MakeFailedError(err)
	}
	for path, item := range items {
		if matchAttributes(item.attributes, attributes) {
			unlocked = append(unlocked, path)
		}
	}
	return unlocked, locked, nil
}

// searchIndex is called with both writeMu and mu held.
func (s *server) searchIndex(attributes map[string]string) ([]dbus.ObjectPath, error) {
	paths, err := s.index.search(attributes)
	if errors.Is(err, errIndexPending) {
		if lockErr := s.checkPendingLock(); lockErr != nil {
			return nil, lockErr
		}
		restore := s.beginWriteOperation("Recover login index", "")
		defer restore()
		password, pinErr := s.requestWritePIN("Enter the secstore password to recover the login index.", "Secstore password:")
		if pinErr != nil {
			return nil, pinErr
		}
		passwordBytes := []byte(password)
		password = ""
		defer clear(passwordBytes)
		if err := s.reloadWithCredentials(passwordBytes, func() (string, error) {
			return s.requestWritePIN("Enter the additional secstore PIN.", "Secstore PIN:")
		}); err != nil {
			return nil, err
		}
		paths, err = s.index.search(attributes)
	}
	if err != nil {
		return nil, err
	}
	if s.loaded {
		items, err := s.listItems()
		if err != nil {
			return nil, err
		}
		paths = paths[:0]
		for path, item := range items {
			if matchAttributes(item.attributes, attributes) {
				paths = append(paths, path)
			}
		}
	}
	for _, path := range paths {
		if err := s.exportItem(path); err != nil {
			return nil, fmt.Errorf("export indexed item: %w", err)
		}
	}
	return paths, nil
}

func (s *server) GetSecrets(paths []dbus.ObjectPath, session dbus.ObjectPath, sender dbus.Sender) (map[dbus.ObjectPath]Secret, *dbus.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validateSession(session, sender); err != nil {
		return nil, err
	}
	items, err := s.listItems()
	if err != nil {
		return nil, listItemsDBusError(err)
	}
	result := make(map[dbus.ObjectPath]Secret)
	for _, path := range paths {
		item := items[path]
		if item == nil {
			continue
		}
		if _, ok := result[path]; ok {
			continue
		}
		value, err := s.backend.GetSecret(item)
		if err != nil {
			clear(value)
			for _, secret := range result {
				clear(secret.Value)
			}
			return nil, dbus.MakeFailedError(err)
		}
		secret, err := s.sessions[session].encryptSecret(value, item.contentType)
		clear(value)
		if err != nil {
			for _, secret := range result {
				clear(secret.Value)
			}
			return nil, dbus.MakeFailedError(err)
		}
		result[path] = secret
	}
	return result, nil
}

func (s *server) ReadAlias(alias string) (dbus.ObjectPath, *dbus.Error) {
	if alias == "default" {
		return loginCollectionPath, nil
	}
	return "/", nil
}

func (s *server) SetAlias(alias string, path dbus.ObjectPath) *dbus.Error {
	if alias == "default" && path == loginCollectionPath {
		return nil
	}
	return dbus.MakeFailedError(errors.New("only the fixed default alias is supported"))
}

func (s *server) Get(interfaceName, propertyName string) (dbus.Variant, *dbus.Error) {
	if (interfaceName == serviceInterface || interfaceName == serviceInterface+".Collections") && propertyName == "Collections" {
		return dbus.MakeVariant([]dbus.ObjectPath{loginCollectionPath}), nil
	}
	if interfaceName == legacyServiceInterface && propertyName == "Collections" {
		return dbus.MakeVariant([]dbus.ObjectPath{}), nil
	}
	return dbus.Variant{}, dbus.MakeFailedError(fmt.Errorf("unknown property %s", propertyName))
}

func (s *server) GetAll(interfaceName string) (map[string]dbus.Variant, *dbus.Error) {
	if interfaceName == serviceInterface || interfaceName == serviceInterface+".Collections" {
		return map[string]dbus.Variant{"Collections": dbus.MakeVariant([]dbus.ObjectPath{loginCollectionPath})}, nil
	}
	if interfaceName == legacyServiceInterface {
		return map[string]dbus.Variant{"Collections": dbus.MakeVariant([]dbus.ObjectPath{})}, nil
	}
	return nil, dbus.MakeFailedError(errors.New("unknown interface"))
}

func (s *server) Set(interfaceName, propertyName string, value dbus.Variant) *dbus.Error {
	return dbus.MakeFailedError(errors.New("property is read-only"))
}

type collectionObject struct {
	server   *server
	path     dbus.ObjectPath
	label    string
	created  uint64
	modified uint64
}

func (c *collectionObject) Delete(sender dbus.Sender) (dbus.ObjectPath, *dbus.Error) {
	s := c.server
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkPendingLock(); err != nil {
		return "/", err
	}
	restoreOperation := s.beginWriteOperation("Delete collection", sender)
	defer restoreOperation()
	restoreGuard := s.setWriteGuard(s.senderWriteGuard(sender))
	defer restoreGuard()
	if !s.loaded {
		return "/", collectionLockedError()
	}
	items, err := s.listItems()
	if err != nil {
		return "/", listItemsDBusError(err)
	}
	if err := s.recoverPendingIndex(); err != nil {
		return "/", dbus.MakeFailedError(err)
	}
	needsRemoval := s.exists
	if !needsRemoval && s.index != nil {
		hash, err := s.index.readHash()
		if err != nil {
			return "/", dbus.MakeFailedError(fmt.Errorf("read recovery state: %w", err))
		}
		needsRemoval = hash != ""
	}
	if needsRemoval {
		var target map[string]bool
		if s.index != nil {
			target, err = s.index.prepare(nil)
			if err != nil {
				return "/", dbus.MakeFailedError(fmt.Errorf("prepare login index: %w", err))
			}
		}
		if err := s.backend.Remove(); err != nil {
			if s.index != nil && (errors.Is(err, errSecstoreBeforeWrite) || errors.Is(err, errSecstoreUnchanged)) {
				err = errors.Join(err, s.index.abort())
			}
			if errors.Is(err, errSecstoreNeedsUnlock) {
				s.clearWriteHashOnUnlock = true
				s.loaded = false
				cleanupErr := s.backend.Apply(nil)
				s.closeBackend()
				return "/", dbus.MakeFailedError(errors.Join(fmt.Errorf("remove collection: %w", err), cleanupErr))
			}
			return "/", dbus.MakeFailedError(fmt.Errorf("remove collection: %w", err))
		}
		if s.index != nil {
			if err := s.index.finish(target); err != nil {
				s.loaded = false
				cleanupErr := s.backend.Apply(nil)
				s.closeBackend()
				return "/", dbus.MakeFailedError(errors.Join(fmt.Errorf("collection removed but index update failed: %w", err), cleanupErr))
			}
		}
	}
	s.exists = false
	c.label, c.created, c.modified = "Login", 0, 0
	if err := s.backend.Apply(nil); err != nil {
		s.loaded = false
		s.closeBackend()
		return "/", dbus.MakeFailedError(fmt.Errorf("collection removed but Factotum cleanup failed: %w", err))
	}
	for path := range items {
		if s.conn != nil {
			if err := s.conn.Export(nil, path, itemInterface); err != nil {
				return "/", dbus.MakeFailedError(fmt.Errorf("collection removed but item unexport failed: %w", err))
			}
			if err := s.conn.Export(nil, path, propertiesInterface); err != nil {
				return "/", dbus.MakeFailedError(fmt.Errorf("collection removed but item unexport failed: %w", err))
			}
		}
	}
	return "/", nil
}

func (c *collectionObject) CreateItem(properties map[string]dbus.Variant, secret Secret, replace bool, sender dbus.Sender) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	defer clear(secret.Value)
	label := ""
	if v, ok := properties[itemInterface+".Label"]; ok {
		var valid bool
		label, valid = v.Value().(string)
		if !valid {
			return "", "/", dbus.MakeFailedError(errors.New("label must be a string"))
		}
	}
	attributes := map[string]string{}
	if v, ok := properties[itemInterface+".Attributes"]; ok {
		switch values := v.Value().(type) {
		case map[string]string:
			attributes = values
		case map[string]dbus.Variant:
			for key, value := range values {
				text, ok := value.Value().(string)
				if !ok {
					return "", "/", dbus.MakeFailedError(errors.New("attribute values must be strings"))
				}
				attributes[key] = text
			}
		default:
			return "", "/", dbus.MakeFailedError(errors.New("attributes must be a dictionary"))
		}
	}
	s := c.server
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkPendingLock(); err != nil {
		return "", "/", err
	}
	if err := s.validateSession(secret.Session, sender); err != nil {
		return "", "/", err
	}
	value, err := s.sessions[secret.Session].decryptSecret(secret)
	if err != nil {
		return "", "/", dbus.MakeFailedError(err)
	}
	defer clear(value)
	if err := validateSecret(secret.ContentType, value); err != nil {
		return "", "/", dbus.MakeFailedError(err)
	}
	items, err := s.listItems()
	if err != nil {
		return "", "/", listItemsDBusError(err)
	}
	now := uint64(time.Now().Unix())
	var item *itemRecord
	if replace {
		for _, candidate := range items {
			if equalAttributes(candidate.attributes, attributes) {
				item = candidate
				break
			}
		}
	}
	isNew := item == nil
	operationName := "Create item"
	if !isNew {
		operationName = "Replace item"
	}
	restoreOperation := s.beginWriteOperation(operationName, sender)
	defer restoreOperation()
	if isNew {
		if s.nextItem == int(^uint(0)>>1) {
			return "", "/", dbus.MakeFailedError(errors.New("item ID space exhausted"))
		}
		item = &itemRecord{path: dbus.ObjectPath(fmt.Sprintf("%s/%d", c.path, s.nextItem)), collectionPath: c.path, created: now}
		if items[item.path] != nil {
			return "", "/", dbus.MakeFailedError(errors.New("item ID already exists"))
		}
	}
	item.label, item.attributes, item.contentType, item.modified = label, attributes, secret.ContentType, now
	items[item.path] = item
	meta := collectionMetadata{label: c.label, created: c.created, modified: now}
	if !s.exists {
		meta.created = now
	}
	restoreGuard := s.setWriteGuard(func() error {
		if err := s.validateSession(secret.Session, sender); err != nil {
			return err
		}
		return nil
	})
	defer restoreGuard()
	if err := s.save(items, item.path, value, meta, true); err != nil {
		return "", "/", dbus.MakeFailedError(err)
	}
	if isNew {
		s.nextItem++
		if err := s.exportItem(item.path); err != nil {
			return "", "/", dbus.MakeFailedError(fmt.Errorf("item saved but export failed: %w", err))
		}
	}
	return item.path, "/", nil
}

func (c *collectionObject) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	s := c.server
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.index != nil {
		paths, err := s.searchIndex(attributes)
		if err != nil {
			return nil, dbus.MakeFailedError(err)
		}
		return paths, nil
	}
	items, err := s.listItems()
	if err != nil {
		return nil, listItemsDBusError(err)
	}
	paths := []dbus.ObjectPath{}
	for path, item := range items {
		if matchAttributes(item.attributes, attributes) {
			paths = append(paths, path)
		}
	}
	return paths, nil
}

func (c *collectionObject) properties() (map[string]dbus.Variant, error) {
	s := c.server
	paths := []dbus.ObjectPath{}
	if s.loaded {
		items, err := s.listItems()
		if err != nil {
			return nil, err
		}
		for path := range items {
			paths = append(paths, path)
		}
	}
	return map[string]dbus.Variant{
		"Label":    dbus.MakeVariant(c.label),
		"Locked":   dbus.MakeVariant(!s.loaded),
		"Items":    dbus.MakeVariant(paths),
		"Created":  dbus.MakeVariant(c.created),
		"Modified": dbus.MakeVariant(c.modified),
	}, nil
}

func (c *collectionObject) Get(interfaceName, propertyName string) (dbus.Variant, *dbus.Error) {
	c.server.mu.Lock()
	defer c.server.mu.Unlock()
	switch propertyName {
	case "Label":
		return dbus.MakeVariant(c.label), nil
	case "Locked":
		return dbus.MakeVariant(!c.server.loaded), nil
	case "Created":
		return dbus.MakeVariant(c.created), nil
	case "Modified":
		return dbus.MakeVariant(c.modified), nil
	}
	properties, err := c.properties()
	if err != nil {
		return dbus.Variant{}, dbus.MakeFailedError(err)
	}
	if value, ok := properties[propertyName]; ok {
		return value, nil
	}
	return dbus.Variant{}, dbus.MakeFailedError(fmt.Errorf("unknown property %s", propertyName))
}

func (c *collectionObject) GetAll(interfaceName string) (map[string]dbus.Variant, *dbus.Error) {
	c.server.mu.Lock()
	defer c.server.mu.Unlock()
	properties, err := c.properties()
	if err != nil {
		return nil, dbus.MakeFailedError(err)
	}
	return properties, nil
}

func (c *collectionObject) Set(interfaceName, propertyName string, value dbus.Variant, sender dbus.Sender) *dbus.Error {
	if propertyName != "Label" {
		return dbus.MakeFailedError(errors.New("property is read-only"))
	}
	label, ok := value.Value().(string)
	if !ok || strings.ContainsAny(label, "\r\n") {
		return dbus.MakeFailedError(errors.New("label must be a string without line breaks"))
	}
	s := c.server
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkPendingLock(); err != nil {
		return err
	}
	restoreOperation := s.beginWriteOperation("Rename collection", sender)
	defer restoreOperation()
	restoreGuard := s.setWriteGuard(s.senderWriteGuard(sender))
	defer restoreGuard()
	items, err := s.listItems()
	if err != nil {
		return listItemsDBusError(err)
	}
	if !s.exists {
		c.label = label
		return nil
	}
	meta := collectionMetadata{label: label, created: c.created, modified: uint64(time.Now().Unix())}
	if err := s.save(items, "", nil, meta, false); err != nil {
		return dbus.MakeFailedError(err)
	}
	return nil
}

type itemObject struct {
	server *server
	path   dbus.ObjectPath
}

func (i *itemObject) SetSecret(secret Secret, sender dbus.Sender) *dbus.Error {
	defer clear(secret.Value)
	if strings.ContainsAny(secret.ContentType, "\r\n") {
		return dbus.MakeFailedError(errors.New("content type cannot contain line breaks"))
	}
	s := i.server
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkPendingLock(); err != nil {
		return err
	}
	restoreOperation := s.beginWriteOperation("Update item secret", sender)
	defer restoreOperation()
	if err := s.validateSession(secret.Session, sender); err != nil {
		return err
	}
	value, err := s.sessions[secret.Session].decryptSecret(secret)
	if err != nil {
		return dbus.MakeFailedError(err)
	}
	defer clear(value)
	if err := validateSecret(secret.ContentType, value); err != nil {
		return dbus.MakeFailedError(err)
	}
	if !s.loaded {
		return collectionLockedError()
	}
	items, err := s.listItems()
	if err != nil {
		return listItemsDBusError(err)
	}
	item := items[i.path]
	if item == nil {
		return dbus.MakeFailedError(errors.New("item not found"))
	}
	item.contentType = secret.ContentType
	item.modified = uint64(time.Now().Unix())
	meta := collectionMetadata{label: s.login.label, created: s.login.created, modified: item.modified}
	restoreGuard := s.setWriteGuard(func() error {
		if err := s.validateSession(secret.Session, sender); err != nil {
			return err
		}
		return nil
	})
	defer restoreGuard()
	if err := s.save(items, i.path, value, meta, true); err != nil {
		return dbus.MakeFailedError(err)
	}
	return nil
}

func (i *itemObject) GetSecret(session dbus.ObjectPath, sender dbus.Sender) (Secret, *dbus.Error) {
	s := i.server
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validateSession(session, sender); err != nil {
		return Secret{}, err
	}
	items, err := s.listItems()
	if err != nil {
		return Secret{}, listItemsDBusError(err)
	}
	item := items[i.path]
	if item == nil {
		return Secret{}, dbus.MakeFailedError(errors.New("item not found"))
	}
	value, err := s.backend.GetSecret(item)
	if err != nil {
		clear(value)
		return Secret{}, dbus.MakeFailedError(err)
	}
	defer clear(value)
	secret, err := s.sessions[session].encryptSecret(value, item.contentType)
	if err != nil {
		return Secret{}, dbus.MakeFailedError(err)
	}
	return secret, nil
}

func (i *itemObject) Delete(sender dbus.Sender) (dbus.ObjectPath, *dbus.Error) {
	s := i.server
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkPendingLock(); err != nil {
		return "/", err
	}
	restoreOperation := s.beginWriteOperation("Delete item", sender)
	defer restoreOperation()
	restoreGuard := s.setWriteGuard(s.senderWriteGuard(sender))
	defer restoreGuard()
	items, err := s.listItems()
	if err != nil {
		return "/", listItemsDBusError(err)
	}
	if items[i.path] == nil {
		return "/", dbus.MakeFailedError(errors.New("item not found"))
	}
	delete(items, i.path)
	meta := collectionMetadata{label: s.login.label, created: s.login.created, modified: uint64(time.Now().Unix())}
	if err := s.save(items, "", nil, meta, true); err != nil {
		return "/", dbus.MakeFailedError(err)
	}
	if s.conn != nil {
		if err := s.conn.Export(nil, i.path, itemInterface); err != nil {
			return "/", dbus.MakeFailedError(err)
		}
		if err := s.conn.Export(nil, i.path, propertiesInterface); err != nil {
			return "/", dbus.MakeFailedError(err)
		}
	}
	return "/", nil
}

func (i *itemObject) properties() (map[string]dbus.Variant, error) {
	s := i.server
	if !s.loaded {
		return map[string]dbus.Variant{"Locked": dbus.MakeVariant(true)}, nil
	}
	items, err := s.listItems()
	if err != nil {
		return nil, err
	}
	item := items[i.path]
	if item == nil {
		return nil, errors.New("item not found")
	}
	return map[string]dbus.Variant{
		"Locked":     dbus.MakeVariant(false),
		"Attributes": dbus.MakeVariant(item.attributes),
		"Label":      dbus.MakeVariant(item.label),
		"Created":    dbus.MakeVariant(item.created),
		"Modified":   dbus.MakeVariant(item.modified),
	}, nil
}

func (i *itemObject) Get(interfaceName, propertyName string) (dbus.Variant, *dbus.Error) {
	i.server.mu.Lock()
	defer i.server.mu.Unlock()
	properties, err := i.properties()
	if err != nil {
		return dbus.Variant{}, dbus.MakeFailedError(err)
	}
	if value, ok := properties[propertyName]; ok {
		return value, nil
	}
	return dbus.Variant{}, dbus.MakeFailedError(fmt.Errorf("property %s unavailable", propertyName))
}

func (i *itemObject) GetAll(interfaceName string) (map[string]dbus.Variant, *dbus.Error) {
	i.server.mu.Lock()
	defer i.server.mu.Unlock()
	properties, err := i.properties()
	if err != nil {
		return nil, dbus.MakeFailedError(err)
	}
	return properties, nil
}

func (i *itemObject) Set(interfaceName, propertyName string, value dbus.Variant, sender dbus.Sender) *dbus.Error {
	s := i.server
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkPendingLock(); err != nil {
		return err
	}
	operationName := "Update item"
	if propertyName == "Label" {
		operationName = "Rename item"
	} else if propertyName == "Attributes" {
		operationName = "Update item attributes"
	}
	restoreOperation := s.beginWriteOperation(operationName, sender)
	defer restoreOperation()
	restoreGuard := s.setWriteGuard(s.senderWriteGuard(sender))
	defer restoreGuard()
	items, err := s.listItems()
	if err != nil {
		return listItemsDBusError(err)
	}
	item := items[i.path]
	if item == nil {
		return dbus.MakeFailedError(errors.New("item not found"))
	}
	switch propertyName {
	case "Label":
		label, ok := value.Value().(string)
		if !ok {
			return dbus.MakeFailedError(errors.New("label must be a string"))
		}
		item.label = label
	case "Attributes":
		attributes, ok := value.Value().(map[string]string)
		if !ok {
			return dbus.MakeFailedError(errors.New("attributes must be a dictionary"))
		}
		item.attributes = attributes
	default:
		return dbus.MakeFailedError(fmt.Errorf("unknown or read-only property %s", propertyName))
	}
	item.modified = uint64(time.Now().Unix())
	meta := collectionMetadata{label: s.login.label, created: s.login.created, modified: item.modified}
	if err := s.save(items, "", nil, meta, true); err != nil {
		return dbus.MakeFailedError(err)
	}
	return nil
}

type sessionObject struct {
	server *server
	path   dbus.ObjectPath
	owner  string
	key    []byte
}

type unlockFlow struct {
	prompts map[dbus.ObjectPath]*unlockPrompt
	cancel  chan struct{}
	started bool
}

type unlockPrompt struct {
	server *server
	flow   *unlockFlow
	path   dbus.ObjectPath
	owner  string
	paths  []dbus.ObjectPath
	done   bool
}

func (prompt *unlockPrompt) Prompt(_ string, sender dbus.Sender) *dbus.Error {
	s := prompt.server
	s.mu.Lock()
	current := s.prompts[prompt.path]
	if current != prompt || prompt.done || prompt.owner != string(sender) {
		s.mu.Unlock()
		return &dbus.Error{Name: "org.freedesktop.Secret.Error.NoSession", Body: []any{"prompt does not exist"}}
	}
	if !prompt.flow.started {
		prompt.flow.started = true
		go s.runUnlockFlow(prompt.flow)
	}
	s.mu.Unlock()
	return nil
}

func (prompt *unlockPrompt) Dismiss(sender dbus.Sender) *dbus.Error {
	s := prompt.server
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.prompts[prompt.path]
	if current != prompt || prompt.done || prompt.owner != string(sender) {
		return &dbus.Error{Name: "org.freedesktop.Secret.Error.NoSession", Body: []any{"prompt does not exist"}}
	}
	prompt.done = true
	delete(s.prompts, prompt.path)
	delete(prompt.flow.prompts, prompt.path)
	s.emitPromptCompleted(prompt, true, []dbus.ObjectPath{})
	s.unexportPrompt(prompt.path)
	if len(prompt.flow.prompts) == 0 {
		close(prompt.flow.cancel)
		if s.unlockFlow == prompt.flow {
			s.unlockFlow = nil
		}
	}
	return nil
}

func (s *server) getPin(title, description, prompt string, cancel <-chan struct{}, extraCancel ...<-chan struct{}) (string, error) {
	if s.pinentry != nil {
		return s.pinentry(title, description, prompt)
	}
	var writeCancel <-chan struct{}
	if len(extraCancel) != 0 {
		writeCancel = extraCancel[0]
	}
	process := &cancellablePinentryProcess{}
	cancelWatchDone := make(chan struct{})
	go func() {
		select {
		case <-cancel:
			process.Kill()
		case <-writeCancel:
			process.Kill()
		case <-cancelWatchDone:
		}
	}()
	client, err := pinentry.NewClient(
		pinentry.WithBinaryNameFromGnuPGAgentConf(),
		pinentry.WithGPGTTY(),
		pinentry.WithTitle(title),
		pinentry.WithDesc(description),
		pinentry.WithPrompt(prompt),
		pinentry.WithProcess(process),
	)
	if err != nil {
		close(cancelWatchDone)
		return "", fmt.Errorf("start pinentry: %w", err)
	}
	value, _, getErr := client.GetPIN()
	close(cancelWatchDone)
	closeErr := client.Close()
	if err := errors.Join(getErr, closeErr); err != nil {
		return "", err
	}
	return value, nil
}

type cancellablePinentryProcess struct {
	mu        sync.Mutex
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	stdout    *bufio.Reader
	cancelled bool
}

func (p *cancellablePinentryProcess) Start(name string, args []string) error {
	cmd := exec.Command(name, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdoutPipe.Close()
		return err
	}
	p.mu.Lock()
	p.cmd, p.stdin, p.stdout = cmd, stdin, bufio.NewReader(stdoutPipe)
	cancelled := p.cancelled
	p.mu.Unlock()
	if cancelled {
		_ = cmd.Process.Kill()
	}
	return nil
}

func (p *cancellablePinentryProcess) Write(data []byte) (int, error) {
	p.mu.Lock()
	stdin := p.stdin
	p.mu.Unlock()
	if stdin == nil {
		return 0, errors.New("pinentry process has not started")
	}
	return stdin.Write(data)
}

func (p *cancellablePinentryProcess) ReadLine() ([]byte, bool, error) {
	p.mu.Lock()
	stdout := p.stdout
	p.mu.Unlock()
	if stdout == nil {
		return nil, false, errors.New("pinentry process has not started")
	}
	return stdout.ReadLine()
}

func (p *cancellablePinentryProcess) Kill() {
	p.mu.Lock()
	p.cancelled = true
	cmd := p.cmd
	p.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (p *cancellablePinentryProcess) Close() error {
	p.mu.Lock()
	stdin, cmd := p.stdin, p.cmd
	p.mu.Unlock()
	if stdin == nil || cmd == nil {
		return nil
	}
	closeErr := stdin.Close()
	waitErr := cmd.Wait()
	return errors.Join(closeErr, waitErr)
}

func (s *server) runUnlockFlow(flow *unlockFlow) {
	password, err := s.getPin("Unlock Login Keyring", "Enter the secstore password for the login keyring.", "Secstore password:", flow.cancel)
	var passwordBytes []byte
	if err == nil {
		passwordBytes = []byte(password)
		password = ""
	}
	promptPIN := func() (string, error) {
		select {
		case <-flow.cancel:
			return "", errPromptDismissed
		default:
		}
		s.mu.Unlock()
		pin, pinErr := s.getPin("Unlock Login Keyring", "Enter the additional secstore PIN.", "Secstore PIN:", flow.cancel)
		s.mu.Lock()
		if s.unlockFlow != flow || len(flow.prompts) == 0 {
			return "", errPromptDismissed
		}
		return pin, pinErr
	}
	if err == nil {
		select {
		case <-flow.cancel:
			err = errPromptDismissed
		default:
		}
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unlockFlow != flow || len(flow.prompts) == 0 {
		clear(passwordBytes)
		return
	}
	if err == nil {
		err = s.unlockWithCredentials(passwordBytes, promptPIN)
	}
	clear(passwordBytes)
	dismissed := errors.Is(err, errPromptDismissed) || pinentry.IsCancelled(err)
	if err != nil && !dismissed {
		log.Printf("unlock login collection: %v", err)
	}
	s.finishUnlockFlowLocked(flow, dismissed)
}

func (s *server) finishUnlockFlowLocked(flow *unlockFlow, dismissed bool) {
	if s.unlockFlow != flow {
		return
	}
	var items map[dbus.ObjectPath]*itemRecord
	if !dismissed && s.loaded {
		var err error
		items, err = s.listItems()
		if err != nil {
			log.Printf("list unlocked login items: %v", err)
		}
	}
	for path, prompt := range flow.prompts {
		prompt.done = true
		delete(s.prompts, path)
		result := []dbus.ObjectPath{}
		if items != nil {
			result = matchingUnlockPaths(prompt.paths, items)
		}
		s.emitPromptCompleted(prompt, dismissed, result)
		s.unexportPrompt(path)
	}
	flow.prompts = nil
	s.unlockFlow = nil
}

func (s *server) emitPromptCompleted(prompt *unlockPrompt, dismissed bool, result []dbus.ObjectPath) {
	if s.conn == nil {
		return
	}
	if err := s.conn.Emit(prompt.path, promptInterface+".Completed", dismissed, dbus.MakeVariant(result)); err != nil {
		log.Printf("emit prompt completion: %v", err)
	}
}

func (s *server) unexportPrompt(path dbus.ObjectPath) {
	if s.conn != nil {
		if err := s.conn.Export(nil, path, promptInterface); err != nil {
			log.Printf("unexport prompt %s: %v", path, err)
		}
	}
}

func (s *server) cancelUnlockFlowLocked() {
	flow := s.unlockFlow
	if flow == nil {
		return
	}
	close(flow.cancel)
	for path, prompt := range flow.prompts {
		prompt.done = true
		delete(s.prompts, path)
		s.emitPromptCompleted(prompt, true, []dbus.ObjectPath{})
		s.unexportPrompt(path)
	}
	flow.prompts = nil
	s.unlockFlow = nil
}

func (s *server) unexportSession(path dbus.ObjectPath) error {
	if s.conn == nil {
		return nil
	}
	return errors.Join(
		s.conn.Export(nil, path, sessionInterface),
		s.conn.Export(nil, path, propertiesInterface),
	)
}

func (session *sessionObject) Close(sender dbus.Sender) *dbus.Error {
	s := session.server
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[session.path]
	if !ok || current.owner != string(sender) {
		return &dbus.Error{Name: "org.freedesktop.Secret.Error.NoSession", Body: []any{"session does not exist"}}
	}
	delete(s.sessions, session.path)
	clear(session.key)
	session.key = nil
	if err := s.unexportSession(session.path); err != nil {
		return dbus.MakeFailedError(err)
	}
	return nil
}

type legacyService struct{ server *server }

func (l *legacyService) OpenSession(algorithm string, input dbus.Variant, sender dbus.Sender) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	return l.server.OpenSession(algorithm, input, sender)
}

func isTrustedDBusSignal(signal *dbus.Signal) bool {
	return signal != nil && signal.Sender == "org.freedesktop.DBus"
}

func handleNameLost(signal *dbus.Signal) bool {
	if !isTrustedDBusSignal(signal) || signal.Name != "org.freedesktop.DBus.NameLost" || len(signal.Body) != 1 {
		return false
	}
	name, ok := signal.Body[0].(string)
	return ok && (name == serviceName || name == legacyServiceName)
}

func (s *server) stopServer() {
	s.stopOnce.Do(func() {
		close(s.stop)
	})
}

func (s *server) handleNameOwnerChanged(signal *dbus.Signal) error {
	if signal == nil || signal.Sender != "org.freedesktop.DBus" || signal.Name != "org.freedesktop.DBus.NameOwnerChanged" {
		return nil
	}
	if len(signal.Body) != 3 {
		return errors.New("invalid NameOwnerChanged signal")
	}
	name, nameOK := signal.Body[0].(string)
	oldOwner, oldOwnerOK := signal.Body[1].(string)
	newOwner, newOwnerOK := signal.Body[2].(string)
	if !nameOK || !oldOwnerOK || !newOwnerOK {
		return errors.New("invalid NameOwnerChanged signal body")
	}
	if !strings.HasPrefix(name, ":") || oldOwner != name || newOwner != "" {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for path, session := range s.sessions {
		if session.owner != name {
			continue
		}
		delete(s.sessions, path)
		clear(session.key)
		session.key = nil
		if err := s.unexportSession(path); err != nil {
			errs = append(errs, err)
		}
	}
	if flow := s.unlockFlow; flow != nil {
		for path, prompt := range flow.prompts {
			if prompt.owner != name {
				continue
			}
			prompt.done = true
			delete(flow.prompts, path)
			delete(s.prompts, path)
			s.unexportPrompt(path)
		}
		if len(flow.prompts) == 0 {
			close(flow.cancel)
			s.unlockFlow = nil
		}
	}
	return errors.Join(errs...)
}

func matchAttributes(attributes, query map[string]string) bool {
	for key, value := range query {
		if actual, ok := attributes[key]; !ok || actual != value {
			return false
		}
	}
	return true
}

func equalAttributes(a, b map[string]string) bool {
	return len(a) == len(b) && matchAttributes(a, b)
}

func cloneItemRecord(record *itemRecord) *itemRecord {
	clone := *record
	clone.attributes = make(map[string]string, len(record.attributes))
	for key, value := range record.attributes {
		clone.attributes[key] = value
	}
	return &clone
}

func exportObject(conn *dbus.Conn, object any, path dbus.ObjectPath, iface string) error {
	if err := conn.Export(object, path, iface); err != nil {
		return err
	}
	return conn.Export(object, path, propertiesInterface)
}

func run(debug bool) error {
	conn, err := dbus.SessionBus()
	if err != nil {
		return fmt.Errorf("connect to session bus: %w", err)
	}
	defer conn.Close()
	reply, err := conn.RequestName(serviceName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return fmt.Errorf("request D-Bus name %s: %w", serviceName, err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return fmt.Errorf("failed to acquire D-Bus name %s", serviceName)
	}
	s := newPersistentServer()
	s.conn = conn
	index, err := newIndexStore()
	if err != nil {
		return fmt.Errorf("configure login index: %w", err)
	}
	s.index = index
	backend, ok := s.backend.(*secstoreBackend)
	if !ok {
		return errors.New("persistent server requires a secstore backend")
	}
	backend.index = index
	if err := index.cleanupStages(); err != nil {
		return fmt.Errorf("clean index staging files: %w", err)
	}
	if err := s.backend.Apply(nil); err != nil {
		return fmt.Errorf("clear stale login keys: %w", err)
	}
	if err := exportObject(conn, s, servicePath, serviceInterface); err != nil {
		return fmt.Errorf("export service: %w", err)
	}
	for _, path := range []dbus.ObjectPath{loginCollectionPath, defaultAliasPath} {
		if err := exportObject(conn, s.login, path, collectionInterface); err != nil {
			return fmt.Errorf("export login collection: %w", err)
		}
	}
	legacyReply, err := conn.RequestName(legacyServiceName, dbus.NameFlagDoNotQueue)
	if err == nil && legacyReply == dbus.RequestNameReplyPrimaryOwner {
		if err := exportObject(conn, &legacyService{server: s}, legacyServicePath, legacyServiceInterface); err != nil {
			return fmt.Errorf("export legacy service: %w", err)
		}
	}
	nameOwnerMatchOptions := []dbus.MatchOption{
		dbus.WithMatchSender("org.freedesktop.DBus"),
		dbus.WithMatchInterface("org.freedesktop.DBus"),
		dbus.WithMatchMember("NameOwnerChanged"),
	}
	nameLostMatchOptions := []dbus.MatchOption{
		dbus.WithMatchSender("org.freedesktop.DBus"),
		dbus.WithMatchInterface("org.freedesktop.DBus"),
		dbus.WithMatchMember("NameLost"),
	}
	if err := conn.AddMatchSignal(nameOwnerMatchOptions...); err != nil {
		return fmt.Errorf("subscribe to D-Bus name owner changes: %w", err)
	}
	if err := conn.AddMatchSignal(nameLostMatchOptions...); err != nil {
		return fmt.Errorf("subscribe to D-Bus name loss: %w", err)
	}
	dbusSignals := make(chan *dbus.Signal, 32)
	conn.Signal(dbusSignals)
	defer conn.RemoveSignal(dbusSignals)
	defer func() {
		if err := conn.RemoveMatchSignal(nameOwnerMatchOptions...); err != nil {
			log.Printf("remove D-Bus name owner change match: %v", err)
		}
		if err := conn.RemoveMatchSignal(nameLostMatchOptions...); err != nil {
			log.Printf("remove D-Bus name loss match: %v", err)
		}
	}()
	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(osSignals)
	if debug {
		log.Printf("serving %s at %s", serviceName, servicePath)
	}
	for {
		select {
		case <-osSignals:
			s.stopServer()
			s.writeMu.Lock()
			err := s.backend.Apply(nil)
			s.closeBackend()
			s.writeMu.Unlock()
			if err != nil {
				return fmt.Errorf("clear login keys: %w", err)
			}
			return nil
		case dbusSignal := <-dbusSignals:
			if dbusSignal == nil {
				s.stopServer()
				s.writeMu.Lock()
				err := s.backend.Apply(nil)
				s.closeBackend()
				s.writeMu.Unlock()
				if err != nil {
					return fmt.Errorf("clear login keys after D-Bus disconnect: %w", err)
				}
				return nil
			}
			if handleNameLost(dbusSignal) {
				s.stopServer()
				s.writeMu.Lock()
				err := s.backend.Apply(nil)
				s.closeBackend()
				s.writeMu.Unlock()
				if err != nil {
					return fmt.Errorf("clear login keys after D-Bus name loss: %w", err)
				}
				return nil
			}
			if dbusSignal.Name != "org.freedesktop.DBus.NameOwnerChanged" || dbusSignal.Sender != "org.freedesktop.DBus" {
				continue
			}
			if err := s.handleNameOwnerChanged(dbusSignal); err != nil {
				log.Printf("handle D-Bus name owner change: %v", err)
			}
		}
	}
}

func main() {
	debugMode := flag.Bool("d", false, "enable debug logging")
	flag.Parse()
	if err := run(*debugMode); err != nil {
		log.Fatal(err)
	}
}
