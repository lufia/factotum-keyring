package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	dbus "github.com/godbus/dbus/v5"
)

const (
	serviceName         = "org.freedesktop.secrets"
	servicePath         = dbus.ObjectPath("/org/freedesktop/secrets")
	serviceInterface    = "org.freedesktop.Secret.Service"
	collectionInterface = "org.freedesktop.Secret.Collection"
	itemInterface       = "org.freedesktop.Secret.Item"
	sessionInterface    = "org.freedesktop.Secret.Session"
	propertiesInterface = "org.freedesktop.DBus.Properties"

	loginCollectionPath = dbus.ObjectPath("/org/freedesktop/secrets/collection/login")
	defaultAliasPath    = dbus.ObjectPath("/org/freedesktop/secrets/aliases/default")

	legacyServiceName      = "org.lufia.factotum"
	legacyServicePath      = dbus.ObjectPath("/org/lufia/factotum")
	legacyServiceInterface = "org.lufia.factotum.Keyring"
)

type Secret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string `dbus:"content_type"`
}

type itemRecord struct {
	path            dbus.ObjectPath
	collectionPath  dbus.ObjectPath
	collectionLabel string
	label           string
	attributes      map[string]string
	parameters      []byte
	contentType     string
	created         uint64
	modified        uint64
}

type storedRecord struct {
	*itemRecord
	value []byte
}

type server struct {
	conn           *dbus.Conn
	mu             sync.RWMutex
	persistMu      sync.Mutex
	backend        keyringBackend
	loaded         bool
	nextSession    int
	nextItem       int
	nextCollection int
	sessions       map[dbus.ObjectPath]*sessionObject
	items          map[dbus.ObjectPath]*itemRecord
	collections    map[dbus.ObjectPath]*collectionObject
	aliases        map[string]dbus.ObjectPath
}

func newServer() *server {
	s := &server{
		sessions:       make(map[dbus.ObjectPath]*sessionObject),
		items:          make(map[dbus.ObjectPath]*itemRecord),
		collections:    make(map[dbus.ObjectPath]*collectionObject),
		aliases:        make(map[string]dbus.ObjectPath),
		nextCollection: 1,
		loaded:         true,
	}
	s.aliases["default"] = loginCollectionPath
	return s
}

func newPersistentServer() *server {
	s := newServer()
	s.backend = secstoreBackend{}
	s.loaded = false
	return s
}

func (s *server) ensureLoaded() *dbus.Error {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	if s.loaded {
		return nil
	}

	records, err := s.backend.Load()
	if err != nil {
		return dbus.MakeFailedError(fmt.Errorf("load keyring from secstore: %w", err))
	}
	defer func() { eraseRecordSecrets(records) }()
	collectionLabels := make(map[dbus.ObjectPath]string)
	seenItems := make(map[dbus.ObjectPath]struct{}, len(records))
	for _, entry := range records {
		if entry == nil || entry.itemRecord == nil {
			return dbus.MakeFailedError(errors.New("keyring contains an empty item"))
		}
		record := entry.itemRecord
		if record.collectionPath == "" {
			return dbus.MakeFailedError(fmt.Errorf("keyring item %s has no collection path", record.path))
		}
		if _, _, err := recordIdentifiers(record); err != nil {
			return dbus.MakeFailedError(fmt.Errorf("invalid keyring item: %w", err))
		}
		if _, ok := seenItems[record.path]; ok {
			return dbus.MakeFailedError(fmt.Errorf("keyring contains duplicate item %s", record.path))
		}
		seenItems[record.path] = struct{}{}
		if previousLabel, ok := collectionLabels[record.collectionPath]; ok && previousLabel != record.collectionLabel {
			return dbus.MakeFailedError(fmt.Errorf("keyring entries disagree on the label for collection %s", record.collectionPath))
		}
		collectionLabels[record.collectionPath] = record.collectionLabel
	}
	if err := s.backend.Apply(records); err != nil {
		return dbus.MakeFailedError(fmt.Errorf("load keyring into factotum: %w", err))
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = make(map[dbus.ObjectPath]*itemRecord, len(records))
	for _, entry := range records {
		record := entry.itemRecord
		collectionPath := record.collectionPath
		collection := s.collections[collectionPath]
		if collection == nil {
			collection = &collectionObject{
				server: s,
				path:   collectionPath,
				label:  record.collectionLabel,
			}
			s.collections[collectionPath] = collection
			if s.conn != nil {
				if err := exportObject(s.conn, collection, collectionPath, collectionInterface); err != nil {
					return dbus.MakeFailedError(fmt.Errorf("export collection %s: %w", collectionPath, err))
				}
			}
		} else {
			collection.label = record.collectionLabel
		}
		s.items[record.path] = cloneItemRecord(record)
		if s.conn != nil {
			item := &itemObject{server: s, path: record.path}
			if err := exportObject(s.conn, item, record.path, itemInterface); err != nil {
				return dbus.MakeFailedError(fmt.Errorf("export item %s: %w", record.path, err))
			}
		}
		if itemID, err := strconv.Atoi(pathBase(record.path)); err == nil && itemID >= s.nextItem {
			s.nextItem = itemID + 1
		}
		if collectionPath != loginCollectionPath {
			if id, err := strconv.Atoi(pathBase(collectionPath)); err == nil && id >= s.nextCollection {
				s.nextCollection = id + 1
			}
		}
	}
	s.loaded = true
	return nil
}

func pathBase(path dbus.ObjectPath) string {
	parts := strings.Split(string(path), "/")
	return parts[len(parts)-1]
}

func (s *server) persistCandidateLocked(candidate map[dbus.ObjectPath]*itemRecord, changedPath dbus.ObjectPath, changedSecret []byte) (bool, error) {
	if s.backend == nil {
		return false, errors.New("keyring backend is not configured")
	}
	records := make([]*storedRecord, 0, len(candidate))
	defer func() { eraseRecordSecrets(records) }()
	for _, record := range candidate {
		entry := &storedRecord{itemRecord: cloneItemRecord(record)}
		if record.path == changedPath {
			entry.value = append([]byte(nil), changedSecret...)
		} else {
			value, err := s.backend.GetSecret(record)
			if err != nil {
				clear(value)
				s.loaded = false
				return false, fmt.Errorf("read factotum secret for %s: %w", record.path, err)
			}
			entry.value = value
		}
		records = append(records, entry)
	}
	if err := s.backend.Save(records); err != nil {
		s.loaded = false
		return false, err
	}
	if err := s.backend.Apply(records); err != nil {
		s.loaded = false
		return true, fmt.Errorf("keyring saved to secstore but factotum update failed: %w", err)
	}
	return true, nil
}

func eraseRecordSecrets(records []*storedRecord) {
	for _, record := range records {
		if record != nil {
			clear(record.value)
			record.value = nil
		}
	}
}

func (s *server) collectionPathsLocked() []dbus.ObjectPath {
	paths := make([]dbus.ObjectPath, 0, len(s.collections))
	for path := range s.collections {
		paths = append(paths, path)
	}
	return paths
}

func (s *server) OpenSession(algorithm string, input dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	if algorithm != "plain" {
		return dbus.MakeVariant(""), "", dbus.MakeFailedError(fmt.Errorf("unsupported session algorithm %q", algorithm))
	}

	s.mu.Lock()
	path := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/session/%d", s.nextSession))
	s.nextSession++
	session := &sessionObject{server: s, path: path}
	s.sessions[path] = session
	s.mu.Unlock()

	if s.conn != nil {
		if err := exportObject(s.conn, session, path, sessionInterface); err != nil {
			return dbus.MakeVariant(""), "", dbus.MakeFailedError(err)
		}
	}
	return dbus.MakeVariant(""), path, nil
}

func (s *server) Lock(paths []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return paths, "/", nil
}

func (s *server) Unlock(paths []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	if err := s.ensureLoaded(); err != nil {
		return nil, "/", err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	unlocked := make([]dbus.ObjectPath, 0, len(paths))
	for _, path := range paths {
		if _, ok := s.collections[path]; ok {
			unlocked = append(unlocked, path)
			continue
		}
		if _, ok := s.items[path]; ok {
			unlocked = append(unlocked, path)
		}
	}
	return unlocked, "/", nil
}

func (s *server) CreateCollection(properties map[string]dbus.Variant, alias string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	if err := s.ensureLoaded(); err != nil {
		return "", "/", err
	}
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	label := ""
	if v, ok := properties[collectionInterface+".Label"]; ok {
		if value, ok := v.Value().(string); ok {
			label = value
		}
	}
	path := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/collection/%d", s.nextCollection))
	s.nextCollection++
	collection := &collectionObject{server: s, path: path, label: label}
	s.collections[path] = collection
	if alias != "" {
		s.aliases[alias] = path
	}
	if s.conn != nil {
		if err := exportObject(s.conn, collection, path, collectionInterface); err != nil {
			return "", "/", dbus.MakeFailedError(err)
		}
	}
	return path, "/", nil
}

func (s *server) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	if err := s.ensureLoaded(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	results := make([]dbus.ObjectPath, 0)
	for path, item := range s.items {
		if matchAttributes(item.attributes, attributes) {
			results = append(results, path)
		}
	}
	return results, nil
}

func (s *server) GetSecrets(paths []dbus.ObjectPath, session dbus.ObjectPath) (map[dbus.ObjectPath]Secret, *dbus.Error) {
	if err := s.ensureLoaded(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	secrets := make(map[dbus.ObjectPath]Secret)
	for _, path := range paths {
		if _, ok := secrets[path]; ok {
			continue
		}
		if item, ok := s.items[path]; ok {
			value, err := s.backend.GetSecret(item)
			if err != nil {
				clear(value)
				for _, secret := range secrets {
					clear(secret.Value)
				}
				return nil, dbus.MakeFailedError(fmt.Errorf("read factotum secret for %s: %w", path, err))
			}
			secret := Secret{Session: session, Parameters: item.parameters, ContentType: item.contentType, Value: value}
			secrets[path] = secret
		}
	}
	return secrets, nil
}

func (s *server) ReadAlias(alias string) (dbus.ObjectPath, *dbus.Error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	path, ok := s.aliases[alias]
	if !ok {
		return "/", nil
	}
	return path, nil
}

func (s *server) SetAlias(alias string, path dbus.ObjectPath) *dbus.Error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aliases[alias] = path
	return nil
}

func (s *server) Get(interfaceName, propertyName string) (dbus.Variant, *dbus.Error) {
	switch {
	case interfaceName == serviceInterface && propertyName == "Collections",
		interfaceName == serviceInterface+".Collections" && propertyName == "Collections":
		if err := s.ensureLoaded(); err != nil {
			return dbus.MakeVariant(nil), err
		}
		s.mu.RLock()
		paths := s.collectionPathsLocked()
		s.mu.RUnlock()
		return dbus.MakeVariant(paths), nil
	case interfaceName == legacyServiceInterface && propertyName == "Collections":
		return dbus.MakeVariant([]dbus.ObjectPath{}), nil
	}
	return dbus.MakeVariant(nil), dbus.MakeFailedError(fmt.Errorf("unknown property %s on interface %s", propertyName, interfaceName))
}

func (s *server) GetAll(interfaceName string) (map[string]dbus.Variant, *dbus.Error) {
	properties := make(map[string]dbus.Variant)
	if interfaceName == serviceInterface || interfaceName == serviceInterface+".Collections" {
		if err := s.ensureLoaded(); err != nil {
			return nil, err
		}
		s.mu.RLock()
		properties["Collections"] = dbus.MakeVariant(s.collectionPathsLocked())
		s.mu.RUnlock()
	}
	if interfaceName == legacyServiceInterface {
		properties["Collections"] = dbus.MakeVariant([]dbus.ObjectPath{})
	}
	return properties, nil
}

func (s *server) Set(interfaceName, propertyName string, value dbus.Variant) *dbus.Error {
	return dbus.MakeFailedError(errors.New("property is read-only"))
}

type collectionObject struct {
	server *server
	path   dbus.ObjectPath
	label  string
}

func (c *collectionObject) CreateItem(properties map[string]dbus.Variant, secret Secret, replace bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	defer clear(secret.Value)
	if err := c.server.ensureLoaded(); err != nil {
		return "", "/", err
	}
	label := ""
	if v, ok := properties[itemInterface+".Label"]; ok {
		if value, ok := v.Value().(string); ok {
			label = value
		}
	}
	attributes := map[string]string{}
	if v, ok := properties[itemInterface+".Attributes"]; ok {
		switch value := v.Value().(type) {
		case map[string]string:
			attributes = value
		case map[string]dbus.Variant:
			for key, variant := range value {
				if text, ok := variant.Value().(string); ok {
					attributes[key] = text
				}
			}
		}
	}

	c.server.persistMu.Lock()
	defer c.server.persistMu.Unlock()
	c.server.mu.Lock()
	defer c.server.mu.Unlock()

	now := uint64(time.Now().Unix())
	if replace {
		for _, item := range c.server.items {
			if item.collectionPath == c.path && matchAttributes(item.attributes, attributes) {
				record := cloneItemRecord(item)
				record.label = label
				record.attributes = attributes
				record.parameters = secret.Parameters
				record.contentType = secret.ContentType
				record.modified = now
				candidate := cloneItemMap(c.server.items)
				candidate[record.path] = record
				persisted, err := c.server.persistCandidateLocked(candidate, record.path, secret.Value)
				if persisted {
					c.server.items = candidate
				}
				if err != nil {
					return "", "/", dbus.MakeFailedError(err)
				}
				return record.path, "/", nil
			}
		}
	}

	path := dbus.ObjectPath(fmt.Sprintf("%s/%d", c.path, c.server.nextItem))
	record := &itemRecord{
		path: path, collectionPath: c.path, collectionLabel: c.label,
		label: label, attributes: attributes,
		parameters: secret.Parameters, contentType: secret.ContentType, created: now, modified: now,
	}
	candidate := cloneItemMap(c.server.items)
	candidate[path] = record
	persisted, err := c.server.persistCandidateLocked(candidate, path, secret.Value)
	if persisted {
		c.server.items = candidate
		c.server.nextItem++
		if c.server.conn != nil {
			item := &itemObject{server: c.server, path: path}
			if exportErr := exportObject(c.server.conn, item, path, itemInterface); exportErr != nil {
				return "", "/", dbus.MakeFailedError(exportErr)
			}
		}
	}
	if err != nil {
		return "", "/", dbus.MakeFailedError(err)
	}
	return path, "/", nil
}

func (c *collectionObject) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	if err := c.server.ensureLoaded(); err != nil {
		return nil, err
	}
	c.server.mu.RLock()
	defer c.server.mu.RUnlock()

	results := make([]dbus.ObjectPath, 0)
	for path, item := range c.server.items {
		if item.collectionPath == c.path && matchAttributes(item.attributes, attributes) {
			results = append(results, path)
		}
	}
	return results, nil
}

func (c *collectionObject) Get(interfaceName, propertyName string) (dbus.Variant, *dbus.Error) {
	if err := c.server.ensureLoaded(); err != nil {
		return dbus.MakeVariant(nil), err
	}
	c.server.mu.RLock()
	defer c.server.mu.RUnlock()

	switch propertyName {
	case "Label":
		return dbus.MakeVariant(c.label), nil
	case "Locked":
		return dbus.MakeVariant(false), nil
	case "Items":
		items := make([]dbus.ObjectPath, 0)
		for path, item := range c.server.items {
			if item.collectionPath == c.path {
				items = append(items, path)
			}
		}
		return dbus.MakeVariant(items), nil
	case "Created":
		return dbus.MakeVariant(uint64(0)), nil
	case "Modified":
		return dbus.MakeVariant(uint64(0)), nil
	default:
		return dbus.MakeVariant(nil), dbus.MakeFailedError(fmt.Errorf("unknown property %s", propertyName))
	}
}

func (c *collectionObject) GetAll(interfaceName string) (map[string]dbus.Variant, *dbus.Error) {
	if err := c.server.ensureLoaded(); err != nil {
		return nil, err
	}
	c.server.mu.RLock()
	defer c.server.mu.RUnlock()
	items := make([]dbus.ObjectPath, 0)
	for path, item := range c.server.items {
		if item.collectionPath == c.path {
			items = append(items, path)
		}
	}
	return map[string]dbus.Variant{
		"Label":    dbus.MakeVariant(c.label),
		"Locked":   dbus.MakeVariant(false),
		"Items":    dbus.MakeVariant(items),
		"Created":  dbus.MakeVariant(uint64(0)),
		"Modified": dbus.MakeVariant(uint64(0)),
	}, nil
}

func (c *collectionObject) Set(interfaceName, propertyName string, value dbus.Variant) *dbus.Error {
	if propertyName != "Label" {
		return dbus.MakeFailedError(errors.New("property is read-only"))
	}
	label, ok := value.Value().(string)
	if !ok {
		return dbus.MakeFailedError(errors.New("label must be a string"))
	}
	if err := c.server.ensureLoaded(); err != nil {
		return err
	}
	c.server.persistMu.Lock()
	defer c.server.persistMu.Unlock()
	c.server.mu.Lock()
	defer c.server.mu.Unlock()
	candidate := cloneItemMap(c.server.items)
	hasItems := false
	for path, item := range candidate {
		if item.collectionPath == c.path {
			updated := cloneItemRecord(item)
			updated.collectionLabel = label
			candidate[path] = updated
			hasItems = true
		}
	}
	if !hasItems {
		c.label = label
		return nil
	}
	persisted, err := c.server.persistCandidateLocked(candidate, "", nil)
	if persisted {
		c.server.items = candidate
		c.label = label
	}
	if err != nil {
		return dbus.MakeFailedError(err)
	}
	c.label = label
	return nil
}

type itemObject struct {
	server *server
	path   dbus.ObjectPath
}

func (i *itemObject) GetSecret(session dbus.ObjectPath) (Secret, *dbus.Error) {
	if err := i.server.ensureLoaded(); err != nil {
		return Secret{}, err
	}
	i.server.mu.RLock()
	defer i.server.mu.RUnlock()
	record, ok := i.server.items[i.path]
	if !ok {
		return Secret{}, dbus.MakeFailedError(errors.New("item not found"))
	}
	value, err := i.server.backend.GetSecret(record)
	if err != nil {
		clear(value)
		return Secret{}, dbus.MakeFailedError(fmt.Errorf("read factotum secret for %s: %w", i.path, err))
	}
	return Secret{Session: session, Parameters: record.parameters, ContentType: record.contentType, Value: value}, nil
}

func (i *itemObject) Delete() (dbus.ObjectPath, *dbus.Error) {
	if err := i.server.ensureLoaded(); err != nil {
		return "/", err
	}
	i.server.persistMu.Lock()
	defer i.server.persistMu.Unlock()
	i.server.mu.Lock()
	defer i.server.mu.Unlock()
	candidate := cloneItemMap(i.server.items)
	delete(candidate, i.path)
	persisted, err := i.server.persistCandidateLocked(candidate, "", nil)
	if persisted {
		i.server.items = candidate
	}
	if err != nil {
		return "/", dbus.MakeFailedError(err)
	}
	return "/", nil
}

func (i *itemObject) Get(interfaceName, propertyName string) (dbus.Variant, *dbus.Error) {
	if err := i.server.ensureLoaded(); err != nil {
		return dbus.MakeVariant(nil), err
	}
	i.server.mu.RLock()
	defer i.server.mu.RUnlock()
	record, ok := i.server.items[i.path]
	if !ok {
		return dbus.MakeVariant(nil), dbus.MakeFailedError(errors.New("item not found"))
	}
	switch propertyName {
	case "Locked":
		return dbus.MakeVariant(false), nil
	case "Attributes":
		return dbus.MakeVariant(record.attributes), nil
	case "Label":
		return dbus.MakeVariant(record.label), nil
	case "Created":
		return dbus.MakeVariant(record.created), nil
	case "Modified":
		return dbus.MakeVariant(record.modified), nil
	default:
		return dbus.MakeVariant(nil), dbus.MakeFailedError(fmt.Errorf("unknown property %s", propertyName))
	}
}

func (i *itemObject) GetAll(interfaceName string) (map[string]dbus.Variant, *dbus.Error) {
	if err := i.server.ensureLoaded(); err != nil {
		return nil, err
	}
	i.server.mu.RLock()
	defer i.server.mu.RUnlock()
	record, ok := i.server.items[i.path]
	if !ok {
		return nil, dbus.MakeFailedError(errors.New("item not found"))
	}
	return map[string]dbus.Variant{
		"Locked":     dbus.MakeVariant(false),
		"Attributes": dbus.MakeVariant(record.attributes),
		"Label":      dbus.MakeVariant(record.label),
		"Created":    dbus.MakeVariant(record.created),
		"Modified":   dbus.MakeVariant(record.modified),
	}, nil
}

func (i *itemObject) Set(interfaceName, propertyName string, value dbus.Variant) *dbus.Error {
	if err := i.server.ensureLoaded(); err != nil {
		return err
	}
	i.server.persistMu.Lock()
	defer i.server.persistMu.Unlock()
	i.server.mu.Lock()
	defer i.server.mu.Unlock()
	record, ok := i.server.items[i.path]
	if !ok {
		return dbus.MakeFailedError(errors.New("item not found"))
	}
	record = cloneItemRecord(record)
	switch propertyName {
	case "Label":
		label, ok := value.Value().(string)
		if !ok {
			return dbus.MakeFailedError(errors.New("label must be a string"))
		}
		record.label = label
	case "Attributes":
		attributes, ok := value.Value().(map[string]string)
		if !ok {
			return dbus.MakeFailedError(errors.New("attributes must be a dictionary"))
		}
		record.attributes = attributes
	default:
		return dbus.MakeFailedError(fmt.Errorf("unknown or read-only property %s", propertyName))
	}
	record.modified = uint64(time.Now().Unix())
	candidate := cloneItemMap(i.server.items)
	candidate[i.path] = record
	persisted, err := i.server.persistCandidateLocked(candidate, "", nil)
	if persisted {
		i.server.items = candidate
	}
	if err != nil {
		return dbus.MakeFailedError(err)
	}
	return nil
}

type sessionObject struct {
	server *server
	path   dbus.ObjectPath
}

func (s *sessionObject) Close() *dbus.Error {
	s.server.mu.Lock()
	delete(s.server.sessions, s.path)
	s.server.mu.Unlock()
	return nil
}

type legacyService struct {
	server *server
}

func (l *legacyService) OpenSession(algorithm string, input dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	return l.server.OpenSession(algorithm, input)
}

func matchAttributes(attributes, query map[string]string) bool {
	for key, value := range query {
		if attributes[key] != value {
			return false
		}
	}
	return true
}

func cloneItemRecord(record *itemRecord) *itemRecord {
	clone := *record
	clone.parameters = append([]byte(nil), record.parameters...)
	clone.attributes = make(map[string]string, len(record.attributes))
	for key, value := range record.attributes {
		clone.attributes[key] = value
	}
	return &clone
}

func cloneItemMap(items map[dbus.ObjectPath]*itemRecord) map[dbus.ObjectPath]*itemRecord {
	cloned := make(map[dbus.ObjectPath]*itemRecord, len(items))
	for path, record := range items {
		cloned[path] = record
	}
	return cloned
}

func exportObject(conn *dbus.Conn, object any, path dbus.ObjectPath, iface string) error {
	if err := conn.Export(object, path, iface); err != nil {
		return err
	}
	return conn.Export(object, path, propertiesInterface)
}

func exportLoginCollection(conn *dbus.Conn, s *server) (*collectionObject, error) {
	collection := &collectionObject{server: s, path: loginCollectionPath, label: "Login"}
	s.mu.Lock()
	s.collections[loginCollectionPath] = collection
	s.mu.Unlock()
	if err := exportObject(conn, collection, loginCollectionPath, collectionInterface); err != nil {
		return nil, err
	}
	return collection, nil
}

func run(debug bool) error {
	conn, err := dbus.SessionBus()
	if err != nil {
		return fmt.Errorf("connect to session bus: %w", err)
	}
	defer conn.Close()

	reply, err := conn.RequestName(serviceName, dbus.NameFlagReplaceExisting|dbus.NameFlagAllowReplacement)
	if err != nil {
		return fmt.Errorf("request D-Bus name %s: %w", serviceName, err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return fmt.Errorf("failed to acquire D-Bus name %s", serviceName)
	}

	s := newPersistentServer()
	s.conn = conn
	if err := exportObject(conn, s, servicePath, serviceInterface); err != nil {
		return fmt.Errorf("export service: %w", err)
	}
	if _, err := exportLoginCollection(conn, s); err != nil {
		return fmt.Errorf("export login collection: %w", err)
	}

	// Keep the original factotum service name available for clients written
	// for the first prototype without making it the Secret Service name.
	legacyReply, err := conn.RequestName(legacyServiceName, dbus.NameFlagReplaceExisting|dbus.NameFlagAllowReplacement)
	if err == nil && legacyReply == dbus.RequestNameReplyPrimaryOwner {
		legacy := &legacyService{server: s}
		if err := exportObject(conn, legacy, legacyServicePath, legacyServiceInterface); err != nil {
			return fmt.Errorf("export legacy service: %w", err)
		}
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	if debug {
		log.Printf("serving %s at %s", serviceName, servicePath)
	}
	<-signals
	return nil
}

func main() {
	debugMode := flag.Bool("d", false, "enable debug logging")
	flag.Parse()

	if err := run(*debugMode); err != nil {
		log.Fatal(err)
	}
}
