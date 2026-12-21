package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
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
	path       dbus.ObjectPath
	label      string
	attributes map[string]string
	secret     Secret
	created    uint64
	modified   uint64
}

type server struct {
	conn        *dbus.Conn
	mu          sync.RWMutex
	nextSession int
	nextItem    int
	sessions    map[dbus.ObjectPath]*sessionObject
	items       map[dbus.ObjectPath]*itemRecord
	collections map[dbus.ObjectPath]*collectionObject
	aliases     map[string]dbus.ObjectPath
}

func newServer() *server {
	s := &server{
		sessions:    make(map[dbus.ObjectPath]*sessionObject),
		items:       make(map[dbus.ObjectPath]*itemRecord),
		collections: make(map[dbus.ObjectPath]*collectionObject),
		aliases:     make(map[string]dbus.ObjectPath),
	}
	s.aliases["default"] = loginCollectionPath
	return s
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
	s.mu.Lock()
	defer s.mu.Unlock()

	label := ""
	if v, ok := properties[collectionInterface+".Label"]; ok {
		if value, ok := v.Value().(string); ok {
			label = value
		}
	}
	path := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/collection/%d", len(s.collections)+1))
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
	s.mu.RLock()
	defer s.mu.RUnlock()

	secrets := make(map[dbus.ObjectPath]Secret)
	for _, path := range paths {
		if item, ok := s.items[path]; ok {
			secrets[path] = item.secret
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

	c.server.mu.Lock()
	defer c.server.mu.Unlock()

	now := uint64(time.Now().Unix())
	if replace {
		for _, item := range c.server.items {
			if matchAttributes(item.attributes, attributes) {
				item.label = label
				item.attributes = attributes
				item.secret = secret
				item.modified = now
				return item.path, "/", nil
			}
		}
	}

	path := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/collection/login/%d", c.server.nextItem))
	c.server.nextItem++
	record := &itemRecord{
		path: path, label: label, attributes: attributes,
		secret: secret, created: now, modified: now,
	}
	c.server.items[path] = record
	if c.server.conn != nil {
		item := &itemObject{server: c.server, path: path}
		if err := exportObject(c.server.conn, item, path, itemInterface); err != nil {
			return "", "/", dbus.MakeFailedError(err)
		}
	}
	return path, "/", nil
}

func (c *collectionObject) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	c.server.mu.RLock()
	defer c.server.mu.RUnlock()

	results := make([]dbus.ObjectPath, 0)
	for path, item := range c.server.items {
		if matchAttributes(item.attributes, attributes) {
			results = append(results, path)
		}
	}
	return results, nil
}

func (c *collectionObject) Get(interfaceName, propertyName string) (dbus.Variant, *dbus.Error) {
	c.server.mu.RLock()
	defer c.server.mu.RUnlock()

	switch propertyName {
	case "Label":
		return dbus.MakeVariant(c.label), nil
	case "Locked":
		return dbus.MakeVariant(false), nil
	case "Items":
		items := make([]dbus.ObjectPath, 0)
		for path := range c.server.items {
			items = append(items, path)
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
	c.server.mu.RLock()
	defer c.server.mu.RUnlock()
	items := make([]dbus.ObjectPath, 0)
	for path := range c.server.items {
		items = append(items, path)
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
	c.server.mu.Lock()
	c.label = label
	c.server.mu.Unlock()
	return nil
}

type itemObject struct {
	server *server
	path   dbus.ObjectPath
}

func (i *itemObject) GetSecret(session dbus.ObjectPath) (Secret, *dbus.Error) {
	i.server.mu.RLock()
	defer i.server.mu.RUnlock()
	record, ok := i.server.items[i.path]
	if !ok {
		return Secret{}, dbus.MakeFailedError(errors.New("item not found"))
	}
	return record.secret, nil
}

func (i *itemObject) Delete() (dbus.ObjectPath, *dbus.Error) {
	i.server.mu.Lock()
	delete(i.server.items, i.path)
	i.server.mu.Unlock()
	return "/", nil
}

func (i *itemObject) Get(interfaceName, propertyName string) (dbus.Variant, *dbus.Error) {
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
	i.server.mu.Lock()
	defer i.server.mu.Unlock()
	record, ok := i.server.items[i.path]
	if !ok {
		return dbus.MakeFailedError(errors.New("item not found"))
	}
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

	s := newServer()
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
