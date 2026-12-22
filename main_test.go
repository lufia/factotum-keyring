package main

import (
	"bytes"
	"errors"
	"testing"

	dbus "github.com/godbus/dbus/v5"
)

func TestCreateAndGetItem(t *testing.T) {
	s := newServer()
	s.backend = &testKeyringBackend{}
	collection := &collectionObject{
		server: s,
		path:   loginCollectionPath,
		label:  "Login",
	}

	properties := map[string]dbus.Variant{
		itemInterface + ".Label": dbus.MakeVariant("Password for 'anon' on 'my-app'"),
		itemInterface + ".Attributes": dbus.MakeVariant(map[string]string{
			"service":  "my-app",
			"username": "anon",
		}),
	}
	secret := Secret{
		Session:     "/org/freedesktop/secrets/session/0",
		Parameters:  []byte{},
		Value:       []byte("secret"),
		ContentType: "text/plain; charset=utf8",
	}

	path, _, err := collection.CreateItem(properties, secret, true)
	if err != nil {
		t.Fatalf("CreateItem: %v", err)
	}
	if !bytes.Equal(secret.Value, make([]byte, len(secret.Value))) {
		t.Fatal("CreateItem did not erase the supplied secret")
	}

	results, err := collection.SearchItems(map[string]string{
		"service":  "my-app",
		"username": "anon",
	})
	if err != nil {
		t.Fatalf("SearchItems: %v", err)
	}
	if len(results) != 1 || results[0] != path {
		t.Fatalf("SearchItems = %v, want [%v]", results, path)
	}

	item := &itemObject{server: s, path: path}
	got, err := item.GetSecret("/org/freedesktop/secrets/session/0")
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if string(got.Value) != "secret" {
		t.Fatalf("GetSecret value = %q, want %q", got.Value, "secret")
	}
}

func TestSecretsAreReadFromBackendAndSurviveMetadataChanges(t *testing.T) {
	backend := &testKeyringBackend{}
	s := newServer()
	s.backend = backend
	collection := &collectionObject{server: s, path: loginCollectionPath, label: "Login"}
	path, _, err := collection.CreateItem(nil, Secret{Value: []byte("first")}, false)
	if err != nil {
		t.Fatalf("CreateItem: %v", err)
	}
	item := &itemObject{server: s, path: path}
	if err := item.Set(itemInterface, "Label", dbus.MakeVariant("updated")); err != nil {
		t.Fatalf("Set label: %v", err)
	}
	secret, err := item.GetSecret("/org/freedesktop/secrets/session/0")
	if err != nil || string(secret.Value) != "first" {
		t.Fatalf("GetSecret after update = %q, %v", secret.Value, err)
	}
	clear(secret.Value)
	for _, buffer := range backend.saveInputs {
		if !bytes.Equal(buffer, make([]byte, len(buffer))) {
			t.Fatal("persistence retained a temporary secret buffer")
		}
	}
	backend.getError = errors.New("factotum unavailable")
	if _, err := item.GetSecret("/org/freedesktop/secrets/session/0"); err == nil {
		t.Fatal("GetSecret succeeded without Factotum")
	}
	if _, err := s.GetSecrets([]dbus.ObjectPath{path}, "/org/freedesktop/secrets/session/0"); err == nil {
		t.Fatal("GetSecrets succeeded without Factotum")
	}
}

func TestOpenSession(t *testing.T) {
	s := newServer()
	output, path, err := s.OpenSession("plain", dbus.MakeVariant(""))
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	if output.Value() != "" {
		t.Fatalf("OpenSession output = %#v, want empty string", output.Value())
	}
	if path == "" {
		t.Fatal("OpenSession returned an empty session path")
	}
	if _, ok := s.sessions[path]; !ok {
		t.Fatalf("OpenSession did not register session %q", path)
	}
}
