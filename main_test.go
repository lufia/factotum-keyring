package main

import (
	"testing"

	dbus "github.com/godbus/dbus/v5"
)

func TestCreateAndGetItem(t *testing.T) {
	s := newServer()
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
