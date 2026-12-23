package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"math/big"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	dbus "github.com/godbus/dbus/v5"
)

func testClientKey(t *testing.T, serverPublic []byte, private *big.Int) []byte {
	t.Helper()
	shared := new(big.Int).Exp(new(big.Int).SetBytes(serverPublic), private, dhPrime)
	key, err := hkdf.Key(sha256.New, shared.FillBytes(make([]byte, 128)), nil, "", 16)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testEncrypt(t *testing.T, session dbus.ObjectPath, key, value []byte) Secret {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	padding := aes.BlockSize - len(value)%aes.BlockSize
	padded := append(bytes.Clone(value), bytes.Repeat([]byte{byte(padding)}, padding)...)
	iv := bytes.Repeat([]byte{7}, aes.BlockSize)
	encrypted := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(encrypted, padded)
	return Secret{Session: session, Parameters: iv, Value: encrypted, ContentType: "application/octet-stream"}
}

func testDecrypt(t *testing.T, key []byte, secret Secret) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(secret.Parameters) != aes.BlockSize || len(secret.Value) == 0 || len(secret.Value)%aes.BlockSize != 0 {
		t.Fatal("invalid encrypted secret")
	}
	plain := make([]byte, len(secret.Value))
	cipher.NewCBCDecrypter(block, secret.Parameters).CryptBlocks(plain, secret.Value)
	padding := int(plain[len(plain)-1])
	if padding < 1 || padding > aes.BlockSize || !bytes.Equal(plain[len(plain)-padding:], bytes.Repeat([]byte{byte(padding)}, padding)) {
		t.Fatal("invalid padding")
	}
	return plain[:len(plain)-padding]
}

func TestDHSessionRejectsInvalidInput(t *testing.T) {
	s := newServer()
	for _, input := range []any{"", []byte{}, []byte{0}, []byte{1}, new(big.Int).Sub(dhPrime, big.NewInt(1)).Bytes(), dhPrime.Bytes(), make([]byte, 129)} {
		if _, _, err := s.OpenSession(dhAlgorithm, dbus.MakeVariant(input), testSender); err == nil || err.Name != "org.freedesktop.DBus.Error.InvalidArgs" {
			t.Fatalf("OpenSession(%v) = %v", input, err)
		}
	}
}

func TestDHSessionDisconnectClearsKey(t *testing.T) {
	s := newServer()
	_, path, err := s.OpenSession(dhAlgorithm, dbus.MakeVariant([]byte{2}), testSender)
	if err != nil {
		t.Fatal(err)
	}
	key := s.sessions[path].key
	if err := s.handleNameOwnerChanged(&dbus.Signal{
		Name:   "org.freedesktop.DBus.NameOwnerChanged",
		Sender: "org.freedesktop.DBus",
		Body:   []any{string(testSender), string(testSender), ""},
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.sessions[path]; ok || !bytes.Equal(key, make([]byte, len(key))) {
		t.Fatal("disconnect did not remove the session and clear its key")
	}
}

func TestDHSessionSecretOperations(t *testing.T) {
	s := newServer()
	s.backend = &testKeyringBackend{}
	if err := unlockTestServer(s); err != nil {
		t.Fatal(err)
	}
	private := big.NewInt(42)
	public := new(big.Int).Exp(big.NewInt(2), private, dhPrime).Bytes()
	output, path, err := s.OpenSession(dhAlgorithm, dbus.MakeVariant(public), testSender)
	if err != nil {
		t.Fatal(err)
	}
	key := testClientKey(t, output.Value().([]byte), private)
	defer clear(key)
	for _, value := range [][]byte{nil, []byte("16 bytes exactly"), {0, 1, 0xff}} {
		secret := testEncrypt(t, path, key, value)
		itemPath, _, err := s.login.CreateItem(nil, secret, false, testSender)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(secret.Value, make([]byte, len(secret.Value))) {
			t.Fatal("input ciphertext was not cleared")
		}
		item := &itemObject{server: s, path: itemPath}
		got, err := item.GetSecret(path, testSender)
		if err != nil || !bytes.Equal(testDecrypt(t, key, got), value) || got.ContentType != "application/octet-stream" {
			t.Fatalf("GetSecret failed: %v", err)
		}
		results, err := s.GetSecrets([]dbus.ObjectPath{itemPath}, path, testSender)
		if err != nil || !bytes.Equal(testDecrypt(t, key, results[itemPath]), value) {
			t.Fatalf("GetSecrets failed: %v", err)
		}
		if bytes.Equal(got.Parameters, results[itemPath].Parameters) {
			t.Fatal("reused IV")
		}
		updated := []byte("updated")
		if err := item.SetSecret(testEncrypt(t, path, key, updated), testSender); err != nil {
			t.Fatal(err)
		}
		got, err = item.GetSecret(path, testSender)
		if err != nil || !bytes.Equal(testDecrypt(t, key, got), updated) {
			t.Fatalf("updated GetSecret failed: %v", err)
		}
		bad := testEncrypt(t, path, key, []byte("test"))
		bad.Parameters = []byte{1}
		if err := item.SetSecret(bad, testSender); err == nil {
			t.Fatal("accepted invalid IV")
		}
		bad = testEncrypt(t, path, key, []byte("test"))
		bad.Parameters[len(bad.Parameters)-1] ^= 0x0c
		if err := item.SetSecret(bad, testSender); err == nil {
			t.Fatal("accepted invalid padding")
		}
		bad = testEncrypt(t, path, key, []byte("test"))
		bad.Value = bad.Value[:len(bad.Value)-1]
		if _, _, err := s.login.CreateItem(nil, bad, false, testSender); err == nil {
			t.Fatal("accepted invalid ciphertext length")
		}
	}
	session := s.sessions[path]
	keyCopy := session.key
	if err := session.Close(testSender); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keyCopy, make([]byte, len(keyCopy))) {
		t.Fatal("session key was not cleared on close")
	}
}

func TestDBusEncryptedSession(t *testing.T) {
	if os.Getenv("KEYRING_DBUS_INTEGRATION_TEST") != "1" {
		t.Skip("requires an isolated D-Bus session")
	}
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	reply, err := conn.RequestName(serviceName, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("request service name: %v, %v", reply, err)
	}
	s := newServer()
	s.backend = &testKeyringBackend{}
	s.conn = conn
	if err := unlockTestServer(s); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	if err := exportObject(conn, s, servicePath, serviceInterface); err != nil {
		t.Fatal(err)
	}
	if err := exportObject(conn, s.login, loginCollectionPath, collectionInterface); err != nil {
		t.Fatal(err)
	}
	if err := exportObject(conn, s.login, defaultAliasPath, collectionInterface); err != nil {
		t.Fatal(err)
	}
	s.mu.Unlock()
	client, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	private := big.NewInt(1234567)
	public := new(big.Int).Exp(big.NewInt(2), private, dhPrime).Bytes()
	service := client.Object(serviceName, servicePath)
	var output dbus.Variant
	var session dbus.ObjectPath
	if err := service.Call(serviceInterface+".OpenSession", 0, dhAlgorithm, dbus.MakeVariant(public)).Store(&output, &session); err != nil {
		t.Fatal(err)
	}
	key := testClientKey(t, output.Value().([]byte), private)
	defer clear(key)
	var path, prompt dbus.ObjectPath
	secret := testEncrypt(t, session, key, []byte("D-Bus secret"))
	if err := client.Object(serviceName, loginCollectionPath).Call(collectionInterface+".CreateItem", 0, map[string]dbus.Variant{}, secret, false).Store(&path, &prompt); err != nil {
		t.Fatal(err)
	}
	var got Secret
	if err := client.Object(serviceName, path).Call(itemInterface+".GetSecret", 0, session).Store(&got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(testDecrypt(t, key, got), []byte("D-Bus secret")) {
		t.Fatal("encrypted D-Bus round trip failed")
	}
	if tool := os.Getenv("KEYRING_SECRET_TOOL"); tool != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		store := exec.CommandContext(ctx, tool, "store", "--label=interop", "test", "encrypted-interop")
		store.Stdin = strings.NewReader("libsecret password")
		if output, err := store.CombinedOutput(); err != nil {
			t.Fatalf("secret-tool store: %v: %s", err, output)
		}
		lookup := exec.CommandContext(ctx, tool, "lookup", "test", "encrypted-interop")
		output, err := lookup.CombinedOutput()
		if err != nil || string(output) != "libsecret password" {
			t.Fatalf("secret-tool lookup: %v: %q", err, output)
		}
		s.mu.Lock()
		encryptedSessions := 0
		for _, session := range s.sessions {
			if session.key != nil {
				encryptedSessions++
			}
		}
		s.mu.Unlock()
		if encryptedSessions < 3 {
			t.Fatalf("secret-tool did not establish encrypted sessions: %d", encryptedSessions)
		}
	}
}
