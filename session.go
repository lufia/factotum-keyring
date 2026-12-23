package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"

	dbus "github.com/godbus/dbus/v5"
)

const dhAlgorithm = "dh-ietf1024-sha256-aes128-cbc-pkcs7"

var dhPrime, _ = new(big.Int).SetString(
	"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
		"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
		"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
		"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"+
		"FFFFFFFFFFFFFFFF", 16)

func newDHSession(input dbus.Variant) ([]byte, []byte, *dbus.Error) {
	publicBytes, ok := input.Value().([]byte)
	if !ok || len(publicBytes) == 0 || len(publicBytes) > 128 {
		return nil, nil, &dbus.Error{Name: "org.freedesktop.DBus.Error.InvalidArgs", Body: []any{"invalid DH public key"}}
	}
	public := new(big.Int).SetBytes(publicBytes)
	one := big.NewInt(1)
	if public.Cmp(one) <= 0 || public.Cmp(new(big.Int).Sub(dhPrime, one)) >= 0 {
		return nil, nil, &dbus.Error{Name: "org.freedesktop.DBus.Error.InvalidArgs", Body: []any{"invalid DH public key"}}
	}
	private, err := rand.Int(rand.Reader, new(big.Int).Sub(dhPrime, big.NewInt(3)))
	if err != nil {
		return nil, nil, dbus.MakeFailedError(fmt.Errorf("generate DH private key: %w", err))
	}
	private.Add(private, big.NewInt(2))
	defer private.SetInt64(0)
	serverPublic := new(big.Int).Exp(big.NewInt(2), private, dhPrime).FillBytes(make([]byte, 128))
	shared := new(big.Int).Exp(public, private, dhPrime)
	defer shared.SetInt64(0)
	sharedBytes := shared.FillBytes(make([]byte, 128))
	defer clear(sharedBytes)
	key, err := hkdf.Key(sha256.New, sharedBytes, nil, "", 16)
	if err != nil {
		return nil, nil, dbus.MakeFailedError(fmt.Errorf("derive session key: %w", err))
	}
	return serverPublic, key, nil
}

func (session *sessionObject) encryptSecret(value []byte, contentType string) (Secret, error) {
	secret := Secret{Session: session.path, Parameters: []byte{}, ContentType: contentType}
	if session.key == nil {
		secret.Value = bytes.Clone(value)
		return secret, nil
	}
	block, err := aes.NewCipher(session.key)
	if err != nil {
		return Secret{}, err
	}
	padding := aes.BlockSize - len(value)%aes.BlockSize
	padded := make([]byte, len(value)+padding)
	defer clear(padded)
	copy(padded, value)
	for i := len(value); i < len(padded); i++ {
		padded[i] = byte(padding)
	}
	secret.Parameters = make([]byte, aes.BlockSize)
	if _, err := rand.Read(secret.Parameters); err != nil {
		return Secret{}, fmt.Errorf("generate session IV: %w", err)
	}
	secret.Value = make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, secret.Parameters).CryptBlocks(secret.Value, padded)
	return secret, nil
}

func (session *sessionObject) decryptSecret(secret Secret) ([]byte, error) {
	if session.key == nil {
		if len(secret.Parameters) != 0 {
			return nil, errors.New("plain session parameters must be empty")
		}
		return bytes.Clone(secret.Value), nil
	}
	if len(secret.Parameters) != aes.BlockSize || len(secret.Value) == 0 || len(secret.Value)%aes.BlockSize != 0 {
		return nil, errors.New("invalid encrypted secret")
	}
	block, err := aes.NewCipher(session.key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(secret.Value))
	cipher.NewCBCDecrypter(block, secret.Parameters).CryptBlocks(plain, secret.Value)
	padding := int(plain[len(plain)-1])
	valid := subtle.ConstantTimeLessOrEq(1, padding) & subtle.ConstantTimeLessOrEq(padding, aes.BlockSize)
	for i := 1; i <= aes.BlockSize; i++ {
		inPadding := subtle.ConstantTimeLessOrEq(i, padding)
		valid &= subtle.ConstantTimeSelect(inPadding, subtle.ConstantTimeByteEq(plain[len(plain)-i], byte(padding)), 1)
	}
	if valid != 1 {
		clear(plain)
		return nil, errors.New("invalid encrypted secret")
	}
	clear(plain[len(plain)-padding:])
	return plain[:len(plain)-padding], nil
}
