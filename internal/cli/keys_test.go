// SAGE - Secure Agent Guarantee Engine
// Copyright (C) 2025 SAGE-X-project
//
// This file is part of SAGE.
//
// SAGE is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// SAGE is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with SAGE. If not, see <https://www.gnu.org/licenses/>.

package cli

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/core/secret"
	legacy "github.com/sage-x-project/sage/pkg/agent/crypto"
	"github.com/sage-x-project/sage/pkg/agent/crypto/formats"
	"github.com/sage-x-project/sage/pkg/agent/crypto/keys"
	"github.com/sage-x-project/sage/pkg/agent/crypto/storage"
)

func testID(t *testing.T, r file.Role) file.ID {
	t.Helper()
	d, err := ParseDID("did:sage:ethereum:cli-test")
	if err != nil {
		t.Fatal(err)
	}
	return file.ID{DID: d, Role: r}
}

func same(t *testing.T, s secret.Bytes, want string) {
	t.Helper()
	if !s.Equal(secret.From([]byte(want))) {
		t.Errorf("the secret is not %q", want)
	}
}

func TestPassphraseFromFile(t *testing.T) {
	for name, c := range map[string]struct {
		content, want string
		ok            bool
	}{
		"line":          {"correct horse\n", "correct horse", true},
		"no newline":    {"correct horse", "correct horse", true},
		"windows":       {"correct horse\r\nmore\r\n", "correct horse", true},
		"spaces stay":   {" a b \n", " a b ", true},
		"longest":       {strings.Repeat("x", maxPassphraseBytes) + "\n", strings.Repeat("x", maxPassphraseBytes), true},
		"too long":      {strings.Repeat("x", maxPassphraseBytes+1) + "\n", "", false},
		"without end":   {strings.Repeat("x", 1<<20), "", false},
		"empty":         {"", "", false},
		"empty line":    {"\ncorrect horse\n", "", false},
		"only a return": {"\r\n", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "passphrase")
			if err := os.WriteFile(path, []byte(c.content), 0o600); err != nil {
				t.Fatal(err)
			}
			k := Keys{PassphraseFile: path}
			got, err := k.Passphrase(testID(t, file.RoleSigning), true)
			if (err == nil) != c.ok {
				t.Fatalf("got %v", err)
			}
			if c.ok {
				same(t, got, c.want)
			}
		})
	}
	k := Keys{PassphraseFile: filepath.Join(t.TempDir(), "missing")}
	if _, err := k.Passphrase(testID(t, file.RoleSigning), false); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
}

func TestPassphraseFromTerminal(t *testing.T) {
	var asked []string
	answers := func(all ...string) func(string) ([]byte, error) {
		asked = nil
		return func(prompt string) ([]byte, error) {
			asked = append(asked, prompt)
			if len(all) == 0 {
				return nil, io.ErrUnexpectedEOF
			}
			a := all[0]
			all = all[1:]
			return []byte(a), nil
		}
	}
	id := testID(t, file.RoleKEM)
	id.Name = "next"
	k := Keys{read: answers("one", "one")}
	got, err := k.Passphrase(id, true)
	if err != nil || len(asked) != 2 {
		t.Fatalf("a new key: %v after %d questions", err, len(asked))
	}
	same(t, got, "one")
	if want := `Passphrase for the kem key "next" of did:sage:ethereum:cli-test: `; asked[0] != want {
		t.Errorf("asked %q, want %q", asked[0], want)
	}
	k.read = answers("one", "two")
	if _, err := k.Passphrase(id, true); err == nil {
		t.Error("two different passphrases were taken")
	}
	k.read = answers("one", "two")
	if _, err := k.Passphrase(id, false); err != nil || len(asked) != 1 {
		t.Errorf("an old key: %v after %d questions", err, len(asked))
	}
	k.read = answers("")
	if _, err := k.Passphrase(id, false); !errors.Is(err, file.ErrPassphrase) {
		t.Errorf("an empty passphrase: %v", err)
	}
	for _, a := range [][]string{nil, {"one"}} {
		k.read = answers(a...)
		if _, err := k.Passphrase(id, true); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("a terminal that closed after %d answers: %v", len(a), err)
		}
	}
}

func TestDecodeKey(t *testing.T) {
	ed, err := keys.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	k1, err := keys.GenerateSecp256k1KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	x, err := keys.GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	p256, err := keys.GenerateP256KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	export := func(p legacy.KeyPair, format string) []byte {
		t.Helper()
		e, f := formats.NewJWKExporter(), legacy.KeyFormatJWK
		if format == "pem" {
			e, f = formats.NewPEMExporter(), legacy.KeyFormatPEM
		}
		raw, err := e.Export(p, f)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// The files of the earlier versions of the tool.
	wrapped, err := json.Marshal(map[string]any{"private_key": json.RawMessage(export(ed, "jwk")), "key_id": ed.ID()})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	old, err := storage.NewFileKeyStorage(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Store("old", k1); err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(filepath.Join(dir, "old.key"))
	if err != nil {
		t.Fatal(err)
	}

	for name, c := range map[string]struct {
		data   []byte
		format string
		pair   legacy.KeyPair
		want   file.KeyType
		role   file.Role
	}{
		"ed25519 jwk":       {export(ed, "jwk"), "jwk", ed, file.KeyTypeEd25519, file.RoleSigning},
		"ed25519 pem":       {export(ed, "pem"), "pem", ed, file.KeyTypeEd25519, file.RoleSigning},
		"secp256k1 jwk":     {export(k1, "jwk"), "jwk", k1, file.KeyTypeSecp256k1, file.RoleSigning},
		"secp256k1 pem":     {export(k1, "pem"), "pem", k1, file.KeyTypeSecp256k1, file.RoleSigning},
		"x25519 jwk":        {export(x, "jwk"), "jwk", x, file.KeyTypeX25519, file.RoleKEM},
		"generate output":   {wrapped, "jwk", ed, file.KeyTypeEd25519, file.RoleSigning},
		"generate storage":  {stored, "jwk", k1, file.KeyTypeSecp256k1, file.RoleSigning},
		"p-256 as ethereum": {export(p256, "jwk"), "jwk", nil, file.KeyTypeSecp256k1, 0},
		"wrong type":        {export(ed, "jwk"), "jwk", nil, file.KeyTypeX25519, 0},
		"public only":       {publicJWK(t, ed), "jwk", nil, file.KeyTypeEd25519, 0},
		"nothing":           {nil, "jwk", nil, file.KeyTypeEd25519, 0},
		"no pem":            {[]byte("hello"), "pem", nil, file.KeyTypeEd25519, 0},
	} {
		t.Run(name, func(t *testing.T) {
			key, err := DecodeKey(c.data, c.format, c.want)
			if c.pair == nil {
				if !errors.Is(err, ErrKeyFile) {
					t.Fatalf("got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, want := storedPublicKey(t, key, c.want, c.role), oldPublicKey(t, c.pair); got != want {
				t.Errorf("public key %s, want %s", got, want)
			}
		})
	}
}

func publicJWK(t *testing.T, p legacy.KeyPair) []byte {
	t.Helper()
	raw, err := formats.NewJWKExporter().ExportPublic(p, legacy.KeyFormatJWK)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func oldPublicKey(t *testing.T, p legacy.KeyPair) string {
	t.Helper()
	switch k := p.PublicKey().(type) {
	case ed25519.PublicKey:
		return hex.EncodeToString(k)
	case *ecdsa.PublicKey:
		//nolint:staticcheck // PublicKey.Bytes has no secp256k1
		return "04" + hex.EncodeToString(k.X.FillBytes(make([]byte, 32))) + hex.EncodeToString(k.Y.FillBytes(make([]byte, 32)))
	case *ecdh.PublicKey:
		return hex.EncodeToString(k.Bytes())
	}
	t.Fatalf("no public key for %T", p.PublicKey())
	return ""
}

// storedPublicKey puts key into a new store and returns the public key that
// the store computes.
func storedPublicKey(t *testing.T, key secret.Bytes, k file.KeyType, r file.Role) string {
	t.Helper()
	s, err := file.Open(filepath.Join(t.TempDir(), "keys"))
	if err != nil {
		t.Fatal(err)
	}
	id, p := testID(t, r), secret.From([]byte("p"))
	if err := s.Import(id, k, key, p, file.WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	if r == file.RoleKEM {
		handle, err := s.KEMKey(id, p)
		if err != nil {
			t.Fatal(err)
		}
		public := handle.Public()
		return hex.EncodeToString(public[:])
	}
	handle, err := s.Signer(id, p)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(handle.Public().Bytes())
}

func TestDecodeHexKey(t *testing.T) {
	want := bytes.Repeat([]byte{0xab}, 32)
	digits := hex.EncodeToString(want)
	for in, ok := range map[string]bool{
		digits: true, "0x" + digits + "\n": true, strings.ToUpper(digits): true,
		digits[2:]: false, digits + "00": false, "zz" + digits[2:]: false, "": false,
	} {
		key, err := DecodeKey([]byte(in), "hex", file.KeyTypeEd25519)
		if ok && (err != nil || !key.Equal(secret.From(want))) || !ok && !errors.Is(err, ErrKeyFile) {
			t.Errorf("%q: %v", in, err)
		}
		if err != nil && len(in) > 8 && strings.Contains(err.Error(), in[4:20]) {
			t.Errorf("the error quotes the key: %v", err)
		}
	}
	if _, err := DecodeKey([]byte(digits), "der", file.KeyTypeEd25519); err == nil {
		t.Error("an unknown format was taken")
	}
}

func TestRoles(t *testing.T) {
	for _, r := range []file.Role{file.RoleSigning, file.RoleKEM, file.RoleRegistryTx} {
		if got, err := ParseRole(RoleName(r)); err != nil || got != r {
			t.Errorf("role %v: got %v, %v", r, got, err)
		}
	}
	for _, s := range []string{"", "unknown", "Signing", "registry-tx"} {
		if _, err := ParseRole(s); err == nil {
			t.Errorf("role %q was taken", s)
		}
	}
	if RoleName(file.RoleUnknown) != "unknown" {
		t.Error("the unknown role has a name")
	}
	if _, err := ParseDID("did:web:example"); err == nil {
		t.Error("another DID method was taken")
	}
}

// Without a flag everything is below ~/.sage, for this user only.
func TestDefaultStore(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	passphrase := filepath.Join(home, "passphrase")
	if err := os.WriteFile(passphrase, []byte("p\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k := Keys{PassphraseFile: passphrase}
	s, err := k.Store()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []file.Role{file.RoleSigning, file.RoleKEM} {
		kind := map[file.Role]file.KeyType{file.RoleSigning: file.KeyTypeEd25519, file.RoleKEM: file.KeyTypeX25519}[r]
		if err := s.Create(testID(t, r), kind, secret.From([]byte("p")), file.WriteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".sage", "keys")); err != nil {
		t.Error(err)
	}
	if _, err := k.Signer(testID(t, file.RoleSigning)); err != nil {
		t.Error(err)
	}
	if _, err := k.KEMPublicKey(testID(t, file.RoleKEM)); err != nil {
		t.Error(err)
	}
	if _, err := k.Signer(testID(t, file.RoleRegistryTx)); !errors.Is(err, file.ErrNotFound) || !strings.Contains(err.Error(), "account key of did:sage:ethereum:cli-test") {
		t.Errorf("a missing key: %v", err)
	}
	k.Dir = passphrase
	if _, err := k.Signer(testID(t, file.RoleSigning)); err == nil {
		t.Error("a file was opened as a key store")
	}
}
