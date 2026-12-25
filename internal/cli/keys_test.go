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
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/core/secret"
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
			got, err := k.Passphrase(t.Context(), testID(t, file.RoleSigning), true)
			if (err == nil) != c.ok {
				t.Fatalf("got %v", err)
			}
			if c.ok {
				same(t, got, c.want)
			}
		})
	}
	k := Keys{PassphraseFile: filepath.Join(t.TempDir(), "missing")}
	if _, err := k.Passphrase(t.Context(), testID(t, file.RoleSigning), false); !errors.Is(err, os.ErrNotExist) {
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
	got, err := k.Passphrase(t.Context(), id, true)
	if err != nil || len(asked) != 2 {
		t.Fatalf("a new key: %v after %d questions", err, len(asked))
	}
	same(t, got, "one")
	if want := `Passphrase for the kem key "next" of did:sage:ethereum:cli-test: `; asked[0] != want {
		t.Errorf("asked %q, want %q", asked[0], want)
	}
	k.read = answers("one", "two")
	if _, err := k.Passphrase(t.Context(), id, true); err == nil {
		t.Error("two different passphrases were taken")
	}
	k.read = answers("one", "two")
	if _, err := k.Passphrase(t.Context(), id, false); err != nil || len(asked) != 1 {
		t.Errorf("an old key: %v after %d questions", err, len(asked))
	}
	k.read = answers("")
	if _, err := k.Passphrase(t.Context(), id, false); !errors.Is(err, file.ErrPassphrase) {
		t.Errorf("an empty passphrase: %v", err)
	}
	for _, a := range [][]string{nil, {"one"}} {
		k.read = answers(a...)
		if _, err := k.Passphrase(t.Context(), id, true); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("a terminal that closed after %d answers: %v", len(a), err)
		}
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
	if _, err := ParseDID("did:web:example"); err == nil || !strings.Contains(err.Error(), "not a did:sage DID") {
		t.Errorf("another DID method: %v", err)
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
	for _, dir := range []string{".sage", ".sage/keys"} {
		if info, err := os.Stat(filepath.Join(home, dir)); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v, %v", dir, info, err)
		}
	}
	if _, err := k.Signer(t.Context(), testID(t, file.RoleSigning)); err != nil {
		t.Error(err)
	}
	if _, err := k.KEMPublicKey(t.Context(), testID(t, file.RoleKEM)); err != nil {
		t.Error(err)
	}
	if _, err := k.Signer(t.Context(), testID(t, file.RoleRegistryTx)); !errors.Is(err, file.ErrNotFound) || !strings.Contains(err.Error(), "account key of did:sage:ethereum:cli-test") {
		t.Errorf("a missing key: %v", err)
	}
	k.Dir = passphrase
	if _, err := k.Signer(t.Context(), testID(t, file.RoleSigning)); err == nil {
		t.Error("a file was opened as a key store")
	}
}
