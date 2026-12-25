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

package file

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/secret"
)

const alice = "did:sage:ethereum:0x1111111111111111111111111111111111111111"

// smallKDF keeps the tests fast. Only this package can set it.
var smallKDF = kdfParams{passes: 1, memoryKiB: 8, lanes: 1}

func newStore(t testing.TB) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "keys"))
	if err != nil {
		t.Fatal(err)
	}
	s.kdf = smallKDF
	return s
}

func mustDID(t testing.TB, s string) did.DID {
	t.Helper()
	d, err := did.Parse(s)
	if err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return d
}

func signing(t testing.TB, s string) ID {
	t.Helper()
	return ID{DID: mustDID(t, s), Role: RoleSigning}
}

func pass(s string) secret.Bytes { return secret.From([]byte(s)) }

// testKey derives the test key n from a label, so no random key is stored in
// the repository.
func testKey(n int) []byte {
	sum := sha256.Sum256(fmt.Appendf(nil, "sage keystore test key %d", n))
	return sum[:]
}

func edPublic(n int) []byte {
	return ed25519.NewKeyFromSeed(testKey(n)).Public().(ed25519.PublicKey)
}

func mustImport(t testing.TB, s *Store, id ID, k KeyType, n int, passphrase string) {
	t.Helper()
	if err := s.Import(id, k, secret.From(testKey(n)), pass(passphrase), WriteOptions{}); err != nil {
		t.Fatal(err)
	}
}

func wantErr(t testing.TB, what string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("%s: got error %v, want %v", what, got, want)
	}
}

func fileNames(t testing.TB, s *Store) []string {
	t.Helper()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestCreateAndUse(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	for _, tc := range []struct {
		did string
		key KeyType
		alg crypto.Alg
	}{
		{alice, KeyTypeEd25519, crypto.AlgEd25519},
		{alice + ":2", KeyTypeSecp256k1, crypto.AlgES256K},
	} {
		id := signing(t, tc.did)
		if err := s.Create(id, tc.key, pass("p"), WriteOptions{}); err != nil {
			t.Fatal(err)
		}
		h, err := s.Signer(id, pass("p"))
		if err != nil {
			t.Fatal(err)
		}
		if h.Public().Alg() != tc.alg {
			t.Fatalf("%v: algorithm %v", tc.key, h.Public().Alg())
		}
		sig, err := h.Sign(ctx, crypto.PurposeWireRequest, []byte("m"))
		if err != nil {
			t.Fatal(err)
		}
		if err := crypto.Verify(h.Public(), sig, []byte("m")); err != nil {
			t.Fatal(err)
		}
		// The handle also makes the proof of possession that registration needs.
		if _, err := crypto.SignPoP(ctx, h, tc.did, h.Public().Bytes()); err != nil {
			t.Fatal(err)
		}
	}

	d := mustDID(t, alice)
	if err := s.Create(ID{d, RoleKEM}, KeyTypeX25519, pass("p"), WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	k, err := s.KEMKey(d, pass("p"))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.X25519().NewPrivateKey(testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	ours, err := k.ECDH(peer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := peer.ECDH(k.PublicKey())
	if err != nil || !bytes.Equal(ours, theirs) {
		t.Fatal("the stored KEM key does not agree with its public key")
	}

	if err := s.Create(ID{d, RoleRegistryTx}, KeyTypeSecp256k1, pass("p"), WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	tx, err := s.Signer(ID{d, RoleRegistryTx}, pass("p"))
	if err != nil || tx.Public().Alg() != crypto.AlgES256K {
		t.Fatalf("registry transaction key: %v", err)
	}
}

func TestCreateMakesNewKeys(t *testing.T) {
	s := newStore(t)
	seen := map[string]bool{}
	for i := range 4 {
		id := signing(t, fmt.Sprintf("%s:%d", alice, i))
		if err := s.Create(id, KeyTypeEd25519, pass("p"), WriteOptions{}); err != nil {
			t.Fatal(err)
		}
		h, err := s.Signer(id, pass("p"))
		if err != nil {
			t.Fatal(err)
		}
		seen[string(h.Public().Bytes())] = true
	}
	if len(seen) != 4 {
		t.Fatalf("4 keys made, %d different", len(seen))
	}
}

func TestImportKeepsTheKey(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 7, "p")
	h, err := s.Signer(id, pass("p"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h.Public().Bytes(), edPublic(7)) {
		t.Fatal("another key came back")
	}
}

// TestDefaultParameters pins the second recommended option of RFC 9106 §4
// and uses it once.
func TestDefaultParameters(t *testing.T) {
	s := newStore(t)
	s.kdf = defaultKDF()
	if s.kdf != (kdfParams{passes: 3, memoryKiB: 64 << 10, lanes: 4}) {
		t.Fatalf("parameters %+v", s.kdf)
	}
	opened, err := Open(s.dir)
	if err != nil || opened.kdf != s.kdf {
		t.Fatalf("Open uses %+v (%v)", opened.kdf, err)
	}
	id := signing(t, alice)
	mustImport(t, opened, id, KeyTypeEd25519, 1, "p")
	if _, err := opened.Signer(id, pass("p")); err != nil {
		t.Fatal(err)
	}
	m := readMembers(t, s, id)
	if m["kdf_passes"] != "3" || m["kdf_memory_kib"] != "65536" || m["kdf_lanes"] != "4" {
		t.Fatalf("the file names other parameters: %v", m)
	}
}

func TestEmptyPassphrase(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	mustImport(t, s, ID{id.DID, RoleKEM}, KeyTypeX25519, 1, "p")
	other := signing(t, alice+":2")
	destroyed := pass("p")
	destroyed.Destroy()
	for name, p := range map[string]secret.Bytes{"zero": {}, "empty": secret.From(nil), "destroyed": destroyed} {
		wantErr(t, name+" Create", s.Create(other, KeyTypeEd25519, p, WriteOptions{}), ErrPassphrase)
		wantErr(t, name+" Import", s.Import(other, KeyTypeEd25519, secret.From(testKey(1)), p, WriteOptions{}), ErrPassphrase)
		_, err := s.Signer(id, p)
		wantErr(t, name+" Signer", err, ErrPassphrase)
		_, err = s.KEMKey(id.DID, p)
		wantErr(t, name+" KEMKey", err, ErrPassphrase)
	}
	if n := len(fileNames(t, s)); n != 2 {
		t.Fatalf("%d files, want 2", n)
	}
}

func TestImportRefusesInvalidKeys(t *testing.T) {
	s := newStore(t)
	d := mustDID(t, alice)
	overOrder := bytes.Repeat([]byte{0xff}, 32)
	for _, tc := range []struct {
		name string
		id   ID
		k    KeyType
		key  []byte
		want error
	}{
		{"short seed", ID{d, RoleSigning}, KeyTypeEd25519, make([]byte, 31), crypto.ErrSigningKey},
		{"64-byte Ed25519 key", ID{d, RoleSigning}, KeyTypeEd25519, make([]byte, 64), crypto.ErrSigningKey},
		{"zero scalar", ID{d, RoleRegistryTx}, KeyTypeSecp256k1, make([]byte, 32), crypto.ErrSigningKey},
		{"scalar over the order", ID{d, RoleSigning}, KeyTypeSecp256k1, overOrder, crypto.ErrSigningKey},
		{"long X25519 key", ID{d, RoleKEM}, KeyTypeX25519, make([]byte, 33), crypto.ErrKEMKey},
		{"no key", ID{d, RoleSigning}, KeyTypeEd25519, nil, secret.ErrDestroyed},
	} {
		wantErr(t, tc.name, s.Import(tc.id, tc.k, secret.From(tc.key), pass("p"), WriteOptions{}), tc.want)
	}
	if names := fileNames(t, s); len(names) != 0 {
		t.Fatalf("files written: %v", names)
	}
}

func TestExistingEntryIsKept(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	wantErr(t, "Import", s.Import(id, KeyTypeEd25519, secret.From(testKey(2)), pass("p"), WriteOptions{}), ErrExists)
	wantErr(t, "Create", s.Create(id, KeyTypeEd25519, pass("p"), WriteOptions{}), ErrExists)
	wantPublic(t, s, id, "p", edPublic(1))

	if err := s.Import(id, KeyTypeEd25519, secret.From(testKey(2)), pass("q"), WriteOptions{Replace: true}); err != nil {
		t.Fatal(err)
	}
	wantPublic(t, s, id, "q", edPublic(2))
	if names := fileNames(t, s); len(names) != 1 {
		t.Fatalf("files left: %v", names)
	}
}

func wantPublic(t testing.TB, s *Store, id ID, passphrase string, want []byte) {
	t.Helper()
	h, err := s.Signer(id, pass(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h.Public().Bytes(), want) {
		t.Fatal("the entry holds another key")
	}
}

func TestNotFoundAndDelete(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	_, err := s.Signer(id, pass("p"))
	wantErr(t, "Signer", err, ErrNotFound)
	_, err = s.KEMKey(id.DID, pass("p"))
	wantErr(t, "KEMKey", err, ErrNotFound)
	wantErr(t, "Delete", s.Delete(id), ErrNotFound)

	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	// The same DID has a separate entry for each role.
	_, err = s.Signer(ID{id.DID, RoleRegistryTx}, pass("p"))
	wantErr(t, "another role", err, ErrNotFound)
	if err := s.Delete(id); err != nil {
		t.Fatal(err)
	}
	_, err = s.Signer(id, pass("p"))
	wantErr(t, "Signer after Delete", err, ErrNotFound)
}

func TestWrongPassphrase(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "right")
	for _, p := range []string{"wrong", "right ", "Right", "righ"} {
		_, err := s.Signer(id, pass(p))
		wantErr(t, p, err, ErrDecrypt)
	}
}

func TestListUnverified(t *testing.T) {
	s := newStore(t)
	if list, err := s.ListUnverified(); err != nil || len(list) != 0 {
		t.Fatalf("empty store: %v, %v", list, err)
	}
	a, b := signing(t, alice), ID{mustDID(t, alice), RoleRegistryTx}
	mustImport(t, s, a, KeyTypeEd25519, 1, "p")
	mustImport(t, s, b, KeyTypeSecp256k1, 2, "q")
	for _, name := range []string{".DS_Store", "notes", a.fileName() + ".bak", a.fileName()[1:], "x" + a.fileName()[1:], strings.Repeat("A", nameDigits) + entrySuffix} {
		if err := os.WriteFile(filepath.Join(s.dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.ListUnverified()
	if err != nil || len(list) != 2 {
		t.Fatalf("listing: %v, %v", list, err)
	}
	for _, e := range list {
		switch e.ID.Role {
		case a.Role:
			if !e.ID.DID.Equal(a.DID) || e.KeyType != KeyTypeEd25519 || !bytes.Equal(e.PublicKey, edPublic(1)) {
				t.Errorf("entry %+v", e)
			}
		case b.Role:
			if !e.ID.DID.Equal(b.DID) || e.KeyType != KeyTypeSecp256k1 || len(e.PublicKey) != 65 {
				t.Errorf("entry %+v", e)
			}
		default:
			t.Errorf("entry %+v", e)
		}
	}

	// A changed public key is listed as the file says it, which is why the
	// method says "unverified"; using the entry finds out.
	m := readMembers(t, s, a)
	m["public_key"] = hex.EncodeToString(edPublic(9))
	writeMembers(t, s, a, m)
	list, err = s.ListUnverified()
	if err != nil || len(list) != 2 {
		t.Fatalf("listing: %v, %v", list, err)
	}
	if !bytes.Equal(list[0].PublicKey, edPublic(9)) && !bytes.Equal(list[1].PublicKey, edPublic(9)) {
		t.Error("the listing does not show what the file says")
	}
	_, err = s.Signer(a, pass("p"))
	wantErr(t, "Signer", err, ErrDecrypt)

	// A damaged file and a file under the name of another entry are reported
	// and do not hide the rest.
	if err := os.WriteFile(filepath.Join(s.dir, a.fileName()), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err = s.ListUnverified()
	wantErr(t, "damaged file", err, ErrFormat)
	if len(list) != 1 || list[0].ID.Role != b.Role {
		t.Fatalf("listing: %v", list)
	}
	if !strings.Contains(err.Error(), a.fileName()) {
		t.Errorf("the error does not name the file: %v", err)
	}
	writeMembers(t, s, a, readMembers(t, s, b))
	list, err = s.ListUnverified()
	wantErr(t, "misplaced file", err, ErrMismatch)
	if len(list) != 1 {
		t.Fatalf("listing: %v", list)
	}
}

func TestOpenDirectory(t *testing.T) {
	private := t.TempDir()
	if err := os.Chmod(private, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(private)
	if _, err := Open(""); err == nil {
		t.Error("an empty name was taken for the working directory")
	}
	_, err := Open(filepath.Join(t.TempDir(), "missing", "keys"))
	wantErr(t, "missing parent", err, fs.ErrNotExist)
	occupied := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(occupied, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Open(occupied)
	wantErr(t, "a file as the directory", err, ErrAccess)

	// A relative name keeps its meaning when the process changes directory.
	t.Chdir(t.TempDir())
	s, err := Open("keys")
	if err != nil {
		t.Fatal(err)
	}
	s.kdf = smallKDF
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	t.Chdir(t.TempDir())
	wantPublic(t, s, id, "p", edPublic(1))

	// A directory that disappears is an error, not a missing key.
	if err := os.RemoveAll(s.dir); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Signer(id, pass("p")); !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrNotFound) {
		t.Errorf("Signer without the directory: %v", err)
	}
}

func TestZeroStore(t *testing.T) {
	var s Store
	id := signing(t, alice)
	if err := s.Create(id, KeyTypeEd25519, pass("p"), WriteOptions{}); err == nil {
		t.Error("Create on a zero Store succeeded")
	}
	if _, err := s.Signer(id, pass("p")); err == nil {
		t.Error("Signer on a zero Store succeeded")
	}
	if _, err := s.ListUnverified(); err == nil {
		t.Error("ListUnverified on a zero Store succeeded")
	}
}
