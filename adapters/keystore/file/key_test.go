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
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/secret"
)

func TestInvalidID(t *testing.T) {
	s := newStore(t)
	d := mustDID(t, alice)
	// 256 bytes as sent, 261 in canonical form.
	alias := mustDID(t, "did:sage:eth:"+strings.Repeat("a", did.MaxDIDBytes-len("did:sage:eth:")))
	for name, id := range map[string]ID{
		"empty": {}, "no DID": {Role: RoleSigning}, "no role": {DID: d}, "undefined role": {DID: d, Role: RoleRegistryTx + 1},
		"canonical DID too long": {DID: alias, Role: RoleSigning},
		"long name":              {DID: d, Role: RoleSigning, Name: strings.Repeat("a", 33)},
		"upper case":             {DID: d, Role: RoleSigning, Name: "New"},
		"other character":        {DID: d, Role: RoleSigning, Name: "a_b"},
		"separator":              {DID: d, Role: RoleSigning, Name: "a/b"},
		"control character":      {DID: d, Role: RoleSigning, Name: "a\x00"},
		"not ASCII":              {DID: d, Role: RoleSigning, Name: "\u00e9"},
	} {
		wantErr(t, name+" Create", s.Create(id, KeyTypeEd25519, pass("p"), WriteOptions{}), ErrID)
		wantErr(t, name+" Import", s.Import(id, KeyTypeEd25519, secret.From(testKey(1)), pass("p"), WriteOptions{}), ErrID)
		_, err := s.Signer(id, pass("p"))
		wantErr(t, name+" Signer", err, ErrID)
		wantErr(t, name+" Delete", s.Delete(id), ErrID)
	}
	_, err := s.KEMKey(ID{DID: did.DID{}, Role: RoleKEM}, pass("p"))
	wantErr(t, "KEMKey without a DID", err, ErrID)
	// A KEM key has no signer.
	_, err = s.Signer(ID{DID: d, Role: RoleKEM}, pass("p"))
	wantErr(t, "Signer of a KEM key", err, ErrID)
	_, err = s.KEMKey(signing(t, alice), pass("p"))
	wantErr(t, "KEMKey of a signing key", err, ErrID)
	for _, name := range []string{"", "a", "0", "-", "abcdefghijklmnopqrstuvwxyz-01234", "56789"} {
		if err := (ID{DID: d, Role: RoleSigning, Name: name}).check(); err != nil {
			t.Errorf("name %q refused", name)
		}
	}
	if names := fileNames(t, s); len(names) != 0 {
		t.Fatalf("files written: %v", names)
	}
}

func TestKeyTypeOfRole(t *testing.T) {
	s := newStore(t)
	allowed := map[Role][]KeyType{
		RoleSigning:    {KeyTypeEd25519, KeyTypeSecp256k1},
		RoleKEM:        {KeyTypeX25519},
		RoleRegistryTx: {KeyTypeSecp256k1},
	}
	for role, types := range allowed {
		for k := KeyTypeUnknown; k <= KeyTypeX25519+1; k++ {
			want := false
			for _, a := range types {
				want = want || a == k
			}
			err := s.Create(ID{DID: mustDID(t, alice), Role: role}, k, pass("p"), WriteOptions{Replace: true})
			if want && err != nil {
				t.Errorf("%v %v: %v", role, k, err)
			}
			if !want && !errors.Is(err, ErrKeyType) {
				t.Errorf("%v %v: got %v, want ErrKeyType", role, k, err)
			}
		}
	}
}

// TestOneIdentity: the alias and the case of the chain do not matter
// (E06-04), the case of the identifier does.
func TestOneIdentity(t *testing.T) {
	s := newStore(t)
	mustImport(t, s, signing(t, "did:sage:eth:Agent"), KeyTypeEd25519, 1, "p")
	wantPublic(t, s, signing(t, "did:sage:Ethereum:Agent"), "p", edPublic(1))
	mustImport(t, s, signing(t, "did:sage:ethereum:agent"), KeyTypeEd25519, 2, "p")
	wantPublic(t, s, signing(t, "did:sage:ethereum:Agent"), "p", edPublic(1))
	mustImport(t, s, signing(t, "did:sage:solana:agent"), KeyTypeEd25519, 3, "p")
	wantPublic(t, s, signing(t, "did:sage:ethereum:agent"), "p", edPublic(2))
}

// TestFileNames covers DIDs that would be dangerous as file names.
func TestFileNames(t *testing.T) {
	s := newStore(t)
	pattern := regexp.MustCompile(`^[0-9a-f]{64}\.sagekey$`)
	folded := map[string]string{}
	ids := []string{
		"..", ".", "CON", "con", "NUL", "nul.txt", "COM1", "LPT9:1", "a", "A", "0:a", "0:A", "~", "-rf", "a.",
		strings.Repeat("x", did.MaxDIDBytes-len("did:sage:ethereum:")),
	}
	for i, identifier := range ids {
		for _, role := range []Role{RoleSigning, RoleKEM, RoleRegistryTx} {
			id := ID{DID: mustDID(t, "did:sage:ethereum:"+identifier), Role: role}
			name := id.fileName()
			if !pattern.MatchString(name) {
				t.Errorf("%s: file name %q", identifier, name)
			}
			key := strings.ToLower(name)
			if other, ok := folded[key]; ok {
				t.Errorf("%s and %s share a file", identifier, other)
			}
			folded[key] = identifier
		}
		mustImport(t, s, signing(t, "did:sage:ethereum:"+identifier), KeyTypeEd25519, i, "p")
	}
	// A name does not run into the role or the DID.
	d := mustDID(t, alice)
	for _, id := range []ID{{DID: d, Role: RoleKEM}, {DID: d, Role: RoleKEM, Name: "a"}, {DID: d, Role: RoleKEM, Name: "kem"}, {DID: d, Role: RoleSigning, Name: "a"}} {
		if other, ok := folded[id.fileName()]; ok {
			t.Errorf("%v and %s share a file", id, other)
		}
		folded[id.fileName()] = "a named key"
	}
	for i, identifier := range ids {
		wantPublic(t, s, signing(t, "did:sage:ethereum:"+identifier), "p", edPublic(i))
	}
}

// TestCollidingKeyIDs is the check of W-048 (E01-13): the KeyIDs of the two
// keys share their first 40 bits. The store must not confuse the keys.
func TestCollidingKeyIDs(t *testing.T) {
	const a, b, shared = 1000049, 1192968, "60565a597c"
	s := newStore(t)
	idA, idB := signing(t, alice), signing(t, "did:sage:ethereum:0x2222222222222222222222222222222222222222")
	mustImport(t, s, idA, KeyTypeEd25519, a, "p")
	mustImport(t, s, idB, KeyTypeEd25519, b, "p")
	for id, n := range map[*ID]int{&idA: a, &idB: b} {
		h, err := s.Signer(*id, pass("p"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(crypto.KeyIDOf(h.Public()).String(), shared) {
			t.Fatalf("KeyID %s does not start with %s", crypto.KeyIDOf(h.Public()), shared)
		}
		if !bytes.Equal(h.Public().Bytes(), edPublic(n)) {
			t.Fatal("the keys were confused")
		}
	}
	if bytes.Equal(edPublic(a), edPublic(b)) {
		t.Fatal("the two test keys are the same")
	}
	// Removing one leaves the other.
	if err := s.Delete(idA); err != nil {
		t.Fatal(err)
	}
	wantPublic(t, s, idB, "p", edPublic(b))
}

// recorder is a signer that accepts every purpose.
type recorder struct {
	crypto.Signer
	calls int
}

func (r *recorder) Sign(context.Context, crypto.Purpose, []byte) (crypto.Signature, error) {
	r.calls++
	return crypto.Signature{}, nil
}

// TestPurposes goes through every value of the type, with a signer below that
// refuses none. So a purpose that the core adds later stays refused until a
// role lists it.
func TestPurposes(t *testing.T) {
	ctx := context.Background()
	allowed := map[Role][]crypto.Purpose{
		RoleSigning: {
			crypto.PurposeHTTPRequest, crypto.PurposeHTTPResponse, crypto.PurposeWireRequest, crypto.PurposeWireResponse,
			crypto.PurposeHPKEResponse, crypto.PurposeCardProof, crypto.PurposePoP,
		},
		RoleRegistryTx: {crypto.PurposeRegistryTx},
	}
	for role := RoleUnknown; role <= RoleRegistryTx+1; role++ {
		for p := range 256 {
			want := slices.Contains(allowed[role], crypto.Purpose(p))
			r := &recorder{}
			_, err := roleSigner{r, role}.Sign(ctx, crypto.Purpose(p), nil)
			if want && (err != nil || r.calls != 1) {
				t.Errorf("%v key, purpose %d: refused: %v", role, p, err)
			}
			if !want && (!errors.Is(err, crypto.ErrPurpose) || r.calls != 0) {
				t.Errorf("%v key, purpose %d: signed", role, p)
			}
		}
	}

	// The same with stored keys.
	s := newStore(t)
	tx := []byte{2, 0xc0}
	for _, tc := range []struct {
		role Role
		good crypto.Purpose
		msg  []byte
		bad  crypto.Purpose
	}{
		{RoleSigning, crypto.PurposeWireRequest, []byte("m"), crypto.PurposeRegistryTx},
		{RoleRegistryTx, crypto.PurposeRegistryTx, tx, crypto.PurposeWireRequest},
	} {
		id := ID{DID: mustDID(t, alice), Role: tc.role}
		mustImport(t, s, id, KeyTypeSecp256k1, 1+int(tc.role), "p")
		h, err := s.Signer(id, pass("p"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.Sign(ctx, tc.good, tc.msg); err != nil {
			t.Errorf("%v key, %v: %v", tc.role, tc.good, err)
		}
		for _, msg := range [][]byte{[]byte("m"), tx} {
			_, err = h.Sign(ctx, tc.bad, msg)
			wantErr(t, tc.role.String()+" key, "+tc.bad.String(), err, crypto.ErrPurpose)
		}
	}
}

// TestNothingLeaks prints handles, stores and errors and looks for the key
// and the passphrase.
func TestNothingLeaks(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	const passphrase = "correct horse battery staple"
	mustImport(t, s, id, KeyTypeEd25519, 1, passphrase)
	mustImport(t, s, ID{DID: id.DID, Role: RoleKEM}, KeyTypeX25519, 1, passphrase)
	signer, err := s.Signer(id, pass(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	kem, err := s.KEMKey(ID{DID: id.DID, Role: RoleKEM}, pass(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, v := range []any{s, signer, kem, struct{ S crypto.Signer }{signer}, struct{ s crypto.Signer }{signer}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			texts = append(texts, fmt.Sprintf(verb, v))
		}
	}
	_, err = s.Signer(id, pass(passphrase+"!"))
	texts = append(texts, err.Error())
	err = s.Import(id, KeyTypeEd25519, secret.From(testKey(1)[:31]), pass(passphrase), WriteOptions{})
	texts = append(texts, err.Error())
	m := readMembers(t, s, id)
	for name := range m {
		old := m[name]
		m[name] = "Marker" + old
		writeMembers(t, s, id, m)
		m[name] = old
		_, err = s.Signer(id, pass(passphrase))
		if err == nil {
			t.Fatalf("changed %s accepted", name)
		}
		texts = append(texts, err.Error())
		_, err = s.ListUnverified()
		if err == nil {
			t.Fatalf("changed %s listed", name)
		}
		texts = append(texts, err.Error())
	}
	key := testKey(1)
	forbidden := []string{
		passphrase, hex.EncodeToString([]byte(passphrase)), hex.EncodeToString(key), strings.ToUpper(hex.EncodeToString(key)),
		string(key), strings.Trim(fmt.Sprintf("%d", key), "[]"), "Marker", m["ciphertext"], m["salt"],
	}
	for _, text := range texts {
		for _, f := range forbidden {
			if strings.Contains(text, f) {
				t.Fatalf("%q contains %q", text, f)
			}
		}
	}
	if raw, err := os.ReadFile(filepath.Join(s.dir, id.fileName())); err != nil || bytes.Contains(raw, []byte(hex.EncodeToString(key))) || bytes.Contains(raw, key) {
		t.Fatalf("the file holds the key in plain text (%v)", err)
	}
}

func TestNames(t *testing.T) {
	for got, want := range map[string]string{
		RoleSigning.String(): "signing", RoleKEM.String(): "kem", RoleRegistryTx.String(): "registry-tx", RoleUnknown.String(): "unknown",
		KeyTypeEd25519.String(): "ed25519", KeyTypeSecp256k1.String(): "secp256k1", KeyTypeX25519.String(): "x25519", (KeyTypeX25519 + 1).String(): "unknown",
	} {
		if got != want {
			t.Errorf("name %q, want %q", got, want)
		}
	}
}
