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
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/sage-x-project/sage/core/secret"
)

// TestFormat pins the bytes of an entry, so that a change of the format
// cannot go unnoticed.
func TestFormat(t *testing.T) {
	h := header{
		id: signing(t, alice), keyType: KeyTypeEd25519, publicKey: edPublic(1),
		kdf: defaultKDF(), salt: bytes.Repeat([]byte{1}, saltSize), nonce: bytes.Repeat([]byte{2}, nonceSize),
	}
	const want = `{"cipher":"xchacha20-poly1305",` +
		`"ciphertext":"030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303",` +
		`"did":"did:sage:ethereum:0x1111111111111111111111111111111111111111","format":"sage-keystore-1","kdf":"argon2id",` +
		`"kdf_lanes":"4","kdf_memory_kib":"65536","kdf_passes":"3","key_type":"ed25519","name":"new",` +
		`"nonce":"020202020202020202020202020202020202020202020202",` +
		`"public_key":"%x","role":"signing","salt":"01010101010101010101010101010101"}`
	h.id.Name = "new"
	got := h.encode(bytes.Repeat([]byte{3}, ciphertextSize))
	if string(got) != fmt.Sprintf(want, edPublic(1)) {
		t.Fatalf("got  %s", got)
	}
	// The associated data is the same object without the ciphertext.
	aad := h.encode(nil)
	if bytes.Contains(aad, []byte("ciphertext")) || !json.Valid(aad) || len(aad) != len(got)-len(`"ciphertext":"",`)-2*ciphertextSize {
		t.Fatalf("associated data %s", aad)
	}
}

// TestGoldenEntry opens an entry that this package did not write: its key
// comes from the Argon2id of OpenSSL, its ciphertext from a separate
// XChaCha20-Poly1305 that was checked with the vector of the draft. So a
// change of the salt, the KDF, the cipher or the file name, made on both the
// writing and the reading side, does not go unnoticed.
func TestGoldenEntry(t *testing.T) {
	const (
		name  = "4a6782a8becbca412373209934a6841f6451befe50f2f281c958604dae182f08.sagekey"
		entry = `{"cipher":"xchacha20-poly1305",` +
			`"ciphertext":"3e90bda584268c377b767ef092a0eb1b346e9e8b4658011a0a258bf6087917d1e730cf9b79847ebeee738d395f2de664",` +
			`"did":"did:sage:ethereum:0x1111111111111111111111111111111111111111","format":"sage-keystore-1","kdf":"argon2id",` +
			`"kdf_lanes":"4","kdf_memory_kib":"65536","kdf_passes":"3","key_type":"ed25519","name":"2027-01",` +
			`"nonce":"101112131415161718191a1b1c1d1e1f2021222324252627",` +
			`"public_key":"71b3a4826ec052effb089e4968f82599d8dad721571f0d6a88f8902510a01f72",` +
			`"role":"signing","salt":"000102030405060708090a0b0c0d0e0f"}`
	)
	s := newStore(t)
	s.kdf = defaultKDF()
	if err := os.WriteFile(filepath.Join(s.dir, name), []byte(entry), 0o600); err != nil {
		t.Fatal(err)
	}
	id := signing(t, alice)
	id.Name = "2027-01"
	wantPublic(t, s, id, "golden passphrase", edPublic(1))
}

// TestOneDerivationAtATime: with 64 MiB for each, a host that loads its keys
// in parallel would need that much for every one of them.
func TestOneDerivationAtATime(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	s.deriving.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := s.Signer(id, pass("p"))
		done <- err
	}()
	select {
	case <-done:
		t.Error("a second derivation ran next to the first")
	case <-time.After(100 * time.Millisecond):
	}
	s.deriving.Unlock()
	if err := <-done; err != nil && !t.Failed() {
		t.Error(err)
	}
}

func TestEveryEntryHasItsOwnSaltAndNonce(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	salts, nonces := map[string]bool{}, map[string]bool{}
	for range 5 {
		if err := s.Import(id, KeyTypeEd25519, secret.From(testKey(1)), pass("p"), WriteOptions{Replace: true}); err != nil {
			t.Fatal(err)
		}
		m := readMembers(t, s, id)
		salts[m["salt"]], nonces[m["nonce"]] = true, true
	}
	if len(salts) != 5 || len(nonces) != 5 {
		t.Fatalf("5 writes gave %d salts and %d nonces", len(salts), len(nonces))
	}
}

// readMembers and writeMembers change an entry on disk the way an attacker
// with write access would.
func readMembers(t testing.TB, s *Store, id ID) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(s.dir, id.fileName()))
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func writeMembers(t testing.TB, s *Store, id ID, m map[string]string) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	writeRaw(t, s, id, raw)
}

func writeRaw(t testing.TB, s *Store, id ID, raw []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, id.fileName()), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestTamperedMember changes each member of an entry to a value that is
// valid on its own, so that the check that catches it is the one under test.
func TestTamperedMember(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	good := readMembers(t, s, id)
	secp := newStore(t)
	mustImport(t, secp, id, KeyTypeSecp256k1, 1, "p")
	secpPublic := readMembers(t, secp, id)["public_key"]

	flip := func(name string) map[string]string {
		b, err := hex.DecodeString(good[name])
		if err != nil {
			t.Fatal(err)
		}
		b[len(b)-1] ^= 1
		return map[string]string{name: hex.EncodeToString(b)}
	}
	cases := []struct {
		name   string
		change map[string]string
		want   error
	}{
		{"cipher", map[string]string{"cipher": "aes-256-gcm"}, ErrFormat},
		{"ciphertext", flip("ciphertext"), ErrDecrypt},
		{"did", map[string]string{"did": alice + ":2"}, ErrMismatch},
		{"format", map[string]string{"format": "sage-keystore-2"}, ErrFormat},
		{"kdf", map[string]string{"kdf": "argon2i"}, ErrFormat},
		{"kdf_lanes", map[string]string{"kdf_lanes": "2"}, ErrFormat},
		{"kdf_memory_kib", map[string]string{"kdf_memory_kib": "16"}, ErrFormat},
		{"kdf_passes", map[string]string{"kdf_passes": "2"}, ErrFormat},
		{"key_type", map[string]string{"key_type": "secp256k1", "public_key": secpPublic}, ErrDecrypt},
		{"name", map[string]string{"name": "new"}, ErrMismatch},
		{"nonce", flip("nonce"), ErrDecrypt},
		{"public_key", map[string]string{"public_key": hex.EncodeToString(edPublic(2))}, ErrDecrypt},
		{"role", map[string]string{"role": "registry-tx", "key_type": "secp256k1", "public_key": secpPublic}, ErrMismatch},
		{"salt", flip("salt"), ErrDecrypt},
	}
	if len(cases) != len(good) {
		t.Fatalf("%d members, %d cases", len(good), len(cases))
	}
	for _, tc := range cases {
		if _, ok := good[tc.name]; !ok {
			t.Fatalf("no member %s", tc.name)
		}
		m := map[string]string{}
		for k, v := range good {
			m[k] = v
		}
		for k, v := range tc.change {
			m[k] = v
		}
		writeMembers(t, s, id, m)
		_, err := s.Signer(id, pass("p"))
		wantErr(t, tc.name, err, tc.want)
	}
	writeMembers(t, s, id, good)
	wantPublic(t, s, id, "p", edPublic(1))
}

// TestMovedEntry: an entry under the name of another DID or role is not
// used, even when its header is changed to fit.
func TestMovedEntry(t *testing.T) {
	s := newStore(t)
	a, b := signing(t, alice), signing(t, alice+":2")
	mustImport(t, s, a, KeyTypeEd25519, 1, "p")
	m := readMembers(t, s, a)
	writeMembers(t, s, b, m)
	_, err := s.Signer(b, pass("p"))
	wantErr(t, "moved", err, ErrMismatch)
	m["did"] = b.DID.String()
	writeMembers(t, s, b, m)
	_, err = s.Signer(b, pass("p"))
	wantErr(t, "moved, header changed to fit", err, ErrDecrypt)

	named := a
	named.Name = "new"
	m = readMembers(t, s, a)
	writeMembers(t, s, named, m)
	_, err = s.Signer(named, pass("p"))
	wantErr(t, "moved to another name", err, ErrMismatch)
	m["name"] = "new"
	writeMembers(t, s, named, m)
	_, err = s.Signer(named, pass("p"))
	wantErr(t, "moved to another name, header changed to fit", err, ErrDecrypt)

	mustImport(t, s, signing(t, alice+":3"), KeyTypeSecp256k1, 1, "p")
	from := signing(t, alice+":3")
	tx := ID{DID: from.DID, Role: RoleRegistryTx}
	m = readMembers(t, s, from)
	writeMembers(t, s, tx, m)
	_, err = s.Signer(tx, pass("p"))
	wantErr(t, "moved to another role", err, ErrMismatch)
	m["role"] = RoleRegistryTx.String()
	writeMembers(t, s, tx, m)
	_, err = s.Signer(tx, pass("p"))
	wantErr(t, "moved to another role, header changed to fit", err, ErrDecrypt)
}

// TestHostileParameters: parameters from the file never reach argon2.
func TestHostileParameters(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	good := readMembers(t, s, id)
	for _, name := range []string{"kdf_lanes", "kdf_memory_kib", "kdf_passes"} {
		for _, v := range []string{"0", "-1", "4294967295", "4294967297", "18446744073709551616", "1e9", "", " 1", "+1", "01", "x"} {
			if v == good[name] {
				t.Fatalf("%s is %s", name, v)
			}
			m := map[string]string{}
			for k, old := range good {
				m[k] = old
			}
			m[name] = v
			writeMembers(t, s, id, m)
			_, err := s.Signer(id, pass("p"))
			wantErr(t, name+"="+v, err, ErrFormat)
		}
	}
}

// TestDamagedFile: a file that differs in any byte, is cut or is longer is
// not used.
func TestDamagedFile(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	raw, err := os.ReadFile(filepath.Join(s.dir, id.fileName()))
	if err != nil {
		t.Fatal(err)
	}
	refused := func(what string, data []byte) {
		t.Helper()
		writeRaw(t, s, id, data)
		if _, err := s.Signer(id, pass("p")); err == nil {
			t.Fatalf("%s accepted", what)
		}
	}
	for i := range raw {
		refused("cut to "+strconv.Itoa(i)+" bytes", raw[:i])
		changed := bytes.Clone(raw)
		changed[i] ^= 0x20 // changes the case of a letter
		refused("changed byte "+strconv.Itoa(i), changed)
	}
	writeRaw(t, s, id, raw)
	wantPublic(t, s, id, "p", edPublic(1))
}

func TestDecodeIsStrict(t *testing.T) {
	h := header{
		id: signing(t, alice), keyType: KeyTypeEd25519, publicKey: edPublic(1),
		kdf: smallKDF, salt: make([]byte, saltSize), nonce: make([]byte, nonceSize),
	}
	raw := string(h.encode(make([]byte, ciphertextSize)))
	if _, _, err := decode([]byte(raw), smallKDF); err != nil {
		t.Fatal(err)
	}
	replaced := func(old, now string) string {
		t.Helper()
		if strings.Count(raw, old) != 1 {
			t.Fatalf("%q is not once in the entry", old)
		}
		return strings.Replace(raw, old, now, 1)
	}
	zeros := func(n int) string { return `"` + strings.Repeat("0", n) + `"` }
	for name, data := range map[string]string{
		"empty":                   "",
		"unknown member":          replaced(`"kdf":`, `"iterations":"9","kdf":`),
		"unknown nested member":   replaced(`"kdf":`, `"extra":{},"kdf":`),
		"duplicate member":        replaced(`"kdf":"argon2id"`, `"kdf":"argon2id","kdf":"argon2id"`),
		"member in another case":  replaced(`"kdf":`, `"KDF":`),
		"missing member":          replaced(`"kdf":"argon2id",`, ``),
		"null member":             replaced(`"kdf":"argon2id"`, `"kdf":null`),
		"number":                  replaced(`"kdf_passes":"1"`, `"kdf_passes":1`),
		"space":                   replaced(`"kdf":`, `"kdf": `),
		"line end":                raw + "\n",
		"data after the entry":    raw + "{}",
		"byte order mark":         "\ufeff" + raw,
		"other order":             strings.TrimSuffix(replaced(`"cipher":"xchacha20-poly1305",`, ``), "}") + `,"cipher":"xchacha20-poly1305"}`,
		"escaped text":            replaced(`"argon2id"`, `"\u0061rgon2id"`),
		"another version":         replaced("sage-keystore-1", "sage-keystore-2"),
		"no DID":                  replaced(`"`+alice+`"`, `""`),
		"DID with an alias":       replaced("did:sage:ethereum:", "did:sage:eth:"),
		"DID URL":                 replaced(alice, alice+"#key-1"),
		"unknown role":            replaced(`"signing"`, `"unknown"`),
		"undefined role":          replaced(`"signing"`, `"payments"`),
		"name not allowed":        replaced(`"name":""`, `"name":"A"`),
		"no name":                 replaced(`"name":"",`, ``),
		"unknown key type":        replaced(`"ed25519"`, `"unknown"`),
		"key type of another":     replaced(`"ed25519"`, `"x25519"`),
		"short salt":              replaced(`"salt":`+zeros(2*saltSize), `"salt":`+zeros(2*saltSize-2)),
		"long salt":               replaced(`"salt":`+zeros(2*saltSize), `"salt":`+zeros(2*saltSize+2)),
		"short nonce":             replaced(`"nonce":`+zeros(2*nonceSize), `"nonce":`+zeros(2*nonceSize-2)),
		"no ciphertext":           replaced(`"ciphertext":`+zeros(2*ciphertextSize), `"ciphertext":""`),
		"long ciphertext":         replaced(`"ciphertext":`+zeros(2*ciphertextSize), `"ciphertext":`+zeros(2*ciphertextSize+2)),
		"odd hex":                 replaced(`"salt":`+zeros(2*saltSize), `"salt":`+zeros(2*saltSize+1)),
		"upper-case hex":          replaced(`"salt":"0`, `"salt":"A`),
		"public key of 33 bytes":  replaced(hex.EncodeToString(edPublic(1)), "00"+hex.EncodeToString(edPublic(1))),
		"over the size limit":     replaced(`"kdf":`, `"a":"`+strings.Repeat("a", maxEntrySize)+`","kdf":`),
		"array":                   "[" + raw + "]",
		"more members than known": "{" + strings.Repeat(`"a":"",`, 100) + raw[1:],
	} {
		if _, _, err := decode([]byte(data), smallKDF); err != ErrFormat {
			t.Errorf("%s: got %v, want ErrFormat", name, err)
		}
	}
}

func TestLargestEntryFits(t *testing.T) {
	s := newStore(t)
	s.kdf = defaultKDF()
	id := ID{DID: mustDID(t, "did:sage:ethereum:"+strings.Repeat("a", 256-len("did:sage:ethereum:"))), Role: RoleRegistryTx, Name: strings.Repeat("a", 32)}
	h := header{id: id, keyType: KeyTypeSecp256k1, publicKey: make([]byte, 65), kdf: s.kdf, salt: make([]byte, saltSize), nonce: make([]byte, nonceSize)}
	raw := h.encode(make([]byte, ciphertextSize))
	if len(raw) > maxEntrySize {
		t.Fatalf("an entry can have %d bytes, the limit is %d", len(raw), maxEntrySize)
	}
	if _, _, err := decode(raw, s.kdf); err != nil {
		t.Fatal(err)
	}
}

// TestPublicKeyIsChecked makes an entry that decrypts but names the public
// key of another private key.
func TestPublicKeyIsChecked(t *testing.T) {
	s := newStore(t)
	d := mustDID(t, alice)
	for _, tc := range []struct {
		id   ID
		k    KeyType
		size int
	}{{ID{DID: d, Role: RoleSigning}, KeyTypeEd25519, 32}, {ID{DID: d, Role: RoleRegistryTx}, KeyTypeSecp256k1, 65}, {ID{DID: d, Role: RoleKEM}, KeyTypeX25519, 32}} {
		h := header{
			id: tc.id, keyType: tc.k, publicKey: bytes.Repeat([]byte{4}, tc.size),
			kdf: s.kdf, salt: make([]byte, saltSize), nonce: make([]byte, nonceSize),
		}
		ciphertext, err := s.seal(h, secret.From(testKey(1)), pass("p"))
		if err != nil {
			t.Fatal(err)
		}
		writeRaw(t, s, tc.id, h.encode(ciphertext))
		if tc.id.Role == RoleKEM {
			_, err = s.KEMKey(ID{DID: d, Role: RoleKEM}, pass("p"))
		} else {
			_, err = s.Signer(tc.id, pass("p"))
		}
		wantErr(t, tc.k.String(), err, ErrMismatch)
	}
	// So does an authentic entry whose content is not a key at all.
	id := signing(t, alice+":2")
	h := header{
		id: id, keyType: KeyTypeSecp256k1, publicKey: make([]byte, 65),
		kdf: s.kdf, salt: make([]byte, saltSize), nonce: make([]byte, nonceSize),
	}
	ciphertext, err := s.seal(h, secret.From(make([]byte, keySize)), pass("p"))
	if err != nil {
		t.Fatal(err)
	}
	writeRaw(t, s, id, h.encode(ciphertext))
	_, err = s.Signer(id, pass("p"))
	wantErr(t, "a zero scalar", err, ErrMismatch)
}

func TestSizes(t *testing.T) {
	if saltSize != 16 || nonceSize != chacha20poly1305.NonceSizeX || ciphertextSize != keySize+chacha20poly1305.Overhead {
		t.Fatalf("salt %d, nonce %d, ciphertext %d", saltSize, nonceSize, ciphertextSize)
	}
}

// FuzzDecode: no input panics, and an accepted entry has only one encoding.
func FuzzDecode(f *testing.F) {
	h := header{
		id: signing(f, alice), keyType: KeyTypeEd25519, publicKey: edPublic(1),
		kdf: smallKDF, salt: make([]byte, saltSize), nonce: make([]byte, nonceSize),
	}
	raw := h.encode(make([]byte, ciphertextSize))
	f.Add(raw)
	f.Add(raw[:len(raw)-1])
	f.Add(bytes.Replace(raw, []byte(`"kdf"`), []byte(`"x":{"y":[1]},"kdf"`), 1))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		h, ciphertext, err := decode(data, smallKDF)
		if err != nil {
			if err != ErrFormat {
				t.Fatalf("error %v", err)
			}
			return
		}
		if len(data) > maxEntrySize || !bytes.Equal(h.encode(ciphertext), data) {
			t.Fatalf("accepted, but it is not the encoding of what was read: %q", data)
		}
		if h.id.check() != nil || !h.id.Role.allows(h.keyType) || h.kdf != smallKDF {
			t.Fatalf("accepted with header %+v", h)
		}
	})
}

// FuzzUnseal: no entry but the original one opens.
func FuzzUnseal(f *testing.F) {
	s := &Store{kdf: smallKDF}
	h := header{
		id: signing(f, alice), keyType: KeyTypeEd25519, publicKey: edPublic(1),
		kdf: smallKDF, salt: make([]byte, saltSize), nonce: make([]byte, nonceSize),
	}
	ciphertext, err := s.seal(h, secret.From(testKey(1)), pass("p"))
	if err != nil {
		f.Fatal(err)
	}
	raw := h.encode(ciphertext)
	f.Add(raw)
	f.Add(bytes.Replace(raw, []byte(alice), []byte(alice+":2"), 1))
	f.Add(bytes.Replace(raw, []byte(`"salt":"00`), []byte(`"salt":"01`), 1))
	f.Fuzz(func(t *testing.T, data []byte) {
		h, ciphertext, err := decode(data, smallKDF)
		if err != nil {
			return
		}
		key, err := s.unseal(h, ciphertext, pass("p"))
		if (err == nil) != bytes.Equal(data, raw) {
			t.Fatalf("opened: %v, changed: %v", err == nil, !bytes.Equal(data, raw))
		}
		key.Destroy()
	})
}
