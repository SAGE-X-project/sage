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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/core/secret"
	legacy "github.com/sage-x-project/sage/pkg/agent/crypto"
	"github.com/sage-x-project/sage/pkg/agent/crypto/formats"
	"github.com/sage-x-project/sage/pkg/agent/crypto/keys"
	"github.com/sage-x-project/sage/pkg/agent/crypto/storage"
)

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
				refusedWithoutQuotes(t, c.data, err)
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

// refusedWithoutQuotes checks that a file was refused and that the error has no
// part of it.
func refusedWithoutQuotes(t *testing.T, data []byte, err error) {
	t.Helper()
	if !errors.Is(err, ErrKeyFile) {
		t.Fatalf("got %v", err)
	}
	for i := 0; i+12 <= len(data); i++ {
		if part := data[i : i+12]; strings.Contains(err.Error(), string(part)) {
			t.Fatalf("the error quotes %q: %v", part, err)
		}
	}
}

// Other tools read a key from these files, but not the one that is in them.
func TestAnotherKeyIsNotTaken(t *testing.T) {
	order, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
	encode := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	repeat := func(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }
	file32 := func(n *big.Int) []byte { return n.FillBytes(make([]byte, 32)) }
	d := repeat(7, 32)
	public := func(k file.KeyType) (x, y string) {
		px, py, err := publicKey(k, secret.From(d))
		if err != nil {
			t.Fatal(err)
		}
		return encode(px), encode(py)
	}
	edX, _ := public(file.KeyTypeEd25519)
	agreeX, _ := public(file.KeyTypeX25519)
	pointX, pointY := public(file.KeyTypeSecp256k1)
	jwk := func(head string, d []byte, more string) string {
		return `{` + head + `,"d":"` + encode(d) + `"` + more + `}`
	}
	const ed, agree, point = `"kty":"OKP","crv":"Ed25519"`, `"kty":"OKP","crv":"X25519"`, `"kty":"EC","crv":"secp256k1"`
	pemPoint := func(b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Headers: map[string]string{"Curve": "secp256k1"}, Bytes: b}))
	}
	// PKCS #8 as in RFC 8410 §10.3, with the public key after the private one.
	pemEd := func(public string) string {
		x, _ := base64.RawURLEncoding.DecodeString(public)
		der := slices.Concat([]byte{0x30, 0x51, 2, 1, 1, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 34, 4, 32}, d, []byte{0x81, 33, 0}, x)
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}

	for name, c := range map[string]struct {
		data, format string
		want         file.KeyType
		why          string // it is refused; "" if it is taken
	}{
		"ed25519":                       {jwk(ed, d, `,"x":"`+edX+`"`), "jwk", file.KeyTypeEd25519, ""},
		"ed25519, no public key":        {jwk(ed, d, ``), "jwk", file.KeyTypeEd25519, ""},
		"ed25519, another public key":   {jwk(ed, d, `,"x":"`+agreeX+`"`), "jwk", file.KeyTypeEd25519, "belongs to another one"},
		"ed25519, 64 bytes":             {jwk(ed, repeat(7, 64), ``), "jwk", file.KeyTypeEd25519, "64 bytes instead of 32"},
		"ed25519, 31 bytes":             {jwk(ed, repeat(7, 31), ``), "jwk", file.KeyTypeEd25519, "31 bytes instead of 32"},
		"ed25519, with a y":             {jwk(ed, d, `,"y":"`+edX+`"`), "jwk", file.KeyTypeEd25519, "belongs to another one"},
		"x25519":                        {jwk(agree, d, `,"x":"`+agreeX+`"`), "jwk", file.KeyTypeX25519, ""},
		"x25519, another public key":    {jwk(agree, d, `,"x":"`+edX+`"`), "jwk", file.KeyTypeX25519, "belongs to another one"},
		"x25519, 33 bytes":              {jwk(agree, repeat(7, 33), ``), "jwk", file.KeyTypeX25519, "33 bytes instead of 32"},
		"secp256k1":                     {jwk(point, d, `,"x":"`+pointX+`","y":"`+pointY+`"`), "jwk", file.KeyTypeSecp256k1, ""},
		"secp256k1, another x":          {jwk(point, d, `,"x":"`+pointY+`","y":"`+pointY+`"`), "jwk", file.KeyTypeSecp256k1, "belongs to another one"},
		"secp256k1, another y":          {jwk(point, d, `,"x":"`+pointX+`","y":"`+pointX+`"`), "jwk", file.KeyTypeSecp256k1, "belongs to another one"},
		"secp256k1, only another y":     {jwk(point, d, `,"y":"`+pointX+`"`), "jwk", file.KeyTypeSecp256k1, "belongs to another one"},
		"secp256k1, 31 bytes":           {jwk(point, repeat(7, 31), ``), "jwk", file.KeyTypeSecp256k1, "put them back"},
		"secp256k1, 33 bytes":           {jwk(point, append([]byte{0}, d...), ``), "jwk", file.KeyTypeSecp256k1, "33 bytes instead of 32"},
		"secp256k1, short x":            {jwk(point, d, `,"x":"`+encode(d[1:])+`","y":"`+pointY+`"`), "jwk", file.KeyTypeSecp256k1, "put them back"},
		"secp256k1, zero":               {jwk(point, repeat(0, 32), ``), "jwk", file.KeyTypeSecp256k1, "out of range"},
		"secp256k1, the order":          {jwk(point, file32(order), ``), "jwk", file.KeyTypeSecp256k1, "out of range"},
		"secp256k1, below the order":    {jwk(point, file32(new(big.Int).Sub(order, big.NewInt(1))), ``), "jwk", file.KeyTypeSecp256k1, ""},
		"secp256k1, not base64url":      {`{` + point + `,"d":"+/+/"}`, "jwk", file.KeyTypeSecp256k1, "base64url"},
		"secp256k1, spare bits":         {`{` + point + `,"d":"` + strings.TrimSuffix(encode(d), "c") + `d"}`, "jwk", file.KeyTypeSecp256k1, "base64url"},
		"a JWK in a JWK":                {jwk(point, d, `,"data":"{}"`), "jwk", file.KeyTypeSecp256k1, ""},
		"pem, secp256k1":                {pemPoint(d), "pem", file.KeyTypeSecp256k1, ""},
		"pem, secp256k1 over the order": {pemPoint(file32(new(big.Int).Add(order, big.NewInt(7)))), "pem", file.KeyTypeSecp256k1, "out of range"},
		"pem, secp256k1 of 31 bytes":    {pemPoint(d[1:]), "pem", file.KeyTypeSecp256k1, "put them back"},
		"pem, ed25519":                  {pemEd(edX), "pem", file.KeyTypeEd25519, ""},
		"pem, another public key":       {pemEd(agreeX), "pem", file.KeyTypeEd25519, "belongs to another one"},
		"hex over the order":            {hex.EncodeToString(file32(order)), "hex", file.KeyTypeSecp256k1, "out of range"},
	} {
		t.Run(name, func(t *testing.T) {
			key, err := DecodeKey([]byte(c.data), c.format, c.want)
			if c.why != "" {
				refusedWithoutQuotes(t, []byte(c.data), err)
				if !strings.Contains(err.Error(), c.why) {
					t.Errorf("got %v, want %q", err, c.why)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(name, "below") && !key.Equal(secret.From(d)) {
				t.Error("another key")
			}
		})
	}
}

// Whatever a file has in it, DecodeKey returns a key that the store takes or an
// error.
func FuzzDecodeKey(f *testing.F) {
	d := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	for _, s := range []string{
		"", strings.Repeat("ab", 32), "0x" + strings.Repeat("AB", 32), "{}", "null", `{"private_key":null,"data":"x"}`,
		`{"kty":"OKP","crv":"Ed25519","d":"` + d + d + `"}`, `{"kty":"OKP","crv":"X25519","x":"` + d + `","d":"` + d + `"}`,
		`{"kty":"EC","crv":"secp256k1","d":"` + d + `"}`, `{"private_key":{"kty":"EC","crv":"secp256k1","x":"AA","y":"","d":"` + d + `"}}`,
		`{"kty":"RSA","n":"AQAB","e":"AQAB","d":"AQAB"}`, `{"kty":"EC","crv":"P-256","d":"AA","x":"AA","y":"AA"}`,
		"-----BEGIN EC PRIVATE KEY-----\nCurve: secp256k1\n\nBwcH\n-----END EC PRIVATE KEY-----\n",
		"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH\n-----END PRIVATE KEY-----\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, format := range []string{"hex", "jwk", "pem"} {
			for _, k := range []file.KeyType{file.KeyTypeUnknown, file.KeyTypeEd25519, file.KeyTypeSecp256k1, file.KeyTypeX25519} {
				key, err := DecodeKey(data, format, k)
				if err != nil {
					if !errors.Is(err, ErrKeyFile) || key.Len() != 0 {
						t.Errorf("%s, %s: a key, and %v", format, k, err)
					}
					continue
				}
				if _, _, err := publicKey(k, key); err != nil {
					t.Errorf("%s, %s: %v", format, k, err)
				}
			}
		}
	})
}
