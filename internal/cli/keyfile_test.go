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
)

// oldKeyFile returns a file that SAGE v1.5.2 wrote. The README next to
// the files says how they were made.
func oldKeyFile(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "old-key-files", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// member returns one member of a JSON object as it stands in data.
func member(t *testing.T, data []byte, name string) []byte {
	t.Helper()
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		t.Fatal(err)
	}
	if len(members[name]) == 0 {
		t.Fatalf("the file has no %s", name)
	}
	return members[name]
}

func TestDecodeKey(t *testing.T) {
	edJSON, edPEM := oldKeyFile(t, "ed25519.json"), oldKeyFile(t, "ed25519.pem")
	k1JSON, k1PEM := oldKeyFile(t, "secp256k1.json"), oldKeyFile(t, "secp256k1.pem")
	// The private key alone, without the comments and the public key.
	private := func(data []byte) []byte {
		t.Helper()
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatal("the file has no PEM block")
		}
		return pem.EncodeToMemory(block)
	}
	// The public keys of the files, as OpenSSL calculates them from the private
	// ones.
	const (
		edInJSON    = "c99756145a0c82174c590d803ef22742d307e3d7cf58514c26cc769dc4aa0844"
		edInPEM     = "229f854bfaf7c5ee0acfa57f7bec307bae197c4f8f45c580829923bfe90a23df"
		edInStorage = "2a7dc7374325fde72b5ed7bafd640d641231501384e29c3077d51a35338ebe0e"
		k1InJSON    = "043924d157dee5507cfcbd8fcf1a0c1d25ed13cca5256b5152f152e6871dc608266883d6e5b05492348ed05678328591e61b76e48998135e84fe27c0784a303035"
		k1InPEM     = "04a5029cc1592d869ee8722e058ff61634dd5033fdfcfcdc84557d09abaca197af2ec86ffe807f0a5a774c0748b12aa6847fe3e36ca18ec96d44fd39e2770e7fb1"
		k1InStorage = "045f60e38d7b83aa649eb46bd25a9a9ecdb717334a43947a6e25d905da452c0ddb3861ea1f8f09d691071982690908445b4a8a468e6cf19c8e809779bbfac22bba"
		xInJWK      = "50850f5f94bd494bbda9fecb5cb4285476a32cc6b453b5a9046e929d508b5061"
	)

	for name, c := range map[string]struct {
		data   []byte
		format string
		public string // "" if the file is refused
		want   file.KeyType
		role   file.Role
	}{
		"ed25519 jwk":          {member(t, edJSON, "private_key"), "jwk", edInJSON, file.KeyTypeEd25519, file.RoleSigning},
		"ed25519 pem":          {private(edPEM), "pem", edInPEM, file.KeyTypeEd25519, file.RoleSigning},
		"secp256k1 jwk":        {member(t, k1JSON, "private_key"), "jwk", k1InJSON, file.KeyTypeSecp256k1, file.RoleSigning},
		"secp256k1 pem":        {private(k1PEM), "pem", k1InPEM, file.KeyTypeSecp256k1, file.RoleSigning},
		"x25519 jwk":           {oldKeyFile(t, "x25519.jwk"), "jwk", xInJWK, file.KeyTypeX25519, file.RoleKEM},
		"generate output":      {edJSON, "jwk", edInJSON, file.KeyTypeEd25519, file.RoleSigning},
		"generate output, k1":  {k1JSON, "jwk", k1InJSON, file.KeyTypeSecp256k1, file.RoleSigning},
		"generate pem":         {edPEM, "pem", edInPEM, file.KeyTypeEd25519, file.RoleSigning},
		"generate pem, k1":     {k1PEM, "pem", k1InPEM, file.KeyTypeSecp256k1, file.RoleSigning},
		"generate storage":     {oldKeyFile(t, "ed25519.key"), "jwk", edInStorage, file.KeyTypeEd25519, file.RoleSigning},
		"generate storage, k1": {oldKeyFile(t, "secp256k1.key"), "jwk", k1InStorage, file.KeyTypeSecp256k1, file.RoleSigning},
		"p-256 as ethereum":    {oldKeyFile(t, "p256.jwk"), "jwk", "", file.KeyTypeSecp256k1, 0},
		"wrong type":           {member(t, edJSON, "private_key"), "jwk", "", file.KeyTypeX25519, 0},
		"public only":          {member(t, edJSON, "public_key"), "jwk", "", file.KeyTypeEd25519, 0},
		"nothing":              {nil, "jwk", "", file.KeyTypeEd25519, 0},
		"no pem":               {[]byte("hello"), "pem", "", file.KeyTypeEd25519, 0},
	} {
		t.Run(name, func(t *testing.T) {
			key, err := DecodeKey(c.data, c.format, c.want)
			if c.public == "" {
				refusedWithoutQuotes(t, c.data, err)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := storedPublicKey(t, key, c.want, c.role); got != c.public {
				t.Errorf("public key %s, want %s", got, c.public)
			}
		})
	}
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
		p, err := publicKeyOf(k, secret.From(d))
		if err != nil {
			t.Fatal(err)
		}
		return encode(p.x), encode(p.y)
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

	pemPublic := func(headers map[string]string, b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: headers, Bytes: b}))
	}
	pemPublicEd := func(public string) string {
		x, _ := base64.RawURLEncoding.DecodeString(public)
		return pemPublic(nil, slices.Concat([]byte{0x30, 42, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 33, 0}, x))
	}
	pemPublicPoint := func(x, y string) string {
		first, _ := base64.RawURLEncoding.DecodeString(x)
		second, _ := base64.RawURLEncoding.DecodeString(y)
		return pemPublic(map[string]string{"Curve": "secp256k1"}, slices.Concat(first, second))
	}
	retype := func(s, from, to string) string { return strings.ReplaceAll(s, from, to) }
	other := encode(repeat(9, 32))
	otherX := func() string {
		p, err := publicKeyOf(file.KeyTypeEd25519, secret.From(repeat(9, 32)))
		if err != nil {
			t.Fatal(err)
		}
		return encode(p.x)
	}()
	wrapped := func(private, more string) string { return `{"private_key":` + private + more + `,"key_id":"a"}` }

	for name, c := range map[string]struct {
		data, format string
		want         file.KeyType
		why          string // it is refused; "" if it is taken
	}{
		"d twice":                        {jwk(ed, d, `,"d":"`+other+`"`), "jwk", file.KeyTypeEd25519, "a member twice"},
		"d and D":                        {jwk(ed, d, `,"D":"`+other+`"`), "jwk", file.KeyTypeEd25519, "a member twice"},
		"d and D, each with its x":       {jwk(ed, d, `,"x":"`+edX+`","D":"`+other+`","X":"`+otherX+`"`), "jwk", file.KeyTypeEd25519, "a member twice"},
		"only D":                         {retype(jwk(ed, d, ``), `"d"`, `"D"`), "jwk", file.KeyTypeEd25519, "no private key"},
		"x is a number":                  {jwk(ed, d, `,"x":7`), "jwk", file.KeyTypeEd25519, "not a text"},
		"a number of another tool":       {jwk(ed, d, `,"iat":7`), "jwk", file.KeyTypeEd25519, ""},
		"another type, no public key":    {jwk(ed, d, ``), "jwk", file.KeyTypeX25519, "want x25519"},
		"private_key twice":              {wrapped(jwk(ed, d, ``), `,"private_key":`+jwk(ed, repeat(9, 32), ``)), "jwk", file.KeyTypeEd25519, "a member twice"},
		"private_key and data":           {wrapped(jwk(ed, d, ``), `,"data":"{}"`), "jwk", file.KeyTypeEd25519, ""},
		"public_key":                     {wrapped(jwk(ed, d, ``), `,"public_key":{`+ed+`,"x":"`+edX+`"}`), "jwk", file.KeyTypeEd25519, ""},
		"public_key of another":          {wrapped(jwk(ed, d, `,"x":"`+edX+`"`), `,"public_key":{`+ed+`,"x":"`+otherX+`"}`), "jwk", file.KeyTypeEd25519, "belongs to another one"},
		"public_key of another type":     {wrapped(jwk(ed, d, ``), `,"public_key":{`+agree+`,"x":"`+edX+`"}`), "jwk", file.KeyTypeEd25519, "belongs to another one"},
		"public_key, another y":          {wrapped(jwk(point, d, ``), `,"public_key":{`+point+`,"x":"`+pointX+`","y":"`+pointX+`"}`), "jwk", file.KeyTypeSecp256k1, "belongs to another one"},
		"public_key is a text":           {wrapped(jwk(ed, d, ``), `,"public_key":"`+edX+`"`), "jwk", file.KeyTypeEd25519, "belongs to another one"},
		"pem and its public key":         {"# Key ID: a\n" + pemEd(edX) + pemPublicEd(edX), "pem", file.KeyTypeEd25519, ""},
		"pem and another public key":     {pemEd(edX) + pemPublicEd(otherX), "pem", file.KeyTypeEd25519, "belongs to another one"},
		"pem after another public key":   {pemPublicEd(otherX) + pemEd(edX), "pem", file.KeyTypeEd25519, "belongs to another one"},
		"pem and a public secp256k1 key": {pemEd(edX) + pemPublicPoint(pointX, pointY), "pem", file.KeyTypeEd25519, "belongs to another one"},
		"pem point and its public key":   {pemPoint(d) + pemPublicPoint(pointX, pointY), "pem", file.KeyTypeSecp256k1, ""},
		"pem point, another public key":  {pemPoint(d) + pemPublicPoint(pointX, pointX), "pem", file.KeyTypeSecp256k1, "belongs to another one"},
		"pem, two private keys":          {pemEd(edX) + pemEd(edX), "pem", file.KeyTypeEd25519, "more than one private key"},
		"pem, the first one is damaged":  {strings.Replace(pemEd(edX), "\nMFE", "\n!!!", 1) + pemEd(edX), "pem", file.KeyTypeEd25519, "damaged"},
		"pem, the first line is damaged": {strings.Replace(pemEd(edX), "-----BEGIN", "----BEGIN", 1) + pemEd(edX), "pem", file.KeyTypeEd25519, "damaged"},
		"pem, the first line is missing": {pemEd(edX)[len("-----BEGIN PRIVATE KEY-----\n"):] + pemEd(edX), "pem", file.KeyTypeEd25519, "damaged"},
		"pem, encrypted":                 {strings.Replace(pemPoint(d), "Curve:", "Proc-Type: 4,ENCRYPTED\nCurve:", 1), "pem", file.KeyTypeSecp256k1, "encrypted"},
		"pem, only a public key":         {pemPublicEd(edX), "pem", file.KeyTypeEd25519, "no private key"},
		"pem, a damaged public key":      {pemEd(edX) + pemPublic(nil, d), "pem", file.KeyTypeEd25519, "of another type"},
		"pem, a certificate":             {pemEd(edX) + retype(pemPublicEd(edX), "PUBLIC KEY", "CERTIFICATE"), "pem", file.KeyTypeEd25519, "another kind of content"},
		"pem, another block type":        {retype(pemEd(edX), "PRIVATE KEY", "ENCRYPTED PRIVATE KEY"), "pem", file.KeyTypeEd25519, "another kind of content"},
		"pem, another curve":             {retype(pemPoint(d), "secp256k1", "secp256r1"), "pem", file.KeyTypeSecp256k1, "another kind of content"},
		"ed25519":                        {jwk(ed, d, `,"x":"`+edX+`"`), "jwk", file.KeyTypeEd25519, ""},
		"ed25519, no public key":         {jwk(ed, d, ``), "jwk", file.KeyTypeEd25519, ""},
		"ed25519, another public key":    {jwk(ed, d, `,"x":"`+agreeX+`"`), "jwk", file.KeyTypeEd25519, "belongs to another one"},
		"ed25519, 64 bytes":              {jwk(ed, repeat(7, 64), ``), "jwk", file.KeyTypeEd25519, "64 bytes instead of 32"},
		"ed25519, 31 bytes":              {jwk(ed, repeat(7, 31), ``), "jwk", file.KeyTypeEd25519, "31 bytes instead of 32"},
		"ed25519, with a y":              {jwk(ed, d, `,"y":"`+edX+`"`), "jwk", file.KeyTypeEd25519, "belongs to another one"},
		"x25519":                         {jwk(agree, d, `,"x":"`+agreeX+`"`), "jwk", file.KeyTypeX25519, ""},
		"x25519, another public key":     {jwk(agree, d, `,"x":"`+edX+`"`), "jwk", file.KeyTypeX25519, "belongs to another one"},
		"x25519, 33 bytes":               {jwk(agree, repeat(7, 33), ``), "jwk", file.KeyTypeX25519, "33 bytes instead of 32"},
		"secp256k1":                      {jwk(point, d, `,"x":"`+pointX+`","y":"`+pointY+`"`), "jwk", file.KeyTypeSecp256k1, ""},
		"secp256k1, another x":           {jwk(point, d, `,"x":"`+pointY+`","y":"`+pointY+`"`), "jwk", file.KeyTypeSecp256k1, "belongs to another one"},
		"secp256k1, another y":           {jwk(point, d, `,"x":"`+pointX+`","y":"`+pointX+`"`), "jwk", file.KeyTypeSecp256k1, "belongs to another one"},
		"secp256k1, only another y":      {jwk(point, d, `,"y":"`+pointX+`"`), "jwk", file.KeyTypeSecp256k1, "belongs to another one"},
		"secp256k1, 31 bytes":            {jwk(point, repeat(7, 31), ``), "jwk", file.KeyTypeSecp256k1, "put them back"},
		"secp256k1, 33 bytes":            {jwk(point, append([]byte{0}, d...), ``), "jwk", file.KeyTypeSecp256k1, "33 bytes instead of 32"},
		"secp256k1, short x":             {jwk(point, d, `,"x":"`+encode(d[1:])+`","y":"`+pointY+`"`), "jwk", file.KeyTypeSecp256k1, "put them back"},
		"secp256k1, zero":                {jwk(point, repeat(0, 32), ``), "jwk", file.KeyTypeSecp256k1, "out of range"},
		"secp256k1, the order":           {jwk(point, file32(order), ``), "jwk", file.KeyTypeSecp256k1, "out of range"},
		"secp256k1, below the order":     {jwk(point, file32(new(big.Int).Sub(order, big.NewInt(1))), ``), "jwk", file.KeyTypeSecp256k1, ""},
		"secp256k1, not base64url":       {`{` + point + `,"d":"+/+/"}`, "jwk", file.KeyTypeSecp256k1, "base64url"},
		"secp256k1, spare bits":          {`{` + point + `,"d":"` + strings.TrimSuffix(encode(d), "c") + `d"}`, "jwk", file.KeyTypeSecp256k1, "base64url"},
		"a JWK in a JWK":                 {jwk(point, d, `,"data":"{}"`), "jwk", file.KeyTypeSecp256k1, ""},
		"pem, secp256k1":                 {pemPoint(d), "pem", file.KeyTypeSecp256k1, ""},
		"pem, secp256k1 over the order":  {pemPoint(file32(new(big.Int).Add(order, big.NewInt(7)))), "pem", file.KeyTypeSecp256k1, "out of range"},
		"pem, secp256k1 of 31 bytes":     {pemPoint(d[1:]), "pem", file.KeyTypeSecp256k1, "put them back"},
		"pem, ed25519":                   {pemEd(edX), "pem", file.KeyTypeEd25519, ""},
		"pem, another public key":        {pemEd(agreeX), "pem", file.KeyTypeEd25519, "belongs to another one"},
		"hex over the order":             {hex.EncodeToString(file32(order)), "hex", file.KeyTypeSecp256k1, "out of range"},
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
				if _, err := publicKeyOf(k, key); err != nil {
					t.Errorf("%s, %s: %v", format, k, err)
				}
			}
		}
	})
}
