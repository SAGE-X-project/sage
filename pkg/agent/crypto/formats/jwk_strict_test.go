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

package formats

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"filippo.io/edwards25519"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sage-x-project/sage/pkg/agent/crypto"
	"github.com/sage-x-project/sage/pkg/agent/crypto/keys"
)

const (
	secp256k1Order = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
	p256Order      = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
)

var jwkGenerators = map[string]func() (crypto.KeyPair, error){
	"Ed25519":   keys.GenerateEd25519KeyPair,
	"X25519":    keys.GenerateX25519KeyPair,
	"secp256k1": keys.GenerateSecp256k1KeyPair,
	"P-256":     keys.GenerateP256KeyPair,
	"RSA":       keys.GenerateRSAKeyPair,
}

// exportedJWK generates a key of the named type and returns it with its
// private JWK.
func exportedJWK(t *testing.T, name string) (crypto.KeyPair, JWK) {
	t.Helper()
	kp, err := jwkGenerators[name]()
	require.NoError(t, err)
	data, err := NewJWKExporter().Export(kp, crypto.KeyFormatJWK)
	require.NoError(t, err)
	var jwk JWK
	require.NoError(t, json.Unmarshal(data, &jwk))
	return kp, jwk
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func raw(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

func fromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func uncompressed(t *testing.T, pub any) []byte {
	t.Helper()
	key, ok := pub.(*ecdsa.PublicKey)
	require.True(t, ok, "%T", pub)
	b, err := keys.ECDSAPublicUncompressed(key)
	require.NoError(t, err)
	return b
}

func importJWK(t *testing.T, jwk JWK) (kp crypto.KeyPair, err error) {
	t.Helper()
	data, err := json.Marshal(jwk)
	require.NoError(t, err)
	require.NotPanics(t, func() { kp, err = NewJWKImporter().Import(data, crypto.KeyFormatJWK) })
	return kp, err
}

func importPublicJWK(t *testing.T, jwk JWK) (pub any, err error) {
	t.Helper()
	data, err := json.Marshal(jwk)
	require.NoError(t, err)
	require.NotPanics(t, func() { pub, err = NewJWKImporter().ImportPublic(data, crypto.KeyFormatJWK) })
	return pub, err
}

// A private key of another length, zero, or outside the group is refused, and
// none of them panics (M9). Where a public key exists for such a value, the
// JWK carries it, so that only the check of d can refuse it.
func TestJWKImportRejectsPrivateKey(t *testing.T) {
	zero := make([]byte, 32)
	cases := []struct {
		key, name string
		change    func(*JWK)
	}{
		{"Ed25519", "31-byte seed", func(k *JWK) { k.D = b64(raw(t, k.D)[:31]) }},
		{"Ed25519", "3-byte seed", func(k *JWK) { k.D = b64([]byte{1, 2, 3}) }},
		{"Ed25519", "seed and public key", func(k *JWK) { k.D = b64(append(raw(t, k.D), raw(t, k.X)...)) }},
		{"Ed25519", "31-byte seed and a line break", func(k *JWK) { k.D = b64(raw(t, k.D)[:31]) + "\n" }},
		{"Ed25519", "zero", func(k *JWK) {
			k.D, k.X = b64(zero), b64(ed25519.NewKeyFromSeed(zero).Public().(ed25519.PublicKey))
		}},
		{"Ed25519", "missing", func(k *JWK) { k.D = "" }},
		{"Ed25519", "padded base64", func(k *JWK) { k.D += "=" }},
		{"Ed25519", "line break in base64", func(k *JWK) { k.D = k.D[:20] + "\n" + k.D[20:] }},
		{"X25519", "31 bytes", func(k *JWK) { k.D = b64(raw(t, k.D)[:31]) }},
		{"X25519", "zero", func(k *JWK) {
			key, err := ecdh.X25519().NewPrivateKey(zero)
			require.NoError(t, err)
			k.D, k.X = b64(zero), b64(key.PublicKey().Bytes())
		}},
		{"secp256k1", "zero", func(k *JWK) { k.D = b64(zero) }},
		{"secp256k1", "one-byte zero", func(k *JWK) { k.D = b64([]byte{0}) }},
		{"secp256k1", "order", func(k *JWK) { k.D = b64(fromHex(t, secp256k1Order)) }},
		{"secp256k1", "order plus one, with the public key of one", func(k *JWK) {
			d := fromHex(t, secp256k1Order)
			d[31]++
			one := secp256k1.PrivKeyFromBytes([]byte{1}).PubKey().SerializeUncompressed()
			k.D, k.X, k.Y = b64(d), b64(one[1:33]), b64(one[33:])
		}},
		{"secp256k1", "31 bytes", func(k *JWK) { k.D = b64(raw(t, k.D)[1:]) }},
		{"secp256k1", "33 bytes", func(k *JWK) { k.D = b64(append([]byte{0}, raw(t, k.D)...)) }},
		{"P-256", "zero", func(k *JWK) { k.D = b64(zero) }},
		{"P-256", "order", func(k *JWK) { k.D = b64(fromHex(t, p256Order)) }},
		{"P-256", "31 bytes", func(k *JWK) { k.D = b64(raw(t, k.D)[1:]) }},
		{"P-256", "33 bytes", func(k *JWK) { k.D = b64(append([]byte{0}, raw(t, k.D)...)) }},
		{"RSA", "zero", func(k *JWK) { k.D = b64(zero) }},
		{"RSA", "missing", func(k *JWK) { k.D = "" }},
	}
	for _, c := range cases {
		t.Run(c.key+"/"+c.name, func(t *testing.T) {
			_, jwk := exportedJWK(t, c.key)
			_, err := importJWK(t, jwk)
			require.NoError(t, err, "the unchanged key")
			c.change(&jwk)
			kp, err := importJWK(t, jwk)
			assert.Error(t, err)
			assert.Nil(t, kp)
			if c.name == "missing" {
				assert.ErrorIs(t, err, errMissingPrivateKey)
			}
		})
	}
}

// The public members of a private JWK must be present, of exact length, and
// belong to the private key.
func TestJWKImportRejectsOtherPublicMembers(t *testing.T) {
	for _, name := range []string{"Ed25519", "X25519", "secp256k1", "P-256"} {
		members := map[string]func(*JWK) *string{"x": func(k *JWK) *string { return &k.X }}
		if name == "secp256k1" || name == "P-256" {
			members["y"] = func(k *JWK) *string { return &k.Y }
		}
		for member, field := range members {
			_, jwk := exportedJWK(t, name)
			_, other := exportedJWK(t, name)
			for change, value := range map[string]string{
				"missing":     "",
				"3 bytes":     b64([]byte{1, 2, 3}),
				"33 bytes":    b64(append([]byte{0}, raw(t, *field(&jwk))...)),
				"another key": *field(&other),
			} {
				t.Run(name+"/"+member+" "+change, func(t *testing.T) {
					changed := jwk
					*field(&changed) = value
					kp, err := importJWK(t, changed)
					assert.Error(t, err)
					assert.Nil(t, kp)
				})
			}
		}
	}
}

func TestJWKImportRejectsPublicKey(t *testing.T) {
	_, ed := exportedJWK(t, "Ed25519")
	_, x := exportedJWK(t, "X25519")
	_, k1 := exportedJWK(t, "secp256k1")
	_, p := exportedJWK(t, "P-256")
	set := func(k JWK, x, y string) JWK { k.D, k.X, k.Y = "", x, y; return k }
	flip := func(s string) string { b := raw(t, s); b[31] ^= 1; return b64(b) }
	little := func(first byte) string { return b64(append([]byte{first}, make([]byte, 31)...)) }

	cases := map[string]JWK{
		"Ed25519 3 bytes":              set(ed, b64([]byte{1, 2, 3}), ""),
		"Ed25519 33 bytes":             set(ed, b64(append(raw(t, ed.X), 0)), ""),
		"Ed25519 missing":              set(ed, "", ""),
		"Ed25519 identity":             set(ed, little(1), ""),
		"Ed25519 order 4":              set(ed, little(0), ""),
		"Ed25519 non-canonical y":      set(ed, b64(nonCanonicalEd25519(t)), ""),
		"Ed25519 not on the curve":     set(ed, little(2), ""),
		"Ed25519 trailing base64 bits": set(ed, trailingBits(ed.X), ""),
		"X25519 3 bytes":               set(x, b64([]byte{1, 2, 3}), ""),
		"secp256k1 3-byte x":           set(k1, b64([]byte{1, 2, 3}), k1.Y),
		"secp256k1 31-byte y":          set(k1, k1.X, b64(raw(t, k1.Y)[1:])),
		"secp256k1 33-byte x":          set(k1, b64(append([]byte{0}, raw(t, k1.X)...)), k1.Y),
		"secp256k1 not on the curve":   set(k1, k1.X, flip(k1.Y)),
		"secp256k1 point of P-256":     set(k1, p.X, p.Y),
		"P-256 3-byte x":               set(p, b64([]byte{1, 2, 3}), p.Y),
		"P-256 not on the curve":       set(p, p.X, flip(p.Y)),
		"P-256 zero point":             set(p, little(0), little(0)),
		"EC with an unknown curve":     {Kty: "EC", Crv: "P-384", X: p.X, Y: p.Y},
		"OKP with an unknown curve":    {Kty: "OKP", Crv: "Ed448", X: ed.X},
	}
	for name, jwk := range cases {
		t.Run(name, func(t *testing.T) {
			pub, err := importPublicJWK(t, jwk)
			assert.Error(t, err)
			assert.Nil(t, pub)
		})
	}
}

// trailingBits sets one of the two bits of the last character that encode no
// byte, so that a lenient decoder still returns the same 32 bytes.
func trailingBits(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, s[len(s)-1])
	return s[:len(s)-1] + string(alphabet[last|1])
}

// nonCanonicalEd25519 returns the encoding p + y of a point that is not of
// small order.
func nonCanonicalEd25519(t *testing.T) []byte {
	t.Helper()
	// p = 2^255 - 19, so p + y fits in 255 bits only for y < 19.
	for y := byte(2); y < 19; y++ {
		b := bytes.Repeat([]byte{0xff}, 32)
		b[0], b[31] = 0xed+y, 0x7f
		point, err := new(edwards25519.Point).SetBytes(b)
		if err == nil && new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 0 {
			return b
		}
	}
	t.Fatal("no non-canonical point found")
	return nil
}

// The id of an imported key is computed from its public key. The kid of the
// file is not used, whatever it says.
func TestJWKImportIgnoresKid(t *testing.T) {
	for name := range jwkGenerators {
		t.Run(name, func(t *testing.T) {
			kp, jwk := exportedJWK(t, name)
			for _, kid := range []string{jwk.Kid, "", "another-key", "../key"} {
				jwk.Kid = kid
				imported, err := importJWK(t, jwk)
				require.NoError(t, err)
				assert.Equal(t, kp.ID(), imported.ID(), "kid %q", kid)
			}
		})
	}
}

// Coordinates and scalars with a leading zero byte are exported at full
// length, so they still import.
func TestJWKImportLeadingZeros(t *testing.T) {
	for _, name := range []string{"secp256k1", "P-256"} {
		t.Run(name, func(t *testing.T) {
			found := 0
			for i := 0; found < 3 && i < 20000; i++ {
				kp, jwk := exportedJWK(t, name)
				if raw(t, jwk.X)[0] != 0 && raw(t, jwk.Y)[0] != 0 && raw(t, jwk.D)[0] != 0 {
					continue
				}
				found++
				imported, err := importJWK(t, jwk)
				require.NoError(t, err)
				assert.Equal(t, uncompressed(t, kp.PublicKey()), uncompressed(t, imported.PublicKey()))
				pub, err := importPublicJWK(t, jwk)
				require.NoError(t, err)
				assert.Equal(t, uncompressed(t, kp.PublicKey()), uncompressed(t, pub))
			}
			assert.Equal(t, 3, found)
		})
	}
}
