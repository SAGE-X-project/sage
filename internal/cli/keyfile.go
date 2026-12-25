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
	"crypto/ed25519"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/secret"
)

const privateKeyBytes = 32

// ErrKeyFile is returned for a file that holds no private key of the expected
// type. The error does not quote the file.
var ErrKeyFile = errors.New("not a private key of this type")

func badKey(why string) error { return fmt.Errorf("%w: %s", ErrKeyFile, why) }

// keyFile is what a file says about a key. x and y are the public key next to
// the private one, or empty: the coordinates of a secp256k1 key, and x alone
// for the other types.
type keyFile struct {
	kind          file.KeyType
	private, x, y []byte
}

// DecodeKey returns the private key in data as the key store takes it. The
// format is "hex", 64 digits; "jwk", also inside the {"private_key": ...} or
// the {"data": "..."} that earlier versions of sage-crypto wrote; or "pem".
//
// It refuses a key of another length or outside the range of its type and one
// that does not belong to the public key in the file. Other tools cut, reduce
// or ignore such values, and the store would then hold another key than the
// file.
func DecodeKey(data []byte, format string, want file.KeyType) (secret.Bytes, error) {
	var k keyFile
	var err error
	switch format {
	case "hex":
		k, err = decodeHex(data, want)
	case "jwk":
		k, err = decodeJWK(data)
	case "pem":
		k, err = decodePEM(data)
	default:
		return secret.Bytes{}, fmt.Errorf("format %q: use hex, jwk or pem", format)
	}
	defer clear(k.private)
	switch {
	case err != nil:
		return secret.Bytes{}, err
	case k.kind != want:
		return secret.Bytes{}, badKey("want " + want.String())
	case want == file.KeyTypeSecp256k1 && slices.ContainsFunc([][]byte{k.private, k.x, k.y}, func(b []byte) bool { return len(b) > 0 && len(b) < privateKeyBytes }):
		return secret.Bytes{}, badKey("a number in it is shorter than 32 bytes. SAGE up to version 1.5.2 left out zero bytes at the start; the key is not lost, put them back and encode the number again")
	case len(k.private) != privateKeyBytes:
		return secret.Bytes{}, badKey(fmt.Sprintf("it has %d bytes instead of %d", len(k.private), privateKeyBytes))
	}
	key := secret.From(k.private)
	x, y, err := publicKey(want, key)
	switch {
	case err != nil:
		key.Destroy()
		return secret.Bytes{}, badKey("it is out of range")
	case len(k.x) > 0 && !bytes.Equal(k.x, x), len(k.y) > 0 && !bytes.Equal(k.y, y):
		key.Destroy()
		return secret.Bytes{}, badKey("the public key in the file belongs to another one")
	}
	return key, nil
}

// publicKey returns the public key of key in the parts of keyFile.
func publicKey(k file.KeyType, key secret.Bytes) (x, y []byte, err error) {
	switch k {
	case file.KeyTypeEd25519:
		s, err := crypto.NewEd25519Signer(key)
		if err != nil {
			return nil, nil, err
		}
		return s.Public().Bytes(), nil, nil
	case file.KeyTypeSecp256k1:
		s, err := crypto.NewSecp256k1Signer(key)
		if err != nil {
			return nil, nil, err
		}
		point := s.Public().Bytes()[1:] // after the 4 of the uncompressed form
		return point[:len(point)/2], point[len(point)/2:], nil
	case file.KeyTypeX25519:
		s, err := crypto.NewX25519KEMKey(key)
		if err != nil {
			return nil, nil, err
		}
		public := s.Public()
		return public[:], nil, nil
	}
	return nil, nil, file.ErrKeyType
}

// decodeHex takes the type from the caller, as the digits do not have it.
func decodeHex(data []byte, want file.KeyType) (keyFile, error) {
	digits := bytes.TrimPrefix(bytes.TrimSpace(data), []byte("0x"))
	raw := make([]byte, hex.DecodedLen(len(digits)))
	if _, err := hex.Decode(raw, digits); err != nil || len(digits) != 2*privateKeyBytes {
		clear(raw)
		return keyFile{}, badKey("a key in hex has 64 digits")
	}
	return keyFile{kind: want, private: raw}, nil
}

func decodeJWK(data []byte) (keyFile, error) {
	var old struct {
		Kty        string          `json:"kty"`
		PrivateKey json.RawMessage `json:"private_key"` // generate --format jwk
		Data       string          `json:"data"`        // generate --format storage
	}
	// A file that is a JWK itself is the key, whatever other members it has.
	if json.Unmarshal(data, &old) == nil && old.Kty == "" {
		switch {
		case len(old.PrivateKey) > 0:
			data = old.PrivateKey
		case old.Data != "":
			data = []byte(old.Data)
		}
	}
	var jwk struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		D   string `json:"d"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	if json.Unmarshal(data, &jwk) != nil {
		return keyFile{}, badKey("it is not a JWK")
	}
	if jwk.D == "" {
		return keyFile{}, badKey("the JWK has no private key")
	}
	k := keyFile{kind: map[string]file.KeyType{
		"OKP Ed25519": file.KeyTypeEd25519, "OKP X25519": file.KeyTypeX25519, "EC secp256k1": file.KeyTypeSecp256k1,
	}[jwk.Kty+" "+jwk.Crv]}
	for _, m := range []struct {
		text string
		to   *[]byte
	}{{jwk.D, &k.private}, {jwk.X, &k.x}, {jwk.Y, &k.y}} {
		var err error
		if *m.to, err = base64.RawURLEncoding.Strict().DecodeString(m.text); err != nil {
			clear(k.private)
			return keyFile{}, badKey("a member of the JWK is not in base64url")
		}
	}
	return k, nil
}

// decodePEM reads PKCS #8 for Ed25519, and the form that earlier versions of
// sage-crypto wrote for secp256k1: the 32 bytes and a header.
func decodePEM(data []byte) (keyFile, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return keyFile{}, badKey("it is not a PEM file")
	}
	if block.Type == "EC PRIVATE KEY" && block.Headers["Curve"] == "secp256k1" {
		return keyFile{kind: file.KeyTypeSecp256k1, private: block.Bytes}, nil
	}
	defer clear(block.Bytes)
	if block.Type != "PRIVATE KEY" {
		return keyFile{}, badKey("the PEM file has another kind of content")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return keyFile{}, badKey("it is not a private key in PKCS #8")
	}
	if ed, ok := parsed.(ed25519.PrivateKey); ok {
		return keyFile{kind: file.KeyTypeEd25519, private: ed.Seed(), x: publicPart(block.Bytes)}, nil
	}
	return keyFile{}, nil // of another type
}

// publicPart returns the public key that a PKCS #8 file can have after the
// private one (RFC 5958), which crypto/x509 ignores.
func publicPart(der []byte) []byte {
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		return nil
	}
	for rest := outer.Bytes; len(rest) > 0; {
		var e asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &e); err != nil {
			return nil
		}
		if e.Class == asn1.ClassContextSpecific && e.Tag == 1 && len(e.Bytes) > 0 {
			return bytes.Clone(e.Bytes[1:]) // after the number of unused bits
		}
	}
	return nil
}
