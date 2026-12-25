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
	"encoding/pem"
	"errors"
	"fmt"
	"slices"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/secret"
)

const privateKeyBytes = 32

// ErrKeyFile is returned for a file that holds no private key of the expected
// type. The error does not quote the file.
var ErrKeyFile = errors.New("not a private key of this type")

func badKey(why string) error { return fmt.Errorf("%w: %s", ErrKeyFile, why) }

// keyFile is what a file says about a key.
type keyFile struct {
	kind    file.KeyType
	private []byte
	public  []publicKey // what the file has as its public key, maybe in several places
}

// publicKey has the coordinates of a secp256k1 key, or x alone for the other
// types. A part that the file does not have is empty.
type publicKey struct {
	kind file.KeyType
	x, y []byte
}

// shorter reports whether a number in k lacks zero bytes at its start.
func (k keyFile) shorter() bool {
	numbers := [][]byte{k.private}
	for _, p := range k.public {
		numbers = append(numbers, p.x, p.y)
	}
	return slices.ContainsFunc(numbers, func(b []byte) bool { return len(b) > 0 && len(b) < privateKeyBytes })
}

// fits reports whether p does not contradict want.
func (p publicKey) fits(want publicKey) bool {
	return p.kind == want.kind && (len(p.x) == 0 || bytes.Equal(p.x, want.x)) && (len(p.y) == 0 || bytes.Equal(p.y, want.y))
}

// DecodeKey returns the private key in data as the key store takes it. The
// format is "hex", 64 digits; "jwk", also inside the {"private_key": ...} or
// the {"data": "..."} that earlier versions of sage-crypto wrote; or "pem".
//
// It refuses a key of another length or outside the range of its type, one that
// does not belong to the public key in the file, and a PEM file with two private
// keys. Other tools cut, reduce or ignore such values, and the store would then
// hold another key than the file.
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
	case want == file.KeyTypeSecp256k1 && k.shorter():
		return secret.Bytes{}, badKey("a number in it is shorter than 32 bytes. SAGE up to version 1.5.2 left out zero bytes at the start; the key is not lost, put them back and encode the number again")
	case len(k.private) != privateKeyBytes:
		return secret.Bytes{}, badKey(fmt.Sprintf("it has %d bytes instead of %d", len(k.private), privateKeyBytes))
	}
	key := secret.From(k.private)
	public, err := publicKeyOf(want, key)
	if err != nil {
		key.Destroy()
		return secret.Bytes{}, badKey("it is out of range")
	}
	if slices.ContainsFunc(k.public, func(p publicKey) bool { return !p.fits(public) }) {
		key.Destroy()
		return secret.Bytes{}, badKey("the public key in the file belongs to another one")
	}
	return key, nil
}

func publicKeyOf(k file.KeyType, key secret.Bytes) (publicKey, error) {
	switch k {
	case file.KeyTypeEd25519:
		s, err := crypto.NewEd25519Signer(key)
		if err != nil {
			return publicKey{}, err
		}
		return publicKey{kind: k, x: s.Public().Bytes()}, nil
	case file.KeyTypeSecp256k1:
		s, err := crypto.NewSecp256k1Signer(key)
		if err != nil {
			return publicKey{}, err
		}
		return point(s.Public().Bytes()[1:]), nil // after the 4 of the uncompressed form
	case file.KeyTypeX25519:
		s, err := crypto.NewX25519KEMKey(key)
		if err != nil {
			return publicKey{}, err
		}
		public := s.Public()
		return publicKey{kind: k, x: public[:]}, nil
	}
	return publicKey{}, file.ErrKeyType
}

// point splits x and y of a secp256k1 key.
func point(b []byte) publicKey {
	return publicKey{kind: file.KeyTypeSecp256k1, x: b[:len(b)/2], y: b[len(b)/2:]}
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
	jwk, err := object(data)
	if err != nil {
		return keyFile{}, err
	}
	var public []publicKey
	// A file that is a JWK itself is the key, whatever other members it has.
	if _, ok := jwk.Get("kty"); !ok {
		whole := jwk
		if private, ok := whole.Get("private_key"); ok { // generate --format jwk
			jwk = private
			if other, ok := whole.Get("public_key"); ok {
				p, _, err := decodeMembers(other)
				if err != nil {
					return keyFile{}, err
				}
				public = append(public, p)
			}
		} else if stored, ok := whole.Get("data"); ok { // generate --format storage
			text, _ := stored.Str()
			if jwk, err = object([]byte(text)); err != nil {
				return keyFile{}, err
			}
		}
	}
	own, private, err := decodeMembers(jwk)
	if err != nil {
		return keyFile{}, err
	}
	if len(private) == 0 {
		return keyFile{}, badKey("the JWK has no private key")
	}
	return keyFile{kind: own.kind, private: private, public: append(public, own)}, nil
}

// object reads a JSON object. Names count exactly as they are written, and a
// name that is there twice, also in another case, is an error: encoding/json
// would take the last one, and other tools the first one.
func object(data []byte) (jcs.Value, error) {
	limits := jcs.SignedLimits()
	limits.Numbers = true // a JWK can have members of other tools
	v, err := jcs.Parse(data, limits)
	if err != nil || v.Kind() != jcs.KindObject {
		return jcs.Value{}, badKey("it is not a JWK, or it names a member twice")
	}
	return v, nil
}

// decodeMembers returns the public and the private key of a JWK, as far as it
// has them.
func decodeMembers(jwk jcs.Value) (public publicKey, private []byte, err error) {
	member := func(name string) string {
		v, ok := jwk.Get(name)
		s, isText := v.Str()
		if ok && !isText && err == nil {
			err = badKey("a member of the JWK is not a text")
		}
		return s
	}
	public.kind = map[string]file.KeyType{
		"OKP Ed25519": file.KeyTypeEd25519, "OKP X25519": file.KeyTypeX25519, "EC secp256k1": file.KeyTypeSecp256k1,
	}[member("kty")+" "+member("crv")]
	number := func(name string) []byte {
		b, wrong := base64.RawURLEncoding.Strict().DecodeString(member(name))
		if wrong != nil && err == nil {
			err = badKey("a member of the JWK is not in base64url")
		}
		return b
	}
	public.x, public.y, private = number("x"), number("y"), number("d")
	if err != nil {
		clear(private)
		return publicKey{}, nil, err
	}
	return public, private, nil
}

// decodePEM reads PKCS #8 for Ed25519, and the form that earlier versions of
// sage-crypto wrote for secp256k1: the 32 bytes and a header. The file can have
// the public key as well, as those versions wrote it.
func decodePEM(data []byte) (keyFile, error) {
	var k keyFile
	blocks := 0
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		blocks++
		one, err := decodeBlock(block)
		if err == nil && len(one.private) > 0 && len(k.private) > 0 {
			err = badKey("the PEM file has more than one private key")
		}
		if err != nil {
			clear(one.private)
			clear(k.private)
			return keyFile{}, err
		}
		if len(one.private) > 0 {
			k.kind, k.private = one.kind, one.private
		}
		k.public = append(k.public, one.public...)
	}
	switch {
	case blocks != bytes.Count(data, []byte("-----BEGIN ")), blocks != bytes.Count(data, []byte("-----END ")):
		// pem.Decode goes on after a damaged one.
		clear(k.private)
		return keyFile{}, badKey("a part of the PEM file is damaged")
	case len(k.private) == 0:
		return keyFile{}, badKey("the PEM file has no private key")
	}
	return k, nil
}

func decodeBlock(block *pem.Block) (keyFile, error) {
	curve := block.Headers["Curve"]
	switch {
	case block.Headers["Proc-Type"] != "":
		return keyFile{}, badKey("the PEM file is encrypted")
	case block.Type == "EC PRIVATE KEY" && curve == "secp256k1":
		return keyFile{kind: file.KeyTypeSecp256k1, private: block.Bytes}, nil
	case block.Type == "PUBLIC KEY" && curve == "secp256k1":
		return keyFile{public: []publicKey{point(block.Bytes)}}, nil
	case block.Type == "PUBLIC KEY":
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		ed, ok := parsed.(ed25519.PublicKey)
		if err != nil || !ok {
			return keyFile{}, badKey("the public key in the PEM file is of another type")
		}
		return keyFile{public: []publicKey{{kind: file.KeyTypeEd25519, x: ed}}}, nil
	case block.Type != "PRIVATE KEY":
		return keyFile{}, badKey("the PEM file has another kind of content")
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	ed, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return keyFile{}, badKey("it is not an ed25519 key in PKCS #8")
	}
	k := keyFile{kind: file.KeyTypeEd25519, private: ed.Seed()}
	if x := publicPart(block.Bytes); len(x) > 0 {
		k.public = []publicKey{{kind: file.KeyTypeEd25519, x: x}}
	}
	return k, nil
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
