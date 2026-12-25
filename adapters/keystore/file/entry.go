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
	"strconv"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/secret"
)

const (
	keySize        = 32 // every key type of the store
	saltSize       = 16
	nonceSize      = chacha20poly1305.NonceSizeX
	ciphertextSize = keySize + chacha20poly1305.Overhead

	// maxEntrySize bounds a file. The largest entry has less than half of it.
	maxEntrySize = 2048
)

// kdfParams are the parameters of Argon2id.
type kdfParams struct {
	passes    uint32
	memoryKiB uint32
	lanes     uint8
}

// defaultKDF returns the second recommended option of RFC 9106 §4: 3 passes
// over 64 MiB in 4 lanes, with a salt of 128 bits and a key of 256 bits. The
// first one takes 2 GiB for each key, which a host in a small container does
// not have.
func defaultKDF() kdfParams { return kdfParams{passes: 3, memoryKiB: 64 << 10, lanes: 4} }

// header is everything in an entry except the ciphertext.
type header struct {
	id        ID
	keyType   KeyType
	publicKey []byte
	kdf       kdfParams
	salt      []byte
	nonce     []byte
}

// encode returns the one encoding of an entry: a JSON object of strings,
// sorted by name, without spaces. Without a ciphertext it returns the
// associated data, which is the same object without that member.
func (h header) encode(ciphertext []byte) []byte {
	members := map[string]string{
		"format":         "sage-keystore-1",
		"did":            h.id.DID.String(),
		"role":           h.id.Role.String(),
		"name":           h.id.Name,
		"key_type":       h.keyType.String(),
		"public_key":     hex.EncodeToString(h.publicKey),
		"kdf":            "argon2id",
		"kdf_passes":     strconv.FormatUint(uint64(h.kdf.passes), 10),
		"kdf_memory_kib": strconv.FormatUint(uint64(h.kdf.memoryKiB), 10),
		"kdf_lanes":      strconv.FormatUint(uint64(h.kdf.lanes), 10),
		"salt":           hex.EncodeToString(h.salt),
		"cipher":         "xchacha20-poly1305",
		"nonce":          hex.EncodeToString(h.nonce),
	}
	if ciphertext != nil {
		members["ciphertext"] = hex.EncodeToString(ciphertext)
	}
	b, _ := json.Marshal(members) // a map of strings always encodes
	return b
}

// decode reads an entry that was written with the parameters k. It returns
// ErrFormat unless data is exactly what encode returns for the result. That
// one comparison refuses an unknown, missing, repeated or reordered member,
// another version, cipher or KDF, and every second way to write a value. It
// also means that parameters from a file are never used: others than k do
// not get past it. A version that raises them has to accept a list.
func decode(data []byte, k kdfParams) (header, []byte, error) {
	v, err := jcs.Parse(data, jcs.Limits{MaxBytes: maxEntrySize, MaxDepth: 1, MaxEntries: 32})
	if err != nil {
		return header{}, nil, ErrFormat
	}
	text := func(name string) string {
		member, _ := v.Get(name)
		s, _ := member.Str()
		return s
	}
	// A value that does not decode here does not encode to the same text.
	binary := func(name string) []byte {
		b, _ := hex.DecodeString(text(name))
		return b
	}
	d, err := did.Parse(text("did"))
	if err != nil {
		return header{}, nil, ErrFormat
	}
	h := header{
		id:        ID{DID: d, Role: parseRole(text("role")), Name: text("name")},
		keyType:   parseKeyType(text("key_type")),
		publicKey: binary("public_key"),
		kdf:       k,
		salt:      binary("salt"),
		nonce:     binary("nonce"),
	}
	ciphertext := binary("ciphertext")
	if h.id.check() != nil || !h.id.Role.allows(h.keyType) || len(h.publicKey) != publicKeySize(h.keyType) ||
		len(h.salt) != saltSize || len(h.nonce) != nonceSize || len(ciphertext) != ciphertextSize ||
		!bytes.Equal(h.encode(ciphertext), data) {
		return header{}, nil, ErrFormat
	}
	return h, ciphertext, nil
}

func publicKeySize(k KeyType) int {
	if k == KeyTypeSecp256k1 {
		return 65
	}
	return 32
}

// seal encrypts key under the passphrase, with h as the associated data.
func (s *Store) seal(h header, key, passphrase secret.Bytes) ([]byte, error) {
	kek, err := s.derive(h, passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return nil, fail(err)
	}
	var ciphertext []byte
	err = key.Use(func(b []byte) error {
		ciphertext = aead.Seal(nil, h.nonce, b, h.encode(nil))
		return nil
	})
	return ciphertext, err
}

// unseal decrypts an entry and checks that the key is the one that its
// header names.
func (s *Store) unseal(h header, ciphertext []byte, passphrase secret.Bytes) (secret.Bytes, error) {
	kek, err := s.derive(h, passphrase)
	if err != nil {
		return secret.Bytes{}, err
	}
	defer clear(kek)
	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return secret.Bytes{}, fail(err)
	}
	b, err := aead.Open(nil, h.nonce, ciphertext, h.encode(nil))
	if err != nil {
		return secret.Bytes{}, ErrDecrypt
	}
	defer clear(b)
	key := secret.From(b)
	public, err := publicKey(h.keyType, key)
	if err != nil || !bytes.Equal(public, h.publicKey) {
		key.Destroy()
		return secret.Bytes{}, ErrMismatch
	}
	return key, nil
}

// derive returns the key that encrypts an entry. The caller clears it. Both
// directions go through it, so no entry is written or read with an empty
// passphrase: secret.Bytes holds none, and Use fails.
func (s *Store) derive(h header, passphrase secret.Bytes) ([]byte, error) {
	s.deriving.Lock()
	defer s.deriving.Unlock()
	var kek []byte
	err := passphrase.Use(func(b []byte) error {
		kek = argon2.IDKey(b, h.salt, h.kdf.passes, h.kdf.memoryKiB, h.kdf.lanes, chacha20poly1305.KeySize)
		return nil
	})
	if err != nil {
		return nil, ErrPassphrase
	}
	return kek, nil
}
