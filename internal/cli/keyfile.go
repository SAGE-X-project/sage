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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/core/secret"
	legacy "github.com/sage-x-project/sage/pkg/agent/crypto"
	"github.com/sage-x-project/sage/pkg/agent/crypto/formats"
)

const privateKeyBytes = 32

// ErrKeyFile is returned for a file that holds no private key of the expected
// type. The error does not quote the file.
var ErrKeyFile = errors.New("not a private key of this type")

// DecodeKey returns the private key in data as the key store takes it. The
// format is "hex", 64 digits; "jwk", also inside the {"private_key": ...} or
// the {"data": "..."} that earlier versions of sage-crypto wrote; or "pem".
func DecodeKey(data []byte, format string, want file.KeyType) (secret.Bytes, error) {
	switch format {
	case "hex":
		return decodeHex(data)
	case "jwk":
		var old struct {
			PrivateKey json.RawMessage `json:"private_key"` // generate --format jwk
			Data       string          `json:"data"`        // generate --format storage
		}
		if json.Unmarshal(data, &old) == nil {
			switch {
			case len(old.PrivateKey) > 0:
				data = old.PrivateKey
			case old.Data != "":
				data = []byte(old.Data)
			}
		}
		return decodeLegacy(formats.NewJWKImporter(), data, legacy.KeyFormatJWK, want)
	case "pem":
		return decodeLegacy(formats.NewPEMImporter(), data, legacy.KeyFormatPEM, want)
	}
	return secret.Bytes{}, fmt.Errorf("format %q: use hex, jwk or pem", format)
}

func decodeHex(data []byte) (secret.Bytes, error) {
	digits := bytes.TrimPrefix(bytes.TrimSpace(data), []byte("0x"))
	raw := make([]byte, privateKeyBytes)
	defer clear(raw)
	if len(digits) != 2*privateKeyBytes {
		return secret.Bytes{}, fmt.Errorf("%w: a key in hex has 64 digits", ErrKeyFile)
	}
	if _, err := hex.Decode(raw, digits); err != nil {
		return secret.Bytes{}, fmt.Errorf("%w: a key in hex has 64 digits", ErrKeyFile)
	}
	return secret.From(raw), nil
}

func decodeLegacy(i legacy.KeyImporter, data []byte, format legacy.KeyFormat, want file.KeyType) (secret.Bytes, error) {
	pair, err := i.Import(data, format)
	if err != nil {
		return secret.Bytes{}, fmt.Errorf("%w: %w", ErrKeyFile, err)
	}
	var got file.KeyType
	var raw []byte
	switch k := pair.PrivateKey().(type) {
	case ed25519.PrivateKey:
		got, raw = file.KeyTypeEd25519, k.Seed()
	case *ecdsa.PrivateKey:
		// The importers also read P-256 and RSA, which no agent key has.
		if pair.Type() == legacy.KeyTypeSecp256k1 {
			got, raw = file.KeyTypeSecp256k1, k.D.FillBytes(make([]byte, privateKeyBytes)) //nolint:staticcheck // PrivateKey.Bytes has no secp256k1
		}
	case *ecdh.PrivateKey:
		if k.Curve() == ecdh.X25519() {
			got, raw = file.KeyTypeX25519, k.Bytes()
		}
	}
	defer clear(raw)
	if len(raw) != privateKeyBytes || got != want {
		return secret.Bytes{}, fmt.Errorf("%w: want %s", ErrKeyFile, want)
	}
	return secret.From(raw), nil
}
