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
	"context"
	"crypto/sha256"
	"encoding/hex"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/secret"
)

// ID names a key: whose it is and what it is for. The store has at most one
// key for each ID. It compares DIDs in their canonical form (E06-04).
type ID struct {
	DID  did.DID
	Role Role
}

// Role is what a key is for.
type Role uint8

// Roles, with the key types that each allows.
const (
	RoleUnknown    Role = iota
	RoleSigning         // the agent's messages, cards and proofs of possession; Ed25519 or secp256k1
	RoleKEM             // the static key of the HPKE responder; X25519
	RoleRegistryTx      // the transactions to the registry; secp256k1
)

// String returns the name of the role in the files.
func (r Role) String() string {
	switch r {
	case RoleSigning:
		return "signing"
	case RoleKEM:
		return "kem"
	case RoleRegistryTx:
		return "registry-tx"
	default:
		return "unknown"
	}
}

func parseRole(s string) Role {
	for _, r := range []Role{RoleSigning, RoleKEM, RoleRegistryTx} {
		if s == r.String() {
			return r
		}
	}
	return RoleUnknown
}

func (r Role) allows(k KeyType) bool {
	switch r {
	case RoleSigning:
		// A P-256 key is not allowed: no did:sage record can publish one
		// (01-crypto.md §1), so no peer could verify its signatures.
		return k == KeyTypeEd25519 || k == KeyTypeSecp256k1
	case RoleKEM:
		return k == KeyTypeX25519
	case RoleRegistryTx:
		return k == KeyTypeSecp256k1
	default:
		return false
	}
}

// KeyType is a key type that a did:sage record can carry (01-crypto.md §1).
type KeyType uint8

// Key types.
const (
	KeyTypeUnknown KeyType = iota
	KeyTypeEd25519
	KeyTypeSecp256k1
	KeyTypeX25519
)

// String returns the name of the key type in the files.
func (k KeyType) String() string {
	switch k {
	case KeyTypeEd25519:
		return "ed25519"
	case KeyTypeSecp256k1:
		return "secp256k1"
	case KeyTypeX25519:
		return "x25519"
	default:
		return "unknown"
	}
}

func parseKeyType(s string) KeyType {
	for _, k := range []KeyType{KeyTypeEd25519, KeyTypeSecp256k1, KeyTypeX25519} {
		if s == k.String() {
			return k
		}
	}
	return KeyTypeUnknown
}

func (id ID) check() error {
	if id.DID.IsZero() || id.Role == RoleUnknown || id.Role > RoleRegistryTx {
		return ErrID
	}
	// The canonical form of a DID with an alias can be over the limit of
	// E06-03. The header could not be read back then.
	if len(id.DID.String()) > did.MaxDIDBytes {
		return ErrID
	}
	return nil
}

const (
	entrySuffix = ".sagekey"
	nameDigits  = 2 * sha256.Size
)

// fileName is a hash, so its length and its characters do not depend on the
// DID: no DID reaches another directory or a reserved name, and two that
// differ only in case stay apart on a file system that ignores case.
func (id ID) fileName() string {
	sum := sha256.Sum256([]byte("sage-keystore file name\x00" + id.Role.String() + "\x00" + id.DID.String()))
	return hex.EncodeToString(sum[:]) + entrySuffix
}

// roleSigner keeps a key to the purposes of its role.
type roleSigner struct {
	crypto.Signer
	role Role
}

// Sign lets the key of the registry transactions sign no message, and a
// message key nothing else. The core of this version has no purpose for a
// transaction, and its signers refuse one they do not know; the key works
// once the core defines it (W-035).
func (s roleSigner) Sign(ctx context.Context, p crypto.Purpose, msg []byte) (crypto.Signature, error) {
	if isMessage(p) != (s.role == RoleSigning) {
		return crypto.Signature{}, crypto.ErrPurpose
	}
	return s.Signer.Sign(ctx, p, msg)
}

func isMessage(p crypto.Purpose) bool {
	switch p {
	case crypto.PurposeHTTPRequest, crypto.PurposeHTTPResponse, crypto.PurposeWireRequest, crypto.PurposeWireResponse,
		crypto.PurposeHPKEResponse, crypto.PurposeCardProof, crypto.PurposePoP:
		return true
	default:
		return false
	}
}

func newSigner(k KeyType, key secret.Bytes) (crypto.Signer, error) {
	switch k {
	case KeyTypeEd25519:
		return crypto.NewEd25519Signer(key)
	case KeyTypeSecp256k1:
		return crypto.NewSecp256k1Signer(key)
	default:
		return nil, ErrKeyType
	}
}

// publicKey returns the canonical public key of a private key, or the error
// of the core if key is not valid.
func publicKey(k KeyType, key secret.Bytes) ([]byte, error) {
	if k == KeyTypeX25519 {
		kem, err := crypto.NewX25519KEMKey(key)
		if err != nil {
			return nil, err
		}
		public := kem.Public()
		return public[:], nil
	}
	signer, err := newSigner(k, key)
	if err != nil {
		return nil, err
	}
	return signer.Public().Bytes(), nil
}
