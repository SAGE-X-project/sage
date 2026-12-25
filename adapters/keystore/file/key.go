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
	"strings"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/secret"
)

// ID names a key: whose it is, what it is for and, if there are several, which
// of them. The store has at most one key for each ID. It compares DIDs in
// their canonical form (E06-04).
type ID struct {
	DID  did.DID
	Role Role

	// Name tells the keys of one DID and role apart: up to 32 of the
	// characters a-z, 0-9 and "-", or empty. The host picks it, such as
	// "2027-01". Do not use the KeyID, which is for logs only (E01-13).
	//
	// It makes rotation possible. Create the new key under another name,
	// register it, and wait until the registry lists it. Then revoke the old
	// key there. Peers may use a record for 300 s (06-did-sage.md §3), so
	// delete the old entry only after that. A listed key is not yet a used
	// one: a peer takes a single signing key and a single KEM key from a
	// record (§3.1), which can be the old one until it is revoked.
	//
	// None of this works for RoleRegistryTx, whose account owns the agent.
	Name string
}

// Role is what a key is for.
type Role uint8

// Roles, with the key types that each allows.
const (
	RoleUnknown Role = iota
	RoleSigning      // the agent's messages, cards and proofs of possession; Ed25519 or secp256k1
	RoleKEM          // the static key of the HPKE responder; X25519

	// RoleRegistryTx is for the transactions to the registry; secp256k1. Its
	// handle signs with crypto.PurposeRegistryTx only, but whoever holds the
	// handle can spend everything in the account of the key: neither the
	// store nor the core looks at the chain, the recipient or the value. The
	// core only checks the first byte, the transaction type.
	RoleRegistryTx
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
	if len(id.Name) > 32 || strings.Trim(id.Name, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return ErrID
	}
	return nil
}

const (
	entrySuffix = ".sagekey"
	nameDigits  = 2 * sha256.Size
)

// fileName is a hash, so its length and its characters do not depend on the
// ID: none reaches another directory or a reserved name, and two DIDs that
// differ only in case stay apart on a file system that ignores case.
func (id ID) fileName() string {
	sum := sha256.Sum256([]byte("sage-keystore file name\x00" + id.Role.String() + "\x00" + id.Name + "\x00" + id.DID.String()))
	return hex.EncodeToString(sum[:]) + entrySuffix
}

// roleSigner keeps a key to the purposes of its role.
type roleSigner struct {
	crypto.Signer
	role Role
}

// Sign refuses every purpose that is not listed for the role.
func (s roleSigner) Sign(ctx context.Context, p crypto.Purpose, msg []byte) (crypto.Signature, error) {
	if !s.role.signs(p) {
		return crypto.Signature{}, crypto.ErrPurpose
	}
	return s.Signer.Sign(ctx, p, msg)
}

// signs reports whether a key of the role r signs for p. A purpose that the
// core adds belongs to no role until it is listed here.
func (r Role) signs(p crypto.Purpose) bool {
	switch p {
	case crypto.PurposeHTTPRequest, crypto.PurposeHTTPResponse, crypto.PurposeWireRequest, crypto.PurposeWireResponse,
		crypto.PurposeHPKEResponse, crypto.PurposeCardProof, crypto.PurposePoP:
		return r == RoleSigning
	case crypto.PurposeRegistryTx:
		return r == RoleRegistryTx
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
