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

package did

import (
	"bytes"
	"slices"
	"time"

	"github.com/sage-x-project/sage/core/crypto"
)

// Profile is what a registry record says about its agent besides its keys.
// It is within the limits of E06-14, but it is the registrant's own text:
// nobody checked that it is true, and Endpoint need not be a URL. It is a plain
// struct that fmt and slog print as it is, so escape it in a log (00 §7.6).
type Profile struct {
	Name         string
	Description  string
	Endpoint     string
	Capabilities []byte // the free-form object as raw JSON
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Profile returns a copy of the members of the record that Evaluate accepted.
func (a Agent) Profile() Profile {
	r := a.record()
	return Profile{
		Name: r.Name, Description: r.Description, Endpoint: r.Endpoint,
		Capabilities: bytes.Clone(r.Capabilities), CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

// EligibleKey is a key of a record that is eligible under §3.1, and its place
// in the record. Eligible is not selected: a message is verified only with
// Agent.SigningKey, while the proof of an agent card may be made with any
// eligible signing key (07 §3).
type EligibleKey struct {
	position  int
	typ       KeyType
	signing   crypto.PublicKey       // nil for an X25519 key
	agreement crypto.X25519PublicKey // zero for a signing key
}

// Position returns the 1-based place of the key in the whole of keys[], the
// <n> of #key-<n> in an agent card (07 §1). A revocation moves keys, so it is
// not a stable name.
func (k EligibleKey) Position() int { return k.position }

// Type returns the registry type of the entry.
func (k EligibleKey) Type() KeyType { return k.typ }

// PublicKey returns the signing key, or nil for an X25519 key.
func (k EligibleKey) PublicKey() crypto.PublicKey { return k.signing }

// Bytes returns the canonical encoding of 01 §1, which can differ from the
// stored key_data: 32 bytes, or 65-byte uncompressed SEC1 for secp256k1.
func (k EligibleKey) Bytes() []byte {
	if k.signing != nil {
		return k.signing.Bytes()
	}
	return k.agreement.Bytes()
}

// EligibleKeys returns the eligible keys of the record in registry order. It
// checks the proof of every signing entry, at most MaxKeys, on each call.
//
// An entry that does not decode is no key and is left out. That does not
// weaken §3.1 "resolution fails": Evaluate has refused the record already if
// such an entry came before the signing key in selection order.
func (a Agent) EligibleKeys() []EligibleKey {
	var out []EligibleKey
	r := a.record()
	for i, k := range r.Keys {
		e := EligibleKey{position: i + 1, typ: k.Type}
		var err error
		switch k.Type {
		case KeyTypeECDSA:
			e.signing, err = crypto.ParsePublicKey(crypto.AlgES256K, k.KeyData)
		case KeyTypeEd25519:
			e.signing, err = crypto.ParsePublicKey(crypto.AlgEd25519, k.KeyData)
		case KeyTypeX25519:
			e.agreement, err = crypto.ParseX25519PublicKey(k.KeyData)
		default:
			continue
		}
		if err != nil || (e.signing != nil && !proven(r, k, e.signing)) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// record returns the record that Evaluate accepted. An Agent holds it behind
// two pointers, so that fmt and slog print an address instead of the
// registrant's text (00 §7.6): for a verb such as %s, fmt follows the first.
func (a Agent) record() Record {
	if a.rec == nil {
		return Record{}
	}
	return **a.rec
}

// keep copies everything of r that a resolver could still change.
func keep(r Record) **Record {
	r.Keys = slices.Clone(r.Keys)
	for i, k := range r.Keys {
		r.Keys[i].KeyData, r.Keys[i].Signature = bytes.Clone(k.KeyData), bytes.Clone(k.Signature)
	}
	r.Capabilities, r.PublicKEMKey = bytes.Clone(r.Capabilities), bytes.Clone(r.PublicKEMKey)
	p := &r
	return &p
}
