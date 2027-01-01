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
// nobody checked that it is true, it can hold control characters and markup,
// and Endpoint need not be a URL. It is a plain struct that fmt and slog print
// as it is, so escape it before showing or logging it (00 §7.6).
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
// in the record. Eligible is not selected. A message is verified only with
// Agent.SigningKey, and the only source of the KEM key is Agent.KEMKey: an
// X25519 key that is listed here can be one that the owner has replaced
// (E04-02).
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

// EligibleKeys returns the eligible keys of the record in registry order, for
// the publicKey list of an agent card (07 §1). Do not take the KEM key from
// it: that is Agent.KEMKey, or none (E04-02). It checks the proof of every
// signing entry, at most MaxKeys, on each call.
//
// An entry that does not decode is no key and is left out. That does not
// weaken §3.1 "resolution fails": Evaluate has refused the record already if
// such an entry came before the signing key in selection order.
func (a Agent) EligibleKeys() []EligibleKey {
	var out []EligibleKey
	r := a.record()
	for i, k := range r.Keys {
		e, ok := decodeKey(k)
		if !ok || (e.signing != nil && !proven(r, k, e.signing)) {
			continue
		}
		e.position = i + 1
		out = append(out, e)
	}
	return out
}

// HasEligibleKey reports whether pub is an eligible signing key of the record,
// which is what the proof key of an agent card must be (07 §3 step 5). It
// compares before it checks a proof, so a key that the record does not list
// costs none: anyone can name any agent in a card signed with their own key.
func (a Agent) HasEligibleKey(pub crypto.PublicKey) bool {
	if pub == nil {
		return false
	}
	r := a.record()
	return slices.ContainsFunc(r.Keys, func(k Key) bool {
		e, ok := decodeKey(k)
		return ok && pub.Equal(e.signing) && proven(r, k, e.signing)
	})
}

// decodeKey returns the key of an entry, whose proof is not checked, or false
// when the entry does not decode or has an unknown type.
func decodeKey(k Key) (EligibleKey, bool) {
	e := EligibleKey{typ: k.Type}
	var err error
	switch k.Type {
	case KeyTypeECDSA:
		e.signing, err = crypto.ParsePublicKey(crypto.AlgES256K, k.KeyData)
	case KeyTypeEd25519:
		e.signing, err = crypto.ParsePublicKey(crypto.AlgEd25519, k.KeyData)
	case KeyTypeX25519:
		e.agreement, err = crypto.ParseX25519PublicKey(k.KeyData)
	default:
		return EligibleKey{}, false
	}
	return e, err == nil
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

// keep copies everything of r that a resolver could still change. The
// dedicated KEM field is left out: Evaluate has read it, and nothing else may
// take it for the KEM key (E04-02).
func keep(r Record) **Record {
	r.Keys = slices.Clone(r.Keys)
	for i, k := range r.Keys {
		r.Keys[i].KeyData, r.Keys[i].Signature = bytes.Clone(k.KeyData), bytes.Clone(k.Signature)
	}
	r.Capabilities, r.PublicKEMKey = bytes.Clone(r.Capabilities), nil
	p := &r
	return &p
}
