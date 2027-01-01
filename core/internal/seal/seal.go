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

// Package seal makes the values that say what a verifier of the core
// established. Only packages of the core can import it, so a host can read a
// Provenance but cannot make one (design §4.3, DP-2.5).
package seal

import (
	"time"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
)

// Claims is what a verifier puts into a Provenance.
type Claims struct {
	Signer     did.DID
	Key        crypto.PublicKey
	Recipient  did.DID
	Created    time.Time
	VerifiedAt time.Time
	Digest     [32]byte
}

// Provenance says who signed a verified message, with which key and when. It
// says nothing about whether the content is true or safe to act on. The zero
// value belongs to no message.
type Provenance struct{ c Claims }

// New makes a Provenance. Only a verifier calls it, after its last check.
func New(c Claims) Provenance { return Provenance{c: c} }

// Signer returns the DID whose registered key verified the signature.
func (p Provenance) Signer() did.DID { return p.c.Signer }

// KeyID returns the id of that key, for logs only (01 §4, E01-13).
func (p Provenance) KeyID() crypto.KeyID { return crypto.KeyIDOf(p.c.Key) }

// Key returns that key, or nil for the zero value. It is a function of this
// package and no method, so a host that gets a Provenance gets no key with it.
func Key(p Provenance) crypto.PublicKey { return p.c.Key }

// Alg returns the algorithm of that key.
func (p Provenance) Alg() crypto.Alg {
	if p.c.Key == nil {
		return crypto.AlgUnknown
	}
	return p.c.Key.Alg()
}

// Recipient returns the DID the message is addressed to, or the zero DID for
// a format that carries none (03).
func (p Provenance) Recipient() did.DID { return p.c.Recipient }

// Created returns the time the signer asserts, which passed the freshness
// check.
func (p Provenance) Created() time.Time { return p.c.Created }

// VerifiedAt returns the verifier's time of the verification.
func (p Provenance) VerifiedAt() time.Time { return p.c.VerifiedAt }

// Digest returns SHA-256 of the exact bytes that were signed.
func (p Provenance) Digest() [32]byte { return p.c.Digest }
