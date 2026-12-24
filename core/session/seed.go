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

package session

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"

	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
)

// DeriveSeed is 05 §1.2, the seed from an external 32-byte secret for local
// use: salt = SHA-256(label || ctxID || lo || hi) over the two ephemeral
// public keys sorted as byte strings, seed = HKDF-Extract(SHA-256,
// sharedSecret, salt). It returns the seed and sid = base64url-raw(
// SHA-256(label || seed)[0:16]). No protocol uses this path between peers.
//
// The label must not be empty and must not be one of the labels that are
// not part of 0.9.0-draft.1.1, "sage/hpke v1" and "a2a/handshake v1"
// (E05-02); both are rejected with reason parameters.
func DeriveSeed(sharedSecret secret.Bytes, ctxID string, ephA, ephB []byte, label string) (secret.Bytes, string, error) {
	if err := checkLabel(label); err != nil {
		return secret.Bytes{}, "", err
	}
	if sharedSecret.Len() != 32 {
		return secret.Bytes{}, "", ErrSeed
	}
	lo, hi := ephA, ephB
	if bytes.Compare(lo, hi) > 0 {
		lo, hi = hi, lo
	}
	h := sha256.New()
	h.Write([]byte(label))
	h.Write([]byte(ctxID))
	h.Write(lo)
	h.Write(hi)
	salt := h.Sum(nil)
	var seed secret.Bytes
	var sid string
	err := sharedSecret.Use(func(ss []byte) error {
		prk, err := hkdf.Extract(sha256.New, ss, salt)
		if err != nil {
			return err
		}
		seed = secret.From(prk)
		sid = SessionID(label, prk)
		clear(prk)
		return nil
	})
	return seed, sid, err
}

// checkLabel rejects an empty label and the labels that are not part of
// 0.9.0-draft.1.1 (E05-02) with reason parameters.
func checkLabel(label string) error {
	switch label {
	case "", "sage/hpke v1", "a2a/handshake v1":
		return reject(obs.ReasonParameters, "label is empty or not part of 0.9.0-draft.1.1")
	}
	return nil
}
