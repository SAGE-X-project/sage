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

package handshake

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/subtle"
	"errors"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
)

// Encapsulate is step 1 of 04 §3 at the initiator: HPKE in base mode to the
// KEM key of the responder. enc is what it sends, and the exporter is one of
// the two secrets of the seed.
func Encapsulate(to crypto.X25519PublicKey, n Names) (enc [32]byte, exporter secret.Bytes, err error) {
	pub, err := ecdh.X25519().NewPublicKey(to.Bytes())
	if err != nil {
		return enc, exporter, reject(obs.ReasonKeyNotEligible, "no KEM key")
	}
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return enc, exporter, err
	}
	raw, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(n.Info()))
	if err != nil {
		return enc, exporter, reject(obs.ReasonKeyNotEligible, "the KEM key is a low-order point")
	}
	if exporter, err = export(sender.Export, n); err != nil {
		return enc, exporter, err
	}
	copy(enc[:], raw)
	return enc, exporter, nil
}

// Decapsulate is step 1 of 04 §3 at the responder, with the host's KEM key.
//
// HPKE in base mode opens for every enc but a point of low order, which is a
// rejection. For any other enc a failure is that of the KEM key, returned as a
// KeyFailure: the peer is not at fault.
func Decapsulate(k crypto.KEMKey, enc [32]byte, n Names) (secret.Bytes, error) {
	lent := &exchanger{KEMKey: k}
	defer func() { clear(lent.shared) }()
	priv, err := hpke.NewDHKEMPrivateKey(lent)
	if err != nil {
		return secret.Bytes{}, KeyFailure{err}
	}
	r, err := hpke.NewRecipient(enc[:], priv, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(n.Info()))
	if err != nil {
		if lowOrder(enc) {
			return secret.Bytes{}, reject(obs.ReasonSignature, "enc is a point of low order")
		}
		return secret.Bytes{}, KeyFailure{err}
	}
	return export(r.Export, n)
}

// KeyFailure is an error of the host's KEM key that says nothing about the
// message, like reservation.Failure for the replay store. Its text is the
// generic one (00 §7.5); errors.Is and errors.As find core.ErrAuthentication and
// the cause. The cause may hold a *core.Rejection of the module's own.
type KeyFailure struct{ cause error }

func (KeyFailure) Error() string { return core.AuthenticationFailedText }

// Unwrap returns core.ErrAuthentication and the cause.
func (f KeyFailure) Unwrap() []error { return []error{core.ErrAuthentication, f.cause} }

// lowOrder reports whether the shared secret of p is all zero. X25519 clears
// the cofactor in every private key, so any of them tells.
func lowOrder(p [32]byte) bool {
	private, _, err := NewEphemeral()
	if err != nil {
		return false
	}
	shared, err := SharedSecret(private, p)
	shared.Destroy()
	return err != nil
}

func export(f func(string, int) ([]byte, error), n Names) (secret.Bytes, error) {
	b, err := f(n.ExportContext(), 32)
	if err != nil {
		return secret.Bytes{}, err
	}
	defer clear(b)
	return secret.From(b), nil
}

// exchanger lends the host's KEM key to crypto/hpke for one handshake. It
// makes the check for an all-zero secret that RFC 9180 §7.1.4 requires, which
// a hardware module may leave out, and it holds the secret to erase it.
type exchanger struct {
	crypto.KEMKey
	shared []byte
}

func (e *exchanger) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	shared, err := e.KEMKey.ECDH(remote)
	e.shared = shared
	if err != nil {
		return nil, err
	}
	if len(shared) != 32 || subtle.ConstantTimeCompare(shared, make([]byte, 32)) == 1 {
		return nil, errors.New("hpke: the KEM key gave an all-zero or malformed shared secret")
	}
	return shared, nil
}

// NewEphemeral returns the X25519 key pair of one agent for one handshake
// (04 §3, 00 §7.3 item 3).
func NewEphemeral() (priv secret.Bytes, pub [32]byte, err error) {
	if priv, err = secret.Random(rand.Reader, 32); err != nil {
		return priv, pub, err
	}
	if pub, err = EphemeralPublic(priv); err != nil {
		priv.Destroy()
	}
	return priv, pub, err
}

// EphemeralPublic returns the public key of priv.
func EphemeralPublic(priv secret.Bytes) (pub [32]byte, err error) {
	err = priv.Use(func(b []byte) error {
		k, err := ecdh.X25519().NewPrivateKey(b)
		if err != nil {
			return err
		}
		copy(pub[:], k.PublicKey().Bytes())
		return nil
	})
	return pub, err
}

// SharedSecret returns ssE2E of 04 §3 and erases priv. It fails when ssE2E is
// all zero, which is how a low-order ephC or ephS is rejected (E04-10).
func SharedSecret(priv secret.Bytes, peer [32]byte) (ss secret.Bytes, err error) {
	defer priv.Destroy()
	err = priv.Use(func(b []byte) error {
		k, err := ecdh.X25519().NewPrivateKey(b)
		if err != nil {
			return err
		}
		remote, err := ecdh.X25519().NewPublicKey(peer[:])
		if err != nil {
			return err
		}
		out, err := k.ECDH(remote) // fails for the all-zero secret
		if err != nil {
			return reject(obs.ReasonSignature, "ssE2E is all zero")
		}
		ss = secret.From(out)
		clear(out)
		return nil
	})
	return ss, err
}
