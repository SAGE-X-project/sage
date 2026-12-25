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

package hpke

import (
	"context"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/internal/peercap"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/core/session"
)

// Session is the session of 05 that a handshake made, with the agents and keys
// of the handshake. Only this package makes one. It is safe for concurrent use.
//
// The session of the responder is unconfirmed, and Seal refuses, until it has
// opened a record of the initiator (04 §6). No message of 0.9.0-draft.1.1
// carries records (E08-15), so under this version alone it ends at the idle
// timeout.
//
// The methods of a nil or zero Session do nothing and return session.ErrNoSession
// or a zero value.
type Session struct {
	records          *session.Session
	contextID, keyID string
	peer             did.DID
	keys             *registered
}

// Seal is session.Session.Seal.
func (s *Session) Seal(plaintext, aad []byte) ([]byte, error) {
	return s.get().records.Seal(plaintext, aad)
}

// Open is session.Session.Open.
func (s *Session) Open(record, aad []byte) ([]byte, error) { return s.get().records.Open(record, aad) }

// ID returns the session id, which is the same for both agents.
func (s *Session) ID() string { return s.get().records.ID() }

// Close ends the session and erases its keys. A host closes a session that it
// no longer needs; one that it forgets is erased at the end of its lifetime.
func (s *Session) Close() { s.get().records.Close() }

// Peer returns the agent at the other end. At the initiator, the responder has
// proved that it holds its registered signing key and KEM key. At the responder,
// the initiator has proved only its signing key, on the envelope of the init;
// that it has the keys of the session shows with its first record. Peer returns
// the zero DID for a Session that this package did not make.
func (s *Session) Peer() did.DID { return s.get().peer }

// ContextID returns the ctxID of the handshake.
func (s *Session) ContextID() string { return s.get().contextID }

// KeyID returns the kid that the responder gave to the session (04 §6). At the
// initiator it is thus a value that the peer chooses, 1 to 128 printable ASCII
// characters, and two sessions can have the same. A host that looks sessions up
// uses ID.
func (s *Session) KeyID() string { return s.get().keyID }

func (s *Session) get() Session {
	if s == nil {
		return Session{}
	}
	return *s
}

// Recheck resolves both agents again and ends the session, unless the registry
// still selects for them the keys of the handshake (00 §7.3 item 4). Nothing
// else notices a revocation: a host calls Recheck while it uses the session,
// at least every 300 s, the age at which a resolution result is no longer
// valid (06, E06-12).
//
// It fails closed. A resolver that cannot answer, or a cancelled context, ends
// the session too. A refusal is reported once per call, so calls at the same time
// can report the same revocation more than once. errors.As finds the
// *core.Rejection, and errors.Is the cause.
//
// For a session that has ended before, Recheck returns the reason, such as
// session.ErrExpired, and reports nothing.
func (s *Session) Recheck(ctx context.Context) error {
	if s == nil || s.keys == nil {
		return session.ErrNoSession
	}
	if err := s.records.Ended(); err != nil {
		return err
	}
	if err := s.keys.check(ctx); err != nil {
		s.Close()
		trace(ctx, s.keys.policy.Settings, s.peer, "", err)
		return failure{err}
	}
	return s.records.Ended() // it may have ended while the registry answered
}

// registered is the keys that a session depends on, all of them public.
type registered struct {
	resolver           did.KeyResolver
	policy             did.Policy
	initDID, respDID   did.DID
	initiator          crypto.PublicKey
	responder          crypto.PublicKey
	responderKeyAgreed crypto.X25519PublicKey
}

func (r *registered) check(ctx context.Context) error {
	a, err := resolve(ctx, r.resolver, r.initDID, r.policy)
	if err != nil {
		return err
	}
	if !a.SigningKey().PublicKey().Equal(r.initiator) {
		return reject(obs.ReasonKeyNotEligible, "the registry no longer selects the initiator's signing key")
	}
	return r.checkResponder(ctx)
}

func (r *registered) checkResponder(ctx context.Context) error {
	key, err := r.responderSigningKey(ctx)
	if err != nil {
		return err
	}
	if !key.Equal(r.responder) {
		return reject(obs.ReasonKeyNotEligible, "the registry no longer selects the responder's signing key")
	}
	return nil
}

// responderSigningKey returns the signing key that the registry selects for the
// responder, when it still selects the KEM key of the handshake too.
func (r *registered) responderSigningKey(ctx context.Context) (crypto.PublicKey, error) {
	a, err := resolve(ctx, r.resolver, r.respDID, r.policy)
	if err != nil {
		return nil, err
	}
	if kem, _ := a.KEMKey(); !kem.Equal(r.responderKeyAgreed) {
		return nil, reject(obs.ReasonKeyNotEligible, "the registry no longer selects the responder's KEM key")
	}
	return a.SigningKey().PublicKey(), nil
}

// newSession makes the session of 05 §1.1, which has its own copy of seed. It
// erases seed, also when it fails.
func newSession(seed secret.Bytes, initiator bool, life session.Lifetime, contextID, keyID string, keys *registered) (*Session, error) {
	defer seed.Destroy()
	s, err := session.NewPeer(peercap.Grant(), seed, initiator, session.Config{
		Clock: keys.policy.Clock, Limits: keys.policy.Settings.Limits(), Lifetime: life,
	})
	if err != nil {
		return nil, err
	}
	peer := keys.initDID
	if initiator {
		peer = keys.respDID
	}
	return &Session{records: s, contextID: contextID, keyID: keyID, peer: peer, keys: keys}, nil
}
