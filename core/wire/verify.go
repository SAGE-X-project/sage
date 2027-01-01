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

package wire

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/internal/reservation"
	"github.com/sage-x-project/sage/core/internal/seal"
	"github.com/sage-x-project/sage/core/internal/syntax"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
)

// ErrVerifier is returned by NewVerifier for a missing clock, store, resolver
// or own DID or invalid settings, by a Verifier not made by it, and by
// VerifyResponse for a message that this agent did not send.
var ErrVerifier = errors.New("wire: invalid verifier configuration")

// Provenance says who signed a verified message, with which key and when.
type Provenance = seal.Provenance

// Verifier verifies the envelopes addressed to one agent and the responses to
// the envelopes it sent. VerifyMessage makes every check of 08 §1 in the
// order given there: size and syntax, recipient, the sender
// is an active agent, created, signature, and the replay reservation last,
// so a message that fails any other check keeps its nonce.
//
// A failed check is a *core.Rejection whose Error text is generic, and is
// reported once to the tracer of the settings. The component that answers
// the peer sends the same answer for every failure (08 §2). A failure of the
// replay store (a cancelled context, a store that serves other limits or
// cannot be reached) is reported the same way: it has the same Error text and
// wraps core.ErrAuthentication, but it is not a *core.Rejection. The host
// finds the cause with errors.Is and errors.As.
type Verifier struct {
	clock    clock.Clock
	settings core.Settings
	store    replay.Store
	resolver did.KeyResolver
	self     did.DID
}

// NewVerifier returns a Verifier for the agent self. It takes the limits,
// MaxClockSkew among them, and the tracer from s. A replay store may be
// shared with a verifier of RFC 9421 signatures, whose nonces it keeps apart.
func NewVerifier(c clock.Clock, s core.Settings, store replay.Store, r did.KeyResolver, self did.DID) (*Verifier, error) {
	if c == nil || store == nil || r == nil || self.IsZero() || s.Validate() != nil {
		return nil, ErrVerifier
	}
	if err := s.Limits().Validate(); err != nil {
		return nil, errors.Join(ErrVerifier, err)
	}
	return &Verifier{clock: c, settings: s, store: store, resolver: r, self: self}, nil
}

// VerifiedMessage is a WireMessage that passed every check of 08 §1. Only
// VerifyMessage makes one; the zero value is not verified, and its methods
// return zero values.
//
// The payload, the metadata and the role are what the sender says. The
// signature proves who said it, not that it is true or safe to act on.
type VerifiedMessage struct{ v **verified }

type verified struct {
	p          *envelope
	payload    []byte
	provenance Provenance
}

// VerifyMessage verifies one received envelope.
func (v *Verifier) VerifyMessage(ctx context.Context, data []byte) (VerifiedMessage, error) {
	if v == nil || v.clock == nil {
		return VerifiedMessage{}, ErrVerifier
	}
	m, p, err := v.verify(ctx, data)
	if err != nil {
		if p == nil {
			p = &envelope{}
		}
		v.trace(ctx, p.did, p.id, err)
		return VerifiedMessage{}, err
	}
	return VerifiedMessage{v: &m}, nil
}

func (v *Verifier) verify(ctx context.Context, data []byte) (*verified, *envelope, error) {
	p, err := parse(data, v.settings.Limits())
	if err != nil {
		return nil, p, err
	}
	if !p.recipient.Equal(v.self) {
		return nil, p, reject(obs.ReasonRecipient, "the message is addressed to another agent")
	}
	agent, err := did.ResolveAgent(ctx, v.resolver, p.did, did.Policy{Clock: v.clock, Settings: v.settings})
	if err != nil {
		return nil, p, err
	}
	now, err := v.fresh(p.created)
	if err != nil {
		return nil, p, err
	}
	key := agent.SigningKey().PublicKey()
	if err := verifySignature(p.input, p.signature, key); err != nil {
		return nil, p, err
	}
	signer := agent.DID().String()
	err = reservation.Do(ctx, v.store, replay.Reservation{
		Scope: replay.ScopeWireEnvelope, Owner: signer, ID: signer, Nonce: p.nonce,
		Created: p.created, Skew: v.settings.Limits().MaxClockSkew,
	}, func() error { _, err := v.fresh(p.created); return err })
	if err != nil {
		return nil, p, err
	}
	// Only now, after the last check, is the payload decoded (E08-04). It
	// cannot fail: Parse accepts only canonical base64.
	payload, ok := syntax.DecodeBase64(p.payload)
	if !ok {
		return nil, p, reject(obs.ReasonNonCanonical, "payload is not canonical standard base64")
	}
	return &verified{p: p, payload: payload, provenance: seal.New(seal.Claims{
		Signer: agent.DID(), Key: key, Recipient: p.recipient,
		Created: p.created, VerifiedAt: now, Digest: sha256.Sum256(p.input),
	})}, p, nil
}

// fresh returns the current time when created is in
// [now - 300 s, now + MaxClockSkew] (08 §1).
func (v *Verifier) fresh(created time.Time) (time.Time, error) {
	now, err := clock.Read(v.clock)
	if err != nil {
		return time.Time{}, reject(obs.ReasonClock, "the clock failed")
	}
	if now.Sub(created) > replay.TransportWindow {
		return time.Time{}, reject(obs.ReasonStale, "created is older than 300 s")
	}
	if created.Sub(now) > v.settings.Limits().MaxClockSkew {
		return time.Time{}, reject(obs.ReasonFuture, "created is further in the future than MaxClockSkew")
	}
	return now, nil
}

// verifySignature checks signature, in base64, over input with key, in the
// one encoding key's algorithm has (E08-16, 01 §2).
func verifySignature(input []byte, signature string, key crypto.PublicKey) error {
	raw, ok := syntax.DecodeBase64(signature)
	if !ok || key == nil {
		return reject(obs.ReasonSignature, "no signature or key")
	}
	sig, err := crypto.ParseSignature(key.Alg(), raw)
	if err != nil {
		return reject(obs.ReasonSignature, "signature is not the one encoding of the key's algorithm")
	}
	return crypto.Verify(key, sig, input)
}

// trace reports a refused message or response once. from and id are what it
// says about itself, if it got that far, and marked as unverified (00 §7.6).
func (v *Verifier) trace(ctx context.Context, from did.DID, id string, err error) {
	e := obs.Event{Outcome: obs.OutcomeRejected, Stage: obs.StageReplay, Detail: obs.Known("the replay store failed")}
	var r *core.Rejection
	if errors.As(err, &r) {
		e = r.Event(v.settings.Spec())
	}
	if id != "" {
		e.Subject = obs.Unverified(from.AsSent())
		e.MessageID = obs.Unverified(id)
	}
	v.settings.Trace(ctx, e)
}

// Valid reports whether m was made by VerifyMessage.
func (m VerifiedMessage) Valid() bool { return m.v != nil }

// ID returns the message id.
func (m VerifiedMessage) ID() string { return m.get().p.id }

// ContextID returns the context id, or "" when the message has none.
func (m VerifiedMessage) ContextID() string { return m.get().p.contextID }

// TaskID returns the task id, or "" when the message has none.
func (m VerifiedMessage) TaskID() string { return m.get().p.taskID }

// Role returns the role the sender claims, or "". It grants no authority.
func (m VerifiedMessage) Role() string { return m.get().p.role }

// Metadata returns a copy of the metadata the sender signed. It grants no
// authority.
func (m VerifiedMessage) Metadata() map[string]string { return maps.Clone(m.get().p.metadata) }

// Parsed returns m as it was before it was verified, for a check that also runs
// on unverified messages, such as the cookie of 04 §7.
func (m VerifiedMessage) Parsed() Parsed {
	p := m.get().p
	return Parsed{e: &p}
}

// Payload returns a copy of the payload.
func (m VerifiedMessage) Payload() []byte { return append([]byte(nil), m.get().payload...) }

// Provenance returns who signed the message, for whom, with which key and
// when.
func (m VerifiedMessage) Provenance() Provenance { return m.get().provenance }

func (m VerifiedMessage) get() verified {
	if m.v == nil {
		return verified{p: &envelope{}}
	}
	return **m.v
}
