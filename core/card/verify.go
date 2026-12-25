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

package card

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/internal/seal"
	"github.com/sage-x-project/sage/core/obs"
)

// ErrVerifier is returned by NewVerifier for a missing clock or resolver or
// invalid settings, and by a Verifier not made by it.
var ErrVerifier = errors.New("card: invalid verifier configuration")

// Provenance says who signed a verified card and with which key. Its Created
// is the zero time and its Recipient the zero DID: a card has no signed time
// of signing (E07-07) and is addressed to nobody.
type Provenance = seal.Provenance

// Verifier verifies agent cards against the registry (07 §3). There is no
// mode without a resolver.
//
// A failed check is a *core.Rejection whose Error text is generic, and is
// reported once to the tracer of the settings.
type Verifier struct {
	resolver did.KeyResolver
	policy   did.Policy
}

// NewVerifier returns a Verifier that resolves with r. It takes
// MaxResolutionAge and the tracer from s.
func NewVerifier(c clock.Clock, s core.Settings, r did.KeyResolver) (*Verifier, error) {
	if c == nil || r == nil || s.Validate() != nil {
		return nil, ErrVerifier
	}
	return &Verifier{resolver: r, policy: did.Policy{Clock: c, Settings: s}}, nil
}

// VerifiedCard is a card that passed every check of 07 §3. Only Verify makes
// one; the zero value is not verified, and its methods return zero values.
//
// The keys and the endpoint are those of the registry record. Name,
// Description, Capabilities and Services are the agent's own words, which
// nobody checked: the signature proves who said them, not that they are true,
// safe to act on, or recent, because a card has no signed expiry. They can hold
// control characters, markup, the name of another agent, or a URI of any
// scheme, so escape them before showing or logging them, and check a URI before
// opening it.
//
// A VerifiedCard does not see a later revocation, so verify the card again
// instead of keeping the result (06 §3, E06-12).
type VerifiedCard struct{ v **verified }

// verified is the content of a VerifiedCard, which holds it behind two
// pointers. A card is a response body with texts that the agent chose, and fmt
// and slog then print an address instead (00 §7.6): for a verb such as %s, fmt
// follows the first pointer.
type verified struct {
	c          *content
	agent      did.Agent
	provenance Provenance
}

// Verify checks one received card: its size and syntax, that its parts agree
// (07 §3 steps 2 and 3), its proof, and then, in the registry, that its agent
// is active, that the proof key is one of the agent's eligible signing keys,
// and that the MessageService is the endpoint of the record.
//
// want is the agent whose card the host asked for. A card of another agent is
// refused with reason peer_mismatch, before its proof is checked or anything is
// resolved. A valid card can be the card of any agent, whatever name it shows,
// so give the zero DID only when any agent will do; the host must then compare
// Agent().DID() itself before it relies on whose card it is.
func (v *Verifier) Verify(ctx context.Context, want did.DID, data []byte) (VerifiedCard, error) {
	if v == nil || v.resolver == nil {
		return VerifiedCard{}, ErrVerifier
	}
	c, err := parse(data)
	if err != nil {
		v.trace(ctx, obs.Detail{}, err)
		return VerifiedCard{}, err
	}
	out, err := v.verify(ctx, want, c)
	if err != nil {
		v.trace(ctx, obs.Unverified(c.id.AsSent()), err)
		return VerifiedCard{}, err
	}
	return VerifiedCard{v: &out}, nil
}

func (v *Verifier) verify(ctx context.Context, want did.DID, c *content) (*verified, error) {
	if !want.IsZero() && !want.Equal(c.id) {
		return nil, reject(obs.ReasonPeerMismatch, "the card is that of another agent than the wanted one")
	}
	if err := c.verifyProof(); err != nil { // before the registry is asked
		return nil, err
	}
	agent, err := did.ResolveAgent(ctx, v.resolver, c.id, v.policy)
	if err != nil {
		return nil, err
	}
	if !agent.HasEligibleKey(c.key) {
		return nil, reject(obs.ReasonKeyNotEligible, "the proof key is not an eligible signing key of the agent")
	}
	if err := c.checkEndpoint(agent.Profile().Endpoint); err != nil {
		return nil, err
	}
	now, err := clock.Read(v.policy.Clock)
	if err != nil {
		return nil, reject(obs.ReasonClock, "the clock failed")
	}
	return &verified{c: c, agent: agent, provenance: seal.New(seal.Claims{
		Signer: agent.DID(), Key: c.key, VerifiedAt: now, Digest: sha256.Sum256(c.input),
	})}, nil
}

// trace reports a refused card. subject is the DID the card claims.
func (v *Verifier) trace(ctx context.Context, subject obs.Detail, err error) {
	var r *core.Rejection
	if !errors.As(err, &r) {
		return
	}
	e := r.Event(v.policy.Settings.Spec())
	e.Subject = subject
	v.policy.Settings.Trace(ctx, e)
}

// Valid reports whether c was made by Verify.
func (c VerifiedCard) Valid() bool { return c.v != nil }

// Agent returns the agent of the card as the registry has it. Its keys, not
// those that the card lists, are the ones to use (E07-06).
func (c VerifiedCard) Agent() did.Agent { return c.get().agent }

// Endpoint returns the endpoint of the registry record, which is also the
// MessageService of the card. The registrant chose it, and it need not be a
// URL, so check it before connecting to it.
func (c VerifiedCard) Endpoint() string { return c.get().agent.Profile().Endpoint }

// Name returns the name in the card: the agent's own words, checked by nobody
// and to be escaped (see VerifiedCard). It does not identify the agent;
// Agent().DID() does.
func (c VerifiedCard) Name() string { return c.get().c.name }

// Description returns the description in the card: the agent's own words,
// checked by nobody and to be escaped (see VerifiedCard).
func (c VerifiedCard) Description() string { return c.get().c.description }

// Capabilities returns the capability names in the card, or nil when it has
// no such member. They are the agent's own words, checked by nobody and to be
// escaped (see VerifiedCard), and they grant no authority.
func (c VerifiedCard) Capabilities() []string { return slices.Clone(c.get().c.capabilities) }

// Services returns the service entries in the card. The first is a
// MessageService, and every MessageService has the endpoint of the record.
// The entries of another type are the agent's own words, checked by nobody and
// to be escaped (see VerifiedCard); their URI can have any scheme.
func (c VerifiedCard) Services() []Service { return slices.Clone(c.get().c.services) }

// Provenance returns who signed the card, with which key, and when it was
// verified.
func (c VerifiedCard) Provenance() Provenance { return c.get().provenance }

func (c VerifiedCard) get() verified {
	if c.v == nil {
		return verified{c: &content{}}
	}
	return **c.v
}
