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
	"errors"
	"sync"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/internal/handshake"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/core/session"
	"github.com/sage-x-project/sage/core/wire"
)

// ErrFinished is returned by Pending.Finish when the handshake has ended: after
// Finish, after or during Close, and 300 s after Start. It is no rejection, and
// is not reported to the tracer.
var ErrFinished = errors.New("hpke: the handshake has ended")

// pendingTime is how long the secrets of an unanswered init are kept. The spec
// gives no bound. A responder takes an init for 120 s, and its answer is valid
// for no longer than this (08 §2).
const pendingTime = replay.TransportWindow

// InitiatorConfig is what an Initiator needs. Every field is required.
type InitiatorConfig struct {
	Clock    clock.Clock
	Settings core.Settings
	Resolver did.KeyResolver
	// Self is this agent. Key is the public part of the key that signs the
	// envelope of the init, which must be the signing key that the registry
	// selects for Self (06 §3.1). A host that replaces its signing key makes a
	// new Initiator.
	//
	// The handshake itself does not use Key, so a wrong one shows only at the
	// first Session.Recheck, which then ends the session.
	Self did.DID
	Key  crypto.PublicKey
	// Lifetime bounds every session, as in session.DefaultLifetime.
	Lifetime session.Lifetime
}

// Initiator starts handshakes for one agent. It is safe for concurrent use.
type Initiator struct{ cfg *InitiatorConfig }

// NewInitiator returns an Initiator.
func NewInitiator(c InitiatorConfig) (*Initiator, error) {
	life := session.Config{Clock: c.Clock, Limits: c.Settings.Limits(), Lifetime: c.Lifetime}
	switch {
	case c.Settings.Validate() != nil:
		return nil, invalid("the settings are not made by core.NewSettings")
	case life.Validate() != nil:
		return nil, invalid("no clock, or a lifetime outside its bounds")
	case c.Resolver == nil:
		return nil, invalid("no resolver")
	case c.Self.IsZero():
		return nil, invalid("no own DID")
	case !signingKey(c.Key):
		return nil, invalid("no Ed25519 or secp256k1 key")
	}
	return &Initiator{cfg: &c}, nil
}

// Start makes the init for peer. The host signs and sends the message, and
// gives the verified response to Pending.Finish. When there is none, it calls
// Pending.Close. The host may add the metadata that the peer asks for, such as
// a cookie (04 §7), and must change nothing else.
//
// Start resolves peer and encapsulates only to the KEM key that the registry
// selects for it (06 §3.1). When there is none, for example because it was
// revoked, no handshake starts (04 §3). A failure is reported once. Its text is
// the generic one; errors.As finds the *core.Rejection, and errors.Is the error
// of the resolver or the clock, if that was the cause.
func (i *Initiator) Start(ctx context.Context, peer did.DID) (wire.Message, *Pending, error) {
	if i == nil || i.cfg == nil {
		return wire.Message{}, nil, ErrConfig
	}
	m, p, err := i.start(ctx, peer)
	if err != nil {
		trace(ctx, i.cfg.Settings, peer, "", err)
		return wire.Message{}, nil, failure{err}
	}
	p.timer = time.AfterFunc(pendingTime, func() { p.end() })
	return m, &Pending{p: &p}, nil
}

func (i *Initiator) start(ctx context.Context, peer did.DID) (wire.Message, *pending, error) {
	c := i.cfg
	agent, err := resolve(ctx, c.Resolver, peer, did.Policy{Clock: c.Clock, Settings: c.Settings})
	if err != nil {
		return wire.Message{}, nil, err
	}
	kem, ok := agent.KEMKey()
	if !ok {
		return wire.Message{}, nil, reject(obs.ReasonKeyNotEligible, "the registry has no usable KEM key for the peer")
	}
	now, err := clock.Read(c.Clock)
	if err != nil {
		return wire.Message{}, nil, rejectFor(err, obs.ReasonClock, "the clock failed")
	}
	names := handshake.Names{ContextID: handshake.NewUUID(), InitDID: c.Self.String(), RespDID: peer.String()}
	enc, exporter, err := handshake.Encapsulate(kem, names) // first: it can fail, for a key of low order
	if err != nil {
		return wire.Message{}, nil, err
	}
	private, ephC, err := handshake.NewEphemeral()
	if err != nil {
		exporter.Destroy()
		return wire.Message{}, nil, err
	}
	p := &pending{
		cfg: c, messageID: handshake.NewUUID(), kem: kem, started: now, exporter: exporter, private: private,
		offer: handshake.Offer{Names: names, Responder: peer, Nonce: handshake.NewUUID(), Enc: enc, EphC: ephC},
	}
	payload, err := handshake.Init{
		InitDID: c.Self, RespDID: peer, Info: names.Info(), ExportContext: names.ExportContext(),
		Nonce: p.offer.Nonce, Timestamp: now, Enc: enc, EphC: ephC,
	}.Format()
	if err != nil {
		p.end()
		return wire.Message{}, nil, err
	}
	return wire.Message{ID: p.messageID, ContextID: names.ContextID, TaskID: Task, Recipient: peer, Payload: payload}, p, nil
}

// Pending is a handshake that waits for its response. It holds one-time
// secrets, which are erased at the end of Finish, by Close, and 300 s after
// Start, whichever comes first. The timer for the 300 s pauses while the system
// sleeps, so after a resume the secrets can stay until the rest of that time has
// passed, but Finish makes no session from them.
//
// It is safe for concurrent use, and does not print its content.
type Pending struct{ p **pending }

type pending struct {
	cfg       *InitiatorConfig
	messageID string
	offer     handshake.Offer
	kem       crypto.X25519PublicKey
	started   time.Time // by the clock of the host
	timer     *time.Timer

	exporter, private secret.Bytes

	mu    sync.Mutex
	taken bool // by the one call of Finish
	ended bool
}

// take reports whether the caller is the first Finish of a handshake that has
// not ended.
func (p *pending) take() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	free := !p.taken && !p.ended
	p.taken = true
	return free
}

// end ends the handshake and erases its secrets. It reports whether this call
// was the one that ended it.
func (p *pending) end() bool {
	p.mu.Lock()
	first := !p.ended
	p.ended = true
	p.mu.Unlock()
	p.exporter.Destroy()
	p.private.Destroy()
	return first
}

// inTime ends the handshake when it is 300 s old by the clock of the host. The
// timer alone does not tell, because it pauses while the system sleeps.
func (p *pending) inTime() error {
	now, err := clock.Read(p.cfg.Clock)
	if err != nil {
		return rejectFor(err, obs.ReasonClock, "the clock failed")
	}
	if clock.Elapsed(now, p.started) >= pendingTime {
		p.end()
		return ErrFinished
	}
	return nil
}

// Close gives the handshake up and erases its secrets, also while Finish runs,
// which then returns ErrFinished. It does nothing after Finish: the host closes
// the session.
func (p *Pending) Close() {
	if p == nil || p.p == nil {
		return
	}
	(*p.p).timer.Stop()
	(*p.p).end()
}

// Finish makes every check of 04 §6 on the response to the init and returns
// the session, in which the initiator may send at once. It resolves the peer
// again, for the key that verifies the response.
//
// It works once: a response that fails ends the handshake, and the host starts
// another one. The failure is reported once, with an error like that of Start.
// When Close or the end of the 300 s comes before Finish returns, there is no
// session, and the error is ErrFinished.
func (p *Pending) Finish(ctx context.Context, r wire.VerifiedResponse) (*Session, error) {
	if p == nil || p.p == nil {
		return nil, ErrConfig
	}
	st := *p.p
	if !st.take() {
		return nil, ErrFinished
	}
	defer st.timer.Stop()
	defer st.end() // also when the resolver panics
	s, err := st.finish(ctx, r)
	if !st.end() { // not by this call, so something else came first
		s.Close()
		return nil, ErrFinished
	}
	if err != nil {
		trace(ctx, st.cfg.Settings, st.offer.Responder, st.messageID, err)
		return nil, failure{err}
	}
	return s, nil
}

func (p *pending) finish(ctx context.Context, r wire.VerifiedResponse) (*Session, error) {
	if err := p.inTime(); err != nil {
		return nil, err
	}
	from := r.Provenance()
	if r.MessageID() != p.messageID || !from.Recipient().Equal(p.cfg.Self) { // also the zero VerifiedResponse
		return nil, reject(obs.ReasonParameters, "the response is to another message")
	}
	if !from.Signer().Equal(p.offer.Responder) {
		return nil, reject(obs.ReasonPeerMismatch, "the response is from another agent")
	}
	if r.Outcome() != wire.Success {
		return nil, reject(obs.ReasonParameters, "the responder did not complete the handshake")
	}
	keys := &registered{
		resolver: p.cfg.Resolver, policy: did.Policy{Clock: p.cfg.Clock, Settings: p.cfg.Settings},
		initDID: p.cfg.Self, respDID: p.offer.Responder, initiator: p.cfg.Key, responderKeyAgreed: p.kem,
	}
	seed, kid, err := p.offer.Complete(r.Data(), p.exporter, p.private, func() (crypto.PublicKey, error) {
		key, err := keys.responderSigningKey(ctx)
		if err != nil {
			return nil, err
		}
		keys.responder = key
		return key, p.inTime() // the resolver may have taken long
	})
	if err != nil {
		return nil, err
	}
	s, err := newSession(seed, true, p.cfg.Lifetime, p.offer.ContextID, kid, keys)
	if err != nil {
		return nil, rejectFor(err, obs.ReasonClock, "the clock failed")
	}
	return s, nil
}
