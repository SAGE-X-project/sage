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
	"bytes"
	"context"
	"crypto/ecdh"
	"fmt"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/internal/handshake"
	"github.com/sage-x-project/sage/core/internal/reservation"
	"github.com/sage-x-project/sage/core/internal/seal"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/core/session"
	"github.com/sage-x-project/sage/core/wire"
)

// ResponderConfig is what a Responder needs. Every field but Cookie is
// required.
type ResponderConfig struct {
	Clock    clock.Clock
	Settings core.Settings
	// Replay keeps the nonces of the inits. It may be the store of the
	// envelopes, which keeps them apart.
	Replay replay.Store
	// Resolver is for Session.Recheck. The handshake itself resolves nothing:
	// the envelope of the init has been verified already.
	Resolver did.KeyResolver
	// Self is this agent, and Signer holds the signing key that the registry
	// selects for it (06 §3.1).
	Self   did.DID
	Signer crypto.Signer
	// KEMKey is the key that the registry selects for Self (06 §3.1). When it
	// fails, for example because its hardware cannot be reached, the peer gets
	// the answer that every refused init gets, and the event says that the
	// peer is not at fault.
	//
	// The public keys of Signer and KEMKey are read once, by NewResponder. A
	// host that replaces a key makes a new Responder.
	KEMKey crypto.KEMKey
	// Lifetime bounds every session, as in session.DefaultLifetime.
	Lifetime session.Lifetime
	// Accept takes the session of an accepted init, before the response is
	// sent. The host stores it, and closes it when it is no longer needed. When
	// Accept returns an error, or panics, the session is closed. After an error
	// the peer gets a signed InternalError.
	//
	// The host also limits how many sessions a peer can have. The replay store
	// bounds only the inits of 600 s, so with an IdleTimeout over 600 s a peer
	// can hold more live sessions than the store has room for its inits.
	Accept func(ctx context.Context, s *Session) error
	// Cookie, if set, is the check of 04 §7: it returns an error for an init
	// whose metadata holds no valid cookie. Everything it sees is unverified.
	// A cookie must be bound to the context id and to the DIDs of both agents,
	// and may be required only from an initiator that has a way to get one.
	//
	// 04 §7 wants the check before any resolution or signature check, which only
	// Precheck can do: a host that sets Cookie MUST give Precheck to its
	// transport. The check runs again in Handle, so it must give the same answer
	// twice: it must not use up the cookie that it checks.
	Cookie func(ctx context.Context, p wire.Parsed) error
}

// Responder answers the inits that are sent to one agent. It is safe for
// concurrent use.
type Responder struct{ cfg *ResponderConfig }

// NewResponder returns a Responder.
func NewResponder(c ResponderConfig) (*Responder, error) {
	life := session.Config{Clock: c.Clock, Limits: c.Settings.Limits(), Lifetime: c.Lifetime}
	switch {
	case c.Settings.Validate() != nil:
		return nil, invalid("the settings are not made by core.NewSettings")
	case life.Validate() != nil:
		return nil, invalid("no clock, or a lifetime outside its bounds")
	case c.Replay == nil || c.Resolver == nil || c.Accept == nil:
		return nil, invalid("no replay store, resolver or accept function")
	case c.Self.IsZero():
		return nil, invalid("no own DID")
	case c.Signer == nil:
		return nil, invalid("no signer")
	case c.KEMKey == nil:
		return nil, invalid("no KEM key")
	}
	signer := pinnedSigner{c.Signer, c.Signer.Public()}
	if !signingKey(signer.public) {
		return nil, invalid("the signer has no Ed25519 or secp256k1 key")
	}
	kem := pinnedKEMKey{c.KEMKey, c.KEMKey.PublicKey(), c.KEMKey.Public()}
	if c.KEMKey.Curve() != ecdh.X25519() || kem.public == nil || !bytes.Equal(kem.public.Bytes(), kem.raw[:]) {
		return nil, invalid("the KEM key has no X25519 public key, or two")
	}
	c.Signer, c.KEMKey = signer, kem
	return &Responder{cfg: &c}, nil
}

func invalid(what string) error { return fmt.Errorf("%w: %s", ErrConfig, what) }

// signingKey reports whether a registry record can list k for signing (06 §3).
func signingKey(k crypto.PublicKey) bool {
	return k != nil && (k.Alg() == crypto.AlgEd25519 || k.Alg() == crypto.AlgES256K)
}

// pinnedSigner and pinnedKEMKey are the keys of the host with the public part
// that they had when the Responder was made. A handle that says something else
// later would otherwise put a key into the response or the session that the
// handshake did not use.
type pinnedSigner struct {
	crypto.Signer
	public crypto.PublicKey
}

func (s pinnedSigner) Public() crypto.PublicKey { return s.public }

type pinnedKEMKey struct {
	crypto.KEMKey
	public *ecdh.PublicKey
	raw    [32]byte
}

func (k pinnedKEMKey) PublicKey() *ecdh.PublicKey { return k.public }

func (k pinnedKEMKey) Public() [32]byte { return k.raw }

func (k pinnedKEMKey) Curve() ecdh.Curve { return ecdh.X25519() }

// Precheck checks the syntax of the ctxID and the cookie. The spec wants the
// first before any public-key operation (04 §2), and the second before the
// resolution of the peer too (04 §7), thus before the envelope is verified.
//
// A host MUST give Precheck to every transport that brings messages to Handle:
// ServerOptions.Precheck in core/httpwire and in the websocket adapter. Handle
// makes the same checks again, but it gets the message after the verification.
// So without Precheck the responder does not conform to 04, and a peer with a
// wrong ctxID or without a cookie makes it resolve and verify.
//
// It passes a message that is no init. An init that it passes is still
// unverified. Its error is a *core.Rejection, which the transport reports.
// Unlike Handle, Precheck does not, so that there is one report per message.
func (r *Responder) Precheck(ctx context.Context, p wire.Parsed) error {
	if r == nil || r.cfg == nil {
		return ErrConfig
	}
	if p.TaskID() != Task {
		return nil
	}
	return r.precheck(ctx, p)
}

func (r *Responder) precheck(ctx context.Context, p wire.Parsed) error {
	if !handshake.ValidContextID(p.ContextID()) {
		return reject(obs.ReasonIdentifier, "the context id is not a ctxID")
	}
	if r.cfg.Cookie != nil && r.cfg.Cookie(ctx, p) != nil {
		return reject(obs.ReasonCookie, "the cookie check refused the init")
	}
	return nil
}

// Handle answers a verified init. It is a wire.Handler. When every check of
// 04 §6 has passed, it gives the new session to Accept and returns the response
// envelope. The transport MUST have called Precheck before it verified the
// message.
//
// An init that fails a check, or for which the KEM key or the replay store
// fails, is refused and reported once. The error has the generic text and wraps
// core.ErrAuthentication, the cause and wire.ErrNotAccepted, for which a
// wire.Responder makes the transport send wire.FailureBody, as for a message
// whose envelope fails.
//
// After the last check the init is accepted. An error of the signer or of
// Accept is then no refusal, whatever it wraps. It is returned with its own
// text, for the host only, and reported as a diagnostic.
func (r *Responder) Handle(ctx context.Context, m wire.VerifiedMessage) (wire.Response, error) {
	if r == nil || r.cfg == nil {
		return wire.Response{}, ErrConfig
	}
	from := m.Provenance()
	a, err := r.agree(ctx, m)
	if err == nil {
		a.at, err = r.reserve(ctx, a)
	}
	if err != nil {
		trace(ctx, r.cfg.Settings, from.Signer(), m.ID(), err)
		return wire.Response{}, refusal{failure{err}}
	}
	resp, err := r.respond(ctx, a, seal.Key(from))
	if err != nil {
		r.cfg.Settings.Trace(ctx, obs.Event{Outcome: obs.OutcomeDiagnostic, Stage: obs.StageDeliver,
			Subject: obs.Unverified(from.Signer().AsSent()), MessageID: obs.Unverified(m.ID()),
			Detail: obs.Known("the init was accepted, but the signer, the session or the accept function failed")})
		return wire.Response{}, hostError{err}
	}
	return resp, nil
}

// agreed is what the checks of an init leave.
type agreed struct {
	initDID    did.DID
	ts, at     time.Time            // of the init, and when it was accepted
	transcript handshake.Transcript // without the kid
	seed       secret.Bytes
}

// agree makes the checks of 04 §6 in the order given there, all but the last.
func (r *Responder) agree(ctx context.Context, m wire.VerifiedMessage) (agreed, error) {
	c := r.cfg
	if m.TaskID() != Task { // also the zero VerifiedMessage
		return agreed{}, reject(obs.ReasonParameters, "the task is not a handshake")
	}
	if err := r.precheck(ctx, m.Parsed()); err != nil {
		return agreed{}, err
	}
	in, err := handshake.ParseInit(m.Payload(), c.Settings.Limits().MaxHPKEInitBytes)
	if err != nil {
		return agreed{}, err
	}
	from := m.Provenance()
	if !in.InitDID.Equal(from.Signer()) {
		return agreed{}, reject(obs.ReasonPeerMismatch, "initDid is not the signer of the envelope")
	}
	if !in.RespDID.Equal(c.Self) || !from.Recipient().Equal(c.Self) {
		return agreed{}, reject(obs.ReasonRecipient, "the init is for another agent")
	}
	if _, err := r.fresh(in.Timestamp); err != nil {
		return agreed{}, err
	}
	names := handshake.Names{ContextID: m.ContextID(), InitDID: in.InitDID.AsSent(), RespDID: in.RespDID.AsSent()}
	if in.Info != names.Info() || in.ExportContext != names.ExportContext() {
		return agreed{}, reject(obs.ReasonParameters, "info or exportCtx is not that of this handshake")
	}
	exporter, err := handshake.Decapsulate(c.KEMKey, in.Enc, names)
	if err != nil {
		return agreed{}, err
	}
	defer exporter.Destroy()
	private, ephS, err := handshake.NewEphemeral()
	if err != nil {
		return agreed{}, err
	}
	seed, err := handshake.Agree(exporter, private, in.EphC, names)
	if err != nil {
		return agreed{}, err
	}
	return agreed{initDID: in.InitDID, ts: in.Timestamp, seed: seed, transcript: handshake.Transcript{
		Names: names, Nonce: in.Nonce, Enc: in.Enc, EphC: in.EphC, EphS: ephS,
	}}, nil
}

// fresh returns the current time when ts is within 120 s of it (04 §6).
func (r *Responder) fresh(ts time.Time) (time.Time, error) {
	now, err := clock.Read(r.cfg.Clock)
	if err != nil {
		return time.Time{}, rejectFor(err, obs.ReasonClock, "the clock failed")
	}
	if now.Sub(ts) > replay.HPKEInitWindow {
		return time.Time{}, reject(obs.ReasonStale, "ts is older than 120 s")
	}
	if ts.Sub(now) > replay.HPKEInitWindow {
		return time.Time{}, reject(obs.ReasonFuture, "ts is more than 120 s in the future")
	}
	return now, nil
}

// reserve is the last check, so an init that is refused does not use up its
// nonce (00 §7.4). It returns the time at which the init was accepted, and
// erases the seed of a when it is not.
//
// The store keeps a nonce for 600 s, so a copy of an init that waited longer
// than that, in the KEM key or in the store, finds it free again. That is why ts
// is checked again after the reservation. The check before it leaves the nonce
// alone when the init is too old already.
func (r *Responder) reserve(ctx context.Context, a agreed) (at time.Time, err error) {
	reserved := false
	defer func() {
		if !reserved { // also when the store panics
			a.seed.Destroy()
		}
	}()
	if at, err = r.fresh(a.ts); err != nil {
		return at, err
	}
	err = reservation.Do(ctx, r.cfg.Replay, replay.Reservation{
		Scope: replay.ScopeHPKEInit, Owner: a.initDID.String(), ID: a.transcript.ContextID, Nonce: a.transcript.Nonce, Created: a.ts,
	}, func() error { _, err := r.fresh(a.ts); return err })
	if err == nil {
		at, err = r.fresh(a.ts)
	}
	reserved = err == nil
	return at, err
}

// respond signs the response, and only then makes the session, which has its
// own copy of the seed. It erases that of a.
func (r *Responder) respond(ctx context.Context, a agreed, initiator crypto.PublicKey) (wire.Response, error) {
	defer a.seed.Destroy()
	c := r.cfg
	t := a.transcript
	t.KeyID = "kid-" + handshake.NewUUID()
	data, err := handshake.SignResponse(ctx, c.Signer, c.Self, t, a.seed, a.at)
	if err != nil {
		return wire.Response{}, err
	}
	public := c.KEMKey.Public()
	kem, err := crypto.ParseX25519PublicKey(public[:])
	if err != nil {
		return wire.Response{}, err
	}
	s, err := newSession(a.seed, false, c.Lifetime, t.ContextID, t.KeyID, &registered{
		resolver: c.Resolver, policy: did.Policy{Clock: c.Clock, Settings: c.Settings},
		initDID: a.initDID, respDID: c.Self,
		initiator: initiator, responder: c.Signer.Public(), responderKeyAgreed: kem,
	})
	if err != nil {
		return wire.Response{}, err
	}
	accepted := false
	defer func() {
		if !accepted { // also when Accept panics
			s.Close()
		}
	}()
	if err := c.Accept(ctx, s); err != nil {
		return wire.Response{}, err
	}
	accepted = true
	return wire.Response{Outcome: wire.Success, TaskID: Task, Data: data}, nil
}
