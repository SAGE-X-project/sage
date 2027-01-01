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
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/internal/handshake"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/session"
	"github.com/sage-x-project/sage/core/wire"
)

// module is a KEM key of the host whose behaviour a test changes after the
// Responder was made.
type module struct {
	crypto.KEMKey
	ecdh   func(*ecdh.PublicKey) ([]byte, error)
	public func() *ecdh.PublicKey
	raw    func() [32]byte
	curve  func() ecdh.Curve
}

func (m *module) ECDH(p *ecdh.PublicKey) ([]byte, error) {
	if m.ecdh != nil {
		return m.ecdh(p)
	}
	return m.KEMKey.ECDH(p)
}

func (m *module) PublicKey() *ecdh.PublicKey {
	if m.public != nil {
		return m.public()
	}
	return m.KEMKey.PublicKey()
}

func (m *module) Public() [32]byte {
	if m.raw != nil {
		return m.raw()
	}
	return m.KEMKey.Public()
}

func (m *module) Curve() ecdh.Curve {
	if m.curve != nil {
		return m.curve()
	}
	return m.KEMKey.Curve()
}

func newModuleWorld(t *testing.T, change ...func(*ResponderConfig)) (*world, *module) {
	t.Helper()
	m := &module{}
	w := newWorld(t, append(change, func(c *ResponderConfig) { m.KEMKey = c.KEMKey; c.KEMKey = m })...)
	return w, m
}

// TestKEMKeyFailure: a KEM key that fails is not the fault of the peer. The
// peer gets the refusal that every init gets, the host finds the cause, the
// event blames nobody, and the nonce stays free for another try.
func TestKEMKeyFailure(t *testing.T) {
	offline := errors.New("module offline")
	for name, answer := range map[string]func(*ecdh.PublicKey) ([]byte, error){
		"offline":  func(*ecdh.PublicKey) ([]byte, error) { return nil, offline },
		"all zero": func(*ecdh.PublicKey) ([]byte, error) { return make([]byte, 32), nil },
		"64 bytes": func(*ecdh.PublicKey) ([]byte, error) { return bytes.Repeat([]byte{1}, 64), nil },
	} {
		t.Run(name, func(t *testing.T) {
			w, k := newModuleWorld(t)
			k.ecdh = answer
			m := w.message(w.draft())
			resp, err := w.responder.Handle(t.Context(), m)
			var r *core.Rejection
			if !errors.Is(err, wire.ErrNotAccepted) || !errors.Is(err, core.ErrAuthentication) || errors.As(err, &r) ||
				err.Error() != core.AuthenticationFailedText || resp.Data != nil {
				t.Fatalf("%v, %+v", err, resp)
			}
			if name == "offline" && !errors.Is(err, offline) {
				t.Fatal("the cause is lost")
			}
			ev := w.events.take()
			if len(ev) != 1 || ev[0].Outcome != obs.OutcomeRejected || ev[0].Stage != obs.StageVerify || ev[0].Reason != obs.ReasonUnknown ||
				ev[0].Subject != obs.Unverified(aliceDID) || ev[0].MessageID != obs.Unverified(m.ID()) || strings.Contains(ev[0].Detail.String(), "offline") {
				t.Fatalf("%+v", ev)
			}
			if w.nonces.Len() != 0 || len(w.accepted) != 0 {
				t.Fatal("nonce or session")
			}
			// A low-order enc is the fault of the peer, whatever the module says.
			d := w.draft()
			d.members["enc"] = b64(make([]byte, 32))
			_, err = w.responder.Handle(t.Context(), w.message(d))
			wantRejected(t, err, obs.ReasonSignature)
			k.ecdh = nil
			if _, err := w.responder.Handle(t.Context(), m); err != nil {
				t.Fatal("the init is lost", err)
			}
		})
	}
}

// TestResponderReservation: what the replay store gets. The owner is the
// canonical DID of the initiator, whatever it wrote, so aliases share one
// capacity; the time is ts, which the restore rule of E04-14 needs. The
// response has the time of the responder.
func TestResponderReservation(t *testing.T) {
	w := newWorld(t)
	d := w.draftFor("ctx-1", strings.Replace(aliceDID, "ethereum", "eth", 1), bobDID)
	at(-30*time.Second)(w, d)
	resp, err := w.responder.Handle(t.Context(), w.message(d))
	if err != nil {
		t.Fatal(err)
	}
	want := replay.Reservation{Scope: replay.ScopeHPKEInit, Owner: aliceDID, ID: "ctx-1", Nonce: nonce1, Created: t0().Add(-30 * time.Second)}
	if got := w.replay.last; !got.Created.Equal(want.Created) || got.Owner != want.Owner || got.ID != want.ID || got.Nonce != want.Nonce ||
		got.Scope != want.Scope || got.MaxAge != 0 || got.Skew != 0 {
		t.Fatalf("%+v, want %+v", got, want)
	}
	first, _ := w.open(d, resp)
	if first["ts"] != "2026-09-05T12:00:00.000000000Z" {
		t.Fatal(first["ts"])
	}
	d = w.draftFor("ctx-2", aliceDID, bobDID)
	if resp, err = w.responder.Handle(t.Context(), w.message(d)); err != nil {
		t.Fatal(err)
	}
	if second, _ := w.open(d, resp); second["kid"] == first["kid"] {
		t.Fatal("two sessions have the same kid")
	}
}

// TestSlowKEMKey: a nonce is kept for 600 s, so an init that waits in the KEM
// key longer than its window allows must not be accepted afterwards. Here a
// second copy of it makes its session in the meantime.
func TestSlowKEMKey(t *testing.T) {
	for _, wait := range []time.Duration{121 * time.Second, 601 * time.Second} {
		w, k := newModuleWorld(t)
		m := w.message(w.draft())
		k.ecdh = func(p *ecdh.PublicKey) ([]byte, error) {
			k.ecdh = nil
			if _, err := w.responder.Handle(t.Context(), m); err != nil {
				t.Error("the copy", err)
			}
			w.clock.Advance(wait)
			w.calls.take()
			return k.KEMKey.ECDH(p)
		}
		_, err := w.responder.Handle(t.Context(), m)
		wantRejected(t, err, obs.ReasonStale)
		if got := w.calls.take(); len(w.accepted) != 1 || len(got) != 1 {
			t.Fatal(len(w.accepted), "sessions", got)
		}
	}
}

// slowStore runs before in the first Reserve.
type slowStore struct {
	replay.Store
	before func()
}

func (s *slowStore) Reserve(ctx context.Context, r replay.Reservation) error {
	if f := s.before; f != nil {
		s.before = nil
		f()
	}
	return s.Store.Reserve(ctx, r)
}

// TestSlowStore: the same for a store that blocks. When it reserves the nonce
// at last, it may have forgotten the copy that was accepted meanwhile.
func TestSlowStore(t *testing.T) {
	for wait, sessions := range map[time.Duration]int{120 * time.Second: 1, 121 * time.Second: 0, 601 * time.Second: 0} {
		w := newWorld(t)
		w.replay.Store = &slowStore{w.nonces, func() { w.clock.Advance(wait) }}
		_, err := w.responder.Handle(t.Context(), w.message(w.draft()))
		if sessions == 0 {
			wantRejected(t, err, obs.ReasonStale)
			w.wantOneEvent(obs.ReasonStale, aliceDID, "m-b")
		}
		if len(w.accepted) != sessions {
			t.Error(wait, len(w.accepted), "sessions", err)
		}
	}
	w := newWorld(t)
	m := w.message(w.draft())
	w.replay.Store = &slowStore{w.nonces, func() {
		if _, err := w.responder.Handle(t.Context(), m); err != nil {
			t.Error("the copy", err)
		}
		w.clock.Advance(601 * time.Second)
	}}
	if _, err := w.responder.Handle(t.Context(), m); err == nil || len(w.accepted) != 1 {
		t.Fatal(len(w.accepted), "sessions for one init", err)
	}
}

// TestModuleFailureIsNoRejection: the KEM key or the replay store may itself
// use SAGE, and pass on a rejection of its own. That is not a fault of the
// peer, so its reason is not in the event.
func TestModuleFailureIsNoRejection(t *testing.T) {
	inner := fmt.Errorf("kms: %w", core.Reject(obs.ReasonStale, obs.Known("the answer of the KMS is too old")))
	for stage, fail := range map[obs.Stage]func(*world, *module){
		obs.StageVerify: func(_ *world, k *module) { k.ecdh = func(*ecdh.PublicKey) ([]byte, error) { return nil, inner } },
		obs.StageReplay: func(w *world, _ *module) { w.replay.err = inner },
	} {
		w, k := newModuleWorld(t)
		fail(w, k)
		_, err := w.responder.Handle(t.Context(), w.message(w.draft()))
		if !errors.Is(err, wire.ErrNotAccepted) || !errors.Is(err, inner) || err.Error() != core.AuthenticationFailedText {
			t.Fatal(err)
		}
		if ev := w.events.take(); len(ev) != 1 || ev[0].Stage != stage || ev[0].Reason != obs.ReasonUnknown || strings.Contains(ev[0].Detail.String(), "KMS") {
			t.Fatalf("%+v", ev)
		}
	}
}

// TestOtherFailures: an error that is neither a rejection nor that of a module,
// as crypto/hpke could give one, is still a failed handshake for the host, with
// one event that blames nobody. No input makes such an error.
func TestOtherFailures(t *testing.T) {
	w := newWorld(t)
	raw := errors.New("crypto")
	for _, err := range []error{failure{raw}, refusal{failure{raw}}} {
		if !errors.Is(err, core.ErrAuthentication) || !errors.Is(err, raw) || err.Error() != core.AuthenticationFailedText {
			t.Fatal(err)
		}
	}
	trace(t.Context(), w.settings, parseDID(t, aliceDID), "m", raw)
	if ev := w.events.take(); len(ev) != 1 || ev[0].Outcome != obs.OutcomeRejected || ev[0].Stage != obs.StageVerify || ev[0].Reason != obs.ReasonUnknown ||
		ev[0].Subject != obs.Unverified(aliceDID) || strings.Contains(ev[0].Detail.String(), "KEM") {
		t.Fatalf("%+v", ev)
	}
}

type panicStore struct{ replay.Store }

func (panicStore) Reserve(context.Context, replay.Reservation) error { panic("store") }

// TestReserveErasesTheSeed: when the last check fails, or the store panics,
// nobody needs the seed any more (00 §7.3 item 3).
func TestReserveErasesTheSeed(t *testing.T) {
	for name, c := range map[string]struct {
		change func(w *world)
		ok     bool
	}{
		"reserved":     {func(*world) {}, true},
		"store fails":  {func(w *world) { w.replay.err = replay.ErrFull }, false},
		"stale by now": {func(w *world) { w.clock.Advance(121 * time.Second) }, false},
		"the store is slow": {func(w *world) {
			w.replay.Store = &slowStore{w.nonces, func() { w.clock.Advance(121 * time.Second) }}
		}, false},
		"the store dies": {func(w *world) { w.replay.Store = panicStore{} }, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a, err := w.responder.agree(t.Context(), w.message(w.draft()))
			if err != nil || a.seed.Len() != 32 {
				t.Fatal(err)
			}
			c.change(w)
			func() {
				defer func() { _ = recover() }()
				if _, err := w.responder.reserve(t.Context(), a); (err == nil) != c.ok {
					t.Error(err)
				}
			}()
			if a.seed.Destroyed() == c.ok {
				t.Fatal("seed erased:", !c.ok)
			}
			a.seed.Destroy()
		})
	}
}

// TestAcceptPanics: the panic goes on to the host, but no session stays open.
func TestAcceptPanics(t *testing.T) {
	var given *Session
	w := newWorld(t, func(c *ResponderConfig) {
		c.Accept = func(_ context.Context, s *Session) error { given = s; panic("host bug") }
	})
	func() {
		defer func() {
			if recover() != "host bug" {
				t.Error("the panic is lost")
			}
		}()
		_, _ = w.responder.Handle(t.Context(), w.message(w.draft()))
	}()
	if _, err := given.Open(make([]byte, 64), nil); !errors.Is(err, session.ErrClosed) {
		t.Fatal("the session is open", err)
	}
}

type hostErr struct{ code int }

func (e *hostErr) Error() string { return "host" }

// TestAcceptCannotRefuse: after the last check the init is accepted. An error
// of the host that wraps the mark of a refusal, for example one that it got
// from another handler, must not become an unsigned failure (00 §7.5).
func TestAcceptCannotRefuse(t *testing.T) {
	cause := &hostErr{7}
	w := newWorld(t, func(c *ResponderConfig) {
		c.Accept = func(context.Context, *Session) error { return fmt.Errorf("%w: %w", wire.ErrNotAccepted, cause) }
	})
	m := w.message(w.draft())
	_, err := w.responder.Handle(t.Context(), m)
	var found *hostErr
	if err == nil || errors.Is(err, wire.ErrNotAccepted) || !errors.Is(err, cause) || !errors.As(err, &found) || found.code != 7 {
		t.Fatal(err)
	}
	if ev := w.events.take(); len(ev) != 1 || ev[0].Outcome != obs.OutcomeDiagnostic || ev[0].Stage != obs.StageDeliver ||
		ev[0].Subject != obs.Unverified(aliceDID) || ev[0].MessageID != obs.Unverified(m.ID()) {
		t.Fatalf("%+v", ev)
	}
}

// TestResponderPinsTheKEMKey: the public key is that of the construction. A
// handle that changes what it says about itself changes nothing, and the
// session depends on the key that the handshake used.
func TestResponderPinsTheKEMKey(t *testing.T) {
	p256, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	next := kemKey(t, 9)
	for name, change := range map[string]func(*module){
		"no public key": func(k *module) { k.public = func() *ecdh.PublicKey { return nil } },
		"another key":   func(k *module) { k.public, k.raw = next.PublicKey, next.Public },
		"another curve": func(k *module) { k.public, k.curve = p256.PublicKey, ecdh.P256 },
	} {
		t.Run(name, func(t *testing.T) {
			w, k := newModuleWorld(t)
			change(k)
			d := w.draft()
			resp, err := w.responder.Handle(t.Context(), w.message(d))
			if err != nil {
				t.Fatal(err)
			}
			w.open(d, resp)
			s := w.accepted[0]
			if err := s.Recheck(t.Context()); err != nil {
				t.Fatal(err)
			}
			w.registry.set(record(t, bobDID, listed(t, bobDID, w.bob), listedKEM(next)))
			wantRejected(t, s.Recheck(t.Context()), obs.ReasonKeyNotEligible)
		})
	}
}

// movingSigner is a signer whose key a test replaces.
type movingSigner struct {
	crypto.Signer
	public func() crypto.PublicKey
}

func (s *movingSigner) Public() crypto.PublicKey { return s.public() }

// TestResponderPinsTheSigningKey: the same for the signer. A signature of
// another key than that of the construction is not sent.
func TestResponderPinsTheSigningKey(t *testing.T) {
	s := &movingSigner{}
	w := newWorld(t, func(c *ResponderConfig) { s.Signer, s.public = c.Signer, c.Signer.Public; c.Signer = s })
	s.public = func() crypto.PublicKey { return nil }
	d := w.draft()
	resp, err := w.responder.Handle(t.Context(), w.message(d))
	if err != nil {
		t.Fatal(err)
	}
	w.open(d, resp)
	if err := w.accepted[0].Recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	other := k1Key(t, 9)
	s.Signer, s.public = other, other.Public
	if _, err := w.responder.Handle(t.Context(), w.message(w.draftFor("ctx-2", aliceDID, bobDID))); !errors.Is(err, handshake.ErrSigner) || len(w.accepted) != 1 {
		t.Fatal(err)
	}
}

// TestHostCauses: the host finds the error of its own resolver or clock,
// behind the generic text and with the reason (00 §7.5).
func TestHostCauses(t *testing.T) {
	down := errors.New("rpc is down")
	check := func(name string, err error, reason obs.Reason) {
		t.Helper()
		wantRejected(t, err, reason)
		if !errors.Is(err, down) {
			t.Errorf("%s: the cause is lost", name)
		}
	}
	w := newWorld(t, func(c *ResponderConfig) { c.Clock = clock.Failing(down) })
	_, err := w.responder.Handle(t.Context(), w.message(w.draft()))
	check("Handle, clock", err, obs.ReasonClock)

	w = newWorld(t)
	x := w.start(w.initiator())
	answer := x.answer(bobDID, aliceDID, success(x.data(&reply{kid: "k"})))
	s, _ := w.handshake()
	w.registry.err = down
	_, _, err = w.initiator().Start(t.Context(), parseDID(t, bobDID))
	check("Start, resolver", err, obs.ReasonResolution)
	_, err = x.pending.Finish(t.Context(), answer)
	check("Finish, resolver", err, obs.ReasonResolution)
	check("Recheck, resolver", s.Recheck(t.Context()), obs.ReasonResolution)

	w = newWorld(t)
	for left, step := range []string{"Start, resolution", "Start, init"} {
		c := &lateClock{Clock: w.clock, left: left, err: down}
		_, _, err = w.initiator(func(cfg *InitiatorConfig) { cfg.Clock = c }).Start(t.Context(), parseDID(t, bobDID))
		check(step, err, obs.ReasonClock)
	}
	// A clock that gives no time is one that fails.
	_, _, err = w.initiator(func(cfg *InitiatorConfig) { cfg.Clock = clock.NewFixed(time.Time{}) }).Start(t.Context(), parseDID(t, bobDID))
	if wantRejected(t, err, obs.ReasonClock); !errors.Is(err, clock.ErrNoTime) {
		t.Error("Start, no time: the cause is lost")
	}
	s, _ = w.handshake()
	w.clock.Set(time.Time{})
	w.registry.clock = clock.NewFixed(t0())
	err = s.Recheck(t.Context())
	if wantRejected(t, err, obs.ReasonClock); !errors.Is(err, clock.ErrNoTime) {
		t.Error("Recheck: the cause is lost")
	}
}
