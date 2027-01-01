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
	"crypto/ecdh"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/session"
	"github.com/sage-x-project/sage/core/wire"
)

// handshake runs the core on both sides, through the envelopes of package
// wire, and returns both sessions.
func (w *world) handshake() (initiator, responder *Session) {
	w.t.Helper()
	x := w.start(w.initiator())
	if err := w.responder.Precheck(w.t.Context(), x.request.Parsed()); err != nil {
		w.t.Fatal(err)
	}
	resp, err := w.responder.Handle(w.t.Context(), x.request)
	if err != nil {
		w.t.Fatal(err)
	}
	s, err := x.pending.Finish(w.t.Context(), x.answer(bobDID, aliceDID, resp))
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(s.Close)
	return s, w.accepted[len(w.accepted)-1]
}

// TestEndToEnd: an Initiator and a Responder, for every pair of key types.
// Both get the same session, the responder may send only after the first
// record of the initiator, and records of one direction do not open in the
// other.
func TestEndToEnd(t *testing.T) {
	ed, k1 := func(b byte) crypto.Signer { return edKey(t, b) }, func(b byte) crypto.Signer { return k1Key(t, b) }
	for name, keys := range map[string][2]func(byte) crypto.Signer{"ed25519, secp256k1": {ed, k1}, "secp256k1, ed25519": {k1, ed}, "ed25519": {ed, ed}, "secp256k1": {k1, k1}} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.alice, w.bob = keys[0](11), keys[1](12)
			w.bobSigner.Signer = w.bob
			var err error
			if w.responder, err = NewResponder(w.config); err != nil {
				t.Fatal(err)
			}
			w.registry.set(record(t, aliceDID, listed(t, aliceDID, w.alice)))
			w.registry.set(record(t, bobDID, listed(t, bobDID, w.bob), listedKEM(w.kem)))
			a, b := w.handshake()
			if a.ID() == "" || a.ID() != b.ID() || a.KeyID() != b.KeyID() || a.ContextID() != b.ContextID() || a.Peer().String() != bobDID || b.Peer().String() != aliceDID {
				t.Fatal("the agents do not agree")
			}
			if _, err := b.Seal([]byte("early"), nil); !errors.Is(err, session.ErrUnconfirmed) {
				t.Fatal(err)
			}
			for n := range 3 {
				for _, d := range [][2]*Session{{a, b}, {b, a}} {
					text := fmt.Sprintf("message %d", n)
					rec, err := d[0].Seal([]byte(text), []byte("aad"))
					if err != nil {
						t.Fatal(err)
					}
					if _, err := d[0].Open(rec, []byte("aad")); err == nil {
						t.Fatal("a record opens for its sender")
					}
					if got, err := d[1].Open(rec, []byte("aad")); err != nil || string(got) != text {
						t.Fatal(got, err)
					}
				}
			}
			if err := errors.Join(a.Recheck(t.Context()), b.Recheck(t.Context())); err != nil || len(w.events.take()) != 0 {
				t.Fatal(err)
			}
			if c, _ := w.handshake(); c.ID() == a.ID() || c.KeyID() == a.KeyID() {
				t.Fatal("two handshakes have the same session")
			}
		})
	}
}

// transport answers x with a wire.Responder of bob, as its documentation asks a
// transport to do.
func (w *world) transport(x *exchange) []byte {
	w.t.Helper()
	r, err := wire.NewResponder(w.wireVerifier(bobDID), w.wireSigner(bobDID, w.bob), w.responder.Handle)
	if err != nil {
		w.t.Fatal(err)
	}
	out, err := r.Respond(w.t.Context(), x.sent.Bytes())
	switch {
	case errors.Is(err, wire.ErrUnanswered):
		w.t.Fatal(err)
	case err != nil:
		return []byte(wire.FailureBody)
	}
	return out.Bytes()
}

// TestThroughAWireResponder: an init that is refused gets the failure body,
// which nobody signed and which is the same for every reason. After the
// acceptance the peer gets a signed answer, also when the host fails and
// whatever its error wraps (04 §6, 08 §2, 00 §7.5).
func TestThroughAWireResponder(t *testing.T) {
	down := errors.New("host is down")
	accept := func(err error) func(*world, *module) {
		return func(w *world, _ *module) {
			c := w.config
			c.Accept = func(context.Context, *Session) error { return err }
			var made error
			if w.responder, made = NewResponder(c); made != nil {
				t.Fatal(made)
			}
		}
	}
	for name, c := range map[string]struct {
		change func(w *world, k *module)
		want   wire.Outcome // 0 for the failure body
	}{
		"accepted":           {func(*world, *module) {}, wire.Success},
		"stale ts":           {func(w *world, _ *module) { w.clock.Advance(121 * time.Second) }, 0},
		"replay store full":  {func(w *world, _ *module) { w.replay.err = replay.ErrFull }, 0},
		"replay store down":  {func(w *world, _ *module) { w.replay.err = down }, 0},
		"KEM key offline":    {func(_ *world, k *module) { k.ecdh = func(*ecdh.PublicKey) ([]byte, error) { return nil, down } }, 0},
		"signer down":        {func(w *world, _ *module) { w.bobSigner.err = down }, wire.InternalError},
		"Accept fails":       {accept(down), wire.InternalError},
		"Accept says no":     {accept(wire.ErrNotAccepted), wire.InternalError},
		"Accept wraps no":    {accept(fmt.Errorf("%w: %w", down, wire.ErrNotAccepted)), wire.InternalError},
		"Accept wraps a no":  {accept(refusal{failure{down}}), wire.InternalError},
		"Accept is rejected": {accept(core.Reject(obs.ReasonCookie, obs.Known("x"))), wire.InternalError},
	} {
		t.Run(name, func(t *testing.T) {
			w, k := newModuleWorld(t)
			x := w.start(w.initiator())
			c.change(w, k)
			body := w.transport(x)
			if n := len(w.events.take()); (n == 1) != (c.want != wire.Success) || n > 1 {
				t.Error(n, "events")
			}
			answer, err := w.wireVerifier(aliceDID).VerifyResponse(t.Context(), x.sent, body)
			w.events.take()
			if c.want == 0 {
				if string(body) != wire.FailureBody || err == nil {
					t.Fatalf("%s, %v", body, err)
				}
				if x.pending.Close(); !x.erased() || len(w.accepted) != 0 {
					t.Fatal("secrets or a session")
				}
				return
			}
			if err != nil || answer.Outcome() != c.want {
				t.Fatalf("%s, %v", body, err)
			}
			s, err := x.pending.Finish(t.Context(), answer)
			if c.want == wire.Success {
				if err != nil || s.ID() != w.accepted[0].ID() {
					t.Fatal(err)
				}
				s.Close()
				return
			}
			if wantRejected(t, err, obs.ReasonParameters); answer.Data() != nil || !x.erased() || len(w.accepted) != 0 {
				t.Fatalf("%s", body)
			}
		})
	}
}

// TestInitiatorRecheck: the initiator's end of a session also ends when a key
// of either agent is revoked.
func TestInitiatorRecheck(t *testing.T) {
	probe := newWorld(t)
	for name := range recheckCases(t, probe) {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			s, _ := w.handshake()
			c := recheckCases(t, w)[name]
			c.change()
			wantRejected(t, s.Recheck(t.Context()), c.reason)
			w.wantOneEvent(c.reason, bobDID, "")
			if _, err := s.Seal([]byte("x"), nil); !errors.Is(err, session.ErrClosed) {
				t.Fatal("the session is still open", err)
			}
		})
	}
}
