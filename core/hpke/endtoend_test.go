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
	"errors"
	"fmt"
	"testing"

	"github.com/sage-x-project/sage/core/crypto"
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

// TestRefusedInitGivesNoSession: the initiator gets the failure body, which
// package wire refuses, and closes the handshake (04 §6, 08 §2).
func TestRefusedInitGivesNoSession(t *testing.T) {
	w := newWorld(t)
	x := w.start(w.initiator())
	w.replay.err = replay.ErrFull
	if _, err := w.responder.Handle(t.Context(), x.request); !errors.Is(err, errNotAccepted) {
		t.Fatal(err)
	}
	if _, err := w.wireVerifier(aliceDID).VerifyResponse(t.Context(), x.sent, []byte(wire.FailureBody)); err == nil {
		t.Fatal("the failure body verifies")
	}
	x.pending.Close()
	if !x.erased() || len(w.accepted) != 0 {
		t.Fatal("secrets or a session")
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
