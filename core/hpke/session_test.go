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
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/session"
)

// established returns the responder's session of a handshake, confirmed.
func established(t *testing.T) (*world, *Session) {
	t.Helper()
	w := newWorld(t)
	d := w.draft()
	resp, err := w.responder.Handle(t.Context(), w.message(d))
	if err != nil {
		t.Fatal(err)
	}
	_, seed := w.open(d, resp)
	rec, err := w.peerOf(seed).Seal([]byte("hello"), nil)
	if err != nil {
		t.Fatal(err)
	}
	s := w.accepted[0]
	if _, err := s.Open(rec, nil); err != nil {
		t.Fatal(err)
	}
	return w, s
}

// recheckCases are changes of the registry that end a session of alice and
// bob, for both of its ends.
func recheckCases(t *testing.T, w *world) map[string]struct {
	change func()
	reason obs.Reason
} {
	t.Helper()
	inactive := func(r did.Record) did.Record { r.IsActive = false; return r }
	alice, bob := record(t, aliceDID, listed(t, aliceDID, w.alice)), listed(t, bobDID, w.bob)
	noProof := listed(t, aliceDID, w.alice)
	noProof.Signature = listed(t, bobDID, w.alice).Signature
	unlisted := record(t, bobDID, bob, listedKEM(kemKey(t, 8)))
	pub := w.kem.Public()
	unlisted.PublicKEMKey = pub[:]
	return map[string]struct {
		change func()
		reason obs.Reason
	}{
		"initiator's key replaced": {func() { w.registry.set(record(t, aliceDID, listed(t, aliceDID, edKey(t, 7)))) }, obs.ReasonKeyNotEligible},
		"initiator's key revoked":  {func() { w.registry.set(record(t, aliceDID)) }, obs.ReasonKeyNotEligible},
		"initiator's proof broken": {func() { w.registry.set(record(t, aliceDID, noProof)) }, obs.ReasonKeyNotEligible},
		"initiator inactive":       {func() { w.registry.set(inactive(alice)) }, obs.ReasonInactive},
		"initiator unknown":        {func() { delete(w.registry.recs, aliceDID) }, obs.ReasonResolution},
		"responder's key replaced": {func() { w.registry.set(record(t, bobDID, listed(t, bobDID, k1Key(t, 7)), listedKEM(w.kem))) }, obs.ReasonKeyNotEligible},
		"responder inactive":       {func() { w.registry.set(inactive(record(t, bobDID, bob, listedKEM(w.kem)))) }, obs.ReasonInactive},
		"KEM key revoked":          {func() { w.registry.set(record(t, bobDID, bob)) }, obs.ReasonKeyNotEligible},
		"KEM key replaced":         {func() { w.registry.set(record(t, bobDID, bob, listedKEM(kemKey(t, 8)))) }, obs.ReasonKeyNotEligible},
		"KEM field not listed":     {func() { w.registry.set(unlisted) }, obs.ReasonKeyNotEligible},
	}
}

// TestRecheckEndsTheSession: 00 §7.3 item 4, for each key of the handshake.
func TestRecheckEndsTheSession(t *testing.T) {
	probe, _ := established(t)
	for name := range recheckCases(t, probe) {
		t.Run(name, func(t *testing.T) {
			w, s := established(t)
			c := recheckCases(t, w)[name]
			c.change()
			err := s.Recheck(t.Context())
			wantRejected(t, err, c.reason)
			w.wantOneEvent(c.reason, aliceDID, "")
			if _, err := s.Seal([]byte("x"), nil); !errors.Is(err, session.ErrClosed) {
				t.Fatal("the session is still open", err)
			}
		})
	}
}

// TestRecheckKeepsTheSession: a session whose keys are still registered goes
// on, also when the records have got more keys. The context reaches the
// resolver, and one that is cancelled ends the session.
func TestRecheckKeepsTheSession(t *testing.T) {
	w, s := established(t)
	w.registry.set(record(t, aliceDID, listed(t, aliceDID, w.alice), listed(t, aliceDID, edKey(t, 7)), listedKEM(kemKey(t, 8))))
	w.registry.set(record(t, bobDID, listed(t, bobDID, w.bob), listed(t, bobDID, edKey(t, 6)), listedKEM(w.kem), listedKEM(kemKey(t, 9))))
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), ctxKey{}, "recheck"))
	w.registry.hook = func() { // for each agent
		if w.registry.ctx.Value(ctxKey{}) != "recheck" {
			t.Error("another context")
		}
	}
	if err := s.Recheck(ctx); err != nil {
		t.Fatal(err)
	}
	if w.registry.count() != 2 || len(w.events.take()) != 0 {
		t.Fatal("resolver calls or events")
	}
	if _, err := s.Seal([]byte("x"), nil); err != nil {
		t.Fatal(err)
	}
	cancel()
	wantRejected(t, s.Recheck(ctx), obs.ReasonResolution)
	if _, err := s.Seal([]byte("x"), nil); !errors.Is(err, session.ErrClosed) {
		t.Fatal(err)
	}
}

// TestSessionNotMadeByAHandshake: a Session that a host writes down is none.
func TestSessionNotMadeByAHandshake(t *testing.T) {
	s := &Session{}
	s.Close()
	if err := s.Recheck(t.Context()); !errors.Is(err, session.ErrNoSession) {
		t.Fatal(err)
	}
	if err := (*Session)(nil).Recheck(t.Context()); !errors.Is(err, session.ErrNoSession) {
		t.Fatal(err)
	}
	for _, s := range []*Session{nil, {}} {
		s.Close()
		_, sealErr := s.Seal(nil, nil)
		_, openErr := s.Open(nil, nil)
		if !errors.Is(sealErr, session.ErrNoSession) || !errors.Is(openErr, session.ErrNoSession) {
			t.Fatal(sealErr, openErr)
		}
		if !s.Peer().IsZero() || s.ID() != "" || s.ContextID() != "" || s.KeyID() != "" {
			t.Fatal("the session says something")
		}
	}
}

// TestRecheckOfAnEndedSession: a host that rechecks before it uses a session
// must not go on with one that has ended. Nothing was refused, so there is no
// event, and no resolution either.
func TestRecheckOfAnEndedSession(t *testing.T) {
	for name, c := range map[string]struct {
		end  func(w *world, s *Session)
		want error
	}{
		"closed":  {func(_ *world, s *Session) { s.Close() }, session.ErrClosed},
		"expired": {func(w *world, _ *Session) { w.clock.Advance(2 * time.Hour) }, session.ErrExpired},
	} {
		w, s := established(t)
		w.registry.calls = 0
		c.end(w, s)
		if err := s.Recheck(t.Context()); !errors.Is(err, c.want) || len(w.events.take()) != 0 || w.registry.count() != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
	// It ends while the registry answers.
	w, s := established(t)
	w.registry.hook = s.Close
	if err := s.Recheck(t.Context()); !errors.Is(err, session.ErrClosed) || len(w.events.take()) != 0 {
		t.Error("closed meanwhile:", err)
	}
}

// TestNewSessionErasesTheSeed: the session has a copy of its own, and a
// failure leaves none (00 §7.3 item 3).
func TestNewSessionErasesTheSeed(t *testing.T) {
	w := newWorld(t)
	keys := &registered{policy: did.Policy{Clock: w.clock, Settings: w.settings}}
	for life, ok := range map[session.Lifetime]bool{session.DefaultLifetime(): true, {}: false} {
		seed := fixed(1)
		s, err := newSession(seed, true, life, "c", "k", keys)
		if (err == nil) != ok || !seed.Destroyed() {
			t.Fatal(err, seed.Destroyed())
		}
		s.Close()
	}
}

// printed returns v as fmt and slog print it, with every verb.
func printed(v any) string {
	var b strings.Builder
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		fmt.Fprintf(&b, verb+"\n", v)
	}
	slog.New(slog.NewTextHandler(&b, nil)).Info("m", "v", v)
	slog.New(slog.NewJSONHandler(&b, nil)).Info("m", "v", v)
	return b.String()
}

// leaks returns the forms of secret, among those that fmt and slog could
// print, that out holds.
func leaks(out string, secret []byte) []string {
	decimal := strings.Trim(fmt.Sprintf("%d", secret), "[]")
	var found []string
	for form, text := range map[string]string{
		"plain": string(secret), "hex": hex.EncodeToString(secret), "upper hex": strings.ToUpper(hex.EncodeToString(secret)),
		"base64": base64.StdEncoding.EncodeToString(secret), "base64url": base64.RawURLEncoding.EncodeToString(secret),
		"decimal": decimal, "Go bytes": strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", secret), "[]byte{"), "}"),
	} {
		if strings.Contains(out, text) {
			found = append(found, form)
		}
	}
	return found
}

// TestPrintsNoSecret: 00 §7.6, for the types of the responder.
func TestPrintsNoSecret(t *testing.T) {
	w := newWorld(t)
	d := w.draft()
	resp, err := w.responder.Handle(t.Context(), w.message(d))
	if err != nil {
		t.Fatal(err)
	}
	_, seed := w.open(d, resp)
	private := make([]byte, 32)
	if err := fixed(3).Use(func(b []byte) error { copy(private, b); return nil }); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]any{
		"session": w.accepted[0], "session value": *w.accepted[0], "responder": w.responder, "responder value": *w.responder,
		"config": w.config, "in a struct": struct{ s *Session }{w.accepted[0]},
	} {
		out := printed(v)
		for i, secret := range [][]byte{seed, private, d.exporter} {
			if found := leaks(out, secret); found != nil {
				t.Errorf("%s prints secret %d: %v", name, i, found)
			}
		}
	}
	if found := leaks(printed(seed), seed); len(found) < 5 {
		t.Fatal("the test does not see a printed secret", found)
	}
}
