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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/internal/peercap"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/core/session"
	"github.com/sage-x-project/sage/core/wire"
)

func mac(key []byte, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func framed(s string) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...)
}

func unb64(t testing.TB, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// open checks every member of a response envelope as 04 §6 tells the
// initiator, with the formulas of the spec, and returns the seed.
func (w *world) open(d *draft, resp wire.Response) (map[string]string, []byte) {
	t := w.t
	t.Helper()
	if resp.Outcome != wire.Success || resp.TaskID != "hpke/complete@v1" {
		t.Fatalf("%v %q", resp.Outcome, resp.TaskID)
	}
	var env map[string]string
	if err := json.Unmarshal(resp.Data, &env); err != nil || len(env) != 13 {
		t.Fatal(len(env), err)
	}
	m := d.members
	infoHash, ctxHash := sha256.Sum256([]byte(m["info"])), sha256.Sum256([]byte(m["exportCtx"]))
	for name, want := range map[string]string{
		"v": "v1", "task": "hpke/complete@v1", "ctx": d.ctx, "did": bobDID, "enc": m["enc"], "ephC": m["ephC"],
		"infoHash": b64(infoHash[:]), "exportCtxHash": b64(ctxHash[:]),
	} {
		if env[name] != want {
			t.Fatalf("%s is %q, want %q", name, env[name], want)
		}
	}
	sig, err := crypto.ParseSignature(w.bob.Public().Alg(), unb64(t, env["sigB64"]))
	if err != nil {
		t.Fatal(err)
	}
	rest := map[string]string{}
	for k, v := range env {
		if k != "sigB64" {
			rest[k] = v
		}
	}
	raw, err := json.Marshal(rest)
	if err != nil {
		t.Fatal(err)
	}
	input, err := jcs.Canonicalize(raw, jcs.SignedLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.Verify(w.bob.Public(), sig, input); err != nil {
		t.Fatal("sigB64 does not verify", err)
	}
	seed := d.seed(t, unb64(t, env["ephS"]))
	z := []byte{0}
	th := sha256.Sum256(slices.Concat(z, []byte(m["info"]), z, []byte(m["exportCtx"]), z, unb64(t, env["enc"]), z, unb64(t, env["ephC"]),
		z, unb64(t, env["ephS"]), z, []byte(m["initDid"]), z, []byte(m["respDid"])))
	ackKey := mac(seed, []byte("SAGE-ack-key-v1"), []byte{0, 0, 0, 1})
	want := mac(ackKey, []byte("SAGE-ack-msg|v1|"), framed(d.ctx), framed(m["nonce"]), framed(env["kid"]), th[:])
	if !hmac.Equal(want, unb64(t, env["ackTagB64"])) {
		t.Fatal("ackTag does not match")
	}
	return env, seed
}

// peerOf returns the session of the initiator for seed.
func (w *world) peerOf(seed []byte) *session.Session {
	w.t.Helper()
	s, err := session.NewPeer(peercap.Grant(), secret.From(seed), true, session.DefaultConfig(w.clock))
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(s.Close)
	return s
}

// TestResponderAcceptsAnInit: a whole handshake with an initiator that shares
// no code with the responder. The nonce is reserved after the key agreement,
// and the session exists after the signature (04 §6).
func TestResponderAcceptsAnInit(t *testing.T) {
	w := newWorld(t)
	d := w.draft()
	resp, err := w.responder.Handle(t.Context(), w.message(d))
	if err != nil {
		t.Fatal(err)
	}
	if got := w.calls.take(); !slices.Equal(got, []string{"kem", "reserve", "sign", "accept"}) {
		t.Fatal(got)
	}
	if w.bobSigner.purpose != crypto.PurposeHPKEResponse || w.registry.count() != 0 || len(w.events.take()) != 0 {
		t.Fatal("purpose, resolver call or event")
	}
	env, seed := w.open(d, resp)
	if !regexp.MustCompile(`^kid-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`).MatchString(env["kid"]) || env["ts"] != "2026-09-05T12:00:00.000000000Z" {
		t.Fatal(env["kid"], env["ts"])
	}
	s, peer := w.accepted[0], w.peerOf(seed)
	if s.Peer().String() != aliceDID || s.ContextID() != "ctx-1" || s.KeyID() != env["kid"] || s.ID() != peer.ID() || s.ID() == "" {
		t.Fatal(s.Peer(), s.ContextID(), s.KeyID(), s.ID())
	}
	// The session is unconfirmed until the initiator proves that it has the
	// keys (E04-13).
	if _, err := s.Seal([]byte("too early"), nil); !errors.Is(err, session.ErrUnconfirmed) {
		t.Fatal(err)
	}
	rec, err := peer.Seal([]byte("hello"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Open(rec, nil); err != nil || string(got) != "hello" {
		t.Fatal(got, err)
	}
	rec, err = s.Seal([]byte("welcome"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := peer.Open(rec, nil); err != nil || string(got) != "welcome" {
		t.Fatal(got, err)
	}
}

// TestResponderSessionEndsUnconfirmed: without a record it ends at the idle
// timeout that the host chose (04 §6).
func TestResponderSessionEndsUnconfirmed(t *testing.T) {
	life := session.Lifetime{MaxAge: time.Hour, IdleTimeout: time.Minute, MaxMessages: 5}
	w := newWorld(t, func(c *ResponderConfig) { c.Lifetime = life })
	if _, err := w.responder.Handle(t.Context(), w.message(w.draft())); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(time.Minute + time.Second)
	if _, err := w.accepted[0].Seal([]byte("x"), nil); !errors.Is(err, session.ErrExpired) {
		t.Fatal(err)
	}
}

// TestResponderUsesTheDIDsAsSent: the byte strings hold a DID as the init
// writes it, while comparisons use the canonical form (06 §2).
func TestResponderUsesTheDIDsAsSent(t *testing.T) {
	w := newWorld(t)
	d := w.draftFor("ctx-1", strings.Replace(aliceDID, "ethereum", "eth", 1), strings.Replace(bobDID, "ethereum", "eth", 1))
	resp, err := w.responder.Handle(t.Context(), w.message(d))
	if err != nil {
		t.Fatal(err)
	}
	w.open(d, resp)
}

type initCase struct {
	name   string
	change func(w *world, d *draft)
	reason obs.Reason
}

func setMember(name, value string) func(*world, *draft) {
	return func(_ *world, d *draft) { d.members[name] = value }
}

func at(d time.Duration) func(*world, *draft) {
	return setMember("ts", t0().Add(d).Format("2006-01-02T15:04:05.000000000Z"))
}

// refusedInits has the init rejects of errata §11 and more. Each changes one
// thing of an init that is accepted.
func refusedInits() []initCase {
	other := info("ctx-2", aliceDID, bobDID)
	replaceRaw := func(old, new string) func(*world, *draft) {
		return func(w *world, d *draft) {
			b, err := json.Marshal(d.members)
			if err != nil {
				w.t.Fatal(err)
			}
			d.raw = bytes.Replace(b, []byte(old), []byte(new), 1)
		}
	}
	return []initCase{
		{"info-mismatch", setMember("info", other), obs.ReasonParameters},
		{"info of another responder", setMember("info", info("ctx-1", aliceDID, carolDID)), obs.ReasonParameters},
		{"exportctx-mismatch", setMember("exportCtx", exportContext("ctx-2")), obs.ReasonParameters},
		{"initdid-not-signer", func(w *world, d *draft) {
			*d = *w.draftFor("ctx-1", carolDID, bobDID)
		}, obs.ReasonPeerMismatch},
		{"respdid-other", func(w *world, d *draft) {
			*d = *w.draftFor("ctx-1", aliceDID, carolDID)
		}, obs.ReasonRecipient},
		{"envelope of another recipient", func(_ *world, d *draft) { d.self = carolDID }, obs.ReasonRecipient},
		{"ts-outside-window", at(-121 * time.Second), obs.ReasonStale},
		{"ts-outside-window, future", at(121 * time.Second), obs.ReasonFuture},
		{"ts just too old", at(-120*time.Second - time.Nanosecond), obs.ReasonStale},
		{"ts just too new", at(120*time.Second + time.Nanosecond), obs.ReasonFuture},
		{"ts without an offset", setMember("ts", "2026-09-05T12:00:00"), obs.ReasonMalformed},
		{"nonce-not-uuid", setMember("nonce", "n-0123456789abcdef"), obs.ReasonIdentifier},
		{"enc-31-bytes", setMember("enc", b64(make([]byte, 31))), obs.ReasonMalformed},
		{"ephc-padded", func(_ *world, d *draft) { d.members["ephC"] += "=" }, obs.ReasonNonCanonical},
		{"ctx-with-pipe", func(w *world, d *draft) { *d = *w.draftFor("a|init=b", aliceDID, bobDID) }, obs.ReasonIdentifier},
		{"no ctxID", func(w *world, d *draft) { *d = *w.draftFor("", aliceDID, bobDID) }, obs.ReasonIdentifier},
		{"init-unknown-member", setMember("suite", "x"), obs.ReasonUnknownMember},
		{"init-duplicate-member", replaceRaw(`{`, `{"nonce":"`+nonce1+`",`), obs.ReasonDuplicate},
		{"a missing member", func(_ *world, d *draft) { delete(d.members, "ts") }, obs.ReasonMalformed},
		{"4 KiB + 1", func(w *world, d *draft) {
			replaceRaw("", "")(w, d)
			d.raw = append(d.raw, bytes.Repeat([]byte(" "), 4097-len(d.raw))...)
		}, obs.ReasonTooLarge},
		{"ephc-low-order", setMember("ephC", b64(make([]byte, 32))), obs.ReasonSignature},
		{"low-order enc", setMember("enc", b64(make([]byte, 32))), obs.ReasonSignature},
		{"another task", func(_ *world, d *draft) { d.task = "hpke/complete@v2" }, obs.ReasonParameters},
		{"no task", func(_ *world, d *draft) { d.task = "" }, obs.ReasonParameters},
	}
}

// TestResponderRejects: each fault has its reason, one event, and the same
// error text; nothing is reserved, signed or accepted, and no resolver is
// asked. The nonce of the refused init is still free: the same init without
// its fault is accepted afterwards (00 §7.4).
func TestResponderRejects(t *testing.T) {
	for _, c := range refusedInits() {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			d := w.draft()
			c.change(w, d)
			m := w.message(d)
			resp, err := w.responder.Handle(t.Context(), m)
			wantRejected(t, err, c.reason)
			if !errors.Is(err, wire.ErrNotAccepted) || resp.Outcome != 0 || resp.TaskID != "" || resp.Data != nil {
				t.Fatal(resp, err)
			}
			w.wantOneEvent(c.reason, d.from, m.ID())
			got := w.calls.take()
			if slices.Contains(got, "reserve") || slices.Contains(got, "sign") || slices.Contains(got, "accept") || w.nonces.Len() != 0 || w.registry.count() != 0 {
				t.Fatal("the responder acted on a refused init", got)
			}
			// Only a fault of a public key reaches the KEM key.
			if used := slices.Contains(got, "kem"); used != strings.Contains(c.name, "low-order") {
				t.Fatal("KEM key used:", used)
			}
			if _, err := w.responder.Handle(t.Context(), w.message(w.draft())); err != nil {
				t.Fatal("the refused init has used up its nonce", err)
			}
		})
	}
}

// TestResponderOrder: an init with two neighbouring faults is refused for the
// one that 04 §6 checks first.
func TestResponderOrder(t *testing.T) {
	past := t0().Add(-time.Hour).Format(time.RFC3339)
	steps := []struct {
		reason obs.Reason
		change func(d *draft)
	}{
		{obs.ReasonParameters, func(d *draft) { d.task = "other" }},
		{obs.ReasonIdentifier, func(d *draft) { d.ctx = "a|b" }},
		{obs.ReasonUnknownMember, func(d *draft) { d.members["x"] = "" }},
		{obs.ReasonPeerMismatch, func(d *draft) { d.members["initDid"] = carolDID }},
		{obs.ReasonRecipient, func(d *draft) { d.members["respDid"] = carolDID }},
		{obs.ReasonStale, func(d *draft) { d.members["ts"] = past }},
		{obs.ReasonParameters, func(d *draft) { d.members["info"] = "x" }},
		{obs.ReasonSignature, func(d *draft) { d.members["enc"] = b64(make([]byte, 32)) }},
	}
	for i := range steps {
		w := newWorld(t)
		_, err := w.responder.Handle(t.Context(), w.message(w.draft(func(d *draft) {
			for _, s := range steps[i:] {
				s.change(d)
			}
		})))
		wantRejected(t, err, steps[i].reason)
	}
}

func TestResponderTimeWindow(t *testing.T) {
	for _, off := range []time.Duration{-120 * time.Second, 0, 120 * time.Second} {
		w := newWorld(t)
		d := w.draft()
		at(off)(w, d)
		if _, err := w.responder.Handle(t.Context(), w.message(d)); err != nil {
			t.Fatal(off, err)
		}
	}
}

// TestResponderReplay: the vector nonce-replay. The pair (ctxID, nonce) is
// kept for 600 s (E04-14); the same nonce in another context is another pair.
func TestResponderReplay(t *testing.T) {
	w := newWorld(t)
	if _, err := w.responder.Handle(t.Context(), w.message(w.draft())); err != nil {
		t.Fatal(err)
	}
	w.events.take()
	w.clock.Advance(600 * time.Second)
	m := w.message(w.draft())
	_, err := w.responder.Handle(t.Context(), m) // even with new keys and a new ts
	wantRejected(t, err, obs.ReasonReplay)
	w.wantOneEvent(obs.ReasonReplay, aliceDID, m.ID())
	if len(w.accepted) != 1 {
		t.Fatal("a replay made a session")
	}
	if _, err := w.responder.Handle(t.Context(), w.message(w.draftFor("ctx-2", aliceDID, bobDID))); err != nil {
		t.Fatal(err)
	}
}

// TestResponderReplayRace: of many copies of an init that are handled at the
// same time, one makes a session.
func TestResponderReplayRace(t *testing.T) {
	var accepted atomic.Int32
	w := newWorld(t, func(c *ResponderConfig) {
		c.Accept = func(_ context.Context, s *Session) error { accepted.Add(1); s.Close(); return nil }
	})
	m := w.message(w.draft())
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			var r *core.Rejection
			if _, err := w.responder.Handle(t.Context(), m); err != nil && (!errors.As(err, &r) || r.Reason() != obs.ReasonReplay) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := accepted.Load(); n != 1 {
		t.Fatal(n, "sessions")
	}
}

// TestResponderStoreFailures: a full store and one that has lost its entries
// reject the init (E04-14). A store that fails gives the generic text and
// keeps its cause, and the event says that the init is not at fault.
func TestResponderStoreFailures(t *testing.T) {
	for want, cause := range map[obs.Reason]error{obs.ReasonReplayFull: replay.ErrFull, obs.ReasonReplay: replay.ErrRestored} {
		w := newWorld(t)
		w.replay.err = cause
		m := w.message(w.draft())
		_, err := w.responder.Handle(t.Context(), m)
		wantRejected(t, err, want)
		w.wantOneEvent(want, aliceDID, m.ID())
	}
	w := newWorld(t)
	down := errors.New("database is down")
	w.replay.err = down
	_, err := w.responder.Handle(t.Context(), w.message(w.draft()))
	var r *core.Rejection
	if !errors.Is(err, down) || !errors.Is(err, core.ErrAuthentication) || !errors.Is(err, wire.ErrNotAccepted) || errors.As(err, &r) || err.Error() != core.AuthenticationFailedText {
		t.Fatalf("%v", err)
	}
	if ev := w.events.take(); len(ev) != 1 || ev[0].Outcome != obs.OutcomeRejected || ev[0].Stage != obs.StageReplay || ev[0].Reason != obs.ReasonUnknown {
		t.Fatalf("%+v", ev)
	}
	// A store restored less than 120 s before ts.
	w = newWorld(t)
	w.replay.Store = w.newStore()
	_, err = w.responder.Handle(t.Context(), w.message(w.draft()))
	wantRejected(t, err, obs.ReasonReplay)
	// ts becomes too old while the nonce is reserved.
	w = newWorld(t)
	d := w.draft()
	at(-120*time.Second)(w, d)
	m := w.message(d)
	w.replay.Store = lateStore{w}
	_, err = w.responder.Handle(t.Context(), m)
	wantRejected(t, err, obs.ReasonStale)
	w.wantOneEvent(obs.ReasonStale, aliceDID, m.ID())
	ctx, cancel := context.WithCancel(t.Context())
	m = w.message(w.draft())
	w.replay.Store = w.nonces
	cancel()
	w.events.take()
	if _, err = w.responder.Handle(ctx, m); !errors.Is(err, context.Canceled) || !errors.Is(err, wire.ErrNotAccepted) {
		t.Fatal(err)
	}
}

type lateStore struct{ w *world }

func (s lateStore) Reserve(context.Context, replay.Reservation) error {
	s.w.clock.Advance(time.Second)
	return replay.ErrInvalid
}
func (s lateStore) RestoredAt() time.Time { return time.Time{} }

func TestResponderClockFails(t *testing.T) {
	w := newWorld(t, func(c *ResponderConfig) { c.Clock = clock.Failing(errors.New("no time")) })
	_, err := w.responder.Handle(t.Context(), w.message(w.draft()))
	wantRejected(t, err, obs.ReasonClock)
}

// TestResponderHostFailures: an error of the host after the last check is not
// a refusal, so the transport signs an InternalError (00 §7.5 item 2). It is
// reported, no session stays open, and the nonce is used.
func TestResponderHostFailures(t *testing.T) {
	down := errors.New("host failure")
	var given *Session
	for name, change := range map[string]func(*ResponderConfig){
		"signer": func(c *ResponderConfig) { c.Signer.(*spySigner).err = down },
		"accept": func(c *ResponderConfig) {
			c.Accept = func(_ context.Context, s *Session) error { given = s; return down }
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, change)
			resp, err := w.responder.Handle(t.Context(), w.message(w.draft()))
			if !errors.Is(err, down) || errors.Is(err, wire.ErrNotAccepted) || errors.Is(err, core.ErrAuthentication) || resp.Data != nil {
				t.Fatal(resp, err)
			}
			if ev := w.events.take(); len(ev) != 1 || ev[0].Outcome != obs.OutcomeDiagnostic || ev[0].Stage != obs.StageDeliver {
				t.Fatalf("%+v", ev)
			}
			if w.nonces.Len() != 1 || len(w.accepted) != 0 {
				t.Fatal("nonce or session")
			}
		})
	}
	if _, err := given.Open(make([]byte, 64), nil); !errors.Is(err, session.ErrClosed) {
		t.Fatal("the refused session is open", err)
	}
}

// TestResponderErasesTheSeed: 00 §7.3 item 3. Only the session keeps a copy.
func TestResponderErasesTheSeed(t *testing.T) {
	down := errors.New("host failure")
	for name, signerErr := range map[string]error{"success": nil, "failure": down} {
		w := newWorld(t)
		w.bobSigner.err = signerErr
		a, err := w.responder.agree(t.Context(), w.message(w.draft()))
		if err != nil || a.seed.Len() != 32 {
			t.Fatal(name, err)
		}
		if _, err := w.responder.respond(t.Context(), a, w.alice.Public()); !errors.Is(err, signerErr) {
			t.Fatal(name, err)
		}
		if !a.seed.Destroyed() {
			t.Error(name, "the seed is not erased")
		}
	}
}

func parsed(t *testing.T, m map[string]any) wire.Parsed {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	p, err := wire.Parse(b, core.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestPrecheck: the cookie and the ctxID are checked on the unverified
// envelope, before any resolver call, signature or KEM operation (04 §2, §7).
// The transport reports the refusal, so Precheck does not.
func TestPrecheck(t *testing.T) {
	envelope := func(task, ctx, cookie string) wire.Parsed {
		m := map[string]any{"id": "m-1", "did": aliceDID, "recipient": bobDID, "created": "2026-09-05T12:00:00Z",
			"nonce": "n-0123456789abcdef", "payload": "", "signature": "AAAA"}
		if task != "" {
			m["task_id"] = task
		}
		if ctx != "" {
			m["context_id"] = ctx
		}
		if cookie != "" {
			m["metadata"] = map[string]string{"cookie": cookie}
		}
		return parsed(t, m)
	}
	asked := 0
	var seen context.Context
	withCookie := newWorld(t, func(c *ResponderConfig) {
		c.Cookie = func(ctx context.Context, p wire.Parsed) error {
			asked, seen = asked+1, ctx
			if v, _ := p.Metadata("cookie"); v != "ctx-1" {
				return errors.New("wrong cookie")
			}
			return nil
		}
	})
	none := newWorld(t)
	for _, c := range []struct {
		name   string
		w      *world
		p      wire.Parsed
		asked  int
		reason obs.Reason
	}{
		{"no cookie needed", none, envelope(Task, "ctx-1", ""), 0, 0},
		{"no cookie needed, bad ctxID", none, envelope(Task, "a|init=b", ""), 0, obs.ReasonIdentifier},
		{"no cookie needed, no ctxID", none, envelope(Task, "", ""), 0, obs.ReasonIdentifier},
		{"right cookie", withCookie, envelope(Task, "ctx-1", "ctx-1"), 1, 0},
		{"wrong cookie", withCookie, envelope(Task, "ctx-1", "x"), 1, obs.ReasonCookie},
		{"no cookie", withCookie, envelope(Task, "ctx-1", ""), 1, obs.ReasonCookie},
		{"bad ctxID before the cookie", withCookie, envelope(Task, "a|init=b", "x"), 0, obs.ReasonIdentifier},
		{"an application message", withCookie, envelope("task-7", "a|init=b", ""), 0, 0},
		{"a message without a task", withCookie, envelope("", "", ""), 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			asked = 0
			ctx := context.WithValue(t.Context(), ctxKey{}, c.name)
			err := c.w.responder.Precheck(ctx, c.p)
			if c.reason != 0 {
				wantRejected(t, err, c.reason)
			} else if err != nil {
				t.Fatal(err)
			}
			if asked != c.asked || asked == 1 && seen.Value(ctxKey{}) != c.name {
				t.Fatal("cookie check: calls", asked)
			}
			if c.w.registry.count() != 0 || len(c.w.calls.take()) != 0 || len(c.w.events.take()) != 0 {
				t.Fatal("the precheck did more than check")
			}
		})
	}
}

// TestHandleRepeatsThePrecheck: Handle refuses a wrong ctxID and a missing or
// wrong cookie itself, before the KEM key is used, and the nonce of the init
// stays free. This is a second line of defence only: a host that did not wire
// Precheck has resolved the peer and verified a signature by then, which 04 §2
// and §7 forbid. The cookie check sees the same envelope both times, with the
// DIDs as they were sent.
func TestHandleRepeatsThePrecheck(t *testing.T) {
	var seen []string
	w := newWorld(t, func(c *ResponderConfig) {
		c.Cookie = func(ctx context.Context, p wire.Parsed) error {
			cookie, _ := p.Metadata("cookie")
			seen = append(seen, p.ContextID()+" "+p.DID().AsSent()+" "+p.TaskID()+" "+cookie+" "+ctx.Value(ctxKey{}).(string))
			if cookie != "good" {
				return errors.New("wrong cookie")
			}
			return nil
		}
	})
	ctx := context.WithValue(t.Context(), ctxKey{}, "c")
	for _, c := range []struct {
		cookie, ctxID string
		reason        obs.Reason
	}{
		{"", "ctx-1", obs.ReasonCookie}, {"bad", "ctx-1", obs.ReasonCookie}, {"good", "a|init=b", obs.ReasonIdentifier},
	} {
		seen = nil
		d := w.draftFor(c.ctxID, aliceDID, bobDID)
		d.cookie = c.cookie
		d.members["info"] = "wrong" // a later fault, which must not be reached
		m := w.message(d)
		_, err := w.responder.Handle(ctx, m)
		wantRejected(t, err, c.reason)
		if !errors.Is(err, wire.ErrNotAccepted) || len(w.calls.take()) != 0 || w.nonces.Len() != 0 {
			t.Fatal("the init was used", err)
		}
		w.wantOneEvent(c.reason, aliceDID, m.ID())
		if asked := c.reason == obs.ReasonCookie; asked != (len(seen) == 1) {
			t.Fatal(seen)
		}
	}
	seen = nil
	d := w.draft()
	d.cookie = "good"
	if _, err := w.responder.Handle(ctx, w.message(d)); err != nil {
		t.Fatal(err)
	}
	if want := "ctx-1 " + aliceDID + " hpke/complete@v1 good c"; !slices.Equal(seen, []string{want}) {
		t.Fatal(seen)
	}
}

type curveKey struct {
	crypto.KEMKey
	curve ecdh.Curve
	pub   *ecdh.PublicKey
}

func (k curveKey) Curve() ecdh.Curve          { return k.curve }
func (k curveKey) PublicKey() *ecdh.PublicKey { return k.pub }

type keyless struct{ crypto.Signer }

func (keyless) Public() crypto.PublicKey { return nil }

func TestNewResponderNeedsEverything(t *testing.T) {
	good := newWorld(t).config
	p256, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	p256Signer, err := crypto.NewP256Signer(fixed(1))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ResponderConfig){
		"clock":                func(c *ResponderConfig) { c.Clock = nil },
		"settings":             func(c *ResponderConfig) { c.Settings = core.Settings{} },
		"replay":               func(c *ResponderConfig) { c.Replay = nil },
		"resolver":             func(c *ResponderConfig) { c.Resolver = nil },
		"own DID":              func(c *ResponderConfig) { c.Self = did.DID{} },
		"signer":               func(c *ResponderConfig) { c.Signer = nil },
		"signer without a key": func(c *ResponderConfig) { c.Signer = keyless{} },
		"P-256 signer":         func(c *ResponderConfig) { c.Signer = p256Signer },
		"KEM key":              func(c *ResponderConfig) { c.KEMKey = nil },
		"KEM key curve":        func(c *ResponderConfig) { c.KEMKey = curveKey{c.KEMKey, ecdh.P256(), c.KEMKey.PublicKey()} },
		"KEM key without key":  func(c *ResponderConfig) { c.KEMKey = curveKey{c.KEMKey, ecdh.X25519(), nil} },
		"KEM key of P-256":     func(c *ResponderConfig) { c.KEMKey = curveKey{c.KEMKey, ecdh.X25519(), p256.PublicKey()} },
		"KEM key of two names": func(c *ResponderConfig) { c.KEMKey = curveKey{c.KEMKey, ecdh.X25519(), kemKey(t, 9).PublicKey()} },
		"lifetime":             func(c *ResponderConfig) { c.Lifetime = session.Lifetime{} },
		"lifetime over 24 h":   func(c *ResponderConfig) { c.Lifetime.MaxAge = 24*time.Hour + 1 },
		"accept":               func(c *ResponderConfig) { c.Accept = nil },
	} {
		c := good
		change(&c)
		if r, err := NewResponder(c); !errors.Is(err, ErrConfig) || r != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, r := range []*Responder{nil, {}} {
		if _, err := r.Handle(t.Context(), wire.VerifiedMessage{}); !errors.Is(err, ErrConfig) {
			t.Error(err)
		}
		if err := r.Precheck(t.Context(), wire.Parsed{}); !errors.Is(err, ErrConfig) {
			t.Error(err)
		}
	}
}

// TestResponderNeedsAVerifiedMessage: the zero VerifiedMessage belongs to no
// verified envelope.
func TestResponderNeedsAVerifiedMessage(t *testing.T) {
	w := newWorld(t)
	_, err := w.responder.Handle(t.Context(), wire.VerifiedMessage{})
	wantRejected(t, err, obs.ReasonParameters)
}
