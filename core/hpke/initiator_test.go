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
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/session"
	"github.com/sage-x-project/sage/core/wire"
)

// TestInitiatorInit: the init object and its message, byte by byte (04 §6.0,
// §6), and a new context, nonce and keys for every handshake.
func TestInitiatorInit(t *testing.T) {
	w := newWorld(t)
	i := w.initiator()
	x, y := w.start(i), w.start(i)
	uuid := regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	m := x.init
	if x.msg.TaskID != "hpke/complete@v1" || x.msg.Recipient.String() != bobDID || !uuid.MatchString(x.msg.ID) || !uuid.MatchString(x.msg.ContextID) || x.msg.Role != "" || x.msg.Metadata != nil {
		t.Fatalf("%+v", x.msg)
	}
	if len(m) != 8 || m["initDid"] != aliceDID || m["respDid"] != bobDID || m["info"] != info(x.msg.ContextID, aliceDID, bobDID) ||
		m["exportCtx"] != exportContext(x.msg.ContextID) || !uuid.MatchString(m["nonce"]) || m["ts"] != "2026-09-05T12:00:00.000000000Z" ||
		len(unb64(t, m["enc"])) != 32 || len(unb64(t, m["ephC"])) != 32 {
		t.Fatalf("%v", m)
	}
	if canonical, err := jcs.Canonicalize(x.msg.Payload, jcs.SignedLimits()); err != nil || !bytes.Equal(canonical, x.msg.Payload) {
		t.Fatal("the payload is not in canonical form", err)
	}
	for _, name := range []string{"nonce", "enc", "ephC", "info", "exportCtx"} {
		if m[name] == y.init[name] {
			t.Errorf("two inits have the same %s", name)
		}
	}
	if x.msg.ID == y.msg.ID {
		t.Error("two inits have the same message id")
	}
}

// TestInitiatorUsesCanonicalDIDs: 06 §2, whatever form the host configured.
func TestInitiatorUsesCanonicalDIDs(t *testing.T) {
	w := newWorld(t)
	i := w.initiator(func(c *InitiatorConfig) { c.Self = parseDID(t, strings.Replace(aliceDID, "ethereum", "eth", 1)) })
	msg, pending, err := i.Start(t.Context(), parseDID(t, strings.Replace(bobDID, "ethereum", "eth", 1)))
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	x := w.send(msg, pending, aliceDID, bobDID)
	if x.init["initDid"] != aliceDID || x.init["respDid"] != bobDID {
		t.Fatal(x.init)
	}
	if _, err := x.finish(x.data(&reply{kid: "k"})); err != nil {
		t.Fatal(err)
	}
}

// TestInitiatorNeedsAUsableKEMKey: 04 §3. Without a KEM key that the registry
// selects, no handshake starts; kem-key-revoked and kem-field-not-listed are
// the fixtures of errata §11.
func TestInitiatorNeedsAUsableKEMKey(t *testing.T) {
	for name, c := range map[string]struct {
		change func(w *world, r *did.Record)
		reason obs.Reason
	}{
		"kem-key-revoked": {func(w *world, r *did.Record) {
			r.PublicKEMKey, r.Keys = r.Keys[1].KeyData, r.Keys[:1]
		}, obs.ReasonKeyNotEligible},
		"kem-field-not-listed": {func(w *world, r *did.Record) {
			r.PublicKEMKey = listedKEM(kemKey(t, 9)).KeyData
		}, obs.ReasonKeyNotEligible},
		"no KEM key":        {func(w *world, r *did.Record) { r.Keys = r.Keys[:1] }, obs.ReasonKeyNotEligible},
		"low-order KEM key": {func(w *world, r *did.Record) { r.Keys[1].KeyData = make([]byte, 32) }, obs.ReasonKeyNotEligible},
		"inactive":          {func(w *world, r *did.Record) { r.IsActive = false }, obs.ReasonInactive},
		"unknown agent":     {func(w *world, r *did.Record) { r.DID = parseDID(t, carolDID); delete(w.registry.recs, bobDID) }, obs.ReasonResolution},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			rec := record(t, bobDID, listed(t, bobDID, w.bob), listedKEM(w.kem))
			c.change(w, &rec)
			w.registry.set(rec)
			msg, pending, err := w.initiator().Start(t.Context(), parseDID(t, bobDID))
			wantRejected(t, err, c.reason)
			w.wantOneEvent(c.reason, bobDID, "") // no message exists yet
			if pending != nil || msg.Payload != nil || msg.ID != "" {
				t.Fatal("a handshake started")
			}
		})
	}
}

func TestInitiatorStartFailures(t *testing.T) {
	w := newWorld(t)
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), ctxKey{}, "start"))
	_, pending, err := w.initiator().Start(ctx, parseDID(t, bobDID))
	if err != nil || w.registry.ctx.Value(ctxKey{}) != "start" {
		t.Fatal(err)
	}
	pending.Close()
	cancel()
	_, _, err = w.initiator().Start(ctx, parseDID(t, bobDID))
	wantRejected(t, err, obs.ReasonResolution)
	_, _, err = w.initiator().Start(t.Context(), did.DID{})
	wantRejected(t, err, obs.ReasonResolution)
	late := &lateClock{Clock: w.clock, left: 1, err: errors.New("no time")} // the resolution reads it first
	_, _, err = w.initiator(func(c *InitiatorConfig) { c.Clock = late }).Start(t.Context(), parseDID(t, bobDID))
	wantRejected(t, err, obs.ReasonClock)
}

// lateClock fails after left reads.
type lateClock struct {
	clock.Clock
	left int
	err  error
}

func (c *lateClock) Now() (time.Time, error) {
	if c.left == 0 {
		return time.Time{}, c.err
	}
	c.left--
	return c.Clock.Now()
}

// TestInitiatorAcceptsAResponse: a response from a responder that shares no
// code with the initiator. The session works at once, with the same keys, and
// ts only informs (E04-17). The peer is resolved again, with the context of
// the caller.
func TestInitiatorAcceptsAResponse(t *testing.T) {
	for name, r := range map[string]*reply{
		"plain":         {kid: "kid-1"},
		"longest kid":   {kid: strings.Repeat("~", 128)},
		"kid of spaces": {kid: " "},
		"old ts":        {kid: "k", member: func(m map[string]string) { m["ts"] = "1999-01-01T00:00:00Z" }},
		"ts is no time": {kid: "k", member: func(m map[string]string) { m["ts"] = "" }},
		"alias DID":     {kid: "k", member: func(m map[string]string) { m["did"] = strings.Replace(bobDID, "ethereum", "eth", 1) }},
		"other JSON form": {kid: "k", raw: func(b []byte) []byte {
			return bytes.ReplaceAll(b, []byte(`","`), []byte("\" ,\n\""))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			x := w.start(w.initiator())
			answer := x.answer(bobDID, aliceDID, wire.Response{Outcome: wire.Success, Data: x.data(r)}) // task_id is optional in 08 §2
			s, err := x.pending.Finish(context.WithValue(t.Context(), ctxKey{}, "finish"), answer)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if s.Peer().String() != bobDID || s.ContextID() != x.msg.ContextID || s.KeyID() != r.kid {
				t.Fatal(s.Peer(), s.ContextID(), s.KeyID())
			}
			if w.registry.count() != 1 || w.registry.ctx.Value(ctxKey{}) != "finish" || len(w.events.take()) != 0 || !x.erased() {
				t.Fatal("resolver calls, events or secrets")
			}
			rec, err := s.Seal([]byte("hello"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := w.responderOf(r.seed).Open(rec, nil); err != nil || string(got) != "hello" {
				t.Fatal(got, err)
			}
			if _, err := x.pending.Finish(t.Context(), answer); !errors.Is(err, ErrFinished) {
				t.Fatal("a second session for one handshake", err)
			}
		})
	}
}

type responseCase struct {
	name   string
	reply  reply
	reason obs.Reason
	key    bool // the rule needs the responder's key, so the peer is resolved
}

func change(name string, f func(string) string) func(map[string]string) {
	return func(m map[string]string) { m[name] = f(m[name]) }
}

func replaced(name, value string) func(map[string]string) {
	return change(name, func(string) string { return value })
}

// flipped changes the first bit of a base64url value, lastFlipped the last one.
func flipped(name string) func(map[string]string) {
	return change(name, func(s string) string {
		b, _ := base64.RawURLEncoding.DecodeString(s)
		b[0] ^= 0x80
		return b64(b)
	})
}

func lastFlipped(name string) func(map[string]string) {
	return change(name, func(s string) string {
		b, _ := base64.RawURLEncoding.DecodeString(s)
		b[len(b)-1] ^= 1
		return b64(b)
	})
}

// refusedResponses has one fault for every rule of E04-09, the response
// rejects of errata §11 among them.
func refusedResponses(t *testing.T) []responseCase {
	other := func(s string) string { h := sha256.Sum256([]byte(s)); return b64(h[:]) }
	return []responseCase{
		{"resp-v2", reply{member: replaced("v", "v2")}, obs.ReasonParameters, false},
		{"resp-task", reply{member: replaced("task", "hpke/complete@v2")}, obs.ReasonParameters, false},
		{"ctx", reply{member: replaced("ctx", "ctx-other")}, obs.ReasonParameters, false},
		{"resp-did", reply{member: replaced("did", carolDID)}, obs.ReasonPeerMismatch, false},
		{"did is no DID", reply{member: replaced("did", "bob")}, obs.ReasonPeerMismatch, false},
		{"resp-enc-echo", reply{member: flipped("enc")}, obs.ReasonParameters, false},
		{"ephC echo", reply{member: flipped("ephC")}, obs.ReasonParameters, false},
		{"resp-infohash", reply{member: change("infoHash", other)}, obs.ReasonParameters, false},
		{"exportCtxHash", reply{member: change("exportCtxHash", other)}, obs.ReasonParameters, false},
		{"empty kid", reply{kid: "-"}, obs.ReasonIdentifier, false},
		{"kid of 129 characters", reply{kid: strings.Repeat("k", 129)}, obs.ReasonIdentifier, false},
		{"kid with a line feed", reply{kid: "kid\n1"}, obs.ReasonIdentifier, false},
		{"kid not ASCII", reply{kid: "kid-é"}, obs.ReasonIdentifier, false},
		{"ephS of 31 bytes", reply{member: replaced("ephS", b64(make([]byte, 31)))}, obs.ReasonMalformed, false},
		{"ephS padded", reply{member: change("ephS", func(s string) string { return s + "=" })}, obs.ReasonNonCanonical, false},
		{"low-order ephS", reply{ephS: make([]byte, 32)}, obs.ReasonSignature, true},
		{"resp-sig-bad", reply{signed: flipped("sigB64")}, obs.ReasonSignature, true},
		{"signature of another key", reply{key: k1Key(t, 9)}, obs.ReasonSignature, true},
		{"signature of another algorithm", reply{key: edKey(t, 9)}, obs.ReasonSignature, true},
		{"sigB64 padded", reply{signed: change("sigB64", func(s string) string { return s + "=" })}, obs.ReasonNonCanonical, true},
		{"sigB64 empty", reply{signed: replaced("sigB64", "")}, obs.ReasonSignature, true},
		{"a member changed after signing", reply{signed: replaced("ts", "2026-09-05T12:00:01.000000000Z")}, obs.ReasonSignature, true},
		{"resp-acktag-bitflip", reply{member: flipped("ackTagB64")}, obs.ReasonSignature, true},
		{"last bit of the ackTag", reply{member: lastFlipped("ackTagB64")}, obs.ReasonSignature, true},
		{"ackTag of 31 bytes", reply{member: replaced("ackTagB64", b64(make([]byte, 31)))}, obs.ReasonMalformed, true},
		{"kid that the ackTag does not cover", reply{member: replaced("kid", "kid-2")}, obs.ReasonSignature, true},
		{"14th member", reply{member: replaced("x", "")}, obs.ReasonUnknownMember, false},
		{"12 members", reply{member: func(m map[string]string) { delete(m, "ts") }}, obs.ReasonMalformed, false},
		{"duplicate member", reply{raw: func(b []byte) []byte { return append([]byte(`{"v":"v1",`), b[1:]...) }}, obs.ReasonDuplicate, false},
		{"not JSON", reply{raw: func([]byte) []byte { return []byte("ok") }}, obs.ReasonMalformed, false},
		{"over 64 KiB", reply{raw: func(b []byte) []byte { return append(b, bytes.Repeat([]byte(" "), 64<<10)...) }}, obs.ReasonTooLarge, false},
	}
}

// TestInitiatorRejects: one mutation per check of E04-09. The host gets the
// generic error and no session, the reason is reported once, the secrets are
// erased, and the handshake is over.
func TestInitiatorRejects(t *testing.T) {
	for _, c := range refusedResponses(t) {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			x := w.start(w.initiator())
			r := c.reply
			switch r.kid {
			case "":
				r.kid = "kid-1"
			case "-":
				r.kid = ""
			}
			good := x.data(&reply{kid: "kid-1"})
			s, err := x.finish(x.data(&r))
			wantRejected(t, err, c.reason)
			w.wantOneEvent(c.reason, bobDID, x.msg.ID)
			if s != nil || !x.erased() {
				t.Fatal("a session, or secrets that are not erased")
			}
			if asked := w.registry.count() != 0; asked != c.key {
				t.Fatal("the peer was resolved:", asked)
			}
			if _, err := x.finish(good); !errors.Is(err, ErrFinished) {
				t.Fatal("the handshake went on", err)
			}
		})
	}
}

// TestInitiatorNeedsTheRightResponse: the wire response must be a success, by
// the peer, to the init.
func TestInitiatorNeedsTheRightResponse(t *testing.T) {
	w := newWorld(t)
	i := w.initiator()
	refused := func(x *exchange, r wire.VerifiedResponse, want obs.Reason) {
		t.Helper()
		_, err := x.pending.Finish(t.Context(), r)
		wantRejected(t, err, want)
		w.wantOneEvent(want, bobDID, x.msg.ID)
		if !x.erased() {
			t.Fatal("secrets are not erased")
		}
	}
	x := w.start(i)
	refused(x, wire.VerifiedResponse{}, obs.ReasonParameters)
	x = w.start(i)
	refused(x, x.answer(bobDID, aliceDID, wire.Response{Outcome: wire.Failure, Data: x.data(&reply{kid: "k"})}), obs.ReasonParameters)
	x = w.start(i)
	refused(x, x.answer(bobDID, aliceDID, wire.Response{Outcome: wire.InternalError}), obs.ReasonParameters)
	x, y := w.start(i), w.start(i)
	refused(x, y.answer(bobDID, aliceDID, success(x.data(&reply{kid: "k"}))), obs.ReasonParameters)

	// The host sent the init to another agent, or as another agent.
	w.registry.set(record(t, carolDID, listed(t, carolDID, w.bob)))
	msg, pending, err := i.Start(t.Context(), parseDID(t, bobDID))
	if err != nil {
		t.Fatal(err)
	}
	msg.Recipient = parseDID(t, carolDID)
	x = w.send(msg, pending, aliceDID, carolDID)
	refused(x, x.answer(carolDID, aliceDID, success(x.data(&reply{kid: "k"}))), obs.ReasonPeerMismatch)
	w.registry.set(record(t, carolDID, listed(t, carolDID, w.alice)))
	if msg, pending, err = i.Start(t.Context(), parseDID(t, bobDID)); err != nil {
		t.Fatal(err)
	}
	x = w.send(msg, pending, carolDID, bobDID)
	refused(x, x.answer(bobDID, carolDID, success(x.data(&reply{kid: "k"}))), obs.ReasonParameters)
}

// TestInitiatorResolvesThePeerAgain: sigB64 must verify under the key that is
// registered when the response comes, and the KEM key of the init must still
// be registered (00 §7.3 item 5).
func TestInitiatorResolvesThePeerAgain(t *testing.T) {
	for name, c := range map[string]struct {
		change func(w *world)
		reason obs.Reason
	}{
		"signing key replaced": {func(w *world) {
			w.registry.set(record(t, bobDID, listed(t, bobDID, k1Key(t, 9)), listedKEM(w.kem)))
		}, obs.ReasonSignature},
		"KEM key revoked":  {func(w *world) { w.registry.set(record(t, bobDID, listed(t, bobDID, w.bob))) }, obs.ReasonKeyNotEligible},
		"KEM key replaced": {func(w *world) { w.registry.set(record(t, bobDID, listed(t, bobDID, w.bob), listedKEM(kemKey(t, 9)))) }, obs.ReasonKeyNotEligible},
		"agent gone":       {func(w *world) { delete(w.registry.recs, bobDID) }, obs.ReasonResolution},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			x := w.start(w.initiator())
			answer := x.answer(bobDID, aliceDID, success(x.data(&reply{kid: "k"})))
			c.change(w)
			_, err := x.pending.Finish(t.Context(), answer)
			wantRejected(t, err, c.reason)
			w.wantOneEvent(c.reason, bobDID, x.msg.ID)
			if !x.erased() {
				t.Fatal("secrets are not erased")
			}
		})
	}
}

// TestInitiatorPinsNoKey: only the registry says which key a peer has. After
// the peer has replaced its signing key, the same Initiator takes the new one,
// and a response under the old one fails.
func TestInitiatorPinsNoKey(t *testing.T) {
	w := newWorld(t)
	i := w.initiator()
	s, err := w.start(i).answered(nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	old := w.bob
	w.bob = k1Key(t, 9)
	w.registry.set(record(t, bobDID, listed(t, bobDID, w.bob), listedKEM(w.kem)))
	if s, err = w.start(i).answered(nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	_, err = w.start(i).answered(old)
	wantRejected(t, err, obs.ReasonSignature)
}

// TestFinishPanics: a resolver that panics leaves no secrets, and the handshake
// is over.
func TestFinishPanics(t *testing.T) {
	w := newWorld(t)
	x := w.start(w.initiator())
	answer := x.answer(bobDID, aliceDID, success(x.data(&reply{kid: "k"})))
	w.registry.hook = func() { panic("resolver bug") }
	func() {
		defer func() {
			if recover() != "resolver bug" {
				t.Error("the panic is lost")
			}
		}()
		_, _ = x.pending.Finish(t.Context(), answer)
	}()
	if _, err := x.pending.Finish(t.Context(), answer); !errors.Is(err, ErrFinished) || !x.erased() {
		t.Fatal(err)
	}
}

func TestInitiatorClockFailsAtTheEnd(t *testing.T) {
	w := newWorld(t)
	for left := 2; left < 6; left++ { // Start reads it twice, Finish four times
		c := &lateClock{Clock: w.clock, left: left, err: errors.New("no time")}
		x := w.start(w.initiator(func(cfg *InitiatorConfig) { cfg.Clock = c }))
		_, err := x.finish(x.data(&reply{kid: "k"}))
		wantRejected(t, err, obs.ReasonClock)
		if w.wantOneEvent(obs.ReasonClock, bobDID, x.msg.ID); !x.erased() || !errors.Is(err, c.err) {
			t.Fatal(left, "reads, then: secrets, or no cause", err)
		}
	}
}

// TestInitiatorSessionLifetime: the session has the bounds that the host chose.
func TestInitiatorSessionLifetime(t *testing.T) {
	w := newWorld(t)
	x := w.start(w.initiator(func(c *InitiatorConfig) {
		c.Lifetime = session.Lifetime{MaxAge: time.Hour, IdleTimeout: time.Minute, MaxMessages: 5}
	}))
	s, err := x.finish(x.data(&reply{kid: "k"}))
	if err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(time.Minute + time.Second)
	if _, err := s.Seal([]byte("x"), nil); !errors.Is(err, session.ErrExpired) {
		t.Fatal(err)
	}
}

// TestPendingClose: the host gives up. The secrets are erased and no response
// is taken any more.
func TestPendingClose(t *testing.T) {
	w := newWorld(t)
	x := w.start(w.initiator())
	if x.erased() {
		t.Fatal("no secrets")
	}
	x.pending.Close()
	x.pending.Close()
	if !x.erased() {
		t.Fatal("Close keeps the secrets")
	}
	if _, err := x.finish(x.data(&reply{kid: "k"})); !errors.Is(err, ErrFinished) || w.registry.count() != 0 {
		t.Fatal(err, "or a resolution for nothing")
	}
	(*Pending)(nil).Close()
	(&Pending{}).Close()
	if _, err := (&Pending{}).Finish(t.Context(), wire.VerifiedResponse{}); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
}

// TestAbandonedHandshake: the secrets of an init that is never answered are
// erased after 300 s, although nobody calls the core again.
func TestAbandonedHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newWorld(t)
		x := w.start(w.initiator())
		time.Sleep(300*time.Second - time.Nanosecond)
		synctest.Wait()
		if x.erased() {
			t.Fatal("erased too early")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if !x.erased() {
			t.Fatal("the secrets stay")
		}
		if _, err := x.finish(x.data(&reply{kid: "k"})); !errors.Is(err, ErrFinished) {
			t.Fatal(err)
		}
	})
}

// TestFinishRace: of many calls with the same response, one makes a session,
// also while the host closes the handshake.
func TestFinishRace(t *testing.T) {
	for _, closing := range []bool{false, true} {
		w := newWorld(t)
		x := w.start(w.initiator())
		answer := x.answer(bobDID, aliceDID, success(x.data(&reply{kid: "k"})))
		var made atomic.Int32
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				s, err := x.pending.Finish(t.Context(), answer)
				if err == nil {
					made.Add(1)
					s.Close()
				} else if !errors.Is(err, ErrFinished) {
					t.Error(err)
				}
			})
		}
		if closing {
			x.pending.Close()
		}
		wg.Wait()
		if n := made.Load(); n > 1 || n == 0 && !closing || !x.erased() {
			t.Fatal(n, "sessions, or secrets that are not erased")
		}
	}
}

func TestNewInitiatorNeedsEverything(t *testing.T) {
	good := newWorld(t).initiatorConfig()
	p256, err := crypto.NewP256Signer(fixed(1))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*InitiatorConfig){
		"clock":     func(c *InitiatorConfig) { c.Clock = nil },
		"settings":  func(c *InitiatorConfig) { c.Settings = core.Settings{} },
		"resolver":  func(c *InitiatorConfig) { c.Resolver = nil },
		"own DID":   func(c *InitiatorConfig) { c.Self = did.DID{} },
		"key":       func(c *InitiatorConfig) { c.Key = nil },
		"P-256 key": func(c *InitiatorConfig) { c.Key = p256.Public() },
		"lifetime":  func(c *InitiatorConfig) { c.Lifetime = session.Lifetime{} },
	} {
		c := good
		change(&c)
		if i, err := NewInitiator(c); !errors.Is(err, ErrConfig) || i != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, i := range []*Initiator{nil, {}} {
		if _, _, err := i.Start(t.Context(), good.Self); !errors.Is(err, ErrConfig) {
			t.Error(err)
		}
	}
}

// TestInitiatorPrintsNoSecret: 00 §7.6. The nonce is not secret, but it does
// not belong in a log either.
func TestInitiatorPrintsNoSecret(t *testing.T) {
	w := newWorld(t)
	x := w.start(w.initiator())
	p := *x.pending.p
	secrets := map[string][]byte{"nonce": []byte(x.init["nonce"])}
	for name, s := range map[string]interface {
		Use(func([]byte) error) error
	}{"exporter": p.exporter, "private key": p.private} {
		if err := s.Use(func(b []byte) error { secrets[name] = bytes.Clone(b); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	for name, v := range map[string]any{"pending": x.pending, "pending value": *x.pending, "in a struct": struct{ p *Pending }{x.pending}, "in a struct, by value": struct{ p Pending }{*x.pending}} {
		out := printed(v)
		for secret, b := range secrets {
			if found := leaks(out, b); found != nil {
				t.Errorf("%s prints the %s: %v", name, secret, found)
			}
		}
	}
	s, _ := w.handshake()
	out := printed(s) + printed(*s)
	for secret, b := range secrets {
		if found := leaks(out, b); found != nil {
			t.Errorf("the session prints the %s: %v", secret, found)
		}
	}
}
