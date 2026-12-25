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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/internal/syntax"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/secret"
)

const (
	aliceDID = "did:sage:ethereum:0x1111111111111111111111111111111111111111"
	bobDID   = "did:sage:ethereum:0x2222222222222222222222222222222222222222"
	carolDID = "did:sage:ethereum:0x3333333333333333333333333333333333333333"
	nonce1   = "n-0123456789abcdef"
	nonce2   = "n-0123456789abcdeg"
)

var ctx = context.Background()

func t0() time.Time { return time.Unix(1788609600, 0).UTC() }

func parseDID(t testing.TB, s string) did.DID {
	t.Helper()
	d, err := did.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func edKey(t testing.TB, seed byte) crypto.Signer {
	t.Helper()
	s, err := crypto.NewEd25519Signer(secret.From(bytes.Repeat([]byte{seed}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func k1Key(t testing.TB, seed byte) crypto.Signer {
	t.Helper()
	s, err := crypto.NewSecp256k1Signer(secret.From(bytes.Repeat([]byte{seed}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func record(t testing.TB, k crypto.Signer, d string, active bool) did.Record {
	t.Helper()
	data := k.Public().Bytes()
	proof, err := crypto.SignPoP(ctx, k, d, data)
	if err != nil {
		t.Fatal(err)
	}
	typ := did.KeyTypeEd25519
	if k.Public().Alg() == crypto.AlgES256K {
		typ = did.KeyTypeECDSA
	}
	return did.Record{DID: parseDID(t, d), IsActive: active,
		Keys: []did.Key{{Type: typ, KeyData: data, Signature: proof.Bytes(), Verified: true}}}
}

// failingClock fails after left reads.
type failingClock struct {
	clock.Clock
	left int
}

func (c *failingClock) Now() (time.Time, error) {
	if c.left == 0 {
		return time.Time{}, errors.New("no time")
	}
	c.left--
	return c.Clock.Now()
}

type registry struct {
	mu    sync.Mutex
	clock clock.Clock
	recs  map[string]did.Record
	calls int
	hook  func()
}

func (r *registry) Resolve(ctx context.Context, d did.DID) (did.Record, did.Observation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if err := ctx.Err(); err != nil {
		return did.Record{}, did.Observation{}, err
	}
	if r.hook != nil {
		r.hook()
	}
	rec, ok := r.recs[d.String()]
	if !ok {
		return did.Record{}, did.Observation{}, errors.New("unknown agent")
	}
	now, err := r.clock.Now()
	return rec, did.Observation{At: now, Source: "test"}, err
}

type events struct {
	mu  sync.Mutex
	all []obs.Event
}

func (e *events) Trace(_ context.Context, ev obs.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.all = append(e.all, ev)
}

func (e *events) take() []obs.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.all
	e.all = nil
	return out
}

type fixture struct {
	v     *Verifier
	clock *clock.Fixed
	reg   *registry
	store *replay.MemStore
	ev    *events
}

// bob returns the verifier of bobDID.
func bob(t testing.TB, recs ...did.Record) fixture {
	t.Helper()
	return agent(t, bobDID, core.DefaultLimits(), recs...)
}

// agent returns the verifier of self at t0; its store was restored an hour
// earlier and its registry holds recs.
func agent(t testing.TB, self string, lim core.Limits, recs ...did.Record) fixture {
	t.Helper()
	c := clock.NewFixed(t0().Add(-time.Hour))
	store, err := replay.NewMemStore(c, replay.Capacity{PerOwner: 4, PerScope: 64, Total: 64})
	if err != nil {
		t.Fatal(err)
	}
	c.Set(t0())
	ev := &events{}
	s, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)), core.WithTracer(ev), core.WithLimits(lim))
	if err != nil {
		t.Fatal(err)
	}
	reg := &registry{clock: c, recs: map[string]did.Record{}}
	for _, r := range recs {
		reg.recs[r.DID.String()] = r
	}
	v, err := NewVerifier(c, s, store, reg, parseDID(t, self))
	if err != nil {
		t.Fatal(err)
	}
	return fixture{v: v, clock: c, reg: reg, store: store, ev: ev}
}

func message(t testing.TB) Message {
	return Message{ID: "msg-1", ContextID: "ctx-1", TaskID: "task-1", Recipient: parseDID(t, bobDID), Role: "agent",
		Metadata: map[string]string{"trace-id": "a1", "lang": "한국어"}, Payload: []byte("hello, bob")}
}

func sign(t testing.TB, k crypto.Signer, from string, m Message, p Params) SignedMessage {
	t.Helper()
	s, err := NewSigner(parseDID(t, from), k)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.SignMessage(ctx, m, p)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func members(t testing.TB, data []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func marshal(t testing.TB, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// resign signs whatever env holds with k, as a sender that breaks a rule on
// purpose would: only the rule under test is broken, not the signature.
func resign(t testing.TB, k crypto.Signer, env map[string]any) []byte {
	t.Helper()
	delete(env, "signature")
	body, err := jcs.Canonicalize(marshal(t, env), jcs.TransportLimits())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := k.Sign(ctx, crypto.PurposeWireRequest, append([]byte(RequestLabel), body...))
	if err != nil {
		t.Fatal(err)
	}
	env["signature"] = base64.StdEncoding.EncodeToString(sig.Bytes())
	return marshal(t, env)
}

// TestVerifiedMessageParsed: a check of unverified messages sees the same
// envelope after the verification as before it.
func TestVerifiedMessageParsed(t *testing.T) {
	k := edKey(t, 1)
	m := message(t)
	m.Metadata = map[string]string{"cookie": "c1"}
	data := sign(t, k, aliceDID, m, Params{Created: t0(), Nonce: nonce1}).Bytes()
	before, err := Parse(data, core.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	verified, err := bob(t, record(t, k, aliceDID, true)).v.VerifyMessage(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	after := verified.Parsed()
	cookie, ok := after.Metadata("cookie")
	if after.ID() != before.ID() || after.ContextID() != before.ContextID() || after.TaskID() != before.TaskID() ||
		after.DID().AsSent() != before.DID().AsSent() || cookie != "c1" || !ok || after.ID() == "" {
		t.Fatal(after.ID(), after.ContextID(), after.TaskID(), after.DID(), cookie)
	}
	if none := (VerifiedMessage{}).Parsed(); none.ID() != "" || !none.DID().IsZero() {
		t.Fatal("the zero message has content")
	}
}

// refused requires that data is rejected with want, that the error says
// nothing, and that the tracer got exactly one event with the reason.
func refused(t *testing.T, f fixture, data []byte, want obs.Reason) {
	t.Helper()
	f.ev.take()
	m, err := f.v.VerifyMessage(ctx, data)
	var r *core.Rejection
	if !errors.As(err, &r) || r.Reason() != want {
		if r != nil {
			t.Fatalf("rejected with %v (%v), want %v", r.Reason(), r.Detail(), want)
		}
		t.Fatalf("got %v, want a rejection with %v", err, want)
	}
	if m.Valid() || err.Error() != core.AuthenticationFailedText {
		t.Fatalf("valid %v, error text %q", m.Valid(), err)
	}
	ev := f.ev.take()
	if len(ev) != 1 || ev[0].Reason != want || ev[0].Outcome != obs.OutcomeRejected || ev[0].Spec != string(core.V0_9_0_Draft1_1) {
		t.Fatalf("events %+v, want one with %v", ev, want)
	}
}

func accepted(t *testing.T, f fixture, data []byte) VerifiedMessage {
	t.Helper()
	m, err := f.v.VerifyMessage(ctx, data)
	if err != nil || !m.Valid() {
		var r *core.Rejection
		if errors.As(err, &r) {
			t.Fatalf("rejected with %v: %v", r.Reason(), r.Detail())
		}
		t.Fatalf("not accepted: %v", err)
	}
	return m
}

// TestRoundTrip: a message signed with either algorithm of 06 §3 verifies,
// and the verified message holds what was signed.
func TestRoundTrip(t *testing.T) {
	for name, k := range map[string]crypto.Signer{"ed25519": edKey(t, 1), "secp256k1": k1Key(t, 1)} {
		t.Run(name, func(t *testing.T) {
			f := bob(t, record(t, k, aliceDID, true))
			f.clock.Set(t0().Add(2 * time.Second))
			in := message(t)
			sm := sign(t, k, aliceDID, in, Params{Created: t0().Add(700 * time.Millisecond), Nonce: nonce1})
			m := accepted(t, f, sm.Bytes())
			if m.ID() != in.ID || m.ContextID() != in.ContextID || m.TaskID() != in.TaskID || m.Role() != in.Role ||
				!bytes.Equal(m.Payload(), in.Payload) || len(m.Metadata()) != 2 || m.Metadata()["lang"] != "한국어" {
				t.Fatalf("verified message %+v", m.get().p)
			}
			p := m.Provenance()
			if !p.Signer().Equal(parseDID(t, aliceDID)) || !p.Recipient().Equal(parseDID(t, bobDID)) || p.Alg() != k.Public().Alg() ||
				p.KeyID() != crypto.KeyIDOf(k.Public()) || !p.Created().Equal(t0()) || !p.VerifiedAt().Equal(t0().Add(2*time.Second)) {
				t.Fatalf("provenance %+v", p)
			}
			// The digest is of the signing input of 08 §1, built here by hand.
			env := members(t, sm.Bytes())
			delete(env, "signature")
			body, err := jcs.Canonicalize(marshal(t, env), jcs.TransportLimits())
			if err != nil {
				t.Fatal(err)
			}
			want := sha256.Sum256(append([]byte("sage-wire-request|0.9\n"), body...))
			if p.Digest() != want || sm.Digest() != want {
				t.Fatal("digest is not of the signing input")
			}
			if sm.ID() != in.ID || !sm.Recipient().Equal(in.Recipient) {
				t.Fatal("signed message accessors")
			}
			// The caller gets copies.
			m.Payload()[0], m.Metadata()["lang"], sm.Bytes()[0] = 'X', "x", 'X'
			if m.Payload()[0] != 'h' || m.Metadata()["lang"] != "한국어" || sm.Bytes()[0] != '{' {
				t.Fatal("an accessor hands out its own memory")
			}
		})
	}
}

// TestOptionalMembers: absent optional members are left out of the envelope
// (08 §1), and an empty payload is allowed.
func TestOptionalMembers(t *testing.T) {
	k := edKey(t, 1)
	sm := sign(t, k, aliceDID, Message{ID: "m", Recipient: parseDID(t, bobDID)}, Params{Created: t0(), Nonce: nonce1})
	env := members(t, sm.Bytes())
	if len(env) != 7 || env["payload"] != "" {
		t.Fatalf("envelope %v", env)
	}
	m := accepted(t, bob(t, record(t, k, aliceDID, true)), sm.Bytes())
	if m.ContextID() != "" || m.TaskID() != "" || m.Role() != "" || m.Metadata() != nil || len(m.Payload()) != 0 {
		t.Fatal("absent members have values")
	}
}

// TestEveryMemberIsSigned: no member can be changed, removed or added after
// signing (E08-01).
func TestEveryMemberIsSigned(t *testing.T) {
	k := edKey(t, 1)
	full := sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes()
	bare := sign(t, k, aliceDID, Message{ID: "m", Recipient: parseDID(t, bobDID)}, Params{Created: t0(), Nonce: nonce1}).Bytes()
	// carol lists the same key, so a changed did fails only by its signature.
	f := bob(t, record(t, k, aliceDID, true), record(t, k, carolDID, true))
	changed := map[string]any{
		"id": "msg-2", "context_id": "ctx-2", "task_id": "task-2", "payload": "aGVsbG8=", "did": carolDID,
		"created": "2026-09-05T12:00:01Z", "nonce": nonce2, "role": "admin",
		"metadata": map[string]any{"trace-id": "a1", "lang": "en"},
	}
	for name, v := range changed {
		env := members(t, full)
		if name == "created" {
			v = t0().Add(time.Second).Format(createdLayout)
		}
		env[name] = v
		refused(t, f, marshal(t, env), obs.ReasonSignature)
	}
	for _, name := range []string{"context_id", "task_id", "role", "metadata"} {
		env := members(t, full)
		delete(env, name)
		refused(t, f, marshal(t, env), obs.ReasonSignature)
		env = members(t, bare)
		env[name] = changed[name]
		refused(t, f, marshal(t, env), obs.ReasonSignature)
	}
	env := members(t, full)
	env["recipient"] = carolDID
	refused(t, f, marshal(t, env), obs.ReasonRecipient)
	accepted(t, f, full) // none of the above took the nonce
}

// TestSignatureForms: only a signature over the request label and the whole
// envelope verifies, in the one encoding of the key's algorithm (E08-03,
// E08-16, E02-07).
func TestSignatureForms(t *testing.T) {
	k, k1 := edKey(t, 1), k1Key(t, 3)
	f := bob(t, record(t, k, aliceDID, true), record(t, k1, carolDID, true))
	full := sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes()
	unsigned := members(t, full)
	delete(unsigned, "signature")
	body, err := jcs.Canonicalize(marshal(t, unsigned), jcs.TransportLimits())
	if err != nil {
		t.Fatal(err)
	}
	over := func(k crypto.Signer, in []byte) []byte {
		sig, err := k.Sign(ctx, crypto.PurposeWireRequest, in)
		if err != nil {
			t.Fatal(err)
		}
		return sig.Bytes()
	}
	with := func(sig []byte) []byte {
		env := members(t, full)
		env["signature"] = base64.StdEncoding.EncodeToString(sig)
		return marshal(t, env)
	}
	empty := members(t, full)
	empty["signature"] = ""
	withEmpty, err := jcs.Canonicalize(marshal(t, empty), jcs.TransportLimits())
	if err != nil {
		t.Fatal(err)
	}
	good := over(k, append([]byte(RequestLabel), body...))
	for name, sig := range map[string][]byte{
		"response label":            over(k, append([]byte(ResponseLabel), body...)),
		"no label":                  over(k, body),
		"payload only":              over(k, []byte("hello, bob")),
		"empty signature in input":  over(k, append([]byte(RequestLabel), withEmpty...)),
		"another agent's key":       over(edKey(t, 2), append([]byte(RequestLabel), body...)),
		"63 bytes":                  good[:63],
		"65 bytes":                  append(bytes.Clone(good), 0),
		"secp256k1 for an ed25519":  over(k1, append([]byte(RequestLabel), body...)),
		"DER longer than its field": append([]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x02, 0x84, 0xff, 0xff, 0xff, 0xff}, make([]byte, 90)...),
	} {
		t.Run(name, func(t *testing.T) { refused(t, f, with(sig), obs.ReasonSignature) })
	}
	accepted(t, f, with(good))

	// The same for a secp256k1 sender: H3 was a panic on a DER signature
	// whose integers are longer than 32 bytes.
	k1Full := sign(t, k1, carolDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes()
	raw, err := base64.StdEncoding.DecodeString(members(t, k1Full)["signature"].(string))
	if err != nil {
		t.Fatal(err)
	}
	long := append([]byte{0x30, 0x82, 0x01, 0x08, 0x02, 0x81, 0x81}, append(bytes.Repeat([]byte{0x7f}, 129), append([]byte{0x02, 0x81, 0x80}, bytes.Repeat([]byte{0x7f}, 128)...)...)...)
	der := append([]byte{0x30, 0x44, 0x02, 0x20}, append(bytes.Clone(raw[:32]), append([]byte{0x02, 0x20}, raw[32:64]...)...)...)
	for name, sig := range map[string][]byte{"oversize DER": long, "DER": der, "r || s": raw[:64], "empty DER": {0x30, 0x00}} {
		t.Run("secp256k1 "+name, func(t *testing.T) {
			env := members(t, k1Full)
			env["signature"] = base64.StdEncoding.EncodeToString(sig)
			refused(t, f, marshal(t, env), obs.ReasonSignature)
		})
	}
	accepted(t, f, k1Full)
}

// TestSyntax: every rule of 08 §1 about the form of an envelope, each
// broken by a sender that signs what it sends.
func TestSyntax(t *testing.T) {
	k := edKey(t, 1)
	full := sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes()
	many := map[string]any{}
	for i := 0; i < MaxMetadataEntries+1; i++ {
		many["k"+strings.Repeat("a", i+1)] = "v"
	}
	set := func(name string, v any) func(map[string]any) { return func(m map[string]any) { m[name] = v } }
	meta := func(key, v string) func(map[string]any) { return set("metadata", map[string]any{key: v}) }
	for _, c := range []struct {
		name string
		edit func(map[string]any)
		want obs.Reason
	}{
		{"id 129 bytes", set("id", strings.Repeat("a", 129)), obs.ReasonIdentifier},
		{"context_id 129 bytes", set("context_id", strings.Repeat("a", 129)), obs.ReasonIdentifier},
		{"task_id 129 bytes", set("task_id", strings.Repeat("a", 129)), obs.ReasonIdentifier},
		{"id not ASCII", set("id", "é"), obs.ReasonIdentifier},
		{"id with a control character", set("id", "a\nb"), obs.ReasonIdentifier},
		{"id with DEL", set("id", "a\x7f"), obs.ReasonIdentifier},
		{"role 33 bytes", set("role", strings.Repeat("a", 33)), obs.ReasonMalformed},
		{"role not ASCII", set("role", "é"), obs.ReasonMalformed},
		{"metadata 33 entries", set("metadata", many), obs.ReasonMalformed},
		{"metadata key 65 bytes", meta(strings.Repeat("a", 65), "v"), obs.ReasonMalformed},
		{"metadata key with a dot", meta("a.b", "v"), obs.ReasonMalformed},
		{"metadata empty key", meta("", "v"), obs.ReasonMalformed},
		{"metadata value 1025 bytes", meta("k", strings.Repeat("a", 1025)), obs.ReasonMalformed},
		{"metadata value 1025 bytes of UTF-8", meta("k", strings.Repeat("é", 512)+"a"), obs.ReasonMalformed},
		{"metadata value not a string", set("metadata", map[string]any{"k": true}), obs.ReasonMalformed},
		{"metadata a string", set("metadata", "v"), obs.ReasonMalformed},
		{"metadata null", set("metadata", nil), obs.ReasonMalformed},
		{"nonce 15 characters", set("nonce", strings.Repeat("a", 15)), obs.ReasonIdentifier},
		{"nonce 65 characters", set("nonce", strings.Repeat("a", 65)), obs.ReasonIdentifier},
		{"nonce with a dot", set("nonce", "n.0123456789abcdef"), obs.ReasonIdentifier},
		{"empty role", set("role", ""), obs.ReasonMalformed},
		{"empty context_id", set("context_id", ""), obs.ReasonMalformed},
		{"null task_id", set("task_id", nil), obs.ReasonMalformed},
		{"unknown member", set("version", "0.9"), obs.ReasonUnknownMember},
		{"member that differs in case", func(m map[string]any) { m["Role"] = m["role"]; delete(m, "role") }, obs.ReasonUnknownMember},
		{"no id", func(m map[string]any) { delete(m, "id") }, obs.ReasonMalformed},
		{"no payload", func(m map[string]any) { delete(m, "payload") }, obs.ReasonMalformed},
		{"no did", func(m map[string]any) { delete(m, "did") }, obs.ReasonMalformed},
		{"no recipient", func(m map[string]any) { delete(m, "recipient") }, obs.ReasonMalformed},
		{"no created", func(m map[string]any) { delete(m, "created") }, obs.ReasonMalformed},
		{"no nonce", func(m map[string]any) { delete(m, "nonce") }, obs.ReasonMalformed},
		{"did not a did:sage", set("did", "did:web:example.com"), obs.ReasonIdentifier},
		{"recipient not a DID", set("recipient", "bob"), obs.ReasonIdentifier},
		{"payload without padding", set("payload", "aGVsbG8"), obs.ReasonNonCanonical},
		{"payload in the URL alphabet", set("payload", "-_-_"), obs.ReasonNonCanonical},
		{"payload with unused bits", set("payload", "aGVsbG9="), obs.ReasonNonCanonical},
		{"payload with a line break", set("payload", "aGVs\nbG8="), obs.ReasonNonCanonical},
		{"created with a fraction", set("created", "2026-09-05T12:00:00.0Z"), obs.ReasonMalformed},
		{"created with a comma fraction", set("created", "2026-09-05T12:00:00,0Z"), obs.ReasonMalformed},
		{"created with an offset", set("created", "2026-09-05T12:00:00+00:00"), obs.ReasonMalformed},
		{"created lower-case z", set("created", "2026-09-05T12:00:00z"), obs.ReasonMalformed},
		{"created lower-case t", set("created", "2026-09-05t12:00:00Z"), obs.ReasonMalformed},
		{"created one-digit hour", set("created", "2026-09-05T1:00:00Z"), obs.ReasonMalformed},
		{"created day 31 of 30", set("created", "2026-09-31T12:00:00Z"), obs.ReasonMalformed},
		{"created leap second", set("created", "2026-09-05T23:59:60Z"), obs.ReasonMalformed},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := bob(t, record(t, k, aliceDID, true))
			env := members(t, full)
			c.edit(env)
			refused(t, f, resign(t, k, env), c.want)
			if f.reg.calls != 0 || f.store.Len() != 0 {
				t.Fatalf("%d resolver calls and %d nonces for a malformed envelope", f.reg.calls, f.store.Len())
			}
		})
	}
	// At the limits.
	f := bob(t, record(t, k, aliceDID, true))
	delete(many, "ka")
	many[strings.Repeat("b", 64)] = strings.Repeat("é", 512)
	delete(many, "kaa")
	env := members(t, full)
	env["id"], env["role"], env["metadata"], env["nonce"] = strings.Repeat("~", 128), strings.Repeat(" ", 32), many, strings.Repeat("a", 64)
	if m := accepted(t, f, resign(t, k, env)); len(m.Metadata()) != MaxMetadataEntries {
		t.Fatalf("%d metadata entries", len(m.Metadata()))
	}
	for name, c := range map[string]struct {
		data string
		want obs.Reason
	}{
		"number":           {strings.Replace(string(full), `"role":"agent"`, `"role":1`, 1), obs.ReasonMalformed},
		"duplicate member": {strings.Replace(string(full), `"role":"agent"`, `"role":"agent","role":"agent"`, 1), obs.ReasonDuplicate},
		"no signature":     {string(resignless(t, full)), obs.ReasonMalformed},
		"empty signature":  {string(resignless(t, full, "")), obs.ReasonMalformed},
		"signature form":   {string(resignless(t, full, "AAA")), obs.ReasonNonCanonical},
		"array":            {"[]", obs.ReasonMalformed},
		"nothing":          {"", obs.ReasonMalformed},
		"trailing data":    {string(full) + "{}", obs.ReasonMalformed},
		"1 MiB + 1":        {string(full) + strings.Repeat(" ", 1<<20+1-len(full)), obs.ReasonTooLarge},
	} {
		t.Run(name, func(t *testing.T) { refused(t, bob(t, record(t, k, aliceDID, true)), []byte(c.data), c.want) })
	}
	accepted(t, bob(t, record(t, k, aliceDID, true)), []byte(string(full)+strings.Repeat(" ", 1<<20-len(full))))
}

func resignless(t *testing.T, data []byte, sig ...string) []byte {
	env := members(t, data)
	delete(env, "signature")
	if len(sig) > 0 {
		env["signature"] = sig[0]
	}
	return marshal(t, env)
}

// TestOrder: the receiver's checks run in the order of 08 §1. Each step
// removes the first remaining fault of an envelope that starts with all of
// them, and the next fault is reported; no fault takes the nonce.
func TestOrder(t *testing.T) {
	k := edKey(t, 1)
	inactive := record(t, k, aliceDID, false)
	active := record(t, k, aliceDID, true)
	f := bob(t, inactive)
	accepted(t, func() fixture { g := f; f.reg.recs[aliceDID] = active; return g }(),
		sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes())
	f.reg.recs[aliceDID] = inactive
	f.reg.calls = 0

	old := message(t)
	old.Recipient = parseDID(t, carolDID)
	env := members(t, sign(t, k, aliceDID, old, Params{Created: t0().Add(-301 * time.Second), Nonce: nonce1}).Bytes())
	env["signature"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	env["role"] = strings.Repeat("a", 33)
	refused(t, f, marshal(t, env), obs.ReasonMalformed)
	env["role"] = "agent"
	refused(t, f, marshal(t, env), obs.ReasonRecipient)
	if f.reg.calls != 0 {
		t.Fatal("a message for another agent caused a resolution")
	}
	env["recipient"] = bobDID
	refused(t, f, marshal(t, env), obs.ReasonInactive)
	f.reg.recs[aliceDID] = active
	refused(t, f, marshal(t, env), obs.ReasonStale)
	env["created"] = t0().Format(createdLayout)
	refused(t, f, marshal(t, env), obs.ReasonSignature)
	refused(t, f, resign(t, k, env), obs.ReasonReplay)
	if f.store.Len() != 1 {
		t.Fatalf("%d nonces, want the one of the accepted message", f.store.Len())
	}
	env["nonce"] = nonce2
	accepted(t, f, resign(t, k, env))
}

// TestSender: the key is the one the registry gives for did now.
func TestSender(t *testing.T) {
	k := edKey(t, 1)
	data := sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes()
	refused(t, bob(t), data, obs.ReasonResolution)
	refused(t, bob(t, record(t, k, aliceDID, false)), data, obs.ReasonInactive)
	refused(t, bob(t, record(t, edKey(t, 2), aliceDID, true)), data, obs.ReasonSignature)
	noProof := record(t, k, aliceDID, true)
	noProof.Keys[0].Signature = nil
	refused(t, bob(t, noProof), data, obs.ReasonKeyNotEligible)
}

// TestCreatedWindow: now - 300 s <= created <= now + MaxClockSkew, both ends
// included.
func TestCreatedWindow(t *testing.T) {
	k := edKey(t, 1)
	skew := core.DefaultLimits().MaxClockSkew
	for _, c := range []struct {
		off  time.Duration
		want obs.Reason
	}{{-300 * time.Second, 0}, {-301 * time.Second, obs.ReasonStale}, {skew, 0}, {skew + time.Second, obs.ReasonFuture}} {
		f := bob(t, record(t, k, aliceDID, true))
		data := sign(t, k, aliceDID, message(t), Params{Created: t0().Add(c.off), Nonce: nonce1}).Bytes()
		if c.want == 0 {
			accepted(t, f, data)
		} else {
			refused(t, f, data, c.want)
		}
	}
	// A clock that fails, at whichever of its reads, accepts nothing.
	data := sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes()
	for n := 0; ; n++ {
		f := bob(t, record(t, k, aliceDID, true))
		fc := &failingClock{Clock: f.clock, left: n}
		f.v.clock = fc
		m, err := f.v.VerifyMessage(ctx, data)
		if err == nil {
			if n < 2 || !m.Valid() {
				t.Fatalf("accepted with only %d reads of the clock", n)
			}
			break
		}
		var r *core.Rejection
		if ev := f.ev.take(); !errors.As(err, &r) || r.Reason() != obs.ReasonClock || len(ev) != 1 || ev[0].Reason != obs.ReasonClock {
			t.Fatalf("after %d reads: %v, events %+v", n, err, ev)
		}
	}
}

// TestReplay: (did, nonce) is accepted once, whatever else the message says
// and however did is written, and other senders have their own nonces.
func TestReplay(t *testing.T) {
	alice, carol := edKey(t, 1), edKey(t, 3)
	f := bob(t, record(t, alice, aliceDID, true), record(t, carol, carolDID, true))
	p := Params{Created: t0(), Nonce: nonce1}
	first := sign(t, alice, aliceDID, message(t), p).Bytes()
	accepted(t, f, first)
	refused(t, f, first, obs.ReasonReplay)
	other := message(t)
	other.ID, other.Payload = "msg-2", []byte("other")
	refused(t, f, sign(t, alice, aliceDID, other, p).Bytes(), obs.ReasonReplay)
	env := members(t, first)
	env["did"] = strings.Replace(aliceDID, "ethereum", "eth", 1)
	refused(t, f, resign(t, alice, env), obs.ReasonReplay)
	accepted(t, f, sign(t, carol, carolDID, message(t), p).Bytes())
	// The whole window of the message, to its last second.
	f.clock.Set(t0().Add(300 * time.Second))
	refused(t, f, first, obs.ReasonReplay)
	f.clock.Set(t0().Add(301 * time.Second))
	refused(t, f, first, obs.ReasonStale)
}

// TestStoreRules: a full store and a store that may have lost nonces accept
// nothing (E03-12).
func TestStoreRules(t *testing.T) {
	k := edKey(t, 1)
	f := bob(t, record(t, k, aliceDID, true))
	for _, n := range []string{"a", "b", "c", "d"} {
		accepted(t, f, sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1 + n}).Bytes())
	}
	refused(t, f, sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes(), obs.ReasonReplayFull)

	c := clock.NewFixed(t0())
	store, err := replay.NewMemStore(c, replay.Capacity{PerOwner: 4, PerScope: 4, Total: 4})
	if err != nil {
		t.Fatal(err)
	}
	g := bob(t, record(t, k, aliceDID, true))
	g.v.store = store
	refused(t, g, sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes(), obs.ReasonReplay)
}

// TestConcurrentReplay: of many copies that arrive together one is accepted.
func TestConcurrentReplay(t *testing.T) {
	k := edKey(t, 1)
	f := bob(t, record(t, k, aliceDID, true))
	data := sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes()
	var wg sync.WaitGroup
	var mu sync.Mutex
	n := 0
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if m, err := f.v.VerifyMessage(ctx, data); err == nil && m.Valid() {
				mu.Lock()
				n++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if n != 1 {
		t.Fatalf("%d of 32 copies accepted", n)
	}
}

// TestEvents: an event names the message by what it claims, marked as
// unverified, and holds no payload; a failure that is not a rejection is
// reported too; an accepted message gives no event.
func TestEvents(t *testing.T) {
	k := edKey(t, 1)
	f := bob(t, record(t, k, aliceDID, true))
	env := members(t, sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes())
	env["role"] = "admin"
	if _, err := f.v.VerifyMessage(ctx, marshal(t, env)); err == nil {
		t.Fatal("accepted")
	}
	ev := f.ev.take()
	if len(ev) != 1 || ev[0].Subject != obs.Unverified(aliceDID) || ev[0].MessageID != obs.Unverified("msg-1") {
		t.Fatalf("%+v", ev)
	}
	for _, secret := range []string{"hello, bob", members(t, marshal(t, env))["payload"].(string), "한국어", nonce1} {
		if strings.Contains(fmt.Sprintf("%+v", ev), secret) {
			t.Fatalf("the event holds %q: %+v", secret, ev)
		}
	}
	good := sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes()
	cancelled, cancel := context.WithCancel(ctx)
	f.reg.hook = cancel // cancelled after the resolution: the store returns it
	_, err := f.v.VerifyMessage(cancelled, good)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, core.ErrAuthentication) || err.Error() != core.AuthenticationFailedText {
		t.Fatal(err)
	}
	if ev := f.ev.take(); len(ev) != 1 || ev[0].Outcome != obs.OutcomeRejected || ev[0].Stage != obs.StageReplay {
		t.Fatalf("%+v", ev)
	}
	accepted(t, f, good)
	if ev := f.ev.take(); len(ev) != 0 {
		t.Fatalf("%+v", ev)
	}
}

// TestPrintsNoContent: fmt and slog print neither the payload nor the
// metadata of a message, whatever the verb (00 §7.6).
func TestPrintsNoContent(t *testing.T) {
	k := edKey(t, 1)
	m := message(t)
	m.Metadata = map[string]string{"cookie": "c00k1e-value"}
	sm := sign(t, k, aliceDID, m, Params{Created: t0(), Nonce: nonce1})
	p, err := Parse(sm.Bytes(), core.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	vm := accepted(t, bob(t, record(t, k, aliceDID, true)), sm.Bytes())
	e := newExchange(t, edKey(t, 2), edKey(t, 3))
	sr, err := e.bob.SignResponse(ctx, e.req, Response{Outcome: Success, Data: m.Payload}, t0())
	if err != nil {
		t.Fatal(err)
	}
	vr := acceptedResponse(t, e, sr.Bytes())
	var out strings.Builder
	text, js := slog.New(slog.NewTextHandler(&out, nil)), slog.New(slog.NewJSONHandler(&out, nil))
	// A host's own struct with unexported fields.
	type host struct {
		p  Parsed
		sm SignedMessage
		vm VerifiedMessage
		sr SignedResponse
		vr VerifiedResponse
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%c"} {
		fmt.Fprintf(&out, verb+"\n"+verb+"\n", host{p, sm, vm, sr, vr}, &host{p, sm, vm, sr, vr})
	}
	text.Info("m", "v", host{p, sm, vm, sr, vr})
	for _, v := range []any{p, &p, sm, &sm, vm, &vm, sr, &sr, vr, &vr, []any{p, sm, vm, sr, vr}, struct{ P Parsed }{p}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			fmt.Fprintf(&out, verb+"\n", v)
		}
		text.Info("m", "v", v)
		js.Info("m", "v", v)
	}
	for _, s := range []string{"c00k1e", string(m.Payload), base64.StdEncoding.EncodeToString(m.Payload)} {
		for _, form := range []string{s, hex.EncodeToString([]byte(s)), strings.ToUpper(hex.EncodeToString([]byte(s))), strings.Trim(fmt.Sprintf("%d", []byte(s)), "[]")} {
			if strings.Contains(out.String(), form) {
				t.Fatalf("%q is printed as %q:\n%s", s, form, out.String())
			}
		}
	}
}

// spySigner records what it is asked to sign.
type spySigner struct {
	crypto.Signer
	purposes []crypto.Purpose
	inputs   [][]byte
}

func (s *spySigner) Sign(ctx context.Context, p crypto.Purpose, in []byte) (crypto.Signature, error) {
	s.purposes, s.inputs = append(s.purposes, p), append(s.inputs, bytes.Clone(in))
	return s.Signer.Sign(ctx, p, in)
}

// TestSignerSees: the host's key is asked once, with the purpose of a
// request and the signing input, and never for a message out of its limits.
// The DIDs are sent in canonical form (06 §2).
func TestSignerSees(t *testing.T) {
	spy := &spySigner{Signer: k1Key(t, 1)}
	alias := func(s string) did.DID { return parseDID(t, strings.Replace(s, "ethereum", "eth", 1)) }
	s, err := NewSigner(alias(aliceDID), spy)
	if err != nil {
		t.Fatal(err)
	}
	m := message(t)
	m.Recipient = alias(bobDID)
	for name, edit := range map[string]func(*Message){
		"id":       func(m *Message) { m.ID = strings.Repeat("a", 129) },
		"role":     func(m *Message) { m.Role = "é" },
		"metadata": func(m *Message) { m.Metadata = map[string]string{"a": strings.Repeat("v", 1025)} },
		"payload":  func(m *Message) { m.Payload = make([]byte, 1<<20) },
		"envelope": func(m *Message) { m.Payload = make([]byte, (1<<20)*3/4-100) },
	} {
		bad := m
		edit(&bad)
		if _, err := s.SignMessage(ctx, bad, Params{Created: t0(), Nonce: nonce1}); !errors.Is(err, ErrMessage) || len(spy.inputs) != 0 {
			t.Fatalf("%s: %v, the key was asked %d times", name, err, len(spy.inputs))
		}
	}
	sm, err := s.SignMessage(ctx, m, Params{Created: t0(), Nonce: nonce1})
	if err != nil {
		t.Fatal(err)
	}
	if len(spy.inputs) != 1 || spy.purposes[0] != crypto.PurposeWireRequest || sha256.Sum256(spy.inputs[0]) != sm.Digest() {
		t.Fatalf("purposes %v, %d inputs", spy.purposes, len(spy.inputs))
	}
	if env := members(t, sm.Bytes()); env["did"] != aliceDID || env["recipient"] != bobDID {
		t.Fatalf("did %v, recipient %v", env["did"], env["recipient"])
	}
	// The envelope is exactly what a receiver parses.
	p, err := Parse(sm.Bytes(), core.DefaultLimits())
	if err != nil || !bytes.Equal(p.get().input, sm.get().p.input) || p.get().signature != sm.get().p.signature {
		t.Fatalf("the envelope parses differently: %v", err)
	}
	accepted(t, bob(t, record(t, spy.Signer, aliceDID, true)), sm.Bytes())
	// The largest payload that fits is signed and accepted.
	overhead := len(sign(t, spy.Signer, aliceDID, Message{ID: "m", Recipient: m.Recipient}, Params{Created: t0(), Nonce: nonce1}).Bytes())
	big := Message{ID: "m", Recipient: m.Recipient, Payload: make([]byte, (1<<20-overhead)/4*3)}
	accepted(t, bob(t, record(t, spy.Signer, aliceDID, true)), sign(t, spy.Signer, aliceDID, big, Params{Created: t0(), Nonce: nonce1}).Bytes())
}

// TestNewParams: the parameters carry the clock's time and a nonce of the
// 03 §5 syntax that no other call returns, and a receiver accepts messages
// signed with them.
func TestNewParams(t *testing.T) {
	k := edKey(t, 1)
	f := bob(t, record(t, k, aliceDID, true))
	seen := map[string]bool{}
	for i := range 1000 {
		p, err := NewParams(f.clock)
		if err != nil {
			t.Fatal(err)
		}
		if !p.Created.Equal(t0()) || !syntax.Nonce(p.Nonce) || len(p.Nonce) < 26 || seen[p.Nonce] {
			t.Fatalf("call %d: %+v", i, p)
		}
		seen[p.Nonce] = true
		if i < 3 {
			accepted(t, f, sign(t, k, aliceDID, message(t), p).Bytes())
		}
	}
	noTime := errors.New("no time")
	if p, err := NewParams(clock.Failing(noTime)); !errors.Is(err, noTime) || p != (Params{}) {
		t.Fatalf("%+v, %v", p, err)
	}
	if _, err := NewParams(nil); err == nil {
		t.Fatal("no clock")
	}
}

// meddlingSigner changes the caller's metadata and its input while it signs.
type meddlingSigner struct {
	crypto.Signer
	metadata map[string]string
}

func (s meddlingSigner) Sign(ctx context.Context, p crypto.Purpose, in []byte) (crypto.Signature, error) {
	sig, err := s.Signer.Sign(ctx, p, in)
	s.metadata["a"], s.metadata["b c"] = "changed", "added"
	clear(in)
	return sig, err
}

// TestSentIsWhatWasSigned: what the host changes while its key signs does
// not get into the envelope.
func TestSentIsWhatWasSigned(t *testing.T) {
	k := edKey(t, 1)
	m := message(t)
	m.Metadata = map[string]string{"a": "signed"}
	sm := sign(t, meddlingSigner{k, m.Metadata}, aliceDID, m, Params{Created: t0(), Nonce: nonce1})
	vm := accepted(t, bob(t, record(t, k, aliceDID, true)), sm.Bytes())
	if got := vm.Metadata(); len(got) != 1 || got["a"] != "signed" || vm.Provenance().Digest() != sm.Digest() {
		t.Fatalf("metadata %v", got)
	}
}

// lyingSigner has the key of its embedded signer but signs other bytes.
type lyingSigner struct{ crypto.Signer }

func (s lyingSigner) Sign(ctx context.Context, p crypto.Purpose, _ []byte) (crypto.Signature, error) {
	return s.Signer.Sign(ctx, p, []byte("other"))
}

type failingSigner struct{ crypto.Signer }

var errNoKey = errors.New("no key")

func (failingSigner) Sign(context.Context, crypto.Purpose, []byte) (crypto.Signature, error) {
	return crypto.Signature{}, errNoKey
}

// TestSignMessageRefuses: a message a receiver would reject is not signed or
// not returned.
func TestSignMessageRefuses(t *testing.T) {
	k := edKey(t, 1)
	good := Params{Created: t0(), Nonce: nonce1}
	for name, c := range map[string]struct {
		edit   func(*Message)
		p      Params
		signer crypto.Signer
		want   error
	}{
		"no id":                   {func(m *Message) { m.ID = "" }, good, k, ErrMessage},
		"id 129 bytes":            {func(m *Message) { m.ID = strings.Repeat("a", 129) }, good, k, ErrMessage},
		"no recipient":            {func(m *Message) { m.Recipient = did.DID{} }, good, k, ErrMessage},
		"role 33 bytes":           {func(m *Message) { m.Role = strings.Repeat("a", 33) }, good, k, ErrMessage},
		"metadata key":            {func(m *Message) { m.Metadata = map[string]string{"a b": "v"} }, good, k, ErrMessage},
		"metadata value":          {func(m *Message) { m.Metadata = map[string]string{"a": strings.Repeat("v", 1025)} }, good, k, ErrMessage},
		"metadata not UTF-8":      {func(m *Message) { m.Metadata = map[string]string{"a": "\xff"} }, good, k, ErrMessage},
		"context_id not UTF-8":    {func(m *Message) { m.ContextID = "\xff" }, good, k, ErrMessage},
		"payload over the limit":  {func(m *Message) { m.Payload = make([]byte, 1<<20) }, good, k, ErrMessage},
		"no created":              {func(*Message) {}, Params{Nonce: nonce1}, k, ErrMessage},
		"created in year 10000":   {func(*Message) {}, Params{Created: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), Nonce: nonce1}, k, ErrMessage},
		"no nonce":                {func(*Message) {}, Params{Created: t0()}, k, ErrMessage},
		"nonce 15 characters":     {func(*Message) {}, Params{Created: t0(), Nonce: strings.Repeat("a", 15)}, k, ErrMessage},
		"signer signs other text": {func(*Message) {}, good, lyingSigner{k}, ErrMessage},
		"signer fails":            {func(*Message) {}, good, failingSigner{k}, errNoKey},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := NewSigner(parseDID(t, aliceDID), c.signer)
			if err != nil {
				t.Fatal(err)
			}
			m := message(t)
			c.edit(&m)
			out, err := s.SignMessage(ctx, m, c.p)
			if !errors.Is(err, c.want) || out.Bytes() != nil {
				t.Fatalf("%v, %d bytes", err, len(out.Bytes()))
			}
		})
	}
}

func TestConfig(t *testing.T) {
	d, k := parseDID(t, aliceDID), edKey(t, 1)
	p256, err := crypto.NewP256Signer(secret.From(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	for name, mk := range map[string]func() (*Signer, error){
		"no DID":    func() (*Signer, error) { return NewSigner(did.DID{}, k) },
		"no signer": func() (*Signer, error) { return NewSigner(d, nil) },
		"P-256 key": func() (*Signer, error) { return NewSigner(d, p256) },
	} {
		if s, err := mk(); s != nil || !errors.Is(err, ErrSigner) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := (&Signer{}).SignMessage(ctx, message(t), Params{Created: t0(), Nonce: nonce1}); !errors.Is(err, ErrSigner) {
		t.Fatal(err)
	}
	f := bob(t)
	c, s, st, r, self := f.v.clock, f.v.settings, f.v.store, f.v.resolver, f.v.self
	for name, mk := range map[string]func() (*Verifier, error){
		"no clock":    func() (*Verifier, error) { return NewVerifier(nil, s, st, r, self) },
		"no settings": func() (*Verifier, error) { return NewVerifier(c, core.Settings{}, st, r, self) },
		"no store":    func() (*Verifier, error) { return NewVerifier(c, s, nil, r, self) },
		"no resolver": func() (*Verifier, error) { return NewVerifier(c, s, st, nil, self) },
		"no own DID":  func() (*Verifier, error) { return NewVerifier(c, s, st, r, did.DID{}) },
	} {
		if v, err := mk(); v != nil || !errors.Is(err, ErrVerifier) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, v := range []*Verifier{nil, {}} {
		if _, err := v.VerifyMessage(ctx, nil); !errors.Is(err, ErrVerifier) {
			t.Fatal(err)
		}
	}
	var none Parsed
	if _, ok := none.Metadata("a"); ok || none.ID() != "" || !none.DID().IsZero() || len((SignedMessage{}).Bytes()) != 0 || (SignedMessage{}).ID() != "" {
		t.Fatal("zero Parsed or SignedMessage")
	}
	var zero VerifiedMessage
	if zero.Valid() || zero.ID() != "" || len(zero.Payload()) != 0 || zero.Metadata() != nil || !zero.Provenance().Signer().IsZero() ||
		zero.Provenance().Alg() != crypto.AlgUnknown || zero.Provenance().Digest() != [32]byte{} {
		t.Fatal("zero VerifiedMessage")
	}
}

// TestParsedIsUnverified: what Parse gives before verification.
func TestParsedIsUnverified(t *testing.T) {
	data := sign(t, edKey(t, 1), aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes()
	p, err := Parse(data, core.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	v, ok := p.Metadata("trace-id")
	if _, none := p.Metadata("none"); p.ID() != "msg-1" || p.ContextID() != "ctx-1" || p.TaskID() != "task-1" ||
		!p.DID().Equal(parseDID(t, aliceDID)) || v != "a1" || !ok || none {
		t.Fatalf("%+v", p)
	}
	if _, err := Parse(data, core.Limits{}); err == nil {
		t.Fatal("Parse accepted zero limits")
	}
	// A host may set a lower size limit than 1 MiB.
	lim := core.DefaultLimits()
	lim.MaxBodyBytes = int64(len(data))
	if _, err := Parse(data, lim); err != nil {
		t.Fatal(err)
	}
	lim.MaxBodyBytes--
	var r *core.Rejection
	if _, err := Parse(data, lim); !errors.As(err, &r) || r.Reason() != obs.ReasonTooLarge {
		t.Fatalf("over the host's limit: %v", err)
	}
	if RequestLabel != "sage-wire-request|0.9\n" || ResponseLabel != "sage-wire-response|0.9\n" {
		t.Fatal("labels")
	}
}

// FuzzParse: Parse does not panic, and what it accepts has one signing
// input, whatever the JSON text looks like.
func FuzzParse(f *testing.F) {
	k := edKey(f, 1)
	f.Add(sign(f, k, aliceDID, message(f), Params{Created: t0(), Nonce: nonce1}).Bytes())
	f.Add(sign(f, k1Key(f, 1), aliceDID, Message{ID: "m", Recipient: parseDID(f, bobDID)}, Params{Created: t0(), Nonce: nonce1}).Bytes())
	f.Add([]byte(`{"id":"a","payload":"","did":"","recipient":"","created":"","nonce":"","signature":"MAA="}`))
	lim := core.DefaultLimits()
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data, lim)
		if err != nil {
			var r *core.Rejection
			if !errors.As(err, &r) || r.Stage() == obs.StageUnknown {
				t.Fatalf("not a rejection with a stage: %v", err)
			}
			return
		}
		body, ok := bytes.CutPrefix(p.get().input, []byte(RequestLabel))
		if !ok {
			t.Fatal("the signing input does not start with the label")
		}
		if v, err := jcs.Parse(body, jcs.TransportLimits()); err != nil {
			t.Fatalf("the signing input is not JSON: %v", err)
		} else if _, has := v.Get("signature"); has {
			t.Fatal("the signing input holds the signature")
		}
		if _, err := base64.StdEncoding.Strict().DecodeString(p.get().payload); err != nil {
			t.Fatalf("payload: %v", err)
		}
		// The canonical text with the signature put back is the same message.
		again := append([]byte(`{"signature":"`+p.get().signature+`",`), body[1:]...)
		q, err := Parse(again, lim)
		if err != nil || !bytes.Equal(q.get().input, p.get().input) || q.get().signature != p.get().signature {
			t.Fatalf("the canonical form parses differently: %v", err)
		}
	})
}
