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
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/core/session"
	"github.com/sage-x-project/sage/core/wire"
)

const (
	aliceDID = "did:sage:ethereum:0x1111111111111111111111111111111111111111"
	bobDID   = "did:sage:ethereum:0x2222222222222222222222222222222222222222"
	carolDID = "did:sage:ethereum:0x3333333333333333333333333333333333333333"
	nonce1   = "9c1d2e3f-4a5b-6c7d-8e9f-0a1b2c3d4e5f"
)

func t0() time.Time { return time.Unix(1788609600, 0).UTC() }

func parseDID(t testing.TB, s string) did.DID {
	t.Helper()
	d, err := did.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func fixed(b byte) secret.Bytes { return secret.From(bytes.Repeat([]byte{b}, 32)) }

func edKey(t testing.TB, seed byte) crypto.Signer {
	t.Helper()
	s, err := crypto.NewEd25519Signer(fixed(seed))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func k1Key(t testing.TB, seed byte) crypto.Signer {
	t.Helper()
	s, err := crypto.NewSecp256k1Signer(fixed(seed))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func kemKey(t testing.TB, seed byte) crypto.KEMKey {
	t.Helper()
	k, err := crypto.NewX25519KEMKey(fixed(seed))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func listed(t testing.TB, d string, s crypto.Signer) did.Key {
	t.Helper()
	data, typ := s.Public().Bytes(), did.KeyTypeEd25519
	if s.Public().Alg() == crypto.AlgES256K {
		typ = did.KeyTypeECDSA
	}
	proof, err := crypto.SignPoP(t.Context(), s, d, data)
	if err != nil {
		t.Fatal(err)
	}
	return did.Key{Type: typ, KeyData: data, Signature: proof.Bytes(), Verified: true}
}

func listedKEM(k crypto.KEMKey) did.Key {
	pub := k.Public()
	return did.Key{Type: did.KeyTypeX25519, KeyData: pub[:], Verified: true}
}

func record(t testing.TB, d string, keys ...did.Key) did.Record {
	t.Helper()
	return did.Record{DID: parseDID(t, d), IsActive: true, Keys: keys}
}

type ctxKey struct{}

// registry is a resolver. It counts its calls and remembers the last context.
type registry struct {
	mu    sync.Mutex
	clock clock.Clock
	recs  map[string]did.Record
	calls int
	ctx   context.Context
	err   error
	hook  func() // runs in every call
}

func (r *registry) Resolve(ctx context.Context, d did.DID) (did.Record, did.Observation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.ctx = ctx
	if r.hook != nil {
		r.hook()
	}
	if err := errors.Join(ctx.Err(), r.err); err != nil {
		return did.Record{}, did.Observation{}, err
	}
	rec, ok := r.recs[d.String()]
	if !ok {
		return did.Record{}, did.Observation{}, errors.New("unknown agent")
	}
	now, err := r.clock.Now()
	return rec, did.Observation{At: now, Source: "test"}, err
}

func (r *registry) set(rec did.Record) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recs[rec.DID.String()] = rec
}

func (r *registry) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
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

// calls is the order in which the code under test used what the host gave it.
type calls struct {
	mu  sync.Mutex
	all []string
}

func (c *calls) add(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.all = append(c.all, s)
}

func (c *calls) take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.all
	c.all = nil
	return out
}

type spyStore struct {
	replay.Store
	calls *calls
	err   error
	mu    sync.Mutex
	last  replay.Reservation
}

func (s *spyStore) Reserve(ctx context.Context, r replay.Reservation) error {
	s.calls.add("reserve")
	s.mu.Lock()
	s.last = r
	s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	return s.Store.Reserve(ctx, r)
}

type spySigner struct {
	crypto.Signer
	calls   *calls
	err     error
	purpose crypto.Purpose
}

func (s *spySigner) Sign(ctx context.Context, p crypto.Purpose, msg []byte) (crypto.Signature, error) {
	s.calls.add("sign")
	s.purpose = p
	if s.err != nil {
		return crypto.Signature{}, s.err
	}
	return s.Signer.Sign(ctx, p, msg)
}

type spyKEM struct {
	crypto.KEMKey
	calls *calls
}

func (k *spyKEM) ECDH(p *ecdh.PublicKey) ([]byte, error) {
	k.calls.add("kem")
	return k.KEMKey.ECDH(p)
}

// world is two agents and a registry at t0. Bob is the responder.
type world struct {
	t        testing.TB
	clock    *clock.Fixed
	settings core.Settings
	events   *events
	calls    *calls
	registry *registry
	replay   *spyStore
	nonces   *replay.MemStore // of the HPKE inits

	alice, bob crypto.Signer
	bobSigner  *spySigner
	kem        crypto.KEMKey
	responder  *Responder
	config     ResponderConfig
	accepted   []*Session
	sent       int
}

func newWorld(t testing.TB, change ...func(*ResponderConfig)) *world {
	t.Helper()
	w := &world{t: t, clock: clock.NewFixed(t0().Add(-time.Hour)), events: &events{}, calls: &calls{},
		alice: edKey(t, 1), bob: k1Key(t, 2), kem: kemKey(t, 3)}
	s, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)), core.WithTracer(w.events))
	if err != nil {
		t.Fatal(err)
	}
	w.settings = s
	w.nonces = w.newStore()
	w.replay = &spyStore{Store: w.nonces, calls: w.calls}
	w.clock.Set(t0())
	w.registry = &registry{clock: w.clock, recs: map[string]did.Record{}}
	w.registry.set(record(t, aliceDID, listed(t, aliceDID, w.alice)))
	w.registry.set(record(t, bobDID, listed(t, bobDID, w.bob), listedKEM(w.kem)))
	w.bobSigner = &spySigner{Signer: w.bob, calls: w.calls}
	w.config = ResponderConfig{
		Clock: w.clock, Settings: s, Replay: w.replay, Resolver: w.registry, Self: parseDID(t, bobDID),
		Signer: w.bobSigner, KEMKey: &spyKEM{w.kem, w.calls}, Lifetime: session.DefaultLifetime(),
		Accept: func(_ context.Context, s *Session) error {
			w.calls.add("accept")
			w.accepted = append(w.accepted, s)
			return nil
		},
	}
	for _, f := range change {
		f(&w.config)
	}
	w.responder, err = NewResponder(w.config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, s := range w.accepted {
			s.Close()
		}
	})
	return w
}

func (w *world) newStore() *replay.MemStore {
	w.t.Helper()
	s, err := replay.NewMemStore(w.clock, replay.Capacity{PerOwner: 100, PerScope: 1000, Total: 1000})
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// verified signs m as from and verifies it as the agent self, as a transport
// does before it calls the handler.
func (w *world) verified(from string, key crypto.Signer, self string, m wire.Message) wire.VerifiedMessage {
	w.t.Helper()
	signer, err := wire.NewSigner(parseDID(w.t, from), key)
	if err != nil {
		w.t.Fatal(err)
	}
	p, err := wire.NewParams(w.clock)
	if err != nil {
		w.t.Fatal(err)
	}
	sent, err := signer.SignMessage(w.t.Context(), m, p)
	if err != nil {
		w.t.Fatal(err)
	}
	at, _ := w.clock.Now()
	w.clock.Set(at.Add(-time.Hour))
	store := w.newStore()
	w.clock.Set(at)
	v, err := wire.NewVerifier(w.clock, w.settings, store, w.registry, parseDID(w.t, self))
	if err != nil {
		w.t.Fatal(err)
	}
	out, err := v.VerifyMessage(w.t.Context(), sent.Bytes())
	if err != nil {
		w.t.Fatal(err)
	}
	w.registry.mu.Lock()
	w.registry.calls = 0
	w.registry.mu.Unlock()
	return out
}

// draft is an init of alice, made with the formulas of 04 and none of the
// code under test, that a test can change before it is signed.
type draft struct {
	from, self string // who signs the envelope, and to whom it goes
	key        crypto.Signer
	task, ctx  string
	members    map[string]string
	raw        []byte // the payload, instead of the members
	cookie     string

	ephC     *ecdh.PrivateKey
	exporter []byte
}

func info(ctx, init, resp string) string {
	return "sage/hpke-info|v1|suite=hpke-base+x25519+hkdf-sha256|combiner=e2e-x25519-hkdf-v1|ctx=" + ctx + "|init=" + init + "|resp=" + resp
}

func exportContext(ctx string) string {
	return "sage/hpke-export|v1|suite=hpke-base+x25519+hkdf-sha256|combiner=e2e-x25519-hkdf-v1|ctx=" + ctx
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// draftFor returns an init in the context ctx with DIDs as they are written in
// init and resp.
func (w *world) draftFor(ctx, init, resp string) *draft {
	w.t.Helper()
	pub, err := hpke.NewDHKEMPublicKey(w.kem.PublicKey())
	if err != nil {
		w.t.Fatal(err)
	}
	enc, sender, err := hpke.NewSender(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(info(ctx, init, resp)))
	if err != nil {
		w.t.Fatal(err)
	}
	exporter, err := sender.Export(exportContext(ctx), 32)
	if err != nil {
		w.t.Fatal(err)
	}
	ephC, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		w.t.Fatal(err)
	}
	now, _ := w.clock.Now()
	return &draft{from: aliceDID, self: bobDID, key: w.alice, task: "hpke/complete@v1", ctx: ctx, ephC: ephC, exporter: exporter,
		members: map[string]string{
			"initDid": init, "respDid": resp, "info": info(ctx, init, resp), "exportCtx": exportContext(ctx),
			"nonce": nonce1, "ts": now.UTC().Format("2006-01-02T15:04:05.000000000Z"), "enc": b64(enc), "ephC": b64(ephC.PublicKey().Bytes()),
		}}
}

func (w *world) draft(change ...func(*draft)) *draft {
	w.t.Helper()
	d := w.draftFor("ctx-1", aliceDID, bobDID)
	for _, f := range change {
		f(d)
	}
	return d
}

func (w *world) message(d *draft) wire.VerifiedMessage {
	w.t.Helper()
	payload := d.raw
	if payload == nil {
		var err error
		if payload, err = json.Marshal(d.members); err != nil {
			w.t.Fatal(err)
		}
	}
	var metadata map[string]string
	if d.cookie != "" {
		metadata = map[string]string{"cookie": d.cookie}
	}
	w.sent++
	return w.verified(d.from, d.key, d.self, wire.Message{Metadata: metadata, ID: "m-" + string(rune('a'+w.sent%26)), ContextID: d.ctx, TaskID: d.task,
		Recipient: parseDID(w.t, d.self), Payload: payload})
}

// seed is that of 04 §3, from the initiator's side.
func (d *draft) seed(t testing.TB, ephS []byte) []byte {
	t.Helper()
	pub, err := ecdh.X25519().NewPublicKey(ephS)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := d.ephC.ECDH(pub)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := hkdf.Key(sha256.New, slices.Concat(d.exporter, shared), []byte(exportContext(d.ctx)), "SAGE-HPKE+E2E-Combiner", 32)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

func wantRejected(t testing.TB, err error, want obs.Reason) {
	t.Helper()
	var r *core.Rejection
	if !errors.As(err, &r) {
		t.Fatalf("%v (%T) is no rejection, want %s", err, err, want)
	}
	if r.Reason() != want || err.Error() != core.AuthenticationFailedText || !errors.Is(err, core.ErrAuthentication) {
		t.Fatalf("reason %s (%s), text %q, want %s", r.Reason(), r.Detail(), err, want)
	}
}

// wantOneEvent checks that exactly one rejection with this reason was traced,
// and that it names the peer and the message, both marked as unverified.
func (w *world) wantOneEvent(want obs.Reason, peer, messageID string) {
	w.t.Helper()
	got := w.events.take()
	if len(got) != 1 || got[0].Outcome != obs.OutcomeRejected || got[0].Reason != want || got[0].Spec != string(core.V0_9_0_Draft1_1) {
		w.t.Fatalf("events %+v, want one rejection with %s", got, want)
	}
	if got[0].Subject != obs.Unverified(peer) || got[0].MessageID != obs.Unverified(messageID) {
		w.t.Fatalf("the event is about %+v, %+v, want %s, %q", got[0].Subject, got[0].MessageID, peer, messageID)
	}
}
