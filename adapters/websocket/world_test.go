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

package websocket

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/core/wire"
)

const (
	aliceDID = "did:sage:ethereum:0x1111111111111111111111111111111111111111"
	bobDID   = "did:sage:ethereum:0x2222222222222222222222222222222222222222"
	carolDID = "did:sage:ethereum:0x3333333333333333333333333333333333333333"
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

func key(t testing.TB, newSigner func(secret.Bytes) (crypto.Signer, error), seed byte) crypto.Signer {
	t.Helper()
	s, err := newSigner(secret.From(bytes.Repeat([]byte{seed}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func secretOf(b []byte) secret.Bytes { return secret.From(bytes.Clone(b)) }

func edKey(t testing.TB, seed byte) crypto.Signer { return key(t, crypto.NewEd25519Signer, seed) }
func k1Key(t testing.TB, seed byte) crypto.Signer { return key(t, crypto.NewSecp256k1Signer, seed) }

// registry resolves the agents in recs, observed now.
type registry struct {
	mu    sync.Mutex
	clock clock.Clock
	recs  map[string]did.Record
	calls int
}

func (r *registry) Resolve(_ context.Context, d did.DID) (did.Record, did.Observation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	rec, ok := r.recs[d.String()]
	if !ok {
		return did.Record{}, did.Observation{}, errors.New("unknown agent")
	}
	now, err := r.clock.Now()
	return rec, did.Observation{At: now, Source: "test"}, err
}

func (r *registry) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *registry) add(t testing.TB, d string, k crypto.Signer) {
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
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recs[d] = did.Record{DID: parseDID(t, d), IsActive: true,
		Keys: []did.Key{{Type: typ, KeyData: data, Signature: proof.Bytes(), Verified: true}}}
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

// config returns the agent self at t0, with a store that was restored an hour
// earlier, and its events.
func config(t testing.TB, self string, k crypto.Signer, reg *registry, lim core.Limits) (Config, *events) {
	t.Helper()
	c := clock.NewFixed(t0().Add(-time.Hour))
	store, err := replay.NewMemStore(c, replay.Capacity{PerOwner: 256, PerScope: 256, Total: 512})
	if err != nil {
		t.Fatal(err)
	}
	c.Set(t0())
	ev := &events{}
	s, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)), core.WithTracer(ev), core.WithLimits(lim))
	if err != nil {
		t.Fatal(err)
	}
	return Config{Clock: c, Settings: s, Store: store, Resolver: reg, Self: parseDID(t, self), Signer: k}, ev
}

func dialer(t testing.TB) *fetch.Client {
	t.Helper()
	f, err := fetch.NewRegistry(fetch.RegistryOptions{Options: fetch.DefaultOptions(), DevelopmentLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// failing refuses to sign for one purpose.
type failing struct {
	crypto.Signer
	refused crypto.Purpose
}

func (f failing) Sign(ctx context.Context, p crypto.Purpose, m []byte) (crypto.Signature, error) {
	if p == f.refused {
		return crypto.Signature{}, fmt.Errorf("no key: %w", core.ErrAuthentication)
	}
	return f.Signer.Sign(ctx, p, m)
}

// world is alice, who sends, and bob, who answers on a loopback address.
type world struct {
	reg       *registry
	server    *Server
	client    *Client
	url       string
	addr      string
	sent, got *events // those of alice and of bob
	bobClock  *clock.Fixed
	alice     Config
	carol     Config
	handled   atomic.Int32
	cert      *x509.Certificate // with TLS, that of bob
	// other, if set, answers instead of bob. It is atomic because a server
	// can still run for a connection that the test has given up.
	other atomic.Pointer[http.HandlerFunc]
}

type setup struct {
	alice, bob crypto.Signer
	handler    wire.Handler
	server     func(*Config, *ServerOptions)
	client     func(*Config, *ClientOptions)
	tls        bool
}

func short() Timeouts {
	return Timeouts{Handshake: 5 * time.Second, Read: 5 * time.Second, Write: 5 * time.Second}
}

func echo(_ context.Context, m wire.VerifiedMessage) (wire.Response, error) {
	return wire.Response{Outcome: wire.Success, TaskID: m.TaskID(), Data: append([]byte("re: "), m.Payload()...)}, nil
}

func newWorld(t testing.TB, s setup) *world {
	t.Helper()
	if s.alice == nil {
		s.alice = edKey(t, 1)
	}
	if s.bob == nil {
		s.bob = edKey(t, 2)
	}
	if s.handler == nil {
		s.handler = echo
	}
	lim := core.DefaultLimits()
	w := &world{reg: &registry{clock: clock.NewFixed(t0()), recs: map[string]did.Record{}}}
	w.reg.add(t, aliceDID, s.alice)
	w.reg.add(t, bobDID, s.bob)
	w.reg.add(t, carolDID, edKey(t, 3))
	bob, got := config(t, bobDID, s.bob, w.reg, lim)
	alice, sent := config(t, aliceDID, s.alice, w.reg, lim)
	w.carol, _ = config(t, carolDID, edKey(t, 3), w.reg, lim)
	w.got, w.sent, w.bobClock = got, sent, bob.Clock.(*clock.Fixed)
	so := ServerOptions{Timeouts: short(), Plaintext: httpwire.PlaintextLoopback, Handler: func(ctx context.Context, m wire.VerifiedMessage) (wire.Response, error) {
		w.handled.Add(1)
		return s.handler(ctx, m)
	}}
	if s.tls {
		so.Plaintext = httpwire.PlaintextRefused
	}
	if s.server != nil {
		s.server(&bob, &so)
	}
	var err error
	if w.server, err = NewServer(bob, so); err != nil {
		t.Fatal(err)
	}
	var serving sync.WaitGroup // Close of the test server below does not wait for a WebSocket connection
	t.Cleanup(serving.Wait)
	t.Cleanup(w.server.Close)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		serving.Add(1)
		defer serving.Done()
		if h := w.other.Load(); h != nil {
			(*h)(rw, r)
			return
		}
		w.server.ServeHTTP(rw, r)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	co := ClientOptions{Timeouts: short()}
	w.addr = srv.Listener.Addr().String()
	w.url = "ws://" + w.addr + "/ws"
	if s.tls {
		srv.StartTLS()
		w.url = "wss://" + w.addr + "/ws"
		co.RootCAs = x509.NewCertPool()
		w.cert = srv.Certificate()
		co.RootCAs.AddCert(w.cert)
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	if s.client != nil {
		s.client(&alice, &co)
	}
	w.alice = alice
	if w.client, err = NewClient(alice, dialer(t), co); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) answerWith(h http.HandlerFunc) { w.other.Store(&h) }

func (w *world) dial(t testing.TB) *Conn {
	t.Helper()
	c, err := w.client.Dial(ctx, w.url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func message(t testing.TB, id string) wire.Message {
	t.Helper()
	return wire.Message{ID: id, ContextID: "ctx", TaskID: "task", Role: "user", Recipient: parseDID(t, bobDID),
		Payload: []byte("hello"), Metadata: map[string]string{"cookie": "c"}}
}

// quiet requires that neither side reported anything.
func (w *world) quiet(t testing.TB) {
	t.Helper()
	if a, b := w.sent.take(), w.got.take(); len(a)+len(b) != 0 {
		t.Errorf("events %+v %+v", a, b)
	}
}

// soon fails a test that waited for one of the timeouts of short instead of the
// end of the connection.
func soon(t testing.TB, start time.Time) {
	t.Helper()
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("it took %v", d)
	}
}

// one requires exactly one event of e.
func one(t testing.TB, e *events, outcome obs.Outcome, reason obs.Reason) {
	t.Helper()
	ev := e.take()
	if len(ev) != 1 || ev[0].Outcome != outcome || ev[0].Reason != reason {
		t.Errorf("events %+v, want one %v %q", ev, outcome, reason)
	}
}
