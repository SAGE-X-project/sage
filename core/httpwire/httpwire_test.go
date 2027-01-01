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

package httpwire

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/httpsig"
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

func edKey(t testing.TB, seed byte) crypto.Signer { return key(t, crypto.NewEd25519Signer, seed) }
func k1Key(t testing.TB, seed byte) crypto.Signer { return key(t, crypto.NewSecp256k1Signer, seed) }

// registry resolves the agents in recs, observed now.
type registry struct {
	mu    sync.Mutex
	clock clock.Clock
	recs  map[string]did.Record
	calls int
	// seen, if set, gets the context of each call.
	seen func(context.Context)
}

func (r *registry) Resolve(ctx context.Context, d did.DID) (did.Record, did.Observation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if r.seen != nil {
		r.seen(ctx)
	}
	rec, ok := r.recs[d.String()]
	if !ok {
		return did.Record{}, did.Observation{}, errors.New("unknown agent")
	}
	now, err := r.clock.Now()
	return rec, did.Observation{At: now, Source: "test"}, err
}

func (r *registry) take() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.calls
	r.calls = 0
	return n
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

// world is alice, who sends, and bob, who answers on a loopback address.
type world struct {
	reg        *registry
	client     *Client
	server     *Server
	origin     string
	addr       string
	sent, got  *events // those of alice and of bob
	bobClock   *clock.Fixed
	aliceClock *clock.Fixed
	carol      Config

	mu      sync.Mutex
	handled []wire.VerifiedMessage
}

type setup struct {
	alice, bob crypto.Signer
	handler    wire.Handler
	precheck   func(context.Context, wire.Parsed) error
	limits     *core.Limits
	// before wraps the server.
	before func(http.Handler) http.Handler
	bobCfg func(*Config)
}

func newWorld(t testing.TB, s setup) *world {
	t.Helper()
	if s.alice == nil {
		s.alice = edKey(t, 1)
	}
	if s.bob == nil {
		s.bob = edKey(t, 2)
	}
	lim := core.DefaultLimits()
	if s.limits != nil {
		lim = *s.limits
	}
	w := &world{reg: &registry{clock: clock.NewFixed(t0()), recs: map[string]did.Record{}}}
	w.reg.add(t, aliceDID, s.alice)
	w.reg.add(t, bobDID, s.bob)
	w.reg.add(t, carolDID, edKey(t, 3))
	if s.handler == nil {
		s.handler = func(_ context.Context, m wire.VerifiedMessage) (wire.Response, error) {
			return wire.Response{Outcome: wire.Success, TaskID: m.TaskID(), Data: append([]byte("re: "), m.Payload()...)}, nil
		}
	}
	srv := httptest.NewUnstartedServer(nil)
	w.addr = srv.Listener.Addr().String()
	w.origin = "http://" + w.addr

	bob, got := config(t, bobDID, s.bob, w.reg, lim)
	w.got, w.bobClock = got, bob.Clock.(*clock.Fixed)
	if s.bobCfg != nil {
		s.bobCfg(&bob)
	}
	var err error
	w.server, err = NewServer(bob, ServerOptions{Origin: w.origin, Plaintext: PlaintextLoopback, Precheck: s.precheck,
		Handler: func(ctx context.Context, m wire.VerifiedMessage) (wire.Response, error) {
			w.mu.Lock()
			w.handled = append(w.handled, m)
			w.mu.Unlock()
			return s.handler(ctx, m)
		}})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = w.server
	if s.before != nil {
		srv.Config.Handler = s.before(w.server)
	}
	srv.Start()
	t.Cleanup(srv.Close)

	alice, sent := config(t, aliceDID, s.alice, w.reg, lim)
	w.sent, w.aliceClock = sent, alice.Clock.(*clock.Fixed)
	if w.client, err = NewClient(alice, dialer(t)); err != nil {
		t.Fatal(err)
	}
	w.carol, _ = config(t, carolDID, edKey(t, 3), w.reg, lim)
	return w
}

func (w *world) takeHandled() []wire.VerifiedMessage {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.handled
	w.handled = nil
	return out
}

func message(t testing.TB) wire.Message {
	return wire.Message{ID: "msg-1", ContextID: "ctx-1", TaskID: "task-1", Recipient: parseDID(t, bobDID), Role: "agent",
		Metadata: map[string]string{"trace-id": "a1", "Lang_2": "ko, en", "empty": ""}, Payload: []byte("hello, bob")}
}

// signedRequest returns the request that c sends for m.
func signedRequest(t testing.TB, c *Client, origin string, m wire.Message) (httpsig.Request, wire.SignedMessage) {
	t.Helper()
	p, err := wire.NewParams(c.agent.clock)
	if err != nil {
		t.Fatal(err)
	}
	sm, err := c.agent.envelopes.SignMessage(ctx, m, p)
	if err != nil {
		t.Fatal(err)
	}
	req, err := c.request(ctx, origin+Path, sm)
	if err != nil {
		t.Fatal(err)
	}
	return req, sm
}

// resign signs the request again after a change, as an agent that breaks a
// rule of 08 and signs what it sends would.
func resign(t testing.TB, a *agent, req httpsig.Request) httpsig.Request {
	t.Helper()
	for _, name := range []string{httpsig.FieldSignature, httpsig.FieldSignatureInput, httpsig.FieldContentDigest} {
		req.Header.Del(name)
	}
	p, err := wire.NewParams(a.clock)
	if err != nil {
		t.Fatal(err)
	}
	f, err := a.signer.SignRequest(ctx, req, httpsig.Params{Created: p.Created.Unix(), Nonce: p.Nonce})
	if err != nil {
		t.Fatal(err)
	}
	f.Apply(req.Header)
	return req
}

// raw sends req on a connection of its own and returns every byte of the
// answer until the server closes the connection.
func (w *world) raw(t testing.TB, method, target, extra string, h http.Header, body []byte) string {
	t.Helper()
	conn, err := net.Dial("tcp", w.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\n%s", method, target, w.addr, extra)
	_ = h.Write(&b)
	b.WriteString("\r\n")
	b.Write(body)
	go func() { _, _ = conn.Write(b.Bytes()) }()
	out, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("%v after %q", err, out)
	}
	return string(out)
}

// early announces a body of 5 bytes, does not send it, and returns the first
// bytes of the answer, as many as want has with a date.
func (w *world) early(t testing.TB, target string, h http.Header, want string) string {
	t.Helper()
	conn, err := net.Dial("tcp", w.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	var b bytes.Buffer
	fmt.Fprintf(&b, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 5\r\n", target, w.addr)
	_ = h.Write(&b)
	b.WriteString("\r\n")
	if _, err := conn.Write(b.Bytes()); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(want)-len("X")+len(http.TimeFormat))
	if n, err := io.ReadFull(conn, out); err != nil {
		t.Fatalf("%v after %q", err, out[:n])
	}
	return string(out)
}

func (w *world) post(t testing.TB, req httpsig.Request) string {
	t.Helper()
	return w.raw(t, req.Method, Path, fmt.Sprintf("Content-Length: %d\r\n", len(req.Body)), req.Header, req.Body)
}

// failureAnswer is the answer to every request that is not accepted, except
// for the value of Date.
const failureAnswer = "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Type: application/json\r\nDate: X\r\nContent-Length: 49\r\n\r\n" + wire.FailureBody

func undated(answer string) string {
	return regexp.MustCompile(`Date: [^\r]*`).ReplaceAllString(answer, "Date: X")
}

// refused requires that answer is the one failure answer, that the handler did
// not run, and that bob reported exactly one event, with the reason want.
func (w *world) refused(t testing.TB, answer string, want obs.Reason) {
	t.Helper()
	if got := undated(answer); got != failureAnswer {
		t.Errorf("answer\n%q\nwant\n%q", got, failureAnswer)
	}
	if n := len(w.takeHandled()); n != 0 {
		t.Errorf("the handler ran %d times", n)
	}
	ev := w.got.take()
	if len(ev) != 1 || ev[0].Outcome != obs.OutcomeRejected || ev[0].Reason != want || ev[0].Spec != string(core.V0_9_0_Draft1_1) {
		t.Errorf("events %+v, want one with %s", ev, want)
	}
}

// TestRoundTrip: what alice sends is what bob's handler gets, what it answers
// is what alice gets, and both know who signed it.
func TestRoundTrip(t *testing.T) {
	for name, s := range map[string]setup{
		"Ed25519":   {},
		"secp256k1": {alice: k1Key(t, 1), bob: k1Key(t, 2)},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, s)
			minimal := wire.Message{ID: "msg-2", Recipient: parseDID(t, bobDID)}
			for _, m := range []wire.Message{message(t), minimal} {
				resp, err := w.client.Send(ctx, w.origin, m)
				if err != nil {
					t.Fatal(err)
				}
				got := w.takeHandled()
				if len(got) != 1 {
					t.Fatalf("handled %d messages", len(got))
				}
				if g := got[0]; g.ID() != m.ID || g.ContextID() != m.ContextID || g.TaskID() != m.TaskID || g.Role() != m.Role ||
					!bytes.Equal(g.Payload(), m.Payload) || fmt.Sprint(g.Metadata()) != fmt.Sprint(m.Metadata) ||
					g.Provenance().Signer().String() != aliceDID {
					t.Errorf("bob got %q %v", g.Payload(), g.Metadata())
				}
				if !resp.Valid() || resp.Outcome() != wire.Success || resp.MessageID() != m.ID || resp.TaskID() != m.TaskID ||
					string(resp.Data()) != "re: "+string(m.Payload) || resp.Provenance().Signer().String() != bobDID {
					t.Errorf("alice got %q", resp.Data())
				}
			}
			if a, b := w.sent.take(), w.got.take(); len(a)+len(b) != 0 {
				t.Errorf("events %v %v", a, b)
			}
		})
	}
}

// TestRequestOnTheWire: the request has the headers and the covered
// components of 08 §3 and 03 §3, and the response those of 03 §4.
func TestRequestOnTheWire(t *testing.T) {
	var got, answer http.Header
	var body []byte
	w := newWorld(t, setup{before: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = r.Header.Clone()
			body, _ = io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			next.ServeHTTP(w, r)
			answer = w.Header().Clone()
		})
	}})
	if _, err := w.client.Send(ctx, w.origin, message(t)); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"X-SAGE-DID": aliceDID, "X-SAGE-Message-ID": "msg-1", "X-SAGE-Context-ID": "ctx-1", "X-SAGE-Task-ID": "task-1",
		"X-SAGE-Meta-trace-id": "a1", "X-SAGE-Meta-Lang_2": "ko, en", "X-SAGE-Meta-empty": "", "Content-Type": "application/json",
	} {
		if v := got.Values(name); len(v) != 1 || v[0] != want {
			t.Errorf("%s is %q, want %q", name, v, want)
		}
	}
	params := regexp.MustCompile(`;nonce="([^"]+)"`).FindStringSubmatch(got.Get("Signature-Input"))
	if len(params) != 2 || params[1] == "" || strings.Contains(string(body), params[1]) {
		t.Errorf("the nonce of the HTTP signature is that of the envelope or missing: %q", params)
	}
	const covered = `sig1=("@method" "@target-uri" "@authority" "content-type" "content-digest" "x-sage-did" "date");keyid="` + aliceDID + `"`
	if v := got.Get("Signature-Input"); !strings.HasPrefix(v, covered) {
		t.Errorf("Signature-Input %s", v)
	}
	const answered = `sig1=("@status" "@method";req "@target-uri";req "@authority";req "content-digest";req "signature";req "content-type" "content-digest");keyid="` + bobDID + `"`
	if v := answer.Get("Signature-Input"); !strings.HasPrefix(v, answered) {
		t.Errorf("Signature-Input of the response %s", v)
	}
	if answer.Get("Content-Type") != contentType || answer.Get("Cache-Control") != "no-store" {
		t.Errorf("response headers %v", answer)
	}
}

// TestHeadersOfVector: the identity headers of the message of
// wire-message-ed25519 are those that the vector lists.
func TestHeadersOfVector(t *testing.T) {
	envelope, want := vector(t)
	p, err := wire.Parse([]byte(envelope), core.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityHeaders(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != len(want) || len(want) != 5 {
		t.Errorf("%d headers, want %d", len(h), len(want))
	}
	for k, v := range want {
		if h.Get(k) != v {
			t.Errorf("%s is %q, want %q", k, h.Get(k), v)
		}
	}
	if err := checkHeaders(h, p); err != nil {
		t.Error(err)
	}
}

// TestHeaderNames: net/http writes the names of a header in one form, but the
// check does not depend on that.
func TestHeaderNames(t *testing.T) {
	w := newWorld(t, setup{})
	_, sm := signedRequest(t, w.client, w.origin, message(t))
	p, err := wire.Parse(sm.Bytes(), core.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	good, err := identityHeaders(p)
	if err != nil {
		t.Fatal(err)
	}
	lower := http.Header{}
	for k, v := range good {
		lower[strings.ToLower(k)] = v
	}
	if err := checkHeaders(lower, p); err != nil {
		t.Error(err)
	}
	for _, name := range []string{"x-sage-meta-x", "x-sage-did", "X-SAGE-MESSAGE-ID"} {
		h := good.Clone()
		h[name] = []string{"1"}
		if checkHeaders(h, p) == nil {
			t.Errorf("a second %s is accepted", name)
		}
	}
}

// TestRefusedRequests: every request that breaks a rule gets the same bytes,
// its handler does not run, and bob's host learns the reason. Those with
// free set are refused before anything is resolved.
func TestRefusedRequests(t *testing.T) {
	w := newWorld(t, setup{})
	carol, err := newAgent(w.carol)
	if err != nil {
		t.Fatal(err)
	}
	alice := w.client.agent
	type request = httpsig.Request
	header := func(name string, values ...string) func(request) request {
		return func(r request) request {
			r.Header[http.CanonicalHeaderKey(name)] = values
			if len(values) == 0 {
				r.Header.Del(name)
			}
			return r
		}
	}
	signedBy := func(a *agent, change func(request) request) func(request) request {
		return func(r request) request { return resign(t, a, change(r)) }
	}
	member := func(name string, v any) func(request) request {
		return func(r request) request {
			var env map[string]any
			if err := json.Unmarshal(r.Body, &env); err != nil {
				t.Fatal(err)
			}
			env[name] = v
			if v == nil {
				delete(env, name)
			}
			if r.Body, err = json.Marshal(env); err != nil {
				t.Fatal(err)
			}
			return r
		}
	}
	bare := wire.Message{ID: "msg-1", Recipient: parseDID(t, bobDID)}
	toCarol := message(t)
	toCarol.Recipient = parseDID(t, carolDID)
	for name, c := range map[string]struct {
		m      *wire.Message
		change func(request) request
		want   obs.Reason
		free   bool
	}{
		"http-unsigned": {change: func(r request) request {
			r.Header.Del("Signature")
			r.Header.Del("Signature-Input")
			return r
		}, want: obs.ReasonMalformed, free: true},
		"GET":                      {change: func(r request) request { r.Method = "GET"; return r }, want: obs.ReasonMalformed, free: true},
		"signed GET":               {change: signedBy(alice, func(r request) request { r.Method = "GET"; return r }), want: obs.ReasonMalformed, free: true},
		"PUT":                      {change: func(r request) request { r.Method = "PUT"; return r }, want: obs.ReasonMalformed, free: true},
		"no content type":          {change: signedBy(alice, header("Content-Type")), want: obs.ReasonMalformed, free: true},
		"another content type":     {change: signedBy(alice, header("Content-Type", "text/plain")), want: obs.ReasonMalformed, free: true},
		"a content type parameter": {change: signedBy(alice, header("Content-Type", "application/json; charset=utf-8")), want: obs.ReasonMalformed, free: true},
		"two content types":        {change: signedBy(alice, header("Content-Type", contentType, contentType)), want: obs.ReasonMalformed, free: true},
		"x-sage-did not covered": {change: func(r request) request {
			r.Header.Del("X-SAGE-DID")
			r = resign(t, alice, r)
			r.Header.Set("X-SAGE-DID", aliceDID)
			return r
		}, want: obs.ReasonCoverage, free: true},

		"header-did-missing":           {change: signedBy(alice, header("X-SAGE-DID")), want: obs.ReasonCoverage, free: true},
		"header-did-mismatch":          {change: signedBy(carol, header("X-SAGE-DID", carolDID)), want: obs.ReasonHeaderMismatch, free: true},
		"header-did-changed":           {change: header("X-SAGE-DID", carolDID), want: obs.ReasonHeaderMismatch, free: true},
		"two X-SAGE-DID lines":         {change: header("X-SAGE-DID", aliceDID, aliceDID), want: obs.ReasonDuplicate, free: true},
		"no X-SAGE-Message-ID":         {change: header("X-SAGE-Message-ID"), want: obs.ReasonHeaderMismatch, free: true},
		"another X-SAGE-Message-ID":    {change: header("X-SAGE-Message-ID", "msg-2"), want: obs.ReasonHeaderMismatch, free: true},
		"two X-SAGE-Message-ID lines":  {change: header("X-SAGE-Message-ID", "msg-1", "msg-1"), want: obs.ReasonHeaderMismatch, free: true},
		"no X-SAGE-Context-ID":         {change: header("X-SAGE-Context-ID"), want: obs.ReasonHeaderMismatch, free: true},
		"another X-SAGE-Context-ID":    {change: header("X-SAGE-Context-ID", "ctx-2"), want: obs.ReasonHeaderMismatch, free: true},
		"no X-SAGE-Task-ID":            {change: header("X-SAGE-Task-ID"), want: obs.ReasonHeaderMismatch, free: true},
		"another X-SAGE-Task-ID":       {change: header("X-SAGE-Task-ID", "task-2"), want: obs.ReasonHeaderMismatch, free: true},
		"X-SAGE-Context-ID, no member": {m: &bare, change: header("X-SAGE-Context-ID", "ctx-1"), want: obs.ReasonHeaderMismatch, free: true},
		"X-SAGE-Task-ID, no member":    {m: &bare, change: header("X-SAGE-Task-ID", ""), want: obs.ReasonHeaderMismatch, free: true},
		"meta-header-not-in-body":      {change: header("X-SAGE-Meta-x", "1"), want: obs.ReasonHeaderMismatch, free: true},
		"meta header, no metadata":     {m: &bare, change: header("X-SAGE-Meta-cookie", "1"), want: obs.ReasonHeaderMismatch, free: true},
		"meta header without a key":    {change: header("X-SAGE-Meta-", ""), want: obs.ReasonHeaderMismatch, free: true},
		"meta header differs":          {change: header("X-SAGE-Meta-trace-id", "a2"), want: obs.ReasonHeaderMismatch, free: true},
		"two meta header lines":        {change: header("X-SAGE-Meta-trace-id", "a1", "a1"), want: obs.ReasonHeaderMismatch, free: true},

		"body-over-1mib": {change: func(r request) request {
			r.Body = append(r.Body, bytes.Repeat([]byte(" "), 1<<20+1-len(r.Body))...)
			return r
		}, want: obs.ReasonTooLarge, free: true},
		"not JSON":       {change: signedBy(alice, func(r request) request { r.Body = []byte("hello"); return r }), want: obs.ReasonMalformed, free: true},
		"no body":        {change: func(r request) request { r.Body = nil; return r }, want: obs.ReasonMalformed, free: true},
		"unknown member": {change: signedBy(alice, member("version", "0.9.0")), want: obs.ReasonUnknownMember, free: true},

		"tampered payload":                {change: member("payload", base64.StdEncoding.EncodeToString([]byte("hello, eve"))), want: obs.ReasonDigest},
		"tampered payload, signed again":  {change: signedBy(alice, member("payload", "aGVsbG8=")), want: obs.ReasonSignature},
		"envelope without a signature":    {change: signedBy(alice, member("signature", nil)), want: obs.ReasonMalformed, free: true},
		"tampered HTTP signature":         {change: func(r request) request { r.Header.Set("Date", "Sat, 05 Sep 2026 12:00:01 GMT"); return r }, want: obs.ReasonSignature},
		"wrong recipient":                 {m: &toCarol, change: func(r request) request { return r }, want: obs.ReasonRecipient},
		"signed for another address":      {change: signedBy(alice, func(r request) request { r.Target = "https://agent-b.example/messages"; return r }), want: obs.ReasonSignature},
		"signed by carol, names no other": {change: carolSigns(t, carol), want: obs.ReasonHeaderMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			m := message(t)
			if c.m != nil {
				m = *c.m
			}
			req, _ := signedRequest(t, w.client, w.origin, m)
			w.reg.take()
			w.refused(t, w.post(t, c.change(req)), c.want)
			if n := w.reg.take(); c.free && n != 0 {
				t.Errorf("%d resolutions", n)
			}
		})
	}
	t.Run("HEAD", func(t *testing.T) {
		req, _ := signedRequest(t, w.client, w.origin, message(t))
		out := w.raw(t, "HEAD", Path, "", req.Header, nil)
		w.refused(t, out+wire.FailureBody, obs.ReasonMalformed) // HTTP sends no body for HEAD
	})
	t.Run("a query", func(t *testing.T) {
		req, _ := signedRequest(t, w.client, w.origin, message(t))
		w.refused(t, w.raw(t, "POST", Path+"?a=1", fmt.Sprintf("Content-Length: %d\r\n", len(req.Body)), req.Header, req.Body), obs.ReasonMalformed)
	})
	chunked := func(body []byte) []byte { return fmt.Appendf(nil, "%x\r\n%s\r\n0\r\n\r\n", len(body), body) }
	t.Run("over 1 MiB without a length", func(t *testing.T) {
		req, _ := signedRequest(t, w.client, w.origin, message(t))
		w.refused(t, w.raw(t, "POST", Path, "Transfer-Encoding: chunked\r\n", req.Header, chunked(make([]byte, 1<<20+1))), obs.ReasonTooLarge)
	})
	t.Run("unsigned, without its body", func(t *testing.T) { // the answer does not wait for it
		w.refused(t, w.early(t, Path, http.Header{"Content-Type": {contentType}}, failureAnswer), obs.ReasonMalformed)
	})
	t.Run("over 1 MiB announced", func(t *testing.T) { // the answer does not wait for the body
		req, _ := signedRequest(t, w.client, w.origin, message(t))
		w.refused(t, w.raw(t, "POST", Path, fmt.Sprintf("Content-Length: %d\r\n", 1<<20+1), req.Header, nil), obs.ReasonTooLarge)
	})
	t.Run("a broken body", func(t *testing.T) {
		req, _ := signedRequest(t, w.client, w.origin, message(t))
		w.refused(t, w.raw(t, "POST", Path, "Transfer-Encoding: chunked\r\n", req.Header, []byte("zz\r\n")), obs.ReasonMalformed)
	})
	t.Run("a replay", func(t *testing.T) {
		req, sm := signedRequest(t, w.client, w.origin, message(t))
		if out := w.accepted(t, req); !strings.Contains(out, `"success":true`) {
			t.Fatalf("%q", out)
		}
		w.refused(t, w.post(t, req), obs.ReasonReplay)
		// The envelope with a new HTTP signature is a replay too.
		again, err := w.client.request(ctx, w.origin+Path, sm)
		if err != nil {
			t.Fatal(err)
		}
		w.refused(t, w.post(t, again), obs.ReasonReplay)
	})
	t.Run("the event names the message", func(t *testing.T) {
		req, _ := signedRequest(t, w.client, w.origin, message(t))
		req.Header.Set("X-SAGE-Task-ID", "task-2")
		w.post(t, req)
		if ev := w.got.take(); len(ev) != 1 || ev[0].MessageID != obs.Unverified("msg-1") || ev[0].Subject != obs.Unverified(aliceDID) {
			t.Errorf("%+v", ev)
		}
	})
	t.Run("stale", func(t *testing.T) {
		req, _ := signedRequest(t, w.client, w.origin, message(t))
		w.bobClock.Advance(301 * time.Second)
		defer w.bobClock.Set(t0())
		w.reg.clock.(*clock.Fixed).Advance(301 * time.Second)
		defer w.reg.clock.(*clock.Fixed).Set(t0())
		w.refused(t, w.post(t, req), obs.ReasonStale)
	})
	t.Run("not mutated", func(t *testing.T) { // the requests above fail for their change only
		req, _ := signedRequest(t, w.client, w.origin, message(t))
		w.accepted(t, resign(t, alice, req))
	})
}

// accepted sends req, requires that the handler ran, and returns the answer.
func (w *world) accepted(t testing.TB, req httpsig.Request) string {
	t.Helper()
	req.Header = req.Header.Clone()
	req.Header.Set("Connection", "close") // so that raw sees the end
	out := w.post(t, req)
	if n := len(w.takeHandled()); n != 1 {
		t.Fatalf("the handler ran %d times: %q, events %+v", n, out, w.got.take())
	}
	if ev := w.got.take(); len(ev) != 0 {
		t.Fatalf("events %+v", ev)
	}
	return out
}

// carolSigns returns a request whose X-SAGE-DID is alice's, as is the
// envelope, but which carol signed with her keyid and without that header
// being hers.
func carolSigns(t testing.TB, carol *agent) func(httpsig.Request) httpsig.Request {
	return func(r httpsig.Request) httpsig.Request {
		t.Helper()
		r.Header.Set("X-SAGE-DID", carolDID)
		r = resign(t, carol, r)
		r.Header.Set("X-SAGE-DID", aliceDID)
		return r
	}
}

// vector returns the envelope and the headers of wire-message-ed25519.
func vector(t testing.TB) (string, map[string]string) {
	t.Helper()
	var file struct {
		Vectors []struct {
			Name   string
			Output struct {
				Envelope string
				Headers  map[string]string
			}
		}
	}
	readJSON(t, "../vectors/suites/testdata/transport.json", &file)
	for _, v := range file.Vectors {
		if v.Name == "wire-message-ed25519" {
			return v.Output.Envelope, v.Output.Headers
		}
	}
	t.Fatal("no vector")
	return "", nil
}

// response reads the raw answer of the server.
func response(t testing.TB, raw string) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
	if err != nil {
		t.Fatalf("%v in %q", err, raw)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

// requestHeader returns the header of a raw request as net/http reads it.
func requestHeader(t testing.TB, raw string) http.Header {
	t.Helper()
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatalf("%v in %q", err, raw)
	}
	return r.Header
}
