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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/wire"
)

func readJSON(t testing.TB, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

// TestHandlerFailure: when the handler fails, the peer gets a signed internal
// error and nothing of the handler's text, whatever the error is.
func TestHandlerFailure(t *testing.T) {
	const text = "password of the database"
	for name, h := range map[string]wire.Handler{
		"an error": func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
			return wire.Response{Outcome: wire.Success, TaskID: "task-9", Data: []byte(text)}, errors.New(text)
		},
		"a refusal of another peer": func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
			return wire.Response{}, fmt.Errorf("%s: %w", text, core.ErrAuthentication)
		},
		"no outcome": func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
			return wire.Response{Data: []byte(text)}, nil
		},
		"too much data": func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
			return wire.Response{Outcome: wire.Success, Data: bytes.Repeat([]byte(text), 1<<16)}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, setup{handler: h})
			req, sm := signedRequest(t, w.client, w.origin, message(t))
			req.Header.Set("Connection", "close")
			raw := w.post(t, req)
			if len(w.takeHandled()) != 1 {
				t.Fatal("the handler did not run once")
			}
			if strings.Contains(raw, "password") || strings.Contains(raw, "cGFzc3dvcm") {
				t.Fatalf("the peer sees %q", raw)
			}
			resp, body := response(t, raw)
			if _, err := w.client.agent.verifier.VerifyResponse(ctx, httpsig.Response{Status: resp.StatusCode, Header: resp.Header, Body: body},
				req, httpsig.Expect{DID: parseDID(t, bobDID)}); err != nil {
				t.Fatal(err)
			}
			v, err := w.client.agent.messages.VerifyResponse(ctx, sm, body)
			if err != nil || v.Outcome() != wire.InternalError || len(v.Data()) != 0 || v.TaskID() != "" {
				t.Fatalf("%v %v %q", err, v.Outcome(), v.Data())
			}
		})
	}
}

// TestNotAccepted: a handler whose protocol refuses the message (04 §6) gives
// the same bytes as every other refusal, and reports it itself.
func TestNotAccepted(t *testing.T) {
	w := newWorld(t, setup{handler: func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
		return wire.Response{Outcome: wire.Success, Data: []byte("x")}, fmt.Errorf("ts: %w", wire.ErrNotAccepted)
	}})
	req, _ := signedRequest(t, w.client, w.origin, message(t))
	if got := undated(w.post(t, req)); got != failureAnswer {
		t.Errorf("answer %q", got)
	}
	if ev := w.got.take(); len(ev) != 0 {
		t.Errorf("events %+v", ev)
	}
}

// TestPrecheck: the check of a cookie sees the unverified message before
// anything is resolved, and its error does not reach the peer (04 §7).
func TestPrecheck(t *testing.T) {
	type mark struct{}
	var calls atomic.Int32
	w := newWorld(t, setup{
		precheck: func(ctx context.Context, p wire.Parsed) error {
			calls.Add(1)
			if ctx.Value(mark{}) != "request" {
				t.Error("another context")
			}
			switch v, _ := p.Metadata("trace-id"); v {
			case "a1":
				return nil
			case "rejection":
				return fmt.Errorf("precheck: %w", core.Reject(obs.ReasonIdentifier, obs.Known("the context id is not a ctxID")))
			}
			return errors.New("no cookie: secret text")
		},
		before: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), mark{}, "request")))
			})
		},
	})
	req, _ := signedRequest(t, w.client, w.origin, message(t))
	w.accepted(t, req)
	w.reg.take()
	for value, want := range map[string]obs.Reason{"other": obs.ReasonCookie, "rejection": obs.ReasonIdentifier} {
		m := message(t)
		m.Metadata = map[string]string{"trace-id": value}
		req, _ = signedRequest(t, w.client, w.origin, m)
		w.refused(t, w.post(t, req), want)
	}
	if n := w.reg.take(); n != 0 {
		t.Errorf("%d resolutions", n)
	}
	if calls.Load() != 3 {
		t.Errorf("%d calls", calls.Load())
	}
}

// TestRequestContext: the resolver and the handler get the context of the
// request, so they stop when the peer hangs up or the host's deadline passes.
func TestRequestContext(t *testing.T) {
	type mark struct{}
	marked := func(ctx context.Context) bool { return ctx.Value(mark{}) == "request" }
	w := newWorld(t, setup{
		handler: func(ctx context.Context, _ wire.VerifiedMessage) (wire.Response, error) {
			if !marked(ctx) {
				t.Error("the handler got another context")
			}
			return wire.Response{Outcome: wire.Success}, nil
		},
		before: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), mark{}, "request")))
			})
		},
	})
	resolved := 0
	w.reg.seen = func(ctx context.Context) {
		resolved++
		if !marked(ctx) {
			t.Error("the resolver got another context")
		}
	}
	req, _ := signedRequest(t, w.client, w.origin, message(t))
	w.accepted(t, req)
	w.reg.mu.Lock()
	defer w.reg.mu.Unlock()
	if resolved != 2 { // for the HTTP signature and for the envelope
		t.Errorf("%d resolutions", resolved)
	}
}

// failingSigner fails for one purpose.
type failingSigner struct {
	crypto.Signer
	purpose crypto.Purpose
}

func (s failingSigner) Sign(ctx context.Context, p crypto.Purpose, in []byte) (crypto.Signature, error) {
	if p == s.purpose {
		return crypto.Signature{}, fmt.Errorf("no key: %w", core.ErrAuthentication)
	}
	return s.Signer.Sign(ctx, p, in)
}

// TestUnanswered: when the response to a handled message cannot be signed, the
// peer gets no byte: neither an unsigned response nor the failure body, which
// would say that the message was not accepted.
func TestUnanswered(t *testing.T) {
	stop := &atomic.Bool{}
	for name, s := range map[string]setup{
		"the envelope signature fails": {bobCfg: func(c *Config) { c.Signer = failingSigner{c.Signer, crypto.PurposeWireResponse} }},
		"the HTTP signature fails":     {bobCfg: func(c *Config) { c.Signer = failingSigner{c.Signer, crypto.PurposeHTTPResponse} }},
		"the clock fails": {
			bobCfg: func(c *Config) { c.Clock = stoppingClock{c.Clock, stop} },
			handler: func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
				stop.Store(true)
				return wire.Response{Outcome: wire.Success}, nil
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, s)
			req, _ := signedRequest(t, w.client, w.origin, message(t))
			if raw := w.post(t, req); raw != "" {
				t.Errorf("the peer got %q", raw)
			}
			if len(w.takeHandled()) != 1 {
				t.Error("the handler did not run once")
			}
			if ev := w.got.take(); len(ev) != 1 || ev[0].Outcome != obs.OutcomeDiagnostic {
				t.Errorf("events %+v", ev)
			}
		})
	}
}

type stoppingClock struct {
	clock.Clock
	stop *atomic.Bool
}

func (c stoppingClock) Now() (t time.Time, err error) {
	if c.stop.Load() {
		return t, errors.New("no time")
	}
	return c.Clock.Now()
}

// TestOtherPaths: what is not the endpoint is not answered as if it were.
func TestOtherPaths(t *testing.T) {
	w := newWorld(t, setup{})
	for _, path := range []string{"/", "/messages/", "/Messages", "/a/messages"} {
		req, _ := signedRequest(t, w.client, w.origin, message(t))
		raw := w.raw(t, "POST", path, fmt.Sprintf("Connection: close\r\nContent-Length: %d\r\n", len(req.Body)), req.Header, req.Body)
		if !strings.HasPrefix(raw, "HTTP/1.1 404 ") || len(w.takeHandled()) != 0 || len(w.got.take()) != 0 {
			t.Errorf("%s: %q", path, raw)
		}
	}
	rec := httptest.NewRecorder()
	(&Server{}).ServeHTTP(rec, httptest.NewRequest("POST", Path, nil))
	if rec.Code != http.StatusOK || rec.Body.String() != wire.FailureBody {
		t.Errorf("a server without a constructor answers %d %q", rec.Code, rec.Body)
	}
}

// TestLoweredLimit: a lower MaxBodyBytes of the host holds for both
// directions, exactly.
func TestLoweredLimit(t *testing.T) {
	w := newWorld(t, setup{})
	req, _ := signedRequest(t, w.client, w.origin, message(t))
	raw := w.accepted(t, req)
	_, body := response(t, raw)
	for _, c := range []struct {
		limit    int
		sent, ok bool
	}{{len(req.Body), true, true}, {len(req.Body) - 1, false, false}} {
		lim := core.DefaultLimits()
		lim.MaxBodyBytes = int64(c.limit)
		w := newWorld(t, setup{limits: &lim})
		req, _ := signedRequest(t, w.client, w.origin, message(t))
		if c.ok {
			w.accepted(t, req)
		} else {
			w.refused(t, w.post(t, req), obs.ReasonTooLarge)
		}
	}
	for _, short := range []int{0, 1} {
		lim := core.DefaultLimits()
		lim.MaxBodyBytes = int64(len(body) - short)
		cfg, ev := config(t, aliceDID, edKey(t, 1), w.reg, lim)
		c, err := NewClient(cfg, dialer(t))
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Send(ctx, w.origin, message(t))
		if (err == nil) != (short == 0) {
			t.Errorf("%d bytes too few: %v", short, err)
		}
		if got := ev.take(); short == 1 && (len(got) != 1 || got[0].Reason != obs.ReasonTooLarge) {
			t.Errorf("events %+v", got)
		}
	}
}

// TestRefusedResponses: an answer that is not signed twice by the agent that
// the message was sent to, for this very request, is an error without a
// response, and alice's host learns the reason (08 §2, §3, E03-20).
func TestRefusedResponses(t *testing.T) {
	const fixed = "msg-1"
	var other func(http.ResponseWriter, *http.Request)
	var target atomic.Int32 // requests to the target of a redirect
	w := newWorld(t, setup{before: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if r.URL.Path != Path {
				target.Add(1)
			}
			if other != nil {
				other(rw, r)
				return
			}
			next.ServeHTTP(rw, r)
		})
	}})
	carolSrv, err := NewServer(w.carol, ServerOptions{Origin: w.origin, Plaintext: PlaintextLoopback, Handler: func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
		return wire.Response{Outcome: wire.Success}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	record := func(r *http.Request, h http.Handler) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	replay := func(rw http.ResponseWriter, rec *httptest.ResponseRecorder, code int, body []byte) {
		for k, v := range rec.Header() {
			rw.Header()[k] = v
		}
		rw.WriteHeader(code)
		_, _ = rw.Write(body)
	}
	// An earlier answer of bob to a message with the same id.
	var earlier *httptest.ResponseRecorder
	other = func(rw http.ResponseWriter, r *http.Request) {
		earlier = record(r, w.server)
		replay(rw, earlier, 200, earlier.Body.Bytes())
	}
	if _, err := w.client.Send(ctx, w.origin, message(t)); err != nil {
		t.Fatal(err)
	}
	w.takeHandled()

	for name, c := range map[string]struct {
		answer func(rw http.ResponseWriter, r *http.Request)
		want   obs.Reason
	}{
		"the failure body": {func(rw http.ResponseWriter, _ *http.Request) { writeFailure(rw) }, obs.ReasonMalformed},
		"no HTTP signature": {func(rw http.ResponseWriter, r *http.Request) {
			rec := record(r, w.server)
			rec.Header().Del("Signature")
			rec.Header().Del("Signature-Input")
			replay(rw, rec, 200, rec.Body.Bytes())
		}, obs.ReasonMalformed},
		"another body": {func(rw http.ResponseWriter, r *http.Request) {
			rec := record(r, w.server)
			replay(rw, rec, 200, bytes.Replace(rec.Body.Bytes(), []byte("true"), []byte("false"), 1))
		}, obs.ReasonDigest},
		"another status": {func(rw http.ResponseWriter, r *http.Request) {
			rec := record(r, w.server)
			replay(rw, rec, 500, rec.Body.Bytes())
		}, obs.ReasonMalformed},
		"the answer to an earlier request": {func(rw http.ResponseWriter, _ *http.Request) {
			replay(rw, earlier, 200, earlier.Body.Bytes())
		}, obs.ReasonSignature},
		"the answer of another agent": {func(rw http.ResponseWriter, r *http.Request) {
			a := carolSrv.agent
			req := httpsig.Request{Method: "POST", Target: carolSrv.target, Header: r.Header, Body: bodyOf(t, r)}
			body := []byte(`{"success":true}`)
			h := http.Header{"Content-Type": {contentType}}
			f, err := a.signer.SignResponse(ctx, httpsig.Response{Status: 200, Header: h, Body: body}, req, httpsig.Params{Created: t0().Unix()})
			if err != nil {
				t.Error(err)
			}
			f.Apply(rw.Header())
			rw.Header().Set("Content-Type", contentType)
			_, _ = rw.Write(body)
		}, obs.ReasonPeerMismatch},
		"signed by bob, but an earlier envelope": {bobSigns(t, w, func() []byte { return earlier.Body.Bytes() }), obs.ReasonPeerMismatch},
		"signed by bob, but an unsigned envelope": {bobSigns(t, w, func() []byte {
			return []byte(`{"success":true,"message_id":"` + fixed + `","data":"","did":"` + bobDID + `"}`)
		}), obs.ReasonSignature},
		"signed by bob, but the failure body": {bobSigns(t, w, func() []byte { return []byte(wire.FailureBody) }), obs.ReasonSignature},
		"more than 1 MiB": {func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = rw.Write(make([]byte, 1<<20+1))
		}, obs.ReasonTooLarge},
		"more than 1 MiB, announced": {func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Length", fmt.Sprint(1<<20+1))
			_, _ = rw.Write(make([]byte, 1<<20+1))
		}, obs.ReasonTooLarge},
		"a redirect": {func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Location", "/elsewhere")
			rw.WriteHeader(http.StatusTemporaryRedirect)
		}, obs.ReasonMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			other = c.answer
			resp, err := w.client.Send(ctx, w.origin, message(t))
			if !errors.Is(err, core.ErrAuthentication) || err.Error() != core.AuthenticationFailedText {
				t.Errorf("error %v", err)
			}
			if resp.Valid() || len(resp.Data()) != 0 || resp.Outcome() == wire.Success {
				t.Errorf("a response: %q", resp.Data())
			}
			if ev := w.sent.take(); len(ev) != 1 || ev[0].Outcome != obs.OutcomeRejected || ev[0].Reason != c.want {
				t.Errorf("events %+v, want one with %s", ev, c.want)
			}
		})
	}
	if target.Load() != 0 {
		t.Error("the redirect was followed")
	}
}

// TestConnectionErrors: when no whole answer comes, the error is that of the
// connection, and nothing was refused. A limit of the fetch client that is
// lower than that of the settings is a limit too.
func TestConnectionErrors(t *testing.T) {
	var answer atomic.Pointer[func(http.ResponseWriter)]
	w := newWorld(t, setup{before: func(http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { (*answer.Load())(rw) })
	}})
	for name, a := range map[string]func(http.ResponseWriter){
		"no answer": func(http.ResponseWriter) { panic(http.ErrAbortHandler) },
		"half an answer": func(rw http.ResponseWriter) {
			rw.Header().Set("Content-Length", "100")
			_, _ = rw.Write([]byte("{"))
		},
	} {
		answer.Store(&a)
		if resp, err := w.client.Send(ctx, w.origin, message(t)); err == nil || errors.Is(err, core.ErrAuthentication) || resp.Valid() {
			t.Errorf("%s: %v", name, err)
		}
	}
	short, cancel := context.WithCancel(ctx)
	a := func(http.ResponseWriter) { cancel(); time.Sleep(50 * time.Millisecond) }
	answer.Store(&a)
	if _, err := w.client.Send(short, w.origin, message(t)); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled context gives %v", err)
	}
	if ev := w.sent.take(); len(ev) != 0 {
		t.Errorf("events %+v", ev)
	}
	o := fetch.RegistryOptions{Options: fetch.DefaultOptions(), DevelopmentLoopback: true}
	o.MaxResponseBytes = 10
	low, err := fetch.NewRegistry(o)
	if err != nil {
		t.Fatal(err)
	}
	cfg, ev := config(t, aliceDID, edKey(t, 1), w.reg, core.DefaultLimits())
	c, err := NewClient(cfg, low)
	if err != nil {
		t.Fatal(err)
	}
	for _, flush := range []bool{false, true} { // with and without Content-Length
		a := func(rw http.ResponseWriter) {
			if flush {
				rw.(http.Flusher).Flush()
			}
			_, _ = rw.Write(make([]byte, 11))
		}
		answer.Store(&a)
		if _, err := c.Send(ctx, w.origin, message(t)); !errors.Is(err, core.ErrAuthentication) {
			t.Errorf("%v", err)
		}
		if got := ev.take(); len(got) != 1 || got[0].Reason != obs.ReasonTooLarge {
			t.Errorf("events %+v", got)
		}
	}
}

// bodyOf reads the body of r.
func bodyOf(t testing.TB, r *http.Request) []byte {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Error(err)
	}
	return body
}

// bobSigns returns an answer whose HTTP signature is right, with body.
func bobSigns(t testing.TB, w *world, body func() []byte) func(http.ResponseWriter, *http.Request) {
	return func(rw http.ResponseWriter, r *http.Request) {
		if err := w.server.write(ctx, rw, body(), httpsig.Request{Method: "POST", Target: w.server.target, Header: r.Header, Body: bodyOf(t, r)}); err != nil {
			t.Error(err)
		}
	}
}

// TestSendRefusesBefore: what cannot be sent as 08 requires is refused before
// a connection is made.
func TestSendRefusesBefore(t *testing.T) {
	w := newWorld(t, setup{})
	meta := func(kv ...string) wire.Message {
		m := message(t)
		m.Metadata = map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m.Metadata[kv[i]] = kv[i+1]
		}
		return m
	}
	noID, long := message(t), message(t)
	noID.ID = ""
	long.Payload = make([]byte, 1<<20)
	for name, c := range map[string]struct {
		origin string
		m      wire.Message
		want   error
	}{
		"no origin":             {"", message(t), httpsig.ErrOrigin},
		"a path":                {w.origin + "/a", message(t), httpsig.ErrOrigin},
		"a trailing slash":      {w.origin + "/", message(t), httpsig.ErrOrigin},
		"the whole URL":         {w.origin + Path, message(t), httpsig.ErrOrigin},
		"a user":                {strings.Replace(w.origin, "//", "//a:b@", 1), message(t), httpsig.ErrOrigin},
		"upper case":            {"https://Agent.example", message(t), httpsig.ErrOrigin},
		"the default port":      {"https://agent.example:443", message(t), httpsig.ErrOrigin},
		"another scheme":        {"ftp://agent.example", message(t), httpsig.ErrOrigin},
		"plain text elsewhere":  {"http://agent.example", message(t), fetch.ErrURL},
		"a private address":     {"https://10.0.0.1", message(t), fetch.ErrAddress},
		"no id":                 {w.origin, noID, wire.ErrMessage},
		"more than 1 MiB":       {w.origin, long, wire.ErrMessage},
		"metadata in Korean":    {w.origin, meta("lang", "한국어"), ErrMetadata},
		"a line break":          {w.origin, meta("k", "a\r\nX-SAGE-DID: "+carolDID), ErrMetadata},
		"a space first":         {w.origin, meta("k", " a"), ErrMetadata},
		"a space last":          {w.origin, meta("k", "a "), ErrMetadata},
		"a tab":                 {w.origin, meta("k", "a\tb"), ErrMetadata},
		"DEL":                   {w.origin, meta("k", "a\x7f"), ErrMetadata},
		"keys that differ in A": {w.origin, meta("a", "1", "A", "2"), wire.ErrMessage},
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := w.client.Send(ctx, c.origin, c.m)
			if !errors.Is(err, c.want) || errors.Is(err, core.ErrAuthentication) || resp.Valid() {
				t.Errorf("%v, want %v", err, c.want)
			}
		})
	}
	if len(w.takeHandled())+len(w.got.take())+len(w.sent.take()) != 0 {
		t.Error("something was sent")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := w.client.Send(canceled, w.origin, message(t)); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled context gives %v", err)
	}
	var zero Client
	if _, err := zero.Send(ctx, w.origin, message(t)); !errors.Is(err, ErrConfig) {
		t.Errorf("a client without a constructor gives %v", err)
	}
}

// TestSendFailures: the clock and either signature of the client can fail.
func TestSendFailures(t *testing.T) {
	w := newWorld(t, setup{})
	stopped := &atomic.Bool{}
	stopped.Store(true)
	for name, change := range map[string]func(*Config){
		"the clock":              func(c *Config) { c.Clock = stoppingClock{c.Clock, stopped} },
		"the envelope signature": func(c *Config) { c.Signer = failingSigner{c.Signer, crypto.PurposeWireRequest} },
		"the HTTP signature":     func(c *Config) { c.Signer = failingSigner{c.Signer, crypto.PurposeHTTPRequest} },
	} {
		cfg, _ := config(t, aliceDID, edKey(t, 1), w.reg, core.DefaultLimits())
		change(&cfg)
		c, err := NewClient(cfg, dialer(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Send(ctx, w.origin, message(t)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if len(w.takeHandled())+len(w.got.take()) != 0 {
		t.Error("something was sent")
	}
}

// TestConfig: every part of a configuration is required.
func TestConfig(t *testing.T) {
	reg := &registry{clock: clock.NewFixed(t0()), recs: map[string]did.Record{}}
	good, _ := config(t, bobDID, edKey(t, 2), reg, core.DefaultLimits())
	handler := func(context.Context, wire.VerifiedMessage) (wire.Response, error) { return wire.Response{}, nil }
	options := ServerOptions{Origin: "https://agent-b.example", Handler: handler}
	if _, err := NewServer(good, options); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"clock":    func(c *Config) { c.Clock = nil },
		"settings": func(c *Config) { c.Settings = core.Settings{} },
		"store":    func(c *Config) { c.Store = nil },
		"resolver": func(c *Config) { c.Resolver = nil },
		"self":     func(c *Config) { c.Self = did.DID{} },
		"signer":   func(c *Config) { c.Signer = nil },
	} {
		c := good
		change(&c)
		if s, err := NewServer(c, options); s != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("a server without %s: %v", name, err)
		}
		if cl, err := NewClient(c, dialer(t)); cl != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("a client without %s: %v", name, err)
		}
	}
	if c, err := NewClient(good, nil); c != nil || !errors.Is(err, ErrConfig) {
		t.Errorf("a client without fetch: %v", err)
	}
	for _, o := range []ServerOptions{{Handler: handler}, {Origin: options.Origin}, {Origin: "https://agent-b.example/", Handler: handler},
		{Origin: "agent-b.example", Handler: handler}} {
		if s, err := NewServer(good, o); s != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("%+v: %v", o.Origin, err)
		}
	}
}

// TestParallel: one server and one client serve requests at the same time, and
// each answer goes with its own request.
func TestParallel(t *testing.T) {
	w := newWorld(t, setup{})
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			m := message(t)
			m.ID, m.Payload = fmt.Sprintf("msg-%d", i), fmt.Appendf(nil, "payload %d", i)
			resp, err := w.client.Send(ctx, w.origin, m)
			if err != nil || resp.MessageID() != m.ID || string(resp.Data()) != "re: "+string(m.Payload) {
				t.Errorf("%d: %v %q", i, err, resp.Data())
			}
		})
	}
	wg.Wait()
	if n := len(w.takeHandled()); n != 32 {
		t.Errorf("%d messages", n)
	}
}

// FuzzMetadata: metadata either cannot be sent over HTTP or arrives in headers
// that the receiver accepts.
func FuzzMetadata(f *testing.F) {
	f.Add("trace-id", "a1", "lang", "ko")
	f.Add("a", "1", "A", "1")
	f.Add("k", " x", "k_", "\u00e9")
	f.Fuzz(func(t *testing.T, k1, v1, k2, v2 string) {
		body, err := json.Marshal(map[string]any{"id": "m", "payload": "", "did": aliceDID, "recipient": bobDID,
			"created": "2026-09-05T12:00:00Z", "nonce": "n-0123456789abcdef", "signature": "AAAA",
			"metadata": map[string]string{k1: v1, k2: v2}})
		if err != nil {
			t.Skip()
		}
		p, err := wire.Parse(body, core.DefaultLimits())
		if err != nil {
			t.Skip()
		}
		h, err := identityHeaders(p)
		if err != nil {
			return
		}
		var b bytes.Buffer
		b.WriteString("POST /messages HTTP/1.1\r\nHost: a\r\n")
		_ = h.Write(&b)
		b.WriteString("\r\n")
		if got := requestHeader(t, b.String()); checkHeaders(got, p) != nil {
			t.Fatalf("%q is refused as %v", body, got)
		}
	})
}
