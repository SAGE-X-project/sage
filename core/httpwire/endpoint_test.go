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
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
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
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/obs"
)

const challenge = `Signature realm="agent-b"`

// site is alice, who sends requests with an http.Client, and bob, whose
// handler is behind an Endpoint on a loopback address. It uses the parts of
// world that do not depend on an envelope.
type site struct {
	*world
	endpoint  *Endpoint
	transport *Transport
	http      *http.Client
	calls     atomic.Int32
	handler   http.HandlerFunc
	// answer, if set, answers instead of bob.
	answer http.HandlerFunc
}

func newSite(t testing.TB, h http.HandlerFunc, change func(server, client *Config, o *EndpointOptions, p *TransportOptions)) *site {
	t.Helper()
	s := &site{world: &world{reg: &registry{clock: clock.NewFixed(t0()), recs: map[string]did.Record{}}}, handler: h}
	for d, seed := range map[string]byte{aliceDID: 1, bobDID: 2, carolDID: 3} {
		s.reg.add(t, d, edKey(t, seed))
	}
	srv := httptest.NewUnstartedServer(nil)
	s.addr = srv.Listener.Addr().String()
	s.origin = "http://" + s.addr
	bob, got := config(t, bobDID, edKey(t, 2), s.reg, core.DefaultLimits())
	alice, sent := config(t, aliceDID, edKey(t, 1), s.reg, core.DefaultLimits())
	s.got, s.sent, s.bobClock = got, sent, bob.Clock.(*clock.Fixed)
	s.carol, _ = config(t, carolDID, edKey(t, 3), s.reg, core.DefaultLimits())
	o := EndpointOptions{Origin: s.origin, Plaintext: PlaintextLoopback, Challenge: challenge, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		s.handler(w, r)
	})}
	p := TransportOptions{Peer: parseDID(t, bobDID)}
	if change != nil {
		change(&bob, &alice, &o, &p)
	}
	var err error
	if s.endpoint, err = NewEndpoint(bob, o); err != nil {
		t.Fatal(err)
	}
	if s.transport, err = NewTransport(alice, dialer(t), p); err != nil {
		t.Fatal(err)
	}
	s.http = &http.Client{Transport: s.transport}
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.answer != nil {
			s.answer(w, r)
			return
		}
		s.endpoint.ServeHTTP(w, r)
	})
	srv.Start()
	t.Cleanup(srv.Close)
	return s
}

func request(t testing.TB, method, url, body string, header ...string) *http.Request {
	t.Helper()
	var b io.Reader
	if body != "" {
		b = strings.NewReader(body)
	}
	r, err := http.NewRequestWithContext(ctx, method, url, b)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(header); i += 2 {
		r.Header.Add(header[i], header[i+1])
	}
	return r
}

// quiet requires that neither side reported anything.
func (s *site) quiet(t testing.TB) {
	t.Helper()
	if a, b := s.sent.take(), s.got.take(); len(a)+len(b) != 0 {
		t.Errorf("events %+v %+v", a, b)
	}
}

// TestEndpointRoundTrip: the handler gets what alice's signature covers and
// who she is, and alice gets what bob's signature covers.
func TestEndpointRoundTrip(t *testing.T) {
	type seen struct {
		method, uri, host, body string
		length                  int64
		header                  http.Header
	}
	var got seen
	s := newSite(t, func(w http.ResponseWriter, r *http.Request) {
		v, ok := RequestFrom(r.Context())
		if !ok || v.Signer().String() != aliceDID {
			t.Errorf("signer %v %v", v.Signer(), ok)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		got = seen{r.Method, r.URL.RequestURI(), r.Host, string(body), r.ContentLength, r.Header}
		w.Header().Set("X-Unsigned", "1")
		w.Header().Set("X-Listed", "2")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		w.Header().Set("X-Listed", "too late")
		_, _ = w.Write([]byte(`{"re":`))
		_, _ = w.Write([]byte(`1}`))
	}, func(_, _ *Config, o *EndpointOptions, p *TransportOptions) {
		o.UnsignedHeaders, p.UnsignedHeaders = []string{"accept"}, []string{"x-listed"}
	})
	for _, c := range []struct {
		method, body string
		covered      []string
	}{
		{"POST", `{"n":1}`, []string{"Content-Digest", "Content-Type", "Date", "X-Sage-Did"}},
		{"PUT", "x", []string{"Content-Digest", "Content-Type", "Date", "X-Sage-Did"}},
		{"GET", "", []string{"Date", "X-Sage-Did"}},
		{"DELETE", "", []string{"Date", "X-Sage-Did"}},
		{"HEAD", "", []string{"Date", "X-Sage-Did"}},
	} {
		t.Run(c.method, func(t *testing.T) {
			r := request(t, c.method, s.origin+"/mcp/a%2Fb?q=1&q=%20", c.body, "Content-Type", "application/json", "Accept", "text/plain", "Cookie", "a=b", "X-Role", "admin")
			before := r.Header.Clone()
			resp, err := s.http.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			names := slices.Sorted(func(yield func(string) bool) {
				for k := range got.header {
					if k != "Accept" && !yield(k) {
						return
					}
				}
			})
			if got.method != c.method || got.uri != "/mcp/a%2Fb?q=1&q=%20" || got.host != s.addr || got.body != c.body ||
				got.length != int64(len(c.body)) || !slices.Equal(names, c.covered) || got.header.Get("Accept") != "text/plain" {
				t.Errorf("the handler got %+v", got)
			}
			want := `{"re":1}`
			if c.method == "HEAD" {
				want = ""
			}
			if resp.StatusCode != http.StatusAccepted || resp.Status != "202 Accepted" || string(body) != want || resp.ContentLength != int64(len(want)) ||
				resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("X-Listed") != "2" ||
				len(resp.Header.Values("X-Unsigned"))+len(resp.Header.Values("Date"))+len(resp.Header.Values("Signature")) != 0 || resp.Request != r {
				t.Errorf("alice got %d %q %v", resp.StatusCode, body, resp.Header)
			}
			if fmt.Sprint(r.Header) != fmt.Sprint(before) {
				t.Errorf("RoundTrip changed the request: %v", r.Header)
			}
			s.quiet(t)
		})
	}
	// What the connection says about the request is not passed on.
	r := s.signed(t, request(t, "POST", s.origin+"/a", "hello"))
	hr := httptest.NewRequest("POST", "/a", struct{ io.Reader }{bytes.NewReader(r.Body)})
	hr.Header, hr.Host, hr.TransferEncoding, hr.Trailer = r.Header, "internal", []string{"chunked"}, http.Header{"X-A": {"1"}}
	s.handler = func(_ http.ResponseWriter, r *http.Request) {
		if r.Host != s.addr || r.ContentLength != 5 || r.TransferEncoding != nil || r.Trailer != nil {
			t.Errorf("%q %d %v %v", r.Host, r.ContentLength, r.TransferEncoding, r.Trailer)
		}
	}
	rec := httptest.NewRecorder()
	if s.endpoint.ServeHTTP(rec, connected(hr, tcp("127.0.0.1:80"), "127.0.0.1:5000")); rec.Code != http.StatusOK || hr.ContentLength != -1 {
		t.Errorf("%d", rec.Code)
	}
	s.quiet(t)
	if _, ok := RequestFrom(ctx); ok {
		t.Error("a verified request without an endpoint")
	}
	if _, ok := RequestFrom(context.WithValue(ctx, requestKey{}, httpsig.VerifiedRequest{})); ok {
		t.Error("a zero verified request")
	}
}

// signed returns the request that alice sends for r.
func (s *site) signed(t testing.TB, r *http.Request) httpsig.Request {
	t.Helper()
	req, err := s.transport.sign(r)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

const unauthorizedAnswer = "HTTP/1.1 401 Unauthorized\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\n" +
	"Www-Authenticate: " + challenge + "\r\nDate: X\r\nContent-Length: 21\r\n\r\nauthentication failed"

// unauthorized requires the one 401 answer, that the handler did not run, and
// that bob reported exactly one event, with the reason want.
func (s *site) unauthorized(t testing.TB, answer string, want obs.Reason) {
	t.Helper()
	if got := undated(answer); got != unauthorizedAnswer {
		t.Errorf("answer\n%q\nwant\n%q", got, unauthorizedAnswer)
	}
	if n := s.calls.Swap(0); n != 0 {
		t.Errorf("the handler ran %d times", n)
	}
	if ev := s.got.take(); len(ev) != 1 || ev[0].Outcome != obs.OutcomeRejected || ev[0].Reason != want {
		t.Errorf("events %+v, want one with %s", ev, want)
	}
}

// TestEndpointRefuses: whatever is wrong with a request, the peer gets the
// same bytes and the handler does not run (03 §5, Failure reporting).
func TestEndpointRefuses(t *testing.T) {
	s := newSite(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }, nil)
	length := func(n int) string { return fmt.Sprintf("Content-Length: %d\r\n", n) }
	fresh := func(t *testing.T) httpsig.Request {
		return s.signed(t, request(t, "POST", s.origin+"/tools?a=1", "hello", "Content-Type", "text/plain"))
	}
	for name, c := range map[string]struct {
		method, target string
		change         func(r *httpsig.Request)
		want           obs.Reason
	}{
		"unsigned":       {change: func(r *httpsig.Request) { r.Header.Del("Signature"); r.Header.Del("Signature-Input") }, want: obs.ReasonMalformed},
		"a changed body": {change: func(r *httpsig.Request) { r.Body = []byte("hellO") }, want: obs.ReasonDigest},
		"no body":        {change: func(r *httpsig.Request) { r.Body = nil }, want: obs.ReasonDigest},
		"a changed digest": {change: func(r *httpsig.Request) {
			r.Body = []byte("x")
			r.Header.Set("Content-Digest", httpsig.ContentDigest(r.Body))
		}, want: obs.ReasonSignature},
		"a changed type":     {change: func(r *httpsig.Request) { r.Header.Set("Content-Type", "text/html") }, want: obs.ReasonSignature},
		"no covered header":  {change: func(r *httpsig.Request) { r.Header.Del("Date") }, want: obs.ReasonCanonicalize},
		"another method":     {method: "PUT", want: obs.ReasonSignature},
		"another path":       {target: "/admin?a=1", want: obs.ReasonSignature},
		"another query":      {target: "/tools?a=2", want: obs.ReasonSignature},
		"an absolute target": {target: "http://" + s.addr + "/tools?a=1", want: obs.ReasonMalformed},
		"another X-SAGE-DID": {change: func(r *httpsig.Request) { r.Header.Set("X-SAGE-DID", carolDID) }, want: obs.ReasonHeaderMismatch},
		"another keyid": {change: func(r *httpsig.Request) {
			r.Header.Set("X-SAGE-DID", carolDID)
			r.Header.Set("Signature-Input", strings.Replace(r.Header.Get("Signature-Input"), aliceDID, carolDID, 1))
		}, want: obs.ReasonSignature},
		"an unknown agent": {change: func(r *httpsig.Request) {
			const nobody = "did:sage:ethereum:0x4444444444444444444444444444444444444444"
			r.Header.Set("X-SAGE-DID", nobody)
			r.Header.Set("Signature-Input", strings.Replace(r.Header.Get("Signature-Input"), aliceDID, nobody, 1))
		}, want: obs.ReasonResolution},
	} {
		t.Run(name, func(t *testing.T) {
			r := fresh(t)
			if c.change != nil {
				c.change(&r)
			}
			method, target := "POST", "/tools?a=1"
			if c.method != "" {
				method = c.method
			}
			if c.target != "" {
				target = c.target
			}
			s.unauthorized(t, s.raw(t, method, target, length(len(r.Body)), r.Header, r.Body), c.want)
		})
	}
	t.Run("signed for another host", func(t *testing.T) {
		r := s.signed(t, request(t, "POST", "http://localhost:1/tools?a=1", "hello"))
		s.unauthorized(t, s.raw(t, "POST", "/tools?a=1", length(5), r.Header, r.Body), obs.ReasonSignature)
	})
	t.Run("a replay", func(t *testing.T) {
		r := fresh(t)
		if out := s.raw(t, "POST", "/tools?a=1", "Connection: close\r\n"+length(5), r.Header, r.Body); !strings.HasSuffix(out, "\r\n\r\nok") || s.calls.Swap(0) != 1 {
			t.Fatalf("%q", out)
		}
		s.unauthorized(t, s.raw(t, "POST", "/tools?a=1", length(5), r.Header, r.Body), obs.ReasonReplay)
	})
	t.Run("stale", func(t *testing.T) {
		r := fresh(t)
		s.bobClock.Advance(301 * time.Second)
		s.reg.clock.(*clock.Fixed).Advance(301 * time.Second)
		defer s.bobClock.Set(t0())
		defer s.reg.clock.(*clock.Fixed).Set(t0())
		s.unauthorized(t, s.raw(t, "POST", "/tools?a=1", length(5), r.Header, r.Body), obs.ReasonStale)
	})
	t.Run("unsigned, without its body", func(t *testing.T) { // the answer does not wait for it
		s.unauthorized(t, s.early(t, "/tools?a=1", http.Header{}, unauthorizedAnswer), obs.ReasonMalformed)
	})
	t.Run("over 16 MiB announced", func(t *testing.T) { // the answer does not wait for the body
		r := fresh(t)
		s.unauthorized(t, s.raw(t, "POST", "/tools?a=1", length(16<<20+1), r.Header, nil), obs.ReasonTooLarge)
	})
	t.Run("over 16 MiB", func(t *testing.T) {
		r := fresh(t)
		body := append(fmt.Appendf(nil, "%x\r\n", 16<<20+1), make([]byte, 16<<20+1)...)
		s.unauthorized(t, s.raw(t, "POST", "/tools?a=1", "Transfer-Encoding: chunked\r\n", r.Header, append(body, "\r\n0\r\n\r\n"...)), obs.ReasonTooLarge)
	})
	t.Run("a broken body", func(t *testing.T) {
		r := fresh(t)
		s.unauthorized(t, s.raw(t, "POST", "/tools?a=1", "Transfer-Encoding: chunked\r\n", r.Header, []byte("zz\r\n")), obs.ReasonMalformed)
	})
	t.Run("16 MiB", func(t *testing.T) {
		resp, err := s.http.Do(request(t, "POST", s.origin+"/tools", strings.Repeat("a", 16<<20)))
		if err != nil || s.calls.Swap(0) != 1 {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		s.quiet(t)
	})
}

// TestEndpointResponses: only a whole response is sent, and it is signed, or
// nothing is.
func TestEndpointResponses(t *testing.T) {
	const text = "secret text"
	type result struct {
		status            int
		body, contentType string
	}
	reported := &atomic.Int32{}
	small := func(server, _ *Config, _ *EndpointOptions, _ *TransportOptions) {
		lim := core.DefaultLimits()
		lim.MaxDigestBodyBytes = 1000
		var err error
		if server.Settings, err = core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)),
			core.WithTracer(diagnostics{t, reported}), core.WithLimits(lim)); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		h      http.HandlerFunc
		want   result
		method string
	}{
		"nothing": {h: func(http.ResponseWriter, *http.Request) {}, want: result{status: 200}},
		"no type": {h: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) },
			want: result{200, "<html>", "text/html; charset=utf-8"}},
		"no type, encoded": {h: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write([]byte("<html>"))
		}, want: result{200, "<html>", ""}},
		"http.Error": {h: func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusForbidden) },
			want: result{403, "no\n", "text/plain; charset=utf-8"}},
		"no content": {h: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
			if _, err := w.Write([]byte(text)); !errors.Is(err, http.ErrBodyNotAllowed) {
				t.Error(err)
			}
		}, want: result{status: 204}},
		"not modified": {h: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotModified)
			if _, err := w.Write([]byte(text)); !errors.Is(err, http.ErrBodyNotAllowed) {
				t.Error(err)
			}
		}, want: result{status: 304}},
		"not modified, with a type": {h: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "a/b")
			w.WriteHeader(http.StatusNotModified)
		}, want: result{status: 304}},
		"a type in lower case": {h: func(w http.ResponseWriter, _ *http.Request) {
			w.Header()["content-type"] = []string{"a/b"}
			_, _ = w.Write([]byte("<html>"))
		}, want: result{200, "<html>", "a/b"}},
		"an empty encoding": {h: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "")
			_, _ = w.Write([]byte("<html>"))
		}, want: result{200, "<html>", "text/html; charset=utf-8"}},
		"the DID of someone": {h: func(w http.ResponseWriter, r *http.Request) {
			w.Header()["x-sage-did"] = r.Header["X-Sage-Did"]
			w.WriteHeader(http.StatusCreated)
		}, want: result{status: 201}},
		"an early hint": {h: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusEarlyHints)
			w.WriteHeader(http.StatusCreated)
			w.WriteHeader(http.StatusTeapot)
		}, want: result{status: 201}},
		"a stream": {h: func(w http.ResponseWriter, _ *http.Request) {
			if _, ok := w.(http.Flusher); ok {
				t.Error("the writer is a Flusher")
			}
			c := http.NewResponseController(w)
			if err := c.Flush(); !errors.Is(err, http.ErrNotSupported) {
				t.Errorf("Flush gives %v", err)
			}
			if _, _, err := c.Hijack(); !errors.Is(err, http.ErrNotSupported) {
				t.Errorf("Hijack gives %v", err)
			}
			http.Error(w, "streaming is not supported", http.StatusNotImplemented)
		}, want: result{501, "streaming is not supported\n", "text/plain; charset=utf-8"}},
		"the limit": {h: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "a/b")
			_, _ = w.Write(make([]byte, 1000))
		}, want: result{200, string(make([]byte, 1000)), "a/b"}},
		"over the limit": {h: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Secret", text)
			_, _ = w.Write(make([]byte, 1000))
			if n, err := w.Write([]byte(text)); n != 0 || !errors.Is(err, ErrResponseTooLarge) {
				t.Errorf("%d, %v", n, err)
			}
		}, want: result{status: 500}},
		"a proxy over the limit": {h: func(w http.ResponseWriter, r *http.Request) { // it panics when a write fails
			large := roundTripper(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: http.Header{"X-Secret": {text}}, Body: io.NopCloser(strings.NewReader(strings.Repeat("a", 1001))), Request: r}, nil
			})
			(&httputil.ReverseProxy{Rewrite: func(*httputil.ProxyRequest) {}, Transport: large, ErrorLog: log.New(io.Discard, "", 0)}).ServeHTTP(w, r)
		}, want: result{status: 500}},
		"HEAD over the limit": {method: "HEAD", h: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 1001)) },
			want: result{status: 200}},
		"headers of its own": {h: func(w http.ResponseWriter, _ *http.Request) {
			h := w.Header()
			for _, name := range []string{"Signature", "Signature-Input", "Content-Digest", "Transfer-Encoding", "Trailer", http.TrailerPrefix + "X-A"} {
				h[name] = []string{text}
			}
			h["signature"] = []string{text}
			h.Set("Content-Length", "3")
			_, _ = w.Write([]byte("body"))
		}, want: result{200, "body", "text/plain; charset=utf-8"}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSite(t, c.h, small)
			method := "GET"
			if c.method != "" {
				method = c.method
			}
			resp, err := s.http.Do(request(t, method, s.origin+"/", ""))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if got := (result{resp.StatusCode, string(body), resp.Header.Get("Content-Type")}); err != nil || got != c.want {
				t.Errorf("%+v, %v, want %+v", got, err, c.want)
			}
			if n := reported.Swap(0); (n == 1) != (c.want.status == 500) || n > 1 {
				t.Errorf("%d events", n)
			}
			if len(resp.Trailer) != 0 {
				t.Errorf("trailers %v", resp.Trailer)
			}
			r := s.signed(t, request(t, "GET", s.origin+"/", ""))
			if out := s.raw(t, "GET", "/", "Connection: close\r\n", r.Header, nil); method == "GET" && strings.Contains(out, text) {
				t.Errorf("the peer sees %q", out)
			}
			reported.Store(0)
		})
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestKeepHeaders: what speaks about the connection is not passed on, signed or
// not, because a proxy in the Handler removes each header that Connection names.
func TestKeepHeaders(t *testing.T) {
	names := []string{"Connection", "Keep-Alive", "Proxy-Connection", "Te", "Transfer-Encoding", "Upgrade"}
	h := http.Header{"X-Signed": {"a", " b "}, "X-Listed": {"c", "d"}, "X-Other": {"e"}}
	for _, name := range names {
		h[name] = []string{"X-Signed"}
	}
	want := http.Header{"X-Signed": {"a, b"}, "X-Listed": {"c", "d"}}
	if got := keepHeaders(h, append(names, "X-Signed"), []string{"X-Listed"}); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("covered: %v", got)
	}
	if got := keepHeaders(h, []string{"X-Signed"}, append(names, "X-Listed")); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("unsigned: %v", got)
	}
	h["connection"] = []string{"X-Signed"}
	if got := keepHeaders(h, append(names, "X-Signed"), []string{"X-Listed"}); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("in lower case: %v", got)
	}
}

// diagnostics accepts only diagnostic events.
type diagnostics struct {
	t testing.TB
	n *atomic.Int32
}

func (d diagnostics) Trace(_ context.Context, e obs.Event) {
	d.n.Add(1)
	if e.Outcome != obs.OutcomeDiagnostic || !strings.Contains(fmt.Sprintf("%+v", e), "over the limit") {
		d.t.Errorf("event %+v", e)
	}
}

// TestEndpointUnanswered: when a response cannot be signed, or the handler
// panics, the peer gets no byte.
func TestEndpointUnanswered(t *testing.T) {
	stop := &atomic.Bool{}
	for name, c := range map[string]struct {
		h      http.HandlerFunc
		change func(*Config)
		events int
	}{
		"the signature fails": {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("x")) },
			func(c *Config) { c.Signer = failingSigner{c.Signer, crypto.PurposeHTTPResponse} }, 1},
		"the clock fails":              {func(http.ResponseWriter, *http.Request) { stop.Store(true) }, func(c *Config) { c.Clock = stoppingClock{c.Clock, stop} }, 1},
		"a status that does not exist": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(42) }, nil, 1},
		"the handler panics": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("half"))
			panic(http.ErrAbortHandler)
		}, nil, 0},
		"the handler panics for another reason, over the limit": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(make([]byte, 16<<20+1))
			panic(errors.New("another reason"))
		}, nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSite(t, c.h, func(server, _ *Config, _ *EndpointOptions, _ *TransportOptions) {
				if c.change != nil {
					c.change(server)
				}
			})
			r := s.signed(t, request(t, "GET", s.origin+"/", ""))
			if out := s.raw(t, "GET", "/", "", r.Header, nil); out != "" {
				t.Errorf("the peer got %q", out)
			}
			ev := s.got.take()
			if len(ev) != c.events || s.calls.Load() != 1 {
				t.Errorf("events %+v, %d calls", ev, s.calls.Load())
			}
			for _, e := range ev {
				if e.Outcome != obs.OutcomeDiagnostic || !strings.Contains(fmt.Sprintf("%+v", e), "cannot be signed") {
					t.Errorf("event %+v", e)
				}
			}
		})
	}
}

// TestTransportRefuses: a response that the peer did not sign for this request
// is an error, nothing of it is returned, and alice's host learns the reason
// (E03-20).
func TestTransportRefuses(t *testing.T) {
	s := newSite(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("yes"))
	}, nil)
	carol, err := NewEndpoint(s.carol, EndpointOptions{Origin: s.origin, Plaintext: PlaintextLoopback, Challenge: challenge, Handler: http.HandlerFunc(s.handler)})
	if err != nil {
		t.Fatal(err)
	}
	record := func(r *http.Request, h http.Handler) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	changed := func(h http.Handler, change func(*httptest.ResponseRecorder) []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			rec := record(r, h)
			body := change(rec)
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(body)
		}
	}
	var earlier *httptest.ResponseRecorder
	s.answer = changed(s.endpoint, func(rec *httptest.ResponseRecorder) []byte { earlier = rec; return rec.Body.Bytes() })
	resp, err := s.http.Do(request(t, "GET", s.origin+"/", ""))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	for name, c := range map[string]struct {
		answer http.HandlerFunc
		want   obs.Reason
	}{
		"unsigned":             {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("yes")) }, obs.ReasonMalformed},
		"an unsigned 401":      {func(w http.ResponseWriter, _ *http.Request) { _ = httpsig.WriteAuthenticationFailure(w, challenge) }, obs.ReasonMalformed},
		"an unsigned redirect": {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/other", http.StatusFound) }, obs.ReasonMalformed},
		"a changed body":       {changed(s.endpoint, func(rec *httptest.ResponseRecorder) []byte { return []byte("no!") }), obs.ReasonDigest},
		"a changed status":     {changed(s.endpoint, func(rec *httptest.ResponseRecorder) []byte { rec.Code = 201; return rec.Body.Bytes() }), obs.ReasonSignature},
		"a changed type": {changed(s.endpoint, func(rec *httptest.ResponseRecorder) []byte {
			rec.Header().Set("Content-Type", "text/html")
			return rec.Body.Bytes()
		}), obs.ReasonSignature},
		"the answer to an earlier request": {func(w http.ResponseWriter, _ *http.Request) {
			for k, v := range earlier.Header() {
				w.Header()[k] = v
			}
			_, _ = w.Write(earlier.Body.Bytes())
		}, obs.ReasonSignature},
		"another agent":   {changed(carol, func(rec *httptest.ResponseRecorder) []byte { return rec.Body.Bytes() }), obs.ReasonPeerMismatch},
		"more than 1 MiB": {changed(s.endpoint, func(*httptest.ResponseRecorder) []byte { return make([]byte, 1<<20+1) }), obs.ReasonTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			s.answer = c.answer
			resp, err := s.transport.RoundTrip(request(t, "GET", s.origin+"/", ""))
			if resp != nil || !errors.Is(err, core.ErrAuthentication) || err.Error() != core.AuthenticationFailedText {
				t.Errorf("%v, %v", resp, err)
			}
			if ev := s.sent.take(); len(ev) != 1 || ev[0].Outcome != obs.OutcomeRejected || ev[0].Reason != c.want {
				t.Errorf("events %+v, want one with %s", ev, c.want)
			}
		})
	}
	s.got.take()
}

// TestTransportAnswers: the body of an unsigned answer is not read, and the
// caller does not get the reason phrase, which no signature covers.
func TestTransportAnswers(t *testing.T) {
	s := newSite(t, func(http.ResponseWriter, *http.Request) {}, nil)
	gone := make(chan struct{})
	s.answer = func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(gone)
	}
	short, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := s.transport.RoundTrip(request(t, "GET", s.origin+"/", "").WithContext(short))
	if !errors.Is(err, core.ErrAuthentication) || short.Err() != nil {
		t.Errorf("%v", err)
	}
	select {
	case <-gone: // the connection is closed, not left open
	case <-time.After(5 * time.Second):
		t.Error("the connection is still open")
	}
	s.answer = func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		s.endpoint.ServeHTTP(rec, r)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close() }()
		var b bytes.Buffer
		b.WriteString("HTTP/1.1 200 call this number\r\nContent-Length: 0\r\n")
		_ = rec.Header().Write(&b)
		b.WriteString("\r\n")
		_, _ = conn.Write(b.Bytes())
	}
	resp, err := s.transport.RoundTrip(request(t, "GET", s.origin+"/", ""))
	if err != nil || resp.Status != "200 OK" {
		t.Errorf("%v %v", resp, err)
	}
}

// TestRedirects: the caller does not see where a redirect leads unless it asks
// for the unsigned header, and never to another origin.
func TestRedirects(t *testing.T) {
	var to string
	h := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/there" {
			_, _ = w.Write([]byte("there"))
			return
		}
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusFound)
	}
	plain := newSite(t, h, nil)
	to = plain.origin + "/there"
	resp, err := plain.http.Do(request(t, "GET", plain.origin+"/", ""))
	if err != nil || resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "" {
		t.Fatalf("%v %v", resp, err)
	}
	_ = resp.Body.Close()
	asked := newSite(t, h, func(_, _ *Config, _ *EndpointOptions, p *TransportOptions) { p.UnsignedHeaders = []string{"Location"} })
	to = asked.origin + "/there"
	resp, err = asked.http.Do(request(t, "GET", asked.origin+"/", ""))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%v %v", resp, err)
	}
	_ = resp.Body.Close()
	to = plain.origin + "/there"
	calls := plain.calls.Load()
	if resp, err = asked.http.Do(request(t, "GET", asked.origin+"/", "")); !errors.Is(err, fetch.ErrRedirect) || plain.calls.Load() != calls {
		t.Fatalf("%v %v", resp, err)
	}
}

// tracked is a request body that says whether it was closed.
type tracked struct {
	io.Reader
	closed bool
}

func (b *tracked) Close() error { b.closed = true; return nil }

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("disk failure") }

// TestTransportRequests: a request that cannot be signed as 03 requires is not
// sent, and its body is closed on every path.
func TestTransportRequests(t *testing.T) {
	s := newSite(t, func(http.ResponseWriter, *http.Request) {}, nil)
	errBroken := errors.New("any")
	stopped := &atomic.Bool{}
	stopped.Store(true)
	for name, c := range map[string]struct {
		url    string
		change func(*http.Request)
		body   io.Reader
		want   error
		config func(*Config)
	}{
		"signed already":        {change: func(r *http.Request) { r.Header.Set("Signature", "sig1=:AA==:") }, want: ErrRequest},
		"another Host":          {change: func(r *http.Request) { r.Host = "other.example" }, want: ErrRequest},
		"a user":                {url: "http://a:b@" + s.addr + "/", want: ErrRequest},
		"no URL":                {change: func(r *http.Request) { r.URL = nil }, want: ErrRequest},
		"a trailer":             {change: func(r *http.Request) { r.Trailer = http.Header{"X-A": nil} }, want: ErrRequest},
		"another X-SAGE-DID":    {change: func(r *http.Request) { r.Header["x-sage-did"] = []string{carolDID} }, want: ErrRequest},
		"a wrong digest":        {change: func(r *http.Request) { r.Header.Set("Content-Digest", "sha-256=:AA==:") }, want: ErrRequest},
		"a wrong method":        {change: func(r *http.Request) { r.Method = "A B" }, want: ErrRequest},
		"upper case":            {url: "https://Agent.example/", want: httpsig.ErrOrigin},
		"the default port":      {url: "https://agent.example:443/", want: httpsig.ErrOrigin},
		"another scheme":        {url: "ftp://agent.example/", want: httpsig.ErrOrigin},
		"an opaque URL":         {change: func(r *http.Request) { r.URL.Opaque = "mailto:a" }, want: httpsig.ErrOrigin},
		"plain text elsewhere":  {url: "http://agent.example/", want: fetch.ErrURL},
		"a body over the limit": {body: bytes.NewReader(make([]byte, 16<<20+1)), want: ErrRequest},
		"a broken body":         {body: brokenReader{}, want: errBroken},
		"the clock fails":       {config: func(c *Config) { c.Clock = stoppingClock{c.Clock, stopped} }, want: errBroken},
		"the signature fails":   {config: func(c *Config) { c.Signer = failingSigner{c.Signer, crypto.PurposeHTTPRequest} }, want: errBroken},
	} {
		t.Run(name, func(t *testing.T) {
			url := s.origin + "/"
			if c.url != "" {
				url = c.url
			}
			body := &tracked{Reader: strings.NewReader("hello")}
			if c.body != nil {
				body.Reader = c.body
			}
			r := request(t, "POST", url, "")
			r.Body = body
			if c.change != nil {
				c.change(r)
			}
			tr := s.transport
			if c.config != nil {
				cfg, _ := config(t, aliceDID, edKey(t, 1), s.reg, core.DefaultLimits())
				c.config(&cfg)
				var err error
				if tr, err = NewTransport(cfg, dialer(t), TransportOptions{Peer: parseDID(t, bobDID)}); err != nil {
					t.Fatal(err)
				}
			}
			resp, err := tr.RoundTrip(r)
			if resp != nil || err == nil || c.want != errBroken && !errors.Is(err, c.want) {
				t.Errorf("%v, want %v", err, c.want)
			}
			if !body.closed {
				t.Error("the body is not closed")
			}
		})
	}
	if s.calls.Load() != 0 || len(s.got.take()) != 0 {
		t.Error("something was sent")
	}
	r := &http.Request{URL: request(t, "GET", s.origin+"/", "").URL} // no method, no header
	resp, err := s.transport.RoundTrip(r)
	if err != nil || s.calls.Load() != 1 || r.Header != nil {
		t.Fatalf("%v %v", resp, err)
	}
	body := &tracked{Reader: strings.NewReader("")}
	r.Body = body
	if _, err := (&Transport{}).RoundTrip(r); !errors.Is(err, ErrConfig) || !body.closed {
		t.Errorf("%v", err)
	}
	short, cancel := context.WithCancel(ctx)
	s.answer = func(http.ResponseWriter, *http.Request) { cancel(); time.Sleep(50 * time.Millisecond) }
	if _, err := s.transport.RoundTrip(request(t, "GET", s.origin+"/", "").WithContext(short)); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled context gives %v", err)
	}
	s.quiet(t)
}

func TestEndpointConfig(t *testing.T) {
	reg := &registry{clock: clock.NewFixed(t0()), recs: map[string]did.Record{}}
	good, _ := config(t, bobDID, edKey(t, 2), reg, core.DefaultLimits())
	h := http.NotFoundHandler()
	const origin = "https://agent-b.example"
	if _, err := NewEndpoint(good, EndpointOptions{Origin: origin, Challenge: challenge, Handler: h, UnsignedHeaders: []string{"accept", "MCP-Protocol-Version"}}); err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]EndpointOptions{
		"no origin":             {Challenge: challenge, Handler: h},
		"an origin with a path": {Origin: origin + "/a", Challenge: challenge, Handler: h},
		"no challenge":          {Origin: origin, Handler: h},
		"a broken challenge":    {Origin: origin, Challenge: "a\r\nb", Handler: h},
		"no handler":            {Origin: origin, Challenge: challenge},
		"a broken header":       {Origin: origin, Challenge: challenge, Handler: h, UnsignedHeaders: []string{"a b"}},
		"an empty header":       {Origin: origin, Challenge: challenge, Handler: h, UnsignedHeaders: []string{""}},
	} {
		if e, err := NewEndpoint(good, o); e != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	peer := TransportOptions{Peer: parseDID(t, aliceDID)}
	if _, err := NewTransport(good, dialer(t), peer); err != nil {
		t.Fatal(err)
	}
	bad := good
	bad.Store = nil
	_, err1 := NewTransport(good, nil, peer)
	_, err2 := NewTransport(good, dialer(t), TransportOptions{})
	_, err3 := NewTransport(good, dialer(t), TransportOptions{Peer: peer.Peer, UnsignedHeaders: []string{"a:"}})
	_, err4 := NewTransport(bad, dialer(t), peer)
	_, err5 := NewEndpoint(bad, EndpointOptions{Origin: origin, Challenge: challenge, Handler: h})
	for i, err := range []error{err1, err2, err3, err4, err5} {
		if !errors.Is(err, ErrConfig) {
			t.Errorf("%d: %v", i+1, err)
		}
	}
	defer func() {
		if recover() != http.ErrAbortHandler {
			t.Error("an endpoint without a constructor answers")
		}
	}()
	(&Endpoint{}).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
}

// TestEndpointParallel: each answer goes with its own request.
func TestEndpointParallel(t *testing.T) {
	s := newSite(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	}, nil)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			want := fmt.Sprintf("payload %d", i)
			resp, err := s.http.Do(request(t, "POST", s.origin+"/", want))
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			if got, err := io.ReadAll(resp.Body); err != nil || string(got) != want {
				t.Errorf("%q %v", got, err)
			}
		})
	}
	wg.Wait()
	s.quiet(t)
}
