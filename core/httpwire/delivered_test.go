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
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/wire"
)

// TestCoveredValue: a covered header has the value that was signed, however
// someone on the way divided it into lines.
func TestCoveredValue(t *testing.T) {
	h := http.Header{"Date": {"Sat", " 05 Sep 2026 12:00:00 GMT\t"}, "Accept": {"a/b", "c/d"}, "X-Other": {"1"}, "Content-Type": {"a/b"}}
	got := keepHeaders(h, []string{"Date", "Content-Type"}, []string{"Accept", "Date"})
	want := http.Header{"Date": {"Sat, 05 Sep 2026 12:00:00 GMT"}, "Accept": {"a/b", "c/d"}, "Content-Type": {"a/b"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v", got)
	}
	s := newSite(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Header.Get("Date")) }, nil)
	r := s.signed(t, request(t, "GET", s.origin+"/", ""))
	date := r.Header.Get("Date")
	day, rest, ok := strings.Cut(date, ", ")
	if !ok {
		t.Fatal(date)
	}
	r.Header["Date"] = []string{day, rest}
	if out := s.raw(t, "GET", "/", "Connection: close\r\n", r.Header, nil); !strings.HasSuffix(out, "\r\n\r\n"+date) {
		t.Errorf("%q", out)
	}
}

// TestCacheControl: a signed answer is not for caches unless the handler says
// so.
func TestCacheControl(t *testing.T) {
	for set, want := range map[string]string{"": "no-store", "max-age=60": "max-age=60"} {
		s := newSite(t, func(w http.ResponseWriter, _ *http.Request) {
			if set != "" {
				w.Header().Set("cache-control", set)
			}
		}, nil)
		r := s.signed(t, request(t, "GET", s.origin+"/", ""))
		resp, _ := response(t, s.raw(t, "GET", "/", "Connection: close\r\n", r.Header, nil))
		if got := resp.Header.Values("Cache-Control"); len(got) != 1 || got[0] != want {
			t.Errorf("%q gives %q", set, got)
		}
	}
}

// TestContentTypeOfRequest: a request with a body always covers its type.
func TestContentTypeOfRequest(t *testing.T) {
	got := ""
	s := newSite(t, func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Get("Content-Type") }, nil)
	for typ, want := range map[string]string{"": "application/octet-stream", "a/b": "a/b"} {
		r := request(t, "POST", s.origin+"/", "hello")
		r.Header.Del("Content-Type")
		if typ != "" {
			r.Header.Set("Content-Type", typ)
		}
		resp, err := s.transport.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if got != want {
			t.Errorf("%q gives %q", typ, got)
		}
	}
	if r := s.signed(t, request(t, "GET", s.origin+"/", "")); len(r.Header["Content-Type"]) != 0 {
		t.Errorf("a request without a body has the type %q", r.Header["Content-Type"])
	}
}

// strictSigner is a key behind a service: it signs nothing for a context that
// has ended.
type strictSigner struct{ crypto.Signer }

func (s strictSigner) Sign(ctx context.Context, p crypto.Purpose, in []byte) (crypto.Signature, error) {
	if err := ctx.Err(); err != nil {
		return crypto.Signature{}, err
	}
	return s.Signer.Sign(ctx, p, in)
}

// TestPeerLeaves: an answer that nobody waits for is not reported as a failure
// of the key.
func TestPeerLeaves(t *testing.T) {
	left := func(w *world, send func(context.Context) error) string {
		short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer cancel()
		if err := send(short); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%v", err)
		}
		for range 100 {
			if ev := w.got.take(); len(ev) > 0 {
				if len(ev) != 1 || ev[0].Outcome != obs.OutcomeDiagnostic {
					t.Errorf("%+v", ev)
				}
				return fmt.Sprintf("%+v", ev[0])
			}
			time.Sleep(20 * time.Millisecond)
		}
		return "no event"
	}
	s := newSite(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, func(server, _ *Config, _ *EndpointOptions, _ *TransportOptions) {
		server.Signer = strictSigner{server.Signer}
	})
	w := newWorld(t, setup{handler: func(ctx context.Context, _ wire.VerifiedMessage) (wire.Response, error) {
		<-ctx.Done()
		return wire.Response{Outcome: wire.Success}, nil
	}, bobCfg: func(c *Config) { c.Signer = strictSigner{c.Signer} }})
	for name, got := range map[string]string{
		"the Endpoint": left(s.world, func(ctx context.Context) error {
			_, err := s.transport.RoundTrip(request(t, "GET", s.origin+"/", "").WithContext(ctx))
			return err
		}),
		"the Server": left(w, func(ctx context.Context) error { _, err := w.client.Send(ctx, w.origin, message(t)); return err }),
	} {
		if !strings.Contains(got, "the request ended before") {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// TestLimitOfHost: a lower limit that the host sets in front of a server is
// reported as what it is.
func TestLimitOfHost(t *testing.T) {
	low := func(next http.Handler) http.Handler { return http.MaxBytesHandler(next, 10) }
	w := newWorld(t, setup{before: low})
	req, _ := signedRequest(t, w.client, w.origin, message(t))
	w.refused(t, w.post(t, req), obs.ReasonTooLarge)
	s := newSite(t, func(http.ResponseWriter, *http.Request) {}, nil)
	s.answer = low(s.endpoint).ServeHTTP
	r := s.signed(t, request(t, "POST", s.origin+"/", "more than ten bytes"))
	s.unauthorized(t, s.raw(t, "POST", "/", fmt.Sprintf("Content-Length: %d\r\n", len(r.Body)), r.Header, r.Body), obs.ReasonTooLarge)
}

// TestNoBody: a request that some middleware made without a body is one with
// an empty body.
func TestNoBody(t *testing.T) {
	s := newSite(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }, nil)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header, r.Body = s.signed(t, request(t, "GET", s.origin+"/", "")).Header, nil
	rec := httptest.NewRecorder()
	if s.endpoint.ServeHTTP(rec, connected(r, tcp("127.0.0.1:80"), "127.0.0.1:5000")); rec.Code != http.StatusAccepted {
		t.Errorf("%d", rec.Code)
	}
}

// TestLengths: the length that an answer to HEAD announces is that of another
// answer, and the limit of the client counts for what arrives.
func TestLengths(t *testing.T) {
	s := newSite(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 1001)) },
		func(_, client *Config, _ *EndpointOptions, _ *TransportOptions) {
			lim := core.DefaultLimits()
			lim.MaxDigestBodyBytes = 1000
			_, ev := config(t, aliceDID, client.Signer, nil, lim)
			var err error
			if client.Settings, err = core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)), core.WithTracer(ev), core.WithLimits(lim)); err != nil {
				t.Fatal(err)
			}
		})
	if _, err := s.transport.RoundTrip(request(t, "GET", s.origin+"/", "")); !errors.Is(err, core.ErrAuthentication) {
		t.Errorf("1001 bytes: %v", err)
	}
	s.answer = func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		s.endpoint.ServeHTTP(rec, r)
		for name, values := range rec.Header() {
			w.Header()[name] = values
		}
		w.Header().Set("Content-Length", fmt.Sprint(20<<20))
		w.WriteHeader(rec.Code)
	}
	resp, err := s.transport.RoundTrip(request(t, "HEAD", s.origin+"/", ""))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("HEAD: %v", err)
	}
}

// TestContexts: both sides verify and answer with the context of the request.
func TestContexts(t *testing.T) {
	type mark struct{}
	s := newSite(t, func(_ http.ResponseWriter, r *http.Request) {
		if r.Context().Value(mark{}) != "bob" {
			t.Error("the handler got another context")
		}
	}, nil)
	s.answer = func(w http.ResponseWriter, r *http.Request) {
		s.endpoint.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), mark{}, "bob")))
	}
	var seen []any
	s.reg.seen = func(ctx context.Context) { seen = append(seen, ctx.Value(mark{})) }
	resp, err := s.transport.RoundTrip(request(t, "GET", s.origin+"/", "").WithContext(context.WithValue(ctx, mark{}, "alice")))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	s.reg.mu.Lock()
	defer s.reg.mu.Unlock()
	if fmt.Sprint(seen) != "[bob alice]" {
		t.Errorf("%v", seen)
	}
}
