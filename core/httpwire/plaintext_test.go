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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/wire"
)

// connected returns r as net/http gives it to a handler for a connection
// between these two addresses.
func connected(r *http.Request, local net.Addr, remote string) *http.Request {
	out := r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, local))
	out.RemoteAddr = remote
	return out
}

func tcp(s string) net.Addr { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(s)) }

// TestPlaintextCheck: without TLS only a connection within the machine counts
// as one to a loopback address, and no header changes that (E08-14).
func TestPlaintextCheck(t *testing.T) {
	const all, loopback, proxy = "all", "loopback", "proxy" // the least that must be allowed
	headers := http.Header{"X-Forwarded-Proto": {"https"}, "Forwarded": {"proto=https;for=127.0.0.1"}, "X-Forwarded-For": {"127.0.0.1"}, "X-Real-Ip": {"127.0.0.1"}}
	for name, c := range map[string]struct {
		tls    bool
		local  net.Addr
		remote string
		need   string
	}{
		"TLS":                         {true, tcp("192.0.2.1:443"), "192.0.2.9:5000", all},
		"IPv4 loopback":               {false, tcp("127.0.0.1:80"), "127.0.0.1:5000", loopback},
		"IPv4 loopback, other hosts":  {false, tcp("127.8.0.1:80"), "127.9.0.1:5000", loopback},
		"IPv6 loopback":               {false, tcp("[::1]:80"), "[::1]:5000", loopback},
		"IPv4 in IPv6":                {false, tcp("[::ffff:127.0.0.1]:80"), "[::ffff:127.0.0.1]:5000", loopback},
		"another machine":             {false, tcp("192.0.2.1:80"), "192.0.2.9:5000", proxy},
		"a private network":           {false, tcp("10.0.0.1:80"), "10.0.0.2:5000", proxy},
		"an IPv6 peer":                {false, tcp("[2001:db8::1]:80"), "[2001:db8::2]:5000", proxy},
		"the machine by its address":  {false, tcp("192.0.2.1:80"), "192.0.2.1:5000", proxy},
		"a peer that says loopback":   {false, tcp("192.0.2.1:80"), "127.0.0.1:5000", proxy},
		"packets that were forwarded": {false, tcp("127.0.0.1:80"), "192.0.2.9:5000", proxy},
		"no port":                     {false, tcp("127.0.0.1:80"), "127.0.0.1", proxy},
		"a name":                      {false, tcp("127.0.0.1:80"), "localhost:5000", proxy},
		"no remote address":           {false, tcp("127.0.0.1:80"), "", proxy},
		"no local address":            {false, nil, "127.0.0.1:5000", proxy},
		"a Unix socket":               {false, &net.UnixAddr{Name: "/run/a", Net: "unix"}, "@", proxy},
		"every address":               {false, tcp("0.0.0.0:80"), "0.0.0.0:5000", proxy},
	} {
		r := connected(httptest.NewRequest("POST", "http://127.0.0.1/messages", nil), c.local, c.remote)
		r.Header = headers
		if c.tls {
			r.TLS = &tls.ConnectionState{}
		}
		for p, ok := range map[Plaintext]bool{
			PlaintextRefused:         c.need == all,
			PlaintextLoopback:        c.need != proxy,
			PlaintextBehindProxy:     true,
			PlaintextBehindProxy + 1: c.need == all,
		} {
			err := p.Check(r)
			var rejection *core.Rejection
			if (err == nil) != ok || err != nil && (!errors.As(err, &rejection) || rejection.Reason() != obs.ReasonPlaintext || !errors.Is(err, core.ErrAuthentication)) {
				t.Errorf("%s with %d: %v", name, p, err)
			}
		}
	}
	bare := httptest.NewRequest("POST", "/messages", nil)
	bare.RemoteAddr = "127.0.0.1:5000"
	if PlaintextLoopback.Check(bare) == nil {
		t.Error("a request without a connection was taken")
	}
}

// TestPlaintextOrigin: peers cannot be told to come without TLS, except to a
// loopback address when the host allows that.
func TestPlaintextOrigin(t *testing.T) {
	reg := &registry{clock: clock.NewFixed(t0()), recs: map[string]did.Record{}}
	c, _ := config(t, bobDID, edKey(t, 2), reg, core.DefaultLimits())
	handler := func(context.Context, wire.VerifiedMessage) (wire.Response, error) { return wire.Response{}, nil }
	for origin, want := range map[string][]Plaintext{
		"https://agent-b.example":        {PlaintextRefused, PlaintextLoopback, PlaintextBehindProxy},
		"https://127.0.0.1:8443":         {PlaintextRefused, PlaintextLoopback, PlaintextBehindProxy},
		"http://127.0.0.1:8080":          {PlaintextLoopback},
		"http://[::1]:8080":              {PlaintextLoopback},
		"http://localhost:8080":          {PlaintextLoopback},
		"http://agent-b.example":         nil,
		"http://10.0.0.1":                nil,
		"http://0.0.0.0:8080":            nil,
		"http://localhost.example":       nil,
		"http://127.0.0.1.agent.example": nil,
	} {
		for p := range PlaintextBehindProxy + 2 {
			ok := false
			for _, q := range want {
				ok = ok || p == q
			}
			s, err1 := NewServer(c, ServerOptions{Origin: origin, Plaintext: p, Handler: handler})
			e, err2 := NewEndpoint(c, EndpointOptions{Origin: origin, Plaintext: p, Challenge: challenge, Handler: http.NotFoundHandler()})
			if (err1 == nil) != ok || (err2 == nil) != ok || (s != nil) != ok || (e != nil) != ok {
				t.Errorf("%s with %d: %v, %v", origin, p, err1, err2)
			}
			if !ok && (!errors.Is(err1, ErrConfig) || !errors.Is(err2, ErrConfig)) {
				t.Errorf("%s with %d: %v, %v", origin, p, err1, err2)
			}
		}
	}
}

// elsewhere makes a server believe that its peer is on another machine.
func elsewhere(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Forwarded-Proto", "https")
		next.ServeHTTP(w, connected(r, tcp("192.0.2.1:80"), "192.0.2.9:5000"))
	})
}

// TestPlaintextRefused: a peer on another machine gets the answer of every
// refusal, whatever it sends, and costs no resolution.
func TestPlaintextRefused(t *testing.T) {
	w := newWorld(t, setup{before: elsewhere})
	req, _ := signedRequest(t, w.client, w.origin, message(t))
	w.reg.take()
	w.refused(t, w.post(t, req), obs.ReasonPlaintext)
	w.refused(t, w.raw(t, "GET", Path, "", nil, nil), obs.ReasonPlaintext)
	if n := w.reg.take(); n != 0 {
		t.Errorf("%d resolutions", n)
	}

	s := newSite(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }, nil)
	s.answer = elsewhere(s.endpoint).ServeHTTP
	if _, err := s.http.Do(request(t, "GET", s.origin+"/tools", "")); !errors.Is(err, core.ErrAuthentication) {
		t.Errorf("the client got %v", err)
	}
	if ev := s.got.take(); s.calls.Load() != 0 || len(ev) != 1 || ev[0].Reason != obs.ReasonPlaintext || ev[0].Outcome != obs.OutcomeRejected {
		t.Errorf("%d calls, events %+v", s.calls.Load(), ev)
	}
}

// TestPlaintextBehindProxy: a server whose proxy ends TLS takes the request,
// which was signed for the address of the proxy.
func TestPlaintextBehindProxy(t *testing.T) {
	for p, want := range map[Plaintext]obs.Reason{PlaintextBehindProxy: obs.ReasonUnknown, PlaintextLoopback: obs.ReasonPlaintext, PlaintextRefused: obs.ReasonPlaintext} {
		w := newWorld(t, setup{})
		bob, got := config(t, bobDID, edKey(t, 2), w.reg, core.DefaultLimits())
		s, err := NewServer(bob, ServerOptions{Origin: "https://agent-b.example", Plaintext: p,
			Handler: func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
				return wire.Response{Outcome: wire.Success}, nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		req, _ := signedRequest(t, w.client, "https://agent-b.example", message(t))
		r := httptest.NewRequest(req.Method, Path, strings.NewReader(string(req.Body)))
		r.Header = req.Header
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, connected(r, tcp("10.0.0.1:80"), "10.0.0.2:5000"))
		ev := got.take()
		if want == obs.ReasonUnknown {
			if len(ev) != 0 || !strings.Contains(rec.Body.String(), `"success":true`) {
				t.Errorf("with %d: %s %+v", p, rec.Body, ev)
			}
		} else if len(ev) != 1 || ev[0].Reason != want || rec.Body.String() != wire.FailureBody {
			t.Errorf("with %d: %s %+v", p, rec.Body, ev)
		}
	}
}

// TestOverTLS: with TLS nothing has to be allowed.
func TestOverTLS(t *testing.T) {
	w := newWorld(t, setup{})
	srv := httptest.NewUnstartedServer(nil)
	origin := "https://" + srv.Listener.Addr().String()
	bob, _ := config(t, bobDID, edKey(t, 2), w.reg, core.DefaultLimits())
	server, err := NewServer(bob, ServerOptions{Origin: origin, Handler: func(_ context.Context, m wire.VerifiedMessage) (wire.Response, error) {
		return wire.Response{Outcome: wire.Success, Data: m.Payload()}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := NewEndpoint(bob, EndpointOptions{Origin: origin, Challenge: challenge, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(Path, server)
	mux.Handle("/", endpoint)
	srv.Config.Handler = mux
	srv.StartTLS()
	t.Cleanup(srv.Close)
	o := fetch.DefaultOptions()
	o.RootCAs = x509.NewCertPool()
	o.RootCAs.AddCert(srv.Certificate())
	f, err := fetch.NewRegistry(fetch.RegistryOptions{Options: o, DevelopmentLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	alice, _ := config(t, aliceDID, edKey(t, 1), w.reg, core.DefaultLimits())
	client, err := NewClient(alice, f)
	if err != nil {
		t.Fatal(err)
	}
	m := message(t)
	if resp, err := client.Send(ctx, origin, m); err != nil || string(resp.Data()) != string(m.Payload) {
		t.Errorf("%v %q", err, resp.Data())
	}
	transport, err := NewTransport(alice, f, TransportOptions{Peer: parseDID(t, bobDID)})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := transport.RoundTrip(request(t, "GET", origin+"/tools", ""))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Errorf("status %d", resp.StatusCode)
	}
}

// TestClientsNeedTLS: neither client connects without TLS, except to a loopback
// address when the host allows that.
func TestClientsNeedTLS(t *testing.T) {
	var connections atomic.Int32
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			connections.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	reg := &registry{clock: clock.NewFixed(t0()), recs: map[string]did.Record{}}
	reg.add(t, aliceDID, edKey(t, 1))
	for _, allowed := range []bool{false, true} {
		f, err := fetch.NewRegistry(fetch.RegistryOptions{Options: fetch.DefaultOptions(), DevelopmentLoopback: allowed})
		if err != nil {
			t.Fatal(err)
		}
		alice, _ := config(t, aliceDID, edKey(t, 1), reg, core.DefaultLimits())
		client, err := NewClient(alice, f)
		if err != nil {
			t.Fatal(err)
		}
		transport, err := NewTransport(alice, f, TransportOptions{Peer: parseDID(t, bobDID)})
		if err != nil {
			t.Fatal(err)
		}
		for origin, reached := range map[string]bool{
			"http://example.com":        false,
			"http://192.0.2.1":          false,
			"http://127.0.0.1:" + port:  allowed,
			"http://localhost:" + port:  allowed,
			"http://localhost.example":  false,
			"http://127.0.0.1.nip.test": false,
		} {
			connections.Store(0)
			_, err := client.Send(ctx, origin, message(t))
			resp, err2 := transport.RoundTrip(request(t, "GET", origin+"/", ""))
			if resp != nil {
				_ = resp.Body.Close()
			}
			for _, err := range []error{err, err2} {
				if err == nil || errors.Is(err, core.ErrAuthentication) != reached || (errors.Is(err, fetch.ErrURL) || errors.Is(err, fetch.ErrAddress)) == reached {
					t.Errorf("%s with %v: %v", origin, allowed, err)
				}
			}
			if n := connections.Load(); (n > 0) != reached {
				t.Errorf("%s with %v: %d connections", origin, allowed, n)
			}
		}
	}
}
