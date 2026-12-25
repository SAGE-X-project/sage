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

package fetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/sage-x-project/sage/core"
)

func testOptions() Options {
	o := DefaultOptions()
	o.MaxResponseBytes = 64
	o.Timeout = 5 * time.Second
	o.ConnectTimeout = 2 * time.Second
	return o
}

func newRegistry(t testing.TB, o RegistryOptions) *Client {
	t.Helper()
	c, err := NewRegistry(o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newOperator(t testing.TB, o Options) *Client {
	t.Helper()
	c, err := NewOperator(o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// trust makes o accept the certificate of an httptest TLS server.
func trust(o Options, srv *httptest.Server) Options {
	o.RootCAs = x509.NewCertPool()
	o.RootCAs.AddCert(srv.Certificate())
	return o
}

// fakeDNS answers A and AAAA queries from a table, over an in-memory
// connection. Each answer is a function so that a name can change.
func fakeDNS(names map[string]func() []string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var size [2]byte
			if _, err := io.ReadFull(server, size[:]); err != nil {
				return
			}
			query := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(server, query); err != nil {
				return
			}
			reply := dnsReply(query, names)
			_, _ = server.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
		}()
		return client, nil
	}}
}

func dnsReply(query []byte, names map[string]func() []string) []byte {
	i, labels := 12, []string(nil)
	for query[i] != 0 {
		n := int(query[i])
		labels = append(labels, string(query[i+1:i+1+n]))
		i += 1 + n
	}
	qtype := binary.BigEndian.Uint16(query[i+1:])
	question := query[12 : i+5]

	var answers []byte
	var count uint16
	answer, known := names[strings.ToLower(strings.Join(labels, "."))]
	if known {
		for _, s := range answer() {
			a := netip.MustParseAddr(s)
			if a.Is4() != (qtype == 1) || a.Is6() != (qtype == 28) {
				continue
			}
			answers = append(answers, 0xc0, 12)
			answers = binary.BigEndian.AppendUint16(answers, qtype)
			answers = append(answers, 0, 1, 0, 0, 0, 0)
			answers = binary.BigEndian.AppendUint16(answers, uint16(len(a.AsSlice())))
			answers = append(answers, a.AsSlice()...)
			count++
		}
	}
	flags := uint16(0x8180)
	if !known {
		flags |= 3 // NXDOMAIN
	}
	out := append([]byte(nil), query[:2]...)
	for _, v := range []uint16{flags, 1, count, 0, 0} {
		out = binary.BigEndian.AppendUint16(out, v)
	}
	return append(append(out, question...), answers...)
}

func always(addrs ...string) func() []string { return func() []string { return addrs } }

func get(t testing.TB, rt http.RoundTripper, rawURL string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	return rt.RoundTrip(req)
}

func readAll(t testing.TB, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func wantErr(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error %v, want %v", err, want)
	}
}

func isTimeout(err error) bool {
	t, ok := err.(interface{ Timeout() bool })
	return ok && t.Timeout()
}

func portOf(t testing.TB, srv *httptest.Server) string {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port()
}

func ok(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }

func TestOptions(t *testing.T) {
	good := DefaultOptions()
	if good.MaxResponseBytes != core.SpecMaxBodyBytes || good.Timeout != 30*time.Second || good.ConnectTimeout != 10*time.Second {
		t.Fatalf("defaults %+v", good)
	}
	for name, change := range map[string]func(*Options){
		"no body limit":            func(o *Options) { o.MaxResponseBytes = 0 },
		"negative body limit":      func(o *Options) { o.MaxResponseBytes = -1 },
		"no timeout":               func(o *Options) { o.Timeout = 0 },
		"negative timeout":         func(o *Options) { o.Timeout = -1 },
		"no connect timeout":       func(o *Options) { o.ConnectTimeout = 0 },
		"negative connect timeout": func(o *Options) { o.ConnectTimeout = -1 },
	} {
		o := DefaultOptions()
		change(&o)
		if c, err := NewRegistry(RegistryOptions{Options: o}); c != nil || !errors.Is(err, ErrOptions) {
			t.Errorf("%s: NewRegistry = %v, %v", name, c, err)
		}
		if c, err := NewOperator(o); c != nil || !errors.Is(err, ErrOptions) {
			t.Errorf("%s: NewOperator = %v, %v", name, c, err)
		}
	}
	newRegistry(t, RegistryOptions{Options: good})
	newOperator(t, good)
}

// A Client not made by a constructor refuses everything, and it still closes
// the request body.
func TestZeroClientRefuses(t *testing.T) {
	for _, c := range []*Client{nil, {}} {
		u := &url.URL{Scheme: "https", Host: "example.com"}
		wantErr(t, c.CheckURL(u), ErrOptions)
		_, err := c.DialContext(context.Background(), "tcp", "example.com:443")
		wantErr(t, err, ErrOptions)
		b := &closeRecorder{Reader: strings.NewReader("x")}
		_, err = c.RoundTrip(&http.Request{Method: "POST", URL: u, Body: b, Header: http.Header{}})
		wantErr(t, err, ErrOptions)
		if !b.closed.Load() {
			t.Error("the request body was not closed")
		}
	}
}

type closeRecorder struct {
	io.Reader
	closed atomic.Bool
}

func (c *closeRecorder) Close() error { c.closed.Store(true); return nil }

func TestCheckURL(t *testing.T) {
	registry := newRegistry(t, RegistryOptions{Options: testOptions()})
	development := newRegistry(t, RegistryOptions{Options: testOptions(), DevelopmentLoopback: true})
	operator := newOperator(t, testOptions())
	for _, tc := range []struct {
		url           string
		reg, dev, opr error
	}{
		{"https://agent.example", nil, nil, nil},
		{"wss://agent.example:8443/ws?x=1", nil, nil, nil},
		{"https://8.8.8.8", nil, nil, nil},
		{"https://[2606:4700::1111]:443/", nil, nil, nil},

		{"http://agent.example", ErrURL, ErrURL, ErrURL},
		{"ws://agent.example", ErrURL, ErrURL, ErrURL},
		{"http://8.8.8.8", ErrURL, ErrURL, ErrURL},
		{"http://localhost.example", ErrURL, ErrURL, ErrURL},
		{"http://localhost.", ErrURL, ErrURL, ErrURL},
		{"http://127.1", ErrURL, ErrURL, ErrURL},
		{"http://2130706433", ErrURL, ErrURL, ErrURL},
		{"http://localho\u017ft", ErrURL, ErrURL, ErrURL}, // net/http maps it to localhost
		{"ftp://127.0.0.1", ErrAddress, ErrURL, ErrURL},
		{"file:///etc/passwd", ErrURL, ErrURL, ErrURL},
		{"https:agent.example", ErrURL, ErrURL, ErrURL},
		{"https://", ErrURL, ErrURL, ErrURL},
		{"https://:443", ErrURL, ErrURL, ErrURL},
		{"//agent.example", ErrURL, ErrURL, ErrURL},
		{"", ErrURL, ErrURL, ErrURL},

		{"http://localhost:8080", ErrAddress, nil, nil},
		{"ws://LOCALHOST:8080", ErrAddress, nil, nil},
		{"http://127.0.0.1:8545", ErrAddress, nil, nil},
		{"ws://[::1]:8546", ErrAddress, nil, nil},
		{"http://[::ffff:127.0.0.1]", ErrAddress, nil, nil},
		{"https://127.0.0.1", ErrAddress, nil, nil},
		{"https://localhost", ErrAddress, nil, nil},

		{"https://10.0.0.1", ErrAddress, ErrAddress, nil},
		{"wss://[fd00::1]", ErrAddress, ErrAddress, nil},
		{"http://10.0.0.1:8545", ErrAddress, ErrAddress, ErrURL},

		{"https://169.254.169.254", ErrAddress, ErrAddress, ErrAddress},
		{"http://169.254.169.254/latest/meta-data/", ErrAddress, ErrAddress, ErrAddress},
		{"https://[fe80::1%25en0]", ErrAddress, ErrAddress, ErrAddress},
		{"https://100.64.0.1", ErrAddress, ErrAddress, ErrAddress},
		{"https://0.0.0.0", ErrAddress, ErrAddress, ErrAddress},
	} {
		u, err := url.Parse(tc.url)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			name string
			c    *Client
			want error
		}{{"registry", registry, tc.reg}, {"development", development, tc.dev}, {"operator", operator, tc.opr}} {
			if got := c.c.CheckURL(u); got != c.want {
				t.Errorf("%s CheckURL(%q) = %v, want %v", c.name, tc.url, got, c.want)
			}
		}
	}
	if got := registry.CheckURL(nil); got != ErrURL {
		t.Errorf("CheckURL(nil) = %v", got)
	}
}

// Accept rule of W-046: an endpoint whose name resolves to such an address
// is refused when the connection is made, over HTTP and for a dialer.
func TestRefusedWhenDialed(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(ok))
	defer srv.Close()
	port := portOf(t, srv)
	ipv6 := true
	if l, err := net.Listen("tcp6", "[::1]:0"); err != nil {
		ipv6 = false // without IPv6 the connection fails before the check
	} else {
		l.Close()
	}
	for _, tc := range []struct {
		addr               string
		reg, dev, operator bool // refused
	}{
		{"127.0.0.1", true, false, false},
		{"10.0.0.1", true, true, false},
		{"192.168.0.1", true, true, false},
		{"fd00::1", true, true, false},
		{"169.254.169.254", true, true, true},
		{"100.64.0.1", true, true, true},
		{"0.0.0.0", true, true, true},
		{"fe80::1", true, true, true},
		{"fd00:ec2::254", true, true, true},
		{"168.63.129.16", true, true, true},
	} {
		if strings.Contains(tc.addr, ":") && !ipv6 {
			continue
		}
		dns := fakeDNS(map[string]func() []string{"agent.example.com": always(tc.addr)})
		o := trust(testOptions(), srv)
		for _, c := range []struct {
			name    string
			c       *Client
			refused bool
		}{
			{"registry", newRegistry(t, RegistryOptions{Options: o}), tc.reg},
			{"development", newRegistry(t, RegistryOptions{Options: o, DevelopmentLoopback: true}), tc.dev},
			{"operator", newOperator(t, o), tc.operator},
		} {
			c.c.resolver = dns
			// A private address may not answer here; only the refusal counts.
			if !c.refused && tc.addr != "127.0.0.1" {
				continue
			}
			resp, err := get(t, c.c, "https://agent.example.com:"+port+"/")
			conn, dialErr := c.c.DialContext(context.Background(), "tcp", "agent.example.com:"+port)
			if !c.refused {
				if err != nil || dialErr != nil {
					t.Fatalf("%s %s: %v, %v", c.name, tc.addr, err, dialErr)
				}
				if got := readAll(t, resp); got != "ok" {
					t.Errorf("%s %s: body %q", c.name, tc.addr, got)
				}
				conn.Close()
				continue
			}
			for _, e := range []error{err, dialErr} {
				if !errors.Is(e, ErrAddress) {
					t.Errorf("%s %s: error %v (cause %v)", c.name, tc.addr, e, errors.Unwrap(e))
				} else if e.Error() != failureText {
					t.Errorf("%s %s: the text says why: %q", c.name, tc.addr, e)
				}
			}
		}
	}
}

// The address is checked on every connection, not on the name once.
func TestRebinding(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(ok))
	defer srv.Close()
	var private atomic.Bool
	c := newRegistry(t, RegistryOptions{Options: trust(testOptions(), srv), DevelopmentLoopback: true})
	c.resolver = fakeDNS(map[string]func() []string{"agent.example.com": func() []string {
		if private.Load() {
			return []string{"10.0.0.1"}
		}
		return []string{"127.0.0.1"}
	}})
	addr := net.JoinHostPort("agent.example.com", portOf(t, srv))
	conn, err := c.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(errors.Unwrap(err))
	}
	conn.Close()
	private.Store(true)
	_, err = c.DialContext(context.Background(), "tcp", addr)
	wantErr(t, err, ErrAddress)
}

// The dialer asks for each address with the name it belongs to.
func TestControl(t *testing.T) {
	c := newOperator(t, testOptions())
	for _, tc := range []struct {
		host, address string
		want          error
	}{
		{"agent.example", "8.8.8.8:443", nil},
		{"agent.example", "[2606:4700::1111]:443", nil},
		{"localhost", "127.0.0.1:80", nil},
		{"localhost", "8.8.8.8:443", ErrAddress},
		{"localhost", "10.0.0.1:80", ErrAddress},
		{"agent.example", "169.254.169.254:80", ErrAddress},
		{"agent.example", "[fe80::1%en0]:80", ErrAddress},
		{"agent.example", "8.8.8.8", ErrAddress},
		{"agent.example", "agent.example:443", ErrAddress},
		{"agent.example", "", ErrAddress},
	} {
		if got := c.control(tc.host)("tcp", tc.address, nil); got != tc.want {
			t.Errorf("%s at %q: %v, want %v", tc.host, tc.address, got, tc.want)
		}
	}
}

// Of several addresses only an allowed one is used.
func TestMixedAnswers(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(ok))
	defer srv.Close()
	c := newRegistry(t, RegistryOptions{Options: trust(testOptions(), srv), DevelopmentLoopback: true})
	c.resolver = fakeDNS(map[string]func() []string{"agent.example.com": always("10.0.0.1", "169.254.169.254", "127.0.0.1")})
	conn, err := c.DialContext(context.Background(), "tcp", net.JoinHostPort("agent.example.com", portOf(t, srv)))
	if err != nil {
		t.Fatal(errors.Unwrap(err))
	}
	defer conn.Close()
	if got := conn.RemoteAddr().(*net.TCPAddr).IP.String(); got != "127.0.0.1" {
		t.Errorf("connected to %s", got)
	}
}

func TestDialNetworks(t *testing.T) {
	c := newOperator(t, testOptions())
	for _, network := range []string{"unix", "udp", "ip4:icmp", "", "TCP"} {
		_, err := c.DialContext(context.Background(), network, "127.0.0.1:1")
		if err != ErrAddress {
			t.Errorf("network %q: %v", network, err)
		}
	}
	for _, addr := range []string{"127.0.0.1", "", "[::1"} {
		if _, err := c.DialContext(context.Background(), "tcp", addr); err == nil || err.Error() != failureText {
			t.Errorf("address %q: %v", addr, err)
		}
	}
}

// Accept rule of W-046: a registry endpoint on 127.0.0.1 only with the
// development option, an operator endpoint on 127.0.0.1 always.
func TestPlainHTTPOnLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(ok))
	defer srv.Close()
	_, err := get(t, newRegistry(t, RegistryOptions{Options: testOptions()}), srv.URL)
	wantErr(t, err, ErrAddress)
	for name, c := range map[string]*Client{
		"development": newRegistry(t, RegistryOptions{Options: testOptions(), DevelopmentLoopback: true}),
		"operator":    newOperator(t, testOptions()),
	} {
		resp, err := get(t, c, srv.URL)
		if err != nil {
			t.Fatalf("%s: %v", name, errors.Unwrap(err))
		}
		if got := readAll(t, resp); got != "ok" {
			t.Errorf("%s: body %q", name, got)
		}
		// A name is not plaintext, even when it is a loopback address.
		c.resolver = fakeDNS(map[string]func() []string{"agent.example.com": always("127.0.0.1")})
		_, err = get(t, c, "http://agent.example.com:"+portOf(t, srv))
		wantErr(t, err, ErrURL)
	}
}

func TestRoundTripRefusesOtherSchemes(t *testing.T) {
	c := newOperator(t, testOptions())
	for _, s := range []string{"wss://127.0.0.1:1", "ws://127.0.0.1:1"} {
		_, err := get(t, c, s)
		if err != ErrURL {
			t.Errorf("%s: %v", s, err)
		}
	}
	_, err := c.RoundTrip(&http.Request{Method: "GET"})
	wantErr(t, err, ErrURL)
}

func TestTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(ok))
	defer srv.Close()
	c := newOperator(t, testOptions()) // the system roots do not hold the test certificate
	_, err := get(t, c, srv.URL)
	var unknown x509.UnknownAuthorityError
	var invalid *tls.CertificateVerificationError
	if !errors.As(err, &unknown) && !errors.As(err, &invalid) {
		t.Errorf("an unknown certificate: %v (cause %v)", err, errors.Unwrap(err))
	}

	old := httptest.NewUnstartedServer(http.HandlerFunc(ok))
	old.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11} // #nosec G402 -- the test needs an old server
	old.StartTLS()
	defer old.Close()
	if _, err := get(t, newOperator(t, trust(testOptions(), old)), old.URL); err == nil {
		t.Error("TLS 1.1 was accepted")
	}
	if v := c.transport.TLSClientConfig.MinVersion; v != tls.VersionTLS12 {
		t.Errorf("minimum TLS version %#x", v)
	}
}

// The caller's pool is copied: a later change does not add trust.
func TestRootCAsAreCopied(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(ok))
	defer srv.Close()
	o := testOptions()
	o.RootCAs = x509.NewCertPool()
	c := newOperator(t, o)
	o.RootCAs.AddCert(srv.Certificate())
	if _, err := get(t, c, srv.URL); err == nil {
		t.Error("a certificate added after construction is trusted")
	}
}

func TestRedirects(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); ok(w, r) }))
	defer other.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); ok(w, r) }))
	defer plain.Close()
	var target atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			w.Header().Set("Location", target.Load().(string))
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		ok(w, r)
	}))
	defer srv.Close()
	o := testOptions()
	o.RootCAs = x509.NewCertPool()
	o.RootCAs.AddCert(srv.Certificate())
	port := portOf(t, srv)
	for name, c := range map[string]*Client{
		"registry": newRegistry(t, RegistryOptions{Options: o, DevelopmentLoopback: true}),
		"operator": newOperator(t, o),
	} {
		c.resolver = fakeDNS(map[string]func() []string{"a.example.com": always("127.0.0.1"), "b.example.com": always("127.0.0.1")})
		hc := &http.Client{Transport: c}
		for _, tc := range []struct {
			to   string
			want error
		}{
			{"/end", nil},
			{"https://a.example.com:" + port + "/end", nil},
			{"https://A.EXAMPLE.com:" + port + "/end", nil},
			{"https://b.example.com:" + port + "/end", ErrRedirect}, // another host, same server
			{"https://a.example.com:" + portOf(t, other) + "/end", ErrRedirect},
			{"https://a.example.com/end", ErrRedirect},
			{other.URL, ErrRedirect},
			{plain.URL, ErrRedirect},
			{"http://a.example.com:" + port + "/end", ErrURL},
			{"https://169.254.169.254/", ErrAddress},
		} {
			target.Store(tc.to)
			resp, err := hc.Get("https://a.example.com:" + port + "/start")
			if tc.want != nil {
				if !errors.Is(err, tc.want) {
					t.Errorf("%s: redirect to %s: %v, want %v", name, tc.to, err, tc.want)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s: redirect to %s: %v", name, tc.to, err)
			}
			if got := readAll(t, resp); got != "ok" {
				t.Errorf("%s: redirect to %s: %q", name, tc.to, got)
			}
		}
		// RoundTrip itself hands the redirect to the caller.
		target.Store(other.URL)
		resp, err := get(t, c, "https://a.example.com:"+port+"/start")
		if err != nil {
			t.Fatal(errors.Unwrap(err))
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != other.URL {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("another host received %d requests", n)
	}

	// With the default options no test server can answer, so the request is
	// made as an http.Client makes it after a redirect.
	from, _ := http.NewRequest(http.MethodGet, "https://a.example/start", nil)
	to, _ := http.NewRequest(http.MethodGet, "https://b.example/end", nil)
	to.Response = &http.Response{Request: from}
	if _, err := newRegistry(t, RegistryOptions{Options: testOptions()}).RoundTrip(to); err != ErrRedirect {
		t.Errorf("default options: %v", err)
	}
}

// The default port and an explicit one are the same origin; a redirect whose
// source is unknown is refused.
func TestRedirectOrigin(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		want     bool
	}{
		{"https://a.example/x", "https://a.example:443/y", true},
		{"https://a.example:443", "https://A.example", true},
		{"http://localhost/x", "http://localhost:80/y", true},
		{"https://a.example", "https://a.example:80", false},
		{"http://localhost", "https://localhost", false},
		{"http://localhost:443", "https://localhost", false},
		{"https://a.example", "https://b.example", false},
		{"https://a.example", "https://a.example.", false},
		{"https://stra\u00dfe.example", "https://stra\u1e9ee.example", false},
		{"https://a.example:8443", "https://a.example:8444", false},
	} {
		from, _ := url.Parse(tc.from)
		to, _ := url.Parse(tc.to)
		req := &http.Request{URL: to, Response: &http.Response{Request: &http.Request{URL: from}}}
		if got := checkRedirect(req) == nil; got != tc.want {
			t.Errorf("%s to %s: allowed %v, want %v", tc.from, tc.to, got, tc.want)
		}
	}
	u := &url.URL{Scheme: "https", Host: "a.example"}
	for _, resp := range []*http.Response{{}, {Request: &http.Request{}}} {
		if err := checkRedirect(&http.Request{URL: u, Response: resp}); err != ErrRedirect {
			t.Errorf("unknown source: %v", err)
		}
	}
	if err := checkRedirect(&http.Request{URL: u}); err != nil {
		t.Errorf("not a redirect: %v", err)
	}
}

func TestResponseLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		if r.URL.Path == "/chunked" {
			w.(http.Flusher).Flush()
		} else {
			w.Header().Set("Content-Length", strconv.Itoa(n))
		}
		_, _ = io.WriteString(w, strings.Repeat("x", n))
	}))
	defer srv.Close()
	c := newOperator(t, testOptions()) // 64 bytes
	for _, path := range []string{"/length", "/chunked"} {
		for _, n := range []int{0, 1, 63, 64} {
			resp, err := get(t, c, srv.URL+path+"?n="+strconv.Itoa(n))
			if err != nil {
				t.Fatal(errors.Unwrap(err))
			}
			if got := len(readAll(t, resp)); got != n {
				t.Errorf("%s: read %d bytes, want %d", path, got, n)
			}
		}
	}
	for _, n := range []int{65, 5000} {
		if _, err := get(t, c, srv.URL+"/length?n="+strconv.Itoa(n)); err != ErrTooLarge {
			t.Errorf("declared %d bytes: %v", n, err)
		}
		for _, size := range []int{1, 7, 64, 65, 4096} {
			resp, err := get(t, c, srv.URL+"/chunked?n="+strconv.Itoa(n))
			if err != nil {
				t.Fatal(errors.Unwrap(err))
			}
			total, buf := 0, make([]byte, size)
			for err == nil {
				var m int
				m, err = resp.Body.Read(buf)
				total += m
			}
			if err != ErrTooLarge || total != 64 {
				t.Errorf("chunked %d bytes, buffer %d: read %d, %v", n, size, total, err)
			}
			if m, again := resp.Body.Read(buf); m != 0 || again != ErrTooLarge {
				t.Errorf("a read after the limit: %d, %v", m, again)
			}
			resp.Body.Close()
		}
	}
	// A HEAD response declares the length of a body that it does not carry.
	req, _ := http.NewRequest(http.MethodHead, srv.URL+"/length?n=5000", nil)
	resp, err := c.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.ContentLength != 5000 || readAll(t, resp) != "" {
		t.Errorf("HEAD: length %d", resp.ContentLength)
	}
}

func TestHeaderLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		w.Header().Set("X-Large", strings.Repeat("x", n))
	}))
	defer srv.Close()
	c := newOperator(t, testOptions())
	// The other header lines take less than 1 KiB.
	resp, err := get(t, c, srv.URL+"?n="+strconv.Itoa(core.SpecMaxHeaderBytes-1024))
	if err != nil {
		t.Fatalf("a header section within the limit: %v", errors.Unwrap(err))
	}
	resp.Body.Close()
	if _, err := get(t, c, srv.URL+"?n="+strconv.Itoa(core.SpecMaxHeaderBytes)); err == nil || err.Error() != failureText {
		t.Errorf("a header section over the limit: %v", err)
	}
}

// Accept rule of W-046: both clients time out, before and during the body.
func TestTimeouts(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/body" {
			_, _ = io.WriteString(w, "x")
			w.(http.Flusher).Flush()
		}
		<-release
	}))
	defer srv.Close()
	defer close(release)
	silent, err := net.Listen("tcp", "127.0.0.1:0") // accepts and never speaks TLS
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	o := testOptions()
	o.Timeout = 300 * time.Millisecond
	handshake := testOptions()
	handshake.ConnectTimeout = 100 * time.Millisecond
	for name, c := range map[string]func(Options) *Client{
		"registry": func(o Options) *Client {
			return newRegistry(t, RegistryOptions{Options: o, DevelopmentLoopback: true})
		},
		"operator": func(o Options) *Client { return newOperator(t, o) },
	} {
		start := time.Now()
		_, err := get(t, c(o), srv.URL+"/header")
		if !isTimeout(err) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: a response that never starts: %v (cause %v)", name, err, errors.Unwrap(err))
		}
		resp, err := get(t, c(o), srv.URL+"/body")
		if err != nil {
			t.Fatal(errors.Unwrap(err))
		}
		_, err = io.ReadAll(resp.Body)
		if !isTimeout(err) || err.Error() != failureText {
			t.Errorf("%s: a body that never ends: %v (cause %v)", name, err, errors.Unwrap(err))
		}
		resp.Body.Close()
		if _, err := get(t, c(handshake), "https://"+silent.Addr().String()); !isTimeout(err) {
			t.Errorf("%s: a TLS handshake that never ends: %v (cause %v)", name, err, errors.Unwrap(err))
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
	}
}

// A peer that switches protocols gets no connection outside the bounds:
// net/http stops watching the context of such a response.
func TestSwitchingProtocolsRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ended := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, err = conn.Read(buf)
		ended <- err
	}()
	resp, err := get(t, newOperator(t, testOptions()), "http://"+l.Addr().String())
	if resp != nil || err == nil || err.Error() != failureText {
		t.Fatalf("101 response: %v, %v", resp, err)
	}
	if err := <-ended; err != io.EOF {
		t.Errorf("the connection stayed open: %v", err)
	}
}

// The name lookup counts as part of the connection.
func TestConnectTimeoutCoversLookup(t *testing.T) {
	o := testOptions()
	o.ConnectTimeout = 50 * time.Millisecond
	c := newOperator(t, o)
	c.resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	start := time.Now()
	_, err := c.DialContext(context.Background(), "tcp", "slow.example.com:443")
	if !isTimeout(err) || time.Since(start) > 2*time.Second {
		t.Errorf("after %v: %v (cause %v)", time.Since(start), err, errors.Unwrap(err))
	}
}

// A connection from DialContext, as a WebSocket uses it, outlives both
// timeouts.
func TestDialedConnectionStaysOpen(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
	o := testOptions()
	o.Timeout, o.ConnectTimeout = 300*time.Millisecond, 300*time.Millisecond
	conn, err := newOperator(t, o).DialContext(context.Background(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(errors.Unwrap(err))
	}
	defer conn.Close()
	time.Sleep(500 * time.Millisecond)
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != "ping" {
		t.Errorf("echo %q, %v", b, err)
	}
}

// The text of an error never holds an address or bytes of the peer, because
// a host may send it on; the cause stays available to the host.
func TestErrorTextIsFixed(t *testing.T) {
	garbage, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer garbage.Close()
	go func() {
		for {
			conn, err := garbage.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if strings.HasPrefix(string(buf[:n]), "GET /cut") {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
					return
				}
				_, _ = io.WriteString(conn, "SECRET-OF-PEER\r\n\r\n")
			}()
		}
	}()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()

	c := newOperator(t, testOptions())
	c.resolver = fakeDNS(nil)
	var op *net.OpError
	var dns *net.DNSError
	_, err = get(t, c, "http://"+closed.Addr().String())
	if err == nil || err.Error() != failureText || !errors.As(err, &op) {
		t.Errorf("a closed port: %v (cause %v)", err, errors.Unwrap(err))
	}
	_, err = get(t, c, "https://missing.example.com")
	if err == nil || err.Error() != failureText || !errors.As(err, &dns) || isTimeout(err) {
		t.Errorf("an unknown name: %v (cause %v)", err, errors.Unwrap(err))
	}
	_, err = get(t, c, "http://"+garbage.Addr().String())
	if err == nil || err.Error() != failureText || errors.Unwrap(err) == nil {
		t.Errorf("not an HTTP response: %v", err)
	}
	resp, err := get(t, c, "http://"+garbage.Addr().String()+"/cut")
	if err != nil {
		t.Fatal(errors.Unwrap(err))
	}
	b, err := io.ReadAll(resp.Body)
	if string(b) != "abc" || err == nil || err.Error() != failureText || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a body cut short: %q, %v (cause %v)", b, err, errors.Unwrap(err))
	}
	resp.Body.Close()
}

// A failure inside another error does not bring back the text around it.
func TestFailKeepsTextFixed(t *testing.T) {
	err := fail(fmt.Errorf("dial 10.0.0.1: %w", fail(ErrAddress)))
	if err.Error() != failureText || !errors.Is(err, ErrAddress) {
		t.Errorf("%v (cause %v)", err, errors.Unwrap(err))
	}
}

// The body releases the timer of the exchange when it ends, in any way, and
// when it is closed.
func TestBodyReleasesExchange(t *testing.T) {
	broken := errors.New("broken")
	for name, tc := range map[string]struct {
		r    io.Reader
		want error
	}{
		"end":      {strings.NewReader("abc"), io.EOF},
		"too long": {strings.NewReader("abcde"), ErrTooLarge},
		"error":    {iotest.ErrReader(broken), broken},
	} {
		canceled := 0
		rc := &closeRecorder{Reader: tc.r}
		b := &body{rc: rc, cancel: func() { canceled++ }, left: 4}
		var err error
		for buf := make([]byte, 2); err == nil; _, err = b.Read(buf) {
			if canceled != 0 {
				t.Errorf("%s: canceled before the end", name)
			}
		}
		if !errors.Is(err, tc.want) || canceled != 1 {
			t.Errorf("%s: %v, canceled %d times", name, err, canceled)
		}
	}
	canceled := 0
	rc := &closeRecorder{Reader: strings.NewReader("abc")}
	b := &body{rc: rc, cancel: func() { canceled++ }, left: 4}
	if err := b.Close(); err != nil || canceled != 1 || !rc.closed.Load() {
		t.Errorf("Close: %v, canceled %d times, closed %v", err, canceled, rc.closed.Load())
	}
}

// RoundTrip keeps the contract of http.RoundTripper.
func TestRoundTripContract(t *testing.T) {
	var header http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Clone()
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	c := newOperator(t, testOptions())
	body := &closeRecorder{Reader: strings.NewReader("hello")}
	req, _ := http.NewRequest(http.MethodPost, srv.URL, body)
	ctx := req.Context()
	resp, err := c.RoundTrip(req)
	if err != nil {
		t.Fatal(errors.Unwrap(err))
	}
	if got := readAll(t, resp); got != "hello" {
		t.Errorf("body %q", got)
	}
	if resp.Request != req || req.Context() != ctx {
		t.Error("the request was replaced or changed")
	}
	if !body.closed.Load() {
		t.Error("the request body was not closed")
	}
	// A signed response must reach the caller with the bytes that were sent.
	if v, found := header["Accept-Encoding"]; found {
		t.Errorf("Accept-Encoding %q was added", v)
	}
	// The environment does not choose a proxy, which would hide the address.
	if c.transport.Proxy != nil {
		t.Error("a proxy is configured")
	}

	refused := &closeRecorder{Reader: strings.NewReader("hello")}
	req, _ = http.NewRequest(http.MethodPost, "https://169.254.169.254", refused)
	_, err = c.RoundTrip(req)
	wantErr(t, err, ErrAddress)
	if !refused.closed.Load() {
		t.Error("the body of a refused request was not closed")
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ = http.NewRequestWithContext(canceled, http.MethodGet, srv.URL, nil)
	_, err = c.RoundTrip(req)
	wantErr(t, err, context.Canceled)
}

// trackedContext counts the contexts derived from it that were released.
type trackedContext struct {
	context.Context
	made, released atomic.Int32
}

func (c *trackedContext) AfterFunc(func()) func() bool {
	c.made.Add(1)
	return func() bool { c.released.Add(1); return true }
}

// No outcome leaves the timer of the exchange running.
func TestExchangeIsReleased(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/large":
			_, _ = io.WriteString(w, strings.Repeat("x", 65))
		case "/switch":
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
		}
	}))
	defer srv.Close()
	c := newOperator(t, testOptions())
	for path, refused := range map[string]bool{"/empty": false, "/large": true, "/switch": true} {
		parent, cancel := context.WithCancel(context.Background())
		ctx := &trackedContext{Context: hideCancel{parent}}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
		resp, err := c.RoundTrip(req)
		if (err != nil) != refused {
			t.Fatalf("%s: %v", path, err)
		}
		if m, r := ctx.made.Load(), ctx.released.Load(); m != 1 || r != 1 {
			t.Errorf("%s: %d made, %d released before the body is read", path, m, r)
		}
		if resp != nil {
			resp.Body.Close()
		}
		cancel()
	}
}

// hideCancel keeps package context from finding the parent's own type, so
// that it asks trackedContext.
type hideCancel struct{ parent context.Context }

func (h hideCancel) Deadline() (time.Time, bool) { return h.parent.Deadline() }
func (h hideCancel) Done() <-chan struct{}       { return h.parent.Done() }
func (h hideCancel) Err() error                  { return h.parent.Err() }
func (h hideCancel) Value(any) any               { return nil }

// A caller may close a body to end a Read in another goroutine; the race
// detector checks this test.
func TestCloseDuringRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	c := newOperator(t, testOptions())
	for range 20 {
		resp, err := get(t, c, srv.URL)
		if err != nil {
			t.Fatal(errors.Unwrap(err))
		}
		done := make(chan error, 1)
		go func() { _, err := resp.Body.Read(make([]byte, 8)); done <- err }()
		resp.Body.Close()
		if err := <-done; err == nil {
			t.Error("a read of a closed body succeeded")
		}
	}
}

// Only the operator client keeps a connection, and not for ever.
func TestConnectionReuse(t *testing.T) {
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(ok))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	operator := newOperator(t, testOptions())
	for _, tc := range []struct {
		c    *Client
		want int32
	}{{operator, 1}, {newRegistry(t, RegistryOptions{Options: testOptions(), DevelopmentLoopback: true}), 5}} {
		conns.Store(0)
		for range 5 {
			resp, err := get(t, tc.c, srv.URL)
			if err != nil {
				t.Fatal(errors.Unwrap(err))
			}
			readAll(t, resp)
		}
		if n := conns.Load(); n != tc.want {
			t.Errorf("%d connections for 5 requests, want %d", n, tc.want)
		}
	}
	// Requests at the same time need a connection each, and leave them for the
	// next ones.
	conns.Store(0)
	for range 3 {
		var open []*http.Response
		for range maxIdleConnsPerHost {
			resp, err := get(t, operator, srv.URL)
			if err != nil {
				t.Fatal(errors.Unwrap(err))
			}
			open = append(open, resp)
		}
		for _, resp := range open {
			readAll(t, resp)
		}
	}
	if n := conns.Load(); n > maxIdleConnsPerHost {
		t.Errorf("%d connections for 3 times %d requests", n, maxIdleConnsPerHost)
	}
	if d := operator.transport.IdleConnTimeout; d != idleTimeout {
		t.Errorf("idle connections end after %v", d)
	}
}

// FuzzCheckURL checks what CheckURL promises: TLS, or a loopback address;
// and never a literal address that the client may not dial.
func FuzzCheckURL(f *testing.F) {
	for _, s := range []string{
		"https://agent.example", "http://localhost:80", "ws://[::1]", "http://127.0.0.1@evil.example", "https://10.0.0.1",
		"http://[::ffff:127.0.0.1%25lo]", "https://[fe80::1%25en0]", "HTTPS://A", "http://127.0.0.1.example", "wss://0x7f.1", "https://10.0.0.1%25",
	} {
		f.Add(s)
	}
	registry := newRegistry(f, RegistryOptions{Options: testOptions()})
	development := newRegistry(f, RegistryOptions{Options: testOptions(), DevelopmentLoopback: true})
	operator := newOperator(f, testOptions())
	f.Fuzz(func(t *testing.T, s string) {
		u, err := url.Parse(s)
		if err != nil {
			return
		}
		reg, dev, opr := registry.CheckURL(u) == nil, development.CheckURL(u) == nil, operator.CheckURL(u) == nil
		if reg && !dev || dev && !opr {
			t.Fatalf("%q: a stricter client accepts more: %v %v %v", s, reg, dev, opr)
		}
		if reg && u.Scheme != "https" && u.Scheme != "wss" {
			t.Fatalf("%q: the registry client accepts plaintext", s)
		}
		var ip net.IP
		if a, err := netip.ParseAddr(u.Hostname()); err == nil {
			ip = a.AsSlice()
		}
		if opr && u.Scheme != "https" && u.Scheme != "wss" {
			if u.Scheme != "http" && u.Scheme != "ws" || strings.ToLower(u.Hostname()) != "localhost" && (ip == nil || !ip.IsLoopback()) {
				t.Fatalf("%q: plaintext away from loopback", s)
			}
		}
		if ip != nil && (reg && (ip.IsLoopback() || ip.IsPrivate()) || opr && (ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast())) {
			t.Fatalf("%q: accepted", s)
		}
	})
}
