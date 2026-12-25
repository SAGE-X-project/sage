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

// Package fetch is the one way the core and its adapters open outbound
// connections. It decides where a connection may go by who chose the
// address (decision D26):
//
//   - NewRegistry is for endpoints read from registry data. Whoever
//     registered the agent chose them, so only public addresses are allowed.
//   - NewOperator is for endpoints that the operator of the host configured,
//     such as an RPC node. Loopback and private addresses are allowed too.
//
// Neither client reaches a link-local, shared or reserved address, nor a
// cloud metadata address that specialRanges lists. The check is made on the
// address of each connection, after the name is resolved, so a name that
// changes its address does not pass it.
//
// Both need TLS; plain HTTP is for loopback addresses only, as 08 (E08-14)
// demands of its transports. Both bound the time and the size of a response,
// refuse a redirect to another origin and ignore the proxy settings of the
// environment, because behind a proxy the address of the endpoint cannot be
// checked. They speak HTTP/1.1.
//
// The policy knows only addresses. It cannot tell that a public address
// belongs to the host's own network, and it allows every port.
//
// Only the operator client reuses connections. When a peer sends data that no
// request waits for, net/http writes up to 4 KiB of it, quoted, to the default
// logger of package log. Without reuse that is rare but not excluded: a peer
// can still send data before the request.
package fetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"github.com/sage-x-project/sage/core"
)

const (
	defaultTimeout        = 30 * time.Second
	defaultConnectTimeout = 10 * time.Second

	// Bounds of the connections that an operator client keeps for reuse.
	// Without the bound per host, net/http would keep two, and every burst of
	// requests to one node would open new connections.
	maxIdleConns        = 100
	maxIdleConnsPerHost = 16
	idleTimeout         = 90 * time.Second
)

// ErrOptions is returned for options without a positive bound, and by a
// Client that no constructor made.
var ErrOptions = errors.New("fetch: invalid options")

// ErrURL is returned for a URL without a host, with another scheme than
// https, wss, http and ws, or with a plaintext scheme and a host that is not
// a loopback address.
var ErrURL = errors.New("fetch: URL not allowed")

// ErrAddress is returned for an address that the client does not connect to.
var ErrAddress = errors.New("fetch: address not allowed")

// ErrRedirect is returned for a redirect to another origin.
var ErrRedirect = errors.New("fetch: redirect to another origin")

// ErrTooLarge is returned for a response body over MaxResponseBytes.
var ErrTooLarge = errors.New("fetch: response too large")

// Options holds the bounds of a Client. Every bound must be positive;
// DefaultOptions returns usable ones.
type Options struct {
	// MaxResponseBytes bounds a response body. A caller with a lower limit
	// for one kind of response applies it while reading.
	MaxResponseBytes int64

	// Timeout bounds one RoundTrip, from the call to the end of the
	// response body. It cannot interrupt a request body whose Read blocks,
	// so a caller that streams one bounds it itself. It does not apply to
	// DialContext.
	Timeout time.Duration

	// ConnectTimeout bounds the name lookup and the connection, and then,
	// for an HTTPS request, the TLS handshake.
	ConnectTimeout time.Duration

	// RootCAs replaces the certificate authorities of the system. It is
	// copied. Nil means those of the system.
	RootCAs *x509.CertPool
}

// DefaultOptions returns a body limit of 1 MiB (E08-10), a timeout of 30 s
// and a connect timeout of 10 s.
func DefaultOptions() Options {
	return Options{MaxResponseBytes: core.SpecMaxBodyBytes, Timeout: defaultTimeout, ConnectTimeout: defaultConnectTimeout}
}

func (o Options) valid() bool {
	return o.MaxResponseBytes > 0 && o.Timeout > 0 && o.ConnectTimeout > 0
}

// RegistryOptions holds the options of NewRegistry.
type RegistryOptions struct {
	Options

	// DevelopmentLoopback also allows loopback addresses, with or without
	// TLS, for a demo on one machine. It must be off in production: with it
	// a registered endpoint reaches the services of the host itself.
	DevelopmentLoopback bool
}

// Client makes outbound connections under one policy. It is an
// http.RoundTripper, so an http.Client that uses it as its Transport cannot
// get around the policy. It is safe for concurrent use.
//
// A RoundTripper that wraps a Client and sends a changed request must make
// it with Request.Clone or WithContext. They keep Request.Response, which is
// how the Client knows a redirect; the address rules hold in any case.
type Client struct {
	policy    policy
	options   Options
	transport *http.Transport
	resolver  *net.Resolver // nil is the default one; tests replace it
}

// NewRegistry returns a client for endpoints read from registry data.
func NewRegistry(o RegistryOptions) (*Client, error) {
	return newClient(o.Options, newPolicy(o.DevelopmentLoopback, false), false)
}

// NewOperator returns a client for endpoints that the operator of the host
// configured. An endpoint that comes from anyone else, a peer included,
// needs NewRegistry.
func NewOperator(o Options) (*Client, error) {
	return newClient(o, newPolicy(true, true), true)
}

func newClient(o Options, p policy, reuse bool) (*Client, error) {
	if !o.valid() {
		return nil, ErrOptions
	}
	if o.RootCAs != nil {
		o.RootCAs = o.RootCAs.Clone()
	}
	c := &Client{policy: p, options: o}
	c.transport = &http.Transport{
		Proxy:                  nil, // never http.ProxyFromEnvironment
		DialContext:            c.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.RootCAs},
		TLSHandshakeTimeout:    o.ConnectTimeout,
		DisableCompression:     true, // a signed body must arrive as it was sent
		DisableKeepAlives:      !reuse,
		MaxIdleConns:           maxIdleConns,
		MaxIdleConnsPerHost:    maxIdleConnsPerHost,
		IdleConnTimeout:        idleTimeout,
		MaxResponseHeaderBytes: core.SpecMaxHeaderBytes,
	}
	return c, nil
}

func (c *Client) ready() bool { return c != nil && c.transport != nil }

// CheckURL reports whether the client may be used for u: ErrURL for a wrong
// scheme or host, ErrAddress for a literal address, or localhost, that the
// policy refuses. It resolves no name; the address of a name is checked when
// the connection is made.
//
// RoundTrip calls it. A caller of DialContext must call it first, because
// DialContext cannot see whether TLS will be used.
func (c *Client) CheckURL(u *url.URL) error {
	if !c.ready() {
		return ErrOptions
	}
	if u == nil || u.Hostname() == "" {
		return ErrURL
	}
	host := u.Hostname()
	loopback := isLocalhost(host)
	if loopback && !c.policy.loopback {
		return ErrAddress
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !c.policy.allows(a) {
			return ErrAddress
		}
		loopback = a.IsLoopback()
	}
	switch u.Scheme {
	case "https", "wss":
		return nil
	case "http", "ws":
		if loopback {
			return nil
		}
	}
	return ErrURL
}

// DialContext opens a TCP connection to addr, "host:port", if the policy
// allows the address that host resolves to. It fits the NetDialContext field
// of a WebSocket dialer, which adds TLS itself.
//
// The caller has three duties. It calls CheckURL first. It uses no proxy (the
// default dialer of gorilla/websocket takes one from the environment),
// because only the address of the proxy would be checked. And it bounds the
// handshake and everything after it: only ConnectTimeout applies here, as
// the connection may stay open for long, and the errors of the connection
// itself may name addresses.
func (c *Client) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if !c.ready() {
		return nil, ErrOptions
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, ErrAddress
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fail(err)
	}
	d := net.Dialer{Timeout: c.options.ConnectTimeout, Resolver: c.resolver, Control: c.control(host)}
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fail(err)
	}
	return conn, nil
}

// control returns the check that net.Dialer makes for each address of host,
// after the lookup and before it connects.
func (c *Client) control(host string) func(network, address string, _ syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !c.policy.dials(host, ap.Addr()) {
			return ErrAddress
		}
		return nil
	}
}

// RoundTrip sends req and returns its response, as http.RoundTripper
// requires. A redirect response is returned like any other; an http.Client
// may follow it to the same origin only. Reading the body fails with
// ErrTooLarge after MaxResponseBytes, and when Timeout has passed. A peer
// that answers 101 Switching Protocols is refused, because Timeout would not
// hold after it.
//
// The text of an error is one of the errors of this package, or says only
// that the connection failed. It never holds a resolved address or data of
// the peer. errors.Is and errors.As find the cause, ErrAddress included, for
// the host's own use. An http.Client adds the URL to the text, which after a
// redirect is one that the peer chose.
func (c *Client) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := c.checkRequest(req); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	ctx, cancel := context.WithTimeout(req.Context(), c.options.Timeout)
	resp, err := c.transport.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cancel()
		return nil, fail(err)
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		cancel()
		return nil, fail(errors.New("the peer switched protocols"))
	}
	resp.Request = req
	if resp.Body == http.NoBody { // also the response to HEAD, whatever length it declares
		cancel()
		return resp, nil
	}
	if resp.ContentLength > c.options.MaxResponseBytes {
		_ = resp.Body.Close()
		cancel()
		return nil, ErrTooLarge
	}
	resp.Body = &body{rc: resp.Body, cancel: cancel, left: c.options.MaxResponseBytes}
	return resp, nil
}

func (c *Client) checkRequest(req *http.Request) error {
	if err := c.CheckURL(req.URL); err != nil {
		return err
	}
	if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
		return ErrURL
	}
	return checkRedirect(req)
}

// checkRedirect refuses a request that an http.Client makes to follow a
// redirect to another origin. The client sets Response on such a request,
// and only then.
func checkRedirect(req *http.Request) error {
	if req.Response == nil {
		return nil
	}
	from := req.Response.Request
	if from == nil || from.URL == nil || !sameOrigin(from.URL, req.URL) {
		return ErrRedirect
	}
	return nil
}

func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && equalFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "http" {
		return "80"
	}
	return "443"
}

// body bounds a response body and ends the exchange with it.
type body struct {
	rc     io.ReadCloser
	cancel context.CancelFunc
	left   int64
	err    error
}

func (b *body) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	// Ask for one byte over the limit, to tell a body that ends there from
	// a longer one.
	if int64(len(p)) > b.left {
		p = p[:b.left+1]
	}
	n, err := b.rc.Read(p)
	if int64(n) > b.left {
		n, err = int(b.left), ErrTooLarge
	}
	b.left -= int64(n)
	if err == nil {
		return n, nil
	}
	if err != io.EOF && err != ErrTooLarge {
		err = fail(err)
	}
	b.err = err
	b.cancel()
	return n, err
}

// Close may run while another goroutine is in Read, so it leaves the other
// fields alone.
func (b *body) Close() error {
	defer b.cancel()
	return b.rc.Close()
}

const failureText = "fetch: connection failed"

// failure hides its cause from the text of the error, which would name
// addresses and quote the peer.
type failure struct{ cause error }

func fail(err error) error {
	var f *failure
	if errors.As(err, &f) {
		return f
	}
	return &failure{cause: err}
}

func (f *failure) Error() string { return failureText }

func (f *failure) Unwrap() error { return f.cause }

// Timeout lets a caller, http.Client included, tell a timeout.
func (f *failure) Timeout() bool {
	var t interface{ Timeout() bool }
	return errors.As(f.cause, &t) && t.Timeout()
}
