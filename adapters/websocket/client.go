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
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"sync/atomic"

	"github.com/gorilla/websocket"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/wire"
)

// ErrConnection is the text of every error of a connection. The text says no
// more, because the cause can name addresses or repeat what the peer sent;
// errors.Is and errors.As find it, for the host's own use.
var ErrConnection = errors.New("websocket: the connection failed")

// ErrClosed is returned by Send after Close, and after a Send that ended the
// connection. When the peer has ended it, the next Send returns ErrConnection.
var ErrClosed = errors.New("websocket: the connection is closed")

// errUnoffered is the cause of an ErrConnection. With an extension such as
// compression a message could take more than its limit on the way.
const errUnoffered = failure("websocket: the server chose an extension or a subprotocol that was not offered")

type connectionError struct{ cause error }

func (connectionError) Error() string { return ErrConnection.Error() }

func (e connectionError) Unwrap() []error { return []error{ErrConnection, e.cause} }

// ClientOptions hold the bounds of a Client.
type ClientOptions struct {
	Timeouts Timeouts
	// RootCAs replaces the certificate authorities of the system. It is
	// copied. Nil means those of the system.
	RootCAs *x509.CertPool
}

// Client opens connections for one agent. It is safe for concurrent use.
type Client struct {
	agent *agent
	fetch *fetch.Client
	roots *x509.CertPool
}

// NewClient returns a client of the agent c that connects through f, which
// decides which addresses it may reach: fetch.NewRegistry for the endpoints of
// registry records, fetch.NewOperator for addresses that the operator of this
// host configured. It uses no proxy. Of the options of f, only ConnectTimeout
// applies; RootCAs does not, so it is an option here.
func NewClient(c Config, f *fetch.Client, o ClientOptions) (*Client, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: no fetch.Client", ErrConfig)
	}
	a, err := newAgent(c, o.Timeouts)
	if err != nil {
		return nil, err
	}
	roots := o.RootCAs
	if roots != nil {
		roots = roots.Clone()
	}
	return &Client{agent: a, fetch: f, roots: roots}, nil
}

// Dial opens a connection to rawURL, such as "wss://agent-b.example/ws". It
// follows no redirect. That it succeeds says nothing about who answered; the
// response to the first message does.
//
// The error is fetch.ErrURL for a URL that is not wss, or ws on a loopback
// address (E08-14), fetch.ErrAddress for an address that the fetch.Client does
// not allow, and ErrConnection.
func (c *Client) Dial(ctx context.Context, rawURL string) (*Conn, error) {
	if c == nil || c.agent == nil {
		return nil, ErrConfig
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "wss" && u.Scheme != "ws" || u.User != nil || u.Fragment != "" {
		return nil, fetch.ErrURL // the error of url.Parse repeats the URL
	}
	if err := c.fetch.CheckURL(u); err != nil {
		return nil, err
	}
	h := &handshake{client: c, ctx: ctx, stop: func() bool { return true }}
	ws, resp, err := h.dialer().DialContext(ctx, u.String(), nil)
	if resp != nil {
		_ = resp.Body.Close()
	}
	alive := h.stop()
	if err != nil {
		return nil, connectionError{errors.Join(ctx.Err(), err)}
	}
	// RFC 6455 §4.1 wants this check, which the library does not make.
	if resp.Header["Sec-Websocket-Extensions"] != nil || resp.Header["Sec-Websocket-Protocol"] != nil {
		_ = ws.Close()
		return nil, connectionError{errUnoffered}
	}
	if !alive {
		_ = ws.Close()
		return nil, connectionError{ctx.Err()}
	}
	h.conn.left.Store(math.MaxInt64)
	return &Conn{agent: c.agent, ws: ws, turn: make(chan struct{}, 1)}, nil
}

// handshake is one call of Dial. The dialer of the library ends it when time
// is up, but not when ctx is cancelled, and puts no limit on the header of the
// answer.
type handshake struct {
	client *Client
	ctx    context.Context
	conn   *bounded
	stop   func() bool
}

// dialer offers no extension and no subprotocol, and uses no proxy.
func (h *handshake) dialer() *websocket.Dialer {
	return &websocket.Dialer{NetDialContext: h.dial, NetDialTLSContext: h.dialTLS, HandshakeTimeout: h.client.agent.timeouts.Handshake}
}

func (h *handshake) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := h.client.fetch.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return h.bound(conn), nil
}

func (h *handshake) dialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	conn, err := h.client.fetch.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	t := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: h.client.roots, NextProtos: []string{"http/1.1"}})
	if err := t.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return h.bound(t), nil
}

func (h *handshake) bound(conn net.Conn) net.Conn {
	h.conn = &bounded{Conn: conn}
	h.conn.left.Store(int64(h.client.agent.settings.Limits().MaxHeaderBytes))
	h.stop = context.AfterFunc(h.ctx, func() { _ = conn.Close() })
	return h.conn
}

// bounded is a connection that ends after left more bytes.
type bounded struct {
	net.Conn
	left atomic.Int64
}

func (b *bounded) Read(p []byte) (int, error) {
	left := b.left.Load()
	if left <= 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n, err := b.Conn.Read(p[:min(int64(len(p)), left)])
	b.left.Add(-int64(n))
	return n, err
}

// Conn is one connection. Messages of parallel calls of Send go one after the
// other; use more connections to have more of them under way.
type Conn struct {
	agent *agent
	ws    *websocket.Conn
	turn  chan struct{} // holds an element while a message is under way
	over  atomic.Bool
}

// Send signs m, sends it and returns the verified response of m.Recipient. The
// host sets m.ID; nothing is sent twice.
//
// No error means that the recipient signed the response, not that it did what
// the message asked: look at VerifiedResponse.Outcome, which can also be Failure
// and InternalError.
//
// An error means that there is no response, not that the message was not
// handled. It wraps core.ErrAuthentication when an answer came and failed a
// check. That a peer refused the message looks the same, because a refusal is
// not signed and anyone can have written it; nothing of such an answer is
// returned. Either way, and when ctx ends or the connection fails, the
// connection is closed, because a later answer could not be told from this
// one; Dial another. After wire.ErrMessage or an error of the signer, nothing
// was sent and the connection stays open.
//
// A server may end a connection that is idle; a Server of this package does so
// after its Timeouts.Read. The next Send then returns ErrConnection. Send
// cannot know whether that message was handled, so it does not send it again.
func (c *Conn) Send(ctx context.Context, m wire.Message) (wire.VerifiedResponse, error) {
	var none wire.VerifiedResponse
	if c == nil || c.ws == nil {
		return none, ErrConfig
	}
	select {
	case c.turn <- struct{}{}:
		defer func() { <-c.turn }()
	case <-ctx.Done():
		return none, ctx.Err()
	}
	if c.over.Load() {
		return none, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return none, err
	}
	params, err := wire.NewParams(c.agent.clock)
	if err != nil {
		return none, err
	}
	sent, err := c.agent.signer.SignMessage(ctx, m, params)
	if err != nil {
		return none, err
	}
	data, err := c.exchange(ctx, sent.Bytes())
	if err != nil {
		c.Close()
		return none, err
	}
	resp, err := c.agent.verifier.VerifyResponse(ctx, sent, data)
	if err != nil {
		c.Close()
		return none, err
	}
	return resp, nil
}

func (c *Conn) exchange(ctx context.Context, message []byte) ([]byte, error) {
	stop := context.AfterFunc(ctx, c.Close)
	data, err := []byte(nil), c.agent.write(c.ws, message)
	if err == nil {
		data, err = c.agent.read(c.ws)
	}
	if ended := !stop(); ended && !errors.Is(err, core.ErrAuthentication) {
		return nil, connectionError{errors.Join(ctx.Err(), err)}
	}
	if err == nil {
		return data, nil
	}
	return nil, c.agent.refuse(ctx, err)
}

// Close ends the connection. A Send that is waiting for its answer returns an
// error.
func (c *Conn) Close() {
	if c != nil && c.ws != nil {
		c.over.Store(true)
		_ = c.ws.Close()
	}
}
