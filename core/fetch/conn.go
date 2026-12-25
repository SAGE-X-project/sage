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
	"net"
	"net/http/httptrace"
	"sync"
)

// heldConn is a connection for one request, on which nothing is read before
// something was written. net/http prints what a peer sends while no request
// waits for it to the default logger of package log, which belongs to the host.
type heldConn struct {
	net.Conn
	state *tls.ConnectionState // nil without TLS
	begin func()               // lets Read go on
	begun <-chan struct{}
}

func hold(conn net.Conn, state *tls.ConnectionState) *heldConn {
	begun := make(chan struct{})
	return &heldConn{Conn: conn, state: state, begun: begun, begin: sync.OnceFunc(func() { close(begun) })}
}

func (c *heldConn) Read(b []byte) (int, error) {
	<-c.begun
	return c.Conn.Read(b)
}

func (c *heldConn) Write(b []byte) (int, error) {
	c.begin()
	return c.Conn.Write(b)
}

func (c *heldConn) Close() error {
	err := c.Conn.Close()
	c.begin() // Read returns the error of a closed connection
	return err
}

func (c *Client) dialPlain(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := c.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return hold(conn, nil), nil
}

func (c *Client) dialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	conn, err := c.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.options.ConnectTimeout)
	defer cancel()
	secure := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.options.RootCAs, ServerName: host})
	trace := httptrace.ContextClientTrace(ctx) // net/http reports only a handshake of its own
	if trace != nil && trace.TLSHandshakeStart != nil {
		trace.TLSHandshakeStart()
	}
	err = secure.HandshakeContext(ctx)
	state := secure.ConnectionState()
	if trace != nil && trace.TLSHandshakeDone != nil {
		trace.TLSHandshakeDone(state, err)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return hold(secure, &state), nil
}
