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
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// lines is what the default logger wrote.
type lines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lines) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(b)
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// TestPeerPrintsNothing: whatever a peer sends, and when, the default logger of
// the host stays silent (S-04). A peer that sends before the request is the
// case that TestHeldConn checks without a race.
func TestPeerPrintsNothing(t *testing.T) {
	certificate := httptest.NewTLSServer(nil)
	defer certificate.Close()
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	for name, serve := range map[string]func(net.Conn){
		"before the request": func(c net.Conn) { _, _ = io.WriteString(c, "PLANTED\r\n\r\n") },
		"after the response": func(c net.Conn) {
			_, _ = c.Read(make([]byte, 1024))
			_, _ = io.WriteString(c, response+"PLANTED")
			time.Sleep(time.Millisecond)
			_, _ = io.WriteString(c, "PLANTED")
		},
	} {
		for _, secure := range []bool{false, true} {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var served sync.WaitGroup
			served.Go(func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					served.Go(func() {
						defer func() { _ = conn.Close() }()
						if secure {
							conn = tls.Server(conn, certificate.TLS)
						}
						_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
						serve(conn)
						_, _ = io.Copy(io.Discard, conn) // until the client has closed it
					})
				}
			})
			o, scheme := testOptions(), "http"
			if secure {
				o.RootCAs, scheme = certificate.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, "https"
			}
			var printed lines
			log.SetOutput(&printed)
			for _, c := range []*Client{newOperator(t, o), newRegistry(t, RegistryOptions{Options: o, DevelopmentLoopback: true})} {
				for range 25 {
					if resp, err := get(t, c, scheme+"://"+ln.Addr().String()); err == nil {
						if (resp.TLS != nil) != secure || secure && !resp.TLS.HandshakeComplete {
							t.Errorf("%s: %s response with the TLS state %v", name, scheme, resp.TLS)
						}
						readAll(t, resp)
					} else if name == "after the response" {
						t.Fatal(errors.Unwrap(err))
					}
				}
			}
			_ = ln.Close()
			served.Wait()
			log.SetOutput(os.Stderr)
			if s := printed.String(); s != "" {
				t.Errorf("%s, TLS %v: the host's logger wrote %.200q", name, secure, s)
			}
		}
	}
}

// TestHeldConn: nothing is read before the first write or the end of the
// connection.
func TestHeldConn(t *testing.T) {
	for name, tc := range map[string]struct {
		act  func(net.Conn)
		want string
		err  error
	}{
		"write": {func(c net.Conn) { _, _ = c.Write([]byte("request")) }, "early", nil},
		"close": {func(c net.Conn) { _ = c.Close() }, "", io.ErrClosedPipe},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				near, far := net.Pipe()
				defer func() { _ = far.Close() }()
				c := hold(near, nil)
				go func() { _, _ = io.WriteString(far, "early") }()
				go func() { _, _ = far.Read(make([]byte, 16)) }()
				done := false
				var got string
				var err error
				go func() {
					b := make([]byte, 16)
					var n int
					n, err = c.Read(b)
					got, done = string(b[:n]), true
				}()
				synctest.Wait()
				if done {
					t.Fatalf("Read = %q, %v before anything was written", got, err)
				}
				tc.act(c)
				synctest.Wait()
				if !done || got != tc.want || !errors.Is(err, tc.err) {
					t.Errorf("Read = %q, %v (done: %v)", got, err, done)
				}
				_ = c.Close()
			})
		})
	}
}

// TestOneRequestPerConnection: see the documentation of the package.
func TestOneRequestPerConnection(t *testing.T) {
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(ok))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	for _, c := range []*Client{newOperator(t, testOptions()), newRegistry(t, RegistryOptions{Options: testOptions(), DevelopmentLoopback: true})} {
		conns.Store(0)
		for range 5 {
			resp, err := get(t, c, srv.URL)
			if err != nil {
				t.Fatal(errors.Unwrap(err))
			}
			readAll(t, resp)
		}
		if n := conns.Load(); n != 5 {
			t.Errorf("%d connections for 5 requests", n)
		}
	}
}

// TestHandshakeTrace: the trace of the caller sees the handshake.
func TestHandshakeTrace(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(ok))
	defer srv.Close()
	for name, o := range map[string]Options{"trusted": trust(testOptions(), srv), "unknown": testOptions()} {
		var started, done int
		var state tls.ConnectionState
		var failure error
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
			TLSHandshakeStart: func() { started++ },
			TLSHandshakeDone:  func(s tls.ConnectionState, err error) { state, failure, done = s, err, done+1 },
		}), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := newOperator(t, o).RoundTrip(req)
		if err == nil {
			readAll(t, resp)
		}
		if trusted := name == "trusted"; started != 1 || done != 1 || state.HandshakeComplete != trusted || (failure == nil) != trusted || (err == nil) != trusted {
			t.Errorf("%s: %d started, %d done, state %v, %v; RoundTrip: %v", name, started, done, state.HandshakeComplete, failure, err)
		}
	}
}
