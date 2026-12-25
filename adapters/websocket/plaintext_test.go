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
	"errors"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/obs"
)

// TestPlaintext: a connection without TLS is refused before it is a WebSocket,
// unless it is within the machine or the host says that a proxy ends TLS. No
// header counts (E08-14).
func TestPlaintext(t *testing.T) {
	outside := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 80}
	for name, c := range map[string]struct {
		plaintext httpwire.Plaintext
		outside   bool
		ok        bool
	}{
		"by default":                       {httpwire.PlaintextRefused, false, false},
		"loopback":                         {httpwire.PlaintextLoopback, false, true},
		"another machine":                  {httpwire.PlaintextLoopback, true, false},
		"another machine, behind a proxy":  {httpwire.PlaintextBehindProxy, true, true},
		"another machine, nothing allowed": {httpwire.PlaintextRefused, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, setup{server: func(_ *Config, o *ServerOptions) { o.Plaintext = c.plaintext }})
			w.answerWith(func(rw http.ResponseWriter, r *http.Request) {
				r.Header.Set("X-Forwarded-Proto", "https")
				if c.outside {
					r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, outside))
					r.RemoteAddr = "192.0.2.9:5000"
				}
				w.server.ServeHTTP(rw, r)
			})
			conn, err := w.client.Dial(ctx, w.url)
			if !c.ok {
				if !errors.Is(err, ErrConnection) || w.handled.Load() != 0 {
					t.Errorf("%v", err)
				}
				if ev := w.got.take(); len(ev) != 1 || ev[0].Outcome != obs.OutcomeRejected || ev[0].Reason != obs.ReasonPlaintext || ev[0].Stage != obs.StageRead {
					t.Errorf("events %+v", ev)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Send(ctx, message(t, "msg-1")); err != nil {
				t.Error(err)
			}
			w.quiet(t)
		})
	}
}

// TestPlaintextStatus: the refusal is one HTTP error, as for a page of another
// origin, and nothing after it.
func TestPlaintextStatus(t *testing.T) {
	w := newWorld(t, setup{server: func(_ *Config, o *ServerOptions) { o.Plaintext = httpwire.PlaintextRefused }})
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+w.addr+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || string(body) != "Forbidden\n" || err != nil {
		t.Errorf("status %d, %q, %v", resp.StatusCode, body, err)
	}
}

// TestClientNeedsTLS: a client that is not allowed to use loopback addresses
// does not connect to one, with or without TLS.
func TestClientNeedsTLS(t *testing.T) {
	w := newWorld(t, setup{})
	reached := false
	w.answerWith(func(http.ResponseWriter, *http.Request) { reached = true })
	f, err := fetch.NewRegistry(fetch.RegistryOptions{Options: fetch.DefaultOptions()})
	if err != nil {
		t.Fatal(err)
	}
	alice, _ := config(t, aliceDID, edKey(t, 1), w.reg, w.carol.Settings.Limits())
	c, err := NewClient(alice, f, ClientOptions{Timeouts: short()})
	if err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{w.url, "wss://" + w.addr + "/ws", "ws://localhost:1/ws"} {
		if conn, err := c.Dial(ctx, url); conn != nil || !errors.Is(err, fetch.ErrAddress) {
			t.Errorf("%s: %v", url, err)
		}
	}
	if reached {
		t.Error("the client connected")
	}
}
