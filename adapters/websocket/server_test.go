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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/wire"
)

// TestRoundTrip: both sides get what the other one signed, over one connection
// for several messages, with and without TLS and with either key type.
func TestRoundTrip(t *testing.T) {
	for name, s := range map[string]setup{
		"ws": {}, "wss": {tls: true}, "secp256k1": {alice: k1Key(t, 1), bob: k1Key(t, 2)},
	} {
		t.Run(name, func(t *testing.T) {
			s.handler = func(ctx context.Context, m wire.VerifiedMessage) (wire.Response, error) {
				p := m.Provenance()
				if p.Signer().String() != aliceDID || p.Recipient().String() != bobDID || m.Metadata()["cookie"] != "c" || m.Role() != "user" {
					t.Errorf("message %+v", m)
				}
				return echo(ctx, m)
			}
			w := newWorld(t, s)
			c := w.dial(t)
			for i := range 3 {
				id := fmt.Sprintf("msg-%d", i)
				r, err := c.Send(ctx, message(t, id))
				if err != nil {
					t.Fatal(err)
				}
				if r.Outcome() != wire.Success || string(r.Data()) != "re: hello" || r.MessageID() != id || r.TaskID() != "task" || r.Provenance().Signer().String() != bobDID {
					t.Errorf("response %+v", r)
				}
			}
			w.quiet(t)
			c.Close()
			if _, err := c.Send(ctx, message(t, "late")); !errors.Is(err, ErrClosed) {
				t.Errorf("after Close: %v", err)
			}
			c = w.dial(t)
			w.server.Close()
			if _, err := c.Send(ctx, message(t, "late")); !errors.Is(err, ErrConnection) || err.Error() != ErrConnection.Error() {
				t.Errorf("after the end of the server: %v", err)
			}
			if _, err := c.Send(ctx, message(t, "later")); !errors.Is(err, ErrClosed) {
				t.Errorf("after a failure: %v", err)
			}
		})
	}
}

// peer opens a connection to bob that does what a test wants.
func (w *world) peer(t testing.TB) *websocket.Conn {
	t.Helper()
	c, resp, err := (&websocket.Dialer{HandshakeTimeout: 5 * time.Second}).Dial(w.url, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	return c
}

// refused requires the one answer of 08 §2 and the end of the connection, the
// same for every reason, that the handler did not run, and one event.
func (w *world) refused(t testing.TB, c *websocket.Conn, want obs.Reason) {
	t.Helper()
	kind, body, err := c.ReadMessage()
	if err != nil || kind != websocket.TextMessage || string(body) != wire.FailureBody {
		t.Errorf("answer %d %q %v", kind, body, err)
	}
	var end *websocket.CloseError
	if _, _, err := c.ReadMessage(); !errors.As(err, &end) || end.Code != websocket.ClosePolicyViolation || end.Text != "" {
		t.Errorf("then %v", err)
	}
	if n := w.handled.Swap(0); n != 0 {
		t.Errorf("the handler ran %d times", n)
	}
	one(t, w.got, obs.OutcomeRejected, want)
}

// envelope returns a message of alice that nobody has seen.
func (w *world) envelope(t testing.TB, m wire.Message) wire.SignedMessage {
	t.Helper()
	p, err := wire.NewParams(w.alice.Clock)
	if err != nil {
		t.Fatal(err)
	}
	s, err := wire.NewSigner(w.alice.Self, w.alice.Signer)
	if err != nil {
		t.Fatal(err)
	}
	sm, err := s.SignMessage(ctx, m, p)
	if err != nil {
		t.Fatal(err)
	}
	return sm
}

func send(t testing.TB, c *websocket.Conn, kind int, data []byte) {
	t.Helper()
	if err := c.WriteMessage(kind, data); err != nil {
		t.Fatal(err)
	}
}

func reasonOf(t testing.TB, code string) obs.Reason {
	t.Helper()
	for r := range obs.Reason(255) {
		if r.String() == code {
			return r
		}
	}
	t.Fatalf("no reason %q", code)
	return 0
}

// TestMessageVectors: the server refuses every reject vector of the transport
// suite for a message, with the reason of the vector.
func TestMessageVectors(t *testing.T) {
	data, err := os.ReadFile("../../core/vectors/suites/testdata/transport.json")
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Vectors []struct {
			Name, Mode string
			Input      struct {
				Envelope, Recipient string
				KeyLabel            string `json:"key_label"`
				VerifyAt            int64  `json:"verify_at"`
				Prior               []string
			}
			Output struct{ Code string }
		}
	}
	if err := json.Unmarshal(data, &suite); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, v := range suite.Vectors {
		if v.Mode != "reject" || v.Input.Envelope == "" {
			continue
		}
		ran++
		t.Run(v.Name, func(t *testing.T) {
			seed := sha256.Sum256([]byte(v.Input.KeyLabel))
			sender, err := crypto.NewEd25519Signer(secretOf(seed[:]))
			if err != nil {
				t.Fatal(err)
			}
			w := newWorld(t, setup{server: func(c *Config, _ *ServerOptions) {
				c.Self = parseDID(t, v.Input.Recipient)
				c.Clock.(*clock.Fixed).Set(time.Unix(v.Input.VerifyAt, 0))
			}})
			w.reg.clock.(*clock.Fixed).Set(time.Unix(v.Input.VerifyAt, 0))
			var e struct{ DID string }
			if err := json.Unmarshal([]byte(v.Input.Envelope), &e); err != nil {
				t.Fatal(err)
			}
			w.reg.add(t, e.DID, sender)
			c := w.peer(t)
			for _, p := range v.Input.Prior {
				send(t, c, websocket.TextMessage, []byte(p))
				if _, body, err := c.ReadMessage(); err != nil || !strings.Contains(string(body), `"success":true`) || w.handled.Swap(0) != 1 {
					t.Fatalf("%q %v", body, err)
				}
			}
			send(t, c, websocket.TextMessage, []byte(v.Input.Envelope))
			w.refused(t, c, reasonOf(t, v.Output.Code))
		})
	}
	if ran != 23 {
		t.Errorf("%d vectors, want 23", ran)
	}
}

// TestRefusedMessages: the checks of the binding itself, and those that need
// more than one message.
func TestRefusedMessages(t *testing.T) {
	w := newWorld(t, setup{server: func(_ *Config, o *ServerOptions) { o.Timeouts.Read = 300 * time.Millisecond }})
	good := w.envelope(t, message(t, "good"))
	text := websocket.TextMessage
	for name, c := range map[string]struct {
		send func(*testing.T, *websocket.Conn)
		want obs.Reason
	}{
		"a binary frame":   {func(t *testing.T, c *websocket.Conn) { send(t, c, websocket.BinaryMessage, good.Bytes()) }, obs.ReasonMalformed},
		"an empty message": {func(t *testing.T, c *websocket.Conn) { send(t, c, text, nil) }, obs.ReasonMalformed},
		"1 MiB of nothing": {func(t *testing.T, c *websocket.Conn) { send(t, c, text, bytes.Repeat([]byte(" "), 1<<20)) }, obs.ReasonMalformed},
		"1 MiB + 1":        {func(t *testing.T, c *websocket.Conn) { send(t, c, text, bytes.Repeat([]byte(" "), 1<<20+1)) }, obs.ReasonTooLarge},
		"4 MiB":            {func(t *testing.T, c *websocket.Conn) { send(t, c, text, bytes.Repeat([]byte(" "), 4<<20)) }, obs.ReasonTooLarge},
		"a frame of 1 TiB": {func(t *testing.T, c *websocket.Conn) { // refused after 1 MiB of it
			if _, err := c.NetConn().Write(append([]byte{0x81, 0x80 | 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}, make([]byte, 1<<20+1)...)); err != nil {
				t.Fatal(err)
			}
		}, obs.ReasonTooLarge},
		"a tampered payload": {func(t *testing.T, c *websocket.Conn) {
			send(t, c, text, bytes.Replace(good.Bytes(), []byte(`"payload":"aGVsbG8="`), []byte(`"payload":"aGVsbG9v"`), 1))
		}, obs.ReasonSignature},
		"another agent's DID": {func(t *testing.T, c *websocket.Conn) {
			send(t, c, text, bytes.Replace(good.Bytes(), []byte(aliceDID), []byte(carolDID), 1))
		}, obs.ReasonSignature},
		"half a message": {func(t *testing.T, c *websocket.Conn) { // and the rest never
			if _, err := c.NetConn().Write([]byte{0x81, 0x80 | 100, 0, 0, 0, 0, '{'}); err != nil {
				t.Fatal(err)
			}
		}, obs.ReasonMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			conn := w.peer(t)
			c.send(t, conn)
			w.refused(t, conn, c.want)
		})
	}
	t.Run("a replay on another connection", func(t *testing.T) {
		first := w.peer(t)
		send(t, first, text, good.Bytes())
		if _, body, err := first.ReadMessage(); err != nil || string(body) == wire.FailureBody || w.handled.Swap(0) != 1 {
			t.Fatalf("%q %v", body, err)
		}
		second := w.peer(t)
		send(t, second, text, good.Bytes())
		w.refused(t, second, obs.ReasonReplay)
	})
	t.Run("a message in two frames", func(t *testing.T) {
		c := w.peer(t)
		part, err := c.NextWriter(text)
		if err != nil {
			t.Fatal(err)
		}
		data := w.envelope(t, message(t, "parts")).Bytes()
		for _, b := range [][]byte{data[:100], data[100:]} {
			if _, err := part.Write(b); err != nil {
				t.Fatal(err)
			}
		}
		if err := part.Close(); err != nil {
			t.Fatal(err)
		}
		if _, body, err := c.ReadMessage(); err != nil || string(body) == wire.FailureBody || w.handled.Swap(0) != 1 {
			t.Fatalf("%q %v", body, err)
		}
		w.quiet(t)
	})
	// Nothing is refused, and nothing reported, when no message has begun.
	for name, bad := range map[string][]byte{"silence": nil, "an unmasked frame": {0x81, 0x01, '{'}, "a reserved bit": {0xC1, 0x81, 0, 0, 0, 0, '{'}} {
		t.Run(name, func(t *testing.T) {
			c := w.peer(t)
			if _, err := c.NetConn().Write(bad); err != nil {
				t.Fatal(err)
			}
			if _, body, err := c.ReadMessage(); err == nil {
				t.Errorf("answer %q", body)
			}
			w.quiet(t)
		})
	}
}

// TestHandlerFailures: what the application does wrong reaches the peer only as
// a signed "internal error", or as the end of the connection.
func TestHandlerFailures(t *testing.T) {
	const text = "password of the database"
	stop := &atomic.Bool{}
	for name, c := range map[string]struct {
		s       setup
		outcome wire.Outcome // zero for no answer
		events  int
	}{
		"an error": {setup{handler: func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
			return wire.Response{Outcome: wire.Success, Data: []byte(text)}, errors.New(text)
		}}, wire.InternalError, 0},
		"no": {setup{handler: func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
			return wire.Response{Outcome: wire.Failure, Data: []byte("no")}, nil
		}}, wire.Failure, 0},
		"too much data": {setup{handler: func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
			return wire.Response{Outcome: wire.Success, Data: bytes.Repeat([]byte(text), 1<<16)}, nil
		}}, wire.InternalError, 1},
		"the signature fails": {setup{server: func(c *Config, _ *ServerOptions) { c.Signer = failing{c.Signer, crypto.PurposeWireResponse} }}, 0, 1},
		"the clock fails": {setup{server: func(c *Config, _ *ServerOptions) { c.Clock = stopping{c.Clock, stop} },
			handler: func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
				stop.Store(true)
				return wire.Response{Outcome: wire.Success}, nil
			}}, 0, 1},
		"a panic": {setup{handler: func(context.Context, wire.VerifiedMessage) (wire.Response, error) { panic(http.ErrAbortHandler) }}, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, c.s)
			conn, start := w.dial(t), time.Now()
			r, err := conn.Send(ctx, message(t, "m"))
			soon(t, start)
			if c.outcome != 0 {
				if err != nil || r.Outcome() != c.outcome || strings.Contains(string(r.Data()), text) {
					t.Errorf("%v %q %v", r.Outcome(), r.Data(), err)
				}
			} else if !errors.Is(err, ErrConnection) || errors.Is(err, core.ErrAuthentication) {
				t.Errorf("%v %v", r, err)
			}
			if w.handled.Load() != 1 {
				t.Error("the handler did not run once")
			}
			ev := w.got.take()
			if len(ev) != c.events || c.events == 1 && ev[0].Outcome != obs.OutcomeDiagnostic {
				t.Errorf("events %+v", ev)
			}
		})
	}
	t.Run("not accepted", func(t *testing.T) { // the handler reports it itself
		w := newWorld(t, setup{handler: func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
			return wire.Response{Outcome: wire.Success, Data: []byte(text)}, fmt.Errorf("ts: %w", wire.ErrNotAccepted)
		}})
		c := w.peer(t)
		send(t, c, websocket.TextMessage, w.envelope(t, message(t, "m")).Bytes())
		if _, body, err := c.ReadMessage(); err != nil || string(body) != wire.FailureBody {
			t.Errorf("%q %v", body, err)
		}
		w.quiet(t)
	})
}

type stopping struct {
	clock.Clock
	stop *atomic.Bool
}

func (c stopping) Now() (t time.Time, err error) {
	if c.stop.Load() {
		return t, errors.New("no time")
	}
	return c.Clock.Now()
}

// TestPrecheck: the check of a cookie sees the unverified message before
// anything is resolved, and its error does not reach the peer (04 §7).
func TestPrecheck(t *testing.T) {
	w := newWorld(t, setup{server: func(_ *Config, o *ServerOptions) {
		o.Precheck = func(_ context.Context, p wire.Parsed) error {
			switch v, _ := p.Metadata("cookie"); v {
			case "c":
				return nil
			case "rejection":
				return core.Reject(obs.ReasonIdentifier, obs.Known("the context id is not a ctxID"))
			}
			return errors.New("no cookie: secret text")
		}
	}})
	all := []obs.Event{}
	for cookie, want := range map[string]obs.Reason{"x": obs.ReasonCookie, "rejection": obs.ReasonIdentifier} {
		m := message(t, "m")
		m.Metadata["cookie"] = cookie
		c := w.peer(t)
		send(t, c, websocket.TextMessage, w.envelope(t, m).Bytes())
		if _, body, err := c.ReadMessage(); err != nil || string(body) != wire.FailureBody {
			t.Errorf("%q %v", body, err)
		}
		ev := w.got.take()
		if len(ev) != 1 || ev[0].Reason != want || !strings.Contains(fmt.Sprint(ev[0].Subject), aliceDID) || fmt.Sprint(ev[0].MessageID) == "" {
			t.Errorf("events %+v, want one with %v", ev, want)
		}
		all = append(all, ev...)
	}
	if strings.Contains(fmt.Sprintf("%+v", all), "secret") {
		t.Errorf("events %+v", all)
	}
	if n := w.reg.count(); n != 0 {
		t.Errorf("%d resolutions", n)
	}
	c := w.peer(t)
	send(t, c, websocket.TextMessage, []byte("{"))
	w.refused(t, c, obs.ReasonMalformed)
	if _, err := w.dial(t).Send(ctx, message(t, "m")); err != nil {
		t.Error(err)
	}
	w.quiet(t)
}

// TestServerClose: Close ends the connections and the context of a running
// handler, and a closed or zero Server opens none.
func TestServerClose(t *testing.T) {
	running, returned := make(chan struct{}), make(chan struct{})
	w := newWorld(t, setup{handler: func(ctx context.Context, _ wire.VerifiedMessage) (wire.Response, error) {
		close(running)
		<-ctx.Done()
		close(returned)
		return wire.Response{Outcome: wire.Success}, nil
	}})
	idle, busy := w.peer(t), w.dial(t)
	done := make(chan error)
	go func() {
		_, err := busy.Send(ctx, message(t, "m"))
		done <- err
	}()
	<-running
	start := time.Now()
	w.server.Close()
	if err := <-done; !errors.Is(err, ErrConnection) {
		t.Errorf("busy: %v", err)
	}
	if _, _, err := idle.ReadMessage(); err == nil {
		t.Error("idle: a message")
	}
	soon(t, start)
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Error("the handler still runs")
	}
	if _, err := w.client.Dial(ctx, w.url); !errors.Is(err, ErrConnection) {
		t.Errorf("a new connection: %v", err)
	}
	(*Server)(nil).Close()
	for _, s := range []*Server{nil, {}} {
		s.Close()
		rec := httptest.NewRecorder()
		if s.ServeHTTP(rec, httptest.NewRequest("GET", "/ws", nil)); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("status %d", rec.Code)
		}
	}
}

// TestCloseInMessage: a message that Close cuts off is no refusal.
func TestCloseInMessage(t *testing.T) {
	w := newWorld(t, setup{})
	done := make(chan struct{})
	w.answerWith(func(rw http.ResponseWriter, r *http.Request) {
		defer close(done)
		w.server.ServeHTTP(rw, r)
	})
	c := w.peer(t)
	if _, err := c.NetConn().Write([]byte{0x81, 0x80 | 100, 1, 2, 3, 4, 'x'}); err != nil { // a text frame of 100 bytes
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // for the server to read it
	w.server.Close()
	<-done
	w.quiet(t)
}

// TestRequestContextEnds: the context of the request can end while the connection
// goes on, for example behind a handler that bounds the time. A refused message
// is still answered and reported.
func TestRequestContextEnds(t *testing.T) {
	for name, tc := range map[string]struct {
		kind int
		data []byte
		want obs.Reason
	}{
		"a binary frame": {websocket.BinaryMessage, []byte("x"), obs.ReasonMalformed},
		"1 MiB + 1":      {websocket.TextMessage, bytes.Repeat([]byte(" "), 1<<20+1), obs.ReasonTooLarge},
		"no JSON":        {websocket.TextMessage, []byte("{"), obs.ReasonMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, setup{})
			w.answerWith(func(rw http.ResponseWriter, r *http.Request) {
				ended, cancel := context.WithCancel(r.Context())
				cancel()
				w.server.ServeHTTP(rw, r.WithContext(ended))
			})
			c := w.peer(t)
			send(t, c, tc.kind, tc.data)
			w.refused(t, c, tc.want)
		})
	}
}

// TestNoCompression: the server takes no extension and no subprotocol that a
// peer offers. A compressed message could be small and exceed the limit.
func TestNoCompression(t *testing.T) {
	w := newWorld(t, setup{})
	c, resp, err := (&websocket.Dialer{EnableCompression: true, Subprotocols: []string{"x"}}).Dial(w.url, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	_ = c.Close()
	if h := resp.Header; h["Sec-Websocket-Extensions"] != nil || h["Sec-Websocket-Protocol"] != nil {
		t.Errorf("answer %v", h)
	}
}

// TestHandshakeRequests: what is no WebSocket request, or comes from a page of
// another origin, reaches nothing.
func TestHandshakeRequests(t *testing.T) {
	w := newWorld(t, setup{})
	for name, c := range map[string]struct {
		header http.Header
		status int
	}{
		"a plain request": {nil, http.StatusBadRequest},
		"a page of another origin": {http.Header{"Connection": {"upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"},
			"Sec-Websocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="}, "Origin": {"https://evil.example"}}, http.StatusForbidden},
	} {
		req, err := http.NewRequestWithContext(ctx, "GET", "http://"+w.addr+"/ws", nil)
		if err != nil {
			t.Fatal(err)
		}
		if c.header != nil {
			req.Header = c.header
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != c.status {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
	w.quiet(t)
}

// TestPrintsNothing: neither side writes to the output of the process, whatever
// it receives.
func TestPrintsNothing(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	out, errOut := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = f, f
	defer func() { os.Stdout, os.Stderr = out, errOut }()
	w := newWorld(t, setup{})
	if _, err := w.dial(t).Send(ctx, message(t, "m")); err != nil || w.handled.Swap(0) != 1 {
		t.Error(err)
	}
	c := w.peer(t)
	send(t, c, websocket.TextMessage, []byte("{"))
	w.refused(t, c, obs.ReasonMalformed)
	w.answerWith(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusTeapot) })
	if _, err := w.client.Dial(ctx, w.url); err == nil {
		t.Error("no error")
	}
	if n, err := f.Seek(0, io.SeekCurrent); n != 0 || err != nil {
		t.Errorf("%d bytes were written", n)
	}
}

func TestServerConfig(t *testing.T) {
	reg := &registry{clock: clock.NewFixed(t0()), recs: map[string]did.Record{}}
	good, _ := config(t, bobDID, edKey(t, 2), reg, core.DefaultLimits())
	o := ServerOptions{Handler: echo, Timeouts: DefaultTimeouts()}
	s, err := NewServer(good, o)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s.upgrader.HandshakeTimeout != o.Timeouts.Handshake {
		t.Error("the handshake has no timeout")
	}
	for name, change := range map[string]func(*Config, *ServerOptions){
		"no clock":             func(c *Config, _ *ServerOptions) { c.Clock = nil },
		"no settings":          func(c *Config, _ *ServerOptions) { c.Settings = core.Settings{} },
		"no store":             func(c *Config, _ *ServerOptions) { c.Store = nil },
		"no resolver":          func(c *Config, _ *ServerOptions) { c.Resolver = nil },
		"no DID":               func(c *Config, _ *ServerOptions) { c.Self = did.DID{} },
		"no signer":            func(c *Config, _ *ServerOptions) { c.Signer = nil },
		"no handler":           func(_ *Config, o *ServerOptions) { o.Handler = nil },
		"no handshake timeout": func(_ *Config, o *ServerOptions) { o.Timeouts.Handshake = 0 },
		"no read timeout":      func(_ *Config, o *ServerOptions) { o.Timeouts.Read = 0 },
		"no write timeout":     func(_ *Config, o *ServerOptions) { o.Timeouts.Write = -1 },
		"an unknown Plaintext": func(_ *Config, o *ServerOptions) { o.Plaintext = httpwire.PlaintextBehindProxy + 1 },
	} {
		c, o := good, o
		change(&c, &o)
		if s, err := NewServer(c, o); s != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestWriteTimeout: a peer that does not take the answer does not hold the
// server.
func TestWriteTimeout(t *testing.T) {
	w := newWorld(t, setup{server: func(_ *Config, o *ServerOptions) { o.Timeouts.Write = 200 * time.Millisecond },
		handler: func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
			return wire.Response{Outcome: wire.Success, Data: make([]byte, 700<<10)}, nil
		}})
	served := make(chan struct{})
	w.answerWith(func(rw http.ResponseWriter, r *http.Request) {
		w.server.ServeHTTP(rw, r)
		close(served)
	})
	c := w.peer(t)
	if tcp, ok := c.NetConn().(*net.TCPConn); ok {
		_ = tcp.SetReadBuffer(4 << 10)
	}
	for i := range 16 { // more than the buffers of the connection hold
		if c.WriteMessage(websocket.TextMessage, w.envelope(t, message(t, fmt.Sprint(i))).Bytes()) != nil {
			break
		}
	}
	ended(t, served)
}

func ended(t testing.TB, served <-chan struct{}) {
	t.Helper()
	select {
	case <-served:
	case <-time.After(3 * time.Second):
		t.Error("the server still waits")
	}
}

// TestLinger: after a refusal the server does not wait long for a peer that
// does not end the connection.
func TestLinger(t *testing.T) {
	w := newWorld(t, setup{})
	served := make(chan struct{})
	w.answerWith(func(rw http.ResponseWriter, r *http.Request) {
		w.server.ServeHTTP(rw, r)
		close(served)
	})
	send(t, w.peer(t), websocket.TextMessage, []byte("{"))
	ended(t, served)
	one(t, w.got, obs.OutcomeRejected, obs.ReasonMalformed)
}
