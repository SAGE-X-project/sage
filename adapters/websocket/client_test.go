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
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/wire"
)

// fake answers every message on a connection with what reply makes of it.
func fake(t testing.TB, reply func(conn *websocket.Conn, request []byte)) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(rw, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = c.Close() }()
		for {
			_, data, err := c.ReadMessage()
			if err != nil {
				return
			}
			reply(c, data)
		}
	}
}

// signedText signs the JSON object o, whose values need no escape, under label.
func signedText(t testing.TB, k crypto.Signer, label string, o map[string]any) []byte {
	t.Helper()
	delete(o, "signature")
	in, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := k.Sign(ctx, crypto.PurposeWireResponse, append([]byte(label), in...))
	if err != nil {
		t.Fatal(err)
	}
	o["signature"] = base64.StdEncoding.EncodeToString(sig.Bytes())
	out, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestRefusedResponses: a response that the recipient did not sign for this
// very message is an error without its content, with one event, and ends the
// connection. The changes are those of the reject vectors for a response.
func TestRefusedResponses(t *testing.T) {
	set := func(name string, v any) func([]byte) []byte {
		return func(b []byte) []byte {
			o := object(t, b)
			o[name] = v
			out, err := json.Marshal(o)
			if err != nil {
				t.Error(err)
			}
			return out
		}
	}
	resigned := func(k crypto.Signer, label string, change func(map[string]any)) func([]byte) []byte {
		return func(b []byte) []byte {
			o := object(t, b)
			change(o)
			return signedText(t, k, label, o)
		}
	}
	none := func(map[string]any) {}
	for name, c := range map[string]struct {
		kind   int
		change func([]byte) []byte // nil for the answer to an earlier message
		want   obs.Reason          // unknown to accept
	}{
		"unchanged":           {change: func(b []byte) []byte { return b }},
		"signed again":        {change: resigned(edKey(t, 2), wire.ResponseLabel, none)},
		"changed success":     {change: set("success", false), want: obs.ReasonSignature},
		"changed data":        {change: set("data", "bm8="), want: obs.ReasonSignature},
		"changed task id":     {change: set("task_id", "task-9"), want: obs.ReasonSignature},
		"changed error":       {change: set("error", "internal error"), want: obs.ReasonMalformed},
		"the request label":   {change: resigned(edKey(t, 2), wire.RequestLabel, none), want: obs.ReasonSignature},
		"another hash":        {change: resigned(edKey(t, 2), wire.ResponseLabel, func(o map[string]any) { o["request_hash"] = strings.Repeat("A", 43) }), want: obs.ReasonPeerMismatch},
		"another message id":  {change: resigned(edKey(t, 2), wire.ResponseLabel, func(o map[string]any) { o["message_id"] = "other" }), want: obs.ReasonPeerMismatch},
		"another agent":       {change: resigned(edKey(t, 3), wire.ResponseLabel, func(o map[string]any) { o["did"] = carolDID }), want: obs.ReasonPeerMismatch},
		"an unsigned success": {change: func([]byte) []byte { return []byte(`{"success":true,"message_id":"m","data":"eWVz"}`) }, want: obs.ReasonSignature},
		"the failure body":    {change: func([]byte) []byte { return []byte(wire.FailureBody) }, want: obs.ReasonSignature},
		"an earlier answer":   {want: obs.ReasonPeerMismatch},
		"a binary frame":      {kind: websocket.BinaryMessage, change: func(b []byte) []byte { return b }, want: obs.ReasonMalformed},
		"1 MiB of nothing":    {change: func([]byte) []byte { return bytes.Repeat([]byte(" "), 1<<20) }, want: obs.ReasonMalformed},
		"1 MiB + 1":           {change: func([]byte) []byte { return bytes.Repeat([]byte(" "), 1<<20+1) }, want: obs.ReasonTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, setup{})
			first := w.envelope(t, message(t, "m"))
			earlier, err := w.server.responder.Respond(ctx, first.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			w.answerWith(fake(t, func(conn *websocket.Conn, req []byte) {
				a, err := w.server.responder.Respond(ctx, req)
				if err != nil {
					t.Error(err)
				}
				answer := earlier.Bytes()
				if c.change != nil {
					answer = c.change(a.Bytes())
				}
				_ = conn.WriteMessage(max(c.kind, websocket.TextMessage), answer)
			}))
			conn := w.dial(t)
			r, err := conn.Send(ctx, message(t, "m"))
			if c.want == obs.ReasonUnknown {
				if err != nil || string(r.Data()) != "re: hello" {
					t.Errorf("%q %v", r.Data(), err)
				}
				w.quiet(t)
				return
			}
			if !errors.Is(err, core.ErrAuthentication) || err.Error() != core.AuthenticationFailedText || r.Valid() || r.Data() != nil {
				t.Errorf("%+v %v", r, err)
			}
			one(t, w.sent, obs.OutcomeRejected, c.want)
			if _, err := conn.Send(ctx, message(t, "n")); !errors.Is(err, ErrClosed) {
				t.Errorf("the connection goes on: %v", err)
			}
		})
	}
}

func object(t testing.TB, b []byte) map[string]any {
	t.Helper()
	var o map[string]any
	if err := json.Unmarshal(b, &o); err != nil {
		t.Error(err)
	}
	return o
}

// TestRefusedByPeer: a refusal of bob is an error, because anyone could have
// written it.
func TestRefusedByPeer(t *testing.T) {
	w := newWorld(t, setup{})
	c := w.dial(t)
	w.bobClock.Advance(time.Hour)
	w.reg.clock.(*clock.Fixed).Advance(time.Hour)
	if _, err := c.Send(ctx, message(t, "m")); !errors.Is(err, core.ErrAuthentication) {
		t.Errorf("%v", err)
	}
	one(t, w.got, obs.OutcomeRejected, obs.ReasonStale)
	if len(w.sent.take()) != 1 || w.handled.Load() != 0 {
		t.Error("alice reported another number of events than one, or the handler ran")
	}
}

// TestDialErrors: where a client may connect is decided before it connects, no
// answer but a proper one opens a connection, and no error names an address or
// repeats what the peer sent.
func TestDialErrors(t *testing.T) {
	w := newWorld(t, setup{client: func(_ *Config, o *ClientOptions) { o.Timeouts.Handshake = 400 * time.Millisecond }})
	if _, err := w.client.Dial(ctx, w.url); err != nil {
		t.Fatal(err)
	}
	for url, want := range map[string]error{
		"ws://agent-b.example/ws":          fetch.ErrURL,
		"ws://192.0.2.1/ws":                fetch.ErrAddress,
		"wss://10.0.0.1/ws":                fetch.ErrAddress,
		"wss://169.254.169.254/ws":         fetch.ErrAddress,
		"http://" + w.addr + "/ws":         fetch.ErrURL,
		"https://" + w.addr + "/ws":        fetch.ErrURL,
		"ws://user:secret@" + w.addr + "/": fetch.ErrURL,
		"ws://" + w.addr + "/ws#secret":    fetch.ErrURL,
		"ws://" + w.addr + "/%zz secret":   fetch.ErrURL,
		"":                                 fetch.ErrURL,
		"wss://" + w.addr + "/ws":          ErrConnection, // bob speaks no TLS
		"ws://127.0.0.1:1/ws":              ErrConnection,
	} {
		if c, err := w.client.Dial(ctx, url); c != nil || !errors.Is(err, want) || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("%s: %v", url, err)
		}
	}
	release := make(chan struct{})
	defer close(release)
	wait := func(r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}
	hijack := func(rw http.ResponseWriter, write func(net.Conn)) {
		conn, _, err := http.NewResponseController(rw).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close() }()
		write(conn)
	}
	for name, h := range map[string]http.HandlerFunc{
		"an error page": func(rw http.ResponseWriter, _ *http.Request) { http.Error(rw, "secret", http.StatusForbidden) },
		"a redirect":    func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, w.url, http.StatusFound) },
		"no accept key": func(rw http.ResponseWriter, _ *http.Request) {
			hijack(rw, func(c net.Conn) {
				fmt.Fprint(c, "HTTP/1.1 101 secret\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			})
		},
		"silence": func(_ http.ResponseWriter, r *http.Request) { wait(r) },
		"a header without end": func(rw http.ResponseWriter, _ *http.Request) {
			hijack(rw, func(c net.Conn) {
				n, _ := fmt.Fprint(c, "HTTP/1.1 101 x\r\n")
				line := []byte("X-A: " + strings.Repeat("a", 1000) + "\r\n")
				for err := error(nil); err == nil && n < 8<<20; {
					var k int
					k, err = c.Write(line)
					n += k
				}
				if n >= 8<<20 {
					t.Error("alice read 8 MiB of header")
				}
			})
		},
	} {
		w.answerWith(h)
		start := time.Now()
		if c, err := w.client.Dial(ctx, w.url); c != nil || !errors.Is(err, ErrConnection) || err.Error() != ErrConnection.Error() {
			t.Errorf("%s: %v", name, err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: %v", name, d)
		}
	}
	w.quiet(t)
}

// TestUnoffered: the client offers no extension and no subprotocol, and takes
// none. A server that switches compression on could send any amount of data in a
// small message, and could read messages that are over the limit.
func TestUnoffered(t *testing.T) {
	w := newWorld(t, setup{})
	for name, value := range map[string]string{
		"Sec-Websocket-Extensions": "permessage-deflate; server_no_context_takeover; client_no_context_takeover",
		"Sec-Websocket-Protocol":   "x",
	} {
		ended := make(chan error, 1)
		w.answerWith(func(rw http.ResponseWriter, r *http.Request) {
			if h := r.Header; h["Sec-Websocket-Extensions"] != nil || h["Sec-Websocket-Protocol"] != nil {
				t.Errorf("the client offers %v", h)
			}
			r.Header.Set(name, value)
			c, err := (&websocket.Upgrader{EnableCompression: true, Subprotocols: []string{"x"}}).Upgrade(rw, r, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = c.Close() }()
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _, err = c.ReadMessage()
			ended <- err
		})
		if c, err := w.client.Dial(ctx, w.url); c != nil || !errors.Is(err, ErrConnection) || !errors.Is(err, errUnoffered) {
			t.Errorf("%s: %v", name, err)
		}
		var timeout net.Error
		if err := <-ended; err == nil || errors.As(err, &timeout) && timeout.Timeout() {
			t.Errorf("%s: the connection stays open: %v", name, err)
		}
	}
}

// TestDialer: every connection goes through the policy of the fetch.Client,
// which looks at the address that a name has, and through no proxy.
func TestDialer(t *testing.T) {
	w := newWorld(t, setup{})
	f, err := fetch.NewRegistry(fetch.RegistryOptions{Options: fetch.DefaultOptions()})
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(w.alice, f, ClientOptions{Timeouts: short()})
	if err != nil {
		t.Fatal(err)
	}
	d := (&handshake{client: c, ctx: ctx}).dialer()
	if d.Proxy != nil {
		t.Error("the client uses a proxy")
	}
	for i, dial := range []func(context.Context, string, string) (net.Conn, error){d.NetDialContext, d.NetDialTLSContext} {
		if conn, err := dial(ctx, "tcp", w.addr); conn != nil || !errors.Is(err, fetch.ErrAddress) {
			t.Errorf("%d: %v", i, err)
		}
	}
}

// TestHeaderLimit: the header of the answer has the limit of the settings, and
// the messages after it do not count.
func TestHeaderLimit(t *testing.T) {
	w := newWorld(t, setup{tls: true})
	padded := func(n int) http.HandlerFunc {
		return func(rw http.ResponseWriter, r *http.Request) {
			up := websocket.Upgrader{}
			c, err := up.Upgrade(rw, r, http.Header{"X-Pad": {strings.Repeat("a", n)}})
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			for {
				_, data, err := c.ReadMessage()
				if err != nil {
					return
				}
				a, err := w.server.responder.Respond(ctx, data)
				if err != nil {
					t.Error(err)
				}
				_ = c.WriteMessage(websocket.TextMessage, a.Bytes())
			}
		}
	}
	w.answerWith(padded(60 << 10))
	c := w.dial(t)
	for i := range 3 {
		m := message(t, fmt.Sprint(i))
		m.Payload = bytes.Repeat([]byte("x"), 100<<10)
		if _, err := c.Send(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	w.answerWith(padded(70 << 10))
	if _, err := w.client.Dial(ctx, w.url); !errors.Is(err, ErrConnection) {
		t.Errorf("%v", err)
	}
}

// TestTLS: the certificate must be for the host and of a known authority.
func TestTLS(t *testing.T) {
	w := newWorld(t, setup{tls: true, client: func(_ *Config, o *ClientOptions) { o.RootCAs = nil }})
	if _, err := w.client.Dial(ctx, w.url); !errors.Is(err, ErrConnection) || !isCertificateError(err) {
		t.Errorf("%v", err)
	}
	pool := x509.NewCertPool()
	w = newWorld(t, setup{tls: true, client: func(_ *Config, o *ClientOptions) { o.RootCAs = pool }})
	pool.AddCert(w.cert) // too late
	if _, err := w.client.Dial(ctx, w.url); !errors.Is(err, ErrConnection) || !isCertificateError(err) {
		t.Errorf("%v", err)
	}
	w = newWorld(t, setup{tls: true})
	w.dial(t)
	if _, err := w.client.Dial(ctx, strings.Replace(w.url, "127.0.0.1", "localhost", 1)); !errors.Is(err, ErrConnection) || !isCertificateError(err) {
		t.Errorf("a certificate for another host: %v", err)
	}
}

// TestTLSFailures: the client takes no version of TLS before 1.2, and leaves no
// connection open when the handshake fails.
func TestTLSFailures(t *testing.T) {
	w := newWorld(t, setup{tls: true})
	old := httptest.NewUnstartedServer(w.server)
	old.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	old.Config.ErrorLog = log.New(io.Discard, "", 0)
	old.StartTLS()
	defer old.Close()
	if _, err := w.client.Dial(ctx, "wss://"+old.Listener.Addr().String()+"/ws"); !errors.Is(err, ErrConnection) || !strings.Contains(fmt.Sprint(cause(err)), "protocol version") {
		t.Errorf("TLS 1.1: %v", cause(err))
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	ended := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			ended <- err
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "HTTP/1.1 400 no TLS\r\n\r\n")
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = io.Copy(io.Discard, conn)
		ended <- err
	}()
	if _, err := w.client.Dial(ctx, "wss://"+l.Addr().String()+"/ws"); !errors.Is(err, ErrConnection) {
		t.Errorf("no TLS: %v", err)
	}
	var timeout net.Error
	if err := <-ended; errors.As(err, &timeout) && timeout.Timeout() {
		t.Error("the connection stays open")
	}
}

// cause returns what an ErrConnection hides.
func cause(err error) error {
	var e connectionError
	if errors.As(err, &e) {
		return e.cause
	}
	return nil
}

func isCertificateError(err error) bool {
	var e *tls.CertificateVerificationError
	return errors.As(err, &e)
}

// TestSendContext: a cancelled call leaves no answer behind for the next one,
// and does not end a connection on which nothing was sent.
func TestSendContext(t *testing.T) {
	entered, release := make(chan struct{}, 8), make(chan struct{})
	w := newWorld(t, setup{handler: func(ctx context.Context, m wire.VerifiedMessage) (wire.Response, error) {
		entered <- struct{}{}
		<-release
		return echo(ctx, m)
	}})
	c := w.dial(t)
	dead, cancel := context.WithCancel(ctx)
	cancel()
	for range 32 { // the choice between a free turn and a dead context is random
		if _, err := c.Send(dead, message(t, "a")); !errors.Is(err, context.Canceled) || errors.Is(err, ErrConnection) {
			t.Fatalf("%v", err)
		}
	}
	if _, err := c.Send(ctx, wire.Message{}); !errors.Is(err, wire.ErrMessage) {
		t.Errorf("%v", err)
	}
	result := make(chan error, 2)
	waiting, stop := context.WithCancel(ctx)
	go func() { _, err := c.Send(ctx, message(t, "b")); result <- err }()
	<-entered
	go func() { _, err := c.Send(waiting, message(t, "c")); result <- err }()
	time.Sleep(20 * time.Millisecond)
	stop()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Errorf("waiting for its turn: %v", err)
	}
	release <- struct{}{}
	if err := <-result; err != nil {
		t.Errorf("the message under way: %v", err)
	}
	during, cancelDuring := context.WithCancel(ctx)
	go func() { _, err := c.Send(during, message(t, "d")); result <- err }()
	<-entered
	start := time.Now()
	cancelDuring()
	if err := <-result; !errors.Is(err, context.Canceled) || !errors.Is(err, ErrConnection) {
		t.Errorf("under way: %v", err)
	}
	soon(t, start)
	if _, err := c.Send(ctx, message(t, "e")); !errors.Is(err, ErrClosed) {
		t.Errorf("afterwards: %v", err)
	}
	close(release)
}

// TestRefusedWhileContextEnds: a refused answer is reported once, also when the
// context of Send ends at the same time. The runs try many moments.
func TestRefusedWhileContextEnds(t *testing.T) {
	w := newWorld(t, setup{})
	var end atomic.Pointer[context.CancelFunc]
	var wait atomic.Int64
	w.answerWith(fake(t, func(conn *websocket.Conn, _ []byte) {
		_ = conn.WriteMessage(websocket.BinaryMessage, []byte("x"))
		for start := time.Now(); time.Since(start) < time.Duration(wait.Load()); {
			continue // a sleep would be too long
		}
		(*end.Load())()
	}))
	for i := range 1000 {
		wait.Store(int64(i%50) * int64(time.Microsecond))
		c := w.dial(t)
		sending, cancel := context.WithCancel(ctx)
		end.Store(&cancel)
		_, err := c.Send(sending, message(t, "m"))
		cancel()
		c.Close()
		refused, events := errors.Is(err, core.ErrAuthentication), len(w.sent.take())
		if !refused && !errors.Is(err, context.Canceled) || refused != (events == 1) || events > 1 {
			t.Fatalf("Send = %v with %d events", err, events)
		}
	}
}

// TestDialContext: a cancelled Dial does not wait for the peer.
func TestDialContext(t *testing.T) {
	w := newWorld(t, setup{})
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	w.answerWith(func(http.ResponseWriter, *http.Request) { close(entered); <-release })
	short, cancel := context.WithCancel(ctx)
	go func() { <-entered; cancel() }()
	start := time.Now()
	if _, err := w.client.Dial(short, w.url); !errors.Is(err, context.Canceled) || time.Since(start) > 3*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
}

// TestReadTimeout: a peer that does not answer does not hold the caller.
func TestReadTimeout(t *testing.T) {
	w := newWorld(t, setup{client: func(_ *Config, o *ClientOptions) { o.Timeouts.Read = 100 * time.Millisecond }})
	w.answerWith(fake(t, func(*websocket.Conn, []byte) {}))
	var timeout net.Error
	if _, err := w.dial(t).Send(ctx, message(t, "m")); !errors.Is(err, ErrConnection) || !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Errorf("%v", err)
	}
	w.quiet(t)
}

// TestParallel: parallel calls take turns, and each gets its own answer.
func TestParallel(t *testing.T) {
	w := newWorld(t, setup{})
	conns := []*Conn{w.dial(t), w.dial(t)}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			m := message(t, fmt.Sprint(i))
			m.Payload = []byte(m.ID)
			r, err := conns[i%2].Send(ctx, m)
			if err != nil || string(r.Data()) != "re: "+m.ID {
				t.Errorf("%q %v", r.Data(), err)
			}
		})
	}
	wg.Wait()
	w.quiet(t)
}

func TestClientConfig(t *testing.T) {
	reg := &registry{clock: clock.NewFixed(t0()), recs: map[string]did.Record{}}
	good, _ := config(t, aliceDID, edKey(t, 1), reg, core.DefaultLimits())
	o := ClientOptions{Timeouts: DefaultTimeouts()}
	if _, err := NewClient(good, dialer(t), o); err != nil {
		t.Fatal(err)
	}
	bad := good
	bad.Signer = nil
	_, err1 := NewClient(good, nil, o)
	_, err2 := NewClient(good, dialer(t), ClientOptions{})
	_, err3 := NewClient(bad, dialer(t), o)
	_, err4 := (&Client{}).Dial(ctx, "wss://agent-b.example/")
	_, err5 := (&Conn{}).Send(ctx, message(t, "m"))
	for i, err := range []error{err1, err2, err3, err4, err5} {
		if !errors.Is(err, ErrConfig) {
			t.Errorf("%d: %v", i+1, err)
		}
	}
	(&Conn{}).Close()
	(*Conn)(nil).Close()
}
