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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/wire"
)

// stdioHost says to the test binary that it is the host.
const stdioHost = "SAGE_TEST_STDIO_HOST"

// TestStdioHost: a host that speaks JSON-RPC over its standard output, as an MCP
// server does, finds only its own lines there while the library is under load,
// and nothing on its standard error (S-04).
func TestStdioHost(t *testing.T) {
	const requests = 240
	if os.Getenv(stdioHost) != "" {
		serveStdio(t)
		os.Exit(0) // before package testing writes its result
	}
	short, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(short, os.Args[0], "-test.run=^TestStdioHost$")
	cmd.Env = append(os.Environ(), stdioHost+"=1")
	var in, out, errs bytes.Buffer
	want := map[string]bool{}
	for i := range requests {
		fmt.Fprintf(&in, `{"jsonrpc":"2.0","id":%d,"method":"call"}`+"\n", i)
		want[fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":"ok"}`, i)] = true
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = &in, &out, &errs
	if err := cmd.Run(); err != nil {
		t.Errorf("%v", err)
	}
	for line := range strings.Lines(out.String()) {
		if text := strings.TrimSuffix(line, "\n"); !want[text] {
			t.Errorf("the output has %q", text)
		} else {
			delete(want, text)
		}
	}
	if len(want) != 0 || errs.Len() != 0 {
		t.Errorf("%d answers are missing; the standard error has %q", len(want), errs.String())
	}
}

// serveStdio answers each request on the standard input after one use of the
// library, up to eight at a time.
func serveStdio(t *testing.T) {
	uses := stdioUses(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	slots := make(chan struct{}, 8)
	for s := bufio.NewScanner(os.Stdin); s.Scan(); {
		var call struct{ ID int }
		if err := json.Unmarshal(s.Bytes(), &call); err != nil {
			os.Exit(2)
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			result := "ok"
			if err := uses[call.ID%len(uses)](call.ID); err != nil {
				result = err.Error()
			}
			mu.Lock()
			defer mu.Unlock()
			fmt.Printf(`{"jsonrpc":"2.0","id":%d,"result":%q}`+"\n", call.ID, result)
		})
	}
	wg.Wait()
}

// stdioUses returns ways to use both servers and both clients, good and bad.
func stdioUses(t *testing.T) []func(int) error {
	w := newWorld(t, setup{})
	unanswered := newWorld(t, setup{bobCfg: func(c *Config) { c.Signer = failingSigner{c.Signer, crypto.PurposeHTTPResponse} }})
	s := newSite(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/panic" {
			panic(http.ErrAbortHandler)
		}
		_, _ = io.WriteString(w, "hello")
	}, nil)
	send := func(w *world, id int) (wire.VerifiedResponse, error) {
		return w.client.Send(ctx, w.origin, wire.Message{ID: fmt.Sprint("msg-", id), Recipient: parseDID(t, bobDID), Payload: []byte("hello")})
	}
	get := func(path string) error {
		resp, err := s.transport.RoundTrip(request(t, "GET", s.origin+path, ""))
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	raw := func(addr, text string) error {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		_, _ = io.WriteString(conn, text)
		if out, _ := io.ReadAll(conn); len(out) == 0 {
			return errors.New("no answer")
		}
		return nil
	}
	fails := func(err error) error {
		if err == nil {
			return errors.New("no error")
		}
		return nil
	}
	return []func(int) error{
		func(id int) error { _, err := send(w, id); return err },
		func(id int) error { _, err := send(unanswered, id); return fails(err) },
		func(int) error { return get("/") },
		func(int) error { return fails(get("/panic")) },
		func(int) error {
			return raw(w.addr, "POST /messages HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
		},
		func(int) error { return raw(s.addr, "GET / HTTP/1.1\r\nHost: a\r\nSignature: \xff\r\n\r\n") },
		func(int) error { return raw(w.addr, "\x16\x03\x01 no HTTP\r\n\r\n") },
		func(int) error {
			_, err := w.client.Send(ctx, "http://192.0.2.1", wire.Message{ID: "m", Recipient: parseDID(t, bobDID)})
			if errors.Is(err, core.ErrAuthentication) {
				return err
			}
			return fails(err)
		},
	}
}
