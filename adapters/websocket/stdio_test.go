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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sage-x-project/sage/core/crypto"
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

// stdioUses returns ways to use the server and the client, good and bad.
func stdioUses(t *testing.T) []func(int) error {
	w := newWorld(t, setup{})
	unanswered := newWorld(t, setup{server: func(c *Config, _ *ServerOptions) { c.Signer = failing{c.Signer, crypto.PurposeWireResponse} }})
	send := func(w *world, id int) error {
		c, err := w.client.Dial(ctx, w.url)
		if err != nil {
			return err
		}
		defer c.Close()
		_, err = c.Send(ctx, message(t, fmt.Sprint("msg-", id)))
		return err
	}
	raw := func(kind int, data string) error {
		c, resp, err := websocket.DefaultDialer.DialContext(ctx, w.url, nil)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		defer func() { _ = c.Close() }()
		if err := c.WriteMessage(kind, []byte(data)); err != nil {
			return err
		}
		_, _, err = c.ReadMessage()
		return err
	}
	fails := func(err error) error {
		if err == nil {
			return errors.New("no error")
		}
		return nil
	}
	return []func(int) error{
		func(id int) error { return send(w, id) },
		func(id int) error { return fails(send(unanswered, id)) },
		func(int) error { return raw(websocket.TextMessage, "{") },
		func(int) error { return raw(websocket.BinaryMessage, "\x00") },
		func(int) error { _, err := w.client.Dial(ctx, "ws://192.0.2.1/ws"); return fails(err) },
	}
}
