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

//go:build darwin || linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Ctrl-C ends the tool at once, where it asks and where it waits, and the
// application of a paid stake stays.
func TestInterrupt(t *testing.T) {
	silent := filepath.Join(t.TempDir(), "pipe") // nobody writes into it
	if err := syscall.Mkfifo(silent, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]struct {
		args        []string
		until, want string // on stderr; until "": it reads the silent pipe
		kept        int
	}{
		"question":   {commitArgs, "Type yes to go on: ", "nothing was sent", 0},
		"wait":       {append(commitArgs, "--yes", "--wait", "1m"), "transaction 0x", "may still succeed", 1},
		"passphrase": {append(commitArgs, "--passphrase-file", silent), "", "interrupt", 0},
		"file":       {[]string{"card", "verify", testDID, silent}, "", "interrupt", 0},
		"register":   {[]string{"register", testDID}, "transaction 0x", "sage-did status " + testDID, 1},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCmd(t)
			if name == "register" {
				c.committed(5 * time.Minute)
			}
			c.node.edit(func(n *node) { n.does, n.sent = loses, nil })
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			tool := exec.CommandContext(ctx, os.Args[0], append([]string{"--passphrase-file", filepath.Join(c.home, "passphrase")}, o.args...)...)
			tool.Env = append(os.Environ(), "SAGE_TEST_MAIN=1")
			input, err := tool.StdinPipe() // stays open, like a terminal
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = input.Close() }()
			stderr, err := tool.StderrPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := tool.Start(); err != nil {
				t.Fatal(err)
			}
			read, text := bufio.NewReader(stderr), ""
			for !strings.Contains(text, o.until) {
				b, err := read.ReadByte()
				if err != nil {
					t.Fatalf("%v after %q", err, text)
				}
				text += string(b)
			}
			if o.until == "" {
				pipe, err := os.OpenFile(silent, os.O_WRONLY, 0) // when the tool has it open
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = pipe.Close() }()
			}
			start := time.Now()
			if err := tool.Process.Signal(os.Interrupt); err != nil {
				t.Fatal(err)
			}
			rest, _ := io.ReadAll(read)
			var status *exec.ExitError
			if err := tool.Wait(); !errors.As(err, &status) || status.ExitCode() != 1 || !strings.Contains(string(rest), o.want) {
				t.Errorf("ended with %v and %q", err, rest)
			}
			if took := time.Since(start); took > 10*time.Second {
				t.Errorf("ended after %s", took)
			}
			if left := c.applications(); len(left) != o.kept || len(c.node.calls()) != o.kept {
				t.Errorf("applications %v, sent %v", left, c.node.calls())
			}
		})
	}
}

// register cannot stop while it offers its transaction to a node that does not
// answer. The second Ctrl-C ends it all the same.
func TestSecondInterrupt(t *testing.T) {
	c := newCmd(t)
	c.committed(5 * time.Minute)
	held, release := make(chan struct{}, 100), make(chan struct{})
	t.Cleanup(func() { close(release) })
	c.node.edit(func(n *node) { n.hold = func() { held <- struct{}{}; <-release } })
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	tool := exec.CommandContext(ctx, os.Args[0], "register", testDID, "--passphrase-file", filepath.Join(c.home, "passphrase"))
	tool.Env = append(os.Environ(), "SAGE_TEST_MAIN=1")
	if err := tool.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- tool.Wait() }()
	select {
	case <-held:
	case err := <-ended:
		t.Fatalf("ended with %v", err)
	}
	interrupt := func(patience time.Duration) (over bool) {
		if err := tool.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ended:
			return true
		case <-time.After(patience):
			return false
		}
	}
	if interrupt(500 * time.Millisecond) {
		t.Fatal("the first Ctrl-C ended it, so this test shows nothing")
	}
	if !interrupt(3 * time.Second) {
		t.Error("the second Ctrl-C did not end it")
	}
}

// Without room on the disk nothing is paid, and no broken file stays.
func TestFullDisk(t *testing.T) {
	c := newCmd(t)
	full := func(args ...string) string {
		t.Helper()
		args = append([]string{"-c", `ulimit -f 0; exec "$@"`, "sh", os.Args[0]}, append(args, "--passphrase-file", filepath.Join(c.home, "passphrase"))...)
		tool := exec.CommandContext(t.Context(), "sh", args...)
		tool.Env = append(os.Environ(), "SAGE_TEST_MAIN=1")
		out, err := tool.CombinedOutput()
		if err == nil {
			t.Errorf("no error, but %q", out)
		}
		return string(out)
	}
	if out := full(append(commitArgs, "--yes")...); !strings.Contains(out, "file too large") {
		t.Errorf("commit: %s", out)
	}
	if len(c.node.calls()) != 0 || len(c.applications()) != 0 {
		t.Errorf("sent %v, left %v", c.node.calls(), c.applications())
	}
	c.committed(time.Hour + time.Minute)
	expired, _ := os.ReadFile(c.applications()[0])
	if out := full(append(commitArgs, "--yes")...); !strings.Contains(out, "file too large") {
		t.Errorf("commit again: %s", out)
	}
	if left := c.applications(); len(left) != 1 {
		t.Errorf("left %v", left)
	} else if now, _ := os.ReadFile(left[0]); !bytes.Equal(now, expired) {
		t.Error("the expired application changed")
	}
	c.committed(5 * time.Minute)
	if out := full("register", testDID); !strings.Contains(out, "the agent is registered") || !strings.Contains(out, `run "register" again`) {
		t.Errorf("register: %s", out)
	}
	if out := c.ok("register", testDID); !strings.HasPrefix(out, "registered") || len(c.applications()) != 0 {
		t.Errorf("register again: %q, left %v", out, c.applications())
	}
}

// A run that was killed leaves no lock that blocks the next one.
func TestLockEndsWithTheProcess(t *testing.T) {
	newCmd(t) // a home directory
	holder := exec.CommandContext(t.Context(), os.Args[0])
	holder.Env = append(os.Environ(), "SAGE_TEST_MAIN=lock")
	stdout, err := holder.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil {
		t.Fatalf("%v after %q", err, line)
	}
	done := make(chan error, 1)
	go func() { done <- locked(func() error { return nil }) }()
	select {
	case err := <-done:
		t.Errorf("two processes have the lock, %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := holder.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = holder.Wait()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the lock is still there")
	}
}
