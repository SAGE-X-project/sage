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
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/term"
)

// Ctrl-C at the question for a passphrase ends the tool at once, and the
// terminal shows again what the user types.
func TestInterruptAtAPassphrase(t *testing.T) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = master.Close() }()
	name, err := slaveOf(int(master.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = terminal.Close() }()
	go func() { _, _ = io.Copy(io.Discard, master) }()
	before, err := term.GetState(int(terminal.Fd()))
	if err != nil {
		t.Fatal(err)
	}

	// The shell leads the session, and looks at the terminal after the tool.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	var out bytes.Buffer
	shell := exec.CommandContext(ctx, "sh", "-c", `trap : INT; "$@"; echo "status $?"; stty -a`, "sh",
		os.Args[0], "generate", testDID, "--keys", filepath.Join(t.TempDir(), "keys"))
	shell.Env = append(os.Environ(), "SAGE_TEST_MAIN=1")
	shell.Stdin, shell.Stdout = terminal, &out
	shell.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	stderr, err := shell.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := shell.Start(); err != nil {
		t.Fatal(err)
	}
	read := bufio.NewReader(stderr)
	if question, err := read.ReadString(':'); err != nil {
		t.Fatalf("%v after %q", err, question)
	}
	for now := before; ctx.Err() == nil && reflect.DeepEqual(now, before); time.Sleep(time.Millisecond) {
		if now, err = term.GetState(int(terminal.Fd())); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	if _, err := master.Write([]byte{3}); err != nil {
		t.Fatal(err)
	}
	said, _ := io.ReadAll(read)
	if err := shell.Wait(); err != nil {
		t.Error(err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("ended after %s", took)
	}
	if !strings.Contains(out.String(), "status 1\n") || !strings.Contains(string(said), "Error: ") || !slices.Contains(strings.Fields(out.String()), "echo") {
		t.Errorf("said %q, then\n%s", said, &out)
	}
}

// The same while it waits for a key from another program.
func TestInterruptAtAKeyFile(t *testing.T) {
	c := newCmd(t)
	silent := filepath.Join(c.dir, "pipe")
	if err := syscall.Mkfifo(silent, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	tool := exec.CommandContext(ctx, os.Args[0], "import", testDID, "--in", silent, "--keys", filepath.Join(c.dir, "keys"), "--passphrase-file", filepath.Join(c.dir, "passphrase"))
	tool.Env = append(os.Environ(), "SAGE_TEST_MAIN=1")
	if err := tool.Start(); err != nil {
		t.Fatal(err)
	}
	pipe, err := os.OpenFile(silent, os.O_WRONLY, 0) // when the tool has it open
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pipe.Close() }()
	if err := tool.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	if _ = tool.Wait(); tool.ProcessState.ExitCode() != 1 {
		t.Errorf("ended with %s", tool.ProcessState)
	}
}
