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

package main

import (
	"bytes"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/internal/cli"
)

var commitArgs = []string{"commit", testDID, "--name", "a", "--endpoint", "https://a.example", "--no-kem"}

// ok runs a command that has to succeed.
func (c *cmd) ok(args ...string) string {
	c.t.Helper()
	out, _, err := c.exec("", args...)
	if err != nil {
		c.t.Fatalf("%v: %v", args, err)
	}
	return out
}

// applications returns the files where the applications are, all of them.
func (c *cmd) applications() []string {
	c.t.Helper()
	entries, err := os.ReadDir(filepath.Join(c.home, ".sage", "applications"))
	if err != nil && !os.IsNotExist(err) {
		c.t.Fatal(err)
	}
	out := []string{}
	for _, e := range entries {
		out = append(out, filepath.Join(c.home, ".sage", "applications", e.Name()))
	}
	return out
}

// committed runs commit and lets the commitment be so old.
func (c *cmd) committed(age time.Duration, more ...string) {
	c.t.Helper()
	c.ok(slices.Concat(commitArgs, []string{"--yes"}, more)...)
	c.node.edit(func(n *node) { n.made = n.made.Add(-age) })
}

// One node does not take the first transaction of register.
func TestRegisterTriesAgain(t *testing.T) {
	c := newCmd(t)
	c.committed(5 * time.Minute)
	c.node.edit(func(n *node) { n.busy, n.sent = 1, nil })
	_, errOut, err := c.exec("", "register", testDID, "--wait", "10s")
	if err != nil || len(c.node.sent) != 1 || len(c.applications()) != 0 {
		t.Fatalf("%v, sent %v, left %v", err, c.node.calls(), c.applications())
	}
	first, second := c.node.away.Hex(), c.node.sent[0].Hash().Hex()
	if want := []string{"some minutes", "transaction " + first + "\n", "endpoint 0 failed; trying again\n", "transaction " + second + "\n"}; first == second || !has(errors.New(errOut), want...) {
		t.Errorf("printed %q, want %q", errOut, want)
	}
}

// The other commands send once, and say what the node said.
func TestWarningOfOtherCommands(t *testing.T) {
	c := newCmd(t)
	c.committed(5 * time.Minute)
	c.node.edit(func(n *node) { n.busy, n.sent = 1, nil })
	_, errOut, err := c.exec("", "withdraw", testDID, "--wait", "100ms")
	if !has(err, "may still succeed") || !strings.Contains(errOut, "endpoint 0 failed; waiting for the transaction") || len(c.applications()) != 1 {
		t.Errorf("%v, printed %q, left %v", err, errOut, c.applications())
	}
}

func has(err error, texts ...string) bool {
	return err != nil && !slices.ContainsFunc(texts, func(s string) bool { return !strings.Contains(err.Error(), s) })
}

// What becomes of the application and what the tool says, for everything that
// can happen to a transaction.
func TestOutcomes(t *testing.T) {
	const minutes, expired = 5 * time.Minute, time.Hour + time.Minute
	for name, o := range map[string]struct {
		age  time.Duration // of the commitment; 0: there is none
		does int
		args []string
		want []string // in the error; nil: none
		not  string   // not in the error
		kept bool     // the application
		sent int
	}{
		"commit":                       {0, mines, append(commitArgs, "--yes"), nil, "", true, 1},
		"commit without an answer":     {0, loses, append(commitArgs, "--yes", "--wait", "100ms"), []string{"may still succeed"}, "", true, 1},
		"commit that fails":            {0, reverts, append(commitArgs, "--yes"), []string{"refuses the transaction"}, "may still succeed", false, 1},
		"commit that a node refuses":   {0, refuses, append(commitArgs, "--yes"), []string{"Not today"}, "", false, 0},
		"commit over the limit":        {0, mines, append(commitArgs, "--yes", "--max-fee", "0.000001"), []string{"over the limit"}, "", false, 0},
		"commit after no":              {0, mines, commitArgs, []string{"nothing was sent"}, "", false, 0},
		"commit after no, expired":     {expired, mines, commitArgs, []string{"nothing was sent"}, "", true, 0},
		"commit again, expired":        {expired, mines, append(commitArgs, "--yes"), nil, "", true, 1},
		"commit that fails, expired":   {expired, reverts, append(commitArgs, "--yes"), []string{"refuses the transaction"}, "", true, 1},
		"commit that is open":          {minutes, mines, append(commitArgs, "--yes"), []string{"exists", "sage-did status " + testDID}, "", true, 0},
		"commit that closes":           {56 * time.Minute, mines, append(commitArgs, "--yes"), []string{"exists", "sage-did status " + testDID}, "", true, 0},
		"register":                     {minutes, mines, []string{"register", testDID}, nil, "", false, 1},
		"register without an answer":   {minutes, loses, []string{"register", testDID, "--wait", "100ms"}, []string{"not certain", "may still succeed", "sage-did status " + testDID}, "new keys", true, 1},
		"register that fails":          {minutes, reverts, []string{"register", testDID}, []string{"in a block and failed", "application is spent", "new DID and new keys", "sage-did withdraw " + testDID}, "", true, 1},
		"register that nodes refuse":   {minutes, refuses, []string{"register", testDID}, []string{"Not today", "application is spent", "new DID and new keys", "sage-did withdraw " + testDID}, "", true, 0},
		"register too early":           {time.Second, mines, []string{"register", testDID}, []string{"less than a minute", "sage-did status " + testDID}, "", true, 0},
		"register too late":            {56 * time.Minute, mines, []string{"register", testDID}, []string{"expired"}, "", true, 0},
		"withdraw":                     {minutes, mines, []string{"withdraw", testDID}, nil, "", false, 1},
		"withdraw, expired":            {expired, mines, []string{"withdraw", testDID}, nil, "", false, 1},
		"withdraw without an answer":   {minutes, loses, []string{"withdraw", testDID, "--wait", "100ms"}, []string{"may still succeed", `run no "register"`}, "", true, 1},
		"withdraw that fails":          {minutes, reverts, []string{"withdraw", testDID}, []string{"refuses the transaction"}, "", true, 1},
		"withdraw that a node refuses": {minutes, refuses, []string{"withdraw", testDID}, []string{"Not today"}, "", true, 0},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCmd(t)
			if o.age > 0 {
				c.committed(o.age)
			}
			before := c.applications()
			c.node.edit(func(n *node) { n.does, n.sent = o.does, nil })
			start := time.Now()
			out, errOut, err := c.exec("", o.args...)
			if o.want == nil && (err != nil || out == "") || o.want != nil && (!has(err, o.want...) || out != "") {
				t.Errorf("got %v and %q, want %q", err, out, o.want)
			}
			if o.not != "" && has(err, o.not) {
				t.Errorf("%v", err)
			}
			if time.Since(start) > 20*time.Second {
				t.Error("--wait had no effect")
			}
			if left := c.applications(); (len(left) == 1) != o.kept || len(left) > 1 || len(before) == 1 && o.kept && left[0] != before[0] {
				t.Errorf("applications %v, want one: %t", left, o.kept)
			}
			sent := c.node.sent
			if len(sent) != o.sent {
				t.Fatalf("sent %v", c.node.calls())
			}
			if o.sent == 1 && !strings.Contains(errOut, "transaction "+sent[0].Hash().Hex()+"\n") {
				t.Errorf("no hash in %q", errOut)
			}
		})
	}
}

// The same command after a refusal or a no finds the stake of the expired
// commitment again.
func TestExpiredApplicationStays(t *testing.T) {
	c := newCmd(t)
	c.committed(time.Hour + time.Minute)
	read := func() string {
		t.Helper()
		raw, err := os.ReadFile(c.applications()[0])
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	old := read()
	for name, does := range map[string]int{"fails": reverts, "refused": refuses} {
		c.node.edit(func(n *node) { n.does = does })
		if err := c.run(append(commitArgs, "--yes")...); !errors.Is(err, ethereum.ErrRefused) || read() != old {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, args := range map[string][]string{
		"no": commitArgs, "capabilities": append(commitArgs, "--yes", "--capabilities", "missing"), "key": append(commitArgs, "--yes", "--key", "missing"),
	} {
		if err := c.run(args...); err == nil || read() != old {
			t.Errorf("%s: %v", name, err)
		}
	}
	if out := c.ok("status", testDID); !strings.HasPrefix(out, "expired") {
		t.Errorf("status %q", out)
	}
	c.node.edit(func(n *node) { n.does = mines })
	c.ok(append(commitArgs, "--yes")...)
	if read() == old {
		t.Error("the expired application was used again")
	}
}

// What commit asks for and writes down.
func TestCommitTakesEverything(t *testing.T) {
	c := newCmd(t)
	s, err := (&cli.Keys{}).Store()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create(file.ID{DID: mustDID(t), Role: file.RoleSigning, Name: "next"}, file.KeyTypeSecp256k1, secret.From([]byte("p")), file.WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	out, errOut, err := c.exec("yes\n", "commit", testDID, "--name", "a", "--description", "what it does", "--endpoint", "https://a.example",
		"--key", "next", "--key", "", "--capabilities", c.write("capabilities.json", `{"x":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut, "Pay a stake of 0.01 ether") || !strings.Contains(errOut, "at most 0.02 ether") {
		t.Errorf("asked %q", errOut)
	}
	path := c.applications()[0]
	if !strings.Contains(out, path) || !strings.Contains(out, "sage-did register "+testDID+"\n") {
		t.Errorf("printed %q", out)
	}
	a, err := readApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "a" || a.Description != "what it does" || a.Endpoint != "https://a.example" || a.Capabilities != `{"x":1}` || len(a.Keys) != 3 || len(a.Keys[0].Data) != 65 {
		t.Errorf("application %+v", []any{a.Name, a.Description, a.Endpoint, a.Capabilities, a.Keys})
	}
	if tx := c.node.sent[0]; tx.Value().Cmp(stake) != 0 {
		t.Errorf("paid %s wei", tx.Value())
	}
	for p, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700 | os.ModeDir} {
		if info, err := os.Stat(p); err != nil || info.Mode() != want {
			t.Errorf("%s: %v, %v", p, info.Mode(), err)
		}
	}
	for _, verb := range []string{"commit", "register", "activate"} {
		sub, _, err := newCommand(nil, nil, nil).Find([]string{verb})
		if err != nil || sub.Flag("max-fee").DefValue != "0.02" || sub.Flag("wait").DefValue != "5m0s" {
			t.Errorf("%s has other limits than the guide says, %v", verb, err)
		}
	}
}

func TestUpdateSendsBoth(t *testing.T) {
	c := newCmd(t)
	c.ok("update", testDID, "--endpoint", "https://moved.example", "--capabilities", c.write("capabilities.json", `{"skill":"sum"}`))
	if data := c.node.sent[0].Data(); function(data) != "updateAgent" || !bytes.Contains(data, []byte("https://moved.example")) || !bytes.Contains(data, []byte(`{"skill":"sum"}`)) {
		t.Errorf("sent %q", data)
	}
}

func TestStatus(t *testing.T) {
	c := newCmd(t)
	if out, _, err := c.exec("", "status", testDID); !has(err, "no application for "+testDID, "--application", "sage-did withdraw "+testDID) || out != "" {
		t.Errorf("no application: %v, %q", err, out)
	}
	c.committed(5 * time.Minute)
	if a, err := readApplication(c.applications()[0]); err != nil || len(a.Keys) != 1 {
		t.Errorf("--no-kem and one signing key gave %d keys, %v", len(a.Keys), err)
	}
	made := c.node.made
	at := func(d time.Duration) string { return made.Truncate(time.Second).Add(d).Local().Format(time.RFC3339) }
	if out, want := c.ok("status", testDID), "from "+at(time.Minute)+" to "+at(55*time.Minute)+": sage-did register "+testDID; !strings.HasPrefix(out, "committed") || !strings.Contains(out, want) {
		t.Errorf("printed %q, want %q", out, want)
	}
	c.node.edit(func(n *node) { n.made = made.Add(-51 * time.Minute) }) // it is 5 minutes old already
	if out, want := c.ok("status", testDID), "until "+at(9*time.Minute)+" the registry takes"; !strings.HasPrefix(out, "closing") || !has(errors.New(out), want, "sage-did status "+testDID, "sage-did withdraw "+testDID) {
		t.Errorf("printed %q, want %q", out, want)
	}
	c.node.edit(func(n *node) { n.made = made.Add(-2 * time.Hour) })
	if out, want := c.ok("status", testDID), "expired at "+at(-time.Hour)+";"; !strings.HasPrefix(out, want) {
		t.Errorf("printed %q, want %q", out, want)
	}
	c.node.edit(func(n *node) { n.made = made })
	c.node.edit((*node).forget)
	if out := c.ok("status", testDID); !strings.HasPrefix(out, "not committed") || !strings.Contains(out, c.applications()[0]) || !strings.Contains(out, "sage-did resolve "+testDID) {
		t.Errorf("another commitment: %q", out)
	}
	// The first transaction may still arrive, and only this file has its salt.
	first := c.applications()[0]
	before, _ := os.ReadFile(first)
	if err := c.run(append(commitArgs, "--yes")...); !has(err, first+" exists") {
		t.Errorf("commit: %v", err)
	}
	if after, _ := os.ReadFile(first); !bytes.Equal(after, before) {
		t.Error("the application changed")
	}
	c.node.edit(func(n *node) { n.down = true })
	if out, _, err := c.exec("", "status", testDID); !has(err, "endpoint 0") || out != "" {
		t.Errorf("a node that is down: %v, %q", err, out)
	}
	if err := c.run(append(commitArgs, "--yes")...); !has(err, "it is not known how far that registration got") {
		t.Errorf("commit with a node that is down: %v", err)
	}
	// A file with something behind the application is not what commit wrote.
	if err := os.WriteFile(first, append(before, "{}"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.run("status", testDID); !has(err, first, "after top-level value") {
		t.Errorf("trailing data: %v", err)
	}
}

// The transaction of an earlier register can still arrive when commit asks its
// question. The second stake would be paid for a DID that is taken.
func TestCommitWaitsForTheEnd(t *testing.T) {
	arrives := func(c *cmd) func() {
		return func() {
			c.node.edit(func(n *node) { n.revealed, n.deposit = true, new(big.Int) })
		}
	}
	for _, age := range []time.Duration{56 * time.Minute, time.Hour - 30*time.Second} {
		c := newCmd(t)
		c.committed(age)
		root := newCommand(&first{strings.NewReader("yes\n"), arrives(c)}, io.Discard, io.Discard)
		root.SetArgs(slices.Concat(commitArgs, []string{"--passphrase-file", filepath.Join(c.home, "passphrase")}))
		if err := root.ExecuteContext(t.Context()); !has(err, "sage-did status "+testDID) || len(c.node.calls()) != 1 {
			t.Errorf("%s: %v, sent %v", age, err, c.node.calls())
		}
	}
}

// commit with another file than before does not pay for the DID again.
func TestCommitKnowsTheDefaultFile(t *testing.T) {
	c := newCmd(t)
	c.committed(5 * time.Minute)
	other := []string{"--yes", "--application", filepath.Join(c.home, "a.json")}
	if err := c.run(slices.Concat(commitArgs, other)...); !has(err, c.applications()[0]+" exists", "sage-did status "+testDID+"\"") {
		t.Errorf("%v", err)
	}
	if got := c.node.calls(); len(got) != 1 {
		t.Errorf("sent %v", got)
	}
	// The one for another registry has nothing to do with it.
	network := c.network("other.json", "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512")
	c.node.edit((*node).forget)
	c.ok(slices.Concat(commitArgs, other, []string{"--network", network})...)
}

// The file is lost, or belongs to another DID of the account.
func TestOpenCommitmentWithoutAnApplication(t *testing.T) {
	c := newCmd(t)
	c.committed(5 * time.Minute)
	if err := os.Remove(c.applications()[0]); err != nil {
		t.Fatal(err)
	}
	if err := c.run(append(commitArgs, "--yes")...); !errors.Is(err, ethereum.ErrStep) || !has(err, "sage-did withdraw "+testDID) || len(c.applications()) != 0 {
		t.Errorf("commit: %v", err)
	}
	if out := c.ok("withdraw", testDID); !strings.Contains(out, "the commitment of the account 0x") || !strings.Contains(out, testDID) {
		t.Errorf("withdraw printed %q", out)
	}
	if got, want := c.node.calls(), []string{"commitRegistration", "withdrawDeposit"}; !slices.Equal(got, want) {
		t.Errorf("sent %v", got)
	}
}

// withdraw removes no other file than the application for the DID, and does
// not end the commitment to another one.
func TestWithdrawOnlyThisApplication(t *testing.T) {
	c := newCmd(t)
	c.committed(5 * time.Minute)
	mine := c.applications()[0]
	foreign := c.write("foreign.json", `{"DID": "did:sage:ethereum:other", "Owner": "0x1"}`)
	for _, path := range []string{c.keyFiles()[0], foreign, filepath.Join(c.home, "passphrase"), c.home} {
		if err := c.run("withdraw", testDID, "--application", path); !has(err, "nothing was sent", "name the right file") {
			t.Errorf("%s: %v", path, err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Error(err)
		}
	}
	c.node.edit(func(n *node) { n.hash = bytes.Repeat([]byte{1}, 32) })
	if err := c.run("withdraw", testDID); !has(err, "nothing was sent", "not committed to the application in "+mine) {
		t.Errorf("another commitment: %v", err)
	}
	if got := c.node.calls(); len(got) != 1 || len(c.applications()) != 1 {
		t.Errorf("sent %v, left %v", got, c.applications())
	}
}

// After the registration the tool knows the DID, but not the salt.
func TestRegisteredOnce(t *testing.T) {
	c := newCmd(t)
	c.committed(5 * time.Minute)
	c.ok("register", testDID)
	again := func(when string) {
		t.Helper()
		c.node.edit(func(n *node) { n.sent = nil })
		if err := c.run(append(commitArgs, "--yes")...); !has(err, "registered already", "nothing was sent") {
			t.Errorf("%s: commit: %v", when, err)
		}
		if err := c.run(append(commitArgs, "--yes", "--application", filepath.Join(c.home, "a.json"))...); !has(err, "registered already") {
			t.Errorf("%s: commit with another file: %v", when, err)
		}
		if out := c.ok("register", testDID); !strings.HasPrefix(out, "registered\nNext") {
			t.Errorf("%s: register printed %q", when, out)
		}
		if out := c.ok("status", testDID); !strings.HasPrefix(out, "registered\nNext") || !strings.Contains(out, "sage-did activate "+testDID) {
			t.Errorf("%s: status printed %q", when, out)
		}
		if len(c.node.calls()) != 0 || len(c.applications()) != 0 {
			t.Errorf("%s: sent %v, left %v", when, c.node.calls(), c.applications())
		}
	}
	again("registered")
	c.node.edit(func(n *node) { n.hash, n.revealed = bytes.Repeat([]byte{1}, 32), false })
	again("the account went on")
	c.ok("close", testDID, "--yes")
	again("closed")

	notes, err := filepath.Glob(filepath.Join(c.home, ".sage", "registered", "*"))
	if err != nil || len(notes) != 1 {
		t.Fatal(notes, err)
	}
	raw, err := os.ReadFile(notes[0])
	if err != nil || !strings.Contains(string(raw), testDID) || strings.Contains(strings.ToLower(string(raw)), "salt") {
		t.Errorf("the note: %s, %v", raw, err)
	}

	// A note that cannot be read is not the same as none.
	c.node.edit((*node).forget)
	if err := os.Chmod(filepath.Dir(notes[0]), 0); err != nil {
		t.Fatal(err)
	}
	err = c.run(append(commitArgs, "--yes")...)
	if err := os.Chmod(filepath.Dir(notes[0]), 0o700); err != nil { // #nosec G302 -- a directory
		t.Fatal(err)
	}
	if err == nil || len(c.node.calls()) != 0 {
		t.Errorf("without access to the note: %v, sent %v", err, c.node.calls())
	}

	// The same DID in another registry is another agent.
	other := c.network("other.json", "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512")
	c.ok(append(commitArgs, "--yes", "--network", other)...)
	if out := c.ok("register", testDID); !strings.HasPrefix(out, "registered") || len(c.applications()) != 1 {
		t.Errorf("the first registry: %q, left %v", out, c.applications())
	}
	if note, err := (&writer{chain: ethereum.Config{ChainID: 1, Registry: registry}}).registered(mustDID(t)); note != "" || err != nil {
		t.Errorf("registered on another chain: %q, %v", note, err)
	}
	// The address of a registry has several spellings.
	c.network(".sage/network.json", strings.ToLower(registry))
	if err := c.run(append(commitArgs, "--yes")...); !has(err, "registered already") {
		t.Errorf("another spelling: %v", err)
	}
}

// register did not see the end of its transaction, and the next command is
// activate.
func TestActivateRemembersToo(t *testing.T) {
	c := newCmd(t)
	c.committed(5*time.Minute, "--application", filepath.Join(c.home, "a.json"))
	c.ok("activate", testDID)
	if err := c.run(append(commitArgs, "--yes")...); !has(err, "registered already") {
		t.Errorf("commit: %v", err)
	}
}

// Every command that a text names finds the application again.
func TestHintsNameTheApplication(t *testing.T) {
	c := newCmd(t)
	path := filepath.Join(c.home, "it's mine.json")
	option := " --application '" + filepath.Join(c.home, `it'\''s mine.json`) + "'"
	more := []string{"--application", path}
	if out := c.ok(append(commitArgs, "--yes", "--application", path)...); !strings.HasSuffix(out, "sage-did register "+testDID+option+"\n") {
		t.Errorf("commit printed %q", out)
	}
	if out := c.ok(append(more, "status", testDID)...); !strings.Contains(out, "sage-did register "+testDID+option) {
		t.Errorf("status printed %q", out)
	}
	if err := c.run(append(commitArgs, "--yes", "--application", path)...); !has(err, "sage-did status "+testDID+option) {
		t.Errorf("commit: %v", err)
	}
	if err := c.run(append(more, "register", testDID)...); !has(err, "sage-did status "+testDID+option) {
		t.Errorf("register: %v", err)
	}
	c.node.edit(func(n *node) { n.made, n.down = n.made.Add(-5*time.Minute), true })
	if err := c.run(append(more, "register", testDID)...); !has(err, "endpoint 0", "sent nothing", "sage-did register "+testDID+option) {
		t.Errorf("register: %v", err)
	}
	c.node.edit(func(n *node) { n.does, n.down = reverts, false })
	if err := c.run(append(more, "register", testDID)...); !has(err, "sage-did withdraw "+testDID+option) {
		t.Errorf("register: %v", err)
	}
	c.node.edit(func(n *node) { n.made = n.made.Add(-time.Hour) })
	if out := c.ok(append(more, "status", testDID)...); !strings.Contains(out, "sage-did withdraw "+testDID+option) {
		t.Errorf("status printed %q", out)
	}
	c.node.edit(func(n *node) { n.made, n.does = n.made.Add(time.Hour), mines })
	if out := c.ok(append(more, "register", testDID)...); !strings.HasSuffix(out, "sage-did activate "+testDID+"\n") { // it has no --application
		t.Errorf("register printed %q", out)
	}
}

// They have the other flags too: without them the next command would act on
// another network or account.
func TestHintsHaveTheFlags(t *testing.T) {
	c := newCmd(t)
	s, err := (&cli.Keys{}).Store()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create(file.ID{DID: mustDID(t), Role: file.RoleRegistryTx, Name: "second"}, file.KeyTypeSecp256k1, secret.From([]byte("p")), file.WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	network, keys := c.network("other.json", "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512"), filepath.Join(c.home, ".sage", "keys")
	more := []string{"--network", network, "--account", "second", "--keys", keys}
	flags := " --network '" + network + "' --keys '" + keys + "' --account 'second'"
	if out := c.ok(slices.Concat(commitArgs, []string{"--yes"}, more)...); !strings.HasSuffix(out, "sage-did register "+testDID+flags+"\n") {
		t.Errorf("commit printed %q", out)
	}
	c.node.edit(func(n *node) { n.made = n.made.Add(-5 * time.Minute) })
	for _, args := range [][]string{{"register", testDID}, {"status", testDID}, {"withdraw", testDID}} {
		if err := c.run(args...); !has(err, "another registry or account", "--network, --keys or --account") || has(err, "you can repeat") {
			t.Errorf("%v without the flags: %v", args, err)
		}
	}
	if got := c.node.calls(); len(got) != 1 {
		t.Errorf("sent %v", got)
	}
	if out := c.ok(append(more, "register", testDID)...); !strings.HasSuffix(out, "sage-did activate "+testDID+flags+"\n") {
		t.Errorf("register printed %q", out)
	}
	if out := c.ok(append(more, "status", testDID)...); !strings.Contains(out, "\"sage-did resolve "+testDID+" --network '"+network+"'\"") {
		t.Errorf("status printed %q", out)
	}
}

// The agent is registered, whatever becomes of the file.
func TestApplicationThatStays(t *testing.T) {
	c := newCmd(t)
	c.committed(5 * time.Minute)
	dir := filepath.Dir(c.applications()[0])
	if err := os.Chmod(dir, 0o500); err != nil { // #nosec G302 -- a directory
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) // #nosec G302 -- a directory
	out, errOut, err := c.exec("", "register", testDID)
	if err != nil || !strings.HasPrefix(out, "registered\nNext") || !strings.Contains(errOut, "warning: the agent is registered, but its application is still there") {
		t.Errorf("%v, %q, %q", err, out, errOut)
	}
	if out := c.ok("status", testDID); !strings.HasPrefix(out, "registered") {
		t.Errorf("status printed %q", out)
	}
}

// The next command after a registration that this computer cannot remember.
func TestNoteThatCannotBeWritten(t *testing.T) {
	c := newCmd(t)
	if err := os.Mkdir(filepath.Join(c.home, ".sage", "registered"), 0o500); err != nil {
		t.Fatal(err)
	}
	if out, errOut, err := c.exec("", "activate", testDID); err != nil || out == "" || !strings.Contains(errOut, "warning: \"commit\" will not know that "+testDID+" is registered") {
		t.Errorf("%v, %q, %q", err, out, errOut)
	}
}

// A new application replaces the file and does not write over it: a crash in
// between would destroy the salt of a stake that is paid.
func TestWriteReplacesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.json")
	for _, v := range []string{"old", "new"} {
		if err := writeJSON(path, v); err != nil {
			t.Fatal(err)
		}
		if v == "old" {
			if err := os.Link(path, path+".link"); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, want := range map[string]string{path: `"new"`, path + ".link": `"old"`} {
		if raw, err := os.ReadFile(name); err != nil || string(raw) != want {
			t.Errorf("%s: %s, %v", name, raw, err)
		}
	}
}

// first calls f before the first read.
type first struct {
	io.Reader
	f func()
}

func (r *first) Read(b []byte) (int, error) {
	if r.f != nil {
		r.f()
		r.f = nil
	}
	return r.Reader.Read(b)
}

// Another run registers the DID while this one asks its question.
func TestRegisteredWhileAsking(t *testing.T) {
	c := newCmd(t)
	w := &writer{chain: ethereum.Config{ChainID: 31337, Registry: registry}}
	root := newCommand(&first{strings.NewReader("yes\n"), func() {
		if err := w.remember(mustDID(t)); err != nil {
			t.Error(err)
		}
	}}, io.Discard, io.Discard)
	root.SetArgs(append(commitArgs, "--passphrase-file", filepath.Join(c.home, "passphrase")))
	if err := root.ExecuteContext(t.Context()); !has(err, "registered already") || len(c.node.calls()) != 0 || len(c.applications()) != 0 {
		t.Errorf("%v, sent %v, left %v", err, c.node.calls(), c.applications())
	}
}

// Of two runs that found the same expired application, one gets the file. The
// other one must not remove it: the salt of a paid stake is in it.
func TestTwoCommitsAtOnce(t *testing.T) {
	c := newCmd(t)
	d, w := mustDID(t), &writer{}
	path := filepath.Join(c.home, "a.json")
	application := func(salt byte) ethereum.Application {
		return ethereum.Application{DID: testDID, Salt: bytes.Repeat([]byte{salt}, 32)}
	}
	old := application(0)
	for round := range 20 {
		if err := writeJSON(path, old); err != nil {
			t.Fatal(err)
		}
		var group sync.WaitGroup
		errs := make([]error, 4)
		for i := range errs {
			group.Go(func() {
				a := application(byte(i + 1))
				if errs[i] = w.save(d, path, &old, a); errs[i] != nil {
					_ = undo(path, nil, a)
				}
			})
		}
		group.Wait()
		now, err := readApplication(path)
		if err != nil {
			t.Fatal(err)
		}
		winner := int(now.Salt[0]) - 1
		for i, err := range errs {
			if (err == nil) != (i == winner) || err != nil && !errors.Is(err, errChanged) {
				t.Errorf("round %d: %d of %v has the file", round, winner, errs)
			}
		}
	}
	if err := drop(path, old); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the application of another run was removed: %v", err)
	}
}
