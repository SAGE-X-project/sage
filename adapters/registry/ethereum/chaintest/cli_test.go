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

package chaintest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// tools runs the command-line tools of the root module, as processes of their
// own, against one chain.
type tools struct {
	t    *testing.T
	bin  string
	home string
}

func newTools(t *testing.T, c *chain) *tools {
	t.Helper()
	w := buildTools(t)
	w.write(".sage/network.json", fmt.Sprintf(`{"chainId": %d, "registry": %q, "endpoints": [%q], "singleTrustedNode": true}`, chainID, c.registry.Hex(), c.serve()))
	return w
}

func buildTools(t *testing.T) *tools {
	t.Helper()
	dir := t.TempDir()
	w := &tools{t: t, bin: filepath.Join(dir, "bin"), home: filepath.Join(dir, "home")}
	// The tools have the dependencies of the root module, not of this one.
	build := exec.CommandContext(t.Context(), "go", "build", "-o", w.bin+"/", "./cmd/sage-did", "./cmd/sage-crypto")
	build.Dir = "../../../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := os.MkdirAll(filepath.Join(w.home, ".sage"), 0o700); err != nil {
		t.Fatal(err)
	}
	w.write("passphrase", "correct horse battery staple\n")
	return w
}

func (w *tools) write(name, content string) {
	w.t.Helper()
	if err := os.WriteFile(filepath.Join(w.home, name), []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *tools) try(stdin, name string, args ...string) (stdout, stderr string, err error) {
	c := exec.CommandContext(w.t.Context(), filepath.Join(w.bin, name), append(args, "--passphrase-file", filepath.Join(w.home, "passphrase"))...)
	c.Env = []string{"HOME=" + w.home}
	c.Dir = w.home
	c.Stdin = strings.NewReader(stdin)
	var out, errOut bytes.Buffer
	c.Stdout, c.Stderr = &out, &errOut
	err = c.Run()
	return out.String(), errOut.String(), err
}

func (w *tools) run(name string, args ...string) string {
	w.t.Helper()
	out, errOut, err := w.try("", name, args...)
	if err != nil {
		w.t.Fatalf("%s %v: %v\n%s", name, args, err, errOut)
	}
	return out
}

func (w *tools) fails(want, name string, args ...string) {
	w.t.Helper()
	if _, errOut, err := w.try("", name, args...); err == nil || !strings.Contains(errOut, want) {
		w.t.Errorf("%s %v: got %v and %q, want an error with %q", name, args, err, errOut, want)
	}
}

// importAccount stores the key of the account that has money on the chain.
func (w *tools) importAccount(d string) {
	w.t.Helper()
	seed := sha256.Sum256([]byte("sage/adapters/registry/ethereum/chaintest/account"))
	if _, errOut, err := w.try(hex.EncodeToString(seed[:])+"\n", "sage-crypto", "import", d, "--role", "account", "--in", "-"); err != nil {
		w.t.Fatalf("import: %s", errOut)
	}
}

var publicKey = regexp.MustCompile(`(?m)^public key +([0-9a-f]+)$`)

func (w *tools) publicKey(args ...string) string {
	w.t.Helper()
	m := publicKey.FindStringSubmatch(w.run("sage-crypto", append([]string{"show"}, args...)...))
	if m == nil {
		w.t.Fatalf("no public key for %v", args)
	}
	return m[1]
}

type resolved struct {
	Accepted   bool
	Refusal    string
	SigningKey string
	KEMKey     string
	Endpoint   string
	Owner      string
	Active     bool
	Keys       []struct{ Type, Key string }
}

func (w *tools) resolve(d string) (r resolved, err error) {
	w.t.Helper()
	out, errOut, err := w.try("", "sage-did", "resolve", d)
	if jsonErr := json.Unmarshal([]byte(out), &r); jsonErr != nil {
		w.t.Fatalf("resolve: %v, %v\n%s", err, jsonErr, errOut)
	}
	return r, err
}

// The tools take an agent through its life with keys from the encrypted store
// only.
func TestTools(t *testing.T) {
	c := newChain(t)
	c.live = true
	w := newTools(t, c)
	const d = "did:sage:ethereum:tool-test"
	w.importAccount(d)
	w.run("sage-crypto", "generate", d)
	w.run("sage-crypto", "generate", d, "--name", "next", "--type", "secp256k1")
	w.run("sage-crypto", "generate", d, "--role", "kem")
	w.run("sage-crypto", "generate", d, "--role", "kem", "--name", "next")
	first, next := w.publicKey(d), w.publicKey(d, "--name", "next")
	kem, nextKEM := w.publicKey(d, "--role", "kem"), w.publicKey(d, "--role", "kem", "--name", "next")
	applications := func(want int) {
		t.Helper()
		if left, _ := filepath.Glob(filepath.Join(w.home, ".sage", "applications", "*")); len(left) != want {
			t.Errorf("applications %v, want %d", left, want)
		}
	}
	status := func(want string) {
		t.Helper()
		if got := w.run("sage-did", "status", d); !strings.HasPrefix(got, want) {
			t.Errorf("status %q, want %q", got, want)
		}
	}

	w.write("capabilities.json", `{"capabilities": ["sum\u009b"], "endpoints": [{"type": "docs", "uri": "https://docs.example"}]}`)
	commit := []string{"commit", d, "--name", "agent", "--endpoint", "https://agent.example", "--capabilities", filepath.Join(w.home, "capabilities.json")}
	c.wake()
	w.fails("nothing was sent", "sage-did", commit...)
	commit = append(commit, "--yes")
	w.fails("over the limit", "sage-did", append(commit, "--max-fee", "0.000001")...)
	applications(0)
	w.run("sage-did", commit...)
	w.fails("exists", "sage-did", commit...)
	w.run("sage-did", "withdraw", d)
	applications(0)
	// The stake comes back without the application too.
	w.run("sage-did", commit...)
	if err := os.RemoveAll(filepath.Join(w.home, ".sage", "applications")); err != nil {
		t.Fatal(err)
	}
	w.run("sage-did", "withdraw", d)
	w.run("sage-did", commit...)
	c.pass(2 * time.Hour)
	status("expired")
	w.run("sage-did", commit...)
	status("committed")
	w.fails("less than a minute", "sage-did", "register", d)
	applications(1)
	c.pass(2 * time.Minute)

	// The first run ends before it sees its transaction.
	kept, err := filepath.Glob(filepath.Join(w.home, ".sage", "applications", "*"))
	if err != nil || len(kept) != 1 {
		t.Fatal(kept, err)
	}
	application, err := os.ReadFile(kept[0])
	if err != nil {
		t.Fatal(err)
	}
	w.run("sage-did", "register", d)
	applications(0)
	// As if "register" had ended before it saw its transaction. Each of these
	// finds out that the agent is registered, and tidies up.
	for _, find := range []func(){
		func() { status("registered") },
		func() { w.fails("registered already", "sage-did", commit...) },
		func() { w.run("sage-did", "register", d) },
	} {
		if err := os.WriteFile(kept[0], application, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(filepath.Join(w.home, ".sage", "registered")); err != nil {
			t.Fatal(err)
		}
		find()
		applications(0)
		w.fails("registered already", "sage-did", commit...)
	}

	// The registry would take the stake for the DID again, and refuse only the
	// next step. That stays so when the account goes on with another DID.
	registered := func() {
		t.Helper()
		w.fails("registered already", "sage-did", commit...)
		status("registered")
		if got := w.run("sage-did", "register", d); !strings.HasPrefix(got, "registered") {
			t.Errorf("register %q", got)
		}
	}
	registered()
	const other = "did:sage:ethereum:tool-test-2"
	w.importAccount(other)
	w.run("sage-crypto", "generate", other)
	w.run("sage-did", "commit", other, "--name", "other", "--endpoint", "https://other.example", "--no-kem", "--yes")
	registered()
	applications(1)
	w.run("sage-did", "withdraw", other)

	c.pass(2 * time.Hour)
	w.run("sage-did", "activate", d)
	c.finalize()
	r, err := w.resolve(d)
	if err != nil || !r.Accepted || r.SigningKey != first || r.Owner != c.address.Hex() || len(r.Keys) != 2 || r.KEMKey != kem {
		t.Fatalf("after the registration: %+v, %v", r, err)
	}
	card := w.run("sage-did", "card", "generate", d)
	w.write("card.json", card)
	verify := []string{"card", "verify", d, filepath.Join(w.home, "card.json")}
	if got := w.run("sage-did", verify...); !strings.Contains(got, `"sum\u009b"`) || !strings.Contains(got, "https://docs.example") {
		t.Errorf("card %s", got)
	}
	if _, errOut, err := w.try(card, "sage-did", "card", "verify", d, "-"); err != nil {
		t.Errorf("card on standard input: %s", errOut)
	}
	w.fails("peer_mismatch", "sage-did", "card", "verify", "did:sage:ethereum:other", verify[3])
	w.fails("not an eligible key", "sage-did", "card", "generate", d, "--key", "next")

	w.run("sage-did", "key", "add", d, "--key", "next")
	w.run("sage-did", "key", "revoke", d, "--public-key", first)
	w.run("sage-did", "key", "set-kem", d, "--key", "next")
	w.run("sage-did", "update", d, "--endpoint", "https://moved.example")
	c.finalize()
	r, err = w.resolve(d)
	if err != nil || !r.Accepted || r.SigningKey != next || r.Endpoint != "https://moved.example" || len(r.Keys) != 2 || r.KEMKey != nextKEM {
		t.Fatalf("after the changes: %+v, %v", r, err)
	}
	w.fails("key_not_eligible", "sage-did", verify...)

	w.run("sage-did", "deactivate", d)
	w.run("sage-did", "deactivate", d)
	c.finalize()
	if r, err = w.resolve(d); err == nil || r.Accepted || r.Active || !strings.Contains(r.Refusal, "inactive") {
		t.Errorf("after the deactivation: %+v, %v", r, err)
	}
	w.fails("nothing was sent", "sage-did", "close", d)
	w.fails("Stake still locked", "sage-did", "close", d, "--yes")
	c.pass(30 * 24 * time.Hour)
	w.run("sage-did", "close", d, "--yes")
	w.fails("Agent already closed", "sage-did", "activate", d)
	registered()
	applications(0)
}

// The refusal of one node stops "commit" before it pays. "register" goes on,
// because the nodes know the DID by then, until it sees the transaction that the
// other node took.
func TestToolsWithOneNodeThatRefuses(t *testing.T) {
	c := newChain(t)
	c.live = true
	w := buildTools(t)
	network := func(name, first, second string) string {
		w.write(name, fmt.Sprintf(`{"chainId": %d, "registry": %q, "endpoints": [%q, %q]}`, chainID, c.registry.Hex(), first, second))
		return filepath.Join(w.home, name)
	}
	honest := network("honest.json", c.serve(), c.serve())
	lying := network("lying.json", c.serve(), c.serveExcept(refuse("eth_estimateGas", "Reveal too soon")))
	const d = "did:sage:ethereum:tool-test"
	w.importAccount(d)
	w.run("sage-crypto", "generate", d)
	commit := []string{"commit", d, "--name", "agent", "--endpoint", "https://agent.example", "--no-kem", "--yes", "--network"}
	c.wake()
	w.fails("Reveal too soon", "sage-did", append(commit, lying)...)
	w.run("sage-did", append(commit, honest)...)
	c.pass(2 * time.Minute)
	out, errOut, err := w.try("", "sage-did", "register", d, "--network", lying)
	if err != nil || !strings.HasPrefix(out, "registered") || !strings.Contains(errOut, "Reveal too soon\"; trying again") {
		t.Errorf("%v\n%s%s", err, out, errOut)
	}
}
