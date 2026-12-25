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
	w.write(".sage/network.json", fmt.Sprintf(`{"chainId": %d, "registry": %q, "endpoints": [%q], "singleTrustedNode": true}`, chainID, c.registry.Hex(), c.serve()))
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
	SigningKey string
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
	seed := sha256.Sum256([]byte("sage/adapters/registry/ethereum/chaintest/account"))
	if _, errOut, err := w.try(hex.EncodeToString(seed[:])+"\n", "sage-crypto", "import", d, "--role", "account", "--in", "-"); err != nil {
		t.Fatalf("import: %s", errOut)
	}
	w.run("sage-crypto", "generate", d)
	w.run("sage-crypto", "generate", d, "--name", "next", "--type", "secp256k1")
	first, next := w.publicKey(d), w.publicKey(d, "--name", "next")

	commit := []string{"commit", d, "--name", "agent", "--endpoint", "https://agent.example", "--no-kem"}
	w.fails("nothing was sent", "sage-did", commit...)
	w.run("sage-did", append(commit, "--yes")...)
	w.fails("exists", "sage-did", append(commit, "--yes")...)
	w.fails("too soon", "sage-did", "register", d)
	c.wait(2 * time.Minute)
	c.backend.Commit()
	w.run("sage-did", "register", d)
	c.wait(2 * time.Hour)
	c.backend.Commit()
	w.run("sage-did", "activate", d)
	c.finalize()
	r, err := w.resolve(d)
	if err != nil || !r.Accepted || r.SigningKey != first || r.Owner != c.address.Hex() || len(r.Keys) != 1 {
		t.Fatalf("after the registration: %+v, %v", r, err)
	}

	w.run("sage-did", "key", "add", d, "--key", "next")
	w.run("sage-did", "key", "revoke", d, "--public-key", first)
	w.run("sage-did", "update", d, "--endpoint", "https://moved.example")
	c.finalize()
	r, err = w.resolve(d)
	if err != nil || !r.Accepted || r.SigningKey != next || r.Endpoint != "https://moved.example" || len(r.Keys) != 1 {
		t.Fatalf("after the changes: %+v, %v", r, err)
	}

	w.run("sage-did", "deactivate", d)
	c.finalize()
	if r, err = w.resolve(d); err == nil || r.Accepted || r.Active {
		t.Errorf("after the deactivation: %+v, %v", r, err)
	}
	if left, _ := filepath.Glob(filepath.Join(w.home, ".sage", "applications", "*")); len(left) != 0 {
		t.Errorf("a finished application is still there: %v", left)
	}
}
