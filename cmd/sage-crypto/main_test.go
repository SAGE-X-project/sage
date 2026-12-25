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
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/adapters/keystore/file"
)

const testDID = "did:sage:ethereum:crypto-test"

// keyHex is the private key of the first account that every local Ethereum test
// node publishes, with its address as those nodes print it.
const (
	keyHex  = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
	address = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
)

// TestMain runs the tool itself when a test starts this program again.
func TestMain(m *testing.M) {
	if os.Getenv("SAGE_TEST_MAIN") != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

type cmd struct {
	t   *testing.T
	dir string
}

func newCmd(t *testing.T) *cmd {
	t.Helper()
	c := &cmd{t: t, dir: t.TempDir()}
	c.write("passphrase", "correct horse\n")
	return c
}

func (c *cmd) write(name, content string) string {
	c.t.Helper()
	path := filepath.Join(c.dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		c.t.Fatal(err)
	}
	return path
}

func (c *cmd) run(stdin string, args ...string) (string, error) {
	var out, errOut bytes.Buffer
	root := newCommand(strings.NewReader(stdin), &out, &errOut)
	root.SetArgs(append(args, "--keys", filepath.Join(c.dir, "keys"), "--passphrase-file", filepath.Join(c.dir, "passphrase")))
	err := root.ExecuteContext(c.t.Context())
	return out.String() + errOut.String(), err
}

func (c *cmd) ok(args ...string) string {
	c.t.Helper()
	out, err := c.run("", args...)
	if err != nil {
		c.t.Fatalf("%v: %v", args, err)
	}
	return out
}

func field(out, name string) string {
	m := regexp.MustCompile(`(?m)^` + name + ` +(\S+)$`).FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	return m[1]
}

func TestLifeOfKeys(t *testing.T) {
	c := newCmd(t)
	for _, k := range []struct {
		args              []string
		role, kind        string
		publicKeyInDigits int
	}{
		{nil, "signing", "ed25519", 64},
		{[]string{"--name", "next", "--type", "secp256k1"}, "signing", "secp256k1", 130},
		{[]string{"--role", "kem"}, "kem", "x25519", 64},
		{[]string{"--role", "account"}, "account", "secp256k1", 130},
	} {
		made := c.ok(append([]string{"generate", testDID}, k.args...)...)
		if field(made, "DID") != testDID || field(made, "role") != k.role || field(made, "type") != k.kind || len(field(made, "public key")) != k.publicKeyInDigits {
			t.Errorf("generate %v printed\n%s", k.args, made)
		}
		if (field(made, "address") != "") != (k.role == "account") {
			t.Errorf("only an account has an address:\n%s", made)
		}
		if _, err := c.run("", append([]string{"generate", testDID}, k.args...)...); !errors.Is(err, file.ErrExists) {
			t.Errorf("a second key %v: %v", k.args, err)
		}
		var show []string
		for i := 0; i < len(k.args); i += 2 {
			if k.args[i] != "--type" {
				show = append(show, k.args[i:i+2]...)
			}
		}
		if again := c.ok(append([]string{"show", testDID}, show...)...); again != made {
			t.Errorf("show printed\n%swant\n%s", again, made)
		}
	}
	list := c.ok("list")
	for _, line := range []string{`signing +ed25519`, `signing +next +secp256k1`, `kem +x25519`, `account +secp256k1`} {
		if !regexp.MustCompile(`(?m)^` + testDID + ` +` + line + `$`).MatchString(list) {
			t.Errorf("no line %q in\n%s", line, list)
		}
	}

	if _, err := c.run("", "delete", testDID, "--name", "next"); err == nil {
		t.Error("a key was deleted without --yes")
	}
	c.ok("show", testDID, "--name", "next")
	c.ok("delete", testDID, "--name", "next", "--yes")
	if _, err := c.run("", "show", testDID, "--name", "next"); !errors.Is(err, file.ErrNotFound) {
		t.Errorf("a deleted key: %v", err)
	}
	c.ok("show", testDID)
}

func TestImport(t *testing.T) {
	c := newCmd(t)
	out, err := c.run(keyHex+"\n", "import", testDID, "--role", "account", "--in", "-")
	if err != nil || field(out, "address") != address {
		t.Fatalf("from standard input: %v\n%s", err, out)
	}
	key := c.write("key", "0x"+keyHex)
	fromFile := c.ok("import", testDID, "--name", "file", "--type", "secp256k1", "--in", key)
	if field(fromFile, "public key") != field(out, "public key") {
		t.Errorf("another key from the file:\n%s", fromFile)
	}
	if _, err := os.Stat(key); err != nil {
		t.Errorf("the imported file is gone: %v", err)
	}
	for name, args := range map[string][]string{
		"no source":      {"import", testDID},
		"missing file":   {"import", testDID, "--name", "x", "--in", filepath.Join(c.dir, "missing")},
		"another format": {"import", testDID, "--name", "x", "--in", key, "--format", "pem"},
		"zero key":       {"import", testDID, "--name", "x", "--in", c.write("zero", strings.Repeat("0", 64))},
	} {
		if out, err := c.run("", args...); err == nil {
			t.Errorf("%s: no error, but\n%s", name, out)
		}
	}
	if list := c.ok("list"); strings.Count(list, testDID) != 2 {
		t.Errorf("a refused key was stored:\n%s", list)
	}
}

func TestArguments(t *testing.T) {
	c := newCmd(t)
	for _, args := range [][]string{
		{"generate"},
		{"generate", "did:web:example"},
		{"generate", testDID, "--role", "registry"},
		{"generate", testDID, "--type", "rsa"},
		{"generate", testDID, "--role", "kem", "--type", "ed25519"},
		{"generate", testDID, "--role", "account", "--type", "ed25519"},
		{"generate", testDID, "--name", "Not/Allowed"},
		{"generate", testDID, "--private-key", keyHex},
		{"generate", testDID, "--passphrase", "p"},
		{"show", testDID},
		{"show", "x"},
		{"delete", testDID, "--yes"},
		{"delete", "x", "--yes"},
		{"export", testDID},
	} {
		if out, err := c.run("", args...); err == nil {
			t.Errorf("%v: no error, but\n%s", args, out)
		}
	}
	if list := c.ok("list"); strings.Contains(list, testDID) {
		t.Errorf("a refused command stored a key:\n%s", list)
	}
}

// Scripts see only the exit status.
func TestExitStatus(t *testing.T) {
	c := newCmd(t)
	for want, args := range map[int][]string{0: {"list"}, 1: {"show", testDID}} {
		var out, errOut bytes.Buffer
		tool := exec.CommandContext(t.Context(), os.Args[0], append(args, "--keys", filepath.Join(c.dir, "keys"), "--passphrase-file", filepath.Join(c.dir, "passphrase"))...)
		tool.Env, tool.Stdout, tool.Stderr = append(os.Environ(), "SAGE_TEST_MAIN=1"), &out, &errOut
		err := tool.Run()
		if got := tool.ProcessState.ExitCode(); got != want || (err == nil) != (errOut.Len() == 0) || (err == nil) == (out.Len() == 0) {
			t.Errorf("%v: status %d, printed %q and %q", args, got, &out, &errOut)
		}
	}
}

// No command prints a private key, whatever the format.
func TestNothingPrintsAPrivateKey(t *testing.T) {
	c := newCmd(t)
	raw, err := hex.DecodeString(keyHex)
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.run(keyHex, "import", testDID, "--type", "secp256k1", "--in", "-")
	if err != nil {
		t.Fatal(err)
	}
	out += c.ok("show", testDID) + c.ok("list")
	c.write("passphrase", "wrong\n")
	for _, args := range [][]string{{"show", testDID}, {"import", testDID, "--type", "secp256k1", "--in", "-"}} {
		more, err := c.run(keyHex, args...)
		if err == nil {
			t.Fatalf("%v: no error", args)
		}
		out += more + err.Error()
	}
	if strings.Contains(strings.ToLower(out), keyHex) || strings.Contains(out, string(raw)) || strings.Contains(out, "correct horse") {
		t.Errorf("a secret was printed:\n%s", out)
	}
}

func TestListOfADamagedStore(t *testing.T) {
	c := newCmd(t)
	c.ok("generate", testDID)
	entries, err := filepath.Glob(filepath.Join(c.dir, "keys", "*.sagekey"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("%v, %v", entries, err)
	}
	digits := strings.TrimSuffix(filepath.Base(entries[0]), ".sagekey")
	c.write("keys/"+strings.Repeat("a", len(digits))+".sagekey", "{}")
	out, err := c.run("", "list")
	if err == nil || !strings.Contains(out, testDID) {
		t.Errorf("want the good entry and an error, got %v\n%s", err, out)
	}
}
