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
	"encoding/json"
	"errors"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/internal/cli"
)

const (
	testDID  = "did:sage:ethereum:did-test"
	registry = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
)

type cmd struct {
	t    *testing.T
	home string
}

// newCmd makes a home directory with the three keys of an agent and a network
// whose only node fails every request.
func newCmd(t *testing.T) *cmd {
	t.Helper()
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	t.Cleanup(node.Close)
	c := &cmd{t: t, home: t.TempDir()}
	t.Setenv("HOME", c.home)
	t.Setenv("USERPROFILE", c.home)
	if _, err := cli.Home(); err != nil {
		t.Fatal(err)
	}
	c.write("passphrase", "p\n")
	c.write(".sage/network.json", `{"chainId": 31337, "registry": "`+registry+`", "endpoints": ["`+node.URL+`"], "singleTrustedNode": true}`)
	s, err := (&cli.Keys{}).Store()
	if err != nil {
		t.Fatal(err)
	}
	for r, k := range map[file.Role]file.KeyType{file.RoleSigning: file.KeyTypeEd25519, file.RoleKEM: file.KeyTypeX25519, file.RoleRegistryTx: file.KeyTypeSecp256k1} {
		if err := s.Create(file.ID{DID: mustDID(t), Role: r}, k, secret.From([]byte("p")), file.WriteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func mustDID(t *testing.T) did.DID {
	t.Helper()
	d, err := cli.ParseDID(testDID)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (c *cmd) write(name, content string) string {
	c.t.Helper()
	path := filepath.Join(c.home, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		c.t.Fatal(err)
	}
	return path
}

func (c *cmd) run(args ...string) error {
	var out, errOut bytes.Buffer
	root := newCommand(strings.NewReader(""), &out, &errOut)
	root.SetArgs(append(args, "--passphrase-file", filepath.Join(c.home, "passphrase")))
	return root.ExecuteContext(c.t.Context())
}

func TestCommandsReachTheNode(t *testing.T) {
	c := newCmd(t)
	for _, args := range [][]string{
		{"resolve", testDID},
		{"commit", testDID, "--name", "a", "--endpoint", "https://a.example", "--yes"},
		{"commit", testDID, "--name", "a", "--endpoint", "https://a.example", "--no-kem", "--yes"},
		{"activate", testDID},
		{"withdraw", testDID},
		{"close", testDID, "--yes"},
		{"card", "generate", testDID},
		{"deactivate", testDID},
		{"update", testDID, "--endpoint", "https://a.example"},
		{"key", "add", testDID},
		{"key", "set-kem", testDID},
		{"key", "revoke", testDID, "--public-key", strings.Repeat("ab", 32)},
	} {
		if err := c.run(args...); err == nil || !strings.Contains(err.Error(), "endpoint 0") {
			t.Errorf("%v: %v, want the error of the node", args, err)
		}
	}
	if _, err := os.Stat(filepath.Join(c.home, ".sage", "applications")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an application was written although nothing was sent: %v", err)
	}
}

func TestArguments(t *testing.T) {
	c := newCmd(t)
	big := c.write("big.json", `{"a": "`+strings.Repeat("x", did.MaxCapabilitiesBytes)+`"}`)
	commit := func(more ...string) []string {
		return append([]string{"commit", testDID, "--name", "a", "--endpoint", "https://a.example", "--yes"}, more...)
	}
	for name, a := range map[string]struct {
		args []string
		want string
	}{
		"another method":      {[]string{"resolve", "did:web:a"}, "did:web:a"},
		"no name":             {[]string{"commit", testDID, "--endpoint", "https://a.example"}, "name"},
		"http endpoint":       {[]string{"update", testDID, "--endpoint", "http://a.example"}, "https"},
		"commit over http":    {[]string{"commit", testDID, "--name", "a", "--endpoint", "http://a.example"}, "https"},
		"fee":                 {commit("--max-fee", "1e3"), "1e3"},
		"unknown key":         {commit("--key", "other"), "signing key \"other\""},
		"unknown kem key":     {commit("--kem-key", "other"), "kem key \"other\""},
		"unknown account":     {commit("--account", "other"), "account key \"other\""},
		"capabilities":        {commit("--capabilities", filepath.Join(c.home, "missing")), "missing"},
		"long capabilities":   {commit("--capabilities", big), "capabilities"},
		"nothing to register": {[]string{"register", testDID}, "no such file"},
		"key that is not hex": {[]string{"key", "revoke", testDID, "--public-key", "xyz"}, "hex"},
		"private key flag":    {commit("--private-key", "00"), "unknown flag"},
		"rpc flag":            {commit("--rpc", "https://node.example/key"), "unknown flag"},
		"missing network":     {[]string{"resolve", testDID, "--network", filepath.Join(c.home, "missing")}, "network"},
	} {
		if err := c.run(a.args...); err == nil || !strings.Contains(err.Error(), a.want) {
			t.Errorf("%s: got %v, want an error with %q", name, err, a.want)
		}
	}
}

func TestApplicationFile(t *testing.T) {
	c := newCmd(t)
	path, err := applicationPath("", mustDID(t))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) != filepath.Join(c.home, ".sage", "applications") {
		t.Errorf("path %s", path)
	}
	a := ethereum.Application{ChainID: 31337, DID: "did:sage:ethereum:other", Keys: []ethereum.ApplicationKey{{Data: []byte{1}, Proof: []byte{2}}}, Salt: bytes.Repeat([]byte{3}, 32)}
	if err := writeApplication(path, a); err != nil {
		t.Fatal(err)
	}
	if err := writeApplication(path, a); !errors.Is(err, fs.ErrExist) {
		t.Errorf("an application was replaced: %v", err)
	}
	if got, err := readApplication(path); err != nil || got.DID != a.DID || !bytes.Equal(got.Salt, a.Salt) || !bytes.Equal(got.Keys[0].Proof, a.Keys[0].Proof) {
		t.Errorf("read %+v, %v", got, err)
	}
	if err := c.run("register", testDID); err == nil || !strings.Contains(err.Error(), a.DID) {
		t.Errorf("an application of another DID: %v", err)
	}
	if err := c.run("commit", testDID, "--name", "a", "--endpoint", "https://a.example", "--yes"); err == nil || !strings.Contains(err.Error(), a.DID) {
		t.Errorf("a second application: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("a failed command removed the application: %v", err)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.run("register", testDID); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("a damaged application: %v", err)
	}
}

func TestNetworkFile(t *testing.T) {
	c := newCmd(t)
	for name, f := range map[string]struct {
		content string
		ok      bool
	}{
		"full":           {`{"chainId": 1, "registry": "` + registry + `", "endpoints": ["https://a.example", "https://b.example"], "confirmations": 12, "maxBlockAge": "5m"}`, true},
		"misspelled":     {`{"chainId": 1, "registry": "` + registry + `", "endpoints": ["https://a.example"], "singleTrusted": true}`, false},
		"two values":     {`{"chainId": 1} {"chainId": 2}`, false},
		"not a duration": {`{"chainId": 1, "maxBlockAge": "5"}`, false},
		"negative chain": {`{"chainId": -1}`, false},
		"empty":          {``, false},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := (&tool{network: c.write("other.json", f.content)}).config()
			if (err == nil) != f.ok {
				t.Fatalf("got %v", err)
			}
			if f.ok && (cfg.ChainID != 1 || cfg.Registry != registry || len(cfg.Endpoints) != 2 || cfg.SingleTrustedNode || cfg.Confirmations != 12 || cfg.MaxBlockAge != 5*time.Minute) {
				t.Errorf("got %+v", cfg)
			}
		})
	}
	// One node that nobody called trusted is not enough.
	path := c.write("other.json", `{"chainId": 1, "registry": "`+registry+`", "endpoints": ["https://a.example"]}`)
	if err := c.run("resolve", testDID, "--network", path); !errors.Is(err, ethereum.ErrConfig) {
		t.Errorf("a single node: %v", err)
	}
}

func TestEther(t *testing.T) {
	for in, want := range map[string]string{
		"0": "0", "1": "1000000000000000000", "0.05": "50000000000000000", "12.000000000000000001": "12000000000000000001", "0.": "0",
	} {
		got, err := parseEther(in)
		if err != nil || got.String() != want {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", ".5", "-1", "+1", "1e18", "0x1", "1,5", "1.2.3", "0.0000000000000000001", " 1"} {
		if got, err := parseEther(in); err == nil {
			t.Errorf("%q was read as %s wei", in, got)
		}
	}
	for wei, want := range map[string]string{"0": "0", "1": "0.000000000000000001", "50000000000000000": "0.05", "12000000000000000000": "12"} {
		n, _ := new(big.Int).SetString(wei, 10)
		if got := formatEther(n); got != want {
			t.Errorf("%s wei: %s, want %s", wei, got, want)
		}
	}
}

func TestConfirm(t *testing.T) {
	for answer, ok := range map[string]bool{"yes\n": true, "yes": true, " yes \r\n": true, "y\n": false, "YES\n": false, "no\n": false, "\nyes\n": false, "": false} {
		var out bytes.Buffer
		w := &writer{tool: &tool{in: strings.NewReader(answer), errOut: &out}}
		if err := w.confirm("Pay?"); (err == nil) != ok || !strings.Contains(out.String(), "Pay?") {
			t.Errorf("%q: %v after %q", answer, err, out.String())
		}
	}
	if err := (&writer{yes: true}).confirm("Pay?"); err != nil {
		t.Error(err)
	}
}

func TestEndpoint(t *testing.T) {
	for in, ok := range map[string]bool{
		"https://a.example": true, "https://a.example:8443/agent?x=1": true,
		"": false, "a.example": false, "http://a.example": false, "https://": false, "https://:443": false, "https://user:pass@a.example": false, "https://a b": false,
	} {
		if err := checkEndpoint(in); (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestView(t *testing.T) {
	d := mustDID(t)
	raw, err := json.Marshal(newView(did.Record{
		DID: d, IsActive: true, Name: "a", Capabilities: []byte(`{"x":1}`), PublicKEMKey: []byte{0xaa},
		Keys: []did.Key{{Type: did.KeyTypeEd25519, KeyData: []byte{1}}, {Type: did.KeyTypeECDSA, KeyData: []byte{2}}},
	}, did.Observation{Source: "s", Block: 7}))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"accepted":false`, `"capabilities":{"x":1}`, `"kemKey":"aa"`, `{"type":"ed25519","key":"01"},{"type":"secp256k1","key":"02"}`, `"block":7`, testDID} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("no %s in %s", want, raw)
		}
	}
}
