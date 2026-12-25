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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/internal/cli"
)

const (
	testDID  = "did:sage:ethereum:did-test"
	registry = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
)

// TestMain runs the tool itself, or holds its lock, when a test starts this
// program again.
func TestMain(m *testing.M) {
	switch os.Getenv("SAGE_TEST_MAIN") {
	case "":
		os.Exit(m.Run())
	case "lock":
		_ = locked(func() error {
			fmt.Println("locked")
			time.Sleep(time.Minute)
			return nil
		})
	default:
		main()
	}
}

type cmd struct {
	t    *testing.T
	home string
	node *node
}

// newCmd makes a home directory with the three keys of an agent and a network
// with one node.
func newCmd(t *testing.T) *cmd {
	t.Helper()
	c := &cmd{t: t, home: t.TempDir(), node: newNode(t)}
	t.Setenv("HOME", c.home)
	t.Setenv("USERPROFILE", c.home)
	if _, err := cli.Home(); err != nil {
		t.Fatal(err)
	}
	c.write("passphrase", "p\n")
	c.network(".sage/network.json", registry)
	s, err := (&cli.Keys{}).Store()
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range agentKeys {
		c.write(filepath.Join(".sage/keys", name), content)
	}
	if agentKeys != nil {
		return c
	}
	for r, k := range map[file.Role]file.KeyType{file.RoleSigning: file.KeyTypeEd25519, file.RoleKEM: file.KeyTypeX25519, file.RoleRegistryTx: file.KeyTypeSecp256k1} {
		if err := s.Create(file.ID{DID: mustDID(t), Role: r}, k, secret.From([]byte("p")), file.WriteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	agentKeys = map[string]string{}
	for _, path := range c.keyFiles() {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		agentKeys[filepath.Base(path)] = string(raw)
	}
	return c
}

// agentKeys has the key files of the first test. The others use them too,
// because making a key takes a while.
var agentKeys map[string]string

func (c *cmd) keyFiles() []string {
	c.t.Helper()
	files, err := filepath.Glob(filepath.Join(c.home, ".sage", "keys", "*.sagekey"))
	if err != nil || len(files) == 0 {
		c.t.Fatalf("key files %v, %v", files, err)
	}
	return files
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

func (c *cmd) network(name, registry string) string {
	c.t.Helper()
	return c.write(name, `{"chainId": 31337, "registry": "`+registry+`", "endpoints": ["`+c.node.url+`"], "singleTrustedNode": true}`)
}

func (c *cmd) run(args ...string) error {
	_, _, err := c.exec("", args...)
	return err
}

func (c *cmd) exec(stdin string, args ...string) (stdout, stderr string, err error) {
	var out, errOut bytes.Buffer
	root := newCommand(strings.NewReader(stdin), &out, &errOut)
	root.SetArgs(append(args, "--passphrase-file", filepath.Join(c.home, "passphrase")))
	err = root.ExecuteContext(c.t.Context())
	return out.String(), errOut.String(), err
}

func TestCommandsReachTheNode(t *testing.T) {
	c := newCmd(t)
	c.node.edit(func(n *node) { n.down = true })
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
		{"key", "revoke", testDID, "--public-key", "0x" + strings.Repeat("ab", 32)},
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
		"another method":      {[]string{"resolve", "did:web:a"}, `DID "did:web:a": not a did:sage DID`},
		"malformed DID":       {[]string{"resolve", "did:sage:ethereum:a/b"}, "did identifier malformed"},
		"no name":             {[]string{"commit", testDID, "--endpoint", "https://a.example"}, "name"},
		"http endpoint":       {[]string{"update", testDID, "--endpoint", "http://a.example"}, "https"},
		"commit over http":    {[]string{"commit", testDID, "--name", "a", "--endpoint", "http://a.example"}, "https"},
		"fee":                 {commit("--max-fee", "1e3"), "1e3"},
		"unknown key":         {commit("--key", "other"), "signing key \"other\""},
		"unknown kem key":     {commit("--kem-key", "other"), "kem key \"other\""},
		"unknown account":     {commit("--account", "other"), "account key \"other\""},
		"capabilities":        {commit("--capabilities", filepath.Join(c.home, "missing")), "missing"},
		"long capabilities":   {commit("--capabilities", big), "capabilities"},
		"nothing to register": {[]string{"register", testDID}, "sage-did withdraw " + testDID},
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
	d, w := mustDID(t), &writer{chain: ethereum.Config{ChainID: 31337, Registry: registry}}
	path, err := w.homeFile("applications", d)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) != filepath.Join(c.home, ".sage", "applications") {
		t.Errorf("path %s", path)
	}
	a := ethereum.Application{ChainID: 31337, DID: "did:sage:ethereum:other", Owner: "0x1", Keys: []ethereum.ApplicationKey{{Data: []byte{1}, Proof: []byte{2}}}, Salt: bytes.Repeat([]byte{3}, 32)}
	if err := w.save(d, path, nil, a); err != nil {
		t.Fatal(err)
	}
	if err := w.save(d, path, nil, a); !errors.Is(err, errChanged) {
		t.Errorf("an application was replaced: %v", err)
	}
	if got, err := readApplication(path); err != nil || got.DID != a.DID || !bytes.Equal(got.Salt, a.Salt) || !bytes.Equal(got.Keys[0].Proof, a.Keys[0].Proof) {
		t.Errorf("read %+v, %v", got, err)
	}
	const other = "is not an application for " + testDID
	if err := c.run("register", testDID); err == nil || !strings.Contains(err.Error(), other) {
		t.Errorf("an application of another DID: %v", err)
	}
	if err := c.run("commit", testDID, "--name", "a", "--endpoint", "https://a.example", "--yes"); err == nil || !strings.Contains(err.Error(), other) {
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
	// A URL often holds an access key, and it can be in the wrong place.
	for _, content := range []string{
		`{"https://node.example/SECRET": true}`, `{"maxBlockAge": "https://node.example/SECRET"}`, `{"chainId": "https://node.example/SECRET"}`,
		`{"chainId": 1, "registry": "https://node.example/SECRET"}`, `{"chainId": 1, "registry": "` + registry + `", "endpoints": ["ftp://node.example/SECRET"], "singleTrustedNode": true}`,
	} {
		if err := c.run("resolve", testDID, "--network", c.write("other.json", content)); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: %v", content, err)
		}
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
		if err := w.confirm(t.Context(), "Pay?"); (err == nil) != ok || !strings.Contains(out.String(), "Pay?") {
			t.Errorf("%q: %v after %q", answer, err, out.String())
		}
	}
	if err := (&writer{yes: true}).confirm(t.Context(), "Pay?"); err != nil {
		t.Error(err)
	}
}

func TestEndpoint(t *testing.T) {
	const refused = "refused"
	for in, want := range map[string]string{ // the form in the warning, or none
		"https://a.example": "", "https://a.example:8443": "", "https://[2001:db8::443]": "",
		"https://a.example/": "https://a.example", "https://a.example/messages": "https://a.example",
		"https://A.example:443": "https://a.example", "https://a.example:8443/agent?x=1": "https://a.example:8443",
		"https://b\u00fccher.example": "https://agent.example", // no form of it is right as it stands
		"":                            refused, "a.example": refused, "http://a.example": refused, "https://": refused, "https://:443": refused, "https://user:pass@a.example": refused, "https://a b": refused,
	} {
		var errOut strings.Builder
		err := (&tool{errOut: &errOut}).checkEndpoint(in)
		if want == refused {
			if err == nil || errOut.Len() != 0 {
				t.Errorf("%q: %v, printed %q", in, err, errOut.String())
			}
			continue
		}
		if warned := strings.Contains(errOut.String(), "cannot reach"); err != nil || warned != (want != "") || !strings.Contains(errOut.String(), want+`": the host`) && warned {
			t.Errorf("%q: %v, printed %q", in, err, errOut.String())
		}
	}
}

// The warning is there while it can still change something.
func TestEndpointWarningComesFirst(t *testing.T) {
	c := newCmd(t)
	odd := []string{"--endpoint", "https://a.example/"}
	_, errOut, err := c.exec("no\n", slices.Concat(commitArgs, odd)...)
	if before, _, asked := strings.Cut(errOut, "Pay a stake"); err == nil || !asked || !strings.Contains(before, "cannot reach") || len(c.node.calls()) != 0 {
		t.Errorf("commit: %v, printed %q", err, errOut)
	}
	_, errOut, err = c.exec("", slices.Concat([]string{"update", testDID}, odd)...)
	if before, _, sent := strings.Cut(errOut, "transaction 0x"); err != nil || !sent || !strings.Contains(before, "cannot reach") {
		t.Errorf("update: %v, printed %q", err, errOut)
	}
}

// What no verifier accepts is refused before the account pays for it.
func TestTooLongForTheRegistry(t *testing.T) {
	c := newCmd(t)
	text := func(n int) string { return strings.Repeat("x", n) }
	for flag, o := range map[string]struct {
		value string
		want  string
	}{
		"--name":         {text(did.MaxNameBytes + 1), "over its limit"},
		"--description":  {text(did.MaxDescriptionBytes + 1), "over its limit"},
		"--endpoint":     {"https://a.example/" + text(did.MaxEndpointBytes), "over its limit"},
		"--capabilities": {c.write("big.json", `{"a": "`+text(did.MaxCapabilitiesBytes)+`"}`), "big.json"},
	} {
		if err := c.run(slices.Concat(commitArgs, []string{"--yes", flag, o.value})...); !has(err, o.want) {
			t.Errorf("%s: %v", flag, err)
		}
		if len(c.node.calls()) != 0 || len(c.applications()) != 0 {
			t.Errorf("%s: sent %v, left %v", flag, c.node.calls(), c.applications())
		}
	}
	c.ok(slices.Concat(commitArgs, []string{"--yes", "--name", text(did.MaxNameBytes), "--description", text(did.MaxDescriptionBytes)})...)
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
	for _, want := range []string{`"accepted":false`, `"capabilities":{"x":1}`, `{"type":"ed25519","key":"01"},{"type":"secp256k1","key":"02"}`, `"block":7`, testDID} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("no %s in %s", want, raw)
		}
	}
}

// kemKey is the key that others encrypt to, not the field of the record.
func TestViewOfTheKEMKey(t *testing.T) {
	d, seed := mustDID(t), secret.From(bytes.Repeat([]byte{7}, 32))
	signer, err := crypto.NewEd25519Signer(seed)
	if err != nil {
		t.Fatal(err)
	}
	signing := signer.Public().Bytes()
	proof, err := crypto.SignPoP(t.Context(), signer, d.String(), signing)
	if err != nil {
		t.Fatal(err)
	}
	kem, err := crypto.NewX25519KEMKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)))
	if err != nil {
		t.Fatal(err)
	}
	listed := kem.Public()
	for want, field := range map[string][]byte{hex.EncodeToString(listed[:]): listed[:], "": signing} {
		view, err := judge(t.Context(), d, did.Record{
			DID: d, IsActive: true, PublicKEMKey: field,
			Keys: []did.Key{{Type: did.KeyTypeEd25519, KeyData: signing, Signature: proof.Bytes()}, {Type: did.KeyTypeX25519, KeyData: listed[:]}},
		}, did.Observation{Source: "s", At: time.Now()}, did.Policy{Clock: clock.System(), Settings: settings})
		if err != nil || !view.Accepted || view.SigningKey != hex.EncodeToString(signing) || view.KEMKey != want {
			t.Errorf("%+v, %v, want the kem key %q", view, err, want)
		}
	}
}

// Texts of an agent cannot change the terminal or the order of the output.
func TestOutputIsEscaped(t *testing.T) {
	var out bytes.Buffer
	if err := (&tool{out: &out}).print(agentView{Name: "a\x1b[2J\u009b\u202e\u2066\u200b\U000e0041b", Description: "é 한 <&>"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"a\u001b[2J\u009b\u202e\u2066\u200b\udb40\udc41b"`, `"é 한 <&>"`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %s in %s", want, &out)
		}
	}
}

// The name of a subcommand that does not exist is an error everywhere.
func TestUnknownSubcommands(t *testing.T) {
	groups := 0
	var visit func(c *cobra.Command, path []string)
	visit = func(c *cobra.Command, path []string) {
		if !c.HasSubCommands() {
			return
		}
		groups++
		root := newCommand(strings.NewReader(""), io.Discard, io.Discard)
		root.SetArgs(append(slices.Clone(path), "validate", "x"))
		if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "unknown command") {
			t.Errorf("%v: %v", path, err)
		}
		for _, sub := range c.Commands() {
			visit(sub, append(slices.Clone(path), sub.Name()))
		}
	}
	visit(newCommand(nil, nil, nil), nil)
	if groups != 3 {
		t.Errorf("%d commands with subcommands, want sage-did, key and card", groups)
	}
	var out bytes.Buffer
	root := newCommand(strings.NewReader(""), &out, io.Discard)
	root.SetArgs([]string{"key"})
	if err := root.Execute(); err != nil || !strings.Contains(out.String(), "revoke") {
		t.Errorf("no help for key: %v\n%s", err, &out)
	}
}
