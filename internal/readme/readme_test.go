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

package readme

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/card"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/secret"
)

// goBlocks returns the Go code blocks of a Markdown text.
func goBlocks(markdown string) []string {
	return submatches(regexp.MustCompile("(?ms)^```go\n(.*?)^```$"), markdown)
}

// regions returns the parts of a Go file that belong to README.md.
func regions(source string) []string {
	return submatches(regexp.MustCompile(`(?ms)^// README: [^\n]+\n\n(.*?)\n// README end$`), source)
}

func submatches(re *regexp.Regexp, s string) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

// TestReadme: every Go block of README.md is code that this package compiles.
func TestReadme(t *testing.T) {
	markdown, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("example_test.go")
	if err != nil {
		t.Fatal(err)
	}
	blocks, want := goBlocks(string(markdown)), regions(string(source))
	// Any other fence with Go, such as an indented one, would not be compared.
	if fences := regexp.MustCompile("(?mi)^[ \t>]*(```|~~~)[ \t]*go").FindAllString(string(markdown), -1); len(fences) != len(blocks) {
		t.Errorf("README.md has %d fences with Go, and %d of them have the form that is compared", len(fences), len(blocks))
	}
	if marks := strings.Count(string(source), "// README: "); len(want) == 0 || len(want) != marks {
		t.Fatalf("example_test.go has %d regions and %d marks", len(want), marks)
	}
	if len(blocks) != len(want) {
		t.Fatalf("README.md has %d Go blocks, example_test.go has %d regions", len(blocks), len(want))
	}
	for i := range want {
		if blocks[i] != want[i] {
			t.Errorf("Go block %d of README.md differs from its region in example_test.go:\n%s\nwant\n%s", i+1, blocks[i], want[i])
		}
	}
}

// registry stands for the Ethereum adapter, whose tests run on a chain
// (adapters/registry/ethereum/chaintest).
type registry struct {
	clock   clock.Clock
	records map[string]did.Record
}

func (r registry) Resolve(_ context.Context, d did.DID) (did.Record, did.Observation, error) {
	now, err := r.clock.Now()
	rec, ok := r.records[d.String()]
	if !ok {
		err = errors.Join(err, ethereum.ErrNotFound)
	}
	return rec, did.Observation{At: now, Source: "test"}, err
}

func (r registry) add(t *testing.T, a httpwire.Config, endpoint string) {
	t.Helper()
	key := a.Signer.Public().Bytes()
	proof, err := crypto.SignPoP(t.Context(), a.Signer, a.Self.AsSent(), key)
	if err != nil {
		t.Fatal(err)
	}
	now, err := r.clock.Now()
	if err != nil {
		t.Fatal(err)
	}
	r.records[a.Self.String()] = did.Record{DID: a.Self, Name: "test", Endpoint: endpoint, IsActive: true, CreatedAt: now, UpdatedAt: now,
		Keys: []did.Key{{Type: did.KeyTypeEd25519, KeyData: key, Signature: proof.Bytes(), Verified: true}}}
}

// open runs openAgent for a new agent with a new key. Its registry is a node
// on a loopback address that fails.
func open(t *testing.T, name string, c clock.Clock) httpwire.Config {
	t.Helper()
	self, err := did.Parse("did:sage:ethereum:" + name)
	if err != nil {
		t.Fatal(err)
	}
	dir, passphrase := t.TempDir()+"/keys", secret.From([]byte("correct horse battery staple"))
	keys, err := file.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Create(file.ID{DID: self, Role: file.RoleSigning}, file.KeyTypeEd25519, passphrase, file.WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	node := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(node.Close)
	config := ethereum.DefaultConfig(31337, network().Registry, node.URL)
	config.SingleTrustedNode, config.Clock = true, c

	if _, err := openAgent(self, dir, secret.From([]byte("wrong")), config, slog.New(slog.DiscardHandler)); !errors.Is(err, file.ErrDecrypt) {
		t.Errorf("a wrong passphrase: %v", err)
	}
	agent, err := openAgent(self, dir, passphrase, config, slog.New(slog.NewTextHandler(t.Output(), nil)))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := agent.Resolver.Resolve(t.Context(), self); err == nil {
		t.Error("a node that fails gave a record")
	}
	return agent
}

// TestExamples runs the examples: alice asks bob over HTTP on a loopback
// address, and checks his card.
func TestExamples(t *testing.T) {
	ctx, now := t.Context(), clock.NewFixed(time.Unix(1788609600, 0))
	if _, err := ethereum.NewResolver(network()); err != nil {
		t.Error(err)
	}
	alice, bob, carol := open(t, "alice", now), open(t, "bob", now), open(t, "carol", now)
	agents := registry{clock: now, records: map[string]did.Record{}}
	alice.Resolver, bob.Resolver, carol.Resolver = agents, agents, agents

	listener := httptest.NewUnstartedServer(nil)
	origin := "http://" + listener.Listener.Addr().String()
	server, err := newServer(bob, origin, func(d did.DID) bool { return d.Equal(alice.Self) })
	if err != nil {
		t.Fatal(err)
	}
	listener.Config = server
	listener.Start()
	t.Cleanup(listener.Close)
	agents.add(t, alice, "https://alice.example")
	agents.add(t, bob, origin)
	agents.add(t, carol, "https://carol.example")

	loopback, err := fetch.NewRegistry(fetch.RegistryOptions{Options: fetch.DefaultOptions(), DevelopmentLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	question := func(from httpwire.Config, to did.DID) ([]byte, error) {
		t.Helper()
		client, err := httpwire.NewClient(from, loopback)
		if err != nil {
			t.Fatal(err)
		}
		return ask(ctx, from, client, to, []byte("the time"))
	}

	// README.md says that a new server refuses every message for a minute.
	if _, err := question(alice, bob.Self); !errors.Is(err, core.ErrAuthentication) {
		t.Errorf("a new replay store: %v", err)
	}
	now.Advance(core.RecommendedClockSkew + time.Second)

	answer, err := question(alice, bob.Self)
	if want := fmt.Sprintf("%s asked %q", alice.Self, "the time"); err != nil || string(answer) != want {
		t.Errorf("answer %q, %v, want %q", answer, err, want)
	}
	if _, err := question(carol, bob.Self); err == nil || errors.Is(err, core.ErrAuthentication) {
		t.Errorf("an agent that is not allowed: %v", err)
	}
	delete(agents.records, carol.Self.String())
	if _, err := question(carol, bob.Self); !errors.Is(err, core.ErrAuthentication) {
		t.Errorf("an agent that is not registered: %v", err)
	}
	if _, err := question(alice, carol.Self); !errors.Is(err, core.ErrAuthentication) {
		t.Errorf("a message to an agent that is not registered: %v", err)
	}
	client, err := newClient(alice)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ask(ctx, alice, client, bob.Self, nil); !errors.Is(err, fetch.ErrURL) && !errors.Is(err, fetch.ErrAddress) {
		t.Errorf("the client of README.md connects to a loopback address: %v", err)
	}

	record, err := did.ResolveAgent(ctx, agents, bob.Self, did.Policy{Clock: now, Settings: bob.Settings})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := card.NewSigner(now, bob.Signer)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(ctx, record)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := checkCard(ctx, alice, bob.Self, signed.Bytes()); err != nil || c.Endpoint() != origin {
		t.Errorf("the card of bob: %q, %v", c.Endpoint(), err)
	}
	if _, err := checkCard(ctx, alice, alice.Self, signed.Bytes()); !errors.Is(err, core.ErrAuthentication) {
		t.Errorf("the card of bob as that of alice: %v", err)
	}
	changed := slices.Clone(signed.Bytes())
	changed[strings.Index(string(changed), `"name":"test"`)+8] = 'b'
	if _, err := checkCard(ctx, alice, bob.Self, changed); !errors.Is(err, core.ErrAuthentication) {
		t.Errorf("a changed card: %v", err)
	}
}
