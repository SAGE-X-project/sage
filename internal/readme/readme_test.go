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
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	"github.com/sage-x-project/sage/core/wire"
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
	// A fence in any other form would not be compared, and one without a
	// language could hide Go.
	for i, fence := range regexp.MustCompile("(?m)^.*(```|~~~).*$").FindAllString(string(markdown), -1) {
		if i%2 == 0 && fence != "```go" && fence != "```bash" || i%2 == 1 && fence != "```" {
			t.Errorf("README.md has the fence %q; use only ```go, ```bash and ```, without anything before or after", fence)
		}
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

// anchors returns the names that GitHub gives to the headings of a Markdown
// text. It does not number headings that occur twice.
func anchors(markdown string) []string {
	text := regexp.MustCompile("(?ms)^```.*?^```$").ReplaceAllString(markdown, "")
	var out []string
	for _, heading := range submatches(regexp.MustCompile(`(?m)^#+ +(.*?) *$`), text) {
		name := regexp.MustCompile(`[^\p{L}\p{N}_ -]`).ReplaceAllString(strings.ToLower(heading), "")
		out = append(out, strings.ReplaceAll(name, " ", "-"))
	}
	return out
}

// TestLinks: the links to files of this repository and to their headings lead
// somewhere.
func TestLinks(t *testing.T) {
	read := func(name string) string {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	for _, name := range []string{"README.md", "SECURITY.md", "docs/cli/cli-guide-en.md", "docs/cli/cli-guide-ko.md"} {
		from, links := filepath.Join("../..", name), 0
		for _, link := range submatches(regexp.MustCompile(`\]\(([^)]+)\)`), read(from)) {
			if strings.Contains(link, "://") {
				continue
			}
			links++
			path, anchor, _ := strings.Cut(link, "#")
			target := from
			if path != "" {
				target = filepath.Join(filepath.Dir(from), path)
			}
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s links to %s, which does not exist", name, link)
			} else if anchor != "" && !slices.Contains(anchors(read(target)), anchor) {
				t.Errorf("%s links to %s, which has no such heading", name, link)
			}
		}
		if links == 0 {
			t.Errorf("found no links in %s", name)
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
func open(t *testing.T, name string, c clock.Clock, log io.Writer) httpwire.Config {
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
	agent, err := openAgent(self, dir, passphrase, config, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := agent.Resolver.Resolve(t.Context(), self); err == nil {
		t.Error("a node that fails gave a record")
	}
	if _, ok := agent.Resolver.(*did.CachingResolver); !ok {
		t.Errorf("the resolver is a %T, without a cache", agent.Resolver)
	}
	return agent
}

// serve starts a server with TLS on a loopback address. The result can reach
// it, which newConnections cannot.
func serve(t *testing.T, server func(origin string) *http.Server) (string, *fetch.Client, *x509.CertPool) {
	t.Helper()
	listener := httptest.NewUnstartedServer(nil)
	origin := "https://" + listener.Listener.Addr().String()
	listener.Config = server(origin)
	listener.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	listener.StartTLS()
	t.Cleanup(listener.Close)
	options := fetch.DefaultOptions()
	options.RootCAs = x509.NewCertPool()
	options.RootCAs.AddCert(listener.Certificate())
	connections, err := fetch.NewRegistry(fetch.RegistryOptions{Options: options, DevelopmentLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	return origin, connections, options.RootCAs
}

// TestPlaintext: README.md says that every server refuses what arrives without
// TLS, and that the reason is in the log.
func TestPlaintext(t *testing.T) {
	var log strings.Builder
	bob := open(t, "bob", clock.NewFixed(time.Unix(1788609600, 0)), &log)
	const origin = "https://bob.example" // behind a proxy, for example
	all := func(did.DID) bool { return true }
	messages, err := newServer(bob, origin, answer(all))
	if err != nil {
		t.Fatal(err)
	}
	if messages.ReadHeaderTimeout <= 0 || messages.ReadTimeout <= 0 {
		t.Error("the server waits without a limit")
	}
	endpoint, err := newEndpoint(bob, origin, http.NotFoundHandler(), all)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := newSocket(bob, answer(all))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(socket.Close)
	for name, h := range map[string]http.Handler{"messages": messages.Handler, "endpoint": endpoint, "socket": socket} {
		log.Reset()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://bob.example"+httpwire.Path, strings.NewReader("{}")))
		if !strings.Contains(log.String(), "reason=plaintext") {
			t.Errorf("%s: the log has %q", name, log.String())
		}
	}
}

// TestEndpoint runs the example of an HTTP endpoint without messages.
func TestEndpoint(t *testing.T) {
	now := clock.NewFixed(time.Unix(1788609600, 0))
	alice, bob, carol := open(t, "alice", now, t.Output()), open(t, "bob", now, t.Output()), open(t, "carol", now, t.Output())
	agents := registry{clock: now, records: map[string]did.Record{}}
	alice.Resolver, bob.Resolver, carol.Resolver = agents, agents, agents
	for _, a := range []httpwire.Config{alice, bob, carol} {
		agents.add(t, a, "https://agent.example")
	}
	now.Advance(core.RecommendedClockSkew + time.Second)

	tool := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "" || r.Header.Get("Mcp-Protocol-Version") == "" || r.Header.Get("Content-Type") == "" {
			t.Errorf("the tool does not get what an MCP server needs: %v", r.Header)
		}
		if r.Header.Get("Mcp-Session-Id") != "" {
			t.Error("the tool gets a header that is neither signed nor named")
		}
		w.Header().Set("Mcp-Session-Id", "s")
		_, _ = w.Write([]byte("result"))
	})
	origin, loopback, _ := serve(t, func(origin string) *http.Server {
		endpoint, err := newEndpoint(bob, origin, tool, func(d did.DID) bool { return d.Equal(alice.Self) })
		if err != nil {
			t.Fatal(err)
		}
		return &http.Server{Handler: endpoint, ReadHeaderTimeout: time.Second}
	})
	for _, c := range []struct {
		name       string
		from, peer httpwire.Config
		status     int // 0: no response that the peer signed
	}{
		{"allowed", alice, bob, http.StatusOK},
		{"not allowed", carol, bob, http.StatusForbidden},
		{"another peer", alice, carol, 0},
	} {
		client, err := newHTTPClient(c.from, loopback, c.peer.Self)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/tool", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range []string{"Accept", "Content-Type", "Mcp-Protocol-Version", "Mcp-Session-Id"} {
			request.Header.Set(h, "application/json")
		}
		r, err := client.Do(request)
		if c.status == 0 {
			if err == nil {
				_ = r.Body.Close()
				t.Errorf("%s: status %d", c.name, r.StatusCode)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if r.Header.Get("Mcp-Session-Id") != "" {
			t.Errorf("%s: the caller gets an unsigned header", c.name)
		}
		body, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil || r.StatusCode != c.status || (c.status == http.StatusOK) != (string(body) == "result") {
			t.Errorf("%s: %d %q, %v", c.name, r.StatusCode, body, err)
		}
	}
	// Without a signature the tool does not run.
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/tool", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := loopback.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = plain.Body.Close()
	if plain.StatusCode != http.StatusUnauthorized {
		t.Errorf("a request without a signature: %d", plain.StatusCode)
	}
}

// TestExamples runs the examples: alice asks bob over HTTP and WebSocket on a
// loopback address, and checks the card of bob.
func TestExamples(t *testing.T) {
	ctx, now := t.Context(), clock.NewFixed(time.Unix(1788609600, 0))
	if _, err := ethereum.NewResolver(network()); err != nil {
		t.Error(err)
	}
	alice, bob, carol := open(t, "alice", now, t.Output()), open(t, "bob", now, t.Output()), open(t, "carol", now, t.Output())
	agents := registry{clock: now, records: map[string]did.Record{}}
	alice.Resolver, bob.Resolver, carol.Resolver = agents, agents, agents

	handler := answer(func(d did.DID) bool { return d.Equal(alice.Self) })
	socket, err := newSocket(bob, handler)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(socket.Close)
	origin, loopback, roots := serve(t, func(origin string) *http.Server {
		server, err := newServer(bob, origin, handler)
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		mux.Handle("/", server.Handler)
		mux.Handle("/socket", socket)
		server.Handler = mux
		return server
	})
	agents.add(t, alice, "https://alice.example")
	agents.add(t, bob, origin)
	agents.add(t, carol, "https://carol.example")

	question := func(from httpwire.Config, to did.DID) ([]byte, error) {
		t.Helper()
		return ask(ctx, from, loopback, to, []byte("the time"))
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
	conn, err := dial(ctx, alice, loopback, roots, "wss"+strings.TrimPrefix(origin, "https")+"/socket")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	message := wire.Message{ID: "m-1", Recipient: bob.Self, Payload: []byte("the date")}
	if r, err := conn.Send(ctx, message); err != nil || string(r.Data()) != fmt.Sprintf("%s asked %q", alice.Self, "the date") {
		t.Errorf("over WebSocket: %q, %v", r.Data(), err)
	}
	delete(agents.records, carol.Self.String())
	if _, err := question(carol, bob.Self); !errors.Is(err, core.ErrAuthentication) {
		t.Errorf("an agent that is not registered: %v", err)
	}
	if _, err := question(alice, carol.Self); !errors.Is(err, core.ErrAuthentication) {
		t.Errorf("a message to an agent that is not registered: %v", err)
	}
	public, err := newConnections()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ask(ctx, alice, public, bob.Self, nil); !errors.Is(err, fetch.ErrURL) && !errors.Is(err, fetch.ErrAddress) {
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
