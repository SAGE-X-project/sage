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

// Package readme holds the Go examples of README.md. What stands between
// "// README:" and "// README end" is in README.md too, and TestReadme fails
// when the two differ. The other tests run the examples.
package readme

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/adapters/websocket"
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/card"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/core/wire"
)

// README: open an agent

// network names the chain, the registry contract and two nodes that different
// operators run. The addresses are examples.
func network() ethereum.Config {
	return ethereum.DefaultConfig(11155111, "0x0123456789012345678901234567890123456789",
		"https://node-a.example/key", "https://node-b.example/key")
}

// openAgent connects the agent self to its key and to the registry.
func openAgent(self did.DID, keyDir string, passphrase secret.Bytes, network ethereum.Config, log *slog.Logger) (httpwire.Config, error) {
	var none httpwire.Config
	keys, err := file.Open(keyDir)
	if err != nil {
		return none, err
	}
	signer, err := keys.Signer(file.ID{DID: self, Role: file.RoleSigning}, passphrase)
	if err != nil {
		return none, err
	}
	settings, err := core.NewSettings(
		core.WithSpecVersion(string(core.V0_9_0_Draft1_1)),
		core.WithTracer(obs.SlogTracer{Logger: log})) // why a message was refused
	if err != nil {
		return none, err
	}
	registry, err := ethereum.NewResolver(network)
	if err != nil {
		return none, err
	}
	resolver, err := did.NewCachingResolver(network.Clock, settings, registry, 1000)
	if err != nil {
		return none, err
	}
	// The nonces of received messages, so that none is accepted twice. Here one
	// sender can send 1000 messages in 6 minutes.
	nonces, err := replay.NewMemStore(network.Clock, replay.Capacity{PerOwner: 1000, PerScope: 50_000, Total: 100_000})
	if err != nil {
		return none, err
	}
	return httpwire.Config{Clock: network.Clock, Settings: settings, Store: nonces,
		Resolver: resolver, Self: self, Signer: signer}, nil
}

// README end

// README: answer messages

// answer is the application.
func answer(allowed func(did.DID) bool) wire.Handler {
	return func(_ context.Context, m wire.VerifiedMessage) (wire.Response, error) {
		// The signature proves who asks. Whether they may is for you to decide.
		from := m.Provenance().Signer()
		if !allowed(from) {
			return wire.Response{Outcome: wire.Failure}, nil
		}
		return wire.Response{Outcome: wire.Success, Data: fmt.Appendf(nil, "%s asked %q", from, m.Payload())}, nil
	}
}

// newServer answers the messages of other agents at POST /messages. origin is
// the address that they use, such as "https://agent.example".
func newServer(agent httpwire.Config, origin string, handler wire.Handler) (*http.Server, error) {
	messages, err := httpwire.NewServer(agent, httpwire.ServerOptions{Origin: origin, Handler: handler})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle(httpwire.Path, messages)
	return &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second}, nil
}

// README end

// README: send a message

// newConnections connects to public addresses only, because the owner of a
// registry entry chooses its endpoint.
func newConnections() (*fetch.Client, error) {
	return fetch.NewRegistry(fetch.RegistryOptions{Options: fetch.DefaultOptions()})
}

// ask sends a question to the agent peer and returns the answer that it signed.
func ask(ctx context.Context, agent httpwire.Config, connections *fetch.Client, peer did.DID, question []byte) ([]byte, error) {
	client, err := httpwire.NewClient(agent, connections)
	if err != nil {
		return nil, err
	}
	found, err := did.ResolveAgent(ctx, agent.Resolver, peer, did.Policy{Clock: agent.Clock, Settings: agent.Settings})
	if err != nil {
		return nil, err
	}
	answer, err := client.Send(ctx, found.Profile().Endpoint, wire.Message{ID: rand.Text(), Recipient: peer, Payload: question})
	if err != nil {
		return nil, err
	}
	if answer.Outcome() != wire.Success {
		return nil, fmt.Errorf("%s did not answer the question: %s", peer, answer.Outcome())
	}
	return answer.Data(), nil
}

// README end

// README: use WebSocket

// newSocket answers the same messages over WebSocket. It is an http.Handler.
func newSocket(agent httpwire.Config, handler wire.Handler) (*websocket.Server, error) {
	return websocket.NewServer(websocket.Config(agent), websocket.ServerOptions{
		Handler: handler, Timeouts: websocket.DefaultTimeouts()})
}

// dial opens a connection, for example to "wss://agent.example/socket". When
// roots is nil, it trusts the certificate authorities of the system.
func dial(ctx context.Context, agent httpwire.Config, connections *fetch.Client, roots *x509.CertPool, url string) (*websocket.Conn, error) {
	client, err := websocket.NewClient(websocket.Config(agent), connections,
		websocket.ClientOptions{Timeouts: websocket.DefaultTimeouts(), RootCAs: roots})
	if err != nil {
		return nil, err
	}
	return client.Dial(ctx, url)
}

// README end

// README: check an agent card

// checkCard verifies a card that should be the one of the agent want. The
// result has the keys and the endpoint of the registry, not those of the card.
func checkCard(ctx context.Context, agent httpwire.Config, want did.DID, data []byte) (card.VerifiedCard, error) {
	verifier, err := card.NewVerifier(agent.Clock, agent.Settings, agent.Resolver)
	if err != nil {
		return card.VerifiedCard{}, err
	}
	return verifier.Verify(ctx, want, data)
}

// README end

// README: protect an HTTP endpoint

// newEndpoint protects tool, an HTTP handler such as that of an MCP
// server without streaming.
func newEndpoint(agent httpwire.Config, origin string, tool http.Handler, allowed func(did.DID) bool) (*httpwire.Endpoint, error) {
	return httpwire.NewEndpoint(agent, httpwire.EndpointOptions{
		Origin:    origin,
		Challenge: `Signature realm="my-agent"`,
		// Headers that tool gets although the signature does not cover them.
		UnsignedHeaders: []string{"Accept", "Mcp-Protocol-Version"},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			request, ok := httpwire.RequestFrom(r.Context())
			if !ok || !allowed(request.Provenance().Signer()) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			tool.ServeHTTP(w, r)
		}),
	})
}

// newHTTPClient signs every request and returns only responses that peer signed.
func newHTTPClient(agent httpwire.Config, connections *fetch.Client, peer did.DID) (*http.Client, error) {
	transport, err := httpwire.NewTransport(agent, connections, httpwire.TransportOptions{Peer: peer})
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: transport, Timeout: 30 * time.Second}, nil
}

// README end
