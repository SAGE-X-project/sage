# SAGE - Secure Agent Guarantee Engine

SAGE is a Go library that you embed in an agent or in an MCP host. It gives a program three things:

- **Integrity.** Messages, HTTP requests and their responses are signed. A changed, repeated or redirected one is refused.
- **Origin.** A sender is a decentralized identifier (DID) such as `did:sage:ethereum:my-agent`. Its keys are in a registry contract on Ethereum, each signing key with a proof that the agent holds it.
- **Encryption.** Two agents can agree on session keys with HPKE and seal data with them. This version of the specification defines no message that carries sealed data, so messages between agents rely on TLS, which SAGE requires. See [Session keys](#session-keys).

SAGE is not a server or an agent framework. It does not decide what a sender may do, and it does not inspect the content of a message.

- [State](#state)
- [What SAGE does not protect against](#what-sage-does-not-protect-against)
- [Modules](#modules)
- [Quick start](#quick-start)
- [Tools](#tools)
- [Networks](#networks)
- [Earlier code](#earlier-code)
- [Build and test](#build-and-test)
- [Documentation](#documentation)
- [Contributing and support](#contributing-and-support)
- [License](#license)

## State

This code implements version **0.9.0-draft.1.1** of the [SAGE specification](https://github.com/SAGE-X-project/sage-spec/tree/main/v1). It is a draft:

- There is no release of it yet, and the API can still change.
- There is no deployment of its registry contract yet.
- We do not claim an independent security audit.

The releases of this repository up to `v1.5.2` are earlier code with another wire format. In spite of the higher number they are older, and the two do not work together.

## What SAGE does not protect against

- **Readers of the content.** A signature hides nothing. Whoever terminates TLS can read a message, such as a proxy in front of the agent. Clients and servers refuse to talk without TLS. You can allow it for a loopback address and, for a server, behind a proxy that terminates TLS.
- **A sender that lies.** A valid signature proves who sent a message, not that it is true, harmless or allowed. The name, the description and the metadata of an agent are its own words.
- **A stolen key, until it is revoked.** A revocation counts when its block is final, on Ethereum usually after 13 to 20 minutes. The adapter accepts a block that is up to 30 minutes old (`MaxBlockAge`), so a single node that lies can hide a revocation for that long. A verifier may use the answer for up to 5 minutes more, or 1 minute with the settings below.
- **A lost or stolen account key.** The key of the registry account can be neither revoked nor replaced. Whoever steals it takes the agent, its stake and the money in the account. If you lose it, nobody can change the agent, revoke its keys or get the stake back. Keep a backup of it.
- **What the registry shows.** Everybody can read the entry of an agent, and it stays on the chain after the agent is closed. The name and the description cannot be changed. Put no personal data in an entry. The operators of your nodes see which agents you look up.
- **A mix-up of networks.** A DID does not name its network. Give each program one network and one registry for a chain.
- **A repeated action.** After an error the peer may have handled the message all the same. The receiver accepts a second `Send` as a new message, so make your actions safe to repeat. Or send it again with the same `Message.ID`, and let the handler of the receiver remember the sender and the ID of everything it has done. The example `ask` below takes a new ID for every call.
- **Overload.** The size of each input is bounded, but the number of requests is not. A message from an unknown DID costs a read of the registry, so limit the rate of senders you do not know.

The chapters of the specification list what else is open, under "Known residual risks".

## Modules

| Module | What it does | Direct dependencies |
|---|---|---|
| `github.com/sage-x-project/sage/core` | the protocol: signatures, messages over HTTP, DIDs, agent cards, handshake, sessions | `filippo.io/edwards25519`, `github.com/decred/dcrd/dcrec/secp256k1/v4`, `golang.org/x/crypto` |
| `github.com/sage-x-project/sage/adapters/keystore/file` | keeps private keys in encrypted files | `core`, `golang.org/x/crypto` |
| `github.com/sage-x-project/sage/adapters/registry/ethereum` | reads the registry, registers agents and changes their entries | `core`, `github.com/ethereum/go-ethereum` |
| `github.com/sage-x-project/sage/adapters/websocket` | carries messages over WebSocket | `core`, `github.com/gorilla/websocket` |
| `github.com/sage-x-project/sage` | the command-line tools and the [earlier code](#earlier-code) | `core`, the adapters and those in [go.mod](go.mod) |

CI fails when `core` or an adapter imports anything else ([core](core/scripts/check-budget.sh), [adapters](adapters/scripts/check-budget.sh)). The core opens no file, reads no environment variable and prints nothing. Only its package `fetch` opens connections; for these, Go itself reads the DNS settings and the certificate authorities of the system.

## Quick start

You need Go 1.26 or later. The version of a module will be the one of the specification, `v0.9.0-draft.1.1`, with a tag that begins with the directory of the module, such as `core/v0.9.0-draft.1.1`. There are no such tags yet, so name a commit of the branch `spec/0.9.0-draft.1.1`. The first command prints the newest one, which replaces `COMMIT` in the others. You need the last one only for WebSocket:

```bash
git ls-remote https://github.com/SAGE-X-project/sage.git spec/0.9.0-draft.1.1
go get github.com/sage-x-project/sage/core@COMMIT
go get github.com/sage-x-project/sage/adapters/keystore/file@COMMIT
go get github.com/sage-x-project/sage/adapters/registry/ethereum@COMMIT
go get github.com/sage-x-project/sage/adapters/websocket@COMMIT
```

The default module proxy does not take the name of this branch. For the root module, `@latest` is the earlier code.

The examples leave out the imports: `file`, `ethereum` and `websocket` are the adapters, the other SAGE packages are in `core/`. CI compiles and runs them ([internal/readme](internal/readme/example_test.go)).

### Open an agent

The agent needs a signing key and an entry in the registry. The [tools](#tools) make both. There is no public registry yet, so deploy the contract yourself, for example [on a local node](docs/cli/cli-guide-en.md#the-network-file). `keyDir` is the directory of `sage-crypto`, usually `~/.sage/keys`. `did.Parse` makes the DID from its text, and `secret.From` the passphrase from bytes.

Register the address of the agent as scheme and host only, such as `https://agent.example`: in lower case, without a path, a slash at the end or the port 443. The messages go to `/messages` of this address, and `newServer` below needs the same text as `origin`.

```go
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
```

- The URL of a node often holds an access key. Load the URLs from a file that only the agent can read, and do not log the `ethereum.Config`.
- The resolver asks every node for the same finalized block and fails if they differ. The cache keeps a result for at most one minute.
- `MemStore` forgets everything when the process ends. So that nobody can repeat an old message, a new process refuses messages that are dated earlier than one minute after its start. So it answers nobody in its first minute.
- If several processes serve one agent, they need one common store: a `replay.Store` that you write for your database. It must check and reserve a nonce in one atomic step, keep it for 15 minutes, never drop one earlier to make room, and refuse old messages after a loss of data. `go doc github.com/sage-x-project/sage/core/replay.Store` has the exact rules.
- Keep the clock of the machine synchronized. When it is more than a minute ahead, peers refuse the messages of the agent. When it is behind, the agent accepts a revoked key for that much longer.
- For one local node, set `SingleTrustedNode = true` and `Confirmations = 1` in the `ethereum.Config`. The node must make blocks at an interval, for example `anvil --block-time 2`. Otherwise the adapter does not see the last transaction, and it refuses the newest block with `ErrStale` once that is 30 minutes old. To reach an agent on the same machine, set `DevelopmentLoopback: true` and the `RootCAs` of its certificate in the `fetch.RegistryOptions` of `newConnections`. Use these settings for development only.

### Answer messages

`core/httpwire` carries signed messages over HTTP. The handler gets a message only after every check has passed. Every refused message gets the same answer, and the reason goes to your log. When the registry cannot be read, the log says only that the resolver failed; `Resolve` of the resolver returns the cause. So call it with the DID of your own agent when the program starts: a wrong node or contract address shows at once.

```go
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
```

Serve it with `ServeTLS`. The server refuses every message that arrives without TLS. Behind a proxy that terminates TLS, set `Plaintext: httpwire.PlaintextBehindProxy` in the `ServerOptions`. Then the proxy must refuse requests without TLS, nothing but the proxy may reach the server, and the network between them can read every message.

### Send a message

```go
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
```

`Send` returns only a response that the peer signed for this message.

### Use WebSocket

A connection carries the same messages. Give the server the same `httpwire.Config` as `newServer`: with a replay store of its own, it would accept a message a second time that the other server has had already.

```go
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
```

`Send` of the connection returns only a signed answer, as over HTTP. The server ends a connection after 60 seconds without a message, and a refused message or a failed `Send` ends it too; then `dial` again.

Serve a `websocket.Server` like `newServer`, with `ServeTLS` and `ReadHeaderTimeout`. The specification names no path for WebSocket, so tell your peers which one you use. `http.Server.Shutdown` does not end these connections; call `Close` of the `websocket.Server`.

### Check an agent card

An agent card is a signed JSON document in which an agent describes itself.

```go
// checkCard verifies a card that should be the one of the agent want. The
// result has the keys and the endpoint of the registry, not those of the card.
func checkCard(ctx context.Context, agent httpwire.Config, want did.DID, data []byte) (card.VerifiedCard, error) {
	verifier, err := card.NewVerifier(agent.Clock, agent.Settings, agent.Resolver)
	if err != nil {
		return card.VerifiedCard{}, err
	}
	return verifier.Verify(ctx, want, data)
}
```

### HTTP endpoints without messages

An MCP server has an HTTP format of its own and cannot use `/messages`. An `Endpoint` verifies the HTTP requests themselves and signs the responses (RFC 9421), with the same keys, resolver and replay store.

```go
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
```

`connections` comes from `newConnections`. An `Endpoint` cannot stream. It holds the request and the response in memory, up to 16 MiB each, and the request before its signature is checked, so bound the number of connections. The client takes a response of up to 1 MiB, or `MaxResponseBytes` of its `fetch.Options`. Serve it like `newServer`, with timeouts and `ServeTLS`.

The client signs the method, the address, the body with its content type, the date and its DID, but no other header, such as `Mcp-Session-Id` of MCP. The handler gets only signed headers and those that you name in `UnsignedHeaders`. In the same way the client removes unsigned response headers, unless you name them in `TransportOptions.UnsignedHeaders`. A server that keeps MCP sessions needs `Mcp-Session-Id` in both. Whoever terminates TLS can change such a header, so never decide by it who the caller is.

### Session keys

`core/hpke` is the handshake in which two agents agree on a session, and `core/session` seals and opens its records. The agent that answers a handshake must give `Precheck` of its `hpke.Responder` to the `ServerOptions` too. 0.9.0-draft.1.1 defines no message that carries such a record, so do not expect another implementation to understand one. A session does not notice that a key was revoked: call `Recheck` at least every 5 minutes while you use it. There is no forward secrecy within a session. See `go doc github.com/sage-x-project/sage/core/hpke`.

## Tools

`sage-crypto` manages the keys of your agents in an encrypted store. `sage-did` registers agents, changes their entries, and makes and checks agent cards.

```bash
git clone --branch spec/0.9.0-draft.1.1 https://github.com/SAGE-X-project/sage.git
cd sage
make build-crypto build-did
./build/bin/sage-crypto --help
./build/bin/sage-did --help
```

`sage-vectors` checks this implementation against the test vectors of the specification. Take the branch that the command above names. The branch `main` and the releases up to `v1.5.2` have earlier tools with the same names: their `sage-crypto generate` writes the private key to the screen or into a plain file. Until the first release of 0.9.0, `--version` prints `1.5.2` for both, so look for the command `import` in `sage-crypto --help`, which only the new tool has. The guide goes through every task: [English](docs/cli/cli-guide-en.md), [Korean](docs/cli/cli-guide-ko.md).

## Networks

`ethereum` is the only chain that 0.9.0-draft.1.1 can resolve. The parser accepts `did:sage:solana:...`, but the specification does not define how to look such an agent up.

**There is no deployment of the registry for 0.9.0 yet**, and the new code has no default address. You name the network, the contract and the nodes yourself. The contract is in [sage-contracts](https://github.com/SAGE-X-project/sage-contracts/tree/main/v1/ethereum).

The new code does not accept records in the earlier deployments, because they do not meet the rules of 0.9.0-draft.1.1 for key proofs. Register those agents again.

## Earlier code

Do not use these parts for new work:

- **`pkg/`** is the library of the releases up to `v1.5.2`, together with packages for later drafts of the specification (`...010`, `...011`). Much of it is marked as deprecated. It does not implement 0.9.0-draft.1.1. The library of `v1.5.2` in it will be deleted.
- **`examples/`** and **`api/`** belong to that earlier library.
- **`cmd/sage-registry-worker`** is a part of the packages for later drafts and does nothing on its own.
- **`cmd/sage-verify`** is a health check of the earlier version and not a tool of 0.9.0. Its command `deployment` prints the contract address of its configuration, but a verifier of 0.9.0 does not trust the earlier registries. Do not share its output: it shows the RPC URL as it is, and such a URL often holds an access key.
- **`sdk/`** has clients in Python, TypeScript, Rust and Java. They are experimental and do not work with the Go code: they do not implement the HTTP signatures or the handshake of SAGE. Do not rely on them for security.

## Build and test

```bash
(cd core && go test ./...)
adapters/scripts/each-module.sh go test ./...
go test ./cmd/sage-crypto ./cmd/sage-did ./internal/readme
```

The first command tests the core, the second every adapter, also against contracts on a chain in the test process, and the third the tools and the examples of this file. They need no node and no network, except to download modules. `go test ./...` in the root directory also tests the earlier code and takes much longer.

After a change to a Go block of this file, change the same region in `internal/readme/example_test.go`. A test compares the two.

## Documentation

- [SAGE specification 0.9.0-draft.1.1](https://github.com/SAGE-X-project/sage-spec/tree/main/v1)
- Guide to the tools: [English](docs/cli/cli-guide-en.md), [Korean](docs/cli/cli-guide-ko.md)
- API: `go doc` for each package, for example `(cd core && go doc -all ./httpwire)`
- [CI and the versions of the specification](docs/dev/ci-version-suites.md)
- [Changelog](CHANGELOG.md)
- [Index of all documents](docs/INDEX.md). Most of the others describe the earlier code.

## Contributing and support

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Report bugs as [issues](https://github.com/SAGE-X-project/sage/issues), but security problems as described in [SECURITY.md](SECURITY.md).

## License

GNU Lesser General Public License v3.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).

- You can use SAGE in commercial and proprietary applications, change it and distribute it.
- If you distribute it, you must provide the source code of SAGE, allow the library to be relinked and keep the LGPL-3.0 notices. [INSTALL.md](INSTALL.md) has instructions.
- You do not need to publish the source code of an application that uses SAGE.

The contracts in [sage-contracts](https://github.com/SAGE-X-project/sage-contracts) have the MIT License. The clients in `sdk/` follow the license of this repository (LGPL-3.0) while they live in it. When they move to repositories of their own, they take the license of the Rust core that they bind to.
