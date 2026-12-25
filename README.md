# SAGE - Secure Agent Guarantee Engine

SAGE is a Go library that you embed in an agent or in an MCP host. It gives a program three things:

- **Integrity.** Messages, HTTP requests and their responses are signed. A changed, repeated or redirected one is refused.
- **Origin.** A sender is a decentralized identifier (DID) such as `did:sage:ethereum:my-agent`. Its keys are in a registry contract on Ethereum, each signing key with a proof that the agent holds it.
- **Encryption.** The core seals records with session keys. The handshake that gives two agents such keys is not in the core yet, so messages between agents rely on TLS for now.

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

- **Readers of the content.** A signature hides nothing. Whoever terminates TLS can read a message. Use `https`, as the specification requires for every address except loopback.
- **A sender that lies.** A valid signature proves who sent a message, not that it is true, harmless or allowed. The name, the description and the metadata of an agent are its own words.
- **A stolen key, until it is revoked.** A revocation counts when its block is final, on Ethereum after 13 to 20 minutes. A verifier may use an earlier answer of the registry for up to 5 minutes more.
- **A mix-up of networks.** A DID does not name its network. Give each program one network and one registry for a chain.
- **Overload.** The size of each input is bounded, but the number of requests is not. A message from an unknown DID costs a read of the registry, so limit the rate of senders you do not know.

The chapters of the specification list what else is open, under "Known residual risks".

## Modules

| Module | What it does | Direct dependencies |
|---|---|---|
| `github.com/sage-x-project/sage/core` | the protocol: signatures, messages, DIDs, agent cards, sessions | `filippo.io/edwards25519`, `github.com/decred/dcrd/dcrec/secp256k1/v4`, `golang.org/x/crypto` |
| `github.com/sage-x-project/sage/adapters/keystore/file` | keeps private keys in encrypted files | `core`, `golang.org/x/crypto` |
| `github.com/sage-x-project/sage/adapters/registry/ethereum` | reads the registry, registers agents and changes their entries | `core`, `github.com/ethereum/go-ethereum` |
| `github.com/sage-x-project/sage` | the command-line tools and the [earlier code](#earlier-code) | `core`, both adapters and those in [go.mod](go.mod) |

CI fails when `core` or an adapter imports anything else ([core](core/scripts/check-budget.sh), [adapters](adapters/scripts/check-budget.sh)). The core opens no file, reads no environment variable and prints nothing. Only its package `fetch` opens connections.

## Quick start

You need Go 1.26 or later. The modules have no version tag yet, so name a commit of the branch `spec/0.9.0-draft.1.1`:

```bash
git ls-remote https://github.com/SAGE-X-project/sage.git spec/0.9.0-draft.1.1   # prints the newest COMMIT
go get github.com/sage-x-project/sage/core@COMMIT
go get github.com/sage-x-project/sage/adapters/keystore/file@COMMIT
go get github.com/sage-x-project/sage/adapters/registry/ethereum@COMMIT
```

`go get` does not take the name of this branch. For the root module, `@latest` is the earlier code.

The examples leave out the imports: `file` and `ethereum` are the two adapters, the other SAGE packages are in `core/`. CI compiles and runs them ([internal/readme](internal/readme/example_test.go)).

### Open an agent

The agent needs a signing key and an entry in the registry. The [tools](#tools) make both. There is no public registry yet, so deploy the contract yourself, for example [on a local node](docs/cli/cli-guide-en.md#the-network-file). `keyDir` is the directory of `sage-crypto`, usually `~/.sage/keys`.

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
	// The nonces of received messages, so that none is accepted twice.
	nonces, err := replay.NewMemStore(network.Clock, replay.Capacity{PerOwner: 1000, PerScope: 50_000, Total: 100_000})
	if err != nil {
		return none, err
	}
	return httpwire.Config{Clock: network.Clock, Settings: settings, Store: nonces,
		Resolver: resolver, Self: self, Signer: signer}, nil
}
```

- The resolver asks every node for the same finalized block and fails if they differ. The cache keeps a result for at most one minute.
- `MemStore` forgets everything when the process ends. So that nobody can repeat an old message, a new process refuses all messages for the first minute.
- If several processes serve one agent, they need one common store. Write a `replay.Store` for your database.

### Answer messages

`core/httpwire` carries signed messages over HTTP. The handler gets a message only after every check has passed. Every refused message gets the same answer, and the reason goes to your log.

```go
// newServer answers the messages of other agents at POST /messages. origin is
// the address that they use, such as "https://agent.example".
func newServer(agent httpwire.Config, origin string, allowed func(did.DID) bool) (*http.Server, error) {
	messages, err := httpwire.NewServer(agent, httpwire.ServerOptions{
		Origin: origin,
		Handler: func(_ context.Context, m wire.VerifiedMessage) (wire.Response, error) {
			// The signature proves who asks. Whether they may is for you to decide.
			from := m.Provenance().Signer()
			if !allowed(from) {
				return wire.Response{Outcome: wire.Failure}, nil
			}
			return wire.Response{Outcome: wire.Success, Data: fmt.Appendf(nil, "%s asked %q", from, m.Payload())}, nil
		},
	})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle(httpwire.Path, messages)
	return &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second}, nil
}
```

Serve it with `ServeTLS`, or behind a proxy that terminates TLS.

### Send a message

```go
// newClient connects to public addresses only, because the owner of a registry
// entry chooses its endpoint.
func newClient(agent httpwire.Config) (*httpwire.Client, error) {
	connections, err := fetch.NewRegistry(fetch.RegistryOptions{Options: fetch.DefaultOptions()})
	if err != nil {
		return nil, err
	}
	return httpwire.NewClient(agent, connections)
}

// ask sends a question to the agent peer and returns the answer that it signed.
func ask(ctx context.Context, agent httpwire.Config, client *httpwire.Client, peer did.DID, question []byte) ([]byte, error) {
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

An MCP server has an HTTP format of its own and cannot use `/messages`. For such endpoints, `core/httpsig` signs and verifies plain HTTP requests and responses (RFC 9421), with the same keys, resolver and replay store. See `Signer` and `Verifier` in the package documentation: `go doc github.com/sage-x-project/sage/core/httpsig`.

## Tools

`sage-crypto` manages the keys of your agents in an encrypted store. `sage-did` registers agents, changes their entries, and makes and checks agent cards.

```bash
make build-crypto build-did
./build/bin/sage-crypto --help
./build/bin/sage-did --help
```

Until the first release of 0.9.0, `--version` still prints `1.5.2`. The guide goes through every task: [English](docs/cli/cli-guide-en.md), [Korean](docs/cli/cli-guide-ko.md).

## Networks

`ethereum` is the only chain that 0.9.0-draft.1.1 can resolve. The parser accepts `did:sage:solana:...`, but the specification does not define how to look such an agent up.

**There is no deployment of the registry for 0.9.0 yet**, and no default address in the code. You name the network, the contract and the nodes yourself. The contract is in [sage-contracts](https://github.com/SAGE-X-project/sage-contracts/tree/main/v1/ethereum).

The new code does not accept records in the earlier deployments, because they do not meet the rules of 0.9.0-draft.1.1 for key proofs. Register those agents again.

## Earlier code

Do not use these parts for new work:

- **`pkg/`** is the library of the releases up to `v1.5.2`, together with packages for later drafts of the specification (`...010`, `...011`). Much of it is marked as deprecated. It does not implement 0.9.0-draft.1.1 and will be deleted.
- **`examples/`** and **`api/`** belong to that earlier library.
- **`cmd/sage-verify`** is a health check of the earlier version and not a tool of 0.9.0. Its command `deployment` prints the contract address of its configuration, but a verifier of 0.9.0 does not trust the earlier registries. Do not share its output: it shows the RPC URL as it is, and such a URL often holds an access key.
- **`sdk/`** has clients in Python, TypeScript, Rust and Java. They are experimental and do not work with the Go code: they do not implement the HTTP signatures or the handshake of SAGE. Do not rely on them for security.

## Build and test

```bash
(cd core && go test ./...)                       # the core
adapters/scripts/each-module.sh go test ./...    # every adapter, also against contracts on a chain in the test process
go test ./cmd/sage-crypto ./cmd/sage-did ./internal/readme
```

These tests need no node and no network, except to download modules. `go test ./...` in the root directory also tests the earlier code and takes much longer.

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
