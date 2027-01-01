# Changelog

All notable changes to SAGE (Secure Agent Guarantee Engine) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

**Breaking:** this release removes the library of v1.5.x. A program that imports one of the removed packages does not build after the upgrade. It can stay on `v1.5.2` or move to the replacement that [Removed](#removed) names. Entries in the other lists that name a removed package describe a change made before it was removed.

### Added
- `core`, a module of its own: the protocol of SAGE 0.9.0-draft.1.1, without code of `pkg/`. It has signed messages (`wire`, `httpwire`), RFC 9421 signatures for other HTTP requests (`httpsig`), DIDs and resolution rules (`did`), agent cards (`card`), the HPKE handshake (`hpke`), sessions (`session`) and connections that can refuse private addresses (`fetch`). Its wire format is not that of the releases up to 1.5.2.
- `adapters/websocket`, a module of its own: carries the messages of `core` over WebSocket.
- `adapters/registry/ethereum`, a module of its own: its `Resolver` reads agents from two or more nodes that must agree, and its `Registrar` registers agents and changes their entries.
- Complete eip155 record observations and `didsource010.EIP155Source` for fresh DID projections, with proof checks, consistent finalized blocks and durable version continuity. The reader remains an explicit deployment boundary; no RPC, ABI or existing contract is certified.
- `sage-vectors` command (`gen`, `check`, `list`): generates the 212 test vectors of 0.9.0-draft.1.1 with the core and checks the core against them (crypto, JCS, RFC 9421, HPKE, sessions, `did:sage`, transport), among them 170 inputs that must be refused. They are published in the sage-spec repository; `make vectors` / `make vectors-check`. `pkg/vectors` has the 26 vectors of the code outside of `core`.
- `adapters/keystore/file`, a module of its own: keeps the signing, KEM and registry transaction keys of agents in encrypted files (XChaCha20-Poly1305, Argon2id). A key is named by its DID, its role and an optional name that allows rotation, never by its KeyID, and the store gives out `crypto.Signer` and `crypto.KEMKey` handles, not private keys. The `Adapter modules` workflow checks every module under `adapters/`.
- `guard010.CanonicalManifest`: validates an artifact manifest under the same limits as `ManifestCommitment` (up to 8194 JSON members) and returns the canonical bytes that the commitment hashes, so hosts no longer need the lenient `jcs.Canonicalize` for manifests.
- Repository hygiene: `.github/CODEOWNERS` (core team), `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), `.editorconfig`, `.pre-commit-config.yaml` (local hooks: gofmt, go vet, no-init gate, Go version consistency, docs index), and `tools/scripts/check-go-version.sh` (`make check-go-version`, run in the Lint job) that fails when a Dockerfile or workflow uses a Go version other than go.mod's toolchain. Dependabot reviewers point at the existing `sage-core-dev` team. The disabled end-to-end CI job (targeting a suite that never existed) and the disabled load-test workflow are removed.
- `rfc9421.ReplayGuard`, `NewNonceReplayGuard`, `NewHTTPVerifierWithReplayGuard`, `HTTPVerifier.Close`, `StrictHTTPVerificationOptions`, and new `HTTPVerificationOptions` fields (`MaxClockSkew`, `RequireContentDigest`, `RequireNonce`, `DisableReplayCheck`).
- `did.Manager.HasClient`, `MultiChainResolver.HasResolver`.
- `did.Manager.Resolver`, `did.VerifyA2ACardProofWithDID`, `did.ValidateA2ACardWithProofAndDID`.
- `http.HTTPServer.SetMaxBodyBytes`, `websocket.WSServer.SetMaxMessageBytes`, `SetRequireOrigin`; `rfc9421.MaxBodyBytes`; `hpke.ErrInitRejected`, `hpke.ServerOpts.Logger`.
- `jcs.Marshal`, `jcs.Canonicalize`; `did.ParseA2AAgentCardWithProof`; `keys.LowS`, `keys.EncodeRawECDSASignature`.
- `rfc9421.HTTPVerificationOptions.ExpectedDID`, `ExpectedKeyID`, `ExpectedAuthorities`; `rfc9421.KeyIDDID`.
- `rfc9421.HTTPVerifier.SignResponse`, `VerifyResponse`, `Canonicalizer.BuildResponseSignatureBase`, `BodyIntegrityValidator.ValidateResponseContentDigest`, `ResponseSigner`, `StrictHTTPResponseVerificationOptions`, `HTTPVerificationOptions.RequireRequestBinding`; `IsComponentCovered` now compares component parameters (`"@method";req` differs from `"@method"`).
- `session.Config.RekeyInterval`, `session.SeqSize`, `HeaderSize`, `ReplayWindowSize`, `DefaultRekeyInterval`, `ErrReplayedMessage`, `ErrStaleMessage`, `ErrDataTooShort`, `SecureSession.SendSequence`.

### Changed
- The image tag `latest` moves only with a release that is not a pre-release, whose image is signed. Before, every build of `main` moved it. Until the next such release it stays an unsigned build of `main`.
- The archives of a release and the container image have the license texts of SAGE and of the Go modules in its commands.
- `core` and the modules under `adapters/` have releases of their own, with tags such as `core/v0.9.0-draft.1.1`. Each carries the module as a zip, the lines for `go.sum`, an SBOM and signed provenance. The release of the root module refuses a `go.mod` with `replace` or `exclude`.
- `scripts/fuzz.sh` finds and runs every fuzz target of `core` and the adapters, on pull requests and every night (`Fuzz` workflow).
- **Breaking:** `sage-crypto` and `sage-did` are rewritten on `core`, `adapters/keystore/file` and `adapters/registry/ethereum`. Keys live only in the encrypted key store; no command prints or exports a private key, and none takes a key, a passphrase or an RPC URL as an argument. `sage-crypto` has `generate`, `import` (hex, JWK, PEM, and the files of its earlier versions), `show`, `list` and `delete`. `sage-did` has `resolve`, which prints the judgement of a draft.1 verifier, `commit`, `status`, `register`, `activate`, `withdraw`, `update`, `deactivate`, `close`, `key add`, `key set-kem`, `key revoke`, `card generate` and `card verify`. The network comes from a JSON file, results count only if all its nodes agree, and there is no default registry: agents in the earlier deployments have to register again.
- `sage-crypto` and `sage-did` have `--version`.
- `did.ValidationOptions.ValidateEndpoint` is no longer supported: `ValidateAgent` returns `did.ErrEndpointValidation` when it is set, and sends no request. The option was off by default. It contacted whatever address the agent had registered, private addresses included.
- `did.AgentMetadata` is the single agent metadata type: it carries the full key list (`Keys []AgentKey`) next to the single-key view (`PublicKey`, `PublicKEMKey`), and every resolver (Ethereum legacy client, `AgentCardClient`, Solana) fills both. `AgentMetadataV4` is a deprecated alias, `FromAgentMetadata` / `ToAgentMetadata` are deprecated names for the new `Normalized()` (returns a copy with the missing view filled in; never mutates cached results), and `KEMKey()` returns the raw X25519 bytes. A2A card verification now compares against the resolver's key list instead of a lossy reconstruction, so Ed25519 keys and revoked (unverified) keys are handled the same way as in DID resolution; `AgentCardClient.GetAgent` / `GetAgentByDID` apply the same key policy as the legacy client. Behaviour change: an agent without an ECDSA key now exposes its verified Ed25519 key as `PublicKey` in the single-key view (previously nil).
- `did` interface set trimmed (D-04 3.1). New `did.Lister` (`ListAgentsByOwner`, `Search`) is embedded in `Resolver`, whose method set is unchanged; new `did.KeyRegistry` (`AddKey`, `RevokeKey`, `ApproveEd25519Key`) is what `Manager` asserts for key management, and `RegistryV4` is a deprecated alias of `Registry` + `KeyRegistry`. `did.ChainClient` (`Registry` + `Resolver`) with `RegisterClientCreator(chain, creator)` / `ClientCreatorFor(chain)` replaces the three separate creator hooks (`RegisterEthereumClientCreator`, `RegisterSolanaClientCreator`, `RegisterEthereumV4ClientCreator`), so `Manager.Configure` now wires Solana as well as Ethereum. `Manager` implements `Resolver` (`Resolve`, `ResolveKEMKey`, `VerifyMetadata`, `Search`) and can be passed to the HPKE client and server directly. `SolanaClient` gained `ResolveKEMKey` and its `ResolvePublicKey` returns `interface{}`, so it satisfies `Resolver`. Removed: the `did.Client` interface, `ClientFactory` / `NewClientFactory` / `CreateClient`, the package-level manager (`GetDefaultManager`, `did.Configure`, `did.RegisterAgent`, `did.ResolveAgent`, `did.ValidateAgent`, `did.CheckCapabilities`; construct a `did.NewManager()`), `EthereumV4ClientCreator` and its accessors. `did.GetRecommendedKeyType`, `ValidateKeyTypeForChain` and `GetRFC9421Algorithm` stay as deprecated wrappers over `pkg/agent/crypto/chain`.
- Smaller exported surfaces (D-04 3.2, 3.4, 3.5). `session.Manager` returns `*SecureSession` from `CreateSession`, `GetSession`, `GetByKeyID` and the `Ensure*` methods instead of the `Session` interface; `session.Session` is kept as a deprecated five-method interface (`GetID`, `Encrypt`, `Decrypt`, `SignCovered`, `VerifyCovered`) that `*SecureSession` satisfies, and the unused `Metadata` / `MetadataBuilder` / `GenerateSalt` / `GeneralPrefix` are removed. `chain.ChainRegistry`, `chain.NewRegistry`, `chain.PublicKeyResolver`, `chain.ChainKeyTypeMapper` and `chain.NewChainKeyTypeMapper` are removed (none had callers outside the package); the package-level `RegisterProvider` / `GetProvider` / `ListProviders` / `GenerateAddresses` and the key-type functions are unchanged and now read static tables directly. The per-store types of `pkg/storage/memory` and `pkg/storage/postgres` are unexported (`Store`, `Config` and `NewStore` stay; the accessors already returned the `storage.*` interfaces). `auth0.NewVerifier` returns the now exported `*auth0.Verifier`; the verifier returns the `oidc` sentinels `ErrInvalidIssuer`, `ErrInvalidSigningAlg`, `ErrNoPublicKey` and the new `ErrInvalidClaims`, `ErrNoJWKSKeys` (wrapped, messages unchanged), and its RSA test-key helper moved into a test file.
- `ethereum.AgentCardClient` is the Ethereum `did.ChainClient` (D-04 3.1, decision 5): it now implements `Registry`, `Resolver` and `Lister` keyed by DID (`Resolve`, `ResolvePublicKey`, `ResolveKEMKey`, `VerifyMetadata`, `ListAgentsByOwner`, `GetRegistrationStatus`, `Update`, `Deactivate`), and `did.Manager.Configure` installs it for `did.ChainEthereum`. `EthereumClient` is a deprecated wrapper embedding `*AgentCardClient`: its earlier implementation packed SageRegistryV2 function signatures against the AgentCardRegistry ABI, so `Register`, `Update` and `Deactivate` could never succeed; reads are unchanged in behaviour and now use the generated binding. `Register` on either type returns `ErrCommitRevealRequired` (the contract only registers through `CommitRegistration` / `RegisterAgent` / `ActivateAgent`), `Update` accepts `endpoint` and `capabilities` only (the contract cannot change name or description) and keeps the current value of whichever is omitted, `Search` returns `ErrSearchUnsupported`, and a missing agent is reported as `did.ErrDIDNotFound`. Removed: `SageRegistryABI`, `GetSageRegistryABI` and the embedded `SageRegistryV2.abi.json`.
- Smart contracts moved to the `sage-contracts` repository (github.com/SAGE-X-project/sage-contracts) with their history; `contracts/` is removed here. The Go bindings are generated from the ABI files that repository publishes, at the commit pinned in `.contracts-version` (`make contracts-checkout`, `make bindings`, `make bindings-check`; `CONTRACTS_DIR` overrides the checkout). Contract tests, solhint and Slither run in sage-contracts; the CI here keeps a `Contract Bindings` drift check and starts the Hardhat node for integration tests from the pinned checkout. Dependabot's npm entry for the contracts moved with them.
- Phase 4 moves: test helpers live in `internal/testutil` (formerly `tests/helpers` and `tests/testutil`); the deployment configuration Go package is `internal/config` (formerly `deployments/config`; the YAML samples stay in `deployments/config`); the `deployment-verify` binary is now `sage-verify deployment`; `cmd/metrics-demo` is `examples/metrics-demo`. The `chain/ethereum.EnhancedProvider` compatibility shim (deprecated two releases early in this cycle) is removed with it; use `pkg/blockchain/ethereum`.
- Documentation clean-up: sixteen superseded documents (planning-era design, the SageRegistryV2 audit package, old performance and load-test plans, the SageRegistryV4 A2A guide) moved to `docs/archive/2026-09/` with an explanation banner and their links rewritten; status banners added to documents that are partly outdated (`pkg/agent/did/README.md`, `docs/API.md`, `api/*`, `deployments/README.md`, `INSTALL.md`, verification guides, three Korean guide parts); README-only example directories removed; twenty recorded contradictions fixed (test counts, README code samples, key-storage claims, RFC 9421 algorithm names and P-256 status, ackTag labels, session nonce description, ADR dates, local registry address in the query recipes). The Java SDK build job is now blocking.
- `docs/INDEX.md` is generated by `tools/scripts/gen-docs-index.py` (`make docs-index`) from every Markdown document in the repository, grouped by area and annotated with the freshness verdict from `docs/refactoring/DOCS_GRAPH.md`; the Lint job fails when it is out of date. The previous hand-maintained index had 18 dead links and omitted 71 documents.
- `keys.VerifySignature` is the single signature verification routine (pure Ed25519; secp256k1 with Keccak-256 accepting `r||s`, `r||s||v` or DER; P-256 with SHA-256 accepting raw or DER). The HPKE `ECDSAVerifier`/`Ed25519Verifier`/`CompositeVerifier` delegate to it and are `Deprecated`. `pkg/storage` gained sentinel errors (`ErrNotFound`, `ErrAlreadyExists`, `ErrExpired`, `ErrNonceUsed`) that the memory and PostgreSQL stores return wrapped; use `errors.Is`.
- `chain.Presets` / `chain.PresetFor` is the single table of known networks (local, sepolia, ethereum-mainnet, kairos, cypress, solana-devnet, solana-mainnet: chain id, public RPC, deployed registry addresses, with aliases such as `mainnet` -> `cypress`). `deployments/config.NetworkPresets` (now including `sepolia`) and `GetContractAddress` read from it. `sage-did` does not use it: it has no default network.
- `keys.KeyID` is the single definition of key identifiers (first 8 bytes of SHA-256 of the public key, hex) used by every key type, and `keys.EthereumAddress` the single Ethereum address derivation, used by `did.DeriveEthereumAddress` and the Ethereum chain provider (both previously re-implemented Keccak-256 hashing).
- One replay guard: `session.ReplayGuard` (`CheckAndMark(scope, nonce)`) with `session.MemoryReplayGuard` (TTL, per-scope `Forget`, background sweep). The RFC 9421 HTTP verifier, the envelope `Verifier` (`NewVerifierWithReplayGuard`; nonces scoped by agent DID), the HPKE server (`ServerOpts.ReplayGuard`; scoped by context id, replacing the O(n) `nonceStore`) and the session manager all use it. `rfc9421.ReplayGuard` and `NonceReplayGuard` are aliases; `session.NonceCache` and `rfc9421.NewVerifierWithNonceManager` remain as `Deprecated` wrappers.
- Single sources of truth: `transport.WireMessage` / `WireResponse` and their converters are the one wire codec used by the HTTP and WebSocket transports (the two private copies are gone); `did.ParseChain` defines the chain aliases used by `did.ParseDID` and the resolver, and `ParseDID` rejects an empty identifier; the version string comes only from `pkg/version` (`core.Version`, `did.Version`, the `sage-verify` constant and the `lib` literal are removed).
- Library packages no longer register themselves in `init()`. Chain providers (`chain/ethereum`, `chain/solana`), DID clients (`did/ethereum`, `did/solana`) and transports (`transport/http`, `transport/websocket`) expose an idempotent `Register()`. Programs that relied on a blank import (`_ "…/did/ethereum"`) to make `did.Manager.Configure` work must call `ethereum.Register()` instead. The built-in algorithm table is now a static value in `pkg/agent/crypto` (no blank import of `keys` needed); `did.GetDefaultManager`, the embedded ABIs and the Prometheus registry are initialised as package variables. CI fails on any new `func init()` under `pkg/` (`make check-no-init`).
- The retrying EVM provider moved to `pkg/blockchain/ethereum` as `Provider`, configured with `Endpoint` (RPC URL, chain id, gas limit and price cap, retry and timeout settings) instead of `deployments/config.BlockchainConfig`; `BlockchainConfig.Endpoint()` converts. `chain/ethereum.EnhancedProvider`, `EthClient`, `NewEnhancedProvider` and `NewEnhancedProviderWithClient` remain as `Deprecated` aliases; `GetConfig()` is replaced by `Provider.Endpoint()`.
- `session` reports events through the consumer-side `session.Metrics` interface (`NopMetrics` by default; `Manager.SetMetrics`, `SecureSession.SetMetrics`) and no longer imports the Prometheus vectors; `metrics.PrometheusSessionMetrics` is the adapter to install from the composition root (`examples/metrics-demo` does). `health.NewServer` takes a two-method `health.Logger` (`*slog.Logger` satisfies it; nil selects `slog.Default()`), and `/metrics` serves whatever `SetMetricsHandler` installs (404 until then); the JSON collector snapshot moved to `metrics.SnapshotHandler()`. `health` no longer depends on `pkg/telemetry`.
- `crypto.Manager`, `internal/cryptoinit` and `core.Core.GetCryptoManager` are removed. `Core.GenerateKeyPair` calls the `keys` package directly, so importing `pkg/agent/core` no longer requires a blank import to avoid a panic. The registration wrappers `crypto.SetKeyGenerators`, `SetStorageConstructors`, `SetFormatConstructors` and the `crypto.New*` / `Generate*KeyPair` wrappers stay for two minor releases as `Deprecated`; unregistered generators now return `crypto.ErrNotConfigured` instead of panicking, and unregistered constructors return nil. Use `keys.Generate*KeyPair`, `storage.NewMemoryKeyStorage` and `formats.New*` directly.
- `internal/metrics` and `internal/logger` moved to `pkg/telemetry/metrics` and `pkg/telemetry/logger` (same API; the unused `logger.SageError` was dropped). The public packages `session`, `hpke` and `health` no longer import `internal/`, which was invisible to external modules and inverted the layer direction.
- Go toolchain raised to 1.26 (`go 1.26.0`, `toolchain go1.26.12`), because Go 1.25 no longer receives security fixes. Consumers need Go 1.26 or newer. The CI also tests `core` and the draft.1 packages on Go 1.27, and runs `govulncheck` in every Go module.
- `golang.org/x/crypto` 0.62.0 and `golang.org/x/sync` 0.25.0.
- ECDSA key material is encoded through `keys.ECDSAPrivateScalar`, `ECDSAPublicCoordinates`, `ECDSAPublicUncompressed` and `ParseECDSAPublicKey` (fixed-length, curve-aware) instead of the `D`/`X`/`Y` fields deprecated in Go 1.26. JWK exports of secp256k1 and P-256 keys now always carry 32-byte `x`, `y` and `d` values (RFC 7518), and importing a P-256 JWK verifies that `x`/`y` match `d`.
- Container base images (`golang:1.26.12-alpine`, `alpine:3.25.1`) and the images in `deployments/docker/*.yml` are pinned by digest; the Dockerfiles no longer attempt the optional cgo library build.
- CI installs npm packages with `--ignore-scripts`, verifies Go modules against `go.sum` (`go mod verify`, `GOFLAGS=-mod=readonly`), and Trivy now scans the Go binaries inside the image.
- **Dependencies (Go)**:
  - Upgraded `github.com/ethereum/go-ethereum`, `golang.org/x/crypto`, `filippo.io/edwards25519`, `github.com/spf13/cobra`, `github.com/jackc/pgx`, `github.com/cloudflare/circl`, `github.com/golang-jwt/jwt`
- **Dependencies (npm)**:
  - Upgraded `@nomicfoundation/hardhat-ignition-ethers` and `@nomicfoundation/hardhat-ignition` to v3.0.5
  - Upgraded `prettier-plugin-solidity` and Hardhat ecosystem packages

### Deprecated
- Legacy APIs with a SAGE 0.10.0 replacement are marked `Deprecated:` (docs/LEGACY_010_DEPRECATION.md, class A) and leave with the library of v1.5.x (docs/refactoring/DECISIONS.md, Decision 12):
  - `did.ParseDID`, `did.ValidateDID` -> `did.ParseDID010`, `did.ParseDIDURL010`
  - `jcs.Canonicalize` -> `guard010.Canonicalize` (or `guard010.CanonicalManifest` for manifests)
  - `hpke.CombineSecrets`, `hpke.MakeAckTag`, `hpke.DefaultInfo`, `hpke.DefaultExportContext`, `hpke.InfoBuilder`, `hpke.DefaultInfoBuilder` -> `hpke.CombineSecrets010`, `hpke.MakeAckTag010`, `hpke.VerifyAckTag010`, `hpke.BuildDomains010`
  - `hpke.Client`, `hpke.NewClient`, `hpke.Server`, `hpke.NewServer` -> `hpke.CompletionEndpoint010`
  - `session.SecureSession`, `session.NewSecureSession*`, `session.DeriveSessionSeed`, `session.ComputeSessionIDFromSeed`, `session.Params`, `session.Manager` -> `session.RecordSession010` through `hpke.CompletionEndpoint010`
- In-repository legacy callers (the sage-spec 1.0.0-draft.1 vectors, the legacy registry CLI and their tests) keep using them with a scoped `//nolint:staticcheck` that states why.

### Removed
- The examples of the library of v1.5.x: `a2a-integration`, `mcp-integration`, `metrics-demo`, `agent-initialization` and `simple-agent-init`. The README has examples for 0.9.0, and the [guide to the tools](docs/cli/cli-guide-en.md) registers an agent and makes its card.
- `pkg/telemetry/metrics`. Replacement: none for Prometheus. A `Tracer` of `core/obs` gets the events of the core, and an application can count them.
- The integration tests in `tests/` and the Makefile targets and scripts for them, among them `test-integration`, `test-e2e`, `blockchain-start` and `verify-features`. `adapters/registry/ethereum/chaintest` tests the adapter and the tools against a chain in the test process.
- `pkg/agent/did/solana` and `pkg/agent/crypto/chain/solana`. Replacement: none. The specification 0.9.0-draft.1.1 does not define how to look up an agent on Solana.
- `sdk/` (clients in Python, TypeScript, Rust and Java) and `api/` (an OpenAPI description with examples). They called an HTTP server that does not exist in this repository. The history of git keeps them, and `v1.5.2` is the last release with them. A client in another language starts from [rs-sage-core](https://github.com/SAGE-X-project/rs-sage-core), which has a C interface and a WebAssembly build.
- `tools/benchmark`, `tools/analyze` and `tools/loadtest` with `make bench-full` and `make loadtest`. The benchmarks measured the library of v1.5.x, the load tests a server that this repository does not have. Replacement: none.
- The mock types `Resolver`, `DIDCache`, `DIDDocument` and `ParsedDID` of `pkg/agent/did/ethereum`, which returned `"mock-public-key"` for every DID.
- `pkg/agent/did/ethereum` (`AgentCardClient`) with its contract bindings in `pkg/blockchain/ethereum/contracts`, and `pkg/agent/crypto/chain/ethereum`. Replacement: `adapters/registry/ethereum` for the registry, whose contract is a new one at another address, and `EthereumAddress` of `core/crypto` for the address of a key. Register the agents again with `sage-did register`.
- `pkg/telemetry/logger`. Replacement: `log/slog`. The core reports through the `Tracer` of `core/obs`, and `obs.SlogTracer` writes to a `*slog.Logger`.
- `pkg/agent/crypto/rotation`. Replacement: keys with names in `adapters/keystore/file`, and `sage-did key add` and `key revoke`.
- `pkg/vectors`. Replacement: `core/vectors` and `core/vectors/suites`, which `sage-vectors` uses. They have the 212 vectors of 0.9.0-draft.1.1, and the 26 of the removed package are among them.
- `sage-crypto sign`, `verify`, `rotate` and `address`, and `sage-did list`, `debug`, `verify`, `key list`, `key approve` and `key verify-pop`. To rotate a key, generate one under another name and replace it in the registry (`sage-did key --help`).
- `pkg/storage` (memory and PostgreSQL) with `deployments/migrations`, the `db-*` targets and `docs/DATABASE.md`. Replacement: none for PostgreSQL. The core keeps its sessions itself, and a server with several processes implements the `Store` interface of `core/replay` over a database of its choice.
- `pkg/agent/transport` with `http` and `websocket`. Replacement: `core/httpwire` and `adapters/websocket`.
- `pkg/agent/crypto` with `formats`, `storage`, `chain`, `jcs` and the key types of `keys`. Replacement: `core/crypto` for keys and signatures, `core/jcs` for canonical JSON and `adapters/keystore/file` for stored keys. `sage-crypto import` reads the old JWK and PEM files. Replacement for RSA keys, for the export of private keys and for the presets of chains: none.
- From `pkg/agent/did`: `Manager`, the resolvers, the registries, the agent cards and the proofs of possession. Replacement: `core/did` and `adapters/registry/ethereum` to resolve and register agents, `core/card` for the cards and `core/crypto` for the proofs.
- From `pkg/agent/hpke`: `Client`, `Server` and their messages, the signature verifiers and the traffic keys. From `pkg/agent/session`: `Manager`, `SecureSession`, the replay guards and `Metrics`. Replacement: `core/hpke`, `core/session` and `core/replay`. What remains in `did`, `hpke`, `session` and `crypto/keys` is for 0.10 and 0.11.
- `tools/scripts/run-fuzz.sh` and `make test-crypto`. `make fuzz` now runs `scripts/fuzz.sh`, which fuzzes the core and the adapters.
- `pkg/agent/core` with `core/message`, `core/message/nonce` and `core/rfc9421`. Replacement: `core/httpwire` for the messages of SAGE, `core/httpsig` for RFC 9421 signatures of other HTTP requests, and `core/replay` for nonces.
- `sage-did card validate` and `card show`. `card generate` makes draft.1 cards now, and `card verify` checks one against the registry.
- The RPC provider and the transaction helpers of `pkg/blockchain/ethereum` (`Provider`, `Endpoint`, `EthClient`). Replacement: `adapters/registry/ethereum` for the registry of SAGE; none for other contracts.
- `pkg/agent/crypto/vault` (`FileVault`, `MemoryVault`): nothing in the repository used it outside tests, and it kept different names in one file (`a/k` and `b/k`). There is no migration: its files hold a key without saying which agent or algorithm it is for. Use `adapters/keystore/file`.
- `pkg/oidc` (`auth0`). Replacement: none.
- **Breaking:** `pkg/agent/handshake` (the deprecated four-phase handshake) and its session adapter `internal/session_creator.go`. The server did not check the nonce and timestamp of a message and its peer cache had no size limit. Use `core/hpke`.
- `sage-verify` and `pkg/health`. Replacement: none for the health checks. `sage-did resolve` checks the nodes of the network file and prints the judgement of a verifier.
- The cgo library `lib/` (exported only a hard-coded version string and two no-op functions; never built in CI) with its Makefile targets and the library sections of `docs/BUILD.md` and `INSTALL.md`; `make package` / `make release` no longer depend on it. The simulation-only random tester (`cmd/random-test`, `tests/random`) and the unused message-validation packages `core/message/{dedupe,order,validator}` (replaced by `session.ReplayGuard` and the RFC 9421 verifiers).
- `deployments/docker` and `deployments/config` (a Docker Compose stack, a second Dockerfile and sample settings for a server that this repository does not have) and `.env.example`. Replacement: none. The image with `sage-crypto` and `sage-did` comes from the `Dockerfile` in the root folder.

### Fixed
- `ethereum.AgentCardClient` returns an error when the node does not return one of the keys of an agent, or returns an empty one. Before, it left out a key that the node did not return and took an empty one for a key without a proof. In both cases the next verified key could become the signing key. `ListAgentsByOwner` leaves out such an agent, as it does with every agent that it cannot read.
- `did.Manager.Configure` installs the Ethereum client registered by `pkg/agent/did/ethereum`; before, it failed with "no resolver for chain ethereum".
- `nonce.Manager` gained an atomic `CheckAndMark` and a `Close` that stops its cleanup goroutine.
- `SecureSession.Close` sets the closed flag under the session lock (it raced with `IsExpired`).
- `session.Manager.SetDefaultConfig` and the reads of the default configuration now hold the manager lock. `core.VerificationService.VerifyAgentMessage` no longer panics on nil options (defaults are used) and rejects a nil message.
- `scripts/deploy-all-contracts.js` deployed `ERC8004ValidationRegistry` and `ERC8004ReputationRegistry` without their constructor arguments, so the combined deployment failed; the validation registry is now deployed first (0.01 ETH stake, 3 validators, 66 percent) and its address passed to the reputation registry. `AgentCardRegistry.registerAgentWithParams` initialises its `kemKey` local (Slither `uninitialized-local`).
- `did.ValidateA2ACardWithDID` always failed against a real resolver: `FromAgentMetadata` only accepted `[]byte` public keys, while the Ethereum resolver returns parsed `*ecdsa.PublicKey` / `ed25519.PublicKey` values, so no card key was ever "found on-chain". Parsed keys are now encoded with `MarshalPublicKey` and typed correctly.
- `VerifyA2ACardProof` decoded `publicKeyHex` as Base58; hex-only cards now verify. `MarshalPublicKey` detects secp256k1 by curve parameters, so go-ethereum keys (empty curve name) are encoded as 64-byte `x || y` like decred keys.
- **CI/CD**: Fixed gosec SARIF output configuration and Slither empty SARIF handling
- **Lint**: Replaced `WriteString(fmt.Sprintf(...))` with `fmt.Fprintf` (QF1012)
- **Solhint**: Removed `ajv` override that broke solhint compatibility

### Security
- `rfc9421`: a malformed `Signature` or `Signature-Input` header no longer makes `ParseSignature`, `ParseSignatureInput` or the `HTTPVerifier` methods `VerifyRequest` and `VerifyResponse` panic; they return an error. Parsing these headers, and comparing the covered components, now takes time and memory proportional to their length instead of its square. Both happened before the signature was checked, so any sender could cause them: update if you verify requests or responses with this package. Every header that did not cause a panic is parsed as before.
- **Breaking (behaviour):** `rfc9421` signs and verifies no message whose covered components name the same thing twice, as RFC 9421 (section 2.5) requires. Before, a sender could repeat a component so often that building the signature base took a very large amount of memory, also before the signature was checked; the query was also parsed again for every `@query-param`. Components that differ only in parameters that this package does not know (such as `sf`, `key`, `bs` and `tr`) count as the same.
- **Breaking (behaviour):** JWK import is strict (`formats.NewJWKImporter`, used by the key storage, the CLIs and `pkg/oidc/auth0`). For Ed25519, X25519, secp256k1 and P-256, `d`, `x` and `y` must be exactly 32 bytes in unpadded base64url; `d` must not be zero or, on the EC curves, reach the group order; a private JWK must carry the public members that belong to `d`; and a public key must be a valid point, for Ed25519 a canonical one that is not of small order. The key id is computed from the public key and the `kid` of the file is ignored. Before, a short Ed25519 seed made the import panic, a 3-byte public key was accepted and made the verification panic, and a secp256k1 `d` of zero or above the order was accepted. `keys.NewSecp256k1KeyPair` refuses a missing or zero key. Releases up to 1.5.2 left out leading zero bytes of EC members, so about 1 in 85 of the EC key files they wrote is refused now; pad the short member with zero bytes on the left to 32 bytes to keep such a key. The error names the member and this remedy. Errors no longer repeat an unsupported `kty` or `crv`.
- **Breaking (behaviour):** the SAGE "Message" signature verifiers refuse every message with `rfc9421.ErrMessageFormatRemoved`: `rfc9421.Verifier.VerifySignature` and `VerifyWithMetadata`, `core.VerificationService.VerifyAgentMessage`, `VerifyMessageFromHeaders` and `QuickVerify`, and the `core.Core` methods of the same names. The format is not part of SAGE 0.9.0-draft.1.1, which accepts only RFC 9421 HTTP message signatures (errata E03-19), and its verifier accepted forgeries: values copied into `Headers` under aliased `SignedFields` let one captured signature authorise any body with a fresh nonce (security review C1). `QuickVerify` also verified arbitrary bytes without a freshness check under an algorithm chosen from the DID's chain (forbidden by E01-11). `VerifyWithMetadata` and `VerifyAgentMessage` return an invalid result together with the error. The symbols stay, marked `Deprecated:`, until the legacy draft.1 code is removed (VERSION_POLICY rule 3); use `SignHTTPRequest` and `VerifyHTTPRequest` with `StrictHTTPVerificationOptions()` (nil options are not strict, security review H4).
- Ethereum DID resolution now applies a key policy: only keys whose on-chain `verified` flag is set are used (the registry expresses revocation by clearing that flag, so revoked keys are no longer trusted), the signing key falls back to a verified Ed25519 key for agents without an ECDSA key, and a verified X25519 key from the key list is used as the KEM key when the agent record carries none. `ResolvePublicKey` returns `did.ErrNoSigningKey` instead of a nil key.
- Contracts: `ERC8004ValidationRegistry` and `ERC8004ReputationRegistry` now inherit `Ownable2Step`; the six administrative setters on the validation registry (`addTrustedTeeKey`, `removeTrustedTeeKey`, `setMinStake`, `setMinValidators`, `setConsensusThreshold`, `setMaxValidatorsPerRequest`) are `onlyOwner`, and `setValidationRegistry` may only be called by the owner or the current validation registry. Previously anyone could call them. Existing Sepolia deployments must be redeployed to pick this up.
- secp256k1 signatures now use the Ethereum convention on every path (Keccak-256, RFC 6979, `r || s || v`): the RFC 9421 envelope verifier and the RFC 9421 HTTP signer/verifier previously hashed with SHA-256, so signatures made with `KeyPair.Sign` or an Ethereum wallet failed there. Signatures over SHA-256 made by older releases for secp256k1 keys are no longer accepted.
- RFC 9421 HTTP verification now rejects replayed nonces (per keyid), signatures dated in the future beyond a clock-skew bound, and, with `StrictHTTPVerificationOptions`, signatures that do not cover `@method`, `@target-uri`, `@authority` and (for requests with a body) `content-digest`; signature selection no longer depends on map order.
- Sessions created from an HPKE exporter secret now derive the single-key material used by `SignCovered`, `VerifyCovered`, `EncryptAndSign` and `DecryptAndVerify`; previously the signing key was all zeros and the AEAD nil.
- Go contract bindings (`pkg/blockchain/ethereum/contracts/agentcardregistry`) are generated by `tools/scripts/gen-bindings.sh` with the abigen matching go.mod's go-ethereum version (`make bindings`), and the Smart Contract Tests job fails when the committed bindings drift from the compiled artifacts (`make bindings-check`). The bindings were regenerated; `AgentCardStorage` gains the `KEMKeyUpdated` event that was missing.
- Layer boundaries are enforced. `depguard` rules in `.golangci.yml` forbid `pkg` from importing `internal`/`cmd`, `internal` from importing `cmd`, anything from importing `examples`/`tests`/`tools`, and lower clusters (`crypto`, then `did`/`session`/`transport`, then `hpke`/`core`) from importing higher ones. The code-graph tool gained a `-layer-baseline` gate (`make codegraph-check`, run in the Lint job) that fails on any new violation, and `pkg/storage/storagetest.RunConformance` defines the contract every storage backend must pass.
- Releases are now built by GoReleaser (`.goreleaser.yaml`) reproducibly (`CGO_ENABLED=0`, `-trimpath`, commit timestamp as build date) and published with a Sigstore keyless signature of `SHA256SUMS` (`SHA256SUMS.sigstore.json`, for cosign 3), SLSA build provenance (GitHub artifact attestations) for every archive and for the container image, a CycloneDX SBOM per archive, and a cosign-signed image. `SECURITY.md` documents how to verify them. Local `make build-platform` uses the same reproducibility flags.
- Transport hardening. The HTTP message server limits request bodies (`DefaultMaxBodyBytes`, 1 MiB, `SetMaxBodyBytes`) and answers 413 for larger ones; the WebSocket server limits inbound messages (`DefaultMaxMessageBytes`, `SetMaxMessageBytes`). WebSocket origin checking is now on by default: browser requests are accepted only from the server's own origin or the allow list, requests without an `Origin` header (non-browser agents) are accepted unless `SetRequireOrigin(true)`, and the allow list is guarded by a mutex (it raced with the upgrader). The `X-SAGE-DID` / `X-SAGE-Message-ID` / `X-SAGE-Context-ID` / `X-SAGE-Task-ID` headers no longer override the JSON body; a header that contradicts the body is rejected. RFC 9421 content-digest validation buffers at most `MaxBodyBytes` (16 MiB). HPKE init rejections are reported to the peer as the single `ErrInitRejected` ("authentication failed"); the reason (skew, replay, addressing, info mismatch) goes to `ServerOpts.Logger`.
- Canonical JSON. New package `pkg/agent/crypto/jcs` implements RFC 8785 (JSON Canonicalization Scheme). A2A card proofs are now computed over the canonical card without `proof` (Ed25519 signs the bytes directly; secp256k1 signs Keccak-256 of them, the Ethereum convention), and `ParseA2AAgentCardWithProof` keeps the received JSON so verification covers exactly what arrived. The HPKE handshake response is signed over the canonical form of the members it carries, and the client verifies over the canonical form of the bytes it received (minus `sigB64`) after checking `did` and the echoed `enc`/`ephC`; previously the client re-encoded a Go struct, which no other language could reproduce. Proofs and responses produced by earlier releases no longer verify.
- `GetKeyTypeFromPublicKey` distinguishes P-256 from secp256k1 by curve; P-256 keys were previously reported as secp256k1, so `ecdsa-p256-sha256` signatures were rejected and `es256k` accepted for the wrong curve. All ECDSA signers (P-256 key pairs, RFC 9421 P-256 signing) emit low-S signatures.
- Audience binding. The HPKE server rejects an init whose `respDid` is not its own DID (previously any correctly signed init created a session and bound a key id). RFC 9421 verification gained `ExpectedDID` / `ExpectedKeyID` (the signature's `keyid` must identify a key of the DID whose public key was resolved) and, for requests, `ExpectedAuthorities` (`@authority` must be covered and match one of the verifier's own authorities, so a request signed for agent A cannot be forwarded to agent B). `KeyIDDID` extracts the DID from a `keyid`. The MCP example tool binds `keyid` to the resolved DID.
- RFC 9421 response signing: `HTTPVerifier.SignResponse` / `VerifyResponse` (and `Verifier.SignHTTPResponse` / `VerifyHTTPResponse`) sign and verify HTTP responses, including tool results. The canonicalizer now supports `@status`, response headers and the `;req` component parameter (RFC 9421 Section 2.4), so a response can cover `"@method";req`, `"@target-uri";req`, `"@authority";req`, `"content-digest";req` and `"signature";req` of the request it answers; a response presented for a different request, a swapped result body, or a changed status fails verification. `StrictHTTPResponseVerificationOptions` requires `@status`, the response `content-digest` and request binding. `ResponseSigner` is an `http.Handler` middleware that buffers, digests and signs every response of a server. Previously responses could not be signed at all.
- Session ciphertexts (`SecureSession.Encrypt`, `EncryptWithAAD`, `EncryptAndSign` and the directional variants) now carry an 8-byte big-endian sequence number that is authenticated as AEAD associated data. Receivers keep a 1024-entry sliding window per session: a replayed ciphertext fails with `ErrReplayedMessage`, one older than the window with `ErrStaleMessage`, and only authenticated messages advance the window. Keys rotate every `Config.RekeyInterval` messages per direction (Manager default 256; generation `g` is derived with HKDF from the session seed), so "automatic key rotation" is now implemented. The wire format changed from `nonce || ciphertext` to `seq || nonce || ciphertext`; peers must run the same version.
- A2A Agent Card proofs can now be bound to the chain: `did.VerifyA2ACardProofWithDID` requires the proof's verification method to be a key of the card's DID that the on-chain document lists as verified, and checks the signature with the on-chain key bytes.
- **Dependabot Alerts Resolved**: Upgraded vulnerable dependencies (jwt, circl, pgx, cobra, crypto, edwards25519, go-ethereum)
- **Code Scanning Fixes**: Resolved gosec and Slither code scanning configuration errors

## [1.5.2] - 2025-11-02

### Summary

Patch release fixing KME/KEM naming inconsistency and synchronizing HPKE client behavior.

### Fixed

- **KME → KEM Naming Correction**:
  - Fixed naming typo throughout codebase: KME (Key Management Extension) → KEM (Key Encapsulation Mechanism)
  - Aligns with RFC 9180 terminology for HPKE implementation
  - Updated smart contract field: `kmePublicKey` → `kemPublicKey`
  - Updated getter functions: `getKmePublicKey()` → `getKemPublicKey()`
  - Updated events: `KmePublicKeyUpdated` → `KemPublicKeyUpdated`

- **HPKE Client Synchronization**:
  - Synchronized HPKE client with corrected KEM key resolution
  - Fixed ineffassign lint error in `agentcard_client.go`
  - Improved error handling in agent ID extraction

### Changed

- **Smart Contract Interface Updates** (14 files changed):
  - `AgentCardRegistry.sol`: Updated KEM key registration logic
  - `AgentCardStorage.sol`: Corrected field and function names
  - Updated ABI JSON with correct naming conventions
  - Regenerated Go bindings for smart contracts

- **Go Package Updates**:
  - `pkg/agent/did/ethereum/agentcard_client.go`: Fixed struct fields (119 changes)
  - `pkg/agent/did/ethereum/client.go`: Updated getter/setter methods (352 changes)
  - `pkg/agent/did/ethereum/resolver.go`: Updated KEM key resolution (15 changes)
  - `pkg/agent/hpke/client.go`: Synchronized with resolver (42 changes)

- **Test Files**:
  - Updated 160+ contract test cases (AgentCardRegistry.test.js)
  - Updated 70+ storage test cases (AgentCardStorage.test.js)
  - All 202 tests passing

### Documentation

- Updated `docs/KME_PUBLIC_KEY_INTEGRATION.md` (219 changes)
  - Corrected all KME → KEM references
  - Updated code examples
  - Clarified RFC 9180 terminology

### Impact

- ✅ Improved code clarity and RFC 9180 compliance
- ✅ Enhanced maintainability with consistent naming
- ✅ All tests passing (100%)

## [1.5.1] - 2025-11-02

### Summary

Maintenance release focusing on Go 1.25.2 upgrade for security patches, dependency updates, and enhanced contract deployment tooling.

### Added

- **Enhanced Contract Deployment Tooling**:
  - **Multi-Network Deployment Scripts**: Comprehensive deployment automation for 12 blockchain networks
    - Ethereum: Mainnet, Sepolia testnet
    - Kaia: Cypress (Mainnet), Kairos (Testnet)
    - BSC: Mainnet, Testnet
    - Base: Mainnet, Sepolia
    - Arbitrum: One (Mainnet), Sepolia
    - Optimism: Mainnet, Sepolia
  - **deploy-all-contracts.js**: Complete contract suite deployment script (11,997 bytes)
    - Deploys AgentCardStorage, AgentCardVerifyHook, and AgentCardRegistry
    - Network detection and automatic RPC configuration
    - Deployment verification with comprehensive validation
    - JSON deployment records with timestamps
  - **test-deployed-contract-quick.js**: Fast contract validation (3,941 bytes)
    - Configuration verification (owner, hook address, min stake)
    - Read-only function testing without blockchain delays
    - Quick smoke testing for deployment validation
  - **QUICK_START.md**: Quick reference guide (9,385 bytes)
    - Network-specific deployment commands
    - Contract verification procedures
    - Common deployment scenarios
    - Troubleshooting guide

- **Enhanced Testing Scripts**:
  - **Progress Indicators**: Real-time progress bars during time-lock waits
    - Shows elapsed time during 61-second security delays
    - Improves developer experience with visual feedback
  - **NPM Script Additions** (package.json):
    - `deploy:all:*`: 12 network-specific deployment commands
    - `test:deployed`: Full integration test with security features
    - `test:deployed:quick`: Fast deployment validation

### Changed

- **Go Version Upgrade to 1.25.2**:
  - Upgraded from Go 1.23.0 to Go 1.25.2 for latest security patches and performance improvements
  - Updated all dependencies to Go 1.25.2-compatible versions
  - Updated CI/CD workflows to use Go 1.25.2
  - All tests passing with Go 1.25.2 (100% compatibility)

- **Dependency Updates (24 libraries)**:
  - `github.com/benbjohnson/clock`: v1.1.0 → v1.3.5
  - `github.com/bits-and-blooms/bitset`: v1.20.0 → v1.24.3
  - `github.com/consensys/gnark-crypto`: v0.18.1 → v0.19.2
  - `github.com/deckarep/golang-set/v2`: v2.6.0 → v2.8.0
  - `github.com/ethereum/c-kzg-4844/v2`: v2.1.3 → v2.1.5
  - `github.com/fatih/color`: v1.16.0 → v1.18.0
  - `github.com/fsnotify/fsnotify`: v1.6.0 → v1.9.0
  - `github.com/klauspost/compress`: v1.18.0 → v1.18.1
  - `github.com/mattn/go-colorable`: v0.1.13 → v0.1.14
  - `github.com/prometheus/common`: v0.66.1 → v0.67.2
  - `github.com/prometheus/procfs`: v0.16.1 → v0.19.2
  - `github.com/shirou/gopsutil`: v3.21.4 → v3.21.11
  - `github.com/spf13/pflag`: v1.0.9 → v1.0.10
  - `github.com/streamingfast/logging`: updated to v0.0.0-20250918142248
  - `github.com/supranational/blst`: v0.3.16-0.20250831170142 → v0.3.16
  - `github.com/tklauser/go-sysconf`: v0.3.12 → v0.3.15
  - `github.com/tklauser/numcpus`: v0.6.1 → v0.10.0
  - `go.mongodb.org/mongo-driver`: v1.12.2 → v1.17.6
  - `go.uber.org/atomic`: v1.7.0 → v1.11.0
  - `go.uber.org/multierr`: v1.6.0 → v1.11.0
  - `go.uber.org/ratelimit`: v0.2.0 → v0.3.1
  - `go.uber.org/zap`: v1.21.0 → v1.27.0
  - `go.yaml.in/yaml/v2`: v2.4.2 → v2.4.3
  - `golang.org/x/time`: v0.9.0 → v0.14.0

### Fixed
- **Code Scanning Alerts Resolution**:
  - Added `.gosec.json` configuration to exclude false-positive G115 alerts from CGO-generated code
  - Improved CI/CD workflow for better Slither error logging and debugging
  - All existing security issues were already resolved in previous commits
  - GitHub Code Scanning alerts are based on older commits and will be auto-closed upon next workflow run

### Documentation

- **Contract Documentation Cleanup**:
  - Removed duplicate DEPLOYMENT_GUIDE.md (80-90% overlap with existing guides)
  - Moved to archive: `contracts/ethereum/docs/archive/DEPLOYMENT_GUIDE.md.deprecated`
  - Updated contracts/ethereum/docs/README.md (v2.0 → v2.1)
  - Replaced verbose "Removed Documents" section with concise "Documentation Notes"
  - Improved documentation structure for better maintainability

- **Version Documentation Updates**:
  - Updated README.md "What's New" section for v1.5.1
  - Updated package.json version: 1.4.0 → 1.5.0 (contracts)
  - Updated version.go version: 1.5.0 → 1.5.1 (Go package)
  - Comprehensive CHANGELOG.md entry with all changes documented

## [1.5.0] - 2025-10-30

### Summary

Re-added KME (Key Management Extension) public key storage to AgentCardRegistry with enhanced security validation. This release restores the `kmePublicKey` field that was present in v1.3.1 but removed in v1.4.0, now with critical security improvements for HPKE (Hybrid Public Key Encryption) support per RFC 9180.

### Added

#### AgentCardRegistry: Three-Phase Secure Registration System

- **Three-Phase Registration Flow**: Enhanced security via commit-reveal pattern
  - **Phase 1 (Commit)**: Anti-front-running protection with commitment hash and 0.01 ETH stake
  - **Phase 2 (Register)**: Time-windowed reveal (1-60 minutes) to prevent immediate exploitation
  - **Phase 3 (Activate)**: Sybil-resistant activation delay (1+ hour) with stake refund
  - Economic security through stake requirement (refunded upon successful activation)

- **New CLI Commands**:
  - `sage-did commit`: Initialize registration with commitment hash and stake
  - `sage-did register`: Reveal commitment and register agent after delay
  - `sage-did activate`: Activate agent after time-lock period
  - Automatic commitment state management in `~/.sage/commitments/`

- **Enhanced Security Features**:
  - Commitment-based anti-front-running (prevents DID theft attacks)
  - Time-locked activation prevents rapid spam registration
  - Operator delegation system (ERC-721 style approval pattern)
  - Rate limiting: 24 registrations per address per day
  - Hook system for extensible pre/post-registration validation
  - Multi-key support: ECDSA (Ethereum), Ed25519 (Solana), X25519 (HPKE)

- **Smart Contract Infrastructure**:
  - `AgentCardRegistry.sol`: Production registry with commit-reveal pattern
  - `AgentCardStorage.sol`: Isolated storage layer for future upgradability
  - `AgentCardVerifyHook.sol`: External validation and anti-fraud checks
  - Gas-optimized storage patterns with efficient array operations

#### KME (Key Management Extension) Support

**Contract Layer:**
- Added `kmePublicKey` field to `AgentMetadata` struct (32-byte X25519 keys)
- Added `getKMEKey(bytes32 agentId)` view function for O(1) access
- Added `updateKMEKey(bytes32, bytes, bytes)` function with owner-only access
- Added `KMEKeyUpdated` event for key rotation tracking
- Enforced single X25519 key per agent policy

**Go Integration:**
- Added `PublicKEMKey` field to `AgentMetadataV4` struct
- Added `GetKMEKey(ctx, agentID)` client method
- Added `UpdateKMEKey(ctx, agentID, newKey, signature)` client method
- Updated `GetAgent()` to populate `PublicKEMKey` field
- `ResolveKEMKey()` already implemented in DID resolver

**X25519 Ownership Verification:**
- All X25519 keys must be proven owned by registering account
- ECDSA signature verification using ecrecover
- Signature includes chain ID and registry address (replay protection)
- Prevents Sybil attacks and key theft

**HPKE Integration:**
- KEM key resolution via DID
- Integration with HPKE client
- Support for RFC 9180 hybrid encryption
- Seamless integration with existing DID infrastructure

### Changed

#### Breaking Changes

**X25519 Signature Requirement** (HIGH Impact):

All X25519 key registrations now require ECDSA signatures to prevent key theft attacks.

**Before (v1.3.1 and earlier):**
```javascript
const params = {
    keys: [ecdsaKey, ed25519Key, x25519Key],
    keyTypes: [0, 1, 2],
    signatures: [ecdsaSig, ed25519Sig, "0x"]  // Empty X25519 signature
};
```

**After (v1.5.0):**
```javascript
const x25519Sig = await createX25519Signature(signer, x25519Key);
const params = {
    keys: [ecdsaKey, ed25519Key, x25519Key],
    keyTypes: [0, 1, 2],
    signatures: [ecdsaSig, ed25519Sig, x25519Sig]  // Required ECDSA signature
};
```

**Other Breaking Changes:**
- KeyType enum reordered (ECDSA=0, Ed25519=1, X25519=2)
- Registration flow changed from single-phase to three-phase
- New contract addresses required (AgentCardRegistry vs SageRegistryV4)
- See [AgentCardRegistry Migration Guide](docs/AGENTCARD_MIGRATION_GUIDE.md) for details

**Deprecated:**
- SageRegistryV4 single-phase registration (still functional but deprecated)
- Legacy registration CLI commands (replaced by commit/register/activate)

#### PR #118 Security Enhancements (PR #124 Implementation)

Comprehensive security improvements addressing body tampering, ECDSA support, and error handling (commit `620d6a0`, 2,541 lines added, 8 new files):

- **RFC9421 Body Integrity Validation**:
  - **Problem Solved**: Attackers could modify request body while leaving Content-Digest unchanged
  - **Solution**: New `BodyIntegrityValidator` validates Content-Digest matches actual body SHA-256 hash
  - **Files Added**:
    - `pkg/agent/core/rfc9421/body_integrity.go` (210 lines)
    - `pkg/agent/core/rfc9421/body_integrity_test.go` (283 lines)
    - `pkg/agent/core/rfc9421/body_integrity_edge_test.go` (318 lines)
  - **Edge Cases**: Nil requests, 10MB bodies, malformed headers, Unicode/binary data, timing attacks
  - **Test Coverage**: RFC9421: 83.7% → 84.5%
  - **Security Impact**: Prevents body tampering attacks in HTTP message signatures

- **HPKE ECDSA Signature Verification Support**:
  - **Problem Solved**: HPKE only supported Ed25519, blocking Ethereum agent communication
  - **Solution**: Strategy Pattern with `CompositeVerifier` (auto-selects ECDSAVerifier or Ed25519Verifier)
  - **Files Added**:
    - `pkg/agent/hpke/signature_verifier.go` (214 lines)
    - `pkg/agent/hpke/signature_verifier_test.go` (270 lines)
  - **Capabilities**: Ethereum-compatible Secp256k1 signatures, automatic algorithm selection
  - **Test Coverage**: HPKE: 73.4% → 74.8%
  - **Security Impact**: Enables secure HPKE handshakes for Ethereum agents

- **Enhanced HPKE Client Error Handling**:
  - **Improvements**: Check `resp.Success`, extract `resp.Error`, distinguish nil/failed/empty responses
  - **Files Added**: `pkg/agent/hpke/client_error_test.go` (329 lines)
  - **Scenarios**: Transport errors, nil responses, context cancellation, large data (1MB)

- **DID Utils X25519 Support**:
  - **Enhancement**: Full X25519 key support in `UnmarshalPublicKey` (32-byte validation, memory safety)
  - **Files Added**: `pkg/agent/did/utils_x25519_test.go` (252 lines)
  - **Validation**: Invalid sizes, nil inputs, concurrent access (100 operations), HPKE integration

- **Documentation**:
  - `docs/QUICKSTART_PR118.md` (596 lines): Comprehensive guide with end-to-end examples

- **Quality Assurance**:
  -  100+ new test cases
  -  golangci-lint: 0 issues
  -  gosec: 0 vulnerabilities
  -  Production-ready code quality

### Security

#### KME Security Enhancements

- **X25519 Ownership Verification**:
  - Prevents attackers from registering others' public keys
  - ECDSA signature required for all X25519 keys
  - Chain ID and registry address in signature (replay protection)
  - Signature format: `keccak256("SAGE X25519 Ownership:", x25519PublicKey, chainId, registryAddress, ownerAddress)`

- **Access Control**:
  - Only agent owner can update KME key
  - `onlyAgentOwner` modifier enforcement
  - Reentrancy protection on updates
  - Pause mechanism support

- **Inactive Agent Protection**:
  - `ResolveKEMKey()` rejects inactive agents
  - Prevents usage of compromised agents

#### Registry Security

- **Anti-Front-Running Protection**:
  - Commit-reveal pattern prevents attackers from stealing desired DIDs
  - Cryptographic commitment binding: `keccak256(did, keys, owner, salt, chainId)`
  - Time-window enforcement (1-60 minutes) prevents immediate attacks

- **Economic Security**:
  - 0.01 ETH stake requirement discourages spam registrations
  - Stake forfeiture for expired/invalid registrations
  - Automatic refund upon successful activation

#### Protocol Security

- **Body Integrity Validation** (PR #118/#124):
  - SHA-256 Content-Digest validation prevents body tampering
  - Timing attack resistance, collision resistance, replay attack prevention

- **ECDSA Signature Support** (PR #118/#124):
  - Ethereum-compatible Secp256k1 signatures for HPKE
  - Automatic algorithm selection based on key type

### Documentation

#### New Documentation

- **KME Integration Guide**: [KME Public Key Integration](docs/KME_PUBLIC_KEY_INTEGRATION.md)
  - Architecture overview
  - API reference (Solidity + Go)
  - Usage examples
  - Security considerations
  - Migration guide from v1.3.1
  - Troubleshooting

#### Updated Documentation

- **Migration Guide**: [AgentCardRegistry Migration Guide](docs/AGENTCARD_MIGRATION_GUIDE.md)
  - Step-by-step migration instructions from SageRegistryV4
  - Code examples for three-phase flow
  - CLI command reference (commit/register/activate)
  - X25519 signature requirement updates
  - Troubleshooting guide with common errors
  - Contract deployment instructions
  - Fixed broken references and file extensions (commit `ed3674d`)

- **Quick Start Guide**: [PR #118 Quick Start Guide](docs/QUICKSTART_PR118.md) (596 lines)
  - RFC9421 Body Integrity Validation examples
  - HPKE ECDSA Signature Support integration
  - Enhanced HPKE Error Handling patterns
  - DID X25519 Key Support usage
  - Complete end-to-end secure communication example

- **Architecture Documentation**:
  - [Solidity Contracts Analysis](docs/contracts/SOLIDITY_CONTRACTS_ANALYSIS.md): Moved from root to docs/contracts/ (commit `e2239ae`)
  - Three-phase registration flow diagrams
  - Security design rationale
  - Gas optimization strategies
  - Integration examples

#### Documentation Cleanup

- **Documentation Cleanup** (commits `e2239ae`, `333c15a`, `0107563`):
  - Removed obsolete guides: V4_UPDATE_DEPLOYMENT_GUIDE.md, REFACTORING_PLAN_V4.md, SAGE_A2A_GO_IMPLEMENTATION_GUIDE.md, OPTIONAL_DEPENDENCY_STRATEGY.md
  - Removed archive folder: docs/test/archive/ (15,712 lines, 12 files)
  - Total cleanup: 18,536 lines removed
  - Reorganized planning docs for better structure

### Performance

#### KME Key Retrieval Optimization

| Metric | Before | After | Improvement |
|--------|--------|-------|-------------|
| KME key retrieval | ~80,000 gas (O(N) array) | ~5,000 gas (O(1) field) | 94% reduction |
| Storage overhead | N/A | +32 bytes/agent | Minimal |
| Registration cost | ~449,000 gas | ~450,000 gas | +1,000 gas |

#### Benchmark Suite

- **Benchmark Suite** (Phase 6 - commit `be61927`):
  - Comprehensive performance testing for AgentCardRegistry
  - Gas usage analysis for all operations
  - Throughput measurements for concurrent registrations
  - Memory allocation profiling

### Testing

#### Test Coverage Summary

**Solidity Tests:** 202/202 passing (6s)
- 15 new KME-specific tests (R3.6.1-R3.6.15)
- 2 fixed legacy tests with X25519 signatures
- Comprehensive ownership verification coverage

**Go Tests:** All packages passing
- `pkg/agent/did`: KME client methods
- `pkg/agent/did/ethereum`: AgentCard client integration
- `pkg/agent/hpke`: End-to-end HPKE with KME resolution
- All other packages: 100% pass rate

#### New Tests Added

**Solidity (17 tests):**
- R3.6.1-R3.6.5: KME Key Registration (5 tests)
- R3.6.6-R3.6.8: X25519 Ownership Verification (3 tests)
- R3.6.9-R3.6.12: KME Key Retrieval (4 tests)
- R3.6.13-R3.6.15: KME Key Updates (3 tests)
- R3.2.7: Multi-key registration with proper X25519 signatures (fixed)
- R3.2.8: Invalid key type handling with X25519 signatures (fixed)

**Go Tests:**
- `TestAgentCardClient_GetKMEKey`: KME key retrieval
- `TestAgentCardClient_UpdateKMEKey`: KME key updates
- `TestAgentMetadataV4_PublicKEMKey`: Metadata field validation
- `TestMultiChainResolver_ResolveKEMKey`: 5 resolution scenarios
- `TestE2E_HPKE_KEMKeyResolution`: 4 end-to-end scenarios

#### Integration Tests

- **Phase 4-5 Integration Tests** (commit `2de23fe`):
  - End-to-end three-phase registration tests
  - Multi-key management test scenarios
  - Hook system integration tests
  - Rate limiting validation tests
  - Time-lock mechanism verification

## [1.1.0] - 2025-10-18

### Added

#### Phase 2: HIGH Priority Features - Multi-Key Infrastructure

- **Multi-Key Resolution Support** (Task 2.2)
  - `ResolveAllPublicKeys()`: Retrieve all verified public keys for an agent
  - `ResolvePublicKeyByType()`: Get specific key type (ECDSA or Ed25519)
  - Protocol-specific key selection (ECDSA for Ethereum, Ed25519 for Solana)
  - Comprehensive integration tests for multi-key scenarios
  - Filtering: Only verified keys are returned

- **Enhanced DID Format with Owner Validation** (Task 2.1)
  - New DID formats with owner address:
    - `did:sage:ethereum:0x{address}`
    - `did:sage:ethereum:0x{address}:{nonce}`
  - Benefits: Off-chain ownership verification, cross-chain traceability, DID collision prevention
  - Optional validation functions in SageRegistryV4.sol (backward compatible)
  - Go helper functions:
    - `generateAgentDIDWithAddress()`: Create DID with owner address
    - `generateAgentDIDWithNonce()`: Create DID with address and nonce
    - `deriveEthereumAddress()`: Derive Ethereum address from secp256k1 keypair
  - Comprehensive test coverage (201 contract tests, 13 Go tests)

#### Phase 1: CRITICAL Security Enhancements

- **Public Key Ownership Verification**
  - `_deriveAddressFromPublicKey()`: Verify ECDSA public key ownership
  - Prevents attackers from registering someone else's public key
  - Uses ecrecover to derive Ethereum address from public key
  - Dual verification: signature verification + address matching

- **Atomic Key Rotation**
  - `rotateKey()`: Transaction-level atomic key replacement
  - Prevents incomplete key rotation states
  - Swap-and-pop pattern for gas efficiency
  - Automatic nonce increment to invalidate old signatures
  - `KeyRotated` event for off-chain tracking

- **Complete Key Revocation**
  - Enhanced `revokeKey()`: Complete deletion from storage
  - Removes key from both keyHashes array and keys mapping
  - Prevents revoked keys from being used
  - Nonce increment invalidates old signatures
  - Auto-deactivation when last key is revoked

### Changed

#### Smart Contract Improvements

- **SageRegistryV4**: Enhanced with critical security features
  - Chain-specific signature verification design
    - ECDSA on Ethereum: On-chain verification via ecrecover (signature required)
    - Ed25519 on Ethereum: Off-chain verification + owner approval (no signature)
  - Multi-key support: Up to 10 keys per agent
  - Key type validation: ECDSA (65 bytes) and Ed25519 (32 bytes)
  - Improved error messages for better debugging

#### Test Coverage

- **Contract Tests**: 201 passing (up from 198)
  - 3 new DID format validation tests
  - Security verification tests for ownership, rotation, revocation
  - Multi-key resolution tests

- **Go Tests**: Comprehensive DID generation testing
  - `TestGenerateAgentDIDWithAddress`: 3 test cases
  - `TestGenerateAgentDIDWithNonce`: 4 test cases
  - `TestDeriveEthereumAddress`: 3 test cases
  - `TestDIDGenerationIntegration`: End-to-end flow

### Security

#### Critical Fixes (Phase 1)

- **CVE-SAGE-2025-001**: Public Key Theft Prevention
  - Severity: CRITICAL
  - Issue: Attackers could register with someone else's public key
  - Fix: `_deriveAddressFromPublicKey()` verifies ownership
  - Status: Resolved in SageRegistryV4

- **CVE-SAGE-2025-002**: Atomic Key Rotation
  - Severity: HIGH
  - Issue: Non-atomic key rotation could leave agent in inconsistent state
  - Fix: `rotateKey()` with transaction-level atomicity
  - Status: Resolved in SageRegistryV4

- **CVE-SAGE-2025-003**: Complete Key Revocation
  - Severity: HIGH
  - Issue: Soft-deleted keys could potentially be reused
  - Fix: Complete deletion from storage with nonce increment
  - Status: Resolved in SageRegistryV4

- **Bouncy Castle Dependency**: Updated to address CVE-2025-8916 (Dependabot Alert #11)
  - Updated bcprov-jdk18on from 1.78 to 1.79
  - Updated bcpkix-jdk18on from 1.78.1 to 1.79
  - Fixed excessive allocation vulnerability in PKIXCertPathReviewer
  - Affects Java SDK only (sdk/java/sage-client)

### Documentation

- **SAGE-A2A Integration Guide**: Comprehensive guide for sage-a2a-go project
  - Architecture separation (SAGE core vs sage-a2a-go)
  - Available SAGE APIs for DID resolution and multi-key support
  - Implementation guide for RFC9421 DID integration
  - Code examples and testing strategies
  - Migration path from v3 to v4

## [1.0.3] - 2025-10-18

### Security

- **Gosec Security Scan**: Addressed security findings from gosec static analysis (#93)
  - Fixed potential security issues in cryptographic operations
  - Resolved file permission and error handling vulnerabilities
  - Enhanced input validation and bounds checking
  - Added SARIF output format for better integration with security tools

- **Code Scanning Vulnerabilities**: Resolved critical security issues (#91)
  - Fixed 88 out of 128 code scanning vulnerabilities
  - Addressed high-priority security concerns
  - Improved code quality and security posture
  - Enhanced error handling and validation logic

### Fixed

- **Smart Contract Code Quality**: Slither analysis improvements (#92)
  - Resolved code quality and optimization issues
  - Enhanced gas efficiency in contract operations
  - Fixed potential edge cases and error conditions
  - Improved contract maintainability

- **CI/CD Pipeline**: Enhanced security scanning integration
  - Added SARIF output and upload for gosec results
  - Improved security scan reporting and visibility
  - Better integration with GitHub Code Scanning

### Changed

- **Architecture Refactoring**: Removed A2A implementation from SAGE core (#90)
  - Simplified core architecture by removing Agent-to-Agent (A2A) direct implementation
  - Maintained compatibility through adapter pattern
  - Improved code maintainability and clarity
  - Reduced complexity in core modules

## [1.0.2] - 2025-10-13

### Fixed

- **Coverage Issues**: Skip SageRegistryV3 in coverage to resolve stack depth issues (#70)
  - Resolved stack too deep compilation errors during coverage analysis
  - Added solcover.js configuration to exclude problematic contracts
  - Maintained test coverage for critical contract components

- **CI/CD Pipeline**: Multiple CI/CD improvements and fixes
  - Fixed Go formatting issues across codebase
  - Resolved docker-compose configuration problems
  - Fixed Solidity contract compilation issues in CI
  - Updated loadtest and release workflows to Go 1.23.0

- **License Compliance**: Added LGPL-v3 license headers and GitHub templates (#69)
  - Added proper license headers to all source files
  - Created GitHub issue and PR templates
  - Enhanced project documentation structure

### Security

- **HPKE Handshake Security**: Critical security improvements to handshake protocol (#66, #68)
  - Enhanced key exchange validation
  - Improved session establishment security
  - Strengthened authentication mechanisms
  - Added additional security checks for handshake phase

### Changed

- **Go Version**: Updated to Go 1.23.0 for better performance and security
  - Updated CI/CD workflows to use Go 1.23.0
  - Updated Docker base images
  - Resolved compatibility issues with Go 1.23.0

### Infrastructure

- **GitHub Actions**: Updated workflow configurations
  - Improved test reliability and coverage reporting
  - Enhanced security scanning integration
  - Optimized CI execution time

## [1.0.1] - 2025-10-12

### Changed

#### Dependency Updates

**GitHub Actions:**
- actions/checkout: v4 → v5
- actions/download-artifact: v4 → v5
- codecov/codecov-action: v4 → v5
- crytic/slither-action: v0.4.0 → v0.4.1
- golangci/golangci-lint-action: v6 → v8

**Docker:**
- golang: 1.24-alpine → 1.25-alpine

**Java SDK (Bouncy Castle):**
- bcprov-jdk18on: 1.77 → 1.78
- bcpkix-jdk18on: 1.77 → 1.78.1

**Go Dependencies:**
- github.com/ethereum/go-ethereum: 1.16.1 → 1.16.4
- github.com/gagliardetto/solana-go: 1.12.0 → 1.14.0
- golang.org/x/crypto: 0.41.0 → 0.43.0
- google.golang.org/grpc: 1.73.0 → 1.76.0
- google.golang.org/protobuf: 1.36.8 → 1.36.10
- filippo.io/edwards25519: 1.0.0-rc.1 → 1.1.0
- github.com/spf13/cobra: 1.9.1 → 1.10.1

### Fixed

- **Linter Migration**: Complete golangci-lint v2 migration with all linting errors resolved
  - Fixed 98 linting issues across the codebase
  - Updated to golangci-lint v8 with enhanced rule set
  - Improved code quality and maintainability

### Improved

- **Test Infrastructure**: Consolidated test directories and enhanced Hardhat setup documentation
  - Improved blockchain test setup documentation
  - Clarified dual Hardhat configuration purposes (Go integration tests vs contract deployment)
  - Enhanced test reliability and maintainability

### Security

- All dependencies updated to latest stable versions addressing known vulnerabilities
- Enhanced CI/CD security scanning with updated tools

### Testing

- All 85 feature tests passing with 100% success rate
- Zero linting issues after migration
- Complete test coverage maintained across all packages

## [1.0.0] - 2025-10-11

###  First Production Release

SAGE v1.0.0 marks the first production-ready release of the Secure Agent Guarantee Engine. This release provides a complete blockchain-based security framework for AI agent communication with end-to-end encryption, decentralized identity management, and RFC-compliant message signatures.

### Added

#### Core Features

- **RFC 9421 HTTP Message Signatures**: Complete implementation of HTTP message signature standard
  - Canonical request generation with signature component extraction
  - Support for Ed25519 and Secp256k1 signature algorithms
  - Timestamp and nonce validation for replay attack prevention
  - Signature verification with comprehensive error handling

- **RFC 9180 HPKE Implementation**: Hybrid Public Key Encryption for secure session establishment
  - X25519 key exchange with forward secrecy
  - ChaCha20-Poly1305 AEAD encryption for session messages
  - HKDF-based key derivation for session keys
  - Ephemeral key pairs for each handshake

- **Multi-Chain DID Management**: Decentralized identity across multiple blockchains
  - Ethereum DID registry with enhanced provider and retry logic
  - Solana DID client with on-chain program interface
  - Kaia network support for production deployment
  - DID document resolution with LRU caching

- **Secure Handshake Protocol**: Four-phase handshake for session establishment
  - Invitation phase with service discovery
  - Request phase with ephemeral key exchange
  - Response phase with mutual authentication
  - Complete phase with session key derivation
  - Peer caching for efficient subsequent connections

- **Session Management**: Comprehensive session lifecycle management
  - Deterministic session ID generation from shared secrets
  - Automatic session expiration and cleanup
  - Key ID binding for RFC 9421 verification
  - Nonce cache for replay attack prevention
  - Thread-safe session operations with proper locking

- **Transport Layer Abstraction**: Protocol-agnostic message transport
  - HTTP/REST transport implementation
  - WebSocket transport with persistent connections
  - MockTransport for unit testing
  - Automatic transport selection by URL scheme
  - A2A/gRPC adapter with build tags (optional)

#### Smart Contracts

- **SageRegistryV2**: Enhanced Ethereum smart contract with security features
  - 5-step public key validation (length, format, zero-key, ownership, revocation)
  - Challenge-response authentication for key registration
  - Key revocation system with auto-deactivation
  - Hook system for extensible validation
  - Gas-optimized storage patterns

- **ERC-8004 Identity Registry**: Standalone identity registry implementation
  - Compliant with ERC-8004 standard for Non-Fungible Decentralized Identifiers
  - Cross-contract interoperability

- **Live Deployments**: Production contracts on Sepolia testnet
  - SageRegistryV2: `0x487d45a678eb947bbF9d8f38a67721b13a0209BF`
  - ERC8004ValidationRegistry: `0x4D31A11DdE882D2B2cdFB9cCf534FaA55A519440`
  - ERC8004IdentityRegistry: `0x02439d8DA11517603d0DE1424B33139A90969517`

#### CLI Tools

- **sage-crypto**: Cryptographic operations CLI
  - Key pair generation (Ed25519, Secp256k1, X25519, RSA)
  - Message signing and verification
  - Key format conversion (PEM ↔ JWK)
  - Key storage management (file, memory, vault)

- **sage-did**: DID management CLI
  - Agent registration on multiple blockchains
  - DID resolution and lookup
  - Multi-chain operations
  - Batch DID operations

- **sage-verify**: Message signature verification CLI
  - RFC 9421 signature verification
  - Batch verification support
  - Detailed verification reports

#### Cryptography

- **Multi-Algorithm Support**:
  - Ed25519 for signing (RFC 8032)
  - Secp256k1 for Ethereum compatibility
  - X25519 for key exchange (RFC 7748)
  - RSA for legacy interoperability
  - ChaCha20-Poly1305 for AEAD encryption

- **Key Storage Backends**:
  - File-based encrypted storage with PEM format
  - In-memory storage for testing
  - OS keychain integration (macOS Keychain, Linux Secret Service, Windows Credential Manager)

- **Key Format Support**:
  - PEM encoding/decoding (RFC 7468)
  - JWK format conversion (RFC 7517)
  - Compressed/uncompressed public key conversion
  - Ethereum address generation from public keys

#### Testing & Quality Assurance

- **Comprehensive Test Suite**: 85+ feature tests with 100% pass rate
  - Unit tests for all core modules
  - Integration tests with blockchain nodes
  - End-to-end handshake tests with MockTransport
  - Random fuzzing tests for robustness
  - Benchmark tests for performance validation

- **Test Infrastructure**:
  - Automated test setup scripts
  - Blockchain node management (Hardhat/Anvil)
  - Test environment isolation
  - Comprehensive test documentation

- **Quality Gates**:
  - Minimum 70% code coverage requirement
  - 90%+ coverage for critical paths
  - Automated linting (golangci-lint, solhint)
  - Security scanning integration

#### Documentation

- **Comprehensive Documentation**:
  - Architecture guide with component diagrams
  - API reference for HTTP and gRPC endpoints
  - Build instructions for multiple platforms
  - Security design documentation
  - Testing guide with best practices

- **Developer Guides**:
  - Feature test guide (Korean)
  - CLI usage guides (English/Korean)
  - Handshake protocol specification (English/Korean)
  - HPKE implementation details (English/Korean)
  - Smart contract deployment guides

- **Multi-Language Support**:
  - English and Korean documentation
  - Localized CLI help messages
  - Code examples in multiple languages

#### Build & Distribution

- **Cross-Platform Support**:
  - Linux (x86_64, ARM64)
  - macOS (x86_64, ARM64 / Apple Silicon)
  - Windows (x86_64, ARM64)

- **Library Builds**:
  - Static libraries (.a)
  - Shared libraries (.so, .dylib, .dll)
  - C-compatible headers
  - Language bindings (C/C++, Python, Rust)

- **Release Automation**:
  - GitHub Actions CI/CD pipeline
  - Automated binary builds for all platforms
  - Release artifact generation with checksums
  - Automated security scanning

### Changed

- **Enhanced Provider**: Improved Ethereum RPC provider with retry logic and exponential backoff
- **Session Cleanup**: Optimized automatic session expiration with configurable intervals
- **DID Caching**: LRU cache for DID resolution with configurable TTL
- **Transport Selection**: Improved automatic transport selection based on URL schemes

### Fixed

- **Test Infrastructure**: Fixed blockchain integration test setup script bugs
  - Corrected Hardhat version detection command
  - Fixed undefined FORK_URL variable handling
  - Added explicit chain-id and port parameters

- **Setup Script**: Enhanced blockchain node management
  - Improved error handling for missing blockchain tools
  - Better process cleanup on shutdown
  - Clearer error messages for troubleshooting

- **Documentation**: Comprehensive updates to test documentation
  - Added blockchain test prerequisites section
  - Created troubleshooting guide for common failures
  - Added pre-test verification checklist

### Security

- **Challenge-Response Authentication**: Prevents unauthorized key registration in smart contracts
- **Key Revocation System**: Ability to revoke compromised keys with auto-deactivation
- **Nonce-Based Replay Protection**: 64-bit nonce cache prevents message replay attacks
- **Timestamp Validation**: Configurable time windows for message acceptance
- **Forward Secrecy**: Ephemeral X25519 keys provide forward secrecy in handshakes
- **AEAD Encryption**: ChaCha20-Poly1305 provides authenticated encryption for all messages

---

## Version History

- **v1.5.2** (2025-11-02): Patch release fixing KME/KEM naming inconsistency and synchronizing HPKE client behavior

- **v1.5.1** (2025-11-02): Maintenance release focusing on Go 1.25.2 upgrade for security patches, dependency updates, and enhanced contract deployment tooling

- **v1.5.0** (2025-10-30): AgentCardRegistry - Major Security Release
  - Three-phase registration with commit-reveal pattern
  - Anti-front-running protection and economic security (0.01 ETH stake)
  - Time-locked activation (1+ hour delay) for Sybil resistance
  - New CLI commands: commit, register, activate
  - KME (Key Management Extension) support for X25519 keys
  - Breaking changes: Migration required from SageRegistryV4
  - Comprehensive migration guide and documentation

- **v1.1.0** (2025-10-18): Multi-Key Registry V4 - Major Feature Release
  - SageRegistryV4 with multi-key support (up to 10 keys per agent)
  - Multi-key resolution: ResolveAllPublicKeys() and ResolvePublicKeyByType()
  - Enhanced DID format with owner address validation
  - Critical security fixes: CVE-SAGE-2025-001, CVE-SAGE-2025-002, CVE-SAGE-2025-003
  - SAGE-A2A integration guide for cross-project compatibility
  - 201 passing contract tests, comprehensive Go test coverage
  - Bouncy Castle CVE-2025-8916 security update

- **v1.0.3** (2025-10-18): Security and code quality improvements
  - Gosec security scan findings addressed
  - Critical code scanning vulnerabilities resolved (88/128 issues)
  - Slither smart contract code quality improvements
  - Enhanced CI/CD security scanning integration
  - Removed A2A implementation from core architecture

- **v1.0.2** (2025-10-13): Patch release with security and CI/CD improvements
  - Critical HPKE handshake security enhancements
  - Stack depth issue resolution for test coverage
  - License compliance and documentation improvements
  - Go 1.23.0 update and CI/CD optimizations

- **v1.0.1** (2025-10-12): Maintenance release
  - Dependency updates across the board
  - Linter migration and code quality improvements
  - Test infrastructure enhancements

- **v1.0.0** (2025-10-11): First production release
  - Production-ready blockchain-based security framework
  - Complete RFC 9421 and RFC 9180 implementations
  - Multi-chain DID management
  - Comprehensive testing and documentation

---

**Note**: The releases v1.1.1 to v1.4.0 have no section here. See the commits between their tags.

For detailed development history, see the [commit history](https://github.com/SAGE-X-project/sage/commits/main).
