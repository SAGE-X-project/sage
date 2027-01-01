# SAGE CI

GitHub Actions tests every change and makes the releases. This page says what
each workflow does and how to run the same checks on your machine.
[CI version suites](dev/ci-version-suites.md) explains which tests a pull request
needs, and [Releasing the modules](dev/releasing-modules.md) how a release is made.

## Workflows

| Workflow | Runs on | What it does |
|---|---|---|
| `test.yml` | push, pull request, every day | The tools and the packages for later drafts: tests, lint, layer boundaries, the index of the documents. Builds on Linux, macOS and Windows. Compares the contract bindings with sage-contracts and the test vectors with sage-spec. The [Registry Source tests](dev/registry-source-checks.md) run with the race detector on a push and every day, not on a pull request |
| `core.yml` | push, pull request | The core: tests with the race detector on two Go versions, lint, allowed imports |
| `adapters.yml` | push, pull request | The same for every module under `adapters/`, on one Go version |
| `integration-test.yml` | push, pull request | The Ethereum adapter and the tools against a chain in the test process |
| `fuzz.yml` | every night; changes of the core or an adapter | Every fuzz target of the core and the adapters |
| `security.yml` | push, pull request, every Monday | CodeQL, gosec, govulncheck in every module, a search for secrets in the whole history, licenses. On a pull request also a review of the dependencies |
| `docker.yml` | push; pull requests that change what the image is made of | Builds the image. A push also publishes it to ghcr.io under the name of the branch and of the commit, unsigned |
| `registry-node-evidence.yml` | changes of `pkg/agent/registry011` | Records how nodes answer the reader of the packages for 0.11 |
| `release.yml` | a tag `vX.Y.Z` | The release of the root module: signed archives and image |
| `release-module.yml` | a tag such as `core/vX.Y.Z` | The release of the core or of an adapter |

"Push" means a push to `main` or `dev`, and for most workflows also to a version
branch `spec/...`. [CONTRIBUTING.md](../CONTRIBUTING.md#branch-protection-rules) lists the
checks that a pull request must pass.

Trivy scans the published images. Its findings go to the Security tab of the
repository and stop no build. Findings of gosec, govulncheck and gitleaks fail
their job.

Dependabot (`.github/dependabot.yml`) opens pull requests every Monday for the
Go modules, the actions and the base images.

## The same checks on your machine

```bash
# Tests
(cd core && go test -race ./...)
adapters/scripts/each-module.sh go test -race ./...
go test -race ./cmd/sage-crypto ./cmd/sage-did ./internal/readme
(cd adapters/registry/ethereum/chaintest && go test -count=1 -v .)

# Allowed imports of the core and the adapters
(cd core && scripts/check-budget.sh)
adapters/scripts/each-module.sh "$PWD/adapters/scripts/check-budget.sh"

# Lint job
make lint-ci
make codegraph-check
make docs-index-check
make check-go-version

# Contract bindings at the commit in .contracts-version
make contracts-checkout
make bindings-check

# Vectors, with a checkout of sage-spec beside this repository
make vectors-check

# Security
govulncheck ./...
gosec -conf .gosec.json ./...
gitleaks git . --config .gitleaks.toml --redact
make notice-check
```

`make lint-ci` needs golangci-lint, `make notice-check` needs go-licenses v2.0.1.
The versions of the tools that CI uses are in the workflows.

When gosec reports something that is no problem, add `#nosec` with the number of
the rule and the reason: `// #nosec G304 -- the path comes from a flag of the user`.
