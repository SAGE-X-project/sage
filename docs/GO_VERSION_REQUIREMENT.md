# Go Version Requirements

SAGE supports the two Go releases that the Go project supports: **Go 1.26 and Go 1.27**.
Older releases get no security fixes for the standard library, so SAGE does not support them.

| What | Version | Where it is set |
|---|---|---|
| Minimum for users of the modules | Go 1.26.0 | `go` line of each `go.mod` |
| Toolchain of the CI, the releases and the container images | Go 1.26.12 | `toolchain` line of the root `go.mod` |
| Second release that the CI tests | Go 1.27.5 | `matrix.go` in `core.yml` and `test.yml` |

- With `GOTOOLCHAIN=auto`, the default, an older `go` command downloads the version that `go.mod` asks for.
- The `core` tests and the draft.1 tests of the root module run on both releases. The other jobs use the toolchain version.
- `make check-go-version` fails when a Dockerfile, a workflow, another module, the quick start in `README.md` or the table above names another version.
- `govulncheck` runs in every module, so a fixed vulnerability of the standard library shows up as a failed job until the toolchain is raised.

To raise the toolchain, change the `toolchain` line and run `make check-go-version`; it lists the other places.
For a new Go release, also raise the `go` line of every module and move the matrix and the second release in the table to the two latest releases.

## Change History

### 2026-12-25: Go 1.26.12, and tests on Go 1.27
- Go 1.26.12 fixes three `net/http` vulnerabilities that `govulncheck` reported as reachable (GO-2026-7049, GO-2026-7051, GO-2026-7052).
- The CI runs the `core` tests and the draft.1 tests on Go 1.27.5 too.

### 2026-09-11: Upgrade to Go 1.26.8
- Go 1.25 left the two-release support window (go.dev lists go1.27.x and go1.26.x only), so it no longer receives standard-library security fixes; `govulncheck` reported 22 reachable stdlib vulnerabilities on 1.25.2.
- `go.mod` now declares `go 1.26.0` with `toolchain go1.26.8`; CI, the Docker builder image and `govulncheck` (now a blocking job) use 1.26.8.
- `golang.org/x/crypto` 0.57.0 and `golang.org/x/sync` 0.23.0, previously held back because they require Go 1.26, are applied.
- Consumers of this module need Go 1.26 or newer (or `GOTOOLCHAIN=auto`).

### 2025-11-01: Upgrade to Go 1.25.2
- Updated to Go 1.25.2 for latest security patches and performance improvements
- All dependencies compatible with Go 1.25.2
- All tests pass with Go 1.25.2
- GitHub Actions workflows updated to use Go 1.25.2

### 2025-01-11: Downgrade to Go 1.23.0
- Removed `a2a-go` dependency which required Go 1.24.4+
- Implemented transport abstraction layer to decouple from a2a
- Downgraded golang.org/x/* dependencies to Go 1.23.0 compatible versions
- All tests pass with Go 1.23.0

### Previous: Go 1.24.4 Requirement
- Required by `github.com/a2aproject/a2a-go` dependency
- Used for HPKE (RFC 9180), agent handshake, and session management
