# SAGE Build Guide

How to build the command-line tools `sage-crypto` and `sage-did` and the
container image. An application that uses SAGE as a library needs no build of its
own: it imports the modules (see the [README](../README.md#quick-start)).
[INSTALL.md](../INSTALL.md) has the steps without `make`, how to install the tools
and what the LGPL-3.0 asks of you.

## What you need

- Go 1.26 or later. The Go command loads the version that `go.mod` names
- Make and Git

No C compiler is needed.

## Build the tools

```bash
make build            # both tools, into build/bin
make build-crypto     # only sage-crypto
make build-did        # only sage-did
make install          # into the bin directory of Go
make help             # every target
```

For another operating system or processor:

```bash
make build-platform GOOS=linux GOARCH=arm64   # into build/dist/linux-arm64
make build-all-platforms                      # Linux, macOS and Windows, amd64 and arm64
```

The builds for another system use `CGO_ENABLED=0` and `-trimpath`.

## Version

`make` writes the version from the file `VERSION` and the commit, the branch and
the time of the commit into the tools. `VERSION=1.0.0 make build` sets another
version.

```bash
./build/bin/sage-crypto --version
# sage-crypto version 1.5.2 (commit: 0a1b2c3, branch: main, built: 2026-12-25T12:00:00+09:00, go: go1.26.12, platform: darwin/arm64)
```

The values are in the package `github.com/sage-x-project/sage/pkg/version`. Its
function `String` returns the text of `--version`.

## Container image

```bash
make docker-build
```

builds the image `sage-backend` with both tools from the `Dockerfile`.

## Releases

The archives and the image of a release come from the release workflow, which
signs them. [SECURITY.md](../SECURITY.md#verifying-releases)
shows how to check them, and [Releasing the modules](dev/releasing-modules.md) how
they are made.

## Protected root Client import

Go applications can import `github.com/sage-x-project/sage/pkg/agent/guard010`, a
package for SAGE 0.10. For a root call, create
`guard010.NewRootCapture(originalItems, requestID)` at
the trusted input boundary, before model or plugin expansion. Pass the returned
capture to `guard010.OpenCapturedClient(ctx, journalPath, create, signedIntent,
services, capture)`. A missing, changed or differently identified capture is
rejected before the Client journal is created. The same capture is required
when reopening that operation; retain the original bytes and request ID in
protected storage. `OpenHopClient` remains the separate child-call path.

The host must supply trusted authority, policy, clock, sender and result
authority in `ClientServices`. This import does not establish that the host
actually captured the user's input, protects the signing key, or mediates all
effect and output routes. The C ABI and optional MCP tools do not provide a
complete protected Agent host. Those deployment properties need independent
Inspector evidence.
