# Examples

The programs here belong to the packages for SAGE 0.10 (`...010`). Each one is a
small adapter that [sage-inspector](https://github.com/SAGE-X-project/sage-inspector)
runs: it makes one check of those packages available to another process on the
same machine. None of them decides alone whether a record or a registry is to be
trusted.

| Program | What it makes available |
|---|---|
| [`registry-envelope010`](registry-envelope010/main.go) | the check of the JSON envelope of a record |
| [`registry-media010`](registry-media010/main.go) | the check of the media type of a record |
| [`registry-record-shape010`](registry-record-shape010/main.go) | the checks of the structure of a record |
| [`registry-record-proofs010`](registry-record-proofs010/main.go) | the checks of the proofs in a record |
| [`registry-web-http-record010`](registry-web-http-record010/main.go) | an authenticated read of a record over HTTP, with limits |
| [`registry-web-tls-origin010`](registry-web-tls-origin010/main.go) | an authenticated TLS handshake, with limits |
| [`registry-web-origin-policy010`](registry-web-origin-policy010/main.go) | the decisions about a request and its response |
| [`registry-web-transition010`](registry-web-transition010/main.go) | the checks of the life cycle of a web registry |
| [`registry-web-admin-mtls010`](registry-web-admin-mtls010/main.go) | one write to a registry over mutual TLS |
| [`registry-web-public-journal010`](registry-web-public-journal010/main.go) | an HTTPS answer to one request from the write journal of a registry |
| [`registry-web-public-binding010`](registry-web-public-binding010/main.go) | the comparison of one journal with what an HTTPS origin serves |

For SAGE 0.9.0, start with the code in the [README](../README.md) of the
repository and with the [guide to the tools](../docs/cli/cli-guide-en.md).
