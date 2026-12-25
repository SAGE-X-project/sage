module github.com/sage-x-project/sage/adapters/keystore/file

go 1.26.0

require (
	github.com/sage-x-project/sage/core v0.0.0-20261225005239-33da5c7a5b02
	golang.org/x/crypto v0.59.0
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/sage-x-project/sage/core => ../../../core
