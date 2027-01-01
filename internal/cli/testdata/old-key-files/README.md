# Key files of earlier versions

`TestDecodeKey` reads these files. It checks that `sage-crypto import` takes the
private keys that earlier versions wrote.

**The keys were made for this test only.** They are public and protect nothing.
Never use one of them, and never put a key that is in use into this folder.

`sage-crypto` of v1.5.2 wrote the files with Ed25519 and secp256k1 keys:

| Files | Command |
|---|---|
| `ed25519.json`, `secp256k1.json` | `sage-crypto generate --type <type> --format jwk --output <file>` |
| `ed25519.pem`, `secp256k1.pem` | `sage-crypto generate --type <type> --format pem --output <file>` |
| `ed25519.key`, `secp256k1.key` | `sage-crypto generate --type <type> --format storage --storage-dir <folder> --key-id <name>` |

That version of the tool makes no X25519 or P-256 keys. `x25519.jwk` and
`p256.jwk` come from its package `pkg/agent/crypto/formats`, which also writes
the JWKs of the other files.

Every file has a key of its own. The public keys that the test expects were
calculated from the private keys with OpenSSL.
