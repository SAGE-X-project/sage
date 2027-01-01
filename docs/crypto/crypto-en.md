# SAGE Crypto Package

A Go package providing cryptographic functionality for the SAGE (Secure Agent Guarantee Engine) project.

## Key Features

- **Key Pair Generation**: Support for Ed25519, Secp256k1, X25519, and RS256 algorithms
- **Key Export/Import**: Support for JWK (JSON Web Key) and PEM formats
- **Secure Key Storage**: Memory and file-based storage
- **Encrypted Key Storage**: the separate module `adapters/keystore/file`
- **Key Rotation**: Automatic key rotation with history management
- **Message Signing and Verification**: Digital signature generation and verification
- **ECDH Key Exchange**: X25519-based key agreement and HPKE support
- **RFC 9421 Support**: Compliance with HTTP Message Signatures standard
- **Blockchain Integration**: Ethereum and Solana address generation and validation

## Installation

```bash
go get github.com/sage-x-project/sage/crypto
```

## Architecture

### Package Structure

```
crypto/
├── types.go              # Core interface definitions
├── crypto.go             # Common utility functions
├── manager.go            # Centralized key manager
├── wrappers.go           # Convenience wrapper functions
├── algorithm_registry.go # Algorithm registry (RFC 9421 support)
├── keys/                 # Key generation and management
│   ├── ed25519.go       # Ed25519 implementation (signing)
│   ├── secp256k1.go     # Secp256k1 implementation (Ethereum)
│   ├── x25519.go        # X25519 implementation (ECDH + HPKE)
│   ├── rs256.go         # RSA-PSS-SHA256 implementation
│   ├── algorithms.go    # Algorithm registration
│   └── constructors.go  # Key generation factory
├── formats/              # Key format conversion
│   ├── jwk.go           # JWK format
│   └── pem.go           # PEM format
├── storage/              # Key storage
│   ├── memory.go        # Memory storage
│   └── file.go          # File storage
├── rotation/             # Key rotation
│   └── rotator.go       # Key rotation management
└── chain/               # Blockchain integration
    ├── types.go         # Chain Provider interface
    ├── registry.go      # Provider registry
    ├── key_mapper.go    # Key type mapping
    ├── utils.go         # Utility functions
    ├── ethereum/        # Ethereum support
    │   ├── provider.go
    │   └── enhanced_provider.go
    └── solana/          # Solana support
        └── provider.go
```

## Build Instructions

### Building the CLI Tool

```bash
# Run from project root
go build -o sage-crypto ./cmd/sage-crypto

# Or use go install
go install ./cmd/sage-crypto
```

### Running Tests

```bash
# Run all tests
go test ./crypto/...

# Run tests with verbose output
go test -v ./crypto/...

# Test specific packages
go test ./crypto/keys
go test ./crypto/formats
go test ./crypto/storage
go test ./crypto/rotation
go test ./crypto/chain
go test ./crypto/chain/ethereum
go test ./crypto/chain/solana
```

## Usage

### 1. Programmatic Usage

#### Key Pair Generation

```go
package main

import (
    "fmt"
    "github.com/sage-x-project/sage/crypto/keys"
)

func main() {
    // Generate Ed25519 key pair
    ed25519Key, err := keys.GenerateEd25519KeyPair()
    if err != nil {
        panic(err)
    }
    fmt.Printf("Ed25519 Key ID: %s\n", ed25519Key.ID())

    // Generate Secp256k1 key pair
    secp256k1Key, err := keys.GenerateSecp256k1KeyPair()
    if err != nil {
        panic(err)
    }
    fmt.Printf("Secp256k1 Key ID: %s\n", secp256k1Key.ID())
}
```

#### Key Export/Import

```go
import (
    "github.com/sage-x-project/sage/crypto"
    "github.com/sage-x-project/sage/crypto/formats"
)

// Export to JWK format
exporter := formats.NewJWKExporter()
jwkData, err := exporter.Export(keyPair, crypto.KeyFormatJWK)

// Import from JWK format
importer := formats.NewJWKImporter()
importedKey, err := importer.Import(jwkData, crypto.KeyFormatJWK)

// Export to PEM format
pemExporter := formats.NewPEMExporter()
pemData, err := pemExporter.Export(keyPair, crypto.KeyFormatPEM)
```

#### Using Key Storage

```go
import "github.com/sage-x-project/sage/crypto/storage"

// Create memory storage
memStorage := storage.NewMemoryKeyStorage()

// Create file storage
fileStorage, err := storage.NewFileKeyStorage("./keys")

// Store key
err = fileStorage.Store("my-key", keyPair)

// Load key
loadedKey, err := fileStorage.Load("my-key")

// List keys
keyIDs, err := fileStorage.List()
```

#### Message Signing and Verification

```go
// Sign message
message := []byte("Hello, SAGE!")
signature, err := keyPair.Sign(message)

// Verify signature
err = keyPair.Verify(message, signature)
if err == nil {
    fmt.Println("Signature verified!")
}
```

#### X25519 Key Exchange and Encryption

```go
import "github.com/sage-x-project/sage/crypto/keys"

// Generate X25519 keys for Alice and Bob
aliceKey, _ := keys.GenerateX25519KeyPair()
bobKey, _ := keys.GenerateX25519KeyPair()

// Alice derives shared secret with Bob's public key
sharedSecret, _ := aliceKey.(*keys.X25519KeyPair).DeriveSharedSecret(
    bobKey.PublicKey().(*ecdh.PublicKey).Bytes(),
)

// Encrypt message
plaintext := []byte("Secret message")
nonce, ciphertext, _ := aliceKey.(*keys.X25519KeyPair).Encrypt(
    bobKey.PublicKey().(*ecdh.PublicKey).Bytes(),
    plaintext,
)

// Bob decrypts
decrypted, _ := bobKey.(*keys.X25519KeyPair).DecryptWithX25519(
    aliceKey.PublicKey().(*ecdh.PublicKey).Bytes(),
    nonce,
    ciphertext,
)
```

#### Secure Key Exchange using HPKE

```go
import "github.com/sage-x-project/sage/crypto/keys"

// Sender: Derive shared secret
info := []byte("application context")
exportCtx := []byte("shared secret")
enc, sharedSecret, _ := keys.HPKEDeriveSharedSecretToPeer(
    recipientPublicKey,
    info,
    exportCtx,
    32, // Generate 32-byte secret
)

// Receiver: Recover same shared secret
recoveredSecret, _ := keys.HPKEOpenSharedSecretWithPriv(
    recipientPrivateKey,
    enc,
    info,
    exportCtx,
    32,
)
// sharedSecret == recoveredSecret
```

#### Encrypted Key Storage

The module `github.com/sage-x-project/sage/adapters/keystore/file` keeps keys
in encrypted files. It works with the key handles of the `core` module, not
with the `KeyPair` of this package.

```go
import "github.com/sage-x-project/sage/adapters/keystore/file"

store, err := file.Open("./secure-keys") // mode 0700

// agentDID is a did.DID, passphrase a secret.Bytes.
id := file.ID{DID: agentDID, Role: file.RoleSigning}
err = store.Create(id, file.KeyTypeEd25519, passphrase, file.WriteOptions{})

// The handle signs; the private key stays inside.
signer, err := store.Signer(id, passphrase)
```

### 2. CLI Tool Usage

`sage-crypto` keeps the keys of agents in an encrypted key store, by default in `~/.sage/keys`. A key belongs to a DID and has one role. The tool asks for the passphrase on the terminal, or reads it from `--passphrase-file`.

```bash
# An Ed25519 signing key
sage-crypto generate did:sage:ethereum:my-agent
# A second signing key, secp256k1
sage-crypto generate did:sage:ethereum:my-agent --name backup --type secp256k1
# An X25519 key to encrypt to the agent
sage-crypto generate did:sage:ethereum:my-agent --role kem
# The Ethereum account that pays for registry transactions
sage-crypto generate did:sage:ethereum:my-agent --role account

# The keys in the store
sage-crypto list
# The public key and the Ethereum address
sage-crypto show did:sage:ethereum:my-agent --role account

# A key that an earlier version wrote to a file
sage-crypto import did:sage:ethereum:my-agent --name old --in mykey.jwk --format jwk

# Remove a key for good
sage-crypto delete did:sage:ethereum:my-agent --name old --yes
```

The tool does not print or export private keys, and it does not sign or verify messages. Use the packages of this library for that, and for Solana addresses. The [CLI guide](../cli/cli-guide-en.md) shows the registration of an agent, the replacement of a key and what to use instead of the earlier commands.

## Blockchain Support

### Supported Blockchains

| Blockchain | Required Key Type | Address Format | Public Key Recovery | Networks |
|------------|------------------|----------------|---------------------|----------|
| Ethereum | Secp256k1 | 40-char hex starting with 0x | No | Mainnet, Sepolia, Holesky |
| Solana | Ed25519 | Base58 encoded (32 bytes) | Yes | Mainnet, Devnet, Testnet |

### Programmatic Blockchain Address Usage

```go
import (
    "github.com/sage-x-project/sage/crypto/chain"
    "github.com/sage-x-project/sage/crypto/keys"
)

// Generate Ethereum address
secp256k1Key, _ := keys.GenerateSecp256k1KeyPair()
ethProvider, _ := chain.GetProvider(chain.ChainTypeEthereum)
ethAddress, _ := ethProvider.GenerateAddress(
    secp256k1Key.PublicKey(), 
    chain.NetworkEthereumMainnet,
)

// Generate Solana address
ed25519Key, _ := keys.GenerateEd25519KeyPair()
solProvider, _ := chain.GetProvider(chain.ChainTypeSolana)
solAddress, _ := solProvider.GenerateAddress(
    ed25519Key.PublicKey(),
    chain.NetworkSolanaMainnet,
)

// Generate all compatible addresses from key
addresses, _ := chain.AddressFromKeyPair(secp256k1Key)
for chainType, address := range addresses {
    fmt.Printf("%s: %s\n", chainType, address.Value)
}

// Parse and validate address
parsedAddr, _ := chain.ParseAddress("0x742d35Cc6634C0532925a3b844Bc9e7595f2bd80")
fmt.Printf("Chain: %s, Network: %s\n", parsedAddr.Chain, parsedAddr.Network)

// Recover public key from Solana address
solPubKey, _ := solProvider.GetPublicKeyFromAddress(
    ctx, 
    "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
    chain.NetworkSolanaMainnet,
)
```

### Adding a New Blockchain

To support a new blockchain, implement the `ChainProvider` interface:

```go
type MyChainProvider struct{}

func (p *MyChainProvider) ChainType() chain.ChainType {
    return "mychain"
}

func (p *MyChainProvider) GenerateAddress(publicKey crypto.PublicKey, network chain.Network) (*chain.Address, error) {
    // Implement address generation logic
}

// Implement other methods...

// Register provider
func init() {
    chain.RegisterProvider(&MyChainProvider{})
}
```

## Security Considerations

1. **Key File Permissions**: `storage.NewFileKeyStorage` writes private keys unencrypted, to files with `0600` permissions. The key store of `sage-crypto` (`adapters/keystore/file`) encrypts them.

2. **Key Rotation**: Regular key rotation is recommended. Keep the old key of an agent until no verifier uses it. The [CLI guide](../cli/cli-guide-en.md#replace-a-signing-key) has the steps.

3. **Storage Security**: When using file-based storage, ensure proper directory permissions.

## Supported Algorithms

| Algorithm | Type | Purpose | RFC 9421 | Signing | Encryption | Key Exchange |
|-----------|------|---------|----------|---------|------------|--------------|
| **Ed25519** | EdDSA | Digital signatures | Yes (ed25519) | Yes | No | No |
| **Secp256k1** | ECDSA | Signing, blockchain | Yes (es256k) | Yes | No | No |
| **X25519** | ECDH | Key exchange, encryption | No | No | Yes | Yes |
| **RS256** | RSA | Signing, encryption | Yes (rsa-pss-sha256) | Yes | Yes | No |

### Algorithm Features

- **Ed25519**: Fast and secure EdDSA signature algorithm (Curve25519-based)
- **Secp256k1**: ECDSA elliptic curve used in Bitcoin and Ethereum
- **X25519**: ECDH (Elliptic Curve Diffie-Hellman) key exchange with HPKE support
- **RS256**: RSA-PSS-SHA256 with 2048-bit key length

## Supported Formats

- **JWK (JSON Web Key)**: JSON-based standard key format
- **PEM (Privacy Enhanced Mail)**: Base64-encoded text format

## Troubleshooting

These are errors of the library. The [CLI guide](../cli/cli-guide-en.md#troubleshooting) lists those of `sage-crypto`.

### Key Not Found
```
Error: key not found
```
Check the storage directory and key ID.

### Permission Error
```
failed to create key storage directory: permission denied
```
Check write permissions for the directory.

### Invalid Key Type
```
Error: invalid public key: Ethereum requires secp256k1 keys
```
Use the correct key type for the blockchain:
- Ethereum: Secp256k1
- Solana: Ed25519

### Unsupported Blockchain
```
Error: unsupported chain: bitcoin
```
Currently only Ethereum and Solana are supported. New blockchains can be added by implementing the ChainProvider interface.

## License

Provided as part of the SAGE project.