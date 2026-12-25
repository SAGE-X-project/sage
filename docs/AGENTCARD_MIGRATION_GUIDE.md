# AgentCardRegistry Migration Guide

This guide helps you migrate from the legacy single-phase registration to the new three-phase AgentCardRegistry system.

## Table of Contents

- [Overview](#overview)
- [Breaking Changes](#breaking-changes)
- [Migration Steps](#migration-steps)
- [Code Examples](#code-examples)
- [CLI Commands](#cli-commands)
- [FAQ](#faq)

## Overview

### What Changed?

**Legacy System (SageRegistryV4):**
- Single-phase registration
- Immediate activation
- Vulnerable to front-running attacks
- Simple but less secure

**New System (AgentCardRegistry):**
- Three-phase registration (commit → register → activate)
- Anti-front-running protection via commit-reveal
- Time-locked activation (1+ hour delay)
- Economic security via stake (0.01 ETH)
- Enhanced operator management

### Why Migrate?

1. **Security**: Commit-reveal prevents front-running attacks
2. **Sybil Resistance**: Activation delay and stake requirement
3. **Better Multi-Key Support**: Unified handling of ECDSA, Ed25519, X25519
4. **Future-Proof**: Foundation for cross-chain expansion

## Breaking Changes

### 1. Registration Flow

**Before (Single-Phase):**
```go
// One-step registration
client := ethereum.NewEthereumClientV4(config)
result, err := client.RegisterAgent(ctx, params)
// Agent immediately active
```

**After (Three-Phase):**
```go
// Phase 1: Commit
client := ethereum.NewAgentCardClient(config)
status, err := client.CommitRegistration(ctx, params)

// Wait 1-60 minutes

// Phase 2: Register
status, err = client.RegisterAgent(ctx, status)

// Wait 1+ hour

// Phase 3: Activate
err = client.ActivateAgent(ctx, status)
```

### 2. CLI Commands

**Before:**
```bash
sage-did register \
  --chain ethereum \
  --name "My Agent" \
  --endpoint https://agent.example.com \
  --key agent.pem
```

**After:**
```bash
# Keys: signing, encryption, and the account that pays
sage-crypto generate did:sage:ethereum:my-agent
sage-crypto generate did:sage:ethereum:my-agent --role kem
sage-crypto generate did:sage:ethereum:my-agent --role account

# Phase 1: Commit
sage-did commit did:sage:ethereum:my-agent \
  --name "My Agent" \
  --endpoint https://agent.example.com

# Wait 1-60 minutes

# Phase 2: Register
sage-did register did:sage:ethereum:my-agent

# Wait 1+ hour

# Phase 3: Activate
sage-did activate did:sage:ethereum:my-agent
```

### 3. Contract Interface

**Removed:**
- `ISageRegistryV4`
- `pkg/blockchain/ethereum/contracts/registryv4/`
- `pkg/agent/did/ethereum/clientv4.go`

**Added:**
- `AgentCardRegistry.sol`
- `pkg/blockchain/ethereum/contracts/agentcardregistry/`
- `pkg/agent/did/ethereum/agentcard_client.go`

### 4. KeyType Enum Values

**CRITICAL CHANGE** - Enum values were reordered to match Solidity:

```go
// BEFORE (WRONG):
const (
    KeyTypeEd25519 KeyType = 0
    KeyTypeECDSA   KeyType = 1
    KeyTypeX25519  KeyType = 2
)

// AFTER (CORRECT):
const (
    KeyTypeECDSA   KeyType = 0  // MUST be 0
    KeyTypeEd25519 KeyType = 1  // MUST be 1
    KeyTypeX25519  KeyType = 2  // MUST be 2
)
```

**Action Required:** If you stored KeyType values, you MUST update them!

## Migration Steps

### Step 1: Update Dependencies

```bash
# Pull latest code
git pull origin main

# Update contract bindings
cd contracts/ethereum
npm install
npm run compile

# Rebuild Go bindings
cd ../..
make generate-bindings
```

### Step 2: Update Import Paths

```go
// Remove old imports
// import "github.com/sage-x-project/sage/pkg/agent/did/ethereum"

// Add new imports
import (
    "github.com/sage-x-project/sage/pkg/agent/did"
    "github.com/sage-x-project/sage/pkg/agent/did/ethereum"
)
```

### Step 3: Replace Client Creation

**Before:**
```go
config := &did.RegistryConfig{
    RPCEndpoint:     "http://localhost:8545",
    ContractAddress: "0x...",
    PrivateKey:      "0x...",
}
client, err := ethereum.NewEthereumClientV4(config)
```

**After:**
```go
config := &did.RegistryConfig{
    RPCEndpoint:     "http://localhost:8545",
    ContractAddress: "0x...",  // New AgentCardRegistry address
    PrivateKey:      "0x...",
}
client, err := ethereum.NewAgentCardClient(config)
```

### Step 4: Implement Three-Phase Flow

See [Code Examples](#code-examples) below.

### Step 5: Test Migration

```bash
# Run tests
go test ./pkg/agent/did/ethereum/...

# Test with local blockchain
./scripts/test-local-registration.sh
```

## Code Examples

### Complete Three-Phase Registration

```go
package main

import (
    "context"
    "crypto/rand"
    "fmt"
    "time"

    "github.com/sage-x-project/sage/pkg/agent/did"
    "github.com/sage-x-project/sage/pkg/agent/did/ethereum"
)

func registerAgent() error {
    ctx := context.Background()

    // Create client
    config := &did.RegistryConfig{
        RPCEndpoint:     "http://localhost:8545",
        ContractAddress: "0x...",
        PrivateKey:      "0x...",
    }
    client, err := ethereum.NewAgentCardClient(config)
    if err != nil {
        return err
    }

    // Prepare registration parameters
    params := &did.RegistrationParams{
        DID:          "did:sage:ethereum:my-agent",
        Name:         "My Agent",
        Description:  "Production agent",
        Endpoint:     "https://my-agent.example.com",
        Capabilities: `{"features":["chat","vision"]}`,
        Keys:         [][]byte{publicKey1, publicKey2},
        KeyTypes:     []did.KeyType{did.KeyTypeECDSA, did.KeyTypeEd25519},
        Signatures:   [][]byte{signature1, signature2},
    }

    // Generate random salt
    if _, err := rand.Read(params.Salt[:]); err != nil {
        return err
    }

    // Phase 1: Commit
    fmt.Println("Phase 1: Committing registration...")
    status, err := client.CommitRegistration(ctx, params)
    if err != nil {
        return fmt.Errorf("commit failed: %w", err)
    }
    fmt.Printf(" Committed. Hash: %x\n", status.CommitHash)

    // Save commitment status
    if err := saveCommitmentStatus(status); err != nil {
        return err
    }

    // Wait for reveal window (1-60 minutes)
    fmt.Println("Waiting 2 minutes for reveal window...")
    time.Sleep(2 * time.Minute)

    // Phase 2: Register (reveal)
    fmt.Println("Phase 2: Revealing commitment...")
    status, err = client.RegisterAgent(ctx, status)
    if err != nil {
        return fmt.Errorf("registration failed: %w", err)
    }
    fmt.Printf(" Registered. Agent ID: %x\n", status.AgentID)

    // Update commitment status
    if err := saveCommitmentStatus(status); err != nil {
        return err
    }

    // Wait for activation delay (1+ hour)
    fmt.Println("Waiting 1 hour for activation delay...")
    time.Sleep(1 * time.Hour)

    // Phase 3: Activate
    fmt.Println("Phase 3: Activating agent...")
    if err := client.ActivateAgent(ctx, status); err != nil {
        return fmt.Errorf("activation failed: %w", err)
    }
    fmt.Println(" Agent activated successfully!")

    return nil
}

func saveCommitmentStatus(status *did.CommitmentStatus) error {
    // Implement your own persistence logic
    return nil
}
```

### Agent Management Operations

```go
// Get agent metadata
agentID := [32]byte{...}
agent, err := client.GetAgent(ctx, agentID)
if err != nil {
    return err
}

fmt.Printf("Agent: %s\n", agent.Name)
fmt.Printf("Active: %v\n", agent.IsActive)
fmt.Printf("Keys: %d\n", len(agent.Keys))

// Update agent endpoint
err = client.UpdateAgent(ctx, agentID, "https://new-endpoint.com", "")
if err != nil {
    return err
}

// Set operator approval
operatorAddress := common.HexToAddress("0x...")
err = client.SetApprovalForAgent(ctx, agentID, operatorAddress, true)
if err != nil {
    return err
}

// Deactivate agent
err = client.DeactivateAgent(ctx, agentID)
if err != nil {
    return err
}
```

## CLI Commands

The [CLI guide](cli/cli-guide-en.md) describes the tools, the network file and the replacement of keys.

### Registration Workflow

```bash
# 1. Commit (Phase 1)
sage-did commit did:sage:ethereum:my-agent \
  --name "Production Agent" \
  --description "Main production agent" \
  --endpoint https://agent.example.com \
  --capabilities capabilities.json

# Output:
# Pay a stake of 0.01 ether, less what an earlier commitment left, and at most 0.02 ether for the transaction from 0x...? Type yes to go on: yes
# transaction 0x...
# committed; the application is in /home/user/.sage/applications/....json
# Next, 1 to 55 minutes from now: sage-did register did:sage:ethereum:my-agent

# 2. Wait 1 to 55 minutes (anti-front-running window)

# 3. Register (Phase 2)
sage-did register did:sage:ethereum:my-agent

# Output:
# transaction 0x...
# registered
# Next, after the activation delay: sage-did activate did:sage:ethereum:my-agent

# 4. Wait 1+ hour (Sybil resistance delay)

# 5. Activate (Phase 3)
sage-did activate did:sage:ethereum:my-agent

# Output:
# transaction 0x...
# activated
```

### Agent Management

```bash
# What a verifier accepts, as JSON
sage-did resolve did:sage:ethereum:my-agent

# Change the endpoint. Without --capabilities the agent has none afterwards
sage-did update did:sage:ethereum:my-agent \
  --endpoint https://new-endpoint.example --capabilities capabilities.json

# Deactivate agent
sage-did deactivate did:sage:ethereum:my-agent
```

## FAQ

### Q: Can I skip the waiting periods during testing?

**A:** For local testing, you can modify the contract's timing parameters, but on mainnet/testnet these are enforced:
- Reveal window: 1-60 minutes
- Activation delay: 1+ hour

### Q: What happens to my stake?

**A:** In the registry of SAGE 0.9.0-draft.1.1:
1. `sage-did commit` pays it to the registry, where it belongs to your account until the registration.
2. With the registration it becomes the stake of the agent. Activation and deactivation do not return it.
3. `sage-did close DID` returns it, 30 days or more after the registration. The agent has to be inactive and ends for good.

### Q: Can I cancel a commitment?

**A:** Yes, at any time before the registration: `sage-did withdraw DID` ends it and returns the stake. The end of the 60 minutes does not cost you the stake either. You can withdraw it, or run `sage-did commit` again, which counts it.

### Q: Do I need to migrate existing agents?

**A:** For `sage-did` and other verifiers of SAGE 0.9.0-draft.1.1, yes: they do not accept records in the earlier deployments, because those do not meet the draft.1 rules for key proofs. With the Go API of this guide, existing agents registered via SageRegistryV4 will continue to work, but:
- New features (operators, enhanced security) require AgentCardRegistry
- We recommend migrating for better security
- **Note:** Automated migration tool is planned for a future release. For now, register a new agent using the three-phase flow.

### Q: What if registration fails in Phase 2 or 3?

**A:**
- **Phase 2 failure**: Commitment remains valid, you can retry
- **Phase 3 failure**: Agent is registered but inactive, you can retry activation
- Always save the commitment status file for recovery

### Q: How do I handle the commitment status file?

**A:** `sage-did commit` writes an application to `~/.sage/applications/`, or to the file named with `--application`. It holds no private key. `sage-did register` needs it, and removes it when the agent is registered. Without the file, a commitment cannot be used any more. `sage-did withdraw DID` then ends it and returns the stake.

For the Go API, store `CommitmentStatus` yourself.

### Q: Can I automate the three-phase flow?

**A:** Yes, but **do not skip timing delays** on mainnet. Example automation:

```bash
#!/bin/bash
set -e

DID=did:sage:ethereum:my-agent
PASS=/path/to/passphrase   # readable for this user only

# If the script stopped, run it again: status says which phases are done
case "$(sage-did status "$DID" --passphrase-file "$PASS" || true)" in
registered*) ;;
committed*)
  sleep 120
  sage-did register "$DID" --passphrase-file "$PASS"
  ;;
*)
  # Phase 1. --yes pays whatever stake the registry asks for, without a question.
  # commit pays nothing if the account has an open commitment or the DID is
  # registered from this computer
  sage-did commit "$DID" --name "Auto Agent" --endpoint https://agent.example --yes --passphrase-file "$PASS"
  # Phase 2, at least one minute later
  sleep 120
  sage-did register "$DID" --passphrase-file "$PASS"
  ;;
esac

# Wait for the activation delay, one hour by default
sleep 3660

# Phase 3
sage-did activate "$DID" --passphrase-file "$PASS"
```

### Q: What about multi-key registration?

**A:** Fully supported! Provide multiple keys in params:

```go
params := &did.RegistrationParams{
    Keys: [][]byte{
        ecdsaPublicKey,    // For Ethereum
        ed25519PublicKey,  // For Solana
        x25519PublicKey,   // For HPKE
    },
    KeyTypes: []did.KeyType{
        did.KeyTypeECDSA,
        did.KeyTypeEd25519,
        did.KeyTypeX25519,
    },
    Signatures: [][]byte{
        ecdsaSignature,
        ed25519Signature,
        x25519Signature,
    },
}
```

### Q: Where can I get help?

- **GitHub Issues**: https://github.com/sage-x-project/sage/issues
- **Discussions**: https://github.com/sage-x-project/sage/discussions
- **Documentation**: https://github.com/sage-x-project/sage/tree/main/docs

## Troubleshooting

These are errors of the Go API. The [CLI guide](cli/cli-guide-en.md#troubleshooting) lists those of `sage-did`.

### Error: "commitment hash mismatch"

**Cause:** Go and Solidity hash calculation don't match.

**Solution:** Ensure you're using the latest version with fixed `computeCommitmentHash()`.

### Error: "must wait X minutes before registration"

**Cause:** Trying to register too soon after commit.

**Solution:** Wait for the 1-60 minute window. Check `status.CommitTimestamp`.

### Error: "commitment expired"

**Cause:** Waited more than 60 minutes to register.

**Solution:** Start over with a new commitment. The registry still has the stake and counts it, so it is not paid twice. To give up instead, run `sage-did withdraw DID`.

### Error: "agent not found"

**Cause:** Wrong contract address or agent not yet registered.

**Solution:** Verify contract address and complete Phase 2 first.

## Contract Addresses

`sage-did` has no default registry address and does not accept the records in the earlier deployments. It needs a [new deployment](cli/cli-guide-en.md#the-network-file).

### Mainnet
```
AgentCardRegistry: 0xC7eCF7Ad6ee71CB0d94f0eb00F46f1DDf432a808  (see pkg/agent/crypto/chain/presets.go; a redeploy is pending for the Ownable2Step ERC-8004 registries, backlog C-01)
```

### Sepolia Testnet
```
AgentCardRegistry: TBD (not yet deployed)
```

### Local Development
```
Deploy your own:
cd contracts/ethereum
npx hardhat run scripts/deploy-agentcard.js --network localhost
```

## Version Compatibility

| SAGE Version | Contract | Status |
|--------------|----------|--------|
| v1.0.0 - v1.4.0 | SageRegistryV4 | Legacy (deprecated) |
| v1.5.0+ | AgentCardRegistry | Current (recommended) |

## Support

If you encounter issues during migration:

1. Check this guide for common solutions
2. Review the contract documentation in [docs/contracts/](./contracts/)
3. Open an issue with:
   - SAGE version
   - Error message
   - Steps to reproduce
   - Contract address used

---

**Last Updated:** 2025-10-30
**SAGE Version:** v1.5.0
