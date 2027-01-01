// SAGE - Secure Agent Guarantee Engine
// Copyright (C) 2025 SAGE-X-project
//
// This file is part of SAGE.
//
// SAGE is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// SAGE is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with SAGE. If not, see <https://www.gnu.org/licenses/>.

package ethereum

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/agentcardregistry"
	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/gas"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
)

// ErrApplication is returned for a registration that the registry or verifiers
// would not accept, and for an Application that was made for another registry
// or account or that is damaged.
var ErrApplication = errors.New("ethereum: invalid application")

// Registration describes an agent to register.
type Registration struct {
	// DID should end with something that nobody can guess. The usual identifier
	// is the address of the account (06-did-sage.md §1), which every commitment
	// and every node shows. Whoever wants such a DID can commit to it as well,
	// and the registry gives it to the first one that registers.
	DID         did.DID
	Name        string
	Description string
	Endpoint    string

	// Capabilities is one JSON object. Optional.
	Capabilities []byte

	// Keys are the signing keys of the agent, Ed25519 or secp256k1, in the
	// order in which the registry lists them. Each of them signs its proof of
	// possession. A verifier uses the first secp256k1 key, and the first
	// Ed25519 key only if there is none (06-did-sage.md §3.1). The registry
	// takes ten keys, KEMKey included.
	Keys []crypto.Signer

	// KEMKey is the key that others encrypt to. Optional: without it the
	// agent cannot answer an HPKE handshake.
	KEMKey crypto.X25519PublicKey
}

// Application is a Registration with the proofs of its keys, for one account
// on one registry. The registry takes it in two steps, so the host keeps it
// from Commit to Register; without the salt a committed application cannot be
// registered. It holds no private key.
//
// Store it where only the owner can read and change it. Whoever reads it before
// Register learns the DID and the keys that the commitment hides, and can take
// the DID. Whoever changes it decides what gets registered: a key of their own
// with a valid proof before Commit, and another endpoint, name, description or
// capabilities also after it, because the commitment covers only the DID, the
// keys, the account and the salt.
type Application struct {
	ChainID      uint64
	Registry     string
	Owner        string
	DID          string
	Name         string
	Description  string
	Endpoint     string
	Capabilities string
	Keys         []ApplicationKey
	Salt         []byte
}

// String names the account and the registry, but neither the DID nor the salt.
// Format and LogValue make fmt and log/slog print the same for an Application.
// That does not hold for one in an unexported member of another type, nor for
// one in another value that log/slog writes as JSON.
func (a Application) String() string {
	return fmt.Sprintf("application of %q to the registry %q", a.Owner, a.Registry)
}

// Format writes String.
func (a Application) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, a.String()) }

// LogValue returns String for log/slog.
func (a Application) LogValue() slog.Value { return slog.StringValue(a.String()) }

// ApplicationKey is a public key and its proof of possession, which an X25519
// key does not have.
type ApplicationKey struct {
	Type  did.KeyType
	Data  []byte
	Proof []byte
}

const (
	saltBytes = 32

	// uncompressedBytes is the length of the only form of a secp256k1 key that
	// the registry takes. A verifier also reads shorter ones.
	uncompressedBytes = 65

	// maxAgentKeys is how many keys the registry takes for an agent. That is
	// less than did.MaxKeys, which a verifier accepts.
	maxAgentKeys = 10
)

func unfit(why string) error { return fmt.Errorf("%w: %s", ErrApplication, why) }

// Apply lets the keys of reg sign their proofs of possession and returns the
// application. It contacts no endpoint.
//
// The registry finds an agent by the exact text of its DID and verifiers ask
// for the canonical form, so this is the form that gets registered.
func (r *Registrar) Apply(ctx context.Context, reg Registration) (Application, error) {
	if r == nil || r.reader == nil {
		return Application{}, ErrConfig
	}
	a := Application{
		ChainID:      r.reader.chainID,
		Registry:     r.address.Hex(),
		Owner:        r.from.Hex(),
		DID:          reg.DID.String(),
		Name:         reg.Name,
		Description:  reg.Description,
		Endpoint:     reg.Endpoint,
		Capabilities: string(reg.Capabilities),
		Salt:         make([]byte, saltBytes),
	}
	if _, err := rand.Read(a.Salt); err != nil {
		return Application{}, err
	}
	for _, s := range reg.Keys {
		k, err := prove(ctx, reg.DID, s)
		if err != nil {
			return Application{}, err
		}
		a.Keys = append(a.Keys, k)
	}
	if k := reg.KEMKey.Bytes(); k != nil {
		a.Keys = append(a.Keys, ApplicationKey{Type: did.KeyTypeX25519, Data: k})
	}
	if err := r.check(a); err != nil {
		return Application{}, err
	}
	return a, nil
}

// prove returns the public key of s with its proof of possession for d.
func prove(ctx context.Context, d did.DID, s crypto.Signer) (ApplicationKey, error) {
	if s == nil {
		return ApplicationKey{}, unfit("a signing key is missing")
	}
	k := ApplicationKey{Data: s.Public().Bytes()}
	switch s.Public().Alg() {
	case crypto.AlgES256K:
		k.Type = did.KeyTypeECDSA
	case crypto.AlgEd25519:
		k.Type = did.KeyTypeEd25519
	default:
		return ApplicationKey{}, unfit("a signing key is neither Ed25519 nor secp256k1")
	}
	proof, err := crypto.SignPoP(ctx, s, d.String(), k.Data)
	if err != nil {
		return ApplicationKey{}, err
	}
	k.Proof = proof.Bytes()
	return k, nil
}

// check makes sure that a, which may come from a file, is for this registry
// and account, and that the registry and a verifier will accept it. It cannot
// see that a was changed, if the result is still valid.
func (r *Registrar) check(a Application) error {
	if a.ChainID != r.reader.chainID || a.Registry != r.address.Hex() || a.Owner != r.from.Hex() {
		return unfit("made for another registry or account")
	}
	if d, err := did.Parse(a.DID); err != nil || d.Chain() != did.ChainEthereum || d.String() != a.DID {
		return unfit("not a DID of this chain in its canonical form")
	}
	if why := memberFault(a.Name, a.Description, a.Endpoint, a.Capabilities, len(a.Keys)); why != "" {
		return unfit(why)
	}
	if len(a.Salt) != saltBytes {
		return unfit("the salt is missing")
	}
	if len(a.Keys) > maxAgentKeys {
		return unfit("the registry takes at most ten keys")
	}
	signing, kem, seen := 0, 0, map[string]bool{}
	for _, k := range a.Keys {
		if seen[string(k.Data)] {
			return unfit("a key is listed twice")
		}
		seen[string(k.Data)] = true
		alg := crypto.AlgEd25519
		switch k.Type {
		case did.KeyTypeX25519:
			if _, err := crypto.ParseX25519PublicKey(k.Data); err != nil || len(k.Proof) != 0 {
				return unfit("not an X25519 key without a proof")
			}
			kem++
			continue
		case did.KeyTypeECDSA:
			if alg = crypto.AlgES256K; len(k.Data) != uncompressedBytes {
				return unfit("a secp256k1 key is not in the uncompressed form of 65 bytes")
			}
		case did.KeyTypeEd25519:
		default:
			return unfit("a key has an unknown type")
		}
		pub, err := crypto.ParsePublicKey(alg, k.Data)
		if err != nil || crypto.VerifyPoP(pub, k.Data, a.DID, k.Proof) != nil {
			return unfit("a key has no valid proof of possession")
		}
		signing++
	}
	if signing == 0 || kem > 1 {
		return unfit("an agent has at least one signing key and at most one X25519 key")
	}
	if gas.Register(a.params(), false) > maxTxGas {
		return unfit("the texts and keys are too large for one transaction")
	}
	return nil
}

// params returns a as the registry takes it.
func (a Application) params() agentcardregistry.AgentCardStorageRegistrationParams {
	p := agentcardregistry.AgentCardStorageRegistrationParams{
		Did: a.DID, Name: a.Name, Description: a.Description, Endpoint: a.Endpoint,
		Capabilities: a.Capabilities, Salt: [saltBytes]byte(a.Salt),
	}
	for _, k := range a.Keys {
		p.Keys = append(p.Keys, k.Data)
		p.KeyTypes = append(p.KeyTypes, uint8(k.Type))
		p.Signatures = append(p.Signatures, k.Proof)
	}
	return p
}

// commitment returns keccak256(abi.encode(did, keys, owner, salt, chainId)),
// which the registry computes again when the agent is registered.
func (a Application) commitment() (common.Hash, error) {
	var args abi.Arguments
	for _, name := range []string{"string", "bytes[]", "address", "bytes32", "uint256"} {
		t, err := abi.NewType(name, "", nil)
		if err != nil {
			return common.Hash{}, err
		}
		args = append(args, abi.Argument{Type: t})
	}
	p := a.params()
	packed, err := args.Pack(p.Did, p.Keys, common.HexToAddress(a.Owner), p.Salt, new(big.Int).SetUint64(a.ChainID))
	if err != nil {
		return common.Hash{}, err
	}
	return gethcrypto.Keccak256Hash(packed), nil
}
