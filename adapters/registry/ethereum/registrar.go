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
	"bytes"
	"context"
	"errors"
	"math/big"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"

	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/agentcardregistry"
	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/ethtx"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
)

// ErrNotListed is returned for a key that the agent does not list.
var ErrNotListed = errors.New("ethereum: the agent does not list this key")

// Registrar registers agents and changes their keys, in transactions of one
// account. The account owns the agents that it registers and only it, or an
// operator that it approved in the registry, can change them.
//
// Registering takes three transactions with a delay before the second and the
// third: Commit, Register and Activate. Every method that sends one returns
// its hash without waiting for a block; Wait follows it.
//
// The nodes are those of a Resolver and are trusted as little: what a
// transaction is built from is read from all of them, and it is sent to all of
// them. A verifier sees a change when the block is final, so a key that was
// revoked stays in use for that long, and for the age that its cache allows.
//
// It is safe for concurrent use. An account has one open transaction at a
// time; ErrPending reports another one.
type Registrar struct {
	reader  *Resolver
	calls   *abi.ABI
	address common.Address
	account crypto.Signer
	from    common.Address
	maxFee  *big.Int
	poll    time.Duration
	sending sync.Mutex
}

// NewRegistrar checks c and returns a Registrar for the registry that c names.
// It contacts no endpoint. Confirmations, MaxBlockAge and Clock have no effect
// on it.
//
// account is a secp256k1 key that signs with crypto.PurposeRegistryTx. It pays
// for the transactions and need not be a key of an agent. maxFee is the most
// in wei that one transaction may cost, apart from the stake that it carries.
// The nodes suggest the fee, so without this limit one of them could make the
// account pay any price.
func NewRegistrar(c Config, account crypto.Signer, maxFee *big.Int) (*Registrar, error) {
	reader, err := NewResolver(c)
	if err != nil {
		return nil, err
	}
	address, err := c.registry()
	if err != nil {
		return nil, err
	}
	from, err := ethtx.Address(account)
	if err != nil {
		return nil, refuse("the account is not a secp256k1 key")
	}
	if maxFee == nil || maxFee.Sign() <= 0 {
		return nil, refuse("the limit for the fee must be positive")
	}
	calls, err := agentcardregistry.AgentCardRegistryMetaData.GetAbi()
	if err != nil {
		return nil, refuse("the registry bindings cannot be used")
	}
	return &Registrar{
		reader: reader, calls: calls, address: address, account: account, from: from,
		maxFee: new(big.Int).Set(maxFee), poll: pollInterval,
	}, nil
}

// Account returns the address of the account, with its EIP-55 checksum.
func (r *Registrar) Account() string { return r.from.Hex() }

// Stake returns what the registry asks for a registration, in wei.
func (r *Registrar) Stake(ctx context.Context) (*big.Int, error) {
	if r == nil || r.reader == nil {
		return nil, ErrConfig
	}
	ctx, cancel := context.WithTimeout(ctx, r.reader.timeout)
	defer cancel()
	opts, err := r.reader.nodes.recent(ctx)
	if err != nil {
		return nil, err
	}
	stake, err := r.reader.registry.RegistrationStake(opts)
	if err != nil {
		return nil, callError(ctx, err)
	}
	return stake, nil
}

// Commit is the first step. It pays the stake and records a hash of a, so that
// nobody who sees the second step can register the DID first. The caller
// passes the stake, usually after showing the result of Stake to whoever pays.
//
// Store a before the call. The hash hides the DID from the nodes too, so
// Commit does not ask them whether it is free.
func (r *Registrar) Commit(ctx context.Context, a Application, stake *big.Int) (TxHash, error) {
	if stake == nil || stake.Sign() < 0 {
		return TxHash{}, unfit("the stake is missing")
	}
	return r.apply(ctx, a, stake, func(*bind.CallOpts) ([]byte, error) {
		hash, err := a.commitment()
		if err != nil {
			return nil, err
		}
		return r.calls.Pack("commitRegistration", hash)
	})
}

// Register is the second step. The registry takes it from one minute to one
// hour after the commitment. The agent is listed afterwards, but not active.
func (r *Registrar) Register(ctx context.Context, a Application) (TxHash, error) {
	return r.apply(ctx, a, new(big.Int), func(*bind.CallOpts) ([]byte, error) {
		return r.calls.Pack("registerAgentWithParams", a.params())
	})
}

func (r *Registrar) apply(ctx context.Context, a Application, value *big.Int, build func(*bind.CallOpts) ([]byte, error)) (TxHash, error) {
	if r == nil || r.reader == nil {
		return TxHash{}, ErrConfig
	}
	if err := r.check(a); err != nil {
		return TxHash{}, err
	}
	return r.send(ctx, value, build)
}

// Activate is the third step, after the activation delay of the registry. It
// also brings back an agent after Deactivate.
func (r *Registrar) Activate(ctx context.Context, d did.DID) (TxHash, error) {
	return r.change(ctx, d, func(_ *bind.CallOpts, id [32]byte) ([]byte, error) {
		return r.calls.Pack("activateAgent", id)
	})
}

// Update replaces the endpoint and the capabilities, one JSON object or
// nothing. The registry has no way to change the name or the description.
func (r *Registrar) Update(ctx context.Context, d did.DID, endpoint string, capabilities []byte) (TxHash, error) {
	if why := memberFault("", "", endpoint, string(capabilities), 0); why != "" {
		return TxHash{}, unfit(why)
	}
	return r.change(ctx, d, func(_ *bind.CallOpts, id [32]byte) ([]byte, error) {
		return r.calls.Pack("updateAgent", id, endpoint, string(capabilities))
	})
}

// Deactivate takes an agent out of use. Verifiers trust none of its keys until
// Activate.
func (r *Registrar) Deactivate(ctx context.Context, d did.DID) (TxHash, error) {
	return r.change(ctx, d, func(_ *bind.CallOpts, id [32]byte) ([]byte, error) {
		return r.calls.Pack("deactivateAgentByHash", id)
	})
}

// AddKey lists the public key of s, an Ed25519 or secp256k1 key, after the
// keys that the agent already has. s signs the proof of possession.
//
// A verifier uses the first secp256k1 key, or else the first Ed25519 key
// (06-did-sage.md §3.1), so adding a key changes the one in use only when it is
// the first secp256k1 key. To replace a key, add the new one and revoke the
// old one.
func (r *Registrar) AddKey(ctx context.Context, d did.DID, s crypto.Signer) (TxHash, error) {
	k, err := prove(ctx, d, s)
	if err != nil {
		return TxHash{}, err
	}
	return r.change(ctx, d, func(_ *bind.CallOpts, id [32]byte) ([]byte, error) {
		return r.calls.Pack("addKey", id, k.Data, uint8(k.Type), k.Proof)
	})
}

// SetKEMKey makes key the one that others encrypt to. The registry removes the
// key that had this role from the list.
func (r *Registrar) SetKEMKey(ctx context.Context, d did.DID, key crypto.X25519PublicKey) (TxHash, error) {
	if key.Bytes() == nil {
		return TxHash{}, unfit("the X25519 key is missing")
	}
	return r.change(ctx, d, func(_ *bind.CallOpts, id [32]byte) ([]byte, error) {
		return r.calls.Pack("updateKEMKey", id, key.Bytes(), []byte{})
	})
}

// RevokeKey removes the key with the bytes key, as did.Key.KeyData has them,
// from the list of the agent. The registry keeps the last key of an agent; use
// Deactivate when that one is lost.
func (r *Registrar) RevokeKey(ctx context.Context, d did.DID, key []byte) (TxHash, error) {
	return r.change(ctx, d, func(opts *bind.CallOpts, id [32]byte) ([]byte, error) {
		agent, err := r.reader.registry.GetAgent(opts, id)
		if err != nil {
			return nil, callError(opts.Context, err)
		}
		if len(agent.KeyHashes) > did.MaxKeys {
			return nil, invalid(overLimit)
		}
		// The registry has its own identifier for each key. It comes from the
		// list, because how it is computed depends on the type of the key.
		entries, err := parallel(opts.Context, len(agent.KeyHashes), func(ctx context.Context, i int) ([]byte, error) {
			k, err := r.reader.registry.GetKey(&bind.CallOpts{Context: ctx, BlockHash: opts.BlockHash}, agent.KeyHashes[i])
			if err != nil {
				return nil, callError(ctx, err)
			}
			return k.KeyData, nil
		})
		if err != nil {
			return nil, err
		}
		for i, listed := range entries {
			if bytes.Equal(listed, key) {
				return r.calls.Pack("revokeKey", id, agent.KeyHashes[i])
			}
		}
		return nil, ErrNotListed
	})
}

// change sends a transaction for the agent that the registry lists under d.
func (r *Registrar) change(ctx context.Context, d did.DID, build func(opts *bind.CallOpts, id [32]byte) ([]byte, error)) (TxHash, error) {
	if r == nil || r.reader == nil {
		return TxHash{}, ErrConfig
	}
	if d.Chain() != did.ChainEthereum {
		return TxHash{}, ErrChain
	}
	return r.send(ctx, new(big.Int), func(opts *bind.CallOpts) ([]byte, error) {
		id, err := r.agentID(opts, d.String())
		if err != nil {
			return nil, err
		}
		return build(opts, id)
	})
}

func (r *Registrar) agentID(opts *bind.CallOpts, d string) ([32]byte, error) {
	id, err := r.reader.registry.DidToAgentId(opts, d)
	if err != nil {
		return id, callError(opts.Context, err)
	}
	if id == ([32]byte{}) {
		return id, ErrNotFound
	}
	return id, nil
}
