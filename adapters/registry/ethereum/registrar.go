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
	"fmt"
	"math/big"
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

// ErrStep is returned by Commit, Register and Withdraw when the commitment of
// the account does not allow this step. The text says why. Nothing was sent.
var ErrStep = errors.New("ethereum: not the next step of the registration")

func misstep(why string) error { return fmt.Errorf("%w: %s", ErrStep, why) }

// The registry takes a registration from commitMinDelay to commitMaxDelay
// after the commitment. It has no function that returns them.
const (
	commitMinDelay = time.Minute
	commitMaxDelay = time.Hour

	// revealReserve is how long before the end Register stops, so that the
	// transaction still gets into a block in time.
	revealReserve = 5 * time.Minute
)

// Registrar registers agents and changes their keys, in transactions of one
// account. The account owns the agents that it registers and only it, or an
// operator that it approved in the registry, can change them.
//
// Registering takes three transactions with a delay before the second and the
// third: Commit, Register and Activate. Progress says how far it got. Every
// method that sends a transaction returns its hash without waiting for a block;
// Wait follows it. An error together with a hash is a warning: the transaction
// may be on its way, or no node may have it but one that keeps it. Follow it as
// well, except after Register, and do not start Register before it is clear: a
// node can bring out an earlier transaction to get in the way of that one.
//
// The nodes are those of a Resolver and are trusted as little: what a
// transaction is built from is read from all of them, and it is sent to all of
// them. One of them can still stop every transaction, by not answering or by
// answering something else than the others. A verifier sees a change when the
// block is final, so a key that was revoked stays in use for that long, and for
// the age that its cache allows.
//
// It is safe for concurrent use. An account has one open transaction at a
// time; ErrPending reports another one. Use one Registrar for an account: two
// processes that send at the same moment use the same nonce, and only one of
// the two transactions gets into a block.
type Registrar struct {
	reader   *Resolver
	calls    *abi.ABI
	address  common.Address
	account  crypto.Signer
	from     common.Address
	maxFee   *big.Int
	poll     time.Duration
	patience time.Duration // see maxPatience
	sending  chan struct{} // holds one value while a transaction is made
}

// NewRegistrar checks c and returns a Registrar for the registry that c names.
// It contacts no endpoint. Confirmations and MaxBlockAge have no effect on it:
// it reads the block before the latest one and returns ErrStale when that is
// more than two minutes behind the clock or behind what another node offers. A
// chain for development that makes no blocks on its own is too old soon.
//
// account is a secp256k1 key that signs with crypto.PurposeRegistryTx. It pays
// for the transactions and need not be a key of an agent. maxFee is the most
// in wei that one transaction may cost, apart from the stake that it carries.
// The nodes suggest the fee, so without this limit one of them could make the
// account pay any price. Registering costs by far the most. For it the limit has
// to allow 1.8 million gas for an agent with one Ed25519 key and up to 16.8
// million for a large one, and where the Amsterdam rules are in force 5.4
// million and up to about 100 million. It uses less than that.
// Commit checks that Register fits into the limit too, at the fees of that
// moment.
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
		maxFee: new(big.Int).Set(maxFee), poll: pollInterval, patience: min(reader.timeout, maxPatience), sending: make(chan struct{}, 1),
	}, nil
}

// Account returns the address of the account, with its EIP-55 checksum.
func (r *Registrar) Account() string {
	if r == nil || r.reader == nil {
		return ""
	}
	return r.from.Hex()
}

// Stake returns what the registry asks for a registration, in wei.
func (r *Registrar) Stake(ctx context.Context) (*big.Int, error) {
	var stake *big.Int
	err := r.read(ctx, func(opts *bind.CallOpts, _ time.Time) (err error) {
		if stake, err = r.reader.registry.RegistrationStake(opts); err != nil {
			return callError(opts.Context, err)
		}
		return nil
	})
	return stake, err
}

// read calls f with the state that a transaction would be built from.
func (r *Registrar) read(ctx context.Context, f func(*bind.CallOpts, time.Time) error) error {
	if r == nil || r.reader == nil {
		return ErrConfig
	}
	ctx, cancel := context.WithTimeout(ctx, r.reader.timeout)
	defer cancel()
	opts, _, now, err := r.recent(ctx)
	if err != nil {
		return err
	}
	return f(opts, now)
}

// Stage is a step of a registration.
type Stage int

const (
	// NotCommitted: the last commitment of the account is not for the
	// application. Commit is the next step.
	NotCommitted Stage = iota

	// Committed: Register is the next step, from Progress.From to
	// Progress.Until.
	Committed

	// Closing: it is too late for Register, but until Progress.End the registry
	// takes a transaction of an earlier call. Wait for Registered or Expired
	// before a new application for the same DID. Commit pays the whole stake for
	// it if the DID gets registered in between, and Register then fails.
	Closing

	// Expired: the application was not registered and cannot be any more. Commit
	// is the next step again; it uses the stake that is already paid.
	Expired

	// Registered: Activate is the next step, if the agent is not active yet.
	Registered
)

// Progress says how far the registration of an application got.
type Progress struct {
	Stage Stage
	// From and Until are when Register works, and End is the last moment at
	// which the registry takes its transaction, for Committed, Closing and
	// Expired. They are times of the chain. Register reads the block before the
	// latest one, so it can take half a minute after From until it works.
	From, Until, End time.Time
}

// Progress reads the last commitment of the account. It works without anything
// but the stored application, for example after a crash, and tells the nodes no
// DID. When the account commits to another application, the one before becomes
// NotCommitted, even if it was registered. A Resolver finds the agent then, but
// asking it for one that is not registered shows the DID to the nodes.
func (r *Registrar) Progress(ctx context.Context, a Application) (Progress, error) {
	var p Progress
	if r == nil || r.reader == nil {
		return p, ErrConfig
	}
	if err := r.check(a); err != nil {
		return p, err
	}
	err := r.read(ctx, func(opts *bind.CallOpts, now time.Time) (err error) {
		p, err = r.progress(opts, now, a)
		return err
	})
	return p, err
}

// commitment is the last one that the account made.
type commitment struct {
	hash     common.Hash
	made     time.Time
	revealed bool // the application is registered
}

// until is when Register stops.
func (c commitment) until() time.Time { return c.made.Add(commitMaxDelay - revealReserve) }

func (c commitment) open(now time.Time) bool {
	return !c.revealed && !now.After(c.until())
}

func (r *Registrar) commitment(opts *bind.CallOpts) (commitment, error) {
	c, err := r.reader.registry.RegistrationCommitments(opts, r.from)
	if err != nil {
		return commitment{}, callError(opts.Context, err)
	}
	made, ok := chainTime(c.Timestamp)
	if !ok {
		return commitment{}, invalid("a timestamp is out of range")
	}
	return commitment{hash: c.CommitHash, made: made, revealed: c.Revealed}, nil
}

func (r *Registrar) progress(opts *bind.CallOpts, now time.Time, a Application) (Progress, error) {
	want, err := a.commitment()
	if err != nil {
		return Progress{}, err
	}
	c, err := r.commitment(opts)
	if err != nil {
		return Progress{}, err
	}
	switch {
	case c.hash != want:
		return Progress{}, nil
	case c.revealed:
		return Progress{Stage: Registered}, nil
	}
	p := Progress{Stage: Committed, From: c.made.Add(commitMinDelay), Until: c.until(), End: c.made.Add(commitMaxDelay)}
	switch {
	case now.After(p.End):
		p.Stage = Expired
	case now.After(p.Until):
		p.Stage = Closing
	}
	return p, nil
}

// Commit is the first step. It pays the stake and records a hash of a, so that
// nobody who sees the second step can register the DID first. The caller
// passes the stake, usually after showing the result of Stake to whoever pays.
// What the account paid for a commitment that was not used counts, so Commit
// pays the rest, or nothing.
//
// It refuses while a commitment of the account is open, for a as for another
// application, because the new one would end it: go on with Register, or call
// Withdraw. An open commitment ends after 55 minutes.
//
// Store a before the call. The hash hides the DID from the nodes too, so
// Commit does not ask them whether it is free. If it is not, Register fails and
// Withdraw returns the stake. The hash cannot hide a DID that others can guess;
// see Registration.
func (r *Registrar) Commit(ctx context.Context, a Application, stake *big.Int) (TxHash, error) {
	if stake == nil || stake.Sign() < 0 {
		return TxHash{}, unfit("the stake is missing")
	}
	return r.apply(ctx, a, func(opts *bind.CallOpts, now time.Time) (call, error) {
		hash, err := a.commitment()
		if err != nil {
			return call{}, err
		}
		c, err := r.commitment(opts)
		if err != nil {
			return call{}, err
		}
		switch {
		case c.hash == hash && c.revealed:
			return call{}, misstep("the application is registered already")
		case c.open(now):
			return call{}, misstep("the account has an open commitment")
		}
		paid, err := r.reader.registry.CommitmentDeposits(opts, r.from)
		if err != nil {
			return call{}, callError(opts.Context, err)
		}
		rest := new(big.Int).Sub(stake, paid)
		if rest.Sign() < 0 {
			rest.SetInt64(0)
		}
		input, err := r.calls.Pack("commitRegistration", hash)
		return call{input: input, value: rest, registers: &a}, err
	})
}

// Register is the second step. The registry takes it from one minute to one
// hour after the commitment, and Register stops five minutes before the end.
// The agent is listed afterwards, but not active.
//
// It shows the DID, the keys and their proofs to the nodes, but only after it
// has the signature of the account and checked, before and after that, the
// commitment, the fee and the funds. From then on the commitment protects the
// DID for about a minute, the time that somebody else needs to commit to it. So
// the end of ctx does not stop Register any more at that point; it returns
// within the time limit of the requests and 50 seconds.
//
// When Register returns a hash with an error, maybe no honest node has the
// transaction, and the minute is running. Call it again at once, and again every
// few seconds, until it returns ErrStep because the application is registered or
// Wait returns nil for one of the hashes. ErrPending is no reason to stop: it
// does not say that an honest node has the transaction. If it stays, use a
// Config without the node that reports it. Stop when Wait returns ErrRefused: a
// transaction failed then, its fee is paid, and another one would fail as well.
//
// When Register returns ErrRefused without a hash, every node expects the
// transaction to fail, and nothing was sent. The nodes know the DID and the
// keys then. When a transaction of Register was sent and failed, everybody can
// read them. In both cases somebody else may register the DID with these keys
// first. Make a new application then, with a new DID and new keys.
func (r *Registrar) Register(ctx context.Context, a Application) (TxHash, error) {
	return r.apply(ctx, a, func(opts *bind.CallOpts, now time.Time) (call, error) {
		p, err := r.progress(opts, now, a)
		if err != nil {
			return call{}, err
		}
		switch {
		case p.Stage == NotCommitted:
			return call{}, misstep("the account is not committed to this application")
		case p.Stage == Registered:
			return call{}, misstep("the application is registered already")
		case p.Stage == Closing:
			return call{}, misstep("the commitment is too close to its end")
		case p.Stage != Committed:
			return call{}, misstep("the commitment expired")
		case now.Before(p.From):
			return call{}, misstep("the commitment is less than a minute old")
		}
		input, err := r.calls.Pack("registerAgentWithParams", a.params())
		return call{input: input, registers: &a, reveals: true}, err
	})
}

func (r *Registrar) apply(ctx context.Context, a Application, p plan) (TxHash, error) {
	if r == nil || r.reader == nil {
		return TxHash{}, ErrConfig
	}
	if err := r.check(a); err != nil {
		return TxHash{}, err
	}
	return r.send(ctx, p)
}

// Withdraw ends the commitment of the account and returns what it paid for it,
// if anything. It works at any time before Register.
func (r *Registrar) Withdraw(ctx context.Context) (TxHash, error) {
	if r == nil || r.reader == nil {
		return TxHash{}, ErrConfig
	}
	return r.send(ctx, func(opts *bind.CallOpts, _ time.Time) (call, error) {
		paid, err := r.reader.registry.CommitmentDeposits(opts, r.from)
		if err != nil {
			return call{}, callError(opts.Context, err)
		}
		c, err := r.commitment(opts)
		if err != nil {
			return call{}, err
		}
		if paid.Sign() == 0 && (c.hash == common.Hash{} || c.revealed) {
			return call{}, misstep("the account has no commitment and no stake to withdraw")
		}
		input, err := r.calls.Pack("withdrawDeposit")
		return call{input: input}, err
	})
}

// Activate is the third step, after the activation delay of the registry. It
// also brings back an agent after Deactivate, but not after Close.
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
// Activate. It can be repeated. Before the first Activate, which anyone may
// call, it keeps others from activating the agent.
func (r *Registrar) Deactivate(ctx context.Context, d did.DID) (TxHash, error) {
	return r.change(ctx, d, func(_ *bind.CallOpts, id [32]byte) ([]byte, error) {
		return r.calls.Pack("deactivateAgentByHash", id)
	})
}

// Close ends an agent for good and returns its stake to the account. The agent
// has to be inactive and registered for 30 days, and the account has to be its
// owner, not an operator. Nobody can register the DID or its signing keys
// again.
func (r *Registrar) Close(ctx context.Context, d did.DID) (TxHash, error) {
	return r.change(ctx, d, func(_ *bind.CallOpts, id [32]byte) ([]byte, error) {
		return r.calls.Pack("closeAgent", id)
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
// from the list of the agent. Nobody can list a signing key again after that.
//
// The registry keeps the last key of an agent, of any type; use Deactivate when
// that one is lost. It does not keep the last signing key when an X25519 key is
// left: verifiers accept nothing from the agent then, until AddKey.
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
	return r.send(ctx, func(opts *bind.CallOpts, _ time.Time) (call, error) {
		id, err := r.agentID(opts, d.String())
		if err != nil {
			return call{}, err
		}
		input, err := build(opts, id)
		return call{input: input}, err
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
