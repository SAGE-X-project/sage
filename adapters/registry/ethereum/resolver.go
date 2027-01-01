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

// Package ethereum reads agent records from the AgentCardRegistry of SAGE
// 0.9.0 on one Ethereum network (06-did-sage.md §3), and writes those of its
// own agents.
//
// Its Resolver is the did.KeyResolver of the chain "ethereum". It returns what
// the registry says and trusts none of it: did.Evaluate decides which key may
// be used, from the listing and the proof of possession.
//
// A host does not have to trust a node. By default two or more independent
// nodes must return the same bytes for the same finalized block. A failure of
// any kind is an error; the resolver has no other network, registry or earlier
// result to fall back to.
//
// It does not cache: every call reads the registry, so a host puts
// did.NewCachingResolver in front of it. Lookups of DIDs that are not
// registered pass through a cache, so a host that serves unauthenticated
// senders limits their rate; otherwise they take the capacity of the nodes
// from the lookups of others.
//
// A Registrar registers agents and changes their keys, in transactions of one
// account. Only a host that owns agents needs one.
package ethereum

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"

	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/agentcardregistry"
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/did"
)

// ErrChain is returned for a DID of another chain than "ethereum".
var ErrChain = errors.New("ethereum: not a DID of this chain")

// ErrNotFound is returned for a DID that the registry does not list.
var ErrNotFound = errors.New("ethereum: agent not registered")

// ErrStale is returned when the block to read is older than MaxBlockAge, or
// than two minutes for a Registrar. A clock of the host that is fast looks the
// same.
var ErrStale = errors.New("ethereum: the last readable block is too old, or the clock is fast")

// ErrClock is returned when an endpoint offers a block that is dated more than
// a minute after the clock. If the clock is behind, MaxBlockAge would accept
// blocks that are too old.
var ErrClock = errors.New("ethereum: a block is dated after the clock")

// Resolver resolves DIDs with one registry on one network. It is safe for
// concurrent use.
type Resolver struct {
	nodes         quorum
	registry      *agentcardregistry.AgentCardRegistryCaller
	chainID       uint64
	confirmations uint64
	maxBlockAge   time.Duration
	timeout       time.Duration
	clock         clock.Clock
	source        string
}

var _ did.KeyResolver = (*Resolver)(nil)

// NewResolver checks c and returns a Resolver. It contacts no endpoint.
func NewResolver(c Config) (*Resolver, error) {
	address, err := c.registry()
	if err != nil {
		return nil, err
	}
	switch {
	case c.ChainID == 0:
		return nil, refuse("the chain ID is missing")
	case c.MaxBlockAge <= 0:
		return nil, refuse("MaxBlockAge must be positive")
	case c.Clock == nil:
		return nil, refuse("the clock is missing")
	}
	nodes, err := c.endpoints()
	if err != nil {
		return nil, err
	}
	registry, err := agentcardregistry.NewAgentCardRegistryCaller(address, quorum(nodes))
	if err != nil {
		return nil, refuse("the registry bindings cannot be used")
	}
	return &Resolver{
		nodes:         nodes,
		registry:      registry,
		chainID:       c.ChainID,
		confirmations: c.Confirmations,
		maxBlockAge:   c.MaxBlockAge,
		timeout:       c.Fetch.Timeout,
		clock:         c.Clock,
		source:        fmt.Sprintf("eip155:%d:%s", c.ChainID, address.Hex()),
	}, nil
}

// Resolve implements did.KeyResolver. It asks the registry for the canonical
// form of d, so the registry entry of another spelling of the same DID is
// never used.
//
// The text of an error names no endpoint and quotes no node. The cause is
// there for errors.Is and errors.As.
func (r *Resolver) Resolve(ctx context.Context, d did.DID) (did.Record, did.Observation, error) {
	if r == nil || r.registry == nil {
		return did.Record{}, did.Observation{}, ErrConfig
	}
	if d.Chain() != did.ChainEthereum {
		return did.Record{}, did.Observation{}, ErrChain
	}
	// The time before the first request: the record is at least this fresh.
	at, err := clock.Read(r.clock)
	if err != nil {
		return did.Record{}, did.Observation{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	b, latest, err := r.nodes.block(ctx, r.confirmations)
	if err != nil {
		return did.Record{}, did.Observation{}, err
	}
	// Read again, because the requests may have waited for others.
	now, err := clock.Read(r.clock)
	if err != nil {
		return did.Record{}, did.Observation{}, err
	}
	// Of all blocks on offer, not only the one that is read: an endpoint that
	// offers an old block must not hide that the clock is behind.
	if newest, ok := unixTime(latest); !ok || newest.Sub(now) > core.RecommendedClockSkew {
		return did.Record{}, did.Observation{}, ErrClock
	}
	if produced, ok := unixTime(b.time); !ok || clock.Elapsed(now, produced) > r.maxBlockAge {
		return did.Record{}, did.Observation{}, ErrStale
	}
	rec, err := r.record(&bind.CallOpts{Context: ctx, BlockHash: b.hash}, d)
	if err != nil {
		return did.Record{}, did.Observation{}, err
	}
	return rec, did.Observation{At: at, Block: b.number, Source: r.source}, nil
}
