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
	"net/http"
	"net/url"
	"sync"

	geth "github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
)

// maxRequests bounds the requests that all lookups of a Resolver together have
// open at one node. Further ones wait, up to the time limit of their lookup. A
// node can still work on a request that the client gave up.
const maxRequests = 16

// ErrDisagreement is returned when two endpoints give different answers for
// the same block.
var ErrDisagreement = errors.New("ethereum: the endpoints disagree")

// ErrNetwork is returned when an endpoint is on another chain than the
// configured one or has no block to read from yet, and when the endpoints agree
// that there is no contract at the address of the registry.
var ErrNetwork = errors.New("ethereum: wrong or unready network")

// block is what the resolver needs to know about a block. The hash is the one
// that the node reports; the endpoints have to agree on it, and on the rest.
type block struct {
	number    uint64
	hash      common.Hash
	time      uint64
	base      uint64 // the base fee, 0 if the block has none
	amsterdam bool   // the rules of that fork are in force
}

// endpoint is one JSON-RPC node.
type endpoint struct {
	index   int
	chainID uint64
	rpc     *rpc.Client
	eth     *ethclient.Client
	slots   chan struct{} // holds one value for each open request
}

func newEndpoint(index int, rawURL string, chainID uint64, client *http.Client) (*endpoint, error) {
	c, err := rpc.DialOptions(context.Background(), rawURL, rpc.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}
	return &endpoint{index: index, chainID: chainID, rpc: c, eth: ethclient.NewClient(c), slots: make(chan struct{}, maxRequests)}, nil
}

// ask makes one request to the node. Every request goes through it.
func ask[T any](ctx context.Context, e *endpoint, request func(context.Context) (T, error)) (T, error) {
	var none T
	select {
	case e.slots <- struct{}{}:
		defer func() { <-e.slots }()
	case <-ctx.Done():
		return none, context.Cause(ctx)
	}
	answer, err := request(ctx)
	if err != nil {
		return none, e.fail(err)
	}
	return answer, nil
}

// checkChain asks the node which chain it is on. It is asked for every
// resolution, because another node can take over a URL at any time.
func (e *endpoint) checkChain(ctx context.Context) error {
	id, err := ask(ctx, e, e.eth.ChainID)
	if err != nil {
		return err
	}
	if !id.IsUint64() || id.Uint64() != e.chainID {
		return ErrNetwork
	}
	return nil
}

// head returns the newest block that this node offers for reading: its
// finalized block, or the one that many confirmations behind its latest.
func (e *endpoint) head(ctx context.Context, confirmations uint64) (block, error) {
	if confirmations == 0 {
		return e.block(ctx, "finalized")
	}
	latest, err := ask(ctx, e, e.eth.BlockNumber)
	if err != nil {
		return block{}, err
	}
	if latest < confirmations {
		return block{}, ErrNetwork
	}
	return e.at(ctx, latest-confirmations)
}

func (e *endpoint) at(ctx context.Context, number uint64) (block, error) {
	b, err := e.block(ctx, hexutil.EncodeUint64(number))
	if err == nil && b.number != number {
		return block{}, ErrDisagreement
	}
	return b, err
}

// block reads the members itself. The header type of go-ethereum
// computes the hash from the members that it knows, which is wrong for a
// block with members of a later fork.
func (e *endpoint) block(ctx context.Context, which string) (block, error) {
	type header struct {
		Number    *hexutil.Uint64 `json:"number"`
		Hash      *common.Hash    `json:"hash"`
		Timestamp *hexutil.Uint64 `json:"timestamp"`
		BaseFee   hexutil.Uint64  `json:"baseFeePerGas"`
		// Blocks have the hash of an access list since Amsterdam (EIP-7928).
		AccessList *common.Hash `json:"blockAccessListHash"`
	}
	b, err := ask(ctx, e, func(ctx context.Context) (b *header, err error) {
		err = e.rpc.CallContext(ctx, &b, "eth_getBlockByNumber", which, false)
		return b, err
	})
	if err != nil {
		return block{}, err
	}
	if b == nil || b.Number == nil || b.Hash == nil || b.Timestamp == nil {
		return block{}, ErrNetwork
	}
	return block{
		number: uint64(*b.Number), hash: *b.Hash, time: uint64(*b.Timestamp), base: uint64(b.BaseFee), amsterdam: b.AccessList != nil,
	}, nil
}

// endpointError says which endpoint failed. The cause is not in its text,
// because it can quote the node and name the URL with its access key.
type endpointError struct {
	index int
	cause error
}

func (e *endpoint) fail(err error) error {
	// The URL is only in the outermost layer that net/http adds.
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	return &endpointError{index: e.index, cause: err}
}

func (e *endpointError) Error() string { return fmt.Sprintf("ethereum: endpoint %d failed", e.index) }

func (e *endpointError) Unwrap() error { return e.cause }

// quorum reads contract state from every endpoint and returns it only when all
// of them return the same bytes. It is the backend of the contract bindings,
// so no answer is decoded before it was compared.
type quorum []*endpoint

// block returns the newest block that every endpoint offers for reading, after
// all of them reported the same hash for it, and the latest time of a block
// that one of them offers.
func (q quorum) block(ctx context.Context, confirmations uint64) (read block, latest uint64, err error) {
	heads, err := parallel(ctx, len(q), func(ctx context.Context, i int) (block, error) {
		if err := q[i].checkChain(ctx); err != nil {
			return block{}, err
		}
		return q[i].head(ctx, confirmations)
	})
	if err != nil {
		return block{}, 0, err
	}
	lowest := heads[0]
	for _, h := range heads {
		latest = max(latest, h.time)
		if h.number < lowest.number {
			lowest = h
		}
	}
	blocks, err := parallel(ctx, len(q), func(ctx context.Context, i int) (block, error) {
		if heads[i].number == lowest.number {
			return heads[i], nil
		}
		return q[i].at(ctx, lowest.number)
	})
	if err != nil {
		return block{}, 0, err
	}
	for _, b := range blocks {
		if b != lowest {
			return block{}, 0, ErrDisagreement
		}
	}
	return lowest, latest, nil
}

// same calls f for every endpoint and returns the answer they agree on.
func (q quorum) same(ctx context.Context, f func(ctx context.Context, e *endpoint) ([]byte, error)) ([]byte, error) {
	answers, err := parallel(ctx, len(q), func(ctx context.Context, i int) ([]byte, error) {
		return ask(ctx, q[i], func(ctx context.Context) ([]byte, error) { return f(ctx, q[i]) })
	})
	if err != nil {
		return nil, err
	}
	for _, a := range answers[1:] {
		if !bytes.Equal(a, answers[0]) {
			return nil, ErrDisagreement
		}
	}
	return answers[0], nil
}

// CallContractAtHash implements bind.BlockHashContractCaller.
func (q quorum) CallContractAtHash(ctx context.Context, call geth.CallMsg, hash common.Hash) ([]byte, error) {
	return q.same(ctx, func(ctx context.Context, e *endpoint) ([]byte, error) {
		return e.eth.CallContractAtHash(ctx, call, hash)
	})
}

// CodeAtHash implements bind.BlockHashContractCaller.
func (q quorum) CodeAtHash(ctx context.Context, contract common.Address, hash common.Hash) ([]byte, error) {
	return q.same(ctx, func(ctx context.Context, e *endpoint) ([]byte, error) {
		return e.eth.CodeAtHash(ctx, contract, hash)
	})
}

// CallContract implements bind.ContractCaller. The resolver reads at a block
// hash only, so that a reorganisation between two calls cannot mix two states.
func (q quorum) CallContract(context.Context, geth.CallMsg, *big.Int) ([]byte, error) {
	return nil, ErrNetwork
}

// CodeAt implements bind.ContractCaller.
func (q quorum) CodeAt(context.Context, common.Address, *big.Int) ([]byte, error) {
	return nil, ErrNetwork
}

// parallel calls f(0) to f(n-1) at the same time and returns the results in
// order. The first failure ends the other calls and is the one that is
// returned. n is a number of endpoints or of keys, so it is small.
func parallel[T any](ctx context.Context, n int, f func(ctx context.Context, i int) (T, error)) ([]T, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	out := make([]T, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			v, err := f(ctx, i)
			if err != nil {
				cancel(err)
				return
			}
			out[i] = v
		})
	}
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	return out, nil
}
