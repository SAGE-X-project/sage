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
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"sync"
	"time"

	geth "github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"

	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/ethtx"
)

const (
	// recentDepth is how far behind the latest block a Registrar reads. A
	// transaction depends on the state now, not on the finalized one. Nodes
	// receive the latest block at different times and all have the one before.
	recentDepth = 1

	// pollInterval is the time between two looks for a transaction. Ethereum
	// makes a block every 12 seconds.
	pollInterval = 4 * time.Second

	// maxReasonBytes bounds what an error quotes from a node.
	maxReasonBytes = 128
)

// ErrRefused is returned for a transaction that the registry reverts. The text
// has the reason that the registry gave, as one node reports it.
var ErrRefused = errors.New("ethereum: the registry refuses the transaction")

// ErrPending is returned while an earlier transaction of the account is not in
// a block that all nodes have. The next one would replace it or wait for it.
var ErrPending = errors.New("ethereum: the account has a pending transaction")

// ErrFee is returned when the transaction could cost more than the limit of
// the Registrar.
var ErrFee = errors.New("ethereum: the fee is over the limit")

// ErrFunds is returned when the account cannot pay the stake and the fee.
var ErrFunds = errors.New("ethereum: the balance of the account is too low")

// TxHash identifies a transaction.
type TxHash [32]byte

// String returns 0x and 64 hex digits.
func (h TxHash) String() string { return common.Hash(h).Hex() }

// recent returns the options to read at the newest block that every endpoint
// has.
func (q quorum) recent(ctx context.Context) (*bind.CallOpts, error) {
	b, _, err := q.block(ctx, recentDepth)
	if err != nil {
		return nil, err
	}
	return &bind.CallOpts{Context: ctx, BlockHash: b.hash}, nil
}

// quote is what one node says about the account and a transaction.
type quote struct {
	nonce, gas         uint64
	balance, base, tip *big.Int
}

func (e *endpoint) quote(ctx context.Context, msg geth.CallMsg, at common.Hash) (q quote, err error) {
	if q.nonce, err = ask(ctx, e, func(ctx context.Context) (uint64, error) { return e.eth.NonceAtHash(ctx, msg.From, at) }); err != nil {
		return q, err
	}
	pending, err := ask(ctx, e, func(ctx context.Context) (uint64, error) { return e.eth.PendingNonceAt(ctx, msg.From) })
	if err != nil {
		return q, err
	}
	if pending != q.nonce {
		return q, ErrPending
	}
	if q.balance, err = ask(ctx, e, func(ctx context.Context) (*big.Int, error) { return e.eth.BalanceAtHash(ctx, msg.From, at) }); err != nil {
		return q, err
	}
	if q.balance.Cmp(msg.Value) < 0 {
		return q, ErrFunds
	}
	head, err := ask(ctx, e, func(ctx context.Context) (*types.Header, error) { return e.eth.HeaderByNumber(ctx, nil) })
	if err != nil {
		return q, err
	}
	if head.BaseFee == nil {
		return q, ErrNetwork
	}
	q.base = head.BaseFee
	if q.tip, err = ask(ctx, e, e.eth.SuggestGasTipCap); err != nil {
		return q, err
	}
	q.gas, err = ask(ctx, e, func(ctx context.Context) (uint64, error) { return e.eth.EstimateGas(ctx, msg) })
	if data, ok := ethclient.RevertErrorData(err); ok {
		return q, refused(data)
	}
	return q, err
}

// refused quotes the reason in a form that cannot control a terminal. It comes
// from a node, which can put any text there.
func refused(data []byte) error {
	reason, err := abi.UnpackRevert(data)
	if err != nil {
		return ErrRefused
	}
	return fmt.Errorf("%w: %s", ErrRefused, strconv.QuoteToASCII(reason[:min(len(reason), maxReasonBytes)]))
}

// send builds a transaction to the registry from what all endpoints agree on,
// lets the account sign it and sends it to all of them. If it returns a hash
// with an error, the transaction may have reached a node all the same.
func (r *Registrar) send(ctx context.Context, value *big.Int, build func(*bind.CallOpts) ([]byte, error)) (TxHash, error) {
	r.sending.Lock()
	defer r.sending.Unlock()
	tx, err := r.prepare(ctx, value, build)
	if err != nil {
		return TxHash{}, err
	}
	// Without the time limit of the requests: a person may have to confirm.
	signed, err := ethtx.Sign(ctx, r.account, r.reader.chainID, tx)
	if err != nil {
		return TxHash{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.reader.timeout)
	defer cancel()
	return TxHash(signed.Hash()), r.reader.nodes.broadcast(ctx, signed)
}

func (r *Registrar) prepare(ctx context.Context, value *big.Int, build func(*bind.CallOpts) ([]byte, error)) (*types.Transaction, error) {
	ctx, cancel := context.WithTimeout(ctx, r.reader.timeout)
	defer cancel()
	nodes := r.reader.nodes
	opts, err := nodes.recent(ctx)
	if err != nil {
		return nil, err
	}
	input, err := build(opts)
	if err != nil {
		return nil, err
	}
	msg := geth.CallMsg{From: r.from, To: &r.address, Value: value, Data: input}
	quotes, err := parallel(ctx, len(nodes), func(ctx context.Context, i int) (quote, error) {
		return nodes[i].quote(ctx, msg, opts.BlockHash)
	})
	if err != nil {
		return nil, err
	}
	// The account is a fact on which the nodes agree. Gas and fee are
	// estimates: the highest one of an honest node is enough, and maxFee
	// bounds what another node can add to it.
	first, gas, base, tip := quotes[0], uint64(0), new(big.Int), new(big.Int)
	for _, q := range quotes {
		if q.nonce != first.nonce || q.balance.Cmp(first.balance) != 0 {
			return nil, ErrDisagreement
		}
		gas = max(gas, q.gas)
		if q.base.Cmp(base) > 0 {
			base = q.base
		}
		if q.tip.Cmp(tip) > 0 {
			tip = q.tip
		}
	}
	// The state can change before the transaction is in a block, so the gas has
	// a margin of a fifth. The base fee grows by at most an eighth for each
	// block, so twice its value holds for five full ones.
	limit := new(big.Int).SetUint64(gas)
	limit.Add(limit, new(big.Int).Div(limit, big.NewInt(5)))
	price := new(big.Int).Add(new(big.Int).Lsh(base, 1), tip)
	fee := new(big.Int).Mul(limit, price)
	switch {
	case !limit.IsUint64() || fee.Cmp(r.maxFee) > 0:
		return nil, ErrFee
	case first.balance.Cmp(new(big.Int).Add(value, fee)) < 0:
		return nil, ErrFunds
	}
	return types.NewTx(&types.DynamicFeeTx{
		Nonce: first.nonce, GasTipCap: tip, GasFeeCap: price, Gas: limit.Uint64(), To: &r.address, Value: value, Data: input,
	}), nil
}

// broadcast sends tx to every endpoint and succeeds if one of them takes it.
// Nodes share transactions, so the others may know it already. One that drops
// it cannot keep it from the network.
func (q quorum) broadcast(ctx context.Context, tx *types.Transaction) error {
	errs := make([]error, len(q))
	var wg sync.WaitGroup
	for i, e := range q {
		wg.Go(func() {
			_, errs[i] = ask(ctx, e, func(ctx context.Context) (struct{}, error) { return struct{}{}, e.eth.SendTransaction(ctx, tx) })
		})
	}
	wg.Wait()
	for _, err := range errs {
		if err == nil {
			return nil
		}
	}
	return errors.Join(errs...)
}

// Wait returns nil when every endpoint has the transaction h in the same block
// and it succeeded, and ErrRefused when it is in a block and failed. Until
// then it asks again every few seconds, also after an error, and returns the
// last error when ctx ends. A transaction can stay out of the chain without an
// end, so ctx needs a deadline.
//
// The block is not final yet. A Resolver shows the change when it is.
func (r *Registrar) Wait(ctx context.Context, h TxHash) error {
	if r == nil || r.reader == nil {
		return ErrConfig
	}
	var last error
	for {
		err := r.outcome(ctx, common.Hash(h))
		if err == nil || errors.Is(err, ErrRefused) {
			return err
		}
		if ctx.Err() == nil {
			last = err // not the end of ctx, which says nothing about h
		}
		select {
		case <-ctx.Done():
			return errors.Join(context.Cause(ctx), last)
		case <-time.After(r.poll):
		}
	}
}

func (r *Registrar) outcome(ctx context.Context, h common.Hash) error {
	ctx, cancel := context.WithTimeout(ctx, r.reader.timeout)
	defer cancel()
	nodes := r.reader.nodes
	b, _, err := nodes.block(ctx, recentDepth)
	if err != nil {
		return err
	}
	receipts, err := parallel(ctx, len(nodes), func(ctx context.Context, i int) (*types.Receipt, error) {
		return ask(ctx, nodes[i], func(ctx context.Context) (*types.Receipt, error) { return nodes[i].eth.TransactionReceipt(ctx, h) })
	})
	switch {
	case errors.Is(err, geth.NotFound):
		return ErrPending
	case err != nil:
		return err
	}
	first := receipts[0]
	for _, got := range receipts {
		if got.TxHash != h || got.BlockHash != first.BlockHash || got.Status != first.Status {
			return ErrDisagreement
		}
	}
	switch {
	case first.BlockNumber == nil || first.BlockNumber.Cmp(new(big.Int).SetUint64(b.number)) > 0:
		return ErrPending
	case first.Status != types.ReceiptStatusSuccessful:
		return ErrRefused
	}
	return nil
}
