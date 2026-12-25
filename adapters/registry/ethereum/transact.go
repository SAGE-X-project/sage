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
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	geth "github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rpc"

	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/ethtx"
	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/gas"
	"github.com/sage-x-project/sage/core/clock"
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

	// maxLag is how old the block may be that a transaction is built from. An
	// older one would let a node hide a change, such as the end of a commitment.
	maxLag = 2 * time.Minute

	// objectionTime is how long Register waits for what the nodes say against
	// its transaction. It is part of the minute that the commitment protects.
	objectionTime = 10 * time.Second

	// enoughTip is a tip in wei that is enough while the base fee is low.
	enoughTip = 2_000_000_000

	// maxTxGas is the most gas that one transaction may use (EIP-7825). Since
	// the Amsterdam rules (EIP-8037) it no longer limits the gas for new state.
	maxTxGas = 1 << 24
)

// ErrRefused is returned for a transaction that the registry reverts. The text
// has the reason that the registry gave, as one node reports it. Together with
// the hash of a transaction, which only Register returns, it says that one node
// expects the transaction to fail while another one does not; Wait tells which
// of them is right.
var ErrRefused = errors.New("ethereum: the registry refuses the transaction")

// ErrPending is returned while an earlier transaction of the account is not in
// a block that all nodes have. The next one would replace it or wait for it.
//
// A transaction whose fee is too low can stay pending, and a node that lies can
// claim one. A Registrar replaces no transaction. The way out is a wallet that
// sends another one with the same nonce and a higher fee, or a Config without
// the node that reports it.
var ErrPending = errors.New("ethereum: the account has a pending transaction")

// ErrFee is returned when the transaction could cost more than the limit of
// the Registrar.
var ErrFee = errors.New("ethereum: the fee is over the limit")

// ErrFunds is returned when the account cannot pay the stake and the fee.
var ErrFunds = errors.New("ethereum: the balance of the account is too low")

// ErrGas is returned when the transaction needs more gas than one transaction
// or one block of the network may use.
var ErrGas = errors.New("ethereum: too much gas for one transaction")

// TxHash identifies a transaction.
type TxHash [32]byte

// String returns 0x and 64 hex digits.
func (h TxHash) String() string { return common.Hash(h).Hex() }

// recent returns the newest block that every endpoint has, its time, and the
// options to read at it.
func (r *Registrar) recent(ctx context.Context) (*bind.CallOpts, block, time.Time, error) {
	b, latest, err := r.reader.nodes.block(ctx, recentDepth)
	if err != nil {
		return nil, block{}, time.Time{}, err
	}
	now, ok := unixTime(b.time)
	if !ok {
		return nil, block{}, time.Time{}, invalid("a timestamp is out of range")
	}
	if latest-b.time > uint64(maxLag/time.Second) {
		return nil, block{}, time.Time{}, ErrStale
	}
	return &bind.CallOpts{Context: ctx, BlockHash: b.hash}, b, now, r.fresh(now)
}

// fresh returns ErrStale if a block with this time is too old by the clock.
func (r *Registrar) fresh(made time.Time) error {
	now, err := clock.Read(r.reader.clock)
	if err == nil && clock.Elapsed(now, made) > maxLag {
		return ErrStale
	}
	return err
}

// call is what a transaction does.
type call struct {
	input []byte
	value *big.Int // nil: none

	// registers is the application whose Register this call is or prepares, or
	// nil. The account has to be able to pay for it before anything is sent.
	registers *Application
	reveals   bool // this call is Register
}

// plan makes a call from the state that opts reads, which is that of the block
// with the time now.
type plan func(opts *bind.CallOpts, now time.Time) (call, error)

// terms is what one node says about the account and the price of gas.
type terms struct {
	nonce, blockGas    uint64
	balance, base, tip *big.Int
}

func (e *endpoint) terms(ctx context.Context, from common.Address, at common.Hash) (t terms, err error) {
	if t.nonce, err = ask(ctx, e, func(ctx context.Context) (uint64, error) { return e.eth.NonceAtHash(ctx, from, at) }); err != nil {
		return t, err
	}
	pending, err := ask(ctx, e, func(ctx context.Context) (uint64, error) { return e.eth.PendingNonceAt(ctx, from) })
	if err != nil {
		return t, err
	}
	if pending != t.nonce {
		return t, ErrPending
	}
	if t.balance, err = ask(ctx, e, func(ctx context.Context) (*big.Int, error) { return e.eth.BalanceAtHash(ctx, from, at) }); err != nil {
		return t, err
	}
	head, err := ask(ctx, e, func(ctx context.Context) (*types.Header, error) { return e.eth.HeaderByNumber(ctx, nil) })
	if err != nil {
		return t, err
	}
	if head.BaseFee == nil {
		return t, ErrNetwork
	}
	t.base, t.blockGas = head.BaseFee, head.GasLimit
	t.tip, err = ask(ctx, e, e.eth.SuggestGasTipCap)
	return t, err
}

// budget is what a transaction may use.
type budget struct {
	nonce             uint64
	tip, price        *big.Int
	fee, funds, block uint64 // the most gas that each of them allows
	amsterdam         bool
}

// budget asks every endpoint for its terms at the block at. The account is a
// fact on which the nodes agree. The prices are estimates, and the highest one
// counts, because a transaction that waits for long is worse than a high fee.
// maxFee bounds what a node can add to the base fee, of which the account only
// pays what the block asks for. The tip is paid in full, so it is at most the
// base fee of the block at, on which the nodes agree, or enoughTip.
func (r *Registrar) budget(ctx context.Context, at block, value *big.Int) (budget, error) {
	nodes := r.reader.nodes
	all, err := parallel(ctx, len(nodes), func(ctx context.Context, i int) (terms, error) {
		return nodes[i].terms(ctx, r.from, at.hash)
	})
	if err != nil {
		return budget{}, err
	}
	first, base := all[0], new(big.Int)
	b := budget{nonce: first.nonce, tip: new(big.Int), block: first.blockGas, amsterdam: at.amsterdam}
	for _, t := range all {
		if t.nonce != first.nonce || t.balance.Cmp(first.balance) != 0 {
			return budget{}, ErrDisagreement
		}
		if t.base.Cmp(base) > 0 {
			base = t.base
		}
		if t.tip.Cmp(b.tip) > 0 {
			b.tip = t.tip
		}
		b.block = min(b.block, t.blockGas)
	}
	if most := new(big.Int).SetUint64(max(at.base, enoughTip)); b.tip.Cmp(most) > 0 {
		b.tip = most
	}
	left := new(big.Int).Sub(first.balance, value)
	if left.Sign() < 0 {
		return budget{}, ErrFunds
	}
	// The base fee grows by at most an eighth for each block, so twice its
	// value holds for five full ones.
	b.price = new(big.Int).Add(new(big.Int).Lsh(base, 1), b.tip)
	b.fee, b.funds = quotient(r.maxFee, b.price), quotient(left, b.price)
	return b, nil
}

// quotient returns a / b, or the largest uint64 if that is less.
func quotient(a, b *big.Int) uint64 {
	if b.Sign() == 0 {
		return math.MaxUint64
	}
	if q := new(big.Int).Div(a, b); q.IsUint64() {
		return q.Uint64()
	}
	return math.MaxUint64
}

func (b budget) allows(limit uint64) error {
	switch {
	case limit > b.block, limit > maxTxGas && !b.amsterdam:
		return ErrGas
	case limit > b.fee:
		return ErrFee
	case limit > b.funds:
		return ErrFunds
	}
	return nil
}

// margin adds a fifth to an estimate, because the state can change before the
// transaction is in a block.
func margin(need uint64) uint64 {
	switch {
	case need > math.MaxUint64/2:
		return math.MaxUint64
	case need <= maxTxGas:
		return min(need+need/5, maxTxGas)
	}
	return need + need/5
}

// estimate returns the gas limit for msg: the highest that an endpoint asks
// for, with a margin.
func (q quorum) estimate(ctx context.Context, msg geth.CallMsg) (uint64, error) {
	needs, err := parallel(ctx, len(q), func(ctx context.Context, i int) (uint64, error) { return q[i].estimate(ctx, msg) })
	if err != nil {
		return 0, err
	}
	return margin(slices.Max(needs)), nil
}

func (e *endpoint) estimate(ctx context.Context, msg geth.CallMsg) (uint64, error) {
	need, err := ask(ctx, e, func(ctx context.Context) (uint64, error) { return e.eth.EstimateGas(ctx, msg) })
	if data, reverted := revertData(err); reverted {
		return 0, refused(data)
	}
	return need, err
}

// each calls f for every endpoint at the same time and returns the errors in
// order. Unlike parallel it lets no endpoint end the call to another one.
func (q quorum) each(ctx context.Context, f func(ctx context.Context, e *endpoint) error) []error {
	errs := make([]error, len(q))
	var wg sync.WaitGroup
	for i, e := range q {
		wg.Go(func() { errs[i] = f(ctx, e) })
	}
	wg.Wait()
	return errs
}

// objections returns the refusals of the endpoints that expect msg to fail, and
// whether all of them do. No answer is no objection.
func (q quorum) objections(ctx context.Context, msg geth.CallMsg, limit time.Duration) (refusals error, all bool) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	errs := q.each(ctx, func(ctx context.Context, e *endpoint) error {
		if _, err := e.estimate(ctx, msg); errors.Is(err, ErrRefused) {
			return err
		}
		return nil
	})
	return distinct(errs), !slices.Contains(errs, nil)
}

// distinct joins the errors with different texts. A single one stays as it is.
func distinct(errs []error) error {
	var out []error
	for _, err := range errs {
		if err != nil && !slices.ContainsFunc(out, func(have error) bool { return have.Error() == err.Error() }) {
			out = append(out, err)
		}
	}
	if len(out) == 1 {
		return out[0]
	}
	return errors.Join(out...)
}

// revertData returns what the contract gave as the reason, if err says that it
// reverted. Nodes use different error codes for that.
func revertData(err error) ([]byte, bool) {
	var with rpc.DataError
	if !errors.As(err, &with) {
		return nil, false
	}
	text, ok := with.ErrorData().(string)
	if !ok {
		return nil, false
	}
	data, err := hexutil.Decode(text)
	return data, err == nil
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
//
// Register shows the nodes a DID that the commitment protects for only a minute
// more. So everything that can stop it, the signature included, comes before.
// After that only the refusal of all nodes keeps the transaction back, and
// neither the end of ctx nor a node that is slow or says something else.
func (r *Registrar) send(ctx context.Context, p plan) (TxHash, error) {
	select {
	case r.sending <- struct{}{}:
		defer func() { <-r.sending }()
	case <-ctx.Done():
		return TxHash{}, context.Cause(ctx)
	}
	tx, revealed, err := r.prepare(ctx, p)
	if err != nil {
		return TxHash{}, err
	}
	// Without the time limit of the requests: a person may have to confirm.
	signed, err := ethtx.Sign(ctx, r.account, r.reader.chainID, tx)
	if err != nil {
		return TxHash{}, err
	}
	if ctx.Err() != nil {
		return TxHash{}, context.Cause(ctx)
	}
	var refusals error
	if !revealed.IsZero() {
		if err := r.fresh(revealed); err != nil {
			return TxHash{}, err
		}
		ctx = context.WithoutCancel(ctx)
		var all bool
		if refusals, all = r.reader.nodes.objections(ctx, r.message(tx.Value(), tx.Data()), min(r.reader.timeout, objectionTime)); all {
			return TxHash{}, refusals
		}
	}
	ctx, cancel := context.WithTimeout(ctx, r.reader.timeout)
	defer cancel()
	return TxHash(signed.Hash()), distinct([]error{refusals, r.reader.nodes.broadcast(ctx, signed)})
}

func (r *Registrar) message(value *big.Int, data []byte) geth.CallMsg {
	return geth.CallMsg{From: r.from, To: &r.address, Value: value, Data: data}
}

// prepare makes the transaction and settles everything that can stop it. For
// Register it also returns the time of the block that the transaction is built
// from, and it tells the nodes nothing about the application: the gas limit is
// the known bound.
func (r *Registrar) prepare(ctx context.Context, p plan) (tx *types.Transaction, revealed time.Time, err error) {
	ctx, cancel := context.WithTimeout(ctx, r.reader.timeout)
	defer cancel()
	opts, at, now, err := r.recent(ctx)
	if err != nil {
		return nil, revealed, err
	}
	c, err := p(opts, now)
	if err != nil {
		return nil, revealed, err
	}
	if c.value == nil {
		c.value = new(big.Int)
	}
	b, err := r.budget(ctx, at, c.value)
	if err != nil {
		return nil, revealed, err
	}
	var limit, later uint64
	if c.registers != nil {
		later = margin(gas.Register(c.registers.params(), b.amsterdam))
		if err := b.allows(later); err != nil {
			return nil, revealed, err
		}
	}
	if c.reveals {
		limit, later, revealed = later, 0, now
	} else if limit, err = r.reader.nodes.estimate(ctx, r.message(c.value, c.input)); err != nil {
		return nil, revealed, err
	}
	b.funds -= later // for the Register after this Commit
	if err := b.allows(limit); err != nil {
		return nil, revealed, err
	}
	return types.NewTx(&types.DynamicFeeTx{
		Nonce: b.nonce, GasTipCap: b.tip, GasFeeCap: b.price, Gas: limit, To: &r.address, Value: c.value, Data: c.input,
	}), revealed, nil
}

// broadcast sends tx to every endpoint and returns what they say against it.
// One that takes it is enough for the transaction to get into a block, but one
// that lies can say that it took it, so no other answer is left out.
func (q quorum) broadcast(ctx context.Context, tx *types.Transaction) error {
	return distinct(q.each(ctx, func(ctx context.Context, e *endpoint) error {
		_, err := ask(ctx, e, func(ctx context.Context) (struct{}, error) { return struct{}{}, e.eth.SendTransaction(ctx, tx) })
		if known(err) {
			return nil
		}
		return err
	}))
}

// known reports whether the node says that it has the transaction already.
// Nodes share transactions, so another one can be faster than this call. The
// protocol has no code for it. A text that is missing here gives a warning.
func known(err error) bool {
	var answer rpc.Error
	if !errors.As(err, &answer) {
		return false
	}
	text := strings.ToLower(answer.Error())
	return strings.Contains(text, "already known") || strings.Contains(text, "alreadyknown") || strings.HasPrefix(text, "known transaction")
}

// Wait returns nil when every endpoint has the transaction h in the same block
// and it succeeded, and ErrRefused when it is in a block and failed. Until
// then it asks again every few seconds, also after an error, and returns the
// last error when ctx ends. A transaction can stay out of the chain without an
// end, so ctx needs a deadline.
//
// It cannot tell a transaction that is on its way from one that no node kept.
// When a call returned a hash with an error and the next call returned another
// hash, follow both: they have the same nonce, so one of them gets into a block.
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
