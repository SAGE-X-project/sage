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
	"encoding/hex"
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

	// maxPatience is how long Register waits for what the nodes say against its
	// transaction, and how long a transaction is offered to a node that does not
	// take it. Register offers it four times as long. With the wait before, that
	// is most of the minute that the commitment protects.
	maxPatience = 10 * time.Second

	// enoughTip is a tip in wei that is enough while the base fee is low.
	enoughTip = 2_000_000_000

	// maxTxGas is the most gas that one transaction may use (EIP-7825). Since
	// the Amsterdam rules (EIP-8037) it no longer limits the gas for new state.
	maxTxGas = 1 << 24
)

// ErrRefused is returned for a transaction that the registry reverts. The text
// has the reason that the registry gave, as one node reports it; Wait cannot
// tell it. Together with the hash of a transaction, which only Register
// returns, it says that a node expects the transaction to fail while another
// one does not, or did not answer.
var ErrRefused = errors.New("ethereum: the registry refuses the transaction")

// ErrPending is returned while a node says that an earlier transaction of the
// account is not in a block that all nodes have. The next one would replace it
// or wait for it.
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

// ErrChanged is returned by Register when its transaction no longer fits when
// it is signed, because the fee rose, the gas costs changed or the account sent
// another one. This call showed nothing to a node. Call Register again.
var ErrChanged = errors.New("ethereum: the chain changed before the transaction was signed")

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
// pays what the block asks for. The tip is paid in full, so one node cannot
// raise it above what the others suggest, the base fee of the block at, on which
// all agree, and enoughTip.
func (r *Registrar) budget(ctx context.Context, at block, value *big.Int) (budget, error) {
	nodes := r.reader.nodes
	all, err := parallel(ctx, len(nodes), func(ctx context.Context, i int) (terms, error) {
		return nodes[i].terms(ctx, r.from, at.hash)
	})
	if err != nil {
		return budget{}, err
	}
	first, base, least := all[0], new(big.Int), all[0].tip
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
		if t.tip.Cmp(least) < 0 {
			least = t.tip
		}
		b.block = min(b.block, t.blockGas)
	}
	most := new(big.Int).SetUint64(max(at.base, enoughTip))
	if least.Cmp(most) > 0 {
		most = least
	}
	if b.tip.Cmp(most) > 0 {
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

// margin adds a fifth to what a transaction needs, because the state can change
// before it is in a block. The margin does not exceed the most gas that a
// transaction may use.
func margin(need uint64, amsterdam bool) uint64 {
	switch {
	case need > math.MaxUint64/2:
		return math.MaxUint64
	case need <= maxTxGas && !amsterdam:
		return min(need+need/5, maxTxGas)
	}
	return need + need/5
}

// estimate returns the most gas that an endpoint asks for.
func (q quorum) estimate(ctx context.Context, msg geth.CallMsg) (uint64, error) {
	needs, err := parallel(ctx, len(q), func(ctx context.Context, i int) (uint64, error) { return q[i].estimate(ctx, msg, common.Hash{}) })
	if err != nil {
		return 0, err
	}
	return slices.Max(needs), nil
}

// estimate asks for the gas of msg after the block at, or after the latest one
// if at is zero.
func (e *endpoint) estimate(ctx context.Context, msg geth.CallMsg, at common.Hash) (uint64, error) {
	need, err := ask(ctx, e, func(ctx context.Context) (uint64, error) {
		if at == (common.Hash{}) {
			return e.eth.EstimateGas(ctx, msg)
		}
		return e.eth.EstimateGasAtBlockHash(ctx, msg, at)
	})
	if reason := reverted(err); reason != nil {
		return 0, reason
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

// objections asks every endpoint whether msg works with that much gas after the
// block at. It returns what they say against it, and whether all of them do. No
// answer is no objection. An honest endpoint that is a few blocks behind does
// not know the block at. Asked for its latest one, it would object.
func (q quorum) objections(ctx context.Context, msg geth.CallMsg, limit uint64, at common.Hash, patience time.Duration) (against error, all bool) {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	errs := q.each(ctx, func(ctx context.Context, e *endpoint) error {
		need, err := e.estimate(ctx, msg, at)
		switch {
		case errors.Is(err, ErrRefused):
			return err
		case err == nil && need > limit:
			return fmt.Errorf("%w: it needs more gas than any did before", ErrRefused)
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

// reverted returns ErrRefused with the reason, if err says that the contract
// reverted, and nil otherwise. Newer nodes use the code 3 for that. Others say
// it in the text, or in the data before the digits. The reason is in the digits,
// or only in the text. Another error can have data too, such as the hash of a
// block that the node does not know.
func reverted(err error) error {
	var said rpc.Error
	if !errors.As(err, &said) {
		return nil
	}
	var data string
	if with, ok := said.(rpc.DataError); ok {
		data, _ = with.ErrorData().(string)
	}
	text := strings.ToLower(said.Error() + data)
	if said.ErrorCode() != 3 && !strings.Contains(text, "revert") && !strings.Contains(text, "vm execution error") {
		return nil
	}
	if _, digits, ok := strings.Cut(data, "0x"); ok {
		if raw, err := hex.DecodeString(digits); err == nil {
			reason, _ := abi.UnpackRevert(raw)
			return refused(reason)
		}
	}
	return refused(said.Error())
}

// refused quotes the reason in a form that cannot control a terminal. It comes
// from a node, which can put any text there.
func refused(reason string) error {
	if reason == "" {
		return ErrRefused
	}
	return fmt.Errorf("%w: %s", ErrRefused, strconv.QuoteToASCII(reason[:min(len(reason), maxReasonBytes)]))
}

// send builds a transaction to the registry from what all endpoints agree on,
// lets the account sign it and sends it to all of them. If it returns a hash
// with an error, the transaction may have reached a node all the same.
//
// Register shows the nodes a DID that the commitment protects for only a minute
// more. So everything that can stop it, the signature included, comes before,
// and then a second look at the chain, as the signature can take long. After
// that only the refusal of all nodes keeps the transaction back, and neither the
// end of ctx nor a node that is slow or says something else.
func (r *Registrar) send(ctx context.Context, p plan) (TxHash, error) {
	select {
	case r.sending <- struct{}{}:
		defer func() { <-r.sending }()
	case <-ctx.Done():
		return TxHash{}, context.Cause(ctx)
	}
	d, err := r.prepare(ctx, p)
	if err != nil {
		return TxHash{}, err
	}
	// Without the time limit of the requests: a person may have to confirm.
	signed, err := ethtx.Sign(ctx, r.account, r.reader.chainID, d.tx)
	if err != nil {
		return TxHash{}, err
	}
	if ctx.Err() != nil {
		return TxHash{}, context.Cause(ctx)
	}
	var against error
	if d.reveals {
		now, err := r.prepare(ctx, p)
		if err != nil {
			return TxHash{}, err
		}
		if !d.fits(now) {
			return TxHash{}, ErrChanged
		}
		ctx = context.WithoutCancel(ctx)
		var all bool
		if against, all = r.reader.nodes.objections(ctx, r.message(d.tx.Value(), d.tx.Data()), d.tx.Gas(), now.at, r.patience); all {
			return TxHash{}, against
		}
	}
	patience := r.patience
	if d.reveals {
		patience *= 4
	}
	return TxHash(signed.Hash()), distinct([]error{against, r.reader.nodes.broadcast(ctx, signed, patience, r.patience/3)})
}

// draft is a transaction before the signature.
type draft struct {
	tx      *types.Transaction
	at      common.Hash // the block with the state that it is made for
	reveals bool
}

// fits reports whether the network still takes d, given the draft that would be
// made now. Three quarters of the fee of that one are enough for three full
// blocks.
func (d draft) fits(now draft) bool {
	have, want := new(big.Int).Lsh(d.tx.GasFeeCap(), 2), new(big.Int).Mul(now.tx.GasFeeCap(), big.NewInt(3))
	return d.tx.Nonce() == now.tx.Nonce() && d.tx.Gas() == now.tx.Gas() && have.Cmp(want) >= 0
}

func (r *Registrar) message(value *big.Int, data []byte) geth.CallMsg {
	return geth.CallMsg{From: r.from, To: &r.address, Value: value, Data: data}
}

// prepare makes the transaction and settles everything that can stop it. It
// tells the nodes nothing about the application that Register reveals: the gas
// limit is the known bound.
func (r *Registrar) prepare(ctx context.Context, p plan) (draft, error) {
	ctx, cancel := context.WithTimeout(ctx, r.reader.timeout)
	defer cancel()
	opts, at, now, err := r.recent(ctx)
	if err != nil {
		return draft{}, err
	}
	c, err := p(opts, now)
	if err != nil {
		return draft{}, err
	}
	if c.value == nil {
		c.value = new(big.Int)
	}
	b, err := r.budget(ctx, at, c.value)
	if err != nil {
		return draft{}, err
	}
	var limit uint64
	if c.registers != nil {
		limit = margin(gas.Register(c.registers.params(), b.amsterdam), b.amsterdam)
		if err := b.allows(limit); err != nil {
			return draft{}, err
		}
	}
	if !c.reveals {
		b.funds -= limit // for the Register after this Commit
		need, err := r.reader.nodes.estimate(ctx, r.message(c.value, c.input))
		if err != nil {
			return draft{}, err
		}
		limit = margin(need, b.amsterdam)
		if err := b.allows(limit); err != nil {
			return draft{}, err
		}
	}
	return draft{at: at.hash, reveals: c.reveals, tx: types.NewTx(&types.DynamicFeeTx{
		Nonce: b.nonce, GasTipCap: b.tip, GasFeeCap: b.price, Gas: limit, To: &r.address, Value: c.value, Data: c.input,
	})}, nil
}

// broadcast sends tx to every endpoint and returns what they say against it. It
// offers it for as long as patience to one that does not take it. The first
// attempt lasts no longer than attempt, and every other one can take twice as
// long as the one before, for a node that is slow. One that takes it is enough
// for the transaction to get into a block, but one that lies can say that it
// took it and keep it. So neither a request that gets lost nor a short failure
// of the others must count, and no other answer is left out.
func (q quorum) broadcast(ctx context.Context, tx *types.Transaction, patience, attempt time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	return distinct(q.each(ctx, func(ctx context.Context, e *endpoint) (last error) {
		for limit := attempt; ; limit *= 2 {
			_, err := ask(ctx, e, func(ctx context.Context) (struct{}, error) {
				ctx, cancel := context.WithTimeout(ctx, limit)
				defer cancel()
				return struct{}{}, e.eth.SendTransaction(ctx, tx)
			})
			switch text := answer(err); {
			case err == nil, strings.Contains(text, "already known"), strings.Contains(text, "alreadyknown"), strings.HasPrefix(text, "known transaction"):
				return nil // nodes share transactions, so another one can be faster
			case strings.Contains(text, "nonce too low"):
				return err // this one or another one is in a block already
			case last == nil || text != "":
				last = err // what the node said is more than that a later attempt timed out
			}
			select {
			case <-ctx.Done():
				return last
			case <-time.After(attempt / 3):
			}
		}
	}))
}

// answer returns the text of the error that a node answered with, in lower
// case, or nothing if err is another one. The protocol has no codes for what
// broadcast looks for. A text that it does not know gives a warning.
func answer(err error) string {
	var said rpc.Error
	if !errors.As(err, &said) {
		return ""
	}
	return strings.ToLower(said.Error())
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
