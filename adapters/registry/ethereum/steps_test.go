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
	"math/big"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/gas"
	"github.com/sage-x-project/sage/core/crypto"
)

// commit makes the nodes report a commitment to a that is as old as age in the
// block that a Registrar reads.
func commit(t testing.TB, a Application, age time.Duration, nodes ...*node) {
	t.Helper()
	hash, err := a.commitment()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		n.edit(func(n *node) {
			n.account.committed = commitment{hash: hash, made: n.blocks[8].time.Add(-age)}
			n.account.deposit = n.account.stake
		})
	}
}

// quiet fails the test when a node was asked for an estimate or got a
// transaction, which would tell it what the application contains.
func quiet(t *testing.T, name string, nodes ...*node) {
	t.Helper()
	for i, n := range nodes {
		if len(n.account.estimated)+len(n.account.sent) != 0 {
			t.Errorf("%s: node %d learned the transaction", name, i)
		}
	}
}

func TestCommitPaysOnce(t *testing.T) {
	stake := gwei(1e7)
	other := commitment{hash: common.Hash{1}}
	for name, c := range map[string]struct {
		age       time.Duration
		committed func(own common.Hash) commitment
		deposit   *big.Int
		pays      *big.Int // nil: refused
	}{
		"first":                           {0, nil, nil, stake},
		"after another registration":      {time.Minute, func(common.Hash) commitment { return commitment{hash: other.hash, revealed: true} }, nil, stake},
		"committed already":               {time.Minute, func(own common.Hash) commitment { return commitment{hash: own} }, stake, nil},
		"committed an hour ago":           {time.Hour, func(own common.Hash) commitment { return commitment{hash: own} }, stake, nil},
		"registered already":              {2 * time.Hour, func(own common.Hash) commitment { return commitment{hash: own, revealed: true} }, nil, nil},
		"another one is open":             {time.Hour, func(common.Hash) commitment { return other }, stake, nil},
		"expired":                         {time.Hour + time.Second, func(own common.Hash) commitment { return commitment{hash: own} }, stake, new(big.Int)},
		"another one expired":             {time.Hour + time.Second, func(common.Hash) commitment { return other }, stake, new(big.Int)},
		"expired, the stake went up":      {2 * time.Hour, func(own common.Hash) commitment { return commitment{hash: own} }, gwei(4e6), gwei(6e6)},
		"expired, the stake went down":    {2 * time.Hour, func(own common.Hash) commitment { return commitment{hash: own} }, gwei(2e7), new(big.Int)},
		"expired, the stake was returned": {2 * time.Hour, func(common.Hash) commitment { return commitment{} }, nil, stake},
	} {
		n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
		r := newRegistrar(t, n, o)
		a := apply(t, r)
		own, err := a.commitment()
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range []*node{n, o} {
			if c.committed != nil {
				n.account.committed = c.committed(own)
				n.account.committed.made = n.blocks[8].time.Add(-c.age)
			}
			if c.deposit != nil {
				n.account.deposit = c.deposit
			}
		}
		_, err = r.Commit(t.Context(), a, stake)
		if c.pays == nil {
			if !errors.Is(err, ErrStep) {
				t.Errorf("%s: %v", name, err)
			}
			quiet(t, name, n, o)
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if tx, args := n.input(t, "commitRegistration"); tx.Value().Cmp(c.pays) != 0 || args[0] != [32]byte(own) {
			t.Errorf("%s: pays %v for %x", name, tx.Value(), args[0])
		}
	}
}

func TestRegisterNeedsItsCommitment(t *testing.T) {
	for name, c := range map[string]struct {
		age    time.Duration
		change func(*commitment)
		want   error
		stage  Stage
	}{
		"none":              {time.Minute, func(c *commitment) { *c = commitment{} }, ErrStep, NotCommitted},
		"another one":       {time.Minute, func(c *commitment) { c.hash[0] ^= 1 }, ErrStep, NotCommitted},
		"registered":        {time.Minute, func(c *commitment) { c.revealed = true }, ErrStep, Registered},
		"too early":         {time.Minute - time.Second, nil, ErrStep, Committed},
		"after a minute":    {time.Minute, nil, nil, Committed},
		"after 55 minutes":  {55 * time.Minute, nil, nil, Committed},
		"nearly an hour":    {55*time.Minute + time.Second, nil, ErrStep, Expired},
		"after a long time": {48 * time.Hour, nil, ErrStep, Expired},
	} {
		n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
		r := newRegistrar(t, n, o)
		a := apply(t, r)
		commit(t, a, c.age, n, o)
		for _, n := range []*node{n, o} {
			if c.change != nil {
				c.change(&n.account.committed)
			}
		}
		p, err := r.Progress(t.Context(), a)
		if err != nil || p.Stage != c.stage {
			t.Errorf("%s: stage %d, %v", name, p.Stage, err)
		}
		made := n.account.committed.made
		if timed := c.stage == Committed || c.stage == Expired; timed != p.From.Equal(made.Add(time.Minute)) || timed != p.Until.Equal(made.Add(55*time.Minute)) {
			t.Errorf("%s: from %s until %s", name, p.From, p.Until)
		}
		quiet(t, name, n, o)
		if _, err := r.Register(t.Context(), a); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if c.want != nil {
			quiet(t, name, n, o)
		}
		for _, name := range append(n.seen(), o.seen()...) {
			if name == "didToAgentId" || name == "getAgentByDID" {
				t.Errorf("%s names the DID", name)
			}
		}
	}
}

// Both nodes are asked for the commitment, so one of them can neither make the
// account pay twice nor make it show an application that is not protected.
func TestCommitmentIsReadFromAllNodes(t *testing.T) {
	for liar := range 2 {
		nodes := []*node{newNode(t, oneAgent(t)), newNode(t, oneAgent(t))}
		r := newRegistrar(t, nodes...)
		a := apply(t, r)
		commit(t, a, 2*time.Minute, nodes...)
		nodes[liar].account.committed = commitment{}
		if _, err := r.Commit(t.Context(), a, gwei(1e7)); !errors.Is(err, ErrDisagreement) {
			t.Errorf("Commit, node %d lies: %v", liar, err)
		}
		if _, err := r.Register(t.Context(), a); !errors.Is(err, ErrDisagreement) {
			t.Errorf("Register, node %d lies: %v", liar, err)
		}
		nodes[liar].account.committed, nodes[liar].account.deposit = nodes[1-liar].account.committed, new(big.Int)
		if _, err := r.Withdraw(t.Context()); !errors.Is(err, ErrDisagreement) {
			t.Errorf("Withdraw, node %d lies: %v", liar, err)
		}
		quiet(t, "a lie", nodes...)
	}
}

// What Register needs is settled before a node learns the application, and
// before the stake is paid.
func TestRegisterIsAffordable(t *testing.T) {
	price := gwei(21)
	for _, amsterdam := range []bool{false, true} {
		n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
		o.account.amsterdam = amsterdam // one node that says so is enough
		r := newRegistrar(t, n, o)
		a := apply(t, r)
		need := new(big.Int).Mul(new(big.Int).SetUint64(margin(gas.Register(a.params(), amsterdam))), price)
		less := new(big.Int).Sub(need, big.NewInt(1))
		stake := gwei(1e7)
		for name, c := range map[string]struct {
			fee, left *big.Int // the limit, and the balance without the stake
			blockGas  uint64
			want      error
		}{
			"enough":            {need, need, margin(gas.Register(a.params(), amsterdam)), nil},
			"fee over limit":    {less, need, 60_000_000, ErrFee},
			"one wei short":     {need, less, 60_000_000, ErrFunds},
			"nothing left":      {need, new(big.Int), 60_000_000, ErrFunds},
			"less than a stake": {need, new(big.Int).Neg(stake), 60_000_000, ErrFunds},
			"small blocks":      {need, need, margin(gas.Register(a.params(), amsterdam)) - 1, ErrGas},
		} {
			for step, send := range map[string]func() (TxHash, error){
				"Commit":   func() (TxHash, error) { return r.Commit(t.Context(), a, stake) },
				"Register": func() (TxHash, error) { return r.Register(t.Context(), a) },
			} {
				balance := new(big.Int).Set(c.left)
				if step == "Commit" {
					balance.Add(balance, stake)
				}
				if balance.Sign() < 0 {
					continue
				}
				commit(t, a, 2*time.Minute, n, o)
				for _, n := range []*node{n, o} {
					n.edit(func(n *node) {
						n.account.sent, n.account.estimated = nil, nil
						n.account.balance, n.account.blockGas = balance, 60_000_000
						if step == "Commit" {
							n.account.committed, n.account.deposit = commitment{}, new(big.Int)
						}
					})
				}
				o.edit(func(o *node) { o.account.blockGas = c.blockGas })
				r.maxFee = c.fee
				if _, err := send(); !errors.Is(err, c.want) {
					t.Errorf("amsterdam %v, %s, %s: %v", amsterdam, step, name, err)
				}
				if c.want != nil {
					quiet(t, step+", "+name, n, o)
				}
			}
		}
	}
}

func TestWithdraw(t *testing.T) {
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	r := newRegistrar(t, n, o)
	if _, err := r.Withdraw(t.Context()); !errors.Is(err, ErrStep) {
		t.Errorf("nothing to withdraw: %v", err)
	}
	quiet(t, "nothing to withdraw", n, o)
	n.account.deposit, o.account.deposit = big.NewInt(1), big.NewInt(1)
	if _, err := r.Withdraw(t.Context()); err != nil {
		t.Fatal(err)
	}
	if tx, args := n.input(t, "withdrawDeposit"); len(args) != 0 || tx.Value().Sign() != 0 {
		t.Errorf("arguments %v, value %v", args, tx.Value())
	}
}

func TestUnreadableCommitment(t *testing.T) {
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	r := newRegistrar(t, n, o)
	a := apply(t, r)
	for _, n := range []*node{n, o} {
		n.account.committed.made = time.Unix(maxUnix+1, 0)
	}
	if _, err := r.Progress(t.Context(), a); !errors.Is(err, ErrRecord) {
		t.Errorf("a commitment after the year 9999: %v", err)
	}
	n, o = newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	r = newRegistrar(t, n, o)
	for _, n := range []*node{n, o} {
		n.blocks[8].time = time.Unix(maxUnix+1, 0)
	}
	_, err1 := r.Progress(t.Context(), a)
	_, err2 := r.Commit(t.Context(), a, new(big.Int))
	_, err3 := r.Register(t.Context(), a)
	for i, err := range []error{err1, err2, err3} {
		if !errors.Is(err, ErrRecord) {
			t.Errorf("a block after the year 9999, call %d: %v", i, err)
		}
	}
}

type contextKey struct{}

// watched records the context of the last signature.
type watched struct {
	crypto.Signer
	seen *any
}

func (w watched) Sign(ctx context.Context, p crypto.Purpose, msg []byte) (crypto.Signature, error) {
	*w.seen = ctx.Value(contextKey{})
	return w.Signer.Sign(ctx, p, msg)
}

func TestSignersGetTheContext(t *testing.T) {
	r := newRegistrar(t, newNode(t, oneAgent(t)), newNode(t, oneAgent(t)))
	ctx := context.WithValue(t.Context(), contextKey{}, "mine")
	var seen any
	s := watched{signer(t, "added", crypto.NewSecp256k1Signer), &seen}
	g := registration(t)
	g.Keys = []crypto.Signer{s}
	if _, err := r.Apply(ctx, g); err != nil || seen != "mine" {
		t.Errorf("Apply: %v, %v", seen, err)
	}
	seen = nil
	if _, err := r.AddKey(ctx, mustDID(t, testDID), s); err != nil || seen != "mine" {
		t.Errorf("AddKey: %v, %v", seen, err)
	}
}

// All requests before the signature share one time limit.
func TestTimeLimit(t *testing.T) {
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	c := testConfig(n, o)
	c.Fetch.Timeout = 300 * time.Millisecond
	r, err := NewRegistrar(c, signer(t, "account", crypto.NewSecp256k1Signer), gwei(1e7))
	if err != nil {
		t.Fatal(err)
	}
	n.hook = func(http.ResponseWriter, string) bool { time.Sleep(60 * time.Millisecond); return false }
	if h, err := deactivate(t, r); !errors.Is(err, context.DeadlineExceeded) || h != (TxHash{}) {
		t.Errorf("%s, %v", h, err)
	}
}

// A call that waits for the signature of another one ends with its context.
func TestWaitingCallEnds(t *testing.T) {
	account := slow{signer(t, "account", crypto.NewSecp256k1Signer), make(chan struct{}, 2), make(chan struct{})}
	r, err := NewRegistrar(testConfig(newNode(t, oneAgent(t)), newNode(t, oneAgent(t))), account, gwei(1e7))
	if err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() { _, err := deactivate(t, r); first <- err }()
	<-account.asked
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := r.Deactivate(ctx, mustDID(t, testDID)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the second call: %v", err)
	}
	close(account.release)
	if err := <-first; err != nil {
		t.Errorf("the first call: %v", err)
	}
}

// The constructors start nothing (W-044); go-ethereum would for a connection
// that is not plain HTTP. Another test's server can end meanwhile, so only a
// higher number counts.
func TestConstructorsStartNothing(t *testing.T) {
	cfg, account := testConfig(newNode(t, oneAgent(t)), newNode(t, oneAgent(t))), signer(t, "account", crypto.NewSecp256k1Signer)
	before := runtime.NumGoroutine()
	for range 20 {
		if _, err := NewResolver(cfg); err != nil {
			t.Fatal(err)
		}
		if _, err := NewRegistrar(cfg, account, gwei(1e7)); err != nil {
			t.Fatal(err)
		}
	}
	if after := runtime.NumGoroutine(); after >= before+20 {
		t.Errorf("%d goroutines before, %d after", before, after)
	}
}
