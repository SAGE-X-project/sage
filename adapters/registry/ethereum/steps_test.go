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
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/gas"
	"github.com/sage-x-project/sage/core/clock"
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
		var estimated int
		n.edit(func(n *node) { estimated = len(n.account.estimated) })
		if estimated+n.got() != 0 {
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
		"committed 55 minutes ago":        {55 * time.Minute, func(own common.Hash) commitment { return commitment{hash: own} }, stake, nil},
		"registered already":              {2 * time.Hour, func(own common.Hash) commitment { return commitment{hash: own, revealed: true} }, nil, nil},
		"another one is open":             {55 * time.Minute, func(common.Hash) commitment { return other }, stake, nil},
		"expired":                         {55*time.Minute + time.Second, func(own common.Hash) commitment { return commitment{hash: own} }, stake, new(big.Int)},
		"another one expired":             {55*time.Minute + time.Second, func(common.Hash) commitment { return other }, stake, new(big.Int)},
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
		"after the reserve": {55*time.Minute + time.Second, nil, ErrStep, Closing},
		"after an hour":     {time.Hour, nil, ErrStep, Closing}, // the registry still takes it
		"over an hour":      {time.Hour + time.Second, nil, ErrStep, Expired},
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
		if timed := c.stage != NotCommitted && c.stage != Registered; timed != p.From.Equal(made.Add(time.Minute)) || timed != p.Until.Equal(made.Add(55*time.Minute)) || timed != p.End.Equal(made.Add(time.Hour)) {
			t.Errorf("%s: from %s until %s, end %s", name, p.From, p.Until, p.End)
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
		for _, n := range nodes {
			n.account.committed = commitment{}
		}
		if _, err := r.Commit(t.Context(), a, gwei(1e7)); !errors.Is(err, ErrDisagreement) {
			t.Errorf("Commit, node %d lies about what is paid: %v", liar, err)
		}
		nodes[liar].account.stake = big.NewInt(1)
		if stake, err := r.Stake(t.Context()); !errors.Is(err, ErrDisagreement) {
			t.Errorf("Stake, node %d lies: %v, %v", liar, stake, err)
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
		n.blocks[8].amsterdam, o.blocks[8].amsterdam = amsterdam, amsterdam
		r := newRegistrar(t, n, o)
		a := apply(t, r)
		need := new(big.Int).Mul(new(big.Int).SetUint64(margin(gas.Register(a.params(), amsterdam), amsterdam)), price)
		less := new(big.Int).Sub(need, big.NewInt(1))
		first := new(big.Int).Mul(big.NewInt(120_000), price) // what Commit may cost
		stake := gwei(1e7)
		for name, c := range map[string]struct {
			fee, left *big.Int // the limit, and the balance without the stake
			blockGas  uint64
			want      error
		}{
			"enough":            {need, need, margin(gas.Register(a.params(), amsterdam), amsterdam), nil},
			"fee over limit":    {less, need, 60_000_000, ErrFee},
			"one wei short":     {need, less, 60_000_000, ErrFunds},
			"less than a stake": {need, new(big.Int).Neg(stake), 60_000_000, ErrFunds},
			"small blocks":      {need, need, margin(gas.Register(a.params(), amsterdam), amsterdam) - 1, ErrGas},
		} {
			for step, send := range map[string]func() (TxHash, error){
				"Commit":   func() (TxHash, error) { return r.Commit(t.Context(), a, stake) },
				"Register": func() (TxHash, error) { return r.Register(t.Context(), a) },
			} {
				balance := new(big.Int).Set(c.left)
				if step == "Commit" {
					balance.Add(balance, stake).Add(balance, first)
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
				if c.want == nil {
					continue
				}
				if step == "Register" || name != "one wei short" {
					quiet(t, step+", "+name, n, o)
				}
				if n.got()+o.got() != 0 {
					t.Errorf("%s, %s: sent", step, name)
				}
			}
		}
	}
}

func TestWithdraw(t *testing.T) {
	made := time.Unix(1, 0)
	for name, c := range map[string]struct {
		deposit   int64
		committed commitment
		want      error
	}{
		"nothing":                  {0, commitment{}, ErrStep},
		"registered":               {0, commitment{common.Hash{1}, made, true}, ErrStep},
		"a stake":                  {1, commitment{common.Hash{1}, made, false}, nil},
		"a stake after an earlier": {1, commitment{common.Hash{1}, made, true}, nil},
		"no stake":                 {0, commitment{common.Hash{1}, made, false}, nil},
	} {
		n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
		for _, n := range []*node{n, o} {
			n.account.deposit, n.account.committed = big.NewInt(c.deposit), c.committed
		}
		if h, err := newRegistrar(t, n, o).Withdraw(t.Context()); !errors.Is(err, c.want) || (h == TxHash{}) != (c.want != nil) {
			t.Errorf("%s: %s, %v", name, h, err)
		}
		if c.want != nil {
			quiet(t, name, n, o)
		} else if tx, args := n.input(t, "withdrawDeposit"); len(args) != 0 || tx.Value().Sign() != 0 {
			t.Errorf("%s: arguments %v, value %v", name, args, tx.Value())
		}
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
	c := registrarConfig(n, o)
	c.Fetch.Timeout = 300 * time.Millisecond
	r, err := NewRegistrar(c, signer(t, "account", crypto.NewSecp256k1Signer), gwei(1e7))
	if err != nil {
		t.Fatal(err)
	}
	n.hook = func(http.ResponseWriter, string) bool { time.Sleep(60 * time.Millisecond); return false }
	if h, err := deactivate(t, r); !errors.Is(err, context.DeadlineExceeded) || h != (TxHash{}) {
		t.Errorf("%s, %v", h, err)
	}
	n.edit(func(n *node) {
		n.hook = func(http.ResponseWriter, string) bool { time.Sleep(120 * time.Millisecond); return false }
	})
	if _, err := r.Stake(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Stake: %v", err)
	}
}

// stall makes a node keep the requests of one method open until the client
// gives up, as one does that wants to win time.
func (n *node) stall(method string) {
	n.stalled, n.stalls = method, time.Hour
}

// registering returns a Registrar whose next step is Register.
func registering(t *testing.T, timeout time.Duration, account crypto.Signer, nodes ...*node) (*Registrar, Application) {
	t.Helper()
	c := registrarConfig(nodes...)
	c.Fetch.Timeout = timeout
	r, err := NewRegistrar(c, account, gwei(1e9))
	if err != nil {
		t.Fatal(err)
	}
	r.patience = min(timeout, 200*time.Millisecond)
	a := apply(t, r)
	commit(t, a, 2*time.Minute, nodes...)
	return r, a
}

// Once a node has seen the DID, no node can keep Register from sending the
// transaction to the others: not by refusing, not by keeping a request open,
// and not by naming a gas limit; and also not when the other one is a few blocks
// behind at that moment.
func TestRegisterIsSent(t *testing.T) {
	const timeout = 2 * time.Second
	account := signer(t, "account", crypto.NewSecp256k1Signer)
	for name, c := range map[string]struct {
		change func(n *node)
		want   error // together with the hash
	}{
		"no lie":                  {func(*node) {}, nil},
		"refuses":                 {func(n *node) { n.account.revert = revert("Reveal too soon") }, ErrRefused},
		"fails":                   {func(n *node) { n.hook = rpcError("eth_estimateGas", "busy") }, nil},
		"does not answer":         {func(n *node) { n.stall("eth_estimateGas") }, nil},
		"asks for too much gas":   {func(n *node) { n.account.gas = 17_000_000 }, ErrRefused},
		"asks for too little gas": {func(n *node) { n.account.gas = 21_000 }, nil},
		"keeps the transaction":   {func(n *node) { n.stall("eth_sendRawTransaction") }, context.DeadlineExceeded},
	} {
		for i := range 4 {
			t.Run(fmt.Sprint(name, " ", i), func(t *testing.T) {
				t.Parallel()
				liar := i % 2
				nodes := []*node{newNode(t, oneAgent(t)), newNode(t, oneAgent(t))}
				r, a := registering(t, timeout, account, nodes...)
				nodes[liar].edit(c.change)
				if i > 1 {
					nodes[1-liar].account.behind, nodes[1-liar].account.revert = true, revert("Reveal too soon")
				}
				began := time.Now()
				h, err := r.Register(t.Context(), a)
				if h == (TxHash{}) || !errors.Is(err, c.want) {
					t.Errorf("%s, %v", h, err)
				}
				if took := time.Since(began); took > 2*timeout {
					t.Errorf("took %s", took)
				}
				tx, _ := nodes[1-liar].input(t, "registerAgentWithParams")
				if want := margin(gas.Register(a.params(), false), false); tx.Gas() != want {
					t.Errorf("gas limit %d, want %d", tx.Gas(), want)
				}
			})
		}
	}

	// A node that answers everything late uses up the time before the signature.
	// Then the others have not seen the DID either.
	for _, late := range []time.Duration{10, 25, 35, 40, 45, 50, 60} {
		n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
		r, a := registering(t, 500*time.Millisecond, account, n, o)
		o.edit(func(o *node) { o.late = late * time.Millisecond })
		if h, err := r.Register(t.Context(), a); h == (TxHash{}) {
			quiet(t, fmt.Sprintf("%d ms late, %v", late, err), n, o)
		} else if n.got() != 1 {
			t.Errorf("%d ms late: %s was not sent to the other node, %v", late, h, err)
		}
	}

	// A node cannot make the others wait for the transaction.
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	r, a := registering(t, 5*time.Second, account, n, o)
	n.edit(func(n *node) { n.stall("eth_estimateGas") })
	began := time.Now()
	if h, err := r.Register(t.Context(), a); err != nil || time.Since(began) > 3*time.Second {
		t.Errorf("a node that does not answer: %s, %v, after %s", h, err, time.Since(began))
	}

	// All the gas that the transaction can use is not too much.
	n, o = newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	r, a = registering(t, timeout, account, n, o)
	n.account.gas = margin(gas.Register(a.params(), false), false)
	if h, err := r.Register(t.Context(), a); h == (TxHash{}) || err != nil {
		t.Errorf("a node asks for all the gas: %s, %v", h, err)
	}

	// What all nodes say counts. Every reason is reported.
	n, o = newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	r, a = registering(t, timeout, account, n, o)
	n.account.revert, o.account.revert = revert("one"), revert("two")
	if h, err := r.Register(t.Context(), a); h != (TxHash{}) || !errors.Is(err, ErrRefused) ||
		!strings.Contains(err.Error(), "one") || !strings.Contains(err.Error(), "two") || n.got()+o.got() != 0 {
		t.Errorf("all nodes refuse: %s, %v", h, err)
	}
	for text, change := range map[string]func(*node){
		`: "one"`: func(n *node) { n.account.revert = revert("one") },
		": it needs more gas than any did before": func(n *node) { n.account.revert, n.account.gas = nil, 17_000_000 },
	} {
		change(n)
		change(o)
		if h, err := r.Register(t.Context(), a); h != (TxHash{}) || err == nil || err.Error() != ErrRefused.Error()+text {
			t.Errorf("all nodes say the same: %s, %v", h, err)
		}
	}
	if n.got()+o.got() != 0 {
		t.Error("sent although all nodes expect it to fail")
	}
}

// onSign calls f when it has signed.
type onSign struct {
	crypto.Signer
	f func()
}

func (s onSign) Sign(ctx context.Context, p crypto.Purpose, msg []byte) (crypto.Signature, error) {
	defer s.f()
	return s.Signer.Sign(ctx, p, msg)
}

// No node learns the application before the account has signed, and from then
// on the end of the context does not stop Register.
func TestRegisterSignsFirst(t *testing.T) {
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	account, signed := signer(t, "account", crypto.NewSecp256k1Signer), 0
	r, a := registering(t, time.Second, onSign{account, func() { signed++; quiet(t, "before the signature", n, o) }}, n, o)
	ctx, cancel := context.WithCancel(t.Context())
	n.hook = func(_ http.ResponseWriter, name string) bool {
		if name == "eth_estimateGas" {
			cancel()
			time.Sleep(50 * time.Millisecond)
		}
		return false
	}
	if h, err := r.Register(ctx, a); err != nil || h == (TxHash{}) || signed != 1 || o.got() != 1 {
		t.Errorf("%s, %v, %d signatures", h, err, signed)
	}

	// Whatever ends before that shows nothing.
	later := func(d time.Duration) func(*node) {
		return func(n *node) { n.blocks[8].time = n.blocks[8].time.Add(d) }
	}
	base := func(fee int64) func(*node) { return func(n *node) { n.account.base = gwei(fee) } }
	for name, c := range map[string]struct {
		during func(*node) // what happens on every node until the account has signed
		clock  time.Duration
		want   error
	}{
		"no new block":           {func(*node) {}, 2 * time.Minute, ErrStale},
		"a slow person":          {later(50 * time.Minute), 50 * time.Minute, nil},
		"too slow a person":      {later(54 * time.Minute), 54 * time.Minute, ErrStep},
		"too slow, clock behind": {later(54 * time.Minute), 0, ErrStep},
		"the fee rose":           {base(13), 0, nil}, // the transaction offers 21, for a base fee of 10
		"the fee rose more":      {base(14), 0, ErrChanged},
		"the fee fell":           {base(1), 0, nil},
		"another transaction":    {func(n *node) { n.account.pending++ }, 0, ErrPending},
		"one that is in a block": {func(n *node) { n.account.pending++; n.account.nonce++ }, 0, ErrChanged},
		"the balance is gone":    {func(n *node) { n.account.balance = new(big.Int) }, 0, ErrFunds},
		"other rules":            {func(n *node) { n.blocks[8].amsterdam = true }, 0, ErrChanged},
	} {
		n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
		var r *Registrar
		r, a := registering(t, time.Second, onSign{account, func() {
			n.edit(c.during)
			o.edit(c.during)
			r.reader.clock.(*clock.Fixed).Advance(c.clock)
		}}, n, o)
		h, err := r.Register(t.Context(), a)
		if !errors.Is(err, c.want) || (h == TxHash{}) != (c.want != nil) {
			t.Errorf("%s: %s, %v", name, h, err)
		}
		if c.want != nil {
			quiet(t, name, n, o)
		}
	}
	n, o = newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	ctx, cancel = context.WithCancel(t.Context())
	r, a = registering(t, time.Second, onSign{account, cancel}, n, o)
	if h, err := r.Register(ctx, a); h != (TxHash{}) || !errors.Is(err, context.Canceled) {
		t.Errorf("the caller gave up: %s, %v", h, err)
	}
	quiet(t, "the caller gave up", n, o)

	// The other steps do not go on after that either.
	n, o = newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	ctx, cancel = context.WithCancel(t.Context())
	r, _ = registering(t, time.Second, onSign{account, cancel}, n, o)
	if h, err := r.Deactivate(ctx, mustDID(t, testDID)); h != (TxHash{}) || !errors.Is(err, context.Canceled) {
		t.Errorf("the caller gave up Deactivate: %s, %v", h, err)
	}
}

// Register offers its transaction for most of the minute, longer than the
// others do.
func TestRegisterIsOfferedLonger(t *testing.T) {
	account := signer(t, "account", crypto.NewSecp256k1Signer)
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	r, a := registering(t, time.Second, account, n, o)
	r.patience = 500 * time.Millisecond
	var first time.Time
	n.hook = func(w http.ResponseWriter, method string) bool {
		if method != "eth_sendRawTransaction" {
			return false
		}
		if first.IsZero() {
			first = time.Now()
		}
		if time.Since(first) > 2*r.patience {
			return false
		}
		n.account.sent = nil // it did not take it
		return replyError(w, "too many requests")
	}
	if h, err := r.Register(t.Context(), a); h == (TxHash{}) || err != nil || n.got() != 1 {
		t.Errorf("%s, %v, sent %d", h, err, n.got())
	}
}

// What the nodes say against the transaction is asked at the block that they
// have after the signature. They may have forgotten the one before it.
func TestObjectionsAreForTheNewBlock(t *testing.T) {
	account := signer(t, "account", crypto.NewSecp256k1Signer)
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	r, a := registering(t, time.Second, onSign{account, func() {
		for _, n := range []*node{n, o} {
			n.edit(func(n *node) {
				n.blocks[8].hash = common.Hash{8, 8}
				n.account.revert = revert("Reveal too soon")
			})
		}
	}}, n, o)
	if h, err := r.Register(t.Context(), a); h != (TxHash{}) || !errors.Is(err, ErrRefused) {
		t.Errorf("%s, %v", h, err)
	}
}

// A node that offers an old block cannot make an expired commitment look open,
// or hide what the account has paid; and neither can all of them together.
func TestOldBlocks(t *testing.T) {
	calls := map[string]func(*Registrar, Application) error{
		"Progress": func(r *Registrar, a Application) error { _, err := r.Progress(t.Context(), a); return err },
		"Stake":    func(r *Registrar, _ Application) error { _, err := r.Stake(t.Context()); return err },
		"Register": func(r *Registrar, a Application) error { _, err := r.Register(t.Context(), a); return err },
		"Withdraw": func(r *Registrar, _ Application) error { _, err := r.Withdraw(t.Context()); return err },
	}
	for name, c := range map[string]struct {
		newest, clock time.Duration // after the block that is read
		want          error
	}{
		"two minutes behind the other node":   {2 * time.Minute, 0, nil},
		"longer behind the other node":        {2*time.Minute + time.Second, 0, ErrStale},
		"two minutes behind the clock":        {0, 2 * time.Minute, nil},
		"longer behind the clock":             {0, 2*time.Minute + time.Second, ErrStale},
		"the clock is behind the chain":       {0, -time.Hour, nil},
		"the clock hides it, a node does not": {time.Hour, 0, ErrStale},
	} {
		for liar := range 2 {
			for call, f := range calls {
				nodes := []*node{newNode(t, oneAgent(t)), newNode(t, oneAgent(t))}
				r, a := registering(t, time.Second, signer(t, "account", crypto.NewSecp256k1Signer), nodes...)
				read := nodes[0].blocks[8].time
				r.reader.clock = clock.NewFixed(read.Add(c.clock))
				if c.newest != 0 {
					other := nodes[1-liar]
					other.blocks = append(other.blocks, fakeBlock{hash: common.Hash{10}, base: gwei(10)})
					other.blocks[9].time = read.Add(c.newest)
				}
				if err := f(r, a); !errors.Is(err, c.want) {
					t.Errorf("%s, node %d, %s: %v", name, liar, call, err)
				}
				if c.want != nil {
					quiet(t, name, nodes...)
				}
			}
		}
	}
}

type noClock struct{}

func (noClock) Now() (time.Time, error) { return time.Time{}, errAny }

// Without a clock nobody knows how old the block is.
func TestClockFails(t *testing.T) {
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	r := newRegistrar(t, n, o)
	r.reader.clock = noClock{}
	if stake, err := r.Stake(t.Context()); err == nil || errors.Is(err, ErrStale) || stake != nil {
		t.Errorf("%v, %v", stake, err)
	}
}

// Without the balance for both steps the stake would be paid for nothing.
func TestCommitLeavesEnoughForRegister(t *testing.T) {
	stake := gwei(1e7)
	for short, want := range map[int64]error{0: nil, 1: ErrFunds} {
		n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
		r := newRegistrar(t, n, o)
		a := apply(t, r)
		both := new(big.Int).SetUint64(margin(gas.Register(a.params(), false), false) + 120_000)
		both.Mul(both, gwei(21)).Add(both, stake).Sub(both, big.NewInt(short))
		n.account.balance, o.account.balance = both, both
		if _, err := r.Commit(t.Context(), a, stake); !errors.Is(err, want) {
			t.Errorf("%d wei short: %v", short, err)
		}
	}
}

// What an application contains stays out of logs until it is registered.
func TestApplicationsPrintNoSecret(t *testing.T) {
	a := apply(t, newRegistrar(t, newNode(t, oneAgent(t)), newNode(t, oneAgent(t))))
	var log strings.Builder
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "a", a, "p", &a)
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "a", a, "p", &a)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		fmt.Fprintf(&log, verb+verb+verb+"\n", a, &a, struct{ A Application }{a})
	}
	text := strings.ToLower(log.String())
	salt := fmt.Sprintf("%v", a.Salt[:4])
	for _, secret := range []string{"new-agent", hex.EncodeToString(a.Salt[:4]), strings.Trim(salt, "[]"), base64.StdEncoding.EncodeToString(a.Salt)[:8]} {
		if strings.Contains(text, strings.ToLower(secret)) {
			t.Errorf("%q in the output", secret)
		}
	}
	if !strings.Contains(text, strings.ToLower(a.Owner)) {
		t.Error("the output does not say whose application it is")
	}
}

// Every byte of the salt is random, so that no node can test a guess of the DID.
func TestSalt(t *testing.T) {
	r := newRegistrar(t, newNode(t, oneAgent(t)), newNode(t, oneAgent(t)))
	var seen [saltBytes]map[byte]bool
	for range 16 {
		for i, b := range apply(t, r).Salt {
			if seen[i] == nil {
				seen[i] = map[byte]bool{}
			}
			seen[i][b] = true
		}
	}
	for i, values := range seen {
		if len(values) < 4 {
			t.Errorf("byte %d has %d values in 16 salts", i, len(values))
		}
	}
}

// A call that waits for the signature of another one ends with its context.
func TestWaitingCallEnds(t *testing.T) {
	account := slow{signer(t, "account", crypto.NewSecp256k1Signer), make(chan struct{}, 2), make(chan struct{})}
	r, err := NewRegistrar(registrarConfig(newNode(t, oneAgent(t)), newNode(t, oneAgent(t))), account, gwei(1e7))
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
