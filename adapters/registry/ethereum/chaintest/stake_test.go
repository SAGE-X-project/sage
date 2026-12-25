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
package chaintest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	geth "github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/agentcardregistry"
	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/gas"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
)

func (c *chain) balance() *big.Int {
	c.t.Helper()
	b, err := c.backend.Client().BalanceAt(c.t.Context(), c.address, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	return b
}

// moved returns what the account paid since before, without the fees, which
// are far below a tenth of the stake here.
func (c *chain) moved(before, stake *big.Int) string {
	c.t.Helper()
	paid := new(big.Int).Sub(before, c.balance())
	paid.Mul(paid, big.NewInt(10)).Add(paid, new(big.Int).Div(stake, big.NewInt(2))).Div(paid, stake)
	switch tenths := paid.Int64(); {
	case tenths >= 10 && tenths <= 11:
		return "paid"
	case tenths >= 0 && tenths <= 1:
		return "nothing"
	case tenths <= -9:
		return "returned"
	default:
		return fmt.Sprint(tenths)
	}
}

// The stake is paid once, comes back before the registration and at the end,
// and an agent that is closed stays closed.
func TestStake(t *testing.T) {
	c := newChain(t)
	ctx, d, w := t.Context(), parse(t, c.didString()), c.registrar()
	stake, err := w.Stake(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reg := registration(d, signer(t, "ed25519", crypto.NewEd25519Signer))
	send := func(name, moves string, step func(context.Context) (ethereum.TxHash, error)) {
		t.Helper()
		before := c.balance()
		h, err := step(ctx)
		c.settle(w, h, err)
		if got := c.moved(before, stake); got != moves {
			t.Errorf("%s: %s, want %s", name, got, moves)
		}
	}
	stage := func(a ethereum.Application, want ethereum.Stage) {
		t.Helper()
		if p, err := w.Progress(ctx, a); err != nil || p.Stage != want {
			t.Errorf("stage %d, want %d, %v", p.Stage, want, err)
		}
	}

	before := c.balance()
	a := c.commit(w, reg)
	if got := c.moved(before, stake); got != "paid" {
		t.Errorf("commitment: %s", got)
	}
	stage(a, ethereum.Committed)
	if _, err := w.Commit(ctx, a, stake); !errors.Is(err, ethereum.ErrStep) {
		t.Errorf("committed twice: %v", err)
	}
	send("withdrawal", "returned", w.Withdraw)
	stage(a, ethereum.NotCommitted)

	again := func(ctx context.Context) (ethereum.TxHash, error) { return w.Commit(ctx, a, stake) }
	send("commitment after the withdrawal", "paid", again)
	c.pass(time.Hour + time.Minute)
	stage(a, ethereum.Expired)
	if _, err := w.Register(ctx, a); !errors.Is(err, ethereum.ErrStep) {
		t.Errorf("registered too late: %v", err)
	}
	send("commitment after the first one expired", "nothing", again)

	// The end of the time that the Registrar gives.
	p, err := w.Progress(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	c.pass(time.Duration(p.Until.Unix()-int64(c.head().Time)-2) * time.Second)
	send("registration", "nothing", func(ctx context.Context) (ethereum.TxHash, error) { return w.Register(ctx, a) })
	stage(a, ethereum.Registered)
	if _, err := w.Commit(ctx, a, stake); !errors.Is(err, ethereum.ErrStep) {
		t.Errorf("committed after the registration: %v", err)
	}
	c.pass(2 * time.Hour)
	send("activation", "nothing", func(ctx context.Context) (ethereum.TxHash, error) { return w.Activate(ctx, d) })
	if _, err := w.Close(ctx, d); !errors.Is(err, ethereum.ErrRefused) {
		t.Errorf("an active agent was closed: %v", err)
	}
	send("deactivation", "nothing", func(ctx context.Context) (ethereum.TxHash, error) { return w.Deactivate(ctx, d) })
	if _, err := w.Close(ctx, d); !errors.Is(err, ethereum.ErrRefused) {
		t.Errorf("closed within 30 days: %v", err)
	}
	c.pass(30 * 24 * time.Hour)
	send("deactivation after 30 days", "nothing", func(ctx context.Context) (ethereum.TxHash, error) { return w.Deactivate(ctx, d) })
	send("activation after 30 days", "nothing", func(ctx context.Context) (ethereum.TxHash, error) { return w.Activate(ctx, d) })
	send("deactivation before the end", "nothing", func(ctx context.Context) (ethereum.TxHash, error) { return w.Deactivate(ctx, d) })
	send("end", "returned", func(ctx context.Context) (ethereum.TxHash, error) { return w.Close(ctx, d) })
	for name, step := range map[string]func(context.Context, did.DID) (ethereum.TxHash, error){
		"activated": w.Activate, "closed": w.Close,
		"updated": func(ctx context.Context, d did.DID) (ethereum.TxHash, error) {
			return w.Update(ctx, d, "https://a", nil)
		},
		"given a key": func(ctx context.Context, d did.DID) (ethereum.TxHash, error) {
			return w.AddKey(ctx, d, signer(t, "late", crypto.NewEd25519Signer))
		},
	} {
		if _, err := step(ctx, d); !errors.Is(err, ethereum.ErrRefused) {
			t.Errorf("%s after the end: %v", name, err)
		}
	}

	// Nobody gets the DID or the key again, and the stake for the attempt
	// comes back.
	taken := registration(d, signer(t, "other", crypto.NewEd25519Signer))
	reused := registration(parse(t, "did:sage:ethereum:other"), signer(t, "ed25519", crypto.NewEd25519Signer))
	for name, reg := range map[string]ethereum.Registration{"DID": taken, "key": reused} {
		a := c.commit(w, reg)
		c.pass(time.Minute)
		if _, err := w.Register(ctx, a); !errors.Is(err, ethereum.ErrRefused) {
			t.Errorf("the %s of a closed agent was registered again: %v", name, err)
		}
		send("withdrawal", "returned", w.Withdraw)
	}
}

// Where the registry asks for no stake, an open commitment still ends with
// Withdraw, so that another application can take its place.
func TestWithdrawWithoutAStake(t *testing.T) {
	c := newChain(t)
	w := c.registrar()
	c.mine(c.bound.SetRegistrationStake(c.opts(), new(big.Int)))
	c.backend.Commit() // a Registrar reads the block before the latest one
	c.commit(w, registration(parse(t, "did:sage:ethereum:first"), signer(t, "first", crypto.NewEd25519Signer)))
	h, err := w.Withdraw(t.Context())
	c.settle(w, h, err)
	if _, err := w.Withdraw(t.Context()); !errors.Is(err, ethereum.ErrStep) {
		t.Errorf("withdrawn twice: %v", err)
	}
	second := parse(t, "did:sage:ethereum:second")
	c.register(w, registration(second, signer(t, "second", crypto.NewEd25519Signer)))
	if _, err := w.Withdraw(t.Context()); !errors.Is(err, ethereum.ErrStep) {
		t.Errorf("withdrawn after the registration: %v", err)
	}
}

// A node that learns the DID from Register cannot stop the registration to win
// the time that it needs to register the DID itself.
func TestOneNodeCannotStopARegistration(t *testing.T) {
	c := newChain(t)
	honest := c.serve()
	w, ctx := c.registrarWith(honest), t.Context()
	for name, l := range map[string]struct {
		lie  map[string]map[string]any
		says string // in the warning
	}{
		"refuses":                 {refuse("eth_estimateGas", "Reveal too soon"), "Reveal too soon"},
		"asks for too much gas":   {map[string]map[string]any{"eth_estimateGas": {"result": "0x1036640"}}, "more gas"}, // 17 million
		"asks for too little gas": {map[string]map[string]any{"eth_estimateGas": {"result": "0x5208"}}, ""},
	} {
		s := signer(t, name, crypto.NewEd25519Signer)
		a := c.commit(w, registration(parse(t, "did:sage:ethereum:"+strings.ReplaceAll(name, " ", "-")), s))
		c.pass(time.Minute)
		h, err := c.registrarWith(honest, c.serveExcept(l.lie)).Register(ctx, a)
		if warns := l.says != ""; warns != errors.Is(err, ethereum.ErrRefused) || warns && !strings.Contains(err.Error(), l.says) {
			t.Errorf("%s: %v", name, err)
		}
		c.settle(w, h, nil)
		if p, err := w.Progress(ctx, a); err != nil || p.Stage != ethereum.Registered {
			t.Errorf("%s: %+v, %v", name, p, err)
		}
	}
}

// A node that offers a block from before the end of a commitment cannot make
// the account send a registration that comes too late.
func TestOneNodeHidesTheEndOfACommitment(t *testing.T) {
	c := newChain(t)
	honest := c.serve()
	w, ctx := c.registrarWith(honest), t.Context()
	a := c.commit(w, registration(parse(t, "did:sage:ethereum:late"), signer(t, "late", crypto.NewEd25519Signer)))
	c.pass(50 * time.Minute)
	old := map[string]map[string]any{"eth_blockNumber": {"result": hexutil.EncodeUint64(c.head().Number.Uint64())}}
	c.pass(20 * time.Minute)
	if p, err := w.Progress(ctx, a); err != nil || p.Stage != ethereum.Expired {
		t.Errorf("%+v, %v", p, err)
	}
	liar := c.registrarWith(honest, c.serveExcept(old))
	if p, err := liar.Progress(ctx, a); !errors.Is(err, ethereum.ErrStale) {
		t.Errorf("Progress: %+v, %v", p, err)
	}
	if h, err := liar.Register(ctx, a); !errors.Is(err, ethereum.ErrStale) || h != (ethereum.TxHash{}) {
		t.Errorf("Register: %s, %v", h, err)
	}
}

// A node holds back the transaction of Register. As long as Progress does not
// say Expired, the agent can still get registered, and after that it cannot.
func TestRegistrationArrivesLate(t *testing.T) {
	for name, o := range map[string]struct {
		age   time.Duration // of the commitment when the transaction arrives
		stage ethereum.Stage
		want  error
	}{
		"in the last minute": {59*time.Minute + 30*time.Second, ethereum.Closing, nil},
		"after an hour":      {time.Hour + 10*time.Second, ethereum.Expired, ethereum.ErrRefused},
	} {
		t.Run(name, func(t *testing.T) {
			c := newChain(t)
			w, ctx := c.registrar(), t.Context()
			a := c.commit(w, registration(parse(t, "did:sage:ethereum:late"), signer(t, "late", crypto.NewEd25519Signer)))
			p, err := w.Progress(ctx, a)
			if err != nil {
				t.Fatal(err)
			}
			c.pass(50 * time.Minute)
			var held []any
			h, err := c.registrarWith(c.serveHolding(&held)).Register(ctx, a)
			if err != nil || len(held) != 1 {
				t.Fatalf("%s, %v, %d parameters", h, err, len(held))
			}
			made := p.End.Add(-time.Hour)
			c.pass(made.Add(o.age).Sub(time.Unix(int64(c.head().Time), 0)))
			if p, err := w.Progress(ctx, a); err != nil || p.Stage != o.stage {
				t.Errorf("%+v, %v", p, err)
			}
			if err := c.node.CallContext(ctx, nil, "eth_sendRawTransaction", held...); err != nil {
				t.Fatal(err)
			}
			c.backend.Commit()
			c.backend.Commit()
			if err := w.Wait(ctx, h); !errors.Is(err, o.want) {
				t.Errorf("Wait: %v", err)
			}
		})
	}
}

// serveHolding is serve, but says that it takes a transaction and only keeps its
// parameters.
func (c *chain) serveHolding(held *[]any) string {
	c.t.Helper()
	url := c.serve()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params []any           `json:"params"`
		}
		if err == nil {
			err = json.Unmarshal(raw, &req)
		}
		if err == nil && req.Method == "eth_sendRawTransaction" {
			*held = req.Params
			tx := new(types.Transaction)
			if err = tx.UnmarshalBinary(common.FromHex(fmt.Sprint(req.Params...))); err == nil {
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": tx.Hash()})
				return
			}
		}
		var reply *http.Response
		if err == nil {
			reply, err = http.Post(url, "application/json", bytes.NewReader(raw)) // #nosec G107 -- the server above
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = reply.Body.Close() }()
		w.WriteHeader(reply.StatusCode)
		_, _ = io.Copy(w, reply.Body)
	}))
	c.t.Cleanup(server.Close)
	return server.URL
}

// costlySigner returns a secp256k1 key whose proof of possession for d ends with
// 1. This byte has a word of the storage for itself, and a 0 needs none.
func costlySigner(t *testing.T, label, d string) crypto.Signer {
	t.Helper()
	for i := 0; ; i++ {
		s := signer(t, fmt.Sprint(label, "-", i), crypto.NewSecp256k1Signer)
		proof, err := crypto.SignPoP(t.Context(), s, d, s.Public().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if b := proof.Bytes(); b[len(b)-1] == 1 {
			return s
		}
	}
}

// The bound for the gas of a registration holds, and is not so high that a
// Registrar asks for much more than the account needs.
func TestGasOfARegistration(t *testing.T) {
	contract, err := agentcardregistry.AgentCardRegistryMetaData.GetAbi()
	if err != nil {
		t.Fatal(err)
	}
	type shape struct {
		ed25519, secp256k1                       int
		kem                                      bool
		did, name, description, endpoint, skills int
	}
	small := []shape{
		{1, 0, false, 32, 0, 0, 0, 0},
		{0, 1, false, 32, 0, 0, 0, 0},
		{0, 1, true, 60, 31, 33, 64, 20},
		{9, 0, true, 256, 256, 0, 64, 512},
		{0, 10, false, 256, 1, 1, 1, 9},
		{0, 1, false, 256, 192, 416, 32, 32},
		{0, 10, false, 64, 32, 64, 64, 64},
		{0, 4, false, 64, 32, 32, 32, 32},
		{1, 0, true, 32, 32, 32, 32, 32},
	}
	// Larger ones need more than a block has under the rules of Amsterdam, or
	// more than go-ethereum lets an estimate use.
	large := []shape{
		{10, 0, false, 256, 256, 4096, 2048, 0},
		{0, 9, true, 256, 256, 4096, 2048, 512},
		{1, 0, false, 64, 32, 1024, 256, 16384},
	}
	for name, amsterdam := range map[string]bool{"Osaka": false, "Amsterdam": true} {
		t.Run(name, func(t *testing.T) {
			c := newChainAt(t, amsterdam)
			w := c.registrar()
			shapes := small
			if !amsterdam {
				shapes = append(shapes, large...)
			}
			for i, s := range shapes {
				id := fmt.Sprintf("did:sage:ethereum:%d-", i)
				id += strings.Repeat("~", s.did-len(id)) // the character that costs the most
				reg := ethereum.Registration{
					DID: parse(t, id), Name: strings.Repeat("n", s.name),
					Description: strings.Repeat("d", s.description), Endpoint: strings.Repeat("e", s.endpoint),
				}
				if s.skills > 0 {
					reg.Capabilities = []byte(`{"a":"` + strings.Repeat("c", s.skills-8) + `"}`)
				}
				for k := range s.ed25519 {
					reg.Keys = append(reg.Keys, signer(t, fmt.Sprint("ed", i, k), crypto.NewEd25519Signer))
				}
				for k := range s.secp256k1 {
					reg.Keys = append(reg.Keys, costlySigner(t, fmt.Sprint("k1", i, k), id))
				}
				if s.kem {
					reg.KEMKey = kemKey(t, byte(20+i))
				}
				a := c.commit(w, reg)
				c.pass(time.Minute)
				p := agentcardregistry.AgentCardStorageRegistrationParams{
					Did: a.DID, Name: a.Name, Description: a.Description, Endpoint: a.Endpoint,
					Capabilities: a.Capabilities, Salt: [32]byte(a.Salt),
				}
				for _, k := range a.Keys {
					p.Keys, p.KeyTypes, p.Signatures = append(p.Keys, k.Data), append(p.KeyTypes, uint8(k.Type)), append(p.Signatures, k.Proof)
				}
				input, err := contract.Pack("registerAgentWithParams", p)
				if err != nil {
					t.Fatal(err)
				}
				used, err := c.backend.Client().EstimateGas(t.Context(), geth.CallMsg{From: c.address, To: &c.registry, Data: input})
				if err != nil {
					t.Fatalf("%+v: %v", s, err)
				}
				bound := gas.Register(p, amsterdam)
				if t.Logf("%+v: %d of %d", s, used, bound); used > bound || used < bound*3/4 {
					t.Errorf("%+v: uses %d, the bound is %d", s, used, bound)
				}
				h, err := w.Withdraw(t.Context())
				c.settle(w, h, err)
			}
		})
	}
}
