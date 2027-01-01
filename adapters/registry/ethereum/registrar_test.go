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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rpc"

	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/agentcardregistry"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
)

const newDID = "did:sage:ethereum:new-agent"

func newRegistrar(t testing.TB, nodes ...*node) *Registrar {
	t.Helper()
	r, err := NewRegistrar(registrarConfig(nodes...), signer(t, "account", crypto.NewSecp256k1Signer), gwei(1e8))
	if err != nil {
		t.Fatal(err)
	}
	r.poll, r.patience = time.Millisecond, 300*time.Millisecond
	return r
}

func kemKey(t testing.TB) crypto.X25519PublicKey {
	t.Helper()
	k, err := crypto.ParseX25519PublicKey(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func registration(t testing.TB) Registration {
	t.Helper()
	return Registration{
		DID: mustDID(t, newDID), Name: "new", Description: "a new agent", Endpoint: "https://new.example",
		Capabilities: []byte(`{"skills":["sum"]}`),
		Keys: []crypto.Signer{
			signer(t, "new-ed25519", crypto.NewEd25519Signer), signer(t, "new-secp256k1", crypto.NewSecp256k1Signer),
		},
		KEMKey: kemKey(t),
	}
}

func apply(t testing.TB, r *Registrar) Application {
	t.Helper()
	a, err := r.Apply(t.Context(), registration(t))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// got returns how many transactions the node took. A request that the client
// gave up can still be on its way.
func (n *node) got() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.account.sent)
}

// input returns the arguments of the only transaction that n received, after a
// check that it calls the function name of the registry.
func (n *node) input(t *testing.T, name string) (*types.Transaction, []any) {
	t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.account.sent) != 1 {
		t.Fatalf("the node has %d transactions, not one", len(n.account.sent))
	}
	tx := n.account.sent[0]
	contract, err := agentcardregistry.AgentCardRegistryMetaData.GetAbi()
	if err != nil {
		t.Fatal(err)
	}
	m, err := contract.MethodById(tx.Data())
	if err != nil || m.Name != name {
		t.Fatalf("the transaction calls %v, not %s", m, name)
	}
	if tx.To() == nil || *tx.To() != common.HexToAddress(testRegistry) {
		t.Errorf("sent to %v", tx.To())
	}
	args, err := m.Inputs.Unpack(tx.Data()[4:])
	if err != nil {
		t.Fatal(err)
	}
	return tx, args
}

// An application survives storage and gives the registry the proofs, with the
// key agreement key last and without a proof.
func TestRegistration(t *testing.T) {
	s := oneAgent(t)
	n, o := newNode(t, s), newNode(t, s)
	r := newRegistrar(t, n, o)
	raw, err := json.Marshal(apply(t, r))
	if err != nil {
		t.Fatal(err)
	}
	var a Application
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	stake, err := r.Stake(t.Context())
	if err != nil || stake.Cmp(gwei(1e7)) != 0 {
		t.Fatalf("stake %v, %v", stake, err)
	}
	h, err := r.Commit(t.Context(), a, stake)
	if err != nil {
		t.Fatal(err)
	}
	tx, args := n.input(t, "commitRegistration")
	if want, _ := a.commitment(); args[0] != [32]byte(want) || tx.Value().Cmp(stake) != 0 || TxHash(tx.Hash()) != h {
		t.Errorf("commitment %x with %v wei, hash %s", args[0], tx.Value(), h)
	}
	if from, err := types.Sender(types.NewLondonSigner(big.NewInt(testChain)), tx); err != nil || from.Hex() != r.Account() {
		t.Errorf("sent by %s, %v", from, err)
	}
	// Nothing told the nodes the DID that the commitment hides.
	for _, name := range append(n.seen(), o.seen()...) {
		if strings.Contains(strings.ToLower(name), "did") {
			t.Errorf("%s names the DID before it is registered", name)
		}
	}

	n.edit(func(n *node) { n.account.sent = nil })
	commit(t, a, 2*time.Minute, n, o)
	if _, err := r.Register(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	tx, args = n.input(t, "registerAgentWithParams")
	p := *abi.ConvertType(args[0], new(agentcardregistry.AgentCardStorageRegistrationParams)).(*agentcardregistry.AgentCardStorageRegistrationParams)
	if p.Did != newDID || p.Name != "new" || p.Description != "a new agent" || p.Endpoint != "https://new.example" ||
		p.Capabilities != `{"skills":["sum"]}` || !bytes.Equal(p.Salt[:], a.Salt) || tx.Value().Sign() != 0 {
		t.Errorf("registered %+v with %v wei", p, tx.Value())
	}
	if !reflect.DeepEqual(p.KeyTypes, []uint8{1, 0, 2}) || len(p.Signatures[2]) != 0 || !bytes.Equal(p.Keys[2], kemKey(t).Bytes()) {
		t.Errorf("key types %v, proof of the X25519 key %x", p.KeyTypes, p.Signatures[2])
	}
	for i, k := range registration(t).Keys {
		if crypto.VerifyPoP(k.Public(), p.Keys[i], newDID, p.Signatures[i]) != nil {
			t.Errorf("key %d has no proof for the registered DID", i)
		}
	}
}

func TestApplicationsAreChecked(t *testing.T) {
	n := newNode(t, oneAgent(t))
	o := newNode(t, oneAgent(t))
	r := newRegistrar(t, n, o)
	for name, change := range map[string]func(*Registration){
		"no DID":             func(g *Registration) { g.DID = did.DID{} },
		"other chain":        func(g *Registration) { g.DID = mustDID(t, "did:sage:solana:x") },
		"no signing key":     func(g *Registration) { g.Keys = nil },
		"nil signing key":    func(g *Registration) { g.Keys = []crypto.Signer{nil} },
		"P-256 key":          func(g *Registration) { g.Keys = append(g.Keys, signer(t, "p256", crypto.NewP256Signer)) },
		"too many keys":      func(g *Registration) { g.Keys = append(g.Keys, manySigners(t, 8)...) },
		"the same key twice": func(g *Registration) { g.Keys = append(g.Keys, g.Keys[0]) },
		"too large": func(g *Registration) {
			g.Description, g.Capabilities = strings.Repeat("d", did.MaxDescriptionBytes), []byte(`{"a":"`+strings.Repeat("c", did.MaxCapabilitiesBytes-8)+`"}`)
		},
		"long name":           func(g *Registration) { g.Name = strings.Repeat("n", did.MaxNameBytes+1) },
		"long description":    func(g *Registration) { g.Description = strings.Repeat("d", did.MaxDescriptionBytes+1) },
		"long endpoint":       func(g *Registration) { g.Endpoint = strings.Repeat("e", did.MaxEndpointBytes+1) },
		"capabilities array":  func(g *Registration) { g.Capabilities = []byte(`[]`) },
		"capabilities repeat": func(g *Registration) { g.Capabilities = []byte(`{"a":1,"a":2}`) },
	} {
		g := registration(t)
		change(&g)
		if a, err := r.Apply(t.Context(), g); !errors.Is(err, ErrApplication) || len(a.Keys) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
	g := registration(t)
	g.Keys, g.KEMKey, g.Capabilities = manySigners(t, 10), crypto.X25519PublicKey{}, nil
	if _, err := r.Apply(t.Context(), g); err != nil {
		t.Errorf("the largest number of keys: %v", err)
	}
	g = registration(t)
	g.DID = mustDID(t, "did:sage:eth:new-agent")
	if a, err := r.Apply(t.Context(), g); err != nil || a.DID != newDID {
		t.Errorf("another spelling registers %q, %v", a.DID, err)
	}

	for name, change := range map[string]func(*Application){
		"other network":  func(a *Application) { a.ChainID++ },
		"other registry": func(a *Application) { a.Registry = a.Owner },
		"other account":  func(a *Application) { a.Owner = a.Registry },
		"other DID":      func(a *Application) { a.DID += "2" },
		"other spelling": func(a *Application) {
			a.DID = "did:sage:eth:new-agent"
			for i, s := range registration(t).Keys {
				sig, err := crypto.SignPoP(t.Context(), s, a.DID, a.Keys[i].Data)
				if err != nil {
					t.Fatal(err)
				}
				a.Keys[i].Proof = sig.Bytes()
			}
		},
		"compressed key": func(a *Application) {
			full := a.Keys[1].Data
			shorten(t, a, append([]byte{2 + full[64]&1}, full[1:33]...))
		},
		"key without prefix": func(a *Application) { shorten(t, a, a.Keys[1].Data[1:]) },
		"no DID":             func(a *Application) { a.DID = "" },
		"long name":          func(a *Application) { a.Name = strings.Repeat("n", did.MaxNameBytes+1) },
		"short salt":         func(a *Application) { a.Salt = a.Salt[1:] },
		"changed key":        func(a *Application) { a.Keys[0].Data[0] ^= 1 },
		"changed proof":      func(a *Application) { a.Keys[1].Proof[3] ^= 1 },
		"proof of X25519":    func(a *Application) { a.Keys[2].Proof = []byte{1} },
		"short X25519":       func(a *Application) { a.Keys[2].Data = a.Keys[2].Data[1:] },
		"unknown type":       func(a *Application) { a.Keys[0].Type = 3 },
		"wrong type":         func(a *Application) { a.Keys[0].Type = did.KeyTypeX25519 },
		"two X25519 keys": func(a *Application) {
			a.Keys = append(a.Keys, ApplicationKey{Type: did.KeyTypeX25519, Data: bytes.Repeat([]byte{8}, 32)})
		},
		"one value as two keys": func(a *Application) { a.Keys[2].Data = a.Keys[0].Data },
		"only an X25519 key":    func(a *Application) { a.Keys = a.Keys[2:] },
	} {
		a := apply(t, r)
		change(&a)
		if _, err := r.Commit(t.Context(), a, new(big.Int)); !errors.Is(err, ErrApplication) {
			t.Errorf("Commit, %s: %v", name, err)
		}
		if _, err := r.Register(t.Context(), a); !errors.Is(err, ErrApplication) {
			t.Errorf("Register, %s: %v", name, err)
		}
		if _, err := r.Progress(t.Context(), a); !errors.Is(err, ErrApplication) {
			t.Errorf("Progress, %s: %v", name, err)
		}
	}
	for _, stake := range []*big.Int{nil, big.NewInt(-1)} {
		if _, err := r.Commit(t.Context(), apply(t, r), stake); !errors.Is(err, ErrApplication) {
			t.Errorf("stake %v: %v", stake, err)
		}
	}
	if len(n.seen())+len(o.seen()) != 0 {
		t.Error("a refused application was sent to a node")
	}
	if a, b := apply(t, r), apply(t, r); bytes.Equal(a.Salt, b.Salt) {
		t.Error("two applications have the same salt")
	}
}

// shorten replaces the secp256k1 key of a by another encoding of it, with a
// valid proof. A verifier takes it, the registry does not.
func shorten(t *testing.T, a *Application, data []byte) {
	t.Helper()
	s := registration(t).Keys[1]
	proof, err := crypto.SignPoP(t.Context(), s, a.DID, data)
	if err != nil {
		t.Fatal(err)
	}
	if crypto.VerifyPoP(s.Public(), data, a.DID, proof.Bytes()) != nil {
		t.Error("the proof of the shorter key is not valid")
	}
	a.Keys[1].Data, a.Keys[1].Proof = data, proof.Bytes()
}

func manySigners(t testing.TB, n int) []crypto.Signer {
	t.Helper()
	var out []crypto.Signer
	for i := range n {
		out = append(out, signer(t, string(rune('A'+i)), crypto.NewEd25519Signer))
	}
	return out
}

func TestChanges(t *testing.T) {
	d := mustDID(t, testDID)
	added := signer(t, "added", crypto.NewSecp256k1Signer)
	listed := signer(t, "ed25519", crypto.NewEd25519Signer).Public().Bytes()
	id := agentID(testDID)
	for name, c := range map[string]struct {
		send func(*Registrar) (TxHash, error)
		want []any
	}{
		"activateAgent":         {func(r *Registrar) (TxHash, error) { return r.Activate(t.Context(), d) }, []any{id}},
		"deactivateAgentByHash": {func(r *Registrar) (TxHash, error) { return r.Deactivate(t.Context(), d) }, []any{id}},
		"closeAgent":            {func(r *Registrar) (TxHash, error) { return r.Close(t.Context(), d) }, []any{id}},
		"updateAgent": {
			func(r *Registrar) (TxHash, error) {
				return r.Update(t.Context(), d, "https://moved.example", []byte(`{"skills":[]}`))
			},
			[]any{id, "https://moved.example", `{"skills":[]}`},
		},
		"addKey": {func(r *Registrar) (TxHash, error) { return r.AddKey(t.Context(), d, added) },
			[]any{id, added.Public().Bytes(), uint8(0), registered(t, testDID, did.KeyTypeECDSA, added).Signature}},
		"updateKEMKey": {func(r *Registrar) (TxHash, error) { return r.SetKEMKey(t.Context(), d, kemKey(t)) },
			[]any{id, kemKey(t).Bytes(), []byte{}}},
		"revokeKey": {func(r *Registrar) (TxHash, error) { return r.RevokeKey(t.Context(), d, listed) },
			[]any{id, [32]byte(gethcrypto.Keccak256Hash(listed))}},
	} {
		t.Run(name, func(t *testing.T) {
			n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
			h, err := c.send(newRegistrar(t, n, o))
			if err != nil {
				t.Fatal(err)
			}
			tx, args := n.input(t, name)
			if !reflect.DeepEqual(args, c.want) || tx.Value().Sign() != 0 || TxHash(tx.Hash()) != h {
				t.Errorf("arguments %x, want %x", args, c.want)
			}
		})
	}
}

// The registry decides how it identifies a key, so the identifier comes from
// the list of the agent.
func TestRevokeUsesTheListedIdentifier(t *testing.T) {
	s := oneAgent(t)
	own := [32]byte{7}
	s.keys[own] = keyEntry{KeyType: 2, KeyData: kemKey(t).Bytes()}
	a := s.agents[testDID]
	a.KeyHashes = append(a.KeyHashes, own)
	s.agents[testDID] = a
	n, o := newNode(t, s), newNode(t, s)
	r := newRegistrar(t, n, o)
	if _, err := r.RevokeKey(t.Context(), mustDID(t, testDID), kemKey(t).Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, args := n.input(t, "revokeKey"); args[1] != own {
		t.Errorf("revokes %x", args[1])
	}
	for _, key := range [][]byte{nil, {1}, signer(t, "added", crypto.NewSecp256k1Signer).Public().Bytes()} {
		if _, err := r.RevokeKey(t.Context(), mustDID(t, testDID), key); !errors.Is(err, ErrNotListed) {
			t.Errorf("key %x: %v", key, err)
		}
	}
	a.KeyHashes = make([][32]byte, did.MaxKeys+1)
	s.agents[testDID] = a
	if _, err := r.RevokeKey(t.Context(), mustDID(t, testDID), kemKey(t).Bytes()); !errors.Is(err, ErrRecord) {
		t.Errorf("a list over the limit: %v", err)
	}
}

func TestRefusedChanges(t *testing.T) {
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	r := newRegistrar(t, n, o)
	for d, want := range map[string]error{newDID: ErrNotFound, "did:sage:solana:x": ErrChain} {
		if _, err := r.Activate(t.Context(), mustDID(t, d)); !errors.Is(err, want) {
			t.Errorf("%s: %v", d, err)
		}
	}
	if _, err := r.AddKey(t.Context(), mustDID(t, testDID), signer(t, "p256", crypto.NewP256Signer)); !errors.Is(err, ErrApplication) {
		t.Errorf("a P-256 key: %v", err)
	}
	if _, err := r.SetKEMKey(t.Context(), mustDID(t, testDID), crypto.X25519PublicKey{}); !errors.Is(err, ErrApplication) {
		t.Errorf("no X25519 key: %v", err)
	}
	tooLong := `{"a":"` + strings.Repeat("x", did.MaxCapabilitiesBytes) + `"}`
	for _, capabilities := range []string{"[]", `{"a":1,"a":2}`, tooLong} {
		if _, err := r.Update(t.Context(), mustDID(t, testDID), "", []byte(capabilities)); !errors.Is(err, ErrApplication) {
			t.Errorf("capabilities %.20s: %v", capabilities, err)
		}
	}
	if _, err := r.Update(t.Context(), mustDID(t, testDID), strings.Repeat("e", did.MaxEndpointBytes+1), nil); !errors.Is(err, ErrApplication) {
		t.Errorf("a long endpoint: %v", err)
	}
	if n.got()+o.got() != 0 {
		t.Error("a refused change was sent")
	}
}

// deactivate is a transaction with little around it.
func deactivate(t *testing.T, r *Registrar) (TxHash, error) {
	t.Helper()
	return r.Deactivate(t.Context(), mustDID(t, testDID))
}

func TestFee(t *testing.T) {
	// The highest estimates count, whichever node has them.
	for higher := range 2 {
		nodes := []*node{newNode(t, oneAgent(t)), newNode(t, oneAgent(t))}
		a := &nodes[higher].account
		a.gas, a.base, a.tip = 150_000, gwei(12), gwei(2)
		if _, err := deactivate(t, newRegistrar(t, nodes...)); err != nil {
			t.Fatal(err)
		}
		tx, _ := nodes[0].input(t, "deactivateAgentByHash")
		if tx.Gas() != 180_000 || tx.GasTipCap().Cmp(gwei(2)) != 0 || tx.GasFeeCap().Cmp(gwei(26)) != 0 || tx.Nonce() != 5 {
			t.Errorf("node %d: gas %d, tip %v, fee %v, nonce %d", higher, tx.Gas(), tx.GasTipCap(), tx.GasFeeCap(), tx.Nonce())
		}
	}
	cost := new(big.Int).Mul(big.NewInt(180_000), gwei(26))
	for name, c := range map[string]struct {
		change func(a *account)
		max    *big.Int
		want   error
	}{
		"the limit":             {nil, cost, nil},
		"under the cost":        {nil, new(big.Int).Sub(cost, big.NewInt(1)), ErrFee},
		"any gas":               {func(a *account) { a.gas = 1<<64 - 1 }, cost, ErrGas},
		"more gas than a block": {func(a *account) { a.gas, a.blockGas = 5_000_000, 5_999_999 }, gwei(1e9), ErrGas},
		"the most gas":          {func(a *account) { a.gas = maxTxGas }, gwei(1e9), nil},
		"more gas than allowed": {func(a *account) { a.gas = maxTxGas + 1 }, gwei(1e9), ErrGas},
		"any base fee":          {func(a *account) { a.base = gwei(1e15) }, cost, ErrFee},
		"any tip":               {func(a *account) { a.tip = gwei(1e15) }, cost, ErrFee},
		"free":                  {func(a *account) { a.base, a.tip = new(big.Int), new(big.Int) }, big.NewInt(1), nil},
	} {
		nodes := []*node{newNode(t, oneAgent(t)), newNode(t, oneAgent(t))}
		for _, n := range nodes {
			n.account.gas, n.account.base, n.account.tip = 150_000, gwei(12), gwei(2)
			if c.change != nil {
				c.change(&n.account)
			}
		}
		r := newRegistrar(t, nodes...)
		r.maxFee = c.max
		if _, err := deactivate(t, r); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Amsterdam has no limit for the gas of one transaction besides the block.
func TestMostGas(t *testing.T) {
	for _, amsterdam := range []bool{false, true} {
		b := budget{block: 60_000_000, fee: math.MaxUint64, funds: math.MaxUint64, amsterdam: amsterdam}
		if err := b.allows(maxTxGas); err != nil {
			t.Error(err)
		}
		if err := b.allows(maxTxGas + 1); (err == nil) != amsterdam {
			t.Errorf("amsterdam %v: %v", amsterdam, err)
		}
		if err := b.allows(b.block + 1); !errors.Is(err, ErrGas) {
			t.Errorf("amsterdam %v, more than a block: %v", amsterdam, err)
		}
	}
}

func TestMargin(t *testing.T) {
	for gas, want := range map[uint64][2]uint64{ // before and since Amsterdam
		100: {120, 120}, 13_981_013: {16_777_215, 16_777_215}, 13_981_014: {maxTxGas, maxTxGas}, 15_000_000: {maxTxGas, 18_000_000},
		maxTxGas: {maxTxGas, maxTxGas + maxTxGas/5}, maxTxGas + 1: {maxTxGas + 1 + maxTxGas/5, maxTxGas + 1 + maxTxGas/5},
		math.MaxUint64/2 + 1: {math.MaxUint64, math.MaxUint64}, math.MaxUint64: {math.MaxUint64, math.MaxUint64},
	} {
		if got := [2]uint64{margin(gas, false), margin(gas, true)}; got != want {
			t.Errorf("margin of %d: %d, want %d", gas, got, want)
		}
	}
}

// The tip is paid in full, so one node cannot make it higher than all of the
// base fee of the block that the nodes agree on, 2 gwei, and what the other
// node suggests.
func TestTip(t *testing.T) {
	for _, c := range []struct{ base, tip, other, want int64 }{
		{10, 1, 0, 1}, {10, 10, 0, 10}, {10, 11, 0, 10}, {10, 1e9, 0, 10}, {1, 2, 0, 2}, {1, 3, 0, 2}, {0, 1e9, 0, 2},
		{1, 8, 8, 8}, {1, 9, 8, 8}, {1, 1e9, 8, 8}, {10, 1e9, 8, 10},
	} {
		for liar := range 2 {
			nodes := []*node{newNode(t, oneAgent(t)), newNode(t, oneAgent(t))}
			for _, n := range nodes {
				n.account.tip, n.blocks[8].base = gwei(c.other), gwei(c.base)
			}
			nodes[liar].account.tip = gwei(c.tip)
			if _, err := deactivate(t, newRegistrar(t, nodes...)); err != nil {
				t.Errorf("%+v: %v", c, err)
				continue
			}
			if tx, _ := nodes[0].input(t, "deactivateAgentByHash"); tx.GasTipCap().Cmp(gwei(c.want)) != 0 || tx.GasFeeCap().Cmp(gwei(20+c.want)) != 0 {
				t.Errorf("%+v, node %d: tip %v, fee %v", c, liar, tx.GasTipCap(), tx.GasFeeCap())
			}
		}
	}
}

// One node can stop a transaction that it learns nothing from, but not make
// the account send one that another node expects to fail.
func TestOneNodeRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		change func(n *node)
		want   error
	}{
		"revert":          {func(n *node) { n.account.revert = revert("Not agent owner") }, ErrRefused},
		"any gas":         {func(n *node) { n.account.gas = 1<<64 - 1 }, ErrGas},
		"over the fee":    {func(n *node) { n.account.gas = 10_000_000 }, ErrFee},
		"does not answer": {func(n *node) { n.hook = rpcError("eth_estimateGas", "busy") }, errAny},
	} {
		for liar := range 2 {
			nodes := []*node{newNode(t, oneAgent(t)), newNode(t, oneAgent(t))}
			c.change(nodes[liar])
			h, err := deactivate(t, newRegistrar(t, nodes...))
			if h != (TxHash{}) || err == nil || c.want != errAny && !errors.Is(err, c.want) {
				t.Errorf("%s, node %d: %s, %v", name, liar, h, err)
			}
			if nodes[0].got()+nodes[1].got() != 0 {
				t.Errorf("%s, node %d: sent", name, liar)
			}
		}
	}
}

func revert(reason string) []byte {
	typ, _ := abi.NewType("string", "", nil)
	packed, _ := abi.Arguments{{Type: typ}}.Pack(reason)
	return append(gethcrypto.Keccak256([]byte("Error(string)"))[:4], packed...)
}

// Each condition stops the transaction, whichever of the nodes reports it.
func TestNotSent(t *testing.T) {
	for name, c := range map[string]struct {
		change func(n *node)
		want   error
	}{
		"pending transaction": {func(n *node) { n.account.pending++ }, ErrPending},
		"other nonce":         {func(n *node) { n.account.nonce++; n.account.pending++ }, ErrDisagreement},
		"other balance":       {func(n *node) { n.account.balance = gwei(2e9) }, ErrDisagreement},
		"other state":         {func(n *node) { n.blocks[8].hash = common.Hash{1} }, ErrDisagreement},
		"other base fee":      {func(n *node) { n.blocks[8].base = gwei(11) }, ErrDisagreement},
		"other rules":         {func(n *node) { n.blocks[8].amsterdam = true }, ErrDisagreement},
		"other chain":         {func(n *node) { n.chain++ }, ErrNetwork},
		"no fee market":       {func(n *node) { n.account.base = nil }, ErrNetwork},
	} {
		for liar := range 2 {
			nodes := []*node{newNode(t, oneAgent(t)), newNode(t, oneAgent(t))}
			c.change(nodes[liar])
			if h, err := deactivate(t, newRegistrar(t, nodes...)); !errors.Is(err, c.want) || h != (TxHash{}) {
				t.Errorf("%s, node %d: %v", name, liar, err)
			}
			if nodes[0].got()+nodes[1].got()+len(nodes[0].account.estimated)+len(nodes[1].account.estimated) != 0 {
				t.Errorf("%s, node %d: shown to a node", name, liar)
			}
		}
	}
}

func TestReasons(t *testing.T) {
	for name, c := range map[string]struct {
		data []byte
		code int
		text string
	}{
		"reason":     {revert("Not agent owner"), 3, `: "Not agent owner"`},
		"other code": {revert("Not agent owner"), -32000, `: "Not agent owner"`},
		"long text":  {revert("\x1b[2J" + strings.Repeat("x", 500)), 3, `: "\x1b[2J` + strings.Repeat("x", maxReasonBytes-4) + `"`},
		"not ASCII":  {revert("\u0430gent"), 3, `: "\u0430gent"`},
		"no reason":  {[]byte{}, 3, ""},
	} {
		n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
		for _, n := range []*node{n, o} {
			n.account.revert, n.account.revertCode = c.data, c.code
		}
		if h, err := deactivate(t, newRegistrar(t, n, o)); !errors.Is(err, ErrRefused) || h != (TxHash{}) || err.Error() != ErrRefused.Error()+c.text {
			t.Errorf("%s: %v", name, err)
		}
		if n.got()+o.got() != 0 {
			t.Errorf("%s: sent", name)
		}
	}
}

// Nodes that are older than the rules for the answer report a revert in other
// forms.
func TestFormsOfARevert(t *testing.T) {
	reason := hexutil.Encode(revert("Not agent owner"))
	for name, c := range map[string]struct {
		text string
		data any
		want string // after ErrRefused; "-": another error
		code int
	}{
		"word before the data": {"VM execution error.", "Reverted " + reason, `: "Not agent owner"`, -32000},
		"no data":              {"execution reverted: Not agent owner", nil, `: "execution reverted: Not agent owner"`, -32000},
		"data without meaning": {"Execution Reverted", "0xzz", `: "Execution Reverted"`, -32000},
		"data is no text":      {"execution reverted", map[string]any{}, `: "execution reverted"`, -32000},
		"controls a terminal":  {"reverted \x1b[2J", nil, `: "reverted \x1b[2J"`, -32000},
		"only its name":        {"VM execution error", reason, `: "Not agent owner"`, -32015},
		"only the code":        {"failed", nil, `: "failed"`, 3},
		"another error":        {"header not found", nil, "-", -32000},
		"it names a block":     {"header not found", "0x" + strings.Repeat("ab", 32), "-", -32000},
		"it has empty data":    {"unknown block", "0x", "-", -32000},
	} {
		n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
		n.hook = func(w http.ResponseWriter, method string) bool {
			return method == "eth_estimateGas" && json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{
				"code": c.code, "message": c.text, "data": c.data,
			}}) == nil
		}
		_, err := deactivate(t, newRegistrar(t, n, o))
		if err == nil || errors.Is(err, ErrRefused) == (c.want == "-") || c.want != "-" && err.Error() != ErrRefused.Error()+c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A node that drops the transaction does not stop it, but one that takes it
// does not hide that either. That a node has it already is no failure.
func TestBroadcast(t *testing.T) {
	const drops = "transaction gas limit too high at https://key@node"
	for name, c := range map[string]struct {
		texts [3]string // what the nodes say; empty: they take it
		warns bool
	}{
		"all take it":      {[3]string{}, false},
		"one drops it":     {[3]string{drops}, true},
		"one takes it":     {[3]string{drops, "", drops}, true},
		"nobody takes it":  {[3]string{drops, drops, drops}, true},
		"known":            {[3]string{"already known", "AlreadyKnown", "Known transaction"}, false},
		"not known at all": {[3]string{"unknown transaction type"}, true},
	} {
		var nodes []*node
		for _, text := range c.texts {
			n := newNode(t, oneAgent(t))
			if text != "" {
				n.hook = rpcError("eth_sendRawTransaction", text)
			}
			nodes = append(nodes, n)
		}
		h, err := deactivate(t, newRegistrar(t, nodes...))
		if h == (TxHash{}) || (err != nil) != c.warns || c.warns && strings.Contains(err.Error(), "key@node") {
			t.Errorf("%s: %s, %v", name, h, err)
		}
		for i, n := range nodes {
			if n.got() == 0 {
				t.Errorf("%s: node %d did not get the transaction", name, i)
			}
		}
		if text := h.String(); len(text) != 66 || !strings.HasPrefix(text, "0x") {
			t.Errorf("hash %q", text)
		}
	}
}

// The end of the context ends the attempts, and there is a pause between two.
func TestBroadcastEnds(t *testing.T) {
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	attempts := 0
	n.hook = func(w http.ResponseWriter, method string) bool {
		if method == "eth_sendRawTransaction" {
			attempts++
			return replyError(w, "busy")
		}
		return false
	}
	r := newRegistrar(t, n, o)
	r.patience = time.Minute
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	began := time.Now()
	h, err := r.Deactivate(ctx, mustDID(t, testDID))
	if h == (TxHash{}) || err == nil || errors.Is(err, context.DeadlineExceeded) || time.Since(began) > 5*time.Second || attempts != 1 {
		t.Errorf("%s, %v, after %s and %d attempts", h, err, time.Since(began), attempts)
	}
}

// Nothing that a node does makes the attempts last longer than the patience.
func TestBroadcastTimeLimit(t *testing.T) {
	const patience = 2 * time.Second
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	r := newRegistrar(t, n, o)
	r.patience = patience
	n.stall("eth_sendRawTransaction")
	began := time.Now()
	h, err := deactivate(t, r)
	if took := time.Since(began); h == (TxHash{}) || !errors.Is(err, context.DeadlineExceeded) || took < patience || took > patience*3/2 {
		t.Errorf("%s, %v, after %s", h, err, took)
	}
}

// A node that fails for a moment gets the transaction again, while another one
// takes it and says nothing, or does not answer. One that has it does not.
func TestShortFailure(t *testing.T) {
	for name, silent := range map[string]bool{"the other one takes it": false, "the other one does not answer": true} {
		n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
		if silent {
			o.stall("eth_sendRawTransaction")
		}
		left := 2
		n.hook = func(w http.ResponseWriter, method string) bool {
			if method != "eth_sendRawTransaction" || left == 0 {
				return false
			}
			n.account.sent = nil // it did not take it
			left--
			return replyError(w, "too many requests")
		}
		r := newRegistrar(t, n, o)
		r.patience = time.Second
		h, err := deactivate(t, r)
		if h == (TxHash{}) || silent != (err != nil) || n.got() != 1 || left != 0 {
			t.Errorf("%s: %s, %v, sent %d", name, h, err, n.got())
		}
	}
}

// A request that gets no answer is given up in time for another one.
func TestLostRequest(t *testing.T) {
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	n.stall("eth_sendRawTransaction")
	r := newRegistrar(t, n, o)
	r.patience = 3 * time.Second
	time.AfterFunc(700*time.Millisecond, func() { n.edit(func(n *node) { n.stalled = "" }) })
	if h, err := deactivate(t, r); h == (TxHash{}) || err != nil || n.got() != 1 {
		t.Errorf("%s, %v, sent %d", h, err, n.got())
	}
}

// A node that needs longer than the first attempt lasts, and forgets a request
// that the client gives up, gets enough time in a later attempt.
func TestSlowNode(t *testing.T) {
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	r, a := registering(t, time.Second, signer(t, "account", crypto.NewSecp256k1Signer), n, o)
	r.patience = 1500 * time.Millisecond // the first attempt lasts 500 ms
	n.stall("eth_sendRawTransaction")
	n.stalls = 800 * time.Millisecond
	if h, err := r.Register(t.Context(), a); h == (TxHash{}) || err != nil || n.got() != 1 {
		t.Errorf("%s, %v, sent %d", h, err, n.got())
	}
}

// The reason that a node gave is reported, also when it falls silent later.
func TestReasonBeforeSilence(t *testing.T) {
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	n.hook = func(w http.ResponseWriter, method string) bool {
		if method != "eth_sendRawTransaction" {
			return false
		}
		n.stall(method)
		return replyError(w, "busy")
	}
	r := newRegistrar(t, n, o)
	r.patience = time.Second
	var said rpc.Error
	if h, err := deactivate(t, r); h == (TxHash{}) || !errors.As(err, &said) || said.Error() != "busy" {
		t.Errorf("%s, %v", h, err)
	}
}

// A nonce that is used up is no reason to go on.
func TestNonceTooLow(t *testing.T) {
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	n.hook = rpcError("eth_sendRawTransaction", "Nonce too low: next nonce 8, tx nonce 7")
	r := newRegistrar(t, n, o)
	r.patience = time.Minute
	began := time.Now()
	if h, err := deactivate(t, r); h == (TxHash{}) || err == nil || time.Since(began) > 5*time.Second {
		t.Errorf("%s, %v, after %s", h, err, time.Since(began))
	}
}

func TestWait(t *testing.T) {
	h := TxHash{1}
	ready := func(block, status uint64) func(*node) {
		return func(n *node) { n.account.receipts[common.Hash(h)] = receipt{block, status} }
	}
	for name, c := range map[string]struct {
		first, second func(*node)
		want          error // nil: done
		waits         error // the last error while it waits
	}{
		"done":                 {ready(8, 1), ready(8, 1), nil, nil},
		"reverted":             {ready(8, 0), ready(8, 0), ErrRefused, nil},
		"in the latest block":  {ready(9, 1), ready(9, 1), nil, ErrPending},
		"reverted just now":    {ready(9, 0), ready(9, 0), nil, ErrPending},
		"unknown to one":       {ready(8, 1), func(*node) {}, nil, ErrPending},
		"other status":         {ready(8, 1), ready(8, 0), nil, ErrDisagreement},
		"other block":          {ready(8, 1), ready(7, 1), nil, ErrDisagreement},
		"another transaction":  {ready(8, 1), wrongReceipt, nil, ErrDisagreement},
		"no block number":      {noBlock, noBlock, nil, ErrPending},
		"one node out of work": {ready(8, 1), func(n *node) { n.hook = rpcError("eth_getTransactionReceipt", "busy") }, nil, errAny},
	} {
		n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
		c.first(n)
		c.second(o)
		r := newRegistrar(t, n, o)
		ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
		err := r.Wait(ctx, h)
		cancel()
		switch {
		case c.waits == nil:
			if !errors.Is(err, c.want) || errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		case !errors.Is(err, context.DeadlineExceeded), c.waits != errAny && !errors.Is(err, c.waits):
			t.Errorf("%s does not wait: %v", name, err)
		}
		for _, n := range []*node{n, o} {
			n.edit(func(n *node) { n.hook = nil; ready(8, 1)(n) })
		}
		if err := r.Wait(t.Context(), h); err != nil {
			t.Errorf("%s, afterwards: %v", name, err)
		}
	}
}

var errAny = errors.New("any error")

func noBlock(n *node) {
	n.hook = func(w http.ResponseWriter, name string) bool {
		return name == "eth_getTransactionReceipt" && reply(w, types.Receipt{
			Type: types.DynamicFeeTxType, Status: 1, TxHash: common.Hash{1}, Logs: []*types.Log{}, BlockHash: n.blocks[8].hash,
		})
	}
}

func wrongReceipt(n *node) {
	n.hook = func(w http.ResponseWriter, name string) bool {
		return name == "eth_getTransactionReceipt" && reply(w, types.Receipt{
			Type: types.DynamicFeeTxType, Status: 1, TxHash: common.Hash{2}, Logs: []*types.Log{},
			BlockHash: n.blocks[8].hash, BlockNumber: big.NewInt(8),
		})
	}
}

func TestRegistrarConfig(t *testing.T) {
	good := testConfig(newNode(t, state{}), newNode(t, state{}))
	account := signer(t, "account", crypto.NewSecp256k1Signer)
	bad := good
	bad.Registry = supersededRegistry
	for name, c := range map[string]struct {
		config  Config
		account crypto.Signer
		maxFee  *big.Int
	}{
		"superseded registry": {bad, account, gwei(1)},
		"no account":          {good, nil, gwei(1)},
		"Ed25519 account":     {good, signer(t, "ed25519", crypto.NewEd25519Signer), gwei(1)},
		"no limit":            {good, account, nil},
		"zero limit":          {good, account, new(big.Int)},
	} {
		if r, err := NewRegistrar(c.config, c.account, c.maxFee); !errors.Is(err, ErrConfig) || r != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Neither a Registrar nor its Config can print the key of the account.
	seed := sha256.Sum256([]byte("sage/adapters/registry/ethereum/account"))
	limit := gwei(1)
	r, err := NewRegistrar(good, account, limit)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{good, r, *r.reader} {
		text := fmt.Sprintf("%v %+v %#v", v, v, v)
		if strings.Contains(text, hex.EncodeToString(seed[:])) || strings.Contains(text, strings.Trim(fmt.Sprint(seed), "[]")) {
			t.Errorf("%T prints the private key", v)
		}
	}
	for timeout, want := range map[time.Duration]time.Duration{time.Minute: 10 * time.Second, 10 * time.Second: 10 * time.Second, time.Second: time.Second} {
		c := good
		c.Fetch.Timeout = timeout
		if r, err := NewRegistrar(c, account, limit); err != nil || r.patience != want {
			t.Errorf("waits %v with a time limit of %v, %v", r.patience, timeout, err)
		}
	}
	limit.SetInt64(0)
	if r.maxFee.Cmp(gwei(1)) != 0 {
		t.Error("the caller can change the limit afterwards")
	}
	for _, r := range []*Registrar{nil, {}} {
		_, err1 := r.Stake(t.Context())
		_, err2 := r.Apply(t.Context(), registration(t))
		_, err3 := r.Commit(t.Context(), Application{}, new(big.Int))
		_, err4 := deactivate(t, r)
		_, err5 := r.Withdraw(t.Context())
		_, err6 := r.Progress(t.Context(), Application{})
		if r.Account() != "" {
			t.Errorf("account %q", r.Account())
		}
		for i, err := range []error{err1, err2, err3, err4, err5, err6, r.Wait(t.Context(), TxHash{})} {
			if !errors.Is(err, ErrConfig) {
				t.Errorf("call %d of a zero Registrar: %v", i, err)
			}
		}
	}
}

// slow signs only after release is closed.
type slow struct {
	crypto.Signer
	asked   chan struct{}
	release chan struct{}
}

func (s slow) Sign(ctx context.Context, p crypto.Purpose, msg []byte) (crypto.Signature, error) {
	s.asked <- struct{}{}
	<-s.release
	return s.Signer.Sign(ctx, p, msg)
}

// A person may confirm the signature, so the time limit of the requests does
// not count then; and a second transaction waits, because it would get the
// same nonce.
func TestSlowAccount(t *testing.T) {
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	account := slow{signer(t, "account", crypto.NewSecp256k1Signer), make(chan struct{}, 2), make(chan struct{})}
	c := registrarConfig(n, o)
	c.Fetch.Timeout = time.Second
	r, err := NewRegistrar(c, account, gwei(1e7))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []*node{n, o} {
		n.hook = func(_ http.ResponseWriter, name string) bool {
			if name == "eth_sendRawTransaction" {
				n.account.pending++
			}
			return false
		}
	}
	d := mustDID(t, testDID)
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := r.Deactivate(t.Context(), d); results <- err }()
	}
	<-account.asked
	time.Sleep(c.Fetch.Timeout * 3 / 2)
	close(account.release)
	err1, err2 := <-results, <-results
	if err1 != nil || !errors.Is(err2, ErrPending) {
		t.Errorf("first %v, second %v", err1, err2)
	}
}
