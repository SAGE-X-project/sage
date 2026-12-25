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
	"math/big"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/agentcardregistry"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
)

const newDID = "did:sage:ethereum:new-agent"

func newRegistrar(t testing.TB, nodes ...*node) *Registrar {
	t.Helper()
	r, err := NewRegistrar(testConfig(nodes...), signer(t, "account", crypto.NewSecp256k1Signer), gwei(1e7))
	if err != nil {
		t.Fatal(err)
	}
	r.poll = time.Millisecond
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
		"no DID":              func(g *Registration) { g.DID = did.DID{} },
		"other chain":         func(g *Registration) { g.DID = mustDID(t, "did:sage:solana:x") },
		"no signing key":      func(g *Registration) { g.Keys = nil },
		"nil signing key":     func(g *Registration) { g.Keys = []crypto.Signer{nil} },
		"P-256 key":           func(g *Registration) { g.Keys = append(g.Keys, signer(t, "p256", crypto.NewP256Signer)) },
		"too many keys":       func(g *Registration) { g.Keys = append(g.Keys, manySigners(t, did.MaxKeys-2)...) },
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
	g.Keys, g.KEMKey, g.Capabilities = manySigners(t, did.MaxKeys), crypto.X25519PublicKey{}, nil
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
		"no DID":             func(a *Application) { a.DID = "" },
		"long name":          func(a *Application) { a.Name = strings.Repeat("n", did.MaxNameBytes+1) },
		"short salt":         func(a *Application) { a.Salt = a.Salt[1:] },
		"changed key":        func(a *Application) { a.Keys[0].Data[0] ^= 1 },
		"changed proof":      func(a *Application) { a.Keys[1].Proof[3] ^= 1 },
		"proof of X25519":    func(a *Application) { a.Keys[2].Proof = []byte{1} },
		"short X25519":       func(a *Application) { a.Keys[2].Data = a.Keys[2].Data[1:] },
		"unknown type":       func(a *Application) { a.Keys[0].Type = 3 },
		"wrong type":         func(a *Application) { a.Keys[0].Type = did.KeyTypeX25519 },
		"two X25519 keys":    func(a *Application) { a.Keys = append(a.Keys, a.Keys[2]) },
		"only an X25519 key": func(a *Application) { a.Keys = a.Keys[2:] },
	} {
		a := apply(t, r)
		change(&a)
		if _, err := r.Commit(t.Context(), a, new(big.Int)); !errors.Is(err, ErrApplication) {
			t.Errorf("Commit, %s: %v", name, err)
		}
		if _, err := r.Register(t.Context(), a); !errors.Is(err, ErrApplication) {
			t.Errorf("Register, %s: %v", name, err)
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
	for _, capabilities := range []string{"[]", `{"a":1,"a":2}`} {
		if _, err := r.Update(t.Context(), mustDID(t, testDID), "", []byte(capabilities)); !errors.Is(err, ErrApplication) {
			t.Errorf("capabilities %s: %v", capabilities, err)
		}
	}
	if len(n.account.sent)+len(o.account.sent) != 0 {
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
		"the limit":        {nil, cost, nil},
		"under the cost":   {nil, new(big.Int).Sub(cost, big.NewInt(1)), ErrFee},
		"any gas":          {func(a *account) { a.gas = 1<<64 - 1 }, cost, ErrFee},
		"any base fee":     {func(a *account) { a.base = gwei(1e15) }, cost, ErrFee},
		"any tip":          {func(a *account) { a.tip = gwei(1e15) }, cost, ErrFee},
		"free, but no gas": {func(a *account) { a.gas, a.base, a.tip = 1<<64-1, new(big.Int), new(big.Int) }, cost, ErrFee},
	} {
		n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
		o.account.gas, o.account.base, o.account.tip = 150_000, gwei(12), gwei(2)
		if c.change != nil {
			c.change(&o.account)
		}
		if name == "free, but no gas" {
			n.account.base, n.account.tip = new(big.Int), new(big.Int)
		}
		r := newRegistrar(t, n, o)
		r.maxFee = c.max
		if _, err := deactivate(t, r); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Each condition stops the transaction, whichever of the nodes reports it.
func TestNotSent(t *testing.T) {
	revert := func(reason string) []byte {
		typ, _ := abi.NewType("string", "", nil)
		packed, _ := abi.Arguments{{Type: typ}}.Pack(reason)
		return append(gethcrypto.Keccak256([]byte("Error(string)"))[:4], packed...)
	}
	for name, c := range map[string]struct {
		change func(n *node)
		want   error
		text   string
	}{
		"pending transaction": {func(n *node) { n.account.pending++ }, ErrPending, ""},
		"other nonce":         {func(n *node) { n.account.nonce++; n.account.pending++ }, ErrDisagreement, ""},
		"other balance":       {func(n *node) { n.account.balance = gwei(2e9) }, ErrDisagreement, ""},
		"other state":         {func(n *node) { n.blocks[8].hash = common.Hash{1} }, ErrDisagreement, ""},
		"other chain":         {func(n *node) { n.chain++ }, ErrNetwork, ""},
		"no fee market":       {func(n *node) { n.account.base = nil }, ErrNetwork, ""},
		"revert":              {func(n *node) { n.account.revert = revert("Not agent owner") }, ErrRefused, `: "Not agent owner"`},
		"revert, long text": {
			func(n *node) { n.account.revert = revert("\x1b[2J" + strings.Repeat("x", 500)) }, ErrRefused,
			`: "\x1b[2J` + strings.Repeat("x", maxReasonBytes-4) + `"`,
		},
		"revert without a reason": {func(n *node) { n.account.revert = []byte{} }, ErrRefused, ""},
	} {
		for liar := range 2 {
			nodes := []*node{newNode(t, oneAgent(t)), newNode(t, oneAgent(t))}
			c.change(nodes[liar])
			_, err := deactivate(t, newRegistrar(t, nodes...))
			if !errors.Is(err, c.want) || (c.want == ErrRefused && err.Error() != ErrRefused.Error()+c.text) {
				t.Errorf("%s, node %d: %v", name, liar, err)
			}
			if len(nodes[0].account.sent)+len(nodes[1].account.sent) != 0 {
				t.Errorf("%s, node %d: sent", name, liar)
			}
		}
	}
}

func TestFunds(t *testing.T) {
	fee := new(big.Int).Mul(big.NewInt(120_000), gwei(21))
	stake := gwei(1e7)
	for name, c := range map[string]struct {
		balance *big.Int
		want    error
	}{
		"exact":          {new(big.Int).Add(stake, fee), nil},
		"one wei short":  {new(big.Int).Sub(new(big.Int).Add(stake, fee), big.NewInt(1)), ErrFunds},
		"only the stake": {stake, ErrFunds},
		"less":           {new(big.Int).Sub(stake, big.NewInt(1)), ErrFunds},
	} {
		n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
		n.account.balance, o.account.balance = c.balance, c.balance
		r := newRegistrar(t, n, o)
		if _, err := r.Commit(t.Context(), apply(t, r), stake); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if name == "less" && len(n.account.estimated) != 0 {
			t.Error("gas is estimated for a stake that the account does not have")
		}
	}
}

// One node that drops a transaction does not stop it, and if every node fails
// the caller still learns the hash.
func TestBroadcast(t *testing.T) {
	n, o := newNode(t, oneAgent(t)), newNode(t, oneAgent(t))
	fail := rpcError("eth_sendRawTransaction", "already known at https://key@node")
	n.hook = fail
	r := newRegistrar(t, n, o)
	if h, err := deactivate(t, r); err != nil || h == (TxHash{}) || len(o.account.sent) != 1 {
		t.Fatalf("one node fails: %s, %v", h, err)
	}
	o.edit(func(o *node) { o.hook = fail })
	h, err := deactivate(t, r)
	if err == nil || h == (TxHash{}) || strings.Contains(err.Error(), "key@node") {
		t.Errorf("every node fails: %s, %v", h, err)
	}
	if text := h.String(); len(text) != 66 || !strings.HasPrefix(text, "0x") {
		t.Errorf("hash %q", text)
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
		"unknown to one":       {ready(8, 1), func(*node) {}, nil, ErrPending},
		"other status":         {ready(8, 1), ready(8, 0), nil, ErrDisagreement},
		"other block":          {ready(8, 1), ready(7, 1), nil, ErrDisagreement},
		"another transaction":  {ready(8, 1), wrongReceipt, nil, ErrDisagreement},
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
		if strings.Contains(text, hex.EncodeToString(seed[:])) || strings.Contains(text, strings.Trim(fmt.Sprint(seed[:]), "[]")) {
			t.Errorf("%T prints the private key", v)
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
		for i, err := range []error{err1, err2, err3, err4, r.Wait(t.Context(), TxHash{})} {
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
	c := testConfig(n, o)
	c.Fetch.Timeout = 300 * time.Millisecond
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
	time.Sleep(2 * c.Fetch.Timeout)
	close(account.release)
	err1, err2 := <-results, <-results
	if err1 != nil || !errors.Is(err2, ErrPending) {
		t.Errorf("first %v, second %v", err1, err2)
	}
}
