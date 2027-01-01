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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/ethclient/simulated"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"

	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/agentcardregistry"
	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/ethtx"
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
)

const (
	chainID = 1337 // of every simulated chain
	epoch   = 32   // the simulated chain finalizes every 32nd block
)

// bytecode returns the creation bytecode of the contracts, after a check that
// the file names the commit that the bindings are generated from. That the
// bytecode is what this commit compiles to, only running the script shows.
func bytecode(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile("testdata/contracts.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Commit    string            `json:"commit"`
		Contracts map[string]string `json:"contracts"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	pin, err := os.ReadFile("../../../../.contracts-version")
	if err != nil {
		t.Fatal(err)
	}
	if file.Commit != strings.TrimSpace(string(pin)) {
		t.Fatalf("testdata/contracts.json is from %s, not from the commit in .contracts-version; run tools/scripts/gen-chaintest-contracts.sh", file.Commit)
	}
	return file.Contracts
}

func signer(t *testing.T, label string, mk func(secret.Bytes) (crypto.Signer, error)) crypto.Signer {
	t.Helper()
	seed := sha256.Sum256([]byte("sage/adapters/registry/ethereum/chaintest/" + label))
	s, err := mk(secret.From(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// chain is a simulated chain with a deployed registry.
type chain struct {
	t        *testing.T
	backend  *simulated.Backend
	account  crypto.Signer // pays for the transactions and owns the agents
	address  common.Address
	registry common.Address
	bound    *agentcardregistry.AgentCardRegistry
	node     *rpc.Client // the JSON-RPC interface of the chain
	live     bool        // serve behaves like a network that runs now
	blocks   sync.Mutex  // held while the backend adds a block, see block
}

// block adds a block. The test and the handler of serve both do, and the
// simulated backend does not lock.
func (c *chain) block() {
	c.blocks.Lock()
	defer c.blocks.Unlock()
	c.backend.Commit()
}

// adjust adds a block that is d later.
func (c *chain) adjust(d time.Duration) error {
	c.blocks.Lock()
	defer c.blocks.Unlock()
	return c.backend.AdjustTime(d)
}

// newChain follows the rules of Ethereum mainnet before Amsterdam, which
// go-ethereum 1.17.12 schedules for 2027-01-26: they end with Osaka. The
// simulated chain would have those of later forks.
func newChain(t *testing.T) *chain { return newChainAt(t, false) }

// newChainAt has the rules of Amsterdam too, if asked for, as Sepolia does.
func newChainAt(t *testing.T, amsterdam bool) *chain {
	t.Helper()
	code := bytecode(t)
	account := signer(t, "account", crypto.NewSecp256k1Signer)
	address, err := ethtx.Address(account)
	if err != nil {
		t.Fatal(err)
	}
	c := &chain{t: t, account: account, address: address}
	// Not t.TempDir, whose path is too long for a socket.
	dir, err := os.MkdirTemp("", "sage")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "rpc")
	c.backend = simulated.NewBackend(types.GenesisAlloc{address: {Balance: big.NewInt(9 * params.Ether)}},
		func(n *node.Config, e *ethconfig.Config) {
			n.IPCPath = socket
			cfg := *e.Genesis.Config
			cfg.AmsterdamTime, cfg.BogotaTime = nil, nil
			if amsterdam {
				cfg.AmsterdamTime = new(uint64)
			}
			e.Genesis.Config = &cfg
		})
	t.Cleanup(func() { _ = c.backend.Close() })
	if c.node, err = rpc.DialIPC(t.Context(), socket); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.node.Close)

	verifier := c.deploy(abi.ABI{}, code["Ed25519Verifier"])
	hook := c.deploy(abi.ABI{}, code["AgentCardVerifyHook"])
	contract, err := agentcardregistry.AgentCardRegistryMetaData.GetAbi()
	if err != nil {
		t.Fatal(err)
	}
	c.registry = c.deploy(*contract, code["AgentCardRegistry"], hook, verifier)
	if c.bound, err = agentcardregistry.NewAgentCardRegistry(c.registry, c.backend.Client()); err != nil {
		t.Fatal(err)
	}
	c.block() // a Registrar reads one block behind the latest
	return c
}

// opts signs through ethtx, as the adapter does.
func (c *chain) opts() *bind.TransactOpts {
	return &bind.TransactOpts{
		From: c.address, Context: c.t.Context(),
		Signer: func(from common.Address, tx *types.Transaction) (*types.Transaction, error) {
			return ethtx.Sign(c.t.Context(), c.account, chainID, tx)
		},
	}
}

func (c *chain) deploy(contract abi.ABI, code string, args ...any) common.Address {
	c.t.Helper()
	at, tx, _, err := bind.DeployContract(c.opts(), contract, common.FromHex(code), c.backend.Client(), args...)
	c.mine(tx, err)
	return at
}

// mine puts tx into a block of its own and checks that it succeeded.
func (c *chain) mine(tx *types.Transaction, err error) {
	c.t.Helper()
	if err != nil {
		c.t.Fatal(err)
	}
	c.block()
	receipt, err := c.backend.Client().TransactionReceipt(c.t.Context(), tx.Hash())
	if err != nil {
		c.t.Fatal(err)
	}
	if receipt.Status != types.ReceiptStatusSuccessful {
		c.t.Fatal("transaction reverted")
	}
}

func (c *chain) wait(d time.Duration) {
	c.t.Helper()
	if err := c.adjust(d); err != nil {
		c.t.Fatal(err)
	}
}

func (c *chain) head() *types.Header {
	c.t.Helper()
	h, err := c.backend.Client().HeaderByNumber(c.t.Context(), nil)
	if err != nil {
		c.t.Fatal(err)
	}
	return h
}

// finalize adds blocks until everything so far is finalized.
func (c *chain) finalize() {
	c.t.Helper()
	for target := (c.head().Number.Uint64()/epoch + 1) * epoch; c.head().Number.Uint64() < target; {
		c.block()
	}
}

// registrar returns the Registrar of the account that owns the agents.
func (c *chain) registrar() *ethereum.Registrar {
	c.t.Helper()
	return c.registrarWith(c.serve())
}

// registrarWith returns a Registrar that uses the given nodes. Its clock is the
// time of the chain, which the tests move.
func (c *chain) registrarWith(nodes ...string) *ethereum.Registrar {
	c.t.Helper()
	cfg := ethereum.DefaultConfig(chainID, c.registry.Hex(), nodes...)
	cfg.SingleTrustedNode, cfg.Clock = len(nodes) == 1, chainClock{c}
	r, err := ethereum.NewRegistrar(cfg, c.account, big.NewInt(params.Ether/10))
	if err != nil {
		c.t.Fatal(err)
	}
	return r
}

type chainClock struct{ c *chain }

func (k chainClock) Now() (time.Time, error) {
	h, err := k.c.backend.Client().HeaderByNumber(context.Background(), nil)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(int64(h.Time), 0), nil
}

// settle puts a transaction of r into a block that r accepts as mined.
func (c *chain) settle(r *ethereum.Registrar, h ethereum.TxHash, err error) {
	c.t.Helper()
	if err != nil {
		c.t.Fatal(err)
	}
	c.block()
	c.block()
	if err := r.Wait(c.t.Context(), h); err != nil {
		c.t.Fatal(err)
	}
}

// registration describes an agent with the given signing keys.
func registration(d did.DID, keys ...crypto.Signer) ethereum.Registration {
	return ethereum.Registration{
		DID: d, Name: "agent", Description: "an agent", Endpoint: "https://agent.example",
		Capabilities: []byte(`{"skills":["sum"],"limit":1}`), Keys: keys,
	}
}

// wake adds blocks that are dated now. A Registrar refuses a chain whose blocks
// are more than two minutes old, and a slow machine can need that long between
// newChain and the first command, to build the tools and to make their keys.
func (c *chain) wake() {
	c.block()
	c.block()
}

// pass adds blocks, so that the one that a Registrar reads is d later.
func (c *chain) pass(d time.Duration) {
	c.t.Helper()
	c.wait(d)
	c.block()
	c.block()
}

// commit makes an application and commits the account to it.
func (c *chain) commit(r *ethereum.Registrar, reg ethereum.Registration) ethereum.Application {
	c.t.Helper()
	ctx := c.t.Context()
	a, err := r.Apply(ctx, reg)
	if err != nil {
		c.t.Fatal(err)
	}
	stake, err := r.Stake(ctx)
	if err != nil {
		c.t.Fatal(err)
	}
	h, err := r.Commit(ctx, a, stake)
	c.settle(r, h, err)
	return a
}

// register registers and activates an agent. The second step comes as soon as
// the Registrar allows it.
func (c *chain) register(r *ethereum.Registrar, reg ethereum.Registration) {
	c.t.Helper()
	ctx := c.t.Context()
	a := c.commit(r, reg)
	if _, err := r.Register(ctx, a); !errors.Is(err, ethereum.ErrStep) {
		c.t.Errorf("registered directly after the commitment: %v", err)
	}
	c.pass(time.Minute)
	h, err := r.Register(ctx, a)
	c.settle(r, h, err)
	if p, err := r.Progress(ctx, a); err != nil || p.Stage != ethereum.Registered {
		c.t.Errorf("after the registration: %+v, %v", p, err)
	}
	c.pass(2 * time.Hour)
	h, err = r.Activate(ctx, reg.DID)
	c.settle(r, h, err)
}

// refuse is the answer to method of a node that says that the registry reverts
// the transaction with why, a text of at most 32 bytes.
func refuse(method, why string) map[string]map[string]any {
	data := fmt.Sprintf("0x08c379a0%064x%064x%-64s", 32, len(why), hex.EncodeToString([]byte(why)))
	return map[string]map[string]any{method: {"error": map[string]any{
		"code": 3, "message": "execution reverted: " + why, "data": strings.ReplaceAll(data, " ", "0"),
	}}}
}

// serve makes the chain reachable as a JSON-RPC node over HTTP. If the chain is
// live, a transaction is in a block at once, with another block after it, and
// no finalized block is dated later than now, so that a verifier with the real
// clock can read a chain that wait moved into the future.
func (c *chain) serve() string { return c.serveExcept(nil) }

// serveExcept is serve with other answers to the methods that lie names: an
// "error" or a "result".
func (c *chain) serveExcept(lie map[string]map[string]any) string {
	c.t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params []any           `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reply := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if answer, ok := lie[req.Method]; ok {
			maps.Copy(reply, answer)
			_ = json.NewEncoder(w).Encode(reply)
			return
		}
		var result json.RawMessage
		if err := c.node.CallContext(r.Context(), &result, req.Method, req.Params...); err != nil {
			failure := map[string]any{"code": -32000, "message": err.Error()}
			var coded rpc.Error
			if errors.As(err, &coded) {
				failure["code"] = coded.ErrorCode()
			}
			var detailed rpc.DataError
			if errors.As(err, &detailed) {
				failure["data"] = detailed.ErrorData()
			}
			reply["error"] = failure
		} else {
			reply["result"] = result
			if c.live && req.Method == "eth_sendRawTransaction" {
				c.block()
				c.block()
			}
			if c.live && req.Method == "eth_getBlockByNumber" && req.Params[0] == "finalized" {
				reply["result"] = redate(result)
			}
		}
		_ = json.NewEncoder(w).Encode(reply)
	}))
	c.t.Cleanup(server.Close)
	return server.URL
}

func redate(block json.RawMessage) any {
	var b map[string]any
	if err := json.Unmarshal(block, &b); err != nil || b == nil {
		return block
	}
	at, _ := b["timestamp"].(string)
	seconds, err := hexutil.DecodeUint64(at)
	if err != nil {
		return block
	}
	b["timestamp"] = hexutil.EncodeUint64(min(seconds, uint64(time.Now().Unix())))
	return b
}

// resolver returns a resolver that reads the chains, and the policy to
// evaluate its records. The clock stands at the head of c.
func (c *chain) resolver(others ...*chain) (*ethereum.Resolver, did.Policy) {
	c.t.Helper()
	cfg := ethereum.DefaultConfig(chainID, c.registry.Hex(), c.serve())
	for _, o := range others {
		cfg.Endpoints = append(cfg.Endpoints, o.serve())
	}
	cfg.SingleTrustedNode = len(others) == 0
	cfg.Clock = clock.NewFixed(time.Unix(int64(c.head().Time), 0))
	r, err := ethereum.NewResolver(cfg)
	if err != nil {
		c.t.Fatal(err)
	}
	settings, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)))
	if err != nil {
		c.t.Fatal(err)
	}
	return r, did.Policy{Clock: cfg.Clock, Settings: settings}
}

func parse(t *testing.T, s string) did.DID {
	t.Helper()
	d, err := did.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (c *chain) didString() string {
	return "did:sage:ethereum:" + strings.ToLower(c.address.Hex())
}

// An agent that the Registrar registered resolves to a record that the core
// accepts, and a key that the owner revoked is not used any more. The first key
// is once an Ed25519 key and once a secp256k1 key.
func TestLifeOfAnAgent(t *testing.T) {
	ed := func(label string) crypto.Signer { return signer(t, label, crypto.NewEd25519Signer) }
	k1 := func(label string) crypto.Signer { return signer(t, label, crypto.NewSecp256k1Signer) }
	for name, c := range map[string]struct {
		first, added crypto.Signer
		both         crypto.Signer // the key in use while both are listed (06 section 3.1)
	}{
		"Ed25519":   {ed("ed25519"), k1("secp256k1"), k1("secp256k1")},
		"secp256k1": {k1("secp256k1"), ed("ed25519"), k1("secp256k1")},
	} {
		t.Run(name, func(t *testing.T) { live(t, newChain(t), c.first, c.added, c.both) })
		t.Run(name+", Amsterdam", func(t *testing.T) { live(t, newChainAt(t, true), c.first, c.added, c.both) })
	}
}

func kemKey(t *testing.T, fill byte) crypto.X25519PublicKey {
	t.Helper()
	k, err := crypto.ParseX25519PublicKey(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func live(t *testing.T, c *chain, first, added, both crypto.Signer) {
	ctx, d, w := t.Context(), parse(t, c.didString()), c.registrar()
	reg := registration(d, first)
	reg.KEMKey = kemKey(t, 9)
	c.register(w, reg)

	// evaluate returns the key that a verifier uses once the state is final.
	evaluate := func() (crypto.PublicKey, did.Record, error) {
		t.Helper()
		c.finalize()
		r, policy := c.resolver()
		rec, _, err := r.Resolve(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		agent, err := did.ResolveAgent(ctx, r, d, policy)
		if err != nil {
			return nil, rec, err
		}
		return agent.SigningKey().PublicKey(), rec, nil
	}
	key, rec, err := evaluate()
	if err != nil || !key.Equal(first.Public()) {
		t.Fatalf("the registered key was not selected: %v", err)
	}
	if rec.Name != "agent" || rec.Endpoint != "https://agent.example" || string(rec.Capabilities) != `{"skills":["sum"],"limit":1}` ||
		rec.Owner != w.Account() || rec.CreatedAt.IsZero() || !rec.Keys[0].Verified {
		t.Errorf("record %+v", rec)
	}
	// kem checks that others encrypt to the key with the given bytes and that
	// the agent lists it, or that it has none.
	kem := func(want []byte) {
		t.Helper()
		if !bytes.Equal(rec.PublicKEMKey, want) {
			t.Errorf("KEM key %x, want %x", rec.PublicKEMKey, want)
		}
		for _, k := range rec.Keys {
			if k.Type == did.KeyTypeX25519 && !bytes.Equal(k.KeyData, want) {
				t.Errorf("the agent lists %x too", k.KeyData)
			}
		}
	}
	kem(reg.KEMKey.Bytes())
	h, err := w.SetKEMKey(ctx, d, kemKey(t, 11))
	c.settle(w, h, err)
	if _, rec, err = evaluate(); err != nil {
		t.Fatal(err)
	}
	kem(kemKey(t, 11).Bytes())
	h, err = w.RevokeKey(ctx, d, kemKey(t, 11).Bytes())
	c.settle(w, h, err)
	if _, rec, err = evaluate(); err != nil || len(rec.Keys) != 1 {
		t.Fatalf("after the KEM key was revoked: %v", err)
	}
	kem(nil)
	if _, err := w.RevokeKey(ctx, d, first.Public().Bytes()); !errors.Is(err, ethereum.ErrRefused) {
		t.Errorf("the last key was revoked: %v", err)
	}

	h, err = w.Update(ctx, d, "https://moved.example", nil)
	c.settle(w, h, err)
	h, err = w.AddKey(ctx, d, added)
	c.settle(w, h, err)
	if key, rec, err = evaluate(); err != nil || !key.Equal(both.Public()) || len(rec.Keys) != 2 {
		t.Fatalf("after a key was added: %v", err)
	}
	if rec.Endpoint != "https://moved.example" || rec.Capabilities != nil {
		t.Errorf("after the update: %s, %s", rec.Endpoint, rec.Capabilities)
	}
	if _, err := w.AddKey(ctx, d, added); !errors.Is(err, ethereum.ErrRefused) {
		t.Errorf("a key was added twice: %v", err)
	}

	h, err = w.RevokeKey(ctx, d, first.Public().Bytes())
	c.settle(w, h, err)
	if key, rec, err = evaluate(); err != nil || !key.Equal(added.Public()) || len(rec.Keys) != 1 {
		t.Fatalf("the revoked key is still in use: %v", err)
	}
	if _, err := w.RevokeKey(ctx, d, first.Public().Bytes()); !errors.Is(err, ethereum.ErrNotListed) {
		t.Errorf("a key was revoked twice: %v", err)
	}

	h, err = w.Deactivate(ctx, d)
	c.settle(w, h, err)
	var refused *core.Rejection
	if _, _, err = evaluate(); !errors.As(err, &refused) || refused.Reason() != obs.ReasonInactive {
		t.Errorf("deactivated agent: %v", err)
	}
	// Again, as after a timeout; the agent still comes back.
	h, err = w.Deactivate(ctx, d)
	c.settle(w, h, err)
	h, err = w.Activate(ctx, d)
	c.settle(w, h, err)
	if _, _, err = evaluate(); err != nil {
		t.Errorf("activated again: %v", err)
	}

	r, _ := c.resolver()
	if _, _, err := r.Resolve(ctx, parse(t, "did:sage:ethereum:0x0000000000000000000000000000000000000001")); !errors.Is(err, ethereum.ErrNotFound) {
		t.Errorf("a DID that is not registered: %v", err)
	}
}

// A change becomes visible with finality, not before, so a reorganisation of
// the blocks after it changes nothing that the resolver returned.
func TestReorganisation(t *testing.T) {
	c := newChain(t)
	name := c.didString()
	c.register(c.registrar(), registration(parse(t, name), signer(t, "ed25519", crypto.NewEd25519Signer)))
	agentID, err := c.bound.DidToAgentId(nil, name)
	if err != nil {
		t.Fatal(err)
	}
	c.finalize()
	fork := c.head()

	active := func() bool {
		t.Helper()
		r, _ := c.resolver()
		rec, o, err := r.Resolve(t.Context(), parse(t, name))
		if err != nil {
			t.Fatal(err)
		}
		if o.Block > fork.Number.Uint64() {
			t.Fatalf("block %d is not finalized", o.Block)
		}
		return rec.IsActive
	}
	change, err := c.bound.DeactivateAgentByHash(c.opts(), agentID)
	c.mine(change, err)
	if entry, err := c.bound.GetAgentByDID(nil, name); err != nil || entry.Active {
		t.Fatalf("the change is not in the latest block: %v", err)
	}
	if !active() {
		t.Error("a change was observed before it was finalized")
	}

	if err := c.backend.Fork(fork.Hash()); err != nil {
		t.Fatal(err)
	}
	// The node would put the transaction of the lost block into the new one, so
	// another transaction takes its place.
	other, err := ethtx.Sign(t.Context(), c.account, chainID, types.NewTx(&types.DynamicFeeTx{
		Nonce: change.Nonce(), GasTipCap: new(big.Int).Mul(change.GasTipCap(), big.NewInt(2)),
		GasFeeCap: new(big.Int).Mul(change.GasFeeCap(), big.NewInt(2)), Gas: params.TxGas, To: &c.address,
	}))
	if err != nil {
		t.Fatal(err)
	}
	// The pool of the node follows the fork a little later. Until then the
	// nonce is too low for it.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if err = c.backend.Client().SendTransaction(t.Context(), other); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	c.block()
	c.block()
	if entry, err := c.bound.GetAgentByDID(nil, name); err != nil || !entry.Active {
		t.Fatalf("the chain was not reorganised: %v", err)
	}
	if !active() {
		t.Error("the reorganisation changed the result")
	}
}

// Two nodes on different forks do not give a record, though each of them is an
// honest view of its own chain.
func TestNodesOnDifferentForks(t *testing.T) {
	a, b := newChain(t), newChain(t)
	name := a.didString()
	a.register(a.registrar(), registration(parse(t, name), signer(t, "ed25519", crypto.NewEd25519Signer)))
	b.register(b.registrar(), registration(parse(t, name), signer(t, "other", crypto.NewEd25519Signer)))
	a.finalize()
	b.finalize()
	if a.registry != b.registry {
		t.Fatal("the registry has different addresses")
	}
	r, _ := a.resolver(b)
	if _, _, err := r.Resolve(t.Context(), parse(t, name)); !errors.Is(err, ethereum.ErrDisagreement) {
		t.Errorf("got %v", err)
	}
	same, _ := a.resolver(a)
	if _, _, err := same.Resolve(t.Context(), parse(t, name)); err != nil {
		t.Errorf("two nodes on one chain: %v", err)
	}
}
