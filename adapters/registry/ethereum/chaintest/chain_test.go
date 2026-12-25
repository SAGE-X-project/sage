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
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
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
}

func newChain(t *testing.T) *chain {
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
		func(n *node.Config, _ *ethconfig.Config) { n.IPCPath = socket })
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
	c.backend.Commit()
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
	if err := c.backend.AdjustTime(d); err != nil {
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
		c.backend.Commit()
	}
}

// proof signs the challenge of 06 section 4 for the key of s.
func (c *chain) proof(d string, s crypto.Signer) []byte {
	c.t.Helper()
	sig, err := crypto.SignPoP(c.t.Context(), s, d, s.Public().Bytes())
	if err != nil {
		c.t.Fatal(err)
	}
	return sig.Bytes()
}

// register registers and activates an agent with the given signing keys.
func (c *chain) register(d string, keys ...crypto.Signer) (agentID [32]byte) {
	c.t.Helper()
	p := agentcardregistry.AgentCardStorageRegistrationParams{
		Did: d, Name: "agent", Description: "an agent", Endpoint: "https://agent.example",
		Capabilities: `{"skills":["sum"],"limit":1}`, Salt: [32]byte{1},
	}
	for _, k := range keys {
		p.Keys = append(p.Keys, k.Public().Bytes())
		p.KeyTypes = append(p.KeyTypes, uint8(keyType(k)))
		p.Signatures = append(p.Signatures, c.proof(d, k))
	}
	pay := c.opts()
	stake, err := c.bound.RegistrationStake(nil)
	if err != nil {
		c.t.Fatal(err)
	}
	pay.Value = stake
	c.mine(c.bound.CommitRegistration(pay, commitment(c.t, p, c.address)))
	c.wait(2 * time.Minute)
	c.mine(c.bound.RegisterAgentWithParams(c.opts(), p))
	if agentID, err = c.bound.DidToAgentId(nil, d); err != nil {
		c.t.Fatal(err)
	}
	c.wait(2 * time.Hour)
	c.mine(c.bound.ActivateAgent(c.opts(), agentID))
	return agentID
}

func keyType(s crypto.Signer) did.KeyType {
	if s.Public().Alg() == crypto.AlgEd25519 {
		return did.KeyTypeEd25519
	}
	return did.KeyTypeECDSA
}

// commitment is keccak256(abi.encode(did, keys, owner, salt, chainId)).
func commitment(t *testing.T, p agentcardregistry.AgentCardStorageRegistrationParams, owner common.Address) [32]byte {
	t.Helper()
	var args abi.Arguments
	for _, name := range []string{"string", "bytes[]", "address", "bytes32", "uint256"} {
		typ, err := abi.NewType(name, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		args = append(args, abi.Argument{Type: typ})
	}
	packed, err := args.Pack(p.Did, p.Keys, owner, p.Salt, big.NewInt(chainID))
	if err != nil {
		t.Fatal(err)
	}
	return gethcrypto.Keccak256Hash(packed)
}

// serve makes the chain reachable as a JSON-RPC node over HTTP.
func (c *chain) serve() string {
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
		var result json.RawMessage
		if err := c.node.CallContext(r.Context(), &result, req.Method, req.Params...); err != nil {
			reply["error"] = map[string]any{"code": -32000, "message": err.Error()}
		} else {
			reply["result"] = result
		}
		_ = json.NewEncoder(w).Encode(reply)
	}))
	c.t.Cleanup(server.Close)
	return server.URL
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

// An agent that the contract accepted resolves to a record that the core
// accepts, and a key that the owner revoked is not used any more.
func TestLifeOfAnAgent(t *testing.T) {
	c := newChain(t)
	ed, k1 := signer(t, "ed25519", crypto.NewEd25519Signer), signer(t, "secp256k1", crypto.NewSecp256k1Signer)
	name := c.didString()
	d := parse(t, name)
	agentID := c.register(name, ed)
	c.finalize()

	evaluate := func() (did.Agent, did.Record, error) {
		t.Helper()
		r, policy := c.resolver()
		rec, _, err := r.Resolve(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		agent, err := did.ResolveAgent(t.Context(), r, d, policy)
		return agent, rec, err
	}
	agent, rec, err := evaluate()
	if err != nil || !agent.SigningKey().PublicKey().Equal(ed.Public()) {
		t.Fatalf("the registered key was not selected: %v", err)
	}
	if rec.Name != "agent" || rec.Endpoint != "https://agent.example" || string(rec.Capabilities) != `{"skills":["sum"],"limit":1}` ||
		rec.Owner != c.address.Hex() || rec.CreatedAt.IsZero() || !rec.Keys[0].Verified {
		t.Errorf("record %+v", rec)
	}

	c.mine(c.bound.AddKey(c.opts(), agentID, k1.Public().Bytes(), uint8(did.KeyTypeECDSA), c.proof(name, k1)))
	c.finalize()
	if agent, _, err = evaluate(); err != nil || !agent.SigningKey().PublicKey().Equal(k1.Public()) {
		t.Fatalf("the added secp256k1 key was not selected: %v", err)
	}

	c.mine(c.bound.RevokeKey(c.opts(), agentID, gethcrypto.Keccak256Hash(k1.Public().Bytes())))
	c.finalize()
	if agent, rec, err = evaluate(); err != nil || !agent.SigningKey().PublicKey().Equal(ed.Public()) || len(rec.Keys) != 1 {
		t.Fatalf("the revoked key is still in use: %v", err)
	}

	c.mine(c.bound.DeactivateAgentByHash(c.opts(), agentID))
	c.finalize()
	var refused *core.Rejection
	if _, _, err = evaluate(); !errors.As(err, &refused) || refused.Reason() != obs.ReasonInactive {
		t.Errorf("deactivated agent: %v", err)
	}

	r, _ := c.resolver()
	if _, _, err := r.Resolve(t.Context(), parse(t, "did:sage:ethereum:0x0000000000000000000000000000000000000001")); !errors.Is(err, ethereum.ErrNotFound) {
		t.Errorf("a DID that is not registered: %v", err)
	}
}

// A change becomes visible with finality, not before, so a reorganisation of
// the blocks after it changes nothing that the resolver returned.
func TestReorganisation(t *testing.T) {
	c := newChain(t)
	name := c.didString()
	agentID := c.register(name, signer(t, "ed25519", crypto.NewEd25519Signer))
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
	c.backend.Commit()
	c.backend.Commit()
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
	a.register(name, signer(t, "ed25519", crypto.NewEd25519Signer))
	b.register(name, signer(t, "other", crypto.NewEd25519Signer))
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
