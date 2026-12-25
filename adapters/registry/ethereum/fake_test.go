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
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/agentcardregistry"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/secret"
)

const (
	testChain    = 31337
	testRegistry = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
	testDID      = "did:sage:ethereum:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
)

var testNow = time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)

type (
	agentEntry = agentcardregistry.AgentCardStorageAgentMetadata
	keyEntry   = agentcardregistry.AgentCardStorageAgentKey
)

// state is what the fake registry holds in one block.
type state struct {
	agents map[string]agentEntry
	keys   map[[32]byte]keyEntry
}

// clone returns a copy whose maps can be changed.
func (s state) clone() state {
	c := state{agents: map[string]agentEntry{}, keys: map[[32]byte]keyEntry{}}
	for k, v := range s.agents {
		c.agents[k] = v
	}
	for k, v := range s.keys {
		c.keys[k] = v
	}
	return c
}

type fakeBlock struct {
	hash      common.Hash
	time      time.Time
	state     state
	base      *big.Int
	amsterdam bool
}

// node is a JSON-RPC server that answers the calls a Resolver makes from
// blocks that the test puts there.
type node struct {
	url string

	mu        sync.Mutex
	chain     uint64
	finalized uint64
	blocks    []fakeBlock
	requests  []string // methods, and for eth_call the contract function
	account   account
	// hook replaces the answer to a request; ok false leaves it as it is.
	hook func(w http.ResponseWriter, name string) (ok bool)
	// stalled is a method that gets no answer for the time stalls, and none at
	// all if the client gives up before; late is how much later the others get
	// one.
	stalled      string
	stalls, late time.Duration
}

// account is what the node says to a Registrar.
type account struct {
	nonce, pending, gas uint64
	balance, base, tip  *big.Int
	blockGas            uint64
	revert              []byte // the answer to eth_estimateGas, if not nil
	revertCode          int
	behind              bool // does not know the block that a Registrar reads
	stake, deposit      *big.Int
	committed           commitment
	sent                []*types.Transaction
	estimated           []map[string]any
	receipts            map[common.Hash]receipt
}

type receipt struct {
	block  uint64
	status uint64
}

func gwei(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e9)) }

func blockHash(fork string, number int) common.Hash {
	return sha256.Sum256(append([]byte(fork), byte(number>>8), byte(number)))
}

// newNode returns a node with blocks 0 to 9, each with state s, that calls
// block 7 finalized. Block 7 is 15 minutes old.
func newNode(t testing.TB, s state) *node {
	t.Helper()
	n := &node{chain: testChain, finalized: 7, account: account{
		nonce: 5, pending: 5, gas: 100_000, balance: gwei(1e9), base: gwei(10), tip: gwei(1), stake: gwei(1e7),
		blockGas: 60_000_000, revertCode: 3, deposit: new(big.Int),
		receipts: map[common.Hash]receipt{},
	}}
	for i := range 10 {
		n.blocks = append(n.blocks, fakeBlock{
			hash:  blockHash("main", i),
			time:  testNow.Add(-15*time.Minute + time.Duration(i-7)*12*time.Second),
			state: s,
			base:  gwei(10),
		})
	}
	server := httptest.NewServer(n)
	t.Cleanup(server.Close)
	n.url = server.URL
	return n
}

func (n *node) edit(f func(*node)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	f(n)
}

func (n *node) seen() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.requests)
}

func (n *node) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	n.mu.Lock()
	stalled, stalls, late := n.stalled == req.Method, n.stalls, n.late
	n.mu.Unlock()
	if stalled {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(stalls):
		}
	}
	time.Sleep(late)
	n.mu.Lock()
	defer n.mu.Unlock()
	name, result, failure := n.answer(req.Method, req.Params)
	n.requests = append(n.requests, name)
	if n.hook != nil && n.hook(w, name) {
		return
	}
	if name == "eth_estimateGas" && n.account.revert != nil && failure == "" {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{
			"code": n.account.revertCode, "message": "execution reverted", "data": hexutil.Bytes(n.account.revert),
		}})
		return
	}
	if failure != "" {
		replyError(w, failure)
		return
	}
	reply(w, result)
}

// reply writes the result of a request. The client does not compare the id of
// a single answer over HTTP.
func reply(w http.ResponseWriter, result any) bool {
	return json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result}) == nil
}

func replyError(w http.ResponseWriter, text string) bool {
	return json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": -32000, "message": text}}) == nil
}

func (n *node) answer(method string, params []json.RawMessage) (name string, result any, failure string) {
	switch method {
	case "eth_chainId":
		return method, hexutil.Uint64(n.chain), ""
	case "eth_blockNumber":
		return method, hexutil.Uint64(len(n.blocks) - 1), ""
	case "eth_getBlockByNumber":
		var tag string
		_ = json.Unmarshal(params[0], &tag)
		number := n.finalized
		switch tag {
		case "finalized":
		case "latest":
			return method, types.Header{Difficulty: new(big.Int), Number: big.NewInt(9), BaseFee: n.account.base, GasLimit: n.account.blockGas}, ""
		default:
			number = hexutil.MustDecodeUint64(tag)
		}
		if number >= uint64(len(n.blocks)) {
			return method, nil, ""
		}
		b := n.blocks[number]
		header := map[string]any{
			"number": hexutil.Uint64(number), "hash": b.hash, "timestamp": hexutil.Uint64(b.time.Unix()), "baseFeePerGas": (*hexutil.Big)(b.base),
		}
		if b.amsterdam {
			header["blockAccessListHash"] = common.Hash{}
		}
		return method, header, ""
	case "eth_getCode":
		return method, hexutil.Bytes{1}, ""
	case "eth_call":
		return n.call(params)
	}
	return n.answerAccount(method, params)
}

func (n *node) answerAccount(method string, params []json.RawMessage) (name string, result any, failure string) {
	a := &n.account
	switch method {
	case "eth_getTransactionCount":
		if string(params[1]) == `"pending"` {
			return method, hexutil.Uint64(a.pending), ""
		}
		if !n.names(params[1], 8) {
			return method, nil, "not at the block that the other answers come from"
		}
		return method, hexutil.Uint64(a.nonce), ""
	case "eth_getBalance":
		if !n.names(params[1], 8) {
			return method, nil, "not at the block that the other answers come from"
		}
		return method, (*hexutil.Big)(a.balance), ""
	case "eth_maxPriorityFeePerGas":
		return method, (*hexutil.Big)(a.tip), ""
	case "eth_estimateGas":
		var call map[string]any
		_ = json.Unmarshal(params[0], &call)
		a.estimated = append(a.estimated, call)
		if len(params) > 1 && (a.behind || !n.names(params[1], 8)) {
			return method, nil, "header not found"
		}
		return method, hexutil.Uint64(a.gas), ""
	case "eth_sendRawTransaction":
		var raw hexutil.Bytes
		_ = json.Unmarshal(params[0], &raw)
		tx := new(types.Transaction)
		if err := tx.UnmarshalBinary(raw); err != nil {
			return method, nil, err.Error()
		}
		a.sent = append(a.sent, tx)
		return method, tx.Hash(), ""
	case "eth_getTransactionReceipt":
		var h common.Hash
		_ = json.Unmarshal(params[0], &h)
		got, ok := a.receipts[h]
		if !ok {
			return method, nil, ""
		}
		return method, types.Receipt{
			Type: types.DynamicFeeTxType, Status: got.status, TxHash: h, Logs: []*types.Log{},
			BlockHash: n.blocks[got.block].hash, BlockNumber: new(big.Int).SetUint64(got.block),
		}, ""
	}
	return method, nil, "method not found"
}

// names reports whether a parameter is the hash of the given block.
func (n *node) names(param json.RawMessage, number int) bool {
	var at struct {
		BlockHash *common.Hash `json:"blockHash"`
	}
	return json.Unmarshal(param, &at) == nil && at.BlockHash != nil && *at.BlockHash == n.blocks[number].hash
}

func (n *node) call(params []json.RawMessage) (name string, result any, failure string) {
	var msg struct {
		To    common.Address `json:"to"`
		Input hexutil.Bytes  `json:"input"`
	}
	var at struct {
		BlockHash *common.Hash `json:"blockHash"`
	}
	_ = json.Unmarshal(params[0], &msg)
	_ = json.Unmarshal(params[1], &at)
	contract, err := agentcardregistry.AgentCardRegistryMetaData.GetAbi()
	if err != nil {
		return "eth_call", nil, err.Error()
	}
	method, err := contract.MethodById(msg.Input)
	if err != nil {
		return "eth_call", nil, err.Error()
	}
	if msg.To != common.HexToAddress(testRegistry) || at.BlockHash == nil {
		return method.Name, nil, "wrong contract, or a call without a block hash"
	}
	i := slices.IndexFunc(n.blocks, func(b fakeBlock) bool { return b.hash == *at.BlockHash })
	if i < 0 {
		return method.Name, nil, "header not found"
	}
	args, err := method.Inputs.Unpack(msg.Input[4:])
	if err != nil {
		return method.Name, nil, err.Error()
	}
	var out []byte
	switch a := n.account; method.Name {
	case "registrationStake":
		out, err = method.Outputs.Pack(a.stake)
	case "commitmentDeposits":
		out, err = method.Outputs.Pack(a.deposit)
	case "registrationCommitments":
		made := new(big.Int)
		if !a.committed.made.IsZero() {
			made.SetInt64(a.committed.made.Unix())
		}
		out, err = method.Outputs.Pack(a.committed.hash, made, a.committed.revealed)
	}
	if out != nil || err != nil {
		return method.Name, hexutil.Bytes(out), ""
	}
	out, err = n.blocks[i].state.read(method, args)
	if err != nil {
		return method.Name, nil, err.Error()
	}
	return method.Name, hexutil.Bytes(out), ""
}

// read answers like the contract: an unknown DID or key gives an empty entry.
func (s state) read(method *abi.Method, args []any) ([]byte, error) {
	switch method.Name {
	case "didToAgentId":
		if _, ok := s.agents[args[0].(string)]; !ok {
			return method.Outputs.Pack([32]byte{})
		}
		return method.Outputs.Pack(agentID(args[0].(string)))
	case "getAgent", "getAgentByDID":
		a := s.agent(args[0])
		for _, v := range []**big.Int{&a.RegisteredAt, &a.UpdatedAt, &a.ChainId} {
			if *v == nil {
				*v = new(big.Int)
			}
		}
		return method.Outputs.Pack(a)
	}
	k := s.keys[args[0].([32]byte)]
	if k.RegisteredAt == nil {
		k.RegisteredAt = new(big.Int)
	}
	return method.Outputs.Pack(k)
}

func agentID(d string) [32]byte { return sha256.Sum256([]byte(d)) }

// agent finds an entry by DID or by agent ID.
func (s state) agent(by any) agentEntry {
	for d, a := range s.agents {
		if by == d || by == agentID(d) {
			return a
		}
	}
	return agentEntry{}
}

// signer returns a test key made from label.
func signer(t testing.TB, label string, mk func(secret.Bytes) (crypto.Signer, error)) crypto.Signer {
	t.Helper()
	seed := sha256.Sum256([]byte("sage/adapters/registry/ethereum/" + label))
	s, err := mk(secret.From(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// registered returns a key as the registry stores it, with its proof.
func registered(t testing.TB, d string, typ did.KeyType, s crypto.Signer) keyEntry {
	t.Helper()
	data := s.Public().Bytes()
	proof, err := crypto.SignPoP(context.Background(), s, d, data)
	if err != nil {
		t.Fatal(err)
	}
	return keyEntry{
		KeyType: uint8(typ), KeyData: data, Signature: proof.Bytes(), Verified: true,
		RegisteredAt: big.NewInt(testNow.Add(-time.Hour).Unix()),
	}
}

// with returns a copy of s in which the agent of testDID is what f makes of
// it, listing keys. No keys leaves its keys as they are.
func (s state) with(f func(*agentEntry), keys ...keyEntry) state {
	c := s.clone()
	a := c.agents[testDID]
	if len(keys) > 0 {
		a.KeyHashes = nil
	}
	for _, k := range keys {
		h := gethcrypto.Keccak256Hash(k.KeyData)
		a.KeyHashes = append(a.KeyHashes, h)
		c.keys[h] = k
	}
	if f != nil {
		f(&a)
	}
	c.agents[testDID] = a
	return c
}

// oneAgent returns the state with one active agent that has an Ed25519 and a
// secp256k1 key, in that order.
func oneAgent(t testing.TB) state {
	t.Helper()
	hour := big.NewInt(testNow.Add(-time.Hour).Unix())
	return state{}.with(func(a *agentEntry) {
		a.Did, a.Name, a.Description, a.Endpoint = testDID, "agent", "an agent", "https://agent.example"
		a.Capabilities = `{"skills": ["sum"], "limit": 1}`
		a.Owner = common.HexToAddress("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
		a.RegisteredAt, a.UpdatedAt, a.ChainId = hour, hour, big.NewInt(testChain)
		a.Active = true
		a.KemPublicKey = bytes.Repeat([]byte{9}, 32)
	},
		registered(t, testDID, did.KeyTypeEd25519, signer(t, "ed25519", crypto.NewEd25519Signer)),
		registered(t, testDID, did.KeyTypeECDSA, signer(t, "secp256k1", crypto.NewSecp256k1Signer)),
	)
}

func testConfig(nodes ...*node) Config {
	c := DefaultConfig(testChain, testRegistry)
	c.Clock = clock.NewFixed(testNow)
	for _, n := range nodes {
		c.Endpoints = append(c.Endpoints, n.url)
	}
	return c
}

// registrarConfig is testConfig with the clock at the latest block.
func registrarConfig(nodes ...*node) Config {
	c := testConfig(nodes...)
	c.Clock = clock.NewFixed(nodes[0].blocks[9].time)
	return c
}

func newResolver(t testing.TB, c Config) *Resolver {
	t.Helper()
	r, err := NewResolver(c)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func mustDID(t testing.TB, s string) did.DID {
	t.Helper()
	d, err := did.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
