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

package main

import (
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
)

// What a node does with the transactions that it gets.
const (
	mines   = iota // they are in a block at once
	reverts        // the same, but they fail there
	loses          // they never get into a block
	refuses        // it expects the registry to refuse them
)

// node is a JSON-RPC server for one registry. It knows the commitment and the
// stake of the account, and lists every DID. Its time is that of the computer.
type node struct {
	url string

	mu       sync.Mutex
	down     bool // every request fails
	busy     int  // so many transactions it refuses to take
	away     common.Hash
	does     int
	hash     []byte // the commitment of the account
	made     time.Time
	revealed bool
	deposit  *big.Int
	sent     []*types.Transaction
	receipts map[common.Hash]uint64
	hold     func() // called instead of an answer to a transaction
}

// stake is 0.01 ether.
var stake = big.NewInt(1e16)

func newNode(t *testing.T) *node {
	t.Helper()
	n := &node{hash: make([]byte, 32), deposit: new(big.Int), receipts: map[common.Hash]uint64{}}
	server := httptest.NewServer(n)
	t.Cleanup(server.Close)
	n.url = server.URL
	return n
}

func (n *node) edit(f func(n *node)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	f(n)
}

// calls returns the transactions that the node got, by function.
func (n *node) calls() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := []string{}
	for _, tx := range n.sent {
		out = append(out, function(tx.Data()))
	}
	return out
}

func (n *node) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var req struct {
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || n.down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	if req.Method == "eth_sendRawTransaction" && n.hold != nil {
		n.hold()
		return
	}
	reply := map[string]any{"jsonrpc": "2.0", "id": 1}
	if req.Method == "eth_estimateGas" && n.does == refuses {
		reason := []byte("Not today")
		data := append(gethcrypto.Keccak256([]byte("Error(string)"))[:4], word(32)...)
		data = append(append(data, word(int64(len(reason)))...), common.RightPadBytes(reason, 32)...)
		reply["error"] = map[string]any{"code": 3, "message": "execution reverted", "data": hexutil.Bytes(data)}
	} else if req.Method == "eth_sendRawTransaction" && n.turnsAway(transaction(req.Params)) {
		reply["error"] = map[string]any{"code": -32000, "message": "nonce too low"}
	} else {
		reply["result"] = n.answer(req.Method, req.Params)
	}
	_ = json.NewEncoder(w).Encode(reply)
}

// turnsAway reports whether the node refuses to take tx, however often it gets it.
func (n *node) turnsAway(tx *types.Transaction) bool {
	if n.busy > 0 && n.away != tx.Hash() {
		n.busy--
		n.away = tx.Hash()
	}
	return n.away == tx.Hash()
}

func transaction(params []json.RawMessage) *types.Transaction {
	var raw hexutil.Bytes
	_ = json.Unmarshal(params[0], &raw)
	tx := new(types.Transaction)
	if err := tx.UnmarshalBinary(raw); err != nil {
		panic(err)
	}
	return tx
}

func word(v int64) []byte { return common.BigToHash(big.NewInt(v)).Bytes() }

func (n *node) answer(method string, params []json.RawMessage) any {
	const latest = 101
	blockHash := common.HexToHash("0xb10c")
	switch method {
	case "eth_chainId":
		return hexutil.Uint64(31337)
	case "eth_blockNumber":
		return hexutil.Uint64(latest)
	case "eth_getBlockByNumber":
		if string(params[0]) == `"latest"` {
			return types.Header{Difficulty: new(big.Int), Number: big.NewInt(latest), BaseFee: big.NewInt(1e9), GasLimit: 60_000_000}
		}
		return map[string]any{"number": hexutil.Uint64(latest - 1), "hash": blockHash, "timestamp": hexutil.Uint64(time.Now().Unix()), "baseFeePerGas": hexutil.Uint64(1e9)}
	case "eth_getTransactionCount":
		return hexutil.Uint64(len(n.receipts))
	case "eth_getBalance":
		return (*hexutil.Big)(new(big.Int).Mul(big.NewInt(10), big.NewInt(1e18)))
	case "eth_maxPriorityFeePerGas":
		return hexutil.Uint64(1e9 - n.busy) // so the next try is another transaction
	case "eth_estimateGas":
		return hexutil.Uint64(100_000)
	case "eth_call":
		var call struct {
			Input hexutil.Bytes `json:"input"`
		}
		_ = json.Unmarshal(params[0], &call)
		return hexutil.Bytes(n.read(function(call.Input)))
	case "eth_sendRawTransaction":
		tx := transaction(params)
		n.take(tx)
		return tx.Hash()
	case "eth_getTransactionReceipt":
		var h common.Hash
		_ = json.Unmarshal(params[0], &h)
		status, ok := n.receipts[h]
		if !ok {
			return nil
		}
		return types.Receipt{Type: types.DynamicFeeTxType, Status: status, TxHash: h, Logs: []*types.Log{}, BlockHash: blockHash, BlockNumber: big.NewInt(latest - 1)}
	}
	return nil
}

func (n *node) read(function string) []byte {
	switch function {
	case "registrationStake":
		return common.BigToHash(stake).Bytes()
	case "commitmentDeposits":
		return common.BigToHash(n.deposit).Bytes()
	case "registrationCommitments":
		revealed := int64(0)
		if n.revealed {
			revealed = 1
		}
		made := int64(0)
		if !n.made.IsZero() {
			made = n.made.Unix()
		}
		return append(append(common.CopyBytes(n.hash), word(made)...), word(revealed)...)
	}
	return word(1) // didToAgentId
}

func (n *node) take(tx *types.Transaction) {
	n.sent = append(n.sent, tx)
	switch n.does {
	case loses:
		return
	case reverts:
		n.receipts[tx.Hash()] = types.ReceiptStatusFailed
		return
	}
	n.receipts[tx.Hash()] = types.ReceiptStatusSuccessful
	switch function(tx.Data()) {
	case "commitRegistration":
		n.hash, n.made, n.revealed, n.deposit = tx.Data()[4:], time.Now(), false, stake
	case "registerAgentWithParams":
		n.revealed, n.deposit = true, new(big.Int)
	case "withdrawDeposit":
		n.forget()
		n.deposit = new(big.Int)
	}
}

// forget deletes the commitment like the registry, with its time.
func (n *node) forget() { n.hash, n.made, n.revealed = make([]byte, 32), time.Time{}, false }

// function returns the name of the function of the registry that input calls.
func function(input []byte) string {
	for _, signature := range []string{
		"registrationStake()", "commitmentDeposits(address)", "registrationCommitments(address)", "didToAgentId(string)",
		"commitRegistration(bytes32)", "registerAgentWithParams((string,string,string,string,string,bytes[],uint8[],bytes[],bytes32))",
		"withdrawDeposit()", "updateAgent(bytes32,string,string)", "activateAgent(bytes32)",
	} {
		if len(input) >= 4 && string(input[:4]) == string(gethcrypto.Keccak256([]byte(signature))[:4]) {
			name, _, _ := strings.Cut(signature, "(")
			return name
		}
	}
	return hexutil.Encode(input[:min(len(input), 4)])
}
