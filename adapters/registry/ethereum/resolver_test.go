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
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	geth "github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/agentcardregistry"
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
)

func TestResolve(t *testing.T) {
	s := oneAgent(t)
	c := testConfig(newNode(t, s), newNode(t, s))
	rec, o, err := newResolver(t, c).Resolve(context.Background(), mustDID(t, testDID))
	if err != nil {
		t.Fatal(err)
	}
	if o.Block != 7 || !o.At.Equal(testNow) || o.Source != "eip155:31337:"+testRegistry {
		t.Errorf("observation %+v", o)
	}
	hour := testNow.Add(-time.Hour)
	if rec.DID.AsSent() != testDID || rec.Name != "agent" || rec.Description != "an agent" ||
		rec.Endpoint != "https://agent.example" || !rec.IsActive || !rec.CreatedAt.Equal(hour) || !rec.UpdatedAt.Equal(hour) ||
		rec.Owner != "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266" ||
		string(rec.Capabilities) != `{"skills": ["sum"], "limit": 1}` || len(rec.PublicKEMKey) != 32 {
		t.Errorf("record %+v", rec)
	}
	if len(rec.Keys) != 2 || rec.Keys[0].Type != did.KeyTypeEd25519 || rec.Keys[1].Type != did.KeyTypeECDSA ||
		!rec.Keys[0].Verified || !rec.Keys[0].CreatedAt.Equal(hour) {
		t.Fatalf("keys %+v", rec.Keys)
	}
	settings, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)))
	if err != nil {
		t.Fatal(err)
	}
	agent, err := did.Evaluate(context.Background(), mustDID(t, testDID), rec, o, did.Policy{Clock: c.Clock, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	want := signer(t, "secp256k1", crypto.NewSecp256k1Signer).Public()
	if !agent.SigningKey().PublicKey().Equal(want) {
		t.Error("the evaluated record gives another signing key")
	}
}

// A DID that uses an alias of the chain is looked up in its canonical form. The
// registry stores entries under the string that was registered, so an entry
// that names another string is not the one that was asked for.
func TestResolveSpellings(t *testing.T) {
	s := oneAgent(t)
	r := newResolver(t, testConfig(newNode(t, s), newNode(t, s)))
	alias := strings.Replace(testDID, "ethereum", "ETH", 1)
	rec, _, err := r.Resolve(context.Background(), mustDID(t, alias))
	if err != nil || rec.DID.AsSent() != testDID {
		t.Errorf("alias asked for: %q, %v", rec.DID.AsSent(), err)
	}

	stored := s.with(func(a *agentEntry) { a.Did = alias })
	r = newResolver(t, testConfig(newNode(t, stored), newNode(t, stored)))
	if _, _, err = r.Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, ErrRecord) {
		t.Errorf("alias stored: %v", err)
	}
}

func TestDisagreement(t *testing.T) {
	good := oneAgent(t)
	other := registered(t, testDID, did.KeyTypeECDSA, signer(t, "attacker", crypto.NewSecp256k1Signer))
	keyHash := good.agents[testDID].KeyHashes[1]
	changedKey := good.clone()
	changedKey.keys[keyHash] = other
	for name, change := range map[string]func(*node){
		"another key listed":   func(n *node) { n.setState(good.with(nil, other)) },
		"key entry replaced":   func(n *node) { n.setState(changedKey) },
		"deactivated":          func(n *node) { n.setState(good.with(func(a *agentEntry) { a.Active = false })) },
		"not registered":       func(n *node) { n.setState(state{}) },
		"another fork":         func(n *node) { n.blocks[7].hash = blockHash("fork", 7) },
		"another block time":   func(n *node) { n.blocks[7].time = testNow },
		"another lower block":  func(n *node) { n.finalized = 5; n.blocks[5].hash = blockHash("fork", 5) },
		"block number swapped": func(n *node) { n.finalized = 8; n.blocks[7].hash = blockHash("fork", 7) },
	} {
		t.Run(name, func(t *testing.T) {
			for _, liar := range []int{0, 1} {
				nodes := []*node{newNode(t, good), newNode(t, good)}
				nodes[liar].edit(change)
				rec, _, err := newResolver(t, testConfig(nodes...)).Resolve(context.Background(), mustDID(t, testDID))
				if !errors.Is(err, ErrDisagreement) {
					t.Errorf("endpoint %d differs: got %v", liar, err)
				}
				if !rec.DID.IsZero() || rec.Keys != nil {
					t.Error("a record was returned with the error")
				}
			}
		})
	}
}

func (n *node) setState(s state) {
	for i := range n.blocks {
		n.blocks[i].state = s
	}
}

// One endpoint that does not answer is not outvoted: every one must agree.
func TestEveryEndpointMustAnswer(t *testing.T) {
	const secretText = "secret-access-key"
	s := oneAgent(t)
	for name, broken := range map[string]func(w http.ResponseWriter, name string) bool{
		"HTTP error": func(w http.ResponseWriter, _ string) bool {
			http.Error(w, secretText, http.StatusBadGateway)
			return true
		},
		"no JSON": func(w http.ResponseWriter, _ string) bool {
			_, _ = w.Write([]byte(secretText))
			return true
		},
		"RPC error for the agent": rpcError("getAgentByDID", secretText),
		"RPC error for a key":     rpcError("getKey", secretText),
		"RPC error for the block": rpcError("eth_getBlockByNumber", secretText),
		"redirect": func(w http.ResponseWriter, _ string) bool {
			w.Header().Set("Location", "http://127.0.0.1:9/"+secretText)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return true
		},
	} {
		t.Run(name, func(t *testing.T) {
			good, bad := newNode(t, s), newNode(t, s)
			bad.hook = broken
			c := testConfig(good, good, bad)
			c.Endpoints[1] = strings.Replace(newNode(t, s).url, "127.0.0.1", "localhost", 1) + "/" + secretText
			c.Endpoints[2] += "/" + secretText
			_, _, err := newResolver(t, c).Resolve(context.Background(), mustDID(t, testDID))
			if err == nil {
				t.Fatal("resolved with two of three endpoints")
			}
			if text := err.Error(); strings.Contains(text, secretText) || strings.Contains(text, "127.0.0.1") || !strings.Contains(text, "endpoint 2") {
				t.Errorf("error text %q", text)
			}
		})
	}
}

func rpcError(method, text string) func(http.ResponseWriter, string) bool {
	return func(w http.ResponseWriter, name string) bool { return name == method && replyError(w, text) }
}

// The response limit and the address rules of core/fetch apply (W-046).
func TestDialsThroughFetch(t *testing.T) {
	s := oneAgent(t)
	c := testConfig(newNode(t, s), newNode(t, s))
	c.Fetch.MaxResponseBytes = 64
	if _, _, err := newResolver(t, c).Resolve(context.Background(), mustDID(t, testDID)); err == nil {
		t.Error("the response limit does not apply")
	}
	moved := newNode(t, s)
	target := newNode(t, s)
	moved.hook = func(w http.ResponseWriter, _ string) bool {
		w.Header().Set("Location", target.url)
		w.WriteHeader(http.StatusPermanentRedirect)
		return true
	}
	if _, _, err := newResolver(t, testConfig(moved, newNode(t, s))).Resolve(context.Background(), mustDID(t, testDID)); err == nil {
		t.Error("a redirect to another node was followed")
	}
	if len(target.seen()) != 0 {
		t.Error("the target of the redirect was contacted")
	}
}

func TestFinality(t *testing.T) {
	old := oneAgent(t)
	revoked := old.with(func(a *agentEntry) { a.Active = false })
	resolve := func(t *testing.T, c Config) (did.Record, did.Observation) {
		t.Helper()
		rec, o, err := newResolver(t, c).Resolve(context.Background(), mustDID(t, testDID))
		if err != nil {
			t.Fatal(err)
		}
		return rec, o
	}
	t.Run("a change after the finalized block is not observed", func(t *testing.T) {
		a, b := newNode(t, old), newNode(t, old)
		for _, n := range []*node{a, b} {
			n.edit(func(n *node) { n.blocks[8].state, n.blocks[9].state = revoked, revoked })
		}
		if rec, o := resolve(t, testConfig(a, b)); !rec.IsActive || o.Block != 7 {
			t.Errorf("block %d, active %v", o.Block, rec.IsActive)
		}
	})
	t.Run("a reorganisation after the finalized block is not observed", func(t *testing.T) {
		a, b := newNode(t, old), newNode(t, old)
		b.edit(func(n *node) {
			for i := 8; i < 10; i++ {
				n.blocks[i].hash, n.blocks[i].state = blockHash("fork", i), revoked
			}
		})
		if rec, o := resolve(t, testConfig(a, b)); !rec.IsActive || o.Block != 7 {
			t.Errorf("block %d, active %v", o.Block, rec.IsActive)
		}
	})
	t.Run("the lowest finalized block is read", func(t *testing.T) {
		a, b, c := newNode(t, old), newNode(t, old), newNode(t, old)
		b.edit(func(n *node) { n.finalized = 5 })
		if _, o := resolve(t, testConfig(a, b, c)); o.Block != 5 {
			t.Errorf("block %d", o.Block)
		}
	})
	t.Run("confirmations", func(t *testing.T) {
		a, b := newNode(t, old), newNode(t, old)
		c := testConfig(a, b)
		c.Confirmations = 3
		if _, o := resolve(t, c); o.Block != 6 {
			t.Errorf("block %d, want 9-3", o.Block)
		}
		b.edit(func(n *node) { n.blocks = n.blocks[:9] })
		if _, o := resolve(t, c); o.Block != 5 {
			t.Errorf("block %d, want 8-3", o.Block)
		}
		c.Confirmations = 10
		if _, _, err := newResolver(t, c).Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, ErrNetwork) {
			t.Errorf("more confirmations than blocks: %v", err)
		}
	})
	t.Run("another block than the one asked for", func(t *testing.T) {
		n := newNode(t, old)
		n.hook = func(w http.ResponseWriter, name string) bool {
			return name == "eth_getBlockByNumber" && reply(w, map[string]any{"number": "0x9", "hash": blockHash("main", 9), "timestamp": hexutil.Uint64(testNow.Unix())})
		}
		c := testConfig(n)
		c.SingleTrustedNode, c.Confirmations = true, 3
		if _, _, err := newResolver(t, c).Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, ErrDisagreement) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a block without a member", func(t *testing.T) {
		for _, missing := range []string{"number", "hash", "timestamp"} {
			b := map[string]any{"number": "0x7", "hash": blockHash("main", 7), "timestamp": hexutil.Uint64(testNow.Unix())}
			delete(b, missing)
			n := newNode(t, old)
			n.hook = func(w http.ResponseWriter, name string) bool { return name == "eth_getBlockByNumber" && reply(w, b) }
			c := testConfig(n)
			c.SingleTrustedNode = true
			if _, _, err := newResolver(t, c).Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, ErrNetwork) {
				t.Errorf("no %s: %v", missing, err)
			}
		}
	})
	t.Run("no finalized block", func(t *testing.T) {
		a, b := newNode(t, old), newNode(t, old)
		b.edit(func(n *node) { n.finalized = 99 })
		if _, _, err := newResolver(t, testConfig(a, b)).Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, ErrNetwork) {
			t.Errorf("got %v", err)
		}
	})
}

// One endpoint cannot make the others read a block from before a revocation.
func TestStale(t *testing.T) {
	s := oneAgent(t)
	for _, tt := range []struct {
		age  time.Duration
		want error
	}{{30 * time.Minute, nil}, {30*time.Minute + time.Second, ErrStale}} {
		a, b := newNode(t, s), newNode(t, s)
		for _, n := range []*node{a, b} {
			n.edit(func(n *node) { n.blocks[2].time = testNow.Add(-tt.age) })
		}
		b.edit(func(n *node) { n.finalized = 2 })
		if _, _, err := newResolver(t, testConfig(a, b)).Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, tt.want) {
			t.Errorf("block of age %v: %v", tt.age, err)
		}
	}
	a, b := newNode(t, s), newNode(t, s)
	for _, n := range []*node{a, b} {
		n.edit(func(n *node) { n.blocks[7].time = time.Unix(maxUnix+1, 0) })
	}
	if _, _, err := newResolver(t, testConfig(a, b)).Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, ErrClock) {
		t.Errorf("block time out of range: %v", err)
	}
	c := testConfig(a, b)
	c.Clock = clock.NewFixed(time.Time{})
	if _, _, err := newResolver(t, c).Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, clock.ErrNoTime) {
		t.Errorf("clock without time: %v", err)
	}
}

// With a clock that is behind, MaxBlockAge alone would accept an old block. The
// blocks of the honest endpoints show it, also when another endpoint offers a
// block that fits the clock.
func TestClockBehind(t *testing.T) {
	s := oneAgent(t)
	for _, tt := range []struct {
		ahead time.Duration
		want  error
	}{{time.Minute, nil}, {time.Minute + time.Second, ErrClock}, {72 * time.Hour, ErrClock}} {
		a, b, liar := newNode(t, s), newNode(t, s), newNode(t, s)
		for _, n := range []*node{a, b, liar} {
			n.edit(func(n *node) { n.blocks[5].time, n.blocks[7].time = testNow, testNow.Add(tt.ahead) })
		}
		liar.edit(func(n *node) { n.finalized = 5 })
		if _, o, err := newResolver(t, testConfig(a, b, liar)).Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, tt.want) || (err == nil && o.Block != 5) {
			t.Errorf("clock behind by %v: block %d, %v", tt.ahead, o.Block, err)
		}
	}
}

type clockFunc func() (time.Time, error)

func (f clockFunc) Now() (time.Time, error) { return f() }

// The observation is dated before the first request, not after the last one.
func TestObservationTime(t *testing.T) {
	n := newNode(t, oneAgent(t))
	c := testConfig(n)
	c.SingleTrustedNode = true
	c.Clock = clockFunc(func() (time.Time, error) {
		return testNow.Add(time.Duration(len(n.seen())) * time.Second), nil
	})
	if _, o, err := newResolver(t, c).Resolve(context.Background(), mustDID(t, testDID)); err != nil || !o.At.Equal(testNow) {
		t.Errorf("observed at %v, %v", o.At, err)
	}
}

// The requests can wait for others, so a block is compared with the time after
// them and not with the date of the observation.
func TestBlockTimeAfterWaiting(t *testing.T) {
	for name, c := range map[string]struct {
		block time.Duration
		want  error
	}{
		"produced meanwhile":     {90 * time.Second, nil},
		"dated after the clock":  {181 * time.Second, ErrClock},
		"too old after the wait": {2*time.Minute - 30*time.Minute - time.Second, ErrStale},
	} {
		n := newNode(t, oneAgent(t))
		n.blocks[7].time = testNow.Add(c.block)
		cfg := testConfig(n)
		cfg.SingleTrustedNode = true
		cfg.Clock = clockFunc(func() (time.Time, error) {
			if len(n.seen()) == 0 {
				return testNow, nil
			}
			return testNow.Add(2 * time.Minute), nil
		})
		if _, _, err := newResolver(t, cfg).Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestWrongNetwork(t *testing.T) {
	s := oneAgent(t)
	a, b := newNode(t, s), newNode(t, s)
	r := newResolver(t, testConfig(a, b))
	if _, _, err := r.Resolve(context.Background(), mustDID(t, testDID)); err != nil {
		t.Fatal(err)
	}
	// Also when the node changes later, behind the same URL.
	b.edit(func(n *node) { n.chain = 1 })
	if _, _, err := r.Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, ErrNetwork) {
		t.Errorf("got %v", err)
	}
	if _, _, err := r.Resolve(context.Background(), mustDID(t, "did:sage:solana:9aUn5swQzUTRanaaTwmszxiv89cvFwUCjEBv1vZCoT1u")); !errors.Is(err, ErrChain) {
		t.Errorf("a solana DID: %v", err)
	}
	if _, _, err := r.Resolve(context.Background(), did.DID{}); !errors.Is(err, ErrChain) {
		t.Errorf("the zero DID: %v", err)
	}
}

func TestRecords(t *testing.T) {
	good := oneAgent(t)
	key := func(label string) keyEntry {
		return registered(t, testDID, did.KeyTypeEd25519, signer(t, label, crypto.NewEd25519Signer))
	}
	keys := func(n int) []keyEntry {
		out := make([]keyEntry, n)
		for i := range out {
			out[i] = key(strings.Repeat("k", i+1))
		}
		return out
	}
	unverified := key("unverified")
	unverified.Verified = false
	missing := good.clone()
	delete(missing.keys, good.agents[testDID].KeyHashes[1])
	unknownType := key("type")
	unknownType.KeyType = 3
	noTime := key("time")
	noTime.RegisteredAt = new(big.Int).Lsh(big.NewInt(1), 200)
	longKey, longProof := key("long key"), key("long proof")
	longKey.KeyData = make([]byte, maxKeyBytes+1)
	longProof.Signature = make([]byte, maxKeyBytes+1)
	member := func(f func(*agentEntry)) state { return good.with(f) }
	object := func(n int) string { return `{"a":"` + strings.Repeat("x", n-8) + `"}` }

	for _, tt := range []struct {
		name string
		s    state
		want error
	}{
		{"not registered", state{}, ErrNotFound},
		{"32 keys", good.with(nil, keys(32)...), nil},
		{"33 keys", good.with(nil, keys(33)...), ErrRecord},
		{"a listed key without an entry", missing, ErrRecord},
		{"unknown key type", good.with(nil, key("a"), unknownType), ErrRecord},
		{"key time out of range", good.with(nil, noTime), ErrRecord},
		{"key too long", good.with(nil, longKey), ErrRecord},
		{"proof too long", good.with(nil, longProof), ErrRecord},
		{"KEM key too long", member(func(a *agentEntry) { a.KemPublicKey = make([]byte, maxKeyBytes+1) }), ErrRecord},
		{"key without the registry's flag", good.with(nil, unverified), nil},
		{"no keys", member(func(a *agentEntry) { a.KeyHashes = nil }), nil},
		{"longest name", member(func(a *agentEntry) { a.Name = strings.Repeat("n", 256) }), nil},
		{"name too long", member(func(a *agentEntry) { a.Name = strings.Repeat("n", 257) }), ErrRecord},
		{"longest description", member(func(a *agentEntry) { a.Description = strings.Repeat("d", 4096) }), nil},
		{"description too long", member(func(a *agentEntry) { a.Description = strings.Repeat("d", 4097) }), ErrRecord},
		{"longest endpoint", member(func(a *agentEntry) { a.Endpoint = strings.Repeat("e", 2048) }), nil},
		{"endpoint too long", member(func(a *agentEntry) { a.Endpoint = strings.Repeat("e", 2049) }), ErrRecord},
		{"longest capabilities", member(func(a *agentEntry) { a.Capabilities = object(16384) }), nil},
		{"capabilities too long", member(func(a *agentEntry) { a.Capabilities = object(16385) }), ErrRecord},
		{"no capabilities", member(func(a *agentEntry) { a.Capabilities = "" }), nil},
		{"many capabilities", member(func(a *agentEntry) {
			a.Capabilities = `{"skills":["s"` + strings.Repeat(`,"s"`, 999) + `]}`
		}), nil},
		{"nested capabilities", member(func(a *agentEntry) {
			a.Capabilities = strings.Repeat(`{"a":`, 64) + "1" + strings.Repeat("}", 64)
		}), nil},
		{"capabilities with a repeated name", member(func(a *agentEntry) { a.Capabilities = `{"a":1,"a":2}` }), ErrRecord},
		{"capabilities that are no object", member(func(a *agentEntry) { a.Capabilities = `["a"]` }), ErrRecord},
		{"capabilities that are no JSON", member(func(a *agentEntry) { a.Capabilities = `{` }), ErrRecord},
		{"record of another agent", member(func(a *agentEntry) { a.Did = testDID + "1" }), ErrRecord},
		{"stored DID that does not parse", member(func(a *agentEntry) { a.Did = "did:web:example" }), ErrRecord},
		{"registered on another chain", member(func(a *agentEntry) { a.ChainId = big.NewInt(1) }), ErrRecord},
		{"chain out of range", member(func(a *agentEntry) {
			a.ChainId = new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(testChain))
		}), ErrRecord},
		{"time out of range", member(func(a *agentEntry) { a.UpdatedAt = big.NewInt(maxUnix + 1) }), ErrRecord},
		{"inactive", member(func(a *agentEntry) { a.Active = false }), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, b := newNode(t, tt.s), newNode(t, tt.s)
			rec, _, err := newResolver(t, testConfig(a, b)).Resolve(context.Background(), mustDID(t, testDID))
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			entry := tt.s.agents[testDID]
			if tt.want == nil && (rec.Name != entry.Name || rec.Endpoint != entry.Endpoint || rec.IsActive != entry.Active ||
				string(rec.Capabilities) != entry.Capabilities || len(rec.Keys) != len(entry.KeyHashes)) {
				t.Errorf("record %+v", rec)
			}
			if tt.name == "33 keys" && slices.Contains(a.seen(), "getKey") {
				t.Error("keys were read before their number was checked")
			}
			for i, h := range entry.KeyHashes {
				if want := tt.s.keys[h]; tt.want == nil && (!bytes.Equal(rec.Keys[i].KeyData, want.KeyData) || rec.Keys[i].Verified != want.Verified) {
					t.Fatalf("key %d is not the one of the registry", i)
				}
			}
		})
	}
}

func TestNoContract(t *testing.T) {
	s := oneAgent(t)
	empty := func(w http.ResponseWriter, name string) bool {
		if name != "getAgentByDID" && name != "eth_getCode" {
			return false
		}
		return reply(w, "0x")
	}
	a, b := newNode(t, s), newNode(t, s)
	a.hook, b.hook = empty, empty
	if _, _, err := newResolver(t, testConfig(a, b)).Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, bind.ErrNoCode) || !errors.Is(err, ErrNetwork) {
		t.Errorf("got %v", err)
	}
}

// An answer that is not what the contract returns is an invalid record, and
// the text of the error does not quote it.
func TestUndecodableAnswer(t *testing.T) {
	s := oneAgent(t)
	for _, call := range []string{"getAgentByDID", "getKey"} {
		a, b := newNode(t, s), newNode(t, s)
		for _, n := range []*node{a, b} {
			n.hook = func(w http.ResponseWriter, name string) bool {
				return name == call && reply(w, "0x"+strings.Repeat("7", 192))
			}
		}
		_, _, err := newResolver(t, testConfig(a, b)).Resolve(context.Background(), mustDID(t, testDID))
		if !errors.Is(err, ErrRecord) || strings.ContainsAny(err.Error(), "0123456789") {
			t.Errorf("%s: %v", call, err)
		}
	}
}

// The error of a call says why it failed, and never quotes the answer.
func TestCallError(t *testing.T) {
	decoding := errors.New("abi: cannot marshal 0x7777")
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for name, c := range map[string]struct {
		ctx       context.Context
		err, want error
	}{
		"decoding":                {context.Background(), decoding, ErrRecord},
		"decoding while it ended": {ended, decoding, context.Canceled},
		"disagreement":            {context.Background(), ErrDisagreement, ErrDisagreement},
		"no block hash":           {context.Background(), ErrNetwork, ErrNetwork},
	} {
		if err := callError(c.ctx, c.err); !errors.Is(err, c.want) || errors.Is(err, decoding) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestConfig(t *testing.T) {
	const one, two = "https://rpc.example/key", "https://rpc2.example"
	for _, tt := range []struct {
		name string
		edit func(*Config)
		ok   bool
	}{
		{"two endpoints", func(*Config) {}, true},
		{"one endpoint", func(c *Config) { c.Endpoints = []string{one} }, false},
		{"no endpoint", func(c *Config) { c.Endpoints = nil }, false},
		{"one trusted node", func(c *Config) { c.Endpoints, c.SingleTrustedNode = []string{one}, true }, true},
		{"trusted node without an endpoint", func(c *Config) { c.Endpoints, c.SingleTrustedNode = nil, true }, false},
		{"two trusted nodes", func(c *Config) { c.SingleTrustedNode = true }, false},
		{"same endpoint twice", func(c *Config) { c.Endpoints = []string{one, one} }, false},
		{"same origin, other path", func(c *Config) { c.Endpoints = []string{one, "https://RPC.example.:443/other"} }, false},
		{"same host, other port", func(c *Config) { c.Endpoints = []string{one, "https://rpc.example:8545"} }, true},
		{"http and https on one port", func(c *Config) { c.Endpoints = []string{"http://127.0.0.1:8545", "https://127.0.0.1:8545"} }, false},
		{"one address in two spellings", func(c *Config) { c.Endpoints = []string{"https://127.0.0.1", "https://[::ffff:7f00:1]"} }, false},
		{"third repeats the first", func(c *Config) { c.Endpoints = []string{one, two, one} }, false},
		{"plain HTTP", func(c *Config) { c.Endpoints[1] = "http://rpc2.example" }, false},
		{"plain HTTP to loopback", func(c *Config) { c.Endpoints[1] = "http://127.0.0.1:8545" }, true},
		{"WebSocket", func(c *Config) { c.Endpoints[1] = "wss://rpc2.example" }, false},
		{"IPC path", func(c *Config) { c.Endpoints[1] = "/var/run/geth.ipc" }, false},
		{"stdio", func(c *Config) { c.Endpoints[1] = "stdio://" }, false},
		{"cloud metadata address", func(c *Config) { c.Endpoints[1] = "https://169.254.169.254" }, false},
		{"not a URL", func(c *Config) { c.Endpoints[1] = "https://%zz" }, false},
		{"lower-case registry", func(c *Config) { c.Registry = strings.ToLower(c.Registry) }, true},
		{"registry with a wrong checksum", func(c *Config) { c.Registry = strings.Replace(c.Registry, "FbDB", "fbDB", 1) }, false},
		{"registry without 0x", func(c *Config) { c.Registry = c.Registry[2:] }, false},
		{"short registry", func(c *Config) { c.Registry = c.Registry[:40] }, false},
		{"no registry", func(c *Config) { c.Registry = "" }, false},
		{"zero registry", func(c *Config) { c.Registry = "0x" + strings.Repeat("0", 40) }, false},
		{"old registry", func(c *Config) { c.Registry = "0xC7eCF7Ad6ee71CB0d94f0eb00F46f1DDf432a808" }, false},
		{"old registry in lower case", func(c *Config) { c.Registry = supersededRegistry }, false},
		{"no chain", func(c *Config) { c.ChainID = 0 }, false},
		{"no age limit", func(c *Config) { c.MaxBlockAge = 0 }, false},
		{"negative age limit", func(c *Config) { c.MaxBlockAge = -1 }, false},
		{"no clock", func(c *Config) { c.Clock = nil }, false},
		{"no fetch options", func(c *Config) { c.Fetch.Timeout = 0 }, false},
	} {
		c := DefaultConfig(1, testRegistry, one, two)
		tt.edit(&c)
		r, err := NewResolver(c)
		if tt.ok != (err == nil) || (err == nil) != (r != nil) || (err != nil && !errors.Is(err, ErrConfig)) {
			t.Errorf("%s: %v", tt.name, err)
		}
		// A URL is refused for what it is, not because a connection failed.
		if err != nil && strings.Contains(err.Error(), "cannot be used") {
			t.Errorf("%s: an endpoint was dialed", tt.name)
		}
		if err != nil && strings.Contains(err.Error(), "example") {
			t.Errorf("%s: the error names an endpoint: %v", tt.name, err)
		}
	}
	if common.HexToAddress("0xC7eCF7Ad6ee71CB0d94f0eb00F46f1DDf432a808").Hex() != common.HexToAddress(supersededRegistry).Hex() {
		t.Error("supersededRegistry is another address")
	}
	for _, r := range []*Resolver{nil, {}} {
		if _, _, err := r.Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, ErrConfig) {
			t.Errorf("a resolver without a constructor: %v", err)
		}
	}
}

// The default needs a second endpoint; the option for one's own node does not.
func TestSingleTrustedNode(t *testing.T) {
	c := testConfig(newNode(t, oneAgent(t)))
	if _, err := NewResolver(c); !errors.Is(err, ErrConfig) {
		t.Fatalf("one endpoint: %v", err)
	}
	c.SingleTrustedNode = true
	if _, _, err := newResolver(t, c).Resolve(context.Background(), mustDID(t, testDID)); err != nil {
		t.Error(err)
	}
}

func TestCancelled(t *testing.T) {
	arrived, release := make(chan struct{}, 1), make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}
		<-release
	}))
	defer slow.Close()
	defer close(release)
	c := testConfig(newNode(t, oneAgent(t)))
	c.Endpoints = append(c.Endpoints, slow.URL)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-arrived; cancel() }()
	if _, _, err := newResolver(t, c).Resolve(ctx, mustDID(t, testDID)); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

// A node that answers each request just in time cannot hold a call for the sum
// of all requests.
func TestTimeout(t *testing.T) {
	s := oneAgent(t)
	slow := newNode(t, s)
	slow.hook = func(http.ResponseWriter, string) bool {
		time.Sleep(100 * time.Millisecond)
		return false
	}
	c := testConfig(newNode(t, s), slow)
	c.Fetch.Timeout = 250 * time.Millisecond
	if _, _, err := newResolver(t, c).Resolve(context.Background(), mustDID(t, testDID)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v", err)
	}
}

// Lookups of DIDs that nobody registered can come in any number. All of them
// together have a bounded number of requests open at one node.
func TestRequestsAreBounded(t *testing.T) {
	fake := newNode(t, state{})
	var open, most atomic.Int32
	// The node answers nobody until the allowed number of requests is there,
	// and then leaves some time for one too many.
	full := make(chan struct{})
	var once sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := open.Add(1)
		defer open.Add(-1)
		for m := most.Load(); now > m && !most.CompareAndSwap(m, now); m = most.Load() {
		}
		if now == maxRequests {
			once.Do(func() { time.Sleep(100 * time.Millisecond); close(full) })
		}
		select {
		case <-full:
		case <-time.After(time.Second):
		}
		fake.ServeHTTP(w, r)
	}))
	defer server.Close()
	c := testConfig(fake)
	c.Endpoints, c.SingleTrustedNode = []string{server.URL}, true
	r := newResolver(t, c)
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Go(func() {
			if _, _, err := r.Resolve(context.Background(), mustDID(t, fmt.Sprintf("did:sage:ethereum:agent-%d", i))); !errors.Is(err, ErrNotFound) {
				t.Errorf("got %v", err)
			}
		})
	}
	wg.Wait()
	if m := most.Load(); m != maxRequests {
		t.Errorf("%d requests were open at one time, want %d", m, maxRequests)
	}
}

// A request that fails gives its slot back; otherwise some failures would lock
// a node out for good.
func TestFailuresKeepNoSlot(t *testing.T) {
	n := newNode(t, oneAgent(t))
	c := testConfig(n)
	c.SingleTrustedNode = true
	r := newResolver(t, c)
	n.edit(func(n *node) { n.hook = rpcError("getAgentByDID", "busy") })
	for range maxRequests + 1 {
		if _, _, err := r.Resolve(context.Background(), mustDID(t, testDID)); err == nil {
			t.Fatal("a failing node gave a record")
		}
	}
	n.edit(func(n *node) { n.hook = nil })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := r.Resolve(ctx, mustDID(t, testDID)); err != nil {
		t.Errorf("after the failures: %v", err)
	}
}

// A lookup that waits for a free slot ends with its own context.
func TestWaitForASlotEnds(t *testing.T) {
	r := newResolver(t, testConfig(newNode(t, state{}), newNode(t, state{})))
	for range maxRequests {
		r.nodes[1].slots <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, _, err := r.Resolve(ctx, mustDID(t, testDID)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v", err)
	}
}

func TestConcurrentUse(t *testing.T) {
	s := oneAgent(t)
	r := newResolver(t, testConfig(newNode(t, s), newNode(t, s)))
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if rec, _, err := r.Resolve(context.Background(), mustDID(t, testDID)); err != nil || len(rec.Keys) != 2 {
				t.Errorf("%d keys, %v", len(rec.Keys), err)
			}
		})
	}
	wg.Wait()
}

// answers is a contract backend that returns fixed bytes for the two calls.
type answers struct{ agent, key []byte }

func (a answers) CallContractAtHash(_ context.Context, call geth.CallMsg, _ common.Hash) ([]byte, error) {
	contract, err := agentcardregistry.AgentCardRegistryMetaData.GetAbi()
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(call.Data, contract.Methods["getKey"].ID) {
		return a.key, nil
	}
	return a.agent, nil
}

func (answers) CodeAtHash(context.Context, common.Address, common.Hash) ([]byte, error) {
	return []byte{1}, nil
}

func (answers) CallContract(context.Context, geth.CallMsg, *big.Int) ([]byte, error) {
	return nil, ErrNetwork
}

func (answers) CodeAt(context.Context, common.Address, *big.Int) ([]byte, error) {
	return nil, ErrNetwork
}

// FuzzAnswer decodes arbitrary contract output.
func FuzzAnswer(f *testing.F) {
	s := oneAgent(f)
	contract, err := agentcardregistry.AgentCardRegistryMetaData.GetAbi()
	if err != nil {
		f.Fatal(err)
	}
	readAgent, readKey := contract.Methods["getAgentByDID"], contract.Methods["getKey"]
	agent, err := s.read(&readAgent, []any{testDID})
	if err != nil {
		f.Fatal(err)
	}
	key, err := s.read(&readKey, []any{s.agents[testDID].KeyHashes[0]})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(agent, key)
	f.Add([]byte{}, []byte{0})
	f.Fuzz(func(t *testing.T, agent, key []byte) {
		caller, err := agentcardregistry.NewAgentCardRegistryCaller(common.HexToAddress(testRegistry), answers{agent, key})
		if err != nil {
			t.Fatal(err)
		}
		r := &Resolver{registry: caller, chainID: testChain}
		rec, err := r.record(&bind.CallOpts{Context: context.Background(), BlockHash: common.Hash{1}}, mustDID(t, testDID))
		if err != nil {
			if !rec.DID.IsZero() {
				t.Fatal("a record was returned with an error")
			}
			return
		}
		if !rec.DID.Equal(mustDID(t, testDID)) || len(rec.Keys) > did.MaxKeys || len(rec.Name) > did.MaxNameBytes ||
			len(rec.Description) > did.MaxDescriptionBytes || len(rec.Endpoint) > did.MaxEndpointBytes || len(rec.Capabilities) > did.MaxCapabilitiesBytes {
			t.Fatalf("accepted %+v", rec)
		}
	})
}
