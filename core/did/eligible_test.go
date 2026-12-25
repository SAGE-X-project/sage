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

package did

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core/crypto"
)

// TestEligibleKeys: 06 §3.1 for every entry of a record: a signing key needs a
// valid proof, an X25519 key only its listing, the flag decides nothing, and
// the position is the one in the whole of keys[], so there are gaps (07 §1).
func TestEligibleKeys(t *testing.T) {
	k := newEvalKeys(t)
	x := bytes.Repeat([]byte{7}, 32)
	unflagged := entry(t, k.ed, evalDID, nil)
	unflagged.Verified = false
	badProof := entry(t, k.k1b, evalDID, nil)
	badProof.Signature = entry(t, k.k1b, "did:sage:ethereum:0x2222222222222222222222222222222222222222", nil).Signature
	compressed := append([]byte{0x02 + k.k1.Public().Bytes()[64]&1}, k.k1.Public().Bytes()[1:33]...)
	rec := activeRecord(t,
		badProof,                            // 1: not eligible
		entry(t, k.k1, evalDID, compressed), // 2: listed in the 65-byte form
		Key{Type: KeyTypeX25519, KeyData: x},
		Key{Type: KeyTypeX25519, KeyData: x[:31]}, // 4: not a key
		Key{Type: 9, KeyData: x, Verified: true},  // 5: unknown type
		Key{Type: KeyTypeEd25519, KeyData: x[:5], Signature: badProof.Signature}, // 6: does not decode
		unflagged, // 7
	)
	a, err := evaluate(t, rec)
	wantKey(t, a, err, k.k1)
	want := []struct {
		pos  int
		typ  KeyType
		data []byte
		pub  crypto.PublicKey
	}{{2, KeyTypeECDSA, k.k1.Public().Bytes(), k.k1.Public()}, {3, KeyTypeX25519, x, nil}, {7, KeyTypeEd25519, k.ed.Public().Bytes(), k.ed.Public()}}
	got := a.EligibleKeys()
	if len(got) != len(want) {
		t.Fatalf("%d eligible keys, want %d", len(got), len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.Position() != w.pos || g.Type() != w.typ || !bytes.Equal(g.Bytes(), w.data) ||
			(w.pub == nil) != (g.PublicKey() == nil) || (w.pub != nil && !w.pub.Equal(g.PublicKey())) {
			t.Errorf("entry %d: position %d type %d bytes %x", i, g.Position(), g.Type(), g.Bytes())
		}
	}
}

// TestHasEligibleKey: it agrees with EligibleKeys for every key, also when a
// key is listed twice and only its second entry has a valid proof.
func TestHasEligibleKey(t *testing.T) {
	k := newEvalKeys(t)
	noProof, other := entry(t, k.k1, evalDID, nil), entry(t, k.k1b, evalDID, nil)
	noProof.Signature, other.Signature = nil, noProof.Signature
	x := Key{Type: KeyTypeX25519, KeyData: k.ed.Public().Bytes(), Verified: true} // the bytes of a signing key
	short := Key{Type: KeyTypeEd25519, KeyData: []byte{1}}
	a, err := evaluate(t, activeRecord(t, noProof, other, x, entry(t, k.k1, evalDID, nil), short))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		pub  crypto.PublicKey
		want bool
	}{"listed twice": {k.k1.Public(), true}, "proof of another key": {k.k1b.Public(), false}, "listed as X25519": {k.ed.Public(), false}, "nil": {nil, false}} {
		if got := a.HasEligibleKey(c.pub); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if (Agent{}).HasEligibleKey(k.k1.Public()) || (Agent{}).HasEligibleKey(nil) {
		t.Error("the zero agent has a key")
	}
}

// TestHasEligibleKeyCost: a key that the record does not list costs no check
// of a proof, so a card that names the DID of an agent with 32 keys and is
// signed by another key is cheap to refuse. The allocations stand for the work.
func TestHasEligibleKeyCost(t *testing.T) {
	k := newEvalKeys(t)
	one := entry(t, k.k1, evalDID, nil)
	keys := make([]Key, MaxKeys)
	for i := range keys {
		keys[i] = one
	}
	a, err := evaluate(t, activeRecord(t, keys...))
	if err != nil {
		t.Fatal(err)
	}
	check := testing.AllocsPerRun(10, func() {
		if crypto.VerifyPoP(k.k1.Public(), one.KeyData, evalDID, one.Signature) != nil {
			t.Error("proof")
		}
	})
	all := testing.AllocsPerRun(10, func() { a.EligibleKeys() })
	listed := testing.AllocsPerRun(10, func() { a.HasEligibleKey(k.k1.Public()) })
	other := testing.AllocsPerRun(10, func() { a.HasEligibleKey(k.k1b.Public()) })
	if check < 1 || other > all-MaxKeys*check || listed > all-(MaxKeys-1)*check {
		t.Fatalf("allocations: %v for a proof, %v for all keys, %v for a listed key, %v for another", check, all, listed, other)
	}
}

// TestAgentKeepsWhatWasEvaluated: an agent does not change when the resolver
// changes the record it returned, and it hands out copies.
func TestAgentKeepsWhatWasEvaluated(t *testing.T) {
	k := newEvalKeys(t)
	rec := activeRecord(t, entry(t, k.k1, evalDID, nil), entry(t, k.ed, evalDID, nil))
	rec.Name, rec.Description, rec.Endpoint, rec.Capabilities = "n", "d", "https://a.example", []byte(`{"a":"b"}`)
	rec.PublicKEMKey = bytes.Repeat([]byte{7}, 32)
	rec.CreatedAt, rec.UpdatedAt = time.Unix(1, 0), time.Unix(2, 0)
	a, err := evaluate(t, rec)
	if err != nil {
		t.Fatal(err)
	}
	if a.record().PublicKEMKey != nil {
		t.Fatal("the agent keeps the dedicated field, which is a KEM key only when it is selected")
	}
	rec.Capabilities[2], rec.Keys[0].KeyData[5], rec.Keys[1].Signature[0] = 'x', rec.Keys[0].KeyData[5]^1, rec.Keys[1].Signature[0]^1
	rec.Keys[0] = Key{}
	a.Profile().Capabilities[2] = 'y'
	p := a.Profile()
	if p.Name != "n" || p.Description != "d" || p.Endpoint != "https://a.example" || string(p.Capabilities) != `{"a":"b"}` ||
		!p.CreatedAt.Equal(time.Unix(1, 0)) || !p.UpdatedAt.Equal(time.Unix(2, 0)) {
		t.Fatalf("profile %+v", p)
	}
	a.EligibleKeys()[0].Bytes()[0] = 0
	if keys := a.EligibleKeys(); len(keys) != 2 || !keys[0].PublicKey().Equal(k.k1.Public()) || keys[0].Bytes()[0] != 4 {
		t.Fatalf("%d eligible keys after the record changed", len(keys))
	}
}

// TestAgentPrintsNoRecord: neither fmt nor slog prints the text that the
// registrant chose, whatever the verb (00 §7.6).
func TestAgentPrintsNoRecord(t *testing.T) {
	rec := activeRecord(t, entry(t, newEvalKeys(t).ed, evalDID, nil))
	rec.Name, rec.Description, rec.Endpoint, rec.Capabilities = "zqzq", "zqzq", "zqzq", []byte(`{"zqzq":""}`)
	a, err := evaluate(t, rec)
	if err != nil {
		t.Fatal(err)
	}
	type host struct{ a Agent }
	var out strings.Builder
	log := slog.New(slog.NewTextHandler(&out, nil))
	for _, v := range []any{a, &a, host{a}, &host{a}, []any{a}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			fmt.Fprintf(&out, verb+"\n", v)
		}
		log.Info("m", "v", v)
	}
	for _, form := range []string{"zqzq", hex.EncodeToString([]byte("zqzq")), strings.Trim(fmt.Sprintf("%d", []byte("zqzq")), "[]")} {
		if strings.Contains(out.String(), form) {
			t.Fatalf("%q in %s", form, out.String())
		}
	}
}

func TestEligibleKeysZero(t *testing.T) {
	var a Agent
	if a.EligibleKeys() != nil || a.Profile().Name != "" || a.Profile().Capabilities != nil {
		t.Fatal("the zero agent has keys or a profile")
	}
	var k EligibleKey
	if k.Position() != 0 || k.PublicKey() != nil || k.Bytes() != nil {
		t.Fatal("zero EligibleKey")
	}
	if _, err := Evaluate(context.Background(), wantDID(t), Record{}, fresh(), policy(t)); err == nil {
		t.Fatal("zero record")
	}
}
