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

package suites

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/core/session"
	"github.com/sage-x-project/sage/core/vectors"
)

// TestSessionPublished: the published seed-and-id regenerates identically
// and the published records of encrypt-decrypt and directional-with-aad
// verify, with the published description.
func TestSessionPublished(t *testing.T) {
	s, err := sessionSuite()
	if err != nil {
		t.Fatal(err)
	}
	var three []vectors.Case
	for _, c := range s.Cases {
		switch c.Name {
		case "seed-and-id", "encrypt-decrypt", "directional-with-aad":
			three = append(three, c)
		}
	}
	s.Cases = three
	data, err := os.ReadFile(published + "/session.json")
	if err != nil {
		t.Fatal(err)
	}
	r := runner(t, s, publishedGenerator)
	if err := r.Check(fstest.MapFS{"session.json": {Data: data}}); err != nil {
		t.Fatal(err)
	}
	files, err := r.Generate(fstest.MapFS{"session.json": {Data: data}})
	if err != nil {
		t.Fatal(err)
	}
	var got, want struct {
		Description string           `json:"description"`
		Vectors     []map[string]any `json:"vectors"`
	}
	if err := json.Unmarshal(files["session.json"], &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	if got.Description != want.Description || !reflect.DeepEqual(got.Vectors, want.Vectors) {
		t.Fatalf("regenerated published vectors differ:\n got %v\nwant %v", got, want)
	}
}

// TestSessionRejectsOnlyForTheirRule: undoing each mutation gives a record
// that opens, so the named rule is the only reason for the rejection.
func TestSessionRejectsOnlyForTheirRule(t *testing.T) {
	b, err := newSessionBuilder(sessHPKESeed)
	if err != nil {
		t.Fatal(err)
	}
	base := b.record(b.c2s, "c2s", 0, "payload", "aad:message-1")
	open := func(in map[string]any) error {
		t.Helper()
		_, err := openInput(in)
		return err
	}
	for name, in := range map[string]map[string]any{
		"the base record":                  {"seed": sessHPKESeed, "receiver": "responder", "record": base, "aad": "aad:message-1"},
		"seq 0 without the newer prior":    {"seed": sessHPKESeed, "receiver": "responder", "record": b.record(b.c2s, "c2s", 0, "old", "")},
		"seq 1 after seq 1024 (in window)": {"seed": sessHPKESeed, "receiver": "responder", "prior": []any{b.record(b.c2s, "c2s", 1024, "top", "")}, "record": b.record(b.c2s, "c2s", 1, "old", "")},
		"an s2c record for the initiator":  {"seed": sessHPKESeed, "receiver": "initiator", "record": b.record(b.s2c, "s2c", 0, "payload", "")},
	} {
		if err := open(in); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The shared-key record opens for a local session on the same seed.
	shared := b.record(b.shared, "single", 0, "payload", "")
	s, err := newLocalFromHex(sessHPKESeed)
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := hexField(map[string]any{"r": shared}, "r")
	if _, err := s.Open(rec, nil); err != nil {
		t.Fatalf("shared-key record on a local session: %v", err)
	}
}

// TestSuiteCreatesNoPeerSessionForOtherSeeds: the exported suite cannot be
// used to create a peer session for a seed outside the published vectors
// (D37).
func TestSuiteCreatesNoPeerSessionForOtherSeeds(t *testing.T) {
	other := strings.Repeat("ab", 32)
	in := map[string]any{"seed": other, "receiver": "responder", "record": strings.Repeat("00", 40)}
	if _, err := openInput(in); err == nil || isRejection(err) {
		t.Fatalf("%v", err)
	}
	if _, err := produceHandshakeSeed(map[string]any{"seed": other, "c2s_record": "", "s2c_record": ""}); err == nil {
		t.Fatal("handshake seed of another seed")
	}
	pub := map[string]any{"context_id": sessCtx, "eph_a": sessEphA, "eph_b": sessEphB, "label": "sage/hpke+e2e v1", "shared_secret": strings.Repeat("11", 32), "plaintext": "x"}
	if _, err := produceDirectional(pub); err == nil {
		t.Fatal("directional session for another shared secret")
	}
}

func newLocalFromHex(seedHex string) (*session.Session, error) {
	b, err := hex.DecodeString(seedHex)
	if err != nil {
		return nil, err
	}
	return session.NewLocal(secret.From(b), session.Label, session.DefaultConfig(clock.System()))
}
