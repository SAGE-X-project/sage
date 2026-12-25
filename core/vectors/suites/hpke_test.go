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
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/sage-x-project/sage/core/vectors"
)

// TestHPKEReproducesPublished: the six published vectors come out unchanged,
// the randomised one by its check (04 §2 to §5, E04-15).
func TestHPKEReproducesPublished(t *testing.T) {
	s := HPKE()
	s.Cases = hpkePublished()
	data, err := os.ReadFile(published + "/hpke.json")
	if err != nil {
		t.Fatal(err)
	}
	stored := fstest.MapFS{"hpke.json": {Data: data}}
	r := runner(t, s, publishedGenerator)
	if err := r.Check(stored); err != nil {
		t.Fatal(err)
	}
	files, err := r.Generate(stored)
	if err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	if err := json.Unmarshal(files["hpke.json"], &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) || len(want["vectors"].([]any)) != 6 {
		t.Fatalf("got\n%s\nwant\n%s", files["hpke.json"], data)
	}
}

// TestHPKEExportIsFresh: a new encapsulation passes the check of the
// published one, and another exporter or key does not.
func TestHPKEExportIsFresh(t *testing.T) {
	c := hpkePublished()[5]
	out, err := c.Produce(c.Input)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(c.Input, out); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"enc": strings.Repeat("11", 32), "exporter": strings.Repeat("11", 32), "resp_public": strings.Repeat("11", 32),
	} {
		bad := maps.Clone(out)
		bad[name] = value
		if c.Verify(c.Input, bad) == nil {
			t.Errorf("another %s passes", name)
		}
	}
}

func initInput(e wireEnvelope, at int64) map[string]any {
	return map[string]any{"envelope": e.canonical(), "key_label": labelEd25519A, "recipient": respDID, "kem_label": labelX25519B, "verify_at": at}
}

// TestHPKEInitRejectsOnlyForTheirRule: the init that the reject vectors start
// from is accepted by the same check, also at both ends of its window, and so
// are variants that only the named rule tells from a reject vector.
func TestHPKEInitRejectsOnlyForTheirRule(t *testing.T) {
	good := baseInit(hpkeCtx, popDID, respDID)
	for name, i := range map[string]hpkeInit{
		"base": good, "120 s old": good.with("ts", initTime(-120*time.Second)), "120 s ahead": good.with("ts", initTime(120*time.Second)),
		"written out": {ctx: hpkeCtx, raw: good.payload()}, "another context": baseInit("a.init-b", popDID, respDID),
	} {
		if err := rejectInit(initInput(i.envelope(wireNonce).signed(), wireCreated)); err != nil {
			t.Errorf("%s: %s", name, detail(err))
		}
	}
	names := map[string]bool{}
	for _, c := range hpkeInitRejects() {
		names[c.Name] = true
	}
	for _, want := range []string{"init-payload-only-signature", "info-mismatch", "exportctx-mismatch", "initdid-not-signer", "respdid-other",
		"ts-outside-window", "nonce-replay", "nonce-not-uuid", "enc-31-bytes", "ephc-padded", "ctx-with-pipe", "init-unknown-member",
		"init-duplicate-member", "ephc-low-order"} {
		if !names[want] {
			t.Errorf("no case for %s", want)
		}
	}
}

// TestHPKEInitPriorMustBeAccepted: a prior init that fails is an error of the
// vector, not the rejection that it expects.
func TestHPKEInitPriorMustBeAccepted(t *testing.T) {
	good := baseInit(hpkeCtx, popDID, respDID)
	in := initInput(good.envelope(wireNonce).signed(), wireCreated)
	for name, prior := range map[string]any{
		"refused": []any{good.with("v", "v1").envelope(wireNonce).signed().canonical()}, "no list": "x", "no string": []any{1},
	} {
		in["prior"] = prior
		if err := rejectInit(in); err == nil || isRejection(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"envelope", "key_label", "recipient", "kem_label", "verify_at"} {
		bad := initInput(good.envelope(wireNonce).signed(), wireCreated)
		delete(bad, name)
		if err := rejectInit(bad); err == nil || isRejection(err) {
			t.Errorf("without %s: %v", name, err)
		}
	}
}

func hpkeCase(t *testing.T, name string) vectors.Case {
	t.Helper()
	for _, c := range HPKE().Cases {
		if c.Name == name {
			return c
		}
	}
	t.Fatal("no case ", name)
	return vectors.Case{}
}

// TestHPKEInputsAreStrict: a vector with a missing input is an error.
func TestHPKEInputsAreStrict(t *testing.T) {
	for _, c := range hpkePublished() {
		for name := range c.Input {
			in := maps.Clone(hpkeCase(t, c.Name).Input)
			delete(in, name)
			if _, err := c.Produce(in); err == nil {
				t.Errorf("%s without %s", c.Name, name)
			}
		}
	}
}
