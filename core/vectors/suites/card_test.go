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
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/sage-x-project/sage/core/vectors"
)

func cardCase(t *testing.T, name string) vectors.Case {
	t.Helper()
	s, err := Card()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(s.Cases, func(c vectors.Case) bool { return c.Name == name })
	if i < 0 {
		t.Fatalf("no case %s", name)
	}
	return s.Cases[i]
}

// storedCard returns the vector a2a-card-proof-ed25519 of a file.
func storedCard(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []map[string]any `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(file.Vectors, func(v map[string]any) bool { return v["name"] == "a2a-card-proof-ed25519" })
	if i < 0 {
		t.Fatalf("%s has no card vector", path)
	}
	return file.Vectors[i]
}

func object(t *testing.T, text any) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(text.(string)), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestCardReproducesPublished: the published a2a-card-proof-ed25519 is in the
// suite unchanged and is accepted, and core/card makes the same card again
// from its input, proof included, because Ed25519 is deterministic. Only the
// order of the members, which JSON does not define, is another.
func TestCardReproducesPublished(t *testing.T) {
	want := storedCard(t, published+"/did.json")
	if got := storedCard(t, "testdata/card.json"); !reflect.DeepEqual(got, want) {
		t.Fatalf("testdata/card.json has another vector:\n got %v\nwant %v", got, want)
	}
	c, output := cardCase(t, "a2a-card-proof-ed25519"), want["output"].(map[string]any)
	if err := c.Verify(c.Input, output); err != nil {
		t.Fatal(err)
	}
	out, err := c.Produce(c.Input)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := object(t, out["card_json"]), object(t, output["card_json"]); !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%v\nwant\n%v", got, want)
	}
}

// TestCardBuilder: the card that core/card makes for a2a-card-proof-secp256k1
// is the one that the suite builds on its own.
func TestCardBuilder(t *testing.T) {
	c := cardCase(t, "a2a-card-proof-secp256k1")
	out, err := c.Produce(c.Input)
	if err != nil {
		t.Fatal(err)
	}
	f := baseCard(t, labelSecp256k1A)
	want, err := f.text()
	if err != nil {
		t.Fatal(err)
	}
	if out["card_json"] != want || out["signing_input"] != f.card.canonical() {
		t.Fatalf("got\n%s\nwant\n%s", out["card_json"], want)
	}
}

func baseCard(t *testing.T, label string) cardFixture {
	t.Helper()
	m, err := newPoPMaterial()
	if err != nil {
		t.Fatal(err)
	}
	f, err := newCardFixture(m, label)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestCardRejectsOnlyForTheirRule: the card and record that every reject
// vector changes are accepted by the same check. The runner compares the
// reason of each rejection.
func TestCardRejectsOnlyForTheirRule(t *testing.T) {
	f := baseCard(t, labelEd25519A)
	good, err := f.text()
	if err != nil {
		t.Fatal(err)
	}
	if err := rejectCard(map[string]any{"card_json": good, "record": f.record, "verify_at": evaluationTime}); err != nil {
		t.Fatalf("the base card: %s", detail(err))
	}
	for _, name := range []string{"card-proof-tampered", "card-hex-base58-differ", "card-hex-missing", "card-vm-other-did", "card-vm-not-key-id",
		"card-type-mismatch", "card-vm-x25519", "card-purpose", "card-key-not-registered", "card-endpoint-differs", "card-controller-other",
		"card-agent-inactive", "card-id-case-variant", "card-33-keys"} {
		c := cardCase(t, name)
		card, record := c.Input["card_json"] != good, !reflect.DeepEqual(c.Input["record"], f.record)
		if c.Mode != vectors.ModeReject || card == record {
			t.Errorf("%s: card changed %v, record changed %v, want exactly one", name, card, record)
		}
	}
}

func TestCardRejectInputsAreStrict(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"no card":        func(in map[string]any) { delete(in, "card_json") },
		"another member": func(in map[string]any) { in["x"] = "" },
		"card is a map":  func(in map[string]any) { in["card_json"] = map[string]any{} },
		"no record":      func(in map[string]any) { in["record"] = "" },
		"no endpoint":    func(in map[string]any) { delete(in["record"].(map[string]any), "endpoint") },
		"no time":        func(in map[string]any) { in["verify_at"] = "now" },
		"a bad DID":      func(in map[string]any) { in["record"].(map[string]any)["did"] = "x" },
	} {
		data, err := json.Marshal(cardCase(t, "card-purpose").Input)
		if err != nil {
			t.Fatal(err)
		}
		var in map[string]any
		d := json.NewDecoder(bytes.NewReader(data))
		d.UseNumber()
		if err := d.Decode(&in); err != nil {
			t.Fatal(err)
		}
		change(in)
		if err := rejectCard(in); err == nil || isRejection(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
