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
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/core/vectors"
)

func cardCase(t *testing.T, name string) vectors.Case {
	t.Helper()
	s, err := didSuite()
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
	if got := storedCard(t, "testdata/did.json"); !reflect.DeepEqual(got, want) {
		t.Fatalf("testdata/did.json has another vector:\n got %v\nwant %v", got, want)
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

// fromBase58 returns the size bytes of text.
func fromBase58(text any, size int) []byte {
	n := new(big.Int)
	for _, digit := range text.(string) {
		i := strings.IndexRune("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", digit)
		n.Add(n.Mul(n, big.NewInt(58)), big.NewInt(int64(i)))
	}
	return n.FillBytes(make([]byte, size))
}

// brokenCardRules returns the rules of 07 that the text of an Ed25519 card
// breaks: both encodings of every key (§1, E07-03), steps 2 and 3 of §3
// (E07-04), each on its own, and the signature of step 4 by the key of the
// entry that verificationMethod names, read from either encoding and whatever
// type the entry has.
func brokenCardRules(t *testing.T, text any) (broken []string) {
	t.Helper()
	c := object(t, text)
	proof := c["proof"].(map[string]any)
	rule := func(name string, holds bool) {
		if !holds {
			broken = append(broken, name)
		}
	}
	method := proof["verificationMethod"].(string)
	name, fragment, _ := strings.Cut(method, "#")
	rule("DID of verificationMethod", name == c["id"])
	rule("form of verificationMethod", regexp.MustCompile(`^key-[1-9][0-9]*$`).MatchString(fragment))
	var named []map[string]any
	encodings := true
	for _, e := range c["publicKey"].([]any) {
		e := e.(map[string]any)
		textHex, _ := e["publicKeyHex"].(string)
		raw, err := hex.DecodeString(textHex)
		encodings = encodings && err == nil && len(raw) > 0 && e["publicKeyBase58"] == base58Text(raw)
		if e["id"] == method {
			named = append(named, e)
		}
	}
	rule("both encodings", encodings)
	rule("one entry", len(named) == 1)
	if len(named) != 1 {
		return broken
	}
	rule("controller", named[0]["controller"] == c["id"])
	rule("type of the key and the proof", named[0]["type"] == "Ed25519VerificationKey2020" && proof["type"] == "Ed25519Signature2020")
	rule("purpose", proof["proofPurpose"] == "assertionMethod")
	delete(c, "proof")
	input, sig := []byte(wireEnvelope(c).canonical()), fromBase58(proof["proofValue"], ed25519.SignatureSize)
	textHex, _ := named[0]["publicKeyHex"].(string)
	fromHex, err := hex.DecodeString(textHex)
	rule("signature", ed25519.Verify(fromBase58(named[0]["publicKeyBase58"], ed25519.PublicKeySize), input, sig) &&
		err == nil && len(fromHex) == ed25519.PublicKeySize && ed25519.Verify(fromHex, input, sig))
	return broken
}

// TestCardRejectsBreakTheirRule: a verifier that misses the rule of a vector
// accepts its card, because no other rule rejects it. In the three card-vm
// vectors, the one mutation that errata §11 names breaks a second rule.
func TestCardRejectsBreakTheirRule(t *testing.T) {
	for name, rule := range map[string]string{
		"card-proof-tampered":     "signature",
		"card-hex-base58-differ":  "both encodings",
		"card-hex-missing":        "both encodings",
		"card-vm-other-did":       "DID of verificationMethod, one entry",
		"card-vm-not-key-id":      "form of verificationMethod, one entry",
		"card-controller-other":   "controller",
		"card-type-mismatch":      "type of the key and the proof",
		"card-vm-x25519":          "type of the key and the proof, signature",
		"card-purpose":            "purpose",
		"card-key-not-registered": "",
		"card-agent-inactive":     "",
		"card-endpoint-differs":   "",
	} {
		if got := strings.Join(brokenCardRules(t, cardCase(t, name).Input["card_json"]), ", "); got != rule {
			t.Errorf("%s breaks %q, want %q", name, got, rule)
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
