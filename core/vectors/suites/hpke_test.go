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
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/vectors"
)

const publishedHPKEDesc = "HPKE profile (RFC 9180 base mode, X25519-HKDF-SHA256, HKDF-SHA256, ChaCha20-Poly1305, export only): " +
	"info and export-context strings, the E2E secret combiner, traffic-key derivation and the acknowledgement tag. " +
	"HPKE encapsulation is randomised and is covered only by `hpke-export-roundtrip`. " +
	"No vector links the exporter to a session; see the `session` suite for the handshake-path seed."

// TestHPKEReproducesPublished: the six published vectors come out unchanged,
// the randomised one by its check (04 §2 to §5, E04-15).
func TestHPKEReproducesPublished(t *testing.T) {
	s := vectors.Suite{Name: "hpke", Description: publishedHPKEDesc, Cases: hpkePublished()}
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
	s, err := hpkeSuite()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range s.Cases {
		if c.Name == name {
			return c
		}
	}
	t.Fatal("no case ", name)
	return vectors.Case{}
}

// TestHPKEInputsAreStrict: a vector with a missing input is an error.
func TestHPKEInputsAreStrict(t *testing.T) {
	for _, c := range append(hpkePublished(), hpkeMessages()...) {
		for name := range c.Input {
			in := maps.Clone(hpkeCase(t, c.Name).Input)
			delete(in, name)
			if _, err := c.Produce(in); err == nil {
				t.Errorf("%s without %s", c.Name, name)
			}
		}
	}
}

// TestHPKEMessagesMatchTheSuite: the init and the response of the two positive
// vectors are the bytes that the suite builds without core/hpke and
// core/internal/handshake (04 §2 to §6).
func TestHPKEMessagesMatchTheSuite(t *testing.T) {
	produced := func(name string) map[string]any {
		t.Helper()
		c := hpkeCase(t, name)
		out, err := c.Produce(c.Input)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	init := baseInit(hpkeCtx, popDID, respDID)
	if out := produced("init-object"); out["payload"] != init.payload() || out["envelope"] != init.envelope(wireNonce).signed().canonical() {
		t.Errorf("init:\n%v\n%s", out, init.envelope(wireNonce).signed().canonical())
	}
	reply, err := baseReply()
	if err != nil {
		t.Fatal(err)
	}
	if out := produced("response-envelope"); out["response"] != reply.signed().text() || out["sig_b64"] != reply.signed()["sigB64"] {
		t.Errorf("response:\n%v\n%s", out, reply.signed().text())
	}
}

// brokenRules returns the checks of 04 §6 that response fails, as the initiator
// of baseReply sees it. It makes each of them on its own, with no order and
// without core/internal/handshake, so it finds a second fault that the first
// one hides. An ephS that is no key has no ackTag that would be right.
func brokenRules(t *testing.T, response string, good hpkeReply) []string {
	t.Helper()
	var m hpkeReply
	if err := json.Unmarshal([]byte(response), &m); err != nil {
		t.Fatal(err)
	}
	var broken []string
	check := func(rule string, ok bool) {
		if !ok {
			broken = append(broken, rule)
		}
	}
	signed := good.with("sigB64", "")
	check("members", slices.Equal(slices.Sorted(maps.Keys(m)), slices.Sorted(maps.Keys(signed))))
	for _, name := range []string{"v", "task", "ctx", "did", "enc", "ephC", "infoHash", "exportCtxHash"} {
		check(name, m[name] == good[name])
	}
	check("kid", regexp.MustCompile(`^[ -~]{1,128}$`).MatchString(m["kid"]))
	ephS := unb64url(m["ephS"])
	check("ephS", len(ephS) == 32)
	if pub, err := ecdh.X25519().NewPublicKey(ephS); err == nil {
		shared, err := labelECDH(labelX25519A).ECDH(pub)
		check("ssE2E", err == nil)
		if err != nil {
			shared = make([]byte, 32) // what an initiator without the check goes on with
		}
		want, err := replyWith(m["kid"], ephS, shared)
		if err != nil {
			t.Fatal(err)
		}
		check("ackTag", m["ackTagB64"] == want["ackTagB64"])
	}
	rest := maps.Clone(m)
	delete(rest, "sigB64")
	pub, _ := ed25519.NewKeyFromSeed(labelSeed(labelEd25519B)).Public().(ed25519.PublicKey)
	_, err := crypto.ParseSignature(crypto.AlgEd25519, unb64url(m["sigB64"]))
	check("form of sigB64", err == nil)
	check("sigB64", ed25519.Verify(pub, []byte(rest.text()), unb64url(m["sigB64"])))
	return broken
}

// TestHPKEResponseRejectsOnlyForTheirRule: the response that the reject vectors
// start from is accepted by the same check and breaks no rule, and each of them
// breaks exactly the one that it is for. So an initiator that leaves out a
// check accepts its vector. A missing input is an error of the vector.
func TestHPKEResponseRejectsOnlyForTheirRule(t *testing.T) {
	good, err := baseReply()
	if err != nil {
		t.Fatal(err)
	}
	cases, err := hpkeResponseRejects()
	if err != nil {
		t.Fatal(err)
	}
	if got := brokenRules(t, good.signed().text(), good); len(got) != 0 {
		t.Fatal("the base breaks", got)
	}
	rules := map[string][]string{
		"resp-v2": {"v"}, "resp-task": {"task"}, "resp-ctx": {"ctx"}, "resp-did": {"did"}, "resp-enc-echo": {"enc"}, "resp-ephc-echo": {"ephC"},
		"resp-infohash": {"infoHash"}, "resp-exportctxhash": {"exportCtxHash"}, "resp-kid-129-characters": {"kid"},
		"resp-ephs-31-bytes": {"ephS"}, "resp-ephs-low-order": {"ssE2E"}, "resp-unknown-member": {"members"},
		"resp-acktag-bitflip": {"ackTag"}, "resp-sig-bad": {"sigB64"},
	}
	for _, c := range cases {
		response, _ := c.Input["response"].(string)
		if got := brokenRules(t, response, good); !slices.Equal(got, rules[c.Name]) {
			t.Errorf("%s breaks %q, want only %q", c.Name, got, rules[c.Name])
		}
		delete(rules, c.Name)
		in := maps.Clone(c.Input)
		for what, r := range map[string]hpkeReply{"base": good.signed(), "another ts": good.with("ts", initTime(time.Hour)).signed()} {
			in["response"] = r.text()
			if err := c.Reject(in); err != nil {
				t.Errorf("%s: %s: %s", c.Name, what, detail(err))
			}
		}
	}
	if len(rules) != 0 {
		t.Error("no case for", rules)
	}
	for name := range cases[0].Input {
		in := maps.Clone(cases[0].Input)
		delete(in, name)
		if err := cases[0].Reject(in); err == nil || isRejection(err) {
			t.Errorf("without %s: %v", name, err)
		}
	}
}

// TestHPKEKEMRejectsOnlyForTheirRule: with the KEM key listed, and nothing else
// changed, the handshake starts.
func TestHPKEKEMRejectsOnlyForTheirRule(t *testing.T) {
	cases, err := hpkeKEMRejects()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, c := range cases {
		names[c.Name] = true
		r := maps.Clone(c.Input["record"].(map[string]any))
		entry := map[string]any{"type": 2, "key_data": r["kem_public_key"], "signature": "", "verified": true}
		r["keys"] = append(slices.Clone(r["keys"].([]any)), entry)
		if err := c.Reject(map[string]any{"record": r}); err != nil {
			t.Errorf("%s with the key listed: %s", c.Name, detail(err))
		}
		for name := range r {
			bad := maps.Clone(r)
			delete(bad, name)
			if err := c.Reject(map[string]any{"record": bad}); err == nil || isRejection(err) {
				t.Errorf("without %s: %v", name, err)
			}
		}
		if err := c.Reject(map[string]any{}); err == nil || isRejection(err) {
			t.Error("no record", err)
		}
	}
	if !names["kem-key-revoked"] || !names["kem-field-not-listed"] {
		t.Error(names)
	}
}
