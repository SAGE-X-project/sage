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

package card

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
)

const (
	aliceDID = "did:sage:ethereum:0x1111111111111111111111111111111111111111"
	aliceAlt = "did:sage:eth:0x1111111111111111111111111111111111111111"
	bobDID   = "did:sage:ethereum:0x2222222222222222222222222222222222222222"
	endpoint = "https://alice.example/a2a"
)

var ctx = context.Background()

func t0() time.Time { return time.Unix(1788609600, 0).UTC() }

func edKey(t testing.TB, seed byte) crypto.Signer {
	t.Helper()
	s, err := crypto.NewEd25519Signer(secret.From(bytes.Repeat([]byte{seed}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func k1Key(t testing.TB, seed byte) crypto.Signer {
	t.Helper()
	s, err := crypto.NewSecp256k1Signer(secret.From(bytes.Repeat([]byte{seed}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func listed(t testing.TB, k crypto.Signer, d string) did.Key {
	t.Helper()
	data := k.Public().Bytes()
	proof, err := crypto.SignPoP(ctx, k, d, data)
	if err != nil {
		t.Fatal(err)
	}
	typ := did.KeyTypeEd25519
	if k.Public().Alg() == crypto.AlgES256K {
		typ = did.KeyTypeECDSA
	}
	return did.Key{Type: typ, KeyData: data, Signature: proof.Bytes(), Verified: true}
}

func kemKey() did.Key {
	return did.Key{Type: did.KeyTypeX25519, KeyData: bytes.Repeat([]byte{9}, 32), Verified: true}
}

func record(t testing.TB, d string, keys ...did.Key) did.Record {
	t.Helper()
	id, err := did.Parse(d)
	if err != nil {
		t.Fatal(err)
	}
	return did.Record{DID: id, Name: "alice", Description: "an agent", Endpoint: endpoint, Keys: keys, IsActive: true,
		CreatedAt: t0().Add(-time.Hour), UpdatedAt: t0().Add(-time.Minute)}
}

// registry returns rec for every DID.
type registry struct {
	rec   did.Record
	age   time.Duration
	err   error
	calls int
	asked string
}

func (r *registry) Resolve(_ context.Context, d did.DID) (did.Record, did.Observation, error) {
	r.calls++
	r.asked = d.AsSent()
	return r.rec, did.Observation{At: t0().Add(-r.age), Source: "test"}, r.err
}

type events struct {
	mu  sync.Mutex
	all []obs.Event
}

func (e *events) Trace(_ context.Context, ev obs.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.all = append(e.all, ev)
}

type fixture struct {
	v   *Verifier
	reg *registry
	ev  *events
}

func settings(t testing.TB, opts ...core.Option) core.Settings {
	t.Helper()
	s, err := core.NewSettings(append([]core.Option{core.WithSpecVersion(string(core.V0_9_0_Draft1_1))}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func verifier(t testing.TB, rec did.Record) fixture {
	t.Helper()
	f := fixture{reg: &registry{rec: rec}, ev: &events{}}
	var err error
	if f.v, err = NewVerifier(clock.NewFixed(t0()), settings(t, core.WithTracer(f.ev)), f.reg); err != nil {
		t.Fatal(err)
	}
	return f
}

func evaluated(t testing.TB, rec did.Record) did.Agent {
	t.Helper()
	a, err := did.Evaluate(ctx, rec.DID, rec, did.Observation{At: t0(), Source: "test"}, did.Policy{Clock: clock.NewFixed(t0()), Settings: settings(t)})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func signed(t testing.TB, k crypto.Signer, rec did.Record) []byte {
	t.Helper()
	s, err := NewSigner(clock.NewFixed(t0()), k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Sign(ctx, evaluated(t, rec))
	if err != nil {
		t.Fatal(err)
	}
	return c.Bytes()
}

type object = map[string]any

func members(t testing.TB, data []byte) object {
	t.Helper()
	var m object
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func marshal(t testing.TB, m object) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// resign signs whatever card holds with k, as a signer that breaks a rule on
// purpose would: only the rule under test is broken, not the signature.
func resign(t testing.TB, k crypto.Signer, card object) []byte {
	t.Helper()
	proof := card["proof"]
	delete(card, "proof")
	body, err := jcs.Canonicalize(marshal(t, card), jcs.Limits{MaxBytes: 1 << 20, MaxDepth: 32, MaxEntries: 1024, Numbers: true})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := k.Sign(ctx, crypto.PurposeCardProof, body)
	if err != nil {
		t.Fatal(err)
	}
	card["proof"] = proof
	if p, ok := proof.(object); ok {
		p["proofValue"] = encodeBase58(sig.Bytes())
	}
	return marshal(t, card)
}

// refused requires that data is rejected with want, that the error says
// nothing, and that the tracer got exactly one event with the reason.
func refused(t *testing.T, f fixture, data []byte, want obs.Reason) {
	t.Helper()
	f.ev.all = nil
	c, err := f.v.Verify(ctx, did.DID{}, data)
	var r *core.Rejection
	if !errors.As(err, &r) {
		t.Fatalf("got %v, want a rejection with %v", err, want)
	}
	if r.Reason() != want {
		t.Fatalf("rejected with %v (%v), want %v", r.Reason(), r.Detail(), want)
	}
	if c.Valid() || err.Error() != core.AuthenticationFailedText {
		t.Fatalf("valid %v, error text %q", c.Valid(), err)
	}
	if ev := f.ev.all; len(ev) != 1 || ev[0].Reason != want || ev[0].Outcome != obs.OutcomeRejected || ev[0].Spec != string(core.V0_9_0_Draft1_1) {
		t.Fatalf("events %+v, want one with %v", ev, want)
	}
}

func accepted(t *testing.T, f fixture, data []byte) VerifiedCard {
	t.Helper()
	f.ev.all = nil
	c, err := f.v.Verify(ctx, did.DID{}, data)
	if err != nil || !c.Valid() {
		t.Fatalf("not accepted: %s", detail(err))
	}
	if len(f.ev.all) != 0 {
		t.Fatalf("events %+v for an accepted card", f.ev.all)
	}
	return c
}

// TestRoundTrip: a card signed with either algorithm verifies, and lists the
// eligible keys under their places in keys[] (07 §1, E07-01, E07-02).
func TestRoundTrip(t *testing.T) {
	ed, k1 := edKey(t, 1), k1Key(t, 1)
	noProof := listed(t, edKey(t, 3), bobDID) // proven for another DID
	for name, k := range map[string]crypto.Signer{"ed25519": ed, "secp256k1": k1} {
		t.Run(name, func(t *testing.T) {
			rec := record(t, aliceDID, noProof, listed(t, k1, aliceDID), kemKey(), listed(t, ed, aliceDID))
			f := verifier(t, rec)
			data := signed(t, k, rec)
			c := accepted(t, f, data)
			if f.reg.calls != 1 || f.reg.asked != aliceDID {
				t.Fatalf("%d resolutions, last of %q", f.reg.calls, f.reg.asked)
			}
			if c.Name() != "alice" || c.Description() != "an agent" || c.Endpoint() != endpoint ||
				!slices.Equal(c.Capabilities(), []string{"message-signing", "message-verification"}) ||
				!slices.Equal(c.Services(), []Service{{"MessageService", endpoint}}) {
				t.Fatalf("%+v", c.get().c)
			}
			// The signing key is that of the record, whichever key made the proof.
			if !c.Agent().SigningKey().PublicKey().Equal(k1.Public()) || c.Agent().DID().String() != aliceDID {
				t.Fatal("the agent is not that of the record")
			}
			m := members(t, data)
			var ids []string
			for _, e := range m["publicKey"].([]any) {
				ids = append(ids, e.(object)["id"].(string)+" "+e.(object)["type"].(string))
			}
			if !slices.Equal(ids, []string{aliceDID + "#key-2 EcdsaSecp256k1VerificationKey2019", aliceDID + "#key-3 X25519KeyAgreementKey2019",
				aliceDID + "#key-4 Ed25519VerificationKey2020"}) {
				t.Fatalf("keys %v", ids)
			}
			p := c.Provenance()
			delete(m, "proof")
			body, err := jcs.Canonicalize(marshal(t, m), jcs.SignedLimits())
			if err != nil {
				t.Fatal(err)
			}
			if p.KeyID() != crypto.KeyIDOf(k.Public()) || p.Alg() != k.Public().Alg() || p.Signer().String() != aliceDID ||
				!p.VerifiedAt().Equal(t0()) || p.Digest() != sha256.Sum256(body) || !p.Created().IsZero() || !p.Recipient().IsZero() {
				t.Fatalf("provenance %+v", p)
			}
			c.Services()[0].URI, c.Capabilities()[0] = "x", "x"
			if c.Services()[0].URI != endpoint || c.Capabilities()[0] != "message-signing" {
				t.Fatal("an accessor hands out its own memory")
			}
		})
	}
}

func TestVerifiedCardZero(t *testing.T) {
	var c VerifiedCard
	if c.Valid() || !c.Agent().IsZero() || c.Endpoint() != "" || c.Name() != "" || c.Description() != "" || c.Capabilities() != nil ||
		c.Services() != nil || !c.Provenance().Signer().IsZero() {
		t.Fatal("the zero VerifiedCard has content")
	}
	if (SignedCard{}).Bytes() != nil {
		t.Fatal("zero SignedCard")
	}
}

// TestNoProofAccessor: nothing that Verify returns can carry a member of the
// proof, which is not signed (E07-07): no method names one, and a card whose
// proof.created is another gives the same values.
func TestNoProofAccessor(t *testing.T) {
	typ := reflect.TypeFor[VerifiedCard]()
	want := []string{"Agent", "Capabilities", "Description", "Endpoint", "Name", "Provenance", "Services", "Valid"}
	var got []string
	for i := range typ.NumMethod() {
		got = append(got, typ.Method(i).Name)
	}
	if !slices.Equal(got, want) || typ.NumField() != 1 || typ.Field(0).IsExported() {
		t.Fatalf("methods %v", got)
	}
	k := edKey(t, 1)
	rec := record(t, aliceDID, listed(t, k, aliceDID))
	f := verifier(t, rec)
	m := members(t, signed(t, k, rec))
	a := accepted(t, f, marshal(t, m))
	m["proof"].(object)["created"] = "1999-01-01T00:00:00+09:00"
	b := accepted(t, f, marshal(t, m))
	if !reflect.DeepEqual(*a.get().c, *b.get().c) || a.Provenance().Digest() != b.Provenance().Digest() || !b.Provenance().Created().IsZero() {
		t.Fatal("proof.created has an effect")
	}
}

// TestPrintsNoContent: fmt and slog print nothing of a card, whatever the verb
// (00 §7.6).
func TestPrintsNoContent(t *testing.T) {
	k := edKey(t, 1)
	rec := record(t, aliceDID, listed(t, k, aliceDID))
	rec.Name, rec.Description, rec.Endpoint, rec.Capabilities = "zqzq", "zqzq", "zqzq", []byte(`{"capabilities":["zqzq"]}`)
	s, err := NewSigner(clock.NewFixed(t0()), k)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := s.Sign(ctx, evaluated(t, rec))
	if err != nil {
		t.Fatal(err)
	}
	vc := accepted(t, verifier(t, rec), sc.Bytes())
	type host struct {
		s SignedCard
		v VerifiedCard
	}
	var out strings.Builder
	log := slog.New(slog.NewTextHandler(&out, nil))
	for _, v := range []any{sc, &sc, vc, &vc, host{sc, vc}, &host{sc, vc}, []any{sc, vc}} {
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

// edit returns the signed card of rec after change, signed again by k.
func edit(t *testing.T, k crypto.Signer, rec did.Record, change func(card, proof object, keys []any)) []byte {
	t.Helper()
	m := members(t, signed(t, k, rec))
	change(m, m["proof"].(object), m["publicKey"].([]any))
	return resign(t, k, m)
}

// TestCardChecks: every rule of 07 §1 to §3 that needs no registry, each
// broken alone in a card whose signature is right. None costs a resolution.
func TestCardChecks(t *testing.T) {
	k := edKey(t, 1)
	x := did.Key{Type: did.KeyTypeX25519, KeyData: k.Public().Bytes(), Verified: true} // the same 32 bytes
	k1 := k1Key(t, 1)
	rec := record(t, aliceDID, listed(t, k, aliceDID), x, listed(t, k1, aliceDID))
	f := verifier(t, rec)
	entry := func(keys []any, i int) object { return keys[i].(object) }
	compressed := append([]byte{0x02 + k1.Public().Bytes()[64]&1}, k1.Public().Bytes()[1:33]...)
	key := func(keys []any, i int, raw []byte) {
		entry(keys, i)["publicKeyBase58"], entry(keys, i)["publicKeyHex"] = encodeBase58(raw), hex.EncodeToString(raw)
	}
	for name, c := range map[string]struct {
		want   obs.Reason
		change func(card, proof object, keys []any)
	}{
		"unchanged": {0, func(object, object, []any) {}},

		// 02 §2: the exact member set, at every level.
		"unknown member":          {obs.ReasonUnknownMember, func(c, _ object, _ []any) { c["version"] = "1" }},
		"unknown proof member":    {obs.ReasonUnknownMember, func(_, p object, _ []any) { p["cryptosuite"] = "eddsa-jcs-2022" }},
		"unknown key member":      {obs.ReasonUnknownMember, func(_, _ object, ks []any) { entry(ks, 1)["publicKeyMultibase"] = "z6Mk" }},
		"unknown service member":  {obs.ReasonUnknownMember, func(c, _ object, _ []any) { c["service"].([]any)[0].(object)["id"] = "a" }},
		"M1 probe, Id for id":     {obs.ReasonUnknownMember, func(c, _ object, _ []any) { c["Id"] = c["id"]; delete(c, "id") }},
		"number":                  {obs.ReasonMalformed, func(c, _ object, _ []any) { c["name"] = 1 }},
		"name is null":            {obs.ReasonMalformed, func(c, _ object, _ []any) { c["name"] = nil }},
		"publicKey is an object":  {obs.ReasonMalformed, func(c, _ object, ks []any) { c["publicKey"] = ks[0] }},
		"key is a string":         {obs.ReasonMalformed, func(_, _ object, ks []any) { ks[1] = "a" }},
		"service is a string":     {obs.ReasonMalformed, func(c, _ object, _ []any) { c["service"] = endpoint }},
		"capabilities is null":    {obs.ReasonMalformed, func(c, _ object, _ []any) { c["capabilities"] = nil }},
		"capability is an object": {obs.ReasonMalformed, func(c, _ object, _ []any) { c["capabilities"] = []any{object{}} }},
		"no capabilities":         {0, func(c, _ object, _ []any) { delete(c, "capabilities") }},

		// 07 §1.
		"id is a DID URL":       {obs.ReasonIdentifier, func(c, _ object, _ []any) { c["id"] = aliceDID + "#key-1" }},
		"other context":         {obs.ReasonMalformed, func(c, _ object, _ []any) { c["@context"] = []any{"https://www.w3.org/ns/did/v1"} }},
		"context is a string":   {obs.ReasonMalformed, func(c, _ object, _ []any) { c["@context"] = "https://www.w3.org/ns/did/v1" }},
		"other type":            {obs.ReasonMalformed, func(c, _ object, _ []any) { c["type"] = []any{"AIAgent", "Agent"} }},
		"created is not a time": {obs.ReasonMalformed, func(c, _ object, _ []any) { c["created"] = "2026-09-01" }},
		"updated has an offset": {0, func(c, _ object, _ []any) { c["updated"] = "2026-09-01T12:00:00.5+09:00" }},
		"no service":            {obs.ReasonMalformed, func(c, _ object, _ []any) { c["service"] = []any{} }},
		"MessageService not first": {obs.ReasonMalformed, func(c, _ object, _ []any) {
			c["service"] = append([]any{object{"type": "X", "uri": "u"}}, c["service"].([]any)...)
		}},
		"unknown key type":         {obs.ReasonAlgorithm, func(_, _ object, ks []any) { entry(ks, 1)["type"] = "JsonWebKey2020" }},
		"P-256 key type":           {obs.ReasonAlgorithm, func(_, _ object, ks []any) { entry(ks, 1)["type"] = "EcdsaSecp256r1VerificationKey2019" }},
		"compressed secp256k1 key": {obs.ReasonNonCanonical, func(_, _ object, ks []any) { key(ks, 2, compressed) }},
		"secp256k1 key off curve":  {obs.ReasonMalformed, func(_, _ object, ks []any) { key(ks, 2, append([]byte{4}, make([]byte, 64)...)) }},
		"31-byte X25519 key":       {obs.ReasonMalformed, func(_, _ object, ks []any) { key(ks, 1, make([]byte, 31)) }},
		"small-order Ed25519 key": {obs.ReasonMalformed, func(_, _ object, ks []any) {
			entry(ks, 1)["type"] = "Ed25519VerificationKey2020"
			key(ks, 1, append([]byte{1}, make([]byte, 31)...))
		}},
		"key id of another DID":     {obs.ReasonIdentifier, func(_, _ object, ks []any) { entry(ks, 1)["id"] = bobDID + "#key-2" }},
		"key id is the DID":         {obs.ReasonIdentifier, func(_, _ object, ks []any) { entry(ks, 1)["id"] = aliceDID }},
		"key id 0":                  {obs.ReasonIdentifier, func(_, _ object, ks []any) { entry(ks, 1)["id"] = aliceDID + "#key-0" }},
		"key id 33":                 {obs.ReasonIdentifier, func(_, _ object, ks []any) { entry(ks, 1)["id"] = aliceDID + "#key-33" }},
		"key id 32":                 {0, func(_, _ object, ks []any) { entry(ks, 1)["id"] = aliceDID + "#key-32" }},
		"key id over an int":        {obs.ReasonIdentifier, func(_, _ object, ks []any) { entry(ks, 1)["id"] = aliceDID + "#key-18446744073709551617" }},
		"controller is another DID": {obs.ReasonIdentifier, func(_, _ object, ks []any) { entry(ks, 0)["controller"] = bobDID }},
		"controller of another key": {obs.ReasonIdentifier, func(_, _ object, ks []any) { entry(ks, 1)["controller"] = bobDID }},
		"controller is not a DID":   {obs.ReasonIdentifier, func(_, _ object, ks []any) { entry(ks, 0)["controller"] = "" }},
		"one agent, two DID forms": {0, func(_, p object, ks []any) {
			p["verificationMethod"] = aliceAlt + "#key-1"
			entry(ks, 0)["controller"] = aliceAlt
		}},
		"hex and base58 differ":      {obs.ReasonMalformed, func(_, _ object, ks []any) { entry(ks, 0)["publicKeyHex"] = strings.Repeat("0", 64) }},
		"they differ in another key": {obs.ReasonMalformed, func(_, _ object, ks []any) { entry(ks, 1)["publicKeyHex"] = strings.Repeat("0", 64) }},
		"hex in upper case": {obs.ReasonMalformed, func(_, _ object, ks []any) {
			entry(ks, 0)["publicKeyHex"] = strings.ToUpper(entry(ks, 0)["publicKeyHex"].(string))
		}},
		"hex with 0x": {obs.ReasonMalformed, func(_, _ object, ks []any) {
			entry(ks, 0)["publicKeyHex"] = "0x" + entry(ks, 0)["publicKeyHex"].(string)
		}},
		"both encodings empty": {obs.ReasonMalformed, func(_, _ object, ks []any) { key(ks, 0, nil) }},
		"base58 is not base58": {obs.ReasonMalformed, func(_, _ object, ks []any) { entry(ks, 0)["publicKeyBase58"] = "0OIl" }},
		"66-byte key":          {obs.ReasonMalformed, func(_, _ object, ks []any) { key(ks, 2, make([]byte, 66)) }},

		// 07 §3 steps 2 and 3.
		"method of another DID": {obs.ReasonIdentifier, func(_, p object, _ []any) { p["verificationMethod"] = bobDID + "#key-1" }},
		"method is key-1x":      {obs.ReasonIdentifier, func(_, p object, _ []any) { p["verificationMethod"] = aliceDID + "#key-1x" }},
		"method and entry of another DID": {obs.ReasonIdentifier, func(_, p object, ks []any) {
			entry(ks, 0)["id"], p["verificationMethod"] = bobDID+"#key-1", bobDID+"#key-1"
		}},
		"method and entry are key-1x": {obs.ReasonIdentifier, func(_, p object, ks []any) {
			entry(ks, 0)["id"], p["verificationMethod"] = aliceDID+"#key-1x", aliceDID+"#key-1x"
		}},
		"method is key-01":         {obs.ReasonIdentifier, func(_, p object, _ []any) { p["verificationMethod"] = aliceDID + "#key-01" }},
		"method is the DID":        {obs.ReasonIdentifier, func(_, p object, _ []any) { p["verificationMethod"] = aliceDID }},
		"method names no entry":    {obs.ReasonIdentifier, func(_, p object, _ []any) { p["verificationMethod"] = aliceDID + "#key-4" }},
		"two entries with one id":  {obs.ReasonDuplicate, func(_, _ object, ks []any) { entry(ks, 2)["id"] = aliceDID + "#key-1" }},
		"two spellings of one id":  {obs.ReasonDuplicate, func(_, _ object, ks []any) { entry(ks, 2)["id"] = aliceAlt + "#key-1" }},
		"proof type of secp256k1":  {obs.ReasonAlgorithm, func(_, p object, _ []any) { p["type"] = "EcdsaSecp256k1Signature2019" }},
		"W3C Data Integrity proof": {obs.ReasonAlgorithm, func(_, p object, _ []any) { p["type"] = "DataIntegrityProof" }},
		"X25519 key":               {obs.ReasonAlgorithm, func(_, p object, _ []any) { p["verificationMethod"] = aliceDID + "#key-2" }},
		"X25519 key, no type":      {obs.ReasonAlgorithm, func(_, p object, _ []any) { p["verificationMethod"], p["type"] = aliceDID+"#key-2", "" }},
		"other purpose":            {obs.ReasonParameters, func(_, p object, _ []any) { p["proofPurpose"] = "authentication" }},
		"proof.created no time":    {obs.ReasonMalformed, func(_, p object, _ []any) { p["created"] = "yesterday" }},
	} {
		t.Run(name, func(t *testing.T) {
			f.reg.calls = 0
			data := edit(t, k, rec, c.change)
			if c.want == 0 {
				accepted(t, f, data)
				return
			}
			refused(t, f, data, c.want)
			if f.reg.calls != 0 {
				t.Fatal("the registry was asked")
			}
			if len(f.ev.all) == 1 && !f.ev.all[0].Subject.IsZero() {
				t.Fatal("a card that does not parse has a subject")
			}
		})
	}
}

func TestTimestamp(t *testing.T) {
	for s, want := range map[string]bool{
		"2026-09-01T12:00:00Z": true, "2026-09-12T03:12:02.671951Z": true, "2026-09-01T12:00:00.50+09:00": true, "2026-09-01T12:00:00-00:00": true,
		"2026-09-01T12:00:00+23:59": true, "2024-02-29T00:00:00Z": true,
		"": false, "2026-09-01": false, "2026-09-01T12:00:00": false, "2026-09-01 12:00:00Z": false, "2026-09-01T12:00:00z": false,
		"2026-09-01T1:00:00Z": false, "2026-09-01T12:00:00,5Z": false, "2026-09-01T12:00:00.Z": false, "2026-09-01T12:00:00+24:00": false,
		"2026-09-01T12:00:00+09:60": false, "2026-09-01T12:00:00+0900": false, "2026-02-29T00:00:00Z": false, "2026-09-01T24:00:00Z": false,
		"10000-01-01T00:00:00Z": false, "2026-09-01T12:00:00Z ": false, "1788609600": false,
	} {
		if timestamp(s) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}

// TestRequiredMembers: every member but capabilities is required, at every
// level (07 §1, §2, E07-03).
func TestRequiredMembers(t *testing.T) {
	k := edKey(t, 1)
	rec := record(t, aliceDID, listed(t, k, aliceDID))
	f := verifier(t, rec)
	good := members(t, signed(t, k, rec))
	parts := map[string]func(object) object{
		"card":    func(c object) object { return c },
		"proof":   func(c object) object { return c["proof"].(object) },
		"key":     func(c object) object { return c["publicKey"].([]any)[0].(object) },
		"service": func(c object) object { return c["service"].([]any)[0].(object) },
	}
	n := 0
	for part, get := range parts {
		for name := range get(good) {
			if name == "capabilities" {
				continue
			}
			n++
			t.Run(part+" "+name, func(t *testing.T) {
				m := members(t, marshal(t, good))
				delete(get(m), name)
				data := marshal(t, m)
				if name != "proof" && part != "proof" {
					data = resign(t, k, m)
				}
				refused(t, f, data, obs.ReasonMalformed)
			})
		}
	}
	if n != 10+5+5+2 {
		t.Fatalf("%d members", n)
	}
}

// TestText: the strict reading of 02 §2 and its limits (E02-02 to E02-06).
func TestText(t *testing.T) {
	k := edKey(t, 1)
	rec := record(t, aliceDID, listed(t, k, aliceDID))
	f := verifier(t, rec)
	good := string(signed(t, k, rec))
	many := func(member string, n int) []byte {
		return edit(t, k, rec, func(c, _ object, _ []any) {
			list := c[member].([]any)
			for len(list) < n {
				if member == "service" {
					list = append(list, object{"type": "X", "uri": "https://x.example"})
					continue
				}
				// Only the number of entries is wrong: the others are right.
				raw := bytes.Repeat([]byte{1}, 32)
				list = append(list, object{"id": fmt.Sprintf("%s#key-%d", aliceDID, len(list)+1), "type": "X25519KeyAgreementKey2019",
					"controller": aliceDID, "publicKeyBase58": encodeBase58(raw), "publicKeyHex": hex.EncodeToString(raw)})
			}
			c[member] = list
		})
	}
	pad := func(n int) []byte { return []byte(good + strings.Repeat(" ", n-len(good))) }
	accepted(t, f, []byte(good))
	accepted(t, f, []byte(" \n"+good+"\n"))
	accepted(t, f, many("publicKey", 32))
	accepted(t, f, many("service", 32))
	accepted(t, f, pad(64<<10))
	for name, c := range map[string]struct {
		data []byte
		want obs.Reason
	}{
		"64 KiB and 1 byte": {pad(64<<10 + 1), obs.ReasonTooLarge},
		"33 keys":           {many("publicKey", 33), obs.ReasonTooLarge},
		"33 services":       {many("service", 33), obs.ReasonTooLarge},
		"empty":             {nil, obs.ReasonMalformed},
		"an array":          {[]byte("[" + good + "]"), obs.ReasonMalformed},
		"null":              {[]byte("null"), obs.ReasonMalformed},
		"trailing data":     {[]byte(good + "{}"), obs.ReasonMalformed},
		"byte order mark":   {[]byte("\ufeff" + good), obs.ReasonMalformed},
		"M1 probe":          {[]byte(`{"Id":"` + bobDID + `",` + good[1:]), obs.ReasonDuplicate},
		"M1 probe, last":    {[]byte(good[:len(good)-1] + `,"Id":"` + bobDID + `"}`), obs.ReasonDuplicate},
		"M1 probe, proof":   {[]byte(good[:len(good)-1] + `,"Proof":{}}`), obs.ReasonDuplicate},
		"duplicate name":    {[]byte(`{"name":"alice",` + good[1:]), obs.ReasonDuplicate},
		"nested duplicate":  {[]byte(strings.Replace(good, `"controller":`, `"controller":"a","controller":`, 1)), obs.ReasonDuplicate},
		"lone surrogate":    {[]byte(strings.Replace(good, `"alice"`, `"\ud800"`, 1)), obs.ReasonMalformed},
	} {
		t.Run(name, func(t *testing.T) { refused(t, f, c.data, c.want) })
	}
}

// TestEntryCapsBeforeWork: a card over the entry caps is refused before its
// entries are read (E02-06).
func TestEntryCapsBeforeWork(t *testing.T) {
	k := edKey(t, 1)
	rec := record(t, aliceDID, listed(t, k, aliceDID))
	for _, member := range []string{"publicKey", "service"} {
		m := members(t, signed(t, k, rec))
		m[member] = make([]any, 33) // of null, which would be malformed
		refused(t, verifier(t, rec), marshal(t, m), obs.ReasonTooLarge)
	}
}

// TestEveryMemberIsSigned: no member outside the proof can be changed after
// signing, and the registry is not asked about a card with a wrong signature.
func TestEveryMemberIsSigned(t *testing.T) {
	k := edKey(t, 1)
	rec := record(t, aliceDID, listed(t, k, aliceDID), kemKey())
	f := verifier(t, rec)
	good := signed(t, k, rec)
	for name, change := range map[string]func(object){
		"name":          func(c object) { c["name"] = "mallory" },
		"description":   func(c object) { c["description"] = "" },
		"created":       func(c object) { c["created"] = "2026-01-01T00:00:00Z" },
		"updated":       func(c object) { c["updated"] = "2026-01-01T00:00:00Z" },
		"capabilities":  func(c object) { c["capabilities"] = []any{"admin"} },
		"no capability": func(c object) { delete(c, "capabilities") },
		"endpoint":      func(c object) { c["service"].([]any)[0].(object)["uri"] = "https://mallory.example" },
		"more services": func(c object) {
			c["service"] = append(c["service"].([]any), object{"type": "X", "uri": "https://mallory.example"})
		},
		"a key less":     func(c object) { c["publicKey"] = c["publicKey"].([]any)[:1] },
		"key id":         func(c object) { c["publicKey"].([]any)[1].(object)["id"] = aliceDID + "#key-9" },
		"spelling of id": func(c object) { c["id"] = aliceAlt },
	} {
		t.Run(name, func(t *testing.T) {
			f.reg.calls = 0
			m := members(t, good)
			change(m)
			refused(t, f, marshal(t, m), obs.ReasonSignature)
			if f.reg.calls != 0 {
				t.Fatal("the registry was asked")
			}
			if s := f.ev.all[0].Subject; !s.Unverified() || s.String() != m["id"] {
				t.Fatalf("subject %v", s)
			}
		})
	}
}

// TestSignatureForms: the proof is over the canonical card without proof, in
// the one encoding of the key's algorithm (07 §2, 01 §2).
func TestSignatureForms(t *testing.T) {
	for name, k := range map[string]crypto.Signer{"ed25519": edKey(t, 1), "secp256k1": k1Key(t, 1)} {
		rec := record(t, aliceDID, listed(t, k, aliceDID))
		f := verifier(t, rec)
		m := members(t, signed(t, k, rec))
		proof := m["proof"].(object)
		good, ok := decodeBase58(proof["proofValue"].(string), maxRawBytes)
		if !ok {
			t.Fatal("proofValue")
		}
		over := func(in []byte) []byte {
			s, err := k.Sign(ctx, crypto.PurposeCardProof, in)
			if err != nil {
				t.Fatal(err)
			}
			return s.Bytes()
		}
		proof["proofValue"] = ""
		withProof, err := jcs.Canonicalize(marshal(t, m), jcs.SignedLimits())
		if err != nil {
			t.Fatal(err)
		}
		delete(m, "proof")
		notCanonical := append(marshal(t, m), '\n')
		m["proof"] = proof
		forms := map[string][]byte{
			"a byte less": good[:len(good)-1], "empty": {}, "over the proof too": over(withProof), "over other bytes": over(notCanonical),
			"last byte": append(bytes.Clone(good[:len(good)-1]), good[len(good)-1]^1),
		}
		if len(good) == 65 {
			v27 := bytes.Clone(good)
			v27[64] += 27
			forms["v of 27 or 28"] = v27
		} else {
			forms["65 bytes"] = append(bytes.Clone(good), 0)
		}
		for form, sig := range forms {
			t.Run(name+" "+form, func(t *testing.T) {
				proof["proofValue"] = encodeBase58(sig)
				refused(t, f, marshal(t, m), obs.ReasonSignature)
			})
		}
		for form, text := range map[string]string{"space": encodeBase58(good) + " ", "hex": hex.EncodeToString(good), "not base58": "0OIl"} {
			t.Run(name+" "+form, func(t *testing.T) {
				proof["proofValue"] = text
				refused(t, f, marshal(t, m), obs.ReasonMalformed)
			})
		}
	}
}

// TestRegistryDecides: a card with a valid proof is refused unless the
// registry has the agent as active, with the proof key eligible and the same
// endpoint (07 §3 step 5, E07-05, E07-06).
func TestRegistryDecides(t *testing.T) {
	k, other, k1 := edKey(t, 1), edKey(t, 2), k1Key(t, 1)
	rec := record(t, aliceDID, listed(t, k, aliceDID))
	good := signed(t, k, rec)
	with := func(change func(*did.Record)) did.Record {
		r := record(t, aliceDID, listed(t, k, aliceDID))
		change(&r)
		return r
	}
	for name, c := range map[string]struct {
		rec  did.Record
		want obs.Reason
	}{
		"as signed":          {rec, 0},
		"a preferred key":    {with(func(r *did.Record) { r.Keys = append(r.Keys, listed(t, k1, aliceDID)) }), 0},
		"moved key":          {with(func(r *did.Record) { r.Keys = append([]did.Key{listed(t, other, aliceDID)}, r.Keys...) }), 0},
		"renamed":            {with(func(r *did.Record) { r.Name = "renamed" }), 0},
		"inactive":           {with(func(r *did.Record) { r.IsActive = false }), obs.ReasonInactive},
		"key not registered": {with(func(r *did.Record) { r.Keys = []did.Key{listed(t, other, aliceDID)} }), obs.ReasonKeyNotEligible},
		"key without proof":  {with(func(r *did.Record) { r.Keys = []did.Key{listed(t, other, aliceDID), listed(t, k, bobDID)} }), obs.ReasonKeyNotEligible},
		"key listed as X25519": {with(func(r *did.Record) {
			r.Keys = []did.Key{listed(t, other, aliceDID), {Type: 2, KeyData: k.Public().Bytes(), Verified: true}}
		}), obs.ReasonKeyNotEligible},
		"another endpoint":       {with(func(r *did.Record) { r.Endpoint += "/" }), obs.ReasonPeerMismatch},
		"no endpoint":            {with(func(r *did.Record) { r.Endpoint = "" }), obs.ReasonPeerMismatch},
		"record of another DID":  {record(t, bobDID, listed(t, k, bobDID)), obs.ReasonResolution},
		"record over its limits": {with(func(r *did.Record) { r.Name = strings.Repeat("a", 257) }), obs.ReasonResolution},
	} {
		t.Run(name, func(t *testing.T) {
			f := verifier(t, c.rec)
			if c.want != 0 {
				refused(t, f, good, c.want)
				return
			}
			got := accepted(t, f, good)
			if !got.Agent().SigningKey().PublicKey().Equal(evaluated(t, c.rec).SigningKey().PublicKey()) {
				t.Fatal("the signing key is not that of the record")
			}
		})
	}
	f := verifier(t, rec)
	f.reg.err = errors.New("rpc down")
	refused(t, f, good, obs.ReasonResolution)
	f.reg.err, f.reg.age = nil, 61*time.Second // the default MaxResolutionAge is 60 s
	refused(t, f, good, obs.ReasonResolutionStale)
	// A second MessageService with another URI is not hidden behind the first.
	two := edit(t, k, rec, func(c, _ object, _ []any) {
		c["service"] = append(c["service"].([]any), object{"type": "MessageService", "uri": "https://mallory.example"})
	})
	refused(t, verifier(t, rec), two, obs.ReasonPeerMismatch)
	same := edit(t, k, rec, func(c, _ object, _ []any) {
		c["service"] = append(c["service"].([]any), object{"type": "MessageService", "uri": endpoint}, object{"type": "X", "uri": "https://x.example"})
	})
	c := accepted(t, verifier(t, rec), same)
	if s := c.Services(); len(s) != 3 || s[2] != (Service{"X", "https://x.example"}) || c.Endpoint() != endpoint {
		t.Fatalf("services %v, endpoint %q", s, c.Endpoint())
	}
	// Name and Description are those of the card that was signed.
	now := with(func(r *did.Record) { r.Name, r.Description = "renamed", "another agent" })
	if c := accepted(t, verifier(t, now), good); c.Name() != "alice" || c.Description() != "an agent" || c.Agent().Profile().Name != "renamed" {
		t.Fatalf("name %q, description %q", c.Name(), c.Description())
	}
}

// TestForgedCardIsCheap: a card that names an agent with 32 keys, signed with
// another key, costs no check of the agent's proofs of possession. The
// allocations stand for the work.
func TestForgedCardIsCheap(t *testing.T) {
	victim, forger := k1Key(t, 1), edKey(t, 77)
	one := listed(t, victim, aliceDID)
	forged := signed(t, forger, record(t, aliceDID, listed(t, forger, aliceDID)))
	v, err := NewVerifier(clock.NewFixed(t0()), settings(t), fixed32{record(t, aliceDID, slices.Repeat([]did.Key{one}, did.MaxKeys)...)})
	if err != nil {
		t.Fatal(err)
	}
	allocs := func(f func()) float64 { return testing.AllocsPerRun(10, f) }
	proof := allocs(func() {
		if crypto.VerifyPoP(victim.Public(), one.KeyData, aliceDID, one.Signature) != nil {
			t.Error("proof")
		}
	})
	all := allocs(func() {
		if _, err := v.Verify(ctx, did.DID{}, forged); !errors.Is(err, core.ErrAuthentication) {
			t.Errorf("%v", err)
		}
	})
	if proof < 1 || all >= did.MaxKeys*proof {
		t.Fatalf("%v allocations for a proof, %v for a forged card", proof, all)
	}
}

// TestAliasDID: the card of a record that stores an alias of the chain name
// has the canonical DID and verifies, and so does a card that spells it
// otherwise (06 §2, E06-04).
func TestAliasDID(t *testing.T) {
	k := edKey(t, 1)
	rec := record(t, aliceAlt, listed(t, k, aliceAlt))
	data := signed(t, k, rec)
	if id := members(t, data)["id"]; id != aliceDID {
		t.Fatalf("id %v", id)
	}
	if c := accepted(t, verifier(t, rec), data); c.Agent().DID().AsSent() != aliceAlt {
		t.Fatal("the agent is not that of the record")
	}
	alias := edit(t, k, rec, func(c, _ object, _ []any) { c["id"] = aliceAlt })
	accepted(t, verifier(t, record(t, aliceDID, listed(t, k, aliceDID))), alias)
}

// failingClock fails after left reads.
type failingClock struct{ left int }

func (c *failingClock) Now() (time.Time, error) {
	if c.left--; c.left < 0 {
		return time.Time{}, errors.New("no time")
	}
	return t0(), nil
}

func TestClockFails(t *testing.T) {
	k := edKey(t, 1)
	rec := record(t, aliceDID, listed(t, k, aliceDID))
	good := signed(t, k, rec)
	for left := range 3 {
		f := verifier(t, rec)
		f.v.policy.Clock = &failingClock{left}
		if left == 2 { // one read for the resolution, one for VerifiedAt
			accepted(t, f, good)
			continue
		}
		refused(t, f, good, obs.ReasonClock)
	}
	s, err := NewSigner(&failingClock{}, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(ctx, evaluated(t, rec)); err == nil {
		t.Fatal("signed without a time")
	}
}

func TestConfig(t *testing.T) {
	c, s, r := clock.NewFixed(t0()), settings(t), &registry{}
	for name, f := range map[string]func() (*Verifier, error){
		"clock":    func() (*Verifier, error) { return NewVerifier(nil, s, r) },
		"settings": func() (*Verifier, error) { return NewVerifier(c, core.Settings{}, r) },
		"resolver": func() (*Verifier, error) { return NewVerifier(c, s, nil) },
	} {
		if v, err := f(); v != nil || !errors.Is(err, ErrVerifier) {
			t.Errorf("no %s: %v", name, err)
		}
	}
	for _, v := range []*Verifier{nil, {}} {
		if got, err := v.Verify(ctx, did.DID{}, nil); got.Valid() || !errors.Is(err, ErrVerifier) {
			t.Errorf("%v: %v", v, err)
		}
	}
	p256, err := crypto.NewP256Signer(secret.From(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func() (*Signer, error){
		"clock":      func() (*Signer, error) { return NewSigner(nil, edKey(t, 1)) },
		"signer":     func() (*Signer, error) { return NewSigner(c, nil) },
		"public key": func() (*Signer, error) { return NewSigner(c, noKey{edKey(t, 1)}) },
		"allowed":    func() (*Signer, error) { return NewSigner(c, p256) },
	} {
		if s, err := f(); s != nil || !errors.Is(err, ErrSigner) {
			t.Errorf("no %s: %v", name, err)
		}
	}
	for _, s := range []*Signer{nil, {}} {
		if _, err := s.Sign(ctx, did.Agent{}); !errors.Is(err, ErrSigner) {
			t.Errorf("%v", err)
		}
	}
}

type noKey struct{ crypto.Signer }

func (noKey) Public() crypto.PublicKey { return nil }

// spySigner records what it is asked to sign, and signs with do when set.
type spySigner struct {
	crypto.Signer
	purposes []crypto.Purpose
	inputs   [][]byte
	do       func([]byte) (crypto.Signature, error)
}

func (s *spySigner) Sign(ctx context.Context, p crypto.Purpose, in []byte) (crypto.Signature, error) {
	s.purposes, s.inputs = append(s.purposes, p), append(s.inputs, bytes.Clone(in))
	if s.do != nil {
		return s.do(in)
	}
	return s.Signer.Sign(ctx, p, in)
}

// TestSignedCardIsNotChanged: Bytes hands out a copy.
func TestSignedCardIsNotChanged(t *testing.T) {
	k := edKey(t, 1)
	s, err := NewSigner(clock.NewFixed(t0()), k)
	if err != nil {
		t.Fatal(err)
	}
	rec := record(t, aliceDID, listed(t, k, aliceDID))
	c, err := s.Sign(ctx, evaluated(t, rec))
	if err != nil {
		t.Fatal(err)
	}
	clear(c.Bytes())
	accepted(t, verifier(t, rec), c.Bytes())
}

// TestWantedAgent: a card of another agent than the wanted one is refused
// before its signature is checked or anything is resolved. DIDs are compared
// in canonical form (06 §2), and the zero DID wants no agent in particular.
func TestWantedAgent(t *testing.T) {
	k := edKey(t, 1)
	rec := record(t, bobDID, listed(t, k, bobDID))
	rec.Name = "alice" // the text says nothing about who it is
	f := verifier(t, rec)
	data := signed(t, k, rec)
	unsigned := bytes.Replace(data, []byte(`"alice"`), []byte(`"carol"`), 1)
	for _, c := range []struct {
		want string
		data []byte
		why  obs.Reason
	}{
		{bobDID, data, 0}, {strings.Replace(bobDID, "ethereum", "ETH", 1), data, 0}, {"", data, 0},
		{aliceDID, data, obs.ReasonPeerMismatch}, {aliceDID, unsigned, obs.ReasonPeerMismatch},
		{bobDID, unsigned, obs.ReasonSignature}, {aliceDID, nil, obs.ReasonMalformed},
	} {
		var want did.DID
		if c.want != "" {
			var err error
			if want, err = did.Parse(c.want); err != nil {
				t.Fatal(err)
			}
		}
		f.reg.calls, f.ev.all = 0, nil
		got, err := f.v.Verify(ctx, want, c.data)
		if c.why == 0 {
			if err != nil || got.Agent().DID().String() != bobDID || f.reg.calls != 1 {
				t.Errorf("want %q: %v", c.want, err)
			}
			continue
		}
		var r *core.Rejection
		if !errors.As(err, &r) || r.Reason() != c.why || got.Valid() || f.reg.calls != 0 || len(f.ev.all) != 1 || f.ev.all[0].Reason != c.why {
			t.Errorf("want %q: %v, %d resolutions, events %+v", c.want, err, f.reg.calls, f.ev.all)
		}
	}
}

// TestSignerSees: the key is asked once, with its purpose and the canonical
// card without proof, and what it returns is checked.
func TestSignerSees(t *testing.T) {
	spy := &spySigner{Signer: k1Key(t, 1)}
	rec := record(t, aliceDID, listed(t, spy.Signer, aliceDID))
	data := signed(t, spy, rec)
	c, err := parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(spy.inputs) != 1 || spy.purposes[0] != crypto.PurposeCardProof || !bytes.Equal(spy.inputs[0], c.input) {
		t.Fatalf("purposes %v, %d inputs", spy.purposes, len(spy.inputs))
	}
	if again, err := jcs.Canonicalize(data, jcs.SignedLimits()); err != nil || !bytes.Equal(again, data) {
		t.Fatalf("the card is not in canonical form: %v", err)
	}
	sign := func() error {
		s, err := NewSigner(clock.NewFixed(t0()), spy)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Sign(ctx, evaluated(t, rec))
		return err
	}
	down := errors.New("the key store is down")
	spy.do = func([]byte) (crypto.Signature, error) { return crypto.Signature{}, down }
	if err := sign(); !errors.Is(err, down) {
		t.Fatalf("%v", err)
	}
	spy.do = func([]byte) (crypto.Signature, error) {
		return k1Key(t, 1).Sign(ctx, crypto.PurposeCardProof, []byte("other"))
	}
	if err := sign(); !errors.Is(err, ErrCard) {
		t.Fatalf("%v", err)
	}
	spy.do = func(in []byte) (crypto.Signature, error) { // writes to its input
		s, err := spy.Signer.Sign(ctx, crypto.PurposeCardProof, in)
		clear(in)
		return s, err
	}
	if err := sign(); err != nil {
		t.Fatalf("%v", err)
	}
}

// TestSignRefuses: an agent whose card a verifier would reject, or that the
// card would show wrongly, gets no card, and the key is not asked.
func TestSignRefuses(t *testing.T) {
	spy := &spySigner{Signer: edKey(t, 1)}
	s, err := NewSigner(clock.NewFixed(t0()), spy)
	if err != nil {
		t.Fatal(err)
	}
	endpoints := func(n int) string {
		return `{"endpoints":[` + strings.TrimSuffix(strings.Repeat(`{"type":"X","uri":"https://x.example"},`, n), ",") + `]}`
	}
	for name, c := range map[string]struct {
		ok     bool
		change func(*did.Record)
	}{
		"as it is":          {true, func(*did.Record) {}},
		"no endpoint":       {true, func(r *did.Record) { r.Endpoint = "" }},
		"31 more services":  {true, func(r *did.Record) { r.Capabilities = []byte(endpoints(31)) }},
		"32 more services":  {false, func(r *did.Record) { r.Capabilities = []byte(endpoints(32)) }},
		"257 more services": {false, func(r *did.Record) { r.Capabilities = []byte(endpoints(256)) }},
		"other key":         {false, func(r *did.Record) { r.Keys = []did.Key{listed(t, edKey(t, 2), aliceDID)} }},
		"key without proof": {false, func(r *did.Record) {
			r.Keys = []did.Key{listed(t, edKey(t, 2), aliceDID), listed(t, spy.Signer, bobDID)}
		}},
		"name is not UTF-8":        {false, func(r *did.Record) { r.Name = "\xff" }},
		"text is not UTF-8":        {false, func(r *did.Record) { r.Description = "\xff" }},
		"endpoint is not UTF-8":    {false, func(r *did.Record) { r.Endpoint = "\xff" }},
		"no creation time":         {false, func(r *did.Record) { r.CreatedAt = time.Time{} }},
		"no update time":           {false, func(r *did.Record) { r.UpdatedAt = time.Time{} }},
		"year 10000":               {false, func(r *did.Record) { r.UpdatedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
		"not JSON":                 {false, func(r *did.Record) { r.Capabilities = []byte("x") }},
		"not whole":                {false, func(r *did.Record) { r.Capabilities = []byte("{\"a\":1") }},
		"two texts":                {false, func(r *did.Record) { r.Capabilities = []byte("{}{}") }},
		"an array":                 {false, func(r *did.Record) { r.Capabilities = []byte("[]") }},
		"a string":                 {false, func(r *did.Record) { r.Capabilities = []byte("\"a\"") }},
		"not UTF-8":                {false, func(r *did.Record) { r.Capabilities = []byte("{\"a\":\"\xff\"}") }},
		"names not strings":        {false, func(r *did.Record) { r.Capabilities = []byte("{\"capabilities\":[\"a\",1]}") }},
		"a name is null":           {false, func(r *did.Record) { r.Capabilities = []byte("{\"capabilities\":[\"a\",null]}") }},
		"names in an object":       {false, func(r *did.Record) { r.Capabilities = []byte("{\"capabilities\":{\"chat\":true}}") }},
		"names not an array":       {false, func(r *did.Record) { r.Capabilities = []byte("{\"functions\":\"a\"}") }},
		"name is half a character": {false, func(r *did.Record) { r.Capabilities = []byte("{\"capabilities\":[\"\\ud800\"]}") }},
		"two capabilities":         {false, func(r *did.Record) { r.Capabilities = []byte("{\"capabilities\":[\"a\"],\"capabilities\":[\"a\"]}") }},
		"two endpoints members":    {false, func(r *did.Record) { r.Capabilities = []byte("{\"endpoints\":[],\"x\":1,\"endpoints\":[]}") }},
		"endpoints no array":       {false, func(r *did.Record) { r.Capabilities = []byte("{\"endpoints\":{}}") }},
		"endpoint is a string":     {false, func(r *did.Record) { r.Capabilities = []byte("{\"endpoints\":[\"a\"]}") }},
		"endpoint is null":         {false, func(r *did.Record) { r.Capabilities = []byte("{\"endpoints\":[null]}") }},
		"endpoint without uri":     {false, func(r *did.Record) { r.Capabilities = []byte("{\"endpoints\":[{\"type\":\"X\"}]}") }},
		"endpoint without type":    {false, func(r *did.Record) { r.Capabilities = []byte("{\"endpoints\":[{\"uri\":\"X\"}]}") }},
		"endpoint type empty":      {false, func(r *did.Record) { r.Capabilities = []byte("{\"endpoints\":[{\"type\":\"\",\"uri\":\"X\"}]}") }},
		"endpoint uri empty":       {false, func(r *did.Record) { r.Capabilities = []byte("{\"endpoints\":[{\"type\":\"X\",\"uri\":\"\"}]}") }},
		"endpoint type not text":   {false, func(r *did.Record) { r.Capabilities = []byte("{\"endpoints\":[{\"type\":1,\"uri\":\"X\"}]}") }},
		"endpoint with two uris": {false, func(r *did.Record) {
			r.Capabilities = []byte("{\"endpoints\":[{\"type\":\"X\",\"uri\":\"a\",\"uri\":\"b\"}]}")
		}},
		"other MessageService": {false, func(r *did.Record) {
			r.Capabilities = []byte("{\"endpoints\":[{\"type\":\"MessageService\",\"uri\":\"https://b.example\"}]}")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := record(t, aliceDID, listed(t, spy.Signer, aliceDID))
			c.change(&rec)
			spy.inputs = nil
			got, err := s.Sign(ctx, evaluated(t, rec))
			if c.ok {
				if err != nil {
					t.Fatal(err)
				}
				accepted(t, verifier(t, rec), got.Bytes())
				return
			}
			if !errors.Is(err, ErrCard) || got.Bytes() != nil || len(spy.inputs) != 0 {
				t.Fatalf("%v, the key was asked %d times", err, len(spy.inputs))
			}
		})
	}
	if _, err := s.Sign(ctx, did.Agent{}); !errors.Is(err, ErrCard) {
		t.Fatalf("no agent: %v", err)
	}
}

// TestCapabilities: the free-form object of the record gives the names and
// the services after the MessageService (07 §1, E07-02).
func TestCapabilities(t *testing.T) {
	k := edKey(t, 1)
	defaults := []string{"message-signing", "message-verification"}
	for in, want := range map[string][]string{
		"":                                       defaults,
		" \n":                                    defaults,
		"null":                                   defaults,
		`{"capabilities":null,"endpoints":null}`: defaults,
		"{}":                                     defaults,
		`{"version":1.5,"x":null}`:               defaults,
		`{"capabilities":[]}`:                    defaults,
		`{"capabilities":["a","<b>"]}`:           {"a", "<b>"},
		`{"functions":["f"]}`:                    {"f"},
		`{"capabilities":["a"],"functions":[1]}`: {"a"},
		`{"capabilities":[],"functions":["f"]}`:  {"f"},
		// 06 §3 calls the object free-form and bounds only its size, so what the
		// card does not show may have any form: names that differ in case are
		// two members, and only the exact name is read.
		`{"Skills":"x","skills":"y","skills":"z"}`:                                                 defaults,
		`{"Capabilities":["b"],"capabilities":["a"],"CAPABILITIES":1}`:                             {"a"},
		`{"tags":["` + strings.Repeat(`a","`, 3000) + `a"],"capabilities":["a"]}`:                  {"a"},
		`{"meta":` + strings.Repeat("[", 8000) + strings.Repeat("]", 8000) + `,"functions":["f"]}`: {"f"},
	} {
		rec := record(t, aliceDID, listed(t, k, aliceDID))
		rec.Capabilities = []byte(in)
		if got := accepted(t, verifier(t, rec), signed(t, k, rec)).Capabilities(); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", in, got, want)
		}
	}
	rec := record(t, aliceDID, listed(t, k, aliceDID))
	rec.Capabilities = []byte(`{"endpoints":[{"type":"grpc","uri":"https://g.example","note":"n"},{"type":"MessageService","uri":"` + endpoint + `"}]}`)
	got := accepted(t, verifier(t, rec), signed(t, k, rec)).Services()
	if !slices.Equal(got, []Service{{"MessageService", endpoint}, {"grpc", "https://g.example"}, {"MessageService", endpoint}}) {
		t.Errorf("services %v", got)
	}
}

// TestLargestRecord: a record at every limit of E06-14 with 32 keys still has
// a card, and one whose text would be over 64 KiB is refused, not signed.
func TestLargestRecord(t *testing.T) {
	k := k1Key(t, 1)
	rec := record(t, aliceDID, listed(t, k, aliceDID))
	for i := byte(2); len(rec.Keys) < did.MaxKeys; i++ {
		rec.Keys = append(rec.Keys, listed(t, k1Key(t, i), aliceDID))
	}
	rec.Name, rec.Description = strings.Repeat("n", did.MaxNameBytes), strings.Repeat("d", did.MaxDescriptionBytes)
	rec.Endpoint = "https://" + strings.Repeat("e", did.MaxEndpointBytes-8)
	rec.Capabilities = []byte(`{"capabilities":["` + strings.Repeat("c", did.MaxCapabilitiesBytes-21) + `"]}`)
	accepted(t, verifier(t, rec), signed(t, k, rec))
	rec.Description = strings.Repeat("\x01", did.MaxDescriptionBytes) // six bytes each in JSON
	rec.Endpoint = strings.Repeat("\x01", did.MaxEndpointBytes)
	rec.Capabilities = []byte(`{"capabilities":["` + strings.Repeat(`\u0001`, 2700) + `"]}`)
	s, err := NewSigner(clock.NewFixed(t0()), k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(ctx, evaluated(t, rec)); !errors.Is(err, ErrCard) {
		t.Fatalf("%v", err)
	}
}

// TestOverLimitIsNotSigned: a card that only its signature takes over 64 KiB
// is refused before the key is asked.
func TestOverLimitIsNotSigned(t *testing.T) {
	spy := &spySigner{Signer: edKey(t, 1)}
	rec := record(t, aliceDID, listed(t, spy.Signer, aliceDID))
	for i := byte(1); len(rec.Keys) < did.MaxKeys; i++ {
		rec.Keys = append(rec.Keys, listed(t, k1Key(t, i), aliceDID))
	}
	rec.Name, rec.Endpoint = strings.Repeat("\x01", did.MaxNameBytes), strings.Repeat("\x01", did.MaxEndpointBytes)
	rec.Description, rec.Capabilities = "", []byte(`{"capabilities":["`+strings.Repeat("c", did.MaxCapabilitiesBytes-100)+`"]}`)
	fill := jcs.MaxSignedBytes - len(signed(t, spy, rec)) // one byte in the card for each of the description
	if fill <= 0 || fill > 6*did.MaxDescriptionBytes {
		t.Fatalf("%d bytes to fill", fill)
	}
	describe := func(n int) { rec.Description = strings.Repeat("\x01", n/6) + strings.Repeat("d", n%6) }
	s, err := NewSigner(clock.NewFixed(t0()), spy)
	if err != nil {
		t.Fatal(err)
	}
	// The base58 text of an Ed25519 signature has 86 to 88 characters, and Sign
	// keeps room for the 65 bytes of a secp256k1 signature.
	describe(fill - 4)
	c, err := s.Sign(ctx, evaluated(t, rec))
	if n := len(c.Bytes()); err != nil || n > jcs.MaxSignedBytes || n < jcs.MaxSignedBytes-8 {
		t.Fatalf("%d bytes: %v", len(c.Bytes()), err)
	}
	accepted(t, verifier(t, rec), c.Bytes())
	describe(fill + 3)
	spy.inputs = nil
	if _, err := s.Sign(ctx, evaluated(t, rec)); !errors.Is(err, ErrCard) || len(spy.inputs) != 0 {
		t.Fatalf("%v, the key was asked %d times", err, len(spy.inputs))
	}
}

// TestConcurrentUse is for the race detector.
func TestConcurrentUse(t *testing.T) {
	k := edKey(t, 1)
	rec := record(t, aliceDID, listed(t, k, aliceDID))
	a := evaluated(t, rec)
	s, err := NewSigner(clock.NewFixed(t0()), k)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(clock.NewFixed(t0()), settings(t), fixed32{rec})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			c, err := s.Sign(ctx, a)
			if err == nil {
				_, err = v.Verify(ctx, a.DID(), c.Bytes())
			}
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

type fixed32 struct{ rec did.Record }

func (r fixed32) Resolve(context.Context, did.DID) (did.Record, did.Observation, error) {
	return r.rec, did.Observation{At: t0(), Source: "test"}, nil
}

// FuzzParse: no input panics, every refusal is a rejection with a stage, and
// what is accepted agrees with the bytes that are verified: another JSON
// parser finds the same id in them (M1), and the canonical text with the proof
// put back is the same card.
func FuzzParse(f *testing.F) {
	ed, k1 := edKey(f, 1), k1Key(f, 1)
	rec := record(f, aliceDID, listed(f, ed, aliceDID), kemKey(), listed(f, k1, aliceDID))
	rec.Capabilities = []byte(`{"endpoints":[{"type":"grpc","uri":"https://g.example"}]}`)
	f.Add(signed(f, ed, rec))
	f.Add(signed(f, k1, rec))
	f.Add([]byte(`{"id":"` + aliceDID + `","Id":"` + bobDID + `"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := parse(data)
		if err != nil {
			var r *core.Rejection
			if !errors.As(err, &r) || r.Stage() == obs.StageUnknown || c != nil {
				t.Fatalf("not a rejection with a stage: %v", err)
			}
			return
		}
		var all, body map[string]json.RawMessage
		if json.Unmarshal(data, &all) != nil || json.Unmarshal(c.input, &body) != nil {
			t.Fatal("encoding/json does not read what was accepted")
		}
		var id string
		if err := json.Unmarshal(body["id"], &id); err != nil || id != c.id.AsSent() || len(body) != len(all)-1 || body["proof"] != nil {
			t.Fatalf("the verified bytes have the id %q, the card %q", id, c.id.AsSent())
		}
		again, err := parse(append(append([]byte(`{"proof":`), all["proof"]...), append([]byte{','}, c.input[1:]...)...))
		if err != nil || !bytes.Equal(again.input, c.input) || !bytes.Equal(again.signature, c.signature) || !again.key.Equal(c.key) {
			t.Fatalf("the canonical form parses differently: %v", err)
		}
		_ = c.verifyProof()
	})
}
