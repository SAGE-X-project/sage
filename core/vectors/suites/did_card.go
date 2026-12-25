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
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"strings"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/card"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/core/vectors"
)

const (
	labelX25519A    = "sage-spec/vectors/x25519/agent-a"
	cardEndpoint    = "https://agent-a.example/a2a"
	cardDescription = "SAGE test vector agent"
	cardCreated     = "2026-09-01T12:00:00Z"
	cardProved      = "2026-09-05T12:00:00Z"
	// publishedCardProved is proof.created of the published
	// a2a-card-proof-ed25519, which is not in its input.
	publishedCardProved = "2026-09-12T03:12:02.671951Z"
)

// cardFixture is a card and the record it is verified against, both built
// independently of core/card and core/jcs. The card is a wireEnvelope for its
// canonical form.
type cardFixture struct {
	signer crypto.Signer
	card   wireEnvelope // without proof
	proof  map[string]any
	record map[string]any
}

// newCardFixture returns the card of an agent with the signing key of label as
// #key-1 and an X25519 key as #key-2.
func newCardFixture(m *popMaterial, label string) (cardFixture, error) {
	s, err := labelSigner(label)
	if err != nil {
		return cardFixture{}, err
	}
	kem, err := kemPublic(labelX25519A)
	if err != nil {
		return cardFixture{}, err
	}
	signing := key{did.KeyTypeEd25519, m.edA, m.edProof, true}
	keyType, proofType := "Ed25519VerificationKey2020", "Ed25519Signature2020"
	if s.Public().Alg() == crypto.AlgES256K {
		signing = key{did.KeyTypeECDSA, m.k1A, m.k1Proof, true}
		keyType, proofType = "EcdsaSecp256k1VerificationKey2019", "EcdsaSecp256k1Signature2019"
	}
	return cardFixture{
		signer: s,
		card: wireEnvelope{
			"@context": []any{"https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/ed25519-2020/v1", "https://w3id.org/security/suites/secp256k1-2019/v1"},
			"id":       popDID, "type": []any{"Agent", "AIAgent"}, "name": "vector-agent", "description": cardDescription,
			"publicKey": []any{cardKey(1, keyType, signing.data), cardKey(2, "X25519KeyAgreementKey2019", kem)},
			"service":   []any{map[string]any{"type": "MessageService", "uri": cardEndpoint}}, "capabilities": []any{"message-signing", "message-verification"},
			"created": cardCreated, "updated": cardCreated,
		},
		proof:  map[string]any{"type": proofType, "created": cardProved, "verificationMethod": popDID + "#key-1", "proofPurpose": "assertionMethod"},
		record: cardRecord(signing, key{did.KeyTypeX25519, kem, nil, true}),
	}, nil
}

func cardKey(n int, typ string, raw []byte) map[string]any {
	return map[string]any{"id": fmt.Sprintf("%s#key-%d", popDID, n), "type": typ, "controller": popDID,
		"publicKeyBase58": base58Text(raw), "publicKeyHex": hex.EncodeToString(raw)}
}

func cardRecord(keys ...key) map[string]any {
	r := record(true, keys...)["record"].(map[string]any)
	r["endpoint"] = cardEndpoint
	return r
}

// text returns the card with its proof, signed as it is now.
func (f cardFixture) text() (string, error) {
	sig, err := f.signer.Sign(context.Background(), crypto.PurposeCardProof, []byte(f.card.canonical()))
	if err != nil {
		return "", err
	}
	proof := maps.Clone(f.proof)
	proof["proofValue"] = base58Text(sig.Bytes())
	return f.card.with("proof", proof).canonical(), nil
}

func base58Text(b []byte) string {
	n, out := new(big.Int).SetBytes(b), ""
	for m := new(big.Int); n.Sign() > 0; {
		n.DivMod(n, big.NewInt(58), m)
		out = string("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[m.Int64()]) + out
	}
	return strings.Repeat("1", len(b)-len(bytes.TrimLeft(b, "\x00"))) + out
}

func kemPublic(label string) ([]byte, error) {
	k, err := crypto.NewX25519KEMKey(secret.From(labelSeed(label)))
	if err != nil {
		return nil, err
	}
	pub := k.Public()
	return pub[:], nil
}

// didCards returns the cases of 07, which errata §11 keeps in the did suite:
// the published a2a-card-proof-ed25519, its secp256k1 counterpart and the
// reject cases, with a card that has the members id and Id (E02-03) and one
// with 33 keys (E02-06).
//
// In a reject case, card_json is the card as received at verify_at (Unix
// seconds), and record is what the registry returns for its id at that time.
// A card whose signed members were changed is signed again by the key of the
// proof, except in card-proof-tampered, so only the named rule rejects it.
func didCards() ([]vectors.Case, error) {
	m, err := newPoPMaterial()
	if err != nil {
		return nil, err
	}
	in := func(label, value string) map[string]any {
		return map[string]any{"created": cardCreated, "did": popDID, "endpoint": cardEndpoint, "kem_label": labelX25519A,
			"name": "vector-agent", label: value}
	}
	secp := in("scalar_label", labelSecp256k1A)
	secp["proof_created"] = cardProved
	cases := []vectors.Case{
		{
			Name: "a2a-card-proof-ed25519", Mode: vectors.ModeVerify,
			Description: "A2A agent card generated from AgentMetadataV4 and signed with the Ed25519 key: proof.created is the signing time, so the vector is verify-only; the check parses the stored card and verifies the proof over the JCS form without \"proof\".",
			Input:       in("seed_label", labelEd25519A), Produce: produceCard, Verify: verifyCard,
		},
		{
			Name: "a2a-card-proof-secp256k1", Mode: vectors.ModeDeterministic,
			Description: "07 §2: the card of an agent with a secp256k1 key (#key-1, the 65-byte form of 01 §1) and an X25519 key (#key-2), its signing input and its text (JCS). The signature is over Keccak-256 of the signing input, 65 bytes r||s||v. proof.created is fixed by proof_created.",
			Input:       secp, Produce: produceCard, Verify: verifyCard,
		},
	}
	rejects, err := cardRejects(m)
	return append(cases, rejects...), err
}

func cardRejects(m *popMaterial) ([]vectors.Case, error) {
	entry := func(f *cardFixture, n int) map[string]any { return f.card["publicKey"].([]any)[n-1].(map[string]any) }
	otherKEM, err := kemPublic(labelX25519B)
	if err != nil {
		return nil, err
	}
	const (
		parsed   = "rejected when the card is parsed (02 §2)"
		encoded  = "rejected when the key encodings of the card are checked (07 §1)"
		named    = "rejected when verificationMethod is checked (07 §3 step 2)"
		matched  = "rejected when the key and the options of the proof are checked (07 §3 step 3)"
		signed   = "rejected when the signature of the proof is verified (07 §3 step 4)"
		resolved = "rejected when the resolved record is checked (07 §3 step 5)"
		endpoint = "rejected when the MessageService is compared with the resolved record (07 §3)"
	)
	var cases []vectors.Case
	for _, c := range []struct {
		name, desc, stage string
		reason            obs.Reason
		change            func(*cardFixture)
	}{
		{"card-hex-base58-differ", "E07-03: publicKeyHex of #key-2, which is not the key of the proof, holds another key than publicKeyBase58", encoded, obs.ReasonMalformed,
			func(f *cardFixture) { entry(f, 2)["publicKeyHex"] = hex.EncodeToString(otherKEM) }},
		{"card-hex-missing", "E07-03: #key-2, which is not the key of the proof, has no publicKeyHex", encoded, obs.ReasonMalformed,
			func(f *cardFixture) { delete(entry(f, 2), "publicKeyHex") }},
		{"card-vm-other-did", "E07-04: verificationMethod is #key-1 of another DID than id", named, obs.ReasonIdentifier,
			func(f *cardFixture) { f.proof["verificationMethod"] = popOtherDID + "#key-1" }},
		{"card-vm-not-key-id", "E07-04: verificationMethod ends in #key-1x", named, obs.ReasonIdentifier,
			func(f *cardFixture) { f.proof["verificationMethod"] = popDID + "#key-1x" }},
		{"card-controller-other", "E07-04: the controller of #key-1 is another DID than id", matched, obs.ReasonIdentifier,
			func(f *cardFixture) { entry(f, 1)["controller"] = popOtherDID }},
		{"card-type-mismatch", "E07-04: an Ed25519 key with the proof type EcdsaSecp256k1Signature2019", matched, obs.ReasonAlgorithm,
			func(f *cardFixture) { f.proof["type"] = "EcdsaSecp256k1Signature2019" }},
		{"card-vm-x25519", "E07-04: verificationMethod names the X25519 key #key-2", matched, obs.ReasonAlgorithm,
			func(f *cardFixture) { f.proof["verificationMethod"] = popDID + "#key-2" }},
		{"card-purpose", "E07-04: proofPurpose is authentication", matched, obs.ReasonParameters,
			func(f *cardFixture) { f.proof["proofPurpose"] = "authentication" }},
		{"card-key-not-registered", "E07-05: the card is consistent, but the record of the agent lists another signing key", resolved, obs.ReasonKeyNotEligible,
			func(f *cardFixture) { f.record = cardRecord(key{did.KeyTypeECDSA, m.k1A, m.k1Proof, true}) }},
		{"card-agent-inactive", "E07-05: the card is consistent, but the agent is not active", resolved, obs.ReasonInactive,
			func(f *cardFixture) { f.record["is_active"] = false }},
		{"card-endpoint-differs", "E07-06: the endpoint of the record is not the MessageService of the card", endpoint, obs.ReasonPeerMismatch,
			func(f *cardFixture) { f.record["endpoint"] = "https://agent-a.example/new" }},
		{"card-id-case-variant", "E02-03: the card has the members id and Id, the second with another DID; both are signed", parsed, obs.ReasonDuplicate,
			func(f *cardFixture) { f.card["Id"] = popOtherDID }},
		{"card-33-keys", "E02-06: the card has 33 publicKey entries", parsed, obs.ReasonTooLarge,
			func(f *cardFixture) {
				list := f.card["publicKey"].([]any)
				for n := len(list) + 1; n <= card.MaxKeys+1; n++ {
					list = append(list, cardKey(n, "X25519KeyAgreementKey2019", labelSeed(fmt.Sprintf("%s/%d", labelX25519A, n))))
				}
				f.card["publicKey"] = list
			}},
	} {
		f, err := newCardFixture(m, labelEd25519A)
		if err != nil {
			return nil, err
		}
		c.change(&f)
		text, err := f.text()
		if err != nil {
			return nil, err
		}
		cases = append(cases, cardReject(c.name, c.desc, c.stage, c.reason, text, f.record))
	}
	f, err := newCardFixture(m, labelEd25519A)
	if err != nil {
		return nil, err
	}
	good, err := f.text()
	if err != nil {
		return nil, err
	}
	tampered := strings.Replace(good, `"vector-agent"`, `"another-agent"`, 1)
	return append([]vectors.Case{
		cardReject("card-proof-tampered", "07 §3: name changed after signing, and the card not signed again", signed, obs.ReasonSignature, tampered, f.record),
	}, cases...), nil
}

func cardReject(name, desc, stage string, reason obs.Reason, text string, record map[string]any) vectors.Case {
	desc += "; " + stage + ". card_json is the card received at verify_at, when the registry returns record for its id."
	return vectors.Case{Name: name, Mode: vectors.ModeReject, Description: desc, Reject: rejectCard, Reason: reason,
		Input: map[string]any{"card_json": text, "record": record, "verify_at": evaluationTime}}
}

// inputAgent returns the record that the input of a positive case describes
// and the signer of its first key.
func inputAgent(in map[string]any) (did.Record, crypto.Signer, error) {
	label, ok := in["seed_label"].(string)
	if !ok {
		label, _ = in["scalar_label"].(string)
	}
	s, err := labelSigner(label)
	if err != nil {
		return did.Record{}, nil, err
	}
	f := map[string]string{}
	for _, name := range []string{"created", "did", "endpoint", "kem_label", "name"} {
		if f[name], err = text(in, name); err != nil {
			return did.Record{}, nil, err
		}
	}
	d, err := did.Parse(f["did"])
	if err != nil {
		return did.Record{}, nil, errors.New("did does not parse")
	}
	created, err := time.Parse(time.RFC3339, f["created"])
	if err != nil {
		return did.Record{}, nil, err
	}
	kem, err := kemPublic(f["kem_label"])
	if err != nil {
		return did.Record{}, nil, err
	}
	data := s.Public().Bytes()
	proof, err := crypto.SignPoP(context.Background(), s, f["did"], data)
	if err != nil {
		return did.Record{}, nil, err
	}
	typ := did.KeyTypeEd25519
	if s.Public().Alg() == crypto.AlgES256K {
		typ = did.KeyTypeECDSA
	}
	return did.Record{
		DID: d, Name: f["name"], Description: cardDescription, Endpoint: f["endpoint"], IsActive: true, CreatedAt: created, UpdatedAt: created,
		Keys: []did.Key{{Type: typ, KeyData: data, Signature: proof.Bytes(), Verified: true}, {Type: did.KeyTypeX25519, KeyData: kem, Verified: true}},
	}, s, nil
}

func produceCard(in map[string]any) (map[string]any, error) {
	rec, s, err := inputAgent(in)
	if err != nil {
		return nil, err
	}
	proved, deterministic := in["proof_created"].(string)
	if !deterministic {
		proved = publishedCardProved
	}
	at, err := time.Parse(time.RFC3339, proved)
	if err != nil {
		return nil, err
	}
	signer, err := card.NewSigner(clock.NewFixed(at), s)
	if err != nil {
		return nil, err
	}
	settings, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)))
	if err != nil {
		return nil, err
	}
	agent, err := did.Evaluate(context.Background(), rec.DID, rec, did.Observation{At: at, Source: "vectors"}, did.Policy{Clock: clock.NewFixed(at), Settings: settings})
	if err != nil {
		return nil, err
	}
	signed, err := signer.Sign(context.Background(), agent)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"card_json": string(signed.Bytes())}
	if deterministic {
		var unsigned wireEnvelope
		if err := json.Unmarshal(signed.Bytes(), &unsigned); err != nil {
			return nil, err
		}
		delete(unsigned, "proof")
		out["signing_input"] = unsigned.canonical()
	}
	return out, nil
}

// verifyCard checks a stored card against the record of the input.
func verifyCard(in, out map[string]any) error {
	rec, s, err := inputAgent(in)
	if err != nil {
		return err
	}
	stored, err := text(out, "card_json")
	if err != nil {
		return err
	}
	c, err := receiveCard(stored, rec, evaluationTime)
	if err != nil {
		return fmt.Errorf("the card is not accepted: %s", detail(err))
	}
	if c.Name() != rec.Name || c.Description() != rec.Description || c.Endpoint() != rec.Endpoint || !c.Agent().DID().Equal(rec.DID) ||
		c.Provenance().KeyID() != crypto.KeyIDOf(s.Public()) {
		return errors.New("the verified card is not that of the input")
	}
	return nil
}

func rejectCard(in map[string]any) error {
	if len(in) != 3 {
		return errors.New("input must hold exactly card_json, record and verify_at")
	}
	received, err := text(in, "card_json")
	if err != nil {
		return err
	}
	at, err := integer(in["verify_at"])
	if err != nil {
		return err
	}
	r, ok := in["record"].(map[string]any)
	if !ok {
		return errors.New("record must be an object")
	}
	endpoint, err := text(r, "endpoint")
	if err != nil {
		return err
	}
	rest := maps.Clone(r)
	delete(rest, "endpoint")
	rec, err := parseRecord(map[string]any{"record": rest})
	if err != nil {
		return err
	}
	rec.Endpoint = endpoint
	_, err = receiveCard(received, rec, at)
	return err
}

// recordResolver returns its record for every DID, read at the time at.
type recordResolver struct {
	rec did.Record
	at  time.Time
}

func (r recordResolver) Resolve(context.Context, did.DID) (did.Record, did.Observation, error) {
	return r.rec, did.Observation{At: r.at, Source: "vectors"}, nil
}

func receiveCard(received string, rec did.Record, at int64) (card.VerifiedCard, error) {
	s, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)))
	if err != nil {
		return card.VerifiedCard{}, err
	}
	now := time.Unix(at, 0)
	v, err := card.NewVerifier(clock.NewFixed(now), s, recordResolver{rec: rec, at: now})
	if err != nil {
		return card.VerifiedCard{}, err
	}
	return v.Verify(context.Background(), did.DID{}, []byte(received))
}
