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

// Package card is the A2A agent card of 07-a2a.md (spec 0.9.0-draft.1.1): the
// registry record of an agent as one JSON document, signed with a key of that
// agent.
//
// Anyone can write a card that names its own keys and sign it, so the
// signature alone proves nothing about the agent. A Verifier therefore always
// resolves the card's DID, and the keys and the endpoint that a VerifiedCard
// gives come from the registry record, never from the card (E07-05, E07-06).
// There is no function that checks a card without a resolver.
//
// The proof is a JCS signature with a base58 value. It is not a W3C Data
// Integrity proof, although its type has the name of one (E07-09).
package card

import (
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/obs"
)

// Entry limits of a card (02 §2, E02-06). Its text is at most
// jcs.MaxSignedBytes long.
const (
	MaxKeys     = 32
	MaxServices = 32
)

const (
	memberContext      = "@context"
	memberID           = "id"
	memberType         = "type"
	memberName         = "name"
	memberDescription  = "description"
	memberPublicKey    = "publicKey"
	memberService      = "service"
	memberCapabilities = "capabilities"
	memberCreated      = "created"
	memberUpdated      = "updated"
	memberProof        = "proof"

	memberController = "controller"
	memberBase58     = "publicKeyBase58"
	memberHex        = "publicKeyHex"
	memberURI        = "uri"

	memberMethod  = "verificationMethod"
	memberPurpose = "proofPurpose"
	memberValue   = "proofValue"

	messageService = "MessageService"
	assertion      = "assertionMethod"
	keyFragment    = "key-"
)

// contexts and types return the fixed values of @context and type (07 §1).
func contexts() []string {
	return []string{
		"https://www.w3.org/ns/did/v1",
		"https://w3id.org/security/suites/ed25519-2020/v1",
		"https://w3id.org/security/suites/secp256k1-2019/v1",
	}
}

func types() []string { return []string{"Agent", "AIAgent"} }

// suite holds the names that 07 §1 and §2 give to a registry key type.
type suite struct {
	registry did.KeyType
	alg      crypto.Alg
	key      string
	proof    string // "" when the key cannot make a proof
}

func suites() []suite {
	return []suite{
		{did.KeyTypeECDSA, crypto.AlgES256K, "EcdsaSecp256k1VerificationKey2019", "EcdsaSecp256k1Signature2019"},
		{did.KeyTypeEd25519, crypto.AlgEd25519, "Ed25519VerificationKey2020", "Ed25519Signature2020"},
		{did.KeyTypeX25519, crypto.AlgUnknown, "X25519KeyAgreementKey2019", ""},
	}
}

func findSuite(match func(suite) bool) (suite, bool) {
	all := suites()
	i := slices.IndexFunc(all, match)
	if i < 0 {
		return suite{}, false
	}
	return all[i], true
}

// Service is one entry of a card's service list.
type Service struct {
	Type string
	URI  string
}

// content is a card whose size and syntax are right and whose parts agree
// with each other (07 §3 steps 1 to 3). Nothing in it is verified.
//
// It has none of the dates. proof.created is not signed (E07-07). created and
// updated are signed, but they are what the agent wrote, and nobody compares
// them with the dates of the record.
type content struct {
	id                did.DID
	name, description string
	capabilities      []string
	services          []Service

	key       crypto.PublicKey // of the entry that verificationMethod names
	signature []byte           // raw proofValue
	input     []byte           // JCS(card without proof)
}

// parse makes every check of a card that needs neither the registry nor a
// signature. The values it returns and the bytes that are verified come from
// one parse (02 §2).
func parse(data []byte) (*content, error) {
	root, err := jcs.Parse(data, jcs.SignedLimits())
	if err != nil {
		return nil, err
	}
	c := &content{}
	var id, created, updated string
	var context, kind, keys, services, capabilities, proof jcs.Value
	err = read(root, map[string]*string{
		memberID: &id, memberName: &c.name, memberDescription: &c.description, memberCreated: &created, memberUpdated: &updated,
	}, map[string]*jcs.Value{
		memberContext: &context, memberType: &kind, memberPublicKey: &keys, memberService: &services,
		memberCapabilities: &capabilities, memberProof: &proof,
	}, memberCapabilities)
	if err != nil {
		return nil, err
	}
	// Before any entry is decoded.
	if keys.Len() > MaxKeys || services.Len() > MaxServices {
		return nil, reject(obs.ReasonTooLarge, "card has more than 32 publicKey or service entries")
	}
	if c.id, err = did.Parse(id); err != nil {
		return nil, err
	}
	if err := fixed(context, contexts()); err != nil {
		return nil, err
	}
	if err := fixed(kind, types()); err != nil {
		return nil, err
	}
	if !timestamp(created) || !timestamp(updated) {
		return nil, reject(obs.ReasonMalformed, "created or updated is not an RFC 3339 time")
	}
	if capabilities.Kind() != jcs.KindInvalid { // the member is there
		if c.capabilities, err = texts(capabilities); err != nil {
			return nil, err
		}
	}
	if c.services, err = parseServices(services); err != nil {
		return nil, err
	}
	if err := c.parseProof(proof, keys); err != nil {
		return nil, err
	}
	unsigned, _, _ := root.Without(memberProof)
	if c.input, err = jcs.Canonical(unsigned); err != nil {
		return nil, reject(obs.ReasonCanonicalize, "card has no canonical form")
	}
	return c, nil
}

// read puts the members of v, which must be an object, where strs and others
// say. Members of strs are strings. The member set is exact (02 §2, E02-03):
// any other member is refused, and all but optional are required.
func read(v jcs.Value, strs map[string]*string, others map[string]*jcs.Value, optional string) error {
	if v.Kind() != jcs.KindObject {
		return reject(obs.ReasonMalformed, "card or entry is not an object")
	}
	for _, name := range v.Names() {
		m, _ := v.Get(name)
		if to, ok := others[name]; ok {
			*to = m
			continue
		}
		to, ok := strs[name]
		if !ok {
			return reject(obs.ReasonUnknownMember, "unknown member in a card")
		}
		if *to, ok = m.Str(); !ok {
			return reject(obs.ReasonMalformed, "card member is not a string")
		}
	}
	missing := func(name string) bool { _, ok := v.Get(name); return !ok && name != optional }
	for name := range strs {
		if missing(name) {
			return reject(obs.ReasonMalformed, "missing member in a card")
		}
	}
	for name := range others {
		if missing(name) {
			return reject(obs.ReasonMalformed, "missing member in a card")
		}
	}
	return nil
}

func items(v jcs.Value) ([]jcs.Value, error) {
	if v.Kind() != jcs.KindArray {
		return nil, reject(obs.ReasonMalformed, "card member is not an array")
	}
	out := make([]jcs.Value, v.Len())
	for i := range out {
		out[i], _ = v.Index(i)
	}
	return out, nil
}

func texts(v jcs.Value) ([]string, error) {
	list, err := items(v)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(list))
	for i, item := range list {
		var ok bool
		if out[i], ok = item.Str(); !ok {
			return nil, reject(obs.ReasonMalformed, "card array element is not a string")
		}
	}
	return out, nil
}

func fixed(v jcs.Value, want []string) error {
	got, err := texts(v)
	if err != nil {
		return err
	}
	if !slices.Equal(got, want) {
		return reject(obs.ReasonMalformed, "@context or type is not that of a SAGE card")
	}
	return nil
}

// timestamp reports whether s is an RFC 3339 time. time.Parse also takes an
// hour of one digit, a comma before the fraction and an offset of 24 hours or
// 60 minutes, and so does Time.UnmarshalText.
func timestamp(s string) bool {
	if _, err := time.Parse(time.RFC3339, s); err != nil || s[13] != ':' || strings.Contains(s, ",") {
		return false
	}
	return strings.HasSuffix(s, "Z") || (s[len(s)-5:len(s)-3] < "24" && s[len(s)-2:] < "60")
}

// parseServices requires the MessageService entry first: 07 §1 has the other
// entries follow it.
func parseServices(v jcs.Value) ([]Service, error) {
	list, err := items(v)
	if err != nil {
		return nil, err
	}
	out := make([]Service, len(list))
	for i, item := range list {
		if err := read(item, map[string]*string{memberType: &out[i].Type, memberURI: &out[i].URI}, nil, ""); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 || out[0].Type != messageService {
		return nil, reject(obs.ReasonMalformed, "the first service of a card is not its MessageService")
	}
	return out, nil
}

// parseProof makes the checks of 07 §3 steps 2 and 3 and sets the key and the
// signature. proof.created must be a time but is not kept (E07-07).
func (c *content) parseProof(proof, keys jcs.Value) error {
	var kind, created, method, purpose, value string
	err := read(proof, map[string]*string{
		memberType: &kind, memberCreated: &created, memberMethod: &method, memberPurpose: &purpose, memberValue: &value,
	}, nil, "")
	if err != nil {
		return err
	}
	if !timestamp(created) {
		return reject(obs.ReasonMalformed, "proof.created is not an RFC 3339 time")
	}
	if purpose != assertion {
		return reject(obs.ReasonParameters, "proofPurpose is not assertionMethod")
	}
	n, err := c.keyNumber(method)
	if err != nil {
		return err
	}
	entries, err := c.parseKeys(keys)
	if err != nil {
		return err
	}
	e, ok := entries[n]
	if !ok {
		return reject(obs.ReasonIdentifier, "verificationMethod names no key of the card")
	}
	// The key alone decides the algorithm (01 §3); the proof type must agree.
	if e.pub == nil || e.suite.proof != kind {
		return reject(obs.ReasonAlgorithm, "the proof type is not that of the key")
	}
	if c.signature, ok = decodeBase58(value, maxRawBytes); !ok {
		return reject(obs.ReasonMalformed, "proofValue is not base58 of a signature")
	}
	c.key = e.pub
	return nil
}

// keyNumber returns the n of <DID>#key-<n>, where the DID is the card's
// (compared in canonical form, 06 §2). n is a position in keys[], which has 1
// to did.MaxKeys entries.
func (c *content) keyNumber(s string) (int, error) {
	ref, err := did.ParseKeyRef(s)
	if err != nil {
		return 0, err
	}
	text, _ := strings.CutPrefix(ref.Fragment(), keyFragment)
	n, err := strconv.Atoi(text) // digits without a leading zero, or ""
	if err != nil || n < 1 || n > did.MaxKeys {
		return 0, reject(obs.ReasonIdentifier, "key id in a card is not <DID>#key-<n>")
	}
	if !ref.DID().Equal(c.id) {
		return 0, reject(obs.ReasonIdentifier, "key id in a card has another DID than the card")
	}
	return n, nil
}

type keyEntry struct {
	suite suite
	pub   crypto.PublicKey // nil for an X25519 key
}

// parseKeys returns the publicKey entries by the number in their id. All of
// them are checked, not only the one of the proof: a card that shows
// different keys to different readers is refused whole.
func (c *content) parseKeys(v jcs.Value) (map[int]keyEntry, error) {
	list, err := items(v)
	if err != nil {
		return nil, err
	}
	out := make(map[int]keyEntry, len(list))
	for _, item := range list {
		var id, kind, controller, text58, textHex string
		err := read(item, map[string]*string{
			memberID: &id, memberType: &kind, memberController: &controller, memberBase58: &text58, memberHex: &textHex,
		}, nil, "")
		if err != nil {
			return nil, err
		}
		n, err := c.keyNumber(id)
		if err != nil {
			return nil, err
		}
		if _, dup := out[n]; dup {
			return nil, reject(obs.ReasonDuplicate, "two publicKey entries have the same id")
		}
		if d, err := did.Parse(controller); err != nil || !d.Equal(c.id) {
			return nil, reject(obs.ReasonIdentifier, "controller is not the DID of the card")
		}
		raw, ok := decodeBase58(text58, maxRawBytes)
		if !ok || hex.EncodeToString(raw) != textHex { // lower case only (00 §7.2)
			return nil, reject(obs.ReasonMalformed, "publicKeyBase58 and publicKeyHex are not the same key bytes")
		}
		if out[n], err = parseKey(kind, raw); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func parseKey(kind string, raw []byte) (keyEntry, error) {
	s, ok := findSuite(func(s suite) bool { return s.key == kind })
	if !ok {
		return keyEntry{}, reject(obs.ReasonAlgorithm, "unknown key type in a card")
	}
	if s.proof == "" {
		_, err := crypto.ParseX25519PublicKey(raw)
		return keyEntry{suite: s}, err
	}
	pub, err := crypto.ParsePublicKey(s.alg, raw)
	if err != nil {
		return keyEntry{}, err
	}
	// A card has the 65-byte form of a secp256k1 key only (01 §1).
	if len(raw) != len(pub.Bytes()) {
		return keyEntry{}, reject(obs.ReasonNonCanonical, "secp256k1 key in a card is not in the 65-byte form")
	}
	return keyEntry{suite: s, pub: pub}, nil
}

// verifyProof checks the signature with the key that the card itself names
// (07 §3 step 4). On its own it proves only that the card is consistent.
func (c *content) verifyProof() error {
	sig, err := crypto.ParseSignature(c.key.Alg(), c.signature)
	if err != nil {
		return reject(obs.ReasonSignature, "signature is not the one encoding of the key's algorithm")
	}
	return crypto.Verify(c.key, sig, c.input)
}

// checkEndpoint requires the MessageService URI to be the endpoint of the
// record (E07-06). It holds for every entry of that type, so no reader of the
// card can pick one that the registry does not have.
func (c *content) checkEndpoint(endpoint string) error {
	for _, s := range c.services {
		if s.Type == messageService && s.URI != endpoint {
			return reject(obs.ReasonPeerMismatch, "MessageService is not the endpoint of the record")
		}
	}
	return nil
}

func reject(reason obs.Reason, detail string) error {
	return core.Reject(reason, obs.Known(detail))
}
