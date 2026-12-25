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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/jcs"
)

// ErrSigner is returned by NewSigner for a nil clock, a nil signer, or a key
// that a registry record cannot list for signing (06 §3: only Ed25519 and
// secp256k1), and by a Signer not made by it.
var ErrSigner = errors.New("card: a signer needs a clock and an Ed25519 or secp256k1 crypto.Signer")

// ErrCard is returned for an agent whose card a verifier would have to
// reject.
var ErrCard = errors.New("card: card cannot be signed")

// Signer makes the signed cards of the agents that list its key.
type Signer struct {
	clock  clock.Clock
	signer crypto.Signer
	public crypto.PublicKey
}

// NewSigner returns a Signer that reads proof.created from c and signs with s.
func NewSigner(c clock.Clock, s crypto.Signer) (*Signer, error) {
	if c == nil || s == nil {
		return nil, ErrSigner
	}
	public := s.Public()
	if public == nil || (public.Alg() != crypto.AlgEd25519 && public.Alg() != crypto.AlgES256K) {
		return nil, ErrSigner
	}
	return &Signer{clock: c, signer: s, public: public}, nil
}

// SignedCard is a card that is ready to publish. Nothing can be added to it,
// and fmt and slog print no part of it.
type SignedCard struct{ data **[]byte }

// Bytes returns the JSON text of the card, in canonical form.
func (c SignedCard) Bytes() []byte {
	if c.data == nil {
		return nil
	}
	return bytes.Clone(**c.data)
}

// Sign makes the card of a from its registry record (07 §1) and signs it (07
// §2). The card lists the eligible keys of the record, and the signer's key
// must be one of them.
//
// The spec does not say how capability names are found in the free-form object
// of the record. Sign takes the strings of its member capabilities, or else of
// functions, as the draft.1 generator did.
func (s *Signer) Sign(ctx context.Context, a did.Agent) (SignedCard, error) {
	if s == nil || s.signer == nil {
		return SignedCard{}, ErrSigner
	}
	now, err := clock.Read(s.clock)
	if err != nil {
		return SignedCard{}, fmt.Errorf("card: no time for proof.created: %w", err)
	}
	keys := a.EligibleKeys()
	i := slices.IndexFunc(keys, func(k did.EligibleKey) bool { return s.public.Equal(k.PublicKey()) })
	if i < 0 {
		return SignedCard{}, fmt.Errorf("%w: the signer's key is not an eligible key of the agent", ErrCard)
	}
	card, err := project(a, keys)
	if err != nil {
		return SignedCard{}, err
	}
	proof := map[string]any{
		memberType: suiteOf(keys[i]).proof, memberCreated: format(now), memberMethod: keyID(a, keys[i]), memberPurpose: assertion,
		// As long as any signature, so that nothing over a limit is signed.
		memberValue: encodeBase58(bytes.Repeat([]byte{0xff}, maxRawBytes)),
	}
	card[memberProof] = proof
	c, err := receive(card, a.Profile().Endpoint)
	if err != nil {
		return SignedCard{}, err
	}
	sig, err := s.signer.Sign(ctx, crypto.PurposeCardProof, bytes.Clone(c.input))
	if err != nil {
		return SignedCard{}, err
	}
	c.signature = sig.Bytes()
	if err := c.verifyProof(); err != nil {
		return SignedCard{}, fmt.Errorf("%w: the signer's signature does not verify", ErrCard)
	}
	proof[memberValue] = encodeBase58(c.signature)
	data, err := canonical(card)
	if err != nil {
		return SignedCard{}, err
	}
	text := &data
	return SignedCard{data: &text}, nil
}

// receive makes the checks that a verifier of card makes before it looks at
// the signature.
func receive(card map[string]any, endpoint string) (*content, error) {
	data, err := canonical(card)
	if err != nil {
		return nil, err
	}
	c, err := parse(data)
	if err == nil {
		err = c.checkEndpoint(endpoint)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrCard, detail(err))
	}
	return c, nil
}

// project returns the card of a without its proof (07 §1).
func project(a did.Agent, keys []did.EligibleKey) (map[string]any, error) {
	p := a.Profile()
	for _, s := range []string{p.Name, p.Description, p.Endpoint} {
		if !utf8.ValidString(s) { // json.Marshal would replace the bytes
			return nil, fmt.Errorf("%w: name, description or endpoint of the record is not UTF-8", ErrCard)
		}
	}
	if p.CreatedAt.IsZero() || p.UpdatedAt.IsZero() {
		return nil, fmt.Errorf("%w: the record has no creation or update time", ErrCard)
	}
	names, services, err := capabilities(p.Capabilities)
	if err != nil {
		return nil, err
	}
	service := []any{map[string]any{memberType: messageService, memberURI: p.Endpoint}}
	for _, s := range services {
		service = append(service, map[string]any{memberType: s.Type, memberURI: s.URI})
	}
	publicKey := make([]any, len(keys))
	for i, k := range keys {
		publicKey[i] = map[string]any{
			memberID: keyID(a, k), memberType: suiteOf(k).key, memberController: a.DID().String(),
			memberBase58: encodeBase58(k.Bytes()), memberHex: hex.EncodeToString(k.Bytes()),
		}
	}
	return map[string]any{
		memberContext: contexts(), memberID: a.DID().String(), memberType: types(),
		memberName: p.Name, memberDescription: p.Description, memberPublicKey: publicKey, memberService: service,
		memberCapabilities: names, memberCreated: format(p.CreatedAt), memberUpdated: format(p.UpdatedAt),
	}, nil
}

func suiteOf(k did.EligibleKey) suite {
	s, _ := findSuite(func(s suite) bool { return s.registry == k.Type() })
	return s
}

func keyID(a did.Agent, k did.EligibleKey) string {
	return a.DID().String() + "#" + keyFragment + strconv.Itoa(k.Position())
}

func format(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// capabilities returns the capability names and the further services in the
// free-form object of a record. An entry that a card cannot show is an error:
// leaving it out would sign a card that hides it from the agent's owner.
func capabilities(raw []byte) ([]string, []Service, error) {
	names := []string{"message-signing", "message-verification"} // 07 §1
	if len(raw) == 0 {
		return names, nil, nil
	}
	lim := jcs.SignedLimits()
	lim.Numbers = true // the object is not signed JSON
	root, err := jcs.Parse(raw, lim)
	if err != nil || root.Kind() != jcs.KindObject {
		return nil, nil, fmt.Errorf("%w: capabilities of the record is not a JSON object", ErrCard)
	}
	for _, member := range []string{"capabilities", "functions"} {
		v, ok := root.Get(member)
		if !ok {
			continue
		}
		list, err := texts(v)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %s of the record is not an array of strings", ErrCard, member)
		}
		if len(list) > 0 {
			names = list
		}
		break
	}
	v, ok := root.Get("endpoints")
	if !ok {
		return names, nil, nil
	}
	list, err := items(v)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: endpoints of the record is not an array", ErrCard)
	}
	services := make([]Service, len(list))
	for i, item := range list {
		kind, _ := item.Get(memberType)
		uri, _ := item.Get(memberURI)
		services[i].Type, _ = kind.Str()
		services[i].URI, _ = uri.Str()
		if services[i].Type == "" || services[i].URI == "" {
			return nil, nil, fmt.Errorf("%w: an endpoint of the record has no type or uri", ErrCard)
		}
	}
	return names, services, nil
}

func canonical(card map[string]any) ([]byte, error) {
	raw, err := json.Marshal(card)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCard, err)
	}
	lim := jcs.SignedLimits()
	lim.MaxBytes = max(lim.MaxBytes, len(raw)) // parse applies the limit to the result
	out, err := jcs.Canonicalize(raw, lim)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrCard, detail(err))
	}
	return out, nil
}

// detail returns the text of a rejection for the signer's own error.
func detail(err error) string {
	var r *core.Rejection
	if errors.As(err, &r) {
		return r.Detail().String()
	}
	return err.Error()
}
