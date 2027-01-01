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
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/vectors"
	"github.com/sage-x-project/sage/core/wire"
)

// transportDescription is the description of the transport suite file.
const transportDescription = "Transport envelope (08): the signed WireMessage and WireResponse. The signature is over \"sage-wire-request|0.9\\n\" or \"sage-wire-response|0.9\\n\" || JCS(envelope without signature). In the reject vectors of a message, envelope is the JSON text as received by the agent recipient at verify_at (Unix seconds). In those of a response, response is the JSON text that the sender of request receives at verify_at. In those with fields, the input is the HTTP request as the endpoint of the agent recipient receives it at verify_at. Every DID resolves to an active record that lists the key of key_label."

const (
	wireCreated  = int64(1788609600)
	wireNonce    = "7d2f0c1e-4b8a-4f5e-9c3d-1a2b3c4d5e6f"
	requestLabel = "sage-wire-request|0.9\n"
	// responseLabel is written out here, like requestLabel, so that the
	// suite does not take the bytes under test from core/wire.
	responseLabel = "sage-wire-response|0.9\n"
)

// wireEnvelope is an envelope that the suite builds and signs on its own,
// independently of core/wire and core/jcs.
type wireEnvelope map[string]any

func baseEnvelope() wireEnvelope {
	return wireEnvelope{
		"id": "msg-0001", "context_id": "ctx-7d2f0c1e", "task_id": "task-0001",
		"payload": base64.StdEncoding.EncodeToString([]byte("hello from agent A")),
		"did":     popDID, "recipient": respDID,
		"created": time.Unix(wireCreated, 0).UTC().Format("2006-01-02T15:04:05Z"), "nonce": wireNonce,
		"metadata": map[string]any{"trace-id": "0af7651916cd43dd"}, "role": "agent",
	}
}

// with returns a copy of e with one member set.
func (e wireEnvelope) with(name string, v any) wireEnvelope {
	out := maps.Clone(e)
	out[name] = v
	return out
}

// canonical returns the JCS form of e. For the ASCII texts of this suite it
// is what encoding/json writes for a map: sorted names and no white space.
func (e wireEnvelope) canonical() string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any(e)); err != nil {
		return ""
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// signedOver returns e with the signature of agent A's key over input.
func (e wireEnvelope) signedOver(input string) wireEnvelope { return e.signedBy(labelEd25519A, input) }

func (e wireEnvelope) signedBy(label, input string) wireEnvelope {
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(labelSeed(label)), []byte(input))
	return e.with("signature", base64.StdEncoding.EncodeToString(sig))
}

// signed returns e signed as 08 §1 requires.
func (e wireEnvelope) signed() wireEnvelope { return e.signedOver(requestLabel + e.canonical()) }

// transportSuite returns the transport suite: the errata §11 cases for 08 that
// concern the WireMessage (E08-01, E08-03, E08-11, E02-01, E02-03, 00 §7.2),
// the WireResponse (E08-02, E08-03, E08-09) and the HTTP binding (E08-05,
// E08-06, E08-07, E08-10).
func transportSuite() vectors.Suite {
	base := baseEnvelope()
	input := map[string]any{"key_label": labelEd25519A}
	for k, v := range base {
		if k != "payload" {
			input[k] = v
		}
	}
	input["payload_text"] = "hello from agent A"
	input["created"] = wireCreated
	cases := []vectors.Case{
		{
			Name: "labels", Mode: vectors.ModeDeterministic,
			Description: "E08-03 (SN-5), 08 §6: the exact bytes that precede the JCS bytes in the two signing inputs.",
			Input:       map[string]any{"constants": []any{"REQUEST_LABEL", "RESPONSE_LABEL"}},
			Produce: func(map[string]any) (map[string]any, error) {
				return map[string]any{
					"request_label_hex": hex.EncodeToString([]byte(wire.RequestLabel)), "request_label_length": len(wire.RequestLabel),
					"response_label_hex": hex.EncodeToString([]byte(wire.ResponseLabel)), "response_label_length": len(wire.ResponseLabel),
				}, nil
			},
		},
		{
			Name: "wire-message-ed25519", Mode: vectors.ModeDeterministic,
			Description: "E08-01, 08 §3: a WireMessage with fixed created and nonce, its signing input, signature and envelope text (JCS), and the HTTP identity headers that go with it. created is given in Unix seconds and payload as text.",
			Input:       input, Produce: produceWireMessage,
		},
	}
	const (
		formed = "rejected when the sizes and the syntax of the envelope are checked (08 §1)"
		// 08 §1 lists the members; that there is no other one is in 00 §7.2.
		exact     = "rejected when the sizes and the syntax of the envelope are checked (00 §7.2)"
		addressed = "rejected when the recipient is checked (08 §1)"
		timed     = "rejected when the timing is checked (08 §1)"
		signature = "rejected when the signature of the envelope is verified (08 §1)"
		reserved  = "rejected when the nonce is reserved (08 §1)"
	)
	reject := func(name, desc, stage string, reason obs.Reason, e wireEnvelope, at int64, prior ...wireEnvelope) {
		in := map[string]any{"envelope": e.canonical(), "key_label": labelEd25519A, "recipient": respDID, "verify_at": at}
		if len(prior) > 0 {
			list := make([]any, len(prior))
			for i, p := range prior {
				list[i] = p.canonical()
			}
			in["prior"] = list
		}
		cases = append(cases, vectors.Case{Name: name, Mode: vectors.ModeReject, Description: desc + "; " + stage + ".", Input: in, Reject: rejectEnvelope, Reason: reason})
	}
	good := base.signed()
	for _, m := range []struct {
		member string
		value  any
	}{
		{"context_id", "ctx-other"}, {"task_id", "task-9999"}, {"metadata", map[string]any{"trace-id": "ffffffffffffffff"}}, {"role", "admin"},
	} {
		reject("envelope-member-changed-"+strings.ReplaceAll(m.member, "_", "-"), "E08-01: "+m.member+" of wire-message-ed25519 changed after signing", signature,
			obs.ReasonSignature, good.with(m.member, m.value), wireCreated)
	}
	reject("recipient-other", "E08-01: a correctly signed message whose recipient is another agent than the receiver", addressed,
		obs.ReasonRecipient, base.with("recipient", "did:sage:ethereum:0x3333333333333333333333333333333333333333").signed(), wireCreated)
	reject("created-stale", "E08-01: wire-message-ed25519 received 301 s after created", timed, obs.ReasonStale, good, wireCreated+301)
	reject("created-future", "E08-01: wire-message-ed25519 received 61 s before created, with the default MaxClockSkew of 60 s", timed,
		obs.ReasonFuture, good, wireCreated-61)
	reject("nonce-replay", "E08-01: a second message with another id and the (did, nonce) of wire-message-ed25519, which was accepted before (prior)", reserved,
		obs.ReasonReplay, base.with("id", "msg-0002").signed(), wireCreated+1, good)
	for _, f := range []struct {
		name, rule, desc string
		value            any
	}{
		{"number", "E08-01 (SN-2), E02-05", "a number of Unix seconds", wireCreated},
		{"fraction", "E08-01 (SN-2)", "fractional seconds", "2026-09-05T12:00:00.000Z"},
		{"offset", "E08-01 (SN-2)", "the offset +00:00", "2026-09-05T12:00:00+00:00"},
		{"lower-case", "E08-01 (SN-2)", "a lower-case z", "2026-09-05T12:00:00z"},
	} {
		reject("created-forms-"+f.name, f.rule+": created with "+f.desc+"; the message is signed as it is", formed, obs.ReasonMalformed,
			base.with("created", f.value).signed(), wireCreated)
	}
	reject("signature-member-in-input", "E02-01 (SN-3): the signer kept signature, with the value \"\", in the JCS input", signature,
		obs.ReasonSignature, base.signedOver(requestLabel+base.with("signature", "").canonical()), wireCreated)
	reject("request-signed-with-response-label", "E08-03 (SN-5): the signing input starts with RESPONSE_LABEL", signature,
		obs.ReasonSignature, base.signedOver(responseLabel+base.canonical()), wireCreated)
	reject("payload-only-signature", "E08-01: the draft.1 form, a signature over the payload bytes only", signature,
		obs.ReasonSignature, base.signedOver("hello from agent A"), wireCreated)
	reject("payload-noncanonical-base64-padding", "00 §7.2 (DP-2): payload without its padding; the message is signed as it is", formed,
		obs.ReasonNonCanonical, base.with("payload", "aGVsbG8").signed(), wireCreated)
	reject("payload-noncanonical-base64-alphabet", "00 §7.2 (DP-2): payload in the URL-safe alphabet; the message is signed as it is", formed,
		obs.ReasonNonCanonical, base.with("payload", "-_-_").signed(), wireCreated)
	many := map[string]any{}
	for i := range wire.MaxMetadataEntries + 1 {
		many[fmt.Sprintf("k%02d", i)] = "v"
	}
	for _, l := range []struct {
		name, desc, member string
		value              any
		reason             obs.Reason
	}{
		{"id-129-bytes", "id of 129 bytes", "id", strings.Repeat("a", 129), obs.ReasonIdentifier},
		{"role-33-bytes", "role of 33 bytes", "role", strings.Repeat("a", 33), obs.ReasonMalformed},
		{"metadata-33-entries", "metadata with 33 entries", "metadata", many, obs.ReasonMalformed},
		{"metadata-key-65-bytes", "a metadata key of 65 bytes", "metadata", map[string]any{strings.Repeat("k", 65): "v"}, obs.ReasonMalformed},
		{"metadata-value-1025-bytes", "a metadata value of 1025 bytes", "metadata", map[string]any{"k": strings.Repeat("v", 1025)}, obs.ReasonMalformed},
	} {
		reject(l.name, "E08-11: "+l.desc+"; the message is signed as it is", formed, l.reason, base.with(l.member, l.value).signed(), wireCreated)
	}
	reject("envelope-unknown-member", "E02-03: a member that 08 §1 does not define; the message is signed as it is", exact,
		obs.ReasonUnknownMember, base.with("version", "0.9.0").signed(), wireCreated)
	cases = append(append(cases, responseCases()...), httpCases()...)
	return vectors.Suite{Name: "transport", Description: transportDescription, Cases: cases}
}

func text(in map[string]any, name string) (string, error) {
	s, ok := in[name].(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", name)
	}
	return s, nil
}

func produceWireMessage(in map[string]any) (map[string]any, error) {
	f := map[string]string{}
	for _, name := range []string{"key_label", "id", "context_id", "task_id", "payload_text", "did", "recipient", "nonce", "role"} {
		s, err := text(in, name)
		if err != nil {
			return nil, err
		}
		f[name] = s
	}
	created, err := integer(in["created"])
	if err != nil {
		return nil, err
	}
	entries, ok := in["metadata"].(map[string]any)
	if !ok {
		return nil, errors.New("metadata must be an object")
	}
	meta := map[string]string{}
	for k := range entries {
		if meta[k], err = text(entries, k); err != nil {
			return nil, err
		}
	}
	cs, err := labelSigner(f["key_label"])
	if err != nil {
		return nil, err
	}
	from, err := did.Parse(f["did"])
	if err != nil {
		return nil, err
	}
	to, err := did.Parse(f["recipient"])
	if err != nil {
		return nil, err
	}
	s, err := wire.NewSigner(from, cs)
	if err != nil {
		return nil, err
	}
	sm, err := s.SignMessage(context.Background(), wire.Message{
		ID: f["id"], ContextID: f["context_id"], TaskID: f["task_id"], Recipient: to, Role: f["role"],
		Metadata: meta, Payload: []byte(f["payload_text"]),
	}, wire.Params{Created: time.Unix(created, 0), Nonce: f["nonce"]})
	if err != nil {
		return nil, err
	}
	// A receiver accepts it, and gets what was sent.
	v, err := wireVerifier(f["key_label"], f["recipient"], created)
	if err != nil {
		return nil, err
	}
	m, err := v.VerifyMessage(context.Background(), sm.Bytes())
	if err != nil {
		return nil, fmt.Errorf("the message is not accepted: %s", detail(err))
	}
	if string(m.Payload()) != f["payload_text"] {
		return nil, errors.New("the payload changed")
	}
	var env wireEnvelope
	if err := json.Unmarshal(sm.Bytes(), &env); err != nil {
		return nil, err
	}
	signature := env["signature"]
	delete(env, "signature")
	input := requestLabel + env.canonical()
	if sha256.Sum256([]byte(input)) != m.Provenance().Digest() {
		return nil, errors.New("the verified digest is not that of the signing input")
	}
	headers := map[string]any{"X-SAGE-DID": m.Provenance().Signer().String(), "X-SAGE-Message-ID": m.ID(),
		"X-SAGE-Context-ID": m.ContextID(), "X-SAGE-Task-ID": m.TaskID()}
	for k, v := range m.Metadata() {
		headers["X-SAGE-Meta-"+k] = v
	}
	return map[string]any{"signing_input": input, "signature": signature, "envelope": string(sm.Bytes()), "headers": headers}, nil
}

// wireVerifier returns the verifier of the agent self at the time at, whose
// registry is the labelResolver of key_label and whose replay store was
// restored an hour earlier.
func wireVerifier(label, self string, at int64) (*wire.Verifier, error) {
	cs, err := labelSigner(label)
	if err != nil {
		return nil, err
	}
	d, err := did.Parse(self)
	if err != nil {
		return nil, errors.New("recipient does not parse")
	}
	now := time.Unix(at, 0)
	c := clock.NewFixed(now.Add(-time.Hour))
	store, err := replay.NewMemStore(c, replay.Capacity{PerOwner: 8, PerScope: 8, Total: 8})
	if err != nil {
		return nil, err
	}
	c.Set(now)
	s, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)))
	if err != nil {
		return nil, err
	}
	return wire.NewVerifier(c, s, store, labelResolver{signer: cs, clock: c}, d)
}

// rejectEnvelope verifies the envelope of a vector at verify_at, after the
// envelopes in prior, which must each be accepted by the same verifier.
func rejectEnvelope(in map[string]any) error {
	envelope, err := text(in, "envelope")
	if err != nil {
		return err
	}
	label, err := text(in, "key_label")
	if err != nil {
		return err
	}
	self, err := text(in, "recipient")
	if err != nil {
		return err
	}
	at, err := integer(in["verify_at"])
	if err != nil {
		return err
	}
	v, err := wireVerifier(label, self, at)
	if err != nil {
		return err
	}
	if x, ok := in["prior"]; ok {
		list, ok := x.([]any)
		if !ok {
			return errors.New("prior must be a list")
		}
		for i, x := range list {
			p, ok := x.(string)
			if !ok {
				return errors.New("prior envelopes must be strings")
			}
			if _, err := v.VerifyMessage(context.Background(), []byte(p)); err != nil {
				return fmt.Errorf("prior envelope %d was not accepted: %s", i, detail(err))
			}
		}
	}
	_, err = v.VerifyMessage(context.Background(), []byte(envelope))
	return err
}
