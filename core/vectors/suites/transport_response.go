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
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/vectors"
	"github.com/sage-x-project/sage/core/wire"
)

const responseText = "hello from agent B"

// baseWireResponse is the response of agent B to the envelope of
// wire-message-ed25519, one second later, built independently of core/wire.
func baseWireResponse() wireEnvelope {
	hash := sha256.Sum256([]byte(requestLabel + baseEnvelope().canonical()))
	return wireEnvelope{
		"success": true, "message_id": "msg-0001", "task_id": "task-0001",
		"data": base64.StdEncoding.EncodeToString([]byte(responseText)),
		"did":  respDID, "created": time.Unix(wireCreated+1, 0).UTC().Format("2006-01-02T15:04:05Z"),
		"request_hash": base64.RawURLEncoding.EncodeToString(hash[:]),
	}
}

// signedResponse returns e signed by agent B as 08 §2 requires.
func (e wireEnvelope) signedResponse() wireEnvelope {
	return e.signedBy(labelEd25519B, responseLabel+e.canonical())
}

func responseCases() []vectors.Case {
	base, request := baseWireResponse(), baseEnvelope().signed().canonical()
	cases := []vectors.Case{
		{
			Name: "wire-response-ed25519", Mode: vectors.ModeDeterministic,
			Description: "E08-02 (SN-4): the WireResponse of agent B to the envelope of wire-message-ed25519 (request), its request_hash, signing input, signature and text (JCS). created is given in Unix seconds and data as text.",
			Input: map[string]any{"request": request, "request_key_label": labelEd25519A, "key_label": labelEd25519B,
				"success": true, "task_id": "task-0001", "data_text": responseText, "did": respDID, "created": wireCreated + 1},
			Produce: produceWireResponse,
		},
		{
			Name: "pre-handler-failure-body", Mode: vectors.ModeDeterministic,
			Description: "E08-09 (SN-7): the exact body, unsigned, of the answer to every message that was not accepted, here one that is recipient-other. The requester treats it as a failure.",
			Input: map[string]any{"envelope": baseEnvelope().with("recipient", "did:sage:ethereum:0x3333333333333333333333333333333333333333").signed().canonical(),
				"key_label": labelEd25519A, "recipient": respDID, "verify_at": wireCreated},
			Produce: produceFailureBody,
		},
	}
	const (
		signature = "rejected when the signature of the response is verified (08 §2)"
		compared  = "rejected when the response is compared with the request (08 §2)"
	)
	reject := func(name, desc, stage string, reason obs.Reason, e wireEnvelope) {
		cases = append(cases, vectors.Case{Name: name, Mode: vectors.ModeReject, Description: desc + "; " + stage + ".", Reject: rejectResponse, Reason: reason,
			Input: map[string]any{"request": request, "request_key_label": labelEd25519A, "key_label": labelEd25519B,
				"response": e.canonical(), "verify_at": wireCreated + 1}})
	}
	good := base.signedResponse()
	for _, m := range []struct {
		member string
		value  any
	}{
		{"success", false}, {"data", base64.StdEncoding.EncodeToString([]byte("hello from agent C"))}, {"task_id", "task-9999"},
	} {
		reject("response-member-changed-"+strings.ReplaceAll(m.member, "_", "-"), "E08-02: "+m.member+" of wire-response-ed25519 changed after signing", signature,
			obs.ReasonSignature, good.with(m.member, m.value))
	}
	failure := base.with("success", false).signedResponse()
	reject("response-member-changed-error", "E08-02: error \"internal error\" added after signing to a response with success false", signature,
		obs.ReasonSignature, failure.with("error", "internal error"))
	reject("response-signed-with-request-label", "E08-03 (SN-5): the signing input starts with REQUEST_LABEL", signature,
		obs.ReasonSignature, base.signedBy(labelEd25519B, requestLabel+base.canonical()))
	body := sha256.Sum256([]byte(request))
	reject("request-hash-over-body", "E08-02 (SN-4): request_hash is over the text of the request with its signature, not over its signing input; the response is signed as it is", compared,
		obs.ReasonPeerMismatch, base.with("request_hash", base64.RawURLEncoding.EncodeToString(body[:])).signedResponse())
	const otherNonce = "5f0c1a52-7d3e-4b8a-8c64-0e9b2d71f3a6"
	other := sha256.Sum256([]byte(requestLabel + baseEnvelope().with("nonce", otherNonce).canonical()))
	reject("request-hash-other-request", "E08-02: a correctly signed response with the request_hash of another request, which has the same members except for its nonce "+otherNonce, compared,
		obs.ReasonPeerMismatch, base.with("request_hash", base64.RawURLEncoding.EncodeToString(other[:])).signedResponse())
	reject("response-unsigned-success", "E08-02: wire-response-ed25519 without its signature", signature, obs.ReasonSignature, base)
	reject("response-other-agent", "E08-02: a correctly signed response whose did is another registered agent than the recipient of the request", compared,
		obs.ReasonPeerMismatch, base.with("did", "did:sage:ethereum:0x3333333333333333333333333333333333333333").signedResponse())
	return cases
}

// sentRequest signs the message of the envelope in the vector member request
// again, which for Ed25519 gives the same bytes: the requester of 08 §2 has
// the message it sent, not only its text.
func sentRequest(in map[string]any) (wire.SignedMessage, error) {
	var none wire.SignedMessage
	request, err := text(in, "request")
	if err != nil {
		return none, err
	}
	label, err := text(in, "request_key_label")
	if err != nil {
		return none, err
	}
	var e struct {
		ID        string            `json:"id"`
		ContextID string            `json:"context_id"`
		TaskID    string            `json:"task_id"`
		Payload   []byte            `json:"payload"`
		DID       string            `json:"did"`
		Recipient string            `json:"recipient"`
		Created   time.Time         `json:"created"`
		Nonce     string            `json:"nonce"`
		Metadata  map[string]string `json:"metadata"`
		Role      string            `json:"role"`
	}
	if err := json.Unmarshal([]byte(request), &e); err != nil {
		return none, err
	}
	s, err := agentSigner(e.DID, label)
	if err != nil {
		return none, err
	}
	to, err := did.Parse(e.Recipient)
	if err != nil {
		return none, errors.New("recipient does not parse")
	}
	sm, err := s.SignMessage(context.Background(), wire.Message{ID: e.ID, ContextID: e.ContextID, TaskID: e.TaskID, Recipient: to,
		Role: e.Role, Metadata: e.Metadata, Payload: e.Payload}, wire.Params{Created: e.Created, Nonce: e.Nonce})
	if err != nil {
		return none, err
	}
	if string(sm.Bytes()) != request {
		return none, errors.New("request is not what its sender signs")
	}
	return sm, nil
}

func agentSigner(agent, label string) (*wire.Signer, error) {
	d, err := did.Parse(agent)
	if err != nil {
		return nil, errors.New("did does not parse")
	}
	cs, err := labelSigner(label)
	if err != nil {
		return nil, err
	}
	return wire.NewSigner(d, cs)
}

func produceWireResponse(in map[string]any) (map[string]any, error) {
	f := map[string]string{}
	for _, name := range []string{"request", "request_key_label", "key_label", "task_id", "data_text", "did"} {
		s, err := text(in, name)
		if err != nil {
			return nil, err
		}
		f[name] = s
	}
	if ok, isBool := in["success"].(bool); !ok || !isBool {
		return nil, errors.New("success must be true")
	}
	created, err := integer(in["created"])
	if err != nil {
		return nil, err
	}
	sent, err := sentRequest(in)
	if err != nil {
		return nil, err
	}
	responder, err := wireVerifier(f["request_key_label"], f["did"], created)
	if err != nil {
		return nil, err
	}
	m, err := responder.VerifyMessage(context.Background(), []byte(f["request"]))
	if err != nil {
		return nil, fmt.Errorf("the request is not accepted: %s", detail(err))
	}
	s, err := agentSigner(f["did"], f["key_label"])
	if err != nil {
		return nil, err
	}
	sr, err := s.SignResponse(context.Background(), m,
		wire.Response{Outcome: wire.Success, TaskID: f["task_id"], Data: []byte(f["data_text"])}, time.Unix(created, 0))
	if err != nil {
		return nil, err
	}
	// The requester accepts it, and gets what was sent.
	requester, err := wireVerifier(f["key_label"], m.Provenance().Signer().String(), created)
	if err != nil {
		return nil, err
	}
	r, err := requester.VerifyResponse(context.Background(), sent, sr.Bytes())
	if err != nil {
		return nil, fmt.Errorf("the response is not accepted: %s", detail(err))
	}
	if r.Outcome() != wire.Success || string(r.Data()) != f["data_text"] {
		return nil, errors.New("the response changed")
	}
	var env wireEnvelope
	if err := json.Unmarshal(sr.Bytes(), &env); err != nil {
		return nil, err
	}
	signature := env["signature"]
	delete(env, "signature")
	input := responseLabel + env.canonical()
	if sha256.Sum256([]byte(input)) != r.Provenance().Digest() {
		return nil, errors.New("the verified digest is not that of the signing input")
	}
	return map[string]any{"request_hash": env["request_hash"], "signing_input": input, "signature": signature, "response": string(sr.Bytes())}, nil
}

// produceFailureBody returns the answer to an envelope that must be refused.
func produceFailureBody(in map[string]any) (map[string]any, error) {
	var r *core.Rejection
	if err := rejectEnvelope(in); !errors.As(err, &r) {
		return nil, fmt.Errorf("the envelope is not refused: %w", err)
	}
	return map[string]any{"body": wire.FailureBody}, nil
}

// rejectResponse verifies the response of a vector at verify_at as the sender
// of its request.
func rejectResponse(in map[string]any) error {
	response, err := text(in, "response")
	if err != nil {
		return err
	}
	label, err := text(in, "key_label")
	if err != nil {
		return err
	}
	at, err := integer(in["verify_at"])
	if err != nil {
		return err
	}
	sent, err := sentRequest(in)
	if err != nil {
		return err
	}
	v, err := wireVerifier(label, popDID, at)
	if err != nil {
		return err
	}
	_, err = v.VerifyResponse(context.Background(), sent, []byte(response))
	return err
}
