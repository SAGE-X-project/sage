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

package wire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/internal/seal"
	"github.com/sage-x-project/sage/core/internal/syntax"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/obs"
)

// FailureBody is the one response, unsigned, to every message that was not
// accepted, whatever the reason (08 §2, E08-09). It says nothing about the
// reason; log the rejection's reason locally instead. A requester treats it
// as a failure, like every response without a signature.
const FailureBody = `{"success":false,"error":"authentication failed"}`

const (
	memberSuccess     = "success"
	memberMessageID   = "message_id"
	memberData        = "data"
	memberError       = "error"
	memberRequestHash = "request_hash"
	// internalError is the only value of error in a signed response (E08-09).
	internalError = "internal error"
)

// ErrResponse is returned by SignResponse for a request that is not a
// verified message to this agent, and for an Outcome it does not know or that
// does not go with the data.
var ErrResponse = errors.New("wire: response does not answer a verified message to this agent, or has no valid outcome")

// Outcome says how the application handled a message. There is no place for a
// text of its own: what the peer is to know goes into the data, and what it
// is not to know stays in the host's log.
type Outcome uint8

const (
	outcomeUnknown Outcome = iota
	// Success: the application did what the message asks.
	Success
	// Failure: the application decided not to, or could not, do it. The data
	// may say why.
	Failure
	// InternalError: the application handler itself failed. SignResponse
	// takes no data with it, so the peer learns only that. Another
	// implementation may send data with it.
	InternalError
)

// String returns the name of o.
func (o Outcome) String() string {
	switch o {
	case Success:
		return "success"
	case Failure:
		return "failure"
	case InternalError:
		return "internal_error"
	default:
		return "unknown"
	}
}

// Response is what an application answers. TaskID is optional; it is sent as
// it is, not taken from the request. It is a plain struct of the host, like
// Message: fmt and slog print its data, so do not log it (00 §7.6).
type Response struct {
	Outcome Outcome
	TaskID  string
	Data    []byte
}

// response is the content of a WireResponse. The exported types hold it, or
// its text, behind two pointers, as they do an envelope.
type response struct {
	input     []byte // ResponseLabel || JCS(response without signature)
	signature string // canonical base64

	outcome           Outcome
	messageID, taskID string
	data              string // canonical base64, not decoded
	did               did.DID
	created           time.Time
	requestHash       string
}

// requestHash returns the request_hash of a request with the signing input
// input (08 §2).
func requestHash(input []byte) string {
	sum := sha256.Sum256(input)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// parseResponse checks the size and the syntax of a WireResponse as parse
// does for a WireMessage. It verifies nothing.
func parseResponse(data []byte, lim core.Limits) (*response, error) {
	root, err := parseObject(data, lim)
	if err != nil {
		return nil, err
	}
	// First, so that the host's log tells an unsigned response, such as
	// FailureBody, from a broken one. Nothing else of it is read: anyone can
	// have written it.
	if _, signed := root.Get(memberSignature); !signed {
		return nil, reject(obs.ReasonSignature, "the response is not signed")
	}
	r := &response{}
	var didText, createdText, errorText string
	err = readMembers(root, map[string]*string{
		memberMessageID: &r.messageID, memberTaskID: &r.taskID, memberData: &r.data, memberError: &errorText,
		memberDID: &didText, memberCreated: &createdText, memberRequestHash: &r.requestHash, memberSignature: &r.signature,
	}, memberSuccess, memberData,
		memberSuccess, memberMessageID, memberData, memberDID, memberCreated, memberRequestHash)
	if err != nil {
		return nil, err
	}
	v, _ := root.Get(memberSuccess)
	success, ok := v.Bool()
	if !ok {
		return nil, reject(obs.ReasonMalformed, "success is not a boolean")
	}
	switch {
	case success && errorText == "":
		r.outcome = Success
	case !success && errorText == "":
		r.outcome = Failure
	case !success && errorText == internalError:
		r.outcome = InternalError
	default:
		return nil, reject(obs.ReasonMalformed, "error is not a value of a signed response")
	}
	for _, id := range []string{r.messageID, r.taskID} {
		if len(id) > MaxIDBytes || !syntax.Printable(id) {
			return nil, reject(obs.ReasonIdentifier, "message_id or task_id is not at most 128 bytes of printable ASCII")
		}
	}
	if !syntax.CanonicalBase64(r.data) || !syntax.CanonicalBase64(r.signature) {
		return nil, reject(obs.ReasonNonCanonical, "data or signature is not canonical standard base64")
	}
	if r.did, err = did.Parse(didText); err != nil {
		return nil, err
	}
	if r.created, err = parseCreated(createdText); err != nil {
		return nil, err
	}
	if r.input, err = signingInput(ResponseLabel, root); err != nil {
		return nil, err
	}
	return r, nil
}

// SignedResponse is a response that is ready to send. Nothing can be added to
// it.
type SignedResponse struct{ s **signedResponse }

type signedResponse struct{ data []byte }

// Bytes returns the JSON text of the response, in canonical form.
func (r SignedResponse) Bytes() []byte {
	if r.s == nil {
		return nil
	}
	return bytes.Clone((**r.s).data)
}

// SignResponse builds and signs the response to req, at the time created. It
// names req by its id and by the hash of the bytes that were signed (08 §2,
// request_hash), which only a verified message has: nothing else can be
// answered with a signature. A message that was not accepted is answered with
// FailureBody. For the HPKE responder that includes the steps of 04 §6, which
// come after the envelope.
func (s *Signer) SignResponse(ctx context.Context, req VerifiedMessage, r Response, created time.Time) (SignedResponse, error) {
	if s == nil || s.signer == nil {
		return SignedResponse{}, ErrSigner
	}
	if !req.Valid() || !req.get().p.recipient.Equal(s.did) {
		return SignedResponse{}, ErrResponse
	}
	at, err := formatCreated(created)
	if err != nil {
		return SignedResponse{}, err
	}
	if base64.StdEncoding.EncodedLen(len(r.Data)) > jcs.MaxTransportBytes {
		return SignedResponse{}, fmt.Errorf("%w: data exceeds the transport limit", ErrMessage)
	}
	p := req.get().p
	env := map[string]any{
		memberSuccess: r.Outcome == Success, memberMessageID: p.id, memberData: base64.StdEncoding.EncodeToString(r.Data),
		memberDID: s.did.String(), memberCreated: at, memberRequestHash: requestHash(p.input),
	}
	switch {
	case r.Outcome == Success, r.Outcome == Failure:
	case r.Outcome == InternalError && len(r.Data) == 0:
		env[memberError] = internalError
	default:
		return SignedResponse{}, ErrResponse
	}
	if r.TaskID != "" {
		env[memberTaskID] = r.TaskID
	}
	data, _, err := s.sign(ctx, crypto.PurposeWireResponse, env, func(data []byte) ([]byte, error) {
		parsed, err := parseResponse(data, core.DefaultLimits())
		if err != nil {
			return nil, err
		}
		return parsed.input, nil
	})
	if err != nil {
		return SignedResponse{}, err
	}
	out := &signedResponse{data: data}
	return SignedResponse{s: &out}, nil
}

// VerifiedResponse is a WireResponse that passed every check of 08 §2. Only
// VerifyResponse makes one; the zero value is not verified, and its methods
// return zero values.
//
// The data are what the responder says. The signature proves who said it, and
// to which message, not that it is true or safe to act on.
type VerifiedResponse struct{ v **verifiedResponse }

type verifiedResponse struct {
	r          *response
	data       []byte
	provenance Provenance
}

// VerifyResponse verifies the response to sent, a message this host signed.
// It must have the exact members of 08 §2 and a signature by the registered
// key of the agent that sent is addressed to, name sent by its id and its
// request_hash, and have been created within the window of 08 §1. A response
// that fails, an unsigned one among them, is a failure of the request: the
// error is as for VerifyMessage, and nothing the response says is returned.
// The error is ErrVerifier when sent is the zero value or a message of
// another agent than the one of v.
//
// A response fits one message only, so there is no replay store for them
// (00 §7.4). The same response verifies again, and a responder can sign more
// than one for a message: act on the first that verifies, and on no other.
func (v *Verifier) VerifyResponse(ctx context.Context, sent SignedMessage, data []byte) (VerifiedResponse, error) {
	if v == nil || v.clock == nil {
		return VerifiedResponse{}, ErrVerifier
	}
	if sent.s == nil {
		return VerifiedResponse{}, fmt.Errorf("%w: no message was sent", ErrVerifier)
	}
	if !sent.get().p.did.Equal(v.self) {
		return VerifiedResponse{}, fmt.Errorf("%w: the message was sent by another agent", ErrVerifier)
	}
	m, r, err := v.verifyResponse(ctx, sent.get().p, data)
	if err != nil {
		if r == nil {
			r = &response{}
		}
		v.trace(ctx, r.did, r.messageID, err)
		return VerifiedResponse{}, err
	}
	return VerifiedResponse{v: &m}, nil
}

func (v *Verifier) verifyResponse(ctx context.Context, sent *envelope, data []byte) (*verifiedResponse, *response, error) {
	r, err := parseResponse(data, v.settings.Limits())
	if err != nil {
		return nil, r, err
	}
	if !r.did.Equal(sent.recipient) {
		return nil, r, reject(obs.ReasonPeerMismatch, "the response is from another agent than the message was sent to")
	}
	if r.messageID != sent.id || r.requestHash != requestHash(sent.input) {
		return nil, r, reject(obs.ReasonPeerMismatch, "the response answers another message")
	}
	agent, err := did.ResolveAgent(ctx, v.resolver, r.did, did.Policy{Clock: v.clock, Settings: v.settings})
	if err != nil {
		return nil, r, err
	}
	now, err := v.fresh(r.created)
	if err != nil {
		return nil, r, err
	}
	key := agent.SigningKey().PublicKey()
	if err := verifySignature(r.input, r.signature, key); err != nil {
		return nil, r, err
	}
	content, ok := syntax.DecodeBase64(r.data)
	if !ok {
		return nil, r, reject(obs.ReasonNonCanonical, "data is not canonical standard base64")
	}
	return &verifiedResponse{r: r, data: content, provenance: seal.New(seal.Claims{
		Signer: agent.DID(), Key: key, Recipient: sent.did,
		Created: r.created, VerifiedAt: now, Digest: sha256.Sum256(r.input),
	})}, r, nil
}

// Valid reports whether r was made by VerifyResponse.
func (r VerifiedResponse) Valid() bool { return r.v != nil }

// Outcome returns how the responder handled the message. It is not Success
// for the zero value.
func (r VerifiedResponse) Outcome() Outcome { return r.get().r.outcome }

// MessageID returns the id of the message that r answers.
func (r VerifiedResponse) MessageID() string { return r.get().r.messageID }

// TaskID returns the task id, or "" when the response has none. It can differ
// from that of the message.
func (r VerifiedResponse) TaskID() string { return r.get().r.taskID }

// Data returns a copy of the response data.
func (r VerifiedResponse) Data() []byte { return append([]byte(nil), r.get().data...) }

// Provenance returns who signed the response, for whom, with which key and
// when.
func (r VerifiedResponse) Provenance() Provenance { return r.get().provenance }

func (r VerifiedResponse) get() verifiedResponse {
	if r.v == nil {
		return verifiedResponse{r: &response{}}
	}
	return **r.v
}
