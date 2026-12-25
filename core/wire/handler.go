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
	"context"
	"errors"
	"fmt"

	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/obs"
)

// Handler is the application behind a transport. It gets only a message that
// passed every check of 08 §1, and what it returns is signed and sent.
//
// An error means that the handler itself failed: the peer gets a signed
// InternalError and nothing of the error, so the handler logs what the host
// needs to know. A handler that decides against a request returns a Response
// with the Outcome Failure, not an error.
type Handler func(ctx context.Context, m VerifiedMessage) (Response, error)

// ErrNotAccepted is what a Handler returns, wrapped or not, for a message
// that its own protocol refuses before it acts on it: the HPKE responder for
// every step of 04 §6. The peer gets FailureBody, unsigned, as for a message
// whose envelope fails (08 §2). It is not for an application that says no; the
// answer to an accepted message is signed.
var ErrNotAccepted = errors.New("wire: the message is not accepted")

// ErrUnanswered is returned by Respond for a message that the handler has
// handled but whose response could not be signed.
var ErrUnanswered = errors.New("wire: the handled message has no signed response")

// ErrResponder is returned by NewResponder for a missing verifier, signer or
// handler, or a signer for another agent than the verifier's, and by the
// methods of a Responder not made by it.
var ErrResponder = errors.New("wire: a responder needs the verifier and the signer of one agent, and a handler")

// Responder is the receiving side of 08 for one agent, without a transport: it
// verifies a message, calls the handler and signs the response. A transport
// that uses it cannot leave out a step or change their order.
type Responder struct {
	verifier *Verifier
	signer   *Signer
	handler  Handler
}

// NewResponder returns a Responder.
func NewResponder(v *Verifier, s *Signer, h Handler) (*Responder, error) {
	if v == nil || v.clock == nil || s == nil || s.signer == nil || h == nil || !s.did.Equal(v.self) {
		return nil, ErrResponder
	}
	return &Responder{verifier: v, signer: s, handler: h}, nil
}

// Respond answers one received envelope. The transport sends the bytes of the
// SignedResponse. When it gets an error instead, it does one of two things:
//
//   - ErrUnanswered: it ends the connection without an answer. The handler has
//     run, so FailureBody would be untrue, and the peer could send the message
//     again with another nonce.
//   - Any other error: the message was not accepted, and it sends FailureBody.
//
// The verifier has reported a message that it refused. The handler reports one
// that it does not accept.
func (r *Responder) Respond(ctx context.Context, data []byte) (SignedResponse, error) {
	if r == nil || r.handler == nil {
		return SignedResponse{}, ErrResponder
	}
	m, err := r.verifier.VerifyMessage(ctx, data)
	if err != nil {
		return SignedResponse{}, err
	}
	resp, err := r.handler(ctx, m)
	if errors.Is(err, ErrNotAccepted) {
		return SignedResponse{}, err
	}
	if err != nil {
		resp = Response{Outcome: InternalError}
	}
	out, err := r.sign(ctx, m, resp)
	if errors.Is(err, ErrResponse) || errors.Is(err, ErrMessage) {
		// 08 §2 has no form for what the handler returned, for example more
		// than 1 MiB of data. The peer still gets its answer.
		r.verifier.settings.Trace(ctx, obs.Event{Outcome: obs.OutcomeDiagnostic, Stage: obs.StageDeliver,
			Detail: obs.Known("the handler's response cannot be sent; internal error is sent instead")})
		out, err = r.sign(ctx, m, Response{Outcome: InternalError})
	}
	if err != nil {
		return SignedResponse{}, fmt.Errorf("%w: %w", ErrUnanswered, err)
	}
	return out, nil
}

func (r *Responder) sign(ctx context.Context, m VerifiedMessage, resp Response) (SignedResponse, error) {
	now, err := clock.Read(r.verifier.clock)
	if err != nil {
		return SignedResponse{}, err
	}
	return r.signer.SignResponse(ctx, m, resp, now)
}
