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

// Package hpke is the handshake of 04-hpke.md (spec 0.9.0-draft.1.1): two
// agents agree on the seed of a session (05-session.md) that depends on the
// registered KEM key of the responder and on a fresh key of each side.
//
// The init and the response travel in the envelopes of package wire, which
// must be verified first. This package therefore takes only a
// wire.VerifiedMessage or a wire.VerifiedResponse, and it knows nothing of the
// transport.
//
// An Initiator starts a handshake and a Responder answers it. Each side ends
// with a Session.
//
// The private keys and shared secrets of a handshake are erased when the seed
// exists or the handshake fails (00 §7.3). The copies that crypto/ecdh and
// crypto/hpke make cannot be erased; they are dropped at the same time.
package hpke

import (
	"context"
	"errors"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/internal/handshake"
	"github.com/sage-x-project/sage/core/obs"
)

// Task is the task id of a handshake message (04 §6.0). A host sends a
// verified message with this task id to Responder.Handle, and every other one
// to its application.
const Task = handshake.Task

// ErrConfig is returned by a constructor for a missing or invalid field, and
// by the methods of a value that no constructor made.
var ErrConfig = errors.New("hpke: invalid configuration")

// notAccepted stands in for wire.ErrNotAccepted, which tells the transport to
// answer with wire.FailureBody.
type notAccepted string

const errNotAccepted notAccepted = "hpke: the message is not accepted"

func (e notAccepted) Error() string { return string(e) }

// refusal is the error for an init that 04 §6 refuses. Its text is the generic
// one, so a host that forwards it says nothing about the reason; errors.Is and
// errors.As find core.ErrAuthentication and the cause.
type refusal struct{ cause error }

func (refusal) Error() string { return core.AuthenticationFailedText }

func (r refusal) Unwrap() []error { return []error{errNotAccepted, r.cause} }

func reject(reason obs.Reason, detail string) error {
	return core.Reject(reason, obs.Known(detail))
}

// trace reports a failed handshake once. from and id are what the peer says,
// so they are marked as unverified (00 §7.6).
func trace(ctx context.Context, s core.Settings, from did.DID, id string, err error) {
	e := obs.Event{Outcome: obs.OutcomeRejected, Stage: obs.StageReplay,
		Detail: obs.Known("the replay store or a cryptographic function failed")}
	var r *core.Rejection
	if errors.As(err, &r) {
		e = r.Event(s.Spec())
	}
	e.Subject, e.MessageID = obs.Unverified(from.AsSent()), obs.Unverified(id)
	s.Trace(ctx, e)
}
