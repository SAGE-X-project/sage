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
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/internal/handshake"
	"github.com/sage-x-project/sage/core/internal/reservation"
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

// failure is the error of a handshake that fails. Its text is the generic one,
// so a host that forwards it says nothing about the reason (00 §7.5). errors.Is
// and errors.As find core.ErrAuthentication and the cause, which is a
// *core.Rejection, or the error of a module of the host, or both.
type failure struct{ cause error }

func (failure) Error() string { return core.AuthenticationFailedText }

func (f failure) Unwrap() []error { return []error{core.ErrAuthentication, f.cause} }

// refusal is the failure of an init that 04 §6 refuses.
type refusal struct{ failure }

func (r refusal) Unwrap() []error { return append(r.failure.Unwrap(), errNotAccepted) }

// hostError is an error of the host after the init was accepted. The peer then
// gets a signed answer (00 §7.5 item 2), so the mark of a refusal, which may be
// in an error that the host passes on, does not count.
type hostError struct{ cause error }

func (e hostError) Error() string { return e.cause.Error() }

func (e hostError) Is(target error) bool {
	return target != errNotAccepted && errors.Is(e.cause, target)
}

func (e hostError) As(target any) bool { return errors.As(e.cause, target) }

func reject(reason obs.Reason, detail string) error {
	return core.Reject(reason, obs.Known(detail))
}

// rejectFor is reject for the failure of a module of the host. Its text holds
// that of cause, so it must reach the host only in a failure.
func rejectFor(cause error, reason obs.Reason, detail string) error {
	return errors.Join(reject(reason, detail), cause)
}

// trace reports a failed handshake once. The DID of the peer and the message id
// are marked as unverified (00 §7.6): they are what the peer says, or what the
// host asked for. The error of a module is not in the event.
func trace(ctx context.Context, s core.Settings, peer did.DID, id string, err error) {
	var r *core.Rejection
	var store reservation.Failure
	var key handshake.KeyFailure
	e := obs.Event{Outcome: obs.OutcomeRejected}
	switch { // the modules first: a rejection in their error is not one of this handshake
	case errors.As(err, &store):
		e.Stage, e.Detail = obs.StageReplay, obs.Known("the replay store failed")
	case errors.As(err, &key):
		e.Stage, e.Detail = obs.StageVerify, obs.Known("the KEM key of this agent failed")
	case errors.As(err, &r):
		e = r.Event(s.Spec())
	default:
		e.Stage, e.Detail = obs.StageVerify, obs.Known("a cryptographic function failed")
	}
	e.Subject, e.MessageID = obs.Unverified(peer.AsSent()), obs.Unverified(id)
	s.Trace(ctx, e)
}

// resolve is did.ResolveAgent, whose rejection does not hold the error of the
// resolver or of the clock. This one keeps it for the host.
func resolve(ctx context.Context, r did.KeyResolver, d did.DID, p did.Policy) (did.Agent, error) {
	w := &witness{resolver: r, clock: p.Clock}
	p.Clock = w
	a, err := did.ResolveAgent(ctx, w, d, p)
	if err != nil {
		return did.Agent{}, errors.Join(err, w.err)
	}
	return a, nil
}

// witness is a resolver and a clock that remember their error for one call.
type witness struct {
	resolver did.KeyResolver
	clock    clock.Clock
	err      error
}

func (w *witness) Resolve(ctx context.Context, d did.DID) (did.Record, did.Observation, error) {
	rec, o, err := w.resolver.Resolve(ctx, d)
	w.err = err
	return rec, o, err
}

func (w *witness) Now() (time.Time, error) {
	t, err := clock.Read(w.clock)
	if err != nil {
		w.err = err
	}
	return t, err
}
