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

// Package reservation reserves the nonce of a verified message and maps the
// answers of a replay store to rejections, the same way for every message
// format.
package reservation

import (
	"context"
	"errors"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
)

// Do reserves r in store. A nonce that was seen, or a message dated before
// the store was restored plus the skew, is rejected with ReasonReplay, and a
// full store with ReasonReplayFull. The store reads its clock after the
// caller, so a message at the edge of its window may have become stale in
// between; fresh repeats the caller's timing check for that case. Any other
// error, such as a cancelled context, replay.ErrWindows or that of a store
// whose database is down, is a failure too, returned as a Failure.
func Do(ctx context.Context, store replay.Store, r replay.Reservation, fresh func() error) error {
	err := store.Reserve(ctx, r)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, replay.ErrSeen):
		return core.Reject(obs.ReasonReplay, obs.Known("nonce already used by this signer"))
	case errors.Is(err, replay.ErrRestored):
		return core.Reject(obs.ReasonReplay, obs.Known("signature predates the replay store"))
	case errors.Is(err, replay.ErrFull):
		return core.Reject(obs.ReasonReplayFull, obs.Known("replay store full"))
	case errors.Is(err, replay.ErrInvalid):
		if ferr := fresh(); ferr != nil {
			return ferr
		}
	}
	return Failure{err}
}

// Failure is an error of the store that says nothing about the message. Its
// text is the generic one, so a host that sends err.Error() to the peer
// discloses nothing about the store (00 §7.5); errors.Is and errors.As find
// core.ErrAuthentication and the cause.
type Failure struct{ cause error }

func (Failure) Error() string { return core.AuthenticationFailedText }

// Unwrap returns core.ErrAuthentication and the cause.
func (f Failure) Unwrap() []error { return []error{core.ErrAuthentication, f.cause} }
