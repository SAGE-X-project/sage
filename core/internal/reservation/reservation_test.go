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

package reservation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
)

type answer struct{ err error }

func (a answer) Reserve(context.Context, replay.Reservation) error { return a.err }
func (answer) RestoredAt() time.Time                               { return time.Time{} }

// TestDo: every answer of a store other than success is a failure. The
// timing check runs again only for ErrInvalid, and a message that is still
// fresh then does not become accepted.
func TestDo(t *testing.T) {
	stale := core.Reject(obs.ReasonStale, obs.Known("stale"))
	other := errors.New("database down")
	for name, c := range map[string]struct {
		err, fresh, want error
		reason           obs.Reason
	}{
		"accepted":           {},
		"seen":               {err: replay.ErrSeen, reason: obs.ReasonReplay},
		"restored":           {err: replay.ErrRestored, reason: obs.ReasonReplay},
		"full":               {err: replay.ErrFull, reason: obs.ReasonReplayFull},
		"stale meanwhile":    {err: replay.ErrInvalid, fresh: stale, reason: obs.ReasonStale},
		"invalid but fresh":  {err: replay.ErrInvalid, want: replay.ErrInvalid},
		"other windows":      {err: replay.ErrWindows, want: replay.ErrWindows},
		"the store is down":  {err: other, want: other},
		"cancelled":          {err: context.Canceled, want: context.Canceled},
		"unknown, was fresh": {err: other, fresh: stale, want: other},
	} {
		t.Run(name, func(t *testing.T) {
			err := Do(context.Background(), answer{c.err}, replay.Reservation{}, func() error { return c.fresh })
			var r *core.Rejection
			switch {
			case c.reason != 0:
				if !errors.As(err, &r) || r.Reason() != c.reason {
					t.Fatalf("%v, want %v", err, c.reason)
				}
			case !errors.Is(err, c.want) || (c.want == nil) != (err == nil):
				t.Fatalf("%v, want %v", err, c.want)
			}
			if err != nil && (err.Error() != core.AuthenticationFailedText || !errors.Is(err, core.ErrAuthentication)) {
				t.Fatalf("the error says %q", err)
			}
		})
	}
}
