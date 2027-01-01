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
package hpke

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/internal/clocktest"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/wire"
)

// TestFinishIsInterrupted: while Finish waits for the resolver, Close and the
// end of the 300 s erase the secrets at once, and no session comes of it, however
// long the resolver takes. Nothing was refused, so there is no event.
func TestFinishIsInterrupted(t *testing.T) {
	for name, c := range map[string]struct {
		during func(w *world, x *exchange)
		erased bool // before the resolver answers
		err    error
	}{
		"Close":           {func(_ *world, x *exchange) { x.pending.Close() }, true, ErrFinished},
		"300 s":           {func(*world, *exchange) { time.Sleep(300 * time.Second) }, true, ErrFinished},
		"300 s of sleep":  {func(w *world, _ *exchange) { w.clock.Advance(300 * time.Second) }, false, ErrFinished},
		"not yet 300 s":   {func(*world, *exchange) { time.Sleep(300*time.Second - 1) }, false, nil},
		"another Finish":  {secondFinish, false, nil},
		"nothing happens": {func(*world, *exchange) {}, false, nil},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newWorld(t)
				x := w.start(w.initiator())
				answer := x.answer(bobDID, aliceDID, success(x.data(&reply{kid: "k"})))
				release := make(chan struct{})
				w.registry.hook = func() { <-release }
				var s *Session
				var err error
				done := make(chan struct{})
				go func() { s, err = x.pending.Finish(t.Context(), answer); close(done) }()
				synctest.Wait()
				c.during(w, x)
				synctest.Wait()
				if x.erased() != c.erased {
					t.Error("erased while the resolver works:", !c.erased)
				}
				close(release)
				<-done
				if !errors.Is(err, c.err) || (s != nil) != (c.err == nil) || !x.erased() || len(w.events.take()) != 0 {
					t.Fatalf("%v, session %v, erased %v", err, s != nil, x.erased())
				}
				if _, sealErr := s.Seal([]byte("x"), nil); (sealErr == nil) != (c.err == nil) {
					t.Fatal(sealErr)
				}
				s.Close()
			})
		})
	}
}

func secondFinish(w *world, x *exchange) {
	if s, err := x.pending.Finish(w.t.Context(), wire.VerifiedResponse{}); !errors.Is(err, ErrFinished) || s != nil {
		w.t.Error("two calls of Finish at the same time", err)
	}
}

// TestFinishTooLate: the 300 s are those of the host's clock too. The timer of
// the process stands still while the system sleeps, and so may the monotonic
// reading of a time.
func TestFinishTooLate(t *testing.T) {
	for age, want := range map[time.Duration]error{299 * time.Second: nil, 300 * time.Second: ErrFinished, 10 * time.Hour: ErrFinished} {
		w := newWorld(t)
		x := w.start(w.initiator())
		answer := x.answer(bobDID, aliceDID, success(x.data(&reply{kid: "k"})))
		w.clock.Advance(age)
		s, err := x.pending.Finish(t.Context(), answer)
		s.Close()
		if !errors.Is(err, want) || (w.registry.count() == 0) != (want != nil) || !x.erased() || len(w.events.take()) != 0 {
			t.Errorf("after %s: %v, %d resolver calls", age, err, w.registry.count())
		}

		w = newWorld(t)
		c := &clocktest.Clock{}
		x = w.start(w.initiator(func(cfg *InitiatorConfig) {
			cfg.Clock, cfg.Resolver = c, &registry{clock: c, recs: w.registry.recs}
		}))
		answer = x.answer(bobDID, aliceDID, success(x.data(&reply{kid: "k"})))
		c.D = age
		s, err = x.pending.Finish(t.Context(), answer)
		if s.Close(); !errors.Is(err, want) || !x.erased() {
			t.Errorf("after a sleep of %s: %v", age, err)
		}
	}
}

// TestFinishCancelled: the context of the caller ends the resolution, and with
// it the handshake.
func TestFinishCancelled(t *testing.T) {
	w := newWorld(t)
	x := w.start(w.initiator())
	answer := x.answer(bobDID, aliceDID, success(x.data(&reply{kid: "k"})))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s, err := x.pending.Finish(ctx, answer)
	wantRejected(t, err, obs.ReasonResolution)
	w.wantOneEvent(obs.ReasonResolution, bobDID, x.msg.ID)
	if !errors.Is(err, context.Canceled) || s != nil || !x.erased() {
		t.Fatal(err, "a session, or secrets")
	}
	if _, err := x.pending.Finish(t.Context(), answer); !errors.Is(err, ErrFinished) {
		t.Fatal("the handshake went on", err)
	}
}

type tracerFunc func(obs.Event)

func (f tracerFunc) Trace(_ context.Context, e obs.Event) { f(e) }

// TestNoSecretsWhileTracing: the tracer is code of the host and may block, so
// everything is erased before it is called.
func TestNoSecretsWhileTracing(t *testing.T) {
	var x *exchange
	events := 0
	settings, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)), core.WithTracer(tracerFunc(func(obs.Event) {
		if events++; !x.erased() {
			t.Error("the tracer is called while the secrets live")
		}
	})))
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	i := w.initiator(func(c *InitiatorConfig) { c.Settings = settings })
	for name, r := range map[string]func() wire.VerifiedResponse{
		"before Complete": func() wire.VerifiedResponse { return wire.VerifiedResponse{} },
		"a failure":       func() wire.VerifiedResponse { return x.answer(bobDID, aliceDID, wire.Response{Outcome: wire.Failure}) },
		"in Complete":     func() wire.VerifiedResponse { return x.answer(bobDID, aliceDID, success([]byte("{}"))) },
	} {
		x, events = w.start(i), 0
		if _, err := x.pending.Finish(t.Context(), r()); !errors.Is(err, core.ErrAuthentication) || events != 1 {
			t.Errorf("%s: %v, %d events", name, err, events)
		}
	}
}

// TestClosedWhileMakingTheSession: Close wins until Finish returns, also when
// the session exists already.
func TestClosedWhileMakingTheSession(t *testing.T) {
	w := newWorld(t)
	for left := range 4 {
		c := &hookClock{Clock: w.clock}
		x := w.start(w.initiator(func(cfg *InitiatorConfig) { cfg.Clock = c }))
		answer := x.answer(bobDID, aliceDID, success(x.data(&reply{kid: "k"})))
		c.left, c.hook = left, func() error { x.pending.Close(); return nil }
		if s, err := x.pending.Finish(t.Context(), answer); !errors.Is(err, ErrFinished) || s != nil || !x.erased() || len(w.events.take()) != 0 {
			t.Errorf("closed at read %d of the clock: %v", left+1, err)
		}
	}
}

// TestFinishWithAFailingClock: one read that fails is enough to refuse, whichever
// it is, and one that panics leaves no secrets.
func TestFinishWithAFailingClock(t *testing.T) {
	w := newWorld(t)
	down := errors.New("no time")
	for left := range 4 {
		for name, hook := range map[string]func() error{"fails": func() error { return down }, "panics": func() error { panic(down) }} {
			c := &hookClock{Clock: w.clock}
			x := w.start(w.initiator(func(cfg *InitiatorConfig) { cfg.Clock = c }))
			answer := x.answer(bobDID, aliceDID, success(x.data(&reply{kid: "k"})))
			c.left, c.hook = left, hook
			var s *Session
			var err error
			func() {
				defer func() {
					if e, ok := recover().(error); ok {
						err = e
					}
				}()
				s, err = x.pending.Finish(t.Context(), answer)
			}()
			if !errors.Is(err, down) || s != nil || !x.erased() {
				t.Errorf("read %d %s: %v, erased %v", left+1, name, err, x.erased())
			}
			if name == "fails" {
				w.wantOneEvent(obs.ReasonClock, bobDID, x.msg.ID)
			}
		}
	}
}

// hookClock calls hook at the read after left more of them, and only then.
type hookClock struct {
	clock.Clock
	left int
	hook func() error
}

func (c *hookClock) Now() (time.Time, error) {
	if c.left--; c.left == -1 && c.hook != nil {
		if err := c.hook(); err != nil {
			return time.Time{}, err
		}
	}
	return c.Clock.Now()
}
