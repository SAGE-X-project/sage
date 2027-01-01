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

package session

import (
	"errors"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
)

// MaxSessionAge is the largest MaxAge of a session (05 §7, E05-10).
const MaxSessionAge = 24 * time.Hour

// Default lifetime of a session (05 §7).
const (
	DefaultMaxAge      = time.Hour
	DefaultIdleTimeout = 10 * time.Minute
	DefaultMaxMessages = 1000
)

// ErrConfig is returned for a Config without a clock, with limits outside
// the spec ranges, or with a lifetime that disables or exceeds a bound.
var ErrConfig = errors.New("session: invalid configuration")

// ErrClosed is returned by Seal and Open after Close.
var ErrClosed = errors.New("session: closed")

// ErrExpired is returned by Seal and Open once MaxAge, IdleTimeout or
// MaxMessages has ended the session.
var ErrExpired = errors.New("session: expired")

// ErrUnconfirmed is returned by Seal on the responder's side of a peer
// session that has not yet opened a record of the initiator (04 §6).
var ErrUnconfirmed = errors.New("session: the initiator has not confirmed the session")

// Lifetime bounds a session (05 §7, E05-10). The session ends at the
// earliest bound. No bound can be disabled.
type Lifetime struct {
	// MaxAge is the longest time since the session was created, in
	// (0, 24 h]. It bounds every session, whatever the other two are.
	MaxAge time.Duration
	// IdleTimeout is the longest time since the last record that was
	// sealed or opened. A rejected record does not count, so a peer cannot
	// keep a session alive with forgeries.
	IdleTimeout time.Duration
	// MaxMessages is the number of records, sealed and opened together,
	// after which the session ends.
	MaxMessages uint64
}

// DefaultLifetime returns the defaults of 05 §7: 1 h, 10 min and 1000
// messages.
func DefaultLifetime() Lifetime {
	return Lifetime{MaxAge: DefaultMaxAge, IdleTimeout: DefaultIdleTimeout, MaxMessages: DefaultMaxMessages}
}

func (l Lifetime) valid() bool {
	return l.MaxAge > 0 && l.MaxAge <= MaxSessionAge && l.IdleTimeout > 0 && l.MaxMessages > 0
}

// Config is what a session needs besides its seed.
type Config struct {
	Clock    clock.Clock // dates every Seal and Open
	Limits   core.Limits // MaxRecordBytes and MaxAADBytes
	Lifetime Lifetime
}

// DefaultConfig returns the default limits and lifetime with the clock c.
func DefaultConfig(c clock.Clock) Config {
	return Config{Clock: c, Limits: core.DefaultLimits(), Lifetime: DefaultLifetime()}
}

// Validate returns ErrConfig for a Config that NewPeer and NewLocal would
// refuse, so that a component can check it before it has a seed.
func (c Config) Validate() error {
	if c.Clock == nil {
		return ErrConfig
	}
	if err := c.Limits.Validate(); err != nil {
		return errors.Join(ErrConfig, err)
	}
	if !c.Lifetime.valid() {
		return ErrConfig
	}
	return nil
}

// Close ends the session and erases its seed and keys. It is final: every
// later Seal and Open returns ErrClosed, on this value and on every copy of
// it. It waits for a running Seal or Open, and may be called more than once.
// A host closes a session it no longer needs; one that it forgets is erased
// at the end of its lifetime.
func (s *Session) Close() {
	if s == nil || s.st == nil {
		return
	}
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	s.st.end(ErrClosed)
}

// Ended returns why the session has ended: ErrClosed, ErrExpired or
// ErrExhausted. It returns nil while the session lives, which does not mean that
// Seal works: the clock may fail, or the session may not be confirmed yet.
func (s *Session) Ended() error {
	if s == nil || s.st == nil {
		return ErrNoSession
	}
	now, clockErr := clock.Read(s.st.cfg.Clock) // outside mu, as in seal
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	_ = s.st.live(now, clockErr) // ends the session when its time is over
	return s.st.ended
}

// start begins the lifetime. Seal and Open check it with the configured
// clock, which never runs for a session that nobody uses again; 05 §7 and
// 04 §6 still require its keys to be erased at the idle timeout, and in
// 0.9.0-draft.1.1 every responder session ends that way (E04-13). So a
// timer of the runtime erases them (D39). It is not a goroutine while it
// waits, and it uses the process clock, so a configured clock that stands
// still or runs backwards does not keep the keys either. The timer pauses
// while the system sleeps: after a resume it erases an abandoned session
// within its remaining time, while Seal and Open refuse at once.
func (s *state) start(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.created, s.used = now, now
	s.born = time.Now()
	s.touched = s.born
	s.timer = time.AfterFunc(min(s.cfg.Lifetime.MaxAge, s.cfg.Lifetime.IdleTimeout), s.onTimer)
}

// onTimer erases an expired session, or waits for the time that uses since
// the timer was set have added.
func (s *state) onTimer() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended != nil {
		return
	}
	now := time.Now()
	if left := s.left(now, s.born, s.touched); left > 0 {
		s.timer.Reset(left)
		return
	}
	s.end(ErrExpired)
}

// left returns the time the session still has at now, for one clock's times
// of its creation and last use. A now before one of them, as a concurrent
// call or a clock that was set back gives, counts as no time passed: a
// negative difference would overflow with a very long IdleTimeout.
func (s *state) left(now, created, used time.Time) time.Duration {
	age, idle := max(0, clock.Elapsed(now, created)), max(0, clock.Elapsed(now, used))
	return min(s.cfg.Lifetime.MaxAge-age, s.cfg.Lifetime.IdleTimeout-idle)
}

// live returns why a Seal or Open at now is refused, or nil. It ends a
// session whose time is over by the configured clock or by the process
// clock; the second is read here, so time that passed while the call waited
// for mu counts too. A configured clock that failed refuses the call. The
// caller holds mu.
func (s *state) live(now time.Time, clockErr error) error {
	switch {
	case s.ended != nil:
	case clockErr != nil:
		return clockErr
	case s.left(now, s.created, s.used) <= 0 || s.left(time.Now(), s.born, s.touched) <= 0:
		s.end(ErrExpired)
	}
	return s.ended
}

// count records a sealed or opened record at now and ends the session after
// the last one it allows. The caller holds mu.
func (s *state) count(now time.Time) {
	if now.After(s.used) { // a concurrent call may have read the clock later
		s.used = now
	}
	s.touched = time.Now()
	s.messages++
	if s.messages >= s.cfg.Lifetime.MaxMessages {
		s.end(ErrExpired)
	}
}

// end erases the seed and the keys and makes reason the answer to every
// later call; the first reason stays. The caller holds mu.
func (s *state) end(reason error) {
	if s.ended != nil {
		return
	}
	s.ended = reason
	s.timer.Stop()
	s.seed.Destroy()
	s.outKey.Destroy()
	s.inKey.Destroy()
}
