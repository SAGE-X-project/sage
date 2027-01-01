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
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/internal/clocktest"
	"github.com/sage-x-project/sage/core/internal/peercap"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
)

var t0 = time.Unix(1788609600, 0)

// pair returns the two ends of a session on one seed with the configuration
// c.
func pair(t *testing.T, c Config) (initiator, responder *Session) {
	t.Helper()
	seed := randomSeed(t)
	i, err := NewPeer(peercap.Grant(), seed, true, c)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewPeer(peercap.Grant(), seed, false, c)
	if err != nil {
		t.Fatal(err)
	}
	return i, r
}

// erased reports whether the seed and both keys of s are gone. It reads the
// state without calling the session.
func erased(s *Session) bool {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	return s.st.seed.Destroyed() && s.st.outKey.Destroyed() && s.st.inKey.Destroyed()
}

// ended checks that s answers want on every path and holds no key.
func ended(t *testing.T, s *Session, want error) {
	t.Helper()
	if !erased(s) {
		t.Fatal("the seed or a key is still in the session")
	}
	if _, err := s.Seal([]byte("x"), nil); !errors.Is(err, want) {
		t.Fatalf("Seal: %v, want %v", err, want)
	}
	_, err := s.Open(make([]byte, MinRecordBytes), nil)
	if !errors.Is(err, want) || !errors.Is(err, core.ErrAuthentication) {
		t.Fatalf("Open: %v, want %v", err, want)
	}
	if err.Error() != core.AuthenticationFailedText {
		t.Fatalf("Open tells the peer %q", err)
	}
}

func seal(t *testing.T, s *Session) []byte {
	t.Helper()
	rec, err := s.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestLifetimeBounds(t *testing.T) {
	c := clock.NewFixed(t0)
	ok := DefaultConfig(c)
	if ok.Lifetime != (Lifetime{MaxAge: time.Hour, IdleTimeout: 10 * time.Minute, MaxMessages: 1000}) {
		t.Fatalf("defaults of 05 §7: %+v", ok.Lifetime)
	}
	seed := randomSeed(t)
	with := func(f func(*Config)) Config { c := ok; f(&c); return c }
	for name, bad := range map[string]Config{
		"MaxAge over 24 h":     with(func(c *Config) { c.Lifetime.MaxAge = 24*time.Hour + 1 }),
		"MaxAge zero":          with(func(c *Config) { c.Lifetime.MaxAge = 0 }),
		"MaxAge negative":      with(func(c *Config) { c.Lifetime.MaxAge = -1 }),
		"IdleTimeout zero":     with(func(c *Config) { c.Lifetime.IdleTimeout = 0 }),
		"IdleTimeout negative": with(func(c *Config) { c.Lifetime.IdleTimeout = -1 }),
		"MaxMessages zero":     with(func(c *Config) { c.Lifetime.MaxMessages = 0 }),
		"no clock":             with(func(c *Config) { c.Clock = nil }),
		"failing clock":        with(func(c *Config) { c.Clock = clock.Failing(errors.New("no time")) }),
		"zero clock":           with(func(c *Config) { c.Clock = clock.NewFixed(time.Time{}) }),
		"no limits":            with(func(c *Config) { c.Limits = core.Limits{} }),
	} {
		if s, err := NewPeer(peercap.Grant(), seed, true, bad); s != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("%s: peer: %v", name, err)
		}
		if s, err := NewLocal(seed, Label, bad); s != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("%s: local: %v", name, err)
		}
	}
	s, err := NewLocal(seed, Label, with(func(c *Config) { c.Lifetime.MaxAge = 24 * time.Hour }))
	if err != nil {
		t.Fatalf("MaxAge of 24 h: %v", err)
	}
	s.Close()
}

// TestExpiryOnUse: each bound is checked by Seal and by Open with the
// configured clock, and the expired session holds no key (E05-10).
func TestExpiryOnUse(t *testing.T) {
	uses := map[string]func(i *Session, rec []byte) error{
		"Seal": func(i *Session, _ []byte) error { _, err := i.Seal([]byte("x"), nil); return err },
		"Open": func(i *Session, rec []byte) error { _, err := i.Open(rec, nil); return err },
	}
	for name, use := range uses {
		t.Run(name, func(t *testing.T) {
			start := func(t *testing.T) (*clock.Fixed, *Session, *Session, []byte) {
				c := clock.NewFixed(t0)
				i, r := pair(t, DefaultConfig(c))
				if _, err := r.Open(seal(t, i), nil); err != nil {
					t.Fatal(err)
				}
				return c, i, r, seal(t, r)
			}
			t.Run("idle", func(t *testing.T) {
				c, i, _, rec := start(t)
				c.Advance(DefaultIdleTimeout - 1)
				if err := use(i, rec); err != nil {
					t.Fatalf("just before the idle timeout: %v", err)
				}
				// The use above restarted the idle time.
				c.Advance(DefaultIdleTimeout - 1)
				seal(t, i)
				c.Advance(DefaultIdleTimeout)
				if err := use(i, rec); !errors.Is(err, ErrExpired) {
					t.Fatalf("at the idle timeout: %v", err)
				}
				ended(t, i, ErrExpired)
			})
			t.Run("age", func(t *testing.T) {
				c, i, _, rec := start(t)
				for range 11 {
					c.Advance(5 * time.Minute)
					seal(t, i)
				}
				c.Advance(5*time.Minute - 1)
				seal(t, i)
				c.Advance(1)
				if err := use(i, rec); !errors.Is(err, ErrExpired) {
					t.Fatalf("at MaxAge: %v", err)
				}
				ended(t, i, ErrExpired)
			})
		})
	}
}

// TestMessageCount: sealed and opened records count together, and the keys
// are erased with the last allowed record, not at the next call.
func TestMessageCount(t *testing.T) {
	c := DefaultConfig(clock.NewFixed(t0))
	c.Lifetime.MaxMessages = 4
	i, r := pair(t, c)
	for range 2 {
		if _, err := r.Open(seal(t, i), nil); err != nil {
			t.Fatal(err)
		}
	}
	if erased(r) {
		t.Fatal("ended after 2 of 4 messages")
	}
	seal(t, r)
	rec := seal(t, i)
	if p, err := r.Open(rec, nil); err != nil || string(p) != "x" {
		t.Fatalf("the last allowed record: %q %v", p, err)
	}
	ended(t, r, ErrExpired)
	seal(t, i)
	ended(t, i, ErrExpired)
	i.Close()
	ended(t, i, ErrExpired) // the first reason stays
}

// TestRejectedRecordsDoNotExtend: a peer cannot keep a session alive, or
// use up its messages, with records that do not open.
func TestRejectedRecordsDoNotExtend(t *testing.T) {
	c := clock.NewFixed(t0)
	conf := DefaultConfig(c)
	conf.Lifetime.MaxMessages = 2
	i, r := pair(t, conf)
	rec := seal(t, i)
	forged := bytes.Clone(rec)
	forged[len(forged)-1] ^= 1
	for range 9 {
		c.Advance(time.Minute)
		_, err := r.Open(forged, nil)
		wantReason(t, err, obs.ReasonSignature)
	}
	c.Advance(time.Minute - 1)
	if _, err := r.Open(rec, nil); err != nil {
		t.Fatalf("the forgeries used up messages: %v", err)
	}
	forged[seqSize-1] = 1 // a seq the window has not seen, so the AEAD runs
	c.Advance(DefaultIdleTimeout - 1)
	_, err := r.Open(forged, nil)
	wantReason(t, err, obs.ReasonSignature)
	c.Advance(1)
	if _, err := r.Open(forged, nil); !errors.Is(err, ErrExpired) {
		t.Fatalf("a forgery restarted the idle time: %v", err)
	}
}

func TestClockFailureRefuses(t *testing.T) {
	c := clock.NewFixed(t0)
	i, r := pair(t, DefaultConfig(c))
	rec := seal(t, i)
	c.Set(time.Time{})
	if _, err := i.Seal([]byte("x"), nil); !errors.Is(err, clock.ErrNoTime) {
		t.Fatal(err)
	}
	_, err := r.Open(rec, nil)
	wantReason(t, err, obs.ReasonClock)
	c.Set(t0)
	if _, err := r.Open(rec, nil); err != nil {
		t.Fatalf("after the clock recovered: %v", err)
	}
	// Once the session has ended, that is the answer, whatever the clock does.
	c.Set(time.Time{})
	r.Close()
	ended(t, r, ErrClosed)
}

// TestUnconfirmedResponder: the responder sends nothing before it has opened
// a record of the initiator; a forgery confirms nothing (04 §6, E04-13).
func TestUnconfirmedResponder(t *testing.T) {
	i, r := pair(t, DefaultConfig(clock.NewFixed(t0)))
	rec := seal(t, i)
	refused := func() {
		t.Helper()
		if _, err := r.Seal([]byte("x"), nil); !errors.Is(err, ErrUnconfirmed) {
			t.Fatalf("unconfirmed Seal: %v", err)
		}
	}
	refused()
	forged := bytes.Clone(rec)
	forged[len(forged)-1] ^= 1
	_, err := r.Open(forged, nil)
	wantReason(t, err, obs.ReasonSignature)
	refused()
	if _, err := r.Open(rec, nil); err != nil {
		t.Fatal(err)
	}
	back := seal(t, r)
	if seq := back[:seqSize]; !bytes.Equal(seq, make([]byte, seqSize)) {
		t.Fatalf("a refused Seal used a sequence number: %x", seq)
	}
	if _, err := i.Open(back, nil); err != nil {
		t.Fatal(err)
	}
	l, err := NewLocal(randomSeed(t), Label, cfg())
	if err != nil {
		t.Fatal(err)
	}
	seal(t, l) // a local session has no other side to wait for
}

// TestAbandonedSession: the keys of a session that nobody calls again are
// erased at the idle timeout (05 §7, 04 §6, D39), although the configured
// clock never moves. synctest runs the runtime's timers on a fake clock.
func TestAbandonedSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i, r := pair(t, DefaultConfig(clock.NewFixed(t0)))
		time.Sleep(6 * time.Minute)
		seal(t, i) // i now ends at 16 min, r at 10 min
		time.Sleep(4*time.Minute - time.Nanosecond)
		synctest.Wait()
		if erased(r) {
			t.Fatal("erased before the idle timeout")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if !erased(r) {
			t.Fatal("the abandoned responder session keeps its keys")
		}
		if erased(i) {
			t.Fatal("a use did not restart the idle time")
		}
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		ended(t, i, ErrExpired)
		ended(t, r, ErrExpired)
	})
}

// TestAbandonedAtMaxAge: the timer also enforces MaxAge on a session that
// was in use until just before.
func TestAbandonedAtMaxAge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i, _ := pair(t, DefaultConfig(clock.NewFixed(t0)))
		for range 11 {
			time.Sleep(5 * time.Minute)
			seal(t, i)
		}
		time.Sleep(5*time.Minute - time.Nanosecond)
		synctest.Wait()
		if erased(i) {
			t.Fatal("erased before MaxAge")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		ended(t, i, ErrExpired)
	})
}

// TestForgeryDoesNotFeedTheTimer: records that do not open do not postpone
// the erasure of an unused session.
func TestForgeryDoesNotFeedTheTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, r := pair(t, DefaultConfig(clock.NewFixed(t0)))
		for range 9 {
			time.Sleep(time.Minute)
			_, err := r.Open(make([]byte, MinRecordBytes), nil)
			wantReason(t, err, obs.ReasonSignature)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		ended(t, r, ErrExpired)
	})
}

// TestSystemSleep: the time asleep counts, although Go's monotonic clock and
// the runtime's timers stand still (05 §7: MaxAge MUST NOT exceed 24 hours).
func TestSystemSleep(t *testing.T) {
	c := &clocktest.Clock{}
	i, r := pair(t, DefaultConfig(c))
	rec := seal(t, i)
	c.D = 72 * time.Hour
	if _, err := r.Open(rec, nil); !errors.Is(err, ErrExpired) {
		t.Fatalf("Open after 72 h asleep: %v", err)
	}
	ended(t, r, ErrExpired)
	if _, err := i.Seal([]byte("x"), nil); !errors.Is(err, ErrExpired) {
		t.Fatalf("Seal after 72 h asleep: %v", err)
	}
	ended(t, i, ErrExpired)
}

// TestProcessClock: the process clock ends a session too, whatever the
// configured clock says: in a call, for time that passed while it waited for
// the lock, and in the timer, for time asleep.
func TestProcessClock(t *testing.T) {
	for name, set := range map[string]func(*state){
		"age":  func(s *state) { s.born = clocktest.Shift(s.born, -DefaultMaxAge) },
		"idle": func(s *state) { s.touched = clocktest.Shift(s.touched, -DefaultIdleTimeout) },
	} {
		for how, use := range map[string]func(*Session){
			"Seal":  func(s *Session) { _, _ = s.Seal([]byte("x"), nil) },
			"Open":  func(s *Session) { _, _ = s.Open(make([]byte, MinRecordBytes), nil) },
			"timer": func(s *Session) { s.st.onTimer() },
		} {
			s, err := NewLocal(randomSeed(t), Label, DefaultConfig(clock.NewFixed(t0)))
			if err != nil {
				t.Fatal(err)
			}
			seal(t, s)
			set(s.st)
			use(s)
			t.Run(name+" "+how, func(t *testing.T) { ended(t, s, ErrExpired) })
		}
	}
}

// TestClockSetBack: a clock that goes back does not move the last use back,
// so the session does not end early once the clock is right again.
func TestClockSetBack(t *testing.T) {
	c := clock.NewFixed(t0)
	i, _ := pair(t, DefaultConfig(c))
	c.Advance(5 * time.Minute)
	seal(t, i)
	c.Set(t0)
	seal(t, i)
	c.Set(t0.Add(DefaultIdleTimeout))
	seal(t, i)
}

// TestHugeIdleTimeout: an idle timeout as long as a Duration can be does not
// end the session when a call reads the clock before the last use.
func TestHugeIdleTimeout(t *testing.T) {
	c := clock.NewFixed(t0)
	conf := DefaultConfig(c)
	conf.Lifetime.IdleTimeout = math.MaxInt64
	i, _ := pair(t, conf)
	c.Advance(time.Nanosecond)
	seal(t, i)
	c.Set(t0)
	seal(t, i)
	c.Set(t0.AddDate(-400, 0, 0)) // Sub saturates at the least Duration
	seal(t, i)
	c.Set(t0.Add(DefaultMaxAge)) // MaxAge still binds
	if _, err := i.Seal(nil, nil); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
}

// TestSlowClock: a configured clock that blocks holds up neither Close nor
// the timer.
func TestSlowClock(t *testing.T) {
	for name, call := range map[string]func(*Session) error{
		"Seal": func(s *Session) error { _, err := s.Seal([]byte("x"), nil); return err },
		"Open": func(s *Session) error { _, err := s.Open(make([]byte, MinRecordBytes), nil); return err },
	} {
		t.Run(name, func(t *testing.T) {
			b := &blockingClock{gate: make(chan struct{})}
			s, err := NewLocal(randomSeed(t), Label, DefaultConfig(b))
			if err != nil {
				t.Fatal(err)
			}
			b.block()
			done := make(chan error)
			go func() { done <- call(s) }()
			b.wait()
			s.Close()
			if !erased(s) {
				t.Fatal("Close waited for the clock")
			}
			close(b.gate)
			if err := <-done; !errors.Is(err, ErrClosed) {
				t.Fatalf("the call that waited for the clock: %v", err)
			}
		})
	}
}

type blockingClock struct {
	mu      sync.Mutex
	blocked bool
	entered chan struct{}
	gate    chan struct{}
}

func (b *blockingClock) block() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.blocked, b.entered = true, make(chan struct{})
}

func (b *blockingClock) wait() { <-b.entered }

func (b *blockingClock) Now() (time.Time, error) {
	b.mu.Lock()
	blocked := b.blocked
	b.mu.Unlock()
	if blocked {
		close(b.entered)
		<-b.gate
	}
	return t0, nil
}

// TestPrintingHidesKeys: no fmt verb prints a key, also for a session held
// in an unexported field, where fmt cannot call methods.
func TestPrintingHidesKeys(t *testing.T) {
	s, err := NewLocal(randomSeed(t), Label, cfg())
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, k := range []secret.Bytes{s.st.seed, s.st.outKey, s.st.inKey} {
		_ = k.Use(func(b []byte) error {
			keys = append(keys, hex.EncodeToString(b[:8]), fmt.Sprintf("%d %d %d %d", b[0], b[1], b[2], b[3]), string(b[:8]))
			return nil
		})
	}
	holder := struct{ s *Session }{s}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t"} {
		for _, v := range []any{s, *s, s.st, holder} {
			out := fmt.Sprintf(verb, v)
			for _, k := range keys {
				if strings.Contains(strings.ToLower(out), k) {
					t.Fatalf("%s of %T prints key material", verb, v)
				}
			}
		}
	}
}

func TestClose(t *testing.T) {
	seed := randomSeed(t)
	s, err := NewLocal(seed, Label, cfg())
	if err != nil {
		t.Fatal(err)
	}
	held := *s // a copy of the handle shares the state
	rec := seal(t, s)
	s.Close()
	s.Close()
	ended(t, s, ErrClosed)
	ended(t, &held, ErrClosed)
	if s.ID() == "" {
		t.Fatal("the id of a closed session is lost")
	}
	if seed.Destroyed() {
		t.Fatal("Close destroyed the caller's seed")
	}
	if s.st.timer.Stop() {
		t.Fatal("Close left the timer running")
	}
	// The end is final: the same seed gives another session, not this one.
	again, err := NewLocal(seed, Label, cfg())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.Open(rec, nil); err != nil {
		t.Fatal(err)
	}
	ended(t, s, ErrClosed)
	var none *Session
	none.Close()
	(&Session{}).Close()
}

// TestNoGoroutine: a session starts no goroutine (M13).
func TestNoGoroutine(t *testing.T) {
	before := runtime.NumGoroutine()
	var all []*Session
	for range 100 {
		s, err := NewLocal(randomSeed(t), Label, cfg())
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, s)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Fatalf("%d goroutines before, %d with 100 sessions", before, n)
	}
	for _, s := range all {
		s.Close()
	}
}

// TestHeldHandle is the H6 probe: a handle kept across the end of its
// session, while other sessions come and go, always answers closed and never
// seals under another session.
func TestHeldHandle(t *testing.T) {
	old, err := NewLocal(randomSeed(t), Label, cfg())
	if err != nil {
		t.Fatal(err)
	}
	old.Close()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if rec, err := old.Seal([]byte("secret"), nil); rec != nil || !errors.Is(err, ErrClosed) {
					t.Errorf("held handle sealed: %x %v", rec, err)
					return
				}
				if p, err := old.Open(make([]byte, 64), nil); p != nil || !errors.Is(err, ErrClosed) {
					t.Errorf("held handle opened: %x %v", p, err)
					return
				}
			}
		})
	}
	for k := range 500 {
		s, err := NewLocal(secret.From(bytes.Repeat([]byte{byte(k), 1}, 16)), Label, cfg())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Open(seal(t, s), nil); err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
	close(stop)
	wg.Wait()
}

// TestConcurrentEnd: Seal and Open race with Close, with the message count
// and with the timer (D§9.3). A call either works completely or reports the
// end; every sealed record opens.
func TestConcurrentEnd(t *testing.T) {
	ways := map[string]struct {
		life Lifetime
		end  func(*Session)
		want error
	}{
		"close": {Lifetime{time.Hour, time.Hour, 1 << 30}, func(s *Session) { time.Sleep(2 * time.Millisecond); s.Close() }, ErrClosed},
		"count": {Lifetime{time.Hour, time.Hour, 500}, func(*Session) {}, ErrExpired},
		"timer": {Lifetime{3 * time.Millisecond, time.Hour, 1 << 30}, func(*Session) {}, ErrExpired},
	}
	for name, w := range ways {
		t.Run(name, func(t *testing.T) {
			for range 20 {
				seed := randomSeed(t)
				c := DefaultConfig(clock.NewFixed(t0)) // only the timer sees time pass
				c.Lifetime = w.life
				s, err := NewLocal(seed, Label, c)
				if err != nil {
					t.Fatal(err)
				}
				var mu sync.Mutex
				var recs [][]byte
				var wg sync.WaitGroup
				for range 4 {
					wg.Go(func() {
						for {
							rec, err := s.Seal([]byte("m"), nil)
							if err != nil {
								if !errors.Is(err, w.want) {
									t.Errorf("Seal: %v", err)
								}
								return
							}
							mu.Lock()
							recs = append(recs, rec)
							mu.Unlock()
							// A record can fall behind the window while
							// the others go on.
							var late *core.Rejection
							if p, err := s.Open(rec, nil); errors.As(err, &late) && late.Reason() == obs.ReasonReplay {
								continue
							} else if err != nil {
								if !errors.Is(err, w.want) {
									t.Errorf("Open: %v", err)
									return
								}
							} else if string(p) != "m" {
								t.Errorf("Open: %q", p)
							}
						}
					})
				}
				w.end(s)
				wg.Wait()
				ended(t, s, w.want)
				check, err := NewLocal(seed, Label, cfg())
				if err != nil {
					t.Fatal(err)
				}
				// In seq order, so that none falls behind the window here.
				slices.SortFunc(recs, bytes.Compare)
				for _, rec := range recs[max(0, len(recs)-Window/2):] {
					if _, err := check.Open(rec, nil); err != nil {
						t.Fatalf("a record sealed during the end does not open: %v", err)
					}
				}
				check.Close()
			}
		})
	}
}

// TestEnded: why a session has ended, without a record. A clock that fails and
// a session that is not confirmed have not ended it.
func TestEnded(t *testing.T) {
	for _, s := range []*Session{nil, {}} {
		if err := s.Ended(); !errors.Is(err, ErrNoSession) {
			t.Fatal(err)
		}
	}
	c := clock.NewFixed(t0)
	i, r := pair(t, DefaultConfig(c))
	if err := errors.Join(i.Ended(), r.Ended()); err != nil {
		t.Fatal(err)
	}
	c.Set(time.Time{})
	if err := r.Ended(); err != nil {
		t.Fatal(err)
	}
	c.Set(t0)
	i.Close()
	if err := i.Ended(); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	c.Advance(10*time.Minute - time.Nanosecond)
	if err := r.Ended(); err != nil {
		t.Fatal(err)
	}
	c.Advance(time.Nanosecond)
	if err := r.Ended(); !errors.Is(err, ErrExpired) || !erased(r) {
		t.Fatal(err)
	}
}
