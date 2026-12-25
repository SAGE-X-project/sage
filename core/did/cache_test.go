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

package did

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/internal/clocktest"
	"github.com/sage-x-project/sage/core/obs"
)

var errRegistry = errors.New("rpc down")

type resolveFunc func(context.Context, DID) (Record, Observation, error)

// registry is a KeyResolver that counts its reads and whose answer a test
// can change.
type registry struct {
	mu     sync.Mutex
	reads  int
	answer resolveFunc
}

func (r *registry) Resolve(ctx context.Context, d DID) (Record, Observation, error) {
	r.mu.Lock()
	r.reads++
	f := r.answer
	r.mu.Unlock()
	return f(ctx, d)
}

func (r *registry) set(f resolveFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answer = f
}

func (r *registry) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reads
}

func (r *registry) wantReads(t *testing.T, want int) {
	t.Helper()
	if got := r.count(); got != want {
		t.Fatalf("%d reads of the registry, want %d", got, want)
	}
}

// lists answers every DID with an active record of its own that holds keys,
// read at the time of c.
func lists(c clock.Clock, keys ...Key) resolveFunc {
	return func(_ context.Context, d DID) (Record, Observation, error) {
		now, err := c.Now()
		if err != nil {
			return Record{}, Observation{}, err
		}
		return Record{DID: d, IsActive: true, Keys: keys}, Observation{At: now, Block: 7, Source: "test"}, nil
	}
}

// at answers like lists with an observation dated at.
func at(at time.Time) resolveFunc { return lists(clock.NewFixed(at)) }

func fails(err error) resolveFunc {
	return func(context.Context, DID) (Record, Observation, error) { return Record{}, Observation{}, err }
}

func cacheDID(t *testing.T, id string) DID {
	t.Helper()
	d, err := New(ChainEthereum, id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func newCache(t *testing.T, c clock.Clock, r KeyResolver, maxEntries int, opts ...core.Option) *CachingResolver {
	t.Helper()
	cr, err := NewCachingResolver(c, policy(t, opts...).Settings, r, maxEntries)
	if err != nil {
		t.Fatal(err)
	}
	return cr
}

func maxAge(d time.Duration) core.Option {
	l := core.DefaultLimits()
	l.MaxResolutionAge = d
	return core.WithLimits(l)
}

func resolve(t *testing.T, c KeyResolver, d DID) (Record, Observation) {
	t.Helper()
	rec, o, err := c.Resolve(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	if !rec.DID.Equal(d) {
		t.Fatalf("record of %s for %s", rec.DID, d)
	}
	return rec, o
}

func wantError(t *testing.T, c KeyResolver, d DID, want error) {
	t.Helper()
	rec, o, err := c.Resolve(context.Background(), d)
	if !errors.Is(err, want) || !reflect.ValueOf(rec).IsZero() || o != (Observation{}) {
		t.Fatalf("record %+v, observation %+v, error %v, want only %v", rec, o, err, want)
	}
}

func (c *CachingResolver) held() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(maps.Keys(c.entries))
}

// wantHeld checks the entries of c while no read is running.
func wantHeld(t *testing.T, c *CachingResolver, ids ...string) {
	t.Helper()
	if n := len(c.running); n != 0 {
		t.Fatalf("%d reads have not ended", n)
	}
	want := make([]string, 0, len(ids))
	for _, id := range ids {
		want = append(want, "did:sage:ethereum:"+id)
	}
	if got := c.held(); !slices.Equal(got, want) {
		t.Fatalf("the cache holds %v, want %v", got, want)
	}
}

func TestCacheConstruction(t *testing.T) {
	c, r, s := clock.NewFixed(evalAt), &registry{}, policy(t).Settings
	for name, build := range map[string]func() (*CachingResolver, error){
		"no clock":         func() (*CachingResolver, error) { return NewCachingResolver(nil, s, r, 1) },
		"no settings":      func() (*CachingResolver, error) { return NewCachingResolver(c, core.Settings{}, r, 1) },
		"no resolver":      func() (*CachingResolver, error) { return NewCachingResolver(c, s, nil, 1) },
		"no entries":       func() (*CachingResolver, error) { return NewCachingResolver(c, s, r, 0) },
		"negative entries": func() (*CachingResolver, error) { return NewCachingResolver(c, s, r, -1) },
	} {
		if got, err := build(); got != nil || !errors.Is(err, ErrCache) {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
	if got, err := NewCachingResolver(c, s, r, 1); got == nil || err != nil {
		t.Errorf("one entry: %v, %v", got, err)
	}
	wantError(t, (*CachingResolver)(nil), cacheDID(t, "a"), ErrCache)
	wantError(t, &CachingResolver{}, cacheDID(t, "a"), ErrCache)
}

// TestCacheAge: a result is served up to and including MaxResolutionAge, with
// the observation of the read.
func TestCacheAge(t *testing.T) {
	for _, age := range []time.Duration{time.Second, core.RecommendedResolutionAge, core.SpecMaxResolutionAge} {
		c := clock.NewFixed(evalAt)
		r := &registry{answer: lists(c)}
		cr := newCache(t, c, r, 8, maxAge(age))
		a := cacheDID(t, "a")
		_, first := resolve(t, cr, a)
		if want := (Observation{At: evalAt, Block: 7, Source: "test"}); first != want {
			t.Fatalf("observation %+v, want %+v", first, want)
		}
		c.Advance(age)
		if _, o := resolve(t, cr, a); o != first {
			t.Fatalf("%s: observation %+v, want that of the read %+v", age, o, first)
		}
		r.wantReads(t, 1)
		c.Advance(time.Nanosecond)
		if _, o := resolve(t, cr, a); !o.At.Equal(evalAt.Add(age + time.Nanosecond)) {
			t.Fatalf("%s: observation %+v after the entry expired", age, o)
		}
		r.wantReads(t, 2)
	}
	c := clock.NewFixed(evalAt)
	r := &registry{answer: lists(c)}
	cr := newCache(t, c, r, 8)
	resolve(t, cr, cacheDID(t, "a"))
	c.Advance(core.RecommendedResolutionAge + time.Nanosecond)
	resolve(t, cr, cacheDID(t, "a"))
	r.wantReads(t, 2) // the default is 60 s
}

// TestCacheAcrossClockChanges: the age counts time asleep and does not shrink
// when the wall clock is set back, which needs the monotonic reading of the
// observation.
func TestCacheAcrossClockChanges(t *testing.T) {
	read := time.Now()
	for name, c := range map[string]struct {
		now   time.Time
		reads int
	}{
		"30 s later":                          {read.Add(30 * time.Second), 1},
		"1 s awake, 1 h asleep":               {clocktest.Shift(read.Add(time.Second), time.Hour), 2},
		"2 min later, clock set back 2 min":   {clocktest.Shift(read.Add(2*time.Minute), -2*time.Minute), 2},
		"30 s later, clock set back 1 minute": {clocktest.Shift(read.Add(30*time.Second), -time.Minute), 1},
	} {
		fixed := clock.NewFixed(read)
		r := &registry{answer: lists(fixed)}
		cr := newCache(t, fixed, r, 8)
		if _, o := resolve(t, cr, cacheDID(t, "a")); o.At != read {
			t.Fatalf("%s: the observation lost its monotonic reading", name)
		}
		fixed.Set(c.now)
		resolve(t, cr, cacheDID(t, "a"))
		if r.count() != c.reads {
			t.Errorf("%s: %d reads, want %d", name, r.count(), c.reads)
		}
	}
}

// TestCacheRevokedKey: whenever a key is revoked, it is refused once its
// entry is older than MaxResolutionAge, so at most 300 s later (06 §3),
// although it is used all the time.
func TestCacheRevokedKey(t *testing.T) {
	k := newEvalKeys(t)
	for _, age := range []time.Duration{core.RecommendedResolutionAge, core.SpecMaxResolutionAge} {
		for _, revokedAfter := range []time.Duration{0, age / 2, age} {
			c := clock.NewFixed(evalAt)
			r := &registry{answer: lists(c, entry(t, k.k1, evalDID, nil))}
			p := policy(t, maxAge(age))
			p.Clock = c
			cr := newCache(t, c, r, 8, maxAge(age))
			for at := time.Duration(0); at <= age; at += age / 4 {
				c.Set(evalAt.Add(at))
				if at >= revokedAfter && at > 0 {
					r.set(lists(c)) // the key is not listed any more
				}
				a, err := ResolveAgent(context.Background(), cr, wantDID(t), p)
				wantKey(t, a, err, k.k1)
			}
			r.wantReads(t, 1)
			c.Advance(time.Nanosecond)
			_, err := ResolveAgent(context.Background(), cr, wantDID(t), p)
			wantRejection(t, err, obs.ReasonKeyNotEligible)
		}
	}
}

// TestCacheOutage: when the registry cannot be read after the entry expired,
// verification fails, and the old result is not used later either, not even
// when the clock is set back to a time at which it was fresh.
func TestCacheOutage(t *testing.T) {
	k := newEvalKeys(t)
	c := clock.NewFixed(evalAt)
	r := &registry{answer: lists(c, entry(t, k.k1, evalDID, nil))}
	p := policy(t)
	p.Clock = c
	cr := newCache(t, c, r, 8)
	a, err := ResolveAgent(context.Background(), cr, wantDID(t), p)
	wantKey(t, a, err, k.k1)
	r.set(fails(errRegistry))
	c.Advance(core.RecommendedResolutionAge)
	a, err = ResolveAgent(context.Background(), cr, wantDID(t), p)
	wantKey(t, a, err, k.k1) // the entry has not expired
	c.Advance(time.Second)
	_, err = ResolveAgent(context.Background(), cr, wantDID(t), p)
	wantRejection(t, err, obs.ReasonResolution)
	wantError(t, cr, wantDID(t), errRegistry)
	c.Set(evalAt)
	wantError(t, cr, wantDID(t), errRegistry)
	_, err = ResolveAgent(context.Background(), cr, wantDID(t), p)
	wantRejection(t, err, obs.ReasonResolution)
	r.wantReads(t, 5) // no error was cached
	r.set(lists(c, entry(t, k.k1, evalDID, nil)))
	a, err = ResolveAgent(context.Background(), cr, wantDID(t), p)
	wantKey(t, a, err, k.k1)
}

// switchClock is a fixed clock that fails after the number of readings left.
type switchClock struct {
	*clock.Fixed
	left atomic.Int64
}

func (c *switchClock) Now() (time.Time, error) {
	if c.left.Add(-1) < 0 {
		return time.Time{}, errors.New("no time")
	}
	return c.Fixed.Now()
}

func TestCacheClockError(t *testing.T) {
	fixed := clock.NewFixed(evalAt)
	c := &switchClock{Fixed: fixed}
	r := &registry{answer: lists(fixed)}
	cr := newCache(t, c, r, 8)
	a := cacheDID(t, "a")
	failsNow := func(name string, readings int64, reads int) {
		t.Helper()
		c.left.Store(readings)
		rec, o, err := cr.Resolve(context.Background(), a)
		if !reflect.ValueOf(rec).IsZero() || o != (Observation{}) {
			t.Fatalf("%s: a result", name)
		}
		wantRejection(t, err, obs.ReasonClock)
		r.wantReads(t, reads)
	}
	failsNow("without an entry", 0, 0)
	failsNow("after the read", 1, 1)
	wantHeld(t, cr) // a result that cannot be dated is not stored
	c.left.Store(2)
	resolve(t, cr, a)
	failsNow("with an entry", 0, 2)
	c.left.Store(1)
	resolve(t, cr, a) // the entry is still there
	r.wantReads(t, 2)
	r.set(fails(errRegistry))
	c.left.Store(1)
	wantError(t, cr, cacheDID(t, "b"), errRegistry) // needs no time after the read

	zero := clock.NewFixed(time.Time{})
	_, _, err := newCache(t, zero, r, 8).Resolve(context.Background(), a)
	wantRejection(t, err, obs.ReasonClock)
}

// TestCacheEntryFromTheFuture: after the clock was set back, an entry dated
// after it is not served, and not used again once a read was needed.
func TestCacheEntryFromTheFuture(t *testing.T) {
	c := clock.NewFixed(evalAt)
	r := &registry{answer: lists(c)}
	cr := newCache(t, c, r, 8)
	a := cacheDID(t, "a")
	resolve(t, cr, a)
	c.Set(evalAt.Add(-time.Nanosecond))
	r.set(fails(errRegistry))
	wantError(t, cr, a, errRegistry)
	c.Set(evalAt)
	wantError(t, cr, a, errRegistry)
	r.wantReads(t, 3)
}

// TestCachePassesThroughUnstored: a result that Evaluate would refuse is
// passed on, so that Evaluate names the reason, and never stored.
func TestCachePassesThroughUnstored(t *testing.T) {
	k := newEvalKeys(t)
	key := entry(t, k.k1, evalDID, nil)
	good := Record{DID: wantDID(t), IsActive: true, Keys: []Key{key}}
	other, big := good, good
	other.DID = cacheDID(t, "other")
	big.Name = strings.Repeat("n", MaxNameBytes+1)
	limit := core.RecommendedResolutionAge
	for name, c := range map[string]struct {
		rec    Record
		at     time.Time
		reason obs.Reason // 0 for a result that is stored
	}{
		"fresh":                 {good, evalAt, 0},
		"at the age limit":      {good, evalAt.Add(-limit), 0},
		"dated in the future":   {good, evalAt.Add(time.Nanosecond), obs.ReasonResolutionStale},
		"too old":               {good, evalAt.Add(-limit - time.Nanosecond), obs.ReasonResolutionStale},
		"without a time":        {good, time.Time{}, obs.ReasonResolutionStale},
		"record of another DID": {other, evalAt, obs.ReasonResolution},
		"record of no DID":      {Record{IsActive: true}, evalAt, obs.ReasonResolution},
		"record over a limit":   {big, evalAt, obs.ReasonResolution},
	} {
		t.Run(name, func(t *testing.T) {
			want := Observation{At: c.at, Block: 3, Source: "test"}
			r := &registry{answer: func(context.Context, DID) (Record, Observation, error) { return c.rec, want, nil }}
			p := policy(t)
			cr := newCache(t, p.Clock, r, 8)
			rec, o, err := cr.Resolve(context.Background(), wantDID(t))
			if err != nil || o != want || !reflect.DeepEqual(rec, c.rec) {
				t.Fatalf("%+v, %+v, %v", rec, o, err)
			}
			_, err = ResolveAgent(context.Background(), cr, wantDID(t), p)
			if c.reason == 0 {
				if err != nil {
					t.Fatal(err)
				}
				r.wantReads(t, 1)
				wantHeld(t, cr, wantDID(t).Identifier())
				return
			}
			wantRejection(t, err, c.reason)
			r.wantReads(t, 2)
			wantHeld(t, cr)
		})
	}
}

// TestCacheKeys: entries belong to the canonical DID.
func TestCacheKeys(t *testing.T) {
	c := clock.NewFixed(evalAt)
	r := &registry{answer: lists(c)}
	cr := newCache(t, c, r, 8)
	for _, s := range []string{"did:sage:eth:0xabc", "did:sage:ethereum:0xabc", "did:sage:ETH:0xabc"} {
		d, err := Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		resolve(t, cr, d)
	}
	r.wantReads(t, 1)
	wantHeld(t, cr, "0xabc")
	resolve(t, cr, cacheDID(t, "0xabcd"))
	resolve(t, cr, cacheDID(t, "0xABC")) // an identifier is compared as it is
	solana, err := New(ChainSolana, "0xabc")
	if err != nil {
		t.Fatal(err)
	}
	resolve(t, cr, solana)
	r.wantReads(t, 4)
	resolve(t, cr, cacheDID(t, "0xabc"))
	r.wantReads(t, 4)

	_, _, err = cr.Resolve(context.Background(), DID{})
	wantRejection(t, err, obs.ReasonResolution)
	r.wantReads(t, 4)
}

// TestCacheAsksForTheCanonicalDID: with a resolver that looks up the DID as
// sent, the spelling that the first caller used does not choose the
// registration that the others get.
func TestCacheAsksForTheCanonicalDID(t *testing.T) {
	k := newEvalKeys(t)
	alias, err := Parse(strings.Replace(evalDID, "ethereum", "eth", 1))
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]Record{
		evalDID:        activeRecord(t, entry(t, k.k1, evalDID, nil)),
		alias.AsSent(): {DID: alias, IsActive: true, Keys: []Key{entry(t, k.k1b, alias.AsSent(), nil)}},
	}
	p := policy(t)
	for _, order := range [][]DID{{alias, wantDID(t)}, {wantDID(t), alias}} {
		r := &registry{answer: func(_ context.Context, d DID) (Record, Observation, error) {
			return registered[d.AsSent()], fresh(), nil
		}}
		cr := newCache(t, p.Clock, r, 8)
		for _, d := range order {
			rec, o, err := cr.Resolve(context.Background(), d)
			if err != nil {
				t.Fatal(err)
			}
			a, err := Evaluate(context.Background(), d, rec, o, p)
			wantKey(t, a, err, k.k1)
		}
		r.wantReads(t, 1)
	}
}

// TestCacheNegativeResults: a record that gives no agent is kept as long as
// any other, and a change in the registry is seen when it expires.
func TestCacheNegativeResults(t *testing.T) {
	for reason, active := range map[obs.Reason]bool{obs.ReasonInactive: false, obs.ReasonKeyNotEligible: true} {
		k := newEvalKeys(t)
		p := policy(t)
		c := p.Clock.(*clock.Fixed)
		r := &registry{answer: func(_ context.Context, d DID) (Record, Observation, error) {
			return Record{DID: d, IsActive: active}, Observation{At: evalAt}, nil
		}}
		cr := newCache(t, c, r, 8)
		_, err := ResolveAgent(context.Background(), cr, wantDID(t), p)
		wantRejection(t, err, reason)
		r.set(lists(c, entry(t, k.k1, evalDID, nil)))
		c.Advance(core.RecommendedResolutionAge)
		_, err = ResolveAgent(context.Background(), cr, wantDID(t), p)
		wantRejection(t, err, reason)
		r.wantReads(t, 1)
		c.Advance(time.Nanosecond)
		a, err := ResolveAgent(context.Background(), cr, wantDID(t), p)
		wantKey(t, a, err, k.k1)
	}
}

// fill gives every field of v a value, with slices of two elements.
func fill(t *testing.T, v reflect.Value) {
	t.Helper()
	switch v.Interface().(type) {
	case DID:
		v.Set(reflect.ValueOf(cacheDID(t, "a")))
		return
	case time.Time:
		v.Set(reflect.ValueOf(evalAt))
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			fill(t, v.Field(i))
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := range v.Len() {
			fill(t, v.Index(i))
		}
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Uint8:
		v.SetUint(1)
	default:
		t.Fatalf("a record holds a %s: copy it in cloneRecord and fill it here", v.Type())
	}
}

// arrays returns the address of the array of every slice in v.
func arrays(v reflect.Value) []uintptr {
	var out []uintptr
	switch {
	case v.Type() == reflect.TypeFor[DID](), v.Type() == reflect.TypeFor[time.Time]():
	case v.Kind() == reflect.Struct:
		for i := range v.NumField() {
			out = append(out, arrays(v.Field(i))...)
		}
	case v.Kind() == reflect.Slice:
		out = append(out, v.Pointer())
		for i := range v.Len() {
			out = append(out, arrays(v.Index(i))...)
		}
	}
	return out
}

// TestCacheCopies: no slice of a record is shared between the wrapped
// resolver, the cache and the callers, whichever fields Record has.
func TestCacheCopies(t *testing.T) {
	var source Record
	fill(t, reflect.ValueOf(&source).Elem())
	want := cloneRecord(source)
	if !reflect.DeepEqual(want, source) {
		t.Fatalf("a copy %+v of %+v", want, source)
	}
	c := clock.NewFixed(evalAt)
	r := &registry{answer: func(context.Context, DID) (Record, Observation, error) {
		return source, Observation{At: evalAt}, nil
	}}
	cr := newCache(t, c, r, 8)
	seen := map[uintptr]bool{}
	for _, p := range arrays(reflect.ValueOf(source)) {
		seen[p] = true
	}
	if len(seen) != 7 { // keys, two in each of two keys, capabilities, KEM key
		t.Fatalf("%d slices in a record", len(seen))
	}
	for range 3 {
		rec, _ := resolve(t, cr, source.DID)
		if !reflect.DeepEqual(rec, want) {
			t.Fatalf("served %+v, want %+v", rec, want)
		}
		for _, p := range arrays(reflect.ValueOf(rec)) {
			if seen[p] {
				t.Fatal("a slice of the record is shared")
			}
			seen[p] = true
		}
	}
	r.wantReads(t, 1)

	for _, rec := range []Record{{DID: source.DID}, {DID: source.DID, Keys: []Key{}, Capabilities: []byte{}, PublicKEMKey: []byte{}}} {
		if got := cloneRecord(rec); !reflect.DeepEqual(got, rec) {
			t.Fatalf("a copy %#v of %#v", got, rec)
		}
	}
}

// TestCacheIsNotChangedByOthers changes what the callers and the wrapped
// resolver hold.
func TestCacheIsNotChangedByOthers(t *testing.T) {
	k := newEvalKeys(t)
	p := policy(t)
	source := activeRecord(t, entry(t, k.k1, evalDID, nil))
	r := &registry{answer: func(context.Context, DID) (Record, Observation, error) { return source, fresh(), nil }}
	cr := newCache(t, p.Clock, r, 8)
	spoil := func(rec Record) {
		clear(rec.Keys[0].KeyData)
		clear(rec.Keys[0].Signature)
		clear(rec.Keys)
	}
	rec, _ := resolve(t, cr, wantDID(t))
	spoil(rec)
	rec, _ = resolve(t, cr, wantDID(t))
	spoil(rec)
	spoil(source)
	a, err := ResolveAgent(context.Background(), cr, wantDID(t), p)
	wantKey(t, a, err, k.k1)
	r.wantReads(t, 1)
}

// TestCacheEviction: a full cache drops the entries it cannot serve, then the
// oldest observation, whatever the order of the reads.
func TestCacheEviction(t *testing.T) {
	c := clock.NewFixed(evalAt)
	r := &registry{}
	cr := newCache(t, c, r, 3)
	read := func(id string, seconds int) {
		t.Helper()
		r.set(at(evalAt.Add(time.Duration(seconds) * time.Second)))
		resolve(t, cr, cacheDID(t, id))
	}
	c.Advance(20 * time.Second)
	read("b", 10)
	read("a", 0)
	read("c", 20)
	wantHeld(t, cr, "a", "b", "c")
	read("d", 20)
	wantHeld(t, cr, "b", "c", "d")
	resolve(t, cr, cacheDID(t, "b")) // being used does not make an entry younger
	c.Advance(time.Second)
	read("e", 21)
	wantHeld(t, cr, "c", "d", "e")

	c.Advance(59 * time.Second) // c and d are now 60 s old, e 59 s
	c.Advance(time.Second)
	read("f", 81)
	wantHeld(t, cr, "e", "f")

	read("g", 81)
	c.Advance(38 * time.Second) // e is now 98 s old, f and g 38 s
	read("h", 119)
	wantHeld(t, cr, "f", "g", "h") // dropping e was enough
	c.Set(evalAt)                  // every entry is dated in the future
	read("i", 0)
	wantHeld(t, cr, "i")
	read("j", 0)
	read("k", 0)
	wantHeld(t, cr, "i", "j", "k")
}

// TestCacheEvictionAcrossClockChanges: the age that decides which entry goes
// is the one that decides how long it is served. The wall clock is set back
// before the second read, and the system sleeps after it: 10 s have passed
// for the first entry by both clocks, and 45 s for the second one.
func TestCacheEvictionAcrossClockChanges(t *testing.T) {
	start := time.Now()
	c := clock.NewFixed(start)
	r := &registry{answer: lists(c)}
	cr := newCache(t, c, r, 2)
	resolve(t, cr, cacheDID(t, "a"))
	c.Set(clocktest.Shift(start.Add(5*time.Second), -50*time.Second))
	resolve(t, cr, cacheDID(t, "b"))
	c.Set(clocktest.Shift(start.Add(10*time.Second), -10*time.Second))
	resolve(t, cr, cacheDID(t, "c"))
	wantHeld(t, cr, "a", "c")
}

func TestCacheOfOne(t *testing.T) {
	c := clock.NewFixed(evalAt)
	r := &registry{answer: lists(c)}
	cr := newCache(t, c, r, 1)
	for _, id := range []string{"a", "b", "b", "a"} {
		resolve(t, cr, cacheDID(t, id))
		wantHeld(t, cr, id)
	}
	r.wantReads(t, 3)
}

// result is what one concurrent call returned.
type result struct {
	rec      Record
	o        Observation
	err      error
	panicked any
}

// call resolves d in a goroutine of the test.
func call(ctx context.Context, c KeyResolver, d DID) <-chan result {
	out := make(chan result, 1)
	go func() {
		var res result
		defer func() {
			res.panicked = recover()
			out <- res
		}()
		res.rec, res.o, res.err = c.Resolve(ctx, d)
	}()
	return out
}

// gate is an answer that waits until it is opened.
type gate struct {
	open  chan struct{}
	after resolveFunc
}

func newGate(after resolveFunc) *gate { return &gate{open: make(chan struct{}), after: after} }

func (g *gate) answer(ctx context.Context, d DID) (Record, Observation, error) {
	<-g.open
	return g.after(ctx, d)
}

const waiters = 10

// TestCacheSharesARead: concurrent calls for one DID make one read, and each
// gets its own copy of the result or the same error.
func TestCacheSharesARead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := clock.System()
		key := Key{KeyData: []byte{1}, Signature: []byte{2}}
		g := newGate(lists(c, key))
		r := &registry{answer: g.answer}
		cr := newCache(t, c, r, 8)
		start := func() (calls []<-chan result) {
			for range waiters {
				calls = append(calls, call(context.Background(), cr, cacheDID(t, "a")))
			}
			synctest.Wait()
			return calls
		}
		calls := start()
		r.wantReads(t, 1)
		close(g.open)
		var first *Observation
		for _, ch := range calls {
			res := <-ch
			if res.err != nil || res.rec.Keys[0].KeyData[0] != 1 {
				t.Fatalf("%+v", res)
			}
			if first == nil {
				first = &res.o
			}
			if res.o != *first {
				t.Fatalf("observation %+v, want %+v", res.o, *first)
			}
			clear(res.rec.Keys[0].KeyData) // must not reach the other calls
		}
		r.wantReads(t, 1)

		time.Sleep(core.RecommendedResolutionAge + 1)
		g = newGate(fails(errRegistry))
		r.set(g.answer)
		calls = start()
		r.wantReads(t, 2)
		close(g.open)
		for _, ch := range calls {
			if res := <-ch; !errors.Is(res.err, errRegistry) {
				t.Fatalf("%+v", res)
			}
		}
		r.wantReads(t, 2)
	})
}

// hookClock is a fixed clock that runs hook during its at-th reading, after
// the time has been taken.
type hookClock struct {
	*clock.Fixed
	n, at atomic.Int64
	hook  func()
}

func (c *hookClock) Now() (time.Time, error) {
	now, err := c.Fixed.Now()
	if c.n.Add(1) == c.at.Load() {
		c.hook()
	}
	return now, err
}

// TestCacheSharesAReadAtItsEnds: a call that comes while another one looks
// for an entry, or stores its result, does not read a second time.
func TestCacheSharesAReadAtItsEnds(t *testing.T) {
	for name, reading := range map[string]int64{"looking": 1, "storing": 2} {
		c := &hookClock{Fixed: clock.NewFixed(evalAt)}
		c.at.Store(reading)
		r := &registry{answer: lists(c.Fixed)}
		cr := newCache(t, c, r, 8)
		var second <-chan result
		c.hook = func() {
			c.Advance(time.Second)
			second = call(context.Background(), cr, cacheDID(t, "a"))
			time.Sleep(50 * time.Millisecond) // it could finish, but has to wait
		}
		resolve(t, cr, cacheDID(t, "a"))
		if res := <-second; res.err != nil {
			t.Fatal(res.err)
		}
		if r.count() != 1 {
			t.Errorf("%s: %d reads", name, r.count())
		}
	}
}

// TestCacheSharesAClockError: when the clock fails after the read, no call
// gets the result.
func TestCacheSharesAClockError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fixed := clock.NewFixed(evalAt)
		c := &switchClock{Fixed: fixed}
		c.left.Store(waiters)
		g := newGate(lists(fixed))
		r := &registry{answer: g.answer}
		cr := newCache(t, c, r, 8)
		var calls []<-chan result
		for range waiters {
			calls = append(calls, call(context.Background(), cr, cacheDID(t, "a")))
		}
		synctest.Wait()
		close(g.open)
		for _, ch := range calls {
			res := <-ch
			wantRejection(t, res.err, obs.ReasonClock)
			if !reflect.ValueOf(res.rec).IsZero() {
				t.Fatal("a record with the error")
			}
		}
		r.wantReads(t, 1)
	})
}

// TestCacheClockPanics: when the clock panics after the read, a waiting call
// gets an error and no undated result.
func TestCacheClockPanics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &hookClock{Fixed: clock.NewFixed(evalAt), hook: func() { panic("clock") }}
		c.at.Store(3) // after one reading by each of the two calls
		g := newGate(lists(c.Fixed))
		r := &registry{answer: g.answer}
		cr := newCache(t, c, r, 8)
		first := call(context.Background(), cr, cacheDID(t, "a"))
		synctest.Wait()
		second := call(context.Background(), cr, cacheDID(t, "a"))
		synctest.Wait()
		close(g.open)
		if res := <-first; res.panicked != "clock" {
			t.Fatalf("the panic did not reach the caller: %+v", res)
		}
		wantRejection(t, (<-second).err, obs.ReasonClock)
		wantHeld(t, cr)
		resolve(t, cr, cacheDID(t, "a"))
		r.wantReads(t, 2)
	})
}

// TestCacheSharesAnUnstoredResult: a result that is not stored still answers
// every call that waited for it.
func TestCacheSharesAnUnstoredResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGate(at(time.Now().Add(time.Hour)))
		r := &registry{answer: g.answer}
		cr := newCache(t, clock.System(), r, 8)
		first := call(context.Background(), cr, cacheDID(t, "a"))
		second := call(context.Background(), cr, cacheDID(t, "a"))
		synctest.Wait()
		close(g.open)
		one, two := <-first, <-second
		if one.err != nil || two.err != nil || one.o != two.o {
			t.Fatalf("%+v, %+v", one, two)
		}
		r.wantReads(t, 1)
		wantHeld(t, cr)
	})
}

// TestCacheOtherDIDsDoNotWait: no lock is held while a read is running.
func TestCacheOtherDIDsDoNotWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := clock.System()
		g := newGate(lists(c))
		r := &registry{answer: lists(c)}
		cr := newCache(t, c, r, 8)
		resolve(t, cr, cacheDID(t, "cached"))
		r.set(g.answer)
		slow := call(context.Background(), cr, cacheDID(t, "slow"))
		synctest.Wait()
		r.set(lists(c))
		for _, id := range []string{"cached", "new"} {
			ch := call(context.Background(), cr, cacheDID(t, id))
			synctest.Wait()
			select {
			case res := <-ch:
				if res.err != nil {
					t.Fatal(res.err)
				}
			default:
				t.Fatalf("%s waits for the read of another DID", id)
			}
		}
		close(g.open)
		if res := <-slow; res.err != nil {
			t.Fatal(res.err)
		}
		r.wantReads(t, 3)
	})
}

// TestCacheWaiterContext: a waiting call ends with its own context, and the
// read it waited for goes on.
func TestCacheWaiterContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := clock.System()
		g := newGate(lists(c))
		r := &registry{answer: g.answer}
		cr := newCache(t, c, r, 8)
		a := cacheDID(t, "a")
		first := call(context.Background(), cr, a)
		synctest.Wait()
		cancelled, cancel := context.WithCancel(context.Background())
		timed, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		one, two := call(cancelled, cr, a), call(timed, cr, a)
		synctest.Wait()
		cancel()
		if res := <-one; res.err != context.Canceled {
			t.Fatalf("%+v", res)
		}
		if res := <-two; res.err != context.DeadlineExceeded {
			t.Fatalf("%+v", res)
		}
		close(g.open)
		if res := <-first; res.err != nil {
			t.Fatal(res.err)
		}
		r.wantReads(t, 1)
		// A call whose context has ended asks for nothing.
		if _, _, err := cr.Resolve(cancelled, cacheDID(t, "b")); err != context.Canceled {
			t.Fatal(err)
		}
		r.wantReads(t, 1)
	})
}

type contextKey struct{}

// TestCacheCallersThatHangUp: a call with time to wait gets the result of the
// first read, however many others start and end meanwhile. The read keeps the
// values of the context of the call that makes it.
func TestCacheCallersThatHangUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := clock.System()
		r := &registry{answer: func(ctx context.Context, d DID) (Record, Observation, error) {
			if ctx.Value(contextKey{}) != "first" {
				t.Error("the read has another context")
			}
			select {
			case <-time.After(time.Second):
				return lists(c)(ctx, d)
			case <-ctx.Done():
				return Record{}, Observation{}, ctx.Err()
			}
		}}
		cr := newCache(t, c, r, 8)
		a := cacheDID(t, "a")
		hangUp := func(name string) <-chan result {
			ctx := context.WithValue(context.Background(), contextKey{}, name)
			ctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
			context.AfterFunc(ctx, cancel)
			return call(ctx, cr, a)
		}
		hangUp("first")
		synctest.Wait()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		honest := call(ctx, cr, a)
		for range waiters {
			time.Sleep(50 * time.Millisecond)
			hangUp("other")
		}
		if res := <-honest; res.err != nil {
			t.Fatal(res.err)
		}
		resolve(t, cr, a) // the result is kept although its call has hung up
		r.wantReads(t, 1)
	})
}

// TestCacheStalledRead: a registry that stops answering takes a DID away for
// MaxResolutionAge at most, not until the process ends.
func TestCacheStalledRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := clock.System()
		r := &registry{answer: func(ctx context.Context, d DID) (Record, Observation, error) {
			<-ctx.Done()
			return Record{}, Observation{}, ctx.Err()
		}}
		cr := newCache(t, c, r, 8, maxAge(time.Minute))
		a := cacheDID(t, "a")
		start := time.Now()
		first, second := call(context.Background(), cr, a), call(context.Background(), cr, a)
		for _, res := range []result{<-first, <-second} {
			if !errors.Is(res.err, context.DeadlineExceeded) {
				t.Errorf("got %v", res.err)
			}
		}
		if took := time.Since(start); took != time.Minute {
			t.Errorf("the read ended after %v", took)
		}
		r.set(lists(c))
		resolve(t, cr, a)
		r.wantReads(t, 2)
	})
}

// TestCacheResolverPanics: the panic goes to the call that made the read; the
// waiting calls are refused, and a later call reads again.
func TestCacheResolverPanics(t *testing.T) {
	for name, stop := range map[string]func(){
		"panic":  func() { panic("resolver") },
		"goexit": runtime.Goexit,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := clock.System()
				g := newGate(func(context.Context, DID) (Record, Observation, error) {
					stop()
					return Record{}, Observation{}, nil
				})
				r := &registry{answer: g.answer}
				cr := newCache(t, c, r, 8)
				a := cacheDID(t, "a")
				first := call(context.Background(), cr, a)
				synctest.Wait()
				var calls []<-chan result
				for range waiters {
					calls = append(calls, call(context.Background(), cr, a))
				}
				synctest.Wait()
				close(g.open)
				if res := <-first; name == "panic" && res.panicked != "resolver" {
					t.Fatalf("the panic did not reach the caller: %+v", res)
				}
				for _, ch := range calls {
					res := <-ch
					if res.panicked != nil {
						t.Fatal("the panic reached another call")
					}
					wantRejection(t, res.err, obs.ReasonResolution)
				}
				r.wantReads(t, 1)
				r.set(lists(c))
				resolve(t, cr, a)
				r.wantReads(t, 2)
			})
		})
	}
}

// TestCacheRace has calls for few DIDs compete for fewer entries while the
// clock moves, the registry fails at times and callers give up or change what
// they got. Run it with -race.
//
// It does not look at the age of a result. A call can wait for a read whose
// goroutine stops after the registry dated the answer, while the others move
// the clock past the limit. Evaluate refuses such a result; that the cache
// serves none from an entry is what the tests with one goroutine check.
func TestCacheRace(t *testing.T) {
	c := clock.NewFixed(evalAt)
	var n atomic.Int64
	r := &registry{answer: func(ctx context.Context, d DID) (Record, Observation, error) {
		switch n.Add(1) % 7 {
		case 0:
			return Record{}, Observation{}, errRegistry
		case 1:
			time.Sleep(2 * time.Millisecond) // longer than a caller waits
		}
		runtime.Gosched()
		return lists(c, Key{KeyData: []byte(d.Identifier())})(ctx, d)
	}}
	const capacity = 3
	cr := newCache(t, c, r, capacity)
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for i := range 200 {
				id := fmt.Sprintf("agent-%d", (g+i)%5)
				d, err := New(ChainEthereum, id)
				if err != nil {
					t.Error(err)
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
				rec, _, err := cr.Resolve(ctx, d)
				cancel()
				switch {
				case err != nil:
				case !rec.DID.Equal(d) || string(rec.Keys[0].KeyData) != id:
					t.Errorf("record %+v for %s", rec, id)
				default:
					clear(rec.Keys[0].KeyData)
				}
				if i%10 == 0 {
					c.Advance(5 * time.Second)
				}
				if got := len(cr.held()); got > capacity {
					t.Errorf("%d entries", got)
				}
			}
		})
	}
	wg.Wait()
	if len(cr.running) != 0 {
		t.Errorf("%d reads are still running", len(cr.running))
	}
}
