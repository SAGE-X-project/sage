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
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/obs"
)

// ErrCache is returned by NewCachingResolver for a missing clock or resolver,
// invalid settings or a number of entries below one, and by a
// CachingResolver not made by it.
var ErrCache = errors.New("did: invalid cache configuration")

// CachingResolver is a KeyResolver that keeps the results of another one, so
// that a verifier does not read the registry for every message. It never
// makes a result look younger: the Observation is that of the read, and
// Evaluate checks its age again.
//
//   - A result is served for at most MaxResolutionAge after its observation
//     (06 §3, E06-12). A revoked key is therefore refused at the latest
//     MaxResolutionAge after the wrapped resolver stopped reporting it; a
//     resolver that reads an older, finalized block adds the age of that
//     block.
//   - When there is no such result, the wrapped resolver is asked. If it
//     fails, its error is the answer, and the older result is gone: neither
//     this call nor a later one gets it. Errors are not kept.
//   - Calls for one DID that need a read at the same time share one, because
//     a sender that is not authenticated yet can cause a read. A call that
//     waits ends with its own context, and reads itself when the read it
//     waited for failed because the context of that call had ended.
//   - Every call gets a copy of the record of its own.
//
// It starts no goroutine and is safe for concurrent use if the wrapped
// resolver is. A read that never returns keeps every call for its DID
// waiting, so the wrapped resolver must observe its context and limit the
// time of a read.
type CachingResolver struct {
	clock      clock.Clock
	resolver   KeyResolver
	maxAge     time.Duration
	maxEntries int

	mu sync.Mutex
	// By DID.String(). A DID has at most one running read, and no entry
	// while it runs, so a read never replaces a younger result.
	entries map[string]*read
	running map[string]*read
}

// read is one read of the registry. The call that makes it sets the fields
// before it closes done; they do not change afterwards.
type read struct {
	done chan struct{}
	rec  Record // a copy that nobody else holds
	obs  Observation
	err  error
	// abandoned says that the read failed because the context of the call
	// that made it had ended, which says nothing about the DID.
	abandoned bool
}

// NewCachingResolver returns a cache of at most maxEntries results of r. It
// takes MaxResolutionAge from s. Use the clock and the settings of the
// verifiers that use the cache: r must date its observations by the same
// clock, and a verifier with a lower MaxResolutionAge would refuse results
// that the cache still serves.
//
// A full cache drops the entries that are too old to serve, then the one with
// the oldest observation; that costs a new read, never a wrong answer. The
// members that E06-14 limits take at most 23 KiB of an entry; the size of the
// keys and of the other members is what r lets through. Storing a result in a
// full cache looks at every entry.
func NewCachingResolver(c clock.Clock, s core.Settings, r KeyResolver, maxEntries int) (*CachingResolver, error) {
	if c == nil || r == nil || maxEntries < 1 || s.Validate() != nil {
		return nil, ErrCache
	}
	return &CachingResolver{
		clock: c, resolver: r, maxAge: s.Limits().MaxResolutionAge, maxEntries: maxEntries,
		entries: map[string]*read{}, running: map[string]*read{},
	}, nil
}

// Resolve implements KeyResolver. The error is that of the wrapped resolver,
// that of ctx, or a *core.Rejection: reason clock when the clock fails, and
// resolution for the zero DID and when the wrapped resolver panicked in the
// call this one waited for.
//
// What the wrapped resolver returns without an error is passed on as it is,
// for Evaluate to judge. It is kept only when Evaluate could accept it from
// here: not when it is dated in the future or already too old, is a record of
// another DID, or is over the limits of E06-14.
func (c *CachingResolver) Resolve(ctx context.Context, d DID) (Record, Observation, error) {
	if c == nil || c.resolver == nil {
		return Record{}, Observation{}, ErrCache
	}
	if d.IsZero() {
		return Record{}, Observation{}, core.Reject(obs.ReasonResolution, obs.Known("no DID to resolve"))
	}
	for {
		if err := ctx.Err(); err != nil {
			return Record{}, Observation{}, err
		}
		r, mine, err := c.join(d.String())
		if err != nil {
			return Record{}, Observation{}, err
		}
		if mine {
			c.run(ctx, d, r)
			return r.result()
		}
		select {
		case <-r.done:
		case <-ctx.Done():
			return Record{}, Observation{}, ctx.Err()
		}
		if !r.abandoned {
			return r.result()
		}
	}
}

// join returns the entry of key or its running read. When there is neither,
// it returns a new read, which the caller must run.
//
// The clock is read under the lock: a time read before it could be earlier
// than an entry that another call stored meanwhile, which would then look
// dated in the future.
func (c *CachingResolver) join(key string) (r *read, mine bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now, err := clock.Read(c.clock)
	if err != nil {
		return nil, false, core.Reject(obs.ReasonClock, obs.Known("the clock failed"))
	}
	if r := c.entries[key]; r != nil {
		if c.servable(r, now) {
			return r, false, nil
		}
		// Dropped before the read, so that nothing is left to serve when the
		// read fails, even if the clock is set back later.
		delete(c.entries, key)
	}
	if r := c.running[key]; r != nil {
		return r, false, nil
	}
	r = &read{done: make(chan struct{})}
	c.running[key] = r
	return r, true, nil
}

// run makes the read r. It ends r also when the wrapped resolver panics or
// ends the goroutine; the panic goes on to the caller, and the error set
// first is what the waiting calls get.
func (c *CachingResolver) run(ctx context.Context, d DID, r *read) {
	r.err = core.Reject(obs.ReasonResolution, obs.Known("the resolver did not return"))
	defer c.finish(d, r)
	rec, o, err := c.resolver.Resolve(ctx, d)
	if err != nil {
		r.err, r.abandoned = err, ended(ctx)
		return
	}
	r.rec, r.obs, r.err = cloneRecord(rec), o, nil
}

// finish stores r if it can be served later and wakes the waiting calls. For
// other calls the end of the read and the new entry are one step, so none of
// them starts another read in between.
func (c *CachingResolver) finish(d DID, r *read) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(r.done)
	key := d.String()
	delete(c.running, key)
	if r.err != nil {
		return
	}
	now, err := clock.Read(c.clock)
	if err != nil {
		r.err = core.Reject(obs.ReasonClock, obs.Known("the clock failed"))
		return
	}
	if c.servable(r, now) && r.rec.DID.Equal(d) && checkLimits(r.rec) == nil {
		c.makeRoom(now)
		c.entries[key] = r
	}
}

// servable reports whether r may be served at now. It is the check that
// Evaluate makes.
func (c *CachingResolver) servable(r *read, now time.Time) bool {
	return !r.obs.At.After(now) && clock.Elapsed(now, r.obs.At) <= c.maxAge
}

// makeRoom makes a full cache take one more entry. Entries dated after now go
// with the expired ones: after the clock was set back they cannot be served,
// and as the youngest they would push out every new entry.
func (c *CachingResolver) makeRoom(now time.Time) {
	if len(c.entries) < c.maxEntries {
		return
	}
	oldest, age := "", time.Duration(-1)
	for key, r := range c.entries {
		if !c.servable(r, now) {
			delete(c.entries, key)
		} else if a := clock.Elapsed(now, r.obs.At); a > age {
			oldest, age = key, a
		}
	}
	if len(c.entries) >= c.maxEntries {
		delete(c.entries, oldest)
	}
}

// result returns what a call gets from r, which is done.
func (r *read) result() (Record, Observation, error) {
	if r.err != nil {
		return Record{}, Observation{}, r.err
	}
	return cloneRecord(r.rec), r.obs, nil
}

// ended reports whether ctx is over. A connection that took its deadline from
// ctx can fail a moment before ctx says so itself, so a deadline that has
// passed counts too.
func ended(ctx context.Context) bool {
	deadline, ok := ctx.Deadline()
	return ctx.Err() != nil || (ok && !time.Now().Before(deadline))
}

// cloneRecord returns a copy of rec that shares no slice with it.
func cloneRecord(rec Record) Record {
	rec.Keys = slices.Clone(rec.Keys)
	for i := range rec.Keys {
		rec.Keys[i].KeyData = bytes.Clone(rec.Keys[i].KeyData)
		rec.Keys[i].Signature = bytes.Clone(rec.Keys[i].Signature)
	}
	rec.Capabilities = bytes.Clone(rec.Capabilities)
	rec.PublicKEMKey = bytes.Clone(rec.PublicKEMKey)
	return rec
}
