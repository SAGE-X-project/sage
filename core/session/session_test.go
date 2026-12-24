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
	"math/rand/v2"
	"sync"
	"testing"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/internal/peercap"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
)

// The published session vectors (sage-spec v1/vectors/session.json).
const (
	vecCtx     = "ctx-7d2f0c1e-4b8a-4f5e-9c3d-1a2b3c4d5e6f"
	vecEphA    = "af050e4773e1617586f1e07f7556c769863e14531c1948c3b55ee64a575d7c98"
	vecEphB    = "89a26d9b344558ee06fde0efa430ffefc961980cbd547234df1a7d95fdb99a0e"
	vecSecret  = "d64d6cac9a6ff4de309891d78f08135531917fecb4fbc84e5dd5a630b2f95aa5"
	vecSeed    = "d2e14f1d46fe6caee00e70f816f0607ff617920ba987374fff4738f7d7241887"
	vecSID     = "GelgDHw0KS4rTteOoVwsNg"
	vecSeq0    = "0000000000000000cf531e6185e18849006070e86f25ac5fd1723a2a2987172e554ac37736a225aba1d0790ed47068174843226f6a59"
	vecSeq256  = "0000000000000100524679f06f463f6a1fdeac15b9b2acf18ab2687619ea1ff52574d46ee77b2a0311fa8e6406b23feefabf4c4abbea"
	vecC2S     = "0000000000000000582f16f7135ce49952ac28062ca4425cce2233b9924bfc7b279187ba314ebb1fdec998af63e3913e07178c76d992"
	vecWithAAD = "00000000000000017ffc53565a0da022edee719be09e5244558fb4d8dd67ad031fc23ad81499972301987233e84709cfaf609f0f4d38"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantReason(t *testing.T, err error, want obs.Reason) {
	t.Helper()
	var r *core.Rejection
	if !errors.As(err, &r) {
		t.Fatalf("error %v is not a core.Rejection", err)
	}
	if r.Reason() != want {
		t.Fatalf("reason %s, want %s", r.Reason(), want)
	}
}

func vecSeedSecret(t *testing.T) secret.Bytes {
	t.Helper()
	seed, sid, err := DeriveSeed(secret.From(unhex(t, vecSecret)), vecCtx, unhex(t, vecEphA), unhex(t, vecEphB), Label)
	if err != nil || sid != vecSID {
		t.Fatalf("%s %v", sid, err)
	}
	return seed
}

// cfg is the default configuration with room for the tests that seal more
// than 1000 records.
func cfg() Config {
	c := DefaultConfig(clock.System())
	c.Lifetime.MaxMessages = 1 << 20
	return c
}

func peers(t *testing.T, seed secret.Bytes) (initiator, responder *Session) {
	t.Helper()
	i, err := NewPeer(peercap.Grant(), seed, true, cfg())
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewPeer(peercap.Grant(), seed, false, cfg())
	if err != nil {
		t.Fatal(err)
	}
	return i, r
}

func randomSeed(t *testing.T) secret.Bytes {
	t.Helper()
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(rand.Uint32())
	}
	return secret.From(b)
}

func TestPublishedSeedAndID(t *testing.T) {
	seed := vecSeedSecret(t)
	_ = seed.Use(func(b []byte) error {
		if hex.EncodeToString(b) != vecSeed {
			t.Fatalf("seed %x", b)
		}
		return nil
	})
	// The eph keys sort as byte strings: swapping them changes nothing.
	_, sid, err := DeriveSeed(secret.From(unhex(t, vecSecret)), vecCtx, unhex(t, vecEphB), unhex(t, vecEphA), Label)
	if err != nil || sid != vecSID {
		t.Fatal("eph order")
	}
}

// TestPublishedEncryptDecrypt: the shared-key records at seq 0 and seq 256
// (generation 1, rekeyed with "single", E05-03) open with a local session.
func TestPublishedEncryptDecrypt(t *testing.T) {
	s, err := NewLocal(vecSeedSecret(t), Label, cfg())
	if err != nil {
		t.Fatal(err)
	}
	if s.ID() != vecSID {
		t.Fatal("sid")
	}
	for _, rec := range []string{vecSeq0, vecSeq256} {
		p, err := s.Open(unhex(t, rec), nil)
		if err != nil || string(p) != "hello from agent A" {
			t.Fatalf("%q %v", p, err)
		}
	}
	// A peer session never opens a shared-key record (E05-04).
	_, r := peers(t, vecSeedSecret(t))
	_, err = r.Open(unhex(t, vecSeq0), nil)
	wantReason(t, err, obs.ReasonSignature)
}

// TestPublishedDirectional: the c2s records open with the responder only.
func TestPublishedDirectional(t *testing.T) {
	i, r := peers(t, vecSeedSecret(t))
	if p, err := r.Open(unhex(t, vecC2S), nil); err != nil || string(p) != "hello from agent B" {
		t.Fatalf("%q %v", p, err)
	}
	if p, err := r.Open(unhex(t, vecWithAAD), []byte("aad:message-1")); err != nil || string(p) != "hello from agent B" {
		t.Fatalf("%q %v", p, err)
	}
	// The initiator is the sender of c2s: its own record does not open as
	// inbound (reflection, E05-04, H5).
	_, err := i.Open(unhex(t, vecC2S), nil)
	wantReason(t, err, obs.ReasonSignature)
	l, err := NewLocal(vecSeedSecret(t), Label, cfg())
	if err != nil {
		t.Fatal(err)
	}
	_, err = l.Open(unhex(t, vecC2S), nil)
	wantReason(t, err, obs.ReasonSignature)
}

func TestPeerRoundTrip(t *testing.T) {
	i, r := peers(t, randomSeed(t))
	if i.ID() != r.ID() {
		t.Fatal("sid differs")
	}
	for k := range 3 {
		rec, err := i.Seal([]byte("c2s"), []byte("a"))
		if err != nil {
			t.Fatal(err)
		}
		if p, err := r.Open(rec, []byte("a")); err != nil || string(p) != "c2s" {
			t.Fatalf("%d: %q %v", k, p, err)
		}
		back, err := r.Seal([]byte("s2c"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if p, err := i.Open(back, nil); err != nil || string(p) != "s2c" {
			t.Fatalf("%d: %q %v", k, p, err)
		}
	}
	// H5 probe: a record fed back to its sender, under a seq its receive
	// window has not seen, does not open (E05-04).
	rec, err := i.Seal([]byte("c2s"), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = i.Open(rec, nil)
	wantReason(t, err, obs.ReasonSignature)
	back, err := r.Seal([]byte("s2c"), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.Open(back, nil)
	wantReason(t, err, obs.ReasonSignature)
}

func TestHandshakeSeedAndID(t *testing.T) {
	seed := secret.From(unhex(t, "9cd088d0a498d8b4273ce5b9dfa10f7f5e7ba39a57a9020b5aa601b02e4fe939"))
	i, r := peers(t, seed)
	// The sid of handshake-seed-and-id, computed outside this package.
	if i.ID() != "xfLqWlvoIRbSEgGg1mQdWw" || r.ID() != i.ID() {
		t.Fatalf("%s", i.ID())
	}
}

// TestGenerationBoundaryOutOfOrder: seq 256 (generation 1) opens before
// seq 255 (generation 0), and both keys are derived from seq (05 §5).
func TestGenerationBoundaryOutOfOrder(t *testing.T) {
	i, r := peers(t, randomSeed(t))
	recs := make([][]byte, 257)
	for k := range recs {
		rec, err := i.Seal([]byte{byte(k)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		recs[k] = rec
	}
	for _, k := range []int{256, 255, 0} {
		if p, err := r.Open(recs[k], nil); err != nil || p[0] != byte(k) {
			t.Fatalf("seq %d: %v", k, err)
		}
	}
	// A generation-1 record carried under seq 254 (not yet seen) does not
	// open: the seq header selects the key.
	forged := append([]byte(nil), recs[256]...)
	forged[6], forged[7] = 0x00, 0xfe
	_, err := r.Open(forged, nil)
	wantReason(t, err, obs.ReasonSignature)
}

func TestRecordMutations(t *testing.T) {
	i, r := peers(t, randomSeed(t))
	rec, err := i.Seal([]byte("payload"), []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	mut := func(f func([]byte)) []byte {
		b := append([]byte(nil), rec...)
		f(b)
		return b
	}
	for name, c := range map[string]struct {
		rec, aad []byte
		want     obs.Reason
	}{
		"record-35-bytes":    {rec[:35], []byte("ctx"), obs.ReasonMalformed},
		"empty":              {nil, nil, obs.ReasonMalformed},
		"tag-bitflip":        {mut(func(b []byte) { b[len(b)-1] ^= 1 }), []byte("ctx"), obs.ReasonSignature},
		"seq-header-changed": {mut(func(b []byte) { b[7] ^= 1 }), []byte("ctx"), obs.ReasonSignature},
		"nonce-changed":      {mut(func(b []byte) { b[8] ^= 1 }), []byte("ctx"), obs.ReasonSignature},
		"aad-changed":        {rec, []byte("ctY"), obs.ReasonSignature},
		"aad-missing":        {rec, nil, obs.ReasonSignature},
		"seq-max":            {mut(func(b []byte) { copy(b, bytes.Repeat([]byte{0xff}, 8)) }), []byte("ctx"), obs.ReasonMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := r.Open(c.rec, c.aad)
			wantReason(t, err, c.want)
		})
	}
	// None of the failures moved the window: the genuine record opens.
	if _, err := r.Open(rec, []byte("ctx")); err != nil {
		t.Fatal(err)
	}
}

// TestRecordLimits: E05-08 at the limit and one over, for the record and
// the caller AAD, on both sides.
func TestRecordLimits(t *testing.T) {
	i, r := peers(t, randomSeed(t))
	lim := core.DefaultLimits()
	aad := make([]byte, lim.MaxAADBytes)
	rec, err := i.Seal(make([]byte, lim.MaxRecordBytes-MinRecordBytes), aad)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(rec)) != lim.MaxRecordBytes {
		t.Fatalf("record of %d bytes", len(rec))
	}
	if _, err := r.Open(rec, aad); err != nil {
		t.Fatalf("at the limits: %v", err)
	}
	_, err = r.Open(append(rec, 0), aad)
	wantReason(t, err, obs.ReasonTooLarge)
	_, err = r.Open(rec, append(aad, 0))
	wantReason(t, err, obs.ReasonTooLarge)
	if _, err := i.Seal(make([]byte, lim.MaxRecordBytes-MinRecordBytes+1), nil); !errors.Is(err, ErrPlaintext) {
		t.Fatal(err)
	}
	if _, err := i.Seal(nil, append(aad, 0)); !errors.Is(err, ErrAAD) {
		t.Fatal(err)
	}
}

// TestSeqExhausted: the sender ends the session before seq 2^64 - 1
// (E05-09).
func TestSeqExhausted(t *testing.T) {
	i, _ := peers(t, randomSeed(t))
	i.st.next = lastSeq - 1
	if _, err := i.Seal(nil, nil); err != nil {
		t.Fatal(err)
	}
	ended(t, i, ErrExhausted)
}

func TestReplayWindow(t *testing.T) {
	i, r := peers(t, randomSeed(t))
	recs := make([][]byte, Window+2)
	for k := range recs {
		rec, err := i.Seal(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		recs[k] = rec
	}
	if _, err := r.Open(recs[0], nil); err != nil {
		t.Fatal(err)
	}
	_, err := r.Open(recs[0], nil) // replayed-seq
	wantReason(t, err, obs.ReasonReplay)
	top := Window + 1
	if _, err := r.Open(recs[top], nil); err != nil {
		t.Fatal(err)
	}
	// seq = top - 1024 is stale; top - 1023 is still in the window.
	_, err = r.Open(recs[top-Window], nil)
	wantReason(t, err, obs.ReasonReplay)
	if _, err := r.Open(recs[top-Window+1], nil); err != nil {
		t.Fatalf("top - 1023: %v", err)
	}
}

// TestReplayWindowModel compares the window with a set model on random
// sequences of seq values (05 §4).
func TestReplayWindowModel(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for run := range 200 {
		var w replayWindow
		seen := map[uint64]bool{}
		var top uint64
		started := false
		for range 400 {
			var seq uint64
			switch rng.IntN(4) {
			case 0:
				seq = top + uint64(rng.IntN(3000))
			case 1:
				seq = top - min(top, uint64(rng.IntN(1100)))
			case 2:
				seq = top + uint64(rng.IntN(70))
			default:
				seq = uint64(rng.IntN(5000))
			}
			want := !started || seq > top || (top-seq < Window && !seen[seq])
			got := w.check(seq) == nil
			if got != want {
				t.Fatalf("run %d: seq %d top %d: check %v, want %v", run, seq, top, got, want)
			}
			if got && rng.IntN(5) != 0 { // some records fail the AEAD and are not marked
				w.mark(seq)
				seen[seq] = true
				if !started || seq > top {
					top, started = seq, true
				}
			}
		}
	}
}

func TestDeriveSeedRefuses(t *testing.T) {
	ss := secret.From(unhex(t, vecSecret))
	for _, label := range []string{"", "sage/hpke v1", "a2a/handshake v1"} {
		_, _, err := DeriveSeed(ss, vecCtx, nil, nil, label)
		wantReason(t, err, obs.ReasonParameters) // empty-label and the two labels outside 0.9.0
	}
	if _, _, err := DeriveSeed(secret.From(make([]byte, 31)), vecCtx, nil, nil, Label); !errors.Is(err, ErrSeed) {
		t.Fatal(err)
	}
}

func TestConstructorsRefuse(t *testing.T) {
	seed := randomSeed(t)
	if _, err := NewPeer(peercap.Token{}, seed, true, cfg()); !errors.Is(err, ErrCapability) {
		t.Fatal(err)
	}
	for _, bad := range []secret.Bytes{{}, secret.From(make([]byte, 31)), secret.From(make([]byte, 33))} {
		if _, err := NewPeer(peercap.Grant(), bad, true, cfg()); !errors.Is(err, ErrSeed) {
			t.Fatal(err)
		}
		if _, err := NewLocal(bad, Label, cfg()); !errors.Is(err, ErrSeed) {
			t.Fatal(err)
		}
	}
	if _, err := NewLocal(seed, Label, Config{Clock: clock.System(), Lifetime: DefaultLifetime()}); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
	// The session keeps its own copy: destroying the caller's seed does not
	// affect it.
	l, err := NewLocal(seed, Label, cfg())
	if err != nil {
		t.Fatal(err)
	}
	seed.Destroy()
	rec, err := l.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Open(rec, nil); err != nil {
		t.Fatal(err)
	}
}

// TestLocalRekey: a local session rotates with "single" across seq 256.
func TestLocalRekey(t *testing.T) {
	l, err := NewLocal(randomSeed(t), Label, cfg())
	if err != nil {
		t.Fatal(err)
	}
	var recs [][]byte
	for range RekeyInterval + 1 {
		rec, err := l.Seal([]byte("m"), nil)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, rec)
	}
	for _, k := range []int{RekeyInterval, 0} {
		if _, err := l.Open(recs[k], nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConcurrentSeal(t *testing.T) {
	i, r := peers(t, randomSeed(t))
	var wg sync.WaitGroup
	out := make(chan []byte, 64)
	for range 8 {
		wg.Go(func() {
			for range 8 {
				rec, err := i.Seal([]byte("x"), nil)
				if err != nil {
					t.Error(err)
					return
				}
				out <- rec
			}
		})
	}
	wg.Wait()
	close(out)
	seqs := map[string]bool{}
	for rec := range out {
		if seqs[string(rec[:8])] {
			t.Fatal("two records with one seq")
		}
		seqs[string(rec[:8])] = true
		if _, err := r.Open(rec, nil); err != nil {
			t.Fatal(err)
		}
	}
}

// FuzzOpen uses the published record directional-with-aad/with_aad as its
// valid seed: fuzz workers are separate processes, so the record must be a
// constant, not one sealed here with a random nonce.
func FuzzOpen(f *testing.F) {
	seed, valid, aad := secret.From(unhex(f, vecSeed)), unhex(f, vecWithAAD), "aad:message-1"
	f.Add(valid, []byte(aad))
	f.Add(make([]byte, 36), []byte(nil))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, []byte("a"))
	f.Fuzz(func(t *testing.T, rec, a []byte) {
		r, err := NewPeer(peercap.Grant(), seed, false, cfg())
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if _, err := r.Open(rec, a); err != nil {
			var rej *core.Rejection
			if !errors.As(err, &rej) {
				t.Fatalf("non-rejection %v", err)
			}
			return
		}
		// Only the published c2s records open.
		isWithAAD := bytes.Equal(rec, valid) && string(a) == aad
		isC2S := bytes.Equal(rec, unhex(t, vecC2S)) && len(a) == 0
		if !isWithAAD && !isC2S {
			t.Fatalf("a mutated record opened: %x", rec)
		}
	})
}

// TestCopiedSessionSharesState: a copied Session value shares one seq
// counter and one window, so a record opens once, not once per copy.
func TestCopiedSessionSharesState(t *testing.T) {
	i, r := peers(t, randomSeed(t))
	rCopy := *r
	rec, err := i.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Open(rec, nil); err != nil {
		t.Fatal(err)
	}
	_, err = rCopy.Open(rec, nil)
	wantReason(t, err, obs.ReasonReplay)
	var zero Session
	if _, err := zero.Seal(nil, nil); !errors.Is(err, ErrNoSession) {
		t.Fatal(err)
	}
	_, err = zero.Open(nil, nil)
	if !errors.Is(err, ErrNoSession) || err.Error() != core.AuthenticationFailedText || zero.ID() != "" {
		t.Fatal(err)
	}
}

// TestNoncesAreRandom: the nonce is drawn per record, not derived from seq
// (05 §3).
func TestNoncesAreRandom(t *testing.T) {
	seed := randomSeed(t)
	a, _ := peers(t, seed)
	b, _ := peers(t, seed)
	ra, err := a.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := b.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ra[8:20], rb[8:20]) {
		t.Fatal("two sessions on one seed chose the same nonce for seq 0")
	}
}

// TestLocalLabel: a local session's sid is the one 05 §1.2 derives for its
// label, and the label is checked like DeriveSeed's.
func TestLocalLabel(t *testing.T) {
	ss := secret.From(unhex(t, vecSecret))
	seed, sid, err := DeriveSeed(ss, vecCtx, unhex(t, vecEphA), unhex(t, vecEphB), "my-local-label")
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewLocal(seed, "my-local-label", cfg())
	if err != nil {
		t.Fatal(err)
	}
	if l.ID() != sid {
		t.Fatalf("%s != %s", l.ID(), sid)
	}
	for _, label := range []string{"", "sage/hpke v1", "a2a/handshake v1"} {
		_, err := NewLocal(seed, label, cfg())
		wantReason(t, err, obs.ReasonParameters)
	}
}
