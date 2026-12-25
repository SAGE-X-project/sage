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

// Package session is the session layer of 05-session.md (spec
// 0.9.0-draft.1.1): records sealed and opened with ChaCha20-Poly1305 under
// keys from a 32-byte seed, a replay window per receive direction and key
// rotation every 256 records.
//
// A session between peers uses directional keys only and exists only after
// the 04-hpke.md handshake (E05-01 §1.1, E05-04). NewPeer therefore needs a
// capability that only packages of the core can obtain (core/internal/
// peercap; D37). NewLocal makes a single-party session with the shared
// keys, which must never be used between peers. No message of
// 0.9.0-draft.1.1 carries records (E08-15).
//
// Every session has a Lifetime. When it ends, by Close, age, idle time or
// message count, its seed and keys are erased, also when nobody calls the
// session again. The cipher.AEAD of a call keeps its own copy of the record
// key until the garbage collector reuses the memory; the core cannot
// overwrite that copy.
package session

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/internal/peercap"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
)

// Label is the only label used between peers (05 §1, E05-02).
const Label = "sage/hpke+e2e v1"

// RekeyInterval is R of 05 §5: 256 for every session between peers
// (E05-06). Local sessions use it too.
const RekeyInterval = 256

// Window is the size of the replay window of 05 §4 (E05-11).
const Window = 1024

// Record layout (05 §3).
const (
	seqSize    = 8
	nonceSize  = chacha20poly1305.NonceSize
	tagSize    = chacha20poly1305.Overhead
	headerSize = seqSize + nonceSize
	// MinRecordBytes is the shortest valid record (E05-07).
	MinRecordBytes = headerSize + tagSize
	// lastSeq may never be used: a sender ends the session before seq
	// reaches it and a receiver rejects it (E05-09).
	lastSeq = math.MaxUint64
)

// HKDF info strings of 05 §2.
const (
	infoShared      = "sage-session-keys-v1"
	infoDirectional = "sage-directional-keys-v1"
	infoRekey       = "sage-session-rekey-v1"
)

// ErrSeed is returned for a seed or shared secret that is not 32 bytes.
// Inbound records are rejected with a *core.Rejection instead.
var ErrSeed = errors.New("session: the seed must be 32 bytes")

// ErrAAD is returned by Seal for caller AAD over the limit.
var ErrAAD = errors.New("session: AAD exceeds its limit")

// ErrPlaintext is returned by Seal for a record that would exceed the limit.
var ErrPlaintext = errors.New("session: plaintext exceeds the record limit")

// ErrExhausted is returned once seq would reach 2^64 - 1: the session has
// ended (E05-09).
var ErrExhausted = errors.New("session: sequence numbers exhausted")

// ErrRandom is returned by Seal when the nonce cannot be drawn.
var ErrRandom = errors.New("session: no randomness for the nonce")

// ErrNoSession is returned for a Session not made by NewPeer or NewLocal.
var ErrNoSession = errors.New("session: no session")

// ErrCapability is returned by NewPeer without the core's capability.
var ErrCapability = errors.New("session: a peer session is created only by the handshake")

// direction is the rekey direction string of 05 §2.
type direction string

const (
	dirC2S    direction = "c2s"
	dirS2C    direction = "s2c"
	dirSingle direction = "single"
)

// Session is one session of 05. A peer session (NewPeer) seals with its
// outbound directional key and opens with the inbound one only; it has no
// shared key (E05-04). A local session (NewLocal) uses the shared key in
// both directions and exists for single-party use and the encrypt-decrypt
// vector. It is safe for concurrent use.
type Session struct{ st *state }

// state is a session's keys, counters and window. A Session holds it by
// pointer, so a copied Session value shares one state (one seq counter, one
// window) and never duplicates the keys.
//
// mu guards the state and every use of the keys, so a session never ends in
// the middle of a Seal or Open.
type state struct {
	sid string
	cfg Config
	out direction
	in  direction

	mu          sync.Mutex
	seed        secret.Bytes
	outKey      secret.Bytes // secret.Bytes, so that fmt never prints a key
	inKey       secret.Bytes
	next        uint64 // seq of the next sealed record
	window      replayWindow
	unconfirmed bool // responder side, before the first inbound record (04 §6)

	created, used time.Time // by cfg.Clock
	born, touched time.Time // by the process, for the timer
	messages      uint64
	timer         *time.Timer
	ended         error // why the session has ended, nil while it is live
}

// SessionID returns sid = base64url-raw(SHA-256(label || seed)[0:16]).
func SessionID(label string, seed []byte) string {
	h := sha256.New()
	h.Write([]byte(label))
	h.Write(seed)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:16])
}

// NewPeer returns the session of 05 §1.1 for the 32-byte handshake seed
// (04-hpke.md §3, used as is): sid over Label, directional keys only, the
// initiator on c2s. The session keeps its own copy of the seed. It needs
// the capability of core/internal/peercap, which only the core's handshake
// (and its vector checks) can obtain; a host cannot create a peer session
// from a seed of its own.
//
// The responder's session is unconfirmed until it opens a record of the
// initiator, which proves that the initiator holds the keys; Seal refuses
// before that (04 §6, E04-13).
func NewPeer(c peercap.Token, seed secret.Bytes, initiator bool, cfg Config) (*Session, error) {
	if !c.Granted() {
		return nil, ErrCapability
	}
	out, in := dirS2C, dirC2S
	if initiator {
		out, in = dirC2S, dirS2C
	}
	return newSession(seed, Label, out, in, cfg)
}

// NewLocal returns a single-party session for the 32-byte seed and the
// label it was derived with (DeriveSeed): sid = base64url-raw(SHA-256(label
// || seed)[0:16]) as in 05 §1.2, the shared keys of 05 §2 in both
// directions, rekeyed with "single" (E05-03). It is never used between
// peers (E05-04). The label is checked as DeriveSeed checks it.
func NewLocal(seed secret.Bytes, label string, cfg Config) (*Session, error) {
	if err := checkLabel(label); err != nil {
		return nil, err
	}
	return newSession(seed, label, dirSingle, dirSingle, cfg)
}

func newSession(seed secret.Bytes, label string, out, in direction, cfg Config) (*Session, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	// The clock is read before any key exists, so a failure leaves none.
	now, err := clock.Read(cfg.Clock)
	if err != nil {
		return nil, errors.Join(ErrConfig, err)
	}
	st, err := newState(seed, label, out, in, cfg)
	if err != nil {
		return nil, err
	}
	st.start(now)
	return &Session{st: st}, nil
}

func newState(seed secret.Bytes, label string, out, in direction, cfg Config) (*state, error) {
	if seed.Len() != 32 {
		return nil, ErrSeed
	}
	s := &state{cfg: cfg, out: out, in: in, unconfirmed: out == dirS2C}
	err := seed.Use(func(b []byte) error {
		s.seed = secret.From(b)
		s.sid = SessionID(label, b)
		if out == dirSingle {
			k, err := expand(b, s.sid, infoShared, 64)
			if err != nil {
				return err
			}
			s.outKey, s.inKey = secret.From(k[:32]), secret.From(k[:32])
			clear(k)
			return nil
		}
		k, err := expand(b, s.sid, infoDirectional, 128)
		if err != nil {
			return err
		}
		c2s, s2c := k[0:32], k[64:96] // the signing keys are not used (E05-05)
		if out == dirC2S {
			s.outKey, s.inKey = secret.From(c2s), secret.From(s2c)
		} else {
			s.outKey, s.inKey = secret.From(s2c), secret.From(c2s)
		}
		clear(k)
		return nil
	})
	if err != nil {
		s.seed.Destroy()
		return nil, err
	}
	return s, nil
}

// ID returns the session id, or "" for a Session not made by NewPeer or
// NewLocal.
func (s *Session) ID() string {
	if s == nil || s.st == nil {
		return ""
	}
	return s.st.sid
}

// expand is HKDF-SHA256 with ikm = seed and salt = the 22 ASCII bytes of
// sid (05 §2, E05-12).
func expand(seed []byte, sid, info string, n int) ([]byte, error) {
	return hkdf.Key(sha256.New, seed, []byte(sid), info, n)
}

// key returns the AEAD key of dir for seq: the base key in generation 0,
// else the key derived with info "sage-session-rekey-v1" || dir ||
// be64(g), g = seq / R (05 §5). It is derived on demand, so records across
// a generation boundary open in any order.
func (s *state) key(dir direction, base secret.Bytes, seq uint64) ([]byte, error) {
	g := seq / RekeyInterval
	if g == 0 {
		var k []byte
		err := base.Use(func(b []byte) error {
			k = append(k, b...)
			return nil
		})
		return k, err
	}
	info := make([]byte, 0, len(infoRekey)+len(dir)+8)
	info = append(append(info, infoRekey...), dir...)
	info = binary.BigEndian.AppendUint64(info, g)
	var k []byte
	err := s.seed.Use(func(seed []byte) error {
		var err error
		k, err = expand(seed, s.sid, string(info), 32)
		return err
	})
	return k, err
}

// Seal encrypts plaintext as the next record of the outbound direction:
// be64(seq) || nonce || ChaCha20-Poly1305(key, nonce, plaintext,
// be64(seq) || aad), with a random nonce (05 §3). It fails once the session
// has ended (ErrClosed, ErrExpired, ErrExhausted) and on the responder's
// side before the session is confirmed (ErrUnconfirmed).
func (s *Session) Seal(plaintext, aad []byte) ([]byte, error) {
	if s == nil || s.st == nil {
		return nil, ErrNoSession
	}
	return s.st.seal(plaintext, aad)
}

func (s *state) seal(plaintext, aad []byte) ([]byte, error) {
	now, clockErr := clock.Read(s.cfg.Clock) // outside mu: a slow clock must not hold up Close or the timer
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.live(now, clockErr); err != nil {
		return nil, err
	}
	switch {
	case s.unconfirmed:
		return nil, ErrUnconfirmed
	case len(aad) > s.cfg.Limits.MaxAADBytes:
		return nil, ErrAAD
	case int64(len(plaintext))+MinRecordBytes > s.cfg.Limits.MaxRecordBytes:
		return nil, ErrPlaintext
	}
	seq := s.next
	key, err := s.key(s.out, s.outKey, seq)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, headerSize, headerSize+len(plaintext)+tagSize)
	binary.BigEndian.PutUint64(out, seq)
	if _, err := io.ReadFull(rand.Reader, out[seqSize:headerSize]); err != nil {
		return nil, ErrRandom
	}
	out = aead.Seal(out, out[seqSize:headerSize], plaintext, recordAAD(out[:seqSize], aad))
	s.next++
	if s.next == lastSeq {
		s.end(ErrExhausted)
	}
	s.count(now)
	return out, nil
}

// Open opens a record of the inbound direction. In order it rejects a record
// shorter than 36 bytes before any AEAD operation (E05-07), a record over
// MaxRecordBytes or AAD over MaxAADBytes (E05-08), seq = 2^64 - 1 (E05-09),
// a seq the replay window holds as stale or already seen (E05-11), and a
// record that does not open; the window moves only after the AEAD opens.
// Those are *core.Rejection values, as is a clock that fails.
//
// Once the session has ended, errors.Is reports ErrClosed, ErrExpired or
// ErrExhausted. Every error of Open is a core.ErrAuthentication and prints
// only its generic text, so a host that echoes it to the peer does not
// reveal the state of the session (00 §7.5).
func (s *Session) Open(record, aad []byte) ([]byte, error) {
	if s == nil || s.st == nil {
		return nil, refusal{ErrNoSession}
	}
	return s.st.open(record, aad)
}

func (s *state) open(record, aad []byte) ([]byte, error) {
	now, clockErr := clock.Read(s.cfg.Clock) // outside mu, as in seal
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.live(now, clockErr); err != nil {
		if clockErr != nil && s.ended == nil {
			return nil, reject(obs.ReasonClock, "the clock failed")
		}
		return nil, refusal{err}
	}
	switch {
	case int64(len(record)) > s.cfg.Limits.MaxRecordBytes:
		return nil, reject(obs.ReasonTooLarge, "record exceeds its limit")
	case len(aad) > s.cfg.Limits.MaxAADBytes:
		return nil, reject(obs.ReasonTooLarge, "AAD exceeds its limit")
	case len(record) < MinRecordBytes:
		return nil, reject(obs.ReasonMalformed, "record shorter than 36 bytes")
	}
	seq := binary.BigEndian.Uint64(record[:seqSize])
	if seq == lastSeq {
		return nil, reject(obs.ReasonMalformed, "seq 2^64 - 1")
	}
	if err := s.window.check(seq); err != nil {
		return nil, err
	}
	key, err := s.key(s.in, s.inKey, seq)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	plaintext, err := openRecord(aead, record, aad)
	if err != nil {
		return nil, reject(obs.ReasonSignature, "record does not open")
	}
	s.window.mark(seq)
	s.unconfirmed = false
	s.count(now)
	return plaintext, nil
}

// refusal is an inbound failure that no reason of obs describes: the session
// has ended. It prints the generic text and unwraps to its cause.
type refusal struct{ cause error }

func (refusal) Error() string     { return core.AuthenticationFailedText }
func (r refusal) Unwrap() []error { return []error{core.ErrAuthentication, r.cause} }

func openRecord(aead cipher.AEAD, record, aad []byte) ([]byte, error) {
	return aead.Open(nil, record[seqSize:headerSize], record[headerSize:], recordAAD(record[:seqSize], aad))
}

func recordAAD(seq, aad []byte) []byte {
	return append(append(make([]byte, 0, seqSize+len(aad)), seq...), aad...)
}

// replayWindow is the window of 05 §4 for one receive direction: top is the
// highest accepted seq, and bit i of seen marks top - i as accepted.
type replayWindow struct {
	any  bool
	top  uint64
	seen [Window / 64]uint64
}

// check rejects a seq at or below top - 1024 (stale) and a seq already
// marked (replay).
func (w *replayWindow) check(seq uint64) error {
	if !w.any || seq > w.top {
		return nil
	}
	d := w.top - seq
	if d >= Window {
		return reject(obs.ReasonReplay, "seq is older than the replay window")
	}
	if w.seen[d/64]&(1<<(d%64)) != 0 {
		return reject(obs.ReasonReplay, "seq already accepted")
	}
	return nil
}

// mark records seq as accepted, moving top when seq is above it.
func (w *replayWindow) mark(seq uint64) {
	if !w.any {
		w.any, w.top = true, seq
		w.seen = [Window / 64]uint64{}
		w.seen[0] = 1
		return
	}
	if seq > w.top {
		w.shift(seq - w.top)
		w.top = seq
	}
	d := w.top - seq
	w.seen[d/64] |= 1 << (d % 64)
}

// shift moves every mark n places towards the old end.
func (w *replayWindow) shift(n uint64) {
	if n >= Window {
		w.seen = [Window / 64]uint64{}
		return
	}
	words, bits := int(n/64), n%64
	var out [Window / 64]uint64
	for i := len(w.seen) - 1; i >= 0; i-- {
		j := i + words
		if j >= len(out) {
			continue
		}
		out[j] |= w.seen[i] << bits // #nosec G602 -- 0 <= j < len(out), see above
		if bits != 0 && j+1 < len(out) {
			out[j+1] |= w.seen[i] >> (64 - bits) // #nosec G602 -- j+1 < len(out)
		}
	}
	w.seen = out
}

func reject(reason obs.Reason, detail string) error {
	return core.Reject(reason, obs.Known(detail))
}
