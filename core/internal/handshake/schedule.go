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

// Package handshake is the part of 04-hpke.md that is only bytes and keys: the
// strings that both agents build, the key schedule, and the two JSON objects.
// It reads no clock, resolves nothing and keeps nothing; package hpke does
// that. It is internal because its functions take and return the secrets of a
// handshake, which a host must never handle, while the vector suites need them
// with fixed keys.
//
// A function that takes a secret of one use erases it, whether it succeeds or
// not (00 §7.3 item 3); its caller erases what it returns. crypto/ecdh,
// crypto/hpke and crypto/hmac keep copies that the core cannot overwrite; they
// are dropped with the call that made them.
package handshake

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
)

// Task is the task_id of an init and the task of a response (04 §6).
const Task = "hpke/complete@v1"

const (
	suite    = "hpke-base+x25519+hkdf-sha256"
	combiner = "e2e-x25519-hkdf-v1"
	// maxContextID is the length of the longest ctxID (04 §2, E04-05).
	maxContextID = 128
)

// Names are the values that both agents put into info, exportCtx and the
// transcript. The DIDs are the texts of the init, not their canonical form
// (06 §2).
type Names struct{ ContextID, InitDID, RespDID string }

// Info returns the HPKE info of 04 §2.
func (n Names) Info() string {
	return "sage/hpke-info|v1|suite=" + suite + "|combiner=" + combiner + "|ctx=" + n.ContextID + "|init=" + n.InitDID + "|resp=" + n.RespDID
}

// ExportContext returns the HPKE export context of 04 §2, which is also the
// salt of the combiner.
func (n Names) ExportContext() string {
	return "sage/hpke-export|v1|suite=" + suite + "|combiner=" + combiner + "|ctx=" + n.ContextID
}

// ValidContextID reports whether s is a ctxID: 1 to 128 characters of ALPHA,
// DIGIT, "-", "_" and ".". Info joins its parts with "|", so another character
// could make two different handshakes have the same info (E04-05).
func ValidContextID(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return s != "" && len(s) <= maxContextID
}

// Agree returns the seed of 04 §3 from the exporter, the ephemeral private key
// of this agent and the ephemeral public key of the other, and erases the
// exporter and the private key.
func Agree(exporter, private secret.Bytes, peer [32]byte, n Names) (secret.Bytes, error) {
	shared, err := SharedSecret(private, peer)
	if err != nil {
		exporter.Destroy()
		return secret.Bytes{}, err
	}
	return Seed(exporter, shared, n)
}

// Seed is the combiner of 04 §3: both secrets go into the seed, so neither one
// alone gives a key. It fails when one of them is missing, and erases both.
func Seed(exporter, ssE2E secret.Bytes, n Names) (secret.Bytes, error) {
	defer exporter.Destroy()
	defer ssE2E.Destroy()
	ikm := make([]byte, 0, 2*32) // its full size at once: a slice that grows leaves copies
	defer func() { clear(ikm) }()
	for _, s := range []secret.Bytes{exporter, ssE2E} {
		if s.Len() != 32 {
			return secret.Bytes{}, reject(obs.ReasonSignature, "a handshake secret is missing")
		}
		if err := s.Use(func(b []byte) error { ikm = append(ikm, b...); return nil }); err != nil {
			return secret.Bytes{}, err
		}
	}
	prk, err := hkdf.Extract(sha256.New, ikm, []byte(n.ExportContext()))
	if err != nil {
		return secret.Bytes{}, err
	}
	defer clear(prk)
	seed, err := hkdf.Expand(sha256.New, prk, "SAGE-HPKE+E2E-Combiner", 32)
	if err != nil {
		return secret.Bytes{}, err
	}
	defer clear(seed)
	return secret.From(seed), nil
}

// Expand is the counter-mode expansion of 04 §4, HMAC-SHA256(key, label ||
// be32(counter)) from counter 1. It is not the HKDF of the session layer.
func Expand(key []byte, label string, n int) []byte {
	out := make([]byte, 0, n+sha256.Size)
	for counter := uint32(1); len(out) < n; counter++ {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(label))
		h.Write(binary.BigEndian.AppendUint32(nil, counter))
		out = h.Sum(out)
	}
	return out[:n]
}

// Transcript is everything that the ackTag binds (04 §5).
type Transcript struct {
	Names
	Nonce, KeyID    string
	Enc, EphC, EphS [32]byte // the raw keys, not their base64 (E04-16)
}

// AckTag returns the tag that proves to the initiator that the responder has
// the same seed (04 §5).
func (t Transcript) AckTag(seed secret.Bytes) (tag [32]byte, err error) {
	th := sha256.New()
	for _, b := range [][]byte{[]byte(t.Info()), []byte(t.ExportContext()), t.Enc[:], t.EphC[:], t.EphS[:], []byte(t.InitDID), []byte(t.RespDID)} {
		th.Write([]byte{0})
		th.Write(b)
	}
	err = seed.Use(func(b []byte) error {
		key := Expand(b, "SAGE-ack-key-v1", 32)
		defer clear(key)
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("SAGE-ack-msg|v1|"))
		for _, s := range []string{t.ContextID, t.Nonce, t.KeyID} { // len16 of 00 §2; none is over 128 bytes
			mac.Write(binary.BigEndian.AppendUint16(nil, uint16(len(s))))
			mac.Write([]byte(s))
		}
		mac.Write(th.Sum(nil))
		mac.Sum(tag[:0])
		return nil
	})
	return tag, err
}

// NewUUID returns a random UUID (version 4) in its canonical lower-case form.
func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails: crypto/rand ends the process instead
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func reject(reason obs.Reason, detail string) error {
	return core.Reject(reason, obs.Known(detail))
}
