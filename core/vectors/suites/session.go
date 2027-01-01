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

package suites

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/internal/peercap"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/core/session"
	"github.com/sage-x-project/sage/core/vectors"
)

// sessionDescription is the description of the session suite file,
// unchanged from draft.1.
const sessionDescription = "Session layer: seed and id derivation, ChaCha20-Poly1305 with the wire format seq(8, big-endian) || nonce(12) || ciphertext, AAD = seq || caller AAD, 1024-entry replay window, key rotation every RekeyInterval messages (HKDF info \"sage-session-rekey-v1\" || direction || be64(generation)). Nonces are random, so ciphertext vectors are verify-only: the check decrypts them with a fresh session built from the same seed."

// The published session inputs.
const (
	sessCtx    = "ctx-7d2f0c1e-4b8a-4f5e-9c3d-1a2b3c4d5e6f"
	sessEphA   = "af050e4773e1617586f1e07f7556c769863e14531c1948c3b55ee64a575d7c98"
	sessEphB   = "89a26d9b344558ee06fde0efa430ffefc961980cbd547234df1a7d95fdb99a0e"
	sessSecret = "d64d6cac9a6ff4de309891d78f08135531917fecb4fbc84e5dd5a630b2f95aa5"
	// sessHPKESeed is the seed of the published hpke/combine-secrets vector.
	sessHPKESeed = "9cd088d0a498d8b4273ce5b9dfa10f7f5e7ba39a57a9020b5aa601b02e4fe939"
	// sessLocalSeed is the 05 §1.2 seed of the published session inputs.
	sessLocalSeed = "d2e14f1d46fe6caee00e70f816f0607ff617920ba987374fff4738f7d7241887"
)

// newPeer creates a peer session for the vector checks, which hold the
// core's capability (D37). This package is exported, so it creates one only
// for the two seeds of the published vectors: a host cannot use the suite
// to run peer-session crypto on a seed of its own.
func newPeer(seed secret.Bytes, initiator bool) (*session.Session, error) {
	known := false
	_ = seed.Use(func(b []byte) error {
		h := hex.EncodeToString(b)
		known = h == sessHPKESeed || h == sessLocalSeed
		return nil
	})
	if !known {
		return nil, errors.New("the vector checks create peer sessions only for the published seeds")
	}
	return session.NewPeer(peercap.Grant(), seed, initiator, session.DefaultConfig(clock.System()))
}

// sessionSuite returns the session suite: the three published vectors and the
// errata §11 cases for 05 (E05-01 to E05-04, E05-07, E05-11). The records of
// the new cases are built here, independently of core/session, from the key
// schedule of 05 §2 with fixed nonces, and opened by core/session.
func sessionSuite() (vectors.Suite, error) {
	b, err := newSessionBuilder(sessHPKESeed)
	if err != nil {
		return vectors.Suite{}, err
	}
	published := map[string]any{
		"context_id": sessCtx, "eph_a": sessEphA, "eph_b": sessEphB,
		"label": session.Label, "shared_secret": sessSecret,
	}
	with := func(extra map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range published {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	c2s := func(seq uint64, plaintext, aad string) string { return b.record(b.c2s, "c2s", seq, plaintext, aad) }
	cases := []vectors.Case{
		{
			Name: "seed-and-id", Mode: vectors.ModeDeterministic,
			Description: "seed = HKDF-Extract(SHA-256, sharedSecret, salt = SHA256(label || ctx || lo || hi)) with (lo, hi) the byte-sorted ephemeral keys; id = base64url-raw(SHA256(label || seed)[:16]).",
			Input:       published, Produce: produceSeedAndID,
		},
		{
			Name: "encrypt-decrypt", Mode: vectors.ModeVerify,
			Description: "Encrypt/Decrypt with the shared (non-directional) key at seq 0 and, after 256 messages, at seq 256 (generation 1, rotated key). The check builds a receiver from the same seed and id and decrypts both records in order.",
			Input:       with(map[string]any{"plaintext": "hello from agent A", "rekey_interval": rekeyIntervalPublished}),
			Produce:     produceEncryptDecrypt, Verify: verifyEncryptDecrypt,
		},
		{
			Name: "directional-with-aad", Mode: vectors.ModeVerify,
			Description: "EncryptOutbound/DecryptInbound with directional keys (initiator sends on c2s) and EncryptWithAAD/DecryptWithAAD binding caller AAD after the seq header.",
			Input:       with(map[string]any{"plaintext": "hello from agent B", "rekey_interval": 0}),
			Produce:     produceDirectional, Verify: verifyDirectional,
		},
		{
			Name: "handshake-seed-and-id", Mode: vectors.ModeDeterministic,
			Description: "E05-01 §1.1: the seed of hpke/combine-secrets used as is; sid = base64url-raw(SHA-256(\"sage/hpke+e2e v1\" || seed)[0:16]) and the directional keys (HKDF-SHA256, salt = the 22 ASCII bytes of sid, info sage-directional-keys-v1). The c2s record opens for the responder and the s2c record for the initiator.",
			Input: map[string]any{"seed": sessHPKESeed,
				"c2s_record": c2s(0, "hello", ""), "s2c_record": b.record(b.s2c, "s2c", 0, "hello", "")},
			Produce: produceHandshakeSeed,
		},
		{
			Name: "directional-s2c", Mode: vectors.ModeDeterministic,
			Description: "05 §2: a responder-to-initiator record (s2c key, seq 0) opens for the initiator.",
			Input:       map[string]any{"seed": sessHPKESeed, "receiver": "initiator", "record": b.record(b.s2c, "s2c", 0, "from responder", "")},
			Produce:     produceOpen,
		},
		{
			Name: "generation-boundary-out-of-order", Mode: vectors.ModeDeterministic,
			Description: "05 §5: seq 256 (generation 1, rekeyed key) opens before seq 255 (generation 0); each record's key is derived from its seq.",
			Input: map[string]any{"seed": sessHPKESeed, "receiver": "responder",
				"prior": []any{c2s(256, "seq 256", "")}, "record": c2s(255, "seq 255", "")},
			Produce: produceOpen,
		},
	}
	base := c2s(0, "payload", "aad:message-1")
	raw, err := hex.DecodeString(base)
	if err != nil {
		return vectors.Suite{}, err
	}
	flip := func(i int) string {
		x := append([]byte(nil), raw...)
		if i < 0 {
			i += len(x)
		}
		x[i] ^= 1
		return hex.EncodeToString(x)
	}
	shared := b.record(b.shared, "single", 0, "payload", "")
	const (
		measured = "rejected when the length of the record is checked (05 §3)"
		opened   = "rejected when the AEAD tag of the record is checked (05 §3)"
		windowed = "rejected when the replay window is checked (05 §4)"
	)
	for _, r := range []struct {
		name, desc, stage string
		in                map[string]any
		reason            obs.Reason
	}{
		{"record-35-bytes", "E05-07: a valid c2s record truncated to 35 bytes, rejected before any AEAD operation", measured,
			map[string]any{"seed": sessHPKESeed, "receiver": "responder", "record": base[:70], "aad": "aad:message-1"}, obs.ReasonMalformed},
		{"tag-bitflip", "05 §3: the last tag bit of a valid c2s record flipped", opened,
			map[string]any{"seed": sessHPKESeed, "receiver": "responder", "record": flip(-1), "aad": "aad:message-1"}, obs.ReasonSignature},
		{"seq-header-changed", "05 §3: the seq header of a valid c2s record changed from 0 to 1 (it is authenticated as AAD)", opened,
			map[string]any{"seed": sessHPKESeed, "receiver": "responder", "record": flip(7), "aad": "aad:message-1"}, obs.ReasonSignature},
		{"aad-changed", "05 §3: a valid c2s record opened with the caller AAD aad:message-2 instead of aad:message-1", opened,
			map[string]any{"seed": sessHPKESeed, "receiver": "responder", "record": base, "aad": "aad:message-2"}, obs.ReasonSignature},
		{"replayed-seq", "E05-11: a valid c2s record opened again after it was accepted (prior)", windowed,
			map[string]any{"seed": sessHPKESeed, "receiver": "responder", "prior": []any{base}, "record": base, "aad": "aad:message-1"}, obs.ReasonReplay},
		{"stale-seq", "E05-11: after seq 1024 was accepted (prior), a valid record at seq 0 = top - 1024 is stale", windowed,
			map[string]any{"seed": sessHPKESeed, "receiver": "responder", "prior": []any{c2s(1024, "top", "")}, "record": c2s(0, "old", "")}, obs.ReasonReplay},
		{"reflected-record", "E05-04: a valid c2s record presented to its own sender, the initiator, as an inbound (s2c) record", opened,
			map[string]any{"seed": sessHPKESeed, "receiver": "initiator", "record": base, "aad": "aad:message-1"}, obs.ReasonSignature},
		{"shared-key-on-peer-session", "E05-04: a record under the shared key (direction single) presented to a directional session", opened,
			map[string]any{"seed": sessHPKESeed, "receiver": "responder", "record": shared}, obs.ReasonSignature},
	} {
		cases = append(cases, vectors.Case{
			Name: r.name, Mode: vectors.ModeReject,
			Description: r.desc + "; the seed is that of hpke/combine-secrets; " + r.stage + ".",
			Input:       r.in, Reject: rejectOpen, Reason: r.reason,
		})
	}
	cases = append(cases, vectors.Case{
		Name: "empty-label", Mode: vectors.ModeReject,
		Description: "E05-02: the seed of 05 §1.2 with the label \"\"; an empty label is rejected and there is no default; rejected when the seed is derived (05 §1.2).",
		Input:       map[string]any{"context_id": sessCtx, "eph_a": sessEphA, "eph_b": sessEphB, "label": "", "shared_secret": sessSecret},
		Reject: func(in map[string]any) error {
			_, err := produceSeedAndID(in)
			return err
		},
		Reason: obs.ReasonParameters,
	})
	return vectors.Suite{Name: "session", Description: sessionDescription, Cases: cases}, nil
}

// rekeyIntervalPublished is the rekey_interval of the published
// encrypt-decrypt input; 05 §5 fixes R = 256.
const rekeyIntervalPublished = session.RekeyInterval

// sessionBuilder derives the keys of 05 §2 for a seed on its own.
type sessionBuilder struct {
	seed, sid        []byte
	c2s, s2c, shared []byte
	c2sSign, s2cSign []byte
	sharedSign       []byte
}

func newSessionBuilder(seedHex string) (*sessionBuilder, error) {
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte(session.Label), seed...))
	sid := []byte(base64.RawURLEncoding.EncodeToString(sum[:16]))
	dir, err := hkdf.Key(sha256.New, seed, sid, "sage-directional-keys-v1", 128)
	if err != nil {
		return nil, err
	}
	sh, err := hkdf.Key(sha256.New, seed, sid, "sage-session-keys-v1", 64)
	if err != nil {
		return nil, err
	}
	return &sessionBuilder{seed: seed, sid: sid, c2s: dir[0:32], c2sSign: dir[32:64], s2c: dir[64:96], s2cSign: dir[96:128],
		shared: sh[:32], sharedSign: sh[32:]}, nil
}

// record builds be64(seq) || nonce || AEAD(key_g, nonce, plaintext, be64(seq)
// || aad) with key_g the base key or, for seq >= 256, the rekeyed key of
// 05 §5, and a nonce fixed from its inputs so the suite file is
// reproducible.
func (b *sessionBuilder) record(base []byte, dir string, seq uint64, plaintext, aad string) string {
	key := base
	if g := seq / session.RekeyInterval; g > 0 {
		info := binary.BigEndian.AppendUint64([]byte("sage-session-rekey-v1"+dir), g)
		k, err := hkdf.Key(sha256.New, b.seed, b.sid, string(info), 32)
		if err != nil {
			return ""
		}
		key = k
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return ""
	}
	header := binary.BigEndian.AppendUint64(nil, seq)
	// The nonce is fixed from the direction, seq, plaintext and AAD, so the
	// file is reproducible and no two vector records share a nonce.
	n := sha256.Sum256([]byte("sage-vectors/session/nonce/" + dir + "/" + string(header) + "/" + plaintext + "/" + aad))
	out := append(header, n[:chacha20poly1305.NonceSize]...)
	out = aead.Seal(out, n[:chacha20poly1305.NonceSize], []byte(plaintext), append(append([]byte(nil), header...), aad...))
	return hex.EncodeToString(out)
}

func seedOf(in map[string]any) (secret.Bytes, error) {
	b, err := hexField(in, "seed")
	if err != nil {
		return secret.Bytes{}, err
	}
	return secret.From(b), nil
}

// receiverOf returns the session named by receiver: the initiator or the
// responder of a peer session for the seed.
func receiverOf(in map[string]any, seed secret.Bytes) (*session.Session, error) {
	switch in["receiver"] {
	case "initiator":
		return newPeer(seed, true)
	case "responder":
		return newPeer(seed, false)
	}
	return nil, errors.New("receiver must be initiator or responder")
}

// openInput opens the records of prior, each of which must open, then
// record, all with the caller AAD aad (a string, empty when absent), on the
// receiver's session.
func openInput(in map[string]any) ([]byte, error) {
	seed, err := seedOf(in)
	if err != nil {
		return nil, err
	}
	s, err := receiverOf(in, seed)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	aad := ""
	if v, ok := in["aad"]; ok {
		if aad, ok = v.(string); !ok {
			return nil, errors.New("aad must be a string")
		}
	}
	if v, ok := in["prior"]; ok {
		list, ok := v.([]any)
		if !ok {
			return nil, errors.New("prior must be a list")
		}
		for i, x := range list {
			h, ok := x.(string)
			if !ok {
				return nil, errors.New("prior records must be hex strings")
			}
			rec, err := hex.DecodeString(h)
			if err != nil {
				return nil, err
			}
			if _, err := s.Open(rec, []byte(aad)); err != nil {
				return nil, fmt.Errorf("prior record %d did not open: %s", i, detail(err))
			}
		}
	}
	rec, err := hexField(in, "record")
	if err != nil {
		return nil, err
	}
	return s.Open(rec, []byte(aad))
}

func produceOpen(in map[string]any) (map[string]any, error) {
	p, err := openInput(in)
	if err != nil {
		return nil, err
	}
	return map[string]any{"plaintext": string(p)}, nil
}

func rejectOpen(in map[string]any) error {
	_, err := openInput(in)
	return err
}

func localSeed(in map[string]any) (secret.Bytes, string, error) {
	ss, err := hexField(in, "shared_secret")
	if err != nil {
		return secret.Bytes{}, "", err
	}
	a, err := hexField(in, "eph_a")
	if err != nil {
		return secret.Bytes{}, "", err
	}
	b, err := hexField(in, "eph_b")
	if err != nil {
		return secret.Bytes{}, "", err
	}
	ctx, ok1 := in["context_id"].(string)
	label, ok2 := in["label"].(string)
	if !ok1 || !ok2 {
		return secret.Bytes{}, "", errors.New("context_id and label must be strings")
	}
	return session.DeriveSeed(secret.From(ss), ctx, a, b, label)
}

func produceSeedAndID(in map[string]any) (map[string]any, error) {
	seed, sid, err := localSeed(in)
	if err != nil {
		return nil, err
	}
	var h string
	_ = seed.Use(func(b []byte) error {
		h = hex.EncodeToString(b)
		return nil
	})
	return map[string]any{"seed": h, "session_id": sid}, nil
}

func produceEncryptDecrypt(in map[string]any) (map[string]any, error) {
	seed, _, err := localSeed(in)
	if err != nil {
		return nil, err
	}
	plaintext, _ := in["plaintext"].(string)
	s, err := session.NewLocal(seed, session.Label, session.DefaultConfig(clock.System()))
	if err != nil {
		return nil, err
	}
	defer s.Close()
	var seq0, seq256 []byte
	for i := 0; i <= session.RekeyInterval; i++ {
		rec, err := s.Seal([]byte(plaintext), nil)
		if err != nil {
			return nil, err
		}
		switch i {
		case 0:
			seq0 = rec
		case session.RekeyInterval:
			seq256 = rec
		}
	}
	return map[string]any{"seq0": hex.EncodeToString(seq0), "seq0_header": hex.EncodeToString(seq0[:20]),
		"seq256": hex.EncodeToString(seq256), "seq256_seq": session.RekeyInterval}, nil
}

// verifyEncryptDecrypt opens both records with a local session from the
// same seed (shared keys, rekeyed with "single", E05-03).
func verifyEncryptDecrypt(in, out map[string]any) error {
	seed, _, err := localSeed(in)
	if err != nil {
		return err
	}
	if r, err := integer(in["rekey_interval"]); err != nil || r != session.RekeyInterval {
		return errors.New("rekey_interval must be 256 (E05-06)")
	}
	plaintext, _ := in["plaintext"].(string)
	s, err := session.NewLocal(seed, session.Label, session.DefaultConfig(clock.System()))
	if err != nil {
		return err
	}
	defer s.Close()
	seq0, err := hexField(out, "seq0")
	if err != nil {
		return err
	}
	if h, _ := out["seq0_header"].(string); len(seq0) < 20 || h != hex.EncodeToString(seq0[:20]) {
		return errors.New("seq0_header is not the header of seq0")
	}
	for _, name := range []string{"seq0", "seq256"} {
		rec, err := hexField(out, name)
		if err != nil {
			return err
		}
		p, err := s.Open(rec, nil)
		if err != nil || string(p) != plaintext {
			return fmt.Errorf("%s does not open: %v", name, err)
		}
	}
	return nil
}

func produceDirectional(in map[string]any) (map[string]any, error) {
	seed, _, err := localSeed(in)
	if err != nil {
		return nil, err
	}
	plaintext, _ := in["plaintext"].(string)
	s, err := newPeer(seed, true)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	c2s, err := s.Seal([]byte(plaintext), nil)
	if err != nil {
		return nil, err
	}
	const aad = "aad:message-1"
	withAAD, err := s.Seal([]byte(plaintext), []byte(aad))
	if err != nil {
		return nil, err
	}
	return map[string]any{"aad": aad, "c2s": hex.EncodeToString(c2s), "with_aad": hex.EncodeToString(withAAD)}, nil
}

// verifyDirectional opens both c2s records with the responder of a peer
// session on the 05 §1.2 seed. rekey_interval 0 of the draft.1 input only
// affects seq 256 and later, which the vector does not reach (E05-06).
func verifyDirectional(in, out map[string]any) error {
	seed, _, err := localSeed(in)
	if err != nil {
		return err
	}
	plaintext, _ := in["plaintext"].(string)
	r, err := newPeer(seed, false)
	if err != nil {
		return err
	}
	defer r.Close()
	aad, _ := out["aad"].(string)
	for _, f := range []struct {
		name, aad string
	}{{"c2s", ""}, {"with_aad", aad}} {
		rec, err := hexField(out, f.name)
		if err != nil {
			return err
		}
		p, err := r.Open(rec, []byte(f.aad))
		if err != nil || string(p) != plaintext {
			return fmt.Errorf("%s does not open for the responder: %v", f.name, err)
		}
	}
	return nil
}

func produceHandshakeSeed(in map[string]any) (map[string]any, error) {
	seed, err := seedOf(in)
	if err != nil {
		return nil, err
	}
	b, err := newSessionBuilder(in["seed"].(string))
	if err != nil {
		return nil, err
	}
	out := map[string]any{"session_id": string(b.sid),
		"c2s_key": hex.EncodeToString(b.c2s), "c2s_sign": hex.EncodeToString(b.c2sSign),
		"s2c_key": hex.EncodeToString(b.s2c), "s2c_sign": hex.EncodeToString(b.s2cSign)}
	for _, r := range []struct {
		field     string
		initiator bool
	}{{"c2s_record", false}, {"s2c_record", true}} {
		s, err := newPeer(seed, r.initiator)
		if err != nil {
			return nil, err
		}
		defer s.Close()
		if s.ID() != string(b.sid) {
			return nil, errors.New("session id differs from the key schedule")
		}
		rec, err := hexField(in, r.field)
		if err != nil {
			return nil, err
		}
		if _, err := s.Open(rec, nil); err != nil {
			return nil, fmt.Errorf("%s does not open: %v", r.field, err)
		}
	}
	return out, nil
}
