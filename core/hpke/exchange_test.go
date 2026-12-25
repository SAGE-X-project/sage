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
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"time"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/internal/peercap"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/core/session"
	"github.com/sage-x-project/sage/core/wire"
)

func (w *world) initiatorConfig() InitiatorConfig {
	return InitiatorConfig{Clock: w.clock, Settings: w.settings, Resolver: w.registry, Self: parseDID(w.t, aliceDID),
		Key: w.alice.Public(), Lifetime: session.DefaultLifetime()}
}

func (w *world) initiator(change ...func(*InitiatorConfig)) *Initiator {
	w.t.Helper()
	c := w.initiatorConfig()
	for _, f := range change {
		f(&c)
	}
	i, err := NewInitiator(c)
	if err != nil {
		w.t.Fatal(err)
	}
	return i
}

// exchange is a handshake that alice has started with bob, up to the request
// that bob's transport has verified.
type exchange struct {
	w       *world
	msg     wire.Message
	pending *Pending
	sent    wire.SignedMessage
	request wire.VerifiedMessage
	init    map[string]string
}

func (w *world) wireVerifier(self string) *wire.Verifier {
	w.t.Helper()
	at, _ := w.clock.Now()
	w.clock.Set(at.Add(-time.Hour))
	store := w.newStore()
	w.clock.Set(at)
	v, err := wire.NewVerifier(w.clock, w.settings, store, w.registry, parseDID(w.t, self))
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

func (w *world) wireSigner(d string, k crypto.Signer) *wire.Signer {
	w.t.Helper()
	s, err := wire.NewSigner(parseDID(w.t, d), k)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

func (w *world) start(i *Initiator) *exchange {
	w.t.Helper()
	msg, pending, err := i.Start(w.t.Context(), parseDID(w.t, bobDID))
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(pending.Close)
	return w.send(msg, pending, aliceDID, bobDID)
}

func (w *world) send(msg wire.Message, pending *Pending, from, to string) *exchange {
	w.t.Helper()
	x := &exchange{w: w, msg: msg, pending: pending}
	p, err := wire.NewParams(w.clock)
	if err != nil {
		w.t.Fatal(err)
	}
	if x.sent, err = w.wireSigner(from, w.alice).SignMessage(w.t.Context(), msg, p); err != nil {
		w.t.Fatal(err)
	}
	if x.request, err = w.wireVerifier(to).VerifyMessage(w.t.Context(), x.sent.Bytes()); err != nil {
		w.t.Fatal(err)
	}
	if err := json.Unmarshal(msg.Payload, &x.init); err != nil {
		w.t.Fatal(err)
	}
	return x
}

// answer carries r to alice as the signed WireResponse of the agent d.
func (x *exchange) answer(d, requester string, r wire.Response) wire.VerifiedResponse {
	x.w.t.Helper()
	now, _ := x.w.clock.Now()
	resp, err := x.w.wireSigner(d, x.w.bob).SignResponse(x.w.t.Context(), x.request, r, now)
	if err != nil {
		x.w.t.Fatal(err)
	}
	v, err := x.w.wireVerifier(requester).VerifyResponse(x.w.t.Context(), x.sent, resp.Bytes())
	if err != nil {
		x.w.t.Fatal(err)
	}
	x.w.registry.mu.Lock()
	x.w.registry.calls = 0
	x.w.registry.mu.Unlock()
	return v
}

func success(data []byte) wire.Response { return wire.Response{Outcome: wire.Success, Data: data} }

func (x *exchange) finish(data []byte) (*Session, error) {
	x.w.t.Helper()
	return x.pending.Finish(x.w.t.Context(), x.answer(bobDID, aliceDID, wire.Response{Outcome: wire.Success, TaskID: Task, Data: data}))
}

// reply is a response that the test makes with the formulas of 04 and none of
// the code under test. A test changes one thing of it; the ackTag and sigB64
// are made for what it changed, so that no other rule refuses the response.
type reply struct {
	kid    string
	ephS   []byte                  // instead of a new key
	member func(map[string]string) // before the signature
	signed func(map[string]string) // after it
	raw    func([]byte) []byte
	key    crypto.Signer

	seed []byte // set by data
}

func (x *exchange) data(r *reply) []byte {
	t := x.w.t
	t.Helper()
	static, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{3}, 32)) // world.kem
	if err != nil {
		t.Fatal(err)
	}
	kem, err := hpke.NewDHKEMPrivateKey(static)
	if err != nil {
		t.Fatal(err)
	}
	m, ctx := x.init, x.msg.ContextID
	rec, err := hpke.NewRecipient(unb64(t, m["enc"]), kem, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(info(ctx, aliceDID, bobDID)))
	if err != nil {
		t.Fatal(err)
	}
	exporter, err := rec.Export(exportContext(ctx), 32)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ephC, err := ecdh.X25519().NewPublicKey(unb64(t, m["ephC"]))
	if err != nil {
		t.Fatal(err)
	}
	ephS := private.PublicKey().Bytes()
	shared, err := private.ECDH(ephC)
	if err != nil {
		t.Fatal(err)
	}
	if r.ephS != nil {
		ephS, shared = r.ephS, make([]byte, 32) // what a low-order point gives
	}
	if r.seed, err = hkdf.Key(sha256.New, slices.Concat(exporter, shared), []byte(exportContext(ctx)), "SAGE-HPKE+E2E-Combiner", 32); err != nil {
		t.Fatal(err)
	}
	z := []byte{0}
	th := sha256.Sum256(slices.Concat(z, []byte(m["info"]), z, []byte(m["exportCtx"]), z, unb64(t, m["enc"]), z, unb64(t, m["ephC"]),
		z, ephS, z, []byte(m["initDid"]), z, []byte(m["respDid"])))
	tag := mac(mac(r.seed, []byte("SAGE-ack-key-v1"), []byte{0, 0, 0, 1}), []byte("SAGE-ack-msg|v1|"), framed(ctx), framed(m["nonce"]), framed(r.kid), th[:])
	infoHash, ctxHash := sha256.Sum256([]byte(m["info"])), sha256.Sum256([]byte(m["exportCtx"]))
	env := map[string]string{
		"v": "v1", "task": "hpke/complete@v1", "ctx": ctx, "kid": r.kid, "did": bobDID, "ephS": b64(ephS), "ackTagB64": b64(tag),
		"ts": "2026-09-05T12:00:00.000000000Z", "infoHash": b64(infoHash[:]), "exportCtxHash": b64(ctxHash[:]), "enc": m["enc"], "ephC": m["ephC"],
	}
	if r.member != nil {
		r.member(env)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	input, err := jcs.Canonicalize(raw, jcs.SignedLimits())
	if err != nil {
		t.Fatal(err)
	}
	key := x.w.bob
	if r.key != nil {
		key = r.key
	}
	sig, err := key.Sign(t.Context(), crypto.PurposeHPKEResponse, input)
	if err != nil {
		t.Fatal(err)
	}
	env["sigB64"] = b64(sig.Bytes())
	if r.signed != nil {
		r.signed(env)
	}
	if raw, err = json.Marshal(env); err != nil {
		t.Fatal(err)
	}
	if r.raw != nil {
		raw = r.raw(raw)
	}
	return raw
}

func (x *exchange) erased() bool {
	p := *x.pending.p
	return p.exporter.Destroyed() && p.private.Destroyed()
}

// answered finishes x with a correct response, signed with key if it is set.
func (x *exchange) answered(key crypto.Signer) (*Session, error) {
	x.w.t.Helper()
	return x.finish(x.data(&reply{kid: "k", key: key}))
}

// responderOf returns the session of the responder for seed.
func (w *world) responderOf(seed []byte) *session.Session {
	w.t.Helper()
	s, err := session.NewPeer(peercap.Grant(), secret.From(seed), false, session.DefaultConfig(w.clock))
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(s.Close)
	return s
}
