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
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	stdhpke "crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/hpke"
	"github.com/sage-x-project/sage/core/internal/handshake"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/session"
	"github.com/sage-x-project/sage/core/vectors"
	"github.com/sage-x-project/sage/core/wire"
)

// hpkeInput is the handshake of the vectors: agent A with the key ephC of
// labelX25519A, agent B with the KEM key of labelX25519B and the key ephS of
// labelEphS.
func hpkeInput() map[string]any {
	return map[string]any{"context_id": hpkeCtx, "init_did": popDID, "resp_did": respDID, "nonce": hpkeNonce,
		"enc_label": labelHPKE + "enc-private", "eph_c_label": labelX25519A, "eph_s_label": labelEphS, "kem_label": labelX25519B}
}

const labelEphS = labelHPKE + "ephS-private"

// hpkeReply is a response envelope that the suite builds and signs on its own,
// without core/hpke and core/internal/handshake.
type hpkeReply map[string]string

// baseReply answers baseInit(hpkeCtx, popDID, respDID).
func baseReply() (hpkeReply, error) { return replyWithKid(hpkeKid) }

func replyWithKid(kid string) (hpkeReply, error) {
	private := labelECDH(labelEphS)
	shared, err := private.ECDH(labelECDH(labelX25519A).PublicKey())
	if err != nil {
		return nil, err
	}
	return replyWith(kid, private.PublicKey().Bytes(), shared)
}

// replyWith is baseReply with another kid, and with another ephS that gives
// shared as ssE2E. The ackTag is right for both.
func replyWith(kid string, ephS, shared []byte) (hpkeReply, error) {
	init := baseInit(hpkeCtx, popDID, respDID).members
	info, exportCtx := init["info"], init["exportCtx"]
	kem, err := stdhpke.NewDHKEMPrivateKey(labelECDH(labelX25519B))
	if err != nil {
		return nil, err
	}
	r, err := stdhpke.NewRecipient(unb64url(init["enc"]), kem, stdhpke.HKDFSHA256(), stdhpke.ChaCha20Poly1305(), []byte(info))
	if err != nil {
		return nil, err
	}
	exporter, err := r.Export(exportCtx, 32)
	if err != nil {
		return nil, err
	}
	seed, err := hkdf.Key(sha256.New, slices.Concat(exporter, shared), []byte(exportCtx), "SAGE-HPKE+E2E-Combiner", 32)
	if err != nil {
		return nil, err
	}
	mac := func(key []byte, msg ...[]byte) []byte {
		h := hmac.New(sha256.New, key)
		h.Write(slices.Concat(msg...))
		return h.Sum(nil)
	}
	framed := func(s string) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...) }
	z := []byte{0}
	th := sha256.Sum256(slices.Concat(z, []byte(info), z, []byte(exportCtx), z, unb64url(init["enc"]), z, unb64url(init["ephC"]), z, ephS,
		z, []byte(popDID), z, []byte(respDID)))
	tag := mac(mac(seed, []byte("SAGE-ack-key-v1"), []byte{0, 0, 0, 1}), []byte("SAGE-ack-msg|v1|"), framed(hpkeCtx), framed(hpkeNonce), framed(kid), th[:])
	infoHash, ctxHash := sha256.Sum256([]byte(info)), sha256.Sum256([]byte(exportCtx))
	return hpkeReply{"v": "v1", "task": hpkeTask, "ctx": hpkeCtx, "kid": kid, "did": respDID, "ephS": b64url(ephS), "ackTagB64": b64url(tag),
		"ts": initTime(0), "infoHash": b64url(infoHash[:]), "exportCtxHash": b64url(ctxHash[:]), "enc": init["enc"], "ephC": init["ephC"]}, nil
}

func labelECDH(label string) *ecdh.PrivateKey {
	k, err := ecdh.X25519().NewPrivateKey(labelSeed(label))
	if err != nil {
		return nil
	}
	return k
}

func (r hpkeReply) with(name, value string) hpkeReply {
	out := maps.Clone(r)
	out[name] = value
	return out
}

// text returns the JCS form of r: for these ASCII texts what encoding/json
// writes for a map.
func (r hpkeReply) text() string {
	b, err := json.Marshal(map[string]string(r))
	if err != nil {
		return ""
	}
	return string(b)
}

// signed returns r with the sigB64 of agent B's key over the other members.
func (r hpkeReply) signed() hpkeReply {
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(labelSeed(labelEd25519B)), []byte(r.text()))
	return r.with("sigB64", b64url(sig))
}

func hpkeMessages() []vectors.Case {
	in := hpkeInput()
	delete(in, "eph_s_label")
	in["key_label"], in["ts"], in["created"], in["wire_nonce"], in["id"] = labelEd25519A, initTime(0), wireCreated, wireNonce, "msg-hpke-1"
	resp := hpkeInput()
	resp["key_label"], resp["kid"], resp["ts"] = labelEd25519B, hpkeKid, initTime(0)
	return []vectors.Case{
		{
			Name: "init-object", Mode: vectors.ModeDeterministic,
			Description: "E04-04 (SN-1), E04-06: the init object with fixed keys, inside a WireMessage with fixed created and nonce, and the Ed25519 envelope signature over REQUEST_LABEL || JCS(envelope without signature). enc is the X25519 public key of enc_label: every public key is a valid enc. created is given in Unix seconds.",
			Input:       in, Produce: produceInitObject,
		},
		{
			Name: "response-envelope", Mode: vectors.ModeDeterministic,
			Description: "E04-08: the response to init-object, in JCS form, with the ackTag of 04 §5 and sigB64 (Ed25519) by the key of key_label over the other twelve members. The response is the data of a WireResponse.",
			Input:       resp, Produce: produceResponseEnvelope,
		},
	}
}

func hpkeResponseRejects() ([]vectors.Case, error) {
	good, err := baseReply()
	if err != nil {
		return nil, err
	}
	flip := func(s string) string {
		b := unb64url(s)
		b[0] ^= 1
		return b64url(b)
	}
	longKid, err := replyWithKid(strings.Repeat("k", 129))
	if err != nil {
		return nil, err
	}
	zeroShared, err := replyWith(hpkeKid, unb64url(lowOrderPoint), make([]byte, 32))
	if err != nil {
		return nil, err
	}
	other := sha256.Sum256([]byte("another info"))
	later := good.with("ts", initTime(time.Second)).signed()
	const (
		parsed    = "rejected when the response envelope is parsed (04 §6)"
		compared  = "rejected when the values in the response envelope are checked (04 §6)"
		signature = "rejected when sigB64 is verified (04 §6)"
		confirmed = "rejected when ackTag is compared (04 §6)"
	)
	var cases []vectors.Case
	add := func(name, desc, stage string, reason obs.Reason, r hpkeReply) {
		in := hpkeInput()
		delete(in, "eph_s_label")
		in["key_label"], in["response"] = labelEd25519B, r.text()
		cases = append(cases, vectors.Case{Name: name, Mode: vectors.ModeReject, Input: in, Reject: rejectReply, Reason: reason,
			Description: desc + "; " + stage + ". response is the response envelope as the initiator of response-envelope receives it."})
	}
	resigned := func(name, value string) hpkeReply { return good.with(name, value).signed() }
	add("resp-v2", "E04-09: v is \"v2\"; signed as it is", compared, obs.ReasonParameters, resigned("v", "v2"))
	add("resp-task", "E04-09: task is another one; signed as it is", compared, obs.ReasonParameters, resigned("task", "hpke/complete@v2"))
	add("resp-ctx", "E04-09: ctx is another context; signed as it is", compared, obs.ReasonParameters, resigned("ctx", "ctx-other"))
	add("resp-did", "E04-09: did is not the responder; signed as it is", compared, obs.ReasonPeerMismatch, resigned("did", "did:sage:ethereum:0x3333333333333333333333333333333333333333"))
	add("resp-enc-echo", "E04-09: enc is not that of the init; signed as it is", compared, obs.ReasonParameters, resigned("enc", flip(good["enc"])))
	add("resp-ephc-echo", "E04-09: ephC is not that of the init; signed as it is", compared, obs.ReasonParameters, resigned("ephC", flip(good["ephC"])))
	add("resp-infohash", "E04-09: infoHash is not that of info; signed as it is", compared, obs.ReasonParameters, resigned("infoHash", b64url(other[:])))
	add("resp-exportctxhash", "E04-09: exportCtxHash is not that of exportCtx; signed as it is", compared, obs.ReasonParameters, resigned("exportCtxHash", b64url(other[:])))
	add("resp-kid-129-characters", "E04-09: kid has 129 characters, and the ackTag is right for it; signed as it is", compared, obs.ReasonIdentifier, longKid.signed())
	add("resp-ephs-31-bytes", "E04-09: ephS decodes to 31 bytes; signed as it is", compared, obs.ReasonMalformed, resigned("ephS", b64url(labelSeed(labelEphS)[:31])))
	add("resp-ephs-low-order", "E04-10: ephS is a point of order 8, so ssE2E is all zero, and the ackTag is right for that; signed as it is", atSharedSecret, obs.ReasonSignature, zeroShared.signed())
	add("resp-unknown-member", "E04-09: a fourteenth member; signed as it is", parsed, obs.ReasonUnknownMember, resigned("alg", "ed25519"))
	add("resp-acktag-bitflip", "E04-09: one bit of ackTagB64 changed; signed as it is", confirmed, obs.ReasonSignature, resigned("ackTagB64", flip(good["ackTagB64"])))
	add("resp-sig-bad", "E04-09: sigB64 is a well-formed signature by the key of key_label, but over the same response with a ts one second later", signature, obs.ReasonSignature, good.with("sigB64", later["sigB64"]))
	return cases, nil
}

// inputHandshake is the handshake that the inputs of a vector describe, as the
// initiator knows it.
type inputHandshake struct {
	offer handshake.Offer
	in    map[string]any
}

func parseHandshake(in map[string]any) (h inputHandshake, err error) {
	h.in = in
	if h.offer.Names, err = namesOf(in); err != nil {
		return h, err
	}
	if h.offer.Responder, err = did.Parse(h.offer.RespDID); err != nil {
		return h, errors.New("resp_did does not parse")
	}
	if h.offer.Nonce, err = text(in, "nonce"); err != nil {
		return h, err
	}
	for name, to := range map[string]*[32]byte{"enc_label": &h.offer.Enc, "eph_c_label": &h.offer.EphC} {
		label, err := text(in, name)
		if err != nil {
			return h, err
		}
		if *to, err = handshake.EphemeralPublic(labelSecret(label)); err != nil {
			return h, err
		}
	}
	return h, nil
}

// complete finishes the handshake at the initiator with the response data. It
// returns the seed in hex, and creates no session.
func (h inputHandshake) complete(data []byte) (string, error) {
	kem, err := labelKEMKey(h.in, "kem_label")
	if err != nil {
		return "", err
	}
	label, err := text(h.in, "eph_c_label")
	if err != nil {
		return "", err
	}
	pub, err := labelKey(h.in)
	if err != nil {
		return "", err
	}
	exporter, err := handshake.Decapsulate(kem, h.offer.Enc, h.offer.Names) // the same as the initiator's
	if err != nil {
		return "", err
	}
	seed, _, err := h.offer.Complete(data, exporter, labelSecret(label), func() (crypto.PublicKey, error) { return pub, nil })
	if err != nil {
		return "", err
	}
	return revealed(seed), nil
}

func produceInitObject(in map[string]any) (map[string]any, error) {
	h, err := parseHandshake(in)
	if err != nil {
		return nil, err
	}
	f := map[string]string{}
	for _, name := range []string{"ts", "key_label", "wire_nonce", "id", "kem_label"} {
		if f[name], err = text(in, name); err != nil {
			return nil, err
		}
	}
	created, err := integer(in["created"])
	if err != nil {
		return nil, err
	}
	ts, err := time.Parse(time.RFC3339Nano, f["ts"])
	if err != nil {
		return nil, err
	}
	o := h.offer
	from, err := did.Parse(o.InitDID)
	if err != nil {
		return nil, errors.New("init_did does not parse")
	}
	payload, err := handshake.Init{InitDID: from, RespDID: o.Responder, Info: o.Info(), ExportContext: o.ExportContext(),
		Nonce: o.Nonce, Timestamp: ts, Enc: o.Enc, EphC: o.EphC}.Format()
	if err != nil {
		return nil, err
	}
	signer, err := agentSigner(o.InitDID, f["key_label"])
	if err != nil {
		return nil, err
	}
	sm, err := signer.SignMessage(context.Background(), wire.Message{ID: f["id"], ContextID: o.ContextID, TaskID: hpke.Task,
		Recipient: o.Responder, Payload: payload}, wire.Params{Created: time.Unix(created, 0), Nonce: f["wire_nonce"]})
	if err != nil {
		return nil, err
	}
	// The responder accepts it.
	receive, err := initReceiver(map[string]any{"recipient": o.RespDID, "key_label": f["key_label"], "kem_label": f["kem_label"], "verify_at": created})
	if err != nil {
		return nil, err
	}
	if err := receive(string(sm.Bytes())); err != nil {
		return nil, errors.New("the init is not accepted: " + detail(err))
	}
	var env wireEnvelope
	if err := json.Unmarshal(sm.Bytes(), &env); err != nil {
		return nil, err
	}
	return map[string]any{"payload": string(payload), "envelope": string(sm.Bytes()), "signature": env["signature"]}, nil
}

func produceResponseEnvelope(in map[string]any) (map[string]any, error) {
	h, err := parseHandshake(in)
	if err != nil {
		return nil, err
	}
	f := map[string]string{}
	for _, name := range []string{"eph_s_label", "key_label", "kid", "ts"} {
		if f[name], err = text(in, name); err != nil {
			return nil, err
		}
	}
	ts, err := time.Parse(time.RFC3339Nano, f["ts"])
	if err != nil {
		return nil, err
	}
	signer, err := labelSigner(f["key_label"])
	if err != nil {
		return nil, err
	}
	kem, err := labelKEMKey(in, "kem_label")
	if err != nil {
		return nil, err
	}
	o := h.offer
	t := handshake.Transcript{Names: o.Names, Nonce: o.Nonce, KeyID: f["kid"], Enc: o.Enc, EphC: o.EphC}
	if t.EphS, err = handshake.EphemeralPublic(labelSecret(f["eph_s_label"])); err != nil {
		return nil, err
	}
	exporter, err := handshake.Decapsulate(kem, o.Enc, o.Names)
	if err != nil {
		return nil, err
	}
	seed, err := handshake.Agree(exporter, labelSecret(f["eph_s_label"]), o.EphC, o.Names)
	if err != nil {
		return nil, err
	}
	data, err := handshake.SignResponse(context.Background(), signer, o.Responder, t, seed, ts)
	if err != nil {
		return nil, err
	}
	// The initiator accepts it and has the same seed.
	got, err := h.complete(data)
	if err != nil {
		return nil, errors.New("the response is not accepted: " + detail(err))
	}
	want := revealed(seed)
	if got != want {
		return nil, errors.New("the two agents have different seeds")
	}
	var env hpkeReply
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, err
	}
	return map[string]any{"response": string(data), "sig_b64": env["sigB64"], "seed": want, "eph_s": hex.EncodeToString(t.EphS[:])}, nil
}

func rejectReply(in map[string]any) error {
	h, err := parseHandshake(in)
	if err != nil {
		return err
	}
	response, err := text(in, "response")
	if err != nil {
		return err
	}
	_, err = h.complete([]byte(response))
	return err
}

// hpkeKEMRejects are the resolution fixtures of E04-02: an initiator does not
// start a handshake with the agent of the record.
func hpkeKEMRejects() ([]vectors.Case, error) {
	m, err := newPoPMaterial()
	if err != nil {
		return nil, err
	}
	signing := key{did.KeyTypeEd25519, m.edA, m.edProof, true}
	kem := func(label string) []byte { return labelECDH(label).PublicKey().Bytes() }
	fixture := func(name, desc string, field []byte, keys ...key) vectors.Case {
		in := record(true, keys...)
		in["record"].(map[string]any)["kem_public_key"] = hex.EncodeToString(field)
		return vectors.Case{Name: name, Mode: vectors.ModeReject, Input: in, Reject: rejectKEM, Reason: obs.ReasonKeyNotEligible,
			Description: desc + "; the record has no usable KEM key, so the handshake does not start; rejected when the KEM key is selected (04 §3). kem_public_key is the dedicated KEM field."}
	}
	return []vectors.Case{
		fixture("kem-key-revoked", "E04-02 (SN-8): the KEM field is set, and its type-2 entry has been removed from keys[]", kem(labelX25519B), signing),
		fixture("kem-field-not-listed", "E04-02 (SN-8): the KEM field was updated without an entry in keys[], where an older type-2 entry is listed", kem(labelX25519B),
			signing, key{did.KeyTypeX25519, kem(labelX25519A), nil, true}),
	}, nil
}

type fixedRecord struct {
	rec did.Record
	at  time.Time
}

func (r fixedRecord) Resolve(context.Context, did.DID) (did.Record, did.Observation, error) {
	return r.rec, did.Observation{At: r.at, Source: "vectors"}, nil
}

// rejectKEM starts a handshake with the agent of record.
func rejectKEM(in map[string]any) error {
	r, ok := in["record"].(map[string]any)
	if !ok {
		return errors.New("record must be an object")
	}
	field, err := hexField(r, "kem_public_key")
	if err != nil {
		return err
	}
	rest := maps.Clone(r)
	delete(rest, "kem_public_key")
	rec, err := parseRecord(map[string]any{"record": rest})
	if err != nil {
		return err
	}
	rec.PublicKEMKey = field
	settings, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)))
	if err != nil {
		return err
	}
	own, err := labelSigner(labelEd25519B)
	if err != nil {
		return err
	}
	self, err := did.Parse(respDID)
	if err != nil {
		return err
	}
	at := time.Unix(evaluationTime, 0)
	i, err := hpke.NewInitiator(hpke.InitiatorConfig{Clock: clock.NewFixed(at), Settings: settings, Resolver: fixedRecord{rec, at},
		Self: self, Key: own.Public(), Lifetime: session.DefaultLifetime()})
	if err != nil {
		return err
	}
	_, pending, err := i.Start(context.Background(), rec.DID)
	pending.Close()
	return err
}
