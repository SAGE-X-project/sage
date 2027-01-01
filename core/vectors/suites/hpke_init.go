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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/hpke"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/session"
	"github.com/sage-x-project/sage/core/vectors"
	"github.com/sage-x-project/sage/core/wire"
)

const (
	hpkeTask = "hpke/complete@v1"
	// lowOrderPoint is an X25519 public key of order 8, in base64url. Its
	// shared secret with every private key is all zero.
	lowOrderPoint = "4Ot6fDtBuK4WVuP68Z_EatoJjeucMrH9hmIFFl9JuAA"
	// atSharedSecret is the stage of both agents that refuses lowOrderPoint.
	atSharedSecret = "rejected when the shared secret ssE2E is checked (04 §3)"
)

// hpkeInit is an init that the suite builds and sends on its own, without
// core/hpke and core/internal/handshake.
type hpkeInit struct {
	ctx     string
	members map[string]string
	raw     string // the payload, instead of the members
}

func hpkeInfo(ctx, init, resp string) string {
	return "sage/hpke-info|v1|suite=hpke-base+x25519+hkdf-sha256|combiner=e2e-x25519-hkdf-v1|ctx=" + ctx + "|init=" + init + "|resp=" + resp
}

func hpkeExportContext(ctx string) string {
	return "sage/hpke-export|v1|suite=hpke-base+x25519+hkdf-sha256|combiner=e2e-x25519-hkdf-v1|ctx=" + ctx
}

// publicOf returns the X25519 public key of label in base64url. Every public
// key is a valid enc, so a fixed one makes the init reproducible.
func publicOf(label string) string {
	k, err := ecdh.X25519().NewPrivateKey(labelSeed(label))
	if err != nil {
		return ""
	}
	return b64url(k.PublicKey().Bytes())
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// unb64url decodes a value of this suite, or returns what was right of it.
func unb64url(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(s); return b }

// baseInit is a correct init of agent A to agent B, sent at wireCreated.
func baseInit(ctx, init, resp string) hpkeInit {
	return hpkeInit{ctx: ctx, members: map[string]string{
		"initDid": init, "respDid": resp, "info": hpkeInfo(ctx, init, resp), "exportCtx": hpkeExportContext(ctx),
		"nonce": hpkeNonce, "ts": initTime(0), "enc": publicOf(labelHPKE + "enc-private"), "ephC": publicOf(labelX25519A),
	}}
}

func initTime(offset time.Duration) string {
	return time.Unix(wireCreated, 0).Add(offset).UTC().Format("2006-01-02T15:04:05.000000000Z")
}

func (i hpkeInit) with(name, value string) hpkeInit {
	members := maps.Clone(i.members)
	members[name] = value
	return hpkeInit{ctx: i.ctx, members: members}
}

func (i hpkeInit) payload() string {
	if i.raw != "" {
		return i.raw
	}
	b, err := json.Marshal(i.members) // sorted names, and no character that it escapes
	if err != nil {
		return ""
	}
	return string(b)
}

// envelope returns the WireMessage that carries i (04 §6.0), not signed.
func (i hpkeInit) envelope(nonce string) wireEnvelope {
	return wireEnvelope{"id": "msg-hpke-1", "context_id": i.ctx, "task_id": hpkeTask, "did": popDID, "recipient": respDID,
		"payload": base64.StdEncoding.EncodeToString([]byte(i.payload())),
		"created": time.Unix(wireCreated, 0).UTC().Format("2006-01-02T15:04:05Z"), "nonce": nonce}
}

func hpkeInitRejects() []vectors.Case {
	good := baseInit(hpkeCtx, popDID, respDID)
	const otherDID = "did:sage:ethereum:0x3333333333333333333333333333333333333333"
	const (
		signature = "rejected when the signature of the envelope is verified (04 §6.0)"
		ctxSyntax = "rejected when the syntax of ctxID is checked (04 §2)"
		parsed    = "rejected when the init payload is parsed (04 §6)"
		agents    = "rejected when initDid and respDid are checked (04 §6)"
		timed     = "rejected when ts is checked (04 §6)"
		computed  = "rejected when info and exportCtx are recomputed (04 §6)"
		reserved  = "rejected when the nonce of the init payload is reserved (04 §6)"
	)
	var cases []vectors.Case
	add := func(name, desc, stage string, reason obs.Reason, e wireEnvelope, prior ...wireEnvelope) {
		in := map[string]any{"envelope": e.canonical(), "key_label": labelEd25519A, "recipient": respDID,
			"kem_label": labelX25519B, "verify_at": wireCreated}
		if len(prior) > 0 {
			in["prior"] = []any{prior[0].canonical()}
		}
		cases = append(cases, vectors.Case{Name: name, Mode: vectors.ModeReject, Input: in, Reject: rejectInit, Reason: reason,
			Description: desc + "; " + stage + ". envelope is the WireMessage as the responder recipient, whose KEM key is that of kem_label, receives it at verify_at (Unix seconds)."})
	}
	signed := func(i hpkeInit) wireEnvelope { return i.envelope(wireNonce).signed() }
	add("init-payload-only-signature", "E04-04 (SN-1): the draft.1 form, a signature over the payload bytes only", signature, obs.ReasonSignature,
		good.envelope(wireNonce).signedOver(good.payload()))
	add("info-mismatch", "E04-06: info names another context", computed, obs.ReasonParameters,
		signed(good.with("info", hpkeInfo("ctx-other", popDID, respDID))))
	add("exportctx-mismatch", "E04-06: exportCtx names another context", computed, obs.ReasonParameters,
		signed(good.with("exportCtx", hpkeExportContext("ctx-other"))))
	add("initdid-not-signer", "E04-06: initDid is not the did of the envelope", agents, obs.ReasonPeerMismatch, signed(baseInit(hpkeCtx, otherDID, respDID)))
	add("respdid-other", "E04-06: respDid is another agent than the receiver", agents, obs.ReasonRecipient, signed(baseInit(hpkeCtx, popDID, otherDID)))
	add("ts-outside-window", "04 §6: ts is 121 s before the responder's time", timed, obs.ReasonStale, signed(good.with("ts", initTime(-121*time.Second))))
	add("ts-outside-window-future", "04 §6: ts is 121 s after the responder's time", timed, obs.ReasonFuture, signed(good.with("ts", initTime(121*time.Second))))
	add("nonce-replay", "E04-14: the init of prior, which was accepted, in a second envelope", reserved, obs.ReasonReplay,
		good.envelope("8e3f1d2c-5b9a-4a6f-8d4e-2b3c4d5e6f70").signed(), signed(good))
	add("nonce-not-uuid", "E04-06: nonce is text that is no UUID", parsed, obs.ReasonIdentifier, signed(good.with("nonce", "n-0123456789abcdef")))
	add("nonce-not-uuid-upper-case", "E04-06: nonce is a UUID in upper case", parsed, obs.ReasonIdentifier, signed(good.with("nonce", strings.ToUpper(hpkeNonce))))
	add("enc-31-bytes", "E04-06: enc decodes to 31 bytes", parsed, obs.ReasonMalformed, signed(good.with("enc", b64url(labelSeed(labelHPKE + "enc")[:31]))))
	add("ephc-padded", "E04-06: ephC has base64 padding", parsed, obs.ReasonNonCanonical, signed(good.with("ephC", good.members["ephC"]+"=")))
	add("ctx-with-pipe", "E04-05: ctxID is \"a|init=b\"; info and exportCtx are computed with it", ctxSyntax, obs.ReasonIdentifier, signed(baseInit("a|init=b", popDID, respDID)))
	add("init-unknown-member", "E04-06: a ninth member", parsed, obs.ReasonUnknownMember, signed(good.with("v", "v1")))
	add("init-duplicate-member", "E04-06, E02-02: nonce is there twice, with the same value", parsed, obs.ReasonDuplicate,
		signed(hpkeInit{ctx: hpkeCtx, raw: `{"nonce":"` + hpkeNonce + `",` + good.payload()[1:]}))
	add("ephc-low-order", "E04-10: ephC is a point of order 8, so ssE2E is all zero", atSharedSecret, obs.ReasonSignature, signed(good.with("ephC", lowOrderPoint)))
	return cases
}

// rejectInit receives the envelope of a vector at verify_at, after the one in
// prior, which must be accepted.
func rejectInit(in map[string]any) error {
	receive, err := initReceiver(in)
	if err != nil {
		return err
	}
	if v, ok := in["prior"]; ok {
		list, ok := v.([]any)
		if !ok {
			return errors.New("prior must be a list")
		}
		for i, x := range list {
			s, ok := x.(string)
			if !ok {
				return errors.New("prior envelopes must be strings")
			}
			if err := receive(s); err != nil {
				return fmt.Errorf("prior envelope %d is not accepted: %s", i, detail(err))
			}
		}
	}
	envelope, err := text(in, "envelope")
	if err != nil {
		return err
	}
	return receive(envelope)
}

// initReceiver returns the receiving side as a transport puts it together: the
// syntax of the envelope, the precheck, the envelope, and then the init. It
// closes each session at once, so that the exported suite gives nobody a peer
// session.
func initReceiver(in map[string]any) (func(envelope string) error, error) {
	self, err := text(in, "recipient")
	if err != nil {
		return nil, err
	}
	label, err := text(in, "key_label")
	if err != nil {
		return nil, err
	}
	at, err := integer(in["verify_at"])
	if err != nil {
		return nil, err
	}
	verifier, err := wireVerifier(label, self, at)
	if err != nil {
		return nil, err
	}
	responder, err := labelResponder(in, self, at)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	return func(envelope string) error {
		p, err := wire.Parse([]byte(envelope), core.DefaultLimits())
		if err != nil {
			return err
		}
		if err := responder.Precheck(ctx, p); err != nil {
			return err
		}
		m, err := verifier.VerifyMessage(ctx, []byte(envelope))
		if err != nil {
			return err
		}
		_, err = responder.Handle(ctx, m)
		return err
	}, nil
}

// labelResponder returns the responder of the agent self at the time at, with
// the KEM key of kem_label and the signing key of agent B. Its replay store
// was restored an hour earlier.
func labelResponder(in map[string]any, self string, at int64) (*hpke.Responder, error) {
	kem, err := labelKEMKey(in, "kem_label")
	if err != nil {
		return nil, err
	}
	signer, err := labelSigner(labelEd25519B)
	if err != nil {
		return nil, err
	}
	d, err := did.Parse(self)
	if err != nil {
		return nil, errors.New("recipient does not parse")
	}
	settings, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)))
	if err != nil {
		return nil, err
	}
	now := time.Unix(at, 0)
	c := clock.NewFixed(now.Add(-time.Hour))
	store, err := replay.NewMemStore(c, replay.Capacity{PerOwner: 8, PerScope: 8, Total: 8})
	if err != nil {
		return nil, err
	}
	c.Set(now)
	return hpke.NewResponder(hpke.ResponderConfig{
		Clock: c, Settings: settings, Replay: store, Resolver: labelResolver{signer: signer, clock: c}, Self: d,
		Signer: signer, KEMKey: kem, Lifetime: session.DefaultLifetime(),
		Accept: func(_ context.Context, s *hpke.Session) error { s.Close(); return nil },
	})
}
