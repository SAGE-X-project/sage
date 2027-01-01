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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/internal/handshake"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/core/vectors"
)

// hpkeDescription is the description of the hpke suite file (E04-15).
const hpkeDescription = "HPKE profile (RFC 9180 base mode, X25519-HKDF-SHA256, HKDF-SHA256, ChaCha20-Poly1305, export only): info and export-context strings, the E2E secret combiner, traffic-key derivation and the acknowledgement tag. HPKE encapsulation is covered by `hpke-export-roundtrip` with a random ephemeral key, and by `init-object` and `response-envelope` with a fixed one. `response-envelope` answers `init-object` and links its exporter to the seed of a session; see the `session` suite for the session id and the keys that come from a seed."

// The published hpke inputs. The keys and secrets of these vectors are SHA-256
// of a label.
const (
	hpkeCtx      = "ctx-7d2f0c1e-4b8a-4f5e-9c3d-1a2b3c4d5e6f"
	hpkeNonce    = "9c1d2e3f-4a5b-6c7d-8e9f-0a1b2c3d4e5f"
	hpkeKid      = "kid-3f6a9c12-8b7e-4d21-a5c4-0e1f2a3b4c5d"
	labelX25519B = "sage-spec/vectors/x25519/agent-b"
	labelHPKE    = "sage-spec/vectors/hpke/"
)

// hpkeSuite returns the hpke suite: the six published vectors, and the errata §11
// cases for the two messages of 04 §6 (E04-04 to E04-10, E04-14) and for the
// KEM key of the responder (E04-02).
func hpkeSuite() (vectors.Suite, error) {
	replies, err := hpkeResponseRejects()
	if err != nil {
		return vectors.Suite{}, err
	}
	records, err := hpkeKEMRejects()
	if err != nil {
		return vectors.Suite{}, err
	}
	return vectors.Suite{Name: "hpke", Description: hpkeDescription,
		Cases: slices.Concat(hpkePublished(), hpkeMessages(), hpkeInitRejects(), replies, records)}, nil
}

func hpkePublished() []vectors.Case {
	label := func(name string) string { return hex.EncodeToString(labelSeed(labelHPKE + name)) }
	return []vectors.Case{
		{
			Name: "info-and-export-context", Mode: vectors.ModeDeterministic,
			Description: "DefaultInfo(ctx, initDID, respDID) and DefaultExportContext(ctx) byte strings.",
			Input:       map[string]any{"context_id": hpkeCtx, "init_did": popDID, "resp_did": respDID},
			Produce:     produceInfo,
		},
		{
			Name: "x25519-e2e-shared-secret", Mode: vectors.ModeDeterministic,
			Description: "Raw X25519 Diffie-Hellman between the two ephemeral keys (ssE2E). Both private keys are derived from their labels.",
			Input:       map[string]any{"init_label": labelX25519A, "resp_label": labelX25519B},
			Produce:     produceSharedSecret,
		},
		{
			Name: "combine-secrets", Mode: vectors.ModeDeterministic,
			Description: "seed = HKDF-Expand(HKDF-Extract(SHA-256, ikm = exporterHPKE || ssE2E, salt = exportCtx), \"SAGE-HPKE+E2E-Combiner\", 32).",
			Input:       map[string]any{"context_id": hpkeCtx, "exporter_hpke": label("exporter"), "ss_e2e": label("ss-e2e")},
			Produce:     produceSeed,
		},
		{
			Name: "traffic-keys", Mode: vectors.ModeDeterministic,
			Description: "DeriveTrafficKeys(seed): HMAC-SHA256 counter expansion with labels SAGE-c2s:key, SAGE-c2s:iv, SAGE-s2c:key, SAGE-s2c:iv, SAGE-cb-v1.",
			Input:       map[string]any{"seed": label("seed")},
			Produce:     produceTrafficKeys,
		},
		{
			Name: "ack-tag", Mode: vectors.ModeDeterministic,
			Description: "MakeAckTag(seed, ctxID, nonce, kid, info, exportCtx, enc, ephC, ephS, initDID, respDID): ackKey = expand(seed, \"SAGE-ack-key-v1\", 32); tag = HMAC-SHA256(ackKey, \"SAGE-ack-msg|v1|\" || len16(ctx)||ctx || len16(nonce)||nonce || len16(kid)||kid || SHA256(0x00||b_1 || 0x00||b_2 ...)).",
			Input: map[string]any{
				"context_id": hpkeCtx, "init_did": popDID, "resp_did": respDID, "nonce": hpkeNonce, "kid": hpkeKid,
				"seed": label("seed"), "enc": label("enc"), "eph_c": label("ephC"), "eph_s": label("ephS"),
			},
			Produce: produceAckTag,
		},
		{
			Name: "hpke-export-roundtrip", Mode: vectors.ModeVerify,
			Description: "HPKE base-mode encapsulation to the responder's X25519 key with Export(exportCtx, 32). enc is random, so the vector stores enc and the exporter secret and the check re-derives the exporter on the receiving side.",
			Input:       map[string]any{"context_id": hpkeCtx, "init_did": popDID, "resp_did": respDID, "resp_label": labelX25519B},
			Produce:     produceExport, Verify: verifyExport,
		},
	}
}

// revealed returns the hex form of a secret of a vector, and erases it.
func revealed(s secret.Bytes) string {
	var out string
	_ = s.Use(func(b []byte) error { out = hex.EncodeToString(b); return nil })
	s.Destroy()
	return out
}

func labelSecret(label string) secret.Bytes { return secret.From(labelSeed(label)) }

func namesOf(in map[string]any) (n handshake.Names, err error) {
	if n.ContextID, err = text(in, "context_id"); err != nil {
		return n, err
	}
	if n.InitDID, err = text(in, "init_did"); err != nil {
		return n, err
	}
	n.RespDID, err = text(in, "resp_did")
	return n, err
}

func produceInfo(in map[string]any) (map[string]any, error) {
	n, err := namesOf(in)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	for name, s := range map[string]string{"info": n.Info(), "export_context": n.ExportContext()} {
		sum := sha256.Sum256([]byte(s))
		out[name], out[name+"_hex"], out[name+"_sha256"] = s, hex.EncodeToString([]byte(s)), hex.EncodeToString(sum[:])
	}
	return out, nil
}

func produceSharedSecret(in map[string]any) (map[string]any, error) {
	out := map[string]any{}
	pub := map[string][32]byte{}
	for _, side := range []string{"init", "resp"} {
		label, err := text(in, side+"_label")
		if err != nil {
			return nil, err
		}
		if pub[side], err = handshake.EphemeralPublic(labelSecret(label)); err != nil {
			return nil, err
		}
		p := pub[side]
		out[side+"_private"], out[side+"_public"] = hex.EncodeToString(labelSeed(label)), hex.EncodeToString(p[:])
	}
	init, _ := text(in, "init_label")
	resp, _ := text(in, "resp_label")
	a, err := handshake.SharedSecret(labelSecret(init), pub["resp"])
	if err != nil {
		return nil, err
	}
	b, err := handshake.SharedSecret(labelSecret(resp), pub["init"])
	if err != nil {
		return nil, err
	}
	if !a.Equal(b) {
		return nil, errors.New("the two agents have different secrets")
	}
	out["shared_secret"] = revealed(a)
	return out, nil
}

func produceSeed(in map[string]any) (map[string]any, error) {
	ctx, err := text(in, "context_id")
	if err != nil {
		return nil, err
	}
	exporter, err := hexField(in, "exporter_hpke")
	if err != nil {
		return nil, err
	}
	ss, err := hexField(in, "ss_e2e")
	if err != nil {
		return nil, err
	}
	n := handshake.Names{ContextID: ctx}
	seed, err := handshake.Seed(secret.From(exporter), secret.From(ss), n)
	if err != nil {
		return nil, err
	}
	return map[string]any{"export_context_hex": hex.EncodeToString([]byte(n.ExportContext())), "seed": revealed(seed)}, nil
}

// produceTrafficKeys is the only use of the outputs of 04 §4: no message or
// record of 0.9.0-draft.1.1 has them (E04-03).
func produceTrafficKeys(in map[string]any) (map[string]any, error) {
	seed, err := hexField(in, "seed")
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	for _, k := range []struct {
		name, label string
		n           int
	}{
		{"c2s_key", "SAGE-c2s:key", 32}, {"c2s_iv", "SAGE-c2s:iv", 12}, {"s2c_key", "SAGE-s2c:key", 32},
		{"s2c_iv", "SAGE-s2c:iv", 12}, {"channel_binding", "SAGE-cb-v1", 32},
	} {
		out[k.name] = hex.EncodeToString(handshake.Expand(seed, k.label, k.n))
	}
	return out, nil
}

func produceAckTag(in map[string]any) (map[string]any, error) {
	n, err := namesOf(in)
	if err != nil {
		return nil, err
	}
	t := handshake.Transcript{Names: n}
	if t.Nonce, err = text(in, "nonce"); err != nil {
		return nil, err
	}
	if t.KeyID, err = text(in, "kid"); err != nil {
		return nil, err
	}
	for name, to := range map[string]*[32]byte{"enc": &t.Enc, "eph_c": &t.EphC, "eph_s": &t.EphS} {
		b, err := hexField(in, name)
		if err != nil {
			return nil, err
		}
		if copy(to[:], b) != len(b) || len(b) != len(to) {
			return nil, errors.New(name + " must be 32 bytes")
		}
	}
	seed, err := hexField(in, "seed")
	if err != nil {
		return nil, err
	}
	tag, err := t.AckTag(secret.From(seed))
	if err != nil {
		return nil, err
	}
	return map[string]any{"ack_tag": hex.EncodeToString(tag[:]),
		"binds_order": []any{"info", "export_context", "enc", "eph_c", "eph_s", "init_did", "resp_did"}}, nil
}

func labelKEMKey(in map[string]any, name string) (crypto.KEMKey, error) {
	label, err := text(in, name)
	if err != nil {
		return nil, err
	}
	return crypto.NewX25519KEMKey(labelSecret(label))
}

func produceExport(in map[string]any) (map[string]any, error) {
	n, err := namesOf(in)
	if err != nil {
		return nil, err
	}
	k, err := labelKEMKey(in, "resp_label")
	if err != nil {
		return nil, err
	}
	pub := k.Public()
	to, err := crypto.ParseX25519PublicKey(pub[:])
	if err != nil {
		return nil, err
	}
	enc, exporter, err := handshake.Encapsulate(to, n)
	if err != nil {
		return nil, err
	}
	return map[string]any{"enc": hex.EncodeToString(enc[:]), "exporter": revealed(exporter), "resp_public": hex.EncodeToString(pub[:])}, nil
}

func verifyExport(in, out map[string]any) error {
	n, err := namesOf(in)
	if err != nil {
		return err
	}
	k, err := labelKEMKey(in, "resp_label")
	if err != nil {
		return err
	}
	enc, err := hexField(out, "enc")
	if err != nil {
		return err
	}
	want, err := hexField(out, "resp_public")
	if err != nil {
		return err
	}
	if pub := k.Public(); len(enc) != 32 || !bytes.Equal(want, pub[:]) {
		return errors.New("enc is not 32 bytes, or resp_public is another key")
	}
	exporter, err := handshake.Decapsulate(k, [32]byte(enc), n)
	if err != nil {
		return err
	}
	if revealed(exporter) != out["exporter"] {
		return errors.New("the responder has another exporter")
	}
	return nil
}
