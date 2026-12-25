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

package handshake

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/secret"
)

// timestampLayout writes the nine digits that 04 §6 calls nanoseconds.
const timestampLayout = "2006-01-02T15:04:05.000000000Z"

// ErrSigner is returned by SignResponse when the signature of the host's
// signer does not verify under its own public key.
var ErrSigner = errors.New("hpke: the signer's signature does not verify")

// SignResponse returns the response envelope of 04 §6 for the transcript t: 13
// members in canonical form, with the ackTag under seed and the signature of
// the responder self over the other twelve (E04-08).
func SignResponse(ctx context.Context, s crypto.Signer, self did.DID, t Transcript, seed secret.Bytes, at time.Time) ([]byte, error) {
	tag, err := t.AckTag(seed)
	if err != nil {
		return nil, err
	}
	env := map[string]string{
		"v": "v1", "task": Task, "ctx": t.ContextID, "kid": t.KeyID, "did": self.String(),
		"ephS": encodeURL(t.EphS[:]), "ackTagB64": encodeURL(tag[:]), "ts": at.UTC().Format(timestampLayout),
		"infoHash": hashURL(t.Info()), "exportCtxHash": hashURL(t.ExportContext()),
		"enc": encodeURL(t.Enc[:]), "ephC": encodeURL(t.EphC[:]),
	}
	input, err := canonical(env)
	if err != nil {
		return nil, err
	}
	sig, err := s.Sign(ctx, crypto.PurposeHPKEResponse, append([]byte(nil), input...))
	if err != nil {
		return nil, err
	}
	if crypto.Verify(s.Public(), sig, input) != nil {
		return nil, ErrSigner
	}
	env["sigB64"] = encodeURL(sig.Bytes())
	return canonical(env)
}

func canonical(env map[string]string) ([]byte, error) {
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	return jcs.Canonicalize(raw, jcs.SignedLimits())
}

func encodeURL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func hashURL(s string) string {
	sum := sha256.Sum256([]byte(s))
	return encodeURL(sum[:])
}
