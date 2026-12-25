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
	"crypto/hmac"
	"maps"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/internal/syntax"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
)

// maxKeyID is the length of the longest kid (04 §6).
const maxKeyID = 128

// Offer is what the initiator sent in its init.
type Offer struct {
	Names
	Responder did.DID
	Nonce     string
	Enc, EphC [32]byte
}

// Complete makes the checks of 04 §6 on the response envelope data, in the
// order given there, and returns the seed and the kid. It asks key for the
// signing key that is registered for the responder, after every check that
// needs none. It erases exporter and private, the secrets of the initiator.
//
// It does not check ts, which only informs (E04-17).
func (o Offer) Complete(data []byte, exporter, private secret.Bytes, key func() (crypto.PublicKey, error)) (seed secret.Bytes, kid string, err error) {
	defer exporter.Destroy()
	defer private.Destroy()
	m, err := members(data, jcs.MaxSignedBytes,
		"v", "task", "ctx", "kid", "ephS", "ackTagB64", "ts", "did", "infoHash", "exportCtxHash", "enc", "ephC", "sigB64")
	if err != nil {
		return seed, "", err
	}
	t, err := o.transcript(m)
	if err != nil {
		return seed, "", err
	}
	pub, err := key()
	if err != nil {
		return seed, "", err
	}
	if err := verifyResponse(m, pub); err != nil {
		return seed, "", err
	}
	if seed, err = Agree(exporter, private, t.EphS, o.Names); err != nil {
		return seed, "", err
	}
	if err := t.confirm(seed, m["ackTagB64"]); err != nil {
		return secret.Bytes{}, "", err
	}
	return seed, t.KeyID, nil
}

// transcript checks that the response m belongs to o.
func (o Offer) transcript(m map[string]string) (Transcript, error) {
	for _, c := range []struct{ name, want string }{
		{"v", "v1"}, {"task", Task}, {"ctx", o.ContextID},
	} {
		if m[c.name] != c.want {
			return Transcript{}, reject(obs.ReasonParameters, "v, task or ctx is not that of this handshake")
		}
	}
	if d, err := did.Parse(m["did"]); err != nil || !d.Equal(o.Responder) {
		return Transcript{}, reject(obs.ReasonPeerMismatch, "did is not the responder")
	}
	for _, c := range []struct{ name, want string }{
		{"enc", encodeURL(o.Enc[:])}, {"ephC", encodeURL(o.EphC[:])},
		{"infoHash", hashURL(o.Info())}, {"exportCtxHash", hashURL(o.ExportContext())},
	} {
		if m[c.name] != c.want {
			return Transcript{}, reject(obs.ReasonParameters, "enc, ephC, infoHash or exportCtxHash is not that of the init")
		}
	}
	t := Transcript{Names: o.Names, Nonce: o.Nonce, KeyID: m["kid"], Enc: o.Enc, EphC: o.EphC}
	if t.KeyID == "" || len(t.KeyID) > maxKeyID || !syntax.Printable(t.KeyID) {
		return Transcript{}, reject(obs.ReasonIdentifier, "kid is not 1 to 128 printable ASCII characters")
	}
	var err error
	t.EphS, err = decode32(m["ephS"])
	return t, err
}

// verifyResponse checks sigB64 over the other twelve members (E04-08).
func verifyResponse(m map[string]string, pub crypto.PublicKey) error {
	raw, err := decodeURL(m["sigB64"])
	if err != nil {
		return err
	}
	rest := maps.Clone(m)
	delete(rest, "sigB64")
	input, err := canonical(rest)
	if err != nil {
		return err
	}
	if pub == nil {
		return reject(obs.ReasonKeyNotEligible, "no signing key")
	}
	sig, err := crypto.ParseSignature(pub.Alg(), raw)
	if err != nil {
		return reject(obs.ReasonSignature, "sigB64 is not the one encoding of the key's algorithm")
	}
	return crypto.Verify(pub, sig, input)
}

// confirm checks the ackTag, and erases seed when it does not match.
func (t Transcript) confirm(seed secret.Bytes, got string) (err error) {
	defer func() {
		if err != nil {
			seed.Destroy()
		}
	}()
	tag, err := decode32(got)
	if err != nil {
		return err
	}
	want, err := t.AckTag(seed)
	if err != nil {
		return err
	}
	if !hmac.Equal(tag[:], want[:]) { // in constant time (04 §5)
		return reject(obs.ReasonSignature, "ackTag does not match")
	}
	return nil
}
