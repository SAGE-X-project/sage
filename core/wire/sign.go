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

package wire

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"
	"unicode/utf8"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/internal/syntax"
	"github.com/sage-x-project/sage/core/jcs"
)

// ErrSigner is returned by NewSigner for a zero DID, a nil signer, or a key
// that a registry record cannot list for signing (06 §3: only Ed25519 and
// secp256k1).
var ErrSigner = errors.New("wire: a signer needs a DID and an Ed25519 or secp256k1 crypto.Signer")

// ErrMessage is returned for a message or a response a receiver would have to
// reject.
var ErrMessage = errors.New("wire: message cannot be signed")

// Message is what an application sends. ContextID, TaskID, Role and Metadata
// are optional. They are signed, but they are only what the sender says:
// they grant no authority (E08-04).
//
// It is a plain struct of the host: fmt and slog print its payload and
// metadata, so do not log it (00 §7.6). The types that this package returns
// do not print theirs.
type Message struct {
	ID        string
	ContextID string
	TaskID    string
	Recipient did.DID
	Role      string
	Metadata  map[string]string
	Payload   []byte
}

// Params are the values that make one envelope unique. Created is sent in
// whole seconds. Nonce is 16 to 64 characters of ALPHA, DIGIT, "-" and "_"
// that the sender never uses again. NewParams makes both; setting them by
// hand is for fixed values, such as those of a test vector.
type Params struct {
	Created time.Time
	Nonce   string
}

// NewParams returns the parameters of one new message: the time of c and a
// random nonce of at least 128 bits. Every message needs its own: a receiver
// refuses a second one with the same nonce.
func NewParams(c clock.Clock) (Params, error) {
	now, err := clock.Read(c)
	if err != nil {
		return Params{}, fmt.Errorf("wire: no time for created: %w", err)
	}
	return Params{Created: now, Nonce: rand.Text()}, nil
}

// Signer signs messages and responses as one agent. It signs only what has
// the form 08 §1 and §2 require. Whether created is recent enough is for the receiver's clock.
type Signer struct {
	did    did.DID
	signer crypto.Signer
}

// NewSigner returns a signer for the agent d, whose signing key (06 §3.1) s
// holds. The core cannot check that the registry lists this key for d; if it
// does not, every receiver rejects the messages.
func NewSigner(d did.DID, s crypto.Signer) (*Signer, error) {
	if d.IsZero() || s == nil || s.Public() == nil {
		return nil, ErrSigner
	}
	if a := s.Public().Alg(); a != crypto.AlgEd25519 && a != crypto.AlgES256K {
		return nil, ErrSigner
	}
	return &Signer{did: d, signer: s}, nil
}

// SignedMessage is an envelope that is ready to send. Nothing can be added
// to it.
type SignedMessage struct{ s **signed }

type signed struct {
	data []byte
	p    *envelope
}

// Bytes returns the JSON text of the envelope, in canonical form.
func (m SignedMessage) Bytes() []byte { return bytes.Clone(m.get().data) }

// Digest returns SHA-256 of the bytes that were signed, which the response
// must name (08 §2, request_hash).
func (m SignedMessage) Digest() [32]byte { return sha256.Sum256(m.get().p.input) }

// ID returns the message id.
func (m SignedMessage) ID() string { return m.get().p.id }

// Recipient returns the DID the message is addressed to.
func (m SignedMessage) Recipient() did.DID { return m.get().p.recipient }

func (m SignedMessage) get() signed {
	if m.s == nil {
		return signed{p: &envelope{}}
	}
	return **m.s
}

// SignMessage builds the envelope of m and signs it: the DIDs in canonical
// form (06 §2), absent optional members left out, and the signature over
// RequestLabel || JCS(envelope without signature) (E08-01).
func (s *Signer) SignMessage(ctx context.Context, m Message, p Params) (SignedMessage, error) {
	if s == nil || s.signer == nil {
		return SignedMessage{}, ErrSigner
	}
	created, err := formatCreated(p.Created)
	if err != nil {
		return SignedMessage{}, err
	}
	if !syntax.Nonce(p.Nonce) {
		return SignedMessage{}, fmt.Errorf("%w: nonce is not 16 to 64 characters of ALPHA, DIGIT, - and _", ErrMessage)
	}
	if base64.StdEncoding.EncodedLen(len(m.Payload)) > jcs.MaxTransportBytes {
		return SignedMessage{}, fmt.Errorf("%w: payload exceeds the transport limit", ErrMessage)
	}
	if m.Recipient.IsZero() {
		return SignedMessage{}, fmt.Errorf("%w: no recipient", ErrMessage)
	}
	env := map[string]any{
		memberID: m.ID, memberPayload: base64.StdEncoding.EncodeToString(m.Payload),
		memberDID: s.did.String(), memberRecipient: m.Recipient.String(),
		memberCreated: created, memberNonce: p.Nonce,
	}
	for name, v := range map[string]string{memberContextID: m.ContextID, memberTaskID: m.TaskID, memberRole: m.Role} {
		if v != "" {
			env[name] = v
		}
	}
	// A copy: the envelope is written before and after the signer runs, and
	// the host may change its map meanwhile.
	if meta := maps.Clone(m.Metadata); len(meta) > 0 {
		for _, v := range meta {
			if !utf8.ValidString(v) { // json.Marshal would replace the bytes
				return SignedMessage{}, fmt.Errorf("%w: metadata value is not UTF-8", ErrMessage)
			}
		}
		env[memberMetadata] = meta
	}
	var parsed *envelope
	data, signature, err := s.sign(ctx, crypto.PurposeWireRequest, env, func(data []byte) (input []byte, err error) {
		if parsed, err = parse(data, core.DefaultLimits()); err != nil {
			return nil, err
		}
		return parsed.input, nil
	})
	if err != nil {
		return SignedMessage{}, err
	}
	parsed.signature = signature
	out := &signed{data: data, p: parsed}
	return SignedMessage{s: &out}, nil
}

// sign adds the signature to env and returns its text and the signature. env
// first goes through parse, the parser of its receiver, which returns the
// signing input. It then has a placeholder as long as the signature, so
// nothing out of its limit is ever signed. 64 and 65 bytes have base64 of the
// same length.
func (s *Signer) sign(ctx context.Context, purpose crypto.Purpose, env map[string]any, parse func([]byte) ([]byte, error)) ([]byte, string, error) {
	env[memberSignature] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	data, err := canonical(env)
	if err != nil {
		return nil, "", err
	}
	input, err := parse(data)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %s", ErrMessage, detail(err))
	}
	sig, err := s.signer.Sign(ctx, purpose, bytes.Clone(input))
	if err != nil {
		return nil, "", err
	}
	signature := base64.StdEncoding.EncodeToString(sig.Bytes())
	if err := verifySignature(input, signature, s.signer.Public()); err != nil {
		return nil, "", fmt.Errorf("%w: the signer's signature does not verify", ErrMessage)
	}
	env[memberSignature] = signature
	if data, err = canonical(env); err != nil {
		return nil, "", err
	}
	return data, signature, nil
}

// formatCreated returns t in the one form of created, in whole seconds.
func formatCreated(t time.Time) (string, error) {
	created := t.UTC().Truncate(time.Second)
	if t.IsZero() || created.Year() < 0 || created.Year() > 9999 {
		return "", fmt.Errorf("%w: created", ErrMessage)
	}
	return created.Format(createdLayout), nil
}

// canonical returns the JCS form of an envelope the sender builds.
func canonical(env map[string]any) ([]byte, error) {
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMessage, err)
	}
	lim := jcs.TransportLimits()
	lim.MaxBytes = max(lim.MaxBytes, len(raw)) // Parse applies the limit to the result
	out, err := jcs.Canonicalize(raw, lim)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrMessage, detail(err))
	}
	return out, nil
}

// detail returns the text of a rejection for the sender's own error.
func detail(err error) string {
	var r *core.Rejection
	if errors.As(err, &r) {
		return r.Detail().String()
	}
	return err.Error()
}
