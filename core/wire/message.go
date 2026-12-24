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

// Package wire is the transport envelope of 08-transport.md (spec
// 0.9.0-draft.1.1): the signed WireMessage that carries an application
// payload from one agent to another.
//
// The whole envelope is signed, not only the payload, so nobody can move a
// payload to another recipient, context or task, change its metadata, or send
// it a second time (E08-01). A Verifier hands out the payload only after every
// check of 08 §1 has passed, in the order given there.
package wire

import (
	"fmt"
	"io"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/internal/syntax"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/obs"
)

// The signing labels of 08 §6. The bytes that are signed are the label
// followed by the JCS form of the envelope without its signature. A signature
// made under one label does not verify under the other (E08-03).
const (
	RequestLabel  = "sage-wire-request|0.9\n"
	ResponseLabel = "sage-wire-response|0.9\n"
)

// Field limits of 08 §1 (E08-11).
const (
	MaxIDBytes            = 128 // id, context_id, task_id
	MaxRoleBytes          = 32
	MaxMetadataEntries    = 32
	MaxMetadataKeyBytes   = 64
	MaxMetadataValueBytes = 1 << 10
	createdLayout         = "2006-01-02T15:04:05Z"
	memberID              = "id"
	memberContextID       = "context_id"
	memberTaskID          = "task_id"
	memberPayload         = "payload"
	memberDID             = "did"
	memberRecipient       = "recipient"
	memberCreated         = "created"
	memberNonce           = "nonce"
	memberMetadata        = "metadata"
	memberRole            = "role"
	memberSignature       = "signature"
)

// Parsed is a WireMessage whose size and syntax are correct. Nothing in it
// is verified: anyone can have written it. It has no accessor for the
// payload, which only a VerifiedMessage gives (E08-04).
type Parsed struct{ e *envelope }

// envelope is the content of a WireMessage. The exported types hold it
// behind a pointer, so that fmt does not reach it either when a host prints
// a struct of its own that has one of them in an unexported field.
type envelope struct {
	input     []byte // RequestLabel || JCS(envelope without signature)
	signature string // canonical base64

	id, contextID, taskID string
	payload               string // canonical base64, not decoded
	did, recipient        did.DID
	created               time.Time
	nonce, role           string
	metadata              map[string]string
}

// Format prints no content, with any verb: the payload and the metadata, a
// cookie among them, must not reach a log (00 §7.6).
func (Parsed) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "wire.Parsed(unverified)") }

// ID returns the message id. It is unverified.
func (p Parsed) ID() string { return p.get().id }

// ContextID returns the context id, or "". It is unverified.
func (p Parsed) ContextID() string { return p.get().contextID }

// TaskID returns the task id, or "". It is unverified.
func (p Parsed) TaskID() string { return p.get().taskID }

// DID returns the DID the message claims to come from. It is unverified.
func (p Parsed) DID() did.DID { return p.get().did }

// Metadata returns the metadata value of key. It is unverified; its one use
// before verification is a check that can only reject, such as the cookie of
// 04 §7.
func (p Parsed) Metadata(key string) (string, bool) {
	v, ok := p.get().metadata[key]
	return v, ok
}

func (p Parsed) get() envelope {
	if p.e == nil {
		return envelope{}
	}
	return *p.e
}

// Parse checks the size and the syntax of a WireMessage (08 §1, the first
// step of a receiver): at most lim.MaxBodyBytes, the strict JSON of
// 02-jcs.md, exactly the members of 08 §1, the field limits, DIDs of 06 §1,
// the one form of created, the nonce syntax of 03 §5, and canonical base64.
// It verifies nothing.
func Parse(data []byte, lim core.Limits) (Parsed, error) {
	e, err := parse(data, lim)
	if err != nil {
		return Parsed{}, err
	}
	return Parsed{e: e}, nil
}

func parse(data []byte, lim core.Limits) (*envelope, error) {
	if err := lim.Validate(); err != nil {
		return nil, err
	}
	if int64(len(data)) > lim.MaxBodyBytes {
		return nil, reject(obs.ReasonTooLarge, "envelope exceeds the transport limit")
	}
	root, err := jcs.Parse(data, jcs.TransportLimits())
	if err != nil {
		return nil, err
	}
	if root.Kind() != jcs.KindObject {
		return nil, reject(obs.ReasonMalformed, "envelope is not an object")
	}
	p := &envelope{}
	var didText, recipientText, createdText string
	texts := map[string]*string{
		memberID: &p.id, memberContextID: &p.contextID, memberTaskID: &p.taskID, memberPayload: &p.payload,
		memberDID: &didText, memberRecipient: &recipientText, memberCreated: &createdText, memberNonce: &p.nonce,
		memberRole: &p.role, memberSignature: &p.signature,
	}
	for _, name := range root.Names() {
		v, _ := root.Get(name)
		if name == memberMetadata {
			if p.metadata, err = parseMetadata(v); err != nil {
				return nil, err
			}
			continue
		}
		dst, known := texts[name]
		if !known {
			return nil, reject(obs.ReasonUnknownMember, "unknown envelope member")
		}
		s, ok := v.Str()
		if !ok {
			return nil, reject(obs.ReasonMalformed, "envelope member is not a string")
		}
		// An absent optional member is omitted, never "". An empty payload is
		// a payload of no bytes.
		if s == "" && name != memberPayload {
			return nil, reject(obs.ReasonMalformed, "empty envelope member")
		}
		*dst = s
	}
	for _, name := range []string{memberID, memberPayload, memberDID, memberRecipient, memberCreated, memberNonce, memberSignature} {
		if _, ok := root.Get(name); !ok {
			return nil, reject(obs.ReasonMalformed, "missing envelope member")
		}
	}
	for _, id := range []string{p.id, p.contextID, p.taskID} {
		if len(id) > MaxIDBytes || !syntax.Printable(id) {
			return nil, reject(obs.ReasonIdentifier, "id, context_id or task_id is not at most 128 bytes of printable ASCII")
		}
	}
	if len(p.role) > MaxRoleBytes || !syntax.Printable(p.role) {
		return nil, reject(obs.ReasonMalformed, "role is not at most 32 bytes of printable ASCII")
	}
	if !syntax.Nonce(p.nonce) {
		return nil, reject(obs.ReasonIdentifier, "nonce is not 16 to 64 characters of ALPHA, DIGIT, - and _")
	}
	if !syntax.CanonicalBase64(p.payload) || !syntax.CanonicalBase64(p.signature) {
		return nil, reject(obs.ReasonNonCanonical, "payload or signature is not canonical standard base64")
	}
	if p.did, err = did.Parse(didText); err != nil {
		return nil, err
	}
	if p.recipient, err = did.Parse(recipientText); err != nil {
		return nil, err
	}
	if p.created, err = parseCreated(createdText); err != nil {
		return nil, err
	}
	// The input comes from the same parse as the values above (02 §2).
	unsigned, _, _ := root.Without(memberSignature)
	body, err := jcs.Canonical(unsigned)
	if err != nil {
		return nil, err
	}
	p.input = append([]byte(RequestLabel), body...)
	return p, nil
}

func parseMetadata(v jcs.Value) (map[string]string, error) {
	if v.Kind() != jcs.KindObject {
		return nil, reject(obs.ReasonMalformed, "metadata is not an object")
	}
	if v.Len() > MaxMetadataEntries {
		return nil, reject(obs.ReasonMalformed, "metadata has more than 32 entries")
	}
	out := make(map[string]string, v.Len())
	for _, k := range v.Names() {
		e, _ := v.Get(k)
		s, ok := e.Str()
		if !ok {
			return nil, reject(obs.ReasonMalformed, "metadata value is not a string")
		}
		if len(k) > MaxMetadataKeyBytes || !syntax.Token(k) || len(s) > MaxMetadataValueBytes {
			return nil, reject(obs.ReasonMalformed, "metadata key or value breaks its limit")
		}
		out[k] = s
	}
	return out, nil
}

// parseCreated accepts only YYYY-MM-DDThh:mm:ssZ, so one instant has one
// text and an envelope one signing input (08 §1). time.Parse also takes a
// fraction, which formatting the result back shows.
func parseCreated(s string) (time.Time, error) {
	t, err := time.Parse(createdLayout, s)
	if err != nil || t.Format(createdLayout) != s {
		return time.Time{}, reject(obs.ReasonMalformed, "created is not YYYY-MM-DDThh:mm:ssZ")
	}
	return t, nil
}

func reject(reason obs.Reason, detail string) error {
	return core.Reject(reason, obs.Known(detail))
}
