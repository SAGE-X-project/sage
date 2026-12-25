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

// Package httpwire carries the envelopes of 08-transport.md (spec
// 0.9.0-draft.1.1) over HTTP: a Server for the endpoint POST /messages, and a
// Client that sends a message to one.
//
// These two sign and verify twice. The envelope signature (package wire) protects
// the message and its answer; the RFC 9421 signature (package httpsig)
// protects the HTTP request and response around them (E08-05). There is no
// mode without one of them, and what either side hands to the application has
// passed every check of both.
//
// Signatures do not hide anything: the payload is readable to whoever
// terminates TLS (08 §5). So both sides need TLS, except to a loopback address
// when the host allows it: a server by Plaintext, a client by the policy of its
// fetch.Client (E08-14).
//
// For HTTP endpoints that carry no envelope, such as those of an MCP server,
// there are an Endpoint, which protects an http.Handler, and a Transport, the
// http.RoundTripper for one. They sign and verify the HTTP messages only.
package httpwire

import (
	"context"
	"errors"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/wire"
)

// Path is the path of the one endpoint of 08 §3.
const Path = "/messages"

const contentType = "application/json"

// ErrConfig is returned by NewServer and NewClient for a configuration with a
// missing or invalid part, and by the methods of a Client not made by
// NewClient.
var ErrConfig = errors.New("httpwire: invalid configuration")

// Config is the agent that sends or receives. Every field is required.
type Config struct {
	Clock clock.Clock
	// Settings holds the limits and the tracer, which gets one event for
	// each refused message.
	Settings core.Settings
	// Store keeps the nonces of received messages. All servers of one agent
	// need the same one, in every process and for every transport: with a
	// store of its own, each would accept the same message once. A store that
	// is lost on a restart must know when it was restored (replay.Store). A
	// Client reserves nothing in it.
	Store    replay.Store
	Resolver did.KeyResolver
	// Self is the DID of this agent, and Signer holds its signing key
	// (06 §3.1). If the registry does not list that key for Self, every peer
	// refuses what this agent sends.
	Self   did.DID
	Signer crypto.Signer
}

// agent holds the four parts that a Server and a Client both need.
type agent struct {
	clock    clock.Clock
	settings core.Settings
	self     string

	messages  *wire.Verifier
	envelopes *wire.Signer
	verifier  *httpsig.Verifier
	signer    *httpsig.Signer
}

func newAgent(c Config) (*agent, error) {
	a := &agent{clock: c.Clock, settings: c.Settings, self: c.Self.String()}
	var err error
	if a.messages, err = wire.NewVerifier(c.Clock, c.Settings, c.Store, c.Resolver, c.Self); err != nil {
		return nil, errors.Join(ErrConfig, err)
	}
	if a.verifier, err = httpsig.NewVerifier(c.Clock, c.Settings, c.Store, c.Resolver); err != nil {
		return nil, errors.Join(ErrConfig, err)
	}
	if a.envelopes, err = wire.NewSigner(c.Self, c.Signer); err != nil {
		return nil, errors.Join(ErrConfig, err)
	}
	keyid, err := did.ParseKeyRef(c.Self.String())
	if err != nil {
		return nil, errors.Join(ErrConfig, err)
	}
	if a.signer, err = httpsig.NewSigner(keyid, c.Signer); err != nil {
		return nil, errors.Join(ErrConfig, err)
	}
	return a, nil
}

func reject(reason obs.Reason, detail string) error {
	return core.Reject(reason, obs.Known(detail))
}

// trace reports a refusal of this package once. Those of the two verifiers
// are reported by them. p is what the message says about itself, if it got
// that far, and marked as unverified (00 §7.6).
func (a *agent) trace(ctx context.Context, p wire.Parsed, err error) {
	var r *core.Rejection
	if !errors.As(err, &r) {
		return
	}
	e := r.Event(a.settings.Spec())
	if p.ID() != "" {
		e.Subject = obs.Unverified(p.DID().AsSent())
		e.MessageID = obs.Unverified(p.ID())
	}
	a.settings.Trace(ctx, e)
}
