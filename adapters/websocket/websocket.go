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

// Package websocket carries the envelopes of 08-transport.md (spec
// 0.9.0-draft.1.1) over WebSocket: a Server that upgrades an HTTP request and
// answers the messages of the connection, and a Client that opens one.
//
// A message is one text frame with the envelope of package wire, and so is
// its answer (08 §4). Only the envelopes are signed: there is no RFC 9421
// signature on WebSocket, so what both sides know about each other comes from
// the messages, not from the connection. Signatures do not hide anything: the
// payload is readable to whoever terminates TLS (08 §5).
//
// A connection carries one message at a time, and its answer before the next
// message. A refusal is not signed and names no message, so with two of them
// under way nobody could say which one was refused.
package websocket

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/wire"
)

// ErrConfig is returned by NewServer and NewClient for a configuration with a
// missing or invalid part, and by the methods of a value that no constructor
// made.
var ErrConfig = errors.New("websocket: invalid configuration")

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

// Timeouts bound how long a connection may wait. Each must be positive;
// DefaultTimeouts returns usable ones.
type Timeouts struct {
	// Handshake bounds, for a Client, the opening of a connection: TLS and
	// the HTTP request and response that make it a WebSocket. For a Server it
	// bounds only the sending of that response: TLS and the request come
	// before the Server, so the host must set ReadHeaderTimeout of its
	// http.Server.
	Handshake time.Duration
	// Read bounds, for a Server, the time from an answer until the whole next
	// message has arrived, and for a Client the time from a message until its
	// whole answer has arrived.
	Read time.Duration
	// Write bounds the sending of one message or answer.
	Write time.Duration
}

// DefaultTimeouts returns 10 s for the handshake, 60 s for reading and 10 s
// for writing.
func DefaultTimeouts() Timeouts {
	return Timeouts{Handshake: 10 * time.Second, Read: 60 * time.Second, Write: 10 * time.Second}
}

func (t Timeouts) valid() bool { return t.Handshake > 0 && t.Read > 0 && t.Write > 0 }

// agent holds the parts that a Server and a Client both need.
type agent struct {
	clock    clock.Clock
	settings core.Settings
	verifier *wire.Verifier
	signer   *wire.Signer
	timeouts Timeouts
}

func newAgent(c Config, t Timeouts) (*agent, error) {
	if !t.valid() {
		return nil, fmt.Errorf("%w: every timeout must be positive", ErrConfig)
	}
	v, err := wire.NewVerifier(c.Clock, c.Settings, c.Store, c.Resolver, c.Self)
	if err != nil {
		return nil, errors.Join(ErrConfig, err)
	}
	s, err := wire.NewSigner(c.Self, c.Signer)
	if err != nil {
		return nil, errors.Join(ErrConfig, err)
	}
	return &agent{clock: c.Clock, settings: c.Settings, verifier: v, signer: s, timeouts: t}, nil
}

func reject(reason obs.Reason, detail string) error {
	return core.Reject(reason, obs.Known(detail))
}

// trace reports a refusal of this package once. Those of the verifier are
// reported by it. p is what the message says about itself, if it got that far,
// and marked as unverified (00 §7.6).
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

// failure is an error that is only its text, so that it can be a constant.
type failure string

func (f failure) Error() string { return string(f) }

// errPartial marks an error of the connection in the middle of a message.
const errPartial = failure("websocket: the message did not arrive whole")

// read returns the next message. It reads no more than the limit and one byte,
// whatever length the frame announces. A *core.Rejection says that the message
// breaks a rule of 08; every other error is one of the connection.
func (a *agent) read(conn *websocket.Conn) ([]byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(a.timeouts.Read)) // an error shows when reading
	kind, r, err := conn.NextReader()
	if err != nil {
		return nil, err
	}
	if kind != websocket.TextMessage {
		return nil, reject(obs.ReasonMalformed, "the message is not a text frame")
	}
	limit := a.settings.Limits().MaxBodyBytes
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, errors.Join(errPartial, err)
	}
	if int64(len(data)) > limit {
		return nil, reject(obs.ReasonTooLarge, "the message exceeds its limit")
	}
	return data, nil
}

func (a *agent) write(conn *websocket.Conn, data []byte) error {
	_ = conn.SetWriteDeadline(time.Now().Add(a.timeouts.Write)) // an error shows when writing
	return conn.WriteMessage(websocket.TextMessage, data)
}

// refuse reports an answer that this package refuses, and returns the error
// for it. Every other error is one of the connection.
func (a *agent) refuse(ctx context.Context, err error) error {
	if errors.Is(err, core.ErrAuthentication) {
		a.trace(ctx, wire.Parsed{}, err)
		return err
	}
	return connectionError{err}
}
