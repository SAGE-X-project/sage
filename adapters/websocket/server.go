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

package websocket

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/wire"
)

// linger is how long a Server waits, after a refusal, for the peer to end the
// connection. Closing it at once could destroy the answer on its way, when the
// peer is still sending.
const linger = time.Second

// ServerOptions say what a Server does with a message.
type ServerOptions struct {
	// Handler is the application. Like Precheck, it is called by several
	// goroutines at the same time, one for each connection. Its context ends
	// with Server.Close, but not when the peer goes away, which nobody notices
	// before the answer is sent.
	Handler wire.Handler
	// Precheck, if set, runs before anything that costs a resolution or a
	// signature check, and refuses a message by returning an error. It is for
	// the cookie of 04 §7. Everything it sees is unverified, so it must not
	// act on it. The tracer gets a *core.Rejection as it is, and ReasonCookie
	// for any other error. An agent that answers HPKE inits must set it, to
	// hpke.Responder.Precheck.
	Precheck func(ctx context.Context, p wire.Parsed) error
	// Plaintext says which connections without TLS (ws) are taken: none,
	// unless the host decides otherwise. The others get an HTTP error, and the
	// tracer the reason "plaintext".
	Plaintext httpwire.Plaintext
	Timeouts  Timeouts
}

// Server is the WebSocket endpoint of one agent, an http.Handler; 08 names no
// path for it. It answers each message with a signed WireResponse, or with
// wire.FailureBody, the same for every reason, and then ends the connection.
// The reason goes to the tracer. Only a peer that breaks the framing of
// WebSocket itself, so that there is no message, gets a close frame that names
// its mistake.
//
// A request that asks for no WebSocket, or comes from a web page of another
// origin, gets an HTTP error. Middleware in front of the Server must pass on
// http.Hijacker, or every request gets one.
//
// When a response cannot be signed after the handler has run, the Server ends
// the connection without an answer. It does not recover a panic of the
// handler; net/http does, and the connection ends.
//
// The Server bounds the time and the size of the messages that it reads. The
// host bounds what comes before, with ReadHeaderTimeout of its http.Server, and
// the number of connections, in the net.Listener. It must wrap the listener for
// TCP and then call http.Server.ServeTLS: net/http does not see TLS in a
// wrapped tls.Listener, and Plaintext then refuses every request.
//
// The http.Server forgets a connection once it is a WebSocket, so neither its
// Shutdown nor its Close ends those. Close of this Server does.
type Server struct {
	agent     *agent
	responder *wire.Responder
	plaintext httpwire.Plaintext
	precheck  func(context.Context, wire.Parsed) error
	upgrader  websocket.Upgrader
	closed    context.Context
	end       context.CancelFunc
}

// NewServer returns the endpoint of the agent c.
func NewServer(c Config, o ServerOptions) (*Server, error) {
	a, err := newAgent(c, o.Timeouts)
	if err != nil {
		return nil, err
	}
	if o.Plaintext > httpwire.PlaintextBehindProxy {
		return nil, ErrConfig
	}
	r, err := wire.NewResponder(a.verifier, a.signer, o.Handler)
	if err != nil {
		return nil, errors.Join(ErrConfig, err)
	}
	s := &Server{agent: a, responder: r, plaintext: o.Plaintext, precheck: o.Precheck, upgrader: websocket.Upgrader{HandshakeTimeout: o.Timeouts.Handshake}}
	s.closed, s.end = context.WithCancel(context.Background())
	return s, nil
}

// Close ends every connection and refuses new ones. It does not wait for the
// handlers that are running; their context has ended, and what they return is
// not sent.
func (s *Server) Close() {
	if s != nil && s.end != nil {
		s.end()
	}
}

// ServeHTTP turns the request into a WebSocket connection and answers its
// messages until the connection ends.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.responder == nil || s.closed.Err() != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if err := s.plaintext.Check(r); err != nil {
		s.agent.trace(r.Context(), wire.Parsed{}, err)
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return // Upgrade has answered or closed the connection
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(s.closed, func() {
		cancel()
		_ = conn.Close()
	})
	defer stop()
	for s.serve(ctx, conn) {
		continue
	}
}

// serve answers the next message and reports whether the connection goes on.
func (s *Server) serve(ctx context.Context, conn *websocket.Conn) bool {
	data, err := s.agent.read(conn)
	if err != nil && ctx.Err() != nil {
		return false // Close has ended the connection, not the peer
	}
	if errors.Is(err, errPartial) {
		err = reject(obs.ReasonMalformed, "the message could not be read")
	}
	var answer wire.SignedResponse
	switch {
	case err == nil:
		answer, err = s.answer(ctx, data)
	case errors.Is(err, core.ErrAuthentication):
		s.agent.trace(ctx, wire.Parsed{}, err)
	default:
		return false // the connection ended between two messages
	}
	switch {
	case err == nil:
		return s.agent.write(conn, answer.Bytes()) == nil
	case errors.Is(err, wire.ErrUnanswered): // whatever else it wraps
		s.agent.settings.Trace(ctx, obs.Event{Outcome: obs.OutcomeDiagnostic, Stage: obs.StageDeliver,
			Detail: obs.Known("the response cannot be signed; the connection is closed without an answer")})
	case s.agent.write(conn, []byte(wire.FailureBody)) == nil:
		hangUp(conn)
	}
	return false
}

// answer returns the signed response to a message.
func (s *Server) answer(ctx context.Context, data []byte) (wire.SignedResponse, error) {
	if s.precheck != nil {
		// The verifier reports what cannot be parsed.
		if p, err := wire.Parse(data, s.agent.settings.Limits()); err == nil {
			if err := s.check(ctx, p); err != nil {
				s.agent.trace(ctx, p, err)
				return wire.SignedResponse{}, err
			}
		}
	}
	return s.responder.Respond(ctx, data)
}

func (s *Server) check(ctx context.Context, p wire.Parsed) error {
	err := s.precheck(ctx, p)
	var r *core.Rejection
	if err == nil || errors.As(err, &r) {
		return err
	}
	return reject(obs.ReasonCookie, "the precheck refused the message")
}

// hangUp says that the connection ends, always with the same code, and waits
// for the peer to end it too.
func hangUp(conn *websocket.Conn) {
	deadline := time.Now().Add(linger)
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, ""), deadline)
	_ = conn.SetReadDeadline(deadline)
	for {
		if _, _, err := conn.NextReader(); err != nil {
			return
		}
	}
}
