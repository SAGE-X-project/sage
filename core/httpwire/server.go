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

package httpwire

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/wire"
)

// ServerOptions say where a Server is and what it does with a message.
type ServerOptions struct {
	// Origin is the scheme and authority under which peers reach this agent,
	// such as "https://agent-b.example", without a path. Behind a proxy it
	// is the address of the proxy. A request that was signed for another
	// address is refused (03 §2, E03-22), so with a wrong Origin every request
	// is, with the reason "signature". It begins with "https://", except for a
	// loopback address with PlaintextLoopback.
	Origin string
	// Plaintext says which requests without TLS are taken: none, unless the
	// host decides otherwise. The others are refused like any message that
	// fails, with the reason "plaintext".
	Plaintext Plaintext
	// Handler is the application. Like Precheck, it is called by several
	// goroutines at the same time.
	Handler wire.Handler
	// Precheck, if set, runs before anything that costs a resolution or a
	// signature check, and refuses a message by returning an error. It is for
	// the cookie of 04 §7. Everything it sees is unverified, so it must not
	// act on it. The tracer gets a *core.Rejection as it is, and ReasonCookie
	// for any other error. An agent that answers HPKE inits must set it, to
	// hpke.Responder.Precheck.
	Precheck func(ctx context.Context, p wire.Parsed) error
}

// Server is the endpoint POST /messages of one agent, an http.Handler. It
// answers as 08 §2 says: always HTTP 200 with a WireResponse. The response is
// signed when the message was accepted. Otherwise it is wire.FailureBody
// without any signature, the same to the last header for every reason; the
// reason goes to the tracer. Another path than Path is not the endpoint and
// gets 404. Register it for every method, as in mux.Handle(httpwire.Path, s):
// a pattern with a method would let the mux answer the others with 405.
//
// When a response cannot be signed after the handler has run, the Server ends
// the connection without an answer, by the panic http.ErrAbortHandler that
// net/http knows. It does not recover a panic of the handler.
//
// The Server bounds what it reads, not how long it takes: set ReadTimeout and
// ReadHeaderTimeout on the http.Server. That one answers some requests itself,
// with another status and without an event: a header section over its
// MaxHeaderBytes, which must stay above the 64 KiB of 03, malformed HTTP, and an
// Expect other than 100-continue. A peer that waits for "100 Continue" can see
// that its headers alone were enough for a refusal.
type Server struct {
	agent     *agent
	responder *wire.Responder
	target    string
	plaintext Plaintext
	precheck  func(context.Context, wire.Parsed) error
}

// NewServer returns the endpoint of the agent c.
func NewServer(c Config, o ServerOptions) (*Server, error) {
	a, err := newAgent(c)
	if err != nil {
		return nil, err
	}
	target, err := messagesAt(o.Origin)
	if err != nil {
		return nil, errors.Join(ErrConfig, err)
	}
	if !o.Plaintext.allows(o.Origin) {
		return nil, ErrConfig
	}
	r, err := wire.NewResponder(a.messages, a.envelopes, o.Handler)
	if err != nil {
		return nil, errors.Join(ErrConfig, err)
	}
	return &Server{agent: a, responder: r, target: target, plaintext: o.Plaintext, precheck: o.Precheck}, nil
}

// messagesAt returns the target URI of the endpoint at origin.
func messagesAt(origin string) (string, error) {
	return httpsig.TargetFrom(origin, &http.Request{RequestURI: Path})
}

// ServeHTTP answers one request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != Path {
		http.NotFound(w, r)
		return
	}
	if s == nil || s.responder == nil {
		writeFailure(w)
		return
	}
	ctx := r.Context()
	req, parsed, err := s.read(r)
	if err != nil {
		s.agent.trace(ctx, parsed, err)
		writeFailure(w)
		return
	}
	// The envelope names its sender, and the request must be signed by the
	// same agent.
	if _, err := s.agent.verifier.VerifyRequest(ctx, req, httpsig.Expect{DID: parsed.DID()}); err != nil {
		writeFailure(w)
		return
	}
	answer, err := s.responder.Respond(ctx, req.Body)
	if err != nil && !errors.Is(err, wire.ErrUnanswered) {
		writeFailure(w)
		return
	}
	if err == nil {
		err = s.write(ctx, w, answer.Bytes(), req)
	}
	if err != nil {
		s.agent.unanswered(ctx, obs.Unverified(parsed.ID()))
		panic(http.ErrAbortHandler)
	}
}

// read makes every check that costs neither a resolution nor a signature
// check. Each can only refuse the request (08 §1).
func (s *Server) read(r *http.Request) (httpsig.Request, wire.Parsed, error) {
	var none wire.Parsed
	lim := s.agent.settings.Limits()
	req := httpsig.Request{Method: r.Method, Target: s.target, Header: r.Header}
	if err := s.plaintext.Check(r); err != nil {
		return req, none, err
	}
	if r.Method != http.MethodPost || r.RequestURI != Path {
		return req, none, reject(obs.ReasonMalformed, "the request is not POST /messages")
	}
	if !strings.EqualFold(oneValue(r.Header, "Content-Type"), contentType) {
		return req, none, reject(obs.ReasonMalformed, "Content-Type is not application/json")
	}
	// An unsigned request is refused before its body is read.
	sig, err := httpsig.Parse(r.Header, "", lim)
	if err != nil {
		return req, none, err
	}
	if !slices.ContainsFunc(sig.Components(), func(c httpsig.Component) bool { return c.Name() == "x-sage-did" }) {
		return req, none, reject(obs.ReasonCoverage, "the signature does not cover x-sage-did")
	}
	if req.Body, err = readBody(r, lim.MaxBodyBytes); err != nil {
		return req, none, err
	}
	p, err := wire.Parse(req.Body, lim)
	if err != nil {
		return req, none, err
	}
	if err := checkHeaders(r.Header, p); err != nil {
		return req, p, err
	}
	if s.precheck != nil {
		if err := s.precheck(r.Context(), p); err != nil {
			return req, p, refusal(err)
		}
	}
	return req, p, nil
}

// refusal returns the rejection that a Precheck gave, or one for its error.
func refusal(err error) error {
	var r *core.Rejection
	if errors.As(err, &r) {
		return r
	}
	return reject(obs.ReasonCookie, "the precheck refused the message")
}

// unanswered reports that a request was handled and gets no answer. The signer
// also fails when the peer has gone and the context has ended.
func (a *agent) unanswered(ctx context.Context, id obs.Detail) {
	detail := "the response cannot be signed; the connection is closed without an answer"
	if ctx.Err() != nil {
		detail = "the request ended before its response was signed"
	}
	a.settings.Trace(ctx, obs.Event{Outcome: obs.OutcomeDiagnostic, Stage: obs.StageDeliver, MessageID: id, Detail: obs.Known(detail)})
}

// readBody returns the body of r.
func readBody(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	data, err := readAll(r.Body, r.ContentLength, limit)
	var host *http.MaxBytesError // the limit of the host, if it has a lower one
	switch {
	case errors.As(err, &host):
		return nil, reject(obs.ReasonTooLarge, "the body exceeds the limit of the host")
	case err != nil && !errors.Is(err, core.ErrAuthentication):
		return nil, reject(obs.ReasonMalformed, "the body could not be read")
	}
	return data, err
}

// readAll reads a body of at most limit bytes. size is its announced length,
// or -1. An error of body itself is returned as it is.
func readAll(body io.Reader, size, limit int64) ([]byte, error) {
	if size > limit {
		return nil, reject(obs.ReasonTooLarge, "the body exceeds its limit")
	}
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, reject(obs.ReasonTooLarge, "the body exceeds its limit")
	}
	return data, nil
}

// write signs and sends the response to an accepted request (08 §3, 03 §4).
func (s *Server) write(ctx context.Context, w http.ResponseWriter, body []byte, req httpsig.Request) error {
	now, err := clock.Read(s.agent.clock)
	if err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Cache-Control", "no-store")
	fields, err := s.agent.signer.SignResponse(ctx, httpsig.Response{Status: http.StatusOK, Header: h, Body: body}, req,
		httpsig.Params{Created: now.Unix()})
	if err != nil {
		return err
	}
	fields.Apply(h)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body) // an error means that the peer is gone
	return nil
}

// writeFailure writes the one answer to every request that was not accepted
// (08 §2). It always closes the connection, because net/http does so by itself
// for some reasons only, such as a body that was not read to its end.
func writeFailure(w http.ResponseWriter) {
	h := w.Header()
	clear(h)
	h.Set("Content-Type", contentType)
	h.Set("Cache-Control", "no-store")
	h.Set("Connection", "close")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, wire.FailureBody)
}
