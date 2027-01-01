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
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/wire"
)

// EndpointOptions say what an Endpoint protects.
type EndpointOptions struct {
	// Origin is the scheme and authority under which peers reach this agent,
	// as in ServerOptions.
	Origin string
	// Plaintext says which requests without TLS are taken, as in ServerOptions.
	Plaintext Plaintext
	// Challenge is the constant WWW-Authenticate value of every 401 answer,
	// such as `Signature realm="agent-b"` (03 §5, Failure reporting).
	Challenge string
	// Handler is the application. It runs only for a request that passed
	// every step of 03 §5. That says who asks, not that they may: every active
	// agent of the registry gets here. The Handler learns from RequestFrom who
	// signed the request and decides whether to serve them.
	Handler http.Handler
	// UnsignedHeaders names the request headers that the Handler gets even
	// when the signature does not cover them, such as "Accept". Anyone on the
	// way can have set or changed them. All others reach the Handler only when
	// the signature covers them, so do not list one that it relies on.
	UnsignedHeaders []string
}

// Endpoint protects a http.Handler whose requests carry no envelope of 08, such
// as that of an MCP server: it verifies each request and signs each response
// per 03. It holds the whole request and the whole response in memory, up to
// MaxDigestBodyBytes of the limits (at most 16 MiB) each, because a signature
// covers the digest of the whole body. The body of a request is read before
// its signature is checked, so bound the connections, or that limit, by the
// memory that strangers may use.
//
// The Handler gets a request with what the signature covers: the method, the
// path and query, the body, Host set to the authority of the Origin, and the
// covered headers, each as the one value that was signed. RemoteAddr and TLS
// are those of the connection, whose own headers, such as Connection and Upgrade,
// are not passed on. The response is sent when the Handler returns,
// so nothing can be streamed: the ResponseWriter has no Flush and no Hijack,
// and a response without end is never sent. One over the limit becomes a
// signed 500 without a body. The signature covers the status, Content-Type and
// the body; the other headers of a response are sent, but the peer cannot trust
// them. Cache-Control is no-store unless the Handler sets it, so that no cache
// on the way gives the answer to someone else.
//
// Every request that does not verify gets the same 401 answer; the reason goes
// to the tracer. When a response cannot be signed, the connection ends without
// an answer. An Endpoint does not recover a panic of the Handler, except
// http.ErrAbortHandler after a write over the limit. As for a Server, the
// timeouts are those of the http.Server, which answers some requests itself. What
// stands before the Endpoint, such as a http.ServeMux that redirects to a clean
// path or answers 405, answers without a signature.
type Endpoint struct {
	agent     *agent
	origin    string
	plaintext Plaintext
	challenge string
	handler   http.Handler
	unsigned  []string
}

// NewEndpoint returns the Endpoint of the agent c.
func NewEndpoint(c Config, o EndpointOptions) (*Endpoint, error) {
	a, err := newAgent(c)
	if err != nil {
		return nil, err
	}
	if _, err := messagesAt(o.Origin); err != nil {
		return nil, errors.Join(ErrConfig, err)
	}
	unsigned, err := headerNames(o.UnsignedHeaders)
	if err != nil || !o.Plaintext.allows(o.Origin) || o.Handler == nil || o.Challenge == "" || !fieldValue(o.Challenge) {
		return nil, ErrConfig
	}
	return &Endpoint{agent: a, origin: o.Origin, plaintext: o.Plaintext, challenge: o.Challenge, handler: o.Handler, unsigned: unsigned}, nil
}

type requestKey struct{}

// RequestFrom returns the verified request that the Handler of an Endpoint
// serves, by the context of its *http.Request. It reports false in a handler
// that no Endpoint protects, so a handler that needs to know its caller must
// refuse the request then.
func RequestFrom(ctx context.Context) (httpsig.VerifiedRequest, bool) {
	v, ok := ctx.Value(requestKey{}).(httpsig.VerifiedRequest)
	return v, ok && v.Valid()
}

// ServeHTTP verifies r, lets the Handler answer it and signs the response.
func (e *Endpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if e == nil || e.handler == nil {
		panic(http.ErrAbortHandler) // not made by NewEndpoint: there is no challenge for a 401
	}
	ctx := r.Context()
	req, covered, err := e.read(r)
	if err != nil {
		e.agent.trace(ctx, wire.Parsed{}, err)
		e.unauthorized(w)
		return
	}
	v, err := e.agent.verifier.VerifyRequest(ctx, req, httpsig.Expect{})
	if err != nil {
		e.unauthorized(w)
		return
	}
	out := &bufferedResponse{header: http.Header{}, limit: e.agent.settings.Limits().MaxDigestBodyBytes, head: r.Method == http.MethodHead}
	e.handle(out, e.verified(r, req, v, covered))
	if out.over {
		e.diagnose(ctx, "the handler's response is over the limit; a 500 answer is sent instead")
		out = &bufferedResponse{status: http.StatusInternalServerError, sent: http.Header{}}
	}
	if err := e.write(ctx, w, out, req); err != nil {
		e.agent.unanswered(ctx, obs.Detail{})
		panic(http.ErrAbortHandler)
	}
}

// handle runs the Handler. httputil.ReverseProxy and others panic with
// http.ErrAbortHandler when a write fails, which is no reason to end the
// connection here: nothing is sent yet.
func (e *Endpoint) handle(out *bufferedResponse, r *http.Request) {
	defer func() {
		if !out.over {
			return
		}
		if p := recover(); p != nil && p != http.ErrAbortHandler {
			panic(p)
		}
	}()
	e.handler.ServeHTTP(out, r)
}

func (e *Endpoint) diagnose(ctx context.Context, detail string) {
	e.agent.settings.Trace(ctx, obs.Event{Outcome: obs.OutcomeDiagnostic, Stage: obs.StageDeliver, Detail: obs.Known(detail)})
}

// read returns the request as its signer sees it and the names of the headers
// that the signature covers. An unsigned request is refused before its body is
// read.
func (e *Endpoint) read(r *http.Request) (httpsig.Request, []string, error) {
	req := httpsig.Request{Method: r.Method, Header: r.Header}
	err := e.plaintext.Check(r)
	if err != nil {
		return req, nil, err
	}
	if req.Target, err = httpsig.TargetFrom(e.origin, r); err != nil {
		return req, nil, reject(obs.ReasonMalformed, "the request-target is not a path")
	}
	lim := e.agent.settings.Limits()
	sig, err := httpsig.Parse(r.Header, "", lim)
	if err != nil {
		return req, nil, err
	}
	if req.Body, err = readBody(r, lim.MaxDigestBodyBytes); err != nil {
		return req, nil, err
	}
	return req, coveredHeaders(sig), nil
}

// verified returns the request that the Handler gets.
func (e *Endpoint) verified(r *http.Request, req httpsig.Request, v httpsig.VerifiedRequest, covered []string) *http.Request {
	out := r.WithContext(context.WithValue(r.Context(), requestKey{}, v))
	out.Header = keepHeaders(r.Header, covered, e.unsigned)
	out.Body, out.ContentLength = io.NopCloser(bytes.NewReader(req.Body)), int64(len(req.Body))
	out.TransferEncoding, out.Trailer = nil, nil
	_, out.Host, _ = strings.Cut(e.origin, "://")
	return out
}

// unauthorized writes the one answer to every request that does not verify.
func (e *Endpoint) unauthorized(w http.ResponseWriter) {
	_ = httpsig.WriteAuthenticationFailure(w, e.challenge) // an error means that the peer is gone
}

// write signs and sends the response of the Handler.
func (e *Endpoint) write(ctx context.Context, w http.ResponseWriter, out *bufferedResponse, req httpsig.Request) error {
	now, err := clock.Read(e.agent.clock)
	if err != nil {
		return err
	}
	out.finish()
	resp := httpsig.Response{Status: out.status, Header: out.sent, Body: out.body.Bytes()}
	fields, err := e.agent.signer.SignResponse(ctx, resp, req, httpsig.Params{Created: now.Unix()})
	if err != nil {
		return err
	}
	h := w.Header()
	for name, values := range out.sent {
		h[name] = values
	}
	fields.Apply(h)
	w.WriteHeader(out.status)
	_, _ = w.Write(resp.Body) // an error means that the peer is gone
	return nil
}

// ErrResponseTooLarge is what the Handler of an Endpoint gets for a write over
// the limit.
var ErrResponseTooLarge = errors.New("httpwire: the response is over the limit")

// bufferedResponse is the http.ResponseWriter of the Handler. It is neither a Flusher
// nor a Hijacker.
type bufferedResponse struct {
	header http.Header // as the Handler changes it
	sent   http.Header // as it was at WriteHeader
	status int
	body   bytes.Buffer
	limit  int64
	head   bool // the request is HEAD, whose response has no body
	over   bool
}

func (r *bufferedResponse) Header() http.Header { return r.header }

// WriteHeader takes the first final status. An informational one (1xx) cannot
// be signed and is not sent.
func (r *bufferedResponse) WriteHeader(status int) {
	if r.sent != nil || status >= 100 && status < 200 {
		return
	}
	r.status, r.sent = status, r.header.Clone()
}

func (r *bufferedResponse) Write(b []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	switch {
	case r.status == http.StatusNoContent || r.status == http.StatusNotModified:
		return 0, http.ErrBodyNotAllowed
	case r.head:
		return len(b), nil
	case int64(r.body.Len())+int64(len(b)) > r.limit:
		r.over = true
		return 0, ErrResponseTooLarge
	}
	return r.body.Write(b)
}

// finish makes the headers those that net/http will send, so that the signature
// covers what the peer sees. It removes the ones that this package or net/http
// sets, X-SAGE-DID, which says who signed a request, and those that announce or
// carry trailers, which no signature covers.
func (r *bufferedResponse) finish() {
	r.WriteHeader(http.StatusOK)
	drop := []string{httpsig.FieldSignature, httpsig.FieldSignatureInput, httpsig.FieldContentDigest, http.CanonicalHeaderKey(httpsig.FieldSAGEDID),
		"Content-Length", "Transfer-Encoding", "Trailer"}
	if r.status == http.StatusNotModified {
		drop = append(drop, "Content-Type")
	}
	out := http.Header{}
	for name, values := range r.sent {
		if key := http.CanonicalHeaderKey(name); !strings.HasPrefix(name, http.TrailerPrefix) && !slices.Contains(drop, key) {
			out[key] = append(out[key], values...)
		}
	}
	if len(out["Content-Type"]) == 0 && out.Get("Content-Encoding") == "" && r.body.Len() > 0 {
		out.Set("Content-Type", http.DetectContentType(r.body.Bytes()))
	}
	if len(out["Cache-Control"]) == 0 {
		out.Set("Cache-Control", "no-store")
	}
	r.sent = out
}

// coveredHeaders returns the canonical names of the headers that sig covers.
func coveredHeaders(sig httpsig.Parsed) []string {
	var out []string
	for _, c := range sig.Components() {
		if !strings.HasPrefix(c.Name(), "@") && !c.Has("req") {
			out = append(out, http.CanonicalHeaderKey(c.Name()))
		}
	}
	return out
}

// connectionHeader tells if key, in canonical form, is a header of the
// connection (RFC 9110 §7.6.1).
func connectionHeader(key string) bool {
	switch key {
	case "Connection", "Keep-Alive", "Proxy-Connection", "Te", "Transfer-Encoding", "Upgrade":
		return true
	}
	return false
}

// keepHeaders returns the headers of h that covered or unsigned names. A
// covered one has the one value that was signed (03 §2, RFC 9421 §2.1): someone
// on the way can divide it into lines at a comma, and Header.Get would then
// return a part of it.
//
// The headers of the connection are left out in any case. A proxy behind the
// Endpoint would remove each header that Connection names, also one that the
// host added to say who the caller is.
func keepHeaders(h http.Header, covered, unsigned []string) http.Header {
	out := http.Header{}
	for name, values := range h {
		switch key := http.CanonicalHeaderKey(name); {
		case connectionHeader(key):
		case slices.Contains(covered, key):
			signed := make([]string, len(values))
			for i, v := range values {
				signed[i] = strings.Trim(v, " \t")
			}
			out[key] = []string{strings.Join(signed, ", ")}
		case slices.Contains(unsigned, key):
			out[key] = append(out[key], values...)
		}
	}
	return out
}

// headerNames returns the canonical form of names, each of which must be a
// token.
func headerNames(names []string) ([]string, error) {
	const token = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	out := make([]string, 0, len(names))
	for _, name := range names {
		if name == "" || strings.ContainsFunc(name, func(c rune) bool { return !strings.ContainsRune(token, c) }) {
			return nil, ErrConfig
		}
		out = append(out, http.CanonicalHeaderKey(name))
	}
	return out, nil
}
