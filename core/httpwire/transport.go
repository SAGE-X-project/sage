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
	"fmt"
	"io"
	"net/http"

	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/wire"
)

// ErrRequest is returned by RoundTrip for a request that cannot be sent signed:
// one that has a signature already, names in Host another authority than its
// URL, has user information in its URL or trailers, has a URL with characters
// that need an escape, or has a body over MaxDigestBodyBytes of the limits. For
// a URL that is not in normal form, such as one with upper-case letters in the
// host or with the default port, the error is httpsig.ErrOrigin.
var ErrRequest = errors.New("httpwire: the request cannot be sent signed")

// TransportOptions say whom a Transport talks to.
type TransportOptions struct {
	// Peer is the agent that answers. A response that it did not sign is an
	// error.
	Peer did.DID
	// UnsignedHeaders names the response headers that the caller gets even
	// when the signature does not cover them, such as "Retry-After". Anyone
	// on the way can have set or changed them. All others are removed.
	UnsignedHeaders []string
}

// Transport is the http.RoundTripper of one agent for the HTTP endpoints of one
// peer that carry no envelope of 08, such as an Endpoint. It signs each request
// per 03 and returns only a response that the peer signed for that request
// (E03-20). It is safe for concurrent use.
//
// It holds the whole request and the whole response in memory. The response is
// limited by MaxResponseBytes of the fetch.Client, 1 MiB by default.
//
// The signature of the request covers the method, the URL, the body,
// Content-Type for a request with a body, X-SAGE-DID and Date. A request with a
// body and without a Content-Type is sent as application/octet-stream. Any other
// header is sent, but the peer cannot trust it.
//
// An http.Client follows a redirect only if UnsignedHeaders has "Location".
// Then anyone on the way can choose what this agent signs next on the same
// origin, for a 307 or 308 with the method and the body of the first request.
// Leave it out, or decide in CheckRedirect.
//
// With a fetch.Client that reuses connections, net/http sends a request without
// a body again when the connection ends before an answer. If the first one
// arrived, the peer refuses the second as a replay. An httptrace.ClientTrace
// sees what was received, before any check.
type Transport struct {
	agent    *agent
	http     *fetch.Client
	peer     did.DID
	unsigned []string
}

// NewTransport returns a Transport of the agent c that connects through f, as
// for NewClient.
func NewTransport(c Config, f *fetch.Client, o TransportOptions) (*Transport, error) {
	unsigned, err := headerNames(o.UnsignedHeaders)
	if err != nil || f == nil || o.Peer.IsZero() {
		return nil, ErrConfig
	}
	a, err := newAgent(c)
	if err != nil {
		return nil, err
	}
	return &Transport{agent: a, http: f, peer: o.Peer, unsigned: unsigned}, nil
}

// RoundTrip sends r signed and returns the verified response. The error wraps
// core.ErrAuthentication when an HTTP answer came and failed a check, and nothing
// of that answer is returned. An unsigned 401 is one: the peer refused the
// request, or someone on the way says so. The errors of package fetch are those
// of the connection, also when it ends within an answer or the headers are over
// the limit; they are not reported to the tracer.
func (t *Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		defer func() { _ = r.Body.Close() }() // a RoundTripper closes it on every path
	}
	if t == nil || t.agent == nil {
		return nil, ErrConfig
	}
	req, err := t.sign(r)
	if err != nil {
		return nil, err
	}
	hr := r.Clone(r.Context()) // keeps Response, by which fetch knows a redirect
	hr.Header, hr.GetBody, hr.TransferEncoding = req.Header.Clone(), nil, nil
	hr.Body, hr.ContentLength = http.NoBody, int64(len(req.Body))
	if len(req.Body) > 0 {
		hr.Body = io.NopCloser(bytes.NewReader(req.Body))
	}
	resp, err := t.http.RoundTrip(hr)
	if err != nil {
		return nil, t.agent.refuse(r.Context(), err)
	}
	defer func() { _ = resp.Body.Close() }()
	return t.verify(r, req, resp)
}

// sign returns the signed request, with the whole body of r.
func (t *Transport) sign(r *http.Request) (httpsig.Request, error) {
	var none httpsig.Request
	if r.URL == nil || r.URL.User != nil || r.Host != "" && r.Host != r.URL.Host || len(r.Trailer) > 0 {
		return none, ErrRequest
	}
	target, err := httpsig.TargetFrom(r.URL.Scheme+"://"+r.URL.Host, &http.Request{RequestURI: r.URL.RequestURI()})
	if err != nil {
		return none, err
	}
	req := httpsig.Request{Method: r.Method, Target: target, Header: r.Header.Clone()}
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	if req.Header == nil {
		req.Header = http.Header{}
	}
	if req.Body, err = t.body(r); err != nil {
		return none, err
	}
	if len(req.Body) > 0 && len(lines(req.Header, "Content-Type")) == 0 {
		req.Header.Set("Content-Type", "application/octet-stream") // 03 §3: omitted only without a body
	}
	params, err := wire.NewParams(t.agent.clock)
	if err != nil {
		return none, err
	}
	req.Header.Set(httpsig.FieldSAGEDID, t.agent.self)
	req.Header.Set("Date", params.Created.UTC().Format(http.TimeFormat))
	fields, err := t.agent.signer.SignRequest(r.Context(), req, httpsig.Params{Created: params.Created.Unix(), Nonce: params.Nonce})
	if errors.Is(err, httpsig.ErrSignMessage) {
		return none, fmt.Errorf("%w: %w", ErrRequest, err)
	}
	if err != nil {
		return none, err
	}
	fields.Apply(req.Header)
	return req, nil
}

func (t *Transport) body(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	limit := t.agent.settings.Limits().MaxDigestBodyBytes
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: the body is over the limit", ErrRequest)
	}
	return data, nil
}

// verify returns the response with what its signature covers.
func (t *Transport) verify(r *http.Request, req httpsig.Request, resp *http.Response) (*http.Response, error) {
	ctx := r.Context()
	lim := t.agent.settings.Limits()
	sig, err := httpsig.Parse(resp.Header, "", lim) // the body of an unsigned answer is not read
	if err != nil {
		return nil, t.agent.refuse(ctx, err)
	}
	size := resp.ContentLength
	if r.Method == http.MethodHead {
		size = -1 // that of the answer to a GET
	}
	body, err := readAll(resp.Body, size, lim.MaxDigestBodyBytes)
	if err != nil {
		return nil, t.agent.refuse(ctx, err)
	}
	if _, err := t.agent.verifier.VerifyResponse(ctx, httpsig.Response{Status: resp.StatusCode, Header: resp.Header, Body: body}, req,
		httpsig.Expect{DID: t.peer}); err != nil {
		return nil, err
	}
	return &http.Response{
		// The reason phrase as sent is not signed.
		Status:     fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode)),
		StatusCode: resp.StatusCode, Proto: resp.Proto, ProtoMajor: resp.ProtoMajor, ProtoMinor: resp.ProtoMinor,
		Header: keepHeaders(resp.Header, coveredHeaders(sig), t.unsigned),
		Body:   io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)),
		Request: r, TLS: resp.TLS,
	}, nil
}

// refuse reports an answer that this package refuses, and returns the error for
// it. An answer over the limit of the fetch.Client is one too. An error of the
// connection is returned as it is.
func (a *agent) refuse(ctx context.Context, err error) error {
	if errors.Is(err, fetch.ErrTooLarge) {
		err = reject(obs.ReasonTooLarge, "the body exceeds its limit")
	}
	a.trace(ctx, wire.Parsed{}, err)
	return err
}
