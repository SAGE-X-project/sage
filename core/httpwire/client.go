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
	"net/http"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/wire"
)

// Client sends messages of one agent. It is safe for concurrent use.
type Client struct {
	agent *agent
	http  *fetch.Client
}

// NewClient returns a client of the agent c that connects through f, which
// decides which addresses it may reach: fetch.NewRegistry for the endpoints of
// registry records, fetch.NewOperator for addresses that the operator of this
// host configured.
func NewClient(c Config, f *fetch.Client) (*Client, error) {
	if f == nil {
		return nil, ErrConfig
	}
	a, err := newAgent(c)
	if err != nil {
		return nil, err
	}
	return &Client{agent: a, http: f}, nil
}

// Send signs m, sends it to the endpoint POST /messages at origin, such as
// "https://agent-b.example", and returns the verified response of m.Recipient.
// The host sets m.ID; it follows no redirect and sends nothing twice.
//
// No error means that the recipient signed the response, not that it did what
// the message asked: look at VerifiedResponse.Outcome, which can also be Failure
// and InternalError.
//
// An error means that there is no response, not that the message was not
// handled. It wraps core.ErrAuthentication when an HTTP answer came and failed a
// check. That a peer refused the message looks the same, because a refusal is
// not signed and anyone can have written it; nothing of such an answer is
// returned. ErrMetadata, wire.ErrMessage, an error of the signer or the clock,
// and httpsig.ErrOrigin for an origin that is not a scheme and an authority in
// normal form come before anything is sent. The errors of package fetch are
// those of the connection, also when it ends within an answer or carries
// something else than HTTP; they are not reported to the tracer.
func (c *Client) Send(ctx context.Context, origin string, m wire.Message) (wire.VerifiedResponse, error) {
	var none wire.VerifiedResponse
	if c == nil || c.agent == nil {
		return none, ErrConfig
	}
	target, err := messagesAt(origin)
	if err != nil {
		return none, err
	}
	envelope, err := wire.NewParams(c.agent.clock)
	if err != nil {
		return none, err
	}
	sent, err := c.agent.envelopes.SignMessage(ctx, m, envelope)
	if err != nil {
		return none, err
	}
	req, err := c.request(ctx, target, sent)
	if err != nil {
		return none, err
	}
	resp, err := c.exchange(ctx, req, sent.Recipient())
	if err != nil {
		return none, err
	}
	return c.agent.messages.VerifyResponse(ctx, sent, resp)
}

// request returns the signed HTTP request that carries sent (08 §3).
func (c *Client) request(ctx context.Context, target string, sent wire.SignedMessage) (httpsig.Request, error) {
	req := httpsig.Request{Method: http.MethodPost, Target: target, Body: sent.Bytes()}
	// The limits of this host are for what it receives.
	p, err := wire.Parse(req.Body, core.DefaultLimits())
	if err != nil {
		return req, wire.ErrMessage
	}
	if req.Header, err = identityHeaders(p); err != nil {
		return req, err
	}
	params, err := wire.NewParams(c.agent.clock) // a nonce of its own
	if err != nil {
		return req, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Date", params.Created.UTC().Format(http.TimeFormat))
	fields, err := c.agent.signer.SignRequest(ctx, req, httpsig.Params{Created: params.Created.Unix(), Nonce: params.Nonce})
	if err != nil {
		return req, err
	}
	fields.Apply(req.Header)
	return req, nil
}

// exchange sends req and returns the body of the response, whose HTTP
// signature is by the agent from (03 §4, E03-20).
func (c *Client) exchange(ctx context.Context, req httpsig.Request, from did.DID) ([]byte, error) {
	hr, err := http.NewRequestWithContext(ctx, req.Method, req.Target, bytes.NewReader(req.Body))
	if err != nil {
		return nil, err
	}
	hr.Header = req.Header.Clone()
	resp, err := c.http.RoundTrip(hr)
	if err != nil {
		return nil, c.refuse(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, c.refuse(ctx, reject(obs.ReasonMalformed, "the status of the response is not 200"))
	}
	body, err := readAll(resp.Body, resp.ContentLength, c.agent.settings.Limits().MaxBodyBytes)
	if err != nil {
		return nil, c.refuse(ctx, err)
	}
	if _, err := c.agent.verifier.VerifyResponse(ctx, httpsig.Response{Status: resp.StatusCode, Header: resp.Header, Body: body}, req,
		httpsig.Expect{DID: from}); err != nil {
		return nil, err
	}
	return body, nil
}

// refuse reports an answer that this package refuses, and returns the error for
// it. An answer over the limit of c.http is one too. An error of the connection
// is returned as it is.
func (c *Client) refuse(ctx context.Context, err error) error {
	if errors.Is(err, fetch.ErrTooLarge) {
		err = reject(obs.ReasonTooLarge, "the body exceeds its limit")
	}
	c.agent.trace(ctx, wire.Parsed{}, err)
	return err
}
