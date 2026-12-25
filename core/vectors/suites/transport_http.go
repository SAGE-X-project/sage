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

package suites

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/vectors"
	"github.com/sage-x-project/sage/core/wire"
)

const (
	messagesURL = "https://agent-b.example/messages"
	messageDate = "Sat, 05 Sep 2026 12:00:00 GMT" // wireCreated
	maxHTTPBody = 1 << 20
)

// messageRequest is wire-message-ed25519 as an HTTP request, with the headers
// of 08 §3. The suite signs it on its own, as it does the rfc9421 vectors.
func messageRequest() sigSpec {
	s := baseRequest()
	s.url = messagesURL
	s.fields = [][2]string{{"content-type", "application/json"}, {"date", messageDate}, {"x-sage-did", popDID},
		{"x-sage-message-id", "msg-0001"}, {"x-sage-context-id", "ctx-7d2f0c1e"}, {"x-sage-task-id", "task-0001"},
		{"x-sage-meta-trace-id", "0af7651916cd43dd"}}
	s.setBody(baseEnvelope().signed().canonical())
	return s
}

func (s *sigSpec) setBody(body string) {
	s.body = body
	sum := sha256.Sum256([]byte(body))
	s.setField("content-digest", "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":")
}

func (s *sigSpec) dropField(name string) {
	out := s.fields[:0:0]
	for _, f := range s.fields {
		if f[0] != name {
			out = append(out, f)
		}
	}
	s.fields = out
}

// messageInput returns the vector input of s: the request as received by
// agent B.
func messageInput(s sigSpec) map[string]any {
	in := s.received()
	in["recipient"], in["verify_at"] = respDID, wireCreated
	return in
}

// httpCases returns the cases of errata §11 for the HTTP binding of 08.
func httpCases() []vectors.Case {
	const (
		sized  = "; rejected when the size of the body is checked (08 §1)."
		parsed = "; rejected when Signature-Input and Signature are parsed (08 §3)."
		// 03 §3 only recommends to cover x-sage-did; 08 §3 requires it.
		covered  = "; rejected when the covered components of the HTTP signature are checked (08 §3)."
		compared = "; rejected when the headers are compared with the body (08 §3)."
	)
	var cases []vectors.Case
	add := func(name, desc string, reason obs.Reason, in map[string]any) {
		cases = append(cases, vectors.Case{Name: name, Mode: vectors.ModeReject, Description: desc, Input: in, Reject: rejectMessageRequest, Reason: reason})
	}
	s := messageRequest()
	s.setField("x-sage-did", respDID)
	s.params = strings.Replace(s.params, reqKeyID, respKeyID, 1)
	add("header-did-mismatch", "E08-06: the envelope of wire-message-ed25519 in a request of another agent, whose DID is in X-SAGE-DID and in keyid (03 §3); both signatures are correct"+compared,
		obs.ReasonHeaderMismatch, messageInput(s))
	s = messageRequest()
	s.dropField("x-sage-did")
	s.drop(`"x-sage-did"`)
	add("header-did-missing", "E08-06, 03 §3: the same request without X-SAGE-DID, which the HTTP signature does not cover either"+covered, obs.ReasonCoverage, messageInput(s))
	s = messageRequest()
	s.setField("x-sage-meta-x", "1")
	add("meta-header-not-in-body", "E08-07: the same request with an X-SAGE-Meta-x header for which the metadata has no key"+compared, obs.ReasonHeaderMismatch, messageInput(s))

	// The vector holds the size and not the bytes: only fields depends on them.
	s = messageRequest()
	envelope := s.body
	s.setBody(padded(envelope, maxHTTPBody+1))
	in := messageInput(s)
	in["body"], in["body_size"] = envelope, maxHTTPBody+1
	add("body-over-1mib", "E08-10: the same request with a body of 1 MiB + 1 byte"+sized+" The body is the text body followed by spaces (0x20) up to body_size bytes; the HTTP signature and Content-Digest are correct for it.",
		obs.ReasonTooLarge, in)

	in = messageInput(messageRequest())
	fields := in["fields"].([]any)
	in["fields"] = fields[:len(fields)-2]
	add("http-unsigned", "E08-05: the same request without an RFC 9421 signature; the envelope signature is correct"+parsed, obs.ReasonMalformed, in)
	return cases
}

// padded returns body followed by spaces, size bytes in all.
func padded(body string, size int) string { return body + strings.Repeat(" ", max(0, size-len(body))) }

// eventList keeps the events of one check.
type eventList struct{ all []obs.Event }

func (l *eventList) Trace(_ context.Context, e obs.Event) { l.all = append(l.all, e) }

// answer is the http.ResponseWriter of one check.
type answer struct {
	status int
	header http.Header
	body   bytes.Buffer
}

func (a *answer) Header() http.Header         { return a.header }
func (a *answer) WriteHeader(status int)      { a.status = status }
func (a *answer) Write(b []byte) (int, error) { return a.body.Write(b) }

// rejectMessageRequest gives the request of a vector to the /messages endpoint
// of the agent recipient at verify_at. It returns the rejection that the
// endpoint reported, after checking that the peer got the failure body of 08
// §2 and that the handler did not run.
func rejectMessageRequest(in map[string]any) error {
	req, err := receivedRequestOf(in)
	if err != nil {
		return err
	}
	if x, ok := in["body_size"]; ok {
		size, err := integer(x)
		if err != nil || size < int64(len(req.Body)) || size > 2*maxHTTPBody {
			return errors.New("body_size must be an integer from the length of body to 2 MiB")
		}
		req.Body = []byte(padded(string(req.Body), int(size)))
	}
	origin, ok := strings.CutSuffix(req.Target, httpwire.Path)
	if !ok {
		return errors.New("url must end with /messages")
	}
	events := &eventList{}
	c, err := endpointConfig(in, events)
	if err != nil {
		return err
	}
	handled := false
	s, err := httpwire.NewServer(c, httpwire.ServerOptions{Origin: origin, Handler: func(context.Context, wire.VerifiedMessage) (wire.Response, error) {
		handled = true
		return wire.Response{Outcome: wire.Success}, nil
	}})
	if err != nil {
		return err
	}
	r, err := http.NewRequest(req.Method, req.Target, bytes.NewReader(req.Body))
	if err != nil {
		return err
	}
	r.Header, r.RequestURI, r.TLS = req.Header, httpwire.Path, &tls.ConnectionState{}
	a := &answer{header: http.Header{}}
	s.ServeHTTP(a, r)
	switch {
	case handled:
		return nil
	case a.status != http.StatusOK || a.body.String() != wire.FailureBody:
		return errors.New("the peer did not get the failure body")
	case len(events.all) != 1:
		return errors.New("the endpoint did not report exactly one rejection")
	}
	return core.Reject(events.all[0].Reason, events.all[0].Detail)
}

// endpointConfig returns the agent recipient at verify_at, with the registry
// of wireVerifier.
func endpointConfig(in map[string]any, tracer obs.Tracer) (httpwire.Config, error) {
	var none httpwire.Config
	label, err := text(in, "key_label")
	if err != nil {
		return none, err
	}
	self, err := text(in, "recipient")
	if err != nil {
		return none, err
	}
	at, err := integer(in["verify_at"])
	if err != nil {
		return none, err
	}
	sender, err := labelSigner(label)
	if err != nil {
		return none, err
	}
	own, err := labelSigner(labelEd25519B)
	if err != nil {
		return none, err
	}
	d, err := did.Parse(self)
	if err != nil {
		return none, errors.New("recipient does not parse")
	}
	now := time.Unix(at, 0)
	c := clock.NewFixed(now.Add(-time.Hour))
	store, err := replay.NewMemStore(c, replay.Capacity{PerOwner: 8, PerScope: 8, Total: 16})
	if err != nil {
		return none, err
	}
	c.Set(now)
	s, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)), core.WithTracer(tracer))
	if err != nil {
		return none, err
	}
	return httpwire.Config{Clock: c, Settings: s, Store: store, Resolver: labelResolver{signer: sender, clock: c}, Self: d, Signer: own}, nil
}
