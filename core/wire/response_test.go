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
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/obs"
)

// exchange is one accepted message from alice to bob and alice's verifier of
// the response.
type exchange struct {
	fixture // alice's: its registry holds bob and carol
	sent    SignedMessage
	req     VerifiedMessage
	bobKey  crypto.Signer
	bob     *Signer
}

func newExchange(t testing.TB, bobKey, carolKey crypto.Signer) exchange {
	t.Helper()
	k := edKey(t, 1)
	sent := sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1})
	req, err := bob(t, record(t, k, aliceDID, true)).v.VerifyMessage(ctx, sent.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(parseDID(t, bobDID), bobKey)
	if err != nil {
		t.Fatal(err)
	}
	return exchange{fixture: agent(t, aliceDID, core.DefaultLimits(), record(t, bobKey, bobDID, true), record(t, carolKey, carolDID, true)),
		sent: sent, req: req, bobKey: bobKey, bob: s}
}

func (e exchange) answer(t testing.TB, r Response) []byte {
	t.Helper()
	out, err := e.bob.SignResponse(ctx, e.req, r, t0().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// resignResponse signs whatever env holds with k, under label.
func resignResponse(t testing.TB, k crypto.Signer, label string, env map[string]any) []byte {
	t.Helper()
	delete(env, "signature")
	body, err := jcs.Canonicalize(marshal(t, env), jcs.TransportLimits())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := k.Sign(ctx, crypto.PurposeWireResponse, append([]byte(label), body...))
	if err != nil {
		t.Fatal(err)
	}
	env["signature"] = base64.StdEncoding.EncodeToString(sig.Bytes())
	return marshal(t, env)
}

// refusedResponse requires that data is rejected with want, that the caller
// gets nothing of it, that the error says nothing, and that the tracer got
// exactly one event with the reason.
func refusedResponse(t *testing.T, e exchange, data []byte, want obs.Reason) {
	t.Helper()
	e.ev.take()
	r, err := e.v.VerifyResponse(ctx, e.sent, data)
	var rej *core.Rejection
	if !errors.As(err, &rej) || rej.Reason() != want {
		if rej != nil {
			t.Fatalf("rejected with %v (%v), want %v", rej.Reason(), rej.Detail(), want)
		}
		t.Fatalf("got %v, want a rejection with %v", err, want)
	}
	if r != (VerifiedResponse{}) || r.Valid() || r.Outcome() == Success || r.Data() != nil || err.Error() != core.AuthenticationFailedText {
		t.Fatalf("valid %v, error text %q", r.Valid(), err)
	}
	ev := e.ev.take()
	if len(ev) != 1 || ev[0].Reason != want || ev[0].Outcome != obs.OutcomeRejected || ev[0].Spec != string(core.V0_9_0_Draft1_1) {
		t.Fatalf("events %+v, want one with %v", ev, want)
	}
}

func acceptedResponse(t *testing.T, e exchange, data []byte) VerifiedResponse {
	t.Helper()
	r, err := e.v.VerifyResponse(ctx, e.sent, data)
	if err != nil || !r.Valid() {
		var rej *core.Rejection
		if errors.As(err, &rej) {
			t.Fatalf("rejected with %v: %v", rej.Reason(), rej.Detail())
		}
		t.Fatalf("not accepted: %v", err)
	}
	return r
}

// TestResponseRoundTrip: each outcome has the members of 08 §2, exactly, and
// the requester gets what was signed, with either algorithm of 06 §3.
func TestResponseRoundTrip(t *testing.T) {
	for alg, k := range map[string]crypto.Signer{"ed25519": edKey(t, 2), "secp256k1": k1Key(t, 2)} {
		for _, c := range []struct {
			r       Response
			success bool
			err     any
		}{
			{Response{Outcome: Success, TaskID: "task-1", Data: []byte("done")}, true, nil},
			{Response{Outcome: Success}, true, nil},
			{Response{Outcome: Failure, Data: []byte("no such order")}, false, nil},
			{Response{Outcome: InternalError, TaskID: "task-1"}, false, "internal error"},
		} {
			t.Run(alg+" "+c.r.Outcome.String()+" "+c.r.TaskID, func(t *testing.T) {
				e := newExchange(t, k, edKey(t, 3))
				data := e.answer(t, c.r)
				env := members(t, data)
				body, err := jcs.Canonicalize([]byte(e.sentWithout(t, "signature")), jcs.TransportLimits())
				if err != nil {
					t.Fatal(err)
				}
				hash := sha256.Sum256(append([]byte("sage-wire-request|0.9\n"), body...))
				want := map[string]any{"success": c.success, "message_id": "msg-1", "data": base64.StdEncoding.EncodeToString(c.r.Data),
					"did": bobDID, "created": "2026-09-05T12:00:01Z", "request_hash": base64.RawURLEncoding.EncodeToString(hash[:]),
					"signature": env["signature"]}
				if c.err != nil {
					want["error"] = c.err
				}
				if c.r.TaskID != "" {
					want["task_id"] = c.r.TaskID
				}
				if fmt.Sprint(env) != fmt.Sprint(want) {
					t.Fatalf("got\n%v\nwant\n%v", env, want)
				}
				r := acceptedResponse(t, e, data)
				if r.Outcome() != c.r.Outcome || r.TaskID() != c.r.TaskID || !bytes.Equal(r.Data(), c.r.Data) || r.MessageID() != "msg-1" {
					t.Fatalf("%v %q %q", r.Outcome(), r.TaskID(), r.Data())
				}
				p := r.Provenance()
				delete(env, "signature")
				if body, err = jcs.Canonicalize(marshal(t, env), jcs.TransportLimits()); err != nil {
					t.Fatal(err)
				}
				if p.Signer().String() != bobDID || p.Recipient().String() != aliceDID || !p.Created().Equal(t0().Add(time.Second)) ||
					!p.VerifiedAt().Equal(t0()) || p.KeyID() != crypto.KeyIDOf(k.Public()) || p.Alg() != k.Public().Alg() ||
					p.Digest() != sha256.Sum256(append([]byte("sage-wire-response|0.9\n"), body...)) {
					t.Fatalf("%+v", p)
				}
				if len(r.Data()) > 0 {
					r.Data()[0]++
					if !bytes.Equal(r.Data(), c.r.Data) {
						t.Fatal("the data are shared")
					}
				}
				if ev := e.ev.take(); len(ev) != 0 {
					t.Fatalf("%+v", ev)
				}
			})
		}
	}
}

// sentWithout returns the JSON text of the sent message without one member.
func (e exchange) sentWithout(t testing.TB, name string) string {
	t.Helper()
	m := members(t, e.sent.Bytes())
	delete(m, name)
	return string(marshal(t, m))
}

// TestResponseIsBound: a response that bob's key signs is refused when it
// names another message, agent or time, or breaks the syntax; the rule in the
// name is the only one it breaks.
func TestResponseIsBound(t *testing.T) {
	k := edKey(t, 2)
	e := newExchange(t, k, k) // carol is registered with the same key
	other := sign(t, edKey(t, 1), aliceDID, message(t), Params{Created: t0(), Nonce: nonce2})
	hash := func(b []byte) string { h := sha256.Sum256(b); return base64.RawURLEncoding.EncodeToString(h[:]) }
	good := members(t, e.answer(t, Response{Outcome: Failure, TaskID: "task-1", Data: []byte("why")}))
	set := func(name string, v any) func(map[string]any) { return func(m map[string]any) { m[name] = v } }
	del := func(name string) func(map[string]any) { return func(m map[string]any) { delete(m, name) } }
	at := func(d time.Duration) string { return t0().Add(d).Format(createdLayout) }
	for name, c := range map[string]struct {
		edit func(map[string]any)
		want obs.Reason // ReasonUnknown: accepted
	}{
		"unchanged":                   {func(map[string]any) {}, obs.ReasonUnknown},
		"another registered agent":    {set("did", carolDID), obs.ReasonPeerMismatch},
		"the requester itself":        {set("did", aliceDID), obs.ReasonPeerMismatch},
		"did in upper case":           {set("did", strings.ToUpper(bobDID)), obs.ReasonIdentifier},
		"another message_id":          {set("message_id", "msg-2"), obs.ReasonPeerMismatch},
		"hash of another message":     {set("request_hash", requestHash(other.get().p.input)), obs.ReasonPeerMismatch},
		"hash of the request body":    {set("request_hash", hash(e.sent.Bytes())), obs.ReasonPeerMismatch},
		"hash without the label":      {set("request_hash", hash(e.sent.get().p.input[len(RequestLabel):])), obs.ReasonPeerMismatch},
		"hash with padding":           {set("request_hash", good["request_hash"].(string)+"="), obs.ReasonPeerMismatch},
		"created 300 s old":           {set("created", at(-300*time.Second)), obs.ReasonUnknown},
		"created 301 s old":           {set("created", at(-301*time.Second)), obs.ReasonStale},
		"created 60 s ahead":          {set("created", at(60*time.Second)), obs.ReasonUnknown},
		"created 61 s ahead":          {set("created", at(61*time.Second)), obs.ReasonFuture},
		"created with a fraction":     {set("created", "2026-09-05T12:00:00.0Z"), obs.ReasonMalformed},
		"no success":                  {del("success"), obs.ReasonMalformed},
		"no message_id":               {del("message_id"), obs.ReasonMalformed},
		"no data":                     {del("data"), obs.ReasonMalformed},
		"no did":                      {del("did"), obs.ReasonMalformed},
		"no created":                  {del("created"), obs.ReasonMalformed},
		"no request_hash":             {del("request_hash"), obs.ReasonMalformed},
		"no task_id":                  {del("task_id"), obs.ReasonUnknown},
		"empty data":                  {set("data", ""), obs.ReasonUnknown},
		"empty task_id":               {set("task_id", ""), obs.ReasonMalformed},
		"task_id of 129 bytes":        {set("task_id", strings.Repeat("a", 129)), obs.ReasonIdentifier},
		"task_id with a line feed":    {set("task_id", "a\nb"), obs.ReasonIdentifier},
		"message_id of 129 bytes":     {set("message_id", strings.Repeat("a", 129)), obs.ReasonIdentifier},
		"unknown member":              {set("nonce", nonce1), obs.ReasonUnknownMember},
		"success as text":             {set("success", "true"), obs.ReasonMalformed},
		"success null":                {set("success", nil), obs.ReasonMalformed},
		"success":                     {set("success", true), obs.ReasonUnknown},
		"success with an error":       {func(m map[string]any) { m["success"], m["error"] = true, "internal error" }, obs.ReasonMalformed},
		"internal error":              {set("error", "internal error"), obs.ReasonUnknown},
		"signed authentication error": {set("error", "authentication failed"), obs.ReasonMalformed},
		"text of a handler":           {set("error", "open /etc/passwd: denied"), obs.ReasonMalformed},
		"empty error":                 {set("error", ""), obs.ReasonMalformed},
		"error false":                 {set("error", false), obs.ReasonMalformed},
		"data without padding":        {set("data", "aGVsbG8"), obs.ReasonNonCanonical},
		"data in the URL alphabet":    {set("data", "-_-_"), obs.ReasonNonCanonical},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]any{}
			for k, v := range good {
				env[k] = v
			}
			c.edit(env)
			data := resignResponse(t, k, ResponseLabel, env)
			if c.want == obs.ReasonUnknown {
				acceptedResponse(t, e, data)
				return
			}
			refusedResponse(t, e, data, c.want)
		})
	}
	refusedResponse(t, e, resignResponse(t, k, RequestLabel, good), obs.ReasonSignature)
	refusedResponse(t, e, resignResponse(t, k, "", good), obs.ReasonSignature)
	refusedResponse(t, e, resignResponse(t, edKey(t, 1), ResponseLabel, good), obs.ReasonSignature)
}

// TestResponseIsSigned: nobody can change a member, or drop the signature to
// have a forged answer read as an error.
func TestResponseIsSigned(t *testing.T) {
	e := newExchange(t, edKey(t, 2), edKey(t, 3))
	good := e.answer(t, Response{Outcome: Failure, TaskID: "task-1", Data: []byte("no")})
	for name, edit := range map[string]func(map[string]any){
		"success": func(m map[string]any) { m["success"] = true },
		"data":    func(m map[string]any) { m["data"] = "eWVz" },
		"error":   func(m map[string]any) { m["error"] = "internal error" },
		"task_id": func(m map[string]any) { m["task_id"] = "task-2" },
		"no task": func(m map[string]any) { delete(m, "task_id") },
		"created": func(m map[string]any) { m["created"] = "2026-09-05T12:00:02Z" },
		"high bit of the signature": func(m map[string]any) {
			sig, err := base64.StdEncoding.DecodeString(m["signature"].(string))
			if err != nil {
				t.Fatal(err)
			}
			sig[0] ^= 0x80
			m["signature"] = base64.StdEncoding.EncodeToString(sig)
		},
		"short signature": func(m map[string]any) { m["signature"] = "MAA=" },
		"no signature":    func(m map[string]any) { delete(m, "signature") },
		"unsigned success": func(m map[string]any) {
			clear(m)
			m["success"], m["message_id"], m["data"] = true, "msg-1", "eWVz"
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := members(t, good)
			edit(env)
			refusedResponse(t, e, marshal(t, env), obs.ReasonSignature)
		})
	}
	if FailureBody != `{"success":false,"error":"authentication failed"}` {
		t.Fatal(FailureBody)
	}
	refusedResponse(t, e, []byte(FailureBody), obs.ReasonSignature)
	env := members(t, good)
	env["signature"] = strings.TrimRight(env["signature"].(string), "=")
	refusedResponse(t, e, marshal(t, env), obs.ReasonNonCanonical)
	env["signature"] = ""
	refusedResponse(t, e, marshal(t, env), obs.ReasonMalformed)
	for data, want := range map[string]obs.Reason{
		"":                                     obs.ReasonMalformed,
		"[]":                                   obs.ReasonMalformed,
		"null":                                 obs.ReasonMalformed,
		string(good) + "x":                     obs.ReasonMalformed,
		`{"signature":"","signature":"` + `"}`: obs.ReasonDuplicate,
		strings.Repeat(" ", 1<<20) + "{}":      obs.ReasonTooLarge,
	} {
		refusedResponse(t, e, []byte(data), want)
	}
	// The answer to one message is accepted however often it arrives, and
	// JSON of another layout is the same response.
	acceptedResponse(t, e, good)
	acceptedResponse(t, e, append([]byte(" \n"), marshal(t, members(t, good))...))
}

// TestResponseOrder: a response that is malformed, not from the asked agent, or
// answers another message costs no resolution; an agent that is not active or not
// known, and a clock that fails, refuse it.
func TestResponseOrder(t *testing.T) {
	k := edKey(t, 2)
	e := newExchange(t, k, k)
	good := e.answer(t, Response{Outcome: Success})
	for name, v := range map[string]string{"did": carolDID, "message_id": "msg-2", "request_hash": requestHash(nil)} {
		env := members(t, good)
		env[name] = v
		refusedResponse(t, e, marshal(t, env), obs.ReasonPeerMismatch)
	}
	env := members(t, good)
	env["data"] = "aGVsbG8"
	refusedResponse(t, e, marshal(t, env), obs.ReasonNonCanonical)
	if e.reg.calls != 0 {
		t.Fatalf("%d resolutions", e.reg.calls)
	}
	e.clock.Set(t0().Add(302 * time.Second))
	env = members(t, good)
	env["data"] = "eWVz"
	refusedResponse(t, e, marshal(t, env), obs.ReasonStale) // before the signature
	e.clock.Set(t0())
	e.reg.recs[bobDID] = record(t, k, bobDID, false)
	refusedResponse(t, e, good, obs.ReasonInactive)
	delete(e.reg.recs, bobDID)
	refusedResponse(t, e, good, obs.ReasonResolution)
	e.reg.recs[bobDID] = record(t, k, bobDID, true)
	acceptedResponse(t, e, good)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	var rej *core.Rejection
	if _, err := e.v.VerifyResponse(cancelled, e.sent, good); !errors.As(err, &rej) || rej.Reason() != obs.ReasonResolution {
		t.Fatalf("the resolver does not get the caller's context: %v", err)
	}
	reads := &failingClock{Clock: e.clock, left: -1}
	e.v.clock = reads
	acceptedResponse(t, e, good)
	for left := range -1 - reads.left {
		e.v.clock = &failingClock{Clock: e.clock, left: left}
		if _, err := e.v.VerifyResponse(ctx, e.sent, good); !errors.Is(err, core.ErrAuthentication) {
			t.Fatalf("after %d reads: %v", left, err)
		}
	}
}

// TestConfiguredSize: a host that lowers MaxBodyBytes gets it for messages
// and for responses, to the byte.
func TestConfiguredSize(t *testing.T) {
	alice, k := edKey(t, 1), edKey(t, 2)
	e := newExchange(t, k, k)
	response := e.answer(t, Response{Outcome: Success, Data: make([]byte, 2000)})
	for _, less := range []int64{0, 1} {
		lim := core.DefaultLimits()
		lim.MaxBodyBytes = int64(len(response)) - less
		e.fixture = agent(t, aliceDID, lim, record(t, k, bobDID, true))
		if less == 0 {
			acceptedResponse(t, e, response)
		} else {
			refusedResponse(t, e, response, obs.ReasonTooLarge)
		}
		lim.MaxBodyBytes = int64(len(e.sent.Bytes())) - less
		b := agent(t, bobDID, lim, record(t, alice, aliceDID, true))
		if less == 0 {
			accepted(t, b, e.sent.Bytes())
		} else {
			refused(t, b, e.sent.Bytes(), obs.ReasonTooLarge)
		}
	}
}

// TestResponseEvents: an event names the response by what it claims, marked
// as unverified, and holds no data; one that was not parsed has no name.
func TestResponseEvents(t *testing.T) {
	e := newExchange(t, edKey(t, 2), edKey(t, 3))
	env := members(t, e.answer(t, Response{Outcome: Failure, Data: []byte("private reason")}))
	env["success"] = true
	if _, err := e.v.VerifyResponse(ctx, e.sent, marshal(t, env)); err == nil {
		t.Fatal("accepted")
	}
	ev := e.ev.take()
	if len(ev) != 1 || ev[0].Subject != obs.Unverified(bobDID) || ev[0].MessageID != obs.Unverified("msg-1") {
		t.Fatalf("%+v", ev)
	}
	for _, s := range []string{"private reason", env["data"].(string)} {
		if strings.Contains(fmt.Sprintf("%+v", ev), s) {
			t.Fatalf("the event holds %q", s)
		}
	}
	if _, err := e.v.VerifyResponse(ctx, e.sent, []byte(FailureBody)); err == nil {
		t.Fatal("accepted")
	}
	if ev := e.ev.take(); len(ev) != 1 || !ev[0].Subject.IsZero() || !ev[0].MessageID.IsZero() {
		t.Fatalf("%+v", ev)
	}
}

// TestSignResponseRefuses: only a verified message to this agent can be
// answered with a signature, and no text gets into error. The key is not
// used for what is refused.
func TestSignResponseRefuses(t *testing.T) {
	k := edKey(t, 2)
	e := newExchange(t, k, k)
	ok := Response{Outcome: Success, Data: []byte("x")}
	now := t0()
	for name, c := range map[string]struct {
		did    string
		req    VerifiedMessage
		r      Response
		at     time.Time
		signer crypto.Signer
		want   error
	}{
		"not a verified message":  {bobDID, VerifiedMessage{}, ok, now, k, ErrResponse},
		"message to another":      {carolDID, e.req, ok, now, k, ErrResponse},
		"no outcome":              {bobDID, e.req, Response{Data: []byte("x")}, now, k, ErrResponse},
		"undefined outcome":       {bobDID, e.req, Response{Outcome: InternalError + 1}, now, k, ErrResponse},
		"internal error and data": {bobDID, e.req, Response{Outcome: InternalError, Data: []byte("stack")}, now, k, ErrResponse},
		"no time":                 {bobDID, e.req, ok, time.Time{}, k, ErrMessage},
		"data over the limit":     {bobDID, e.req, Response{Outcome: Success, Data: make([]byte, 1<<20)}, now, k, ErrMessage},
		"envelope over the limit": {bobDID, e.req, Response{Outcome: Success, Data: make([]byte, 786400)}, now, k, ErrMessage},
		"task_id of 129 bytes":    {bobDID, e.req, Response{Outcome: Success, TaskID: strings.Repeat("a", 129)}, now, k, ErrMessage},
		"task_id not UTF-8":       {bobDID, e.req, Response{Outcome: Success, TaskID: "\xff"}, now, k, ErrMessage},
		"signer signs other text": {bobDID, e.req, ok, now, lyingSigner{k}, ErrMessage},
		"signer fails":            {bobDID, e.req, ok, now, failingSigner{k}, errNoKey},
	} {
		t.Run(name, func(t *testing.T) {
			spy := &spySigner{Signer: c.signer}
			s, err := NewSigner(parseDID(t, c.did), spy)
			if err != nil {
				t.Fatal(err)
			}
			out, err := s.SignResponse(ctx, c.req, c.r, c.at)
			if !errors.Is(err, c.want) || out.Bytes() != nil {
				t.Fatalf("%v, %d bytes", err, len(out.Bytes()))
			}
			if c.signer == k && len(spy.inputs) != 0 {
				t.Fatal("the key was used")
			}
		})
	}
	for _, s := range []*Signer{nil, {}} {
		if _, err := s.SignResponse(ctx, e.req, ok, now); !errors.Is(err, ErrSigner) {
			t.Fatal(err)
		}
	}
	for _, v := range []*Verifier{nil, {}} {
		if _, err := v.VerifyResponse(ctx, e.sent, nil); !errors.Is(err, ErrVerifier) {
			t.Fatal(err)
		}
	}
	// The verifier of another agent, and a message that was never sent.
	carol := agent(t, carolDID, core.DefaultLimits(), record(t, k, bobDID, true))
	if r, err := carol.v.VerifyResponse(ctx, e.sent, e.answer(t, ok)); !errors.Is(err, ErrVerifier) || r.Valid() {
		t.Fatal(err)
	}
	if r, err := e.v.VerifyResponse(ctx, SignedMessage{}, e.answer(t, ok)); !errors.Is(err, ErrVerifier) || r.Valid() {
		t.Fatal(err)
	}
}

// TestResponseSignerSees: the host's key is asked once, with the purpose of a
// response and the signing input; the responder's DID is sent in canonical
// form.
func TestResponseSignerSees(t *testing.T) {
	k := edKey(t, 2)
	e := newExchange(t, k, k)
	spy := &spySigner{Signer: k}
	d, err := did.Parse("did:sage:ethereum:0x" + strings.Repeat("22", 20))
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(d, spy)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.SignResponse(ctx, e.req, Response{Outcome: Success, Data: []byte("x")}, t0())
	if err != nil {
		t.Fatal(err)
	}
	r := acceptedResponse(t, e, out.Bytes())
	if len(spy.inputs) != 1 || spy.purposes[0] != crypto.PurposeWireResponse || !bytes.HasPrefix(spy.inputs[0], []byte("sage-wire-response|0.9\n")) ||
		sha256.Sum256(spy.inputs[0]) != r.Provenance().Digest() {
		t.Fatalf("%v %q", spy.purposes, spy.inputs)
	}
	out.Bytes()[0] = 'x'
	acceptedResponse(t, e, out.Bytes())
	var zero VerifiedResponse
	if zero.Valid() || zero.Outcome() == Success || zero.Outcome().String() != "unknown" || zero.MessageID() != "" || zero.TaskID() != "" ||
		zero.Data() != nil || !zero.Provenance().Signer().IsZero() || (SignedResponse{}).Bytes() != nil {
		t.Fatal("the zero value says something")
	}
}

// FuzzParseResponse: parseResponse does not panic, and what it accepts has
// one signing input and an outcome of 08 §2.
func FuzzParseResponse(f *testing.F) {
	e := newExchange(f, edKey(f, 2), edKey(f, 3))
	f.Add(e.answer(f, Response{Outcome: Success, TaskID: "t", Data: []byte("data")}))
	f.Add(e.answer(f, Response{Outcome: InternalError}))
	f.Add([]byte(FailureBody))
	lim := core.DefaultLimits()
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := parseResponse(data, lim)
		if err != nil {
			var rej *core.Rejection
			if !errors.As(err, &rej) || rej.Stage() == obs.StageUnknown {
				t.Fatalf("not a rejection with a stage: %v", err)
			}
			return
		}
		if r.outcome != Success && r.outcome != Failure && r.outcome != InternalError {
			t.Fatalf("outcome %v", r.outcome)
		}
		body, ok := bytes.CutPrefix(r.input, []byte(ResponseLabel))
		if !ok {
			t.Fatal("the signing input does not start with the label")
		}
		if v, err := jcs.Parse(body, jcs.TransportLimits()); err != nil {
			t.Fatalf("the signing input is not JSON: %v", err)
		} else if _, has := v.Get("signature"); has {
			t.Fatal("the signing input holds the signature")
		}
		again := append([]byte(`{"signature":"`+r.signature+`",`), body[1:]...)
		q, err := parseResponse(again, lim)
		if err != nil || !bytes.Equal(q.input, r.input) || q.signature != r.signature || q.outcome != r.outcome {
			t.Fatalf("the canonical form parses differently: %v", err)
		}
	})
}
