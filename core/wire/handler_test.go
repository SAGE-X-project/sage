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
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/obs"
)

// answered is a Responder of bob, with one message of alice, and what its
// handler saw.
type answered struct {
	fixture
	sent  SignedMessage
	alice fixture
	r     *Responder
	calls []VerifiedMessage
}

func newAnswered(t *testing.T, bobKey crypto.Signer, h Handler) *answered {
	t.Helper()
	k := edKey(t, 1)
	a := &answered{
		fixture: bob(t, record(t, k, aliceDID, true)),
		sent:    sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}),
		alice:   agent(t, aliceDID, core.DefaultLimits(), record(t, edKey(t, 2), bobDID, true)),
	}
	s, err := NewSigner(parseDID(t, bobDID), bobKey)
	if err != nil {
		t.Fatal(err)
	}
	a.r, err = NewResponder(a.v, s, func(ctx context.Context, m VerifiedMessage) (Response, error) {
		a.calls = append(a.calls, m)
		return h(ctx, m)
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestRespond: alice accepts what bob answers, and it is what the handler
// decided, or an internal error without a word of why.
func TestRespond(t *testing.T) {
	const text = "password of the database"
	returns := func(r Response, err error) Handler {
		return func(context.Context, VerifiedMessage) (Response, error) { return r, err }
	}
	for name, c := range map[string]struct {
		h          Handler
		want       Response
		diagnostic bool
	}{
		"success": {h: returns(Response{Outcome: Success, TaskID: "task-1", Data: []byte("done")}, nil),
			want: Response{Outcome: Success, TaskID: "task-1", Data: []byte("done")}},
		"no":              {h: returns(Response{Outcome: Failure, TaskID: "task-1"}, nil), want: Response{Outcome: Failure, TaskID: "task-1"}},
		"an error":        {h: returns(Response{Outcome: Success, TaskID: "task-1", Data: []byte(text)}, errors.New(text)), want: Response{Outcome: InternalError}},
		"a rejection":     {h: returns(Response{}, core.Reject(obs.ReasonCookie, obs.Known(text))), want: Response{Outcome: InternalError}},
		"no outcome":      {h: returns(Response{Data: []byte(text)}, nil), want: Response{Outcome: InternalError}, diagnostic: true},
		"a bad task id":   {h: returns(Response{Outcome: Success, TaskID: strings.Repeat("a", 129)}, nil), want: Response{Outcome: InternalError}, diagnostic: true},
		"more than 1 MiB": {h: returns(Response{Outcome: Success, Data: make([]byte, 1<<20)}, nil), want: Response{Outcome: InternalError}, diagnostic: true},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAnswered(t, edKey(t, 2), c.h)
			out, err := a.r.Respond(ctx, a.sent.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if len(a.calls) != 1 || a.calls[0].ID() != "msg-1" || !a.calls[0].Valid() {
				t.Fatalf("%d calls", len(a.calls))
			}
			got, err := a.alice.v.VerifyResponse(ctx, a.sent, out.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if got.Outcome() != c.want.Outcome || got.TaskID() != c.want.TaskID || string(got.Data()) != string(c.want.Data) {
				t.Errorf("%v %q %q, want %+v", got.Outcome(), got.TaskID(), got.Data(), c.want)
			}
			ev := a.ev.take()
			if (len(ev) == 1 && ev[0].Outcome == obs.OutcomeDiagnostic) != c.diagnostic || (len(ev) == 0) == c.diagnostic {
				t.Errorf("events %+v", ev)
			}
			if strings.Contains(fmt.Sprintf("%+v %s", ev, out.Bytes()), "password") {
				t.Error("the text of the handler is in the answer or in an event")
			}
		})
	}
}

// TestRespondRefuses: the handler does not see a message that fails a check,
// which is reported once, and a refusal of its own is not reported again.
func TestRespondRefuses(t *testing.T) {
	a := newAnswered(t, edKey(t, 2), func(_ context.Context, m VerifiedMessage) (Response, error) {
		return Response{Outcome: Success}, fmt.Errorf("refused: %w", ErrNotAccepted)
	})
	env := members(t, a.sent.Bytes())
	env["role"] = "admin"
	out, err := a.r.Respond(ctx, marshal(t, env))
	if !errors.Is(err, core.ErrAuthentication) || errors.Is(err, ErrUnanswered) || out.Bytes() != nil || len(a.calls) != 0 {
		t.Fatalf("%v, %d calls", err, len(a.calls))
	}
	if ev := a.ev.take(); len(ev) != 1 || ev[0].Reason != obs.ReasonSignature {
		t.Fatalf("events %+v", ev)
	}
	out, err = a.r.Respond(ctx, a.sent.Bytes())
	if !errors.Is(err, ErrNotAccepted) || errors.Is(err, ErrUnanswered) || out.Bytes() != nil || len(a.calls) != 1 {
		t.Fatalf("%v, %d calls", err, len(a.calls))
	}
	// The nonce is used up, so the message cannot reach the handler again.
	if _, err = a.r.Respond(ctx, a.sent.Bytes()); !errors.Is(err, core.ErrAuthentication) || len(a.calls) != 1 {
		t.Fatalf("%v, %d calls", err, len(a.calls))
	}
	if ev := a.ev.take(); len(ev) != 1 || ev[0].Reason != obs.ReasonReplay {
		t.Fatalf("events %+v", ev)
	}
}

// brokenSigner cannot sign.
type brokenSigner struct{ crypto.Signer }

func (brokenSigner) Sign(context.Context, crypto.Purpose, []byte) (crypto.Signature, error) {
	return crypto.Signature{}, errors.New("no key")
}

// TestUnanswered: a handled message whose response cannot be signed has its
// own error, because the failure body would be untrue.
func TestUnanswered(t *testing.T) {
	ok := func(context.Context, VerifiedMessage) (Response, error) { return Response{Outcome: Success}, nil }
	a := newAnswered(t, brokenSigner{edKey(t, 2)}, ok)
	if out, err := a.r.Respond(ctx, a.sent.Bytes()); !errors.Is(err, ErrUnanswered) || errors.Is(err, core.ErrAuthentication) || out.Bytes() != nil || len(a.calls) != 1 {
		t.Fatalf("%v, %d calls", err, len(a.calls))
	}
	// The clock fails after the handler has run.
	var b *answered
	b = newAnswered(t, edKey(t, 2), func(context.Context, VerifiedMessage) (Response, error) {
		b.v.clock = &failingClock{Clock: b.clock}
		return Response{Outcome: Success}, nil
	})
	if out, err := b.r.Respond(ctx, b.sent.Bytes()); !errors.Is(err, ErrUnanswered) || out.Bytes() != nil || len(b.calls) != 1 {
		t.Fatalf("%v, %d calls", err, len(b.calls))
	}
}

func TestNewResponder(t *testing.T) {
	h := func(context.Context, VerifiedMessage) (Response, error) { return Response{}, nil }
	f := bob(t)
	own, err := NewSigner(parseDID(t, bobDID), edKey(t, 2))
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewSigner(parseDID(t, carolDID), edKey(t, 2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewResponder(f.v, own, h); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		v *Verifier
		s *Signer
		h Handler
	}{
		"no verifier": {nil, own, h}, "a zero verifier": {&Verifier{}, own, h}, "no signer": {f.v, nil, h}, "a zero signer": {f.v, &Signer{}, h},
		"both zero":  {&Verifier{}, &Signer{}, h},
		"no handler": {f.v, own, nil}, "the signer of another agent": {f.v, other, h},
	} {
		if r, err := NewResponder(c.v, c.s, c.h); r != nil || !errors.Is(err, ErrResponder) {
			t.Errorf("%s: %v", name, err)
		}
	}
	var none *Responder
	for _, r := range []*Responder{none, {}} {
		if out, err := r.Respond(ctx, []byte("{}")); !errors.Is(err, ErrResponder) || out.Bytes() != nil {
			t.Error(err)
		}
	}
}

// TestCallerContext: the caller's context reaches the resolver, so a
// cancelled request does not wait for one.
func TestCallerContext(t *testing.T) {
	k := edKey(t, 1)
	f := bob(t, record(t, k, aliceDID, true))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err := f.v.VerifyMessage(cancelled, sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes())
	if err == nil || f.reg.calls != 1 {
		t.Fatalf("%v, %d calls", err, f.reg.calls)
	}
	accepted(t, f, sign(t, k, aliceDID, message(t), Params{Created: t0(), Nonce: nonce1}).Bytes())
}

func TestMetadataKeys(t *testing.T) {
	m := message(t)
	m.Metadata = map[string]string{}
	var want []string
	for i := range MaxMetadataEntries {
		want = append(want, fmt.Sprintf("k%02d", i))
		m.Metadata[want[i]] = ""
	}
	p, err := Parse(sign(t, edKey(t, 1), aliceDID, m, Params{Created: t0(), Nonce: nonce1}).Bytes(), core.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if got := p.MetadataKeys(); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if got := (Parsed{}).MetadataKeys(); len(got) != 0 {
		t.Errorf("%q", got)
	}
}
