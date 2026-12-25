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

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sage-x-project/sage/adapters/registry/ethereum"
)

type answer struct {
	h   ethereum.TxHash
	err error
}

// script is a registrar that says what a test wants. The last answer of
// Register and of Progress comes again and again.
type script struct {
	answers []answer
	stages  []ethereum.Stage        // unread: Progress fails
	ends    map[ethereum.TxHash]end // of Wait; the others never end
	calls   int
	reads   int
	onCall  func(call int)
}

type end struct {
	after time.Duration
	err   error
}

const unread = ethereum.Stage(-1)

func (s *script) Register(context.Context, ethereum.Application) (ethereum.TxHash, error) {
	a := s.answers[min(s.calls, len(s.answers)-1)]
	if s.calls++; s.calls > 1000 {
		panic("no end") // the clock of these tests does not stop a loop
	}
	if s.onCall != nil {
		s.onCall(s.calls)
	}
	return a.h, a.err
}

func (s *script) Progress(context.Context, ethereum.Application) (ethereum.Progress, error) {
	stage := ethereum.Committed
	if len(s.stages) > 0 {
		stage = s.stages[min(s.reads, len(s.stages)-1)]
	}
	s.reads++
	if stage == unread {
		return ethereum.Progress{}, ethereum.ErrDisagreement
	}
	return ethereum.Progress{Stage: stage}, nil
}

func (s *script) Wait(ctx context.Context, h ethereum.TxHash) error {
	var over <-chan time.Time
	e, ok := s.ends[h]
	if ok {
		over = time.After(e.after)
	}
	select {
	case <-over:
		return e.err
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// When register calls Register again, when it stops, and what it then says.
func TestEnroll(t *testing.T) {
	one, two, none := ethereum.TxHash{1}, ethereum.TxHash{2}, ethereum.TxHash{}
	busy := errors.New("busy")
	refused := fmt.Errorf("%w: \"Not today\"", ethereum.ErrRefused)
	pending, wrongStep := answer{none, ethereum.ErrPending}, answer{none, ethereum.ErrStep}
	const committed, registered = ethereum.Committed, ethereum.Registered
	good := func(after time.Duration) end { return end{after, nil} }
	type ends = map[ethereum.TxHash]end
	for name, o := range map[string]struct {
		script
		calls int
		took  time.Duration
		err   error // nil: it is registered
		says  string
	}{
		"sent":                          {script{answers: []answer{{one, nil}}, ends: ends{one: good(time.Minute)}}, 1, time.Minute, nil, ""},
		"sent, but never in a block":    {script{answers: []answer{{one, nil}}}, 1, 5 * time.Minute, errUnclear, ""},
		"sent, but it failed":           {script{answers: []answer{{one, nil}}, ends: ends{one: {time.Second, ethereum.ErrRefused}}}, 1, time.Second, ethereum.ErrRefused, "in a block and failed"},
		"nothing sent":                  {script{answers: []answer{{none, busy}}}, 1, 0, busy, ""},
		"nothing sent, pending":         {script{answers: []answer{pending}}, 1, 0, ethereum.ErrPending, ""},
		"refused by all":                {script{answers: []answer{{none, refused}}}, 1, 0, ethereum.ErrRefused, ""},
		"registered before":             {script{answers: []answer{wrongStep}, stages: []ethereum.Stage{registered}}, 1, 0, nil, ""},
		"another step":                  {script{answers: []answer{wrongStep}, stages: []ethereum.Stage{ethereum.Expired}}, 1, 0, ethereum.ErrStep, ""},
		"unknown step":                  {script{answers: []answer{wrongStep}, stages: []ethereum.Stage{unread}}, 1, 0, ethereum.ErrStep, ""},
		"then pending, then registered": {script{answers: []answer{{one, busy}, pending, wrongStep}, stages: []ethereum.Stage{registered}}, 3, 2 * retryPause, nil, ""},
		"then sent":                     {script{answers: []answer{{one, busy}, {two, nil}}, ends: ends{two: good(time.Minute)}}, 2, retryPause + time.Minute, nil, ""},
		"then the first one is there":   {script{answers: []answer{{one, busy}, pending}, ends: ends{one: good(12 * time.Second)}}, 3, 12 * time.Second, nil, ""},
		"one node refuses":              {script{answers: []answer{{one, refused}, pending}, ends: ends{one: good(time.Second)}}, 1, time.Second, nil, ""},
		"one node is busy, it fails":    {script{answers: []answer{{one, busy}}, ends: ends{one: {time.Second, ethereum.ErrRefused}}}, 1, time.Second, ethereum.ErrRefused, "in a block and failed"},
		"one node refuses, it fails":    {script{answers: []answer{{one, refused}, {two, nil}}, ends: ends{one: {time.Second, ethereum.ErrRefused}}}, 1, time.Second, ethereum.ErrRefused, `in a block and failed, so its fee is paid and another one would fail as well: ethereum: the registry refuses the transaction: "Not today"`},
		"one node refuses every time":   {script{answers: []answer{{one, refused}, {one, refused}, {two, refused}}, ends: ends{two: good(time.Second)}}, 3, 2*retryPause + time.Second, nil, ""},
		"then all refuse":               {script{answers: []answer{{one, busy}, {none, refused}}}, 2, retryPause, ethereum.ErrRefused, ""},
		"then all refuse, but it is in": {script{answers: []answer{{one, busy}, {none, refused}}, stages: []ethereum.Stage{registered}}, 2, retryPause, nil, ""},
		"the second one fails":          {script{answers: []answer{{one, busy}, {two, nil}}, ends: ends{two: {0, ethereum.ErrRefused}}, stages: []ethereum.Stage{registered}}, 2, retryPause, nil, ""},
		"then the commitment ends":      {script{answers: []answer{{one, busy}, pending, wrongStep}, stages: []ethereum.Stage{ethereum.Expired}}, 3, 2 * retryPause, errTooLate, "next step"},
		"then it closes and gets in":    {script{answers: []answer{{one, busy}, wrongStep}, ends: ends{one: good(4*time.Minute - time.Second)}, stages: []ethereum.Stage{ethereum.Closing}}, 48, 4*time.Minute - time.Second, nil, ""},
		"then it closes and ends":       {script{answers: []answer{{one, busy}, wrongStep}, stages: []ethereum.Stage{ethereum.Closing, ethereum.Closing, ethereum.Expired}}, 4, 3 * retryPause, errTooLate, "next step"},
		"closing, nothing sent":         {script{answers: []answer{wrongStep}, stages: []ethereum.Stage{ethereum.Closing}}, 1, 0, ethereum.ErrStep, ""},
		"then the nodes say nothing":    {script{answers: []answer{{one, busy}, {none, ethereum.ErrStale}}, stages: []ethereum.Stage{unread}}, 720, time.Hour, errUnclear, "the commitment is over"},
		"all refuse, step unknown":      {script{answers: []answer{{one, busy}, {none, refused}}, stages: []ethereum.Stage{unread}}, 2, retryPause, ethereum.ErrRefused, ""},
		"it fails, step unknown":        {script{answers: []answer{{one, nil}}, ends: ends{one: {time.Second, ethereum.ErrRefused}}, stages: []ethereum.Stage{unread}}, 1, time.Second, ethereum.ErrRefused, "in a block and failed"},
		"then another commitment":       {script{answers: []answer{{one, busy}, wrongStep}, stages: []ethereum.Stage{ethereum.NotCommitted}}, 2, retryPause, errUnclear, ""},
		"then the step is not clear":    {script{answers: []answer{{one, busy}, wrongStep}, stages: []ethereum.Stage{unread, committed, registered}}, 4, 3 * retryPause, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var errOut strings.Builder
				w := &writer{tool: &tool{errOut: &errOut}, wait: 5 * time.Minute}
				start := time.Now()
				err := w.enroll(t.Context(), &o.script, ethereum.Application{})
				if took := time.Since(start); !errors.Is(err, o.err) || (err != nil) != (o.err != nil) || o.script.calls != o.calls || took != o.took {
					t.Errorf("%v after %d calls and %s, want %v, %d, %s", err, o.script.calls, took, o.err, o.calls, o.took)
				}
				if err != nil && !strings.Contains(err.Error(), o.says) {
					t.Errorf("got %v, want %q", err, o.says)
				}
				for _, sent := range []error{errUnclear, errTooLate} { // an error of a transaction that was sent
					if errors.Is(err, sent) != errors.Is(o.err, sent) {
						t.Errorf("%v, want %v", err, o.err)
					}
				}
				hashes := []ethereum.TxHash{}
				for _, a := range o.answers[:min(o.calls, len(o.answers))] {
					if a.h != none && !slices.Contains(hashes, a.h) {
						hashes = append(hashes, a.h)
					}
				}
				for _, h := range hashes {
					if strings.Count(errOut.String(), "transaction "+h.String()+"\n") != 1 {
						t.Errorf("hash %s in %q", h, errOut.String())
					}
				}
			})
		})
	}
}

// What the user reads: whether something was sent, and what to do.
func TestExplain(t *testing.T) {
	root := newCommand(strings.NewReader(""), io.Discard, io.Discard)
	register, _, err := root.Find([]string{"register"})
	if err != nil {
		t.Fatal(err)
	}
	w := &writer{cmd: register}
	const status, withdraw, again = "sage-did status " + testDID, "sage-did withdraw " + testDID, "sage-did register " + testDID
	for _, o := range []struct {
		err       error
		says, not string
	}{
		{errUnclear, status, "new keys"},
		{fmt.Errorf("%w: %w", errTooLate, ethereum.ErrStep), "application is spent", status},
		{fmt.Errorf("%w: %w", errTooLate, ethereum.ErrStep), withdraw, "sent nothing"},
		{ethereum.ErrRefused, withdraw, "sent nothing"},
		{ethereum.ErrStep, status, "spent"},
		{ethereum.ErrApplication, "--keys or --account", again},
		{ethereum.ErrStale, again, "--max-fee"},
		{ethereum.ErrFee, "--max-fee", "spent"},
	} {
		if err := w.explain(o.err, mustDID(t)); !errors.Is(err, o.err) && !has(err, o.err.Error()) || !has(err, o.says) || has(err, o.not) {
			t.Errorf("got %v, want %q and not %q", err, o.says, o.not)
		}
	}
}

// It can take most of an hour. The same warning again and again says nothing.
func TestEnrollEndsAndWarns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var errOut strings.Builder
		w := &writer{tool: &tool{errOut: &errOut}, wait: time.Second}
		s := &script{answers: []answer{{ethereum.TxHash{1}, errors.New("busy")}, {ethereum.TxHash{}, ethereum.ErrPending}}, onCall: func(call int) {
			if call == 500 {
				cancel()
			}
		}}
		err := w.enroll(ctx, s, ethereum.Application{})
		if !errors.Is(err, errUnclear) || !errors.Is(err, context.Canceled) || s.calls != 500 {
			t.Errorf("%v after %d calls", err, s.calls)
		}
		for _, text := range []string{"warning: busy; trying again\n", "pending transaction; trying again\n", "leave it out of network.json"} {
			if strings.Count(errOut.String(), text) != 1 {
				t.Errorf("%q is not there once in %q", text, errOut.String())
			}
		}
	})
}
