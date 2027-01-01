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
	"slices"
	"time"

	"github.com/sage-x-project/sage/adapters/registry/ethereum"
)

// registrar is what enroll needs of an ethereum.Registrar.
type registrar interface {
	Register(ctx context.Context, a ethereum.Application) (ethereum.TxHash, error)
	Progress(ctx context.Context, a ethereum.Application) (ethereum.Progress, error)
	Wait(ctx context.Context, h ethereum.TxHash) error
}

// retryPause is the time between two calls of Register.
const retryPause = 5 * time.Second

// commitmentTime is how long a commitment is open.
const commitmentTime = time.Hour

// errUnclear is returned when a transaction of Register may be on its way.
var errUnclear = errors.New("it is not certain whether the agent is registered")

// errTooLate is returned when the commitment ended before a transaction came
// into a block.
var errTooLate = errors.New("the agent is not registered")

// enroll registers a. When Register returns a hash with an error, maybe no
// honest node has the transaction, but the nodes know the DID, and the
// commitment protects it for only about a minute more. So enroll calls Register
// again until the agent is registered, a transaction fails in a block, the
// commitment ends or the user stops it. An error in between can come from a
// single node and decides nothing, not even ErrPending. If the nodes do not say
// that the commitment ended, enroll stops after commitmentTime.
//
// Register ends by itself. A time limit would not stop it once the DID is shown.
func (w *writer) enroll(ctx context.Context, r registrar, a ethereum.Application) error {
	waiting, stop := context.WithCancel(ctx)
	defer stop()
	ends := make(chan error)
	var sent []ethereum.TxHash
	var refusal error // what a node said against a transaction that was sent all the same
	said := ""
	start := time.Now()
	for {
		h, err := r.Register(ctx, a)
		if h != (ethereum.TxHash{}) && !slices.Contains(sent, h) {
			sent = append(sent, h)
			_, _ = fmt.Fprintf(w.errOut, "transaction %s\n", h)
			go func() {
				end := r.Wait(waiting, h)
				if end != nil && !errors.Is(end, ethereum.ErrRefused) {
					return // enroll ended
				}
				select {
				case ends <- end:
				case <-waiting.Done():
				}
			}()
		}
		if h != (ethereum.TxHash{}) && errors.Is(err, ethereum.ErrRefused) {
			refusal = err
		}
		if errors.Is(err, ethereum.ErrStep) {
			p, unknown := r.Progress(ctx, a)
			switch {
			case unknown != nil || len(sent) == 0 && p.Stage != ethereum.Registered:
			case p.Stage == ethereum.Registered:
				return nil
			case p.Stage == ethereum.Expired:
				return fmt.Errorf("%w: %w", errTooLate, err)
			case p.Stage == ethereum.NotCommitted:
				return fmt.Errorf("%w: %w", errUnclear, err)
			}
		}
		if len(sent) == 0 {
			return err
		}
		if h == (ethereum.TxHash{}) && errors.Is(err, ethereum.ErrRefused) {
			return unlessRegistered(ctx, r, a, err) // all nodes say so
		}

		pause := retryPause
		if err == nil {
			pause = w.wait // all nodes have it
		} else if err.Error() != said {
			said = err.Error()
			_, _ = fmt.Fprintf(w.errOut, "warning: %v; trying again\n", err)
			if errors.Is(err, ethereum.ErrPending) {
				_, _ = fmt.Fprintln(w.errOut, "If this stays, one node may be wrong: stop, leave it out of network.json and run \"register\" again.")
			}
		}
		select {
		case end := <-ends:
			if end == nil {
				return nil
			}
			if refusal != nil {
				end = refusal // Wait does not know the reason
			}
			return unlessRegistered(ctx, r, a, fmt.Errorf("the transaction is in a block and failed, so its fee is paid and another one would fail as well: %w", end))
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", errUnclear, context.Cause(ctx))
		case <-time.After(pause):
			if err == nil {
				return fmt.Errorf("%w: no transaction is confirmed after %s", errUnclear, pause)
			}
			if time.Since(start) >= commitmentTime {
				return fmt.Errorf("%w: the commitment is over: %w", errUnclear, err)
			}
		}
	}
}

// unlessRegistered returns err, or nil if a is registered: of two transactions,
// the second one fails when the first one succeeded.
func unlessRegistered(ctx context.Context, r registrar, a ethereum.Application, err error) error {
	if p, unknown := r.Progress(ctx, a); unknown == nil && p.Stage == ethereum.Registered {
		return nil
	}
	return err
}
