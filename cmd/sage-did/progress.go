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
	"io/fs"
	"time"

	"github.com/spf13/cobra"

	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core/did"
)

func (t *tool) status() *cobra.Command {
	w := &writer{tool: t, maxFee: defaultMaxFee}
	c := &cobra.Command{
		Use:   "status DID",
		Short: "Say how far a registration got and what to do next",
		Long: `Say how far a registration got and what to do next.

It reads the application that "commit" wrote and the latest blocks, and sends
nothing. For an agent that is registered, see "resolve".`,
		Args: cobra.ExactArgs(1),
	}
	w.addAccountFlag(c)
	c.RunE = func(c *cobra.Command, args []string) error {
		r, d, err := w.open(c.Context(), args[0])
		if err != nil {
			return err
		}
		note, err := w.registered(d)
		if err != nil {
			return err
		}
		p, path := ethereum.Progress{Stage: ethereum.Registered}, ""
		if note == "" {
			var a ethereum.Application
			if a, path, err = w.loadApplication(d); err != nil {
				return w.missing(err, d)
			}
			if p, err = r.Progress(c.Context(), a); err != nil {
				return sameFlags(err)
			}
			if p.Stage == ethereum.Registered {
				// The registry forgets that this was the application when
				// the account commits to another one.
				if err := w.settle(d, path, a); err != nil {
					w.warnNoNote(d, err)
				}
			}
		}
		_, err = fmt.Fprintln(t.out, w.describe(p, d, path))
		return err
	}
	return c
}

// describe says what p means for the application for d in the file path.
func (w *writer) describe(p ethereum.Progress, d did.DID, path string) string {
	at := func(t time.Time) string { return t.Local().Format(time.RFC3339) }
	switch p.Stage {
	case ethereum.Committed:
		return fmt.Sprintf("committed\nNext, from %s to %s: %s", at(p.From), at(p.Until), w.step("register", d))
	case ethereum.Closing:
		return fmt.Sprintf("closing: it is too late to start \"register\", but until %s the registry takes a transaction that an earlier one sent\nNext, after that: %s\nTo give the registration up now: %s", at(p.End), w.step("status", d), w.step("withdraw", d))
	case ethereum.Expired:
		return fmt.Sprintf("expired at %s; the registry still has the stake\nNext: the same \"sage-did commit\" again, which does not pay the stake twice, or %s\nIf \"register\" ran for it, the nodes know the DID and the keys. New ones are safer then.", at(p.End), w.step("withdraw", d))
	case ethereum.Registered:
		return fmt.Sprintf("registered\nNext, after the activation delay: %s\nOnce the block is final, \"%s\" shows what the registry has.", w.step("activate", d), w.step("resolve", d))
	default:
		return fmt.Sprintf(`not committed: the account has no commitment to this application
If you ran "register" for it, "%s" shows whether the agent is registered, but only once the block is final. Wait for that.
If the transaction of "commit" can still arrive, wait for it. Otherwise remove %s and commit again.`, w.step("resolve", d), path)
	}
}

func (t *tool) withdraw() *cobra.Command {
	w := &writer{tool: t}
	c := &cobra.Command{
		Use:   "withdraw DID",
		Short: "Give up a registration before \"register\" and take the stake back",
		Long: `Give up a registration before "register" and take the stake back.

An account has one open commitment at a time, and this ends it. If there is an
application for DID, it has to be the one that the account is committed to.
Without an application the command works too: the commitment ends, whatever DID
it was for, and also when no stake was paid for it.`,
		Args: cobra.ExactArgs(1),
	}
	w.addFlags(c)
	c.RunE = func(c *cobra.Command, args []string) error {
		ctx := c.Context()
		r, d, err := w.open(ctx, args[0])
		if err != nil {
			return err
		}
		a, path, err := w.loadApplication(d)
		lost := errors.Is(err, fs.ErrNotExist)
		if err != nil && !lost {
			return fmt.Errorf("nothing was sent: %w\nThe stake comes back without an application too: move the file away and repeat the command", err)
		}
		if !lost {
			p, err := r.Progress(ctx, a)
			if err != nil {
				if errors.Is(err, ethereum.ErrApplication) {
					err = fmt.Errorf("%w\nTo end the commitment of %s all the same, move %s away and repeat the command. Put it back if it is for another account", sameFlags(err), r.Account(), path)
				}
				return fmt.Errorf("nothing was sent: %w", err)
			}
			if p.Stage == ethereum.NotCommitted {
				return fmt.Errorf("nothing was sent: the account is not committed to the application in %s. To end the commitment that it has, whatever DID that is for, move this file away and repeat the command", path)
			}
		}
		h, err := r.Withdraw(ctx)
		if err := w.follow(ctx, r, h, err); err != nil {
			return err
		}
		if lost {
			_, err = fmt.Fprintf(t.out, "withdrawn: the commitment of the account %s ended\nThere is no application in %s, so the tool cannot tell whether it was for %s.\n", r.Account(), path, d)
			return err
		}
		// The application is worth nothing without the commitment.
		if err := drop(path, a); err != nil {
			return fmt.Errorf("the commitment ended, but its application is still there; remove it: %w", err)
		}
		_, err = fmt.Fprintln(t.out, "withdrawn")
		return err
	}
	return c
}

func (t *tool) close() *cobra.Command {
	var w *writer
	var c *cobra.Command
	c, w = t.change("close DID", "End an agent for good and take its stake back", "closed",
		func(ctx context.Context, r *ethereum.Registrar, d did.DID) (ethereum.TxHash, error) {
			if err := w.confirm(ctx, fmt.Sprintf("End %s for good? Nobody can register this DID or its signing keys again.", d)); err != nil {
				return ethereum.TxHash{}, err
			}
			return r.Close(ctx, d)
		})
	c.Long = c.Short + `.

The agent has to be inactive (see "deactivate") and registered for 30 days.
Nobody can register its DID or its signing keys again, and the registry refuses
every later change, also of the keys and the endpoint.`
	w.addYesFlag(c, "do not ask for a confirmation")
	return c
}
