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
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core/did"
)

func (t *tool) status() *cobra.Command {
	w := &writer{tool: t, maxFee: defaultMaxFee}
	var application string
	c := &cobra.Command{
		Use:   "status DID",
		Short: "Say how far a registration got and what to do next",
		Long: `Say how far a registration got and what to do next.

It reads the application that "commit" wrote and the latest blocks, and sends
nothing. For an agent that is registered, see "resolve".`,
		Args: cobra.ExactArgs(1),
	}
	w.addAccountFlag(c)
	c.Flags().StringVar(&application, "application", "", "file that commit wrote")
	c.RunE = func(c *cobra.Command, args []string) error {
		r, d, err := w.open(args[0])
		if err != nil {
			return err
		}
		a, path, err := loadApplication(application, d)
		if err != nil {
			return err
		}
		p, err := r.Progress(c.Context(), a)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(t.out, describe(p, d, path))
		return err
	}
	return c
}

func describe(p ethereum.Progress, d did.DID, path string) string {
	at := func(t time.Time) string { return t.Local().Format(time.RFC3339) }
	switch p.Stage {
	case ethereum.Committed:
		return fmt.Sprintf("committed\nNext, from %s to %s: sage-did register %s", at(p.From), at(p.Until), d)
	case ethereum.Expired:
		return fmt.Sprintf("expired at %s; the registry still has the stake\nNext: the same \"sage-did commit\" again, which does not pay the stake twice, or sage-did withdraw %s", at(p.Until), d)
	case ethereum.Registered:
		return fmt.Sprintf("registered\nNext, after the activation delay: sage-did activate %s", d)
	default:
		return fmt.Sprintf("not committed: the registry has no commitment to this application\nIf the transaction of \"commit\" can still arrive, wait for it. Otherwise remove %s and commit again.", path)
	}
}

func (t *tool) withdraw() *cobra.Command {
	w := &writer{tool: t}
	var application string
	c := &cobra.Command{
		Use:   "withdraw DID",
		Short: "Give up a registration before \"register\" and take the stake back",
		Args:  cobra.ExactArgs(1),
	}
	w.addFlags(c)
	c.Flags().StringVar(&application, "application", "", "file that commit wrote")
	c.RunE = func(c *cobra.Command, args []string) error {
		r, d, err := w.open(args[0])
		if err != nil {
			return err
		}
		path, err := applicationPath(application, d)
		if err != nil {
			return err
		}
		h, err := r.Withdraw(c.Context())
		if err := w.follow(c.Context(), r, h, err); err != nil {
			return err
		}
		// The application is worth nothing without the commitment.
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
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
			if err := w.confirm(fmt.Sprintf("End %s for good? Nobody can register this DID or its signing keys again.", d)); err != nil {
				return ethereum.TxHash{}, err
			}
			return r.Close(ctx, d)
		})
	c.Long = c.Short + `.

The agent has to be inactive (see "deactivate") and registered for 30 days.
Nobody can register its DID or its signing keys again.`
	w.addYesFlag(c)
	return c
}
