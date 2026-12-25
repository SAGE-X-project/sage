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
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/internal/cli"
)

// writer has the flags of the commands that send a transaction.
type writer struct {
	*tool
	chain   ethereum.Config // the network, once open has read it
	account string
	maxFee  string
	wait    time.Duration
	yes     bool

	application string // the file, if the user named one
}

const defaultMaxFee = "0.02"

func (w *writer) addAccountFlag(c *cobra.Command) {
	c.Flags().StringVar(&w.account, "account", "", "name of the account key in the store")
}

func (w *writer) addFlags(c *cobra.Command) {
	w.addAccountFlag(c)
	c.Flags().StringVar(&w.maxFee, "max-fee", defaultMaxFee, "the most that the transaction may cost, in ether")
	c.Flags().DurationVar(&w.wait, "wait", 5*time.Minute, "how long to wait for the transaction")
}

func (w *writer) addApplicationFlag(c *cobra.Command, usage string) {
	c.Flags().StringVar(&w.application, "application", "", usage)
}

func (w *writer) addYesFlag(c *cobra.Command, usage string) {
	c.Flags().BoolVar(&w.yes, "yes", false, usage)
}

// open returns a Registrar with the account key of the DID.
func (w *writer) open(ctx context.Context, arg string) (*ethereum.Registrar, did.DID, error) {
	d, err := cli.ParseDID(arg)
	if err != nil {
		return nil, did.DID{}, err
	}
	fee, err := parseEther(w.maxFee)
	if err != nil {
		return nil, did.DID{}, err
	}
	if w.chain, err = w.config(); err != nil {
		return nil, did.DID{}, err
	}
	account, err := w.keys.Signer(ctx, file.ID{DID: d, Role: file.RoleRegistryTx, Name: w.account})
	if err != nil {
		return nil, did.DID{}, err
	}
	r, err := ethereum.NewRegistrar(w.chain, account, fee)
	return r, d, err
}

// confirm asks a question that only "yes" answers.
func (w *writer) confirm(ctx context.Context, question string) error {
	if w.yes {
		return nil
	}
	_, _ = fmt.Fprintf(w.errOut, "%s Type yes to go on: ", question)
	line, err := cli.Read(ctx, func() (string, error) {
		line, _ := bufio.NewReader(w.in).ReadString('\n')
		return line, nil
	})
	if err != nil {
		_, _ = fmt.Fprintln(w.errOut)
		return fmt.Errorf("nothing was sent: %w", err)
	}
	if strings.TrimSpace(line) != "yes" {
		return errors.New("stopped; nothing was sent")
	}
	return nil
}

// follow prints the hash of a transaction and waits for it. sendErr is the
// error of the call that made h.
func (w *writer) follow(ctx context.Context, r *ethereum.Registrar, h ethereum.TxHash, sendErr error) error {
	if h == (ethereum.TxHash{}) {
		return sendErr
	}
	_, _ = fmt.Fprintf(w.errOut, "transaction %s\n", h)
	if sendErr != nil {
		_, _ = fmt.Fprintf(w.errOut, "warning: %v; waiting for the transaction all the same\n", sendErr)
	}
	ctx, cancel := context.WithTimeout(ctx, w.wait)
	defer cancel()
	if err := r.Wait(ctx, h); err != nil {
		if errors.Is(err, ethereum.ErrRefused) {
			return err
		}
		// A node can bring out h later, to get in the way of register.
		return fmt.Errorf("transaction %s is not confirmed and may still succeed: %w\nLook it up, and run no \"register\" with this account before it is clear", h, err)
	}
	return nil
}
