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

// Command sage-crypto manages the private keys of SAGE agents in an encrypted
// key store.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/spf13/cobra"

	"github.com/sage-x-project/sage/internal/cli"
	"github.com/sage-x-project/sage/pkg/version"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := newCommand(os.Stdin, os.Stdout, os.Stderr).ExecuteContext(ctx); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1) //nolint:gocritic // stop only ends the wait for a signal
	}
}

// tool is what the commands share.
type tool struct {
	keys cli.Keys
	in   io.Reader
	out  io.Writer
}

func newCommand(in io.Reader, out, errOut io.Writer) *cobra.Command {
	t := &tool{keys: cli.Keys{Prompt: errOut}, in: in, out: out}
	root := &cobra.Command{
		Use:   "sage-crypto",
		Short: "Manage the private keys of SAGE agents",
		Long: `Manage the private keys of SAGE agents in an encrypted key store.

A key belongs to a DID and has one role:
  signing   messages, agent cards and proofs of possession (ed25519 or secp256k1)
  kem       the key that others encrypt to (x25519)
  account   pays for the transactions to the registry (secp256k1)

Several keys of one DID and role have different names. A private key never
leaves the store: no command prints or exports one, and none takes a key or a
passphrase as an argument.`,
		Version:       version.String(),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errOut)
	t.keys.AddFlags(root.PersistentFlags())
	root.AddCommand(t.generate(), t.importKey(), t.show(), t.list(), t.remove())
	return root
}
