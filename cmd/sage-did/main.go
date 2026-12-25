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

// Command sage-did registers SAGE agents in the registry of the chain
// "ethereum", changes their entries and shows what a verifier accepts.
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
	context.AfterFunc(ctx, stop) // a second Ctrl-C ends the program at once
	if err := newCommand(os.Stdin, os.Stdout, os.Stderr).ExecuteContext(ctx); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1) //nolint:gocritic // stop only ends the wait for a signal
	}
}

// tool is what the commands share.
type tool struct {
	keys    cli.Keys
	network string
	in      io.Reader
	out     io.Writer
	errOut  io.Writer
}

func newCommand(in io.Reader, out, errOut io.Writer) *cobra.Command {
	t := &tool{keys: cli.Keys{Prompt: errOut}, in: in, out: out, errOut: errOut}
	root := &cobra.Command{
		Use:   "sage-did",
		Short: "Register SAGE agents and manage their registry entries",
		Long: `Register SAGE agents and manage their registry entries (SAGE 0.9.0).

The network is a JSON file, so that no RPC URL, which often holds an access
key, is an argument that others can see:

  {
    "chainId": 11155111,
    "registry": "0x...",
    "endpoints": ["https://node-a.example/key", "https://node-b.example/key"]
  }

A result counts only if all nodes agree. For a single node that you run
yourself, set "singleTrustedNode": true. Optional: "confirmations" (0 reads
finalized blocks) and "maxBlockAge" (default "30m").

Keys come from the encrypted store that sage-crypto manages.

To register an agent:
  sage-crypto generate DID                  its signing key
  sage-crypto generate DID --role kem       the key that others encrypt to
  sage-crypto generate DID --role account   pays, and owns the agent
  sage-did commit DID --name ... --endpoint ...
  sage-did register DID                     1 to 55 minutes later
  sage-did activate DID                     after the activation delay`,
		Version:       version.String(),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errOut)
	t.keys.AddFlags(root.PersistentFlags())
	root.PersistentFlags().StringVar(&t.network, "network", "", "JSON file that names the network (default ~/.sage/network.json)")
	root.AddCommand(t.resolve(), t.commit(), t.status(), t.register(), t.activate(), t.withdraw(),
		t.update(), t.key(), t.card(), t.deactivate(), t.close())
	return root
}

// group makes c a command that only has subcommands. Without this cobra prints
// the help and reports success when the name of the subcommand is wrong.
func group(c *cobra.Command) *cobra.Command {
	c.Args = cobra.NoArgs
	c.RunE = func(c *cobra.Command, _ []string) error { return c.Help() }
	return c
}
