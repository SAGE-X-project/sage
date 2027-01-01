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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode"
	"unicode/utf16"

	"github.com/spf13/cobra"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/card"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/internal/cli"
)

func (t *tool) card() *cobra.Command {
	c := group(&cobra.Command{Use: "card", Short: "Make and check signed agent cards"})
	c.AddCommand(t.cardGenerate(), t.cardVerify())
	return c
}

func (t *tool) cardGenerate() *cobra.Command {
	var key string
	c := &cobra.Command{
		Use:   "generate DID",
		Short: "Print the signed card of an agent",
		Long: `Print the signed card of an agent.

The card shows what the registry has: the names in "capabilities" of its JSON
object, and the entries of "endpoints" there as further services. Make a new
card when the entry changes; a card that lists another endpoint than the
registry, or whose key was revoked, is refused.

It reads finalized blocks, so after "update" the card has the old endpoint until
"resolve" shows the new one. Wait for that before you make the new card.`,
		Example: "  sage-did card generate did:sage:ethereum:my-agent > card.json",
		Args:    cobra.ExactArgs(1),
	}
	c.Flags().StringVar(&key, "key", "", "name of the signing key in the store; the registry has to list it")
	c.RunE = func(c *cobra.Command, args []string) error {
		d, v, err := t.verifier(args[0])
		if err != nil {
			return err
		}
		s, err := t.keys.Signer(c.Context(), file.ID{DID: d, Role: file.RoleSigning, Name: key})
		if err != nil {
			return err
		}
		signer, err := card.NewSigner(v.policy.Clock, s)
		if err != nil {
			return err
		}
		agent, err := did.ResolveAgent(c.Context(), v, d, v.policy)
		if err != nil {
			return v.explain(err)
		}
		signed, err := signer.Sign(c.Context(), agent)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(t.out, "%s\n", signed.Bytes())
		return err
	}
	return c
}

// cardView is what "card verify" prints.
type cardView struct {
	DID          string        `json:"did"`
	Endpoint     string        `json:"endpoint"`
	Name         string        `json:"name"`
	Description  string        `json:"description"`
	Capabilities []string      `json:"capabilities"`
	Services     []serviceView `json:"services"`
}

type serviceView struct {
	Type string `json:"type"`
	URI  string `json:"uri"`
}

const maxCardBytes = 1 << 20 // the limit of core/card is lower

func (t *tool) cardVerify() *cobra.Command {
	return &cobra.Command{
		Use:   "verify DID FILE",
		Short: "Check a card against the registry; FILE can be - for standard input",
		Long: `Check a card against the registry; FILE can be - for standard input.

It fails if FILE is not a card of the agent DID. Name, description,
capabilities and services are the agent's own words, which nobody checked.`,
		Args: cobra.ExactArgs(2),
		RunE: func(c *cobra.Command, args []string) error {
			d, v, err := t.verifier(args[0])
			if err != nil {
				return err
			}
			data, err := cli.Read(c.Context(), func() ([]byte, error) {
				if args[1] == "-" {
					return io.ReadAll(io.LimitReader(t.in, maxCardBytes))
				}
				return readFile(args[1], maxCardBytes)
			})
			if err != nil {
				return err
			}
			cards, err := card.NewVerifier(v.policy.Clock, v.policy.Settings, v)
			if err != nil {
				return err
			}
			got, err := cards.Verify(c.Context(), d, data)
			if err != nil {
				return v.explain(err)
			}
			view := cardView{
				DID: got.Agent().DID().String(), Endpoint: got.Endpoint(), Name: got.Name(), Description: got.Description(), Capabilities: got.Capabilities(),
			}
			for _, s := range got.Services() {
				view.Services = append(view.Services, serviceView(s))
			}
			return t.print(view)
		},
	}
}

// verifier resolves agents and keeps the reason of a failure, which the
// verifying packages leave out because a peer could see it.
type verifier struct {
	resolver *ethereum.Resolver
	policy   did.Policy
	failure  error
}

func (t *tool) verifier(arg string) (did.DID, *verifier, error) {
	d, err := cli.ParseDID(arg)
	if err != nil {
		return did.DID{}, nil, err
	}
	cfg, err := t.config()
	if err != nil {
		return did.DID{}, nil, err
	}
	r, err := ethereum.NewResolver(cfg)
	if err != nil {
		return did.DID{}, nil, err
	}
	settings, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)))
	return d, &verifier{resolver: r, policy: did.Policy{Clock: cfg.Clock, Settings: settings}}, err
}

func (v *verifier) Resolve(ctx context.Context, d did.DID) (did.Record, did.Observation, error) {
	rec, seen, err := v.resolver.Resolve(ctx, d)
	v.failure = err
	return rec, seen, err
}

// explain returns what err means to the operator.
func (v *verifier) explain(err error) error {
	if v.failure != nil {
		return v.failure
	}
	return errors.New(reason(err))
}

func reason(err error) string {
	var r *core.Rejection
	if !errors.As(err, &r) {
		return err.Error()
	}
	return fmt.Sprintf("refused (%s): %s", r.Reason(), r.Detail())
}

// print writes v as JSON. Agents choose many of the texts in it, so everything
// that a terminal could take for a command, or that changes the direction of
// the text, is written as an escape.
func (t *tool) print(v any) error {
	var raw bytes.Buffer
	e := json.NewEncoder(&raw)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		return err
	}
	var out bytes.Buffer
	for _, r := range raw.String() {
		if r == '\n' || unicode.IsPrint(r) {
			out.WriteRune(r)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&out, `\u%04x`, u)
		}
	}
	_, err := t.out.Write(out.Bytes())
	return err
}
