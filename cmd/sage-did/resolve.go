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
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/spf13/cobra"

	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/internal/cli"
)

// agentView is what resolve prints. The record is what the registry says; only
// accepted and signingKey are the judgement of a verifier.
type agentView struct {
	DID          string          `json:"did"`
	Accepted     bool            `json:"accepted"`
	Refusal      string          `json:"refusal,omitempty"`
	SigningKey   string          `json:"signingKey,omitempty"`
	Active       bool            `json:"active"`
	Owner        string          `json:"owner"`
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	Endpoint     string          `json:"endpoint"`
	Capabilities json.RawMessage `json:"capabilities,omitempty"`
	Keys         []keyView       `json:"keys"`
	KEMKey       string          `json:"kemKey,omitempty"`
	CreatedAt    time.Time       `json:"createdAt"`
	UpdatedAt    time.Time       `json:"updatedAt"`
	Source       string          `json:"source"`
	Block        uint64          `json:"block"`
	ObservedAt   time.Time       `json:"observedAt"`
}

type keyView struct {
	Type string `json:"type"`
	Key  string `json:"key"`
}

var errNotAccepted = errors.New("a verifier does not accept this agent")

func (t *tool) resolve() *cobra.Command {
	return &cobra.Command{
		Use:   "resolve DID",
		Short: "Show an agent as the registry has it and say whether a verifier accepts it",
		Long: `Show an agent as the registry has it and say whether a verifier accepts it.

It reads finalized blocks, as a verifier does, so on Ethereum a change is
visible after 13 to 20 minutes. The command fails if a verifier does not
accept the agent.`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			d, err := cli.ParseDID(args[0])
			if err != nil {
				return err
			}
			cfg, err := t.config()
			if err != nil {
				return err
			}
			r, err := ethereum.NewResolver(cfg)
			if err != nil {
				return err
			}
			settings, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)))
			if err != nil {
				return err
			}
			rec, seen, err := r.Resolve(c.Context(), d)
			if err != nil {
				return err
			}
			view := newView(rec, seen)
			agent, refusal := did.Evaluate(c.Context(), d, rec, seen, did.Policy{Clock: cfg.Clock, Settings: settings})
			if refusal == nil {
				view.Accepted = true
				view.SigningKey = hex.EncodeToString(agent.SigningKey().PublicKey().Bytes())
			} else {
				view.Refusal = refusal.Error()
			}
			out := json.NewEncoder(t.out)
			out.SetIndent("", "  ")
			if err := out.Encode(view); err != nil {
				return err
			}
			if refusal != nil {
				return errNotAccepted
			}
			return nil
		},
	}
}

func newView(rec did.Record, seen did.Observation) agentView {
	v := agentView{
		DID: rec.DID.String(), Active: rec.IsActive, Owner: rec.Owner,
		Name: rec.Name, Description: rec.Description, Endpoint: rec.Endpoint, Capabilities: rec.Capabilities,
		KEMKey: hex.EncodeToString(rec.PublicKEMKey), CreatedAt: rec.CreatedAt.UTC(), UpdatedAt: rec.UpdatedAt.UTC(),
		Source: seen.Source, Block: seen.Block, ObservedAt: seen.At.UTC(),
	}
	names := map[did.KeyType]string{did.KeyTypeECDSA: "secp256k1", did.KeyTypeEd25519: "ed25519", did.KeyTypeX25519: "x25519"}
	for _, k := range rec.Keys {
		v.Keys = append(v.Keys, keyView{Type: names[k.Type], Key: hex.EncodeToString(k.KeyData)})
	}
	return v
}
