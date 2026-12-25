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
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/spf13/cobra"

	"github.com/sage-x-project/sage/core/did"
)

// agentView is what resolve prints. The record is what the registry says; only
// accepted, signingKey and kemKey are the judgement of a verifier.
type agentView struct {
	DID          string          `json:"did"`
	Accepted     bool            `json:"accepted"`
	Refusal      string          `json:"refusal,omitempty"`
	SigningKey   string          `json:"signingKey,omitempty"`
	KEMKey       string          `json:"kemKey,omitempty"`
	Active       bool            `json:"active"`
	Owner        string          `json:"owner"`
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	Endpoint     string          `json:"endpoint"`
	Capabilities json.RawMessage `json:"capabilities,omitempty"`
	Keys         []keyView       `json:"keys"`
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
			d, v, err := t.verifier(args[0])
			if err != nil {
				return err
			}
			rec, seen, err := v.Resolve(c.Context(), d)
			if err != nil {
				return err
			}
			view, refusal := judge(c.Context(), d, rec, seen, v.policy)
			if err := t.print(view); err != nil {
				return err
			}
			if refusal != nil {
				return errNotAccepted
			}
			return nil
		},
	}
}

// judge returns the view of rec, and why a verifier does not accept it.
func judge(ctx context.Context, d did.DID, rec did.Record, seen did.Observation, p did.Policy) (agentView, error) {
	view := newView(rec, seen)
	agent, err := did.Evaluate(ctx, d, rec, seen, p)
	if err != nil {
		view.Refusal = reason(err)
		return view, err
	}
	view.Accepted = true
	view.SigningKey = hex.EncodeToString(agent.SigningKey().PublicKey().Bytes())
	if k, ok := agent.KEMKey(); ok {
		view.KEMKey = hex.EncodeToString(k.Bytes())
	}
	return view, nil
}

func newView(rec did.Record, seen did.Observation) agentView {
	v := agentView{
		DID: rec.DID.String(), Active: rec.IsActive, Owner: rec.Owner,
		Name: rec.Name, Description: rec.Description, Endpoint: rec.Endpoint, Capabilities: rec.Capabilities,
		CreatedAt: rec.CreatedAt.UTC(), UpdatedAt: rec.UpdatedAt.UTC(),
		Source: seen.Source, Block: seen.Block, ObservedAt: seen.At.UTC(),
	}
	names := map[did.KeyType]string{did.KeyTypeECDSA: "secp256k1", did.KeyTypeEd25519: "ed25519", did.KeyTypeX25519: "x25519"}
	for _, k := range rec.Keys {
		v.Keys = append(v.Keys, keyView{Type: names[k.Type], Key: hex.EncodeToString(k.KeyData)})
	}
	return v
}
