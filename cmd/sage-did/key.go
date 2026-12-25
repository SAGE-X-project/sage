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
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core/did"
)

func (t *tool) key() *cobra.Command {
	c := group(&cobra.Command{
		Use:   "key",
		Short: "Change the keys that the registry lists for an agent",
		Long: `Change the keys that the registry lists for an agent.

A verifier uses the first secp256k1 key of the list, or else the first ed25519
key. To replace a signing key: "sage-crypto generate" one with another name,
"key add" it, wait until "resolve" shows it, "key revoke" the old one, and
delete that from the store five minutes after "resolve" no longer shows it.`,
	})
	c.AddCommand(t.keyAdd(), t.keySetKEM(), t.keyRevoke())
	return c
}

func (t *tool) keyAdd() *cobra.Command {
	var name string
	c, _ := t.change("add DID", "List another signing key", "key added",
		func(ctx context.Context, r *ethereum.Registrar, d did.DID) (ethereum.TxHash, error) {
			s, err := t.keys.Signer(ctx, file.ID{DID: d, Role: file.RoleSigning, Name: name})
			if err != nil {
				return ethereum.TxHash{}, err
			}
			return r.AddKey(ctx, d, s)
		})
	c.Flags().StringVar(&name, "key", "", "name of the signing key in the store")
	return c
}

func (t *tool) keySetKEM() *cobra.Command {
	var name string
	c, _ := t.change("set-kem DID", "Replace the key that others encrypt to", "kem key replaced",
		func(ctx context.Context, r *ethereum.Registrar, d did.DID) (ethereum.TxHash, error) {
			k, err := t.keys.KEMPublicKey(ctx, file.ID{DID: d, Role: file.RoleKEM, Name: name})
			if err != nil {
				return ethereum.TxHash{}, err
			}
			return r.SetKEMKey(ctx, d, k)
		})
	c.Flags().StringVar(&name, "key", "", "name of the kem key in the store")
	return c
}

func (t *tool) keyRevoke() *cobra.Command {
	var public string
	c, _ := t.change("revoke DID", "Remove a key from the list; this cannot be undone", "key revoked",
		func(ctx context.Context, r *ethereum.Registrar, d did.DID) (ethereum.TxHash, error) {
			raw, err := hex.DecodeString(strings.TrimPrefix(public, "0x"))
			if err != nil {
				return ethereum.TxHash{}, errors.New("the public key is not hex")
			}
			return r.RevokeKey(ctx, d, raw)
		})
	c.Long = c.Short + ".\n\nIt takes the public key and not a name, so that it works for a key that is\nlost. \"resolve\" and \"sage-crypto show\" print it. Verifiers accept nothing\nfrom an agent without a signing key, even if a kem key is left."
	c.Flags().StringVar(&public, "public-key", "", "public key in hex")
	_ = c.MarkFlagRequired("public-key")
	return c
}

// change returns a command that sends one transaction for one agent.
func (t *tool) change(use, short, done string, send func(context.Context, *ethereum.Registrar, did.DID) (ethereum.TxHash, error)) (*cobra.Command, *writer) {
	w := &writer{tool: t}
	c := &cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(1)}
	w.addFlags(c)
	c.RunE = func(c *cobra.Command, args []string) error {
		r, d, err := w.open(c.Context(), args[0])
		if err != nil {
			return err
		}
		h, err := send(c.Context(), r, d)
		if err := w.follow(c.Context(), r, h, err); err != nil {
			return err
		}
		if note, err := w.registered(d); err == nil && note == "" {
			// "register" ended before it saw its transaction, or ran elsewhere.
			if err := w.remember(d); err != nil {
				_, _ = fmt.Fprintf(w.errOut, "warning: \"commit\" will not know that %s is registered: %v\n", d, err)
			}
		}
		_, err = fmt.Fprintln(t.out, done)
		return err
	}
	return c, w
}
