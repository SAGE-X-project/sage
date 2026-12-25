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
	"io"
	"os"
	"text/tabwriter"

	"github.com/ethereum/go-ethereum/common"
	"github.com/spf13/cobra"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/secret"
	"github.com/sage-x-project/sage/internal/cli"
)

// maxKeyFileBytes is far more than any key file has.
const maxKeyFileBytes = 64 << 10

// keyFlags name one key.
type keyFlags struct {
	role, name, keyType string
}

func (f *keyFlags) add(c *cobra.Command, withType bool) {
	c.Flags().StringVar(&f.role, "role", "signing", "signing, kem or account")
	c.Flags().StringVar(&f.name, "name", "", "name of the key, if the DID has several with this role")
	if withType {
		c.Flags().StringVar(&f.keyType, "type", "", "ed25519 or secp256k1, for the role signing (default ed25519)")
	}
}

func (f *keyFlags) id(d string) (file.ID, error) {
	parsed, err := cli.ParseDID(d)
	if err != nil {
		return file.ID{}, err
	}
	role, err := cli.ParseRole(f.role)
	if err != nil {
		return file.ID{}, err
	}
	return file.ID{DID: parsed, Role: role, Name: f.name}, nil
}

// typeFor returns the key type. The store refuses one that does not fit the
// role.
func (f *keyFlags) typeFor(r file.Role) (file.KeyType, error) {
	if f.keyType == "" {
		return map[file.Role]file.KeyType{
			file.RoleSigning: file.KeyTypeEd25519, file.RoleKEM: file.KeyTypeX25519, file.RoleRegistryTx: file.KeyTypeSecp256k1,
		}[r], nil
	}
	for _, k := range []file.KeyType{file.KeyTypeEd25519, file.KeyTypeSecp256k1, file.KeyTypeX25519} {
		if k.String() == f.keyType {
			return k, nil
		}
	}
	return file.KeyTypeUnknown, fmt.Errorf("key type %q: use ed25519, secp256k1 or x25519", f.keyType)
}

func (t *tool) generate() *cobra.Command {
	var f keyFlags
	c := &cobra.Command{
		Use:   "generate DID",
		Short: "Make a new key and store it encrypted",
		Example: `  sage-crypto generate did:sage:ethereum:my-agent
  sage-crypto generate did:sage:ethereum:my-agent --role kem
  sage-crypto generate did:sage:ethereum:my-agent --role account`,
		Args: cobra.ExactArgs(1),
	}
	f.add(c, true)
	c.RunE = func(c *cobra.Command, args []string) error {
		return t.store(c.Context(), f, args[0], func(s *file.Store, id file.ID, k file.KeyType, p secret.Bytes) error {
			return s.Create(id, k, p, file.WriteOptions{})
		})
	}
	return c
}

func (t *tool) importKey() *cobra.Command {
	var f keyFlags
	var from, format string
	c := &cobra.Command{
		Use:   "import DID",
		Short: "Store an existing key encrypted",
		Long: `Store an existing private key encrypted. The key comes from a file, or from
standard input with --in -. The file is left as it is: delete it afterwards.`,
		Example: `  sage-crypto import did:sage:ethereum:my-agent --in key.jwk --format jwk
  sage-crypto import did:sage:ethereum:my-agent --role account --in - < key.hex`,
		Args: cobra.ExactArgs(1),
	}
	f.add(c, true)
	c.Flags().StringVar(&from, "in", "", "file with the private key, or - for standard input")
	c.Flags().StringVar(&format, "format", "hex", "hex (64 digits), jwk or pem")
	_ = c.MarkFlagRequired("in")
	c.RunE = func(c *cobra.Command, args []string) error {
		return t.store(c.Context(), f, args[0], func(s *file.Store, id file.ID, k file.KeyType, p secret.Bytes) error {
			key, err := cli.Read(c.Context(), func() (secret.Bytes, error) { return t.readKey(from, format, k) })
			if err != nil {
				return err
			}
			defer key.Destroy()
			return s.Import(id, k, key, p, file.WriteOptions{})
		})
	}
	return c
}

func (t *tool) readKey(from, format string, k file.KeyType) (secret.Bytes, error) {
	in := t.in
	if from != "-" {
		// #nosec G304 - User-specified file path is intentional for CLI tool
		opened, err := os.Open(from)
		if err != nil {
			return secret.Bytes{}, err
		}
		defer func() { _ = opened.Close() }()
		in = opened
	}
	data, err := io.ReadAll(io.LimitReader(in, maxKeyFileBytes))
	defer clear(data)
	if err != nil {
		return secret.Bytes{}, err
	}
	return cli.DecodeKey(data, format, k)
}

// store puts a key into the store and prints what is public about it, which it
// reads back, so that a key that cannot be opened again is noticed at once.
func (t *tool) store(ctx context.Context, f keyFlags, d string, put func(*file.Store, file.ID, file.KeyType, secret.Bytes) error) error {
	id, err := f.id(d)
	if err != nil {
		return err
	}
	k, err := f.typeFor(id.Role)
	if err != nil {
		return err
	}
	s, err := t.keys.Store()
	if err != nil {
		return err
	}
	p, err := t.keys.Passphrase(ctx, id, true)
	if err != nil {
		return err
	}
	defer p.Destroy()
	if err := put(s, id, k, p); err != nil {
		if errors.Is(err, file.ErrExists) {
			return fmt.Errorf("%w: use another --name, or delete the old one", err)
		}
		return err
	}
	return t.print(s, id, p)
}

func (t *tool) show() *cobra.Command {
	var f keyFlags
	c := &cobra.Command{
		Use:   "show DID",
		Short: "Decrypt a key and print its public key and its address",
		Args:  cobra.ExactArgs(1),
	}
	f.add(c, false)
	c.RunE = func(c *cobra.Command, args []string) error {
		id, err := f.id(args[0])
		if err != nil {
			return err
		}
		s, err := t.keys.Store()
		if err != nil {
			return err
		}
		p, err := t.keys.Passphrase(c.Context(), id, false)
		if err != nil {
			return err
		}
		defer p.Destroy()
		return t.print(s, id, p)
	}
	return c
}

func (t *tool) print(s *file.Store, id file.ID, p secret.Bytes) error {
	var public []byte
	var alg, address string
	if id.Role == file.RoleKEM {
		k, err := s.KEMKey(id, p)
		if err != nil {
			return err
		}
		pub := k.Public()
		public, alg = pub[:], file.KeyTypeX25519.String()
	} else {
		k, err := s.Signer(id, p)
		if err != nil {
			return err
		}
		public, alg = k.Public().Bytes(), file.KeyTypeEd25519.String()
		if k.Public().Alg() == crypto.AlgES256K {
			alg = file.KeyTypeSecp256k1.String()
			if address, err = crypto.EthereumAddress(k.Public()); err != nil {
				return err
			}
		}
	}
	w := tabwriter.NewWriter(t.out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(w, "DID\t%s\nrole\t%s\nname\t%s\ntype\t%s\npublic key\t%s\n", id.DID, cli.RoleName(id.Role), id.Name, alg, hex.EncodeToString(public))
	if id.Role == file.RoleRegistryTx {
		_, _ = fmt.Fprintf(w, "address\t%s\n", common.HexToAddress(address).Hex()) // with the EIP-55 checksum
	}
	return w.Flush()
}

func (t *tool) list() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the keys in the store",
		Long: `List the keys in the store. It needs no passphrase, so nothing in the list is
verified. Use "show" to see the public key of an entry.`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			s, err := t.keys.Store()
			if err != nil {
				return err
			}
			entries, listErr := s.ListUnverified()
			w := tabwriter.NewWriter(t.out, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "DID\tROLE\tNAME\tTYPE")
			for _, e := range entries {
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", e.ID.DID, cli.RoleName(e.ID.Role), e.ID.Name, e.KeyType)
			}
			return errors.Join(w.Flush(), listErr)
		},
	}
}

func (t *tool) remove() *cobra.Command {
	var f keyFlags
	var yes bool
	c := &cobra.Command{
		Use:   "delete DID",
		Short: "Delete a key from the store",
		Long: `Delete a key from the store. Nothing brings it back. Revoke a signing or kem
key in the registry first, and wait five minutes, because others may use the
earlier record of the agent for that long. An account key also holds the money
in its account and is the owner of its agents.`,
		Args: cobra.ExactArgs(1),
	}
	f.add(c, false)
	c.Flags().BoolVar(&yes, "yes", false, "confirm")
	c.RunE = func(_ *cobra.Command, args []string) error {
		id, err := f.id(args[0])
		if err != nil {
			return err
		}
		if !yes {
			return errors.New("nothing deleted: repeat the command with --yes")
		}
		s, err := t.keys.Store()
		if err != nil {
			return err
		}
		return s.Delete(id)
	}
	return c
}
