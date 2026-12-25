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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/internal/cli"
)

func (t *tool) commit() *cobra.Command {
	w := &writer{tool: t}
	var name, description, endpoint, capabilities, application string
	var keys []string
	var kem string
	var noKEM bool
	c := &cobra.Command{
		Use:   "commit DID",
		Short: "Start a registration: pay the stake and commit to the DID and its keys",
		Long: `Start a registration: pay the stake and commit to the DID and its keys.

The registry sees only a hash, so nobody can register the DID first. The
command writes the application to a file, by default below
~/.sage/applications, which "register" needs. It holds no private key.`,
		Example: `  sage-did commit did:sage:ethereum:my-agent --name "My agent" --endpoint https://agent.example
  sage-did commit did:sage:ethereum:my-agent --name "My agent" --endpoint https://agent.example \
    --key "" --key backup --capabilities capabilities.json`,
		Args: cobra.ExactArgs(1),
	}
	w.addFlags(c)
	c.Flags().StringVar(&name, "name", "", "name of the agent")
	c.Flags().StringVar(&description, "description", "", "description of the agent")
	c.Flags().StringVar(&endpoint, "endpoint", "", "https URL of the agent")
	c.Flags().StringVar(&capabilities, "capabilities", "", "file with one JSON object")
	c.Flags().StringArrayVar(&keys, "key", []string{""}, "name of a signing key in the store; repeat it for several")
	c.Flags().StringVar(&kem, "kem-key", "", "name of the kem key in the store")
	c.Flags().BoolVar(&noKEM, "no-kem", false, "register without a kem key; the agent then cannot receive encrypted messages")
	c.Flags().StringVar(&application, "application", "", "file for the application")
	_ = c.MarkFlagRequired("name")
	_ = c.MarkFlagRequired("endpoint")
	c.RunE = func(c *cobra.Command, args []string) error {
		ctx := c.Context()
		r, d, err := w.open(args[0])
		if err != nil {
			return err
		}
		path, err := applicationPath(application, d)
		if err != nil {
			return err
		}
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s exists: this DID has an application. Continue with \"register\", or remove the file to give it up", path)
		}
		if err := checkEndpoint(endpoint); err != nil {
			return err
		}
		reg := ethereum.Registration{DID: d, Name: name, Description: description, Endpoint: endpoint}
		if capabilities != "" {
			if reg.Capabilities, err = readCapabilities(capabilities); err != nil {
				return err
			}
		}
		for _, n := range keys {
			s, err := t.keys.Signer(file.ID{DID: d, Role: file.RoleSigning, Name: n})
			if err != nil {
				return err
			}
			reg.Keys = append(reg.Keys, s)
		}
		if !noKEM {
			if reg.KEMKey, err = t.keys.KEMPublicKey(file.ID{DID: d, Role: file.RoleKEM, Name: kem}); err != nil {
				return err
			}
		}
		a, err := r.Apply(ctx, reg)
		if err != nil {
			return err
		}
		stake, err := r.Stake(ctx)
		if err != nil {
			return err
		}
		if err := w.confirm(fmt.Sprintf("Pay a stake of %s ether from %s and at most %s ether for the transaction?", formatEther(stake), r.Account(), w.maxFee)); err != nil {
			return err
		}
		if err := writeApplication(path, a); err != nil {
			return err
		}
		h, err := r.Commit(ctx, a, stake)
		if h == (ethereum.TxHash{}) {
			// Nothing was sent, so the application is worth nothing.
			return errors.Join(err, os.Remove(path))
		}
		if err := w.follow(ctx, r, h, err); err != nil {
			if errors.Is(err, ethereum.ErrRefused) {
				return errors.Join(err, os.Remove(path))
			}
			return err
		}
		_, err = fmt.Fprintf(t.out, "committed; the application is in %s\nNext, one minute to one hour from now: sage-did register %s\n", path, d)
		return err
	}
	return c
}

func (t *tool) register() *cobra.Command {
	w := &writer{tool: t}
	var application string
	c := &cobra.Command{
		Use:   "register DID",
		Short: "Continue a registration: list the agent, one minute to one hour after commit",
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
		a, err := readApplication(path)
		if err != nil {
			return err
		}
		if a.DID != d.String() {
			return fmt.Errorf("%s is an application for %s", path, a.DID)
		}
		h, err := r.Register(c.Context(), a)
		if err := w.follow(c.Context(), r, h, err); err != nil {
			return err
		}
		_, err = fmt.Fprintf(t.out, "registered\nNext, after the activation delay: sage-did activate %s\n", d)
		return errors.Join(err, os.Remove(path))
	}
	return c
}

func (t *tool) activate() *cobra.Command {
	return t.change("activate DID", "Finish a registration, or bring back a deactivated agent", "activated",
		func(ctx context.Context, r *ethereum.Registrar, d did.DID) (ethereum.TxHash, error) {
			return r.Activate(ctx, d)
		})
}

func (t *tool) deactivate() *cobra.Command {
	return t.change("deactivate DID", "Take an agent out of use; verifiers then trust none of its keys", "deactivated",
		func(ctx context.Context, r *ethereum.Registrar, d did.DID) (ethereum.TxHash, error) {
			return r.Deactivate(ctx, d)
		})
}

func (t *tool) update() *cobra.Command {
	var endpoint, capabilities string
	c := t.change("update DID", "Replace the endpoint and the capabilities of an agent", "updated",
		func(ctx context.Context, r *ethereum.Registrar, d did.DID) (ethereum.TxHash, error) {
			if err := checkEndpoint(endpoint); err != nil {
				return ethereum.TxHash{}, err
			}
			var object []byte
			if capabilities != "" {
				var err error
				if object, err = readCapabilities(capabilities); err != nil {
					return ethereum.TxHash{}, err
				}
			}
			return r.Update(ctx, d, endpoint, object)
		})
	c.Long = c.Short + ".\n\nBoth change together: without --capabilities the agent has none afterwards.\nThe registry cannot change the name or the description."
	c.Flags().StringVar(&endpoint, "endpoint", "", "https URL of the agent")
	c.Flags().StringVar(&capabilities, "capabilities", "", "file with one JSON object")
	_ = c.MarkFlagRequired("endpoint")
	return c
}

// checkEndpoint refuses a URL that other agents would not connect to. The
// registry takes any text.
func checkEndpoint(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return errors.New("the endpoint must be an https URL without a user name")
	}
	return nil
}

// applicationPath returns path, or the default one for d. The name is a hash,
// because a DID can hold characters that a file name cannot.
func applicationPath(path string, d did.DID) (string, error) {
	if path != "" {
		return path, nil
	}
	home, err := cli.Home()
	if err != nil {
		return "", err
	}
	name := sha256.Sum256([]byte(d.String()))
	return filepath.Join(home, "applications", hex.EncodeToString(name[:])+".json"), nil
}

// writeApplication makes a new file that only this user can read, and returns
// after it is on the disk: without the salt in it the stake is of no use.
func writeApplication(path string, a ethereum.Application) error {
	raw, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the operator names the file
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	return errors.Join(err, f.Sync(), f.Close())
}

const maxApplicationBytes = 256 << 10

func readApplication(path string) (ethereum.Application, error) {
	raw, err := readFile(path, maxApplicationBytes)
	if err != nil {
		return ethereum.Application{}, err
	}
	var a ethereum.Application
	if err := json.Unmarshal(raw, &a); err != nil {
		return ethereum.Application{}, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}

func readCapabilities(path string) ([]byte, error) {
	raw, err := readFile(path, did.MaxCapabilitiesBytes)
	if err != nil {
		return nil, fmt.Errorf("capabilities: %w", err)
	}
	return raw, nil
}

// readFile reads a file of at most limit bytes.
func readFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator names the file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s is longer than %d bytes", path, limit)
	}
	return raw, nil
}
