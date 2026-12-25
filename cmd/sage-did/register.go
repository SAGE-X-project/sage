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
	"net/http"
	"net/url"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/httpsig"
)

func (t *tool) commit() *cobra.Command {
	w := &writer{tool: t}
	var name, description, endpoint, capabilities string
	var keys []string
	var kem string
	var noKEM bool
	c := &cobra.Command{
		Use:   "commit DID",
		Short: "Start a registration: pay the stake and commit to the DID and its keys",
		Long: `Start a registration: pay the stake and commit to the DID and its keys.

The registry sees only a hash, so nobody can register the DID first unless they
can guess it. A DID that is made from the address of the account can be guessed,
because the transaction shows the address.

The command writes the application to a file below ~/.sage/applications, which
"register" needs. It holds no private key. If the file is lost, "sage-did
withdraw" returns the stake.`,
		Example: `  sage-did commit did:sage:ethereum:my-agent --name "My agent" --endpoint https://agent.example
  sage-did commit did:sage:ethereum:my-agent --name "My agent" --endpoint https://agent.example \
    --key "" --key backup --capabilities capabilities.json`,
		Args: cobra.ExactArgs(1),
	}
	w.addFlags(c)
	w.addYesFlag(c, "do not ask; pay whatever stake the registry asks for")
	c.Flags().StringVar(&name, "name", "", "name of the agent")
	c.Flags().StringVar(&description, "description", "", "description of the agent")
	c.Flags().StringVar(&endpoint, "endpoint", "", "https URL of the agent")
	c.Flags().StringVar(&capabilities, "capabilities", "", "file with one JSON object")
	c.Flags().StringArrayVar(&keys, "key", []string{""}, "name of a signing key in the store; repeat it for several")
	c.Flags().StringVar(&kem, "kem-key", "", "name of the kem key in the store")
	c.Flags().BoolVar(&noKEM, "no-kem", false, "register without a kem key; the agent then cannot receive encrypted messages")
	_ = c.MarkFlagRequired("name")
	_ = c.MarkFlagRequired("endpoint")
	c.RunE = func(c *cobra.Command, args []string) error {
		ctx := c.Context()
		r, d, err := w.open(ctx, args[0])
		if err != nil {
			return err
		}
		if err := w.checkNew(d); err != nil {
			return err
		}
		if err := t.checkEndpoint(endpoint); err != nil {
			return err
		}
		path, old, err := w.expired(ctx, r, d)
		if err != nil {
			return err
		}
		reg := ethereum.Registration{DID: d, Name: name, Description: description, Endpoint: endpoint}
		if capabilities != "" {
			if reg.Capabilities, err = readCapabilities(capabilities); err != nil {
				return err
			}
		}
		for _, n := range keys {
			s, err := t.keys.Signer(ctx, file.ID{DID: d, Role: file.RoleSigning, Name: n})
			if err != nil {
				return err
			}
			reg.Keys = append(reg.Keys, s)
		}
		if !noKEM {
			if reg.KEMKey, err = t.keys.KEMPublicKey(ctx, file.ID{DID: d, Role: file.RoleKEM, Name: kem}); err != nil {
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
		if err := w.confirm(ctx, fmt.Sprintf("Pay a stake of %s ether, less what an earlier commitment left, and at most %s ether for the transaction from %s?", formatEther(stake), w.maxFee, r.Account())); err != nil {
			return err
		}
		if err := w.save(d, path, old, a); err != nil {
			return fmt.Errorf("nothing was sent: %w", err)
		}
		h, err := r.Commit(ctx, a, stake)
		if err := w.follow(ctx, r, h, err); err != nil {
			if errors.Is(err, ethereum.ErrStep) {
				err = fmt.Errorf("%w\nGo on with that registration, or give it up with \"%s\", which returns the stake. An hour after that commitment \"commit\" works again and uses the stake", err, w.step("withdraw", d))
			}
			if h == (ethereum.TxHash{}) || errors.Is(err, ethereum.ErrRefused) {
				// The registry does not know a, so a is worth nothing.
				return errors.Join(err, undo(path, old, a))
			}
			return err
		}
		_, err = fmt.Fprintf(t.out, "committed; the application is in %s\nNext, 1 to 55 minutes from now: %s\n", path, w.step("register", d))
		return err
	}
	return c
}

func (t *tool) register() *cobra.Command {
	w := &writer{tool: t}
	c := &cobra.Command{
		Use:   "register DID",
		Short: "Continue a registration: list the agent, one minute to one hour after commit",
		Long: `Continue a registration: list the agent, one minute to one hour after commit.

It stops five minutes before the hour ends, because the transaction needs time.
From here on everybody can read the DID and the public keys.

The registry gives a DID to the first one that registers it. Somebody who can
guess the DID can come first, for example when it is made from the address of
the account.

If an earlier command of the same account ended without knowing what became of
its transaction, look that one up first. A node can hold it back and bring it out
now, to get in the way of this one.`,
		Args: cobra.ExactArgs(1),
	}
	w.addFlags(c)
	c.RunE = func(c *cobra.Command, args []string) error {
		r, d, err := w.open(c.Context(), args[0])
		if err != nil {
			return err
		}
		note, err := w.registered(d)
		if err != nil {
			return err
		}
		if note == "" {
			if err := w.finish(c.Context(), r, d); err != nil {
				return err
			}
		}
		_, err = fmt.Fprintf(t.out, "registered\nNext, after the activation delay: %s\n", w.step("activate", d))
		return err
	}
	return c
}

// finish registers the application for d and replaces it by the note that this
// is done.
func (w *writer) finish(ctx context.Context, r *ethereum.Registrar, d did.DID) error {
	a, path, err := w.loadApplication(d)
	if err != nil {
		return w.missing(err, d)
	}
	_, _ = fmt.Fprintln(w.errOut, "registering; this can take some minutes. After Ctrl-C it can go on for one more minute. A second Ctrl-C ends it at once.")
	if err := w.enroll(ctx, r, a); err != nil {
		return w.explain(err, d)
	}
	if err := w.settle(d, path, a); err != nil {
		return fmt.Errorf("the agent is registered, but \"commit\" would not know that; run \"register\" again: %w", err)
	}
	return nil
}

// explain adds to an error of enroll what it means for the registration of d.
func (w *writer) explain(err error, d did.DID) error {
	switch {
	case errors.Is(err, errUnclear):
		return fmt.Errorf("%w\nThe transaction may have succeeded, or may still do so, and others may know the DID by now. \"%s\" says how far the registration got and what to do next", err, w.step("status", d))
	case errors.Is(err, ethereum.ErrRefused), errors.Is(err, errTooLate):
		return fmt.Errorf("%w\nThis application is spent: the nodes know the DID and the keys now, so somebody else can register them first. Take the stake back with \"%s\", then start again with a new DID and new keys", err, w.step("withdraw", d))
	case errors.Is(err, ethereum.ErrStep):
		return fmt.Errorf("%w; \"%s\" says what to do next", err, w.step("status", d))
	case errors.Is(err, ethereum.ErrApplication):
		return fmt.Errorf("nothing was sent: %w", sameFlags(err))
	case errors.Is(err, ethereum.ErrFee):
		return fmt.Errorf("%w\nThis run sent nothing and showed no node the DID, so you can repeat \"%s\" with a higher --max-fee, or when gas is cheaper", err, w.step("register", d))
	default:
		return fmt.Errorf("%w\nThis run sent nothing and showed no node the DID, so you can repeat \"%s\"", err, w.step("register", d))
	}
}

func (t *tool) activate() *cobra.Command {
	c, _ := t.change("activate DID", "Finish a registration, or bring back a deactivated agent", "activated",
		func(ctx context.Context, r *ethereum.Registrar, d did.DID) (ethereum.TxHash, error) {
			return r.Activate(ctx, d)
		})
	return c
}

func (t *tool) deactivate() *cobra.Command {
	c, _ := t.change("deactivate DID", "Take an agent out of use; verifiers then trust none of its keys", "deactivated",
		func(ctx context.Context, r *ethereum.Registrar, d did.DID) (ethereum.TxHash, error) {
			return r.Deactivate(ctx, d)
		})
	return c
}

func (t *tool) update() *cobra.Command {
	var endpoint, capabilities string
	c, _ := t.change("update DID", "Replace the endpoint and the capabilities of an agent", "updated",
		func(ctx context.Context, r *ethereum.Registrar, d did.DID) (ethereum.TxHash, error) {
			if err := t.checkEndpoint(endpoint); err != nil {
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
// registry takes any text. It warns of one that core/httpwire does not send to,
// which an agent with a transport of its own may want.
func (t *tool) checkEndpoint(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return errors.New("the endpoint must be an https URL without a user name")
	}
	if !isOrigin(s) {
		origin := "https://" + strings.TrimSuffix(strings.ToLower(u.Host), ":443")
		if !isOrigin(origin) {
			origin = "https://agent.example"
		}
		_, _ = fmt.Fprintf(t.errOut, "warning: agents that use the HTTP transport of SAGE cannot reach the endpoint %q. They need the form %q: the host in lower case, no port 443, and nothing after it, not even a slash\n", s, origin)
	}
	return nil
}

// isOrigin reports whether core/httpwire sends to s. It makes the same check.
func isOrigin(s string) bool {
	_, err := httpsig.TargetFrom(s, &http.Request{RequestURI: "/"})
	return err == nil
}
