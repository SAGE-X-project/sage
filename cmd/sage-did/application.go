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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/spf13/pflag"

	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/internal/cli"
)

// step returns the command that comes next for d. It repeats the flags that the
// user gave to this one, if it knows them: without them it could act on another
// network or account, or refuse the fee.
func (w *writer) step(verb string, d did.DID) string {
	s := fmt.Sprintf("sage-did %s %s", verb, d)
	next, _, err := w.cmd.Root().Find([]string{verb})
	w.cmd.Flags().Visit(func(f *pflag.Flag) {
		if err == nil && next.Flag(f.Name) != nil {
			s += " --" + f.Name + " '" + strings.ReplaceAll(f.Value.String(), "'", `'\''`) + "'"
		}
	})
	return s
}

// sameFlags adds to err what to do if the application is for another account.
func sameFlags(err error) error {
	if !errors.Is(err, ethereum.ErrApplication) {
		return err
	}
	return fmt.Errorf("%w\nIf \"commit\" had --keys or --account, name the same ones here", err)
}

// homeFile returns the path of the file in dir for d in the registry of the
// network. There is only one, so that no run of the tool overlooks what another
// one did for the same agent. The name is a hash, because a DID can hold
// characters that a file name cannot.
func (w *writer) homeFile(dir string, d did.DID) (string, error) {
	home, err := cli.Home()
	if err != nil {
		return "", err
	}
	registry := common.HexToAddress(w.chain.Registry).Hex()
	sum := sha256.Sum256(fmt.Appendf(nil, "%d %s %s", w.chain.ChainID, registry, d))
	return filepath.Join(home, dir, hex.EncodeToString(sum[:])+".json"), nil
}

// loadApplication reads the application for d.
func (w *writer) loadApplication(d did.DID) (ethereum.Application, string, error) {
	path, err := w.homeFile("applications", d)
	if err != nil {
		return ethereum.Application{}, "", err
	}
	a, err := readApplication(path)
	if err == nil && a.DID != d.String() {
		err = fmt.Errorf("%s is not an application for %s", path, d)
	}
	return a, path, err
}

// missing says what to do if err is that there is no application for d.
func (w *writer) missing(err error, d did.DID) error {
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return fmt.Errorf("no application for %s: %w\nIf \"commit\" had --network, name the same one here. If the file is lost, take the stake back with \"%s\"", d, err, w.step("withdraw", d))
}

// expired returns the path for a new application, and the one that is there if
// the registry does not take it any more. It refuses any other: with a new one
// in its place the first registration could not go on.
func (w *writer) expired(ctx context.Context, r *ethereum.Registrar, d did.DID) (string, *ethereum.Application, error) {
	a, path, err := w.loadApplication(d)
	if errors.Is(err, fs.ErrNotExist) {
		return path, nil, nil
	}
	if err != nil {
		return "", nil, fmt.Errorf("the DID has an application that cannot be used: %w", err)
	}
	p, err := r.Progress(ctx, a)
	if err != nil {
		return "", nil, fmt.Errorf("%s exists, and it is not known how far that registration got: %w", path, sameFlags(err))
	}
	if p.Stage == ethereum.Registered {
		// "register" ended before it saw that.
		if err := w.settle(d, path, a); err != nil {
			return "", nil, err
		}
		return "", nil, w.checkNew(d)
	}
	if p.Stage != ethereum.Expired {
		return "", nil, fmt.Errorf("%s exists: \"%s\" says how to go on with that registration", path, w.step("status", d))
	}
	return path, &a, nil
}

// errChanged means that the application is not the one that this run has read.
// What is there now can belong to a stake that another run paid.
var errChanged = errors.New("another run of sage-did changed the application")

// save puts a into the place of old, or of no file if old is nil.
func (w *writer) save(d did.DID, path string, old *ethereum.Application, a ethereum.Application) error {
	return locked(func() error {
		// Again: "register" can have finished while this run asked its questions.
		if err := w.checkNew(d); err != nil {
			return err
		}
		return replace(path, old, a)
	})
}

// undo is the opposite of save.
func undo(path string, old *ethereum.Application, a ethereum.Application) error {
	if old == nil {
		return drop(path, a)
	}
	return locked(func() error { return replace(path, &a, *old) })
}

func replace(path string, old *ethereum.Application, a ethereum.Application) error {
	now, err := readApplication(path)
	switch gone := errors.Is(err, fs.ErrNotExist); {
	case err != nil && !gone:
		return err
	case gone != (old == nil), old != nil && !bytes.Equal(now.Salt, old.Salt):
		return fmt.Errorf("%s: %w", path, errChanged)
	}
	return writeJSON(path, a)
}

// drop removes the application a, and no other file.
func drop(path string, a ethereum.Application) error {
	return locked(func() error {
		now, err := readApplication(path)
		if errors.Is(err, fs.ErrNotExist) || err == nil && !bytes.Equal(now.Salt, a.Salt) {
			return nil
		}
		if err != nil {
			return err
		}
		return os.Remove(path)
	})
}

// registration is what the tool keeps when an agent is registered. The registry
// takes a DID only once, also after "close", but it says so only in "register",
// when "commit" has paid the stake. Asking the nodes before that would show
// them the DID.
type registration struct {
	ChainID  uint64 `json:"chainId"`
	Registry string `json:"registry"`
	DID      string `json:"did"`
}

func (w *writer) registration(d did.DID) (registration, string, error) {
	r := registration{ChainID: w.chain.ChainID, Registry: common.HexToAddress(w.chain.Registry).Hex(), DID: d.String()}
	path, err := w.homeFile("registered", d)
	return r, path, err
}

// registered returns the file that says that d is registered in the registry of
// the network, or nothing if this computer knows nothing about that.
func (w *writer) registered(d did.DID) (string, error) {
	_, path, err := w.registration(d)
	if err != nil {
		return "", err
	}
	if _, err = os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return path, err
}

// checkNew refuses a DID that is registered already.
func (w *writer) checkNew(d did.DID) error {
	note, err := w.registered(d)
	if err != nil || note == "" {
		return err
	}
	return fmt.Errorf("%s is registered already, and a registry takes a DID only once, also after \"close\"; nothing was sent. If \"%s\" does not find it, because a test network started again or a block was replaced, remove %s", d, w.step("resolve", d), note)
}

// remember notes that d is registered.
func (w *writer) remember(d did.DID) error {
	r, path, err := w.registration(d)
	if err != nil {
		return err
	}
	return locked(func() error { return writeJSON(path, r) })
}

// settle notes that d is registered and removes its application a, which no
// command needs then.
func (w *writer) settle(d did.DID, path string, a ethereum.Application) error {
	if err := w.remember(d); err != nil {
		return err
	}
	if err := drop(path, a); err != nil {
		_, _ = fmt.Fprintf(w.errOut, "warning: the agent is registered, but its application is still there: %v\n", err)
	}
	return nil
}

// warnNoNote is for a command that has done its work, but could not note that d
// is registered.
func (w *writer) warnNoNote(d did.DID, err error) {
	_, _ = fmt.Fprintf(w.errOut, "warning: \"commit\" will not know that %s is registered: %v\n", d, err)
}

// locked calls f while no other run of the tool is in locked.
func locked(f func() error) error {
	home, err := cli.Home()
	if err != nil {
		return err
	}
	l, err := os.OpenFile(filepath.Join(home, "lock"), os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- a fixed name
	if err != nil {
		return err
	}
	defer func() { _ = l.Close() }()
	if err := lock(l); err != nil {
		return fmt.Errorf("%s: %w", l.Name(), err)
	}
	return f()
}

// writeJSON makes path a file with v that only this user can read. If there is
// no room for it, everything stays as it was. It returns after the file is on
// the disk: without the salt of an application the stake cannot be used for the
// registration.
func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	switch err := os.Mkdir(dir, 0o700); {
	case err == nil:
		if err := syncDir(filepath.Dir(dir)); err != nil {
			return err
		}
	case !errors.Is(err, fs.ErrExist):
		return err
	}
	f, err := os.CreateTemp(dir, ".sage-did-*")
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return syncDir(dir)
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
	// #nosec G304 - User-specified file path is intentional for CLI tool
	f, err := os.Open(path)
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
