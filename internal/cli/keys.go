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

// Package cli holds what the SAGE command-line tools share: access to the
// encrypted key store, and the reading of passphrases and key files.
package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/secret"
)

// maxPassphraseBytes bounds a passphrase and keeps a wrong file, such as a
// device, from being read without an end.
const maxPassphraseBytes = 1024

// echoOff is more than ReadPassword needs to turn the echo of a terminal off.
const echoOff = 50 * time.Millisecond

// Keys is the key store of a tool. No flag takes a secret, because every user
// of the computer can read the arguments of a process.
type Keys struct {
	Dir            string
	PassphraseFile string
	Prompt         io.Writer // where questions go

	// read asks for a passphrase; tests replace it.
	read func(prompt string) ([]byte, error)
}

// AddFlags adds the flags for the key store.
func (k *Keys) AddFlags(f *pflag.FlagSet) {
	f.StringVar(&k.Dir, "keys", "", "directory of the key store (default ~/.sage/keys)")
	f.StringVar(&k.PassphraseFile, "passphrase-file", "", "file whose first line is the passphrase (default: ask on the terminal)")
}

// Read returns what read returns, or the reason why ctx ended before that. It is
// for reads that wait for a person or for another program: they cannot be
// stopped, and without Read the tool would not end on Ctrl-C.
func Read[T any](ctx context.Context, read func() (T, error)) (T, error) {
	type result struct {
		value T
		err   error
	}
	done := make(chan result, 1)
	go func() {
		v, err := read()
		done <- result{v, err}
	}()
	select {
	case r := <-done:
		return r.value, r.err
	case <-ctx.Done():
		var none T
		return none, context.Cause(ctx)
	}
}

// Home returns the directory ~/.sage. If it does not exist, Home makes it for
// this user only.
func Home() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".sage")
	return dir, os.MkdirAll(dir, 0o700)
}

// Store opens the key store.
func (k *Keys) Store() (*file.Store, error) {
	dir := k.Dir
	if dir == "" {
		home, err := Home()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(home, "keys")
	}
	s, err := file.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	return s, nil
}

// Passphrase returns the passphrase for the key id. For a new key it asks
// twice, because a mistake would make the key useless.
func (k *Keys) Passphrase(ctx context.Context, id file.ID, isNew bool) (secret.Bytes, error) {
	if k.PassphraseFile != "" {
		return Read(ctx, k.fromFile)
	}
	read := k.read
	if read == nil {
		read = func(prompt string) ([]byte, error) { return k.terminal(ctx, prompt) }
	}
	first, err := read(fmt.Sprintf("Passphrase for the %s: ", describe(id)))
	if err != nil {
		return secret.Bytes{}, err
	}
	defer clear(first)
	if isNew {
		second, err := read("The same passphrase again: ")
		if err != nil {
			return secret.Bytes{}, err
		}
		defer clear(second)
		if !bytes.Equal(first, second) {
			return secret.Bytes{}, errors.New("the two passphrases differ")
		}
	}
	return passphrase(first)
}

func (k *Keys) fromFile() (secret.Bytes, error) {
	// #nosec G304 - User-specified file path is intentional for CLI tool
	f, err := os.Open(k.PassphraseFile)
	if err != nil {
		return secret.Bytes{}, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxPassphraseBytes+2))
	defer clear(raw)
	if err != nil {
		return secret.Bytes{}, err
	}
	line, _, _ := bytes.Cut(raw, []byte("\n"))
	return passphrase(bytes.TrimSuffix(line, []byte("\r")))
}

func passphrase(b []byte) (secret.Bytes, error) {
	switch {
	case len(b) == 0:
		return secret.Bytes{}, file.ErrPassphrase
	case len(b) > maxPassphraseBytes:
		return secret.Bytes{}, fmt.Errorf("the passphrase is longer than %d bytes", maxPassphraseBytes)
	}
	return secret.From(b), nil
}

func (k *Keys) terminal(ctx context.Context, prompt string) ([]byte, error) {
	in := int(os.Stdin.Fd()) // #nosec G115 -- a file descriptor
	state, err := term.GetState(in)
	if err != nil {
		return nil, errors.New("no terminal to ask for the passphrase; use --passphrase-file")
	}
	_, _ = fmt.Fprint(k.Prompt, prompt)
	defer func() { _, _ = fmt.Fprintln(k.Prompt) }()
	line, err := Read(ctx, func() ([]byte, error) { return term.ReadPassword(in) })
	if ctx.Err() == nil {
		return line, err
	}
	// ReadPassword still waits for a line and turns the echo on only after it.
	// If it has just started, it has yet to turn the echo off.
	clear(line)
	time.Sleep(echoOff)
	return nil, errors.Join(context.Cause(ctx), term.Restore(in, state))
}

// Signer opens the signing key id, whose role decides what it signs.
func (k *Keys) Signer(ctx context.Context, id file.ID) (crypto.Signer, error) {
	return open(ctx, k, id, (*file.Store).Signer)
}

// KEMPublicKey opens the key agreement key id and returns its public key, which
// is all that the registry needs.
func (k *Keys) KEMPublicKey(ctx context.Context, id file.ID) (crypto.X25519PublicKey, error) {
	key, err := open(ctx, k, id, (*file.Store).KEMKey)
	if err != nil {
		return crypto.X25519PublicKey{}, err
	}
	public := key.Public()
	return crypto.ParseX25519PublicKey(public[:])
}

func open[T any](ctx context.Context, k *Keys, id file.ID, get func(*file.Store, file.ID, secret.Bytes) (T, error)) (T, error) {
	var none T
	s, err := k.Store()
	if err != nil {
		return none, err
	}
	p, err := k.Passphrase(ctx, id, false)
	if err != nil {
		return none, err
	}
	defer p.Destroy()
	key, err := get(s, id, p)
	if err != nil {
		return none, fmt.Errorf("the %s: %w", describe(id), err)
	}
	return key, nil
}

func describe(id file.ID) string {
	name := ""
	if id.Name != "" {
		name = fmt.Sprintf(" %q", id.Name)
	}
	return fmt.Sprintf("%s key%s of %s", RoleName(id.Role), name, id.DID)
}

// The names of the roles in the flags of the tools.
var roles = []struct {
	name string
	role file.Role
}{{"signing", file.RoleSigning}, {"kem", file.RoleKEM}, {"account", file.RoleRegistryTx}}

// RoleName returns the name that ParseRole takes.
func RoleName(r file.Role) string {
	for _, known := range roles {
		if known.role == r {
			return known.name
		}
	}
	return "unknown"
}

// ParseRole returns the role called name.
func ParseRole(name string) (file.Role, error) {
	for _, known := range roles {
		if known.name == name {
			return known.role, nil
		}
	}
	return file.RoleUnknown, fmt.Errorf("role %q: use signing, kem or account", name)
}

// ParseDID parses a DID argument. Its error says what is wrong with s, which
// the text of a core.Rejection leaves out because a peer could see it.
func ParseDID(s string) (did.DID, error) {
	d, err := did.Parse(s)
	var r *core.Rejection
	if errors.As(err, &r) {
		return did.DID{}, fmt.Errorf("DID %q: %s", s, r.Detail())
	}
	return d, err
}
