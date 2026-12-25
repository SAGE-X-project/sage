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

// Package file keeps the long-term private keys of agents in encrypted files,
// one file for each key, all in one directory (spec 0.9.0-draft.1.1,
// 00-overview.md §7.3 item 6).
//
// A key is named by the DID it belongs to, by what it is for, and by a name
// that the host picks (ID). It is never named or found by its KeyID, which is
// for logs only (E01-13). The store gives out handles that sign or agree on
// keys; no method returns a private key. So a passphrase is changed by
// importing the key again with Replace, from where the host has it; a signing
// or KEM key that Create made is rotated instead (ID.Name).
//
// The key of a registry account cannot be rotated: the registry has no way to
// give an agent to another account. Whoever loses it loses the agent, its
// stake and what is in the account. Import one that the host also keeps
// elsewhere, or keep a copy of its file, which opens with its passphrase.
//
// Do not store one key in two roles. The store does not notice it, and then
// the limits of a role protect nothing.
//
// # What protects a key
//
// The key is encrypted with XChaCha20-Poly1305 under a key that Argon2id
// derives from the passphrase. Every write takes a new random salt and a new
// random nonce. Everything else in the file is authenticated with the key, so
// a file that was changed, or moved to the name of another ID, is refused.
// Argon2id makes each guess at a passphrase cost 64 MiB of memory;
// it does not make a passphrase that is easy to guess a good one.
//
// On Unix systems the store refuses a directory or a file that gives any
// permission to the group or to others, or that belongs to another user, and
// on every system one that is a symbolic link or not a regular file. It looks
// at the directory and at the file it has opened, not at their names a second
// time. New files have mode 0600, a new directory has mode 0700.
//
// # What does not
//
//   - The DID, the role, the name and the public key are plain text in the
//     file. Whoever can read it learns which agent has which keys.
//   - Windows and the other systems that are not Unix: the mode and the owner
//     of a file say nothing about access there, so the store does not check
//     them. New files get the access list of their directory. Put the
//     directory where only this user has access, such as below %LocalAppData%.
//     The directory is not flushed after a write, so a power failure can undo
//     the last one.
//   - The directories above the store, the access lists of macOS, which the
//     mode does not show, and network file systems that ignore the mode.
//   - Old entries: whoever can write to the directory can delete an entry, or
//     put back an older one of the same ID, which opens with the passphrase
//     that it had.
//   - Memory: a handle holds the private key while it is in use, and the Go
//     runtime may keep copies (package core/secret). The working memory of
//     Argon2id, from which the encryption key can be computed, is not cleared.
//     One derivation runs at a time in each Store and needs 64 MiB, and up to
//     twice that until the garbage collector has run.
//
// A DID does not name its network (E06-06), so agents of two networks of one
// chain need two directories.
package file

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/secret"
)

// ErrID is returned for an ID without a DID, with a role that does not exist
// or does not fit the method, or with a name that is not allowed, and for a
// DID whose canonical form is longer than 256 bytes.
var ErrID = errors.New("keystore/file: invalid key ID")

// ErrKeyType is returned for a key type that the role does not allow.
var ErrKeyType = errors.New("keystore/file: key type not allowed for the role")

// ErrZeroKey is returned for a private key of 32 zero bytes. It is most
// likely a buffer that was cleared before the import.
var ErrZeroKey = errors.New("keystore/file: private key is all zeros")

// ErrPassphrase is returned for an empty or destroyed passphrase.
var ErrPassphrase = errors.New("keystore/file: empty passphrase")

// ErrNotFound is returned when the store has no entry for an ID.
var ErrNotFound = errors.New("keystore/file: no such key")

// ErrExists is returned when the store already has an entry for an ID and
// the caller did not ask to replace it.
var ErrExists = errors.New("keystore/file: key exists")

// ErrAccess is returned for a file or directory that is open to other users,
// belongs to another user, is a symbolic link or has the wrong type.
var ErrAccess = errors.New("keystore/file: file or directory not private to this user")

// ErrFormat is returned for a file that is not an entry this version writes.
var ErrFormat = errors.New("keystore/file: not a valid entry")

// ErrDecrypt is returned for a wrong passphrase and for a changed file. The
// store cannot tell the two apart.
var ErrDecrypt = errors.New("keystore/file: wrong passphrase or changed entry")

// ErrMismatch is returned when an entry is for another ID than its file name
// says, or holds another key than its header says.
var ErrMismatch = errors.New("keystore/file: entry does not match")

// Store is a directory of encrypted keys. It holds no key and no passphrase,
// and needs no closing. It is safe for concurrent use, also by several
// processes on one directory.
type Store struct {
	dir string
	kdf kdfParams

	// deriving lets one derivation run at a time, so that concurrent calls
	// do not add up to gigabytes.
	deriving sync.Mutex
}

// Open returns the store in dir. If dir does not exist, Open makes it; its
// parent must exist. The passphrase belongs to the entry, not to the store:
// two entries may have different ones.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("keystore/file: no directory given")
	}
	// Every call opens the directory again, so its name must not depend on
	// the working directory.
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fail(err)
	}
	switch err := os.Mkdir(dir, 0o700); {
	case err == nil:
		if err := flush(os.Open(filepath.Dir(dir))); err != nil {
			return nil, err
		}
	case !errors.Is(err, fs.ErrExist):
		return nil, fail(err)
	}
	root, err := openDir(dir, os.OpenRoot)
	if err != nil {
		return nil, err
	}
	_ = root.Close()
	return &Store{dir: dir, kdf: defaultKDF()}, nil
}

// WriteOptions says how Create and Import treat an existing entry.
type WriteOptions struct {
	// Replace lets the new key take the place of an existing one. When the
	// call succeeds, the old one is gone from the directory; after an error
	// or a crash a temporary file may still hold it, until the next Replace
	// or Delete. It is for a key that is not in use, or for the same key
	// under a new passphrase. To change a key in use, see ID.Name.
	//
	// After an error, except one of the arguments, either key can be in place.
	// Open the entry to find out which.
	//
	// Another write of the same entry that runs meanwhile may fail.
	Replace bool
}

// Create makes a new random key of type k and stores it under id. Signer or
// KEMKey then returns its handle.
//
// Without Replace the file system must support hard links. The new entry can
// be in place after an error of the file system too, for example if only the
// flush of the directory failed.
func (s *Store) Create(id ID, k KeyType, passphrase secret.Bytes, o WriteOptions) error {
	key, err := secret.Random(rand.Reader, keySize)
	if err != nil {
		return fail(err)
	}
	defer key.Destroy()
	// One scalar in 2^128 is not a secp256k1 key; Import refuses it.
	return s.Import(id, k, key, passphrase, o)
}

// Import stores an existing private key under id: the 32-byte seed of an
// Ed25519 key, the 32-byte big-endian scalar of a secp256k1 key or the 32
// bytes of an X25519 key. The caller still owns key and destroys it. Errors
// are as for Create, and those of the core for a key that is not valid.
func (s *Store) Import(id ID, k KeyType, key, passphrase secret.Bytes, o WriteOptions) error {
	if err := id.check(); err != nil {
		return err
	}
	if !id.Role.allows(k) {
		return ErrKeyType
	}
	if key.Equal(secret.From(make([]byte, keySize))) {
		return ErrZeroKey
	}
	public, err := publicKey(k, key)
	if err != nil {
		return err
	}
	root, err := openDir(s.dir, os.OpenRoot)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	h := header{id: id, keyType: k, publicKey: public, kdf: s.kdf, salt: random(saltSize), nonce: random(nonceSize)}
	ciphertext, err := s.seal(h, key, passphrase)
	if err != nil {
		return err
	}
	temporary, err := stage(root, id.fileName(), h.encode(ciphertext))
	if err != nil {
		return fail(err)
	}
	return commit(root, temporary, id.fileName(), o.Replace)
}

// Signer returns a handle for the signing key stored under id, whose role is
// RoleSigning or RoleRegistryTx. The handle refuses, with crypto.ErrPurpose,
// a purpose that does not belong to the role.
func (s *Store) Signer(id ID, passphrase secret.Bytes) (crypto.Signer, error) {
	if id.Role == RoleKEM {
		return nil, ErrID
	}
	k, key, err := s.load(id, passphrase)
	if err != nil {
		return nil, err
	}
	defer key.Destroy()
	signer, err := newSigner(k, key)
	if err != nil {
		return nil, err
	}
	return roleSigner{signer, id.Role}, nil
}

// KEMKey returns a handle for the KEM key stored under id, whose role is
// RoleKEM.
func (s *Store) KEMKey(id ID, passphrase secret.Bytes) (crypto.KEMKey, error) {
	if id.Role != RoleKEM {
		return nil, ErrID
	}
	_, key, err := s.load(id, passphrase)
	if err != nil {
		return nil, err
	}
	defer key.Destroy()
	return crypto.NewX25519KEMKey(key)
}

func (s *Store) load(id ID, passphrase secret.Bytes) (KeyType, secret.Bytes, error) {
	if err := id.check(); err != nil {
		return 0, secret.Bytes{}, err
	}
	root, err := openDir(s.dir, os.OpenRoot)
	if err != nil {
		return 0, secret.Bytes{}, err
	}
	defer func() { _ = root.Close() }()
	h, ciphertext, err := s.read(root, id.fileName())
	if err != nil {
		return 0, secret.Bytes{}, err
	}
	key, err := s.unseal(h, ciphertext, passphrase)
	if err != nil {
		return 0, secret.Bytes{}, err
	}
	return h.keyType, key, nil
}

// read returns the entry in the file name. Its header is for the ID that the
// name stands for, but nothing in it is authenticated yet.
func (s *Store) read(dir directory, name string) (header, []byte, error) {
	data, err := readEntry(dir, name)
	if err != nil {
		return header{}, nil, err
	}
	h, ciphertext, err := decode(data, s.kdf)
	if err != nil {
		return header{}, nil, err
	}
	if h.id.fileName() != name {
		return header{}, nil, ErrMismatch
	}
	return h, ciphertext, nil
}

// Delete removes the entry of id, and then the temporary files that unfinished
// writes of it left. After another error than ErrNotFound one of them may
// still hold a key. A write of the same entry that runs meanwhile may fail. It
// needs no passphrase, as anyone who can write to the directory can remove a
// file. It does not overwrite the bytes on the disk.
func (s *Store) Delete(id ID) error {
	if err := id.check(); err != nil {
		return err
	}
	root, err := openDir(s.dir, os.OpenRoot)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return remove(root, id.fileName())
}

// UnverifiedEntry is what the header of a file says about the key in it.
// Only decrypting the entry can verify that. Do not register, publish or
// trust PublicKey because it is listed; take it from the handle.
type UnverifiedEntry struct {
	ID        ID
	KeyType   KeyType
	PublicKey []byte
}

// ListUnverified lists the entries of the store in the order of their file
// names. It needs no passphrase, so nothing it returns is authenticated:
// whoever can write to the directory can make it say anything.
//
// It returns every entry that it can read. If there are others, the error
// names their files.
func (s *Store) ListUnverified() ([]UnverifiedEntry, error) {
	root, err := openDir(s.dir, os.OpenRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	files, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, fail(err)
	}
	var list []UnverifiedEntry
	var failed []error
	for _, f := range files {
		if !isEntryName(f.Name()) {
			continue
		}
		h, _, err := s.read(root, f.Name())
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", f.Name(), err))
			continue
		}
		list = append(list, UnverifiedEntry{ID: h.id, KeyType: h.keyType, PublicKey: h.publicKey})
	}
	return list, errors.Join(failed...)
}

func isEntryName(name string) bool {
	digits, ok := strings.CutSuffix(name, entrySuffix)
	return ok && len(digits) == nameDigits && strings.Trim(digits, "0123456789abcdef") == ""
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails: it ends the program instead
	return b
}

func fail(err error) error { return fmt.Errorf("keystore/file: %w", err) }
