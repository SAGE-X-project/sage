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

//go:build unix

package file

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core/secret"
)

func TestModesOfNewFiles(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	root, err := openDir(s.dir, os.OpenRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	temporary, err := stage(root, id.fileName(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{
		s.dir:                               0o700 | os.ModeDir,
		filepath.Join(s.dir, id.fileName()): 0o600,
		filepath.Join(s.dir, temporary):     0o600,
	} {
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode() != want {
			t.Errorf("%s has mode %v, want %v", path, fi.Mode(), want)
		}
	}
}

func TestOpenFileModes(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	path := filepath.Join(s.dir, id.fileName())
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o620, 0o602, 0o610, 0o601, 0o666} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		_, err := s.Signer(id, pass("p"))
		wantErr(t, "Signer "+mode.String(), err, ErrAccess)
		list, err := s.ListUnverified()
		wantErr(t, "ListUnverified "+mode.String(), err, ErrAccess)
		if len(list) != 0 {
			t.Errorf("%v: listed %v", mode, list)
		}
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		wantPublic(t, s, id, "p", edPublic(1))
	}
}

func TestOpenDirectoryModes(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	for _, mode := range []os.FileMode{0o755, 0o750, 0o705, 0o710, 0o701, 0o720, 0o702} {
		if err := os.Chmod(s.dir, mode); err != nil {
			t.Fatal(err)
		}
		everyMethodRefuses(t, s, id, mode.String())
	}
	if err := os.Chmod(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantPublic(t, s, id, "p", edPublic(1))
}

func everyMethodRefuses(t *testing.T, s *Store, id ID, what string) {
	t.Helper()
	_, err := Open(s.dir)
	wantErr(t, "Open "+what, err, ErrAccess)
	_, err = s.Signer(id, pass("p"))
	wantErr(t, "Signer "+what, err, ErrAccess)
	_, err = s.KEMKey(ID{DID: id.DID, Role: RoleKEM}, pass("p"))
	wantErr(t, "KEMKey "+what, err, ErrAccess)
	_, err = s.ListUnverified()
	wantErr(t, "ListUnverified "+what, err, ErrAccess)
	wantErr(t, "Create "+what, s.Create(id, KeyTypeEd25519, pass("p"), WriteOptions{Replace: true}), ErrAccess)
	wantErr(t, "Import "+what, s.Import(id, KeyTypeEd25519, secret.From(testKey(2)), pass("p"), WriteOptions{Replace: true}), ErrAccess)
	wantErr(t, "Delete "+what, s.Delete(id), ErrAccess)
}

func TestSymlinkedDirectory(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	link := filepath.Join(filepath.Dir(s.dir), "link")
	if err := os.Symlink(s.dir, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{link, link + "/", link + "/."} {
		_, err := Open(name)
		wantErr(t, name, err, ErrAccess)
	}
	// The directory is checked on every use, not only when it is opened.
	moved := s.dir + "-moved"
	if err := os.Rename(s.dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, s.dir); err != nil {
		t.Fatal(err)
	}
	everyMethodRefuses(t, s, id, "through a link")
	// A dangling link is not replaced by a new directory.
	if err := os.RemoveAll(moved); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(s.dir); err == nil {
		t.Error("a dangling link was accepted")
	}
}

func TestNotARegularFile(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	path := filepath.Join(s.dir, id.fileName())
	inside, outside := path+".copy", filepath.Join(t.TempDir(), "copy")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{inside, outside} {
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, make := range map[string]func() error{
		"link to a file in the directory": func() error { return os.Symlink(filepath.Base(inside), path) },
		"link to a file elsewhere":        func() error { return os.Symlink(outside, path) },
		"dangling link":                   func() error { return os.Symlink("missing", path) },
		"named pipe":                      func() error { return syscall.Mkfifo(path, 0o600) },
		"directory":                       func() error { return os.Mkdir(path, 0o700) },
	} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := make(); err != nil {
			t.Fatal(err)
		}
		_, err := s.Signer(id, pass("p"))
		wantErr(t, name, err, ErrAccess)
		_, err = s.ListUnverified()
		wantErr(t, name, err, ErrAccess)
		// It counts as an existing entry for a writer.
		wantErr(t, name, s.Create(id, KeyTypeEd25519, pass("p"), WriteOptions{}), ErrExists)
	}
}

// TestReplaceDoesNotFollowALink: the write replaces the link itself.
func TestReplaceDoesNotFollowALink(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(s.dir, id.fileName())); err != nil {
		t.Fatal(err)
	}
	if err := s.Import(id, KeyTypeEd25519, secret.From(testKey(1)), pass("p"), WriteOptions{Replace: true}); err != nil {
		t.Fatal(err)
	}
	wantPublic(t, s, id, "p", edPublic(1))
	if b, err := os.ReadFile(target); err != nil || string(b) != "untouched" {
		t.Errorf("the target of the link has %q (%v)", b, err)
	}
}

// swapping changes the directory between the check of a name and its opening.
type swapping struct {
	*os.Root
	swap func()
}

func (s swapping) Lstat(name string) (os.FileInfo, error) {
	fi, err := s.Root.Lstat(name)
	s.swap()
	return fi, err
}

// TestSwapBetweenCheckAndUse: the opened file must be the one that was
// looked at, whatever happened to the name in between.
func TestSwapBetweenCheckAndUse(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	path := filepath.Join(s.dir, id.fileName())
	root, err := openDir(s.dir, os.OpenRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	other := newStore(t)
	mustImport(t, other, id, KeyTypeEd25519, 2, "p")
	inside := filepath.Join(s.dir, "other")
	if err := os.Rename(filepath.Join(other.dir, id.fileName()), inside); err != nil {
		t.Fatal(err)
	}
	swaps := 0
	raw, err := readEntry(swapping{root, func() {
		if swaps++; swaps == 1 {
			_ = os.Rename(path, path+".kept")
			_ = os.Symlink("other", path)
		}
	}}, id.fileName())
	wantErr(t, "a link put in place of the file", err, ErrAccess)
	if swaps == 0 || raw != nil {
		t.Fatalf("%d swaps, %d bytes", swaps, len(raw))
	}
	if err := os.Rename(path+".kept", path); err != nil {
		t.Fatal(err)
	}

	// A file that changes all the time is given up.
	swaps = 0
	_, err = readEntry(swapping{root, func() {
		swaps++
		_ = os.WriteFile(path+".new", nil, 0o600)
		_ = os.Rename(path+".new", path)
	}}, id.fileName())
	wantErr(t, "a file that is always replaced", err, ErrAccess)
	if swaps != readAttempts {
		t.Fatalf("%d attempts, want %d", swaps, readAttempts)
	}

	// One replacement by another process is not an error, nor is a deletion.
	swaps = 0
	raw, err = readEntry(swapping{root, func() {
		if swaps++; swaps == 1 {
			_ = os.Rename(inside, path)
		}
	}}, id.fileName())
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := decode(raw, smallKDF)
	if err != nil || string(h.publicKey) != string(edPublic(2)) {
		t.Fatalf("not the new entry: %v", err)
	}
	if swaps != 2 {
		t.Errorf("%d attempts, want 2", swaps)
	}
	_, err = readEntry(swapping{root, func() { _ = os.Remove(path) }}, id.fileName())
	wantErr(t, "an entry deleted meanwhile", err, ErrNotFound)

	// The same for the directory.
	_, err = openDir(s.dir, func(name string) (*os.Root, error) {
		if err := os.Rename(s.dir, s.dir+"-moved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other.dir, s.dir); err != nil {
			t.Fatal(err)
		}
		return os.OpenRoot(name)
	})
	wantErr(t, "a link put in place of the directory", err, ErrAccess)
}

// TestPipePutInPlace: opening a pipe waits for a writer unless it is told
// not to.
func TestPipePutInPlace(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	path := filepath.Join(s.dir, id.fileName())
	root, err := openDir(s.dir, os.OpenRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	pipe := func(name string) {
		if err := os.Rename(name, name+".kept"); err != nil {
			t.Error(err)
		}
		if err := syscall.Mkfifo(name, 0o600); err != nil {
			t.Error(err)
		}
	}
	within := func(what string, open func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- open() }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: a pipe was accepted", what)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: blocked on a pipe", what)
		}
	}
	swap := sync.OnceFunc(func() { pipe(path) })
	within("entry", func() error {
		_, err := readEntry(swapping{root, swap}, id.fileName())
		return err
	})
	within("directory", func() error {
		_, err := openDir(s.dir, func(name string) (*os.Root, error) {
			pipe(s.dir)
			return os.OpenRoot(name)
		})
		return err
	})
}

func TestPrivateToTheUser(t *testing.T) {
	s := newStore(t)
	fi, err := os.Stat(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if !private(fi, os.Geteuid()) {
		t.Error("a directory of this user is refused")
	}
	if private(fi, os.Geteuid()+1) {
		t.Error("a directory of another user is accepted")
	}
}

// TestOpenSaysWhy: the error is that of making the directory, not that it is
// missing afterwards.
func TestOpenSaysWhy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode")
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	_, err := Open(filepath.Join(parent, "keys"))
	wantErr(t, "read-only parent", err, os.ErrPermission)
}

// TestNoWriteWithoutPermission: a failed write leaves nothing behind.
func TestNoWriteWithoutPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode")
	}
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	if err := os.Chmod(s.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := s.Import(id, KeyTypeEd25519, secret.From(testKey(2)), pass("p"), WriteOptions{Replace: true}); err == nil {
		t.Error("a write to a read-only directory succeeded")
	}
	if err := os.Chmod(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantPublic(t, s, id, "p", edPublic(1))
}

// TestFailedCommitCleansUp: a directory in the place of the entry makes the
// rename fail.
func TestFailedCommitCleansUp(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	if err := os.Mkdir(filepath.Join(s.dir, id.fileName()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Import(id, KeyTypeEd25519, secret.From(testKey(1)), pass("p"), WriteOptions{Replace: true}); err == nil {
		t.Fatal("the entry replaced a directory")
	}
	if names := fileNames(t, s); len(names) != 1 {
		t.Errorf("files left: %v", names)
	}
}
