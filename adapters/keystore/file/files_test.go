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

package file

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/sage-x-project/sage/core/secret"
)

// TestOnlyOneCreatorWins runs creators on separate stores, as processes would.
func TestOnlyOneCreatorWins(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	const writers = 16
	errs := make([]error, writers)
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			own, err := Open(s.dir)
			if err != nil {
				errs[i] = err
				return
			}
			own.kdf = smallKDF
			errs[i] = own.Import(id, KeyTypeEd25519, secret.From(testKey(i)), pass("p"), WriteOptions{})
		})
	}
	wg.Wait()
	winner := -1
	for i, err := range errs {
		switch {
		case err == nil && winner < 0:
			winner = i
		case err == nil:
			t.Fatalf("creators %d and %d both succeeded", winner, i)
		case !errors.Is(err, ErrExists):
			t.Fatalf("creator %d: %v", i, err)
		}
	}
	if winner < 0 {
		t.Fatal("no creator succeeded")
	}
	wantPublic(t, s, id, "p", edPublic(winner))
	if names := fileNames(t, s); len(names) != 1 {
		t.Fatalf("files left: %v", names)
	}
}

// TestReplaceWhileLoading: a reader sees one whole entry, the old or the new.
// A writer may lose its temporary file to another one, and says so.
func TestReplaceWhileLoading(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 0, "p")
	const writers, rounds = 4, 20
	known := map[string]bool{}
	for i := range writers {
		known[string(edPublic(i))] = true
	}
	done := make(chan struct{})
	var writing, reading sync.WaitGroup
	for i := range writers {
		writing.Go(func() {
			for range rounds {
				err := s.Import(id, KeyTypeEd25519, secret.From(testKey(i)), pass("p"), WriteOptions{Replace: true})
				var rename *os.LinkError
				if err != nil && (!errors.Is(err, fs.ErrNotExist) || !errors.As(err, &rename)) {
					t.Error(err)
				}
			}
		})
	}
	for range 4 {
		reading.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				h, err := s.Signer(id, pass("p"))
				if err != nil {
					t.Error(err)
					return
				}
				if !known[string(h.Public().Bytes())] {
					t.Error("a key that nobody wrote")
				}
			}
		})
	}
	writing.Wait()
	close(done)
	reading.Wait()
	if names := fileNames(t, s); len(names) != 1 {
		t.Fatalf("files left: %v", names)
	}
}

// TestCrashBeforeCommit leaves the directory as a crash after the temporary
// file and before the rename would.
func TestCrashBeforeCommit(t *testing.T) {
	s := newStore(t)
	id, fresh := signing(t, alice), signing(t, alice+":2")
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	crash := func(id ID) {
		t.Helper()
		root, err := openDir(s.dir, os.OpenRoot)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = root.Close() }()
		if _, err := stage(root, id.fileName(), []byte(`{"half":"written`)); err != nil {
			t.Fatal(err)
		}
	}
	crash(id)
	crash(fresh)
	// A crash between the link and the removal of the temporary file leaves
	// a second name of the finished entry.
	entry := filepath.Join(s.dir, id.fileName())
	if err := os.Link(entry, strings.TrimSuffix(entry, entrySuffix)+".LINKED"+temporarySuffix); err != nil {
		t.Fatal(err)
	}
	if n := len(fileNames(t, s)); n != 4 {
		t.Fatalf("%d files, want the entry and 3 leftovers", n)
	}

	wantPublic(t, s, id, "p", edPublic(1))
	_, err := s.Signer(fresh, pass("p"))
	wantErr(t, "an entry that was never finished", err, ErrNotFound)
	list, err := s.ListUnverified()
	if err != nil || len(list) != 1 {
		t.Fatalf("listing: %v, %v", list, err)
	}
	mustImport(t, s, fresh, KeyTypeEd25519, 2, "p")
	if err := s.Import(id, KeyTypeEd25519, secret.From(testKey(3)), pass("p"), WriteOptions{Replace: true}); err != nil {
		t.Fatal(err)
	}
	wantPublic(t, s, id, "p", edPublic(3))
	// The replaced key is gone, also from what the crashed writes left.
	of := func(id ID) (n int) {
		for _, name := range fileNames(t, s) {
			if strings.HasPrefix(name, strings.TrimSuffix(id.fileName(), entrySuffix)) {
				n++
			}
		}
		return n
	}
	if of(id) != 1 || of(fresh) != 2 {
		t.Fatalf("after Replace: %d and %d files, want 1 and 2", of(id), of(fresh))
	}

	// Delete also removes what the crashed writes of this entry left, and
	// nothing of another entry.
	crash(id)
	if err := s.Delete(id); err != nil {
		t.Fatal(err)
	}
	if of(id) != 0 || of(fresh) != 2 {
		t.Fatalf("after Delete: %d and %d files, want 0 and 2", of(id), of(fresh))
	}
	wantPublic(t, s, fresh, "p", edPublic(2))

	// Without an entry, Delete still removes the leftovers.
	crash(id)
	wantErr(t, "Delete", s.Delete(id), ErrNotFound)
	if of(id) != 0 {
		t.Fatal("a leftover was kept")
	}
}

// TestLeftoverThatStays: a leftover that cannot be removed does not keep the
// entry, nor the other leftovers, and is reported.
func TestLeftoverThatStays(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	mustImport(t, s, id, KeyTypeEd25519, 1, "p")
	leftover := filepath.Join(s.dir, temporaryPrefix(id.fileName())+"0"+temporarySuffix)
	if err := os.MkdirAll(filepath.Join(leftover, "full"), 0o700); err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(leftover, ".0.", ".1.", 1)
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Import(id, KeyTypeEd25519, secret.From(testKey(2)), pass("p"), WriteOptions{Replace: true}); err == nil {
		t.Error("Replace does not report the leftover")
	}
	wantPublic(t, s, id, "p", edPublic(2))
	if _, err := os.Lstat(other); err == nil {
		t.Error("the second leftover was kept")
	}
	if err := s.Delete(id); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Delete does not report the leftover: %v", err)
	}
	_, err := s.Signer(id, pass("p"))
	wantErr(t, "Signer after Delete", err, ErrNotFound)
}

// TestFileOverTheLimit: a large file is refused without reading all of it.
func TestFileOverTheLimit(t *testing.T) {
	s := newStore(t)
	id := signing(t, alice)
	writeRaw(t, s, id, nil)
	const size = 32 << 20
	if err := os.Truncate(filepath.Join(s.dir, id.fileName()), size); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := s.Signer(id, pass("p"))
	runtime.ReadMemStats(&after)
	wantErr(t, "32 MiB file", err, ErrFormat)
	if used := after.TotalAlloc - before.TotalAlloc; used > size/8 {
		t.Errorf("%d bytes allocated for a file that is too long", used)
	}
}
