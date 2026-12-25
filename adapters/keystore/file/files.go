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
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
)

// directory is the part of os.Root that reads an entry. os.Root follows no
// link out of the directory, but it does follow one inside it.
type directory interface {
	Lstat(name string) (os.FileInfo, error)
	OpenFile(name string, flag int, perm os.FileMode) (*os.File, error)
}

// openDir opens the directory of a store if it is private to this user. The
// permissions are those of the directory that was opened. Its name is only
// looked at to refuse a link, and must lead to the same directory. open is
// os.OpenRoot; a test puts another directory in place before it runs.
func openDir(dir string, open func(string) (*os.Root, error)) (*os.Root, error) {
	named, err := os.Lstat(dir)
	if err != nil {
		return nil, fail(err)
	}
	if !named.IsDir() {
		return nil, ErrAccess
	}
	// With the separator a pipe that takes its place fails at once, where the
	// plain name would wait for a writer.
	root, err := open(dir + string(os.PathSeparator))
	if err != nil {
		return nil, fail(err)
	}
	opened, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, fail(err)
	}
	if !os.SameFile(named, opened) || !private(opened, os.Geteuid()) {
		_ = root.Close()
		return nil, ErrAccess
	}
	return root, nil
}

// readAttempts is how often readEntry starts again when the file changed
// under it. A writer that replaces the entry does that once.
const readAttempts = 10

// readEntry returns the content of the file name if it is a regular file and
// private to this user.
func readEntry(dir directory, name string) ([]byte, error) {
	for range readAttempts {
		data, replaced, err := tryReadEntry(dir, name)
		if !replaced {
			return data, err
		}
	}
	return nil, ErrAccess
}

func tryReadEntry(dir directory, name string) (data []byte, replaced bool, err error) {
	named, err := dir.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, ErrNotFound
	}
	if err != nil {
		return nil, false, fail(err)
	}
	if !named.Mode().IsRegular() {
		return nil, false, ErrAccess
	}
	f, err := dir.OpenFile(name, readFlags, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, fail(err)
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil {
		return nil, false, fail(err)
	}
	if !os.SameFile(named, opened) {
		return nil, true, nil
	}
	// The type once more, as a new file can get the number of a deleted one.
	if !opened.Mode().IsRegular() || !private(opened, os.Geteuid()) {
		return nil, false, ErrAccess
	}
	// One byte over the limit makes decode refuse a file that is too long.
	data, err = io.ReadAll(io.LimitReader(f, maxEntrySize+1))
	if err != nil {
		return nil, false, fail(err)
	}
	return data, false, nil
}

const temporarySuffix = ".tmp"

// temporaryPrefix starts the names of the temporary files of an entry, so
// that sweep can find those that a crash left.
func temporaryPrefix(name string) string { return strings.TrimSuffix(name, entrySuffix) + "." }

// stage writes data to a new temporary file next to the entry name and
// flushes it. A crash after it leaves the entry as it was, and a file that
// nothing reads.
func stage(root *os.Root, name string, data []byte) (temporary string, err error) {
	temporary = temporaryPrefix(name) + rand.Text() + temporarySuffix
	f, err := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closed := f.Close(); err == nil {
		err = closed
	}
	if err != nil {
		_ = root.Remove(temporary)
		return "", err
	}
	return temporary, nil
}

// commit gives a staged file its name. Without replace it makes a hard link,
// because that fails if the name exists; a rename would silently destroy the
// key that another process stored a moment ago. With replace it also removes
// the leftovers of the entry, which can hold the key that was replaced. A
// crash before that keeps them until the next Replace or Delete.
func commit(root *os.Root, temporary, name string, replace bool) error {
	if replace {
		if err := root.Rename(temporary, name); err != nil {
			_ = root.Remove(temporary)
			return fail(err)
		}
		return sweep(root, name)
	}
	err := root.Link(temporary, name)
	_ = root.Remove(temporary)
	if errors.Is(err, fs.ErrExist) {
		return ErrExists
	}
	if err != nil {
		return fail(err)
	}
	return flush(root.Open("."))
}

// remove deletes the entry name, and then the temporary files of its writes.
func remove(root *os.Root, name string) error {
	err := root.Remove(name)
	if swept := sweep(root, name); swept != nil {
		return swept
	}
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return fail(err)
	}
	return nil
}

// sweep removes the temporary files of the entry name and flushes the
// directory. A file that it cannot remove does not stop it.
func sweep(root *os.Root, name string) error {
	files, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return fail(err)
	}
	var failed error
	for _, f := range files {
		if strings.HasPrefix(f.Name(), temporaryPrefix(name)) && strings.HasSuffix(f.Name(), temporarySuffix) {
			if err := root.Remove(f.Name()); err != nil && !errors.Is(err, fs.ErrNotExist) {
				failed = fail(err)
			}
		}
	}
	if err := flush(root.Open(".")); err != nil {
		return err
	}
	return failed
}

// flush makes the names in the directory d, just opened, survive a power
// failure.
func flush(d *os.File, err error) error {
	if err != nil {
		return fail(err)
	}
	defer func() { _ = d.Close() }()
	if err := syncDir(d); err != nil {
		return fail(err)
	}
	return nil
}
