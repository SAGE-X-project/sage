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
	"syscall"
)

// readFlags open a file without waiting: a pipe that takes the place of an
// entry would block until somebody writes to it.
const readFlags = os.O_RDONLY | syscall.O_NONBLOCK

// private reports whether only the user uid has access to a file, as far as
// its mode tells.
func private(fi os.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && fi.Mode().Perm()&0o077 == 0 && int64(st.Uid) == int64(uid)
}

// syncDir makes new, renamed and removed names in d survive a power failure.
func syncDir(d *os.File) error { return d.Sync() }
