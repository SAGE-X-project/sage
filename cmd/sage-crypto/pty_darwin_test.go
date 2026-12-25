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
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// slaveOf returns the name of the terminal behind the open /dev/ptmx.
func slaveOf(master int) (string, error) {
	var stat unix.Stat_t
	err := errors.Join(unix.IoctlSetInt(master, unix.TIOCPTYGRANT, 0), unix.IoctlSetInt(master, unix.TIOCPTYUNLK, 0), unix.Fstat(master, &stat))
	return fmt.Sprintf("/dev/ttys%03d", unix.Minor(uint64(stat.Rdev))), err // #nosec G115 -- a device number
}
