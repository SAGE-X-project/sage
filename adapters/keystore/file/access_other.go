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

//go:build !unix

package file

import "os"

const readFlags = os.O_RDONLY

// private checks nothing: on these systems the mode is made up and there is
// no owner to compare. The package comment tells the host so.
func private(os.FileInfo, int) bool { return true }

// syncDir does nothing, as these systems cannot flush a directory.
func syncDir(*os.File) error { return nil }
