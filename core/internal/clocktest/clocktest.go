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

// Package clocktest gives tests a clock whose system slept or was set. The
// time package has no way to build such a time, so it is made in place.
// Only tests import it.
package clocktest

import (
	"time"
	"unsafe"
)

// Shift returns t, which must have a monotonic reading, with its wall clock
// moved by d (whole seconds) and the monotonic reading unchanged. That is
// what the system reports after a sleep of d, in which Go's monotonic clock
// may stand still, or after an operator or NTP set the clock by d.
//
// The wall seconds of a time with a monotonic reading are bits 30 to 62 of
// its first word (package time, type Time).
func Shift(t time.Time, d time.Duration) time.Time {
	*(*uint64)(unsafe.Pointer(&t)) += uint64(d/time.Second) << 30 // #nosec G103 -- used only by tests, see above
	return t
}

// Clock is the system clock shifted by D.
type Clock struct{ D time.Duration }

// Now returns the shifted time.
func (c *Clock) Now() (time.Time, error) { return Shift(time.Now(), c.D), nil }
