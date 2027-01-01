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

// Package syntax holds the syntax rules that several chapters of the spec
// share, so that every package applies the same one.
package syntax

import "encoding/base64"

// Nonce reports whether n is a nonce of 03 §5 (Replay), which 08 §1 uses
// too: 16 to 64 characters of ALPHA / DIGIT / "-" / "_" (E03-12).
func Nonce(n string) bool {
	return len(n) >= 16 && len(n) <= 64 && Token(n)
}

// Token reports whether s is not empty and holds only ALPHA / DIGIT / "-" /
// "_".
func Token(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return s != ""
}

// Printable reports whether s holds only printable ASCII, 0x20 to 0x7E.
func Printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// CanonicalBase64 reports whether s is the one standard base64 form of some
// bytes: RFC 4648 alphabet, padded, no white space, unused bits zero (00
// §7.2, DP-2). It does not decode s.
func CanonicalBase64(s string) bool {
	if len(s)%4 != 0 {
		return false
	}
	pad := 0
	for pad < 2 && pad < len(s) && s[len(s)-1-pad] == '=' {
		pad++
	}
	last := 0
	for i := 0; i < len(s)-pad; i++ {
		v := value(s[i])
		if v < 0 {
			return false
		}
		last = v
	}
	// One "=" leaves 2 unused bits in the last character, two leave 4.
	return last&(1<<(2*pad)-1) == 0
}

func value(c byte) int {
	switch {
	case c >= 'A' && c <= 'Z':
		return int(c - 'A')
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 26
	case c >= '0' && c <= '9':
		return int(c-'0') + 52
	case c == '+':
		return 62
	case c == '/':
		return 63
	}
	return -1
}

// DecodeBase64 decodes s, which must be canonical standard base64.
func DecodeBase64(s string) ([]byte, bool) {
	if !CanonicalBase64(s) {
		return nil, false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return b, err == nil
}
