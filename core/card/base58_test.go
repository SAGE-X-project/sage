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

package card

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
)

// bigBase58 is another implementation of base58, to compare with.
func bigBase58(b []byte) string {
	n, out := new(big.Int).SetBytes(b), ""
	for m := new(big.Int); n.Sign() > 0; {
		n.DivMod(n, big.NewInt(58), m)
		out = string("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[m.Int64()]) + out
	}
	return strings.Repeat("1", len(b)-len(bytes.TrimLeft(b, "\x00"))) + out
}

func TestBase58(t *testing.T) {
	for in, want := range map[string]string{ // from the Bitcoin test vectors
		"": "", "61": "2g", "626262": "a3gV", "00000000000000000000": "1111111111",
		"73696d706c792061206c6f6e6720737472696e67":           "2cFupjhnEsSn59qHXstmK2ffpLv2",
		"00eb15231dfceb60925886b67d065299925915aeb172c06647": "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L",
	} {
		b, err := hex.DecodeString(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := encodeBase58(b); got != want {
			t.Errorf("%s encodes to %q, want %q", in, got, want)
		}
		if got, ok := decodeBase58(want, maxRawBytes); !ok || !bytes.Equal(got, b) {
			t.Errorf("%q decodes to %x", want, got)
		}
	}
	for n := range maxRawBytes + 1 {
		for _, fill := range []byte{0, 1, 0x7f, 0xff} {
			b := bytes.Repeat([]byte{fill}, n)
			if n > 1 {
				b[0] = 0
			}
			text := encodeBase58(b)
			if text != bigBase58(b) {
				t.Fatalf("%x encodes to %q, want %q", b, text, bigBase58(b))
			}
			if got, ok := decodeBase58(text, n); !ok || !bytes.Equal(got, b) {
				t.Fatalf("%x decodes to %x, %v", b, got, ok)
			}
			if n > 0 {
				if _, ok := decodeBase58(text, n-1); ok {
					t.Fatalf("%d bytes decode within %d", n, n-1)
				}
			}
		}
	}
}

// TestBase58Strict: no character outside the alphabet, no white space, and
// nothing longer than the bytes asked for, however long the text is.
func TestBase58Strict(t *testing.T) {
	for _, s := range []string{"0", "O", "I", "l", " 2g", "2g ", "2g\n", "2g=", "é", "2\x00g", "+", "/", "z2g_", "1 "} {
		if b, ok := decodeBase58(s, maxRawBytes); ok {
			t.Errorf("%q decodes to %x", s, b)
		}
	}
	for _, s := range []string{strings.Repeat("1", 66), strings.Repeat("z", 89), strings.Repeat("z", 1<<16), strings.Repeat("1", 1<<16)} {
		if _, ok := decodeBase58(s, maxRawBytes); ok {
			t.Errorf("%d characters decode", len(s))
		}
	}
	// The cost is bounded by the size asked for, not by the text.
	long := strings.Repeat("z", 1<<20)
	if n := testing.AllocsPerRun(10, func() { decodeBase58(long, maxRawBytes) }); n != 0 {
		t.Errorf("a text that is too long is worked on: %v allocations", n)
	}
}
