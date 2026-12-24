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

package syntax

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// TestCanonicalBase64: a text is canonical exactly when decoding and
// encoding it gives the same text, for every text of up to 4 characters over
// an alphabet with each kind of character, and with a group before it.
func TestCanonicalBase64(t *testing.T) {
	const alphabet = "AQgw/+BZz9=-_ \n\x00\xff"
	var texts []string
	var build func(s string)
	build = func(s string) {
		texts = append(texts, s, "QUJD"+s, s+"QUJD")
		if len(s) == 4 {
			return
		}
		for i := 0; i < len(alphabet); i++ {
			build(s + alphabet[i:i+1])
		}
	}
	build("")
	n := 0
	for _, s := range texts {
		b, err := base64.StdEncoding.DecodeString(s)
		want := err == nil && base64.StdEncoding.EncodeToString(b) == s
		if CanonicalBase64(s) != want {
			t.Fatalf("%q: canonical is %v, want %v", s, !want, want)
		}
		got, ok := DecodeBase64(s)
		if ok != want || ok && !bytes.Equal(got, b) {
			t.Fatalf("%q decodes to %x, %v", s, got, ok)
		}
		if want {
			n++
		}
	}
	if n < 1000 {
		t.Fatalf("only %d canonical texts", n)
	}
}

func TestCharacterRules(t *testing.T) {
	for i := 0; i < 256; i++ {
		c := string([]byte{byte(i)})
		if want := strings.Contains("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_", c); Token(c) != want ||
			Nonce(strings.Repeat("a", 15)+c) != want {
			t.Fatalf("%q in a token or nonce: not %v", c, want)
		}
		if want := i >= 0x20 && i <= 0x7e; Printable(c) != want {
			t.Fatalf("%q printable: not %v", c, want)
		}
	}
	for n, want := range map[int]bool{0: false, 15: false, 16: true, 64: true, 65: false} {
		if Nonce(strings.Repeat("a", n)) != want {
			t.Fatalf("nonce of %d characters: not %v", n, want)
		}
	}
	if Token("") || !Printable("") {
		t.Fatal("the empty text")
	}
}
