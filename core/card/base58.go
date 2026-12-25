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
	"strings"
)

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// maxRawBytes is the longest value a card holds in base58: an uncompressed
// secp256k1 key or a secp256k1 signature.
const maxRawBytes = 65

// decodeBase58 decodes at most limit bytes. Decoding takes time that grows
// with the square of the length, so a text that is too long for limit bytes
// is refused before any work. Every byte string has exactly one base58 text,
// so what decodes is canonical.
func decodeBase58(s string, limit int) ([]byte, bool) {
	if len(s) > limit*138/100+1 { // log(256)/log(58) < 1.38
		return nil, false
	}
	digits := strings.TrimLeft(s, base58Alphabet[:1])
	zeros := len(s) - len(digits) // each leading "1" is a zero byte
	num := make([]byte, limit)    // big endian
	for i := range len(digits) {
		carry := strings.IndexByte(base58Alphabet, digits[i])
		if carry < 0 {
			return nil, false
		}
		for j := limit - 1; j >= 0; j-- {
			carry += 58 * int(num[j])
			num[j] = byte(carry)
			carry >>= 8
		}
		if carry != 0 {
			return nil, false
		}
	}
	num = bytes.TrimLeft(num, "\x00")
	if zeros+len(num) > limit {
		return nil, false
	}
	return append(make([]byte, zeros), num...), true
}

func encodeBase58(b []byte) string {
	value := bytes.TrimLeft(b, "\x00")
	var digits []byte // little endian
	for _, c := range value {
		carry := int(c)
		for i, d := range digits {
			carry += int(d) << 8
			digits[i] = byte(carry % 58)
			carry /= 58
		}
		for ; carry > 0; carry /= 58 {
			digits = append(digits, byte(carry%58))
		}
	}
	out := bytes.Repeat([]byte(base58Alphabet[:1]), len(b)-len(value))
	for i := len(digits) - 1; i >= 0; i-- {
		out = append(out, base58Alphabet[digits[i]])
	}
	return string(out)
}
