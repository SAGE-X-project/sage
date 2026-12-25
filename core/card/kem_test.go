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
	"testing"

	"github.com/sage-x-project/sage/core/did"
)

// TestKEMKeyIsThatOfTheRecord: a card lists the X25519 entries of the record
// it was made from and no others, and what it lists decides nothing: the KEM
// key of a verified card is the one that did.Evaluate selects in the record of
// today, or none (E07-06, E04-01, E04-02).
func TestKEMKeyIsThatOfTheRecord(t *testing.T) {
	k := edKey(t, 1)
	kem := func(b byte) did.Key {
		return did.Key{Type: did.KeyTypeX25519, KeyData: bytes.Repeat([]byte{b}, 32), Verified: true}
	}
	then := record(t, aliceDID, listed(t, k, aliceDID), kem(1), kem(2))
	then.PublicKEMKey = kem(2).KeyData
	data := signed(t, k, then)
	var shown []string
	for _, e := range members(t, data)["publicKey"].([]any)[1:] {
		shown = append(shown, e.(object)["publicKeyHex"].(string))
	}
	if len(shown) != 2 || shown[0] != hex.EncodeToString(kem(1).KeyData) || shown[1] != hex.EncodeToString(kem(2).KeyData) {
		t.Fatalf("the card lists %v", shown)
	}
	for name, c := range map[string]struct {
		field []byte
		keys  []did.Key
		want  []byte
	}{
		"as signed":                {kem(2).KeyData, []did.Key{kem(1), kem(2)}, kem(2).KeyData},
		"no field":                 {nil, []did.Key{kem(1), kem(2)}, kem(1).KeyData},
		"replaced":                 {kem(3).KeyData, []did.Key{kem(1), kem(3)}, kem(3).KeyData},
		"replaced, not yet listed": {kem(3).KeyData, []did.Key{kem(1), kem(2)}, nil},
		"revoked":                  {kem(2).KeyData, nil, nil},
	} {
		now := record(t, aliceDID, append([]did.Key{listed(t, k, aliceDID)}, c.keys...)...)
		now.PublicKEMKey = c.field
		got, ok := accepted(t, verifier(t, now), data).Agent().KEMKey()
		if ok != (c.want != nil) || !bytes.Equal(got.Bytes(), c.want) {
			t.Errorf("%s: KEM key %x, %v, want %x", name, got.Bytes(), ok, c.want)
		}
	}
}
