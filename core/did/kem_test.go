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

package did

import (
	"bytes"
	"testing"
)

func x25519Entry(b byte) Key {
	return Key{Type: KeyTypeX25519, KeyData: bytes.Repeat([]byte{b}, 32), Verified: true}
}

// TestEvaluateKEMKey: the KEM key of 06 §3.1. The dedicated field counts only
// when it is listed, and a field that is set but not listed leaves no key,
// whatever else is listed (E04-02). kem-key-revoked and kem-field-not-listed
// are the fixtures of errata §11.
func TestEvaluateKEMKey(t *testing.T) {
	sign := entry(t, newEvalKeys(t).k1, evalDID, nil)
	a, b := x25519Entry(0xa1), x25519Entry(0xb2)
	unflagged := a
	unflagged.Verified = false
	short := Key{Type: KeyTypeX25519, KeyData: a.KeyData[:31], Verified: true}
	long := Key{Type: KeyTypeX25519, KeyData: append(bytes.Clone(a.KeyData), 0xa1), Verified: true}
	otherType := Key{Type: 7, KeyData: a.KeyData, Verified: true}
	for name, c := range map[string]struct {
		field []byte
		keys  []Key
		want  []byte // nil for no KEM key
	}{
		"kem-key-revoked":                          {field: a.KeyData, keys: []Key{sign}},
		"kem-field-not-listed":                     {field: b.KeyData, keys: []Key{sign, a}},
		"no field, no type-2 entry":                {keys: []Key{sign}},
		"no field, the first listed":               {keys: []Key{sign, a, b}, want: a.KeyData},
		"no field, registry order":                 {keys: []Key{b, sign, a}, want: b.KeyData},
		"the field is the first listed":            {field: a.KeyData, keys: []Key{sign, a, b}, want: a.KeyData},
		"the field is a later entry":               {field: b.KeyData, keys: []Key{sign, a, b}, want: b.KeyData},
		"an empty field is no field":               {field: []byte{}, keys: []Key{sign, a}, want: a.KeyData},
		"32 zero bytes are a field":                {field: make([]byte, 32), keys: []Key{sign, a}},
		"the flag is not consulted":                {keys: []Key{sign, unflagged, b}, want: a.KeyData},
		"the flag is not consulted for the field":  {field: a.KeyData, keys: []Key{sign, b, unflagged}, want: a.KeyData},
		"a listed signing key is no KEM key":       {field: sign.KeyData, keys: []Key{sign, a}},
		"another type with the bytes of the field": {field: a.KeyData, keys: []Key{sign, otherType, b}},
		"a prefix of a listed key":                 {field: a.KeyData[:31], keys: []Key{sign, a}},
		"the first listed is not 32 bytes":         {keys: []Key{sign, short, a}},
		"the field is a listed key of 31 bytes":    {field: short.KeyData, keys: []Key{sign, short, a}},
		"the first listed has 33 bytes":            {keys: []Key{sign, long, a}},
		"the field is a listed key of 33 bytes":    {field: long.KeyData, keys: []Key{sign, long, a}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := activeRecord(t, c.keys...)
			rec.PublicKEMKey = c.field
			agent, err := evaluate(t, rec)
			if err != nil { // the agent can still sign without a KEM key
				t.Fatal(err)
			}
			got, ok := agent.KEMKey()
			if ok != (c.want != nil) || !bytes.Equal(got.Bytes(), c.want) {
				t.Fatalf("KEM key %x, %v, want %x", got.Bytes(), ok, c.want)
			}
		})
	}
}

// TestKEMKeyIsACopy: a resolver that reuses its buffers cannot change the key
// after the evaluation.
func TestKEMKeyIsACopy(t *testing.T) {
	kem := x25519Entry(0xa1)
	agent, err := evaluate(t, activeRecord(t, entry(t, newEvalKeys(t).ed, evalDID, nil), kem))
	if err != nil {
		t.Fatal(err)
	}
	clear(kem.KeyData)
	if k, ok := agent.KEMKey(); !ok || k.Bytes()[0] != 0xa1 {
		t.Fatalf("%x, %v", k.Bytes(), ok)
	}
}

// TestNoKEMKeyWithoutAgent: an inactive agent has no usable key (06 §3.1), and
// the zero Agent has none.
func TestNoKEMKeyWithoutAgent(t *testing.T) {
	rec := activeRecord(t, entry(t, newEvalKeys(t).ed, evalDID, nil), x25519Entry(0xa1))
	rec.IsActive = false
	agent, err := evaluate(t, rec)
	if err == nil {
		t.Fatal("an inactive agent is accepted")
	}
	for _, a := range []Agent{agent, {}} {
		if k, ok := a.KEMKey(); ok || k.Bytes() != nil {
			t.Fatalf("%x", k.Bytes())
		}
	}
}
