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

package handshake

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
)

// answered is a handshake with fixed keys: what the initiator sent, the
// response, and the key that verifies it.
type answered struct {
	offer    Offer
	response []byte
	pub      crypto.PublicKey
}

func newAnswered(t testing.TB) answered {
	t.Helper()
	signer, err := crypto.NewEd25519Signer(fixed(3))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := did.Parse(bobDID)
	if err != nil {
		t.Fatal(err)
	}
	ephC, err := EphemeralPublic(fixed(4))
	if err != nil {
		t.Fatal(err)
	}
	ephS, err := EphemeralPublic(fixed(5))
	if err != nil {
		t.Fatal(err)
	}
	o := Offer{Names: testNames(), Responder: bob, Nonce: initMembers()["nonce"], Enc: [32]byte{7}, EphC: ephC}
	seed, err := Agree(fixed(6), fixed(5), ephC, o.Names)
	if err != nil {
		t.Fatal(err)
	}
	data, err := SignResponse(t.Context(), signer, bob, Transcript{Names: o.Names, Nonce: o.Nonce, KeyID: "kid-1",
		Enc: o.Enc, EphC: ephC, EphS: ephS}, seed, time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return answered{offer: o, response: data, pub: signer.Public()}
}

func (a answered) complete(data []byte) (secret.Bytes, string, error) {
	return a.offer.Complete(data, fixed(6), fixed(4), func() (crypto.PublicKey, error) { return a.pub, nil })
}

// TestCompleteErasesTheSecrets: on success, and when a check fails before the
// secrets are used (00 §7.3 item 3).
func TestCompleteErasesTheSecrets(t *testing.T) {
	a := newAnswered(t)
	noKey := errors.New("no key")
	for name, c := range map[string]struct {
		data []byte
		key  func() (crypto.PublicKey, error)
		ok   bool
	}{
		"success":      {a.response, func() (crypto.PublicKey, error) { return a.pub, nil }, true},
		"syntax":       {[]byte("{}"), nil, false},
		"no key":       {a.response, func() (crypto.PublicKey, error) { return nil, noKey }, false},
		"nil key":      {a.response, func() (crypto.PublicKey, error) { return nil, nil }, false},
		"wrong ackTag": {a.response, func() (crypto.PublicKey, error) { return a.pub, nil }, false},
	} {
		t.Run(name, func(t *testing.T) {
			exporter, private := fixed(6), fixed(4)
			if name == "wrong ackTag" {
				exporter = fixed(8) // the two agents have different secrets
			}
			seed, kid, err := a.offer.Complete(c.data, exporter, private, c.key)
			if (err == nil) != c.ok || (seed.Len() == 32) != c.ok || (kid == "kid-1") != c.ok {
				t.Fatal(seed.Len(), kid, err)
			}
			if name == "no key" && !errors.Is(err, noKey) {
				t.Fatal("the cause is lost", err)
			}
			if !exporter.Destroyed() || !private.Destroyed() {
				t.Fatal("a one-time secret survives")
			}
		})
	}
}

// TestConfirmErasesTheSeed: a seed that the ackTag does not confirm is erased.
func TestConfirmErasesTheSeed(t *testing.T) {
	tr := Transcript{Names: testNames(), Nonce: "n", KeyID: "k"}
	tag, err := tr.AckTag(fixed(1))
	if err != nil {
		t.Fatal(err)
	}
	good := encodeURL(tag[:])
	for got, ok := range map[string]bool{good: true, encodeURL(make([]byte, 32)): false, good + "=": false, "": false} {
		seed := fixed(1)
		if err := tr.confirm(seed, got); (err == nil) != ok || seed.Destroyed() == ok {
			t.Errorf("%q: %v, erased %v", got, err, seed.Destroyed())
		}
	}
	for i := range tag { // every byte counts
		bad := tag
		bad[i] ^= 1
		if err := tr.confirm(fixed(1), encodeURL(bad[:])); err == nil {
			t.Errorf("another byte %d is accepted", i)
		}
	}
}

// TestFormat: the init that this package writes is one that it reads.
func TestFormat(t *testing.T) {
	in, err := ParseInit(encode(t, initMembers()), core.SpecMaxHPKEInitBytes)
	if err != nil {
		t.Fatal(err)
	}
	out, err := in.Format()
	if err != nil {
		t.Fatal(err)
	}
	want, err := jcs.Canonicalize(encode(t, initMembers()), jcs.SignedLimits())
	if err != nil || !bytes.Equal(out, want) {
		t.Fatalf("%s\n%s\n%v", out, want, err)
	}
}

// FuzzComplete: the only response that is accepted is the signed one, however
// its JSON is written: 13 members with the same values.
func FuzzComplete(f *testing.F) {
	a := newAnswered(f)
	f.Add(a.response)
	f.Add(bytes.Replace(a.response, []byte(`","`), []byte("\" , \""), 1))
	f.Add(bytes.Replace(a.response, []byte(`"v1"`), []byte(`"v2"`), 1))
	f.Add(bytes.Replace(a.response, []byte("kid-1"), []byte("kid-2"), 1))
	f.Add(bytes.Replace(a.response, []byte("{"), []byte(`{"v":"v1",`), 1))
	f.Add(bytes.Replace(a.response, []byte("ethereum"), []byte("eth"), 1))
	var want map[string]any
	if err := json.Unmarshal(a.response, &want); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		seed, kid, err := a.complete(data)
		if err != nil {
			var r *core.Rejection
			if !errors.As(err, &r) || r.Reason() == obs.ReasonUnknown || err.Error() != core.AuthenticationFailedText || seed.Len() != 0 || kid != "" {
				t.Fatalf("%v, %d, %q", err, seed.Len(), kid)
			}
			return
		}
		seed.Destroy()
		canonical, err := jcs.Canonicalize(data, jcs.SignedLimits())
		if err != nil || !bytes.Equal(canonical, a.response) || kid != want["kid"] {
			t.Fatalf("accepted %q, %v", data, err)
		}
	})
}
