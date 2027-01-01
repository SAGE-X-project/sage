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

package suites

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"os"
	"slices"
	"testing"

	"github.com/sage-x-project/sage/core/vectors"
)

const publishedCryptoDesc = "Signature primitives as used on every SAGE wire path: Ed25519 (pure, no pre-hash), " +
	"secp256k1 over Keccak-256 with RFC 6979 and the Ethereum r||s||v encoding, " +
	"P-256 over SHA-256 with raw r||s low-S encoding, and the key identifier helper."

// TestCryptoReproducesPublished regenerates the published crypto.json from
// the cases that existed in draft.1 and requires identical bytes. The
// randomised P-256 signature is kept from the published file because it
// still verifies.
func TestCryptoReproducesPublished(t *testing.T) {
	s, err := cryptoSuite()
	if err != nil {
		t.Fatal(err)
	}
	s.Description = publishedCryptoDesc
	s.Cases = s.Cases[:4]
	files, err := runner(t, s, publishedGenerator).Generate(os.DirFS(published))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(published + "/crypto.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(files["crypto.json"], want) {
		t.Fatalf("regenerated crypto.json differs from the published file:\n%s", files["crypto.json"])
	}
}

// TestOffCurveP256RejectsOnlyForTheKey: the signature of pubkey-off-curve-p256
// verifies for its key in the usual formulas for points, which do not use the
// constant b and so do not see that the key is not on the curve. The key has
// Y = 0, so twice the key is the point at infinity, and u2 = r/s is even, so
// u1*G + u2*Q is u1*G. Only the check of the key (E01-14) rejects the vector.
func TestOffCurveP256RejectsOnlyForTheKey(t *testing.T) {
	s, err := cryptoSuite()
	if err != nil {
		t.Fatal(err)
	}
	in := s.Cases[slices.IndexFunc(s.Cases, func(c vectors.Case) bool { return c.Name == "pubkey-off-curve-p256" })].Input
	field := func(name string) []byte {
		b, err := hex.DecodeString(in[name].(string))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pub, sig, digest := field("public_key"), field("signature"), sha256.Sum256(field("message"))
	if len(pub) != 65 || pub[0] != 4 || !bytes.Equal(pub[33:], make([]byte, 32)) || len(sig) != 64 {
		t.Fatalf("public_key %x, signature %x", pub, sig)
	}
	n := elliptic.P256().Params().N
	r, sv := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if r.Sign() == 0 || r.Cmp(n) >= 0 || sv.Sign() == 0 || sv.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		t.Fatal("r or s is out of range, or s is high (E01-06)")
	}
	w := new(big.Int).ModInverse(sv, n)
	u1, u2 := new(big.Int).Mul(new(big.Int).SetBytes(digest[:]), w), new(big.Int).Mul(r, w)
	u1.Mod(u1, n)
	u2.Mod(u2, n)
	point, err := ecdh.P256().NewPrivateKey(u1.FillBytes(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	x := new(big.Int).SetBytes(point.PublicKey().Bytes()[1:33])
	if u2.Bit(0) != 0 || x.Mod(x, n).Cmp(r) != 0 {
		t.Fatalf("u2 is odd (%d), or x(u1*G) is not r", u2.Bit(0))
	}
}

func TestCryptoRejectInputsAreStrict(t *testing.T) {
	good := map[string]any{"alg": "ed25519", "public_key": "00", "message": "", "signature": "00"}
	for name, mut := range map[string]func(map[string]any){
		"missing alg":  func(m map[string]any) { delete(m, "alg") },
		"extra member": func(m map[string]any) { m["x"] = "1" },
		"upper hex":    func(m map[string]any) { m["signature"] = "AB" },
		"odd hex":      func(m map[string]any) { m["public_key"] = "0" },
		"number alg":   func(m map[string]any) { m["alg"] = 1 },
	} {
		in := map[string]any{}
		for k, v := range good {
			in[k] = v
		}
		mut(in)
		if err := rejectSignature(in); err == nil || isRejection(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestSmallOrderVectorIsolated checks that the small-order vector would pass
// the standard cofactorless verifier: only the key check may reject it.
func TestSmallOrderVectorIsolated(t *testing.T) {
	m, err := newMaterial()
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(m.ed25519SmallOrderKey, m.msg, m.ed25519SmallOrderSig) {
		t.Fatal("crypto/ed25519 rejects the small-order vector, so it does not isolate the key check")
	}
}
