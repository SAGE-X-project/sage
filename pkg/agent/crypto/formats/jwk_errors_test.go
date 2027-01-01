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

package formats

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sage-x-project/sage/pkg/agent/crypto"
)

// shortMemberHint is what an EC member that lost its leading zero bytes is
// refused with, after the name of the member.
const shortMemberHint = " is shorter than 32 bytes: SAGE releases up to 1.5.2 left out leading zero bytes; " +
	"the key is not lost, pad the decoded value with zero bytes on the left to 32 bytes and encode it again"

// shortMemberJWKs holds test keys as the exporter of release 1.5.2 wrote
// them. One member of each starts with a zero byte, which that release left
// out. The public JWK of 1.5.2 is the same without d.
var shortMemberJWKs = []struct{ crv, member, jwk string }{
	{"secp256k1", "d", `{"kty":"EC","crv":"secp256k1","x":"qKCpPAHlCvq1r8zv4OLeGAxCfe_MxSbn0qHCIr7cCw8","y":"8ra6_zGG3ZWxOtZrnjAZ6UcL07lQKSe2HFRYtuPkgbk","d":"ahX4JaMZOBSPEEY06cd7Erv6oy3TcAMrcESIbudK-Q","kid":"5949aed4c3305ec7","use":"sig","alg":"ES256K"}`},
	{"secp256k1", "x", `{"kty":"EC","crv":"secp256k1","x":"Lf5biH_7NlkIY2Z3R6oRmcwtXg1RIaaVSxdKqy3nyQ","y":"y-7bzcB0wJTdKEMFtwK_c-wlovVxF0xJ7j9EN24eVXI","d":"ZaKmtgm3xq1C661X2OcnsDh-Z1F0dYWN49II9kiVxcE","kid":"0ea107b225a53d48","use":"sig","alg":"ES256K"}`},
	{"secp256k1", "y", `{"kty":"EC","crv":"secp256k1","x":"LfiEx1yllt0auQBp_BX3wqe6181w1PsfGQ59M_1BUg4","y":"FoGyAoPTO7gjGVLDVi6UcdOKjawYAWiJKukk6uBWOQ","d":"V9OYXsGdsZIzUqtOcRILqM4Nbz8ZV_v0BcsBs0aMGiw","kid":"6bdf88547d6c4a51","use":"sig","alg":"ES256K"}`},
	{"P-256", "d", `{"kty":"EC","crv":"P-256","x":"-qNOHaShnDuZwSGhaLTQL1BO9mfAWkb8O0xNUij-A1M","y":"OVOzVjlrgIfDyBy-QHRTCHR5gQhIkEu2ma1dmvef0pw","d":"ahX4JaMZOBSPEEY06cd7Erv6oy3TcAMrcESIbudK-Q","kid":"de4bbfc28a603a0c","use":"sig","alg":"ES256"}`},
	{"P-256", "x", `{"kty":"EC","crv":"P-256","x":"9YJ0gVNyJ0WN2qx1OTc6fpH56kluKIaYRxlLboTAtw","y":"LNFiKkM2W3jOY9W7hzWN6GxYuMmQhLUPTtCdBCn_eUo","d":"sk1zDOsYaCMtudoblSkBizJlRTmWLAnt4d2yA7zD35s","kid":"ddb894e99f2f8e40","use":"sig","alg":"ES256"}`},
	{"P-256", "y", `{"kty":"EC","crv":"P-256","x":"u_fz142KQrx9VU_oooA4qzYuLNhEl8s5XAW-KZj2UO4","y":"uIypD81lAh13KBwLY_sAw5mBHI0AX3qxsJUmqD_VYQ","d":"gTGRKTv2s85SFzps4HAgjebz9dXd21W3nNN5hllJRB8","kid":"898bf6c099a25c82","use":"sig","alg":"ES256"}`},
}

// A member without its leading zero byte is refused with the cause and the
// remedy, never padded silently. After the remedy the key is the same key.
func TestJWKImportShortECMember(t *testing.T) {
	for _, c := range shortMemberJWKs {
		t.Run(c.crv+"/"+c.member, func(t *testing.T) {
			var jwk JWK
			require.NoError(t, json.Unmarshal([]byte(c.jwk), &jwk))
			member := map[string]*string{"d": &jwk.D, "x": &jwk.X, "y": &jwk.Y}[c.member]
			require.Len(t, raw(t, *member), 31)
			public := func() JWK { k := jwk; k.D = ""; return k }
			want := "JWK member " + c.member + shortMemberHint

			kp, err := importJWK(t, jwk)
			assert.EqualError(t, err, want)
			assert.Nil(t, kp)
			if c.member != "d" {
				pub, err := importPublicJWK(t, public())
				assert.EqualError(t, err, want)
				assert.Nil(t, pub)
			}

			*member = b64(append([]byte{0}, raw(t, *member)...))
			kp, err = importJWK(t, jwk)
			require.NoError(t, err)
			assert.Equal(t, jwk.Kid, kp.ID())
			pub, err := importPublicJWK(t, public())
			require.NoError(t, err)
			assert.Equal(t, uncompressed(t, kp.PublicKey()), uncompressed(t, pub))
		})
	}
}

// Padding repairs only a short member of an EC key of a supported curve, so
// no other error advises it.
func TestJWKImportHintOnlyForShortECMembers(t *testing.T) {
	short := func(s string) string { return b64(raw(t, s)[:31]) }
	long := func(s string) string { return b64(append([]byte{0}, raw(t, s)...)) }
	_, ed := exportedJWK(t, "Ed25519")
	_, x := exportedJWK(t, "X25519")
	_, ec := exportedJWK(t, "P-256")
	with := func(k JWK, change func(*JWK)) JWK { change(&k); return k }
	cases := []struct {
		name, want string
		jwk        JWK
		public     bool
	}{
		{"Ed25519 d", "JWK member d is not 32 bytes", with(ed, func(k *JWK) { k.D = short(k.D) }), false},
		{"Ed25519 x", "JWK member x is not 32 bytes", with(ed, func(k *JWK) { k.X = short(k.X) }), true},
		{"X25519 d", "JWK member d is not 32 bytes", with(x, func(k *JWK) { k.D = short(k.D) }), false},
		{"X25519 x", "JWK member x is not 32 bytes", with(x, func(k *JWK) { k.X = short(k.X) }), true},
		{"33-byte d", "JWK member d is not 32 bytes", with(ec, func(k *JWK) { k.D = long(k.D) }), false},
		{"33-byte x", "JWK member x is not 32 bytes", with(ec, func(k *JWK) { k.X = long(k.X) }), true},
		{"missing y", "JWK member y is not 32 bytes", with(ec, func(k *JWK) { k.Y = "" }), true},
		{"P-224", "unsupported EC curve (supported: secp256k1, P-256)", with(ec, func(k *JWK) {
			k.Crv, k.X, k.Y = "P-224", b64(make([]byte, 28)), b64(make([]byte, 28))
		}), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := importJWK(t, c.jwk)
			assert.EqualError(t, err, c.want)
			if c.public {
				_, err = importPublicJWK(t, c.jwk)
				assert.EqualError(t, err, c.want)
			}
		})
	}
}

// assertNoPrivateKey checks that a text holds no eight characters in a row of
// a value of d: the member as written, its bytes, base64, hex or a printed
// byte slice.
func assertNoPrivateKey(t *testing.T, text, d string) {
	t.Helper()
	forms := []string{d}
	if b := raw(t, strings.TrimRight(d, "=")); len(b) > 0 {
		forms = append(forms, string(b), b64(b), hex.EncodeToString(b),
			strings.ToUpper(hex.EncodeToString(b)), fmt.Sprintf("%d", b))
	}
	for _, form := range forms {
		for i := 0; i+8 <= len(form); i++ {
			require.NotContains(t, text, form[i:i+8])
		}
	}
}

// No import error holds the value of d, whatever is wrong with the JWK.
func TestJWKImportErrorsHoldNoPrivateKey(t *testing.T) {
	changes := map[string]func(k *JWK, other JWK){
		"short d":          func(k *JWK, _ JWK) { k.D = b64(raw(t, k.D)[1:]) },
		"long d":           func(k *JWK, _ JWK) { k.D = b64(append(raw(t, k.D), 1)) },
		"padded d":         func(k *JWK, _ JWK) { k.D += "=" },
		"line break in d":  func(k *JWK, _ JWK) { k.D = k.D[:20] + "\n" + k.D[20:] },
		"another d":        func(k *JWK, other JWK) { k.D = other.D },
		"d above order":    func(k *JWK, _ JWK) { k.D = b64(append([]byte{255, 255, 255, 255, 255}, raw(t, k.D)[5:]...)) },
		"no x":             func(k *JWK, _ JWK) { k.X = "" },
		"short x":          func(k *JWK, _ JWK) { k.X = b64([]byte{1, 2, 3}) },
		"no y":             func(k *JWK, _ JWK) { k.Y = "" },
		"no n":             func(k *JWK, _ JWK) { k.N = "" },
		"bad n":            func(k *JWK, _ JWK) { k.N = "=" },
		"bad e":            func(k *JWK, _ JWK) { k.E = "=" },
		"unknown kty":      func(k *JWK, _ JWK) { k.Kty = "oct" },
		"unknown crv":      func(k *JWK, _ JWK) { k.Crv = "P-521" },
		"d as kty and crv": func(k *JWK, _ JWK) { k.Kty, k.Crv = k.D, k.D },
		"d as crv":         func(k *JWK, _ JWK) { k.Crv = k.D },
	}
	for name := range jwkGenerators {
		_, jwk := exportedJWK(t, name)
		_, other := exportedJWK(t, name)
		refused := 0
		check := func(t *testing.T, data []byte, d string) {
			t.Helper()
			_, privateErr := NewJWKImporter().Import(data, crypto.KeyFormatJWK)
			_, publicErr := NewJWKImporter().ImportPublic(data, crypto.KeyFormatJWK)
			for _, err := range []error{privateErr, publicErr} {
				if err != nil {
					refused++
					assertNoPrivateKey(t, err.Error(), d)
				}
			}
		}
		for change, apply := range changes {
			t.Run(name+"/"+change, func(t *testing.T) {
				changed := jwk
				apply(&changed, other)
				data, err := json.Marshal(changed)
				require.NoError(t, err)
				check(t, data, changed.D)
			})
		}
		// The errors of the JSON decoder are passed on.
		data, err := json.Marshal(jwk)
		require.NoError(t, err)
		quoted := `"` + jwk.D + `"`
		for change, value := range map[string]string{
			"d in an array":   "[" + quoted + "]",
			"d in an object":  `{"value":` + quoted + "}",
			"d not quoted":    jwk.D,
			"bad escape in d": `"\` + jwk.D + `"`,
			"no end of d":     `"` + jwk.D,
		} {
			t.Run(name+"/"+change, func(t *testing.T) {
				check(t, []byte(strings.Replace(string(data), quoted, value, 1)), jwk.D)
			})
		}
		assert.Greater(t, refused, 15, name)
	}
}

// kty and crv come from the file, so the errors do not repeat them.
func TestJWKImportErrorsDoNotEchoKeyType(t *testing.T) {
	_, jwk := exportedJWK(t, "P-256")
	for _, value := range []string{"P-384", "", "\x1b[2J\n", strings.Repeat("A", 1<<20)} {
		for want, k := range map[string]JWK{
			"unsupported key type (supported: EC, OKP, RSA)":     {Kty: value, Crv: value, X: jwk.X, Y: jwk.Y, D: jwk.D},
			"unsupported EC curve (supported: secp256k1, P-256)": {Kty: "EC", Crv: value, X: jwk.X, Y: jwk.Y, D: jwk.D},
			"unsupported OKP curve (supported: Ed25519, X25519)": {Kty: "OKP", Crv: value, X: jwk.X, D: jwk.D},
		} {
			_, err := importJWK(t, k)
			assert.EqualError(t, err, want)
			_, err = importPublicJWK(t, k)
			assert.EqualError(t, err, want)
		}
	}
}
