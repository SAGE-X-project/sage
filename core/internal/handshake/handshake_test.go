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
	"context"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/secret"
)

const (
	aliceDID = "did:sage:ethereum:0x1111111111111111111111111111111111111111"
	bobDID   = "did:sage:ethereum:0x2222222222222222222222222222222222222222"
)

func testNames() Names { return Names{ContextID: "ctx-1", InitDID: aliceDID, RespDID: bobDID} }

func fixed(b byte) secret.Bytes { return secret.From(bytes.Repeat([]byte{b}, 32)) }

func wantReason(t *testing.T, err error, want obs.Reason) {
	t.Helper()
	var r *core.Rejection
	if !errors.As(err, &r) || r.Reason() != want || err.Error() != core.AuthenticationFailedText {
		t.Fatalf("%v (%#v), want reason %s", err, err, want)
	}
}

func TestValidContextID(t *testing.T) {
	const all = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_."
	for _, s := range []string{"a", ".", all, strings.Repeat("x", 128)} {
		if !ValidContextID(s) {
			t.Errorf("%q is refused", s)
		}
	}
	for _, s := range []string{"", strings.Repeat("x", 129), "a|init=b", "a b", "a\x00", "a\n", "é", "a/b", "a:b", "a@b", "a[b", "a`b", "a{b", "a,b", "a="} {
		if ValidContextID(s) {
			t.Errorf("%q is accepted", s)
		}
	}
}

func initMembers() map[string]string {
	n := testNames()
	return map[string]string{
		"initDid": aliceDID, "respDid": bobDID, "info": n.Info(), "exportCtx": n.ExportContext(),
		"nonce": "9c1d2e3f-4a5b-6c7d-8e9f-0a1b2c3d4e5f", "ts": "2026-09-05T12:00:00.123456789Z",
		"enc": encodeURL(bytes.Repeat([]byte{1}, 32)), "ephC": encodeURL(bytes.Repeat([]byte{2}, 32)),
	}
}

func encode(t testing.TB, m map[string]string) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseInit(t *testing.T) {
	m := initMembers()
	in, err := ParseInit(encode(t, m), core.SpecMaxHPKEInitBytes)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 9, 5, 12, 0, 0, 123456789, time.UTC)
	if in.InitDID.AsSent() != aliceDID || in.RespDID.AsSent() != bobDID || in.Info != m["info"] ||
		in.ExportContext != m["exportCtx"] || in.Nonce != m["nonce"] || !in.Timestamp.Equal(at) || in.Enc[31] != 1 || in.EphC[0] != 2 {
		t.Fatalf("%+v", in)
	}
}

// TestParseInitRejects: every rule of 04 §6 on the form of the init object.
func TestParseInitRejects(t *testing.T) {
	set := func(name, value string) []byte {
		m := initMembers()
		m[name] = value
		return encode(t, m)
	}
	good := string(encode(t, initMembers()))
	enc := initMembers()["enc"]
	for name, c := range map[string]struct {
		data   []byte
		reason obs.Reason
	}{
		"empty":                  {nil, obs.ReasonMalformed},
		"array":                  {[]byte(`["initDid"]`), obs.ReasonMalformed},
		"string":                 {[]byte(`"x"`), obs.ReasonMalformed},
		"trailing data":          {[]byte(good + "{}"), obs.ReasonMalformed},
		"unknown member":         {set("version", "v1"), obs.ReasonUnknownMember},
		"case variant":           {[]byte(strings.Replace(good, `"nonce"`, `"Nonce"`, 1)), obs.ReasonUnknownMember},
		"number":                 {[]byte(strings.Replace(good, `"`+enc+`"`, `1`, 1)), obs.ReasonMalformed},
		"info is null":           {[]byte(strings.Replace(good, `"`+initMembers()["info"]+`"`, `null`, 1)), obs.ReasonMalformed},
		"null":                   {[]byte(strings.Replace(good, `"`+enc+`"`, `null`, 1)), obs.ReasonMalformed},
		"object":                 {[]byte(strings.Replace(good, `"`+enc+`"`, `{}`, 1)), obs.ReasonMalformed},
		"duplicate":              {[]byte(strings.Replace(good, `{`, `{"enc":"`+enc+`",`, 1)), obs.ReasonDuplicate},
		"initDid not a DID":      {set("initDid", "did:web:example.com"), obs.ReasonIdentifier},
		"respDid not a DID":      {set("respDid", ""), obs.ReasonIdentifier},
		"nonce upper case":       {set("nonce", "9C1D2E3F-4A5B-6C7D-8E9F-0A1B2C3D4E5F"), obs.ReasonIdentifier},
		"nonce without hyphens":  {set("nonce", "9c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f"), obs.ReasonIdentifier},
		"nonce in braces":        {set("nonce", "{9c1d2e3f-4a5b-6c7d-8e9f-0a1b2c3d4e5f}"), obs.ReasonIdentifier},
		"nonce with other group": {set("nonce", "9c1d2e3f4-a5b-6c7d-8e9f-0a1b2c3d4e5f"), obs.ReasonIdentifier},
		"nonce not hex":          {set("nonce", "9c1d2e3g-4a5b-6c7d-8e9f-0a1b2c3d4e5f"), obs.ReasonIdentifier},
		"nonce with a line feed": {set("nonce", "9c1d2e3f-4a5b-6c7d-8e9f-0a1b2c3d4e5f\n"), obs.ReasonIdentifier},
		"nonce empty":            {set("nonce", ""), obs.ReasonIdentifier},
		"enc 31 bytes":           {set("enc", encodeURL(make([]byte, 31))), obs.ReasonMalformed},
		"enc 33 bytes":           {set("enc", encodeURL(make([]byte, 33))), obs.ReasonMalformed},
		"enc empty":              {set("enc", ""), obs.ReasonMalformed},
		"ephC 31 bytes":          {set("ephC", encodeURL(make([]byte, 31))), obs.ReasonMalformed},
		"ephC padded":            {set("ephC", enc+"="), obs.ReasonNonCanonical},
		"ephC standard alphabet": {set("ephC", "+/"+enc[2:]), obs.ReasonNonCanonical},
		"ephC with a line feed":  {set("ephC", enc[:4]+"\n"+enc[4:]), obs.ReasonNonCanonical},
		"ephC unused bits":       {set("ephC", enc[:42]+"F"), obs.ReasonNonCanonical},
		"over the limit":         {append([]byte(good), bytes.Repeat([]byte(" "), 4097-len(good))...), obs.ReasonTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseInit(c.data, core.SpecMaxHPKEInitBytes)
			wantReason(t, err, c.reason)
		})
	}
	for name := range initMembers() {
		t.Run("no "+name, func(t *testing.T) {
			m := initMembers()
			delete(m, name)
			_, err := ParseInit(encode(t, m), core.SpecMaxHPKEInitBytes)
			wantReason(t, err, obs.ReasonMalformed)
		})
	}
	exact := append([]byte(good), bytes.Repeat([]byte(" "), 4096-len(good))...)
	if _, err := ParseInit(exact, core.SpecMaxHPKEInitBytes); err != nil {
		t.Fatalf("4 KiB: %v", err)
	}
}

func TestParseTimestamp(t *testing.T) {
	for s, want := range map[string]string{
		"2026-09-05T12:00:00Z":                "2026-09-05T12:00:00Z",
		"2026-09-05T12:00:00.000000001Z":      "2026-09-05T12:00:00.000000001Z",
		"2026-09-05T12:00:00.5+09:00":         "2026-09-05T03:00:00.5Z",
		"2026-09-05T12:00:00-23:59":           "2026-09-06T11:59:00Z",
		"2026-09-05T12:00:00.123456789+00:00": "2026-09-05T12:00:00.123456789Z",
	} {
		got, err := parseTimestamp(s)
		if err != nil || got.UTC().Format(time.RFC3339Nano) != want {
			t.Errorf("%s: %s, %v", s, got, err)
		}
	}
	for _, s := range []string{
		"", "2026-09-05", "2026-09-05T12:00:00", "2026-09-05T12:00:00.5", "2026-09-05 12:00:00Z", "2026-09-05t12:00:00Z",
		"2026-09-05T12:00:00z", "2026-09-05T1:00:00Z", "2026-09-05T12:00:00,5Z", "2026-09-05T12:00:00.Z",
		"2026-09-05T12:00:00.1234567890Z", "2026-09-05T12:00:00+24:00", "2026-09-05T12:00:00+09:60", "2026-09-05T12:00:00+0900",
		"2026-09-05T12:00:00+09", "2026-09-05T12:00:00Z ", "2026-02-30T12:00:00Z", "2026-13-01T12:00:00Z", "2026-09-05T24:00:00Z",
		"2026-09-05T12:00:60Z", "+026-09-05T12:00:00Z", "2026-09-05T12:00:00 09:00", "1788609600",
	} {
		_, err := parseTimestamp(s)
		if err == nil {
			t.Errorf("%q is accepted", s)
			continue
		}
		wantReason(t, err, obs.ReasonMalformed)
	}
}

// TestOneTimeSecretsAreErased: 00 §7.3 item 3, on success and on failure.
func TestOneTimeSecretsAreErased(t *testing.T) {
	_, peer, err := NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	exporter, private := fixed(1), fixed(2)
	seed, err := Agree(exporter, private, peer, testNames())
	if err != nil || seed.Len() != 32 {
		t.Fatal(seed, err)
	}
	if !exporter.Destroyed() || !private.Destroyed() {
		t.Fatal("a one-time secret survives the agreement")
	}
	exporter, private = fixed(1), fixed(2)
	_, err = Agree(exporter, private, [32]byte{}, testNames())
	wantReason(t, err, obs.ReasonSignature)
	if !exporter.Destroyed() || !private.Destroyed() {
		t.Fatal("a one-time secret survives a failed agreement")
	}
	exporter, shared := fixed(1), fixed(2)
	if _, err := Seed(exporter, shared, testNames()); err != nil || !exporter.Destroyed() || !shared.Destroyed() {
		t.Fatal("the combiner keeps a secret", err)
	}
	for _, c := range [][2]secret.Bytes{{{}, fixed(2)}, {fixed(1), {}}, {fixed(1), secret.From([]byte("short"))}} {
		_, err := Seed(c[0], c[1], testNames())
		wantReason(t, err, obs.ReasonSignature)
		if !c[0].Destroyed() || !c[1].Destroyed() {
			t.Fatal("a failed combiner keeps a secret")
		}
	}
}

func order8() [32]byte {
	return [32]byte{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
		0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8}
}

// TestLowOrderPoints: E04-10. The encodings are those of RFC 7748 §6.1 and
// the other points of order 1, 2, 4 and 8.
func TestLowOrderPoints(t *testing.T) {
	for _, p := range [][32]byte{{}, {1}, order8()} {
		_, err := SharedSecret(fixed(7), p)
		wantReason(t, err, obs.ReasonSignature)
	}
}

// module is a host's KEM key whose answers the test chooses.
type module struct {
	crypto.KEMKey
	answer func(*ecdh.PublicKey) ([]byte, error)
}

func (m module) ECDH(p *ecdh.PublicKey) ([]byte, error) { return m.answer(p) }

// TestDecapsulate: the exporters of both sides are equal, and the plain slice
// of the KEM key's answer is erased.
func TestDecapsulate(t *testing.T) {
	key, err := crypto.NewX25519KEMKey(fixed(9))
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public()
	to, err := crypto.ParseX25519PublicKey(pub[:])
	if err != nil {
		t.Fatal(err)
	}
	enc, sent, err := Encapsulate(to, testNames())
	if err != nil {
		t.Fatal(err)
	}
	var answer []byte
	spy := module{key, func(p *ecdh.PublicKey) ([]byte, error) {
		b, err := key.ECDH(p)
		answer = b
		return b, err
	}}
	got, err := Decapsulate(spy, enc, testNames())
	if err != nil || !got.Equal(sent) || got.Len() != 32 {
		t.Fatal("the exporters differ", err)
	}
	if len(answer) != 32 || !bytes.Equal(answer, make([]byte, 32)) {
		t.Fatal("the shared secret of the KEM key is not erased")
	}
	for name, n := range map[string]Names{
		"ctx":  {"ctx-2", aliceDID, bobDID},
		"init": {"ctx-1", bobDID, bobDID},
		"resp": {"ctx-1", aliceDID, aliceDID},
	} {
		if other, err := Decapsulate(key, enc, n); err != nil || other.Equal(sent) {
			t.Fatalf("%s is not bound: %v", name, err)
		}
	}
}

// TestDecapsulateFailures: an enc of low order is the fault of the peer, with
// every module. For any other enc a failure is that of the module: its error
// comes back, and is no rejection. What the module returned is erased.
func TestDecapsulateFailures(t *testing.T) {
	key, err := crypto.NewX25519KEMKey(fixed(9))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := EphemeralPublic(fixed(8))
	if err != nil {
		t.Fatal(err)
	}
	offline := errors.New("module offline")
	for name, c := range map[string]struct {
		answer []byte
		err    error
	}{
		"zero": {answer: make([]byte, 32)}, "short": {answer: bytes.Repeat([]byte{1}, 31)}, "long": {answer: bytes.Repeat([]byte{1}, 64)},
		"none": {}, "failed": {err: offline}, "failed with an answer": {answer: bytes.Repeat([]byte{1}, 32), err: offline},
	} {
		t.Run(name, func(t *testing.T) {
			broken := module{key, func(*ecdh.PublicKey) ([]byte, error) { return c.answer, c.err }}
			_, err := Decapsulate(broken, enc, testNames())
			var r *core.Rejection
			var f KeyFailure
			if !errors.As(err, &f) || errors.As(err, &r) || c.err != nil && !errors.Is(err, c.err) {
				t.Fatal(err)
			}
			if err.Error() != core.AuthenticationFailedText || !errors.Is(err, core.ErrAuthentication) {
				t.Fatalf("%q", err)
			}
			if !bytes.Equal(c.answer, make([]byte, len(c.answer))) {
				t.Fatal("the answer is not erased")
			}
			for _, p := range [][32]byte{{}, {1}, order8()} {
				_, err := Decapsulate(broken, p, testNames())
				wantReason(t, err, obs.ReasonSignature)
			}
		})
	}
	for _, p := range [][32]byte{{}, {1}, order8()} {
		_, err := Decapsulate(key, p, testNames())
		wantReason(t, err, obs.ReasonSignature)
	}
}

func TestEncapsulateNeedsAKey(t *testing.T) {
	zero, err := crypto.ParseX25519PublicKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []crypto.X25519PublicKey{{}, zero} {
		_, _, err := Encapsulate(k, testNames())
		wantReason(t, err, obs.ReasonKeyNotEligible)
	}
}

func TestNewUUID(t *testing.T) {
	form := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := map[string]bool{}
	for range 1000 {
		u := NewUUID()
		if !form.MatchString(u) || seen[u] {
			t.Fatal(u)
		}
		seen[u] = true
	}
}

// lying returns the signature of another message.
type lying struct{ crypto.Signer }

func (l lying) Sign(ctx context.Context, p crypto.Purpose, msg []byte) (crypto.Signature, error) {
	return l.Signer.Sign(ctx, p, append(msg, ' '))
}

// scribbling changes the message that it was given to sign.
type scribbling struct{ crypto.Signer }

func (s scribbling) Sign(ctx context.Context, p crypto.Purpose, msg []byte) (crypto.Signature, error) {
	sig, err := s.Signer.Sign(ctx, p, msg)
	clear(msg)
	return sig, err
}

func TestSignResponseChecksTheSigner(t *testing.T) {
	signer, err := crypto.NewEd25519Signer(fixed(3))
	if err != nil {
		t.Fatal(err)
	}
	self, err := did.Parse(bobDID)
	if err != nil {
		t.Fatal(err)
	}
	tr := Transcript{Names: testNames(), Nonce: initMembers()["nonce"], KeyID: "kid-1"}
	at := time.Date(2026, 9, 5, 12, 0, 0, 500, time.UTC)
	out, err := SignResponse(t.Context(), signer, self, tr, fixed(1), at)
	if err != nil {
		t.Fatal(err)
	}
	var env map[string]string
	if err := json.Unmarshal(out, &env); err != nil || env["ts"] != "2026-09-05T12:00:00.000000500Z" {
		t.Fatal(env, err)
	}
	want := []string{"ackTagB64", "ctx", "did", "enc", "ephC", "ephS", "exportCtxHash", "infoHash", "kid", "sigB64", "task", "ts", "v"}
	if got := slices.Sorted(maps.Keys(env)); !slices.Equal(got, want) {
		t.Fatal(got)
	}
	if same, err := SignResponse(t.Context(), scribbling{signer}, self, tr, fixed(1), at); err != nil || !bytes.Equal(same, out) {
		t.Fatal("the signer can change what is sent", err)
	}
	if _, err := SignResponse(t.Context(), lying{signer}, self, tr, fixed(1), at); !errors.Is(err, ErrSigner) {
		t.Fatal(err)
	}
	if _, err := SignResponse(t.Context(), signer, self, tr, secret.Bytes{}, at); err == nil {
		t.Fatal("an erased seed gives an ackTag")
	}
}

// FuzzParseInit: whatever is accepted has exactly the form of 04 §6, checked
// here with other code than that of the parser.
func FuzzParseInit(f *testing.F) {
	good := encode(f, initMembers())
	f.Add(good)
	f.Add(bytes.Replace(good, []byte("Z"), []byte("+09:00"), 1))
	f.Add(bytes.Replace(good, []byte("ethereum"), []byte("eth"), 1))
	f.Add([]byte(`{"enc":"","enc":""}`))
	uuid := regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	f.Fuzz(func(t *testing.T, data []byte) {
		in, err := ParseInit(data, core.SpecMaxHPKEInitBytes)
		if err != nil {
			if err.Error() != core.AuthenticationFailedText {
				t.Fatalf("the error says more than the generic text: %v", err)
			}
			return
		}
		var m map[string]string
		if len(data) > 4096 || json.Unmarshal(data, &m) != nil || len(m) != 8 {
			t.Fatalf("accepted %q", data)
		}
		if m["enc"] != encodeURL(in.Enc[:]) || m["ephC"] != encodeURL(in.EphC[:]) || m["nonce"] != in.Nonce ||
			m["info"] != in.Info || m["exportCtx"] != in.ExportContext || m["initDid"] != in.InitDID.AsSent() || m["respDid"] != in.RespDID.AsSent() {
			t.Fatalf("%q was read as %+v", data, in)
		}
		if at, err := time.Parse(time.RFC3339Nano, m["ts"]); err != nil || !at.Equal(in.Timestamp) || !uuid.MatchString(in.Nonce) {
			t.Fatalf("accepted %q", data)
		}
	})
}
