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
	"context"
	"strings"
	"testing"
)

// TestTransportEnvelope: the envelope and signing input that core/wire makes
// for wire-message-ed25519 are those the suite builds on its own.
func TestTransportEnvelope(t *testing.T) {
	s := Transport()
	out, err := s.Cases[1].Produce(s.Cases[1].Input)
	if err != nil {
		t.Fatal(err)
	}
	base := baseEnvelope()
	if out["signing_input"] != requestLabel+base.canonical() || out["envelope"] != base.signed().canonical() {
		t.Fatalf("got\n%s\nwant\n%s", out["envelope"], base.signed().canonical())
	}
	labels, err := s.Cases[0].Produce(nil)
	if err != nil {
		t.Fatal(err)
	}
	// The hex texts of the table in 08 §6.
	if labels["request_label_hex"] != "736167652d776972652d726571756573747c302e390a" || labels["request_label_length"] != 22 ||
		labels["response_label_hex"] != "736167652d776972652d726573706f6e73657c302e390a" || labels["response_label_length"] != 23 {
		t.Fatalf("%v", labels)
	}
}

// TestTransportRejectsOnlyForTheirRule: the envelope the reject vectors
// start from is accepted by the same check, at both ends of its window, so
// the named rule is the only reason for each rejection; and the names of
// errata §11 for the WireMessage are all there.
func TestTransportRejectsOnlyForTheirRule(t *testing.T) {
	for _, at := range []int64{wireCreated - 60, wireCreated, wireCreated + 300} {
		v, err := wireVerifier(labelEd25519A, respDID, at)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.VerifyMessage(context.Background(), []byte(baseEnvelope().signed().canonical())); err != nil {
			t.Fatalf("at %d: %s", at, detail(err))
		}
	}
	for _, want := range []string{"labels", "wire-message-ed25519", "envelope-member-changed", "recipient-other", "created-stale",
		"created-future", "nonce-replay", "created-forms", "signature-member-in-input", "request-signed-with-response-label",
		"payload-only-signature", "payload-noncanonical-base64"} {
		found := false
		for _, c := range Transport().Cases {
			found = found || c.Name == want || strings.HasPrefix(c.Name, want+"-")
		}
		if !found {
			t.Errorf("no case for %s", want)
		}
	}
}
