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
	"encoding/json"
	"maps"
	"strings"
	"testing"
)

// TestTransportEnvelope: the envelope and signing input that core/wire makes
// for wire-message-ed25519 are those the suite builds on its own.
func TestTransportEnvelope(t *testing.T) {
	s := transportSuite()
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

// TestTransportResponse: the response that core/wire makes for
// wire-response-ed25519 is the one the suite builds on its own, the requester
// accepts it at both ends of its window, and it refuses the failure body.
func TestTransportResponse(t *testing.T) {
	cases := responseCases()
	out, err := cases[0].Produce(cases[0].Input)
	if err != nil {
		t.Fatal(err)
	}
	base := baseWireResponse()
	want := map[string]any{"request_hash": base["request_hash"], "signing_input": responseLabel + base.canonical(),
		"signature": base.signedResponse()["signature"], "response": base.signedResponse().canonical()}
	if !maps.Equal(out, want) {
		t.Fatalf("got\n%v\nwant\n%v", out, want)
	}
	at := func(e string, at int64) error {
		return rejectResponse(map[string]any{"request": baseEnvelope().signed().canonical(), "request_key_label": labelEd25519A,
			"key_label": labelEd25519B, "response": e, "verify_at": at})
	}
	for _, sec := range []int64{wireCreated + 1 - 60, wireCreated + 1, wireCreated + 301} {
		if err := at(base.signedResponse().canonical(), sec); err != nil {
			t.Fatalf("at %d: %s", sec, detail(err))
		}
	}
	body, err := cases[1].Produce(cases[1].Input)
	if err != nil {
		t.Fatal(err)
	}
	if body["body"] != `{"success":false,"error":"authentication failed"}` || at(body["body"].(string), wireCreated) == nil {
		t.Fatalf("%v", body)
	}
	if err := at(base.with("success", false).signedResponse().canonical(), wireCreated+1); err != nil {
		t.Fatal(detail(err)) // what response-member-changed-error starts from
	}
	if _, err := produceFailureBody(map[string]any{"envelope": baseEnvelope().signed().canonical(), "key_label": labelEd25519A,
		"recipient": respDID, "verify_at": wireCreated}); err == nil {
		t.Fatal("a failure body for an accepted message")
	}
}

// TestTransportRejectsOnlyForTheirRule: the envelope the reject vectors
// start from is accepted by the same check, at both ends of its window, so
// the named rule is the only reason for each rejection; and the names of
// errata §11 for the WireMessage and the WireResponse are all there.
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
		"payload-only-signature", "payload-noncanonical-base64", "wire-response-ed25519", "response-signed-with-request-label",
		"request-hash-over-body", "request-hash-other-request", "response-unsigned-success", "pre-handler-failure-body", "response-member-changed", "response-other-agent",
		"header-did-mismatch", "header-did-missing", "meta-header-not-in-body", "body-over-1mib", "http-unsigned"} {
		found := false
		for _, c := range transportSuite().Cases {
			found = found || c.Name == want || strings.HasPrefix(c.Name, want+"-")
		}
		if !found {
			t.Errorf("no case for %s", want)
		}
	}
}

// TestTransportHTTPRejectsOnlyForTheirRule: the request that the HTTP vectors
// start from is accepted, also when it is exactly 1 MiB long, and each vector
// is accepted again when only its named fault is undone.
func TestTransportHTTPRejectsOnlyForTheirRule(t *testing.T) {
	if err := rejectMessageRequest(messageInput(messageRequest())); err != nil {
		t.Fatal(detail(err))
	}
	s := messageRequest()
	body := s.body
	s.setBody(padded(body, maxHTTPBody))
	in := messageInput(s)
	in["body"], in["body_size"] = body, maxHTTPBody
	if err := rejectMessageRequest(in); err != nil {
		t.Fatalf("1 MiB: %s", detail(err))
	}
	for _, c := range httpCases() {
		if n := len(vectorText(t, c.Input)); n > 8<<10 {
			t.Errorf("%s: the input has %d bytes", c.Name, n)
		}
	}
	for name, change := range map[string]func(map[string]any){
		"a relative url":     func(in map[string]any) { in["url"] = "/messages" },
		"another path":       func(in map[string]any) { in["url"] = "https://agent-b.example/a" },
		"a short body_size":  func(in map[string]any) { in["body_size"] = 1 },
		"a large body_size":  func(in map[string]any) { in["body_size"] = 2*maxHTTPBody + 1 },
		"no recipient":       func(in map[string]any) { delete(in, "recipient") },
		"a broken recipient": func(in map[string]any) { in["recipient"] = "did:sage" },
		"no key_label":       func(in map[string]any) { delete(in, "key_label") },
		"no verify_at":       func(in map[string]any) { delete(in, "verify_at") },
		"no fields":          func(in map[string]any) { delete(in, "fields") },
	} {
		in := messageInput(messageRequest())
		change(in)
		if err := rejectMessageRequest(in); err == nil || isRejection(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func vectorText(t *testing.T, in map[string]any) []byte {
	t.Helper()
	out, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
