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

package httpwire

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/wire"
)

// The identity headers of 08 §3; X-SAGE-DID is httpsig.FieldSAGEDID.
const (
	fieldMessageID  = "X-Sage-Message-Id"
	fieldContextID  = "X-Sage-Context-Id"
	fieldTaskID     = "X-Sage-Task-Id"
	fieldMetaPrefix = "X-Sage-Meta-"
)

// ErrMetadata is returned by Send for a metadata value that HTTP cannot carry
// unchanged. 08 §3 sends each entry in a header too, so over HTTP a value is
// printable ASCII without a space at either end.
var ErrMetadata = errors.New("httpwire: metadata cannot be sent as X-SAGE-Meta headers")

// identityHeaders returns the headers of 08 §3 for the envelope p.
func identityHeaders(p wire.Parsed) (http.Header, error) {
	h := http.Header{}
	h.Set(httpsig.FieldSAGEDID, p.DID().String())
	h.Set(fieldMessageID, p.ID())
	if v := p.ContextID(); v != "" {
		h.Set(fieldContextID, v)
	}
	if v := p.TaskID(); v != "" {
		h.Set(fieldTaskID, v)
	}
	for _, key := range p.MetadataKeys() {
		v, _ := p.Metadata(key)
		if !fieldValue(v) {
			return nil, ErrMetadata
		}
		h.Set(fieldMetaPrefix+key, v)
	}
	return h, nil
}

// fieldValue reports whether every HTTP implementation passes v on as it is.
func fieldValue(v string) bool {
	for i := range len(v) {
		if v[i] < ' ' || v[i] > '~' {
			return false
		}
	}
	return v == strings.Trim(v, " ")
}

// checkHeaders compares the headers of a request with its envelope (08 §3,
// E08-06, E08-07). The envelope is what counts: nothing is taken from the
// headers. A header that says something the envelope does not is refused too,
// so that no proxy or log between the agents acts on another identity than
// the receiver.
func checkHeaders(h http.Header, p wire.Parsed) error {
	sent, err := did.Parse(oneValue(h, httpsig.FieldSAGEDID))
	if err != nil || !sent.Equal(p.DID()) {
		return reject(obs.ReasonHeaderMismatch, "X-SAGE-DID is missing or not the did of the message")
	}
	for name, want := range map[string]string{fieldMessageID: p.ID(), fieldContextID: p.ContextID(), fieldTaskID: p.TaskID()} {
		if got := lines(h, name); want == "" && len(got) > 0 || want != "" && !slices.Equal(got, []string{want}) {
			return reject(obs.ReasonHeaderMismatch, "an X-SAGE identity header is missing or differs from the message")
		}
	}
	keys := p.MetadataKeys()
	for name := range h {
		if len(name) < len(fieldMetaPrefix) || !strings.EqualFold(name[:len(fieldMetaPrefix)], fieldMetaPrefix) {
			continue
		}
		// HTTP does not keep the case of a header name, so <key> is compared
		// without it. No two keys of an envelope differ in case only (E02-02).
		i := slices.IndexFunc(keys, func(key string) bool { return strings.EqualFold(key, name[len(fieldMetaPrefix):]) })
		if i < 0 {
			return reject(obs.ReasonHeaderMismatch, "an X-SAGE-Meta header names no key of the metadata")
		}
		if v, _ := p.Metadata(keys[i]); !slices.Equal(lines(h, name), []string{v}) {
			return reject(obs.ReasonHeaderMismatch, "an X-SAGE-Meta header differs from the metadata")
		}
	}
	return nil
}

// lines returns the values of every line of the field name, under any
// spelling of the name.
func lines(h http.Header, name string) []string {
	var out []string
	for k, v := range h {
		if strings.EqualFold(k, name) {
			out = append(out, v...)
		}
	}
	return out
}

// oneValue returns the value of the field name when it has exactly one line,
// or "".
func oneValue(h http.Header, name string) string {
	if v := lines(h, name); len(v) == 1 {
		return v[0]
	}
	return ""
}
