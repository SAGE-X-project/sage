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
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/sage-x-project/sage/core/jcs"
)

// The capabilities of a registry record are a free-form object that is bounded
// only in its size, 16 KiB (06 §3), which did.Evaluate has checked. The rules
// and limits of signed JSON (02 §2) are not for it: it can nest deeper, have
// longer lists and have names that differ only in case. So encoding/json
// divides it into raw members, without recursion for a json.RawMessage, and
// only the strings that go into the card are read strictly.

// readCapabilities returns the capability names and the further services of a
// card (07 §1) from the free-form object of its record. See Signer.Sign.
func readCapabilities(raw []byte) ([]string, []Service, error) {
	defaults := []string{"message-signing", "message-verification"}
	if isNull(raw) {
		return defaults, nil, nil
	}
	object, err := readMembers(raw, "capabilities", "functions", "endpoints")
	if err != nil {
		return nil, nil, fmt.Errorf("%w: capabilities of the record: %w", ErrCard, err)
	}
	names := defaults
	for _, member := range []string{"capabilities", "functions"} {
		list, err := readNames(object[member])
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %s in the capabilities of the record: %w", ErrCard, member, err)
		}
		if len(list) > 0 {
			names = list
			break
		}
	}
	services, err := readEndpoints(object["endpoints"])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: endpoints in the capabilities of the record: %w", ErrCard, err)
	}
	return names, services, nil
}

func readNames(raw json.RawMessage) ([]string, error) {
	list, err := readList(raw)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(list))
	for i, item := range list {
		if out[i], err = readString(item); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func readEndpoints(raw json.RawMessage) ([]Service, error) {
	list, err := readList(raw)
	if err != nil {
		return nil, err
	}
	out := make([]Service, len(list))
	for i, item := range list {
		entry, err := readMembers(item, memberType, memberURI)
		if err != nil {
			return nil, err
		}
		if out[i].Type, err = readString(entry[memberType]); err != nil {
			return nil, err
		}
		if out[i].URI, err = readString(entry[memberURI]); err != nil {
			return nil, err
		}
		if out[i].Type == "" || out[i].URI == "" {
			return nil, errors.New("an entry has an empty type or uri")
		}
	}
	return out, nil
}

// isNull reports whether raw is absent or null. SAGE clients have registered
// "null" for an agent without capabilities.
func isNull(raw []byte) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) == 0 || string(raw) == "null"
}

// readMembers returns those members of the object raw that names lists. Names
// are compared exactly, so Skills and skills are two members. Two members with
// the same listed name have no defined meaning (RFC 8259 §4) and are an error;
// a member that is not listed does not matter.
func readMembers(raw []byte, names ...string) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if open, err := d.Token(); err != nil || open != json.Delim('{') || !json.Valid(raw) || !utf8.Valid(raw) {
		return nil, errors.New("not a JSON object")
	}
	out := make(map[string]json.RawMessage, len(names))
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return nil, err
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, err
		}
		name, _ := token.(string)
		if !slices.Contains(names, name) {
			continue
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("two members %s", name)
		}
		out[name] = value
	}
	return out, nil
}

func readList(raw json.RawMessage) ([]json.RawMessage, error) {
	if isNull(raw) {
		return nil, nil
	}
	var out []json.RawMessage
	if json.Unmarshal(raw, &out) != nil {
		return nil, errors.New("not an array")
	}
	return out, nil
}

// readString reads a string by the rules of signed JSON, where encoding/json
// would replace half of a surrogate pair.
func readString(raw json.RawMessage) (string, error) {
	v, err := jcs.Parse(raw, jcs.SignedLimits())
	s, ok := v.Str()
	if err != nil || !ok {
		return "", errors.New("an entry is not a well-formed string")
	}
	return s, nil
}
