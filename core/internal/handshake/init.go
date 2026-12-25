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
	"encoding/base64"
	"slices"
	"strings"
	"time"

	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/jcs"
	"github.com/sage-x-project/sage/core/obs"
)

// Init is the init object of 04 §6. Its size and syntax are checked, nothing
// else.
type Init struct {
	InitDID, RespDID    did.DID
	Info, ExportContext string
	Nonce               string
	Timestamp           time.Time
	Enc, EphC           [32]byte
}

// ParseInit reads an init payload of at most maxBytes (04 §6, E04-06).
func ParseInit(data []byte, maxBytes int) (Init, error) {
	m, err := members(data, maxBytes, "initDid", "respDid", "info", "exportCtx", "nonce", "ts", "enc", "ephC")
	if err != nil {
		return Init{}, err
	}
	in := Init{Info: m["info"], ExportContext: m["exportCtx"], Nonce: m["nonce"]}
	if in.InitDID, err = did.Parse(m["initDid"]); err != nil {
		return Init{}, err
	}
	if in.RespDID, err = did.Parse(m["respDid"]); err != nil {
		return Init{}, err
	}
	if len(in.Nonce) != 36 || !matches(in.Nonce, "hhhhhhhh-hhhh-hhhh-hhhh-hhhhhhhhhhhh") {
		return Init{}, reject(obs.ReasonIdentifier, "nonce is not a lower-case UUID")
	}
	if in.Timestamp, err = parseTimestamp(m["ts"]); err != nil {
		return Init{}, err
	}
	if in.Enc, err = decode32(m["enc"]); err != nil {
		return Init{}, err
	}
	if in.EphC, err = decode32(m["ephC"]); err != nil {
		return Init{}, err
	}
	return in, nil
}

// Format returns the init object in canonical form. The DIDs are written in
// their canonical form too (06 §2).
func (in Init) Format() ([]byte, error) {
	return canonical(map[string]string{
		"initDid": in.InitDID.String(), "respDid": in.RespDID.String(), "info": in.Info, "exportCtx": in.ExportContext,
		"nonce": in.Nonce, "ts": in.Timestamp.UTC().Format(timestampLayout), "enc": encodeURL(in.Enc[:]), "ephC": encodeURL(in.EphC[:]),
	})
}

// members reads a JSON object that has exactly the members names, each a
// string (02 §2, E04-06, E04-09).
func members(data []byte, maxBytes int, names ...string) (map[string]string, error) {
	lim := jcs.SignedLimits()
	lim.MaxBytes = min(lim.MaxBytes, maxBytes)
	root, err := jcs.Parse(data, lim)
	if err != nil {
		return nil, err
	}
	if root.Kind() != jcs.KindObject {
		return nil, reject(obs.ReasonMalformed, "not a JSON object")
	}
	out := make(map[string]string, len(names))
	for _, name := range root.Names() {
		if !slices.Contains(names, name) {
			return nil, reject(obs.ReasonUnknownMember, "unknown member")
		}
		v, _ := root.Get(name)
		s, ok := v.Str()
		if !ok {
			return nil, reject(obs.ReasonMalformed, "member is not a string")
		}
		out[name] = s
	}
	if len(out) != len(names) { // jcs.Parse refuses duplicates
		return nil, reject(obs.ReasonMalformed, "missing member")
	}
	return out, nil
}

// decodeURL decodes canonical base64url without padding (00 §7.2). The decoder
// skips line breaks and ignores unused bits, which encoding the result again
// shows.
func decodeURL(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, reject(obs.ReasonNonCanonical, "value is not canonical base64url without padding")
	}
	return b, nil
}

func decode32(s string) (out [32]byte, err error) {
	b, err := decodeURL(s)
	if err != nil {
		return out, err
	}
	if len(b) != len(out) {
		return out, reject(obs.ReasonMalformed, "value is not 32 bytes")
	}
	copy(out[:], b)
	return out, nil
}

// parseTimestamp reads the RFC 3339 time ts with an explicit offset and at
// most nine digits of a second. time.Parse alone also takes a comma in the
// fraction, an hour of one digit and the offset +24:00.
func parseTimestamp(s string) (time.Time, error) {
	const date = "0000-00-00T00:00:00"
	bad := reject(obs.ReasonMalformed, "ts is not an RFC 3339 time with an offset")
	if len(s) <= len(date) || !matches(s[:len(date)], date) {
		return time.Time{}, bad
	}
	zone := s[len(date):]
	if strings.HasPrefix(zone, ".") {
		digits := len(zone) - 1 - len(strings.TrimLeft(zone[1:], "0123456789"))
		if digits > 9 { // time.Parse refuses a point without digits
			return time.Time{}, bad
		}
		zone = zone[1+digits:]
	}
	if zone != "Z" && (len(zone) != 6 || zone[0] != '+' && zone[0] != '-' || !matches(zone[1:], "00:00") || zone[1:3] > "23" || zone[4:] > "59") {
		return time.Time{}, bad
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, bad
	}
	return t, nil
}

// matches reports whether s, as long as pattern, has a digit where pattern has
// "0", a lower-case hex digit where it has "h", and else the same character.
func matches(s, pattern string) bool {
	for i := 0; i < len(pattern); i++ {
		c := s[i]
		digit := c >= '0' && c <= '9'
		switch pattern[i] {
		case '0':
			if !digit {
				return false
			}
		case 'h':
			if !digit && (c < 'a' || c > 'f') {
				return false
			}
		default:
			if c != pattern[i] {
				return false
			}
		}
	}
	return true
}
