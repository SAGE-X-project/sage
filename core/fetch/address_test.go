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

package fetch

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

// The two address rules of decision D26.
func registryPolicy() policy    { return newPolicy(false, false) }
func developmentPolicy() policy { return newPolicy(true, false) }
func operatorPolicy() policy    { return newPolicy(true, true) }

func TestAddressPolicy(t *testing.T) {
	const (
		public   = "public"   // every client
		loopback = "loopback" // operator, and registry with the development option
		private  = "private"  // operator only
		never    = "never"
	)
	for _, tc := range []struct{ kind, addrs string }{
		{public, "1.1.1.1 8.8.8.8 9.255.255.255 11.0.0.0 100.63.255.255 100.128.0.0 126.255.255.255 128.0.0.0"},
		{public, "169.253.255.255 169.255.0.0 172.15.255.255 172.32.0.0 192.0.1.0 192.0.3.0 192.88.98.255 192.88.100.0"},
		{public, "192.167.255.255 192.169.0.0 198.17.255.255 198.20.0.0 198.51.99.255 198.51.101.0 203.0.112.255 203.0.114.0"},
		{public, "223.255.255.255 168.63.129.15 168.63.129.17 ::ffff:8.8.8.8"},
		{public, "2606:4700:4700::1111 2001:200:: 2001:db7:ffff:: 2001:db9:: 2003:: 2620:4f:8000::1 3ffe:ffff:: 3fff:1000::"},
		{public, "64:ff9b::8.8.8.8"},

		{loopback, "127.0.0.0 127.0.0.1 127.255.255.255 ::1 ::ffff:127.0.0.1"},

		{private, "10.0.0.0 10.0.0.1 10.255.255.255 172.16.0.0 172.31.255.255 192.168.0.0 192.168.255.255"},
		{private, "::ffff:10.0.0.1 fc00:: fd00::1 fd00:ec1:ffff:: fd00:ec3:: fd20:ce::253 fd20:ce::255 fdff:ffff::1 fd00::1%en0"},

		// This network, shared space, link-local, IETF, documentation,
		// 6to4, benchmarking, multicast, reserved, broadcast.
		{never, "0.0.0.0 0.0.0.1 0.255.255.255 100.64.0.0 100.100.100.200 100.127.255.255"},
		{never, "169.254.0.0 169.254.169.254 169.254.170.2 169.254.255.255 192.0.0.0 192.0.0.192 192.0.0.255"},
		{never, "192.0.2.0 192.0.2.255 192.88.99.0 192.88.99.255 198.18.0.0 198.19.255.255 198.51.100.0 198.51.100.255"},
		{never, "203.0.113.0 203.0.113.255 224.0.0.0 239.255.255.255 240.0.0.0 255.255.255.255"},
		{never, "::ffff:169.254.169.254 ::ffff:0.0.0.0 ::ffff:100.64.0.1"},
		// Outside 2000::/3.
		{never, ":: ::2 ::7f00:1 ::10.0.0.1 100::1 100:0:0:1::1 1fff:ffff:: 4000:: 5f00::1 fe80::1 fe80::1%en0 febf:ffff::1 fec0::1 ff02::1"},
		{never, "64:ff9a::1 64:ff9b:0:0:0:1:808:808 64:ff9b:1::1"},
		// Special ranges inside 2000::/3.
		{never, "2001::1 2001:1::1 2001:2::1 2001:10::1 2001:1ff:ffff:: 2001:db8::1 2001:db8:ffff:: 2002:7f00:1:: 2002:ffff:: 3fff:: 3fff:fff::1"},
		// NAT64 of an address that is not public.
		{never, "64:ff9b::127.0.0.1 64:ff9b::10.0.0.1 64:ff9b::169.254.169.254 64:ff9b::168.63.129.16 64:ff9b::0.0.0.0"},
		// Cloud metadata outside the ranges above, or inside a private one.
		{never, "168.63.129.16 ::ffff:168.63.129.16 fd00:ec2::254 fd00:ec2::253 fd00:ec2:ffff::1 fd20:ce::254 fd00:ec2::254%en0 fd00:c1::a9fe:a9fe fd00:42::42 fd00:a9fe:a9fe::1"},
	} {
		for _, s := range strings.Fields(tc.addrs) {
			a := netip.MustParseAddr(s)
			for _, p := range []struct {
				name string
				p    policy
				want bool
			}{
				{"registry", registryPolicy(), tc.kind == public},
				{"development", developmentPolicy(), tc.kind == public || tc.kind == loopback},
				{"operator", operatorPolicy(), tc.kind != never},
			} {
				if got := p.p.allows(a); got != p.want {
					t.Errorf("%s: %s allows(%s) = %v, want %v", tc.kind, p.name, s, got, p.want)
				}
			}
		}
	}
	for _, p := range []policy{registryPolicy(), developmentPolicy(), operatorPolicy(), {}} {
		if p.allows(netip.Addr{}) {
			t.Error("the zero address is allowed")
		}
	}
}

// A policy that newPolicy did not make has no table and allows nothing.
func TestZeroPolicyAllowsNothing(t *testing.T) {
	for _, s := range []string{"8.8.8.8", "127.0.0.1", "10.0.0.1", "2606:4700::1", "64:ff9b::8.8.8.8"} {
		if (policy{loopback: true, private: true}).allows(netip.MustParseAddr(s)) {
			t.Errorf("a policy without a table allows %s", s)
		}
	}
}

// "localhost" always means a loopback address, whatever a resolver answers:
// CheckURL lets it use plain HTTP.
func TestLocalhostIsLoopback(t *testing.T) {
	for _, tc := range []struct {
		host, addr string
		want       bool
	}{
		{"localhost", "127.0.0.1", true},
		{"LocalHost", "::1", true},
		{"localhost", "::ffff:127.0.0.1", true},
		{"localhost", "10.0.0.1", false},
		{"LOCALHOST", "8.8.8.8", false},
		{"localhost", "64:ff9b::8.8.8.8", false},
		{"node.internal", "10.0.0.1", true},
		{"node.internal", "127.0.0.1", true},
		{"node.internal", "8.8.8.8", true},
	} {
		if got := operatorPolicy().dials(tc.host, netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Errorf("dials(%q, %s) = %v, want %v", tc.host, tc.addr, got, tc.want)
		}
	}
	if registryPolicy().dials("localhost", netip.MustParseAddr("127.0.0.1")) {
		t.Error("the registry policy dials localhost")
	}
}

func TestEqualFold(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"", "", true},
		{"agent-1.example", "AGENT-1.Example", true},
		{"azAZ", "AZaz", true},
		{"a", "b", false},
		{"a", "aa", false},
		{"@", "`", false}, // the neighbours of the letters
		{"[", "{", false},
		{"localho\u017ft", "localhost", false},
		{"stra\u00dfe", "stra\u1e9ee", false},
		{"\u03c3", "\u03c2", false},
		{"\u00e4", "\u00c4", false},
	} {
		if got := equalFold(tc.a, tc.b); got != tc.want {
			t.Errorf("equalFold(%q, %q) = %v", tc.a, tc.b, got)
		}
	}
}

// FuzzAddress checks the table against the predicates of net/netip, which
// know nothing of it, and the order registry < development < operator.
func FuzzAddress(f *testing.F) {
	for _, s := range []string{
		"8.8.8.8", "10.0.0.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "224.0.0.1", "0.0.0.0",
		"2606:4700::1111", "::1", "fe80::1", "fd00:ec2::254", "::ffff:10.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::",
	} {
		f.Add(netip.MustParseAddr(s).AsSlice())
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		a, ok := netip.AddrFromSlice(b)
		if !ok {
			return
		}
		registry, development, operator := registryPolicy().allows(a), developmentPolicy().allows(a), operatorPolicy().allows(a)
		if registry && !development || development && !operator {
			t.Fatalf("%s: a stricter policy allows more: %v %v %v", a, registry, development, operator)
		}
		u := a.Unmap()
		if n := netip.MustParsePrefix("64:ff9b::/96"); n.Contains(u) {
			b := u.As16()
			u = netip.AddrFrom4([4]byte(b[12:]))
			if operator && (u.IsLoopback() || u.IsPrivate()) {
				t.Fatalf("%s is allowed", a)
			}
		}
		if registry && (u.IsLoopback() || u.IsPrivate()) || development && u.IsPrivate() {
			t.Fatalf("%s is allowed", a)
		}
		if operator && (u.IsUnspecified() || u.IsMulticast() || u.IsLinkLocalUnicast() || u.IsInterfaceLocalMulticast()) {
			t.Fatalf("%s is allowed", a)
		}
		if operator && u.Is4() {
			v := u.As4()
			if n := binary.BigEndian.Uint32(v[:]); n>>22 == 100<<2|1 || n>>28 >= 14 || n>>24 == 0 {
				t.Fatalf("%s is allowed", a)
			}
		}
		if got := operatorPolicy().allows(a.Unmap()); got != operator {
			t.Fatalf("%s and its unmapped form differ", a)
		}
	})
}
