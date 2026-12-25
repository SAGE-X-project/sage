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

import "net/netip"

// policy decides which addresses a client connects to. A public address is
// always allowed; special holds the ranges that never are.
type policy struct {
	loopback bool // 127.0.0.0/8 and ::1
	private  bool // RFC 1918 and RFC 4193
	special  []netip.Prefix
	unicast6 netip.Prefix // the only IPv6 range that holds public addresses
	nat64    netip.Prefix // IPv4 addresses behind a translator
}

func newPolicy(loopback, private bool) policy {
	return policy{
		loopback: loopback,
		private:  private,
		special:  specialRanges(),
		unicast6: netip.MustParsePrefix("2000::/3"),
		nat64:    netip.MustParsePrefix("64:ff9b::/96"),
	}
}

// specialRanges lists the ranges that no client connects to: those that the
// IANA special-purpose address registries do not mark as globally reachable,
// multicast, and the known metadata services of cloud hosts that lie in none
// of them or in a private range. 192.0.0.0/24 and 2001::/23 are refused
// whole; the few reachable blocks inside them serve no agent. Loopback and
// private ranges are decided by the policy, and other IPv6 ranges outside
// 2000::/3 need no entry.
func specialRanges() []netip.Prefix {
	list := []string{
		"0.0.0.0/8",              // this network; 0.0.0.0 reaches the local host
		"100.64.0.0/10",          // shared address space (CGNAT)
		"169.254.0.0/16",         // link-local, with most metadata services
		"192.0.0.0/24",           // IETF protocol assignments
		"192.0.2.0/24",           // documentation
		"192.88.99.0/24",         // 6to4 relay anycast, deprecated
		"198.18.0.0/15",          // benchmarking
		"198.51.100.0/24",        // documentation
		"203.0.113.0/24",         // documentation
		"224.0.0.0/4",            // multicast
		"240.0.0.0/4",            // reserved, and the broadcast address
		"168.63.129.16/32",       // Azure platform services
		"2001::/23",              // IETF protocol assignments, with Teredo
		"2001:db8::/32",          // documentation
		"2002::/16",              // 6to4, which holds an IPv4 address
		"3fff::/20",              // documentation
		"fd00:ec2::/32",          // Amazon EC2 instance services
		"fd20:ce::254/128",       // Google Compute Engine metadata
		"fd00:c1::a9fe:a9fe/128", // Oracle Cloud metadata
		"fd00:42::42/128",        // Scaleway metadata
		"fd00:a9fe:a9fe::1/128",  // Akamai (Linode) metadata
	}
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// allows reports whether a client may connect to a.
func (p policy) allows(a netip.Addr) bool {
	a = a.Unmap().WithZone("") // a Prefix never contains an address with a zone
	if len(p.special) == 0 || !a.IsValid() || p.isSpecial(a) {
		return false
	}
	switch {
	case a.IsLoopback():
		return p.loopback
	case a.IsPrivate():
		return p.private
	case p.nat64.Contains(a):
		b := a.As16()
		v4 := netip.AddrFrom4([4]byte(b[12:]))
		return !p.isSpecial(v4) && !v4.IsLoopback() && !v4.IsPrivate()
	}
	return a.Is4() || p.unicast6.Contains(a)
}

func (p policy) isSpecial(a netip.Addr) bool {
	for _, r := range p.special {
		if r.Contains(a) {
			return true
		}
	}
	return false
}

// dials reports whether a client may connect to a for the name host.
// CheckURL lets "localhost" use plain HTTP, so it must be a loopback address
// whatever the resolver answers.
func (p policy) dials(host string, a netip.Addr) bool {
	return p.allows(a) && (!isLocalhost(host) || a.IsLoopback())
}

func isLocalhost(host string) bool { return equalFold(host, "localhost") }

// equalFold compares host names without regard to the case of ASCII letters
// only. strings.EqualFold also folds letters that net/http maps to different
// names, such as U+1E9E and U+00DF.
func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		c += 'a' - 'A'
	}
	return c
}
