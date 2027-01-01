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
	"net"
	"net/http"
	"net/netip"
	"net/url"

	"github.com/sage-x-project/sage/core/obs"
)

// Plaintext says which requests a server takes that reached it without TLS.
// Signatures hide nothing, so 08 requires TLS except to a loopback address
// (E08-14). A client keeps to that by the package fetch, before it connects.
type Plaintext uint8

const (
	// PlaintextRefused refuses all of them. That includes a request with TLS
	// that net/http does not see, because its net.Listener is a wrapper around
	// that of crypto/tls. Wrap the listener for TCP instead, and call
	// http.Server.ServeTLS.
	PlaintextRefused Plaintext = iota
	// PlaintextLoopback takes those from a program on the same machine: both
	// ends of the connection have a loopback address. A Unix socket has none,
	// and in a container a request to its published port has another one. A
	// proxy on the same machine is such a program too, and what is said at
	// PlaintextBehindProxy then holds for it.
	PlaintextLoopback
	// PlaintextBehindProxy takes all of them, for a server behind a proxy that
	// ends TLS. The server cannot see how a peer reached the proxy, and it
	// believes no header about it, such as X-Forwarded-Proto. So the proxy
	// must refuse plain HTTP, nothing else may reach the server, and the
	// network between the two can read every message.
	PlaintextBehindProxy
)

// Check returns a *core.Rejection for a request without TLS that p does not
// take. Only the connection counts, as net/http describes it in r.
func (p Plaintext) Check(r *http.Request) error {
	switch {
	case r.TLS != nil, p == PlaintextBehindProxy:
		return nil
	case p == PlaintextLoopback && loopbackConnection(r):
		return nil
	}
	return reject(obs.ReasonPlaintext, "the request came without TLS")
}

// loopbackConnection looks at both ends. Middleware may have replaced
// RemoteAddr by what a header says, and a machine may forward packets from
// outside to its loopback address.
func loopbackConnection(r *http.Request) bool {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	return ok && loopbackAddrPort(local.String()) && loopbackAddrPort(r.RemoteAddr)
}

func loopbackAddrPort(s string) bool {
	a, err := netip.ParseAddrPort(s)
	return err == nil && a.Addr().Unmap().IsLoopback()
}

// allows reports whether peers may reach a server at origin, which is in the
// normal form of package httpsig: with https, or at a loopback address.
func (p Plaintext) allows(origin string) bool {
	if p > PlaintextBehindProxy {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	a, err := netip.ParseAddr(u.Hostname())
	return p == PlaintextLoopback && (u.Hostname() == "localhost" || err == nil && a.Unmap().IsLoopback())
}
