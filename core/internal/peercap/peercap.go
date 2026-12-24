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

// Package peercap is the capability that lets a package of the core create
// a session between peers (session.NewPeer). Only packages under core can
// import it, so a host cannot create a peer session from a seed of its own:
// a peer session exists only after the 04-hpke.md handshake (05 §1.1,
// design §4.3 rule 4, D37).
package peercap

// Token is the capability. Its zero value grants nothing, and only Grant
// makes a token that does.
type Token struct{ granted bool }

// Grant returns a token that grants the capability.
func Grant() Token { return Token{granted: true} }

// Granted reports whether t was made by Grant.
func (t Token) Granted() bool { return t.granted }
