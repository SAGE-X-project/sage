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

package did

import (
	"fmt"
	"strings"
)

// The parser of v1.5.x. TestParseDID010 shows where the parser of 0.10.0 differs.

// AgentDID represents a decentralized identifier for an AI agent
type AgentDID string

// Chain represents the blockchain where the DID is registered
type Chain string

const (
	ChainEthereum Chain = "ethereum"
	ChainSolana   Chain = "solana"
)

// ParseChain converts the name of a chain to a Chain.
func ParseChain(name string) (Chain, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "ethereum", "eth":
		return ChainEthereum, nil
	case "solana", "sol":
		return ChainSolana, nil
	default:
		return "", fmt.Errorf("unsupported chain: %s", name)
	}
}

// ParseDID parses a "did:sage:<chain>:<identifier>" DID of v1.5.x into its
// chain and identifier. A test compares it with ParseDID010.
func ParseDID(did AgentDID) (chain Chain, identifier string, err error) {
	parts := strings.Split(string(did), ":")
	if len(parts) < 4 || parts[0] != "did" || parts[1] != "sage" {
		return "", "", fmt.Errorf("invalid DID format")
	}
	chain, err = ParseChain(parts[2])
	if err != nil {
		return "", "", fmt.Errorf("unknown chain: %s", parts[2])
	}
	identifier = strings.Join(parts[3:], ":")
	if identifier == "" {
		return "", "", fmt.Errorf("invalid DID format: empty identifier")
	}
	return chain, identifier, nil
}
