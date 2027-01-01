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

// Package gas knows what a registration costs before a node is asked.
package gas

import (
	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/agentcardregistry"
	"github.com/sage-x-project/sage/core/did"
)

// Register returns an upper bound for the gas that registerAgentWithParams
// uses. The registry stores all members, so their size decides. The numbers
// are measured: chaintest compares them with the contracts, under the rules of
// Ethereum mainnet (Osaka) and under those of Amsterdam, where new state costs
// about five times as much. They hold for the hook of the contracts that this
// module pins. The owner of a registry can install one that uses more. A
// registration that is made right before the first block with the Amsterdam
// rules can run out of gas.
func Register(p agentcardregistry.AgentCardStorageRegistrationParams, amsterdam bool) uint64 {
	total, word, didWord := uint64(520_000), uint64(23_500), uint64(51_000)
	ed25519, secp256k1, x25519 := uint64(830_000), uint64(360_000), uint64(260_000)
	if amsterdam {
		total, word, didWord = 2_100_000, 115_000, 140_000
		ed25519, secp256k1, x25519 = 1_750_000, 1_400_000, 1_180_000
	}
	total += didWord * words(p.Did) // the registry checks every character of it
	for _, text := range []string{p.Name, p.Description, p.Endpoint, p.Capabilities} {
		total += word * words(text)
	}
	for _, typ := range p.KeyTypes {
		switch did.KeyType(typ) {
		case did.KeyTypeEd25519:
			total += ed25519
		case did.KeyTypeECDSA:
			total += secp256k1
		default:
			total += x25519
		}
	}
	return total
}

func words(text string) uint64 { return uint64(len(text)+31) / 32 }
