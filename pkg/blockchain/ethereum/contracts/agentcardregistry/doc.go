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

// Package agentcardregistry holds the Go bindings of the AgentCardRegistry
// that is deployed today, for the legacy client in pkg/agent/did/ethereum.
//
// They were generated from the ABI files of sage-contracts at commit d59fafd
// and are frozen: `make bindings` no longer writes them, `make bindings-check`
// compares them with SHA256SUMS, and they go together with the legacy client.
// The registry of 0.9.0 has its bindings in the module
// adapters/registry/ethereum.
package agentcardregistry
