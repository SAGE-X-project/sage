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

package ethereum

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/fetch"
)

const defaultMaxBlockAge = 30 * time.Minute

// supersededRegistry is the registry deployed on Sepolia on 2025-11-03. It
// lists keys without a valid proof of possession and lets the owner of one
// agent change the state of another agent's key, so 0.9.0 does not trust it.
const supersededRegistry = "0xc7ecf7ad6ee71cb0d94f0eb00f46f1ddf432a808"

// ErrConfig is returned by NewResolver and NewRegistrar for a configuration
// that they refuse, and by a Resolver or Registrar that they did not make.
var ErrConfig = errors.New("ethereum: invalid configuration")

// Config names the one network and the one registry of the chain "ethereum"
// (06-did-sage.md §2) and the nodes to read them from. Every member is
// required, except where its comment says otherwise. DefaultConfig fills in
// those that have a usual value.
//
// The URL of an RPC endpoint often holds an access key. The resolver puts no
// endpoint into an error; a host that prints its Config prints the keys.
type Config struct {
	// ChainID is the EIP-155 number of the network. Every endpoint must
	// report it, and so must the record of every agent.
	ChainID uint64

	// Registry is the address of the AgentCardRegistry, 0x and 40 hex
	// digits. In mixed case it must have a valid EIP-55 checksum.
	Registry string

	// Endpoints are the JSON-RPC URLs of the nodes: https, or http to a
	// loopback address. A record counts only if every one of them returns
	// the same bytes for the same block, so one endpoint that lies, or that
	// is on another fork, makes resolution fail instead of deciding it. What
	// one endpoint can do is to offer an older block than the others, within
	// MaxBlockAge.
	//
	// There must be at least two, and they must be independent. NewResolver
	// refuses two URLs with the same host and port, which catches a mistake
	// and nothing more: whether two hosts belong to one operator only the
	// host of the core can know.
	Endpoints []string

	// SingleTrustedNode allows exactly one endpoint. It is for a node that
	// the operator runs, because that node alone then decides which agents
	// exist and which keys they have. Optional.
	SingleTrustedNode bool

	// Confirmations selects the block to read. Zero is the last block that
	// the nodes call finalized. Another value is the block that many blocks
	// behind the latest, for a network without finality. Such a block can
	// still be replaced by a reorganisation that is deeper.
	Confirmations uint64

	// MaxBlockAge bounds how far the block that is read may lie behind the
	// clock. It is also how long one endpoint can hide a revocation, by
	// offering an old block, so it should be little more than the usual age
	// of the block that is read. Finality on Ethereum takes 13 to 20 minutes;
	// with Confirmations a much lower value than the default is right.
	//
	// A clock that is behind adds its error to this time. ErrClock reports it
	// only when it is over the usual age of the block by a minute.
	MaxBlockAge time.Duration

	// Clock dates the observation. It must be the clock of the did.Policy
	// that evaluates the record.
	Clock clock.Clock

	// Fetch bounds each request to an endpoint. Its Timeout also bounds a
	// whole Resolve, which makes several requests one after the other.
	Fetch fetch.Options
}

// DefaultConfig returns a configuration that reads finalized blocks not older
// than 30 minutes, with the system clock and fetch.DefaultOptions.
func DefaultConfig(chainID uint64, registry string, endpoints ...string) Config {
	return Config{
		ChainID:     chainID,
		Registry:    registry,
		Endpoints:   endpoints,
		MaxBlockAge: defaultMaxBlockAge,
		Clock:       clock.System(),
		Fetch:       fetch.DefaultOptions(),
	}
}

func refuse(why string) error { return fmt.Errorf("%w: %s", ErrConfig, why) }

// registry returns the checked address of the registry.
func (c Config) registry() (common.Address, error) {
	digits, ok := strings.CutPrefix(c.Registry, "0x")
	raw, err := hex.DecodeString(digits)
	if !ok || err != nil || len(raw) != common.AddressLength {
		return common.Address{}, refuse("the registry is not an address")
	}
	a := common.BytesToAddress(raw)
	switch {
	case a == common.Address{}:
		return common.Address{}, refuse("the registry is the zero address")
	case digits != strings.ToLower(digits) && c.Registry != a.Hex():
		return common.Address{}, refuse("the registry address has a wrong checksum")
	case strings.EqualFold(c.Registry, supersededRegistry):
		return common.Address{}, refuse("the registry is the one deployed on 2025-11-03, which 0.9.0 does not trust")
	}
	return a, nil
}

// endpoints checks how many endpoints there are and that no two share an
// origin, and connects none of them.
func (c Config) endpoints() ([]*endpoint, error) {
	switch n := len(c.Endpoints); {
	case c.SingleTrustedNode && n != 1:
		return nil, refuse("SingleTrustedNode takes exactly one endpoint")
	case !c.SingleTrustedNode && n < 2:
		return nil, refuse("at least two independent endpoints are needed")
	}
	client, err := fetch.NewOperator(c.Fetch)
	if err != nil {
		return nil, refuse("the fetch options are not valid")
	}
	seen := make(map[string]bool, len(c.Endpoints))
	out := make([]*endpoint, 0, len(c.Endpoints))
	for i, raw := range c.Endpoints {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || client.CheckURL(u) != nil {
			return nil, refuse(fmt.Sprintf("endpoint %d is not an https URL, or http to a loopback address", i))
		}
		o := origin(u)
		if seen[o] {
			return nil, refuse(fmt.Sprintf("endpoint %d has the host and port of an earlier one", i))
		}
		seen[o] = true
		e, err := newEndpoint(i, raw, c.ChainID, &http.Client{Transport: client})
		if err != nil {
			return nil, refuse(fmt.Sprintf("endpoint %d cannot be used", i))
		}
		out = append(out, e)
	}
	return out, nil
}

// origin is the host and port of u. A trailing dot names the same host, and an
// IP address has several spellings.
func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.Unmap().String()
	}
	return host + "|" + port
}
