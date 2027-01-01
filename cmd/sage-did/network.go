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

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/internal/cli"
)

// networkFile is the file that --network names.
type networkFile struct {
	ChainID           uint64   `json:"chainId"`
	Registry          string   `json:"registry"`
	Endpoints         []string `json:"endpoints"`
	SingleTrustedNode bool     `json:"singleTrustedNode"`
	Confirmations     uint64   `json:"confirmations"`
	MaxBlockAge       string   `json:"maxBlockAge"`
}

const maxNetworkFileBytes = 64 << 10

// config reads the network file. A member that it does not know is an error,
// because a misspelled one would silently get its default.
func (t *tool) config() (ethereum.Config, error) {
	path := t.network
	if path == "" {
		home, err := cli.Home()
		if err != nil {
			return ethereum.Config{}, err
		}
		path = filepath.Join(home, "network.json")
	}
	// #nosec G304 - User-specified file path is intentional for CLI tool
	f, err := os.Open(path)
	if err != nil {
		return ethereum.Config{}, fmt.Errorf("network: %w", err)
	}
	defer func() { _ = f.Close() }()
	d := json.NewDecoder(io.LimitReader(f, maxNetworkFileBytes))
	d.DisallowUnknownFields()
	var n networkFile
	if err := d.Decode(&n); err != nil {
		// The text of this error quotes the name, which can be a URL that was
		// put into the wrong place.
		if strings.HasPrefix(err.Error(), "json: unknown field") {
			err = errors.New("a member is not one of chainId, registry, endpoints, singleTrustedNode, confirmations and maxBlockAge")
		}
		return ethereum.Config{}, fmt.Errorf("network: %s: %w", path, err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return ethereum.Config{}, fmt.Errorf("network: %s: more than one JSON value", path)
	}
	c := ethereum.DefaultConfig(n.ChainID, n.Registry, n.Endpoints...)
	c.SingleTrustedNode, c.Confirmations = n.SingleTrustedNode, n.Confirmations
	if n.MaxBlockAge != "" {
		if c.MaxBlockAge, err = time.ParseDuration(n.MaxBlockAge); err != nil {
			return ethereum.Config{}, fmt.Errorf("network: %s: maxBlockAge is not a duration such as \"30m\"", path)
		}
	}
	return c, nil
}

const weiDigits = 18

// parseEther returns the wei in an amount such as "0.05".
func parseEther(s string) (*big.Int, error) {
	whole, fraction, _ := strings.Cut(s, ".")
	if len(fraction) > weiDigits || strings.Trim(whole+fraction, "0123456789") != "" || whole == "" {
		return nil, fmt.Errorf("amount %q: use ether with at most 18 decimal places, such as 0.05", s)
	}
	wei, ok := new(big.Int).SetString(whole+fraction+strings.Repeat("0", weiDigits-len(fraction)), 10)
	if !ok {
		return nil, fmt.Errorf("amount %q is not a number", s)
	}
	return wei, nil
}

// formatEther is the inverse of parseEther.
func formatEther(wei *big.Int) string {
	digits := fmt.Sprintf("%0*s", weiDigits+1, wei.String())
	i := len(digits) - weiDigits
	if fraction := strings.TrimRight(digits[i:], "0"); fraction != "" {
		return digits[:i] + "." + fraction
	}
	return digits[:i]
}
