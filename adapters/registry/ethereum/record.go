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
	"context"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"

	"github.com/sage-x-project/sage/adapters/registry/ethereum/internal/agentcardregistry"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/jcs"
)

// ErrRecord is returned for a registry entry that is not a valid record of the
// agent, or that is over a limit of 06-did-sage.md §3 (E06-14).
var ErrRecord = errors.New("ethereum: invalid registry record")

// maxKeyBytes bounds a key and a proof. The longest valid ones are the 65 bytes
// of secp256k1; which lengths are right for a key type is for did.Evaluate.
const maxKeyBytes = 128

func invalid(why string) error { return fmt.Errorf("%w: %s", ErrRecord, why) }

// record reads the entry of d and every key it lists. All calls use the block
// in opts. One key that cannot be read fails the whole record: without it the
// verifier would select another key than the registry order says.
func (r *Resolver) record(opts *bind.CallOpts, d did.DID) (did.Record, error) {
	agent, err := r.registry.GetAgentByDID(opts, d.String())
	if err != nil {
		return did.Record{}, callError(opts.Context, err)
	}
	// The registry returns an empty entry for a DID it does not know.
	if agent.Owner == (common.Address{}) {
		return did.Record{}, ErrNotFound
	}
	rec, err := r.convert(agent, d)
	if err != nil {
		return did.Record{}, err
	}
	rec.Keys, err = parallel(opts.Context, len(agent.KeyHashes), func(ctx context.Context, i int) (did.Key, error) {
		k, err := r.registry.GetKey(&bind.CallOpts{Context: ctx, BlockHash: opts.BlockHash}, agent.KeyHashes[i])
		if err != nil {
			return did.Key{}, callError(ctx, err)
		}
		return convertKey(k)
	})
	if err != nil {
		return did.Record{}, err
	}
	return rec, nil
}

// callError returns err if it comes from the quorum, and the cause if ctx
// ended. The other errors of the bindings are about the answer that the
// endpoints agree on, and the text of a decoding error can quote it.
func callError(ctx context.Context, err error) error {
	var failed *endpointError
	switch {
	case errors.As(err, &failed), errors.Is(err, ErrDisagreement), errors.Is(err, ErrNetwork):
		return err
	case ctx.Err() != nil:
		return context.Cause(ctx)
	case errors.Is(err, bind.ErrNoCode):
		return fmt.Errorf("%w: %w", ErrNetwork, err)
	}
	return invalid("the answer cannot be decoded")
}

// convert checks everything but the keys, whose number it bounds before they
// are read.
func (r *Resolver) convert(a agentcardregistry.AgentCardStorageAgentMetadata, d did.DID) (did.Record, error) {
	stored, err := did.Parse(a.Did)
	if err != nil || a.Did != d.String() {
		return did.Record{}, invalid("the stored DID is not the one asked for")
	}
	if a.ChainId == nil || !a.ChainId.IsUint64() || a.ChainId.Uint64() != r.chainID {
		return did.Record{}, invalid("registered on another chain")
	}
	if len(a.KemPublicKey) > maxKeyBytes {
		return did.Record{}, invalid(overLimit)
	}
	if why := memberFault(a.Name, a.Description, a.Endpoint, a.Capabilities, len(a.KeyHashes)); why != "" {
		return did.Record{}, invalid(why)
	}
	var capabilities []byte
	if a.Capabilities != "" {
		capabilities = []byte(a.Capabilities)
	}
	created, ok1 := chainTime(a.RegisteredAt)
	updated, ok2 := chainTime(a.UpdatedAt)
	if !ok1 || !ok2 {
		return did.Record{}, invalid("a timestamp is out of range")
	}
	return did.Record{
		DID:          stored,
		Name:         a.Name,
		Description:  a.Description,
		Endpoint:     a.Endpoint,
		Capabilities: capabilities,
		Owner:        a.Owner.Hex(),
		IsActive:     a.Active,
		PublicKEMKey: a.KemPublicKey,
		CreatedAt:    created,
		UpdatedAt:    updated,
	}, nil
}

const overLimit = "a member is over its limit"

// memberFault says what is wrong with the members that the owner of an agent
// chooses freely, or returns "". A resolved record and a registration have the
// same limits (E06-14).
//
// The strict parser refuses capabilities that two readers could read
// differently, such as a repeated name. The object is free-form and no
// signature covers it, so numbers are allowed and only its size limits the
// entries; the depth is the most that the parser takes.
func memberFault(name, description, endpoint, capabilities string, keys int) string {
	switch {
	case len(name) > did.MaxNameBytes,
		len(description) > did.MaxDescriptionBytes,
		len(endpoint) > did.MaxEndpointBytes,
		len(capabilities) > did.MaxCapabilitiesBytes,
		keys > did.MaxKeys:
		return overLimit
	case capabilities == "":
		return ""
	}
	v, err := jcs.Parse([]byte(capabilities), jcs.Limits{
		MaxBytes: did.MaxCapabilitiesBytes, MaxDepth: jcs.HardMaxDepth, MaxEntries: did.MaxCapabilitiesBytes, Numbers: true,
	})
	if err != nil || v.Kind() != jcs.KindObject {
		return "the capabilities are not a JSON object"
	}
	return ""
}

func convertKey(k agentcardregistry.AgentCardStorageAgentKey) (did.Key, error) {
	// The registry returns an empty entry for a hash it does not know.
	if len(k.KeyData) == 0 {
		return did.Key{}, invalid("a listed key has no entry")
	}
	if len(k.KeyData) > maxKeyBytes || len(k.Signature) > maxKeyBytes {
		return did.Key{}, invalid("a listed key is over its limit")
	}
	switch t := did.KeyType(k.KeyType); t {
	case did.KeyTypeECDSA, did.KeyTypeEd25519, did.KeyTypeX25519:
	default:
		return did.Key{}, invalid("a listed key has an unknown type")
	}
	created, ok := chainTime(k.RegisteredAt)
	if !ok {
		return did.Key{}, invalid("a timestamp is out of range")
	}
	return did.Key{
		Type:      did.KeyType(k.KeyType),
		KeyData:   k.KeyData,
		Signature: k.Signature,
		Verified:  k.Verified,
		CreatedAt: created,
	}, nil
}

func chainTime(t *big.Int) (time.Time, bool) {
	if t == nil || !t.IsUint64() {
		return time.Time{}, false
	}
	return unixTime(t.Uint64())
}

// maxUnix is the last second of the year 9999, the last one that RFC 3339 can
// write.
const maxUnix = 253402300799

func unixTime(seconds uint64) (time.Time, bool) {
	if seconds > maxUnix {
		return time.Time{}, false
	}
	return time.Unix(int64(seconds), 0), true
}
