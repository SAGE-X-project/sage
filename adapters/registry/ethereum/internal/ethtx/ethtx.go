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

// Package ethtx signs Ethereum transactions with a crypto.Signer, so that the
// key of the account stays in the key store of the host.
package ethtx

import (
	"context"
	"errors"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"

	"github.com/sage-x-project/sage/core/crypto"
)

// ErrTransaction is returned for a transaction that is not an EIP-1559
// transaction of the given chain.
var ErrTransaction = errors.New("ethereum: not an EIP-1559 transaction of this chain")

// ErrSigner is returned for a signer without a secp256k1 key, and for one
// whose signature is not a signature by its key over the transaction.
var ErrSigner = errors.New("ethereum: the signer did not sign the transaction")

// Address returns the account of s.
func Address(s crypto.Signer) (common.Address, error) {
	if s == nil {
		return common.Address{}, ErrSigner
	}
	a, err := crypto.EthereumAddress(s.Public())
	if err != nil {
		return common.Address{}, ErrSigner
	}
	return common.HexToAddress(a), nil
}

// Sign returns tx signed by s for the chain chainID. A transaction that names
// no chain, as the contract bindings make it, becomes one of that chain; one
// that names another chain is refused. The signer gets the whole signing
// payload, not a digest, so a key store can check what it sends.
func Sign(ctx context.Context, s crypto.Signer, chainID uint64, tx *types.Transaction) (*types.Transaction, error) {
	from, err := Address(s)
	if err != nil {
		return nil, err
	}
	chain := new(big.Int).SetUint64(chainID)
	if tx == nil || chainID == 0 || (tx.ChainId().Sign() != 0 && tx.ChainId().Cmp(chain) != 0) {
		return nil, ErrTransaction
	}
	body, err := rlp.EncodeToBytes([]any{
		chain, tx.Nonce(), tx.GasTipCap(), tx.GasFeeCap(), tx.Gas(), tx.To(), tx.Value(), tx.Data(), tx.AccessList(),
	})
	if err != nil {
		return nil, ErrTransaction
	}
	// Only an EIP-1559 transaction has the hash of this payload.
	payload := append([]byte{types.DynamicFeeTxType}, body...)
	scheme := types.NewLondonSigner(chain)
	if gethcrypto.Keccak256Hash(payload) != scheme.Hash(tx) {
		return nil, ErrTransaction
	}
	sig, err := s.Sign(ctx, crypto.PurposeRegistryTx, payload)
	if err != nil {
		return nil, err
	}
	signed, err := tx.WithSignature(scheme, sig.Bytes())
	if err != nil {
		return nil, ErrSigner
	}
	if sender, err := types.Sender(scheme, signed); err != nil || sender != from {
		return nil, ErrSigner
	}
	return signed, nil
}
