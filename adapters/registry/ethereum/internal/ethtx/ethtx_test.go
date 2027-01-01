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

package ethtx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/secret"
)

var seed = sha256.Sum256([]byte("sage/adapters/registry/ethereum/ethtx"))

func newSigner(t *testing.T, mk func(secret.Bytes) (crypto.Signer, error)) crypto.Signer {
	t.Helper()
	s, err := mk(secret.From(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func dynamicFee(chain int64, to *common.Address) *types.Transaction {
	return types.NewTx(&types.DynamicFeeTx{
		ChainID: big.NewInt(chain), Nonce: 7, GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(2e9), Gas: 21000,
		To: to, Value: big.NewInt(5), Data: []byte{1, 2, 3},
		AccessList: types.AccessList{{Address: common.Address{4}, StorageKeys: []common.Hash{{5}}}},
	})
}

// The result is the transaction that go-ethereum makes with the same key.
func TestSign(t *testing.T) {
	key, err := gethcrypto.ToECDSA(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	s := newSigner(t, crypto.NewSecp256k1Signer)
	if a, err := Address(s); err != nil || a != gethcrypto.PubkeyToAddress(key.PublicKey) {
		t.Fatalf("address %v, %v", a, err)
	}
	for name, tx := range map[string]*types.Transaction{
		"call":              dynamicFee(31337, &common.Address{9}),
		"contract creation": dynamicFee(31337, nil),
		"no chain named":    dynamicFee(0, &common.Address{9}),
	} {
		got, err := Sign(context.Background(), s, 31337, tx)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want, err := types.SignTx(tx, types.NewLondonSigner(big.NewInt(31337)), key)
		if err != nil {
			t.Fatal(err)
		}
		a, errA := got.MarshalBinary()
		b, errB := want.MarshalBinary()
		if errA != nil || errB != nil || !bytes.Equal(a, b) || got.ChainId().Int64() != 31337 {
			t.Errorf("%s: another transaction than go-ethereum makes", name)
		}
	}
}

// liar claims the key of one signer and signs with another.
type liar struct{ claims, signs crypto.Signer }

func (l liar) Public() crypto.PublicKey { return l.claims.Public() }

func (l liar) Sign(ctx context.Context, p crypto.Purpose, msg []byte) (crypto.Signature, error) {
	return l.signs.Sign(ctx, p, msg)
}

// recorder keeps what it was asked to sign and refuses it.
type recorder struct {
	crypto.Signer
	purpose crypto.Purpose
	msg     []byte
}

var errRefused = errors.New("refused by policy")

func (r *recorder) Sign(_ context.Context, p crypto.Purpose, msg []byte) (crypto.Signature, error) {
	r.purpose, r.msg = p, msg
	return crypto.Signature{}, errRefused
}

func TestSignRefuses(t *testing.T) {
	k1, ed := newSigner(t, crypto.NewSecp256k1Signer), newSigner(t, crypto.NewEd25519Signer)
	other, err := crypto.NewSecp256k1Signer(secret.From(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	good := dynamicFee(31337, &common.Address{9})
	legacy := types.NewTx(&types.LegacyTx{Gas: 21000, GasPrice: big.NewInt(1)})
	for _, tt := range []struct {
		name   string
		signer crypto.Signer
		chain  uint64
		tx     *types.Transaction
		want   error
	}{
		{"no signer", nil, 31337, good, ErrSigner},
		{"Ed25519 key", ed, 31337, good, ErrSigner},
		{"another key signs", liar{k1, other}, 31337, good, ErrSigner},
		{"no transaction", k1, 31337, nil, ErrTransaction},
		{"legacy transaction", k1, 31337, legacy, ErrTransaction},
		{"EIP-2930 transaction", k1, 31337, types.NewTx(&types.AccessListTx{ChainID: big.NewInt(31337), Gas: 21000, GasPrice: big.NewInt(1)}), ErrTransaction},
		{"another chain", k1, 1, good, ErrTransaction},
		{"no chain", k1, 0, dynamicFee(0, nil), ErrTransaction},
	} {
		if tx, err := Sign(context.Background(), tt.signer, tt.chain, tt.tx); !errors.Is(err, tt.want) || tx != nil {
			t.Errorf("%s: %v, %v", tt.name, tx, err)
		}
	}
	r := &recorder{Signer: k1}
	if _, err := Sign(context.Background(), r, 31337, good); !errors.Is(err, errRefused) {
		t.Errorf("the refusal of the key store is lost: %v", err)
	}
	if r.purpose != crypto.PurposeRegistryTx || gethcrypto.Keccak256Hash(r.msg) != types.NewLondonSigner(big.NewInt(31337)).Hash(good) {
		t.Errorf("the key store saw purpose %v and another payload", r.purpose)
	}
}
