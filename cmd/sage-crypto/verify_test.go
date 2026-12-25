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
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	sagecrypto "github.com/sage-x-project/sage/pkg/agent/crypto"
	"github.com/sage-x-project/sage/pkg/agent/crypto/formats"
	"github.com/sage-x-project/sage/pkg/agent/crypto/keys"
)

// verifyWith runs the verify command on a JWK file and one message.
func verifyWith(t *testing.T, jwk, msg string, signature []byte) (err error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "key.jwk")
	require.NoError(t, os.WriteFile(file, []byte(jwk), 0600))
	oldKey, oldFormat, oldMessage, oldSignature := publicKeyFile, keyFormat, message, signatureB64
	t.Cleanup(func() { publicKeyFile, keyFormat, message, signatureB64 = oldKey, oldFormat, oldMessage, oldSignature })
	publicKeyFile, keyFormat, message = file, "jwk", msg
	signatureB64 = base64.StdEncoding.EncodeToString(signature)
	require.NotPanics(t, func() { err = runVerify(verifyCmd, nil) })
	return err
}

// A malformed key file makes the command fail instead of panicking (M9).
func TestVerifyRefusesMalformedJWK(t *testing.T) {
	kp, err := keys.GenerateEd25519KeyPair()
	require.NoError(t, err)
	public, err := formats.NewJWKExporter().ExportPublic(kp, sagecrypto.KeyFormatJWK)
	require.NoError(t, err)
	signature, err := kp.Sign([]byte("message"))
	require.NoError(t, err)
	require.NoError(t, verifyWith(t, string(public), "message", signature))

	for name, jwk := range map[string]string{
		"3-byte public key":              `{"kty":"OKP","crv":"Ed25519","x":"AQID"}`,
		"3-byte public key in a wrapper": `{"public_key":{"kty":"OKP","crv":"Ed25519","x":"AQID"}}`,
		"3-byte seed":                    `{"kty":"OKP","crv":"Ed25519","x":"AQID","d":"AQID"}`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.ErrorContains(t, verifyWith(t, jwk, "message", signature), "failed to import key")
		})
	}
}
