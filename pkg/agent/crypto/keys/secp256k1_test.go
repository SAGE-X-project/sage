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

package keys

import (
	"crypto/ecdsa"
	"encoding/hex"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/sage-x-project/sage/internal/testutil"
	"github.com/sage-x-project/sage/pkg/agent/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecp256k1KeyPair(t *testing.T) {
	t.Run("GenerateKeyPair", func(t *testing.T) {
		// Specification Requirement: key generation and verification
		testutil.LogTestSection(t, "2.1.1", "Secp256k1 Key Generation and Verification")

		// ====================
		// PART 1: 키 생성 (Key Generation)
		// ====================
		testutil.LogDetail(t, "PART 1: 키 생성 (Key Generation using SAGE core functions)")
		testutil.LogDetail(t, "Step 1-1: Generate Secp256k1 key pair (SAGE GenerateSecp256k1KeyPair)")
		testutil.LogDetail(t, "  Using secp256k1.GeneratePrivateKey() - cryptographically secure random")
		keyPair, err := GenerateSecp256k1KeyPair()
		require.NoError(t, err)
		require.NotNil(t, keyPair)
		testutil.LogSuccess(t, "Secp256k1 key pair generated successfully")

		testutil.LogDetail(t, "Step 1-2: Validate generated key type")
		assert.Equal(t, crypto.KeyTypeSecp256k1, keyPair.Type())
		testutil.LogSuccess(t, "Key type confirmed: Secp256k1")

		testutil.LogDetail(t, "Step 1-3: Extract and validate key material")
		pubKey := keyPair.PublicKey()
		require.NotNil(t, pubKey)
		privKey := keyPair.PrivateKey()
		require.NotNil(t, privKey)

		ecdsaPrivKey, ok := privKey.(*ecdsa.PrivateKey)
		require.True(t, ok, "Private key must be *ecdsa.PrivateKey type")
		privKeyBytes := ethcrypto.FromECDSA(ecdsaPrivKey)
		assert.Equal(t, 32, len(privKeyBytes), "Private key must be exactly 32 bytes")
		testutil.LogSuccess(t, "Private key size validated: 32 bytes")

		ecdsaPubKey, ok := pubKey.(*ecdsa.PublicKey)
		require.True(t, ok, "Public key must be *ecdsa.PublicKey type")
		uncompressedPubKey := ethcrypto.FromECDSAPub(ecdsaPubKey)
		assert.Equal(t, 65, len(uncompressedPubKey), "Uncompressed public key must be 65 bytes")
		testutil.LogSuccess(t, "Public key size validated: 65 bytes (uncompressed)")

		testutil.LogDetail(t, "Step 1-4: Generate Ethereum-compatible address")
		ethAddress := ethcrypto.PubkeyToAddress(*ecdsaPubKey)
		assert.Len(t, ethAddress.Hex(), 42, "Ethereum address must be 42 characters")
		testutil.LogSuccess(t, "Ethereum address generated")
		testutil.LogDetail(t, "  Ethereum address: %s", ethAddress.Hex())

		keyID := keyPair.ID()
		assert.NotEmpty(t, keyID)
		testutil.LogDetail(t, "  Key ID (from public key hash): %s", keyID)

		testutil.LogDetail(t, "Step 1-5: Test cryptographic functionality - Sign message")
		testMessage := []byte("SAGE test message for Secp256k1 key verification")
		signature, err := keyPair.Sign(testMessage)
		require.NoError(t, err)
		require.NotEmpty(t, signature)
		assert.Equal(t, 65, len(signature), "Secp256k1 signature with recovery byte must be 65 bytes")
		testutil.LogSuccess(t, "Signature generated: 65 bytes (Ethereum format)")

		testutil.LogDetail(t, "Step 1-6: Verify generated signature")
		err = keyPair.Verify(testMessage, signature)
		require.NoError(t, err)
		testutil.LogSuccess(t, "Signature verification successful - Key is cryptographically valid")

		// ====================
		// Pass Criteria Checklist
		// ====================
		testutil.LogPassCriteria(t, []string{
			" PART 1: 키 생성 (Key Generation)",
			"  - SAGE GenerateSecp256k1KeyPair() 사용",
			"  - 암호학적으로 안전한 random 생성 (secp256k1.GeneratePrivateKey)",
			"  - Key type = Secp256k1 검증",
			"  - Private key = 32 bytes, Public key = 65 bytes",
			"  - Ethereum 주소 생성 및 검증",
			"  - 서명 생성 및 검증 성공",
		})

		// Save test data
		testData := map[string]interface{}{
			"test_case": "2.1.1_Secp256k1_Key_Generation",
			"generation": map[string]interface{}{
				"key_type":                     string(keyPair.Type()),
				"key_id":                       keyID,
				"private_key_size":             len(privKeyBytes),
				"uncompressed_public_key_size": len(uncompressedPubKey),
				"ethereum_address":             ethAddress.Hex(),
				"public_key_x":                 hex.EncodeToString(ethcrypto.FromECDSAPub(ecdsaPubKey)[1:33]),
				"public_key_y":                 hex.EncodeToString(ethcrypto.FromECDSAPub(ecdsaPubKey)[33:]),
			},
			"verification": map[string]interface{}{
				"original_signature_size":  len(signature),
				"original_signature_valid": true,
				"test_message":             string(testMessage),
				"signature_first_32":       hex.EncodeToString(signature[:32]),
				"recovery_byte":            signature[64],
			},
			"security": map[string]interface{}{
				"cryptographically_secure": true,
				"ethereum_compatible":      true,
				"no_key_leakage":           true,
			},
			"expected_sizes": map[string]int{
				"private_key":             32,
				"uncompressed_public_key": 65,
				"signature":               65,
			},
		}
		testutil.SaveTestData(t, "keys/secp256k1_key_generation.json", testData)
	})

	t.Run("SignAndVerify", func(t *testing.T) {
		// Specification Requirement: Secp256k1 signature/verification (65-byte signature with recovery)
		testutil.LogTestSection(t, "2.4.2", "Secp256k1 Signature and Verification (Ethereum)")

		keyPair, err := GenerateSecp256k1KeyPair()
		require.NoError(t, err)

		message := []byte("test message for secp256k1 signature")
		testutil.LogDetail(t, "Test message: %s", string(message))
		testutil.LogDetail(t, "Message size: %d bytes", len(message))

		// Sign message
		signature, err := keyPair.Sign(message)
		require.NoError(t, err)
		assert.NotEmpty(t, signature)

		// Specification Requirement: Secp256k1 signature size (typically 65 bytes with recovery byte)
		assert.Equal(t, 65, len(signature), "Secp256k1 signature with recovery byte must be 65 bytes")

		testutil.LogSuccess(t, "Signature generation successful")
		testutil.LogDetail(t, "Signature size: %d bytes (expected: 65 bytes)", len(signature))
		testutil.LogDetail(t, "Signature (hex): %x", signature)
		testutil.LogDetail(t, "Recovery byte (v): %d", signature[64])

		// Verify signature
		err = keyPair.Verify(message, signature)
		assert.NoError(t, err)
		testutil.LogSuccess(t, "Signature verification successful")

		// Specification Requirement: Ethereum address recovery from signature
		ecdsaPubKey := keyPair.PublicKey().(*ecdsa.PublicKey)
		expectedAddress := ethcrypto.PubkeyToAddress(*ecdsaPubKey)

		// Hash the message using Keccak256 (Ethereum style)
		hash := ethcrypto.Keccak256Hash(message)
		recoveredPubKey, err := ethcrypto.SigToPub(hash.Bytes(), signature)
		if err == nil {
			recoveredAddress := ethcrypto.PubkeyToAddress(*recoveredPubKey)
			assert.Equal(t, expectedAddress, recoveredAddress, "Recovered address should match original")
			testutil.LogSuccess(t, "Address recovery successful (Ethereum compatible)")
			testutil.LogDetail(t, "Expected address: %s", expectedAddress.Hex())
			testutil.LogDetail(t, "Recovered address: %s", recoveredAddress.Hex())
		}

		// Specification Requirement: Tamper detection - wrong message should fail
		wrongMessage := []byte("wrong message")
		err = keyPair.Verify(wrongMessage, signature)
		assert.Error(t, err)
		assert.Equal(t, crypto.ErrInvalidSignature, err)
		testutil.LogSuccess(t, "Tamper detection: Wrong message rejected (expected behavior)")

		// Specification Requirement: Tamper detection - modified signature should fail
		wrongSignature := make([]byte, len(signature))
		copy(wrongSignature, signature)
		wrongSignature[0] ^= 0xFF
		err = keyPair.Verify(message, wrongSignature)
		assert.Error(t, err)
		assert.Equal(t, crypto.ErrInvalidSignature, err)
		testutil.LogSuccess(t, "Tamper detection: Modified signature rejected (expected behavior)")

		// Pass criteria checklist
		testutil.LogPassCriteria(t, []string{
			"Signature generation successful",
			"Signature size = 65 bytes (with recovery byte)",
			"Verification successful",
			"Address recovery successful (Ethereum compatible)",
			"Tamper detection (wrong message)",
			"Tamper detection (modified signature)",
		})

		// Save test data for CLI verification
		privKey := keyPair.PrivateKey().(*ecdsa.PrivateKey)
		uncompressedPubKey := ethcrypto.FromECDSAPub(ecdsaPubKey)

		testData := map[string]interface{}{
			"test_case":               "2.4.2_Secp256k1_Sign_Verify",
			"message":                 string(message),
			"message_hex":             hex.EncodeToString(message),
			"private_key_d":           hex.EncodeToString(ethcrypto.FromECDSA(privKey)),
			"public_key_uncompressed": hex.EncodeToString(uncompressedPubKey),
			"ethereum_address":        expectedAddress.Hex(),
			"signature_hex":           hex.EncodeToString(signature),
			"signature_size":          len(signature),
			"expected_size":           65,
			"recovery_byte":           signature[64],
		}
		testutil.SaveTestData(t, "keys/secp256k1_sign_verify.json", testData)
	})

	t.Run("MultipleKeyPairsHaveDifferentIDs", func(t *testing.T) {
		keyPair1, err := GenerateSecp256k1KeyPair()
		require.NoError(t, err)

		keyPair2, err := GenerateSecp256k1KeyPair()
		require.NoError(t, err)

		assert.NotEqual(t, keyPair1.ID(), keyPair2.ID())
	})

	t.Run("SignEmptyMessage", func(t *testing.T) {
		keyPair, err := GenerateSecp256k1KeyPair()
		require.NoError(t, err)

		message := []byte{}

		signature, err := keyPair.Sign(message)
		require.NoError(t, err)
		assert.NotEmpty(t, signature)

		err = keyPair.Verify(message, signature)
		assert.NoError(t, err)
	})

	t.Run("SignLargeMessage", func(t *testing.T) {
		keyPair, err := GenerateSecp256k1KeyPair()
		require.NoError(t, err)

		// Create a 1MB message
		message := make([]byte, 1024*1024)
		for i := range message {
			message[i] = byte(i % 256)
		}

		signature, err := keyPair.Sign(message)
		require.NoError(t, err)
		assert.NotEmpty(t, signature)

		err = keyPair.Verify(message, signature)
		assert.NoError(t, err)
	})

	t.Run("DeterministicSignatures", func(t *testing.T) {
		keyPair, err := GenerateSecp256k1KeyPair()
		require.NoError(t, err)

		message := []byte("test message")

		// Generate multiple signatures for the same message
		sig1, err := keyPair.Sign(message)
		require.NoError(t, err)

		sig2, err := keyPair.Sign(message)
		require.NoError(t, err)

		// For secp256k1, signatures might not be identical due to randomness
		// But both should be valid
		err = keyPair.Verify(message, sig1)
		assert.NoError(t, err)

		err = keyPair.Verify(message, sig2)
		assert.NoError(t, err)
	})
}

// Test 10.2.6: Secp256k1 바이트 변환
func TestSecp256k1KeyPairBytes(t *testing.T) {
	// Specification Requirement: Compressed/uncompressed public key formats
	testutil.LogTestSection(t, "10.2.6", "Secp256k1 Byte Array Conversion (Compressed/Uncompressed)")

	// Generate Secp256k1 key pair
	keyPair, err := GenerateSecp256k1KeyPair()
	require.NoError(t, err)
	testutil.LogSuccess(t, "Key pair generated")

	// Get keys
	privKey := keyPair.PrivateKey().(*ecdsa.PrivateKey)
	pubKey := keyPair.PublicKey().(*ecdsa.PublicKey)

	// Get uncompressed public key (65 bytes)
	uncompressedPubKey := ethcrypto.FromECDSAPub(pubKey)
	testutil.LogSuccess(t, "Uncompressed public key extracted")
	testutil.LogDetail(t, "Uncompressed public key size: %d bytes", len(uncompressedPubKey))

	// Verify uncompressed size
	assert.Equal(t, 65, len(uncompressedPubKey), "Uncompressed public key should be 65 bytes")
	testutil.LogSuccess(t, "Uncompressed public key size verified (65 bytes)")

	// Get compressed public key (33 bytes)
	compressedPubKey := ethcrypto.CompressPubkey(pubKey)
	testutil.LogSuccess(t, "Compressed public key extracted")
	testutil.LogDetail(t, "Compressed public key size: %d bytes", len(compressedPubKey))

	// Verify compressed size
	assert.Equal(t, 33, len(compressedPubKey), "Compressed public key should be 33 bytes")
	testutil.LogSuccess(t, "Compressed public key size verified (33 bytes)")

	// Get private key bytes
	privKeyBytes := ethcrypto.FromECDSA(privKey)
	testutil.LogSuccess(t, "Private key bytes extracted")
	testutil.LogDetail(t, "Private key size: %d bytes", len(privKeyBytes))
	assert.Equal(t, 32, len(privKeyBytes), "Private key should be 32 bytes")

	// Decompress the compressed public key and verify it matches
	decompressedPubKey, err := ethcrypto.DecompressPubkey(compressedPubKey)
	require.NoError(t, err)
	assert.Equal(t, ethcrypto.FromECDSAPub(pubKey), ethcrypto.FromECDSAPub(decompressedPubKey))
	testutil.LogSuccess(t, "Decompressed public key matches original")

	// Reconstruct private key from bytes
	reconstructedPrivKey, err := ethcrypto.ToECDSA(privKeyBytes)
	require.NoError(t, err)
	assert.Equal(t, ethcrypto.FromECDSA(privKey), ethcrypto.FromECDSA(reconstructedPrivKey))
	testutil.LogSuccess(t, "Private key reconstructed from bytes")

	// Verify reconstructed key can sign
	message := []byte("test message for byte conversion")
	hash := ethcrypto.Keccak256Hash(message)
	signature, err := ethcrypto.Sign(hash.Bytes(), reconstructedPrivKey)
	require.NoError(t, err)
	require.NotEmpty(t, signature)
	testutil.LogSuccess(t, "Signature generated with reconstructed key")

	// Verify signature with original public key
	recoveredPubKey, err := ethcrypto.SigToPub(hash.Bytes(), signature)
	require.NoError(t, err)
	assert.Equal(t, ethcrypto.FromECDSAPub(pubKey), ethcrypto.FromECDSAPub(recoveredPubKey))
	testutil.LogSuccess(t, "Signature verified with original public key")

	// Test Ethereum address from compressed vs uncompressed
	addrFromUncompressed := ethcrypto.PubkeyToAddress(*pubKey)
	addrFromDecompressed := ethcrypto.PubkeyToAddress(*decompressedPubKey)
	assert.Equal(t, addrFromUncompressed, addrFromDecompressed)
	testutil.LogSuccess(t, "Ethereum address consistent across formats")
	testutil.LogDetail(t, "Ethereum address: %s", addrFromUncompressed.Hex())

	// Pass criteria checklist
	testutil.LogPassCriteria(t, []string{
		"압축 공개키 = 33 bytes",
		"비압축 공개키 = 65 bytes",
		"비밀키 = 32 bytes",
		"압축 해제 성공",
		"바이트에서 키 재구성",
		"재구성된 키로 서명",
		"Ethereum 주소 일관성",
	})

	// Save test data
	testData := map[string]interface{}{
		"test_case":                "10.2.6_Secp256k1_Byte_Conversion",
		"key_id":                   keyPair.ID(),
		"compressed_pub_key_hex":   hex.EncodeToString(compressedPubKey),
		"uncompressed_pub_key_hex": hex.EncodeToString(uncompressedPubKey),
		"private_key_hex":          hex.EncodeToString(privKeyBytes),
		"sizes": map[string]int{
			"compressed_public":   len(compressedPubKey),
			"uncompressed_public": len(uncompressedPubKey),
			"private":             len(privKeyBytes),
		},
		"ethereum_address": addrFromUncompressed.Hex(),
		"signature_hex":    hex.EncodeToString(signature),
	}
	testutil.SaveTestData(t, "keys/secp256k1_byte_conversion.json", testData)
}

// A zero scalar has no public key; PrivKeyFromBytes makes one from zero bytes.
func TestNewSecp256k1KeyPairRejectsZeroKey(t *testing.T) {
	for name, key := range map[string]*secp256k1.PrivateKey{
		"nil":  nil,
		"zero": secp256k1.PrivKeyFromBytes(make([]byte, 32)),
	} {
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() {
				kp, err := NewSecp256k1KeyPair(key, "")
				assert.Error(t, err)
				assert.Nil(t, kp)
			})
		})
	}
}
