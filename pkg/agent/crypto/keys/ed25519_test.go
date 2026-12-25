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
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/internal/testutil"
	"github.com/sage-x-project/sage/pkg/agent/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEd25519KeyPair(t *testing.T) {
	t.Run("GenerateKeyPair", func(t *testing.T) {
		// Specification Requirement: key generation and verification
		testutil.LogTestSection(t, "2.1.2", "Ed25519 Key Generation and Verification")

		// ====================
		// PART 1: 키 생성 (Key Generation)
		// ====================
		testutil.LogDetail(t, "PART 1: 키 생성 (Key Generation using SAGE core functions)")
		testutil.LogDetail(t, "Step 1-1: Generate Ed25519 key pair (SAGE GenerateEd25519KeyPair)")
		testutil.LogDetail(t, "  Using crypto/ed25519.GenerateKey() - cryptographically secure random")
		keyPair, err := GenerateEd25519KeyPair()
		require.NoError(t, err)
		require.NotNil(t, keyPair)
		testutil.LogSuccess(t, "Ed25519 key pair generated successfully")

		testutil.LogDetail(t, "Step 1-2: Validate generated key type")
		assert.Equal(t, crypto.KeyTypeEd25519, keyPair.Type())
		testutil.LogSuccess(t, "Key type confirmed: Ed25519")

		testutil.LogDetail(t, "Step 1-3: Extract and validate key material")
		pubKey := keyPair.PublicKey()
		require.NotNil(t, pubKey)
		privKey := keyPair.PrivateKey()
		require.NotNil(t, privKey)

		pubKeyBytes, ok := pubKey.(ed25519.PublicKey)
		require.True(t, ok, "Public key must be ed25519.PublicKey type")
		assert.Equal(t, 32, len(pubKeyBytes), "Public key must be exactly 32 bytes")
		testutil.LogSuccess(t, "Public key size validated: 32 bytes")

		privKeyBytes, ok := privKey.(ed25519.PrivateKey)
		require.True(t, ok, "Private key must be ed25519.PrivateKey type")
		assert.Equal(t, 64, len(privKeyBytes), "Private key must be exactly 64 bytes")
		testutil.LogSuccess(t, "Private key size validated: 64 bytes")
		testutil.LogDetail(t, "  Public key (hex): %x", pubKeyBytes)

		keyID := keyPair.ID()
		assert.NotEmpty(t, keyID)
		testutil.LogDetail(t, "  Key ID (from public key hash): %s", keyID)

		testutil.LogDetail(t, "Step 1-4: Test cryptographic functionality - Sign message")
		testMessage := []byte("SAGE test message for Ed25519 key verification")
		signature, err := keyPair.Sign(testMessage)
		require.NoError(t, err)
		require.NotEmpty(t, signature)
		assert.Equal(t, 64, len(signature), "Ed25519 signature must be 64 bytes")
		testutil.LogSuccess(t, "Signature generated: 64 bytes (Ed25519 format)")

		testutil.LogDetail(t, "Step 1-5: Verify generated signature")
		err = keyPair.Verify(testMessage, signature)
		require.NoError(t, err)
		testutil.LogSuccess(t, "Signature verification successful - Key is cryptographically valid")

		// ====================
		// Pass Criteria Checklist
		// ====================
		testutil.LogPassCriteria(t, []string{
			" PART 1: 키 생성 (Key Generation)",
			"  - SAGE GenerateEd25519KeyPair() 사용",
			"  - 암호학적으로 안전한 random 생성 (crypto/ed25519.GenerateKey)",
			"  - Key type = Ed25519 검증",
			"  - Public key = 32 bytes, Private key = 64 bytes",
			"  - 서명 생성 및 검증 성공",
		})

		// Save test data
		testData := map[string]interface{}{
			"test_case": "2.1.2_Ed25519_Key_Generation",
			"generation": map[string]interface{}{
				"key_type":         string(keyPair.Type()),
				"key_id":           keyID,
				"public_key_hex":   hex.EncodeToString(pubKeyBytes),
				"public_key_size":  len(pubKeyBytes),
				"private_key_size": len(privKeyBytes),
			},
			"verification": map[string]interface{}{
				"original_signature_size":  len(signature),
				"original_signature_valid": true,
				"test_message":             string(testMessage),
			},
			"security": map[string]interface{}{
				"cryptographically_secure": true,
				"no_key_leakage":           true,
			},
			"expected_sizes": map[string]int{
				"public_key":  32,
				"private_key": 64,
				"signature":   64,
			},
		}
		testutil.SaveTestData(t, "keys/ed25519_key_generation.json", testData)
	})

	t.Run("SignAndVerify", func(t *testing.T) {
		// Specification Requirement: Ed25519 signature/verification (64-byte signature)
		testutil.LogTestSection(t, "2.4.1", "Ed25519 Signature and Verification")

		keyPair, err := GenerateEd25519KeyPair()
		require.NoError(t, err)

		message := []byte("test message for ed25519 signature")
		testutil.LogDetail(t, "Test message: %s", string(message))
		testutil.LogDetail(t, "Message size: %d bytes", len(message))

		// Sign message
		signature, err := keyPair.Sign(message)
		require.NoError(t, err)
		assert.NotEmpty(t, signature)

		// Specification Requirement: Signature size must be 64 bytes
		assert.Equal(t, 64, len(signature), "Ed25519 signature must be 64 bytes")

		testutil.LogSuccess(t, "Signature generation successful")
		testutil.LogDetail(t, "Signature size: %d bytes (expected: 64 bytes)", len(signature))
		testutil.LogDetail(t, "Signature (hex): %x", signature)

		// Verify signature
		err = keyPair.Verify(message, signature)
		assert.NoError(t, err)
		testutil.LogSuccess(t, "Signature verification successful")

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
			"Signature size = 64 bytes",
			"Verification successful",
			"Tamper detection (wrong message)",
			"Tamper detection (modified signature)",
		})

		// Save test data for CLI verification
		pubKey := keyPair.PublicKey().(ed25519.PublicKey)
		privKey := keyPair.PrivateKey().(ed25519.PrivateKey)

		testData := map[string]interface{}{
			"test_case":       "2.4.1_Ed25519_Sign_Verify",
			"message":         string(message),
			"message_hex":     hex.EncodeToString(message),
			"public_key_hex":  hex.EncodeToString(pubKey),
			"private_key_hex": hex.EncodeToString(privKey),
			"signature_hex":   hex.EncodeToString(signature),
			"signature_size":  len(signature),
			"expected_size":   64,
		}
		testutil.SaveTestData(t, "keys/ed25519_sign_verify.json", testData)
	})

	t.Run("MultipleKeyPairsHaveDifferentIDs", func(t *testing.T) {
		keyPair1, err := GenerateEd25519KeyPair()
		require.NoError(t, err)

		keyPair2, err := GenerateEd25519KeyPair()
		require.NoError(t, err)

		assert.NotEqual(t, keyPair1.ID(), keyPair2.ID())
	})

	t.Run("SignEmptyMessage", func(t *testing.T) {
		keyPair, err := GenerateEd25519KeyPair()
		require.NoError(t, err)

		message := []byte{}

		signature, err := keyPair.Sign(message)
		require.NoError(t, err)
		assert.NotEmpty(t, signature)

		err = keyPair.Verify(message, signature)
		assert.NoError(t, err)
	})

	t.Run("SignLargeMessage", func(t *testing.T) {
		keyPair, err := GenerateEd25519KeyPair()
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
}

// Test 2.2.1: PEM 형식 저장
func TestEd25519KeyPairPEM(t *testing.T) {
	// Specification Requirement: PEM format key storage and loading
	testutil.LogTestSection(t, "2.2.1", "PEM Format Key Storage")

	// Generate Ed25519 key pair
	keyPair, err := GenerateEd25519KeyPair()
	require.NoError(t, err)
	testutil.LogSuccess(t, "Key pair generated")
	testutil.LogDetail(t, "Key ID: %s", keyPair.ID())

	// Get private key
	privKey := keyPair.PrivateKey().(ed25519.PrivateKey)
	pubKey := keyPair.PublicKey().(ed25519.PublicKey)

	// Export private key to PKCS#8 DER format, then PEM
	privKeyDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	require.NoError(t, err)
	testutil.LogDetail(t, "Private key marshaled to PKCS#8 DER format")

	// Create PEM block for private key
	privKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privKeyDER,
	})
	require.NotEmpty(t, privKeyPEM)
	testutil.LogSuccess(t, "Private key exported to PEM format")

	// Verify PEM format structure
	pemStr := string(privKeyPEM)
	assert.Contains(t, pemStr, "-----BEGIN PRIVATE KEY-----")
	assert.Contains(t, pemStr, "-----END PRIVATE KEY-----")
	testutil.LogSuccess(t, "PEM format structure validated")
	testutil.LogDetail(t, "PEM header: -----BEGIN PRIVATE KEY-----")
	testutil.LogDetail(t, "PEM footer: -----END PRIVATE KEY-----")
	testutil.LogDetail(t, "PEM data length: %d bytes", len(privKeyPEM))

	// Create temporary file for storage test
	tempDir, err := os.MkdirTemp("", "pem_test")
	require.NoError(t, err)
	defer func() { _ = os.RemoveAll(tempDir) }()

	pemFile := filepath.Join(tempDir, "test.pem")
	err = os.WriteFile(pemFile, privKeyPEM, 0600)
	require.NoError(t, err)
	testutil.LogSuccess(t, "PEM data saved to file")
	testutil.LogDetail(t, "File path: %s", pemFile)

	// Verify file permissions
	fileInfo, err := os.Stat(pemFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), fileInfo.Mode().Perm())
	testutil.LogSuccess(t, "File permissions verified (0600)")

	// Load PEM from file
	loadedPEM, err := os.ReadFile(pemFile)
	require.NoError(t, err)
	assert.Equal(t, privKeyPEM, loadedPEM)
	testutil.LogSuccess(t, "PEM data loaded from file")

	// Import PEM to key pair
	block, _ := pem.Decode(loadedPEM)
	require.NotNil(t, block)
	require.Equal(t, "PRIVATE KEY", block.Type)
	testutil.LogDetail(t, "PEM block decoded successfully")

	// Parse PKCS#8 private key
	parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	require.NoError(t, err)
	testutil.LogSuccess(t, "PKCS#8 private key parsed")

	// Convert to Ed25519 private key
	importedPrivKey, ok := parsedKey.(ed25519.PrivateKey)
	require.True(t, ok, "Parsed key should be Ed25519 private key")
	importedPubKey := importedPrivKey.Public().(ed25519.PublicKey)
	testutil.LogSuccess(t, "Key pair imported from PEM")

	// Verify keys match
	assert.Equal(t, privKey, importedPrivKey)
	assert.Equal(t, pubKey, importedPubKey)
	testutil.LogSuccess(t, "Imported keys match original keys")

	// Test signing with imported key
	message := []byte("test message for PEM imported key")
	signature := ed25519.Sign(importedPrivKey, message)
	require.NotEmpty(t, signature)
	testutil.LogSuccess(t, "Signature generated with imported key")
	testutil.LogDetail(t, "Message: %s", string(message))
	testutil.LogDetail(t, "Signature length: %d bytes", len(signature))

	// Verify signature with original key
	valid := ed25519.Verify(pubKey, message, signature)
	assert.True(t, valid)
	testutil.LogSuccess(t, "Signature verified with original key")

	// Verify signature with imported key
	validImported := ed25519.Verify(importedPubKey, message, signature)
	assert.True(t, validImported)
	testutil.LogSuccess(t, "Signature verified with imported key")

	// Export public key only
	pubKeyDER, err := x509.MarshalPKIXPublicKey(pubKey)
	require.NoError(t, err)
	publicPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubKeyDER,
	})
	require.NotEmpty(t, publicPEM)
	testutil.LogSuccess(t, "Public key exported to PEM")

	// Verify public key PEM format
	publicPEMStr := string(publicPEM)
	assert.Contains(t, publicPEMStr, "-----BEGIN PUBLIC KEY-----")
	assert.Contains(t, publicPEMStr, "-----END PUBLIC KEY-----")
	testutil.LogSuccess(t, "Public key PEM format validated")

	// Verify PEM is base64 encoded
	lines := strings.Split(pemStr, "\n")
	hasBase64Content := false
	for _, line := range lines {
		if !strings.HasPrefix(line, "-----") && len(strings.TrimSpace(line)) > 0 {
			hasBase64Content = true
			testutil.LogDetail(t, "Sample PEM content (base64): %s...", line[:min(len(line), 40)])
			break
		}
	}
	assert.True(t, hasBase64Content, "PEM should contain base64 encoded data")

	// Pass criteria checklist
	testutil.LogPassCriteria(t, []string{
		"PEM 형식으로 키 저장 성공",
		"PEM 헤더/푸터 검증",
		"파일 권한 설정 (0600)",
		"PEM 파일에서 키 로드",
		"로드된 키로 서명/검증",
		"공개키 PEM 내보내기",
		"Base64 인코딩 확인",
	})

	// Save test data
	testData := map[string]interface{}{
		"test_case":         "2.2.1_PEM_Format_Storage",
		"key_id":            keyPair.ID(),
		"key_type":          string(keyPair.Type()),
		"pem_length":        len(privKeyPEM),
		"public_pem_length": len(publicPEM),
		"file_permissions":  "0600",
		"public_key_hex":    hex.EncodeToString(pubKey),
		"signature_test": map[string]interface{}{
			"message":       string(message),
			"signature_hex": hex.EncodeToString(signature),
			"verified":      true,
		},
	}
	testutil.SaveTestData(t, "keys/ed25519_pem_storage.json", testData)
}

// Test 10.2.3: DER 형식 저장
func TestEd25519KeyPairDER(t *testing.T) {
	// Specification Requirement: DER format key storage and loading
	testutil.LogTestSection(t, "10.2.3", "DER Format Key Storage")

	// Generate Ed25519 key pair
	keyPair, err := GenerateEd25519KeyPair()
	require.NoError(t, err)
	testutil.LogSuccess(t, "Key pair generated")
	testutil.LogDetail(t, "Key ID: %s", keyPair.ID())

	// Get keys
	privKey := keyPair.PrivateKey().(ed25519.PrivateKey)
	pubKey := keyPair.PublicKey().(ed25519.PublicKey)

	// Export private key to PKCS#8 DER format
	privKeyDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	require.NoError(t, err)
	require.NotEmpty(t, privKeyDER)
	testutil.LogSuccess(t, "Private key exported to DER format")
	testutil.LogDetail(t, "DER private key size: %d bytes", len(privKeyDER))

	// Export public key to PKIX DER format
	pubKeyDER, err := x509.MarshalPKIXPublicKey(pubKey)
	require.NoError(t, err)
	require.NotEmpty(t, pubKeyDER)
	testutil.LogSuccess(t, "Public key exported to DER format")
	testutil.LogDetail(t, "DER public key size: %d bytes", len(pubKeyDER))

	// Import private key from DER
	parsedPrivKey, err := x509.ParsePKCS8PrivateKey(privKeyDER)
	require.NoError(t, err)
	importedPrivKey, ok := parsedPrivKey.(ed25519.PrivateKey)
	require.True(t, ok, "Parsed key should be Ed25519 private key")
	testutil.LogSuccess(t, "Private key imported from DER")

	// Verify imported private key matches
	assert.Equal(t, privKey, importedPrivKey)
	testutil.LogSuccess(t, "Imported private key matches original")

	// Import public key from DER
	parsedPubKey, err := x509.ParsePKIXPublicKey(pubKeyDER)
	require.NoError(t, err)
	importedPubKey, ok := parsedPubKey.(ed25519.PublicKey)
	require.True(t, ok, "Parsed key should be Ed25519 public key")
	testutil.LogSuccess(t, "Public key imported from DER")

	// Verify imported public key matches
	assert.Equal(t, pubKey, importedPubKey)
	testutil.LogSuccess(t, "Imported public key matches original")

	// Test signing with imported key
	message := []byte("test message for DER imported key")
	signature := ed25519.Sign(importedPrivKey, message)
	require.NotEmpty(t, signature)
	testutil.LogSuccess(t, "Signature generated with imported key")

	// Verify signature
	valid := ed25519.Verify(importedPubKey, message, signature)
	assert.True(t, valid)
	testutil.LogSuccess(t, "Signature verified")

	// Pass criteria checklist
	testutil.LogPassCriteria(t, []string{
		"DER 형식으로 키 저장",
		"DER 형식에서 키 로드",
		"비밀키 DER 변환 (PKCS#8)",
		"공개키 DER 변환 (PKIX)",
		"로드된 키 검증",
		"서명/검증 동작",
	})

	// Save test data
	testData := map[string]interface{}{
		"test_case":      "10.2.3_DER_Format_Storage",
		"key_id":         keyPair.ID(),
		"key_type":       string(keyPair.Type()),
		"der_priv_size":  len(privKeyDER),
		"der_pub_size":   len(pubKeyDER),
		"public_key_hex": hex.EncodeToString(pubKey),
		"signature_hex":  hex.EncodeToString(signature),
	}
	testutil.SaveTestData(t, "keys/ed25519_der_format.json", testData)
}

// Test 10.2.5: Ed25519 바이트 변환
func TestEd25519KeyPairBytes(t *testing.T) {
	// Specification Requirement: Public/private key byte array conversion
	testutil.LogTestSection(t, "10.2.5", "Ed25519 Byte Array Conversion")

	// Generate Ed25519 key pair
	keyPair, err := GenerateEd25519KeyPair()
	require.NoError(t, err)
	testutil.LogSuccess(t, "Key pair generated")

	// Get keys
	privKey := keyPair.PrivateKey().(ed25519.PrivateKey)
	pubKey := keyPair.PublicKey().(ed25519.PublicKey)

	// Convert to bytes
	privKeyBytes := []byte(privKey)
	pubKeyBytes := []byte(pubKey)
	testutil.LogSuccess(t, "Keys converted to byte arrays")
	testutil.LogDetail(t, "Private key size: %d bytes", len(privKeyBytes))
	testutil.LogDetail(t, "Public key size: %d bytes", len(pubKeyBytes))

	// Verify sizes
	assert.Equal(t, 64, len(privKeyBytes), "Ed25519 private key should be 64 bytes")
	assert.Equal(t, 32, len(pubKeyBytes), "Ed25519 public key should be 32 bytes")
	testutil.LogSuccess(t, "Key sizes verified")

	// Reconstruct keys from bytes
	reconstructedPrivKey := ed25519.PrivateKey(privKeyBytes)
	reconstructedPubKey := ed25519.PublicKey(pubKeyBytes)
	testutil.LogSuccess(t, "Keys reconstructed from bytes")

	// Verify reconstructed keys match originals
	assert.Equal(t, privKey, reconstructedPrivKey)
	assert.Equal(t, pubKey, reconstructedPubKey)
	testutil.LogSuccess(t, "Reconstructed keys match originals")

	// Test signing with reconstructed key
	message := []byte("test message for byte conversion")
	signature := ed25519.Sign(reconstructedPrivKey, message)
	require.NotEmpty(t, signature)
	testutil.LogSuccess(t, "Signature generated with reconstructed key")

	// Verify signature
	valid := ed25519.Verify(reconstructedPubKey, message, signature)
	assert.True(t, valid)
	testutil.LogSuccess(t, "Signature verified")

	// Test public key derivation from private key
	derivedPubKey := reconstructedPrivKey.Public().(ed25519.PublicKey)
	assert.Equal(t, pubKey, derivedPubKey)
	testutil.LogSuccess(t, "Public key derived from private key")

	// Pass criteria checklist
	testutil.LogPassCriteria(t, []string{
		"공개키 바이트 변환",
		"비밀키 바이트 변환",
		"Ed25519 키 크기 검증 (32/64 bytes)",
		"바이트에서 키 재구성",
		"재구성된 키로 서명",
		"공개키 파생",
	})

	// Save test data
	testData := map[string]interface{}{
		"test_case":       "10.2.5_Ed25519_Byte_Conversion",
		"key_id":          keyPair.ID(),
		"priv_key_size":   len(privKeyBytes),
		"pub_key_size":    len(pubKeyBytes),
		"private_key_hex": hex.EncodeToString(privKeyBytes),
		"public_key_hex":  hex.EncodeToString(pubKeyBytes),
		"signature_hex":   hex.EncodeToString(signature),
	}
	testutil.SaveTestData(t, "keys/ed25519_byte_conversion.json", testData)
}

// Test 10.2.7: Hex 인코딩
func TestEd25519KeyHexEncoding(t *testing.T) {
	// Specification Requirement: Hexadecimal string conversion
	testutil.LogTestSection(t, "10.2.7", "Ed25519 Hex Encoding")

	// Generate Ed25519 key pair
	keyPair, err := GenerateEd25519KeyPair()
	require.NoError(t, err)
	testutil.LogSuccess(t, "Key pair generated")

	// Get keys
	privKey := keyPair.PrivateKey().(ed25519.PrivateKey)
	pubKey := keyPair.PublicKey().(ed25519.PublicKey)

	// Encode to hex
	privKeyHex := hex.EncodeToString(privKey)
	pubKeyHex := hex.EncodeToString(pubKey)
	testutil.LogSuccess(t, "Keys encoded to hex")
	testutil.LogDetail(t, "Private key hex length: %d characters", len(privKeyHex))
	testutil.LogDetail(t, "Public key hex length: %d characters", len(pubKeyHex))
	testutil.LogDetail(t, "Public key hex: %s", pubKeyHex)

	// Verify hex lengths (64 bytes = 128 hex chars, 32 bytes = 64 hex chars)
	assert.Equal(t, 128, len(privKeyHex), "Private key hex should be 128 characters")
	assert.Equal(t, 64, len(pubKeyHex), "Public key hex should be 64 characters")
	testutil.LogSuccess(t, "Hex lengths verified")

	// Decode from hex
	decodedPrivKey, err := hex.DecodeString(privKeyHex)
	require.NoError(t, err)
	decodedPubKey, err := hex.DecodeString(pubKeyHex)
	require.NoError(t, err)
	testutil.LogSuccess(t, "Keys decoded from hex")

	// Verify decoded keys match originals
	assert.Equal(t, []byte(privKey), decodedPrivKey)
	assert.Equal(t, []byte(pubKey), decodedPubKey)
	testutil.LogSuccess(t, "Decoded keys match originals")

	// Test signing with decoded key
	message := []byte("test message for hex encoding")
	reconstructedPrivKey := ed25519.PrivateKey(decodedPrivKey)
	signature := ed25519.Sign(reconstructedPrivKey, message)
	require.NotEmpty(t, signature)
	testutil.LogSuccess(t, "Signature generated with decoded key")

	// Verify signature
	reconstructedPubKey := ed25519.PublicKey(decodedPubKey)
	valid := ed25519.Verify(reconstructedPubKey, message, signature)
	assert.True(t, valid)
	testutil.LogSuccess(t, "Signature verified")

	// Test invalid hex handling
	_, err = hex.DecodeString("invalid_hex_string_with_non_hex_chars!!")
	assert.Error(t, err)
	testutil.LogSuccess(t, "Invalid hex correctly rejected")

	// Pass criteria checklist
	testutil.LogPassCriteria(t, []string{
		"Hex 인코딩 성공",
		"Hex 디코딩 성공",
		"키 크기 검증 (128/64 chars)",
		"디코딩된 키로 서명",
		"잘못된 Hex 거부",
	})

	// Save test data
	testData := map[string]interface{}{
		"test_case":       "10.2.7_Hex_Encoding",
		"key_id":          keyPair.ID(),
		"private_key_hex": privKeyHex,
		"public_key_hex":  pubKeyHex,
		"hex_lengths": map[string]int{
			"private_key": len(privKeyHex),
			"public_key":  len(pubKeyHex),
		},
		"signature_hex": hex.EncodeToString(signature),
	}
	testutil.SaveTestData(t, "keys/ed25519_hex_encoding.json", testData)
}

// Test 10.2.8: Base64 인코딩
func TestEd25519KeyBase64Encoding(t *testing.T) {
	// Specification Requirement: Base64 string conversion
	testutil.LogTestSection(t, "10.2.8", "Ed25519 Base64 Encoding")

	// Generate Ed25519 key pair
	keyPair, err := GenerateEd25519KeyPair()
	require.NoError(t, err)
	testutil.LogSuccess(t, "Key pair generated")

	// Get keys
	privKey := keyPair.PrivateKey().(ed25519.PrivateKey)
	pubKey := keyPair.PublicKey().(ed25519.PublicKey)

	// Encode to standard base64
	privKeyB64 := base64.StdEncoding.EncodeToString(privKey)
	pubKeyB64 := base64.StdEncoding.EncodeToString(pubKey)
	testutil.LogSuccess(t, "Keys encoded to base64 (standard)")
	testutil.LogDetail(t, "Private key base64 length: %d characters", len(privKeyB64))
	testutil.LogDetail(t, "Public key base64 length: %d characters", len(pubKeyB64))
	testutil.LogDetail(t, "Public key base64: %s", pubKeyB64)

	// Encode to URL-safe base64
	privKeyB64URL := base64.URLEncoding.EncodeToString(privKey)
	pubKeyB64URL := base64.URLEncoding.EncodeToString(pubKey)
	testutil.LogSuccess(t, "Keys encoded to base64 (URL-safe)")
	testutil.LogDetail(t, "URL-safe private key: %d characters", len(privKeyB64URL))
	testutil.LogDetail(t, "URL-safe public key: %d characters", len(pubKeyB64URL))

	// Decode standard base64
	decodedPrivKey, err := base64.StdEncoding.DecodeString(privKeyB64)
	require.NoError(t, err)
	decodedPubKey, err := base64.StdEncoding.DecodeString(pubKeyB64)
	require.NoError(t, err)
	testutil.LogSuccess(t, "Keys decoded from base64 (standard)")

	// Verify decoded keys match originals
	assert.Equal(t, []byte(privKey), decodedPrivKey)
	assert.Equal(t, []byte(pubKey), decodedPubKey)
	testutil.LogSuccess(t, "Decoded keys match originals")

	// Decode URL-safe base64
	decodedPrivKeyURL, err := base64.URLEncoding.DecodeString(privKeyB64URL)
	require.NoError(t, err)
	decodedPubKeyURL, err := base64.URLEncoding.DecodeString(pubKeyB64URL)
	require.NoError(t, err)
	testutil.LogSuccess(t, "Keys decoded from base64 (URL-safe)")

	// Verify URL-safe decoded keys match
	assert.Equal(t, []byte(privKey), decodedPrivKeyURL)
	assert.Equal(t, []byte(pubKey), decodedPubKeyURL)
	testutil.LogSuccess(t, "URL-safe decoded keys match originals")

	// Test signing with decoded key
	message := []byte("test message for base64 encoding")
	reconstructedPrivKey := ed25519.PrivateKey(decodedPrivKey)
	signature := ed25519.Sign(reconstructedPrivKey, message)
	require.NotEmpty(t, signature)
	testutil.LogSuccess(t, "Signature generated with decoded key")

	// Verify signature
	reconstructedPubKey := ed25519.PublicKey(decodedPubKey)
	valid := ed25519.Verify(reconstructedPubKey, message, signature)
	assert.True(t, valid)
	testutil.LogSuccess(t, "Signature verified")

	// Test invalid base64 handling
	_, err = base64.StdEncoding.DecodeString("invalid base64 with spaces!!")
	assert.Error(t, err)
	testutil.LogSuccess(t, "Invalid base64 correctly rejected")

	// Pass criteria checklist
	testutil.LogPassCriteria(t, []string{
		"Base64 표준 인코딩",
		"Base64 URL-safe 인코딩",
		"Base64 디코딩 성공",
		"디코딩된 키로 서명",
		"잘못된 Base64 거부",
	})

	// Save test data
	testData := map[string]interface{}{
		"test_case":          "10.2.8_Base64_Encoding",
		"key_id":             keyPair.ID(),
		"private_key_base64": privKeyB64,
		"public_key_base64":  pubKeyB64,
		"private_key_b64url": privKeyB64URL,
		"public_key_b64url":  pubKeyB64URL,
		"base64_lengths": map[string]int{
			"standard_private": len(privKeyB64),
			"standard_public":  len(pubKeyB64),
			"urlsafe_private":  len(privKeyB64URL),
			"urlsafe_public":   len(pubKeyB64URL),
		},
		"signature_hex": hex.EncodeToString(signature),
	}
	testutil.SaveTestData(t, "keys/ed25519_base64_encoding.json", testData)
}

// Test 10.2.10: 잘못된 서명 거부
func TestEd25519InvalidSignatureRejection(t *testing.T) {
	// Specification Requirement: Tampered signature verification failure
	testutil.LogTestSection(t, "10.2.10", "Invalid Signature Rejection")

	// Generate Ed25519 key pair
	keyPair, err := GenerateEd25519KeyPair()
	require.NoError(t, err)
	testutil.LogSuccess(t, "Key pair generated")

	// Get keys
	privKey := keyPair.PrivateKey().(ed25519.PrivateKey)
	pubKey := keyPair.PublicKey().(ed25519.PublicKey)

	// Create valid message and signature
	message := []byte("original message for signature testing")
	signature := ed25519.Sign(privKey, message)
	require.NotEmpty(t, signature)
	testutil.LogSuccess(t, "Valid signature generated")
	testutil.LogDetail(t, "Message: %s", string(message))
	testutil.LogDetail(t, "Signature length: %d bytes", len(signature))

	// Test 1: Verify valid signature works
	valid := ed25519.Verify(pubKey, message, signature)
	assert.True(t, valid)
	testutil.LogSuccess(t, "Valid signature verified correctly")

	// Test 2: Tampered message should fail
	tamperedMessage := []byte("tampered message for signature testing")
	valid = ed25519.Verify(pubKey, tamperedMessage, signature)
	assert.False(t, valid, "Tampered message should fail verification")
	testutil.LogSuccess(t, "Tampered message correctly rejected")
	testutil.LogDetail(t, "Tampered message: %s", string(tamperedMessage))

	// Test 3: Tampered signature (flip one bit)
	tamperedSig := make([]byte, len(signature))
	copy(tamperedSig, signature)
	tamperedSig[0] ^= 0x01 // Flip first bit
	valid = ed25519.Verify(pubKey, message, tamperedSig)
	assert.False(t, valid, "Tampered signature should fail verification")
	testutil.LogSuccess(t, "Tampered signature (bit flip) correctly rejected")

	// Test 4: Tampered signature (flip multiple bytes)
	tamperedSig2 := make([]byte, len(signature))
	copy(tamperedSig2, signature)
	tamperedSig2[0] ^= 0xFF
	tamperedSig2[31] ^= 0xFF
	tamperedSig2[63] ^= 0xFF
	valid = ed25519.Verify(pubKey, message, tamperedSig2)
	assert.False(t, valid, "Multiple byte tampering should fail verification")
	testutil.LogSuccess(t, "Tampered signature (multiple bytes) correctly rejected")

	// Test 5: Wrong key should fail
	wrongKeyPair, err := GenerateEd25519KeyPair()
	require.NoError(t, err)
	wrongPubKey := wrongKeyPair.PublicKey().(ed25519.PublicKey)
	valid = ed25519.Verify(wrongPubKey, message, signature)
	assert.False(t, valid, "Wrong public key should fail verification")
	testutil.LogSuccess(t, "Wrong public key correctly rejected")

	// Test 6: Empty signature should fail
	emptySig := []byte{}
	valid = ed25519.Verify(pubKey, message, emptySig)
	assert.False(t, valid, "Empty signature should fail verification")
	testutil.LogSuccess(t, "Empty signature correctly rejected")

	// Test 7: Short signature should fail
	shortSig := signature[:32] // Only half
	valid = ed25519.Verify(pubKey, message, shortSig)
	assert.False(t, valid, "Short signature should fail verification")
	testutil.LogSuccess(t, "Short signature correctly rejected")

	// Test 8: Long signature should fail
	longSig := append(signature, 0x00, 0x01, 0x02)
	valid = ed25519.Verify(pubKey, message, longSig)
	assert.False(t, valid, "Long signature should fail verification")
	testutil.LogSuccess(t, "Long signature correctly rejected")

	// Test 9: Null message with valid signature should fail
	nullMessage := []byte{}
	validNullSig := ed25519.Sign(privKey, nullMessage)
	valid = ed25519.Verify(pubKey, message, validNullSig)
	assert.False(t, valid, "Null message signature should not verify different message")
	testutil.LogSuccess(t, "Null message signature correctly rejected for non-null message")

	// Test 10: Verify using KeyPair interface methods
	err = keyPair.Verify(tamperedMessage, signature)
	assert.Error(t, err)
	assert.Equal(t, crypto.ErrInvalidSignature, err)
	testutil.LogSuccess(t, "KeyPair.Verify correctly returns error")

	// Pass criteria checklist
	testutil.LogPassCriteria(t, []string{
		"유효한 서명 검증 성공",
		"변조된 메시지 거부",
		"변조된 서명 거부 (1 bit)",
		"변조된 서명 거부 (multiple bytes)",
		"잘못된 공개키 거부",
		"빈 서명 거부",
		"짧은 서명 거부",
		"긴 서명 거부",
		"Null 메시지 서명 거부",
		"KeyPair 인터페이스 에러 처리",
	})

	// Save test data
	testData := map[string]interface{}{
		"test_case":     "10.2.10_Invalid_Signature_Rejection",
		"key_id":        keyPair.ID(),
		"message":       string(message),
		"signature_hex": hex.EncodeToString(signature),
		"tampered_tests": map[string]bool{
			"tampered_message":   true,
			"tampered_signature": true,
			"wrong_key":          true,
			"empty_signature":    true,
			"short_signature":    true,
			"long_signature":     true,
			"null_message":       true,
			"interface_error":    true,
		},
	}
	testutil.SaveTestData(t, "keys/ed25519_invalid_signature.json", testData)
}

// Test 10.2.4: JWK 형식
func TestEd25519KeyPairJWK(t *testing.T) {
	// Specification Requirement: JSON Web Key format support for Ed25519
	testutil.LogTestSection(t, "10.2.4", "JWK Format (JSON Web Key)")

	// Generate Ed25519 key pair
	keyPair, err := GenerateEd25519KeyPair()
	require.NoError(t, err)
	testutil.LogSuccess(t, "Key pair generated")

	// Get keys
	privKey := keyPair.PrivateKey().(ed25519.PrivateKey)
	pubKey := keyPair.PublicKey().(ed25519.PublicKey)

	// Create JWK format for public key
	// Ed25519 uses OKP (Octet string Key Pairs) key type
	pubKeyB64 := base64.RawURLEncoding.EncodeToString(pubKey)
	publicJWK := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   pubKeyB64,
		"kid": keyPair.ID(),
	}
	testutil.LogSuccess(t, "Public key converted to JWK format")
	testutil.LogDetail(t, "  kty: %v", publicJWK["kty"])
	testutil.LogDetail(t, "  crv: %v", publicJWK["crv"])
	testutil.LogDetail(t, "  kid: %v", publicJWK["kid"])

	// Verify JWK structure
	assert.Equal(t, "OKP", publicJWK["kty"], "Key type should be OKP for Ed25519")
	assert.Equal(t, "Ed25519", publicJWK["crv"], "Curve should be Ed25519")
	assert.NotEmpty(t, publicJWK["x"], "x coordinate should be present")
	assert.NotEmpty(t, publicJWK["kid"], "Key ID should be present")
	testutil.LogSuccess(t, "JWK public key structure verified")

	// Create JWK format for private key (includes both public and private parts)
	// Ed25519 private key is 64 bytes, but we only need the seed (first 32 bytes) for JWK
	privKeySeed := privKey.Seed()
	privKeyB64 := base64.RawURLEncoding.EncodeToString(privKeySeed)
	privateJWK := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   pubKeyB64,
		"d":   privKeyB64,
		"kid": keyPair.ID(),
	}
	testutil.LogSuccess(t, "Private key converted to JWK format")

	// Verify private JWK contains both public and private parts
	assert.Equal(t, "OKP", privateJWK["kty"])
	assert.Equal(t, "Ed25519", privateJWK["crv"])
	assert.NotEmpty(t, privateJWK["x"], "x coordinate should be present in private JWK")
	assert.NotEmpty(t, privateJWK["d"], "d (private key) should be present in private JWK")
	testutil.LogSuccess(t, "JWK private key structure verified")
	testutil.LogDetail(t, "  d present: %v", privateJWK["d"] != nil)

	// Test JSON serialization
	publicJWKJSON, err := json.Marshal(publicJWK)
	require.NoError(t, err)
	testutil.LogSuccess(t, "Public JWK serialized to JSON")
	testutil.LogDetail(t, "  JSON length: %d bytes", len(publicJWKJSON))

	privateJWKJSON, err := json.Marshal(privateJWK)
	require.NoError(t, err)
	testutil.LogSuccess(t, "Private JWK serialized to JSON")
	testutil.LogDetail(t, "  JSON length: %d bytes", len(privateJWKJSON))

	// Test round-trip: Parse JWK back to key
	// Parse public key from JWK
	xBytes, err := base64.RawURLEncoding.DecodeString(publicJWK["x"].(string))
	require.NoError(t, err)
	importedPubKey := ed25519.PublicKey(xBytes)
	assert.Equal(t, []byte(pubKey), []byte(importedPubKey))
	testutil.LogSuccess(t, "Public key imported from JWK")

	// Parse private key from JWK
	dBytes, err := base64.RawURLEncoding.DecodeString(privateJWK["d"].(string))
	require.NoError(t, err)
	importedPrivKey := ed25519.NewKeyFromSeed(dBytes)
	testutil.LogSuccess(t, "Private key imported from JWK")

	// Verify imported private key works by signing
	message := []byte("test message for JWK round-trip")
	signature := ed25519.Sign(importedPrivKey, message)
	require.NotEmpty(t, signature)
	testutil.LogSuccess(t, "Signature generated with imported private key")

	// Verify signature with original public key
	valid := ed25519.Verify(pubKey, message, signature)
	assert.True(t, valid)
	testutil.LogSuccess(t, "Signature verified with original public key")

	// Verify signature with imported public key
	valid = ed25519.Verify(importedPubKey, message, signature)
	assert.True(t, valid)
	testutil.LogSuccess(t, "Signature verified with imported public key")

	// Verify the imported private key's public key matches
	importedPubFromPriv := importedPrivKey.Public().(ed25519.PublicKey)
	assert.Equal(t, []byte(pubKey), []byte(importedPubFromPriv))
	testutil.LogSuccess(t, "Imported private key's public key matches original")

	// Pass criteria checklist
	testutil.LogPassCriteria(t, []string{
		"JWK 형식으로 공개키 변환",
		"JWK 형식으로 비밀키 변환",
		"kty=OKP, crv=Ed25519 검증",
		"x 좌표 존재 확인",
		"d (비밀키) 존재 확인",
		"JSON 직렬화 성공",
		"JWK에서 공개키 복원",
		"JWK에서 비밀키 복원",
		"복원된 키로 서명/검증",
		"Round-trip 변환 성공",
	})

	// Save test data
	testData := map[string]interface{}{
		"test_case": "10.2.4_JWK_Format",
		"key_id":    keyPair.ID(),
		"public_jwk": map[string]interface{}{
			"kty": publicJWK["kty"],
			"crv": publicJWK["crv"],
			"kid": publicJWK["kid"],
			"x":   publicJWK["x"],
		},
		"private_jwk_fields": []string{"kty", "crv", "x", "d", "kid"},
		"public_jwk_json":    string(publicJWKJSON),
		"private_jwk_json":   string(privateJWKJSON),
		"round_trip_success": true,
		"signature_hex":      hex.EncodeToString(signature),
	}
	testutil.SaveTestData(t, "keys/ed25519_jwk_format.json", testData)
}

// Helper function to get minimum of two integers
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
