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

package rfc9421

import (
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseSignatureInput(t *testing.T) {
	// Test 1.1.1: Basic parsing
	t.Run("basic parsing", func(t *testing.T) {
		// 명세 요구사항: RFC9421 서명 입력 기본 파싱
		testutil.LogTestSection(t, "13.1.1", "RFC9421 파서 - 기본 서명 입력 파싱")

		input := `sig1=("@method" "host");keyid="did:key:z6Mk...";alg="ed25519";created=1719234000`
		testutil.LogDetail(t, "서명 입력 문자열:")
		testutil.LogDetail(t, "  %s", input)

		testutil.LogDetail(t, "서명 입력 파싱 중...")
		result, err := ParseSignatureInput(input)
		require.NoError(t, err)
		require.NotNil(t, result)
		testutil.LogSuccess(t, "서명 입력 파싱 완료")

		sig1, exists := result["sig1"]
		require.True(t, exists)
		testutil.LogSuccess(t, "sig1 서명 발견")

		assert.Equal(t, []string{`"@method"`, `"host"`}, sig1.CoveredComponents)
		assert.Equal(t, "did:key:z6Mk...", sig1.KeyID)
		assert.Equal(t, "ed25519", sig1.Algorithm)
		assert.Equal(t, int64(1719234000), sig1.Created)

		testutil.LogSuccess(t, "서명 파라미터 검증 완료")
		testutil.LogDetail(t, "파싱된 sig1 파라미터:")
		testutil.LogDetail(t, "  커버된 컴포넌트: %v", sig1.CoveredComponents)
		testutil.LogDetail(t, "  KeyID: %s", sig1.KeyID)
		testutil.LogDetail(t, "  Algorithm: %s", sig1.Algorithm)
		testutil.LogDetail(t, "  Created: %d", sig1.Created)

		// 통과 기준 체크리스트
		testutil.LogPassCriteria(t, []string{
			"서명 입력 문자열 파싱 성공",
			"sig1 서명 존재 확인",
			"커버된 컴포넌트 2개 검증",
			"KeyID DID 형식 검증",
			"Algorithm ed25519 검증",
			"Created 타임스탬프 검증",
		})

		// CLI 검증용 테스트 데이터 저장
		testData := map[string]interface{}{
			"test_case":       "13.1.1_RFC9421_파서_기본_파싱",
			"signature_input": input,
			"parsed_signature": map[string]interface{}{
				"name":               "sig1",
				"covered_components": sig1.CoveredComponents,
				"key_id":             sig1.KeyID,
				"algorithm":          sig1.Algorithm,
				"created":            sig1.Created,
			},
			"validation": "통과",
		}
		testutil.SaveTestData(t, "rfc9421/parser_basic.json", testData)
	})

	// Test 1.1.2: Multiple signatures and parameters
	t.Run("multiple signatures with parameters", func(t *testing.T) {
		// 명세 요구사항: 다중 서명 및 파라미터 파싱
		testutil.LogTestSection(t, "13.1.2", "RFC9421 파서 - 다중 서명 파싱")

		input := `sig-a=("@method");expires=1719237600, sig-b=("host" "date");keyid="test-key-2";nonce="abcdef"`
		testutil.LogDetail(t, "다중 서명 입력 문자열:")
		testutil.LogDetail(t, "  %s", input)

		testutil.LogDetail(t, "다중 서명 파싱 중...")
		result, err := ParseSignatureInput(input)
		require.NoError(t, err)
		require.NotNil(t, result)
		testutil.LogSuccess(t, "다중 서명 파싱 완료")
		testutil.LogDetail(t, "파싱된 서명 개수: %d", len(result))

		// Check sig-a
		testutil.LogDetail(t, "sig-a 서명 검증 중...")
		sigA, exists := result["sig-a"]
		require.True(t, exists)
		assert.Equal(t, []string{`"@method"`}, sigA.CoveredComponents)
		assert.Equal(t, int64(1719237600), sigA.Expires)
		testutil.LogSuccess(t, "sig-a 검증 완료")
		testutil.LogDetail(t, "  커버된 컴포넌트: %v", sigA.CoveredComponents)
		testutil.LogDetail(t, "  Expires: %d", sigA.Expires)

		// Check sig-b
		testutil.LogDetail(t, "sig-b 서명 검증 중...")
		sigB, exists := result["sig-b"]
		require.True(t, exists)
		assert.Equal(t, []string{`"host"`, `"date"`}, sigB.CoveredComponents)
		assert.Equal(t, "test-key-2", sigB.KeyID)
		assert.Equal(t, "abcdef", sigB.Nonce)
		testutil.LogSuccess(t, "sig-b 검증 완료")
		testutil.LogDetail(t, "  커버된 컴포넌트: %v", sigB.CoveredComponents)
		testutil.LogDetail(t, "  KeyID: %s", sigB.KeyID)
		testutil.LogDetail(t, "  Nonce: %s", sigB.Nonce)

		// 통과 기준 체크리스트
		testutil.LogPassCriteria(t, []string{
			"다중 서명 입력 파싱 성공",
			"sig-a 서명 존재 및 검증",
			"sig-a expires 파라미터 검증",
			"sig-b 서명 존재 및 검증",
			"sig-b keyid 파라미터 검증",
			"sig-b nonce 파라미터 검증",
			"다중 서명 처리 정상 동작",
		})

		// CLI 검증용 테스트 데이터 저장
		testData := map[string]interface{}{
			"test_case":       "13.1.2_RFC9421_파서_다중_서명",
			"signature_input": input,
			"parsed_signatures": map[string]interface{}{
				"sig-a": map[string]interface{}{
					"covered_components": sigA.CoveredComponents,
					"expires":            sigA.Expires,
				},
				"sig-b": map[string]interface{}{
					"covered_components": sigB.CoveredComponents,
					"key_id":             sigB.KeyID,
					"nonce":              sigB.Nonce,
				},
			},
			"signature_count": len(result),
			"validation":      "통과",
		}
		testutil.SaveTestData(t, "rfc9421/parser_multiple.json", testData)
	})

	// Test 1.1.3: Whitespace and case variations
	t.Run("whitespace and case handling", func(t *testing.T) {
		input := `sig1 = ( "@path"  "@query" ); KeyId = "test-key" ; Alg = "ecdsa-p256"`

		result, err := ParseSignatureInput(input)
		require.NoError(t, err)
		require.NotNil(t, result)

		sig1, exists := result["sig1"]
		require.True(t, exists)

		assert.Equal(t, []string{`"@path"`, `"@query"`}, sig1.CoveredComponents)
		assert.Equal(t, "test-key", sig1.KeyID)
		assert.Equal(t, "ecdsa-p256", sig1.Algorithm)
	})

	// Test 1.3.1: Malformed input
	t.Run("malformed input", func(t *testing.T) {
		// 명세 요구사항: 잘못된 형식의 입력에 대한 에러 처리
		testutil.LogTestSection(t, "13.1.3", "RFC9421 파서 - 잘못된 입력 처리")

		inputs := []struct {
			value       string
			description string
		}{
			{`sig1=("@method"`, "닫는 괄호 누락"},
			{`sig1="key=val"`, "RFC 8941 형식 아님"},
			{`sig1=(method)`, "따옴표 누락"},
			{`sig1=("@method";keyid="x"`, "잘못된 파라미터 형식"},
		}

		testutil.LogDetail(t, "잘못된 입력 %d개 테스트", len(inputs))

		errorCount := 0
		for i, input := range inputs {
			testutil.LogDetail(t, "테스트 케이스 %d: %s", i+1, input.description)
			testutil.LogDetail(t, "  입력: %s", input.value)

			_, err := ParseSignatureInput(input.value)
			assert.Error(t, err, "입력이 실패해야 함: %s", input.value)

			if err != nil {
				errorCount++
				testutil.LogSuccess(t, "예상대로 에러 발생")
				testutil.LogDetail(t, "  에러: %s", err.Error())
			}
		}

		testutil.LogSuccess(t, "모든 잘못된 입력에 대해 에러 처리 완료")
		testutil.LogDetail(t, "총 에러 발생 개수: %d/%d", errorCount, len(inputs))

		// 통과 기준 체크리스트
		testutil.LogPassCriteria(t, []string{
			"닫는 괄호 누락 감지",
			"RFC 8941 형식 위반 감지",
			"따옴표 누락 감지",
			"잘못된 파라미터 형식 감지",
			"모든 잘못된 입력에 대해 에러 발생",
			"에러 처리가 올바르게 동작",
		})

		// CLI 검증용 테스트 데이터 저장
		testData := map[string]interface{}{
			"test_case":     "13.1.3_RFC9421_파서_잘못된_입력",
			"test_cases":    len(inputs),
			"errors_caught": errorCount,
			"validation":    "에러_처리_검증_통과",
		}
		testutil.SaveTestData(t, "rfc9421/parser_malformed.json", testData)
	})
}

func TestParseSignature(t *testing.T) {
	// Test 1.2.1: Basic parsing
	t.Run("basic parsing", func(t *testing.T) {
		input := `sig1=:MEUCIQDkjN/g30k+A5U9F+a9ZcR6s5wzO8Y8Z8Y8Z8Y8Z8Y8ZwIgIiRBBBBCR4o/1eXgZQRGJwZBRxNf9Z6Hm3AmjZoU4w8=:`

		result, err := ParseSignature(input)
		require.NoError(t, err)
		require.NotNil(t, result)

		sig1, exists := result["sig1"]
		require.True(t, exists)
		assert.NotEmpty(t, sig1)

		// Verify it's valid base64
		assert.Greater(t, len(sig1), 0)
	})

	// Test 1.3.2: Invalid base64
	t.Run("invalid base64", func(t *testing.T) {
		input := `sig1=:invalid-base64!@#$%^&*():`

		_, err := ParseSignature(input)
		assert.Error(t, err)
		// Should contain either "base64" or "byte sequence"
		assert.True(t, strings.Contains(err.Error(), "base64") || strings.Contains(err.Error(), "byte sequence"))
	})

	// Test multiple signatures
	t.Run("multiple signatures", func(t *testing.T) {
		input := `sig1=:MEUCIQDkjN/g30k+A5U9F+a9ZcR6s5wzO8Y8Z8Y8Z8Y8Z8Y8ZwIgIiRBBBBCR4o/1eXgZQRGJwZBRxNf9Z6Hm3AmjZoU4w8=:, sig2=:AQIDBAU=:`

		result, err := ParseSignature(input)
		require.NoError(t, err)
		require.NotNil(t, result)

		assert.Len(t, result, 2)
		assert.NotEmpty(t, result["sig1"])
		assert.NotEmpty(t, result["sig2"])
	})
}

func TestParseQueryParam(t *testing.T) {
	tests := []struct {
		name      string
		component string
		expected  string
		hasError  bool
	}{
		{
			name:      "valid query param",
			component: `"@query-param";name="id"`,
			expected:  "id",
			hasError:  false,
		},
		{
			name:      "with extra spaces",
			component: `"@query-param" ; name = "format"`,
			expected:  "format",
			hasError:  false,
		},
		{
			name:      "missing name parameter",
			component: `"@query-param"`,
			expected:  "",
			hasError:  true,
		},
		{
			name:      "invalid format",
			component: `@query-param;name=id`,
			expected:  "",
			hasError:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := parseQueryParam(tt.component)
			if tt.hasError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.expected, result)
			}
		})
	}
}

// A lone delimiter is both the first and the last character of its value.
func TestParseSignature_LoneDelimiter(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr string // empty: the input is accepted
	}{
		{"lone colon", `sig1=:`, "invalid byte sequence format for signature 'sig1'"},
		{"lone colon in spaces", `sig1 = : `, "invalid byte sequence format for signature 'sig1'"},
		{"lone colon first", `sig1=:, sig2=:AQID:`, "invalid byte sequence format for signature 'sig1'"},
		{"lone colon last", `sig1=:AQID:, sig2=:`, "invalid byte sequence format for signature 'sig2'"},
		{"no value", `sig1=`, "invalid byte sequence format for signature 'sig1'"},
		{"no closing colon", `sig1=:AQID`, "invalid byte sequence format for signature 'sig1'"},
		{"three colons", `sig1=:::`, "failed to decode base64 for signature 'sig1'"},
		{"empty byte sequence", `sig1=::`, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var err error
			require.NotPanics(t, func() { _, err = ParseSignature(tt.input) })
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestParseSignatureInput_LoneQuote(t *testing.T) {
	refused := []struct {
		name  string
		input string
		param string
	}{
		{"keyid", `sig1=();keyid="`, "keyid"},
		{"alg", `sig1=("@method");alg="`, "alg"},
		{"created", `sig1=("@method");created="`, "created"},
		{"expires", `sig1=("@method");expires="`, "expires"},
		{"nonce", `sig1=("@method");nonce="`, "nonce"},
		{"tag", `sig1=("@method");tag="`, "tag"},
		{"unknown parameter", `sig1=("@method");other="`, "other"},
		{"surrounded by spaces", `sig1=("@method"); keyid = " `, "keyid"},
		{"after a valid parameter", `sig1=("@method");keyid="k";nonce="`, "nonce"},
		{"second signature", `sig1=("@method");keyid="k", sig2=();keyid="`, "keyid"},
		// Parameters are split at every semicolon, also inside quotes.
		{"semicolon after the opening quote", `sig1=("@method");keyid=";k"`, "keyid"},
		{"parameter text in quotes", `sig1=("@method");keyid="k;nonce="`, "nonce"},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			var err error
			require.NotPanics(t, func() { _, err = ParseSignatureInput(tt.input) })
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid quoted string format for parameter '"+tt.param+"'")
		})
	}

	// Values next to the refused ones keep their result.
	accepted := []struct {
		name  string
		input string
		keyID string
	}{
		{"empty string", `sig1=();keyid=""`, ``},
		{"no value", `sig1=();keyid=`, ``},
		{"no quotes", `sig1=();keyid=k`, `k`},
		{"no closing quote", `sig1=();keyid="k`, `"k`},
		{"no opening quote", `sig1=();keyid=k"`, `k"`},
	}
	for _, tt := range accepted {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ParseSignatureInput(tt.input)
			require.NoError(t, err)
			require.Contains(t, result, "sig1")
			assert.Equal(t, tt.keyID, result["sig1"].KeyID)
		})
	}
}

// Four times the input must not take much more than four times the memory;
// copying the text collected so far for every character takes sixteen times.
func TestParse_MemoryIsLinear(t *testing.T) {
	const size = 16 << 10

	allocated := func(run func()) uint64 {
		var least uint64
		for i := 0; i < 3; i++ {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			run()
			runtime.ReadMemStats(&after)
			if n := after.TotalAlloc - before.TotalAlloc; i == 0 || n < least {
				least = n
			}
		}
		return least
	}

	tests := []struct {
		name  string
		parse func(t *testing.T, n int) func()
	}{
		{"Signature-Input", func(t *testing.T, n int) func() {
			input := `sig1=("` + strings.Repeat("a", n) + `");keyid="k"`
			return func() {
				_, err := ParseSignatureInput(input)
				require.NoError(t, err)
			}
		}},
		{"Signature", func(t *testing.T, n int) func() {
			input := `sig1=:` + strings.Repeat("AQID", n/4) + `:`
			return func() {
				_, err := ParseSignature(input)
				require.NoError(t, err)
			}
		}},
		{"query parameters", func(t *testing.T, n int) func() {
			var query, covered []string
			for i := 0; len(query)*8 < n; i++ {
				query = append(query, fmt.Sprintf("k%05d=1", i))
				covered = append(covered, fmt.Sprintf(`"@query-param";name="k%05d"`, i))
			}
			req, err := http.NewRequest(http.MethodGet, "https://example.com/?"+strings.Join(query, "&"), nil)
			require.NoError(t, err)
			return func() {
				_, err := NewCanonicalizer().BuildSignatureBase(req, "sig1", &SignatureInputParams{CoveredComponents: covered})
				require.NoError(t, err)
			}
		}},
		{"component parameters", func(t *testing.T, n int) func() {
			covered := []string{`"@method"` + strings.Repeat(";a", n/2)}
			return func() {
				require.False(t, IsComponentCovered(covered, "@method"))
			}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			small := allocated(tt.parse(t, size))
			large := allocated(tt.parse(t, 4*size))
			assert.Less(t, large, 8*small, "%d bytes allocated for n, %d for 4n", small, large)
		})
	}
}

func TestParseSignatureInput_KeepsQuotedText(t *testing.T) {
	inputs, err := ParseSignatureInput(`sig1=("@query-param";name="é, (b");keyid="é, k"`)
	require.NoError(t, err)
	assert.Equal(t, []string{`"@query-param";name="é, (b"`}, inputs["sig1"].CoveredComponents)
	assert.Equal(t, "é, k", inputs["sig1"].KeyID)
	assert.True(t, IsComponentCovered([]string{`"@method";`}, "@method"), "an empty parameter is not a difference")
}
