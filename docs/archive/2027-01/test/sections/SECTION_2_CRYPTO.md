## 2. 암호화 키 관리

### 2.1 키 생성

#### 2.1.1 Secp256k1 키 생성 (32바이트 개인키)

**시험항목**: Secp256k1 키 쌍 생성 (Ethereum 호환)

**Go 테스트**:

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/crypto/keys -run 'TestSecp256k1KeyPair/Generate'
```

**CLI 검증**:

```bash
T="$(mktemp -d)"
echo test-passphrase > "$T/pass"
./build/bin/sage-crypto generate did:sage:ethereum:test --type secp256k1 \
  --keys "$T/keys" --passphrase-file "$T/pass"
```

공개키를 16진수 130자리(65바이트)로 출력한다. 개인키는 암호화된 키 저장소에만 있다.

**예상 결과**:

```
--- PASS: TestSecp256k1KeyPair/Generate (0.00s)
    keys_test.go:XX: Private key size: 32 bytes
    keys_test.go:XX: Public key size: 33/65 bytes (compressed/uncompressed)
```

**검증 방법**:

- 개인키 크기 = 32 bytes 확인
- 공개키 압축 형식 = 33 bytes 확인
- 공개키 비압축 형식 = 65 bytes 확인
- Ethereum 호환성 확인

**통과 기준**:

-  Secp256k1 키 생성 성공
-  개인키 = 32 bytes
-  공개키 형식 정확
-  Ethereum 호환

**실제 테스트 결과** (2025-10-23):

```
=== RUN   TestSecp256k1KeyPair/GenerateKeyPair
===== 2.1.1 Secp256k1 Key Generation and Verification =====
[PASS] Secp256k1 key pair generated successfully
[PASS] Key type confirmed: Secp256k1
[PASS] Private key size validated: 32 bytes
[PASS] Public key size validated: 65 bytes (uncompressed)
[PASS] Ethereum address generated
[PASS] Signature generated: 65 bytes (Ethereum format)
[PASS] Signature verification successful - Key is cryptographically valid
--- PASS: TestSecp256k1KeyPair/GenerateKeyPair (0.04s)
```

**검증 데이터**:
- 테스트 데이터 파일: `testdata/keys/secp256k1_key_generation.json`
- 상태:  PASS
- Private key: 32 bytes (verified)
- Uncompressed public key: 65 bytes (verified)
- Signature size: 65 bytes (Ethereum format with recovery byte)

---

---

#### 2.1.2 Ed25519 키 생성 (32바이트 공개키, 64바이트 비밀키)

**시험항목**: Ed25519 키 쌍 생성 및 크기 확인

**Go 테스트**:

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/crypto/keys -run 'TestEd25519KeyPair/Generate'
```

**CLI 검증**:

```bash
T="$(mktemp -d)"
echo test-passphrase > "$T/pass"
./build/bin/sage-crypto generate did:sage:ethereum:test --type ed25519 \
  --keys "$T/keys" --passphrase-file "$T/pass"
```

공개키를 16진수 64자리(32바이트)로 출력한다. 개인키는 암호화된 키 저장소에만 있다.

**예상 결과**:

```
--- PASS: TestEd25519KeyPair/Generate (0.00s)
    keys_test.go:XX: Public key size: 32 bytes
    keys_test.go:XX: Private key size: 64 bytes
```

**검증 방법**:

- 공개키 크기 = 32 bytes 확인
- 비밀키 크기 = 64 bytes 확인
- JWK 형식 유효성 확인

**통과 기준**:

-  Ed25519 키 생성 성공
-  공개키 = 32 bytes
-  비밀키 = 64 bytes
-  JWK 형식 정확

**실제 테스트 결과** (2025-10-23):

```
=== RUN   TestEd25519KeyPair/GenerateKeyPair
===== 2.1.2 Ed25519 Key Generation and Verification =====
[PASS] Ed25519 key pair generated successfully
[PASS] Key type confirmed: Ed25519
[PASS] Public key size validated: 32 bytes
[PASS] Private key size validated: 64 bytes
[PASS] Signature generated: 64 bytes (Ed25519 format)
[PASS] Signature verification successful - Key is cryptographically valid
--- PASS: TestEd25519KeyPair/GenerateKeyPair (0.04s)
```

**검증 데이터**:
- 테스트 데이터 파일: `testdata/keys/ed25519_key_generation.json`
- 상태:  PASS
- Public key: 32 bytes (verified)
- Private key: 64 bytes (verified)
- Signature size: 64 bytes (Ed25519 standard)

---

---

### 2.2 키 저장

#### 2.2.1 PEM 형식 저장

**시험항목**: PEM 형식으로 키 저장/로드 (Ed25519만 지원)

**Go 테스트**:

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/crypto/keys -run 'Test.*PEM'
```

**예상 결과**:

```
--- PASS: TestEd25519KeyPairPEM (0.00s)
```

**검증 방법**:

- PEM 헤더/푸터 존재 확인
- Base64 인코딩 확인
- 저장 후 로드 가능 확인

**통과 기준**:

-  PEM 형식 저장 성공
-  PEM 형식 로드 성공
-  키 일치 확인

---

**실제 테스트 결과** (2025-10-23):

 **Ed25519 - PASS** (`TestEd25519KeyPairPEM`)
- PEM format: PKCS#8 DER encoding
- File permissions: 0600 (verified)
- Custom path support:  (via `os.WriteFile(customPath, ...)`)
- Load and verify:  (signature validation passed)
- Public key PEM export: 
- Data file: `testdata/keys/ed25519_pem_storage.json`

 **Secp256k1 - NOT SUPPORTED**
- **Reason**: x509 package only supports NIST curves (P-256, P-384, P-521)
- **Alternative**: Use the encrypted key store `adapters/keystore/file` (see 2.2.2)
- **Error**: `x509: unknown curve while marshaling to PKCS#8`

---

---

#### 2.2.2 암호화 저장

**시험항목**: 패스프레이즈로 암호화한 키 파일 (Ed25519, Secp256k1, X25519)

암호화 저장은 별도 모듈 `adapters/keystore/file`이 맡는다. 예전 `pkg/agent/crypto/vault` 패키지와 그 테스트는 삭제했다.

**Go 테스트**:

```bash
cd adapters/keystore/file && go test -race ./...
```

**통과 기준**:

- 올바른 패스프레이즈로 읽은 키가 저장한 키와 같다
- 틀린 패스프레이즈와 빈 패스프레이즈를 거부한다
- 헤더의 어느 항목을 바꿔도 파일을 거부한다
- 그룹이나 다른 사용자가 접근할 수 있는 파일과 디렉토리를 거부한다 (Unix)

---

### 2.3 서명/검증

#### 2.3.1 Secp256k1 서명/검증

**시험항목**: Secp256k1 ECDSA 서명/검증 및 주소 복구

**Go 테스트**:

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/crypto/keys -run 'TestSecp256k1KeyPair/SignAndVerify'
```

**예상 결과**:

```
--- PASS: TestSecp256k1KeyPair/SignAndVerify (0.01s)
    secp256k1_test.go:308: [PASS] Signature generation successful
    secp256k1_test.go:309:   Signature size: 65 bytes (expected: 65 bytes)
    secp256k1_test.go:316: [PASS] Signature verification successful
    secp256k1_test.go:328: [PASS] Address recovery successful (Ethereum compatible)
```

**검증 방법**:

- ECDSA 서명 생성 확인 (65 bytes)
- 서명 검증 성공 확인 (`keyPair.Verify()`)
- Ethereum 주소 복구 확인 (`ethcrypto.SigToPub()`)
- 변조 탐지 확인

**통과 기준**:

-  Secp256k1 서명 생성 (65 bytes)
-  검증 성공
-  Ethereum 호환 (주소 복구)
-  변조 탐지

---

**실제 테스트 결과** (2025-10-23):

 **Secp256k1 - PASS** (`TestSecp256k1KeyPair/SignAndVerify`)
- Signature generation:  (using `keyPair.Sign()` → ECDSA)
- Signature size: 65 bytes (64 bytes ECDSA + 1 byte recovery v)
- Signature verification:  (using `keyPair.Verify()`)
- Address recovery:  (Ethereum compatible via `ethcrypto.SigToPub()`)
- Tamper detection:
  - Wrong message:  (correctly rejected with `crypto.ErrInvalidSignature`)
  - Modified signature:  (correctly rejected with `crypto.ErrInvalidSignature`)
- Data file: `testdata/keys/secp256k1_sign_verify.json`

**기능 구현:**
- 서명 생성: `pkg/agent/crypto/keys/secp256k1.go` - `Sign()`
- 서명 검증: `pkg/agent/crypto/keys/secp256k1.go` - `Verify()`
- 주소 복구: `github.com/ethereum/go-ethereum/crypto` - `SigToPub()`

---

---

#### 2.3.2 Ed25519 서명/검증 (64바이트 서명)

**시험항목**: Ed25519 서명 생성 및 검증

**Go 테스트**:

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/crypto/keys -run 'TestEd25519KeyPair/SignAndVerify'
```

**예상 결과**:

```
--- PASS: TestEd25519KeyPair/SignAndVerify (0.00s)
    ed25519_test.go:284: [PASS] Signature generation successful
    ed25519_test.go:285:   Signature size: 64 bytes (expected: 64 bytes)
    ed25519_test.go:291: [PASS] Signature verification successful
    ed25519_test.go:298: [PASS] Tamper detection: Wrong message rejected
```

**검증 방법**:

- 서명 크기 = 64 bytes 확인
- 유효한 서명 검증 성공 확인 (`keyPair.Verify()`)
- 변조된 메시지 검증 실패 확인
- 변조된 서명 검증 실패 확인

**통과 기준**:

-  서명 생성 성공 (64 bytes)
-  검증 성공
-  변조 탐지

---

**실제 테스트 결과** (2025-10-23):

 **Ed25519 - PASS** (`TestEd25519KeyPair/SignAndVerify`)
- Signature generation:  (using `keyPair.Sign()` → EdDSA)
- Signature size: 64 bytes (exactly)
- Signature verification:  (using `keyPair.Verify()`)
- Tamper detection:
  - Wrong message:  (correctly rejected with `crypto.ErrInvalidSignature`)
  - Modified signature:  (correctly rejected with `crypto.ErrInvalidSignature`)
- Data file: `testdata/keys/ed25519_sign_verify.json`

**기능 구현:**
- 서명 생성: `pkg/agent/crypto/keys/ed25519.go` - `Sign()`
- 서명 검증: `pkg/agent/crypto/keys/ed25519.go` - `Verify()`
- Native: `crypto/ed25519` 표준 라이브러리 사용

---

---

