# Go 테스트 명령어 모음

SPECIFICATION_VERIFICATION_MATRIX.md에서 추출한 모든 Go 테스트 명령어들을 카테고리별로 정리한 문서입니다.

## 목차

1. [RFC 9421 HTTP 서명 테스트](#1-rfc-9421-http-서명-테스트)
2. [암호화 키 관리 테스트](#2-암호화-키-관리-테스트)
3. [DID 테스트](#3-did-테스트)
4. [블록체인 통합 테스트](#4-블록체인-통합-테스트)
5. [메시지 처리 테스트](#5-메시지-처리-테스트)
6. [세션 관리 테스트](#6-세션-관리-테스트)
7. [HPKE 암호화 테스트](#7-hpke-암호화-테스트)
8. [CLI 도구 검증](#8-cli-도구-검증)
9. [전체 테스트 실행](#9-전체-테스트-실행)

---

## 1. RFC 9421 HTTP 서명 테스트

### 1.1 Ed25519 서명 통합 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/rfc9421 -run 'TestIntegration/Ed25519'
```

### 1.2 ECDSA P-256 서명 통합 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/rfc9421 -run 'TestIntegration/ECDSA_P-256'
```

### 1.3 ECDSA Secp256k1 서명 통합 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/rfc9421 -run 'TestIntegration/ECDSA_Secp256k1'
```

### 1.4 메시지 빌더 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/rfc9421 -run 'TestMessageBuilder'
```

### 1.5 서명자 파라미터 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/rfc9421 -run 'TestSigner/.*Parameters'
```

### 1.6 검증자 Ed25519 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/rfc9421 -run 'TestVerifier/.*Ed25519'
```

### 1.7 검증자 ECDSA 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/rfc9421 -run 'TestVerifier/.*ECDSA'
```

### 1.8 변조된 서명 검증 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/rfc9421 -run 'TestVerifier/VerifySignature_with_tampered'
```

### 1.9 Nonce 생성 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/rfc9421 -run 'TestVerifier/NonceGeneration'
```

### 1.10 전체 RFC 9421 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/rfc9421
```

---

## 2. 암호화 키 관리 테스트

### 2.1 Secp256k1 키 생성 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/crypto/keys -run 'TestSecp256k1KeyPair/Generate'
```

### 2.2 Ed25519 키 생성 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/crypto/keys -run 'TestEd25519KeyPair/Generate'
```

### 2.3 PEM 형식 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/crypto/keys -run 'Test.*PEM'
```

### 2.4 암호화된 키 테스트

```bash
(cd adapters/keystore/file && go test -race ./...)
```

### 2.5 Secp256k1 서명 및 검증 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/crypto/keys -run 'TestSecp256k1KeyPair/SignAndVerify'
```

### 2.6 Ed25519 서명 및 검증 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/crypto/keys -run 'TestEd25519KeyPair/SignAndVerify'
```

### 2.7 전체 키 관리 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/crypto/keys
```

---

## 3. DID 테스트

### 3.1 DID 생성 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/did -run 'TestCreateDID'
```

### 3.2 DID 파싱 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/did -run 'TestParseDID'
```

### 3.3 전체 DID 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/did/...
```

---

## 4. 블록체인 통합 테스트

### 4.1 블록체인 프로바이더 설정 테스트

```bash
go test -v ./tests -run TestBlockchainProviderConfiguration
```

### 4.2 블록체인 체인 ID 테스트

```bash
go test -v ./tests -run TestBlockchainChainID
```

### 4.3 트랜잭션 서명 테스트

```bash
go test -v ./tests -run TestTransactionSigning
```

### 4.4 트랜잭션 전송 및 확인 테스트

```bash
go test -v ./tests -run TestTransactionSendAndConfirm
```

### 4.5 가스 추정 테스트

```bash
go test -v ./tests -run TestGasEstimation
```

### 4.6 컨트랙트 배포 테스트

```bash
go test -v ./tests -run TestContractDeployment
```

### 4.7 컨트랙트 상호작용 테스트

```bash
go test -v ./tests -run TestContractInteraction
```

### 4.8 컨트랙트 이벤트 테스트

```bash
go test -v ./tests -run TestContractEvents
```

### 4.9 전체 블록체인 테스트

```bash
go test -v ./tests -run TestBlockchain
```

---

## 5. 메시지 처리 테스트

### 5.1 Nonce 관리 테스트

#### 5.1.1 Nonce 생성 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/message/nonce -run 'TestNonceManager/GenerateNonce'
```

#### 5.1.2 재생 공격 탐지 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/message/nonce -run 'TestNonceManager/CheckReplay'
```

#### 5.1.3 Nonce 만료 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/message/nonce -run 'TestNonceManager/Expiration'
```

### 5.2 메시지 순서 관리 테스트

#### 5.2.1 시퀀스 단조성 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/message/order -run 'TestOrderManager/SeqMonotonicity'
```

#### 5.2.2 타임스탬프 순서 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/message/order -run 'TestOrderManager/TimestampOrder'
```

#### 5.2.3 시퀀스 검증 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/message/order -run 'TestOrderManager/ValidateSeq'
```

#### 5.2.4 순서 위반 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/message/order -run 'TestOrderManager/OutOfOrder'
```

### 5.3 중복 메시지 탐지 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/message/dedupe -run 'TestDetector/MarkAndDetectDuplicate'
```

### 5.4 메시지 검증 테스트

#### 5.4.1 재생 공격 탐지 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/message/validator -run 'TestValidateMessage/ReplayDetection'
```

#### 5.4.2 유효성 검증 및 통계 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/message/validator -run 'TestValidateMessage/ValidAndStats'
```

#### 5.4.3 순서 오류 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/message/validator -run 'TestValidateMessage/OutOfOrderError'
```

### 5.5 전체 메시지 처리 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/message/...
```

---

## 6. 세션 관리 테스트

### 6.1 세션 생성 및 관리 테스트

#### 6.1.1 중복 세션 ID 방지 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/session -run 'Test_7_1_1_1_DuplicateSessionIDPrevention'
```

#### 6.1.2 세션 ID 형식 검증 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/session -run 'Test_7_1_1_2_SessionIDFormatValidation'
```

#### 6.1.3 세션 메타데이터 설정 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/session -run 'Test_7_1_1_3_SessionMetadataSetup'
```

### 6.2 세션 수명 주기 테스트

#### 6.2.1 세션 TTL 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/session -run 'Test_7_2_1_1_SessionTTLTime'
```

#### 6.2.2 세션 정보 조회 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/session -run 'Test_7_2_1_2_SessionInfoRetrieval'
```

#### 6.2.3 만료된 세션 삭제 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/session -run 'Test_7_2_1_3_ExpiredSessionDeletion'
```

### 6.3 전체 세션 관리 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/session
```

---

## 7. HPKE 암호화 테스트

### 7.1 HPKE 기본 내보내기 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/hpke -run 'Test_HPKE_Base_Exporter_To_Session'
```

### 7.2 서버 서명 및 ACK 태그 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/hpke -run 'Test_ServerSignature_And_AckTag_HappyPath'
```

### 7.3 잘못된 키 거부 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/hpke -run 'Test_Client_ResolveKEM_WrongKey_Rejects'
```

### 7.4 전체 HPKE 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/hpke
```

---

## 8. CLI 도구 검증

### 8.1 자동 테스트

첫 명령은 두 도구의 명령, 키 파일, 암호 입력을 체인 없이 검사한다. 둘째 명령은 시뮬레이션 체인에서 두 도구로 에이전트를 등록하고, 바꾸고, 비활성화한다. 네트워크에는 연결하지 않는다.

```bash
go test ./cmd/sage-crypto ./cmd/sage-did ./internal/cli
(cd adapters/registry/ethereum/chaintest && go test -run TestTools .)
```

### 8.2 sage-crypto 직접 실행하기

임시 디렉터리에 키 저장소를 만들므로 `~/.sage`를 건드리지 않는다.

```bash
make build
export PATH="$PWD/build/bin:$PATH"
T="$(mktemp -d)"
echo test-passphrase > "$T/pass"
DID=did:sage:ethereum:test

sage-crypto generate "$DID" --keys "$T/keys" --passphrase-file "$T/pass"
sage-crypto generate "$DID" --name eth --type secp256k1 --keys "$T/keys" --passphrase-file "$T/pass"
sage-crypto generate "$DID" --role kem --keys "$T/keys" --passphrase-file "$T/pass"
sage-crypto generate "$DID" --role account --keys "$T/keys" --passphrase-file "$T/pass"
sage-crypto list --keys "$T/keys"
sage-crypto show "$DID" --role account --keys "$T/keys" --passphrase-file "$T/pass"
sage-crypto delete "$DID" --name eth --yes --keys "$T/keys"
```

`list`는 키 네 개를 이렇게 보여 준다.

```
DID                     ROLE     NAME  TYPE
did:sage:ethereum:test  kem            x25519
did:sage:ethereum:test  signing        ed25519
did:sage:ethereum:test  signing  eth   secp256k1
did:sage:ethereum:test  account        secp256k1
```

### 8.3 sage-did 직접 실행하기

레지스트리 컨트랙트, 이더가 든 account 키, 네트워크 파일이 필요하다. `register`는 `commit`을 실행하고 1분이 지나야 하고, `activate`는 활성화 대기 시간이 지나야 한다. 준비하는 방법은 [CLI 안내서](../cli/cli-guide-ko.md#네트워크-파일)에 있다.

```bash
sage-did commit did:sage:ethereum:my-agent --name "My agent" --endpoint https://agent.example
sage-did register did:sage:ethereum:my-agent
sage-did activate did:sage:ethereum:my-agent
sage-did resolve did:sage:ethereum:my-agent
sage-did update did:sage:ethereum:my-agent --endpoint https://moved.example
sage-did deactivate did:sage:ethereum:my-agent
```

---

## 9. 전체 테스트 실행

### 9.1 모든 테스트 실행 (간략)

```bash
go test ./...
```

### 9.2 모든 테스트 실행 (상세)

```bash
go test -v ./...
```

### 9.3 커버리지 포함 테스트

```bash
go test -cover ./...
```

### 9.4 헬스 체크 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/health
```

### 9.5 통합 테스트

```bash
go test -v ./tests/integration
```

---

## 테스트 실행 팁

### 특정 패키지만 테스트

```bash
# 특정 패키지 경로 지정
go test -v github.com/sage-x-project/sage/pkg/agent/[패키지명]
```

### 특정 테스트만 실행

```bash
# -run 플래그로 정규표현식 패턴 지정
go test -v [패키지경로] -run '[테스트명패턴]'
```

### 병렬 실행

```bash
# -parallel 플래그로 병렬 실행 수 지정
go test -v -parallel 4 ./...
```

### 타임아웃 설정

```bash
# -timeout 플래그로 전체 테스트 타임아웃 설정
go test -v -timeout 30m ./...
```

### 실패한 테스트만 재실행

```bash
# -failfast 플래그로 첫 실패 시 중단
go test -v -failfast ./...
```

---

## 테스트 카테고리별 실행 순서 권장사항

### 1단계: 기본 단위 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/crypto/keys
go test -v github.com/sage-x-project/sage/pkg/agent/core/rfc9421
```

### 2단계: 메시지 처리 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/core/message/...
```

### 3단계: 세션 및 암호화 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/session
go test -v github.com/sage-x-project/sage/pkg/agent/hpke
```

### 4단계: DID 및 블록체인 통합 테스트

```bash
go test -v github.com/sage-x-project/sage/pkg/agent/did/...
go test -v ./tests -run TestBlockchain
```

### 5단계: 전체 통합 테스트

```bash
go test -v ./tests/integration
go test -cover ./...
```

### 6단계: CLI 도구 검증

```bash
go test ./cmd/sage-crypto ./cmd/sage-did ./internal/cli
(cd adapters/registry/ethereum/chaintest && go test -run TestTools .)
```

직접 실행하는 명령은 [8장](#8-cli-도구-검증)에 있다.

---

## 문서 정보

- **생성일**: 2025-10-24
- **최종 업데이트**: 2026-12-25 (CLI 부분만)
- **출처**: SPECIFICATION_VERIFICATION_MATRIX.md
- **목적**: Go 테스트 및 CLI 명령어 체계적 정리 및 참조 문서
- **추가된 내용**: 8장 CLI 도구 검증 (sage-crypto, sage-did)
