# SAGE Crypto Package

SAGE (Secure Agent Guarantee Engine) 프로젝트의 암호화 기능을 제공하는 Go 패키지입니다.

## 주요 기능

- **키 쌍 생성**: Ed25519, Secp256k1, X25519, RS256 알고리즘 지원
- **키 내보내기/가져오기**: JWK (JSON Web Key), PEM 형식 지원
- **안전한 키 저장소**: 메모리 및 파일 기반 저장소
- **암호화된 키 저장**: 별도 모듈 `adapters/keystore/file`
- **키 회전**: 자동 키 회전 및 이력 관리
- **메시지 서명 및 검증**: 디지털 서명 생성 및 검증
- **ECDH 키 교환**: X25519 기반 키 협상 및 HPKE 지원
- **RFC 9421 지원**: HTTP Message Signatures 표준 준수
- **블록체인 통합**: Ethereum, Solana 주소 생성 및 검증

## 설치

```bash
go get github.com/sage-x-project/sage/crypto
```

## 아키텍처

### 패키지 구조

```
crypto/
├── types.go              # 핵심 인터페이스 정의
├── crypto.go             # 공통 유틸리티 함수
├── manager.go            # 중앙 집중식 키 관리자
├── wrappers.go           # 편의 래퍼 함수
├── algorithm_registry.go # 알고리즘 레지스트리 (RFC 9421 지원)
├── keys/                 # 키 생성 및 관리
│   ├── ed25519.go       # Ed25519 구현 (서명)
│   ├── secp256k1.go     # Secp256k1 구현 (Ethereum)
│   ├── x25519.go        # X25519 구현 (ECDH + HPKE)
│   ├── rs256.go         # RSA-PSS-SHA256 구현
│   ├── algorithms.go    # 알고리즘 등록
│   └── constructors.go  # 키 생성 팩토리
├── formats/              # 키 형식 변환
│   ├── jwk.go           # JWK 형식
│   └── pem.go           # PEM 형식
├── storage/              # 키 저장소
│   ├── memory.go        # 메모리 저장소
│   └── file.go          # 파일 저장소
├── rotation/             # 키 회전
│   └── rotator.go       # 키 회전 관리
└── chain/               # 블록체인 통합
    ├── types.go         # Chain Provider 인터페이스
    ├── registry.go      # Provider 레지스트리
    ├── key_mapper.go    # 키 타입 매핑
    ├── utils.go         # 유틸리티 함수
    ├── ethereum/        # Ethereum 지원
    │   ├── provider.go
    │   └── enhanced_provider.go
    └── solana/          # Solana 지원
        └── provider.go
```

## 빌드 방법

### CLI 도구 빌드

```bash
# 프로젝트 루트에서 실행
go build -o sage-crypto ./cmd/sage-crypto

# 또는 go install 사용
go install ./cmd/sage-crypto
```

### 테스트 실행

```bash
# 모든 테스트 실행
go test ./crypto/...

# 상세 출력과 함께 테스트
go test -v ./crypto/...

# 특정 패키지 테스트
go test ./crypto/keys
go test ./crypto/formats
go test ./crypto/storage
go test ./crypto/rotation
go test ./crypto/chain
go test ./crypto/chain/ethereum
go test ./crypto/chain/solana
```

## 사용 방법

### 1. 프로그래밍 방식 사용

#### 키 쌍 생성

```go
package main

import (
    "fmt"
    "github.com/sage-x-project/sage/crypto/keys"
)

func main() {
    // Ed25519 키 쌍 생성
    ed25519Key, err := keys.GenerateEd25519KeyPair()
    if err != nil {
        panic(err)
    }
    fmt.Printf("Ed25519 Key ID: %s\n", ed25519Key.ID())

    // Secp256k1 키 쌍 생성
    secp256k1Key, err := keys.GenerateSecp256k1KeyPair()
    if err != nil {
        panic(err)
    }
    fmt.Printf("Secp256k1 Key ID: %s\n", secp256k1Key.ID())
}
```

#### 키 내보내기/가져오기

```go
import (
    "github.com/sage-x-project/sage/crypto"
    "github.com/sage-x-project/sage/crypto/formats"
)

// JWK 형식으로 내보내기
exporter := formats.NewJWKExporter()
jwkData, err := exporter.Export(keyPair, crypto.KeyFormatJWK)

// JWK 형식에서 가져오기
importer := formats.NewJWKImporter()
importedKey, err := importer.Import(jwkData, crypto.KeyFormatJWK)

// PEM 형식으로 내보내기
pemExporter := formats.NewPEMExporter()
pemData, err := pemExporter.Export(keyPair, crypto.KeyFormatPEM)
```

#### 키 저장소 사용

```go
import "github.com/sage-x-project/sage/crypto/storage"

// 메모리 저장소 생성
memStorage := storage.NewMemoryKeyStorage()

// 파일 저장소 생성
fileStorage, err := storage.NewFileKeyStorage("./keys")

// 키 저장
err = fileStorage.Store("my-key", keyPair)

// 키 로드
loadedKey, err := fileStorage.Load("my-key")

// 키 목록 조회
keyIDs, err := fileStorage.List()
```

#### 메시지 서명 및 검증

```go
// 메시지 서명
message := []byte("Hello, SAGE!")
signature, err := keyPair.Sign(message)

// 서명 검증
err = keyPair.Verify(message, signature)
if err == nil {
    fmt.Println("Signature verified!")
}
```

#### X25519 키 교환 및 암호화

```go
import "github.com/sage-x-project/sage/crypto/keys"

// Alice와 Bob의 X25519 키 생성
aliceKey, _ := keys.GenerateX25519KeyPair()
bobKey, _ := keys.GenerateX25519KeyPair()

// Alice가 Bob의 공개키로 공유 비밀 생성
sharedSecret, _ := aliceKey.(*keys.X25519KeyPair).DeriveSharedSecret(
    bobKey.PublicKey().(*ecdh.PublicKey).Bytes(),
)

// 메시지 암호화
plaintext := []byte("Secret message")
nonce, ciphertext, _ := aliceKey.(*keys.X25519KeyPair).Encrypt(
    bobKey.PublicKey().(*ecdh.PublicKey).Bytes(),
    plaintext,
)

// Bob이 복호화
decrypted, _ := bobKey.(*keys.X25519KeyPair).DecryptWithX25519(
    aliceKey.PublicKey().(*ecdh.PublicKey).Bytes(),
    nonce,
    ciphertext,
)
```

#### HPKE를 사용한 안전한 키 교환

```go
import "github.com/sage-x-project/sage/crypto/keys"

// Sender: 공유 비밀 생성
info := []byte("application context")
exportCtx := []byte("shared secret")
enc, sharedSecret, _ := keys.HPKEDeriveSharedSecretToPeer(
    recipientPublicKey,
    info,
    exportCtx,
    32, // 32 바이트 비밀 생성
)

// Receiver: 같은 공유 비밀 복원
recoveredSecret, _ := keys.HPKEOpenSharedSecretWithPriv(
    recipientPrivateKey,
    enc,
    info,
    exportCtx,
    32,
)
// sharedSecret == recoveredSecret
```

#### 암호화된 키 저장

`github.com/sage-x-project/sage/adapters/keystore/file` 모듈이 키를 암호화한
파일에 보관한다. 이 패키지의 `KeyPair`가 아니라 `core` 모듈의 키 핸들을 쓴다.

```go
import "github.com/sage-x-project/sage/adapters/keystore/file"

store, err := file.Open("./secure-keys") // 권한 0700

// agentDID는 did.DID, passphrase는 secret.Bytes이다.
id := file.ID{DID: agentDID, Role: file.RoleSigning}
err = store.Create(id, file.KeyTypeEd25519, passphrase, file.WriteOptions{})

// 핸들로 서명한다. 개인키는 밖으로 나오지 않는다.
signer, err := store.Signer(id, passphrase)
```

### 2. CLI 도구 사용

`sage-crypto`는 에이전트의 키를 암호화된 키 저장소에 보관합니다. 기본 위치는 `~/.sage/keys`입니다. 키는 DID 하나에 속하고 역할이 하나 있습니다. 암호는 터미널에서 묻거나 `--passphrase-file`로 지정한 파일에서 읽습니다.

```bash
# Ed25519 서명 키를 만든다
sage-crypto generate did:sage:ethereum:my-agent
# 두 번째 서명 키를 secp256k1로 만든다
sage-crypto generate did:sage:ethereum:my-agent --name backup --type secp256k1
# 다른 에이전트가 암호화할 때 쓰는 X25519 키를 만든다
sage-crypto generate did:sage:ethereum:my-agent --role kem
# 레지스트리 트랜잭션 비용을 내는 Ethereum 계정을 만든다
sage-crypto generate did:sage:ethereum:my-agent --role account

# 저장소에 있는 키를 본다
sage-crypto list
# 공개키와 Ethereum 주소를 본다
sage-crypto show did:sage:ethereum:my-agent --role account

# 이전 버전이 파일에 쓴 키를 가져온다
sage-crypto import did:sage:ethereum:my-agent --name old --in mykey.jwk --format jwk

# 키를 완전히 지운다
sage-crypto delete did:sage:ethereum:my-agent --name old --yes
```

이 도구는 개인키를 출력하거나 내보내지 않고, 메시지에 서명하거나 서명을 검증하지도 않습니다. 그런 작업과 Solana 주소 생성에는 이 라이브러리의 패키지를 사용하세요. 에이전트를 등록하는 순서, 키를 교체하는 순서, 옛 명령 대신 쓸 명령은 [CLI 안내서](../cli/cli-guide-ko.md)에 있습니다.

## 블록체인 지원

### 지원되는 블록체인

| 블록체인 | 필요한 키 타입 | 주소 형식 | 공개키 복구 | 네트워크 |
|---------|--------------|----------|------------|---------|
| Ethereum | Secp256k1 | 0x로 시작하는 40자 hex | 아니오 | Mainnet, Sepolia, Holesky |
| Solana | Ed25519 | Base58 인코딩 (32 bytes) | 예 | Mainnet, Devnet, Testnet |

### 프로그래밍 방식으로 블록체인 주소 사용

```go
import (
    "github.com/sage-x-project/sage/crypto/chain"
    "github.com/sage-x-project/sage/crypto/keys"
)

// Ethereum 주소 생성
secp256k1Key, _ := keys.GenerateSecp256k1KeyPair()
ethProvider, _ := chain.GetProvider(chain.ChainTypeEthereum)
ethAddress, _ := ethProvider.GenerateAddress(
    secp256k1Key.PublicKey(), 
    chain.NetworkEthereumMainnet,
)

// Solana 주소 생성
ed25519Key, _ := keys.GenerateEd25519KeyPair()
solProvider, _ := chain.GetProvider(chain.ChainTypeSolana)
solAddress, _ := solProvider.GenerateAddress(
    ed25519Key.PublicKey(),
    chain.NetworkSolanaMainnet,
)

// 키로부터 모든 호환 주소 생성
addresses, _ := chain.AddressFromKeyPair(secp256k1Key)
for chainType, address := range addresses {
    fmt.Printf("%s: %s\n", chainType, address.Value)
}

// 주소 파싱 및 검증
parsedAddr, _ := chain.ParseAddress("0x742d35Cc6634C0532925a3b844Bc9e7595f2bd80")
fmt.Printf("Chain: %s, Network: %s\n", parsedAddr.Chain, parsedAddr.Network)

// Solana 주소에서 공개키 복구
solPubKey, _ := solProvider.GetPublicKeyFromAddress(
    ctx, 
    "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
    chain.NetworkSolanaMainnet,
)
```

### 새로운 블록체인 추가하기

새로운 블록체인을 지원하려면 `ChainProvider` 인터페이스를 구현하세요:

```go
type MyChainProvider struct{}

func (p *MyChainProvider) ChainType() chain.ChainType {
    return "mychain"
}

func (p *MyChainProvider) GenerateAddress(publicKey crypto.PublicKey, network chain.Network) (*chain.Address, error) {
    // 주소 생성 로직 구현
}

// 다른 메서드들 구현...

// Provider 등록
func init() {
    chain.RegisterProvider(&MyChainProvider{})
}
```

## 보안 고려사항

1. **키 파일 권한**: `storage.NewFileKeyStorage`는 개인키를 암호화하지 않고 `0600` 권한의 파일에 씁니다. `sage-crypto`의 키 저장소(`adapters/keystore/file`)는 개인키를 암호화합니다.

2. **키 회전**: 정기적인 키 회전을 권장합니다. 에이전트의 옛 키는 어떤 검증자도 쓰지 않을 때까지 남겨 두세요. 순서는 [CLI 안내서](../cli/cli-guide-ko.md#서명-키-교체하기)에 있습니다.

3. **저장소 보안**: 파일 기반 저장소를 사용할 때는 디렉토리 권한을 적절히 설정하세요.

## 지원되는 알고리즘

| 알고리즘 | 타입 | 용도 | RFC 9421 | 서명 | 암호화 | 키 교환 |
|---------|------|------|----------|------|--------|---------|
| **Ed25519** | EdDSA | 디지털 서명 | Yes (ed25519) | Yes | No | No |
| **Secp256k1** | ECDSA | 서명, 블록체인 | Yes (es256k) | Yes | No | No |
| **X25519** | ECDH | 키 교환, 암호화 | No | No | Yes | Yes |
| **RS256** | RSA | 서명, 암호화 | Yes (rsa-pss-sha256) | Yes | Yes | No |

### 알고리즘 특징

- **Ed25519**: 빠르고 안전한 EdDSA 서명 알고리즘 (Curve25519 기반)
- **Secp256k1**: Bitcoin과 Ethereum에서 사용되는 ECDSA 타원 곡선
- **X25519**: ECDH(Elliptic Curve Diffie-Hellman) 키 교환, HPKE 지원
- **RS256**: RSA-PSS-SHA256, 2048-bit 키 길이

## 지원되는 형식

- **JWK (JSON Web Key)**: JSON 기반의 표준 키 형식
- **PEM (Privacy Enhanced Mail)**: Base64로 인코딩된 텍스트 형식

## 문제 해결

여기에는 라이브러리의 오류를 적었습니다. `sage-crypto`의 오류는 [CLI 안내서](../cli/cli-guide-ko.md#문제-해결)에 있습니다.

### 키를 찾을 수 없음
```
Error: key not found
```
저장소 디렉토리와 키 ID를 확인하세요.

### 권한 오류
```
failed to create key storage directory: permission denied
```
디렉토리에 대한 쓰기 권한이 있는지 확인하세요.

### 잘못된 키 타입
```
Error: invalid public key: Ethereum requires secp256k1 keys
```
블록체인에 맞는 키 타입을 사용하세요:
- Ethereum: Secp256k1
- Solana: Ed25519

### 지원되지 않는 블록체인
```
Error: unsupported chain: bitcoin
```
현재 Ethereum과 Solana만 지원됩니다. 새로운 블록체인은 ChainProvider를 구현하여 추가할 수 있습니다.

## 라이선스

SAGE 프로젝트의 일부로 제공됩니다.