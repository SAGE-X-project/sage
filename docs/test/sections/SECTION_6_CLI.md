## 6. CLI 도구

> **2026-12-25에 다시 썼다.** 두 도구를 SAGE 0.9.0-draft.1.1에 맞춰 새로 만들면서 명령이 바뀌었다. 2025-10-25에 옛 명령으로 확인한 기록은 git 이력에 있다. 명령의 사용법은 [CLI 안내서](../../cli/cli-guide-ko.md)에 있다.

### 6.1 시험항목과 지금의 명령

명세서의 시험항목 13개를 지금의 명령에 대응시키면 다음과 같다. 넷은 대응하는 명령이나 옵션이 없다.

| 항목 | 명세서의 내용 | 지금의 명령 |
|---|---|---|
| 6.1.1.1 | 키쌍을 생성한다 | `sage-crypto generate DID` |
| 6.1.1.2 | `--type secp256k1` 옵션이 동작한다 | `sage-crypto generate DID --type secp256k1` |
| 6.1.1.3 | `--type ed25519` 옵션이 동작한다 | `sage-crypto generate DID --type ed25519` |
| 6.1.2.1 | 메시지에 서명한다 | 없다. 서명은 라이브러리로 한다 |
| 6.1.2.2 | 서명을 검증한다 | 없다. 검증은 라이브러리로 한다 |
| 6.1.3.1 | Ethereum 주소를 만든다 | `sage-crypto show DID --role account` |
| 6.2.1.1 | DID를 등록한다 | `sage-did commit`, `sage-did register`, `sage-did activate`를 차례로 실행한다 |
| 6.2.1.2 | `--chain ethereum` 옵션이 동작한다 | 옵션이 없다. 체인은 DID에 들어 있다 |
| 6.2.2.1 | DID를 조회한다 | `sage-did resolve DID` |
| 6.2.2.2 | DID 목록을 조회한다 | 없다 |
| 6.2.3.1 | 메타데이터를 수정한다 | `sage-did update DID --endpoint URL` |
| 6.2.3.2 | DID를 비활성화한다 | `sage-did deactivate DID` |
| 6.2.3.3 | DID를 검증한다 | `sage-did resolve DID`를 쓴다. 검증자가 받아들이지 않으면 실패한다 |

### 6.2 자동 테스트

```bash
go test ./cmd/sage-crypto ./cmd/sage-did ./internal/cli
(cd adapters/registry/ethereum/chaintest && go test -run TestTools .)
```

- 첫 명령은 두 도구의 명령, 키 파일, 암호 입력을 체인 없이 검사한다.
- 둘째 명령은 시뮬레이션 체인에서 두 도구로 에이전트를 등록하고, 바꾸고, 비활성화한다.

`go test ./tests/integration -run Test_6`은 항목 번호가 같지만 `pkg`의 함수만 부르고 두 도구는 실행하지 않는다.

### 6.3 sage-crypto 직접 실행하기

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

통과 기준은 다음과 같다.

- 명령이 모두 종료 코드 0으로 끝난다.
- `show`가 출력한 주소는 `0x`로 시작하고 16진수 40자리가 이어지며, EIP-55 체크섬이 맞다.
- 어느 명령도 개인키를 출력하지 않는다.

### 6.4 sage-did 직접 실행하기

레지스트리 컨트랙트, 이더가 든 account 키, 네트워크 파일이 필요하다. `register`는 `commit`을 실행하고 1분이 지나야 하고, `activate`는 활성화 대기 시간이 지나야 한다. 준비하는 방법은 [CLI 안내서](../../cli/cli-guide-ko.md#네트워크-파일)에 있다.

```bash
sage-did commit did:sage:ethereum:my-agent --name "My agent" --endpoint https://agent.example
sage-did register did:sage:ethereum:my-agent
sage-did activate did:sage:ethereum:my-agent
sage-did resolve did:sage:ethereum:my-agent
sage-did update did:sage:ethereum:my-agent --endpoint https://moved.example
sage-did deactivate did:sage:ethereum:my-agent
```

통과 기준은 다음과 같다.

- 활성화한 블록이 확정된 뒤에는 `resolve`가 `"accepted": true`를 출력하고 종료 코드 0으로 끝난다.
- 비활성화한 블록이 확정된 뒤에는 `resolve`가 `"accepted": false`를 출력하고 종료 코드 1로 끝난다.
