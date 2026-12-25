# SAGE 명령줄 도구

에이전트를 등록하고 관리할 때 두 도구를 쓴다.

- `sage-crypto`는 에이전트의 개인키를 암호화된 키 저장소에 보관한다.
- `sage-did`는 `ethereum` 체인의 레지스트리에 에이전트를 등록하고, 등록한 내용을 바꾸고, 검증자가 무엇을 받아들이는지 보여 준다.

두 도구는 SAGE 0.9.0-draft.1.1을 따른다. 이 문서는 할 일을 기준으로 나누었다. 명령마다 `--help`를 붙이면 플래그를 볼 수 있다.

- [설치하기](#설치하기)
- [파일이 있는 곳](#파일이-있는-곳)
- [키](#키)
- [암호](#암호)
- [네트워크 파일](#네트워크-파일)
- [에이전트 등록하기](#에이전트-등록하기)
- [엔드포인트와 기능 목록 바꾸기](#엔드포인트와-기능-목록-바꾸기)
- [서명 키 교체하기](#서명-키-교체하기)
- [kem 키 교체하기](#kem-키-교체하기)
- [키를 잃어버렸거나 도난당했을 때](#키를-잃어버렸거나-도난당했을-때)
- [에이전트를 비활성화하고 되살리기](#에이전트를-비활성화하고-되살리기)
- [에이전트를 끝내고 스테이크 돌려받기](#에이전트를-끝내고-스테이크-돌려받기)
- [에이전트 카드](#에이전트-카드)
- [이전 도구의 키 가져오기](#이전-도구의-키-가져오기)
- [옛 명령 대신 쓸 명령](#옛-명령-대신-쓸-명령)
- [문제 해결](#문제-해결)

## 설치하기

```bash
git clone --branch spec/0.9.0-draft.1.1 https://github.com/sage-x-project/sage.git
cd sage
make build-crypto build-did
export PATH="$PWD/build/bin:$PATH"
sage-crypto --version
sage-did --version
```

도구는 `build/bin`에 생긴다. `make install`은 도구를 Go의 `bin` 디렉터리에 설치한다.

첫 명령에 적힌 브랜치를 쓴다. `main` 브랜치와 `v1.5.2`까지의 릴리스에는 이름이 같은 이전 도구가 있고, 그 도구는 개인키를 화면이나 평문 파일로 내보낸다. 0.9.0의 첫 릴리스 전까지는 `--version`이 둘 다 `1.5.2`를 출력한다. `import` 명령은 새 `sage-crypto`에만 있다.

## 파일이 있는 곳

| 경로 | 들어 있는 것 | 바꾸는 플래그 |
|---|---|---|
| `~/.sage/keys/` | 키마다 암호화된 파일이 하나씩 있다 | `--keys` |
| `~/.sage/network.json` | 네트워크, 레지스트리, 노드를 적는다 | `--network` |
| `~/.sage/applications/` | `commit`과 `register` 사이의 등록 신청을 보관한다 | |
| `~/.sage/registered/` | 어느 레지스트리에 어떤 DID를 등록했는지 적어 둔다 | |

도구는 `~/.sage`를 현재 사용자만 읽을 수 있게 만든다. 이미 있는 디렉터리이면 권한을 바꾸지 않는다. 다른 사용자가 읽지 못하게 하려면 `chmod 700 ~/.sage`를 실행한다. Linux와 macOS에서는 다른 사용자가 읽을 수 있는 디렉터리나 키 파일을 키 저장소가 거부한다. Windows에서는 이것을 검사하지 않으므로, 본인만 접근할 수 있는 곳에 디렉터리를 둔다. Windows에서는 `sage-did`가 자기 파일을 잠그지도 못하므로, 같은 DID로 `commit`을 동시에 두 번 실행하지 않는다.

DID에는 네트워크 이름이 들어 있지 않다. 같은 DID를 두 네트워크에서 쓰려면 네트워크마다 `--keys` 디렉터리와 `--network` 파일을 따로 둔다. 등록 하나를 진행하는 명령에는 모두 같은 `--network`, `--keys`, `--account`를 붙인다. 명령이 다음 할 일로 출력하는 줄에는 그 명령에 붙인 옵션이 그대로 들어 있다.

## 키

키는 DID 하나에 속하고 역할이 하나 있다.

| 역할 | 종류 | 쓰임 |
|---|---|---|
| `signing` (기본값) | `ed25519` (기본값) 또는 `secp256k1` | 메시지에 서명하고, 에이전트가 이 키를 갖고 있음을 증명한다 |
| `kem` | `x25519` | 다른 에이전트가 이 키로 암호화해서 보낸다 |
| `account` | `secp256k1` | 트랜잭션 비용을 내고, 레지스트리에서 에이전트를 소유한다 |

```bash
sage-crypto generate did:sage:ethereum:my-agent
sage-crypto list
sage-crypto show did:sage:ethereum:my-agent
```

`list`는 암호를 묻지 않는다. 그래서 목록의 내용은 검증된 것이 아니다. `show`는 키를 복호화해서 공개키를 출력한다. account 키이면 주소도 출력한다.

같은 DID에 같은 역할의 키를 여러 개 두려면 이름을 다르게 붙인다. 이름에는 영문 소문자, 숫자, `-`를 쓴다. 첫 키에는 보통 이름을 붙이지 않는다.

```bash
sage-crypto generate did:sage:ethereum:my-agent --name backup --type secp256k1
```

개인키를 출력하거나 내보내는 명령은 없다. 백업하려면 디렉터리를 복사한다. 복사본도 암호화되어 있다. 암호는 다른 곳에 보관한다.

```bash
cp -Rp ~/.sage/keys /path/to/backup
sage-crypto list --keys /path/to/backup
```

account 키가 가장 중요하다. 이 키를 잃으면 아무도 에이전트의 등록 내용을 바꿀 수 없고, 계정에 있는 돈도 잃는다.

`sage-crypto delete`는 키를 완전히 지우며, `--yes`를 붙여야 실행된다. 레지스트리에 올라 있는 키는 [아래 순서](#서명-키-교체하기)대로 교체한 다음에 지운다.

## 암호

도구는 터미널에서 암호를 묻는다. 새 키를 만들 때는 두 번 묻는다. 키마다 암호가 달라도 된다.

스크립트에서는 첫 줄에 암호를 적은 파일을 쓴다.

```bash
sage-crypto show did:sage:ethereum:my-agent --passphrase-file /path/to/passphrase
```

- 본인만 읽을 수 있게 파일의 권한을 바꾼다(`chmod 600`). 도구는 이 권한을 검사하지 않는다.
- 명령 하나는 암호 파일 하나를 읽는다. 그래서 그 명령이 여는 키는 모두 암호가 같아야 한다. `commit`은 account 키, 서명 키, kem 키를 연다.
- 키의 암호를 바꾸는 명령은 없다.
- 암호나 개인키를 받는 플래그와 환경 변수는 없다. 같은 컴퓨터의 다른 사용자가 읽을 수 있기 때문이다.

## 네트워크 파일

`sage-did`는 `~/.sage/network.json`을 읽는다.

```json
{
  "chainId": 11155111,
  "registry": "0x0123456789012345678901234567890123456789",
  "endpoints": ["https://node-a.example/key", "https://node-b.example/key"]
}
```

| 항목 | 뜻 |
|---|---|
| `chainId` | 네트워크의 EIP-155 번호를 적는다 |
| `registry` | 레지스트리 컨트랙트의 주소를 적는다 |
| `endpoints` | 서로 다른 운영자가 돌리는 노드 두 개 이상의 JSON-RPC URL을 적는다 |
| `singleTrustedNode` | `true`이면 엔드포인트를 하나만 적는다. 직접 운영하는 노드에만 쓴다 |
| `confirmations` | `0`(기본값)이면 확정된 블록을 읽는다. 다른 수를 적으면 최신 블록에서 그 수만큼 앞선 블록을 읽는다. 블록을 확정하지 않는 네트워크에서 쓴다 |
| `maxBlockAge` | 읽는 블록이 얼마나 오래되어도 되는지 `"5m"`처럼 적는다. 기본값은 `"30m"`이다 |

모든 노드의 답이 같아야 결과를 받아들인다. 엔드포인트는 `https` URL이어야 한다. 자기 컴퓨터에 있는 노드에는 `http`도 쓸 수 있다.

```json
{
  "chainId": 31337,
  "registry": "0x0123456789012345678901234567890123456789",
  "endpoints": ["http://127.0.0.1:8545"],
  "singleTrustedNode": true,
  "confirmations": 1,
  "maxBlockAge": "5m"
}
```

이런 노드는 일정한 간격으로 블록을 만들어야 한다. 예를 들어 `anvil --block-time 2`로 실행한다. 트랜잭션이 올 때만 블록을 만드는 노드에서는 트랜잭션이 끝내 확인되지 않는다.

RPC URL에는 접근 키가 들어 있는 경우가 많다. 이 파일에도 `chmod 600`을 적용한다.

**레지스트리 주소에는 기본값이 없다.** 등록하려면 [sage-contracts](https://github.com/SAGE-X-project/sage-contracts)(`v1/ethereum`)의 레지스트리 컨트랙트를 새로 배포해야 한다. 이전에 배포한 레지스트리의 기록은 키 증명에 관한 0.9.0-draft.1.1의 규칙을 만족하지 않으므로 새 코드가 받아들이지 않는다. 그 에이전트들은 다시 등록한다.

## 에이전트 등록하기

등록은 트랜잭션 세 개로 하고, 그 사이에 두 번 기다린다. 레지스트리에는 처음에 해시만 보이므로, 짐작할 수 없는 DID이면 다른 사람이 먼저 가로챌 수 없다.

**1. DID를 정한다.** `did:sage:ethereum:` 뒤에 식별자를 붙인다. 식별자에는 영문자, 숫자, `-`, `.`, `_`, `~`를 쓰고, 콜론으로 여러 부분으로 나눌 수 있다. 예제에서는 `did:sage:ethereum:my-agent`를 쓴다.

관례로는 소문자로 적은 계정 주소를 식별자로 쓰고, 그 뒤에 `:`와 숫자를 붙이기도 한다. 이 주소는 `commit` 트랜잭션에서 누구나 볼 수 있다. 그래서 기다리는 동안 다른 사람이 주소로 DID를 짐작해 먼저 등록할 수 있다. 그러면 스테이크는 돌려받지만 그 DID는 쓸 수 없다. `commit`의 해시는 아무도 짐작할 수 없는 부분이 있는 DID만 지켜 준다. 주소 뒤에 긴 난수를 붙이면 관례를 지키면서도 짐작할 수 없는 DID가 된다.

**2. 키를 만든다.**

```bash
sage-crypto generate did:sage:ethereum:my-agent
sage-crypto generate did:sage:ethereum:my-agent --role kem
sage-crypto generate did:sage:ethereum:my-agent --role account
```

**3. 마지막 명령이 출력한 주소로 이더를 보낸다.** 레지스트리에 맡기는 스테이크와 트랜잭션 세 개의 수수료를 낼 만큼 필요하다. 도구는 계정이 가장 비싼 경우의 수수료까지 낼 수 있어야 진행한다. 실제로 드는 수수료는 그보다 적다. 주소는 다음 명령으로 다시 볼 수 있다.

```bash
sage-crypto show did:sage:ethereum:my-agent --role account
```

**4. commit을 실행한다.** 스테이크가 얼마인지 보여 주고, `yes`를 입력하면 진행한다. 스크립트에서는 `--yes`를 붙인다. 그러면 레지스트리가 요구하는 스테이크를 얼마든 그대로 낸다. `--max-fee`는 수수료만 제한한다.

```bash
sage-did commit did:sage:ethereum:my-agent --name "My agent" --endpoint https://agent.example
```

`--description`으로 설명을 붙일 수 있고, `--capabilities FILE`로 JSON 객체 하나가 든 기능 목록 파일을 지정할 수 있다. `--max-fee`는 트랜잭션에 낼 수 있는 최대 수수료이며 기본값은 0.02 이더다. 서명 키를 여러 개 올리려면 `--key`를 여러 번 쓴다. `""`는 이름이 없는 키를 가리킨다.

```bash
sage-did commit did:sage:ethereum:my-agent --name "My agent" --endpoint https://agent.example \
  --key "" --key backup --capabilities capabilities.json
```

엔드포인트는 `https://agent.example`처럼 `https`와 소문자로 쓴 호스트만 적고, 포트는 443이 아닐 때만 붙인다. `https://agent.example/`나 `https://agent.example/messages` 같은 주소도 `commit`과 `update`가 받지만 경고를 보여 준다. SAGE의 HTTP 전송을 쓰는 에이전트는 그런 주소에 연결하지 못하기 때문이다.

검증자는 목록에서 첫 번째 `secp256k1` 키를 쓴다. 그런 키가 없으면 첫 번째 `ed25519` 키를 쓴다.

`--no-kem`을 붙이면 kem 키 없이 등록한다. 그러면 다른 에이전트가 이 에이전트에게 암호화해서 보낼 수 없다.

이 컴퓨터에서 전에 등록한 DID이면 `commit`이 거부한다. 다른 사람이 이미 등록한 DID인지는 다음 단계에서야 레지스트리가 알려 주는데, 그때는 스테이크를 이미 낸 뒤다. 노드가 DID를 미리 알아도 괜찮으면 `sage-did resolve`를 먼저 실행한다. 아직 등록되지 않은 DID이면 `agent not registered`로 끝난다.

**5. 1분 뒤부터 55분 안에 register를 실행한다.**

```bash
sage-did register did:sage:ethereum:my-agent
```

`register`는 `commit`이 `~/.sage/applications/`에 써 둔 파일을 읽는다. 등록이 끝나면 그 파일을 지우고 `~/.sage/registered/`에 기록을 남긴다. 레지스트리는 같은 DID를 한 번만 받고 `close`를 한 뒤에도 다시 받지 않으므로, 그때부터 `commit`은 이 DID를 돈을 내기 전에 거부한다. `register`는 55분 안에 실행한다. 트랜잭션이 처리될 시간도 필요하므로, 1시간이 끝나기 5분 전부터는 도구가 보내지 않는다.

`register`는 몇 분이 걸릴 수 있다. 노드가 DID를 한 번 본 뒤에는, 노드 하나가 트랜잭션을 거부하거나 답하지 않아도 등록이 끝날 때까지 다시 시도한다. Ctrl-C를 누른 뒤에도 1분쯤 더 걸릴 수 있고, 한 번 더 누르면 바로 끝난다. 같은 계정으로 앞서 실행한 명령이 `may still succeed`로 끝났으면 그 트랜잭션부터 찾아본다. 노드가 그 트랜잭션을 붙잡아 두었다가 지금 내보내서 `register`를 방해할 수 있다.

이 단계부터는 누구나 DID와 공개키를 볼 수 있다. 모든 노드가 트랜잭션을 거부하거나, 트랜잭션이 블록에서 실패하면 다른 사람이 먼저 등록할 수 있다. 블록에서 실패한 트랜잭션도 수수료는 든다. 그럴 때는 `sage-did withdraw`로 스테이크를 돌려받고 새 DID와 새 키로 다시 시작한다.

`commit`을 한 뒤에는 등록이 어디까지 되었고 다음에 무엇을 할지 `status`로 확인한다.

```bash
sage-did status did:sage:ethereum:my-agent
```

등록이 끝나기 전에는 `status`도 `commit`이 쓴 파일을 읽는다. 그 파일을 잃어버리면 등록을 끝낼 수 없지만, 스테이크는 `sage-did withdraw`로 돌려받을 수 있다.

1시간을 넘겼으면 같은 `commit`을 다시 실행한다. 스테이크는 레지스트리에 남아 있으므로 두 번 내지 않는다. 1시간이 끝나기 전 마지막 5분 동안 `status`는 `closing`을 출력한다. 이때 `register`는 새로 시작하지 않지만, 먼저 보낸 트랜잭션은 아직 도착할 수 있다. `commit`은 1시간이 다 지나야 다시 된다. `register`를 하기 전에 등록을 그만두려면 스테이크를 돌려받는다.

```bash
sage-did withdraw did:sage:ethereum:my-agent
```

계정 하나에는 진행 중인 commit이 하나만 있고, `withdraw`는 그것을 끝낸다. 이 DID에 `commit`이 쓴 파일이 있으면 계정이 바로 그 파일로 commit한 상태여야 한다. 그렇지 않으면 아무것도 보내지 않는다. 파일이 없으면 어떤 DID로 한 commit이든 계정의 commit을 끝낸다.

**6. 활성화 대기 시간이 지나면 activate를 실행한다.** 대기 시간은 레지스트리가 정한다. 컨트랙트 소유자가 바꾸지 않았다면 1시간이다.

```bash
sage-did activate did:sage:ethereum:my-agent
```

**7. 결과를 확인한다.** `resolve`는 검증자처럼 확정된 블록을 읽는다. 이더리움에서는 바꾼 내용이 13분에서 20분 뒤에 보인다.

```bash
sage-did resolve did:sage:ethereum:my-agent
```

등록된 내용을 JSON으로 출력한다. `"accepted": true`이면 검증자가 이 에이전트를 받아들인다. 그때 `signingKey`와 `kemKey`는 검증자가 쓰는 키다. 검증자가 받아들이지 않는 에이전트이면 명령이 실패한다.

## 엔드포인트와 기능 목록 바꾸기

```bash
sage-did update did:sage:ethereum:my-agent --endpoint https://moved.example --capabilities capabilities.json
```

두 값은 함께 바뀐다. `--capabilities`를 빼면 에이전트의 기능 목록이 없어진다. 이름과 설명은 레지스트리에서 바꿀 수 없다.

## 서명 키 교체하기

키를 바꿔도 에이전트의 DID는 그대로다. 새 키를 먼저 올리고, 옛 키는 어떤 검증자도 쓰지 않을 때까지 남겨 둔다.

**1. 옛 키와 같은 종류로 새 키를 만들고 레지스트리에 올린다.**

```bash
sage-crypto generate did:sage:ethereum:my-agent --name 2027
sage-did key add did:sage:ethereum:my-agent --key 2027
```

**2. `sage-did resolve`의 `keys`에 새 키가 보일 때까지 기다린다.** 이더리움에서는 13분에서 20분이 걸린다.

**3. 옛 키를 폐기한다.** 공개키로 지정한다. 공개키는 `resolve`와 `sage-crypto show`가 출력한다.

```bash
sage-did key revoke did:sage:ethereum:my-agent --public-key 55ef61139f92abdc661f00313686c091bc03e4b859fb229f877758cbb88015a0
```

**4. `sage-did resolve`의 `signingKey`가 새 키로 바뀔 때까지 기다린다.** 이번에도 13분에서 20분이 걸린다. 바뀌면 그때부터 에이전트가 새 키로 서명하게 한다. 검증자는 레지스트리에서 받은 답을 최대 5분 동안 다시 쓸 수 있으므로, 그동안에는 메시지를 거부하는 검증자가 있을 수 있다.

**5. 5분 더 기다린 뒤 옛 키를 지운다.**

```bash
sage-crypto delete did:sage:ethereum:my-agent --yes
```

옛 키가 `ed25519`이고 새 키가 `secp256k1`이면, 옛 키를 폐기할 때가 아니라 새 키가 목록에 올라갈 때 검증자가 새 키로 넘어간다. 언제 넘어갔는지는 `signingKey`로 확인한다.

폐기한 키는 다시 올릴 수 없다.

## kem 키 교체하기

```bash
sage-crypto generate did:sage:ethereum:my-agent --role kem --name 2027
sage-did key set-kem did:sage:ethereum:my-agent --key 2027
```

레지스트리는 옛 kem 키를 목록에서 뺀다. 하지만 `sage-did resolve`의 `kemKey`가 새 키로 바뀌고 5분이 지날 때까지는 다른 에이전트가 옛 키로 암호화할 수 있다. 그때까지 옛 키를 남겨 두었다가 지운다.

```bash
sage-crypto delete did:sage:ethereum:my-agent --role kem --yes
```

## 키를 잃어버렸거나 도난당했을 때

- **서명 키나 kem 키이면** `sage-did key revoke`로 폐기한다. 공개키만 있으면 되고 개인키는 필요 없다. 하나뿐인 서명 키이면 다른 서명 키를 먼저 올린다. 서명 키가 없는 에이전트는 검증자가 받아들이지 않는다. 도난당했다면 새 키를 기다리지 말고 에이전트를 바로 [비활성화](#에이전트를-비활성화하고-되살리기)한다.
- **account 키이면** 이 키 없이는 도구로 할 수 있는 일이 없다. 백업에서 되살린다.

## 에이전트를 비활성화하고 되살리기

```bash
sage-did deactivate did:sage:ethereum:my-agent
```

검증자는 비활성 에이전트의 키를 하나도 믿지 않는다. 비활성화는 블록이 확정될 때 효력이 생긴다. 바로 전에 레지스트리를 조회한 검증자에게는 최대 5분 더 늦게 적용된다. 등록된 내용은 레지스트리에 남는다. `sage-did activate`를 실행하면 에이전트가 되살아난다.

```bash
sage-did activate did:sage:ethereum:my-agent
```

비활성 상태인 동안 스테이크는 레지스트리에 남아 있다.

## 에이전트를 끝내고 스테이크 돌려받기

`close`는 비활성 에이전트를 완전히 끝내고, 에이전트를 등록한 account 키로 스테이크를 돌려준다. 등록하고 30일이 지나야 할 수 있다. `close`를 한 뒤에는 레지스트리가 키와 엔드포인트를 포함해 에이전트의 모든 변경을 거부한다.

```bash
sage-did deactivate did:sage:ethereum:my-agent
sage-did close did:sage:ethereum:my-agent
```

끝낸 뒤에는 그 DID와 서명 키를 아무도 다시 등록할 수 없고, 본인도 마찬가지다. 그래서 실행하기 전에 한 번 묻는다. 스크립트에서는 `--yes`를 붙인다.

## 에이전트 카드

카드는 레지스트리에 있는 에이전트의 정보를 다른 에이전트에게 보여 주는, 서명된 JSON 문서다.

```bash
sage-did card generate did:sage:ethereum:my-agent > card.json
sage-did card verify did:sage:ethereum:my-agent card.json
```

`generate`는 레지스트리에 올라 있는 서명 키로 서명한다. 이름이 있는 키는 `--key NAME`으로 고른다. `commit`이나 `update`에 준 기능 목록 파일에서 `capabilities`에 적은 문자열 목록이 카드의 기능이 된다. `endpoints`에 `type`과 `uri`가 있는 객체의 목록을 적으면 카드의 다른 서비스가 된다. `update`를 했거나 서명 키를 바꿨으면 카드를 새로 만든다. 옛 카드는 거부된다. 카드에는 확정된 내용이 들어가므로, `sage-did resolve`에 바뀐 내용이 보일 때까지 기다린 다음 새 카드를 만든다. 이더리움에서는 13분에서 20분이 걸린다.

`verify`는 레지스트리에 물어보고 확인한다. 카드만 받지 않고, 기대하는 DID도 함께 받는다. 다른 에이전트의 카드이면 실패한다. 출력에 나오는 이름, 설명, 기능, 서비스는 그 에이전트가 직접 쓴 말이고 아무도 확인하지 않았다.

## 이전 도구의 키 가져오기

이전 버전은 개인키를 암호화하지 않은 파일에 썼다. `sage-crypto import`는 그 키를 암호화해서 저장한다.

```bash
# generate --format jwk로 만든 파일
sage-crypto import did:sage:ethereum:my-agent --in mykey.jwk --format jwk
# generate --format pem으로 만든 파일
sage-crypto import did:sage:ethereum:my-agent --name old --in mykey.pem --format pem
# generate --format storage로 만든 디렉터리의 KEY-ID.key 파일
sage-crypto import did:sage:ethereum:my-agent --name stored --in keys/mykey.key --format jwk
# secp256k1 서명 키
sage-crypto import did:sage:ethereum:my-agent --name eth --type secp256k1 --in eth.jwk --format jwk
# --private-key에 쓰던 계정 키. 16진수 64자리이며 앞에 0x가 있어도 된다
sage-crypto import did:sage:ethereum:my-agent --role account --in account.hex
```

`--in -`를 쓰면 표준 입력에서 읽는다. 역할마다 다른 키를 쓴다. 옛 파일은 그대로 남는다. 공개키나 주소가 같은지 확인하고 키 저장소를 백업한 다음 옛 파일을 지운다. 파일에 공개키도 있는데 개인키와 짝이 맞지 않으면 `import`가 거부한다.

## 옛 명령 대신 쓸 명령

| 옛 명령 | 지금 할 일 |
|---|---|
| `sage-crypto generate --type T --format jwk\|pem --output F` | `sage-crypto generate DID --type T`를 쓴다. 키는 암호화된 저장소에만 들어가고, 암호화하지 않은 파일로는 나오지 않는다 |
| `sage-crypto generate --format storage --storage-dir D --key-id K` | `sage-crypto generate DID --name NAME`을 쓴다. 키는 암호화된 저장소에 들어간다 |
| `--output` 없이 `sage-crypto generate`를 써서 키를 출력하기 | 할 수 없다. 개인키를 출력하는 명령은 없다 |
| `sage-crypto list --storage-dir D` | `sage-crypto list --keys D`를 쓴다 |
| `sage-crypto address generate` | `sage-crypto show DID --role account`를 쓴다. 이더리움 주소만 나온다 |
| `sage-crypto address parse` | 대신할 명령이 없다 |
| `sage-crypto sign`, `sage-crypto verify` | 대신할 명령이 없다. Go 프로그램에서는 `adapters/keystore/file`의 키 핸들로 서명한다 |
| `sage-crypto rotate` | [서명 키를 교체한다](#서명-키-교체하기) |
| `sage-did commit --name N --endpoint U --key F` | 키를 저장소에 넣고 `sage-did commit DID --name N --endpoint U`를 쓴다 |
| `sage-did register COMMIT-HASH` | `sage-did register DID`를 쓴다 |
| `sage-did activate COMMIT-HASH` | `sage-did activate DID`를 쓴다 |
| `sage-did resolve --format text --output F` | `sage-did resolve DID > F`를 쓴다. 출력은 항상 JSON이다 |
| `sage-did update --name N` | 이름은 레지스트리에서 바꿀 수 없다. 엔드포인트는 `sage-did update DID --endpoint U`로 바꾼다 |
| `sage-did deactivate --yes` | `sage-did deactivate DID`를 쓴다. 확인 질문이 없고 스테이크를 돌려주지 않는다. 스테이크는 `sage-did close DID`로 돌려받는다 |
| `sage-did list --owner A` | 대신할 명령이 없다 |
| `sage-did verify`, `sage-did debug` | `sage-did resolve DID`를 쓴다. 출력의 `accepted`와 종료 코드를 본다 |
| `sage-did key add DID F` | `sage-crypto import`나 `generate`로 키를 저장소에 넣고 `sage-did key add DID --key NAME`을 쓴다 |
| `sage-did key list` | `sage-did resolve DID`를 쓰고 `keys`를 본다 |
| `sage-did key revoke DID KEY-HASH` | `sage-did key revoke DID --public-key HEX`를 쓴다 |
| `sage-did key approve` | 필요 없다. 키의 증명은 레지스트리가 직접 검사한다 |
| `sage-did key verify-pop` | `sage-did resolve DID`가 서명 키의 증명을 검사한다 |
| `sage-did card generate`, `card validate`, `card show` | `sage-did card generate DID`와 `sage-did card verify DID FILE`을 쓴다 |
| `--rpc`, `--contract`, `--chain` | [네트워크 파일](#네트워크-파일)에 적는다 |
| `--private-key` | 저장소에 있는 account 키를 쓴다 |
| `~/.sage/commitments/` | `~/.sage/applications/`를 쓴다. 옛 commit은 이어서 할 수 없으므로 commit을 다시 실행한다 |

## 문제 해결

오류는 표준 오류로 나오고, 종료 코드는 1이다. 없는 명령을 입력했을 때와 Ctrl-C로 멈췄을 때도 1이다.

### 키와 암호

| 메시지 | 할 일 |
|---|---|
| `keystore/file: wrong passphrase or changed entry` | 암호가 틀렸거나 파일이 바뀌었다. 저장소는 둘 중 어느 쪽인지 알 수 없다. 암호를 다시 입력하거나 백업에서 되살린다 |
| `keystore/file: empty passphrase` | 암호 파일의 첫 줄이 비어 있다. 첫 줄에 암호를 적는다 |
| `the two passphrases differ` | 같은 암호를 두 번 입력한다. 저장된 것은 없다 |
| `no terminal to ask for the passphrase; use --passphrase-file` | 스크립트나 파이프에서 실행했다. 암호 파일을 쓴다 |
| `keystore/file: no such key` | `sage-crypto list`로 어떤 키가 있는지 본다. DID, `--role`, `--name`을 확인한다 |
| `keystore/file: key exists: use another --name, or delete the old one` | 저장소는 키를 덮어쓰지 않는다. `--name`으로 다른 이름을 붙인다 |
| `keystore/file: file or directory not private to this user` | 디렉터리에는 `chmod 700`을, 그 안의 `.sagekey` 파일에는 `chmod 600`을 적용한다. 소유자도 본인이어야 한다 |
| `keystore/file: invalid key ID` | `--name`에는 영문 소문자, 숫자, `-`를 32자까지 쓴다 |
| `keystore/file: key type not allowed for the role` | `--role kem`과 `--role account`에는 `--type`을 쓰지 않는다 |
| `not a private key of this type: want ed25519` | 파일에 다른 종류의 키가 있다. `secp256k1` 서명 키이면 `--type secp256k1`을 붙인다 |
| `not a private key of this type: a key in hex has 64 digits` | 16진수 파일이 아니면 `--format jwk`나 `--format pem`을 붙인다 |
| `not a private key of this type: a number in it is shorter than 32 bytes...` | SAGE 1.5.2까지는 `secp256k1` 키의 숫자를 쓸 때 맨 앞의 0 바이트를 뺐다. 키를 잃은 것은 아니다. `d`, `x`, `y`를 디코딩하고 각각 32바이트가 되도록 앞에 0 바이트를 채운 다음 base64url로 다시 인코딩한다. 파일에 `private_key`와 `public_key`가 모두 있으면 두 곳을 다 고친다 |
| `not a private key of this type: the public key in the file belongs to another one` | 파일이 바뀌었거나 손상되었다. 저장된 것은 없다. 원본 파일을 쓴다 |
| `not a private key of this type: it is not a JWK, or it names a member twice` | 파일 형식이 다르거나, `d` 같은 이름이 두 번 있다. 한 번은 `D`로 적혀 있을 수도 있다. 도구는 둘 중 하나를 고르지 않는다 |
| `not a private key of this type: the PEM file has more than one private key` | 키마다 파일을 따로 만든다 |
| `not a private key of this type: a part of the PEM file is damaged` | `BEGIN`이나 `END`가 든 줄에 짝이 없거나, 그 사이의 내용이 손상되었다. 원본 파일을 쓴다 |

### 네트워크

| 메시지 | 할 일 |
|---|---|
| `network: open ...: no such file or directory` | [네트워크 파일](#네트워크-파일)을 만들거나 `--network`로 지정한다 |
| `network: ...: a member is not one of chainId, registry, ...` | 파일의 항목 이름이 틀렸다. 철자를 고친다. 접근 키가 든 URL일 수도 있으므로 메시지에는 그 이름이 나오지 않는다 |
| `ethereum: invalid configuration: at least two independent endpoints are needed` | 노드를 하나 더 적는다. 직접 운영하는 노드이면 `singleTrustedNode`를 쓴다 |
| `ethereum: invalid configuration: the registry is not an address` | `registry`에 0x와 16진수 40자리를 적는다 |
| `ethereum: invalid configuration: the registry is the one deployed on 2025-11-03, which 0.9.0 does not trust` | [새로 배포한 레지스트리](#네트워크-파일)를 쓴다 |
| `ethereum: endpoint 0 failed` | `endpoints`의 첫 번째 URL이 답하지 않거나 요청을 거부한다. 번호는 0부터 센다 |
| `ethereum: the endpoints disagree` | 한 노드의 데이터가 나머지와 다르다. 다시 시도하고, 계속되면 노드를 바꾼다 |
| `ethereum: wrong or unready network` | 노드가 `chainId`와 다른 체인에 있다. `no contract code at given address`가 함께 나오면 이 네트워크의 `registry` 주소에 컨트랙트가 없다 |
| `ethereum: the last readable block is too old` | 노드가 뒤처졌거나, 네트워크에 최근에 확정된 블록이 없거나, 컴퓨터의 시계가 빠르다. 로컬 노드이면 `confirmations`를 적는다 |
| `ethereum: a block is dated after the clock` | 컴퓨터의 시계가 늦다. 시각을 맞춘다 |

### 등록과 변경

| 메시지 | 할 일 |
|---|---|
| `ethereum: agent not registered` | 레지스트리에 이 DID가 없거나, 등록이 아직 확정되지 않았다 |
| `a verifier does not accept this agent` | 출력에서 `active`와 `keys`를 본다. `register` 다음에 `activate`도 해야 한다 |
| `... exists: "sage-did status ..." says how to go on with that registration` | 이 DID의 등록이 이미 진행 중이다. `sage-did status`를 실행한다 |
| `... is registered already, and a registry takes a DID only once, ...` | 다른 DID를 고른다. 테스트 네트워크를 처음부터 다시 시작했거나 블록이 바뀌어서 `sage-did resolve`가 에이전트를 찾지 못하면, 메시지에 나온 파일을 지운다 |
| `no application for ...` | 이 네트워크의 레지스트리에 이 DID로 `commit`이 쓴 파일이 없다. `commit`에 `--network`를 썼으면 같은 파일을 지정한다. 파일을 잃어버렸으면 `sage-did withdraw`로 스테이크를 돌려받는다 |
| `... is not an application for ...` | 메시지에 나온 파일을 누군가 바꾸었다. 도구는 그 파일을 그대로 둔다 |
| `nothing was sent: the account is not committed to the application in ...` | 계정이 다른 DID로 commit했거나 진행 중인 commit이 없다. 그 DID로 `sage-did withdraw`를 실행하거나 메시지에 나온 대로 한다 |
| `another run of sage-did changed the application` | 두 명령을 동시에 실행했다. `sage-did status`를 실행한다 |
| `ethereum: invalid application: a member is over its limit` | 이름은 256바이트, 설명은 4 KiB, 엔드포인트는 2 KiB, 기능 목록은 16 KiB까지 쓸 수 있다. `commit`은 돈을 내기 전에 이것을 확인한다 |
| `ethereum: not the next step of the registration: ...` | `sage-did status`를 실행한다. 언제부터 언제까지 `register`를 할 수 있는지 알려 준다. `commit`에서 이 메시지가 나오면 계정에 진행 중인 commit이 있고, 다른 DID의 것일 수도 있다. 그 등록을 끝내거나 `sage-did withdraw`로 그만둔다. `withdraw`는 파일을 잃어버렸어도 쓸 수 있다 |
| `the registry refuses the transaction: "DID already registered"` | 다른 사람이 이미 등록한 DID다. `sage-did withdraw`로 스테이크를 돌려받는다. 노드가 지금 쓴 키를 알고 있으므로, 다른 DID를 고르고 키도 새로 만든다 |
| `the registry refuses the transaction: "Stake still locked"` | `close`는 등록하고 30일이 지나야 할 수 있다 |
| `the registry refuses the transaction: "Agent is active"` | `close`를 하기 전에 `sage-did deactivate`를 실행한다 |
| `the registry refuses the transaction: "Agent already closed"` | 이미 완전히 끝낸 에이전트다 |
| 카드에서 `refused (key_not_eligible): ...` | 카드에 서명한 키가 이제 레지스트리에 없다. 카드 주인이 카드를 새로 만들어야 한다 |
| 카드에서 `refused (peer_mismatch): ...` | 다른 에이전트의 카드다 |
| `the registry refuses the transaction: "X25519 requires ECDSA signature for ownership proof"` 또는 `"Invalid signature length"` | 이 레지스트리는 kem 키에도 증명을 요구하는 버전의 컨트랙트다. 0.9.0-draft.1.1에는 그런 증명이 없다. 이런 레지스트리에는 `--no-kem`으로 commit한 에이전트만 등록할 수 있다 |
| `the registry refuses the transaction: "Activation delay not passed"` | 나중에 다시 시도한다 |
| `the registry refuses the transaction: "Not agent owner"` | 에이전트를 등록한 account 키가 아니다. `sage-did resolve`의 `owner`와 `--account`를 확인한다 |
| `the registry refuses the transaction: "Cannot revoke last key"` | 다른 키를 먼저 올리거나 에이전트를 비활성화한다 |
| `the registry refuses the transaction: "Key already used"` 또는 `"Public key already used"` | 어떤 에이전트가 이 키를 올려 두었거나, 이미 폐기한 키다. 새 키를 만든다. `"Public key already used"`이면 `sage-did withdraw`를 하고 새 키로 commit을 다시 실행한다 |
| `ethereum: the agent does not list this key` | `sage-did resolve`의 `keys`에서 공개키를 확인한다 |
| `ethereum: invalid application: made for another registry or account` | `commit`에 쓴 것과 같은 `--keys`와 `--account`를 쓴다. 한 계정이 이 DID의 등록을 진행하는 동안에는 다른 계정이 새로 시작할 수 없다. 먼저 시작한 등록을 `sage-did withdraw`로 끝낸다 |
| `ethereum: the balance of the account is too low` | account 키의 주소로 이더를 보낸다. 방금 보냈다면 블록이 몇 개 더 생길 때까지 기다린다 |
| `ethereum: the fee is over the limit` | 지금 가스가 비싸다. 기다리거나 `--max-fee`를 올린다. 한도는 트랜잭션이 실제로 쓰는 가스보다 넉넉해야 한다. 수수료가 가장 많이 드는 `register`는 `ed25519` 키가 하나인 에이전트이면 180만 가스를 낼 수 있어야 하고, 지금의 Sepolia처럼 Amsterdam 규칙을 쓰는 네트워크에서는 540만 가스를 낼 수 있어야 한다. kem 키나 서명 키를 더 올리거나 설명이 길면 더 필요하고, 가장 큰 에이전트는 그런 네트워크에서 약 1억 가스까지 필요하다. 도구는 기본 수수료(base fee)가 오를 수 있으므로 지금 값의 두 배로 계산한다. 그래서 540만 가스이면 기본값 0.02 이더로는 기본 수수료가 약 1.8 gwei일 때까지 등록할 수 있다. 한도가 `register`에 모자라면 `commit`도 거부한다 |
| `warning: ...; waiting for the transaction all the same` | 트랜잭션을 받지 않은 노드가 하나 이상 있다. 다른 노드가 받았을 수 있으므로 도구는 `--wait`에 정한 시간까지 기다린다. 노드가 거부했는데도 계속하는 명령은 `register`뿐이다. 그때는 노드가 이미 DID를 알기 때문이다. 다른 명령은 멈춘다 |
| `warning: ...; trying again` | 정직한 노드가 `register` 트랜잭션을 받았는지 확실하지 않다. 노드는 이미 DID를 알고, commit은 그 DID를 1분쯤만 더 지켜 준다. 그래서 도구는 등록이 끝나거나, commit의 기한이 지나거나, 사용자가 멈출 때까지 계속 시도한다. 노드가 더는 답하지 않아도 1시간 안에는 끝난다 |
| `it is not certain whether the agent is registered: ...` | `--wait`에 정한 시간이 지났거나, Ctrl-C를 눌렀거나, 노드가 답하지 않아서 `register`가 트랜잭션이 블록에 들어간 것을 보지 못하고 멈췄다. 트랜잭션은 이미 성공했거나 앞으로 성공할 수 있고, 다른 사람이 DID를 알 수도 있다. `sage-did status`로 상태를 확인한다. `register`는 다시 실행해도 된다. 두 번 등록되지 않는다 |
| `the agent is not registered: ...` | `register`의 트랜잭션이 블록에 들어가기 전에 commit의 기한이 지났다. 노드는 DID와 키를 안다. `sage-did withdraw`로 스테이크를 돌려받고 새 DID와 새 키로 다시 시작한다 |
| `ethereum: the chain changed before the transaction was signed` | 수수료가 올랐거나 계정이 다른 트랜잭션을 보냈다. 노드에는 DID를 보여 주지 않았다. `sage-did register`를 다시 실행한다 |
| `ethereum: the account has a pending transaction` | 앞선 트랜잭션이 블록에 들어갈 때까지 기다린다. 보낸 트랜잭션이 없거나 이 오류가 계속 나오면 노드 하나가 잘못되었을 수 있으므로, 그 노드를 `network.json`에서 뺀다 |
| `transaction 0x... is not confirmed and may still succeed: context deadline exceeded` | 도구가 `--wait`에 정한 시간(기본값 5분)만큼 기다리고 멈췄다. Ctrl-C를 눌러도 똑같다. 명령을 되풀이하기 전에, 그리고 이 계정으로 `register`를 실행하기 전에 트랜잭션이 어떻게 되었는지 찾아본다. `commit`이었다면 `sage-did status`로 도착했는지 확인한다 |
| `the endpoint must be an https URL without a user name` | 다른 에이전트는 `https`로만 연결한다. `https` URL을 적는다 |
