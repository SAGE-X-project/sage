# SAGE command-line tools

Two tools take an agent through its life:

- `sage-crypto` manages the private keys of your agents in an encrypted key store.
- `sage-did` registers agents in the registry of the chain `ethereum`, changes their entries and shows what a verifier accepts.

Both follow SAGE 0.9.0-draft.1.1. This guide goes task by task. Every command prints its flags with `--help`.

- [Install](#install)
- [Files](#files)
- [Keys](#keys)
- [Passphrases](#passphrases)
- [The network file](#the-network-file)
- [Register an agent](#register-an-agent)
- [Change the endpoint and the capabilities](#change-the-endpoint-and-the-capabilities)
- [Replace a signing key](#replace-a-signing-key)
- [Replace the kem key](#replace-the-kem-key)
- [A lost or stolen key](#a-lost-or-stolen-key)
- [Deactivate and bring back an agent](#deactivate-and-bring-back-an-agent)
- [End an agent and get the stake back](#end-an-agent-and-get-the-stake-back)
- [Agent cards](#agent-cards)
- [Import a key of the earlier tools](#import-a-key-of-the-earlier-tools)
- [Old command, new command](#old-command-new-command)
- [Troubleshooting](#troubleshooting)

## Install

```bash
git clone --branch spec/0.9.0-draft.1.1 https://github.com/sage-x-project/sage.git
cd sage
make build-crypto build-did
export PATH="$PWD/build/bin:$PATH"
sage-crypto --version
sage-did --version
```

The tools are now in `build/bin`. `make install` puts them into the `bin` directory of Go instead.

Take the branch that the first command names. The branch `main` and the releases up to `v1.5.2` have earlier tools with the same names, which write private keys to the screen or into plain files. Until the first release of 0.9.0, `--version` prints `1.5.2` for both; only the new `sage-crypto` has the command `import`.

## Files

| Path | Content | Change it with |
|---|---|---|
| `~/.sage/keys/` | one encrypted file for each key | `--keys` |
| `~/.sage/network.json` | the network, the registry and the nodes | `--network` |
| `~/.sage/applications/` | registrations between `commit` and `register` | |
| `~/.sage/registered/` | which DIDs you registered in which registry | |

The tools make `~/.sage` for your user only. If the directory is there already, they leave its mode as it is; `chmod 700 ~/.sage` keeps other users out. On Linux and macOS the key store refuses a directory or a key file that other users can read. On Windows it does not check that, so keep the directory where only you have access. There `sage-did` cannot lock its files either: do not run two `commit` commands for one DID at the same time.

A DID does not name its network. If you use one DID on two networks, give each network its own `--keys` directory and `--network` file. Every command of a registration needs the same `--network`, `--keys` and `--account`. The commands that a command prints repeat the flags that you gave to it.

## Keys

A key belongs to one DID and has one role:

| Role | Type | Purpose |
|---|---|---|
| `signing` (default) | `ed25519` (default) or `secp256k1` | signs messages and the proof that the agent has the key |
| `kem` | `x25519` | others encrypt to it |
| `account` | `secp256k1` | pays for the transactions and owns the agent in the registry |

```bash
sage-crypto generate did:sage:ethereum:my-agent
sage-crypto list
sage-crypto show did:sage:ethereum:my-agent
```

`list` needs no passphrase, so nothing in it is verified. `show` decrypts the key and prints its public key. For an account key it also prints the address.

Several keys of one DID and role need different names, of the characters `a-z`, `0-9` and `-`. The first one usually has no name:

```bash
sage-crypto generate did:sage:ethereum:my-agent --name backup --type secp256k1
```

No command prints or exports a private key. To back the keys up, copy the directory, which stays encrypted, and keep the passphrase somewhere else:

```bash
cp -Rp ~/.sage/keys /path/to/backup
sage-crypto list --keys /path/to/backup
```

The account key matters most. Without it nobody can change the entry of the agent any more, and the money in the account is lost.

`sage-crypto delete` removes a key for good and only works with `--yes`. Before you delete a key that the registry lists, replace it as described [below](#replace-a-signing-key).

## Passphrases

The tools ask for the passphrase on the terminal, and twice for a new key. Each key can have its own.

Scripts use a file whose first line is the passphrase:

```bash
sage-crypto show did:sage:ethereum:my-agent --passphrase-file /path/to/passphrase
```

- Make the file readable for your user only (`chmod 600`). The tools do not check this.
- One command reads one file. All keys that it opens must then have the same passphrase. `commit` opens the account key, the signing keys and the kem key.
- The tools cannot change the passphrase of a key.
- There is no flag and no environment variable for a passphrase or a private key, because other users of the computer could read them.

## The network file

`sage-did` reads `~/.sage/network.json`:

```json
{
  "chainId": 11155111,
  "registry": "0x0123456789012345678901234567890123456789",
  "endpoints": ["https://node-a.example/key", "https://node-b.example/key"]
}
```

| Member | Meaning |
|---|---|
| `chainId` | EIP-155 number of the network |
| `registry` | address of the registry contract |
| `endpoints` | JSON-RPC URLs of at least two nodes that different operators run |
| `singleTrustedNode` | `true` allows exactly one endpoint. Use it only for a node that you run yourself. |
| `confirmations` | `0` (default) reads finalized blocks. Another number reads the block that many blocks behind the latest, for a network without finality. |
| `maxBlockAge` | how old the block may be, such as `"5m"` (default `"30m"`) |

A result counts only if all nodes agree. An endpoint is an `https` URL, or `http` to your own computer:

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

Such a node must make blocks at an interval, for example `anvil --block-time 2`. A node that only makes a block for a transaction never confirms one.

RPC URLs often hold an access key, so use `chmod 600` on this file too.

**There is no default registry address.** A registration needs a new deployment of the registry contract from [sage-contracts](https://github.com/SAGE-X-project/sage-contracts) (`v1/ethereum`). The new code does not accept records in the earlier deployments, because they do not meet the rules of 0.9.0-draft.1.1 for key proofs. Register those agents again.

## Register an agent

A registration has three transactions with two waits. The registry first sees only a hash, so nobody can take a DID before you that they cannot guess.

**1. Choose the DID.** It is `did:sage:ethereum:` and an identifier of letters, digits, `-`, `.`, `_` and `~`. Colons can divide it into parts. The examples use `did:sage:ethereum:my-agent`.

By convention the identifier is the address of the account in lower case, and `:` and a number can follow it. Everybody sees this address in the transaction of `commit`. Somebody can guess such a DID from it and register it while you wait. You then get the stake back, but not the DID. The hash of `commit` only protects a DID with a part that nobody can guess. A long random number after the address is such a part and keeps the convention.

**2. Make the keys.**

```bash
sage-crypto generate did:sage:ethereum:my-agent
sage-crypto generate did:sage:ethereum:my-agent --role kem
sage-crypto generate did:sage:ethereum:my-agent --role account
```

**3. Send ether to the address** that the last command printed. It has to cover the stake of the registry and the fees of three transactions. The tool only goes on if the account can pay the highest possible fee, which is more than the transaction costs in the end. To see the address again:

```bash
sage-crypto show did:sage:ethereum:my-agent --role account
```

**4. Commit.** The command shows the stake and goes on when you type `yes`. In a script, use `--yes`. The command then pays whatever stake the registry asks for, because `--max-fee` only limits the fee.

```bash
sage-did commit did:sage:ethereum:my-agent --name "My agent" --endpoint https://agent.example
```

Optional: `--description`, `--capabilities FILE` with one JSON object, and `--max-fee` for the highest fee of the transaction (default 0.02 ether). To list several signing keys, repeat `--key`; `""` is the key without a name:

```bash
sage-did commit did:sage:ethereum:my-agent --name "My agent" --endpoint https://agent.example \
  --key "" --key backup --capabilities capabilities.json
```

Give only `https`, the host in lower case and, if it is not 443, the port, as in `https://agent.example`. `commit` and `update` also take another address, such as `https://agent.example/` or `https://agent.example/messages`, but warn, because agents that use the HTTP transport of SAGE cannot reach it.

Verifiers use the first `secp256k1` key of the list. If there is none, they use the first `ed25519` key.

`--no-kem` registers an agent without a kem key. Others then cannot encrypt to it.

`commit` refuses a DID that you registered from this computer before. If somebody else has the DID, the registry says so only in the next step, when the stake is paid. If the nodes may learn the DID, run `sage-did resolve` first; for a free DID it ends with `agent not registered`.

**5. Register, 1 to 55 minutes later.**

```bash
sage-did register did:sage:ethereum:my-agent
```

`register` needs the file that `commit` wrote below `~/.sage/applications/`. When the agent is registered, it removes that file and writes a note into `~/.sage/registered/`. From then on `commit` refuses this DID before it pays, because a registry takes a DID only once, also after `close`. Use `register` within 55 minutes: it stops five minutes before the hour ends, because the transaction also needs time.

`register` can take some minutes. Once a node has seen the DID, it tries again until the agent is registered, also when a node refuses the transaction or does not answer. After Ctrl-C it can go on for one more minute. A second Ctrl-C ends it at once. If an earlier command of the same account ended with `may still succeed`, look that transaction up first. A node can hold it back and bring it out now, to get in the way of `register`.

From this step on everybody can read the DID and the public keys. If all nodes refuse the transaction, or if it fails in a block, which costs its fee, somebody else can register them first. Then take the stake back with `sage-did withdraw` and start again with a new DID and new keys.

After `commit`, `status` says how far the registration got and what to do next:

```bash
sage-did status did:sage:ethereum:my-agent
```

Until the agent is registered, `status` needs the file of `commit` too. If that file is lost, nobody can finish the registration, but `sage-did withdraw` still returns the stake.

If you missed the hour, run the same `commit` again. The registry still has the stake, so you do not pay it twice. In the last five minutes of the hour `status` prints `closing`: `register` does not start any more, but a transaction that it sent earlier can still arrive. `commit` works again when the hour is over. To give the registration up before `register`, take the stake back:

```bash
sage-did withdraw did:sage:ethereum:my-agent
```

An account has one open commitment at a time, and `withdraw` ends it. If there is a file of `commit` for the DID, the account has to be committed to it. Otherwise the command sends nothing. If there is no file, the command ends the commitment of the account, whatever DID it was for.

**6. Activate, after the activation delay.** The registry sets the delay. It is one hour unless the owner of the contract changed it.

```bash
sage-did activate did:sage:ethereum:my-agent
```

**7. Check.** `resolve` reads finalized blocks, as a verifier does. On Ethereum a change is visible after 13 to 20 minutes.

```bash
sage-did resolve did:sage:ethereum:my-agent
```

It prints the entry as JSON. `"accepted": true` means that a verifier accepts the agent. `signingKey` and `kemKey` are the keys that it uses then. If a verifier does not accept the agent, the command fails.

## Change the endpoint and the capabilities

```bash
sage-did update did:sage:ethereum:my-agent --endpoint https://moved.example --capabilities capabilities.json
```

Both change together: without `--capabilities` the agent has none afterwards. The registry cannot change the name or the description.

## Replace a signing key

An agent keeps its DID when its key changes. Make the new key first, and keep the old one until no verifier uses it.

**1. Make the new key** with the type of the old one, and list it.

```bash
sage-crypto generate did:sage:ethereum:my-agent --name 2027
sage-did key add did:sage:ethereum:my-agent --key 2027
```

**2. Wait until `sage-did resolve` shows the new key** under `keys`, on Ethereum 13 to 20 minutes.

**3. Revoke the old key** by its public key. `resolve` prints it, and so does `sage-crypto show`.

```bash
sage-did key revoke did:sage:ethereum:my-agent --public-key 55ef61139f92abdc661f00313686c091bc03e4b859fb229f877758cbb88015a0
```

**4. Wait until `signingKey` in `sage-did resolve` is the new key**, again 13 to 20 minutes, and let the agent sign with the new key from then on. A verifier may use an earlier answer of the registry for up to five minutes, so some may refuse a message in that time.

**5. Delete the old key five minutes later.**

```bash
sage-crypto delete did:sage:ethereum:my-agent --yes
```

If the new key is `secp256k1` and the old one `ed25519`, verifiers change over when the new key is listed, not when the old one is revoked. `signingKey` shows it.

A revoked key cannot be listed again.

## Replace the kem key

```bash
sage-crypto generate did:sage:ethereum:my-agent --role kem --name 2027
sage-did key set-kem did:sage:ethereum:my-agent --key 2027
```

The registry removes the old kem key from the list. Others may encrypt to it until five minutes after `sage-did resolve` shows the new one as `kemKey`. Keep the old key that long, then delete it:

```bash
sage-crypto delete did:sage:ethereum:my-agent --role kem --yes
```

## A lost or stolen key

- **A signing key or the kem key:** `sage-did key revoke` takes the public key and does not need the private one. If it is the only signing key, add another one first, because verifiers do not accept an agent without a signing key. If the key is stolen, do not wait for the new one: [deactivate](#deactivate-and-bring-back-an-agent) the agent at once.
- **The account key:** the tools can do nothing without it. Restore it from the backup.

## Deactivate and bring back an agent

```bash
sage-did deactivate did:sage:ethereum:my-agent
```

Verifiers trust none of the keys of an inactive agent. This takes effect when the block is final, and up to five minutes later for a verifier that has just asked. The entry stays in the registry. `sage-did activate` brings the agent back:

```bash
sage-did activate did:sage:ethereum:my-agent
```

The stake stays in the registry in the meantime.

## End an agent and get the stake back

`close` ends an inactive agent for good and returns the stake to the account key that registered it. The registry allows it 30 days after the registration. After that it refuses every change of the agent, also of the keys and the endpoint.

```bash
sage-did deactivate did:sage:ethereum:my-agent
sage-did close did:sage:ethereum:my-agent
```

Nobody can register the DID or its signing keys again, you included. The command asks first; in a script, use `--yes`.

## Agent cards

A card is a signed JSON document that shows other agents what the registry has about your agent.

```bash
sage-did card generate did:sage:ethereum:my-agent > card.json
sage-did card verify did:sage:ethereum:my-agent card.json
```

`generate` signs with a signing key that the registry lists, `--key NAME` for one with a name. The `capabilities` member of the file that you gave to `commit` or `update`, a list of texts, becomes the capabilities of the card. Its `endpoints` member, a list of objects with `type` and `uri`, becomes further services. Make a new card after `update` and after you replaced the signing key, because the old one is refused then. A card shows the finalized entry. Wait until `sage-did resolve` shows the change before you make the new card, on Ethereum 13 to 20 minutes.

`verify` asks the registry, so it takes the DID that you expect and not only the card. It fails if the card is of another agent. Name, description, capabilities and services in its output are the words of the agent, and nobody checked them.

## Import a key of the earlier tools

Earlier versions wrote private keys to plain files. `sage-crypto import` stores such a key encrypted:

```bash
# a file of: generate --format jwk
sage-crypto import did:sage:ethereum:my-agent --in mykey.jwk --format jwk
# a file of: generate --format pem
sage-crypto import did:sage:ethereum:my-agent --name old --in mykey.pem --format pem
# a file KEY-ID.key in the directory of: generate --format storage
sage-crypto import did:sage:ethereum:my-agent --name stored --in keys/mykey.key --format jwk
# a secp256k1 signing key
sage-crypto import did:sage:ethereum:my-agent --name eth --type secp256k1 --in eth.jwk --format jwk
# the account key that --private-key took: 64 hex digits, with or without 0x
sage-crypto import did:sage:ethereum:my-agent --role account --in account.hex
```

`--in -` reads standard input. Use another key for each role. The old file stays as it is: compare the public key or the address, make a backup of the key store, and then delete the file. If the file also has a public key, `import` refuses it when the two do not belong together.

## Old command, new command

| Old command | What to do now |
|---|---|
| `sage-crypto generate --type T --format jwk\|pem --output F` | `sage-crypto generate DID --type T`. The key goes into the encrypted store, never into a plain file. |
| `sage-crypto generate --format storage --storage-dir D --key-id K` | `sage-crypto generate DID --name NAME`, in the encrypted store |
| `sage-crypto generate` without `--output`, to print the key | Not possible. No command prints a private key. |
| `sage-crypto list --storage-dir D` | `sage-crypto list --keys D` |
| `sage-crypto address generate` | `sage-crypto show DID --role account`, for Ethereum only |
| `sage-crypto address parse` | No replacement |
| `sage-crypto sign`, `sage-crypto verify` | No replacement. A Go program signs with the key handles of `adapters/keystore/file`. |
| `sage-crypto rotate` | [Replace a signing key](#replace-a-signing-key) |
| `sage-did commit --name N --endpoint U --key F` | `sage-did commit DID --name N --endpoint U`, with the keys in the store |
| `sage-did register COMMIT-HASH` | `sage-did register DID` |
| `sage-did activate COMMIT-HASH` | `sage-did activate DID` |
| `sage-did resolve --format text --output F` | `sage-did resolve DID > F`. The output is always JSON. |
| `sage-did update --name N` | Not possible in the registry. `sage-did update DID --endpoint U` changes the endpoint. |
| `sage-did deactivate --yes` | `sage-did deactivate DID`. It asks nothing and does not return the stake. For that, `sage-did close DID`. |
| `sage-did list --owner A` | No replacement |
| `sage-did verify`, `sage-did debug` | `sage-did resolve DID`: see `accepted` in the output and the exit status |
| `sage-did key add DID F` | `sage-crypto import` or `generate`, then `sage-did key add DID --key NAME` |
| `sage-did key list` | `sage-did resolve DID`: see `keys` |
| `sage-did key revoke DID KEY-HASH` | `sage-did key revoke DID --public-key HEX` |
| `sage-did key approve` | Not needed. The registry checks the proof of a key itself. |
| `sage-did key verify-pop` | `sage-did resolve DID` checks the proof of the signing key |
| `sage-did card generate`, `card validate`, `card show` | `sage-did card generate DID` and `sage-did card verify DID FILE` |
| `--rpc`, `--contract`, `--chain` | [The network file](#the-network-file) |
| `--private-key` | The account key in the store |
| `~/.sage/commitments/` | `~/.sage/applications/`. An old commitment cannot be continued: commit again. |

## Troubleshooting

Errors go to standard error, and the exit status is 1. It is 1 too for a command that does not exist and after Ctrl-C.

### Keys and passphrases

| Message | What to do |
|---|---|
| `keystore/file: wrong passphrase or changed entry` | The passphrase is wrong, or the file was changed. The store cannot tell which. Try again, or restore the backup. |
| `keystore/file: empty passphrase` | The first line of the passphrase file is empty. |
| `the two passphrases differ` | Type the same passphrase twice. Nothing was stored. |
| `no terminal to ask for the passphrase; use --passphrase-file` | The command runs in a script or a pipe. Use a passphrase file. |
| `keystore/file: no such key` | `sage-crypto list` shows which keys there are. Check the DID, `--role` and `--name`. |
| `keystore/file: key exists: use another --name, or delete the old one` | The store never replaces a key. Use `--name`. |
| `keystore/file: file or directory not private to this user` | `chmod 700` on the directory, `chmod 600` on the `.sagekey` files in it. They must belong to you. |
| `keystore/file: invalid key ID` | `--name` takes up to 32 of the characters `a-z`, `0-9` and `-`. |
| `keystore/file: key type not allowed for the role` | Leave `--type` out for `--role kem` and `--role account`. |
| `not a private key of this type: want ed25519` | The file holds a key of another type. For a `secp256k1` signing key add `--type secp256k1`. |
| `not a private key of this type: a key in hex has 64 digits` | Add `--format jwk` or `--format pem` if the file is not hex. |
| `not a private key of this type: a number in it is shorter than 32 bytes...` | SAGE up to version 1.5.2 left out zero bytes at the start of the numbers of a `secp256k1` key. The key is not lost. Decode `d`, `x` and `y`, put zero bytes in front of each up to 32 bytes, and encode them again in base64url. If the file has the key in `private_key` and in `public_key`, do that in both. |
| `not a private key of this type: the public key in the file belongs to another one` | The file was changed or damaged. Nothing was stored. Use the original file. |
| `not a private key of this type: it is not a JWK, or it names a member twice` | The file has another format, or a name such as `d` is there twice, maybe once as `D`. The tool does not choose one of the two. |
| `not a private key of this type: the PEM file has more than one private key` | Put each key into a file of its own. |
| `not a private key of this type: a part of the PEM file is damaged` | A line with `BEGIN` or `END` has no partner, or the text between them is damaged. Use the original file. |

### Network

| Message | What to do |
|---|---|
| `network: open ...: no such file or directory` | Write [the network file](#the-network-file), or name it with `--network`. |
| `network: ...: a member is not one of chainId, registry, ...` | A member of the file is misspelled. The message does not show it, because it can be a URL with an access key. |
| `ethereum: invalid configuration: at least two independent endpoints are needed` | Add another node, or set `singleTrustedNode` for a node that you run yourself. |
| `ethereum: invalid configuration: the registry is not an address` | Set `registry` to 0x and 40 hex digits. |
| `ethereum: invalid configuration: the registry is the one deployed on 2025-11-03, which 0.9.0 does not trust` | Use [a new deployment](#the-network-file). |
| `ethereum: endpoint 0 failed` | The first URL in `endpoints` does not answer or refuses the request. They are counted from 0. |
| `ethereum: the endpoints disagree` | One of the nodes has other data than the rest. Try again, and replace a node if it stays. |
| `ethereum: wrong or unready network` | A node is on another chain than `chainId`. With `no contract code at given address`: there is no contract at `registry` on this network. |
| `ethereum: the last readable block is too old` | The nodes are behind, the network has no recent finalized block, or the clock of your computer is fast. For a local node set `confirmations`. |
| `ethereum: a block is dated after the clock` | The clock of your computer is behind. |

### Registration and changes

| Message | What to do |
|---|---|
| `ethereum: agent not registered` | The registry does not list the DID, or the registration is not final yet. |
| `a verifier does not accept this agent` | See `active` and `keys` in the output. After `register` the agent still needs `activate`. |
| `... exists: "sage-did status ..." says how to go on with that registration` | There is a registration of this DID already. Run `sage-did status`. |
| `... is registered already, and a registry takes a DID only once, ...` | Choose another DID. If `sage-did resolve` does not find the agent, because a test network started again or a block was replaced, remove the file that the message names. |
| `no application for ...` | There is no file of `commit` for this DID in the registry of the network. If `commit` had `--network`, name the same one. If the file is lost, `sage-did withdraw` returns the stake. |
| `... is not an application for ...` | Somebody changed or replaced the file that the message names. The tool leaves it as it is. |
| `nothing was sent: the account is not committed to the application in ...` | The commitment of the account is for another DID, or there is none. Run `sage-did withdraw` for that DID, or do what the message says. |
| `another run of sage-did changed the application` | Two commands ran at the same time. Run `sage-did status`. |
| `ethereum: invalid application: a member is over its limit` | The name may have 256 bytes, the description 4 KiB, the endpoint 2 KiB and the capabilities 16 KiB. `commit` checks this before it pays. |
| `ethereum: not the next step of the registration: ...` | Run `sage-did status`. It says from when until when `register` works. If `commit` prints this, the account has an open commitment, maybe for another DID. Finish that registration, or end it with `sage-did withdraw`, which also works when its file is lost. |
| `the registry refuses the transaction: "DID already registered"` | Somebody has this DID. Take the stake back with `sage-did withdraw`. Then choose another DID and make new keys, because the nodes know these. |
| `the registry refuses the transaction: "Stake still locked"` | `close` works 30 days after the registration. |
| `the registry refuses the transaction: "Agent is active"` | Run `sage-did deactivate` before `close`. |
| `the registry refuses the transaction: "Agent already closed"` | The agent was ended for good. |
| `refused (key_not_eligible): ...` for a card | The registry does not list the key that signed the card any more. Its owner has to make a new card. |
| `refused (peer_mismatch): ...` for a card | It is the card of another agent. |
| `the registry refuses the transaction: "X25519 requires ECDSA signature for ownership proof"` or `"Invalid signature length"` | The registry is from a version of the contract that wants a proof for a kem key, which 0.9.0-draft.1.1 does not have. Such a registry only takes agents that you commit with `--no-kem`. |
| `the registry refuses the transaction: "Activation delay not passed"` | Try again later. |
| `the registry refuses the transaction: "Not agent owner"` | The account key is not the one that registered the agent. See `owner` in `sage-did resolve`, and `--account`. |
| `the registry refuses the transaction: "Cannot revoke last key"` | Add a key first, or deactivate the agent. |
| `the registry refuses the transaction: "Key already used"` or `"Public key already used"` | An agent lists the key, or it was revoked. Make a new one. After `"Public key already used"` run `sage-did withdraw` and commit again with it. |
| `ethereum: the agent does not list this key` | See `keys` in `sage-did resolve` for the public keys. |
| `ethereum: invalid application: made for another registry or account` | Use the same `--keys` and `--account` as `commit`. While one account has a registration of the DID, another one cannot start one. End the first one with `sage-did withdraw`. |
| `ethereum: the balance of the account is too low` | Send ether to the address of the account key. If you just did, wait for a few blocks. |
| `ethereum: the fee is over the limit` | Gas is expensive now. Wait, or raise `--max-fee`. The limit has to allow more gas than the transaction uses. For `register`, which costs by far the most, that is 1.8 million for an agent with one `ed25519` key, and 5.4 million where the Amsterdam rules are in force, as on Sepolia now. A kem key, more signing keys and long texts add to it, up to about 100 million there. The tool also counts with twice the base fee of the moment, because it can rise. With 5.4 million gas the default of 0.02 ether is enough up to a base fee of about 1.8 gwei. `commit` refuses too if the limit is too low for `register`. |
| `warning: ...; waiting for the transaction all the same` | At least one node did not take the transaction. Another one may have it, so the tool waits for it until `--wait` is over. If a node refuses, only `register` goes on, because the nodes know the DID by then. The other commands stop. |
| `warning: ...; trying again` | It is not certain that an honest node took the transaction of `register`. The nodes know the DID, and the commitment protects it for only about a minute more. So the tool goes on until the agent is registered, the commitment ends or you stop it. That takes an hour at most, also if the nodes do not answer any more. |
| `it is not certain whether the agent is registered: ...` | `register` stopped before it saw its transaction in a block, because of `--wait`, Ctrl-C or because the nodes did not answer. The transaction may have succeeded, or may still do so, and others may know the DID. `sage-did status` shows the state. You can repeat `register`: it does not register twice. |
| `the agent is not registered: ...` | The commitment ended before a transaction of `register` came into a block. The nodes know the DID and the keys. Take the stake back with `sage-did withdraw` and start again with a new DID and new keys. |
| `ethereum: the chain changed before the transaction was signed` | The fee rose, or the account sent another transaction. No node was shown the DID. Run `sage-did register` again. |
| `ethereum: the account has a pending transaction` | Wait until the earlier transaction is in a block. If you know of none, or if this stays, one node may be wrong: leave it out of `network.json`. |
| `transaction 0x... is not confirmed and may still succeed: context deadline exceeded` | The tool stopped waiting after `--wait` (default 5 minutes). Ctrl-C has the same effect. Look the transaction up before you repeat the command, and before you run `register` with this account. After `commit`, `sage-did status` shows whether it arrived. |
| `the endpoint must be an https URL without a user name` | Other agents only connect to `https`. |
