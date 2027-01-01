# What replaces the APIs of v1.5.x

Status: done. `v1.6.0` removes the library of v1.5.x
([DECISIONS](refactoring/DECISIONS.md), Decision 12). Programs that import it
stay on `v1.5.2` or move to one of the two sets of packages in this table. This
document was the plan for marking these APIs as deprecated; its earlier text is
in the history of git. The list "Removed" of the [changelog](../CHANGELOG.md#removed)
goes by package and names what has no replacement.

Use the packages for 0.9.0-draft.1.1 (`core`, `adapters`) for new work. The
packages for 0.10 implement a later draft of the specification. v1.5.x and 0.9.0
have different formats and do not work together. 0.10 has signed objects and
session labels of its own.

| Removed in `v1.6.0` | For 0.9.0-draft.1.1 | For 0.10 |
|---|---|---|
| `did.ParseDID`, `did.ValidateDID` | `did.Parse` in `core/did` | `did.ParseDID010`, `did.ParseDIDURL010` |
| `did.Manager`, `did.Resolver`, `ethereum.AgentCardClient` | `ethereum.Resolver` and `ethereum.Registrar` in `adapters/registry/ethereum`, `did.ResolveAgent` in `core/did` | none for the network; `registry010.Gate` checks records that the host brings |
| proofs of possession (`SAGE-PoP`) | `crypto.SignPoP`, `crypto.VerifyPoP` in `core/crypto` | `registry010.PoPChallenge010` makes the bytes to sign |
| agent cards and their proofs | `card.Signer`, `card.Verifier` in `core/card` | none |
| `jcs.Canonicalize`, `jcs.Marshal` | `jcs.Canonicalize`, `jcs.Canonical` in `core/jcs` | `guard010.Canonicalize`, and `guard010.CanonicalManifest` for manifests |
| `hpke.Client`, `hpke.Server` and their messages | `hpke.Initiator`, `hpke.Responder` in `core/hpke` | `hpke.CompletionEndpoint010` |
| `hpke.CombineSecrets`, `hpke.MakeAckTag` | part of the handshake, not public | `hpke.CombineSecrets010`, `hpke.MakeAckTag010`, `hpke.VerifyAckTag010` |
| `hpke.DefaultInfo`, `hpke.DefaultExportContext`, `hpke.InfoBuilder` | part of the handshake, not public | `hpke.BuildDomains010` |
| package `handshake` | `core/hpke` | `hpke.CompletionEndpoint010` |
| `session.Manager`, `session.SecureSession`, `session.Params` | `hpke.Session` in `core/hpke`, which the handshake returns; `session.Session` in `core/session` below it | `session.RecordSession010`, through the handshake |
| `session.DeriveSessionSeed`, `session.ComputeSessionIDFromSeed` | `session.DeriveSeed`, `session.SessionID` in `core/session` | part of the handshake |
| package `core/rfc9421` of `pkg/agent` | `httpsig.Signer`, `httpsig.Verifier` in `core/httpsig`; `core/httpwire` for the messages of SAGE | HTTP messages within a session: `hpke.HTTPMessage010` |
