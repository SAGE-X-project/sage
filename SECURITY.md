# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.5.x (latest release: `v1.5.2`) | Until its code is removed from the development branch. Fixes go to that branch only, and there will be no `v1.5.3`. `v1.5.2` does not have the fixes that the [changelog](CHANGELOG.md) lists under "Unreleased" |
| < 1.5 | No |
| 0.9.0-draft.1.1, the modules `core/` and `adapters/` and their tools `sage-crypto` and `sage-did` | Not released yet. Please report problems. Fixes go to the development branch only |

0.9.0 is the version of the [specification](https://github.com/SAGE-X-project/sage-spec/tree/main/v1) that the new code implements. In spite of the lower number this code is newer than 1.5.x. It is a draft and has no release or version tag.

## Reporting a vulnerability

Please do not open a public issue for security problems.

Use GitHub's private vulnerability reporting for this repository:
https://github.com/SAGE-X-project/sage/security/advisories/new

Include the affected component (Go package, CLI, contract, workflow), the version or commit, a reproduction, and the impact you see. You will receive an acknowledgement within 5 business days. We aim to publish a fix and an advisory within 90 days of the report; if a fix takes longer we will tell you why and agree a disclosure date with you.

## Scope

- The Go modules of 0.9.0: the protocol (`core/`) and the adapters for keys, the registry and WebSocket (`adapters/`)
- The CLIs (`cmd/`, `internal/`) and the library of 1.5.x (`pkg/`)
- The smart contracts, which are now in [sage-contracts](https://github.com/SAGE-X-project/sage-contracts). Please report problems in them with the form above too
- CI workflows and release artifacts

The multi-language SDKs under `sdk/` are experimental and not covered by this policy until they are released separately.

## Handling

Reports are triaged by the maintainers, fixed on a private branch, released as a patch version if the affected code has a release, and published as a GitHub Security Advisory with a CVE where applicable. Credit is given to reporters unless they ask otherwise.

## Verifying releases

This section is for the releases after `v1.5.2`. The releases up to `v1.5.2`
have no signatures, provenance or SBOM. `v1.5.2` has archives and an unsigned
`SHA256SUMS`.

Release binaries are built by GoReleaser in GitHub Actions from the tagged
commit with `CGO_ENABLED=0` and `-trimpath`, so a rebuild of the same tag
yields identical binaries. Each release carries:

- `SHA256SUMS` listing every archive, signed keyless with Sigstore
  (`SHA256SUMS.sigstore.json`; identity = this repository's `release.yml`
  workflow at the release tag);
- SLSA build provenance for every archive and for the container image
  (GitHub artifact attestations);
- a CycloneDX SBOM per archive (`<archive>.cdx.json`).

Put the version that you want in place of `X.Y.Z` everywhere: the commands then
refuse files of another version, branch or workflow. They need cosign 3 and
`gh` 2.68 or later.

```bash
# Signature of the checksum file
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/SAGE-X-project/sage/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Checksum of the archive: this must print "sage-vX.Y.Z-linux-amd64.tar.gz: OK"
grep ' sage-vX.Y.Z-linux-amd64.tar.gz$' SHA256SUMS | sha256sum --check --strict -

# Build provenance of the archive
gh attestation verify sage-vX.Y.Z-linux-amd64.tar.gz --repo SAGE-X-project/sage \
  --signer-workflow SAGE-X-project/sage/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z

# Container image signature and provenance. Its tag has no "v".
cosign verify ghcr.io/sage-x-project/sage:X.Y.Z \
  --certificate-identity https://github.com/SAGE-X-project/sage/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/sage-x-project/sage:X.Y.Z --repo SAGE-X-project/sage \
  --signer-workflow SAGE-X-project/sage/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z
```

The images `main`, `dev` and `sha-...` are builds of a branch and have no
signature. The same holds for `latest` until the first release after `v1.5.2`
that is not a pre-release.

### Go modules

The core module and the adapter modules have releases of their own, with tags
such as `core/vX.Y.Z`. The go command checks them for you: it compares every
module with `go.sum` and, the first time, with the public checksum database.
Do not switch that off for this repository with `GOSUMDB=off`, `GONOSUMDB` or
`GOPRIVATE`.

Each release also carries the module as a zip, the lines that `go.sum` must
hold for it (`<name>.go.sum`), a CycloneDX SBOM and `SHA256SUMS`. All of them
have SLSA build provenance that is signed keyless with Sigstore by this
repository's `release-module.yml` workflow at the release tag:

```bash
mkdir sage-release && cd sage-release
gh release download core/vX.Y.Z --repo SAGE-X-project/sage
sha256sum --check --strict SHA256SUMS
(for file in *; do
  gh attestation verify "$file" --repo SAGE-X-project/sage \
    --signer-workflow SAGE-X-project/sage/.github/workflows/release-module.yml \
    --source-ref refs/tags/core/vX.Y.Z || exit 1
done) && echo "every file is verified"
```

Do not use the files when the last line is missing.
