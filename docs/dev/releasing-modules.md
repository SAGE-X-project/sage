# Releasing the modules

This repository holds several Go modules. Each one is released by a tag of its
own on `main`:

| Module | Tag | Workflow |
|---|---|---|
| `core` | `core/vX.Y.Z` | `release-module.yml` |
| every directory below `adapters/` with a `go.mod` | `<directory>/vX.Y.Z`, for example `adapters/websocket/vX.Y.Z` | `release-module.yml` |
| the root module with the commands and the container image | `vX.Y.Z` | `release.yml` |

`adapters/registry/ethereum/chaintest` only holds tests and gets no tag.

A tag cannot be taken back: the module proxy and the checksum database keep
the first content they saw under it. When a release is wrong, release the next
version, and name the wrong one in a `retract` directive of its `go.mod`.

## Before the tags

One pull request to `main` prepares the release:

1. In every adapter, set the required version of `core`, and of any other
   module of this repository, to the version that is about to be released:
   `go mod edit -require=github.com/sage-x-project/sage/core@vX.Y.Z`. The
   `replace` directive stays, so the pull request builds before the tag
   exists. Consumers ignore it and get the version that is named, which is why
   a pseudo-version or `v0.0.0` is refused.
2. Add the changes to `CHANGELOG.md`.

Check each module with `python3 .github/scripts/release_module.py check <tag>`.

## The tags

Push the tags one at a time, in this order. GitHub starts no workflow when
more than three tags are pushed at once.

1. `core`. Wait until its workflow has finished.
2. The adapters, those that other adapters need first.
3. The root module, after one more pull request: its `go.mod` requires the
   released versions of `core` and of the adapters and has no `replace`
   directive left. `go install <command>@<version>` refuses a module that has
   one, and so does `release.yml`.

```bash
git switch main && git pull --ff-only
git tag -s core/vX.Y.Z -m "core vX.Y.Z"
git push origin core/vX.Y.Z
```

## What the workflow does

- **Check and package** runs without any permission to write or to sign. It
  refuses a commit that is not on `main` and a `go.mod` that names an
  unreleased version, makes the module zip with the go command, writes the
  SBOM, and runs the tests without the `replace` directives, that is, with the
  versions a consumer gets.
- **Sign and publish** runs no code of the repository. It signs the provenance
  of the files and creates the GitHub release. A version with a suffix, such as
  `-draft.1`, is marked as a prerelease.
- **Verify as a user** downloads the release, follows the commands of
  [SECURITY.md](../../SECURITY.md#go-modules), fetches the module through the
  public proxy, and compares its checksum with the one of the first job.

When the first job fails, nothing was published by the workflow, but the tag
exists. Fix the cause on `main` and release the next version.
