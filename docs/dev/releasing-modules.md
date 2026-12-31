# Releasing the modules

This repository holds several Go modules. Those that others use are released,
each by a tag of its own on `main`:

| Module | Tag | Workflow |
|---|---|---|
| `core` | `core/vX.Y.Z` | `release-module.yml` |
| every directory below `adapters/` with a `go.mod` | `<directory>/vX.Y.Z`, for example `adapters/websocket/vX.Y.Z` | `release-module.yml` |
| the root module with the commands and the container image | `vX.Y.Z` | `release.yml` |

`adapters/registry/ethereum/chaintest` only holds tests and `tools/codegraph` is
a tool of this repository; they get no tag. A version from `v2.0.0` on needs a
module path that ends in `/v2`, which the workflow does not support yet.

While the specification is a draft, a release of `core` or of an adapter has the
version of the specification that it implements, for example
`v0.9.0-draft.1.1`. A release that changes only code appends a number,
`v0.9.0-draft.1.1.1`: the go command takes it for newer than the first one and
for older than the next draft, `v0.9.0-draft.2`.

Only administrators of the repository may create, move or delete a tag; the
ruleset "release tags" of the repository covers every tag. GitHub runs the
workflow file of the commit that a tag names, so the workflow cannot check that
itself. Do not narrow the ruleset to `v*`.

A tag cannot be taken back: the module proxy and the checksum database keep
the first content they saw under it. When a release is wrong, release the next
version, and name the wrong one in a `retract` directive of its `go.mod`.

## Before the tags

One pull request to `main` prepares the release:

1. In every module that requires `core` or another module of this repository,
   the root module included, set the required version to the one that is about
   to be released:
   `go mod edit -require=github.com/sage-x-project/sage/core@vX.Y.Z`. The
   `replace` directives stay for now, so the pull request builds before the tag
   exists. Consumers ignore it and get the version that is named, which is why
   a pseudo-version or `v0.0.0` is refused.
2. Add the changes to `CHANGELOG.md`.
3. For the first release of the new modules, correct what `README.md` (State,
   Quick start, Tools) and `SECURITY.md` (Supported versions) say about it:
   both state that there is no release and no tag, and the quick start takes the
   branch `main`.

Check each module with `python3 .github/scripts/release_module.py check <tag>`.

## The tags

Push the tags one at a time, in this order. GitHub starts no workflow when
more than three tags are pushed at once.

1. `core`. Wait until its workflow has finished.
2. The adapters, those that other adapters need first.
3. The root module, after one more pull request: its `go.mod` requires the
   released versions of `core` and of the adapters and has no `replace`
   directive left. `go install <command>@<version>` refuses a module that has
   one, and so does `release.yml`. The same pull request sets the version
   with `tools/scripts/update-version.sh X.Y.Z`. A command that `go install`
   builds reports the version in `pkg/version/version.go`, not the tag.

```bash
git switch main && git pull --ff-only
git tag -s core/vX.Y.Z -m "core vX.Y.Z"
git push origin core/vX.Y.Z
```

## What the workflow does

- **Check and package** refuses a commit that is not on `main` and a `go.mod`
  that names an unreleased version, makes the module zip with the go command,
  and writes the SBOM. It runs no code of the module.
- **Test** runs the tests without the `replace` directives, that is, with the
  versions a consumer gets. Neither of these two jobs may write or sign, and
  the tests run on another runner than the one that makes the files.
- **Sign and publish** runs no code of the repository. It signs the provenance
  of the files and creates the GitHub release. A version with a suffix, such as
  `-draft.1`, is marked as a prerelease.
- **Verify as a user** downloads the release, follows the commands of
  [SECURITY.md](../../SECURITY.md#go-modules), builds the module from the public
  proxy, and compares its checksums with the signed ones.

When one of the first two jobs fails, the workflow has published nothing, but
the tag exists and the go command finds it. Fix the cause on `main` and release the next version.
