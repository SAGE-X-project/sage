# Version Update Script

`update-version.sh` sets the version of the root module, that is, of the tools
`sage-crypto` and `sage-did` and of the container image. It writes two files:

| File | Who reads it |
|---|---|
| `VERSION` | `make`, which puts the version into the tools that it builds |
| `pkg/version/version.go` | a tool that `go install` builds, because that command knows nothing of `VERSION` |

The core and the adapters have no version file. Their tags are their versions.

## Use

```bash
./tools/scripts/update-version.sh 1.6.0
# or
make update-version NEW_VERSION=1.6.0
```

The script shows the current and the new version and asks before it writes. A
version is `MAJOR.MINOR.PATCH`, with a suffix for a pre-release such as
`1.6.0-rc.1`.

Check the result with `git diff` and `go test ./pkg/version`. The script commits
nothing and sets no tag. [Releasing the modules](../../docs/dev/releasing-modules.md)
has the steps of a release, and the [version policy](../../docs/refactoring/v2/VERSION_POLICY.md)
says when which number changes.
