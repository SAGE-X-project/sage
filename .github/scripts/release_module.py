"""Checks and packages one Go module of this repository for its release.

A module in a subdirectory is released by the tag <directory>/<version>
(https://go.dev/ref/mod#vcs-version), for example core/v1.2.3. See
docs/dev/releasing-modules.md for the order of the tags.

  release_module.py check <tag>           the module can be released as it is
  release_module.py published <tag>       go.mod as a consumer sees it
  release_module.py package <tag> <dir>   the module zip, its lines of go.sum
                                          and the notes
  release_module.py sums <dir>            SHA256SUMS of the files in <dir>

check prints name=value lines for $GITHUB_OUTPUT.

Only the standard library of Python and the go command are used.
"""

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
from typing import NamedTuple

ROOT = "github.com/sage-x-project/sage"

# Semantic version without build metadata, which Go does not allow in a tag.
NUMBER = r"(?:0|[1-9][0-9]*)"
IDENTIFIER = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION = rf"v{NUMBER}\.{NUMBER}\.{NUMBER}(?:-{IDENTIFIER}(?:\.{IDENTIFIER})*)?"
TAG = re.compile(rf"((?:core|adapters)(?:/[a-z0-9][a-z0-9-]*)*)/({VERSION})")
PSEUDO = re.compile(r"[-.][0-9]{14}-[0-9a-f]{12}$")

# Modules that only hold tests. Nothing imports them, so they get no tag.
NOT_RELEASED = {"adapters/registry/ethereum/chaintest"}


class Refused(Exception):
    """The release must not go on; the text says why."""


class Tag(NamedTuple):
    directory: str
    version: str

    @property
    def path(self):
        return f"{ROOT}/{self.directory}"

    @property
    def prerelease(self):
        return "-" in self.version

    @property
    def base(self):
        return f"sage-{self.directory.replace('/', '-')}-{self.version}"


def parse_tag(text):
    match = TAG.fullmatch(text)
    if not match:
        raise Refused(f"{text!r} is not the tag of a module, <directory>/v<semantic version>")
    tag = Tag(match[1], match[2])
    if int(tag.version[1:].split(".")[0]) > 1:
        # https://go.dev/ref/mod#major-version-suffixes
        raise Refused(f"{tag.version} needs a module path that ends in its major version, which is not supported here")
    if PSEUDO.search(tag.version):
        raise Refused(f"{tag.version} has the form of a pseudo-version")
    if tag.directory in NOT_RELEASED:
        raise Refused(f"{tag.directory} only holds tests and is not released")
    return tag


def check_mod(tag, mod):
    """Returns what is wrong with go.mod (the output of go mod edit -json)."""
    problems = []
    if mod["Module"]["Path"] != tag.path:
        problems.append(f"go.mod is of {mod['Module']['Path']}, the tag is of {tag.path}")
    for need in mod.get("Require") or []:
        path, version = need["Path"], need["Version"]
        if path != ROOT and not path.startswith(ROOT + "/"):
            continue
        # Consumers ignore the replace directives of this go.mod, so they get
        # exactly the version that is named here.
        if version.startswith("v0.0.0") or PSEUDO.search(version):
            problems.append(f"{path} {version} is not a released version")
    for swap in mod.get("Replace") or []:
        path = swap["Old"]["Path"]
        if path != ROOT and not path.startswith(ROOT + "/"):
            problems.append(f"{path} is replaced; a consumer gets the original")
    return problems


def run(args, cwd=None, env=None):
    done = subprocess.run(args, cwd=cwd, env={**os.environ, **(env or {})}, capture_output=True, text=True)
    if done.returncode != 0:
        raise Refused(f"{' '.join(args)} failed:\n{done.stdout}{done.stderr}")
    return done.stdout


def read_mod(tag):
    directory = pathlib.Path(tag.directory)
    if not (directory / "go.mod").is_file():
        raise Refused(f"{tag.directory} has no go.mod")
    return json.loads(run(["go", "mod", "edit", "-json"], cwd=directory))


def check(tag):
    problems = check_mod(tag, read_mod(tag))
    if problems:
        raise Refused("\n".join(problems))


def published(tag):
    """Drops the replace directives, so that tests run on what is required."""
    mod = read_mod(tag)
    drops = []
    for swap in mod.get("Replace") or []:
        old = swap["Old"]
        drops.append("-dropreplace=" + old["Path"] + ("@" + old["Version"] if old.get("Version") else ""))
    if not drops:
        return
    run(["go", "mod", "edit", *drops], cwd=tag.directory)
    before = read_mod(tag)
    run(["go", "mod", "tidy"], cwd=tag.directory, env={"GOFLAGS": "-mod=mod"})
    after = read_mod(tag)
    if after != before:
        raise Refused("go.mod names other versions than a consumer gets; run go mod tidy with the released versions")


def package(tag, out, commit):
    """Writes the module zip that the go command makes, the lines that go.sum
    of a consumer must hold, and the release notes."""
    with tempfile.TemporaryDirectory() as empty:  # outside of every module
        info = json.loads(run(["go", "mod", "download", "-json", f"{tag.path}@{tag.version}"], cwd=empty))
    origin = info.get("Origin") or {}
    if origin.get("Hash") != commit:
        raise Refused(f"the go command found {tag.version} at {origin.get('Hash')}, the tag is at {commit}")
    out.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(info["Zip"], out / f"{tag.base}.zip")
    lines = f"{tag.path} {tag.version} {info['Sum']}\n{tag.path} {tag.version}/go.mod {info['GoModSum']}\n"
    (out / f"{tag.base}.go.sum").write_text(lines)
    (out / "NOTES.md").write_text(notes(tag, lines, commit))


def sums(directory):
    lines = []
    for file in sorted(directory.iterdir()):
        if file.name not in ("SHA256SUMS", "NOTES.md"):
            lines.append(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}\n")
    (directory / "SHA256SUMS").write_text("".join(lines))


def notes(tag, lines, commit):
    return f"""Go module `{tag.path}`, built from commit `{commit}`.

```sh
go get {tag.path}@{tag.version}
```

The go command must record these checksums in `go.sum`:

```
{lines}```

They are also in the signed file `{tag.base}.go.sum`. How to verify the files
of this release is in `SECURITY.md`, "Verifying releases". The changes are in
`CHANGELOG.md`.
"""


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "published", "package", "sums"):
        command = commands.add_parser(name)
        if name != "sums":
            command.add_argument("tag")
        if name in ("package", "sums"):
            command.add_argument("directory", type=pathlib.Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "sums":
            sums(args.directory)
            return 0
        tag = parse_tag(args.tag)
        if args.command == "check":
            check(tag)
            print(f"directory={tag.directory}")
            print(f"path={tag.path}")
            print(f"version={tag.version}")
            print(f"base={tag.base}")
            print(f"prerelease={str(tag.prerelease).lower()}")
        elif args.command == "published":
            published(tag)
        else:
            package(tag, args.directory, run(["git", "rev-parse", "HEAD"]).strip())
    except Refused as problem:
        print(f"release refused: {problem}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
