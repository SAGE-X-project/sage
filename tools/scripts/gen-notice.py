#!/usr/bin/env python3
"""Generate the list of Go modules in NOTICE with go-licenses.

The list has the code of others that the released commands and modules can
contain on Linux, macOS and Windows, with and without cgo. It names no versions:
those are in go.mod and in the SBOM of a release, and a list that has them is
wrong after every update. Run `make notice` when a module is added or removed;
the License Compliance job fails when the list in NOTICE differs. Needs
go-licenses v2 in PATH.
"""
from __future__ import annotations

import csv
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NOTICE = ROOT / "NOTICE"
BEGIN = "Go Module Dependencies\n"
END = "=" * 80 + "\n"
BUILDS = [(goos, cgo) for goos in ("linux", "darwin", "windows") for cgo in "01"]
OWN = "github.com/sage-x-project/sage"

# What go-licenses does not list.
ADDITIONS = {
    "Go standard library (https://go.dev/LICENSE)": {"BSD-3-Clause"},
    "libsecp256k1 (C code in github.com/ethereum/go-ethereum/crypto/secp256k1)": {"MIT"},
}

# What go-licenses gets wrong. Each entry replaces the answer in the second
# place and is an error once go-licenses says something else.
CORRECTIONS = {
    # It finds COPYING, which is for the commands. The packages that SAGE uses
    # are under COPYING.LESSER (README of go-ethereum, "License").
    "github.com/ethereum/go-ethereum": ("GPL-3.0", "LGPL-3.0"),
    # The module has no license file; its repository has one.
    "github.com/gagliardetto/treeout": ("Unknown", "MIT"),
}

TEXT = """
The commands and modules that this repository releases can contain the following
packages. Each has its own license terms. go.mod names the versions, and
https://pkg.go.dev/PACKAGE?tab=licenses shows the text of a license. This list
is generated: run "make notice" after a change.

"""


def report(goos: str, cgo: str) -> dict[str, set[str]]:
    """The licenses of every package that such a build can contain."""
    goroot = subprocess.run(["go", "env", "GOROOT"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()
    # GOROOT tells go-licenses which packages belong to Go itself.
    env = {**os.environ, "GOOS": goos, "GOARCH": "amd64", "CGO_ENABLED": cgo, "GOROOT": goroot}
    run = subprocess.run(["go-licenses", "report", "./...", "--include_tests=false", f"--ignore={OWN}"],
                         cwd=ROOT, env=env, capture_output=True, text=True)
    if run.returncode != 0:
        sys.exit(f"go-licenses failed for {goos}, CGO_ENABLED={cgo}:\n{run.stderr[-2000:]}")
    found: dict[str, set[str]] = {}
    for name, _, license_name in csv.reader(run.stdout.splitlines()):
        found.setdefault(name, set()).add(license_name)
    return found


def packages() -> dict[str, set[str]]:
    merged = dict(ADDITIONS)
    for goos, cgo in BUILDS:
        for name, licenses in report(goos, cgo).items():
            merged[name] = merged.get(name, set()) | licenses
    for name, (wrong, right) in CORRECTIONS.items():
        if merged.get(name) != {wrong}:
            sys.exit(f"{name} is now {merged.get(name)} instead of {wrong}: correct CORRECTIONS in {Path(__file__).name}")
        merged[name] = {right}
    unknown = sorted(name for name, licenses in merged.items() if "Unknown" in licenses)
    if unknown:
        sys.exit("no license found for " + ", ".join(unknown))
    return merged


def main() -> None:
    old = NOTICE.read_text(encoding="utf-8")
    head, begin, rest = old.partition(BEGIN)
    _, end, tail = rest.partition(END)
    if not begin or not end:
        sys.exit("NOTICE has no section 'Go Module Dependencies'")
    rows = "".join(f"{name}: {', '.join(sorted(licenses))}\n" for name, licenses in sorted(packages().items()))
    new = head + begin + TEXT + rows + "\n" + end + tail
    if "--check" not in sys.argv[1:]:
        NOTICE.write_text(new, encoding="utf-8")
    elif new != old:
        changed = sorted(set(new.splitlines()) ^ set(old.splitlines()))
        sys.exit("NOTICE is out of date, run 'make notice'. Lines that differ:\n" + "\n".join(changed))


if __name__ == "__main__":
    main()
