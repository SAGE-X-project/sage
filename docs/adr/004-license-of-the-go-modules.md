# ADR-004: License of the Go Modules

**Status:** Accepted

**Date:** 2026-09-12 (decision), 2026-12-25 (this record)

**Decision Makers:** Maintainers of SAGE

**Source:** [Licence review, section 5](../refactoring/v2/LICENSING.md#5-a-16-decision-options), item A-16

---

## Context

SAGE is a library that others embed, and Go links statically. So the license of
SAGE decides what somebody must do who distributes a program with SAGE in it.
Version 0.9.0 adds modules of their own, `core` and those below `adapters/`,
and this record says what holds for them.

## Decision

The Go repositories stay on the GNU Lesser General Public License, version 3 or
later, as the header of the source files says. That covers every Go module of
this repository: the root module, `core`, the adapters and the tools. `core` has
no license of its own.

This is a policy, not a necessity:

- The review names the LGPL-3.0 of go-ethereum as a reason. Of the released
  modules, only the root module and `adapters/registry/ethereum` use
  go-ethereum. The dependencies of `core` (`filippo.io/edwards25519`,
  `github.com/decred/dcrd/dcrec/secp256k1/v4` and `golang.org/x/crypto`) have the
  BSD-3-Clause and ISC licenses, which would allow another one.
- Another license needs the consent of the three people who wrote this code
  ([section 2](../refactoring/v2/LICENSING.md#2-current-state)).

## Consequences

Whoever distributes a program that contains SAGE must do what section 4 of the
LGPL-3.0 asks for. In short:

- Say that the program uses SAGE and that the LGPL-3.0 covers SAGE.
- Pass on both license texts: `LICENSE` (LGPL-3.0) and
  `LICENSES/GPL-3.0.txt`, on which it builds.
- Provide the source code of the SAGE version in the program.
- Let users link the program again with a changed SAGE. With static linking this
  means the source code or the object files of the program. Object files are
  enough: the source code of the application can stay private.
- Do not forbid changes of SAGE in the program, or reverse engineering to debug
  such changes.
- If the program shows copyright notices while it runs, show the one of SAGE too
  and say where the two license texts are.
- For a consumer device, section 6 of the GPL-3.0 can also ask for the
  information that users need to install the changed program on it.

A program that is not distributed, such as an agent on your own servers, has
none of these duties. A program that contains `adapters/registry/ethereum` has
the same duties for go-ethereum, whatever the license of SAGE is.

The Go command puts only `LICENSE` into the zip of a module in a subdirectory.
The GPL-3.0 text and `NOTICE` are in this repository, in the release archives and
in the container image. [INSTALL.md](../../INSTALL.md) has the instructions for
building and replacing SAGE.

This record explains a decision and is not legal advice.
