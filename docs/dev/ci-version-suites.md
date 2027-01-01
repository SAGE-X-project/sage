# CI version suites

The root module holds code of several spec versions: the command-line tools
for draft.1.1, and the 0.10 and 0.11 packages. CI tests each
version as a suite so that work on one version is checked by that version's
tests and does not wait for unrelated ones (decision D27).

## Which package belongs to which version

`.github/ci/versions.json` lists package patterns per version. A package
belongs to the first version whose pattern matches; draft.1 takes every
package that no other version names: the command-line tools and the packages
they share. `hpke` and `session` stand under 0.10 and also have the parts for
0.11.
`python3 .github/scripts/ci_versions.py check` fails when a package has no
version, so a new package must be classified in the same pull request.

The `core` module is the draft.1.1 implementation. It has its own workflow,
`core.yml`, which runs on every push and pull request to `main`, `dev` and
`spec/**`, and by hand. The modules under `adapters/` are draft.1.1 code too.
Their workflow, `adapters.yml`, runs on the same events and covers every `go.mod` under
`adapters/`. A new adapter needs a file `allowed-imports` that lists the
packages it may import (`adapters/scripts/check-budget.sh`). `fuzz.yml` fuzzes
`core` and the adapters on the pull requests that change them, when such a
change reaches `dev` or a version branch, and, once it is on `main`, every
night.

## What runs

| Event | draft.1 suite | 0.10 and 0.11 jobs |
|---|---|---|
| Pull request into a version branch (`spec/**`, `dev`) | always | when affected |
| Pull request into `main`, any push, manual run | always | always |

- draft.1 suite: `core.yml` (core tests, lint, budget), `adapters.yml` (the
  same for the adapter modules), `draft.1 Go Tests` (the draft.1 packages with
  the race detector), Lint, Build, Contract Bindings, and Spec Vectors against
  sage-spec pinned at the commit in `test.yml`.
- 0.10 and 0.11 jobs: Native Resource Primitives, Registry Fixture Check,
  Registry Source Shard 0-8, Registry Source Checks and Go Tests. Go Tests
  runs every package except registry011 (the shards run it) and holds the
  coverage gates and evidence of 0.10 and 0.11, so the chain runs when
  either version is affected.

## How a pull request is judged

The selector builds the package graph with `go list -test -deps` for each
build configuration in `graph_configs` (linux, darwin and windows, with the
`registry_native_limits` and `e2e` tags) and merges them. A version is
affected when the pull request changes one of its packages or a package one
of its packages imports, directly, transitively or from a test.

A changed file maps to a package as follows:

- a Go file to the package of its own directory; a Go file in a directory
  that is not a package (a new, moved or removed package) selects every
  suite;
- any other file to the package whose directory is its nearest ancestor
  (testdata, embedded files, C sources);
- files matching `no_root_effect` (`core/`, `adapters/`, `docs/`, top-level
  Markdown, `core.yml`, `adapters.yml`, `fuzz.yml` with `scripts/fuzz.sh`, and
  `release-module.yml` with its script) select no suite by themselves. Only
  draft.1 packages import the core and the adapters, and their suite always
  runs; its package `internal/readme` compiles and runs the Go examples of
  `README.md`;
- any other file outside a package directory (scripts, configuration, other
  workflows) and any file in `all_suites_when_changed` (`go.mod`, `go.sum`,
  the selector and `test.yml`) selects every suite.

The changed files come from `git diff --no-renames --name-only -z`, so a
moved file counts at both paths and file names are not quoted.

If the job `Select version suites` fails, every gated job still runs and
fails at its first step; a required check such as Go Tests is never skipped
because the selection failed. The selector's tests are
`.github/scripts/test_ci_versions.py`.
