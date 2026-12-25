#!/usr/bin/env bash
# Finds and runs the native Go fuzz targets of the core module and of every
# module under adapters/. Modules and targets are found at run time, so a new
# one needs no edit here or in .github/workflows/fuzz.yml. The root module is
# not included: its targets test the draft.1 code (tools/scripts/run-fuzz.sh).
#
#   scripts/fuzz.sh list                      print every target
#   scripts/fuzz.sh run BUDGET [TARGET...]    fuzz each target, or all, for
#                                             about BUDGET seconds
#   scripts/fuzz.sh matrix BUDGET LIMIT       print the targets as a JSON list
#                                             of groups that each take about
#                                             LIMIT seconds or less
#
# A target is <package directory>:<name>, for example core/jcs:FuzzParse.
#
# Environment (a relative path starts at the repository root):
#   FUZZ_CORPUS    keeps the generated inputs; the default is the directory
#                  that go test -fuzz uses, $(go env GOCACHE)/fuzz
#   FUZZ_FAILURES  receives a copy of every failing input
#   FUZZ_PARALLEL  number of worker processes; the default is one per CPU
#
# The budget is a time, but Go is given a count of executions. With
# -fuzztime=<duration> Go 1.26 can report the end of its own deadline as a
# failure (internal/fuzz: the deadline context and the worker context race in
# stop), and it passes when the deadline ends an input that hangs. A count
# sets no deadline. So a target runs in rounds: a small count first, then what
# the measured rate fits into the rest of the budget. Every non-zero exit is a
# failure; the script filters none.
set -euo pipefail
export LC_ALL=C
TIMEFORMAT=%3R

unset CDPATH # with it, cd prints the directory
cd "$(dirname "$0")/.."
root=$PWD
work=$(mktemp -d "${TMPDIR:-/tmp}/sage-fuzz.XXXXXX")
# bash 3.2 reports status 0 to the trap when set -u ends the script.
finished=
trap 'status=$?; rm -rf "$work"; [ -n "$finished" ] || [ "$status" -ne 0 ] || status=1; exit "$status"' EXIT
# Go ends a fuzz run that is interrupted with exit status 0.
trap 'exit 130' INT
trap 'exit 143' TERM

die() {
  printf 'fuzz: %s\n' "$*" >&2
  exit 2
}

seconds() {
  [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] || die "not a number of seconds from 1 to 99999: $1"
}

# list_targets writes every target to $work/targets. It fails when a package
# does not build, and when the source has a target that go test does not list,
# such as one behind a build constraint.
list_targets() {
  local roots=core module
  [ ! -d adapters ] || roots='core adapters'
  # shellcheck disable=SC2086 # the two names are meant to be split
  find $roots -name go.mod -not -path '*/testdata/*' | sort >"$work/modules"
  : >"$work/listed"
  while IFS= read -r module; do
    module=${module%/go.mod}
    (cd "$module" && go list -m && go test -vet=off -list '^Fuzz' ./...) >"$work/out" \
      || die "cannot list the targets of $module: $(cat "$work/out")"
    # go list -m prints the module path. go test prints the names of a
    # package, then "ok <import path> <time>".
    awk -v dir="$module" '
      NR == 1 { path = $1; next }
      /^Fuzz/ { names[++n] = $1 }
      $1 == "ok" { for (i = 1; i <= n; i++) print dir substr($2, length(path) + 1) ":" names[i]; n = 0 }
    ' "$work/out" >>"$work/listed"
  done <"$work/modules"
  sort "$work/listed" >"$work/targets"
  # shellcheck disable=SC2086
  { grep -rE '^func Fuzz[^(]*\(.*\*testing\.F\)' --include='*_test.go' $roots | grep -vE '^[^:]*/(testdata/|[._])' || true; } \
    | sed -E 's|/[^/:]*:func (Fuzz[^(]*)\(.*|:\1|' | sort >"$work/source"
  if [ -n "$(comm -13 "$work/targets" "$work/source")" ]; then
    die "in the source, but not listed by go test: $(comm -13 "$work/targets" "$work/source" | tr '\n' ' ')"
  fi
  [ -s "$work/targets" ] || die 'no fuzz target found'
  if grep -vE '^[A-Za-z0-9._/-]+:Fuzz[A-Za-z0-9_]*$' "$work/targets" >&2; then
    die 'a target has a character that this script does not support'
  fi
}

# matrix splits the sorted list into consecutive groups of equal size, so the
# targets of one package, which share a test binary, mostly stay together.
matrix() {
  local budget=$1 limit=$2 n groups
  n=$(wc -l <"$work/targets")
  groups=$(((n * budget + limit - 1) / limit))
  [ "$groups" -le "$n" ] || groups=$n
  # minutes is the limit of the job: the budget with half as much again, and
  # 10 minutes to build.
  awk -v n="$n" -v groups="$groups" -v budget="$budget" '
    function group(i) { return int((i - 1) * groups / n) + 1 }
    function close_group() {
      printf "%s{\"id\":%d,\"of\":%d,\"minutes\":%d,\"targets\":\"%s\"}", (g > 1 ? "," : ""), g, groups, 10 + int(size * budget / 40), targets
    }
    BEGIN { printf "["; g = 1 }
    group(NR) != g { close_group(); g++; targets = ""; size = 0 }
    { targets = targets (size++ ? " " : "") $0 }
    END { close_group(); print "]" }
  ' "$work/targets"
}

# failed reports a failure of target $1 with the reason $2 and the output in
# $work/log, and the files that hold the failing input.
failed() {
  local target=$1 reason=$2 dir=${1%%:*} input file
  printf '%s\n' "$target" >>"$work/failed"
  printf 'FAIL %s: %s\n' "$target" "$reason"
  cat "$work/log"
  { grep -oE "${target#*:}/[0-9A-Za-z_.-]+" "$work/log" || true; } | sort -u >"$work/inputs"
  while IFS= read -r input; do
    file=$dir/testdata/fuzz/$input
    [ -f "$file" ] || continue # an f.Add seed, which the output names
    printf 'failing input: %s\n' "$file"
    head -c 2000 "$file"
    printf '\n'
    if [ -n "${FUZZ_FAILURES:-}" ]; then
      mkdir -p "$(dirname "$FUZZ_FAILURES/$file")"
      cp "$file" "$FUZZ_FAILURES/$file"
    fi
  done <"$work/inputs"
}

run_target() {
  local target=$1 budget=$(($2 * 1000)) dir=${1%%:*} name=${1#*:}
  local bin path corpus known seeds least count spent=0 total=0 rounds=0 took
  printf 'fuzz %s\n' "$target"

  # -fuzz only selects the coverage instrumentation of the build.
  bin=$work/$(printf '%s' "$dir" | tr / +).test
  if [ ! -x "$bin" ] && ! (cd "$dir" && go test -c -vet=off -fuzz=. -o "$bin" .) >"$work/log" 2>&1; then
    failed "$target" 'the package does not build'
    return
  fi
  [ -x "$bin" ] || die "$dir has no tests"
  (cd "$dir" && "$bin" -test.list "^$name\$") | grep -qx "$name" || die "no such target: $target"
  path=$(cd "$dir" && go list .)
  corpus=$corpora/$path/$name
  mkdir -p "$corpus"
  known=$(find "$corpus" -type f | wc -l)

  # The seeds: those of f.Add and those in testdata/fuzz.
  if ! (cd "$dir" && "$bin" -test.run="^$name\$" -test.v -test.timeout=10m -test.paniconexit0) >"$work/log" 2>&1; then
    failed "$target" 'a seed fails'
    return
  fi
  if grep -q -- "^--- SKIP: $name " "$work/log"; then
    failed "$target" 'the target skips itself'
    return
  fi
  seeds=$(grep -c "^=== RUN   $name/" "$work/log" || true)

  # Go runs the seeds and the corpus before it fuzzes, and counts them.
  least=$((seeds + known + 200))
  count=$least
  # The rest of a budget under a twentieth is not worth another start.
  while [ $((spent * 20)) -lt $((budget * 19)) ]; do
    # Minimizing is bounded by a count too. Its default is 60 s per input,
    # and it uses them up when the coverage of one input varies, for example
    # because the target sets a timer.
    if ! took=$(cd "$dir" && { time "$bin" -test.run='^$' -test.fuzz="^$name\$" -test.fuzztime="${count}x" \
      -test.fuzzminimizetime=1000x -test.parallel="$parallel" \
      -test.fuzzcachedir="$corpora/$path" -test.paniconexit0 >"$work/log" 2>&1; } 2>&1); then
      failed "$target" 'fuzzing fails'
      return
    fi
    if ! grep -q 'gathering baseline coverage: .*, now fuzzing with' "$work/log"; then
      failed "$target" 'Go did not start to fuzz'
      return
    fi
    took=$((10#${took/./} + 1)) # milliseconds, from "1.234"
    spent=$((spent + took))
    total=$((total + count))
    rounds=$((rounds + 1))
    if [ $((budget - spent)) -lt $((20 * took)) ]; then
      count=$((count * (budget - spent) / took))
    else
      count=$((count * 20))
    fi
    [ "$count" -ge "$least" ] || count=$least
  done
  printf 'ok   %s: %d executions in %d rounds, %d s; corpus %d, new %d\n' \
    "$target" "$total" "$rounds" "$((spent / 1000))" "$known" "$(($(find "$corpus" -type f | wc -l) - known))"
}

run() {
  local budget=$1 target
  shift
  : >"$work/failed"
  parallel=${FUZZ_PARALLEL:-$(getconf _NPROCESSORS_ONLN)}
  corpora=${FUZZ_CORPUS:-$(go env GOCACHE)/fuzz}
  mkdir -p "$corpora" ${FUZZ_FAILURES:+"$FUZZ_FAILURES"}
  corpora=$(cd "$corpora" && pwd)
  for target in "$@"; do
    [[ $target =~ ^[A-Za-z0-9._/-]+:Fuzz[A-Za-z0-9_]*$ && -d ${target%%:*} ]] || die "not a target: $target"
    run_target "$target" "$budget"
  done
  if [ -s "$work/failed" ]; then
    printf '\n%d of %d targets failed:\n' "$(wc -l <"$work/failed")" "$#"
    cat "$work/failed"
    exit 1
  fi
  printf '\n%d targets passed\n' "$#"
}

case "${1:-}" in
  list)
    [ $# -eq 1 ] || die 'usage: fuzz.sh list'
    list_targets
    cat "$work/targets"
    ;;
  matrix)
    [ $# -eq 3 ] || die 'usage: fuzz.sh matrix BUDGET LIMIT'
    seconds "$2"
    seconds "$3"
    list_targets
    matrix "$2" "$3"
    ;;
  run)
    [ $# -ge 2 ] || die 'usage: fuzz.sh run BUDGET [TARGET...]'
    seconds "$2"
    if [ $# -eq 2 ]; then
      list_targets
      # shellcheck disable=SC2046 # a target holds no space
      set -- "$@" $(cat "$work/targets")
    fi
    shift
    run "$@"
    ;;
  *)
    sed -n '2,/^set -/{/^#/s/^# \{0,1\}//p;}' "$root/scripts/fuzz.sh" >&2
    exit 2
    ;;
esac
finished=yes
