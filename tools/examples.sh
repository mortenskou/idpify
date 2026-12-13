#!/bin/sh
# Runs the usage examples one at a time and reports each as passed, failed
# or skipped. An example's run.sh says how: "# ci: run" runs it, "# ci:
# syntax" only parses its Python and JavaScript programs (nothing is
# installed or run). "# requires: curl jq" names the tools it needs; an
# example whose tools are missing is skipped. An example without run.sh has
# nothing to run (its files are checked by go test).
#
# Usage: sh tools/examples.sh [folder]
#   folder            the examples folder (default: examples), or one example
#   EXAMPLES_STRICT=1 a skipped example is a failure, as in CI
#   EXAMPLES_TIMEOUT  seconds per example (default 300)
#   IDPIFY_BIN        the binary the examples start (default: built from this
#                     checkout with go build)
#   IDPIFY_IMAGE      the image the Docker examples start
set -u

root=$(cd "$(dirname "$0")/.." && pwd)
dir=${1:-$root/examples}
strict=${EXAMPLES_STRICT:-}
limit=${EXAMPLES_TIMEOUT:-300}

if [ ! -d "$dir" ]; then
  echo "examples.sh: $dir is not a folder" >&2
  exit 2
fi
# One example (a folder with run.sh, or a README.md and no examples below),
# or a folder of examples.
if [ -f "$dir/run.sh" ] || { [ -f "$dir/README.md" ] && ! ls "$dir"/*/README.md >/dev/null 2>&1; }; then
  set -- "$dir"
else
  set --
  for d in "$dir"/*/; do
    [ -d "$d" ] && set -- "$@" "${d%/}"
  done
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
passed=0 failed=0 skipped=0
failures=

missing_tools() {
  for t in "$@"; do
    command -v "$t" >/dev/null 2>&1 || printf '%s ' "$t"
  done
}

# The binary the examples start: built once, when the first example needs it.
idpify_bin() {
  [ -n "${IDPIFY_BIN:-}" ] && return 0
  command -v go >/dev/null 2>&1 || return 0
  echo "building idpify from $root"
  if (cd "$root" && go build -o "$tmp/idpify" .); then
    IDPIFY_BIN=$tmp/idpify
    export IDPIFY_BIN
  fi
}

fail() {
  echo "FAIL $1: $2"
  failed=$((failed + 1))
  failures="$failures $1"
}

for ex in "$@"; do
  name=$(basename "$ex")
  script=$ex/run.sh
  if [ ! -f "$script" ]; then
    echo "---- $name: no run.sh, nothing to run"
    continue
  fi
  mode=$(sed -n 's/^# ci: *//p' "$script" | head -n 1)
  tools=$(sed -n 's/^# requires: *//p' "$script" | head -n 1)
  case $mode in
    run) ;;
    syntax)
      tools=
      find "$ex" -name node_modules -prune -o -name '*.py' -print | grep -q . && tools="$tools python3"
      find "$ex" -name node_modules -prune -o -name '*.mjs' -print | grep -q . && tools="$tools node"
      ;;
    *)
      fail "$name" "run.sh has no \"# ci: run\" or \"# ci: syntax\" line"
      continue
      ;;
  esac
  # shellcheck disable=SC2086 # the list is split on purpose
  missing=$(missing_tools $tools)
  if [ -n "$missing" ]; then
    echo "SKIP $name: missing ${missing% }"
    skipped=$((skipped + 1))
    continue
  fi

  echo "---- $name ($mode)"
  log=$tmp/$name.log
  if [ "$mode" = syntax ]; then
    # Parse every program without running it or installing anything.
    ok=1 files=
    for f in $(find "$ex" -name node_modules -prune -o \( -name '*.py' -o -name '*.mjs' \) -print | sort); do
      files="$files $(basename "$f")"
      case $f in
        *.py) python3 -I -c 'import ast, sys; ast.parse(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1])' "$f" >"$log" 2>&1 ;;
        *.mjs) node --check "$f" >"$log" 2>&1 ;;
      esac || {
        sed 's/^/    /' "$log"
        fail "$name" "$f does not parse"
        ok=
      }
    done
    if [ -n "$ok" ]; then
      echo "PASS $name (syntax checked, not run:$files)"
      passed=$((passed + 1))
    fi
    continue
  fi

  idpify_bin
  status=0
  if command -v timeout >/dev/null 2>&1; then
    timeout "$limit" sh "$script" >"$log" 2>&1 || status=$?
  else
    sh "$script" >"$log" 2>&1 || status=$?
  fi
  sed 's/^/    /' "$log"
  if [ "$status" -eq 0 ]; then
    echo "PASS $name"
    passed=$((passed + 1))
  elif [ "$status" -eq 124 ]; then
    fail "$name" "no result within $limit seconds"
  else
    fail "$name" "exit status $status"
  fi
done

echo "examples: $passed passed, $failed failed, $skipped skipped"
[ "$failed" -eq 0 ] || {
  echo "failed:$failures"
  exit 1
}
if [ "$skipped" -ne 0 ] && [ -n "$strict" ]; then
  echo "EXAMPLES_STRICT is set: a skipped example is a failure"
  exit 1
fi
exit 0
