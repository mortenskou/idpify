#!/bin/sh
# Lists spec scenarios that no test claims with a "// Spec: <capability> / <scenario>"
# comment, and comments that name no scenario. Prints nothing when all is traced.
# Usage: sh tools/spectrace.sh [--main] [specs dir]
#   default: every spec under openspec/ (main specs and open changes; archive excluded)
#   --main:  untested scenarios only from the main specs (openspec/specs), so open
#            proposals that are not implemented yet pass; test comments may still
#            name scenarios of open changes. CI uses this.
cd "$(dirname "$0")/.." || exit 1
main=
if [ "$1" = "--main" ]; then main=1; shift; fi
tmp=$(mktemp -d) && trap 'rm -rf "$tmp"' EXIT
scenarios() {
	find "$1" -path '*/specs/*' -name spec.md -not -path '*/changes/archive/*' | while read -r f; do
		cap=$(echo "$f" | sed 's|.*/specs/||; s|/spec.md$||')
		sed -n "s|^#### Scenario: *\(.*\)$|$cap / \1|p" "$f"
	done | sort -u
}
scenarios "${1:-openspec}" >"$tmp/specs"
if [ -n "$main" ]; then scenarios openspec/specs >"$tmp/required"; else cp "$tmp/specs" "$tmp/required"; fi
grep -rhn --include='*_test.go' '// Spec: ' . | sed 's|.*// Spec: ||' | sort -u >"$tmp/tests"
comm -23 "$tmp/required" "$tmp/tests" | sed 's|^|untested scenario: |' >"$tmp/out"
comm -13 "$tmp/specs" "$tmp/tests" | sed 's|^|unknown scenario in a test: |' >>"$tmp/out"
cat "$tmp/out"
[ ! -s "$tmp/out" ]
