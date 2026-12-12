#!/usr/bin/env bash
# scripts/test-wallclock.sh: run only the Go tests with wall-clock checks,
# with those checks enforced.
#
# A wall-clock check is a call to internal/testutil/wallclock (Max or Since):
# an upper limit on real time that a slow or busy machine can miss. The
# required CI test jobs set ZA_WALLCLOCK=report, so a missed limit there is
# only logged; the advisory CI job "timing (advisory)" runs this script, so a missed
# limit fails that job and nothing else.
#
#   scripts/test-wallclock.sh --list        package and -run pattern per line
#   scripts/test-wallclock.sh --lint        fail on unmarked wall-clock limits
#   scripts/test-wallclock.sh [go test flags]
#
# The tests are found by searching the test files for wallclock calls, so a
# new check is picked up without a list to update. A call outside a top-level
# Test function (in a helper) can't be selected with -run and is an error.
set -euo pipefail
cd "$(dirname "$0")/.."

die() { echo "test-wallclock.sh: $*" >&2; exit 2; }

# --lint: an upper limit written directly against time.Since, such as
# "time.Since(start) > 2*time.Second" or "if d := time.Since(start); d > ...",
# would fail the required jobs on a slow runner. Use wallclock.Max or
# wallclock.Since instead. Lower limits ("<") are fine.
if [ "${1:-}" = --lint ]; then
  if grep -rnE --include='*_test.go' 'time\.Since\([^)]*\)[[:space:]]*>|:= time\.Since\([^;]*;[[:space:]]*[A-Za-z_]+[[:space:]]*>' . | grep -v '/node_modules/'; then
    die "unmarked wall-clock limits above: use internal/testutil/wallclock"
  fi
  exit 0
fi

# Each line: <package dir> <test name>.
found="$(
  grep -rlE --include='*_test.go' 'wallclock\.(Max|Since)\(' . | grep -v '^./internal/testutil/wallclock/' | sort |
    while read -r f; do
      awk -v file="$f" '
        /^func / { name = ""; if (match($0, /^func Test[A-Za-z0-9_]*\(/)) name = substr($0, 6, RLENGTH - 6) }
        /wallclock\.(Max|Since)\(/ {
          if (name == "") { printf "%s:%d: wallclock call outside a top-level Test function\n", file, FNR > "/dev/stderr"; bad = 1; next }
          print file, name
        }
        END { exit bad }
      ' "$f" || exit 2
    done
)" || die "fix the calls above"
[ -n "$found" ] || die "no wallclock checks found"

# One line per package: <package dir> ^(TestA|TestB)$
plan="$(
  echo "$found" | awk '{ sub(/\/[^\/]*$/, "", $1); print $1, $2 }' | sort -u |
    awk '{ if ($1 != dir) { if (dir != "") print dir, "^(" names ")$"; dir = $1; names = $2 } else names = names "|" $2 }
         END { print dir, "^(" names ")$" }'
)"

if [ "${1:-}" = --list ]; then
  echo "$plan"
  exit 0
fi

pkgs=() runs=()
while read -r dir run; do pkgs+=("$dir"); runs+=("$run"); done <<<"$plan"

export ZA_WALLCLOCK=enforce
status=0
for i in "${!pkgs[@]}"; do
  echo "== ${pkgs[$i]} -run '${runs[$i]}'"
  go test -count=1 -run "${runs[$i]}" "$@" "${pkgs[$i]}" || status=1
done
exit "$status"
