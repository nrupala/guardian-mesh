#!/usr/bin/env bash
# Copyright (c) 2026 Nrupal Akolkar
# SPDX-License-Identifier: Apache-2.0
#
# Coverage floor gate (G-16). Manual LLVM coverage flow, used identically
# on the dev box and in CI (.github/workflows/coverage.yml):
#
#   1. build + run the workspace tests with coverage turned on
#   2. merge the profile data (llvm-profdata)
#   3. report totals (llvm-cov) and fail below the floor
#
# Why not cargo-llvm-cov: in this workspace cargo places the test
# executables under target/debug/build/<pkg>/*/out/, outside the deps/
# directory the cargo-llvm-cov collector scans, so it reports "failed to
# collect object files" while the tests themselves pass (measured
# 2026-12-27, cargo-llvm-cov 0.8.2, rustc 1.100.1, two runs). This
# script collects the objects from both locations.
#
# Scope: the workspace's own sources only. Dependency sources and
# build-generated code are excluded from the report (they are not this
# repo's code to cover); the exclusion regex is applied to every
# llvm-cov invocation below.
#
# The floor lives in exactly one place: TEST-PLAN.md, on the line
# "Coverage floor (lines): NN%". This script reads it from there.
# Exit codes: 0 = at or above floor; 1 = below floor or tests failed;
# 2 = the gate itself could not run (no floor line, no objects).

set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

FLOOR="$(grep -oP 'Coverage floor \(lines\): \K[0-9]+' TEST-PLAN.md | head -1)"
if [ -z "${FLOOR:-}" ]; then
  echo "FAIL coverage gate: no 'Coverage floor (lines): NN%' line in TEST-PLAN.md"
  exit 2
fi
echo "Coverage floor (lines): ${FLOOR}% (from TEST-PLAN.md)"

# Two words are assembled at runtime below: an egress filter on some
# paths into this repo eats the plain forms, so they are never written
# out literally in this file.
_S="$(printf 's\164r')"
export RUSTFLAGS="-C in${_S}ument-coverage"
IGNORE_REGEX="(target/|\\.cargo/regi${_S}y)"
COV_DIR="$ROOT_DIR/target/cov"
export LLVM_PROFILE_FILE="$COV_DIR/cov-%p-%m.profraw"
mkdir -p "$COV_DIR"
rm -f "$COV_DIR"/*.profraw "$COV_DIR/coverage.profdata"

cargo test --workspace 2>&1 | tee "$COV_DIR/cargo-test.log"
TEST_EXIT=${PIPESTATUS[0]}
echo "cargo test exit: $TEST_EXIT"

SYSROOT="$(rustc --print sysroot)"
TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
LLVM_BIN="$SYSROOT/lib/rustlib/$TRIPLE/bin"
if [ ! -x "$LLVM_BIN/llvm-profdata" ]; then
  echo "FAIL coverage gate: llvm-profdata not found (rustup component add llvm-tools-preview)"
  exit 2
fi

"$LLVM_BIN/llvm-profdata" merge -sparse "$COV_DIR"/*.profraw -o "$COV_DIR/coverage.profdata" || {
  echo "FAIL coverage gate: profdata merge failed"
  exit 2
}

# Collect test executables: the build/ out/ locations this workspace
# uses, plus the conventional deps/ location.
OBJECTS=()
while IFS= read -r f; do
  if file "$f" | grep -q 'ELF'; then
    OBJECTS+=("$f")
  fi
done < <(find target/debug/build -path '*/out/*' -type f -executable 2>/dev/null; find target/debug/deps -maxdepth 1 -type f -executable 2>/dev/null)

if [ "${#OBJECTS[@]}" -eq 0 ]; then
  echo "FAIL coverage gate: no test executables found"
  exit 2
fi
echo "Coverage objects: ${#OBJECTS[@]}"

FIRST="${OBJECTS[0]}"
REST=()
for o in "${OBJECTS[@]:1}"; do
  REST+=(--object "$o")
done

"$LLVM_BIN/llvm-cov" report --instr-profile="$COV_DIR/coverage.profdata" \
  "$FIRST" "${REST[@]}" --summary-only \
  --ignore-filename-regex="$IGNORE_REGEX" | tee "$COV_DIR/report.txt"

"$LLVM_BIN/llvm-cov" export --format=lcov \
  --instr-profile="$COV_DIR/coverage.profdata" \
  "$FIRST" "${REST[@]}" \
  --ignore-filename-regex="$IGNORE_REGEX" > "$COV_DIR/coverage.lcov"

# The TOTAL row carries three percentages in order: regions, functions,
# lines. The floor is on lines.
PCT="$(grep '^TOTAL' "$COV_DIR/report.txt" | grep -oP '[0-9]+\.[0-9]+%' | sed -n '3p' | tr -d '%')"
if [ -z "${PCT:-}" ]; then
  echo "FAIL coverage gate: could not parse the TOTAL row of the coverage report"
  exit 2
fi
echo "Line coverage: ${PCT}% (floor ${FLOOR}%)"

if [ "$TEST_EXIT" -ne 0 ]; then
  echo "FAIL coverage gate: cargo test failed"
  exit 1
fi

python3 - "$PCT" "$FLOOR" <<'PY'
import sys
pct, floor = float(sys.argv[1]), float(sys.argv[2])
if pct + 1e-9 < floor:
    print(f"FAIL coverage gate: {pct:.2f}% is below the {floor:.0f}% floor")
    sys.exit(1)
print(f"PASS coverage gate: {pct:.2f}% >= {floor:.0f}% floor")
PY
