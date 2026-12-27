#!/usr/bin/env bash
# Copyright (c) 2026 Nrupal Akolkar
# SPDX-License-Identifier: Apache-2.0
#
# Load/perf gate for the Guardian Mesh Evaluate path (G-16).
#
# Stands up a scratch daemon from this tree (own workspace dir, own
# port, demo posture, default handshake secret — local only), drives
# scripts/load-perf.py against it, and tears everything down.
#
# Tenant budget: the daemon's DC-15 tenant rate budget defaults to
# 100 Evaluate calls per window for tenant 'default'. That budget is
# a product control with its own daemon tests; this harness measures
# the Evaluate path itself, so the scratch daemon is deployed with a
# raised tenant budget (a supported deployment setting,
# GUARDIAN_MESH_TENANT_RATE_BUDGET). The cap was proven live by this
# harness's first runs: exactly 100 requests admitted, then
# "tenant rate budget exhausted (DC-15)" — recorded in Brief 002's
# result file.
#
# Budgets of record (mirrored in TEST-PLAN.md; set from the first
# measured baseline on the Aetheris box, 2026-12-27 — see TEST-PLAN):
#   throughput >= GM_LOAD_BUDGET_RPS req/s   (default 25)
#   p95 latency <= GM_LOAD_BUDGET_P95_MS ms  (default 1000)
# for 200 requests at concurrency 10 through the gm CLI surface.
# The live deployment is never touched: the scratch daemon binds
# 127.0.0.1 on GM_LOAD_PORT (default 50151) with a temp workspace.

set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PORT="${GM_LOAD_PORT:-50151}"
REQUESTS="${GM_LOAD_REQUESTS:-200}"
CONCURRENCY="${GM_LOAD_CONCURRENCY:-10}"
BUDGET_RPS="${GM_LOAD_BUDGET_RPS:-25}"
BUDGET_P95_MS="${GM_LOAD_BUDGET_P95_MS:-1000}"
ENDPOINT="http://127.0.0.1:${PORT}"

if [ ! -x target/release/gm ] || [ ! -x target/release/guardian-meshd ]; then
  echo "Building release binaries..."
  cargo build --release || exit 1
fi

SCRATCH="$(mktemp -d)"
DAEMON_PID=""
cleanup() {
  if [ -n "$DAEMON_PID" ]; then
    kill "$DAEMON_PID" 2>/dev/null || true
    for _ in $(seq 1 5); do
      kill -0 "$DAEMON_PID" 2>/dev/null || break
      sleep 1
    done
    kill -9 "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

# Refuse to measure a stranger: if something already answers health on
# the scratch port, it is not our daemon (a leaked scratch daemon from
# an earlier run did exactly this during Brief 002 and poisoned the
# measurement). Fail fast instead.
if target/release/gm health --endpoint "http://127.0.0.1:${PORT}" >/dev/null 2>&1; then
  echo "FAIL load-perf: port ${PORT} already answers health before the scratch daemon starts"
  exit 1
fi

export GUARDIAN_MESH_WORKSPACE="$SCRATCH/ws"
export GUARDIAN_MESH_OUTPUT="$SCRATCH/out"
export GUARDIAN_MESH_BIND_ADDR="127.0.0.1"
export GUARDIAN_MESH_PORT="$PORT"
export GUARDIAN_MESH_POSTURE="demo"
export GUARDIAN_MESH_TENANT_RATE_BUDGET="${GM_LOAD_TENANT_RATE_BUDGET:-100000}"

target/release/guardian-meshd >"$SCRATCH/daemon.log" 2>&1 &
DAEMON_PID=$!

READY=0
for _ in $(seq 1 30); do
  if target/release/gm health --endpoint "$ENDPOINT" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 1
done
if [ "$READY" -ne 1 ]; then
  echo "FAIL load-perf: scratch daemon did not become healthy on $ENDPOINT"
  cat "$SCRATCH/daemon.log"
  exit 1
fi
# The healthy responder must be our own process.
if ! ss -tlnp 2>/dev/null | grep -E ":${PORT} " | grep -q "pid=$DAEMON_PID"; then
  echo "FAIL load-perf: port $PORT is held by a different process than the scratch daemon ($DAEMON_PID)"
  exit 1
fi
echo "scratch daemon healthy on $ENDPOINT (pid $DAEMON_PID)"

python3 scripts/load-perf.py \
  --gm target/release/gm \
  --endpoint "$ENDPOINT" \
  --session-file "$SCRATCH/session.json" \
  --requests "$REQUESTS" \
  --concurrency "$CONCURRENCY" \
  --budget-rps "$BUDGET_RPS" \
  --budget-p95-ms "$BUDGET_P95_MS"
