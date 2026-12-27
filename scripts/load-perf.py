#!/usr/bin/env python3
# Copyright (c) 2026 Nrupal Akolkar
# SPDX-License-Identifier: Apache-2.0
#
# Load/perf driver for the Guardian Mesh Evaluate path (G-16).
#
# Drives the shipped operator surface exactly as an operator hits it:
# one `gm handshake` per session, then N `gm evaluate` calls at a
# fixed concurrency spread across the sessions, each timed. Reports
# throughput and latency percentiles and fails (exit 1) when the run
# misses the stated budget or any request errors / returns a
# non-ALLOW verdict (THROTTLE counts are reported separately and also
# fail the budget: a throttled run is a capacity finding, not a pass).
#
# Sessions are plural on purpose: the protocol firewall's PF-18 cap
# (100 msg/s) is per session, so a single-session run measures the
# rate limiter, not the Evaluate path. The first baseline run proved
# exactly that (100 ALLOW, then 100 THROTTLE) — the multi-session
# shape below is the fix, recorded in Brief 002's result.
#
# The budget is stated by the caller (scripts/load-perf.sh carries the
# defaults of record, mirrored in TEST-PLAN.md).

import argparse
import concurrent.futures
import json
import subprocess
import sys
import time


def run_gm(args, timeout=60):
    started = time.perf_counter()
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return proc, elapsed_ms


def percentile(sorted_values, pct):
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, int(round((pct / 100.0) * (len(sorted_values) - 1))))
    return sorted_values[idx]


def main():
    parser = argparse.ArgumentParser(description="Guardian Mesh Evaluate load driver")
    parser.add_argument("--gm", required=True)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--session-file", required=True,
                        help="base path; per-session files are derived from it")
    parser.add_argument("--requests", type=int, default=200)
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--sessions", type=int, default=0,
                        help="default: same as --concurrency")
    parser.add_argument("--budget-rps", type=float, required=True)
    parser.add_argument("--budget-p95-ms", type=float, required=True)
    args = parser.parse_args()

    sessions = args.sessions if args.sessions > 0 else args.concurrency
    session_files = [f"{args.session_file}.{i}" for i in range(sessions)]
    for sf in session_files:
        proc, _ = run_gm([args.gm, "handshake", "--session-file", sf,
                          "--endpoint", args.endpoint])
        if proc.returncode != 0:
            print(f"FAIL load-perf: handshake failed (exit {proc.returncode}): {proc.stderr.strip()}")
            return 1
    print(f"handshakes ok: {sessions} sessions")

    def one_evaluate(i):
        proc, elapsed_ms = run_gm([
            args.gm, "evaluate", "--action-type", "TOOL_CALL",
            "--context", "loadperf", "--target", "gm",
            "--session-file", session_files[i % sessions], "--endpoint", args.endpoint,
        ])
        verdict = None
        if proc.returncode == 0:
            try:
                verdict = json.loads(proc.stdout).get("verdict")
            except Exception:
                verdict = None
        return elapsed_ms, proc.returncode, verdict, proc.stderr.strip()

    latencies = []
    verdicts = {}
    errors = 0
    error_samples = []
    wall_started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        for elapsed_ms, rc, verdict, err_text in pool.map(one_evaluate, range(args.requests)):
            latencies.append(elapsed_ms)
            if rc != 0 or verdict is None:
                errors += 1
                if len(error_samples) < 3:
                    error_samples.append(f"rc={rc}: {err_text[:200]}")
            else:
                verdicts[verdict] = verdicts.get(verdict, 0) + 1
    wall_s = time.perf_counter() - wall_started

    latencies.sort()
    throughput = args.requests / wall_s if wall_s > 0 else 0.0
    p50 = percentile(latencies, 50)
    p95 = percentile(latencies, 95)
    p99 = percentile(latencies, 99)
    non_allow = sum(v for k, v in verdicts.items() if k != "ALLOW")

    print(f"requests: {args.requests}  concurrency: {args.concurrency}  sessions: {sessions}")
    print(f"wall time: {wall_s:.2f} s  throughput: {throughput:.2f} req/s")
    print(f"latency ms: p50 {p50:.1f}  p95 {p95:.1f}  p99 {p99:.1f}  max {latencies[-1]:.1f}")
    print(f"verdicts: {verdicts}  errors: {errors}")
    for sample in error_samples:
        print(f"error sample: {sample}")
    print(f"budget: throughput >= {args.budget_rps} req/s, p95 <= {args.budget_p95_ms} ms")

    failed = []
    if errors:
        failed.append(f"{errors} request(s) errored")
    if non_allow:
        failed.append(f"{non_allow} non-ALLOW verdict(s)")
    if throughput < args.budget_rps:
        failed.append(f"throughput {throughput:.2f} < budget {args.budget_rps}")
    if p95 > args.budget_p95_ms:
        failed.append(f"p95 {p95:.1f} ms > budget {args.budget_p95_ms} ms")
    if failed:
        print("FAIL load-perf: " + "; ".join(failed))
        return 1
    print("PASS load-perf")
    return 0


if __name__ == "__main__":
    sys.exit(main())
