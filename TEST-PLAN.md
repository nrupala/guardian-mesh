# Test plan — Guardian Mesh

<!--
  One page, kept current with the repo's real CI. This file exists because an
  estate-wide review found suites and CI in place everywhere but a written plan
  nowhere: what is tested, to what bar, on what cadence was undocumented.
  Generate the tables below from the CI that actually runs; when CI changes,
  this file changes in the same pull request.
-->

## Scope

Testing covers the Rust daemon (`guardian-meshd/` — protocol firewall verdicts,
sealed proofs, tenant isolation, persisted audit chain), its conformance suite,
the WebUI (`webui/` — build and lint), the Android APK build, and the three
cargo-fuzz targets (envelope decode, payload parse, proof verify). Static
analysis of the Rust product code runs via CodeQL (`codeql.yml`, build-mode:
none). Load/performance testing is wired: the Evaluate-path harness
(`scripts/load-perf.sh`) runs weekly and on demand against a scratch
daemon (see the load/perf budget below). External penetration testing
remains out of scope — it is an external engagement, not a CI wiring
task, and is the named remaining leg of gap G-16.

## Suites

| Suite | Covers | Run it | Runs in CI |
|---|---|---|---|
| Rust test suite | `guardian-meshd` unit and integration tests | `cargo test` | Yes — Rust CI (`rust-ci.yml`, build + test on push/PR to `main` for `guardian-meshd/**`, `proto/**`, `Cargo.toml`, `Cargo.lock`) |
| Conformance suite (WO-17 / RG-7, RG-8) | Protocol conformance group within the Rust suite | `cargo test conformance_` | Yes — Rust CI, as its own step after the full suite |
| WebUI build + lint | TypeScript compile, Vite build, ESLint over `webui/` | `npm ci && npm run build && npm run lint` (in `webui/`) | Yes — WebUI CI (`webui-ci.yml`, on push/PR to `main` for `webui/**`) |
| Android APK build | Capacitor sync + Gradle `assembleDebug` for the WebUI app shell | CI workflow only | Yes — Android APK (`android-apk.yml`, on push to `main` for `webui/**`, and on manual dispatch) |
| Fuzz targets | `fuzz_envelope_decode`, `fuzz_payload_parse`, `fuzz_proof_verify` (cargo-fuzz) | `cargo fuzz run <target> -- -max_total_time=60 -rss_limit_mb=2048` | Yes — Nightly Fuzz (`fuzz.yml`, nightly 02:00 UTC + manual dispatch) |
| Fuzz merge gate | The same three targets, bounded runs on the change itself | `cargo fuzz run <target> -- -max_total_time=120 -rss_limit_mb=2048` | Yes — PR Fuzz Gate (`pr-fuzz.yml`, on pull requests touching `guardian-meshd/**`, `fuzz/**`, or the Cargo manifests; a crash fails the check, no continue-on-error) |
| Coverage floor | Line coverage of the daemon's own sources against the floor below | `./scripts/coverage.sh` | Yes — Coverage (`coverage.yml`, on pull requests touching the daemon, proto, manifests, or this plan) |
| Load/perf harness | Evaluate path through the `gm` CLI against a scratch daemon (200 requests, concurrency 10, 10 sessions) | `./scripts/load-perf.sh` | Yes — Load Perf (`load-perf.yml`, weekly + manual dispatch) |

## CI gates

- Rust CI green (build, full `cargo test`, conformance subset) on every pull
  request touching the daemon, proto definitions, or Cargo manifests.
- WebUI CI green (build + lint) on every pull request touching `webui/`.
- PR Gate (`pr-gate.yml`) on every pull request: changes must arrive via a
  pull request; direct pushes to `main` fail the check.
- CodeQL (`codeql.yml`) analyses the Rust code on push/PR to `main` and
  weekly; findings are dispositioned per the house alert SLA.
- PR Fuzz Gate (`pr-fuzz.yml`) on pull requests touching the daemon, the
  fuzz crate, or the Cargo manifests: all three targets run bounded
  (120 s each) and a crash fails the check — fuzzing is a merge gate,
  not only a nightly observation (GAP_ANALYSIS rule H6).
- Coverage (`coverage.yml`) on pull requests touching the daemon, proto
  definitions, Cargo manifests, or this plan: `./scripts/coverage.sh`
  must report line coverage at or above the floor in the coverage bar
  below.
- Nightly Fuzz fails the job if any target produces a crash artifact; a crash
  becomes a P0 work order.
- Code standards per CONTRIBUTING.md: Rust `rustfmt` + `cargo clippy
  --all-targets -- -D warnings`; WebUI `npm run lint` + `npm run build`; all
  code must pass CI before merge.

## Cadence

- Every pull request: Rust CI (when daemon paths change), WebUI CI (when
  `webui/` changes), PR Gate, CodeQL (Rust), PR Fuzz Gate (when daemon,
  fuzz, or manifest paths change), Coverage (when daemon, proto,
  manifest, or test-plan paths change).
- Nightly / weekly (if any): Nightly Fuzz runs every night at 02:00 UTC
  (three targets, 60 s each); CodeQL also runs on a weekly schedule
  (Mondays 05:23 UTC); Load Perf runs weekly (Mondays 03:00 UTC) and on
  manual dispatch.
- Every release candidate: the release-readiness run (checker + evidence reads),
  per the house Release-Readiness Standard.

## Coverage bar

A numeric floor is set (G-16, Brief 002). It is measured with
`./scripts/coverage.sh` — the same command on the dev box and in CI —
over the daemon's own sources (`guardian-meshd/`): dependency sources
and build-generated code are excluded, because they are not this repo's
code to cover. The measurement flow is a manual LLVM coverage pipeline
(tests built with coverage on, `llvm-profdata` merge, `llvm-cov`
report): cargo-llvm-cov cannot collect this workspace's test
executables — cargo places them under `target/debug/build/<pkg>/*/out/`,
outside the `deps/` directory its collector scans (measured 2026-12-27,
cargo-llvm-cov 0.8.2, rustc 1.100.1).

Measured baseline (2026-12-27, Aetheris box, this command): line
coverage 70.93% (16,483 lines). The floor is the measured value rounded
down with a small margin. It only moves up: raising it is a one-line
change to the machine-readable line below, made when a measured run
supports the higher number; lowering it is a defect, never a fix.

Coverage floor (lines): 69%

## Load/perf budget

The Evaluate path is load-tested by `scripts/load-perf.sh` +
`scripts/load-perf.py`: a scratch daemon from this tree (own
workspace, own port, demo posture — the live deployment is never
touched), driven through the shipped `gm` CLI surface.

- Shape: 200 requests, concurrency 10, spread over 10 sessions.
- Budget: throughput at or above 25 requests/second, and p95 latency
  at or below 1000 ms. Any request error or non-ALLOW verdict fails
  the run.
- Measured baseline (2026-12-27, Aetheris box, release build): 200/200
  ALLOW, throughput 264.92 req/s, p50 36.2 ms, p95 52.1 ms. The
  budgets sit roughly an order of magnitude inside the baseline: they
  are regression tripwires that survive CI-runner variance, not
  performance claims.
- The scratch daemon is deployed with a raised tenant rate budget
  (`GUARDIAN_MESH_TENANT_RATE_BUDGET`): the DC-15 tenant budget
  (default 100 Evaluate calls per window) is a product control with
  its own daemon tests, and it was proven live by this harness's first
  runs — exactly 100 requests admitted, then budget-exhausted errors.
  This harness measures the Evaluate path itself.
