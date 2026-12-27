# Changelog

All notable changes to this project will be documented in this file.

This project adheres to [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **WebUI: Privacy and Terms pages + operator footer (compliance fix, 2026-11-11).** The WebUI carried no privacy page, no terms page, and no footer naming the operator — a standing asset-compliance exception for guardian.aimlds.org, confirmed absent at the origin on 2026-11-09 (the word "privacy" appeared zero times in the shipped bundle). New `webui/src/pages/PrivacyPage.tsx` (route `/privacy`) and `webui/src/pages/TermsPage.tsx` (route `/terms`), written from what the code and the repo's own documents support: the operator is 2351485 ALBERTA INC.; the panel is an internal, Cloudflare-Access-gated operator console; it handles Access sign-in identity and the daemon's own records (submitted actions, verdicts, sealed certificates, audit log); the site's own code sets no advertising/analytics cookies and loads no trackers (verified by source grep); no sale of personal information. The Terms page governs the website and console (authorized operator use, decisions remain the operator's, as-is) and points to the repo's `TERMS.md` Product Terms, which continue to control for the product itself. The site footer now names 2351485 ALBERTA INC. and links both pages. WebUI version bumped `0.0.0` → `0.1.0` in `webui/package.json` (webui-only change, per `docs/VERSIONING.md`; daemon `VERSION` untouched).
- **HONESTY BOUNDARY**: this change adds two informational pages and a footer line. No daemon code, no proto, no panel behaviour, and no verdict behaviour changes.
- **WO-33 (P2): NIST AI RMF 1.0 profile (docs/NIST_AI_RMF_PROFILE.md).** A new documentation file mapping the NIST AI Risk Management Framework's four functions (GOVERN, MAP, MEASURE, MANAGE) at subcategory level to the **real, shipped** Guardian Mesh mechanisms in this repository (the release gate and its certificates, the AI risk register, the threat model of record, policy governance, revocation, the Protocol Firewall rule table, request-signature verification, and the audit trail), with every subcategory that has no shipped mechanism listed in one consolidated "Gaps — no shipped mechanism" section. This profile is an honesty declaration: it maps only what exists and is verifiable in the shipped code and specifications, and lists no aspirational mappings.
- **HONESTY BOUNDARY**: docs-only change.


### Added
- **WO-27 (P2)**: Mediation conformance - Direct-access (skip-the-guardian) probe + non-catalogued invocation suite (CM-8). Added conformance test conformance_cm8_direct_access_and_non_catalogued_probes that verifies:
  - Direct-access probes: no token, forged token, token for different action, replayed token, superseded token all refused
  - Non-catalogued invocation: unknown action IDs, actions outside catalogued set, malformed descriptors all refused
  - Positive control: catalogued action with valid guardian-issued token still executes

- Version bumped `0.4.0` → `0.5.0` (`VERSION`, `guardian-meshd/Cargo.toml`).

### Notes
- No deploy target found (no wrangler/Pages/deploy script; Android APK is a
  CI artifact build) — signed-deploys Track 2 not wired.

## [0.1.0] - 2026-08-30

### Added
- Rust gRPC daemon (`guardian-meshd`) with ML-DSA-65, CRC32C, and HMAC handshake bus.
- React + Vite + PWA control panel (`webui`).
- CI/CD workflows for Rust, WebUI, and APK builds.

### Fixed
- Documentation and README to clearly distinguish between implemented features and aspirational designs.
