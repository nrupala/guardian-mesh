<!-- Copyright (c) 2026 Nrupal Akolkar -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Guardian Mesh NIST AI RMF (AI Risk Management Framework 1.0) Profile

**Work order:** WO-33 (`docs/nightly/OPENCODE-INSTRUCTIONS.md`).
**Status:** Live document, first issued with v0.31.0 (2026-12-23).
**License:** Apache License 2.0 + AIMLDS Payment Rider (see `LICENSE` and `LICENSE-RIDER.md`).

This document is a profile of the [NIST AI Risk Management Framework (AI RMF 1.0)](https://doi.org/10.6028/NIST.AI.100-1) for Guardian Mesh. It maps the framework's four functions—GOVERN, MAP, MEASURE, MANAGE—and their categories to the **real, shipped** mechanisms in this repository.

This profile is an honesty declaration: it maps only what exists and is verifiable in the shipped code and specifications. It does not map designed-but-unbuilt capabilities (e.g., TEE attestation, multi-node consensus, external anchoring).

---

## 1. GOVERN (GV)

Cultivate a culture of risk management.

### GV 1: Organizational risk management policies, processes, and procedures are established and maintained.
*   **AI Risk Register (WO-32):** The process for identifying, analyzing, evaluating, and treating AI risks is established and maintained in `specs/RISK_REGISTER.md`, following ISO/IEC 23894:2023 guidance.
*   **Threat Model of Record (WO-30):** The process for maintaining the system's threat model is established in `specs/THREAT_MODEL.md`, which serves as the identification source for the risk register.
*   **Release Gate (WO-6, WO-37):** The release gate process, described in `docs/RELEASE_GATE_TOUCHPOINT.md`, enforces risk reviews and policy compliance before any release is certified.

### GV 2: Roles, responsibilities, and authorities are established and communicated.
*   **Risk Register Owners (WO-32):** Accountable roles for risk acceptance and mitigation are defined in `specs/RISK_REGISTER.md` (Product owner, Guardian Mesh engineering, Release Gate operator, Deployment operator, Policy administrator).
*   **Policy Administrator (WO-11, WO-12):** The role responsible for policy management and revocation is defined in `specs/THREAT_MODEL.md` (TM-11, TM-12) and supported by the CLI (`docs/CLI.md`).

### GV 3: Workforce resources and training are established and maintained.
*   **Gaps — no shipped mechanism.**

### GV 4: AI system requirements are defined and documented.
*   **Threat Model of Record (WO-30):** System assets, adversaries, and trust boundaries are defined in `specs/THREAT_MODEL.md`.
*   **Protocol Firewall (WO-2):** Input requirements and constraints are defined by the Protocol Firewall rules in `specs/THREAT_MODEL.md` (PF-1…PF-18) and `docs/CONFORMANCE.md`.
*   **Certificate Schema (WO-6):** Evidence and attestation requirements for releases are defined in `specs/CERTIFICATE_SCHEMA.md`.

### GV 5: AI system performance is monitored and measured.
*   **Release Gate (WO-6, WO-37):** The release gate measures the system's compliance with performance, security, and correctness criteria at every release.

### GV 6: Third-party and supply chain risks are managed.
*   **Dependency Audits (WO-6):** The release gate includes `cargo audit` and vulnerability scanning to manage risks from third-party dependencies (TM-15 in `specs/THREAT_MODEL.md`).
*   **Reproducible Builds (WO-13):** Signed, reproducible builds are used to mitigate supply chain attacks (TM-15 in `specs/THREAT_MODEL.md`).

---

## 2. MAP (MP)

Context is established and understood.

### MP 1: Context is established and understood.
*   **Threat Model of Record (WO-30):** The system's operational context, assets, and trust boundaries are established in `specs/THREAT_MODEL.md`.
*   **AI Risk Register (WO-32):** The risk management context, including scales and acceptance rules, is established in `specs/RISK_REGISTER.md`.

### MP 2: AI system components and data are identified and documented.
*   **Threat Model of Record (WO-30):** Assets, including data and keys (A-1 to A-12), are identified and documented in `specs/THREAT_MODEL.md`.

### MP 3: AI system limitations and uncertainties are identified and documented.
*   **Residual and Open Risks (WO-30, WO-32):** Limitations are documented as residual risks and open risks in `specs/THREAT_MODEL.md` and scored in `specs/RISK_REGISTER.md`.

### MP 4: Potential impacts are identified and documented.
*   **Threat Impact Analysis (WO-30, WO-32):** The potential impact of threats is described in `specs/THREAT_MODEL.md` (TM-01 to TM-25) and quantified using an impact scale in `specs/RISK_REGISTER.md`.

### MP 5: Data and model lineage are established and maintained.
*   **Release Certificates (WO-6):** Release-evidence certificates in `specs/CERTIFICATE_SCHEMA.md` bind build identity (version, commit) to artifacts, establishing lineage.
*   **Audit Trail (WO-4):** The hash-chained audit trail (A-4 in `specs/THREAT_MODEL.md`, `docs/EDGE.md`) maintains a tamper-evident history of all actions and verdicts.

---

## 3. MEASURE (MS)

AI system trustworthiness characteristics are measured and evaluated.

### MS 1: AI system trustworthiness characteristics are measured and evaluated.
*   **Release Gate (WO-6, WO-37):** Trustworthiness is evaluated through a comprehensive suite of tests, scans, and reviews at the release gate.
*   **Protocol Firewall (WO-2):** Input validity is measured and enforced by the Protocol Firewall (PF-1…PF-18 in `specs/THREAT_MODEL.md`).
*   **Request-Signature Verification (WO-1):** Request authenticity is measured by ML-DSA-65 signature verification (AZ-1 in `specs/THREAT_MODEL.md`, `docs/RELEASE_GATE_TOUCHPOINT.md`).

### MS 2: AI system performance is measured and evaluated.
*   **Release Gate (WO-6, WO-37):** System performance against defined criteria is measured and evaluated during the release gate process.

### MS 3: AI system risks are measured and evaluated.
*   **Risk Scoring (WO-32):** AI risks are measured and evaluated using likelihood and impact scales in the AI Risk Register (`specs/RISK_REGISTER.md`).

### MS 4: Measurement and evaluation results are communicated.
*   **Release Certificates and Records (WO-6, WO-37):** Evaluation results are communicated via release certificates and release records.
*   **AI Risk Register (WO-32):** The risk register (`specs/RISK_REGISTER.md`) is a public document communicating risk evaluations.
*   **Audit Trail (WO-4):** The audit trail provides a permanent record of verdict evaluations.

---

## 4. MANAGE (MN)

AI system risks are prioritized and responded to.

### MN 1: AI system risks are prioritized and responded to.
*   **Risk Treatment (WO-32):** Risks are prioritized and assigned treatments (mitigate, accept, avoid) in the AI Risk Register (`specs/RISK_REGISTER.md`).
*   **Countermeasures (WO-30):** Threats are mapped to specific countermeasures in the Threat Model of Record (`specs/THREAT_MODEL.md`).

### MN 2: AI system risks are monitored and reviewed.
*   **Release Gate Reviews (WO-30, WO-32):** The Threat Model and Risk Register are reviewed and updated at every release gate run (`specs/THREAT_MODEL.md`, `specs/RISK_REGISTER.md`).
*   **Audit Trail Monitoring (WO-4):** The audit trail allows for ongoing monitoring and post-hoc review of system actions and verdicts.

### MN 3: AI system incidents are handled and reported.
*   **Revocation (WO-12):** The `gm certificate revoke` command (docs/RELEASE_GATE_TOUCHPOINT.md) allows for immediate response to incidents by revoking certificates.
*   **Fail-Closed Doctrine (WO-30):** The system fails closed in case of errors or crashes (TM-22 in `specs/THREAT_MODEL.md`), preventing unsafe operations.
*   **Protocol Firewall Rejections (WO-2):** Malformed or malicious inputs are rejected and logged by the Protocol Firewall (TM-03 in `specs/THREAT_MODEL.md`).

### MN 4: AI system decommissioning is planned and executed.
*   **Certificate Revocation (WO-12):** Certificates can be revoked to decommission releases or components.
*   **Data Export (WO-30):** The owner-held data doctrine supports data export upon tenant exit or decommissioning (TM-25 in `specs/THREAT_MODEL.md`).
