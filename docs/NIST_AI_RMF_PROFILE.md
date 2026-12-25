<!-- Copyright (c) 2026 Nrupal Akolkar -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Guardian Mesh NIST AI RMF (AI Risk Management Framework 1.0) Profile

**Work order:** WO-33 (`docs/nightly/OPENCODE-INSTRUCTIONS.md`).
**Status:** Live document, first issued 2026-12-23. This profile is unreleased; the current Guardian Mesh release at the time of issue is v0.35.4.
**License:** Apache License 2.0 + AIMLDS Payment Rider (see `LICENSE` and `LICENSE-RIDER.md`).

This document is a profile of the [NIST AI Risk Management Framework (AI RMF 1.0)](https://doi.org/10.6028/NIST.AI.100-1) for Guardian Mesh. It maps the framework's four functions — GOVERN, MAP, MEASURE, MANAGE — and their categories and subcategories to the **real, shipped** mechanisms in this repository. The mapping unit is the individual AI RMF 1.0 subcategory (e.g. GOVERN 1.1, MAP 2.3). Every subcategory of the four functions is covered exactly once: either mapped to a shipped mechanism below, or listed in the consolidated "Gaps — no shipped mechanism" section at the end of this document.

This profile is an honesty declaration: it maps only what exists and is verifiable in the shipped code and specifications. It does not map designed-but-unbuilt capabilities (e.g., TEE attestation, multi-node consensus, external anchoring).

---

## 1. GOVERN (GV)

Cultivate a culture of risk management.

### GV 1: Policies, processes, and procedures

#### GOVERN 1.2
*   **Release Gate (WO-6, WO-37):** The release gate process, described in `docs/RELEASE_GATE_TOUCHPOINT.md`, enforces risk reviews and policy compliance before any release is certified — the characteristics of trustworthy AI are applied as release policy.

#### GOVERN 1.3
*   **AI Risk Register (WO-32):** The risk management context, including the likelihood/impact scales and the acceptance rules that express the organization's risk tolerance, is established in `specs/RISK_REGISTER.md`, following ISO/IEC 23894:2023 guidance.

#### GOVERN 1.4
*   **AI Risk Register (WO-32):** The process for identifying, analyzing, evaluating, and treating AI risks is established and maintained in `specs/RISK_REGISTER.md`.
*   **Threat Model of Record (WO-30):** The process for maintaining the system's threat model is established in `specs/THREAT_MODEL.md`, which serves as the identification source for the risk register.
*   **Release Gate (WO-6, WO-37):** The release gate process, described in `docs/RELEASE_GATE_TOUCHPOINT.md`, enforces risk reviews and policy compliance before any release is certified.

#### GOVERN 1.5
*   **Release Gate (WO-6, WO-37):** The release gate measures the system's compliance with performance, security, and correctness criteria at every release — the periodic review point for the risk management process and its outcomes.

#### GOVERN 1.7
*   **Certificate Revocation (WO-12):** Certificates can be revoked to decommission releases or components.
*   **Data Export (WO-30):** The owner-held data doctrine supports data export upon tenant exit or decommissioning (TM-25 in `specs/THREAT_MODEL.md`).

### GV 2: Accountability Structures

#### GOVERN 2.1
*   **Risk Register Owners (WO-32):** Accountable roles for risk acceptance and mitigation are defined in `specs/RISK_REGISTER.md` (Product owner, Guardian Mesh engineering, Release Gate operator, Deployment operator, Policy administrator).

#### GOVERN 2.2
*   **Policy Administrator (WO-11, WO-12):** The role responsible for policy management and revocation is defined in `specs/THREAT_MODEL.md` (TM-11, TM-12) and supported by the CLI (`docs/CLI.md`).

### GV 3: Workforce

No shipped mechanism — see the consolidated gaps section.

### GV 4: Organizational culture

#### GOVERN 4.2
*   **Threat Model of Record (WO-30):** The potential impact of threats is described in `specs/THREAT_MODEL.md` (TM-01 to TM-25) — the risks and potential impacts of the system are documented.
*   **AI Risk Register (WO-32):** Documented risks are scored and communicated in `specs/RISK_REGISTER.md`, a public document.

### GV 5: Feedback from relevant AI actors

No shipped mechanism — see the consolidated gaps section.

### GV 6: Third-party and supply chain risk

#### GOVERN 6.1
*   **Dependency Audits (WO-6):** The release gate includes `cargo audit` and vulnerability scanning to manage risks from third-party dependencies (TM-15 in `specs/THREAT_MODEL.md`).

#### GOVERN 6.2
*   **Dependency Audits (WO-6):** Third-party dependency risk is re-audited at every release gate run, so changes in third-party components are monitored over the lifecycle.
*   **Reproducible Builds (WO-13):** Signed, reproducible builds are used to mitigate supply chain attacks (TM-15 in `specs/THREAT_MODEL.md`).

---

## 2. MAP (MP)

Context is established and understood.

### MP 1: Context

#### MAP 1.1
*   **Threat Model of Record (WO-30):** The system's operational context, assets, and trust boundaries are established in `specs/THREAT_MODEL.md`.
*   **AI Risk Register (WO-32):** The risk management context, including scales and acceptance rules, is established in `specs/RISK_REGISTER.md`.

### MP 2: Categorization of the AI system

#### MAP 2.4
*   **Threat Model of Record (WO-30):** Assets, including data and keys (A-1 to A-12), are identified and documented in `specs/THREAT_MODEL.md`.
*   **Release Certificates (WO-6):** Release-evidence certificates in `specs/CERTIFICATE_SCHEMA.md` bind build identity (version, commit) to artifacts, establishing lineage.
*   **Audit Trail (WO-4):** The hash-chained audit trail (A-4 in `specs/THREAT_MODEL.md`, `docs/EDGE.md`) maintains a tamper-evident history of all actions and verdicts.

### MP 3: Capabilities, targeted usage, benefits and costs

#### MAP 3.4
*   **Residual and Open Risks (WO-30, WO-32):** Limitations are documented as residual risks and open risks in `specs/THREAT_MODEL.md` and scored in `specs/RISK_REGISTER.md`.

### MP 4: Risks and benefits mapped for system components

#### MAP 4.1
*   **Threat Impact Analysis (WO-30, WO-32):** The potential impact of threats is described in `specs/THREAT_MODEL.md` (TM-01 to TM-25) and quantified using an impact scale in `specs/RISK_REGISTER.md`.

### MP 5: Impacts to individuals, groups, and society

No shipped mechanism — see the consolidated gaps section.

---

## 3. MEASURE (MS)

AI system trustworthiness characteristics are measured and evaluated.

### MS 1: Methods and metrics

#### MEASURE 1.1
*   **Release Gate (WO-6, WO-37):** Trustworthiness is evaluated through a comprehensive suite of tests, scans, and reviews at the release gate — the identified methods and metrics for this system.

### MS 2: Evaluation of trustworthy characteristics

#### MEASURE 2.6
*   **Protocol Firewall (WO-2):** Input validity is measured and enforced by the Protocol Firewall (PF-1…PF-18 in `specs/THREAT_MODEL.md`).
*   **Request-Signature Verification (WO-1):** Request authenticity is measured by ML-DSA-65 signature verification (AZ-1 in `specs/THREAT_MODEL.md`, `docs/RELEASE_GATE_TOUCHPOINT.md`).
*   **Release Gate (WO-6, WO-37):** System performance against defined criteria is measured and evaluated during the release gate process.

### MS 3: Tracking identified AI risks

#### MEASURE 3.1
*   **Risk Scoring (WO-32):** AI risks are measured and evaluated using likelihood and impact scales in the AI Risk Register (`specs/RISK_REGISTER.md`), which tracks each identified risk and its treatment state.

### MS 4: Feedback on measurement

#### MEASURE 4.1
*   **Release Certificates and Records (WO-6, WO-37):** Evaluation results are communicated via release certificates and release records.

#### MEASURE 4.2
*   **AI Risk Register (WO-32):** The risk register (`specs/RISK_REGISTER.md`) is a public document communicating risk evaluations.

---

## 4. MANAGE (MN)

AI system risks are prioritized and responded to.

### MN 1: Prioritize and respond

#### MANAGE 1.1
*   **Risk Treatment (WO-32):** Risks are prioritized and assigned treatments (mitigate, accept, avoid) in the AI Risk Register (`specs/RISK_REGISTER.md`).

#### MANAGE 1.2
*   **Countermeasures (WO-30):** Threats are mapped to specific countermeasures in the Threat Model of Record (`specs/THREAT_MODEL.md`).

### MN 2: Maximize benefits and minimize negative impacts

No shipped mechanism — see the consolidated gaps section.

### MN 3: Third-party risk response

No shipped mechanism — see the consolidated gaps section.

### MN 4: Risk treatments applied and monitored; incident response

#### MANAGE 4.1
*   **Release Gate Reviews (WO-30, WO-32):** The Threat Model and Risk Register are reviewed and updated at every release gate run (`specs/THREAT_MODEL.md`, `specs/RISK_REGISTER.md`).
*   **Audit Trail Monitoring (WO-4):** The audit trail allows for ongoing monitoring and post-hoc review of system actions and verdicts.

#### MANAGE 4.3
*   **Revocation (WO-12):** The `gm certificate revoke` command (docs/RELEASE_GATE_TOUCHPOINT.md) allows for immediate response to incidents by revoking certificates.
*   **Fail-Closed Doctrine (WO-30):** The system fails closed in case of errors or crashes (TM-22 in `specs/THREAT_MODEL.md`), preventing unsafe operations.
*   **Protocol Firewall Rejections (WO-2):** Malformed or malicious inputs are rejected and logged by the Protocol Firewall (TM-03 in `specs/THREAT_MODEL.md`).

---

## Gaps — no shipped mechanism

The following AI RMF 1.0 subcategories have **no shipped Guardian Mesh mechanism**. They are listed here, in one place, and nowhere else in this document; no mapping is claimed for them.

*   **GOVERN 1.1** — No shipped mechanism (legal and regulatory requirements management for AI).
*   **GOVERN 1.6** — No shipped mechanism (inventory of AI systems).
*   **GOVERN 3.1** — No shipped mechanism (workforce resources and training for AI risk management).
*   **GOVERN 3.2** — No shipped mechanism (workforce roles for human–AI configurations).
*   **GOVERN 4.1** — No shipped mechanism (organizational risk-culture practices).
*   **GOVERN 5.1** — No shipped mechanism (collecting and integrating feedback from relevant AI actors).
*   **GOVERN 5.2** — No shipped mechanism (feedback-driven adjustment of risk management activities).
*   **MAP 2.1** — No shipped mechanism (definition of the tasks and methods the AI system supports).
*   **MAP 2.2** — No shipped mechanism (documentation of system knowledge limits and human oversight of outputs).
*   **MAP 2.3** — No shipped mechanism (use of expert knowledge in system categorization).
*   **MAP 3.1** — No shipped mechanism (examination of the benefits of intended system use).
*   **MAP 3.2** — No shipped mechanism (examination of the costs of intended system use).
*   **MAP 3.3** — No shipped mechanism (definition of targeted application scope and user interaction forms).
*   **MAP 3.5** — No shipped mechanism (documentation of system connections to identified risks).
*   **MAP 5.1** — No shipped mechanism (characterization of impacts to individuals and groups).
*   **MAP 5.2** — No shipped mechanism (characterization of impacts to organizations and society).
*   **MEASURE 1.3** — No shipped mechanism (comparison against reference datasets or benchmarks).
*   **MEASURE 2.1** — No shipped mechanism (evaluation involving human subjects or user studies).
*   **MEASURE 2.2** — No shipped mechanism (documented evaluation of system safety characteristics beyond gate criteria).
*   **MEASURE 2.3** — No shipped mechanism (accuracy and robustness evaluation against reference implementations).
*   **MEASURE 2.4** — No shipped mechanism (evaluation of system behaviour under distribution shift).
*   **MEASURE 2.5** — No shipped mechanism (bias and fairness evaluation).
*   **MEASURE 2.7** — No shipped mechanism (privacy evaluation).
*   **MEASURE 2.8** — No shipped mechanism (explainability and interpretability evaluation).
*   **MEASURE 2.9** — No shipped mechanism (environmental impact evaluation).
*   **MEASURE 2.10** — No shipped mechanism (evaluation of data quality characteristics for training and input data).
*   **MEASURE 2.11** — No shipped mechanism (fairness-aware evaluation across demographic groups).
*   **MEASURE 2.12** — No shipped mechanism (evaluation of system impacts on individuals and society).
*   **MEASURE 2.13** — No shipped mechanism (evaluation of emergent behaviour in deployed operation).
*   **MEASURE 4.3** — No shipped mechanism (feedback on the efficacy of measurement itself).
*   **MANAGE 1.3** — No shipped mechanism (examination of risk trade-offs with relevant AI actors).
*   **MANAGE 2.1** — No shipped mechanism (Strategies to maximize the benefits of system use).
*   **MANAGE 2.2** — No shipped mechanism (Strategies to minimize negative impacts in deployment contexts).
*   **MANAGE 2.3** — No shipped mechanism (management of risks from system use in unintended contexts).
*   **MANAGE 2.4** — No shipped mechanism (monitoring of benefits and impacts after deployment).
*   **MANAGE 3.1** — No shipped mechanism (response plans for third-party component risks).
*   **MANAGE 3.2** — No shipped mechanism (monitoring of third-party component changes after deployment).
*   **MANAGE 4.2** — No shipped mechanism (post-deployment capture of user feedback and incident reports).
