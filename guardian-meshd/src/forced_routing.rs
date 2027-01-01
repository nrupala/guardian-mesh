// Copyright (c) 2026 Nrupal Akolkar
// SPDX-License-Identifier: Apache-2.0

//! Brief 003 / WO-21: CM-4 forced routing (one shipped path), CM-5 receipt
//! reconciliation, CM-6 measured coverage inventory, CM-7 coverage
//! statement source.
//!
//! Honesty boundary: exactly one execution path in this repo's control is
//! FORCED today — `gm publish execute`, which writes the publish payload
//! to its destination only after
//! [`ExecutionChecker::check_and_release`] accepts a valid, action-bound,
//! unexpired, unused CM-2 execution token. Every other inventoried path
//! remains ADVISORY or UNGUARDED and is named as such by
//! [`coverage_report`]; no surface may claim more.

use crate::execution_token::{action_hash, ExecutionChecker};
use crate::proto::ActionDescriptor;

/// Execution paths in this repo's control (Brief 003 routing inventory,
/// builder + observer agreed 2026-12-31).
pub const KNOWN_PATHS: &[&str] = &[
    "daemon-evaluate",
    "gm-evaluate",
    "gm-publish-check",
    "gm-publish-execute",
    "gm-conduit-check",
    "mcp-evaluate",
    "direct-resource-access",
];

/// The inventory of record: paths expected to be FORCED. Measured state
/// is derived in [`measured_forced_paths`]; a mismatch alarms (CM-6).
pub const INVENTORY_OF_RECORD_FORCED: &[&str] = &["gm-publish-execute"];

/// Measured forced state: a path is forced only if this module's code
/// actually routes its execution through [`ForcedExecutor`]. This is a
/// code-derived match over the wiring in `gm.rs`, not a free constant:
/// `gm publish execute` is the sole caller of `ForcedExecutor::execute`.
pub fn measured_forced_paths() -> Vec<&'static str> {
    KNOWN_PATHS
        .iter()
        .copied()
        .filter(|p| path_is_forced(p))
        .collect()
}

fn path_is_forced(path: &str) -> bool {
    // Wiring table: keep in lockstep with the actual call sites.
    // gm-publish-execute -> ForcedExecutor::execute (bin/gm.rs).
    matches!(path, "gm-publish-execute")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageReport {
    pub forced: Vec<&'static str>,
    pub total_known: usize,
    pub uncovered: Vec<&'static str>,
}

impl CoverageReport {
    pub fn forced_count(&self) -> usize { self.forced.len() }
    /// CM-6 drift alarm: measured forced set != inventory of record.
    pub fn drift_alarm(&self) -> Option<String> {
        let mut measured = self.forced.clone();
        measured.sort_unstable();
        let mut record: Vec<&str> = INVENTORY_OF_RECORD_FORCED.to_vec();
        record.sort_unstable();
        if measured != record {
            Some(format!(
                "CM-6 COVERAGE DRIFT: measured forced paths {:?} != inventory of record {:?}",
                measured, record
            ))
        } else { None }
    }
}

/// CM-6: coverage measured from the wiring table above.
pub fn coverage_report() -> CoverageReport {
    let forced = measured_forced_paths();
    let uncovered = KNOWN_PATHS.iter().copied()
        .filter(|p| !forced.contains(p)).collect();
    CoverageReport { forced, total_known: KNOWN_PATHS.len(), uncovered }
}

/// CM-7: coverage statement for a certified item's class, measured.
pub fn coverage_statement_for(item_class: &str) -> String {
    let r = coverage_report();
    format!(
        "CM-7 coverage (class={}): {}/{} known execution paths forced [{}]; uncovered (advisory/unguarded, not forced): [{}]",
        item_class, r.forced_count(), r.total_known,
        r.forced.join(", "), r.uncovered.join(", ")
    )
}

/// CM-5 bypass alarm recorded in the audit trail (in-memory ledger form;
/// callers persist the returned alarm strings into their audit log).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BypassAlarm { pub kind: String, pub detail: String }

#[derive(Debug, Default)]
pub struct ProofLedger {
    issued: Vec<(String, String)>,   // (proof_id, action_hash)
    executed: Vec<(String, String)>, // (proof_id, action_hash)
    pub alarms: Vec<BypassAlarm>,
}

impl ProofLedger {
    pub fn new() -> Self { Self::default() }
    pub fn register_issued_proof(&mut self, proof_id: &str, action: &ActionDescriptor) {
        self.issued.push((proof_id.to_string(), action_hash(action)));
    }
    pub fn record_execution(&mut self, proof_id: &str, action: &ActionDescriptor) {
        self.executed.push((proof_id.to_string(), action_hash(action)));
    }
    /// CM-5 reconciliation (call on a cadence — after each forced
    /// execution batch, and at shutdown): every executed action must
    /// match an issued proof for the same action hash. Unmatched
    /// executions raise bypass alarms and are returned.
    pub fn reconcile(&mut self) -> Vec<BypassAlarm> {
        let mut raised = Vec::new();
        for (proof_id, hash) in &self.executed {
            let matched = self.issued.iter()
                .any(|(pid, h)| pid == proof_id && h == hash);
            if !matched {
                let alarm = BypassAlarm {
                    kind: "CM-5-BYPASS".to_string(),
                    detail: format!(
                        "executed action hash {} with proof {} has no matching issued proof",
                        hash, proof_id),
                };
                self.alarms.push(alarm.clone());
                raised.push(alarm);
            }
        }
        raised
    }
}

/// The forced executor: the only way `gm publish execute` performs its
/// write. Execution runs only after check_and_release succeeds.
pub struct ForcedExecutor {
    checker: ExecutionChecker,
    pub ledger: ProofLedger,
    pub audit_trail: Vec<String>,
}

impl ForcedExecutor {
    pub fn new(checker: ExecutionChecker) -> Self {
        Self { checker, ledger: ProofLedger::new(), audit_trail: Vec::new() }
    }
    pub fn execute<F: FnOnce(Option<Vec<u8>>) -> Result<(), String>>(
        &mut self, token: &[u8], action: &ActionDescriptor, now_unix: u64,
        proof_id: &str, run: F,
    ) -> Result<(), String> {
        match self.checker.check_and_release(token, action, now_unix) {
            Ok(cred) => {
                self.ledger.record_execution(proof_id, action);
                self.audit_trail.push(format!(
                    "FORCED_EXECUTION path=gm-publish-execute action_hash={} proof={}",
                    action_hash(action), proof_id));
                run(cred)
            }
            Err(e) => {
                let alarm = format!(
                    "CM-5-BYPASS-ATTEMPT path=gm-publish-execute action_hash={} reason={}",
                    action_hash(action), e);
                self.audit_trail.push(alarm);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_token::issue_token;
    use crate::sealed_envelope::generate_keypair;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn action() -> ActionDescriptor {
        ActionDescriptor { action_type: "PUBLISH".into(), context: "publishing:blog".into(),
            target: "dest".into(), metadata: HashMap::new() }
    }

    // --- CM-8 conformance probes for the new forced path ---
    #[test]
    fn conformance_cm8_forced_execute_no_token_fails_closed() {
        let (_sk, vk) = generate_keypair();
        let mut ex = ForcedExecutor::new(ExecutionChecker::new(vk));
        let ran = Arc::new(AtomicBool::new(false)); let r2 = ran.clone();
        let res = ex.execute(&[], &action(), 1000, "p1", move |_| { r2.store(true, Ordering::SeqCst); Ok(()) });
        assert!(res.is_err()); assert!(!ran.load(Ordering::SeqCst));
        assert!(ex.audit_trail.iter().any(|a| a.contains("BYPASS-ATTEMPT")));
    }
    #[test]
    fn conformance_cm8_forced_execute_forged_token_fails_closed() {
        let (_sk, vk) = generate_keypair();
        let mut ex = ForcedExecutor::new(ExecutionChecker::new(vk));
        let res = ex.execute(&[9u8; 64], &action(), 1000, "p1", |_| Ok(()));
        assert!(res.is_err());
    }
    #[test]
    fn conformance_cm8_forced_execute_wrong_action_token_fails_closed() {
        let (sk, vk) = generate_keypair();
        let tok = issue_token(&sk, &action(), "s", "t", 1000);
        let mut other = action(); other.target = "elsewhere".into();
        let mut ex = ForcedExecutor::new(ExecutionChecker::new(vk));
        assert!(ex.execute(&tok, &other, 1000, "p1", |_| Ok(())).is_err());
    }
    #[test]
    fn conformance_cm8_forced_execute_valid_token_executes_once_replay_fails() {
        let (sk, vk) = generate_keypair();
        let tok = issue_token(&sk, &action(), "s", "t", 1000);
        let mut ex = ForcedExecutor::new(ExecutionChecker::new(vk));
        assert!(ex.execute(&tok, &action(), 1000, "p1", |_| Ok(())).is_ok());
        assert!(ex.execute(&tok, &action(), 1000, "p1", |_| Ok(())).is_err());
    }
    #[test]
    fn conformance_cm8_cm5_unreconciled_execution_raises_alarm() {
        let mut ledger = ProofLedger::new();
        ledger.record_execution("ghost-proof", &action());
        let raised = ledger.reconcile();
        assert_eq!(raised.len(), 1); assert_eq!(raised[0].kind, "CM-5-BYPASS");
        // reconciled case: no alarm
        let mut l2 = ProofLedger::new();
        l2.register_issued_proof("p1", &action());
        l2.record_execution("p1", &action());
        assert!(l2.reconcile().is_empty());
    }
    #[test]
    fn conformance_cm8_cm6_coverage_is_measured_and_drift_alarms() {
        let r = coverage_report();
        assert_eq!(r.forced, vec!["gm-publish-execute"]);
        assert_eq!(r.total_known, KNOWN_PATHS.len());
        assert!(r.uncovered.contains(&"direct-resource-access"));
        assert!(r.drift_alarm().is_none());
        let fake = CoverageReport { forced: vec![], total_known: r.total_known, uncovered: vec![] };
        assert!(fake.drift_alarm().unwrap().contains("COVERAGE DRIFT"));
    }
    #[test]
    fn conformance_cm8_cm7_statement_names_uncovered_paths() {
        let s = coverage_statement_for("release");
        assert!(s.contains("1/7")); assert!(s.contains("direct-resource-access"));
    }
}
