use rsi_core::{Evidence, EvidenceOrigin, ExecutionOutcome, VerificationStatus};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceMatrixRow {
    pub origin: EvidenceOrigin,
    pub outcome: ExecutionOutcome,
    pub verification: VerificationStatus,
    pub count: usize,
    pub evidence_ids: Vec<String>,
}

/// Separated evidence report preventing simulated passes from masking observed failures or unrun checks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceMatrixReport {
    pub task_id: String,
    pub rows: Vec<EvidenceMatrixRow>,
    pub simulated_passed_verified: usize,
    pub simulated_failed: usize,
    pub observed_passed_verified: usize,
    pub observed_failed: usize,
    pub observed_not_run: usize,
    pub observed_timed_out_or_unknown: usize,
    pub estimated_total: usize,
    pub missing_blob_count: usize,
}

pub struct EvidenceMatrixReporter;

impl EvidenceMatrixReporter {
    pub fn build(task_id: &str, evidences: &[Evidence]) -> EvidenceMatrixReport {
        let mut rows: Vec<EvidenceMatrixRow> = Vec::new();

        let mut simulated_passed_verified = 0;
        let mut simulated_failed = 0;
        let mut observed_passed_verified = 0;
        let mut observed_failed = 0;
        let mut observed_not_run = 0;
        let mut observed_timed_out_or_unknown = 0;
        let mut estimated_total = 0;
        let mut missing_blob_count = 0;

        for ev in evidences {
            if ev.verification == VerificationStatus::MissingBlob {
                missing_blob_count += 1;
            }

            match ev.origin {
                EvidenceOrigin::Estimated => estimated_total += 1,
                EvidenceOrigin::Simulated => match (ev.outcome, ev.verification) {
                    (ExecutionOutcome::Passed, VerificationStatus::Verified) => {
                        simulated_passed_verified += 1;
                    }
                    (ExecutionOutcome::Failed, _) => simulated_failed += 1,
                    _ => {}
                },
                EvidenceOrigin::Observed => match (ev.outcome, ev.verification) {
                    (ExecutionOutcome::Passed, VerificationStatus::Verified) => {
                        observed_passed_verified += 1;
                    }
                    (ExecutionOutcome::Failed, _) => observed_failed += 1,
                    (ExecutionOutcome::NotRun, _) => observed_not_run += 1,
                    (ExecutionOutcome::TimedOut | ExecutionOutcome::Unknown, _) => {
                        observed_timed_out_or_unknown += 1;
                    }
                    _ => {}
                },
            }

            if let Some(row) = rows.iter_mut().find(|r| {
                r.origin == ev.origin
                    && r.outcome == ev.outcome
                    && r.verification == ev.verification
            }) {
                row.count += 1;
                row.evidence_ids.push(ev.id.clone());
            } else {
                rows.push(EvidenceMatrixRow {
                    origin: ev.origin,
                    outcome: ev.outcome,
                    verification: ev.verification,
                    count: 1,
                    evidence_ids: vec![ev.id.clone()],
                });
            }
        }

        EvidenceMatrixReport {
            task_id: task_id.to_string(),
            rows,
            simulated_passed_verified,
            simulated_failed,
            observed_passed_verified,
            observed_failed,
            observed_not_run,
            observed_timed_out_or_unknown,
            estimated_total,
            missing_blob_count,
        }
    }
}
