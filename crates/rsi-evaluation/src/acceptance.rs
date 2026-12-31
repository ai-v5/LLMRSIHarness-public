use chrono::Utc;
use rsi_core::id::new_evaluation_id;
use rsi_core::{
    AcceptanceCriterion, AcceptanceStage, Artifact, DeliveryStatus, Evaluation, EvaluationKind,
    EvaluationVerdict, Evidence, EvidenceOrigin, ExecutionOutcome, GoalRevision, HarnessRevision,
    RsiError, RunStatus, Task, TaskKind, VerificationStatus, WorkItem, WorkItemStatus,
};
use rsi_storage::BlobStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseBenchmarkMetrics {
    pub build_ok: bool,
    pub build_wall_ms: u64,
    pub tests_ok: bool,
    pub tests_passed: u32,
    pub tests_failed: u32,
    pub tests_counted_exact: bool,
    pub tests_wall_ms: u64,
    pub handoff_recovery_wall_ms: u64,
    pub handoff_assertions_ok: bool,
    pub primary_metric_name: String,
    pub primary_metric_value: f64,
    pub lower_is_better: bool,
    pub benchmark_signature: String,
    pub binary_path: String,
    pub binary_sha256: String,
    #[serde(default)]
    pub passed_test_names: Vec<String>,
    #[serde(default)]
    pub failed_test_names: Vec<String>,
    #[serde(default)]
    pub bench_samples_ms: Vec<u64>,
    #[serde(default)]
    pub bench_median_ms: f64,
    #[serde(default)]
    pub bench_iqr_ms: f64,
    #[serde(default)]
    pub bench_step_breakdown_ms: BTreeMap<String, f64>,
    #[serde(default)]
    pub handoff_payload_bytes: u64,
    #[serde(default)]
    pub commit_sha: Option<String>,
    #[serde(default)]
    pub stats_method: String,
}

fn sorted_median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

pub fn compute_median_and_iqr(samples: &[u64]) -> (f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0);
    }
    let mut sorted: Vec<f64> = samples.iter().map(|&v| v as f64).collect();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let med = sorted_median(&sorted);
    if sorted.len() < 2 {
        return (med, 0.0);
    }
    let mid = sorted.len() / 2;
    let lower = &sorted[..mid];
    let upper = if sorted.len().is_multiple_of(2) {
        &sorted[mid..]
    } else {
        &sorted[mid + 1..]
    };
    let iqr = (sorted_median(upper) - sorted_median(lower)).max(0.0);
    (med, iqr)
}

pub fn mann_whitney_lower_is_better_significant(
    baseline: &[u64],
    candidate: &[u64],
) -> (bool, f64) {
    let n_base = baseline.len();
    let n_cand = candidate.len();
    if n_base < 3 || n_cand < 3 {
        return (false, 0.0);
    }

    let mut u_cand = 0.0f64;
    for &c in candidate {
        for &b in baseline {
            if c < b {
                u_cand += 1.0;
            } else if c == b {
                u_cand += 0.5;
            }
        }
    }

    let mut pooled: Vec<u64> = Vec::with_capacity(n_base + n_cand);
    pooled.extend_from_slice(baseline);
    pooled.extend_from_slice(candidate);
    pooled.sort_unstable();

    let mut tie_sum = 0.0f64;
    let mut i = 0;
    while i < pooled.len() {
        let mut j = i + 1;
        while j < pooled.len() && pooled[j] == pooled[i] {
            j += 1;
        }
        let t = (j - i) as f64;
        if t > 1.0 {
            tie_sum += t * t * t - t;
        }
        i = j;
    }

    let n1 = n_base as f64;
    let n2 = n_cand as f64;
    let n_tot = n1 + n2;
    let mu = (n1 * n2) / 2.0;
    let denom = n_tot * (n_tot - 1.0);
    let var = if denom > 0.0 {
        ((n1 * n2) / 12.0) * ((n_tot + 1.0) - tie_sum / denom)
    } else {
        0.0
    };
    let z = if var > 0.0 {
        (u_cand - mu) / var.sqrt()
    } else {
        0.0
    };

    if n_base >= 5 && n_cand >= 5 {
        (z >= 1.645, z)
    } else {
        let cand_max = candidate.iter().copied().max().unwrap_or(u64::MAX);
        let base_min = baseline.iter().copied().min().unwrap_or(0);
        (cand_max < base_min, z)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptanceOutcome {
    pub stage: AcceptanceStage,
    pub evaluation: Evaluation,
}

pub struct AcceptanceEngine;

impl AcceptanceEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_work_item(
        work_item: &WorkItem,
        goal_rev: &GoalRevision,
        harness_rev: &HarnessRevision,
        evaluator_id: &str,
        producer_agent_id: Option<&str>,
        latest_run_status: Option<RunStatus>,
        artifacts: &[Artifact],
        evidences: &[Evidence],
        blobs: &BlobStore,
    ) -> AcceptanceOutcome {
        Self::evaluate_internal(
            work_item,
            goal_rev,
            harness_rev,
            evaluator_id,
            producer_agent_id,
            latest_run_status,
            artifacts,
            evidences,
            blobs,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_internal(
        work_item: &WorkItem,
        goal_rev: &GoalRevision,
        harness_rev: &HarnessRevision,
        evaluator_id: &str,
        producer_agent_id: Option<&str>,
        latest_run_status: Option<RunStatus>,
        artifacts: &[Artifact],
        evidences: &[Evidence],
        blobs: &BlobStore,
        allowed_prior_goal_rev_id: Option<&str>,
    ) -> AcceptanceOutcome {
        let mut rejection_reasons = Vec::new();
        let mut stage = AcceptanceStage::Accepted;

        if matches!(
            latest_run_status,
            Some(RunStatus::Failed | RunStatus::Cancelled | RunStatus::Unknown)
        ) {
            rejection_reasons.push(format!(
                "latest run status is {:?}, cannot accept work item",
                latest_run_status.unwrap()
            ));
            stage = AcceptanceStage::Rejected;
        }

        if allowed_prior_goal_rev_id.is_none() && work_item.goal_rev_id != goal_rev.id {
            rejection_reasons.push(format!(
                "work_item goal_rev_id '{}' does not match active goal '{}'",
                work_item.goal_rev_id, goal_rev.id
            ));
            stage = AcceptanceStage::Rejected;
        }

        let matching_artifacts: Vec<&Artifact> = artifacts
            .iter()
            .filter(|a| {
                a.work_item_id == work_item.id
                    && (a.goal_rev_id == goal_rev.id
                        || allowed_prior_goal_rev_id == Some(a.goal_rev_id.as_str()))
            })
            .collect();

        let mut latest_expected_artifacts: HashMap<String, &Artifact> = HashMap::new();
        for expected in &work_item.expected_artifacts {
            let found = matching_artifacts
                .iter()
                .filter(|a| a.name == expected.name && a.kind == expected.kind)
                .max_by_key(|a| a.created_at)
                .copied();

            match found {
                None => {
                    rejection_reasons.push(format!(
                        "missing expected artifact '{}' (version '{}')",
                        expected.name, expected.required_version
                    ));
                    stage = AcceptanceStage::PendingArtifact;
                }
                Some(art) => {
                    latest_expected_artifacts.insert(art.id.clone(), art);
                    if !blobs.verify_blob(&art.blob_rel_path, &art.sha256) {
                        rejection_reasons.push(format!(
                            "artifact '{}' blob '{}' missing or checksum invalid",
                            art.id, art.blob_rel_path
                        ));
                        stage = AcceptanceStage::Rejected;
                    } else if art.version != expected.required_version {
                        rejection_reasons.push(format!(
                            "artifact '{}' version '{}' does not match required '{}'",
                            art.name, art.version, expected.required_version
                        ));
                        stage = AcceptanceStage::Rejected;
                    }
                }
            }
        }

        for expected in &work_item.expected_artifacts {
            if let Some(target) = &expected.delivery_target {
                let expected_sha = latest_expected_artifacts
                    .values()
                    .find(|a| a.name == expected.name && a.kind == expected.kind)
                    .map(|a| a.sha256.as_str());
                let confirmed = work_item.deliveries.iter().any(|d| {
                    d.status == DeliveryStatus::Confirmed
                        && d.target_location == *target
                        && d.artifact_kind == expected.kind
                        && d.version == expected.required_version
                        && expected_sha.is_some_and(|sha| d.sha256.as_deref() == Some(sha))
                });
                if !confirmed {
                    rejection_reasons.push(format!(
                        "required delivery to '{}' ({:?} v{}) not confirmed with matching artifact sha256 by independent verifier",
                        target, expected.kind, expected.required_version
                    ));
                    if stage == AcceptanceStage::Accepted {
                        stage = AcceptanceStage::Rejected;
                    }
                }
            }
        }

        let mut criteria: Vec<&AcceptanceCriterion> = Vec::new();
        if work_item.acceptance_criterion_ids.is_empty() || allowed_prior_goal_rev_id.is_some() {
            criteria.extend(goal_rev.acceptance_criteria.iter());
        } else {
            for cid in &work_item.acceptance_criterion_ids {
                match goal_rev.acceptance_criteria.iter().find(|c| &c.id == cid) {
                    Some(c) => criteria.push(c),
                    None => {
                        rejection_reasons.push(format!(
                            "work_item references acceptance criterion '{}' missing from goal '{}'",
                            cid, goal_rev.id
                        ));
                        stage = AcceptanceStage::Rejected;
                    }
                }
            }
        }

        if work_item.expected_artifacts.is_empty()
            && criteria.is_empty()
            && rejection_reasons.is_empty()
        {
            let eval = Evaluation {
                id: new_evaluation_id(),
                task_id: work_item.task_id.clone(),
                work_item_id: work_item.id.clone(),
                goal_rev_id: goal_rev.id.clone(),
                eval_policy_rev_id: harness_rev.evaluation.policy_rev_id.clone(),
                evaluator_id: evaluator_id.to_string(),
                producer_agent_id: producer_agent_id.map(str::to_string),
                kind: EvaluationKind::WorkItemAcceptance,
                artifact_ids: vec![],
                evidence_ids: vec![],
                verdict: EvaluationVerdict::Inconclusive,
                coverage_scope: "no expected_artifacts or acceptance_criteria defined".to_string(),
                limitations: vec!["missing acceptance basis".to_string()],
                rationale: "cannot accept work item with no defined acceptance criteria or expected artifacts".to_string(),
                reused_from_eval_id: None,
                created_at: Utc::now(),
            };
            return AcceptanceOutcome {
                stage: AcceptanceStage::PendingEvidence,
                evaluation: eval,
            };
        }

        let requires_independent = harness_rev.workflow.require_review_before_accept
            || criteria.iter().any(|c| c.requires_independent_review);
        if requires_independent {
            if let Some(prod_id) = producer_agent_id {
                if prod_id == evaluator_id {
                    rejection_reasons.push(format!(
                        "self-review prohibited: evaluator '{evaluator_id}' matches producer '{prod_id}'"
                    ));
                    stage = AcceptanceStage::Rejected;
                }
            }
        }

        let mut verified_evidence_ids = Vec::new();
        for crit in &criteria {
            let latest_for_crit = evidences
                .iter()
                .filter(|ev| {
                    ev.work_item_id == work_item.id
                        && ev.criterion_id.as_deref() == Some(crit.id.as_str())
                        && (ev.goal_rev_id == goal_rev.id
                            || allowed_prior_goal_rev_id == Some(ev.goal_rev_id.as_str()))
                })
                .max_by_key(|ev| ev.created_at);

            match latest_for_crit {
                None => {
                    rejection_reasons.push(format!(
                        "criterion '{}' lacks bound evidence for goal '{}'",
                        crit.id, goal_rev.id
                    ));
                    if stage == AcceptanceStage::Accepted {
                        stage = AcceptanceStage::PendingEvidence;
                    }
                }
                Some(ev) => {
                    if ev.outcome != ExecutionOutcome::Passed {
                        rejection_reasons.push(format!(
                            "latest evidence '{}' for criterion '{}' has outcome {:?}",
                            ev.id, crit.id, ev.outcome
                        ));
                        stage = AcceptanceStage::Rejected;
                        continue;
                    }
                    if ev.origin < crit.min_evidence_origin {
                        rejection_reasons.push(format!(
                            "evidence '{}' origin {:?} below criterion '{}' minimum {:?}",
                            ev.id, ev.origin, crit.id, crit.min_evidence_origin
                        ));
                        stage = AcceptanceStage::Rejected;
                        continue;
                    }
                    if crit.requires_verified && ev.verification != VerificationStatus::Verified {
                        rejection_reasons.push(format!(
                            "evidence '{}' for criterion '{}' is {:?}, not Verified",
                            ev.id, crit.id, ev.verification
                        ));
                        if stage == AcceptanceStage::Accepted {
                            stage = AcceptanceStage::PendingEvidence;
                        }
                        continue;
                    }
                    if let (Some(rel), Some(sha)) = (&ev.blob_rel_path, &ev.sha256) {
                        if !blobs.verify_blob(rel, sha) {
                            rejection_reasons
                                .push(format!("evidence '{}' blob missing or corrupted", ev.id));
                            stage = AcceptanceStage::Rejected;
                            continue;
                        }
                    }

                    if !work_item.expected_artifacts.is_empty() {
                        match &ev.artifact_id {
                            None => {
                                rejection_reasons.push(format!(
                                    "evidence '{}' for criterion '{}' is not bound to an artifact_id",
                                    ev.id, crit.id
                                ));
                                stage = AcceptanceStage::Rejected;
                                continue;
                            }
                            Some(art_id) => {
                                let Some(art) = latest_expected_artifacts.get(art_id) else {
                                    rejection_reasons.push(format!(
                                        "evidence '{}' references stale or unknown artifact '{}'",
                                        ev.id, art_id
                                    ));
                                    stage = AcceptanceStage::Rejected;
                                    continue;
                                };
                                if ev.tested_artifact_version.as_deref()
                                    != Some(art.version.as_str())
                                {
                                    rejection_reasons.push(format!(
                                        "evidence '{}' tested version {:?} mismatches latest artifact '{}' version '{}'",
                                        ev.id, ev.tested_artifact_version, art.id, art.version
                                    ));
                                    stage = AcceptanceStage::Rejected;
                                    continue;
                                }
                            }
                        }
                    }

                    verified_evidence_ids.push(ev.id.clone());
                }
            }
        }

        if criteria.is_empty() {
            let mut latest_by_cid: HashMap<Option<&str>, &Evidence> = HashMap::new();
            for ev in evidences {
                if ev.work_item_id == work_item.id
                    && ev.origin == EvidenceOrigin::Observed
                    && ev.verification == VerificationStatus::Verified
                    && (ev.goal_rev_id == goal_rev.id
                        || allowed_prior_goal_rev_id == Some(ev.goal_rev_id.as_str()))
                {
                    let key = ev.criterion_id.as_deref();
                    match latest_by_cid.get(&key) {
                        Some(prev) if prev.created_at >= ev.created_at => {}
                        _ => {
                            latest_by_cid.insert(key, ev);
                        }
                    }
                }
            }
            for ev in latest_by_cid.into_values() {
                if matches!(
                    ev.outcome,
                    ExecutionOutcome::Failed | ExecutionOutcome::TimedOut
                ) {
                    rejection_reasons.push(format!(
                        "observed verified evidence '{}' failed ({:?}): {}",
                        ev.id, ev.outcome, ev.summary
                    ));
                    stage = AcceptanceStage::Rejected;
                }
            }
        }

        let verdict = if rejection_reasons.is_empty() {
            stage = AcceptanceStage::Accepted;
            EvaluationVerdict::Accepted
        } else {
            if stage == AcceptanceStage::Accepted {
                stage = AcceptanceStage::Rejected;
            }
            EvaluationVerdict::Rejected
        };

        let evaluation = Evaluation {
            id: new_evaluation_id(),
            task_id: work_item.task_id.clone(),
            work_item_id: work_item.id.clone(),
            goal_rev_id: goal_rev.id.clone(),
            eval_policy_rev_id: harness_rev.evaluation.policy_rev_id.clone(),
            evaluator_id: evaluator_id.to_string(),
            producer_agent_id: producer_agent_id.map(str::to_string),
            kind: EvaluationKind::WorkItemAcceptance,
            artifact_ids: latest_expected_artifacts.keys().cloned().collect(),
            evidence_ids: verified_evidence_ids,
            verdict,
            coverage_scope: format!(
                "artifacts={}, criteria={}",
                latest_expected_artifacts.len(),
                criteria.len()
            ),
            limitations: vec![],
            rationale: if rejection_reasons.is_empty() {
                "All expected artifacts, versions, deliveries, and criterion evidences independently verified."
                    .to_string()
            } else {
                rejection_reasons.join("; ")
            },
            reused_from_eval_id: None,
            created_at: Utc::now(),
        };

        AcceptanceOutcome { stage, evaluation }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn check_oneshot_task_completion(
        task: &Task,
        goal_rev: &GoalRevision,
        harness_rev: &HarnessRevision,
        work_items: &[WorkItem],
        evaluations: &[Evaluation],
        artifacts: &[Artifact],
        evidences: &[Evidence],
        blobs: &BlobStore,
    ) -> Result<(), RsiError> {
        if task.kind != TaskKind::OneShot {
            return Ok(());
        }

        let active_items: Vec<&WorkItem> = work_items
            .iter()
            .filter(|w| {
                if w.goal_rev_id != goal_rev.id || w.status == WorkItemStatus::Cancelled {
                    return false;
                }
                if w.status == WorkItemStatus::Rejected {
                    let superseded_by_accepted = work_items.iter().any(|child| {
                        child.parent_work_item_id.as_deref() == Some(w.id.as_str())
                            && child.goal_rev_id == goal_rev.id
                            && child.status == WorkItemStatus::Accepted
                    });
                    return !superseded_by_accepted;
                }
                true
            })
            .collect();

        if active_items.is_empty() {
            return Err(RsiError::AcceptanceRejected(
                "one-shot task has no active work items for current goal revision".to_string(),
            ));
        }

        let mut covered_criteria: HashSet<String> = HashSet::new();
        for item in &active_items {
            if item.status != WorkItemStatus::Accepted {
                return Err(RsiError::AcceptanceRejected(format!(
                    "work item '{}' is {:?}, not Accepted",
                    item.id, item.status
                )));
            }
            let matching_eval = evaluations
                .iter()
                .filter(|e| {
                    e.work_item_id == item.id
                        && e.goal_rev_id == goal_rev.id
                        && e.eval_policy_rev_id == harness_rev.evaluation.policy_rev_id
                })
                .max_by_key(|e| e.created_at)
                .ok_or_else(|| {
                    RsiError::AcceptanceRejected(format!(
                        "work item '{}' lacks evaluation bound to goal '{}' and policy '{}'",
                        item.id, goal_rev.id, harness_rev.evaluation.policy_rev_id
                    ))
                })?;
            if matching_eval.verdict != EvaluationVerdict::Accepted {
                return Err(RsiError::AcceptanceRejected(format!(
                    "latest evaluation '{}' for work item '{}' is {:?}",
                    matching_eval.id, item.id, matching_eval.verdict
                )));
            }

            for aid in &matching_eval.artifact_ids {
                let art = artifacts.iter().find(|a| &a.id == aid).ok_or_else(|| {
                    RsiError::IntegrityViolation(format!("missing artifact '{aid}'"))
                })?;
                if !blobs.verify_blob(&art.blob_rel_path, &art.sha256) {
                    return Err(RsiError::IntegrityViolation(format!(
                        "artifact '{aid}' blob missing or corrupted at completion check"
                    )));
                }
            }
            for eid in &matching_eval.evidence_ids {
                let ev = evidences.iter().find(|e| &e.id == eid).ok_or_else(|| {
                    RsiError::IntegrityViolation(format!("missing evidence '{eid}'"))
                })?;
                if let (Some(rel), Some(sha)) = (&ev.blob_rel_path, &ev.sha256) {
                    if !blobs.verify_blob(rel, sha) {
                        return Err(RsiError::IntegrityViolation(format!(
                            "evidence '{eid}' blob missing or corrupted at completion check"
                        )));
                    }
                }
                if let Some(cid) = &ev.criterion_id {
                    covered_criteria.insert(cid.clone());
                }
            }
        }

        for crit in &goal_rev.acceptance_criteria {
            if !covered_criteria.contains(&crit.id) {
                return Err(RsiError::AcceptanceRejected(format!(
                    "goal criterion '{}' has no verified coverage in accepted evaluations",
                    crit.id
                )));
            }
        }

        for req in goal_rev.delivery_requirements.iter().filter(|r| r.required) {
            let delivered = active_items.iter().any(|w| {
                w.deliveries.iter().any(|d| {
                    d.status == DeliveryStatus::Confirmed
                        && d.target_location == req.target_location
                        && d.artifact_kind == req.required_artifact_kind
                        && !d.version.is_empty()
                })
            });
            if !delivered {
                return Err(RsiError::DeliveryNotConfirmed(format!(
                    "required delivery '{}' ({:?} to '{}') is not confirmed",
                    req.id, req.required_artifact_kind, req.target_location
                )));
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_cross_revision_reuse(
        work_item: &WorkItem,
        new_goal_rev: &GoalRevision,
        new_harness_rev: &HarnessRevision,
        evaluator_id: &str,
        prior_eval: &Evaluation,
        artifacts: &[Artifact],
        evidences: &[Evidence],
        blobs: &BlobStore,
    ) -> Evaluation {
        let mut outcome = Self::evaluate_internal(
            work_item,
            new_goal_rev,
            new_harness_rev,
            evaluator_id,
            prior_eval.producer_agent_id.as_deref(),
            Some(RunStatus::Succeeded),
            artifacts,
            evidences,
            blobs,
            Some(&prior_eval.goal_rev_id),
        );
        outcome.evaluation.reused_from_eval_id = Some(prior_eval.id.clone());
        outcome.evaluation.limitations.push(format!(
            "Cross-revision re-check from prior evaluation '{}' (prior goal '{}')",
            prior_eval.id, prior_eval.goal_rev_id
        ));
        outcome.evaluation
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_release_comparison_from_metrics(
        task_id: impl Into<String>,
        work_item_id: impl Into<String>,
        goal_rev_id: impl Into<String>,
        eval_policy_rev_id: impl Into<String>,
        evaluator_id: impl Into<String>,
        baseline_release_id: impl Into<String>,
        candidate_release_id: impl Into<String>,
        benchmark_suite: impl Into<String>,
        baseline: &ReleaseBenchmarkMetrics,
        candidate: &ReleaseBenchmarkMetrics,
        evidence_ids: Vec<String>,
        max_latency_regression_ratio: f64,
        require_measurable_gain: bool,
        min_relative_gain: f64,
    ) -> (Evaluation, Vec<String>) {
        let mut regressions = Vec::new();
        let mut inconclusive_reasons = Vec::new();

        if !(baseline.build_ok
            && baseline.tests_ok
            && baseline.handoff_assertions_ok
            && baseline.tests_counted_exact)
        {
            regressions.push(format!(
                "baseline metrics invalid or incomplete (build_ok={}, tests_ok={}, handoff_assertions_ok={}, tests_counted_exact={})",
                baseline.build_ok,
                baseline.tests_ok,
                baseline.handoff_assertions_ok,
                baseline.tests_counted_exact
            ));
        }
        if !candidate.build_ok {
            regressions.push("candidate build failed".to_string());
        }
        if !candidate.tests_ok || candidate.tests_failed > 0 {
            regressions.push(format!(
                "candidate test suite failed (tests_ok={}, failed={})",
                candidate.tests_ok, candidate.tests_failed
            ));
        }
        if !candidate.handoff_assertions_ok {
            regressions.push("handoff/recovery functional assertions failed".to_string());
        }
        if !candidate.tests_counted_exact {
            inconclusive_reasons
                .push("candidate test suite did not emit exact parsed test counts".to_string());
        }
        if candidate.tests_passed < baseline.tests_passed {
            regressions.push(format!(
                "candidate passed {} tests < baseline {} tests",
                candidate.tests_passed, baseline.tests_passed
            ));
        }
        if !baseline.passed_test_names.is_empty() {
            let cand_passed_set: HashSet<&str> = candidate
                .passed_test_names
                .iter()
                .map(String::as_str)
                .collect();
            for base_test in &baseline.passed_test_names {
                if !cand_passed_set.contains(base_test.as_str()) {
                    regressions.push(format!(
                        "regression: baseline test '{base_test}' missing or not passed in candidate"
                    ));
                }
            }
        }
        if candidate.tests_passed == 0 {
            regressions.push("no passing tests observed on candidate".to_string());
        }
        let ratio =
            if max_latency_regression_ratio.is_finite() && max_latency_regression_ratio >= 1.0 {
                max_latency_regression_ratio
            } else {
                1.5
            };
        let scaled = (baseline.handoff_recovery_wall_ms as f64 * ratio).round() as u64;
        let latency_limit = scaled.max(baseline.handoff_recovery_wall_ms.saturating_add(250));
        if candidate.handoff_recovery_wall_ms > latency_limit {
            regressions.push(format!(
                "handoff/recovery latency {}ms exceeded limit {}ms (baseline={}ms)",
                candidate.handoff_recovery_wall_ms,
                latency_limit,
                baseline.handoff_recovery_wall_ms
            ));
        }
        if !baseline.stats_method.is_empty()
            && !candidate.stats_method.is_empty()
            && candidate.stats_method != baseline.stats_method
        {
            inconclusive_reasons.push(format!(
                "benchmark stats method '{}' differs from baseline '{}'",
                candidate.stats_method, baseline.stats_method
            ));
        }
        if evidence_ids.is_empty() {
            inconclusive_reasons.push("missing kernel-observed comparison evidences".to_string());
        }

        if require_measurable_gain {
            if candidate.binary_sha256.is_empty()
                || candidate.binary_sha256 == baseline.binary_sha256
            {
                regressions
                    .push("candidate binary is identical to baseline (no code change)".to_string());
            } else if candidate.commit_sha.is_some()
                && baseline.commit_sha.is_some()
                && candidate.commit_sha == baseline.commit_sha
            {
                regressions.push(
                    "candidate commit_sha is identical to baseline (no source change)".to_string(),
                );
            } else if candidate.primary_metric_name != baseline.primary_metric_name
                || candidate.lower_is_better != baseline.lower_is_better
            {
                inconclusive_reasons
                    .push("primary metric schema differs from baseline".to_string());
            } else {
                let gain = min_relative_gain;
                let rel_gain = if baseline.primary_metric_value <= 0.0 {
                    0.0
                } else if candidate.lower_is_better {
                    (baseline.primary_metric_value - candidate.primary_metric_value)
                        / baseline.primary_metric_value
                } else {
                    (candidate.primary_metric_value - baseline.primary_metric_value)
                        / baseline.primary_metric_value
                };
                let improved = crate::ExperimentEngine::meets_gain_requirement(
                    baseline.primary_metric_value,
                    candidate.primary_metric_value,
                    if candidate.lower_is_better {
                        rsi_core::MetricDirection::LowerIsBetter
                    } else {
                        rsi_core::MetricDirection::HigherIsBetter
                    },
                    gain,
                );
                if !improved {
                    regressions.push(format!(
                        "primary metric '{}' showed no required gain ({:.4} vs baseline {:.4}, rel_gain={:.4}, min_rel_gain={:.4})",
                        candidate.primary_metric_name,
                        candidate.primary_metric_value,
                        baseline.primary_metric_value,
                        rel_gain,
                        gain
                    ));
                } else if candidate.primary_metric_name == "handoff_recovery_median_ms"
                    && !baseline.bench_samples_ms.is_empty()
                    && !candidate.bench_samples_ms.is_empty()
                {
                    let (sig, z) = mann_whitney_lower_is_better_significant(
                        &baseline.bench_samples_ms,
                        &candidate.bench_samples_ms,
                    );
                    if !sig {
                        regressions.push(format!(
                            "primary metric gain not statistically significant (Mann-Whitney z={z:.2}, baseline median={:.2}ms IQR={:.2}ms, candidate median={:.2}ms IQR={:.2}ms)",
                            baseline.bench_median_ms,
                            baseline.bench_iqr_ms,
                            candidate.bench_median_ms,
                            candidate.bench_iqr_ms
                        ));
                    }
                }
            }
        }

        let regressions_detected = !regressions.is_empty();
        let verdict = if regressions_detected {
            EvaluationVerdict::Rejected
        } else if !inconclusive_reasons.is_empty() {
            EvaluationVerdict::Inconclusive
        } else {
            EvaluationVerdict::Accepted
        };

        let mut all_reasons = regressions.clone();
        all_reasons.extend(inconclusive_reasons.clone());

        let baseline_id = baseline_release_id.into();
        let candidate_id = candidate_release_id.into();
        let suite = benchmark_suite.into();
        let rationale = if !all_reasons.is_empty() {
            format!(
                "Kernel comparison {baseline_id} -> {candidate_id} ({verdict:?}): {}",
                all_reasons.join("; ")
            )
        } else {
            format!(
                "Kernel comparison {baseline_id} -> {candidate_id} passed: tests={}/{}, {}={:.4} (baseline {:.4})",
                candidate.tests_passed,
                candidate.tests_failed,
                candidate.primary_metric_name,
                candidate.primary_metric_value,
                baseline.primary_metric_value
            )
        };

        let eval = Evaluation {
            id: new_evaluation_id(),
            task_id: task_id.into(),
            work_item_id: work_item_id.into(),
            goal_rev_id: goal_rev_id.into(),
            eval_policy_rev_id: eval_policy_rev_id.into(),
            evaluator_id: evaluator_id.into(),
            producer_agent_id: None,
            kind: EvaluationKind::ReleaseComparison {
                baseline_release_id: baseline_id.clone(),
                candidate_release_id: candidate_id.clone(),
                benchmark_suite: suite.clone(),
                regressions_detected,
            },
            artifact_ids: vec![],
            evidence_ids,
            verdict,
            coverage_scope: format!("release_comparison:{baseline_id}->{candidate_id} ({suite})"),
            limitations: inconclusive_reasons,
            rationale,
            reused_from_eval_id: None,
            created_at: Utc::now(),
        };
        (eval, all_reasons)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_metrics(sha: &str, names: Vec<&str>, samples: Vec<u64>) -> ReleaseBenchmarkMetrics {
        let (med, iqr) = compute_median_and_iqr(&samples);
        ReleaseBenchmarkMetrics {
            build_ok: true,
            build_wall_ms: 10,
            tests_ok: true,
            tests_passed: names.len() as u32,
            tests_failed: 0,
            tests_counted_exact: true,
            tests_wall_ms: 10,
            handoff_recovery_wall_ms: med.round() as u64,
            handoff_assertions_ok: true,
            primary_metric_name: "handoff_recovery_median_ms".to_string(),
            primary_metric_value: med,
            lower_is_better: true,
            benchmark_signature: format!("sig_{sha}"),
            binary_path: format!("/tmp/{sha}"),
            binary_sha256: sha.to_string(),
            passed_test_names: names.into_iter().map(String::from).collect(),
            failed_test_names: vec![],
            bench_samples_ms: samples,
            bench_median_ms: med,
            bench_iqr_ms: iqr,
            bench_step_breakdown_ms: BTreeMap::new(),
            handoff_payload_bytes: 512,
            commit_sha: Some(format!("commit_{sha}")),
            stats_method: "warmup1+median_iqr_mwu_n10".to_string(),
        }
    }

    #[test]
    fn test_name_regression_rejects_deleted_baseline_test_even_when_total_count_increases() {
        let base = sample_metrics("b0", vec!["t1", "t2", "t3"], vec![100; 10]);
        let cand = sample_metrics(
            "b1",
            vec!["t1", "t3", "extra1", "extra2", "extra3"],
            vec![70; 10],
        );
        assert!(cand.tests_passed > base.tests_passed);
        let (eval, regs) = AcceptanceEngine::evaluate_release_comparison_from_metrics(
            "TASK-000",
            "wi1",
            "g1",
            "ep1",
            "eval",
            "V0",
            "B1",
            "suite",
            &base,
            &cand,
            vec!["ev1".into()],
            2.0,
            true,
            0.05,
        );
        assert_eq!(eval.verdict, EvaluationVerdict::Rejected);
        assert!(regs.iter().any(|r| r.contains("t2")));
    }

    #[test]
    fn statistical_gate_rejects_noisy_overlap_and_accepts_separated_n10_gain() {
        let base = sample_metrics(
            "b0",
            vec!["t1", "t2"],
            vec![100, 102, 98, 101, 100, 99, 103, 100, 101, 99],
        );
        // Noisy bimodal samples: median drops ~9% (> 5%), yet half the samples lag baseline -> rejected as insignificant
        let noisy = sample_metrics(
            "b1_noisy",
            vec!["t1", "t2"],
            vec![70, 105, 72, 104, 75, 103, 78, 106, 80, 107],
        );
        let (eval_noisy, regs_noisy) = AcceptanceEngine::evaluate_release_comparison_from_metrics(
            "TASK-000",
            "wi1",
            "g1",
            "ep1",
            "eval",
            "V0",
            "B1",
            "suite",
            &base,
            &noisy,
            vec!["ev1".into()],
            2.0,
            true,
            0.05,
        );
        assert_eq!(eval_noisy.verdict, EvaluationVerdict::Rejected);
        assert!(regs_noisy
            .iter()
            .any(|r| r.contains("statistically significant")));

        // Cleanly separated N=10 gain -> Accepted
        let good = sample_metrics(
            "b1_good",
            vec!["t1", "t2"],
            vec![70, 72, 71, 69, 73, 70, 71, 72, 68, 70],
        );
        let (eval_good, regs_good) = AcceptanceEngine::evaluate_release_comparison_from_metrics(
            "TASK-000",
            "wi1",
            "g1",
            "ep1",
            "eval",
            "V0",
            "B1",
            "suite",
            &base,
            &good,
            vec!["ev1".into()],
            2.0,
            true,
            0.10,
        );
        assert_eq!(eval_good.verdict, EvaluationVerdict::Accepted);
        assert!(regs_good.is_empty());
    }
}
