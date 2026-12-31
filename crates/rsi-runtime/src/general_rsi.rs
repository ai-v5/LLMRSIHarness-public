use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use rsi_core::id::{
    new_artifact_id, new_evaluation_id, new_evidence_id, new_experiment_id, new_onboarding_cost_id,
    new_operation_id, new_proposal_id, new_target_version_id, next_id, sha256_hex,
};
use rsi_core::{
    Artifact, ArtifactKind, ChangeProposal, EnvironmentSnapshot, Evaluation, EvaluationKind,
    EvaluationVerdict, Evidence, EvidenceOrigin, ExecutionOutcome, ExpectedArtifactSpec,
    FrozenParentSnapshot, GoalContractStatus, ImprovementLevel, KnowledgeCategory, LeaseMode,
    ManagedSessionStatus, MetricDirection, MetricSpec, MetricValue, OnboardingCostRecord,
    Operation, OperationState, Principal, PromotionPath, PromotionStage, PromotionTier,
    ProposalStatus, ProxyCalibrationReport, ProxyOutcomeRecord, ResourceBudgetSpec,
    ResourceRequest, ResourceUsage, RsiError, Run, RunStatus, TargetAttemptIssueKind,
    TargetLoopPhase, TargetLoopState, TargetRoundAuditRecord, TargetVersion, TargetVersionState,
    TaskBestPointer, TaskKind, TaskMessage, TaskMessageStatus, TaskOrgState, TaskStatus,
    VerificationStatus, WakeCheckRecord, WakeDecisionKind, WorkItemStatus,
};
use rsi_evaluation::{
    EvaluationIntegrityGuard, ExperimentComparisonSummary, ExperimentEngine, RubricJudgeEngine,
};

use crate::domain_pack::{DomainComparisonOutcome, DomainEvalOutcome, DomainPack};
use crate::git_ops::validate_candidate_paths_default_deny;
use crate::goal_compiler::GoalCompiler;
use crate::{AddWorkItemParams, RuntimeKernel};

#[derive(Debug, Clone)]
pub struct CandidateCycleParams<'a> {
    pub task_id: &'a str,
    pub work_item_id: &'a str,
    pub version_label: String,
    pub artifact_ref: String,
    pub hypothesis: String,
    pub diff_summary: Option<String>,
    pub commit_sha: Option<String>,
    pub eval_dir: &'a Path,
    pub samples: usize,
    pub require_measurable_gain: bool,
    pub min_relative_gain_override: Option<f64>,
    pub num_comparisons_for_correction: usize,
    pub budget_usage: ResourceUsage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateCycleOutcome {
    pub candidate_version: TargetVersion,
    pub experiment: ExperimentRecordAlias,
    pub evaluation: Evaluation,
    pub comparison: ExperimentComparisonSummary,
    pub promoted: bool,
    pub best_pointer: TaskBestPointer,
}

#[derive(Debug, Clone)]
pub struct UnifiedCandidateDecisionRequest<'a> {
    pub task_id: &'a str,
    pub work_item_id: &'a str,
    pub goal_contract_id: Option<&'a str>,
    pub frozen_parent: Option<FrozenParentSnapshot>,
    pub changed_rel_paths: Option<&'a [String]>,
    pub version_label: String,
    pub artifact_ref: String,
    pub hypothesis: String,
    pub diff_summary: Option<String>,
    pub commit_sha: Option<String>,
    pub eval_dir: &'a Path,
    pub samples: usize,
    pub require_measurable_gain: bool,
    pub min_relative_gain_override: Option<f64>,
    pub num_comparisons_for_correction: usize,
    pub reject_if_gain_gt: Option<f64>,
    pub allow_offline_retest: bool,
    pub allow_auto_promote: bool,
    pub enforce_writable_allowlist: bool,
    pub trial_executed: bool,
    pub budget_usage: ResourceUsage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedCandidateDecisionOutcome {
    pub candidate_version: TargetVersion,
    pub experiment: ExperimentRecordAlias,
    pub evaluation: Evaluation,
    pub comparison: ExperimentComparisonSummary,
    pub promotion_stage: PromotionStage,
    pub promoted: bool,
    pub awaits_owner_activation: bool,
    pub stale_parent_detected: bool,
    pub retest_triggered: bool,
    pub gain_bucket: String,
    pub best_pointer: TaskBestPointer,
}

pub type ExperimentRecordAlias = rsi_core::ExperimentRecord;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L2StrategySpec {
    pub name: String,
    pub holdout_task_scores: Vec<f64>,
    pub holdout_tasks_passed: bool,
    pub budget_usage: ResourceUsage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L2StrategyComparisonReport {
    pub baseline_strategy: String,
    pub candidate_strategy: String,
    pub equal_budget_cap_satisfied: bool,
    pub baseline_median: f64,
    pub candidate_median: f64,
    pub relative_gain: f64,
    pub z_score: f64,
    pub p_value: f64,
    pub effective_alpha: f64,
    pub winner: String,
    pub adopt_candidate_strategy: bool,
    pub rationale: String,
    pub evaluation_id: String,
}

#[derive(Debug, Clone)]
pub struct AutonomousTargetLoopConfig {
    pub task_id: String,
    pub goal_contract_id: String,
    pub role_id: String,
    pub assigned_agent_id: Option<String>,
    pub candidate_rel_path: String,
    pub workspace_root: PathBuf,
    pub eval_dir: PathBuf,
    pub bench_samples: usize,
    pub require_measurable_gain: bool,
    pub min_relative_gain_override: Option<f64>,
    pub expected_artifact_name: String,
    pub expected_artifact_kind: ArtifactKind,
    pub max_generations: u32,
    pub max_steps: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutonomousTargetStepReport {
    pub work_item_id: String,
    pub generation_before: u32,
    pub generation_after: u32,
    pub promoted: bool,
    pub awaiting_owner_approval: bool,
    pub evaluation_id: Option<String>,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutonomousTargetLoopReport {
    pub steps_executed: usize,
    pub promotions: u32,
    pub stop_reason: String,
    pub final_best_pointer: TaskBestPointer,
    pub step_reports: Vec<AutonomousTargetStepReport>,
}

#[derive(Debug, Clone)]
pub struct InfiniteTargetLoopConfig {
    pub stage: AutonomousTargetLoopConfig,
    pub rest_duration: std::time::Duration,
    pub generations_per_stage: u32,
    pub total_max_generations: Option<u32>,
    pub max_cycles: Option<u32>,
    pub stop_file: Option<PathBuf>,
    pub sleep_poll_interval: std::time::Duration,
    pub wait_for_changes: bool,
    pub sync_active_best_to: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfiniteWakeTickOutcome {
    pub decision: WakeDecisionKind,
    pub reason: String,
    pub next_wake_at: Option<chrono::DateTime<Utc>>,
    pub stage_executed: bool,
    pub steps_executed: usize,
    pub promotions: u32,
    pub rest_incremented: bool,
    pub stop_immediately: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfiniteTargetLoopReport {
    pub cycles_completed: u32,
    pub rest_cycles: u32,
    pub total_steps_executed: usize,
    pub total_promotions: u32,
    pub stop_reason: String,
    pub final_best_pointer: TaskBestPointer,
    pub wake_history: Vec<WakeCheckRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardingTrendReport {
    pub early_count: usize,
    pub late_count: usize,
    pub early_median_cost: f64,
    pub late_median_cost: f64,
    pub significant_reduction: bool,
    pub p_value: f64,
    pub z_score: f64,
}

pub struct GeneralRsiEngine {
    kernel: RuntimeKernel,
}

impl GeneralRsiEngine {
    pub fn new(kernel: RuntimeKernel) -> Self {
        Self { kernel }
    }

    pub fn kernel(&self) -> &RuntimeKernel {
        &self.kernel
    }

    fn seal_artifact_if_file(
        &self,
        artifact_ref: &str,
    ) -> Result<(String, Option<String>), RsiError> {
        let path = Path::new(artifact_ref);
        if path.is_file() {
            let bytes = std::fs::read(path).map_err(|e| {
                RsiError::StorageError(format!("read target artifact '{}': {e}", path.display()))
            })?;
            let digest = sha256_hex(&bytes);
            let wr = self.kernel.blobs.write_blob(&bytes)?;
            return Ok((digest, Some(wr.rel_path)));
        }
        Ok((sha256_hex(artifact_ref.as_bytes()), None))
    }

    fn verify_version_artifact_integrity(&self, ver: &TargetVersion) -> Result<(), RsiError> {
        if let Some(rel) = ver.metadata.get("sealed_blob_rel_path") {
            if !self.kernel.blobs.verify_blob(rel, &ver.content_sha256) {
                return Err(RsiError::IntegrityViolation(format!(
                    "sealed blob '{}' for TargetVersion '{}' is missing or corrupted",
                    rel, ver.id
                )));
            }
            let path = Path::new(&ver.artifact_ref);
            if !path.is_file() {
                return Err(RsiError::IntegrityViolation(format!(
                    "TargetVersion '{}' artifact file '{}' is missing",
                    ver.id, ver.artifact_ref
                )));
            }
            let bytes = std::fs::read(path).map_err(|e| {
                RsiError::IntegrityViolation(format!(
                    "read TargetVersion '{}' artifact '{}': {e}",
                    ver.id, ver.artifact_ref
                ))
            })?;
            let actual = sha256_hex(&bytes);
            if actual != ver.content_sha256 {
                return Err(RsiError::IntegrityViolation(format!(
                    "TargetVersion '{}' artifact '{}' modified on disk: expected {}, got {actual}",
                    ver.id, ver.artifact_ref, ver.content_sha256
                )));
            }
        } else if Path::new(&ver.artifact_ref).is_file() {
            EvaluationIntegrityGuard::verify_artifact_digest(
                Path::new(&ver.artifact_ref),
                &ver.content_sha256,
            )?;
        }
        Ok(())
    }

    fn outcome_to_measurement(
        version: &TargetVersion,
        outcome: &DomainEvalOutcome,
        usage: &ResourceUsage,
    ) -> ExperimentComparisonInput {
        let (med, iqr) = ExperimentEngine::compute_median_and_iqr_f64(&outcome.primary_samples);
        let passed_checks: Vec<String> = outcome
            .constraint_details
            .iter()
            .filter_map(|(k, &ok)| if ok { Some(k.clone()) } else { None })
            .collect();
        let failed_checks: Vec<String> = outcome
            .constraint_details
            .iter()
            .filter_map(|(k, &ok)| if !ok { Some(k.clone()) } else { None })
            .collect();

        ExperimentComparisonInput(rsi_evaluation::ExperimentMeasurement {
            version_id: version.id.clone(),
            content_sha256: version.content_sha256.clone(),
            input_manifest_sha256: Some(outcome.manifest_sha256.clone()),
            build_ok: true,
            correctness_ok: outcome.constraints_passed,
            holdout_ok: outcome.holdout_passed,
            passed_checks,
            failed_checks,
            primary_samples: outcome.primary_samples.clone(),
            primary_median: med,
            primary_iqr: iqr,
            per_case_medians: BTreeMap::from([(outcome.primary_metric_name.clone(), med)]),
            constraint_values: outcome.secondary_metrics.clone(),
            stats_method: format!("mann-whitney-u:{}", outcome.execution_mode),
            environment: EnvironmentSnapshot {
                os: std::env::consts::OS.to_string(),
                runtime_release_id: version.runtime_release_id.clone(),
                provider_id: version.domain_pack_id.clone(),
                provider_version: Some(outcome.execution_mode.clone()),
                model_version: None,
                workspace_ref: Some(version.artifact_ref.clone()),
                extra: BTreeMap::from([(
                    "evaluator_sha256".to_string(),
                    outcome.evaluator_sha256.clone(),
                )]),
            },
            usage: usage.clone(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn init_baseline(
        &self,
        task_id: &str,
        domain: &dyn DomainPack,
        version_label: impl Into<String>,
        artifact_ref: impl Into<String>,
        commit_sha: Option<String>,
        eval_dir: &Path,
        samples: usize,
    ) -> Result<(TargetVersion, TaskBestPointer), RsiError> {
        let task = self.kernel.store.get_task(task_id)?;
        let active_rel = self.kernel.upgrade.active_release()?;
        let art_ref_str = artifact_ref.into();
        let (digest, sealed_rel) = self.seal_artifact_if_file(&art_ref_str)?;
        let now = Utc::now();
        let mut metadata = BTreeMap::new();
        if let Some(sha) = commit_sha {
            metadata.insert("commit_sha".to_string(), sha);
        }
        if let Some(rel) = sealed_rel {
            metadata.insert("sealed_blob_rel_path".to_string(), rel);
        }

        let mut baseline = TargetVersion {
            id: new_target_version_id(),
            task_id: task_id.to_string(),
            domain_pack_id: domain.domain_id().to_string(),
            goal_rev_id: task.current_goal_rev_id.clone(),
            harness_rev_id: task.current_harness_rev_id.clone(),
            eval_policy_rev_id: "evalpol_default_v1".to_string(),
            version_label: version_label.into(),
            parent_version_id: None,
            proposal_id: None,
            state: TargetVersionState::ActiveBest,
            artifact_ref: art_ref_str,
            content_sha256: digest.clone(),
            input_manifest_sha256: Some(domain.manifest_digest()),
            diff_summary: Some("initial baseline".to_string()),
            runtime_release_id: active_rel.id.clone(),
            comparison_eval_id: None,
            metadata,
            decision_reason: Some("baseline initialized".to_string()),
            created_at: now,
            updated_at: now,
        };

        let outcome = domain.evaluate_version(&baseline, eval_dir, samples)?;
        if !(outcome.constraints_passed && outcome.holdout_passed) {
            return Err(RsiError::AcceptanceRejected(format!(
                "baseline version '{}' failed domain constraints or holdout: {}",
                baseline.version_label, outcome.summary
            )));
        }
        let (med, _) = ExperimentEngine::compute_median_and_iqr_f64(&outcome.primary_samples);
        let metric_spec = domain.primary_metric();

        let wr = self.kernel.blobs.write_blob(&outcome.raw_log)?;
        let eval_id = new_evaluation_id();
        baseline.comparison_eval_id = Some(eval_id.clone());

        let ptr = TaskBestPointer {
            task_id: task_id.to_string(),
            domain_pack_id: domain.domain_id().to_string(),
            goal_rev_id: task.current_goal_rev_id.clone(),
            eval_policy_rev_id: baseline.eval_policy_rev_id.clone(),
            initial_version_id: baseline.id.clone(),
            active_best_version_id: baseline.id.clone(),
            active_best_sha256: digest,
            previous_stable_version_id: None,
            generation: 0,
            confirmed_gain_generations: 0,
            version: 1,
            updated_at: now,
        };

        self.kernel.store.init_task_best_pointer(&baseline, &ptr)?;

        let rec = rsi_core::ExperimentRecord {
            id: new_experiment_id(),
            task_id: task_id.to_string(),
            domain_pack_id: domain.domain_id().to_string(),
            goal_rev_id: task.current_goal_rev_id.clone(),
            harness_rev_id: task.current_harness_rev_id.clone(),
            eval_policy_rev_id: baseline.eval_policy_rev_id.clone(),
            parent_version_id: baseline.id.clone(),
            candidate_version_id: baseline.id.clone(),
            hypothesis: "Establish domain baseline measurement".to_string(),
            diff_summary: baseline.diff_summary.clone(),
            primary_metric_name: metric_spec.primary_metric_name,
            unit: metric_spec.unit,
            direction: metric_spec.direction,
            baseline_median: med,
            candidate_median: med,
            relative_gain: 0.0,
            z_score: 0.0,
            p_value: 1.0,
            comparisons_adjusted: 1,
            hard_constraints_passed: outcome.constraints_passed,
            holdout_passed: outcome.holdout_passed,
            verdict: EvaluationVerdict::Accepted,
            gain_confirmed: false,
            evaluation_id: eval_id.clone(),
            evidence_ids: vec![],
            budget_usage: ResourceUsage::default(),
            environment: EnvironmentSnapshot {
                os: std::env::consts::OS.to_string(),
                runtime_release_id: active_rel.id,
                provider_id: domain.domain_id().to_string(),
                provider_version: Some(outcome.execution_mode),
                model_version: None,
                workspace_ref: Some(baseline.artifact_ref.clone()),
                extra: BTreeMap::from([("blob_rel_path".to_string(), wr.rel_path)]),
            },
            failure_reason: None,
            created_at: now,
        };
        self.kernel.store.insert_experiment_record(&rec)?;

        let _ = self.kernel.knowledge.add_entry(
            format!(
                "Baseline '{}' initialized ({} = {:.3})",
                baseline.version_label, rec.primary_metric_name, med
            ),
            KnowledgeCategory::Experience,
            outcome.summary,
            task_id.to_string(),
            "general-rsi-engine",
            vec![],
            domain.domain_id(),
            VerificationStatus::Verified,
            9_000,
            task.access_scope,
        );

        Ok((baseline, ptr))
    }

    pub fn rebaseline_for_goal_revision(
        &self,
        task_id: &str,
        domain: &dyn DomainPack,
        eval_dir: &Path,
        samples: usize,
    ) -> Result<TaskBestPointer, RsiError> {
        let task = self.kernel.store.get_task(task_id)?;
        let mut ptr = self
            .kernel
            .store
            .get_task_best_pointer(task_id)?
            .ok_or_else(|| RsiError::NotFound {
                entity: "TaskBestPointer",
                id: task_id.to_string(),
            })?;
        let active_best = self
            .kernel
            .store
            .get_target_version(&ptr.active_best_version_id)?;
        self.verify_version_artifact_integrity(&active_best)?;

        let outcome = domain.evaluate_version(&active_best, eval_dir, samples)?;
        if !(outcome.constraints_passed && outcome.holdout_passed) {
            return Err(RsiError::AcceptanceRejected(format!(
                "current best '{}' failed validation under updated goal '{}': {}",
                active_best.id, task.current_goal_rev_id, outcome.summary
            )));
        }

        let new_baseline = TargetVersion {
            id: new_target_version_id(),
            task_id: task_id.to_string(),
            domain_pack_id: domain.domain_id().to_string(),
            goal_rev_id: task.current_goal_rev_id.clone(),
            harness_rev_id: task.current_harness_rev_id.clone(),
            eval_policy_rev_id: ptr.eval_policy_rev_id.clone(),
            version_label: format!("{}-rebaseline", active_best.version_label),
            parent_version_id: Some(active_best.id.clone()),
            proposal_id: None,
            state: TargetVersionState::ActiveBest,
            artifact_ref: active_best.artifact_ref.clone(),
            content_sha256: active_best.content_sha256.clone(),
            input_manifest_sha256: Some(outcome.manifest_sha256.clone()),
            diff_summary: Some(format!("rebaselined for goal {}", task.current_goal_rev_id)),
            runtime_release_id: active_best.runtime_release_id.clone(),
            comparison_eval_id: None,
            metadata: active_best.metadata.clone(),
            decision_reason: Some("rebaselined on goal revision".to_string()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        ptr = self.kernel.store.atomic_rebaseline_target_version(
            &ptr.active_best_version_id,
            ptr.version,
            &new_baseline,
            &task.current_goal_rev_id,
        )?;

        let (med, _) = ExperimentEngine::compute_median_and_iqr_f64(&outcome.primary_samples);
        let spec = domain.primary_metric();
        let rec = rsi_core::ExperimentRecord {
            id: new_experiment_id(),
            task_id: task_id.to_string(),
            domain_pack_id: domain.domain_id().to_string(),
            goal_rev_id: task.current_goal_rev_id,
            harness_rev_id: task.current_harness_rev_id,
            eval_policy_rev_id: ptr.eval_policy_rev_id.clone(),
            parent_version_id: active_best.id,
            candidate_version_id: new_baseline.id,
            hypothesis: "Rebaseline active best after GoalRevision change".to_string(),
            diff_summary: new_baseline.diff_summary.clone(),
            primary_metric_name: spec.primary_metric_name,
            unit: spec.unit,
            direction: spec.direction,
            baseline_median: med,
            candidate_median: med,
            relative_gain: 0.0,
            z_score: 0.0,
            p_value: 1.0,
            comparisons_adjusted: 1,
            hard_constraints_passed: outcome.constraints_passed,
            holdout_passed: outcome.holdout_passed,
            verdict: EvaluationVerdict::Accepted,
            gain_confirmed: false,
            evaluation_id: new_evaluation_id(),
            evidence_ids: vec![],
            budget_usage: ResourceUsage::default(),
            environment: EnvironmentSnapshot {
                os: std::env::consts::OS.to_string(),
                runtime_release_id: new_baseline.runtime_release_id,
                provider_id: domain.domain_id().to_string(),
                provider_version: Some(outcome.execution_mode),
                model_version: None,
                workspace_ref: Some(new_baseline.artifact_ref),
                extra: BTreeMap::new(),
            },
            failure_reason: None,
            created_at: Utc::now(),
        };
        self.kernel.store.insert_experiment_record(&rec)?;
        Ok(ptr)
    }

    pub fn run_candidate_cycle(
        &self,
        domain: &dyn DomainPack,
        params: CandidateCycleParams<'_>,
    ) -> Result<CandidateCycleOutcome, RsiError> {
        self.run_candidate_cycle_with_promotion(domain, params, true)
    }

    fn combine_usage_with_eval_ms(base: &ResourceUsage, eval_wall_ms: u64) -> ResourceUsage {
        let wall_ms = match base.wall_ms {
            MetricValue::Measured(w) => MetricValue::Measured(w.saturating_add(eval_wall_ms)),
            MetricValue::Unknown => MetricValue::Measured(eval_wall_ms.max(1)),
        };
        ResourceUsage {
            tokens: base.tokens,
            cost_usd_micros: base.cost_usd_micros,
            wall_ms,
            gpu_ms: base.gpu_ms,
            external_requests: base.external_requests,
        }
    }

    fn verify_contract_alignment(
        &self,
        contract: &rsi_core::GoalContract,
        domain: &dyn DomainPack,
    ) -> Result<(), RsiError> {
        if contract.status != GoalContractStatus::Frozen {
            return Err(RsiError::InvalidStateTransition {
                entity: "GoalContract",
                id: contract.id.clone(),
                from: format!("{:?}", contract.status),
                to: "Frozen".to_string(),
            });
        }
        let expected_digest = GoalCompiler::compute_contract_digest(contract);
        if contract.contract_sha256 != expected_digest {
            return Err(RsiError::IntegrityViolation(format!(
                "GoalContract '{}' digest mismatch",
                contract.id
            )));
        }
        let sig = contract
            .owner_signature
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                RsiError::IntegrityViolation(format!(
                    "GoalContract '{}' missing Owner HMAC signature",
                    contract.id
                ))
            })?;
        self.kernel.vault.verify_owner_record(
            "goal-contract",
            &format!("{}:{}", contract.id, contract.contract_sha256),
            sig,
        )?;

        if let Some(ref pid) = contract.pack_id {
            let bound = self.kernel.store.get_pack_manifest(pid)?;
            if !bound.frozen {
                return Err(RsiError::IntegrityViolation(format!(
                    "GoalContract '{}' bound PackManifest '{}' is not frozen",
                    contract.id, pid
                )));
            }
            if bound.domain_id != domain.domain_id() {
                return Err(RsiError::InvalidInput(format!(
                    "GoalContract '{}' bound domain '{}' != active DomainPack '{}'",
                    contract.id,
                    bound.domain_id,
                    domain.domain_id()
                )));
            }
            if bound.metric_spec.direction != contract.metric_spec.direction {
                return Err(RsiError::InvalidInput(format!(
                    "GoalContract '{}' direction {:?} != PackManifest direction {:?}",
                    contract.id, contract.metric_spec.direction, bound.metric_spec.direction
                )));
            }
            if let Some(ref hid) = contract.holdout_id {
                if bound.holdout_id.as_deref() != Some(hid.as_str()) {
                    return Err(RsiError::IntegrityViolation(format!(
                        "GoalContract '{}' holdout_id '{hid}' != bound PackManifest holdout {:?}",
                        contract.id, bound.holdout_id
                    )));
                }
                if let Some(expected_rev) = contract.holdout_rev {
                    let effective_rev = match bound.holdout_rev {
                        Some(br) => br,
                        None => self.kernel.vault.get_entry_meta(hid, None)?.rev,
                    };
                    if effective_rev != expected_rev {
                        return Err(RsiError::IntegrityViolation(format!(
                            "GoalContract '{}' holdout_rev {} != effective bound PackManifest holdout_rev {}",
                            contract.id, expected_rev, effective_rev
                        )));
                    }
                }
            }
        }
        let dom_metric = domain.primary_metric();
        if dom_metric.direction != contract.metric_spec.direction {
            return Err(RsiError::InvalidInput(format!(
                "DomainPack '{}' metric direction {:?} != GoalContract direction {:?}",
                domain.domain_id(),
                dom_metric.direction,
                contract.metric_spec.direction
            )));
        }
        if !contract.metric_spec.primary_metric_name.trim().is_empty()
            && !contract
                .metric_spec
                .primary_metric_name
                .eq_ignore_ascii_case("unspecified")
            && dom_metric.primary_metric_name != contract.metric_spec.primary_metric_name
        {
            return Err(RsiError::InvalidInput(format!(
                "DomainPack '{}' metric '{}' != GoalContract metric '{}'",
                domain.domain_id(),
                dom_metric.primary_metric_name,
                contract.metric_spec.primary_metric_name
            )));
        }
        if !contract.metric_spec.unit.trim().is_empty()
            && dom_metric.unit != contract.metric_spec.unit
        {
            return Err(RsiError::InvalidInput(format!(
                "DomainPack '{}' unit '{}' != GoalContract unit '{}'",
                domain.domain_id(),
                dom_metric.unit,
                contract.metric_spec.unit
            )));
        }
        Ok(())
    }

    pub fn decide_and_apply_candidate(
        &self,
        domain: &dyn DomainPack,
        req: UnifiedCandidateDecisionRequest<'_>,
    ) -> Result<UnifiedCandidateDecisionOutcome, RsiError> {
        let task = self.kernel.store.get_task(req.task_id)?;
        if matches!(
            task.status,
            TaskStatus::Draft | TaskStatus::Paused | TaskStatus::Cancelled | TaskStatus::Archived
        ) {
            return Err(RsiError::InvalidStateTransition {
                entity: "Task",
                id: task.id,
                from: format!("{:?}", task.status),
                to: "EvaluateCandidate".to_string(),
            });
        }

        let contract_opt = match req.goal_contract_id {
            Some(cid) => {
                let c = self.kernel.store.get_goal_contract(cid)?;
                if c.task_id != req.task_id {
                    return Err(RsiError::InvalidInput(format!(
                        "GoalContract '{}' belongs to task '{}', not '{}'",
                        c.id, c.task_id, req.task_id
                    )));
                }
                self.verify_contract_alignment(&c, domain)?;
                if let Some(paths) = req.changed_rel_paths {
                    if req.enforce_writable_allowlist || !c.writable_paths.is_empty() {
                        validate_candidate_paths_default_deny(paths, &c.writable_paths)?;
                    }
                }
                Some(c)
            }
            None => None,
        };

        let pending_ops = self.kernel.store.list_operations(Some(req.task_id))?;
        if pending_ops.iter().any(|op| {
            matches!(
                op.state,
                OperationState::Dispatching
                    | OperationState::Acknowledged
                    | OperationState::Running
                    | OperationState::Unknown
                    | OperationState::Unresolved
            )
        }) {
            return Err(RsiError::OneShotResendBlocked {
                op_id: req.task_id.to_string(),
                idempotency_key: req.task_id.to_string(),
                reason: "unresolved/in-flight operation blocks candidate evaluation and promotion"
                    .to_string(),
            });
        }

        let ptr = self
            .kernel
            .store
            .get_task_best_pointer(req.task_id)?
            .ok_or_else(|| RsiError::NotFound {
                entity: "TaskBestPointer",
                id: req.task_id.to_string(),
            })?;

        if task.current_goal_rev_id != ptr.goal_rev_id {
            return Err(RsiError::IntegrityViolation(format!(
                "stale baseline pointer for task '{}': pointer goal_rev_id='{}' != active task goal_rev_id='{}'; rebaseline_for_goal_revision required",
                req.task_id, ptr.goal_rev_id, task.current_goal_rev_id
            )));
        }

        let snap = match req.frozen_parent {
            Some(mut s) => {
                if s.goal_rev_id != task.current_goal_rev_id {
                    return Err(RsiError::IntegrityViolation(format!(
                        "frozen parent snapshot goal_rev_id='{}' != active task goal_rev_id='{}'",
                        s.goal_rev_id, task.current_goal_rev_id
                    )));
                }
                if s.harness_rev_id != task.current_harness_rev_id {
                    return Err(RsiError::IntegrityViolation(format!(
                        "frozen parent snapshot harness_rev_id='{}' != active task harness_rev_id='{}'",
                        s.harness_rev_id, task.current_harness_rev_id
                    )));
                }
                if s.eval_policy_rev_id.is_empty() {
                    s.eval_policy_rev_id = ptr.eval_policy_rev_id.clone();
                }
                if s.contract_id.is_none() {
                    if let Some(ref c) = contract_opt {
                        s.contract_id = Some(c.id.clone());
                        s.contract_sha256 = Some(c.contract_sha256.clone());
                    }
                }
                s
            }
            None => FrozenParentSnapshot {
                parent_version_id: ptr.active_best_version_id.clone(),
                expected_ptr_version: ptr.version,
                goal_rev_id: task.current_goal_rev_id.clone(),
                harness_rev_id: task.current_harness_rev_id.clone(),
                pack_manifest_sha256: domain.manifest_digest(),
                eval_policy_rev_id: ptr.eval_policy_rev_id.clone(),
                contract_id: contract_opt.as_ref().map(|c| c.id.clone()),
                contract_sha256: contract_opt.as_ref().map(|c| c.contract_sha256.clone()),
            },
        };

        let tcfg = self.kernel.get_task_autonomous_config(req.task_id)?;
        if let Some(ref cfg_ref) = tcfg {
            if !cfg_ref.domain_pack_id.is_empty() && cfg_ref.domain_pack_id != domain.domain_id() {
                return Err(RsiError::InvalidInput(format!(
                    "domain mismatch for task '{}': configured '{}', ran '{}'",
                    req.task_id,
                    cfg_ref.domain_pack_id,
                    domain.domain_id()
                )));
            }
        }
        let effective_require_gain =
            req.require_measurable_gain || tcfg.as_ref().is_some_and(|c| c.require_measurable_gain);
        let tcfg_allows_auto = tcfg.as_ref().is_none_or(|c| c.allow_auto_adopt_target);
        let contract_allows_auto = contract_opt.as_ref().is_none_or(|c| {
            c.promotion_path == PromotionPath::AutoIfVerifiedGain
                && matches!(
                    c.promotion_tier,
                    PromotionTier::T0Offline | PromotionTier::T1Costed
                )
        });
        let want_auto_promote = req.allow_auto_promote && tcfg_allows_auto && contract_allows_auto;

        let parent_ver = self
            .kernel
            .store
            .get_target_version(&snap.parent_version_id)?;
        self.verify_version_artifact_integrity(&parent_ver)?;

        let active_rel = self.kernel.upgrade.active_release()?;
        let (cand_digest, cand_sealed_rel) = self.seal_artifact_if_file(&req.artifact_ref)?;
        let prop_id = new_proposal_id();
        let now = Utc::now();

        let mut proposal = ChangeProposal {
            id: prop_id.clone(),
            task_id: req.task_id.to_string(),
            level: ImprovementLevel::L1Solution,
            target: format!("{}:{}", domain.domain_id(), req.version_label),
            hypothesis: req.hypothesis.clone(),
            expected_benefit: format!(
                "Improve {} ({:?})",
                domain.primary_metric().primary_metric_name,
                domain.primary_metric().direction
            ),
            cost_estimate: "bounded_experiment_cycle".to_string(),
            verification_plan: format!(
                "DomainPack '{}' statistical A/B + holdout + constraints",
                domain.domain_id()
            ),
            activation_plan: if want_auto_promote {
                "CAS TaskBestPointer promote".to_string()
            } else {
                "Hold evaluated candidate for Owner activation".to_string()
            },
            rollback_plan: format!("CAS rollback to {}", parent_ver.id),
            candidate_release_id: None,
            status: ProposalStatus::Draft,
            decision_reason: None,
            created_at: now,
            updated_at: now,
        };

        let mut metadata = BTreeMap::new();
        if let Some(ref sha) = req.commit_sha {
            metadata.insert("commit_sha".to_string(), sha.clone());
        }
        if let Some(ref rel) = cand_sealed_rel {
            metadata.insert("sealed_blob_rel_path".to_string(), rel.clone());
        }
        let mut candidate = TargetVersion {
            id: new_target_version_id(),
            task_id: req.task_id.to_string(),
            domain_pack_id: domain.domain_id().to_string(),
            goal_rev_id: snap.goal_rev_id.clone(),
            harness_rev_id: snap.harness_rev_id.clone(),
            eval_policy_rev_id: ptr.eval_policy_rev_id.clone(),
            version_label: req.version_label,
            parent_version_id: Some(parent_ver.id.clone()),
            proposal_id: Some(prop_id),
            state: TargetVersionState::Candidate,
            artifact_ref: req.artifact_ref,
            content_sha256: cand_digest.clone(),
            input_manifest_sha256: Some(snap.pack_manifest_sha256.clone()),
            diff_summary: req.diff_summary.clone(),
            runtime_release_id: active_rel.id.clone(),
            comparison_eval_id: None,
            metadata,
            decision_reason: None,
            created_at: now,
            updated_at: now,
        };

        let effective_samples = contract_opt
            .as_ref()
            .map(|c| req.samples.max(c.metric_spec.min_samples))
            .unwrap_or(req.samples);

        let eval_started = Instant::now();
        let DomainComparisonOutcome {
            baseline: base_out,
            candidate: mut cand_out,
            mut interleaved_abba,
        } = domain.compare_versions(&parent_ver, &candidate, req.eval_dir, effective_samples)?;

        if base_out.evaluator_sha256 != cand_out.evaluator_sha256 {
            return Err(RsiError::IntegrityViolation(format!(
                "evaluator SHA-256 mismatch between baseline ({}) and candidate ({})",
                base_out.evaluator_sha256, cand_out.evaluator_sha256
            )));
        }
        let expected_manifest = domain.manifest_digest();
        EvaluationIntegrityGuard::verify_manifest_match(
            Some(&base_out.manifest_sha256),
            Some(&expected_manifest),
        )?;
        EvaluationIntegrityGuard::verify_manifest_match(
            Some(&cand_out.manifest_sha256),
            Some(&expected_manifest),
        )?;
        if Path::new(&candidate.artifact_ref).is_file() {
            EvaluationIntegrityGuard::verify_artifact_digest(
                Path::new(&candidate.artifact_ref),
                &cand_digest,
            )?;
        }

        let record_eval_evidence = |suffix: &str,
                                    out: &crate::DomainEvalOutcome,
                                    is_abba: bool|
         -> Result<String, RsiError> {
            let wr = self.kernel.blobs.write_blob(&out.raw_log)?;
            let art = Artifact {
                id: new_artifact_id(),
                task_id: req.task_id.to_string(),
                work_item_id: req.work_item_id.to_string(),
                run_id: format!("run_exp_{}", candidate.id),
                goal_rev_id: snap.goal_rev_id.clone(),
                name: format!("{}-{suffix}.json", candidate.version_label),
                kind: ArtifactKind::Report,
                version: candidate.version_label.clone(),
                blob_rel_path: wr.rel_path.clone(),
                sha256: wr.sha256.clone(),
                size_bytes: wr.size_bytes,
                access_scope: task.access_scope.clone(),
                created_at: Utc::now(),
            };
            self.kernel.store.insert_artifact(&art)?;
            let ev = Evidence {
                id: new_evidence_id(),
                task_id: req.task_id.to_string(),
                work_item_id: req.work_item_id.to_string(),
                goal_rev_id: snap.goal_rev_id.clone(),
                criterion_id: None,
                run_id: None,
                artifact_id: Some(art.id.clone()),
                tested_artifact_version: Some(candidate.version_label.clone()),
                origin: EvidenceOrigin::Observed,
                outcome: if out.constraints_passed && out.holdout_passed {
                    ExecutionOutcome::Passed
                } else {
                    ExecutionOutcome::Failed
                },
                verification: VerificationStatus::Verified,
                summary: out.summary.clone(),
                input_digest: sha256_hex(expected_manifest.as_bytes()),
                environment: EnvironmentSnapshot {
                    os: std::env::consts::OS.to_string(),
                    runtime_release_id: active_rel.id.clone(),
                    provider_id: domain.domain_id().to_string(),
                    provider_version: Some(out.execution_mode.clone()),
                    model_version: None,
                    workspace_ref: Some(candidate.artifact_ref.clone()),
                    extra: BTreeMap::from([
                        ("interleaved_abba".to_string(), is_abba.to_string()),
                        ("evaluator_sha256".to_string(), out.evaluator_sha256.clone()),
                    ]),
                },
                blob_rel_path: Some(wr.rel_path),
                sha256: Some(wr.sha256),
                receipt_ref: None,
                created_at: Utc::now(),
            };
            self.kernel.store.insert_evidence(&ev)?;
            Ok(ev.id)
        };

        let mut evidence_ids = vec![record_eval_evidence("eval", &cand_out, interleaved_abba)?];

        let mut metric_spec = domain.primary_metric();
        if let Some(ref c) = contract_opt {
            metric_spec.min_relative_gain = metric_spec
                .min_relative_gain
                .max(c.metric_spec.min_relative_gain);
            metric_spec.alpha = metric_spec.alpha.min(c.metric_spec.alpha);
            metric_spec.min_samples = metric_spec.min_samples.max(c.metric_spec.min_samples);
        }
        if let Some(ov) = req.min_relative_gain_override {
            let floor = contract_opt
                .as_ref()
                .map(|c| c.metric_spec.min_relative_gain)
                .unwrap_or(0.0);
            metric_spec.min_relative_gain = metric_spec
                .min_relative_gain
                .max(ov.clamp(0.0, 1.0))
                .max(floor);
        }

        let mut base_meas =
            Self::outcome_to_measurement(&parent_ver, &base_out, &ResourceUsage::default());
        let prelim_usage = Self::combine_usage_with_eval_ms(
            &req.budget_usage,
            (eval_started.elapsed().as_millis() as u64).max(1),
        );
        let mut cand_meas = Self::outcome_to_measurement(&candidate, &cand_out, &prelim_usage);

        let (mut evaluation, mut cmp_summary) = ExperimentEngine::evaluate_target_comparison(
            req.task_id,
            req.work_item_id,
            &snap.goal_rev_id,
            &ptr.eval_policy_rev_id,
            domain.domain_id(),
            domain.domain_id(),
            format!("{}:{}", domain.domain_id(), domain.target_type()),
            &metric_spec,
            &base_meas.0,
            &cand_meas.0,
            evidence_ids.clone(),
            effective_require_gain,
            req.num_comparisons_for_correction,
        );

        let gain_cap = match (
            req.reject_if_gain_gt,
            contract_opt.as_ref().and_then(|c| c.reject_if_gain_gt),
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let ext_dispatch = self
            .kernel
            .store
            .get_harness_revision(&task.current_harness_rev_id)
            .map(|h| h.capabilities.allow_external_dispatch)
            .unwrap_or(true);
        let allow_retest = req.allow_offline_retest
            && !matches!(
                contract_opt.as_ref().map(|c| c.promotion_tier),
                Some(PromotionTier::T3RealWorld)
            )
            && !(task.kind == TaskKind::OneShot && ext_dispatch);
        let mut retest_triggered = false;
        let mut anomaly_rejected = false;
        let mut first_pass_note: Option<String> = None;
        // An unavailable measurement cannot trigger a gain-based offline replay.
        let measured_pair =
            !base_out.primary_samples.is_empty() && !cand_out.primary_samples.is_empty();
        if let Some(cap) = gain_cap.filter(|_| measured_pair) {
            if cmp_summary.outside_relative_cap(cap) {
                retest_triggered = true;
                first_pass_note = Some(format!(
                    "first_pass(base={:.4}, cand={:.4}, gain={:.4} outside or undefined for cap={cap:.4})",
                    cmp_summary.baseline_median,
                    cmp_summary.candidate_median,
                    cmp_summary.relative_gain
                ));
                if allow_retest {
                    let retest_cmp = domain.compare_versions(
                        &parent_ver,
                        &candidate,
                        req.eval_dir,
                        effective_samples,
                    )?;
                    cand_out = retest_cmp.candidate;
                    interleaved_abba = retest_cmp.interleaved_abba;
                    evidence_ids.push(record_eval_evidence(
                        "retest-eval",
                        &cand_out,
                        interleaved_abba,
                    )?);
                    base_meas = Self::outcome_to_measurement(
                        &parent_ver,
                        &retest_cmp.baseline,
                        &ResourceUsage::default(),
                    );
                    let retest_usage = Self::combine_usage_with_eval_ms(
                        &req.budget_usage,
                        (eval_started.elapsed().as_millis() as u64).max(1),
                    );
                    cand_meas = Self::outcome_to_measurement(&candidate, &cand_out, &retest_usage);
                    let (re_eval, re_sum) = ExperimentEngine::evaluate_target_comparison(
                        req.task_id,
                        req.work_item_id,
                        &snap.goal_rev_id,
                        &ptr.eval_policy_rev_id,
                        domain.domain_id(),
                        domain.domain_id(),
                        format!("{}:{}", domain.domain_id(), domain.target_type()),
                        &metric_spec,
                        &base_meas.0,
                        &cand_meas.0,
                        evidence_ids.clone(),
                        effective_require_gain,
                        req.num_comparisons_for_correction.max(2),
                    );
                    evaluation = re_eval;
                    cmp_summary = re_sum;
                    if cmp_summary.outside_relative_cap(cap)
                        || evaluation.verdict != EvaluationVerdict::Accepted
                    {
                        anomaly_rejected = true;
                    }
                } else {
                    anomaly_rejected = true;
                }
            }
        }

        let total_eval_wall = (eval_started.elapsed().as_millis() as u64).max(1);
        let total_usage = Self::combine_usage_with_eval_ms(&req.budget_usage, total_eval_wall);

        evaluation.evidence_ids = evidence_ids.clone();
        if let Some(ref note) = first_pass_note {
            evaluation.rationale = format!("[RetestTriggered: {note}] {}", evaluation.rationale);
        }
        if anomaly_rejected {
            evaluation.verdict = EvaluationVerdict::Rejected;
            evaluation.rationale = format!(
                "AnomalyRejected (relative_gain={:.4} outside or undefined for bound {:?}, retest={retest_triggered}): {}",
                cmp_summary.relative_gain, gain_cap, evaluation.rationale
            );
        }
        evaluation.kind = EvaluationKind::TargetComparison {
            domain_pack_id: domain.domain_id().to_string(),
            baseline_version_id: parent_ver.id.clone(),
            candidate_version_id: candidate.id.clone(),
            metric_name: metric_spec.primary_metric_name.clone(),
            benchmark_suite: format!("{}:{}", domain.domain_id(), domain.target_type()),
            regressions_detected: !cmp_summary.regressions.is_empty() || anomaly_rejected,
            gain_confirmed: cmp_summary.gain_confirmed && !anomaly_rejected,
        };
        candidate.comparison_eval_id = Some(evaluation.id.clone());

        let eval_passed = !anomaly_rejected
            && evaluation.verdict == EvaluationVerdict::Accepted
            && (!effective_require_gain || cmp_summary.gain_confirmed);

        let failure_reason = if eval_passed {
            None
        } else {
            Some(evaluation.rationale.clone())
        };

        if eval_passed && want_auto_promote {
            proposal.status = ProposalStatus::Adopted;
            proposal.decision_reason = Some(evaluation.rationale.clone());
            candidate.state = TargetVersionState::ActiveBest;
            candidate.decision_reason = Some(evaluation.rationale.clone());
        } else if eval_passed {
            proposal.status = ProposalStatus::ShadowVerified;
            proposal.decision_reason = Some(format!(
                "Verified without auto-adopt ({})",
                evaluation.rationale
            ));
            candidate.state = TargetVersionState::Evaluated;
            candidate.decision_reason = Some(evaluation.rationale.clone());
        } else {
            proposal.status = ProposalStatus::Rejected;
            proposal.decision_reason = Some(evaluation.rationale.clone());
            candidate.state = TargetVersionState::Rejected;
            candidate.decision_reason = Some(evaluation.rationale.clone());
        }
        proposal.updated_at = Utc::now();
        candidate.updated_at = Utc::now();

        let exp_rec = rsi_core::ExperimentRecord {
            id: new_experiment_id(),
            task_id: req.task_id.to_string(),
            domain_pack_id: domain.domain_id().to_string(),
            goal_rev_id: snap.goal_rev_id.clone(),
            harness_rev_id: snap.harness_rev_id.clone(),
            eval_policy_rev_id: ptr.eval_policy_rev_id.clone(),
            parent_version_id: parent_ver.id.clone(),
            candidate_version_id: candidate.id.clone(),
            hypothesis: req.hypothesis,
            diff_summary: req.diff_summary,
            primary_metric_name: metric_spec.primary_metric_name,
            unit: metric_spec.unit,
            direction: metric_spec.direction,
            baseline_median: cmp_summary.baseline_median,
            candidate_median: cmp_summary.candidate_median,
            relative_gain: cmp_summary.relative_gain,
            z_score: cmp_summary.z_score,
            p_value: cmp_summary.p_value,
            comparisons_adjusted: cmp_summary.comparisons_adjusted,
            hard_constraints_passed: cmp_summary.hard_constraints_passed,
            holdout_passed: cmp_summary.holdout_passed,
            verdict: evaluation.verdict,
            gain_confirmed: cmp_summary.gain_confirmed && !anomaly_rejected,
            evaluation_id: evaluation.id.clone(),
            evidence_ids: evidence_ids.clone(),
            budget_usage: total_usage,
            environment: base_meas.0.environment,
            failure_reason,
            created_at: Utc::now(),
        };

        let commit_res = self.kernel.store.atomic_commit_candidate_decision(
            &snap,
            &proposal,
            &candidate,
            &evaluation,
            &exp_rec,
            eval_passed && want_auto_promote,
            cmp_summary.gain_confirmed && !anomaly_rejected,
        )?;

        if commit_res.stale_parent_detected {
            candidate.state = TargetVersionState::Superseded;
            evaluation.verdict = EvaluationVerdict::Inconclusive;
        }

        let gain_bucket = if commit_res.stale_parent_detected {
            "stale_parent".to_string()
        } else if anomaly_rejected {
            "anomaly_rejected".to_string()
        } else if !cmp_summary.hard_constraints_passed || !cmp_summary.holdout_passed {
            "constraint_failed".to_string()
        } else if !eval_passed {
            "no_gain".to_string()
        } else if cmp_summary.relative_gain >= 0.25 {
            "strong_gain".to_string()
        } else {
            "moderate_gain".to_string()
        };

        let promotion_stage = if commit_res.promoted {
            PromotionStage::TaskBestUpdated
        } else if eval_passed && !commit_res.stale_parent_detected && req.trial_executed {
            PromotionStage::TrialPassed
        } else {
            PromotionStage::Evaluated
        };
        let awaits_owner_activation =
            eval_passed && !commit_res.stale_parent_detected && !commit_res.promoted;

        if commit_res.promoted {
            let _ = self.kernel.knowledge.add_entry(
                format!(
                    "Promoted '{}' ({}) on {}: gain={:.1}%, p={:.4}",
                    candidate.version_label,
                    candidate.id,
                    domain.domain_id(),
                    cmp_summary.relative_gain * 100.0,
                    cmp_summary.p_value
                ),
                KnowledgeCategory::Experience,
                evaluation.rationale.clone(),
                req.task_id.to_string(),
                "general-rsi-engine",
                evidence_ids.clone(),
                domain.domain_id(),
                VerificationStatus::Verified,
                9_500,
                task.access_scope,
            );
        } else {
            let _ = self.kernel.knowledge.add_entry(
                format!(
                    "Evaluated '{}' ({}) on {}: stage={:?}, {}",
                    candidate.version_label,
                    candidate.id,
                    domain.domain_id(),
                    promotion_stage,
                    evaluation.rationale
                ),
                KnowledgeCategory::Experience,
                evaluation.rationale.clone(),
                req.task_id.to_string(),
                "general-rsi-engine",
                evidence_ids,
                domain.domain_id(),
                VerificationStatus::Verified,
                9_000,
                task.access_scope,
            );
        }

        Ok(UnifiedCandidateDecisionOutcome {
            candidate_version: candidate,
            experiment: exp_rec,
            evaluation,
            comparison: cmp_summary,
            promotion_stage,
            promoted: commit_res.promoted,
            awaits_owner_activation,
            stale_parent_detected: commit_res.stale_parent_detected,
            retest_triggered,
            gain_bucket,
            best_pointer: commit_res.pointer,
        })
    }

    pub fn run_candidate_cycle_with_promotion(
        &self,
        domain: &dyn DomainPack,
        params: CandidateCycleParams<'_>,
        allow_pointer_promotion: bool,
    ) -> Result<CandidateCycleOutcome, RsiError> {
        let res = self.decide_and_apply_candidate(
            domain,
            UnifiedCandidateDecisionRequest {
                task_id: params.task_id,
                work_item_id: params.work_item_id,
                goal_contract_id: None,
                frozen_parent: None,
                changed_rel_paths: None,
                version_label: params.version_label,
                artifact_ref: params.artifact_ref,
                hypothesis: params.hypothesis,
                diff_summary: params.diff_summary,
                commit_sha: params.commit_sha,
                eval_dir: params.eval_dir,
                samples: params.samples,
                require_measurable_gain: params.require_measurable_gain,
                min_relative_gain_override: params.min_relative_gain_override,
                num_comparisons_for_correction: params.num_comparisons_for_correction,
                reject_if_gain_gt: None,
                allow_offline_retest: false,
                allow_auto_promote: allow_pointer_promotion,
                enforce_writable_allowlist: false,
                trial_executed: false,
                budget_usage: params.budget_usage,
            },
        )?;
        Ok(CandidateCycleOutcome {
            candidate_version: res.candidate_version,
            experiment: res.experiment,
            evaluation: res.evaluation,
            comparison: res.comparison,
            promoted: res.promoted,
            best_pointer: res.best_pointer,
        })
    }

    pub fn rollback_target_as(
        &self,
        principal: &Principal,
        task_id: &str,
        to_version_id: &str,
        reason: &str,
    ) -> Result<TaskBestPointer, RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot rollback target pointer; Owner required",
                principal.id, principal.kind
            )));
        }
        self.rollback_target(task_id, to_version_id, reason)
    }

    pub fn rollback_target(
        &self,
        task_id: &str,
        to_version_id: &str,
        reason: &str,
    ) -> Result<TaskBestPointer, RsiError> {
        let task = self.kernel.store.get_task(task_id)?;
        let ptr =
            self.kernel
                .store
                .atomic_rollback_target_version(task_id, to_version_id, reason)?;
        let _ = self.kernel.knowledge.add_entry(
            format!("Target rollback to '{to_version_id}'"),
            KnowledgeCategory::Experience,
            format!("Task '{task_id}' rolled back target pointer to '{to_version_id}': {reason}"),
            task_id.to_string(),
            "general-rsi-engine",
            vec![],
            "target-rollback",
            VerificationStatus::Verified,
            9_500,
            task.access_scope,
        );
        Ok(ptr)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_l2_strategy_ab(
        &self,
        task_id: &str,
        metric_spec: &MetricSpec,
        budget_cap: &ResourceBudgetSpec,
        strategy_a: &L2StrategySpec,
        strategy_b: &L2StrategySpec,
        comparisons_adjusted: usize,
    ) -> Result<L2StrategyComparisonReport, RsiError> {
        let check_budget = |usage: &ResourceUsage| -> bool {
            if let Some(lim) = budget_cap.max_tokens {
                if usage.tokens.measured_or_none().unwrap_or(u64::MAX) > lim {
                    return false;
                }
            }
            if let Some(lim) = budget_cap.max_cost_usd_micros {
                if usage.cost_usd_micros.measured_or_none().unwrap_or(u64::MAX) > lim {
                    return false;
                }
            }
            if let Some(lim) = budget_cap.max_wall_ms {
                if usage.wall_ms.measured_or_none().unwrap_or(u64::MAX) > lim {
                    return false;
                }
            }
            if let Some(lim) = budget_cap.max_external_requests {
                if usage
                    .external_requests
                    .measured_or_none()
                    .unwrap_or(u64::MAX)
                    > lim
                {
                    return false;
                }
            }
            true
        };

        let equal_budget_cap_satisfied = check_budget(&strategy_a.budget_usage)
            && check_budget(&strategy_b.budget_usage)
            && strategy_a.holdout_task_scores.len() == strategy_b.holdout_task_scores.len();

        let (base_med, _) =
            ExperimentEngine::compute_median_and_iqr_f64(&strategy_a.holdout_task_scores);
        let (cand_med, _) =
            ExperimentEngine::compute_median_and_iqr_f64(&strategy_b.holdout_task_scores);
        let relative_gain = if base_med == 0.0 || !base_med.is_finite() || !cand_med.is_finite() {
            0.0
        } else {
            match metric_spec.direction {
                MetricDirection::LowerIsBetter => (base_med - cand_med) / base_med.abs(),
                MetricDirection::HigherIsBetter => (cand_med - base_med) / base_med.abs(),
            }
        };

        let effective_alpha =
            (metric_spec.alpha / comparisons_adjusted.max(1) as f64).clamp(1e-6, 0.25);
        let (sig, z_score, p_value) = ExperimentEngine::mann_whitney_u_significant(
            &strategy_a.holdout_task_scores,
            &strategy_b.holdout_task_scores,
            metric_spec.direction,
            effective_alpha,
        );

        let adopt_b = equal_budget_cap_satisfied
            && strategy_a.holdout_tasks_passed
            && strategy_b.holdout_tasks_passed
            && strategy_b.holdout_task_scores.len() >= metric_spec.min_samples.max(3)
            && ExperimentEngine::meets_gain_requirement(
                base_med, cand_med, metric_spec.direction, metric_spec.min_relative_gain,
            )
            && sig;

        let winner = if adopt_b {
            strategy_b.name.clone()
        } else {
            strategy_a.name.clone()
        };
        let rationale = format!(
            "L2 meta-eval A/B ('{}' vs '{}') under equal budget cap: base_med={:.3}, cand_med={:.3}, rel_gain={:.2}%, z={:.3}, p={:.5}, alpha_eff={:.5}, budget_ok={}, holdout_ok=({},{}) -> winner='{}'",
            strategy_a.name,
            strategy_b.name,
            base_med,
            cand_med,
            relative_gain * 100.0,
            z_score,
            p_value,
            effective_alpha,
            equal_budget_cap_satisfied,
            strategy_a.holdout_tasks_passed,
            strategy_b.holdout_tasks_passed,
            winner
        );

        let task = self.kernel.store.get_task(task_id)?;
        let eval_id = new_evaluation_id();
        let eval = Evaluation {
            id: eval_id.clone(),
            task_id: task_id.to_string(),
            work_item_id: format!("l2_meta_{eval_id}"),
            goal_rev_id: task.current_goal_rev_id,
            eval_policy_rev_id: "evalpol_l2_ab_v1".to_string(),
            evaluator_id: "l2-meta-evaluator".to_string(),
            producer_agent_id: None,
            kind: EvaluationKind::TargetComparison {
                domain_pack_id: "l2-search-strategy".to_string(),
                baseline_version_id: strategy_a.name.clone(),
                candidate_version_id: strategy_b.name.clone(),
                metric_name: metric_spec.primary_metric_name.clone(),
                benchmark_suite: "l2-meta-holdout-ab".to_string(),
                regressions_detected: !adopt_b,
                gain_confirmed: adopt_b,
            },
            artifact_ids: vec![],
            evidence_ids: vec![],
            verdict: if adopt_b {
                EvaluationVerdict::Accepted
            } else {
                EvaluationVerdict::Rejected
            },
            coverage_scope: "equal-budget-holdout-ab".to_string(),
            limitations: vec![],
            rationale: rationale.clone(),
            reused_from_eval_id: None,
            created_at: Utc::now(),
        };
        self.kernel.store.insert_evaluation(&eval)?;

        let _ = self.kernel.knowledge.add_entry(
            format!(
                "L2 Strategy A/B: {} vs {} -> {}",
                strategy_a.name, strategy_b.name, winner
            ),
            KnowledgeCategory::Experience,
            rationale.clone(),
            task_id.to_string(),
            "l2-meta-evaluator",
            vec![],
            "l2-search-strategy",
            VerificationStatus::Verified,
            9_000,
            task.access_scope,
        );

        Ok(L2StrategyComparisonReport {
            baseline_strategy: strategy_a.name.clone(),
            candidate_strategy: strategy_b.name.clone(),
            equal_budget_cap_satisfied,
            baseline_median: base_med,
            candidate_median: cand_med,
            relative_gain,
            z_score,
            p_value,
            effective_alpha,
            winner,
            adopt_candidate_strategy: adopt_b,
            rationale,
            evaluation_id: eval_id,
        })
    }

    fn collect_workspace_changed_rel_paths(
        cand_ws: &Path,
        baseline_rel_path: &str,
        baseline_sha: Option<&str>,
    ) -> Result<Vec<String>, RsiError> {
        let norm_base = rsi_core::normalize_rel_path(baseline_rel_path);
        let mut out = Vec::new();
        let mut stack = vec![cand_ws.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let entries = std::fs::read_dir(&dir).map_err(|e| {
                RsiError::StorageError(format!("read candidate workspace '{}': {e}", dir.display()))
            })?;
            for entry in entries {
                let entry = entry.map_err(|e| {
                    RsiError::StorageError(format!("read dir entry '{}': {e}", dir.display()))
                })?;
                let path = entry.path();
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str == ".git" || name_str == "__pycache__" || name_str == ".pytest_cache" {
                    continue;
                }
                if path.is_dir() {
                    stack.push(path);
                } else if path.is_file() {
                    let rel = path
                        .strip_prefix(cand_ws)
                        .map_err(|e| {
                            RsiError::StorageError(format!(
                                "strip workspace prefix '{}': {e}",
                                path.display()
                            ))
                        })?
                        .to_string_lossy()
                        .to_string();
                    let norm_rel = rsi_core::normalize_rel_path(&rel);
                    if norm_rel == "rules.md"
                        || norm_rel == "inbox_reply.json"
                        || norm_rel == "task_org.json"
                        || (norm_rel == "dsh-result.txt" && norm_rel != norm_base)
                    {
                        continue;
                    }
                    if norm_rel == norm_base {
                        if let Some(base_sha) = baseline_sha {
                            let bytes = std::fs::read(&path).map_err(|e| {
                                RsiError::StorageError(format!(
                                    "read candidate file '{}': {e}",
                                    path.display()
                                ))
                            })?;
                            if sha256_hex(&bytes) == base_sha {
                                continue;
                            }
                        }
                    }
                    out.push(norm_rel);
                }
            }
        }
        out.sort();
        Ok(out)
    }

    fn review_update(promoted: bool, awaits_owner: bool) -> Option<(WorkItemStatus, &'static str)> {
        if awaits_owner {
            None
        } else if promoted {
            Some((WorkItemStatus::Accepted, "StepAccepted"))
        } else {
            Some((WorkItemStatus::Rejected, "StepRejected"))
        }
    }

    fn verify_review_evidence(
        &self,
        eval: &Evaluation,
        candidate: &TargetVersion,
    ) -> Result<(), RsiError> {
        let evidence = self
            .kernel
            .store
            .list_evidences_for_work_item(&eval.work_item_id)?;
        let artifacts = self
            .kernel
            .store
            .list_artifacts_for_work_item(&eval.work_item_id)?;
        let expected_run = format!("run_exp_{}", candidate.id);
        for id in &eval.evidence_ids {
            let valid = evidence.iter().any(|ev| {
                ev.id == *id
                    && ev.task_id == eval.task_id
                    && ev.work_item_id == eval.work_item_id
                    && ev.verification == VerificationStatus::Verified
                    && (eval.verdict != EvaluationVerdict::Accepted
                        || ev.outcome == ExecutionOutcome::Passed)
                    && artifacts.iter().any(|artifact| {
                        ev.artifact_id.as_ref() == Some(&artifact.id)
                            && artifact.task_id == eval.task_id
                            && artifact.run_id == expected_run
                            && ev.blob_rel_path.as_ref() == Some(&artifact.blob_rel_path)
                            && ev.sha256.as_ref() == Some(&artifact.sha256)
                            && self
                                .kernel
                                .blobs
                                .verify_blob(&artifact.blob_rel_path, &artifact.sha256)
                    })
            });
            if !valid {
                return Err(RsiError::IntegrityViolation(format!(
                    "missing or invalid comparison evidence '{id}'"
                )));
            }
        }
        Ok(())
    }

    fn committed_review_id(
        &self,
        state: Option<&TargetLoopState>,
    ) -> Result<Option<String>, RsiError> {
        let Some(st) = state.filter(|st| st.current_attempt_id.is_some()) else {
            return Ok(None);
        };
        let Some(work_id) = &st.last_work_item_id else {
            return Ok(None);
        };
        Ok(self
            .kernel
            .store
            .list_evaluations_for_task(&st.task_id)?
            .into_iter()
            .rev()
            .find(|e| {
                &e.work_item_id == work_id
                    && matches!(e.kind, EvaluationKind::TargetComparison { .. })
            })
            .map(|e| e.id))
    }

    pub async fn run_autonomous_target_step(
        &self,
        domain: &dyn DomainPack,
        cfg: &AutonomousTargetLoopConfig,
    ) -> Result<AutonomousTargetStepReport, RsiError> {
        self.run_target_step(domain, cfg, None).await
    }

    async fn run_target_step(
        &self,
        domain: &dyn DomainPack,
        cfg: &AutonomousTargetLoopConfig,
        settle_only: Option<&str>,
    ) -> Result<AutonomousTargetStepReport, RsiError> {
        let contract = self.kernel.store.get_goal_contract(&cfg.goal_contract_id)?;
        if contract.task_id != cfg.task_id {
            return Err(RsiError::InvalidInput(format!(
                "GoalContract '{}' belongs to task '{}', not '{}'",
                contract.id, contract.task_id, cfg.task_id
            )));
        }
        if contract.status != GoalContractStatus::Frozen {
            return Err(RsiError::InvalidStateTransition {
                entity: "GoalContract",
                id: contract.id,
                from: format!("{:?}", contract.status),
                to: "Frozen(RunTargetStep)".to_string(),
            });
        }

        let task = self.kernel.store.get_task(&cfg.task_id)?;
        self.verify_contract_alignment(&contract, domain)?;

        let ptr = self
            .kernel
            .store
            .get_task_best_pointer(&cfg.task_id)?
            .ok_or_else(|| RsiError::NotFound {
                entity: "TaskBestPointer",
                id: cfg.task_id.clone(),
            })?;
        let active_best = self
            .kernel
            .store
            .get_target_version(&ptr.active_best_version_id)?;
        self.verify_version_artifact_integrity(&active_best)?;

        let mut loop_state = self
            .kernel
            .store
            .get_target_loop_state(&cfg.task_id)?
            .unwrap_or_else(|| Self::default_loop_state(&cfg.task_id, &contract.id));

        // Crash point 5: stay paused when still awaiting Owner approval without starting a new round.
        if self.is_awaiting_owner_approval(&loop_state, &ptr)? {
            return Ok(AutonomousTargetStepReport {
                work_item_id: loop_state.last_work_item_id.unwrap_or_default(),
                generation_before: ptr.generation,
                generation_after: ptr.generation,
                promoted: false,
                awaiting_owner_approval: true,
                evaluation_id: None,
                rationale: "still awaiting owner approval for verified candidate".to_string(),
            });
        }

        let pending_ops = self.kernel.store.list_operations(Some(&cfg.task_id))?;
        if let Some(blocking_op) = pending_ops.iter().find(|op| {
            matches!(
                op.state,
                OperationState::Dispatching
                    | OperationState::Acknowledged
                    | OperationState::Running
                    | OperationState::Unknown
                    | OperationState::Unresolved
            )
        }) {
            loop_state.phase = TargetLoopPhase::Paused;
            loop_state.last_operation_id = Some(blocking_op.id.clone());
            loop_state.stop_reason = Some("unresolved_operation_paused".to_string());
            loop_state.updated_at = Utc::now();
            let _ = self
                .kernel
                .store
                .upsert_target_loop_state(&loop_state, "UnresolvedOpPaused");
            return Err(RsiError::OneShotResendBlocked {
                op_id: blocking_op.id.clone(),
                idempotency_key: cfg.task_id.clone(),
                reason: "task has active or unresolved operation; resolve before spawning new autonomous step".to_string(),
            });
        }

        // Wake/rest/stop are scheduling states. Only settlement clears an attempt,
        // including checkpoints written by older runners while they were resting.
        let resuming_active = loop_state.current_attempt_id.is_some();
        if settle_only.is_some() && !resuming_active {
            return Err(RsiError::IntegrityViolation(
                "review checkpoint changed".into(),
            ));
        }

        let target_path_sha256 = sha256_hex(cfg.candidate_rel_path.as_bytes());
        let (attempt_id, frozen_parent, mut existing_wi) = if resuming_active {
            let aid = loop_state
                .current_attempt_id
                .clone()
                .ok_or_else(|| RsiError::IntegrityViolation("missing current_attempt_id".into()))?;
            let snap = loop_state.locked_parent.clone().ok_or_else(|| {
                RsiError::IntegrityViolation(format!(
                    "resumable TargetLoopState '{}' missing locked_parent for attempt '{aid}'",
                    cfg.task_id
                ))
            })?;
            if loop_state.task_id != cfg.task_id
                || loop_state.goal_contract_id != contract.id
                || snap.contract_id.as_ref().is_some_and(|c| c != &contract.id)
                || snap
                    .contract_sha256
                    .as_ref()
                    .is_some_and(|d| d != &contract.contract_sha256)
                || snap.pack_manifest_sha256 != domain.manifest_digest()
                || snap.goal_rev_id != task.current_goal_rev_id
                || snap.harness_rev_id != task.current_harness_rev_id
            {
                return Err(RsiError::IntegrityViolation(format!(
                    "attempt '{aid}' no longer matches its frozen contract or task revisions"
                )));
            }
            if loop_state
                .locked_target_path_sha256
                .as_ref()
                .is_some_and(|digest| digest != &target_path_sha256)
            {
                return Err(RsiError::IntegrityViolation(format!(
                    "attempt '{aid}' target path binding changed"
                )));
            }
            let local_key = format!("ARSI-{aid}");
            let found_wi = match self
                .kernel
                .store
                .get_work_item_by_local_id(&cfg.task_id, &local_key)
            {
                Ok(w) => Some(w),
                Err(RsiError::NotFound { .. }) => None,
                Err(err) => return Err(err),
            };
            if loop_state
                .last_work_item_id
                .as_ref()
                .is_some_and(|id| found_wi.as_ref().map(|w| &w.id) != Some(id))
                || (found_wi.is_none()
                    && matches!(
                        loop_state.phase,
                        TargetLoopPhase::Dispatched | TargetLoopPhase::Evaluating
                    ))
            {
                return Err(RsiError::IntegrityViolation(format!(
                    "work item mismatch for attempt '{aid}'"
                )));
            }
            if let Some(w) = &found_wi {
                if w.task_id != cfg.task_id
                    || w.local_id != local_key
                    || w.goal_rev_id != snap.goal_rev_id
                    || w.harness_rev_id != snap.harness_rev_id
                    || w.workspace_dir
                        .as_deref()
                        .is_some_and(|path| Path::new(path) != cfg.workspace_root.join(&aid))
                {
                    return Err(RsiError::IntegrityViolation(format!(
                        "attempt '{aid}' binding changed"
                    )));
                }
                loop_state.last_work_item_id = Some(w.id.clone());
            }
            loop_state.wake_reason = Some(format!("resumed_{:?}", loop_state.phase));
            (aid, snap, found_wi)
        } else {
            let aid = next_id("gen");
            let snap = FrozenParentSnapshot {
                parent_version_id: active_best.id.clone(),
                expected_ptr_version: ptr.version,
                goal_rev_id: task.current_goal_rev_id.clone(),
                harness_rev_id: task.current_harness_rev_id.clone(),
                pack_manifest_sha256: domain.manifest_digest(),
                eval_policy_rev_id: ptr.eval_policy_rev_id.clone(),
                contract_id: Some(contract.id.clone()),
                contract_sha256: Some(contract.contract_sha256.clone()),
            };
            loop_state.goal_contract_id = contract.id.clone();
            loop_state.phase = TargetLoopPhase::LockedParent;
            loop_state.current_attempt_id = Some(aid.clone());
            loop_state.locked_parent = Some(snap.clone());
            loop_state.locked_target_path_sha256 = Some(target_path_sha256);
            loop_state.last_work_item_id = None;
            loop_state.last_operation_id = None;
            loop_state.baseline_copy_sha256 = None;
            loop_state.pending_approval_version_id = None;
            loop_state.stop_reason = None;
            loop_state.wake_reason = Some("autonomous_step_start".to_string());
            loop_state.updated_at = Utc::now();
            (aid, snap, None)
        };

        // Do not leave a resumable attempt without its inbox claim if the
        // original rules are unreadable. The next start must still claim Pending.
        let ws_rules_path = cfg
            .workspace_root
            .join("rules")
            .join(format!("{}.md", cfg.task_id));
        let reused_workspace = existing_wi.is_some();
        let rules_before = if reused_workspace {
            std::fs::read_to_string(&ws_rules_path).unwrap_or_default()
        } else {
            Self::load_or_init_task_rules(&ws_rules_path, &cfg.task_id)?
        };
        if !resuming_active {
            self.kernel
                .store
                .upsert_target_loop_state(&loop_state, "LockedParent")?;
        }

        // Retain issues across scheduling wakes and consume them once per attempt.
        let previous_issue = loop_state.last_attempt_issue.take();
        // Legacy checkpoints lack a binding for the original target. Keep
        // their recovery protocol but never attribute an issue to a guessed path.
        let bound_target = loop_state.locked_target_path_sha256.is_some();
        let issue_for = |kind| {
            if !bound_target {
                return None;
            }
            crate::round_feedback::attempt_issue(
                &cfg.task_id,
                &cfg.candidate_rel_path,
                &frozen_parent,
                kind,
            )
        };
        let cand_ws = cfg.workspace_root.join(&attempt_id);
        let cand_file = cand_ws.join(&cfg.candidate_rel_path);
        let current_rules_digest = sha256_hex(rules_before.as_bytes());
        let (mut claimed_msgs, claimed_rules_digest) = if resuming_active {
            self.kernel
                .store
                .resume_attempt_messages(&cfg.task_id, &attempt_id)?
        } else {
            (
                self.kernel.store.claim_attempt_messages(
                    &cfg.task_id,
                    &attempt_id,
                    &current_rules_digest,
                )?,
                None,
            )
        };
        let rules_differ = claimed_rules_digest
            .as_ref()
            .is_some_and(|prior| prior != &current_rules_digest);
        let rules_already_applied = rules_differ
            && std::fs::read_to_string(cand_ws.join("rules.md")).is_ok_and(|r| r == rules_before);

        // Crash point 4: decision committed in DB, but round_history/work_item update incomplete before crash.
        if let Some(ref wi_existing) = existing_wi {
            let evals = self.kernel.store.list_evaluations_for_task(&cfg.task_id)?;
            if let Some(eval) = evals.into_iter().rev().find(|e| {
                e.work_item_id == wi_existing.id
                    && matches!(e.kind, EvaluationKind::TargetComparison { .. })
            }) {
                if settle_only.is_some_and(|id| id != eval.id) {
                    return Err(RsiError::IntegrityViolation(
                        "comparison changed during recovery".into(),
                    ));
                }
                let exps = self
                    .kernel
                    .store
                    .list_experiment_records_for_task(&cfg.task_id)?;
                let exp = exps
                    .into_iter()
                    .find(|e| e.evaluation_id == eval.id)
                    .ok_or_else(|| {
                        RsiError::IntegrityViolation(format!(
                            "missing experiment for comparison '{}'",
                            eval.id
                        ))
                    })?;
                let cand = self
                    .kernel
                    .store
                    .get_target_version(&exp.candidate_version_id)?;
                if !matches!(&eval.kind, EvaluationKind::TargetComparison {
                    baseline_version_id, candidate_version_id, domain_pack_id, ..
                } if baseline_version_id == &frozen_parent.parent_version_id
                    && candidate_version_id == &cand.id && domain_pack_id == domain.domain_id())
                    || eval.task_id != cfg.task_id
                    || exp.task_id != cfg.task_id
                    || cand.task_id != cfg.task_id
                    || cand.domain_pack_id != domain.domain_id()
                    || exp.domain_pack_id != cand.domain_pack_id
                    || cand.goal_rev_id != frozen_parent.goal_rev_id
                    || cand.harness_rev_id != frozen_parent.harness_rev_id
                    || Path::new(&cand.artifact_ref) != cand_file
                    || cand.comparison_eval_id.as_ref() != Some(&eval.id)
                    || cand.parent_version_id.as_ref() != Some(&exp.parent_version_id)
                    || exp.parent_version_id != frozen_parent.parent_version_id
                    || exp.verdict != eval.verdict
                    || exp.evidence_ids.is_empty()
                    || exp.evidence_ids != eval.evidence_ids
                {
                    return Err(RsiError::IntegrityViolation(format!(
                        "comparison '{}' does not match attempt '{attempt_id}'",
                        eval.id
                    )));
                }
                self.verify_review_evidence(&eval, &cand)?;
                let runs = self.kernel.store.list_runs_for_task(&cfg.task_id)?;
                let run_opt = runs
                    .into_iter()
                    .rev()
                    .find(|r| r.work_item_id == wi_existing.id);
                let op_id_for_wi = pending_ops
                    .iter()
                    .rev()
                    .find(|op| {
                        op.work_item_id.as_ref() == Some(&wi_existing.id)
                            && op.run_id.as_ref() == run_opt.as_ref().map(|r| &r.id)
                    })
                    .map(|op| op.id.clone());
                if run_opt
                    .as_ref()
                    .is_some_and(|r| r.status != RunStatus::Succeeded)
                    || wi_existing
                        .claimed_run_id
                        .as_ref()
                        .is_some_and(|id| run_opt.as_ref().map(|r| &r.id) != Some(id))
                {
                    return Err(RsiError::IntegrityViolation(
                        "comparison run mismatch".into(),
                    ));
                }
                let stale_parent = cand.state == TargetVersionState::Superseded
                    && eval.verdict == EvaluationVerdict::Inconclusive;
                let promoted = ptr.active_best_version_id == cand.id;
                if promoted
                    && (eval.verdict != EvaluationVerdict::Accepted
                        || cand.state != TargetVersionState::ActiveBest
                        || ptr.active_best_sha256 != cand.content_sha256
                        || !exp.hard_constraints_passed
                        || !exp.holdout_passed)
                {
                    return Err(RsiError::IntegrityViolation(format!(
                        "active best lacks promotion evidence for comparison '{}'",
                        eval.id
                    )));
                }
                if promoted
                    && !exp.gain_confirmed
                    && (cfg.require_measurable_gain
                        || self
                            .kernel
                            .get_task_autonomous_config(&cfg.task_id)?
                            .is_some_and(|p| p.require_measurable_gain))
                {
                    return Err(RsiError::IntegrityViolation(
                        "missing confirmed gain for promotion".into(),
                    ));
                }
                let awaits_owner = !promoted
                    && eval.verdict == EvaluationVerdict::Accepted
                    && cand.state == TargetVersionState::Evaluated;
                if awaits_owner {
                    self.verify_version_artifact_integrity(&cand)?;
                }
                let stage = if promoted {
                    PromotionStage::TaskBestUpdated
                } else {
                    PromotionStage::Evaluated
                };
                let rationale = if awaits_owner {
                    format!(
                        "Verified without auto-adopt ({}); promotion held pending Owner approval",
                        eval.rationale
                    )
                } else {
                    eval.rationale.clone()
                };
                let status = if promoted || awaits_owner || rules_already_applied {
                    TaskMessageStatus::Applied
                } else {
                    TaskMessageStatus::Rejected
                };
                Self::prepare_inbox_replies(
                    &mut claimed_msgs,
                    status,
                    &rationale,
                    run_opt.as_ref().map(|r| r.id.as_str()),
                );
                if !loop_state
                    .round_history
                    .iter()
                    .any(|r| r.attempt_id == attempt_id)
                {
                    loop_state.steps_executed += 1;
                    if promoted {
                        loop_state.promotions += 1;
                        loop_state.consecutive_no_gain = 0;
                    } else {
                        loop_state.consecutive_no_gain += 1;
                    }
                    loop_state.round_history.push(TargetRoundAuditRecord {
                        round_index: loop_state.steps_executed,
                        attempt_id: attempt_id.clone(),
                        parent_version_id: frozen_parent.parent_version_id.clone(),
                        contract_id: contract.id.clone(),
                        contract_sha256: contract.contract_sha256.clone(),
                        actor: cfg
                            .assigned_agent_id
                            .clone()
                            .unwrap_or_else(|| cfg.role_id.clone()),
                        work_item_id: wi_existing.id.clone(),
                        run_id: run_opt.as_ref().map(|r| r.id.clone()),
                        operation_id: op_id_for_wi,
                        candidate_version_id: Some(cand.id.clone()),
                        artifact_sha256: Some(cand.content_sha256.clone()),
                        baseline_median: Some(exp.baseline_median),
                        candidate_median: Some(exp.candidate_median),
                        relative_gain: Some(exp.relative_gain),
                        holdout_passed: exp.holdout_passed,
                        budget_usage: exp.budget_usage,
                        decision_verdict: eval.verdict,
                        promotion_stage: stage,
                        promoted,
                        stale_parent_detected: stale_parent,
                        next_active_best_version_id: ptr.active_best_version_id.clone(),
                        rationale: rationale.clone(),
                        recorded_at: Utc::now(),
                    });
                }
                loop_state.phase = if awaits_owner {
                    TargetLoopPhase::Paused
                } else {
                    TargetLoopPhase::Idle
                };
                if awaits_owner {
                    loop_state.pending_approval_version_id = Some(cand.id);
                    loop_state.stop_reason = Some("awaiting_owner_approval".to_string());
                } else {
                    loop_state.pending_approval_version_id = None;
                }
                loop_state.updated_at = Utc::now();
                self.kernel.store.finish_target_attempt(
                    loop_state,
                    Self::review_update(promoted, awaits_owner),
                    &claimed_msgs,
                    "RoundRecoveredFromDecision",
                )?;
                return Ok(AutonomousTargetStepReport {
                    work_item_id: wi_existing.id.clone(),
                    generation_before: ptr.generation,
                    generation_after: ptr.generation,
                    promoted,
                    awaiting_owner_approval: awaits_owner,
                    evaluation_id: Some(eval.id),
                    rationale,
                });
            }
        }

        // At a generation or budget limit we may only consume a committed
        // decision. A disappearing checkpoint must never fall through to dispatch.
        if settle_only.is_some() {
            return Err(RsiError::IntegrityViolation(
                "committed comparison disappeared".into(),
            ));
        }

        if resuming_active
            && existing_wi.is_none()
            && (frozen_parent.parent_version_id != active_best.id
                || frozen_parent.expected_ptr_version != ptr.version)
        {
            return Err(RsiError::RevisionMismatch(
                "parent changed before generation".into(),
            ));
        }

        // Gather diagnostic telemetry + prior rejection memory (holdout data is NEVER included).
        let exps = self
            .kernel
            .store
            .list_experiment_records_for_task(&cfg.task_id)?;
        let active_best_med = exps
            .iter()
            .rev()
            .find(|e| e.candidate_version_id == ptr.active_best_version_id)
            .map(|e| e.candidate_median)
            .unwrap_or(0.0);
        let rejected_notes: Vec<String> = exps
            .iter()
            .rev()
            .filter(|e| e.verdict != EvaluationVerdict::Accepted)
            .take(3)
            .map(|e| {
                format!(
                    "{} (constraints={}, holdout={}): {}",
                    e.candidate_version_id,
                    e.hard_constraints_passed,
                    e.holdout_passed,
                    e.failure_reason.as_deref().unwrap_or("no gain")
                )
            })
            .collect();

        let (wi, baseline_copy_sha) = if let Some(mut wi_found) = existing_wi.take() {
            if !cand_ws.is_dir() {
                return Err(RsiError::IntegrityViolation(
                    "original candidate workspace is unavailable".into(),
                ));
            }
            if wi_found.workspace_dir.is_none() {
                if wi_found.status != WorkItemStatus::Ready
                    || loop_state.phase != TargetLoopPhase::LockedParent
                {
                    return Err(RsiError::IntegrityViolation(
                        "unbound candidate workspace".into(),
                    ));
                }
                wi_found = self
                    .kernel
                    .bind_work_item_workspace_dir(&wi_found.id, cand_ws.display().to_string())?;
            }
            let base_sha = if loop_state.baseline_copy_sha256.is_some() {
                loop_state.baseline_copy_sha256.clone()
            } else if Path::new(&active_best.artifact_ref).is_file() {
                std::fs::read(&active_best.artifact_ref)
                    .ok()
                    .map(|b| sha256_hex(&b))
            } else {
                None
            };
            (wi_found, base_sha)
        } else {
            std::fs::create_dir_all(&cand_ws).map_err(|e| {
                RsiError::StorageError(format!(
                    "create isolated candidate workspace '{}': {e}",
                    cand_ws.display()
                ))
            })?;
            if let Some(parent) = cand_file.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    RsiError::StorageError(format!("create candidate file parent dir: {e}"))
                })?;
            }
            let mut base_sha = None;
            if Path::new(&active_best.artifact_ref).is_file() {
                let base_bytes = std::fs::read(&active_best.artifact_ref).map_err(|e| {
                    RsiError::StorageError(format!(
                        "read baseline '{}' before copying: {e}",
                        active_best.artifact_ref
                    ))
                })?;
                base_sha = Some(sha256_hex(&base_bytes));
                std::fs::write(&cand_file, &base_bytes).map_err(|e| {
                    RsiError::StorageError(format!(
                        "copy baseline '{}' into candidate workspace '{}': {e}",
                        active_best.artifact_ref,
                        cand_file.display()
                    ))
                })?;
            }

            let cand_rules = cand_ws.join("rules.md");
            std::fs::write(&cand_rules, &rules_before)
                .map_err(|e| RsiError::StorageError(format!("write full candidate rules: {e}")))?;
            if let Ok(Some(org)) = self.kernel.store.get_task_org_state(&cfg.task_id) {
                if let Ok(org_json) = serde_json::to_string_pretty(&org) {
                    let _ = std::fs::write(cand_ws.join("task_org.json"), org_json);
                }
            }

            let inbox_section = if claimed_msgs.is_empty() {
                String::new()
            } else {
                let list: Vec<String> = claimed_msgs
                    .iter()
                    .map(|m| format!("- [{}] (from {}): {}", m.id, m.sender, m.body))
                    .collect();
                format!(
                    "\nPendingInboxMessages:\n{}\nInboxInstructions: Handle these instructions autonomously by editing rules.md and/or allowed target files in Workdir. Write inbox_reply.json in Workdir with {{\"status\":\"Applied\"|\"Rejected\",\"reply\":\"<concise summary of changes>\"}}. Strictly never modify L4B_CORE_PREFIXES, frozen PackManifest evaluators, HoldoutVault, or NO_SUBMIT gates.\n",
                    list.join("\n")
                )
            };

            let shared_roles_section = self
                .kernel
                .store
                .list_managed_sessions(None)
                .ok()
                .map(|all| {
                    let shared: Vec<String> = all
                        .into_iter()
                        .filter(|m| {
                            m.class.is_shared() && m.status != ManagedSessionStatus::Recycled
                        })
                        .map(|m| {
                            format!(
                                "- {} [{}] ({}): ws={}, shared_by=[{}]",
                                m.id,
                                m.class.as_str(),
                                m.role_id,
                                m.workspace_root,
                                m.shared_by_tasks.join(",")
                            )
                        })
                        .collect();
                    if shared.is_empty() {
                        String::new()
                    } else {
                        format!("\nSharedStandingRoles:\n{}\n", shared.join("\n"))
                    }
                })
                .unwrap_or_default();

            let feedback = if frozen_parent.parent_version_id == active_best.id
                && frozen_parent.contract_id.as_ref() == Some(&contract.id)
                && frozen_parent.contract_sha256.as_ref() == Some(&contract.contract_sha256)
            {
                if let Some(issue) = previous_issue.as_ref() {
                    crate::round_feedback::issue_feedback(
                        issue,
                        &cfg.task_id,
                        &cfg.candidate_rel_path,
                        &frozen_parent,
                    )
                    .to_owned()
                } else {
                    crate::round_feedback::candidate_feedback(
                        &loop_state.round_history,
                        &frozen_parent,
                        base_sha.as_deref(),
                    )
                }
            } else {
                String::new()
            };
            let workspace = crate::round_feedback::workspace_note(
                &cfg.candidate_rel_path,
                &contract.writable_paths,
            );
            let mut prompt_desc = format!(
                "Domain: {}\nGoal: {}\nPrimaryMetric: {} ({:?})\nActiveBestVersion: {} (label={}, median={:.4})\nTargetRelPath: {}{workspace}\nPriorRejections: {}{feedback}\nConstraintSummary: strictly obey GoalContract '{}' ({:?}).\nWorkingRules (rules.md):\n",
                domain.domain_id(),
                contract.normalized_objective,
                contract.metric_spec.primary_metric_name,
                contract.metric_spec.direction,
                active_best.id,
                active_best.version_label,
                active_best_med,
                cfg.candidate_rel_path,
                if rejected_notes.is_empty() {
                    "none".to_string()
                } else {
                    rejected_notes.join("; ")
                },
                contract.id,
                contract.risk_level,
            );
            let start = prompt_desc.len();
            prompt_desc.push_str(&rules_before);
            let rules_range = start..prompt_desc.len();
            prompt_desc.push('\n');
            prompt_desc.push_str(&shared_roles_section);
            prompt_desc.push_str(&inbox_section);

            let params = AddWorkItemParams {
                local_id: Some(format!("ARSI-{}", attempt_id)),
                task_id: task.id.clone(),
                title: format!(
                    "Generate candidate for {} ({})",
                    domain.domain_id(),
                    attempt_id
                ),
                description: prompt_desc,
                role_id: cfg.role_id.clone(),
                assigned_agent_id: cfg.assigned_agent_id.clone(),
                dependencies: vec![],
                resource_requests: vec![ResourceRequest {
                    resource_id: "workspace".to_string(),
                    scope: format!("target-ws:{attempt_id}"),
                    mode: LeaseMode::ExclusiveWrite,
                    ttl_ms: 120_000,
                }],
                expected_artifacts: vec![ExpectedArtifactSpec {
                    name: cfg.expected_artifact_name.clone(),
                    kind: cfg.expected_artifact_kind,
                    required_version: "1.0.0".to_string(),
                    delivery_target: None,
                }],
                acceptance_criterion_ids: vec![],
                estimated_usage: None,
            };
            // A Ready item must never be visible without its full rules workspace.
            let wi = self.kernel.add_work_item_with_rules(
                params,
                Some((cand_ws.display().to_string(), rules_range)),
            )?;
            loop_state.phase = TargetLoopPhase::Dispatched;
            loop_state.last_work_item_id = Some(wi.id.clone());
            loop_state.baseline_copy_sha256 = base_sha.clone();
            loop_state.updated_at = Utc::now();
            self.kernel
                .store
                .upsert_target_loop_state(&loop_state, "Dispatched")?;
            (wi, base_sha)
        };

        let prior_run = self
            .kernel
            .store
            .list_runs_for_task(&cfg.task_id)?
            .into_iter()
            .rev()
            .find(|r| r.work_item_id == wi.id);

        let run_opt: Option<Run> = if let Some(run) = prior_run {
            if wi.claimed_run_id.as_ref().is_some_and(|id| id != &run.id)
                || matches!(
                    run.status,
                    RunStatus::Queued
                        | RunStatus::Reserved
                        | RunStatus::Running
                        | RunStatus::Unknown
                )
            {
                return Err(RsiError::OneShotResendBlocked {
                    op_id: run.id,
                    idempotency_key: wi.id.clone(),
                    reason: "generation run requires reconciliation before review".into(),
                });
            }
            Some(run)
        } else if let Some(op) = pending_ops.iter().find(|o| {
            o.work_item_id.as_ref() == Some(&wi.id)
                && (o.dispatch_attempts > 0 || o.state.blocks_resend())
        }) {
            return Err(RsiError::OneShotResendBlocked {
                op_id: op.id.clone(),
                idempotency_key: op.idempotency_key.clone(),
                reason: "prior dispatch has no matching run".into(),
            });
        } else if wi.claimed_run_id.is_some() || wi.status == WorkItemStatus::InReview {
            return Err(RsiError::IntegrityViolation(
                "missing generation run".into(),
            ));
        } else if loop_state.phase == TargetLoopPhase::Evaluating {
            None
        } else {
            loop_state.phase = TargetLoopPhase::Dispatched;
            loop_state.last_work_item_id = Some(wi.id.clone());
            loop_state.updated_at = Utc::now();
            self.kernel
                .store
                .upsert_target_loop_state(&loop_state, "Dispatched")?;
            let tick = self
                .kernel
                .scheduler
                .tick_for_task(Some(&cfg.task_id))
                .await?;
            let runs = self.kernel.store.list_runs_for_task(&cfg.task_id)?;
            let matching_run = runs
                .into_iter()
                .rev()
                .find(|r| r.work_item_id == wi.id && tick.executed_run_ids.contains(&r.id));
            let Some(run) = matching_run else {
                // No dispatch yet: keep the original claim with the same work item.
                loop_state.phase = TargetLoopPhase::Stopped;
                loop_state.stop_reason =
                    Some(format!("work item '{}' not dispatched in tick", wi.id));
                loop_state.updated_at = Utc::now();
                self.kernel
                    .store
                    .upsert_target_loop_state(&loop_state, "DispatchSkipped")?;
                return Err(RsiError::CapacityUnavailable {
                    resource: "provider".to_string(),
                    detail: format!(
                        "scheduler did not execute generation work item '{}' in this tick (check agent/provider registration)",
                        wi.id
                    ),
                });
            };
            Some(run)
        };

        let post_ops = self.kernel.store.list_operations(Some(&cfg.task_id))?;
        let op_id_for_wi = post_ops
            .iter()
            .rev()
            .find(|op| op.work_item_id.as_deref() == Some(wi.id.as_str()))
            .map(|op| op.id.clone());
        loop_state.last_operation_id = op_id_for_wi.clone();
        if post_ops.iter().any(|op| {
            op.work_item_id.as_deref() == Some(wi.id.as_str())
                && matches!(
                    op.state,
                    OperationState::Dispatching
                        | OperationState::Acknowledged
                        | OperationState::Running
                        | OperationState::Unknown
                        | OperationState::Unresolved
                )
        }) {
            loop_state.phase = TargetLoopPhase::Paused;
            loop_state.stop_reason = Some("unresolved_operation_paused".to_string());
            loop_state.updated_at = Utc::now();
            let _ = self
                .kernel
                .store
                .upsert_target_loop_state(&loop_state, "UnresolvedOpPaused");
            return Err(RsiError::OneShotResendBlocked {
                op_id: wi.id.clone(),
                idempotency_key: cfg.task_id.clone(),
                reason: "generation work item left unresolved/unknown operation".to_string(),
            });
        }

        if let Some(ref run) = run_opt {
            if run.status != RunStatus::Succeeded {
                let local_rejection = run.environment.extra.get("execution_rejected");
                if !claimed_msgs.is_empty() {
                    let failure = format!(
                        "generation run '{}' failed with status {:?}",
                        run.id, run.status
                    );
                    Self::prepare_inbox_replies(
                        &mut claimed_msgs,
                        TaskMessageStatus::Rejected,
                        local_rejection.unwrap_or(&failure),
                        Some(&run.id),
                    );
                }
                loop_state.phase = TargetLoopPhase::Idle;
                loop_state.steps_executed += 1;
                loop_state.consecutive_no_gain += 1;
                loop_state.last_attempt_issue = issue_for(TargetAttemptIssueKind::GenerationFailed);
                loop_state.updated_at = Utc::now();
                self.kernel.store.finish_target_attempt(
                    loop_state,
                    Some((WorkItemStatus::Rejected, "GenerationRunFailed")),
                    &claimed_msgs,
                    "GenerationRunFailed",
                )?;
                if let Some(reason) = local_rejection {
                    // A deterministic input rejection must not enter the
                    // infinite loop's provider-error retry path.
                    return Err(RsiError::InvalidInput(reason.clone()));
                }
                return Err(RsiError::ProviderError(format!(
                    "generation run '{}' for work item '{}' finished with status {:?}",
                    run.id, wi.id, run.status
                )));
            }
        }

        let gen_usage = run_opt
            .as_ref()
            .map(|r| r.usage.clone())
            .unwrap_or_default();
        let run_id_opt = run_opt.as_ref().map(|r| r.id.clone());

        let cand_rules_path = cand_ws.join("rules.md");
        let mut rules_changed = rules_already_applied;
        // A resumed candidate is not authority to restore old task configuration.
        // Only apply an inbox edit when its original rules digest still matches.
        if !reused_workspace || (claimed_rules_digest.is_some() && !rules_differ) {
            if let Ok(updated_rules) = std::fs::read_to_string(&cand_rules_path) {
                if !updated_rules.trim().is_empty() && updated_rules != rules_before {
                    if rsi_providers::execution::introduces_excerpt(&rules_before, &updated_rules) {
                        let reason = "rules.md contains an execution excerpt. Edit the complete rules file instead.";
                        Self::prepare_inbox_replies(
                            &mut claimed_msgs,
                            TaskMessageStatus::Rejected,
                            reason,
                            run_id_opt.as_deref(),
                        );
                        loop_state.phase = TargetLoopPhase::Idle;
                        loop_state.stop_reason = Some("rules_excerpt_rejected".into());
                        loop_state.last_attempt_issue =
                            issue_for(TargetAttemptIssueKind::GateRejected);
                        self.kernel.store.finish_target_attempt(
                            loop_state,
                            Self::review_update(false, false),
                            &claimed_msgs,
                            "RulesExcerptRejected",
                        )?;
                        return Err(RsiError::AcceptanceRejected(reason.into()));
                    }
                    if std::fs::read_to_string(&ws_rules_path).as_ref().ok() != Some(&rules_before)
                    {
                        return Err(RsiError::RevisionMismatch(
                            "task rules changed during generation".into(),
                        ));
                    }
                    std::fs::write(&ws_rules_path, &updated_rules)
                        .map_err(|e| RsiError::StorageError(format!("persist task rules: {e}")))?;
                    rules_changed = true;
                }
            }
        }
        let inbox_reply_opt = Self::parse_inbox_reply_file(&cand_ws);
        let org_changed = !reused_workspace
            && self.sync_task_org_from_cand_ws(&cfg.task_id, &cand_ws, run_opt.as_ref());
        // A runner's internal session is not a Worker bridge receipt. Only the
        // Worker owning its DSH state directory can bind a reusable session.
        if !cand_file.is_file() {
            Self::prepare_inbox_replies(
                &mut claimed_msgs,
                TaskMessageStatus::Rejected,
                "missing candidate file",
                run_id_opt.as_deref(),
            );
            loop_state.phase = TargetLoopPhase::Idle;
            loop_state.updated_at = Utc::now();
            loop_state.stop_reason = Some("missing_candidate_file".into());
            loop_state.last_attempt_issue = issue_for(TargetAttemptIssueKind::MissingCandidate);
            self.kernel.store.finish_target_attempt(
                loop_state,
                Some((WorkItemStatus::Rejected, "MissingCandidateFile")),
                &claimed_msgs,
                "MissingCandidateFile",
            )?;
            return Err(RsiError::AcceptanceRejected(format!(
                "provider completed generation work item '{}' without producing '{}'",
                wi.id,
                cand_file.display()
            )));
        }

        let cand_bytes = std::fs::read(&cand_file).map_err(|e| {
            RsiError::StorageError(format!(
                "read candidate file '{}': {e}",
                cand_file.display()
            ))
        })?;
        let cand_sha = sha256_hex(&cand_bytes);
        if baseline_copy_sha.as_deref() == Some(cand_sha.as_str()) {
            if !claimed_msgs.is_empty()
                && (rules_changed || org_changed || inbox_reply_opt.is_some())
            {
                let (msg_status, msg_reply) = match inbox_reply_opt {
                    Some((st, rep)) => (st, rep),
                    None => (
                        TaskMessageStatus::Applied,
                        "Updated task-owned rules.md autonomously (target code unchanged)."
                            .to_string(),
                    ),
                };
                Self::prepare_inbox_replies(
                    &mut claimed_msgs,
                    msg_status,
                    &msg_reply,
                    run_id_opt.as_deref(),
                );
                let inbox_status = if msg_status == TaskMessageStatus::Applied {
                    WorkItemStatus::Accepted
                } else {
                    WorkItemStatus::Rejected
                };
                loop_state.phase = TargetLoopPhase::Idle;
                loop_state.steps_executed += 1;
                loop_state.stop_reason = None;
                loop_state.updated_at = Utc::now();
                self.kernel.store.finish_target_attempt(
                    loop_state,
                    Some((inbox_status, "InboxApplied")),
                    &claimed_msgs,
                    "InboxApplied",
                )?;
                return Ok(AutonomousTargetStepReport {
                    work_item_id: wi.id,
                    generation_before: ptr.generation,
                    generation_after: ptr.generation,
                    promoted: false,
                    awaiting_owner_approval: false,
                    evaluation_id: None,
                    rationale: msg_reply,
                });
            }
            Self::prepare_inbox_replies(
                &mut claimed_msgs,
                TaskMessageStatus::Rejected,
                "no change vs copied baseline",
                run_id_opt.as_deref(),
            );
            loop_state.steps_executed += 1;
            loop_state.consecutive_no_gain += 1;
            loop_state.phase = TargetLoopPhase::Idle;
            loop_state.round_history.push(TargetRoundAuditRecord {
                round_index: loop_state.steps_executed,
                attempt_id,
                parent_version_id: frozen_parent.parent_version_id.clone(),
                contract_id: contract.id.clone(),
                contract_sha256: contract.contract_sha256.clone(),
                actor: cfg
                    .assigned_agent_id
                    .clone()
                    .unwrap_or_else(|| cfg.role_id.clone()),
                work_item_id: wi.id.clone(),
                run_id: run_id_opt,
                operation_id: op_id_for_wi,
                candidate_version_id: None,
                artifact_sha256: Some(cand_sha),
                baseline_median: None,
                candidate_median: None,
                relative_gain: None,
                holdout_passed: false,
                budget_usage: gen_usage,
                decision_verdict: EvaluationVerdict::Rejected,
                promotion_stage: PromotionStage::Evaluated,
                promoted: false,
                stale_parent_detected: false,
                next_active_best_version_id: ptr.active_best_version_id.clone(),
                rationale: "provider produced no change vs copied baseline".to_string(),
                recorded_at: Utc::now(),
            });
            loop_state.updated_at = Utc::now();
            self.kernel.store.finish_target_attempt(
                loop_state,
                Some((WorkItemStatus::Rejected, "NoCandidateDiff")),
                &claimed_msgs,
                "NoCandidateDiff",
            )?;
            return Ok(AutonomousTargetStepReport {
                work_item_id: wi.id,
                generation_before: ptr.generation,
                generation_after: ptr.generation,
                promoted: false,
                awaiting_owner_approval: false,
                evaluation_id: None,
                rationale: "provider produced no change vs copied baseline".to_string(),
            });
        }

        if loop_state.phase != TargetLoopPhase::Evaluating {
            loop_state.phase = TargetLoopPhase::Evaluating;
            loop_state.updated_at = Utc::now();
            self.kernel
                .store
                .upsert_target_loop_state(&loop_state, "Evaluating")?;
        }

        let actual_changed_paths = Self::collect_workspace_changed_rel_paths(
            &cand_ws,
            &cfg.candidate_rel_path,
            baseline_copy_sha.as_deref(),
        )?;
        let changed_for_decision = if actual_changed_paths.is_empty() {
            vec![rsi_core::normalize_rel_path(&cfg.candidate_rel_path)]
        } else {
            actual_changed_paths
        };

        let tcfg = self.kernel.get_task_autonomous_config(&cfg.task_id)?;
        let eff_require_gain =
            cfg.require_measurable_gain || tcfg.as_ref().is_some_and(|c| c.require_measurable_gain);
        let label = if contract.promotion_path == PromotionPath::AutoIfVerifiedGain {
            format!("gen-{}", ptr.generation + 1)
        } else {
            format!("v{}-pending-owner", ptr.generation + 1)
        };

        let decision = match self.decide_and_apply_candidate(
            domain,
            UnifiedCandidateDecisionRequest {
                task_id: &cfg.task_id,
                work_item_id: &wi.id,
                goal_contract_id: Some(&cfg.goal_contract_id),
                frozen_parent: Some(frozen_parent.clone()),
                changed_rel_paths: Some(&changed_for_decision),
                version_label: label,
                artifact_ref: cand_file.display().to_string(),
                hypothesis: format!(
                    "Autonomous provider generation {} against frozen GoalContract '{}'",
                    ptr.generation + 1,
                    contract.id
                ),
                diff_summary: Some(format!(
                    "provider modified [{}]",
                    changed_for_decision.join(",")
                )),
                commit_sha: None,
                eval_dir: &cfg.eval_dir,
                samples: cfg.bench_samples,
                require_measurable_gain: eff_require_gain,
                min_relative_gain_override: cfg.min_relative_gain_override,
                num_comparisons_for_correction: cfg.max_steps.max(1),
                reject_if_gain_gt: contract.reject_if_gain_gt,
                allow_offline_retest: true,
                allow_auto_promote: true,
                enforce_writable_allowlist: false,
                trial_executed: false,
                budget_usage: gen_usage,
            },
        ) {
            Ok(d) => d,
            Err(e) => {
                // Only a definite candidate rejection can close this attempt.
                // Never convert storage failures, uncertainty or owner gates into retries.
                if matches!(
                    e,
                    RsiError::PermissionDenied(_) | RsiError::AcceptanceRejected(_)
                ) {
                    if !claimed_msgs.is_empty() {
                        Self::prepare_inbox_replies(
                            &mut claimed_msgs,
                            TaskMessageStatus::Rejected,
                            &format!("candidate rejected by kernel gate: {e}"),
                            run_id_opt.as_deref(),
                        );
                    }
                    loop_state.phase = TargetLoopPhase::Idle;
                    loop_state.stop_reason = Some("candidate_gate_rejected".into());
                    let issue = if matches!(e, RsiError::PermissionDenied(_))
                        && !contract.writable_paths.is_empty()
                        && validate_candidate_paths_default_deny(
                            &changed_for_decision,
                            &contract.writable_paths,
                        )
                        .is_err()
                    {
                        TargetAttemptIssueKind::PathRejected
                    } else {
                        TargetAttemptIssueKind::GateRejected
                    };
                    loop_state.last_attempt_issue = issue_for(issue);
                    self.kernel.store.finish_target_attempt(
                        loop_state,
                        Self::review_update(false, false),
                        &claimed_msgs,
                        "CandidateGateRejected",
                    )?;
                }
                return Err(e);
            }
        };

        let rationale = if decision.awaits_owner_activation {
            format!(
                "Verified without auto-adopt ({}); promotion held pending Owner approval",
                decision.evaluation.rationale
            )
        } else {
            decision.evaluation.rationale.clone()
        };

        if !claimed_msgs.is_empty() {
            let reply_text = match inbox_reply_opt {
                Some((_, rep)) => format!("{rep} | eval: {rationale}"),
                None => format!("rules_changed={rules_changed}; eval: {rationale}"),
            };
            let status = if decision.promoted || decision.awaits_owner_activation || rules_changed {
                TaskMessageStatus::Applied
            } else {
                TaskMessageStatus::Rejected
            };
            Self::prepare_inbox_replies(
                &mut claimed_msgs,
                status,
                &reply_text,
                run_id_opt.as_deref(),
            );
        }

        loop_state.steps_executed += 1;
        if decision.promoted {
            loop_state.promotions += 1;
            loop_state.consecutive_no_gain = 0;
        } else {
            loop_state.consecutive_no_gain += 1;
        }
        loop_state.phase = if decision.awaits_owner_activation {
            TargetLoopPhase::Paused
        } else {
            TargetLoopPhase::Idle
        };
        if decision.awaits_owner_activation {
            loop_state.pending_approval_version_id = Some(decision.candidate_version.id.clone());
            loop_state.stop_reason = Some("awaiting_owner_approval".to_string());
        } else {
            loop_state.pending_approval_version_id = None;
        }
        loop_state.round_history.push(TargetRoundAuditRecord {
            round_index: loop_state.steps_executed,
            attempt_id,
            parent_version_id: frozen_parent.parent_version_id,
            contract_id: contract.id,
            contract_sha256: contract.contract_sha256,
            actor: cfg
                .assigned_agent_id
                .clone()
                .unwrap_or_else(|| cfg.role_id.clone()),
            work_item_id: wi.id.clone(),
            run_id: run_id_opt.clone(),
            operation_id: op_id_for_wi,
            candidate_version_id: Some(decision.candidate_version.id),
            artifact_sha256: Some(cand_sha),
            baseline_median: Some(decision.comparison.baseline_median),
            candidate_median: Some(decision.comparison.candidate_median),
            relative_gain: Some(decision.comparison.relative_gain),
            holdout_passed: decision.comparison.holdout_passed,
            budget_usage: decision.experiment.budget_usage.clone(),
            decision_verdict: decision.evaluation.verdict,
            promotion_stage: decision.promotion_stage,
            promoted: decision.promoted,
            stale_parent_detected: decision.stale_parent_detected,
            next_active_best_version_id: decision.best_pointer.active_best_version_id.clone(),
            rationale: rationale.clone(),
            recorded_at: Utc::now(),
        });
        loop_state.updated_at = Utc::now();
        self.kernel.store.finish_target_attempt(
            loop_state,
            Self::review_update(decision.promoted, decision.awaits_owner_activation),
            &claimed_msgs,
            "RoundCompleted",
        )?;

        Ok(AutonomousTargetStepReport {
            work_item_id: wi.id,
            generation_before: ptr.generation,
            generation_after: decision.best_pointer.generation,
            promoted: decision.promoted,
            awaiting_owner_approval: decision.awaits_owner_activation,
            evaluation_id: Some(decision.evaluation.id),
            rationale,
        })
    }

    pub async fn run_autonomous_target_loop(
        &self,
        domain: &dyn DomainPack,
        cfg: &AutonomousTargetLoopConfig,
    ) -> Result<AutonomousTargetLoopReport, RsiError> {
        self.run_target_stage(domain, cfg, None).await
    }

    async fn run_target_stage(
        &self,
        domain: &dyn DomainPack,
        cfg: &AutonomousTargetLoopConfig,
        continuous: Option<&InfiniteTargetLoopConfig>,
    ) -> Result<AutonomousTargetLoopReport, RsiError> {
        let mut reports = Vec::new();
        let mut promotions = 0u32;
        let persisted = self.kernel.store.get_target_loop_state(&cfg.task_id)?;
        let mut consecutive_no_gain = persisted
            .as_ref()
            .map(|s| s.consecutive_no_gain)
            .unwrap_or(0);
        let tcfg = self.kernel.get_task_autonomous_config(&cfg.task_id)?;
        let eff_max_gens = tcfg
            .as_ref()
            .map(|c| cfg.max_generations.min(c.max_generations))
            .unwrap_or(cfg.max_generations);
        // Persistent no-gain limits apply to bounded runs only.
        let max_no_gain = tcfg
            .as_ref()
            .filter(|_| continuous.is_none())
            .map(|c| c.max_consecutive_no_gain);
        let mut stop_reason = "max_steps_reached".to_string();

        if let Some(ref st) = persisted {
            if st.pending_approval_version_id.is_some()
                || st.stop_reason.as_deref() == Some("awaiting_owner_approval")
            {
                let cur_ptr = self
                    .kernel
                    .store
                    .get_task_best_pointer(&cfg.task_id)?
                    .ok_or_else(|| RsiError::NotFound {
                        entity: "TaskBestPointer",
                        id: cfg.task_id.clone(),
                    })?;
                if self.is_awaiting_owner_approval(st, &cur_ptr)? {
                    return Ok(AutonomousTargetLoopReport {
                        steps_executed: 0,
                        promotions: 0,
                        stop_reason: "awaiting_owner_approval".to_string(),
                        final_best_pointer: cur_ptr,
                        step_reports: reports,
                    });
                }
            }
        }

        // Keep cfg.max_steps intact for multiple-comparison correction.
        let steps = cfg.max_steps.max(1);
        let stage_steps = continuous.map_or(steps, |c| {
            steps.min(c.generations_per_stage.max(1) as usize)
        });
        let generation_limit = match continuous {
            None => Some(eff_max_gens),
            Some(c) => c
                .total_max_generations
                .into_iter()
                .chain(tcfg.as_ref().map(|policy| policy.max_generations))
                .min(),
        };
        let mut committed = self.committed_review_id(persisted.as_ref())?;
        for _ in 0..stage_steps {
            let settle_only = committed.take();
            if let Some(limit) = generation_limit.filter(|_| settle_only.is_none()) {
                let ptr = self
                    .kernel
                    .store
                    .get_task_best_pointer(&cfg.task_id)?
                    .ok_or_else(|| RsiError::NotFound {
                        entity: "TaskBestPointer",
                        id: cfg.task_id.clone(),
                    })?;
                if ptr.confirmed_gain_generations >= limit {
                    stop_reason = format!("max_generations_reached ({limit})");
                    break;
                }
            }
            if let Some(lim) = max_no_gain.filter(|_| settle_only.is_none()) {
                if consecutive_no_gain >= lim {
                    stop_reason = format!("max_consecutive_no_gain_reached ({lim})");
                    break;
                }
            }
            if settle_only.is_none() && self.is_task_budget_exhausted(&cfg.task_id)? {
                stop_reason = "budget_exhausted".to_string();
                break;
            }

            match self
                .run_target_step(domain, cfg, settle_only.as_deref())
                .await
            {
                Ok(step) => {
                    if step.promoted {
                        promotions += 1;
                        consecutive_no_gain = 0;
                    } else {
                        consecutive_no_gain += 1;
                    }
                    let awaiting = step.awaiting_owner_approval;
                    reports.push(step);
                    if awaiting {
                        stop_reason = "awaiting_owner_approval".to_string();
                        break;
                    }
                }
                Err(RsiError::CapacityUnavailable { .. }) => {
                    stop_reason = "awaiting_resource".to_string();
                    break;
                }
                Err(e) => return Err(e),
            }
        }

        if let Some(mut st) = self.kernel.store.get_target_loop_state(&cfg.task_id)? {
            st.phase = if stop_reason == "awaiting_owner_approval" {
                TargetLoopPhase::Paused
            } else if stop_reason == "awaiting_resource" {
                TargetLoopPhase::Stopped
            } else {
                TargetLoopPhase::Completed
            };
            st.stop_reason = Some(stop_reason.clone());
            st.updated_at = Utc::now();
            self.kernel
                .store
                .upsert_target_loop_state(&st, "LoopFinished")?;
        }

        let final_best_pointer = self
            .kernel
            .store
            .get_task_best_pointer(&cfg.task_id)?
            .ok_or_else(|| RsiError::NotFound {
                entity: "TaskBestPointer",
                id: cfg.task_id.clone(),
            })?;

        Ok(AutonomousTargetLoopReport {
            steps_executed: reports.len(),
            promotions,
            stop_reason,
            final_best_pointer,
            step_reports: reports,
        })
    }

    fn default_loop_state(task_id: &str, goal_contract_id: &str) -> TargetLoopState {
        TargetLoopState {
            task_id: task_id.to_string(),
            goal_contract_id: goal_contract_id.to_string(),
            phase: TargetLoopPhase::Idle,
            current_attempt_id: None,
            locked_parent: None,
            last_work_item_id: None,
            last_operation_id: None,
            baseline_copy_sha256: None,
            pending_approval_version_id: None,
            last_attempt_issue: None,
            locked_target_path_sha256: None,
            steps_executed: 0,
            promotions: 0,
            consecutive_no_gain: 0,
            stop_reason: None,
            wake_reason: None,
            round_history: Vec::new(),
            infinite_mode: false,
            rest_duration_secs: None,
            next_wake_at: None,
            last_wake_decision: None,
            last_wake_reason: None,
            cycles_completed: 0,
            rest_cycles: 0,
            wake_history: Vec::new(),
            last_change_fingerprint: None,
            updated_at: Utc::now(),
        }
    }

    pub fn compute_change_fingerprint(
        &self,
        cfg: &InfiniteTargetLoopConfig,
    ) -> Result<String, RsiError> {
        let task = self.kernel.store.get_task(&cfg.stage.task_id)?;
        let contract = self
            .kernel
            .store
            .get_goal_contract(&cfg.stage.goal_contract_id)?;
        let ptr = self
            .kernel
            .store
            .get_task_best_pointer(&cfg.stage.task_id)?;
        let mut fleet: Vec<String> = self
            .kernel
            .store
            .list_tasks()?
            .into_iter()
            .map(|t| {
                let p_gen = self
                    .kernel
                    .store
                    .get_task_best_pointer(&t.id)
                    .ok()
                    .flatten()
                    .map(|p| format!("{}:{}", p.generation, p.active_best_version_id))
                    .unwrap_or_default();
                format!(
                    "{}:{:?}:{}:{}:{}",
                    t.id, t.status, t.current_goal_rev_id, t.current_harness_rev_id, p_gen
                )
            })
            .collect();
        fleet.sort();
        let mut sessions_sig: Vec<String> = self
            .kernel
            .store
            .list_managed_sessions(Some(&cfg.stage.task_id))
            .unwrap_or_default()
            .into_iter()
            .map(|m| {
                format!(
                    "{}:{}:{}:{}:{}",
                    m.id,
                    m.status.as_str(),
                    m.updated_at.to_rfc3339(),
                    m.dsh_session_id.as_deref().unwrap_or(""),
                    m.notes.as_deref().unwrap_or("")
                )
            })
            .collect();
        sessions_sig.sort();
        let raw = format!(
            "task={}|g={}|h={}|c={}|ptr={}|fleet={}|workers={}",
            task.id,
            task.current_goal_rev_id,
            task.current_harness_rev_id,
            contract.contract_sha256,
            ptr.map(|p| format!(
                "{}:{}:{}",
                p.version, p.generation, p.active_best_version_id
            ))
            .unwrap_or_default(),
            fleet.join(";"),
            sessions_sig.join(";")
        );
        Ok(sha256_hex(raw.as_bytes()))
    }

    fn sync_promoted_artifact(&self, task_id: &str, dest: &Path) -> Result<(), RsiError> {
        let Some(ptr) = self.kernel.store.get_task_best_pointer(task_id)? else {
            return Ok(());
        };
        let tv = self
            .kernel
            .store
            .get_target_version(&ptr.active_best_version_id)?;
        let bytes = std::fs::read(&tv.artifact_ref).map_err(|e| {
            RsiError::StorageError(format!(
                "read promoted artifact '{}' for sync: {e}",
                tv.artifact_ref
            ))
        })?;
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| RsiError::StorageError(format!("create sync parent dir: {e}")))?;
        }
        let tmp = dest.with_extension("sync.tmp");
        std::fs::write(&tmp, &bytes)
            .map_err(|e| RsiError::StorageError(format!("write sync temp artifact: {e}")))?;
        std::fs::rename(&tmp, dest)
            .map_err(|e| RsiError::StorageError(format!("rename sync artifact: {e}")))?;
        Ok(())
    }

    fn is_task_budget_exhausted(&self, task_id: &str) -> Result<bool, RsiError> {
        let task = self.kernel.store.get_task(task_id)?;
        let harness = self
            .kernel
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;
        let bsnap = self.kernel.budget.snapshot(task_id, &harness.resources)?;
        Ok(bsnap
            .tokens_limit
            .is_some_and(|l| bsnap.tokens_used.saturating_add(bsnap.tokens_reserved) >= l)
            || bsnap.cost_usd_micros_limit.is_some_and(|l| {
                bsnap
                    .cost_usd_micros_used
                    .saturating_add(bsnap.cost_usd_micros_reserved)
                    >= l
            })
            || bsnap
                .wall_ms_limit
                .is_some_and(|l| bsnap.wall_ms_used.saturating_add(bsnap.wall_ms_reserved) >= l)
            || bsnap
                .gpu_ms_limit
                .is_some_and(|l| bsnap.gpu_ms_used.saturating_add(bsnap.gpu_ms_reserved) >= l)
            || bsnap.external_requests_limit.is_some_and(|l| {
                bsnap
                    .external_requests_used
                    .saturating_add(bsnap.external_requests_reserved)
                    >= l
            }))
    }

    fn is_awaiting_owner_approval(
        &self,
        st: &TargetLoopState,
        ptr: &TaskBestPointer,
    ) -> Result<bool, RsiError> {
        // STOP or a temporary wait may replace stop_reason while approval is pending.
        match st.pending_approval_version_id.as_deref() {
            Some(vid) => Ok(ptr.active_best_version_id != vid
                && self.kernel.store.get_target_version(vid)?.state
                    == TargetVersionState::Evaluated),
            None => Ok(st.stop_reason.as_deref() == Some("awaiting_owner_approval")),
        }
    }

    fn stop_file_triggered(&self, cfg: &InfiniteTargetLoopConfig) -> bool {
        if cfg.stop_file.as_ref().is_some_and(|p| p.exists()) {
            return true;
        }
        if self.kernel.blobs.root_dir().join("STOP").exists() {
            return true;
        }
        self.kernel
            .get_autonomous_policy()
            .ok()
            .flatten()
            .and_then(|pol| pol.stop_file)
            .is_some_and(|p| Path::new(&p).exists())
    }

    pub fn evaluate_infinite_wake(
        &self,
        cfg: &InfiniteTargetLoopConfig,
        total_cycles: u32,
        _last_goal_rev_id: Option<&str>,
        _last_harness_rev_id: Option<&str>,
    ) -> Result<(WakeDecisionKind, String), RsiError> {
        if self.stop_file_triggered(cfg) {
            return Ok((WakeDecisionKind::Stop, "stop_file_detected".to_string()));
        }
        if let Some(max_c) = cfg.max_cycles {
            if total_cycles >= max_c {
                return Ok((
                    WakeDecisionKind::Stop,
                    format!("max_cycles_reached ({max_c})"),
                ));
            }
        }
        let task = self.kernel.store.get_task(&cfg.stage.task_id)?;
        if matches!(
            task.status,
            TaskStatus::Cancelled | TaskStatus::Completed | TaskStatus::Archived
        ) {
            return Ok((
                WakeDecisionKind::Stop,
                format!("task_status_{:?}", task.status),
            ));
        }
        let ptr = self
            .kernel
            .store
            .get_task_best_pointer(&cfg.stage.task_id)?
            .ok_or_else(|| RsiError::NotFound {
                entity: "TaskBestPointer",
                id: cfg.stage.task_id.clone(),
            })?;
        if matches!(
            task.status,
            TaskStatus::Waiting | TaskStatus::Paused | TaskStatus::Draft
        ) {
            return Ok((
                WakeDecisionKind::RestAgain,
                format!("task_status_{:?}", task.status),
            ));
        }
        let ops = self
            .kernel
            .store
            .list_operations(Some(&cfg.stage.task_id))?;
        if ops.iter().any(|op| {
            matches!(
                op.state,
                OperationState::Dispatching
                    | OperationState::Acknowledged
                    | OperationState::Running
                    | OperationState::Unknown
                    | OperationState::Unresolved
            )
        }) {
            return Ok((
                WakeDecisionKind::RestAgain,
                "unresolved_operation_pending".to_string(),
            ));
        }
        let loop_state = self
            .kernel
            .store
            .get_target_loop_state(&cfg.stage.task_id)?;
        if let Some(ref st) = loop_state {
            if self.is_awaiting_owner_approval(st, &ptr)? {
                return Ok((
                    WakeDecisionKind::RestAgain,
                    "awaiting_owner_approval".to_string(),
                ));
            }
        }
        if self.committed_review_id(loop_state.as_ref())?.is_some() {
            return Ok((
                WakeDecisionKind::Continue,
                "recover_committed_review".into(),
            ));
        }
        if let Some(total_gens) = cfg.total_max_generations {
            if ptr.confirmed_gain_generations >= total_gens {
                return Ok((
                    WakeDecisionKind::Stop,
                    format!("total_max_generations_reached ({total_gens})"),
                ));
            }
        }
        if let Some(policy) = self.kernel.get_task_autonomous_config(&cfg.stage.task_id)? {
            if ptr.confirmed_gain_generations >= policy.max_generations {
                return Ok((
                    WakeDecisionKind::RestAgain,
                    format!("task_generation_limit_reached ({})", policy.max_generations),
                ));
            }
        }
        if self.is_task_budget_exhausted(&cfg.stage.task_id)? {
            return Ok((
                WakeDecisionKind::RestAgain,
                "budget_exhausted_waiting_revision".to_string(),
            ));
        }
        let pending_msgs = self
            .kernel
            .store
            .list_task_messages(&cfg.stage.task_id, Some(TaskMessageStatus::Pending))?;
        if !pending_msgs.is_empty() {
            return Ok((
                WakeDecisionKind::Continue,
                format!("pending_inbox_messages ({})", pending_msgs.len()),
            ));
        }
        // A completed run or decision can be pending consumption even if all
        // external inputs are unchanged. STOP, owner and operation gates precede this.
        if loop_state
            .as_ref()
            .is_some_and(|s| s.current_attempt_id.is_some())
        {
            return Ok((WakeDecisionKind::Continue, "resume_attempt".to_string()));
        }
        if cfg.wait_for_changes {
            let cur_fp = self.compute_change_fingerprint(cfg)?;
            if loop_state
                .as_ref()
                .and_then(|st| st.last_change_fingerprint.as_deref())
                == Some(cur_fp.as_str())
            {
                return Ok((
                    WakeDecisionKind::RestAgain,
                    "no_changes_detected_resting".to_string(),
                ));
            }
        }
        Ok((
            WakeDecisionKind::Continue,
            "ready_for_next_stage".to_string(),
        ))
    }

    async fn interruptible_rest(
        &self,
        cfg: &InfiniteTargetLoopConfig,
        wake_at: chrono::DateTime<Utc>,
    ) {
        let poll = if cfg.sleep_poll_interval.is_zero() {
            std::time::Duration::from_millis(50)
        } else {
            cfg.sleep_poll_interval
        };
        while Utc::now() < wake_at {
            if self.stop_file_triggered(cfg) {
                break;
            }
            if self
                .kernel
                .store
                .list_task_messages(&cfg.stage.task_id, Some(TaskMessageStatus::Pending))
                .is_ok_and(|v| !v.is_empty())
            {
                break;
            }
            if self
                .kernel
                .store
                .get_task(&cfg.stage.task_id)
                .is_ok_and(|t| {
                    matches!(
                        t.status,
                        TaskStatus::Cancelled | TaskStatus::Completed | TaskStatus::Archived
                    )
                })
            {
                break;
            }
            let remaining = (wake_at - Utc::now())
                .to_std()
                .unwrap_or(std::time::Duration::ZERO);
            if remaining.is_zero() {
                break;
            }
            tokio::time::sleep(remaining.min(poll)).await;
        }
    }

    fn sync_task_org_from_cand_ws(
        &self,
        task_id: &str,
        cand_ws: &Path,
        run_opt: Option<&Run>,
    ) -> bool {
        let path = cand_ws.join("task_org.json");
        let mut org = match std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<TaskOrgState>(&raw).ok())
        {
            Some(mut parsed) => {
                parsed.task_id = task_id.to_string();
                parsed
            }
            None => return false,
        };
        if let Some(run) = run_opt {
            if org.lead_session_id.is_none() {
                org.lead_session_id = Some(run.session_id.clone());
            }
            for role in &mut org.roles {
                if !role.session_ids.contains(&run.session_id) {
                    role.session_ids.push(run.session_id.clone());
                }
            }
        }
        org.updated_at = Utc::now();
        self.kernel.store.upsert_task_org_state(&org).is_ok()
    }

    fn load_or_init_task_rules(ws_rules_path: &Path, task_id: &str) -> Result<String, RsiError> {
        match std::fs::read_to_string(ws_rules_path) {
            Ok(content) if !content.trim().is_empty() => return Ok(content),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(RsiError::StorageError(format!("read task rules: {e}"))),
        }
        let default_rules = format!(
            "# Task Working Rules ({task_id})\n\n\
             - Stay strictly within GoalContract writable_paths and task-owned workspace.\n\
             - Never modify L4B_CORE_PREFIXES, frozen PackManifest evaluators, HoldoutVault, or NO_SUBMIT gates.\n"
        );
        if let Some(parent) = ws_rules_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| RsiError::StorageError(format!("create task rules directory: {e}")))?;
        }
        std::fs::write(ws_rules_path, &default_rules)
            .map_err(|e| RsiError::StorageError(format!("initialize task rules: {e}")))?;
        Ok(default_rules)
    }

    fn parse_inbox_reply_file(cand_ws: &Path) -> Option<(TaskMessageStatus, String)> {
        let path = cand_ws.join("inbox_reply.json");
        let raw = std::fs::read_to_string(path).ok()?;
        let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
        let status_str = val
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("Applied");
        let status = if status_str.eq_ignore_ascii_case("rejected") {
            TaskMessageStatus::Rejected
        } else {
            TaskMessageStatus::Applied
        };
        let reply = val
            .get("reply")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Inbox instruction processed.".to_string());
        Some((status, reply))
    }

    fn prepare_inbox_replies(
        msgs: &mut [TaskMessage],
        status: TaskMessageStatus,
        reply: &str,
        run_id: Option<&str>,
    ) {
        let now = Utc::now();
        for msg in msgs.iter_mut() {
            msg.status = status;
            msg.reply = Some(reply.to_string());
            if let Some(rid) = run_id {
                msg.handled_by_run_id = Some(rid.to_string());
            }
            msg.updated_at = now;
        }
    }

    fn push_wake_record(
        history: &mut Vec<WakeCheckRecord>,
        cycle_index: u32,
        decision: WakeDecisionKind,
        reason: &str,
        next_wake_at: Option<chrono::DateTime<Utc>>,
    ) {
        history.push(WakeCheckRecord {
            cycle_index,
            checked_at: Utc::now(),
            decision,
            reason: reason.to_string(),
            next_wake_at,
        });
        if history.len() > 50 {
            let drop_n = history.len() - 50;
            history.drain(0..drop_n);
        }
    }

    pub async fn run_infinite_wake_tick(
        &self,
        domain: &dyn DomainPack,
        cfg: &InfiniteTargetLoopConfig,
        total_wake_checks: u32,
        last_goal_rev: &mut Option<String>,
        last_harness_rev: &mut Option<String>,
    ) -> Result<InfiniteWakeTickOutcome, RsiError> {
        let rest_secs = cfg.rest_duration.as_secs();
        let rest_chrono = chrono::Duration::from_std(cfg.rest_duration)
            .unwrap_or_else(|_| chrono::Duration::seconds(60));
        let (decision, reason) = self.evaluate_infinite_wake(
            cfg,
            total_wake_checks,
            last_goal_rev.as_deref(),
            last_harness_rev.as_deref(),
        )?;

        let mut st = self
            .kernel
            .store
            .get_target_loop_state(&cfg.stage.task_id)?
            .unwrap_or_else(|| {
                Self::default_loop_state(&cfg.stage.task_id, &cfg.stage.goal_contract_id)
            });
        st.infinite_mode = true;
        st.rest_duration_secs = Some(rest_secs);
        st.last_wake_decision = Some(decision);
        st.last_wake_reason = Some(reason.clone());

        match decision {
            WakeDecisionKind::Stop => {
                Self::push_wake_record(
                    &mut st.wake_history,
                    total_wake_checks,
                    decision,
                    &reason,
                    None,
                );
                if st.current_attempt_id.is_none() {
                    st.phase = TargetLoopPhase::Stopped;
                }
                st.next_wake_at = None;
                st.stop_reason = Some(reason.clone());
                st.wake_reason = Some("infinite_stopped".to_string());
                st.updated_at = Utc::now();
                self.kernel
                    .store
                    .upsert_target_loop_state(&st, "InfiniteStopped")?;
                Ok(InfiniteWakeTickOutcome {
                    decision,
                    reason,
                    next_wake_at: None,
                    stage_executed: false,
                    steps_executed: 0,
                    promotions: 0,
                    rest_incremented: false,
                    stop_immediately: true,
                })
            }
            WakeDecisionKind::RestAgain => {
                let wake_at = Utc::now() + rest_chrono;
                st.rest_cycles += 1;
                if cfg.wait_for_changes && st.last_change_fingerprint.is_none() {
                    if let Ok(fp) = self.compute_change_fingerprint(cfg) {
                        st.last_change_fingerprint = Some(fp);
                    }
                }
                Self::push_wake_record(
                    &mut st.wake_history,
                    total_wake_checks + 1,
                    decision,
                    &reason,
                    Some(wake_at),
                );
                if st.current_attempt_id.is_none() {
                    st.phase = TargetLoopPhase::Resting;
                }
                st.next_wake_at = Some(wake_at);
                st.stop_reason = Some(reason.clone());
                st.wake_reason = Some(format!("rest_again: {reason}"));
                st.updated_at = Utc::now();
                self.kernel
                    .store
                    .upsert_target_loop_state(&st, "WakeRestAgain")?;
                Ok(InfiniteWakeTickOutcome {
                    decision,
                    reason,
                    next_wake_at: Some(wake_at),
                    stage_executed: false,
                    steps_executed: 0,
                    promotions: 0,
                    rest_incremented: true,
                    stop_immediately: false,
                })
            }
            WakeDecisionKind::Continue => {
                let task_now = self.kernel.store.get_task(&cfg.stage.task_id)?;
                let rev_changed = last_goal_rev
                    .as_deref()
                    .is_some_and(|g| g != task_now.current_goal_rev_id)
                    || last_harness_rev
                        .as_deref()
                        .is_some_and(|h| h != task_now.current_harness_rev_id);
                if rev_changed || cfg.wait_for_changes {
                    st.consecutive_no_gain = 0;
                }
                *last_goal_rev = Some(task_now.current_goal_rev_id);
                *last_harness_rev = Some(task_now.current_harness_rev_id);
                st.last_change_fingerprint = None;

                Self::push_wake_record(
                    &mut st.wake_history,
                    total_wake_checks,
                    decision,
                    &reason,
                    None,
                );
                if st.current_attempt_id.is_none() {
                    st.phase = TargetLoopPhase::Idle;
                }
                st.next_wake_at = None;
                st.stop_reason = None;
                st.wake_reason = Some("wake_continue".to_string());
                st.updated_at = Utc::now();
                self.kernel
                    .store
                    .upsert_target_loop_state(&st, "WakeContinue")?;

                let (steps_exec, proms, stage_note) = match self
                    .run_target_stage(domain, &cfg.stage, Some(cfg))
                    .await
                {
                    Ok(rep) => (rep.steps_executed, rep.promotions, rep.stop_reason),
                    Err(RsiError::OneShotResendBlocked { reason: r, .. }) => {
                        (0, 0, format!("unresolved_operation: {r}"))
                    }
                    Err(RsiError::ProviderError(msg)) => (0, 0, format!("provider_error: {msg}")),
                    Err(e @ (RsiError::PermissionDenied(_) | RsiError::AcceptanceRejected(_))) => {
                        // WakeContinue cleared stop_reason before running the stage.
                        // Propagate errors outside the just-settled candidate gate.
                        let reason = self
                            .kernel
                            .store
                            .get_target_loop_state(&cfg.stage.task_id)?
                            .filter(|state| {
                                state.phase == TargetLoopPhase::Idle
                                    && state.current_attempt_id.is_none()
                            })
                            .and_then(|state| state.stop_reason);
                        match reason.as_deref() {
                            Some(tag @ ("candidate_gate_rejected" | "missing_candidate_file")) => {
                                (0, 0, tag.to_string())
                            }
                            _ => return Err(e),
                        }
                    }
                    Err(e) => return Err(e),
                };

                if proms > 0 {
                    if let Some(ref dest) = cfg.sync_active_best_to {
                        let _ = self.sync_promoted_artifact(&cfg.stage.task_id, dest);
                    }
                }

                let next_total_checks = total_wake_checks + 1;
                let stop_now = self.stop_file_triggered(cfg)
                    || cfg.max_cycles.is_some_and(|m| next_total_checks >= m);

                let mut post_st = self
                    .kernel
                    .store
                    .get_target_loop_state(&cfg.stage.task_id)?
                    .unwrap_or_else(|| {
                        Self::default_loop_state(&cfg.stage.task_id, &cfg.stage.goal_contract_id)
                    });
                post_st.infinite_mode = true;
                post_st.rest_duration_secs = Some(rest_secs);
                post_st.cycles_completed += 1;

                if cfg.wait_for_changes {
                    if let Ok(fp) = self.compute_change_fingerprint(cfg) {
                        post_st.last_change_fingerprint = Some(fp);
                    }
                }

                let wake_at = if stop_now {
                    None
                } else {
                    Some(Utc::now() + rest_chrono)
                };
                if let Some(w) = wake_at {
                    if post_st.current_attempt_id.is_none() {
                        post_st.phase = TargetLoopPhase::Resting;
                    }
                    post_st.next_wake_at = Some(w);
                    post_st.wake_reason = Some(format!("stage_done_resting_{rest_secs}s"));
                } else {
                    post_st.next_wake_at = None;
                }
                post_st.stop_reason = Some(stage_note.clone());
                post_st.updated_at = Utc::now();
                self.kernel
                    .store
                    .upsert_target_loop_state(&post_st, "EnteringRest")?;

                Ok(InfiniteWakeTickOutcome {
                    decision,
                    reason: stage_note,
                    next_wake_at: wake_at,
                    stage_executed: true,
                    steps_executed: steps_exec,
                    promotions: proms,
                    rest_incremented: false,
                    stop_immediately: stop_now,
                })
            }
        }
    }

    pub async fn run_infinite_target_loop(
        &self,
        domain: &dyn DomainPack,
        cfg: &InfiniteTargetLoopConfig,
    ) -> Result<InfiniteTargetLoopReport, RsiError> {
        let rest_secs = cfg.rest_duration.as_secs();
        let mut st = self
            .kernel
            .store
            .get_target_loop_state(&cfg.stage.task_id)?
            .unwrap_or_else(|| {
                Self::default_loop_state(&cfg.stage.task_id, &cfg.stage.goal_contract_id)
            });
        st.infinite_mode = true;
        st.rest_duration_secs = Some(rest_secs);
        st.updated_at = Utc::now();
        self.kernel
            .store
            .upsert_target_loop_state(&st, "InfiniteModeStarted")?;

        let mut total_wake_checks: u32 = 0;
        let mut cycles_completed: u32 = st.cycles_completed;
        let mut rest_cycles: u32 = st.rest_cycles;
        let mut total_steps: usize = 0;
        let mut total_promotions: u32 = 0;
        let mut last_goal_rev: Option<String> = None;
        let mut last_harness_rev: Option<String> = None;
        let final_stop_reason: String;

        loop {
            let tick = self
                .run_infinite_wake_tick(
                    domain,
                    cfg,
                    total_wake_checks,
                    &mut last_goal_rev,
                    &mut last_harness_rev,
                )
                .await?;
            if tick.stage_executed {
                cycles_completed += 1;
                total_steps += tick.steps_executed;
                total_promotions += tick.promotions;
                total_wake_checks += 1;
            } else if tick.rest_incremented {
                rest_cycles += 1;
                total_wake_checks += 1;
            }
            if tick.decision == WakeDecisionKind::Stop {
                final_stop_reason = tick.reason;
                break;
            }
            if let Some(wake_at) = tick.next_wake_at {
                self.interruptible_rest(cfg, wake_at).await;
            }
        }

        let final_st = self
            .kernel
            .store
            .get_target_loop_state(&cfg.stage.task_id)?;
        let final_best_pointer = self
            .kernel
            .store
            .get_task_best_pointer(&cfg.stage.task_id)?
            .ok_or_else(|| RsiError::NotFound {
                entity: "TaskBestPointer",
                id: cfg.stage.task_id.clone(),
            })?;

        Ok(InfiniteTargetLoopReport {
            cycles_completed,
            rest_cycles,
            total_steps_executed: total_steps,
            total_promotions,
            stop_reason: final_stop_reason,
            final_best_pointer,
            wake_history: final_st.map(|s| s.wake_history).unwrap_or_default(),
        })
    }

    pub fn record_delayed_outcome(
        &self,
        rec: ProxyOutcomeRecord,
        min_pearson_r: f64,
        min_sign_agreement: f64,
    ) -> Result<ProxyCalibrationReport, RsiError> {
        self.kernel.store.insert_proxy_outcome(&rec)?;
        let history = self
            .kernel
            .store
            .list_proxy_outcomes_for_task(&rec.task_id)?;
        let report = RubricJudgeEngine::evaluate_proxy_calibration(
            &rec.task_id,
            &history,
            min_pearson_r,
            min_sign_agreement,
        )?;
        if report.drift_detected {
            for mut c in self
                .kernel
                .store
                .list_goal_contracts_for_task(&rec.task_id)?
            {
                if c.status == GoalContractStatus::Frozen {
                    c.status = GoalContractStatus::ProxyDrifted;
                    c.updated_at = Utc::now();
                    self.kernel
                        .store
                        .upsert_goal_contract(&c, "ProxyDriftDetected")?;
                }
            }
            let task = self.kernel.store.get_task(&rec.task_id)?;
            let _ = self.kernel.knowledge.add_entry(
                format!("Proxy drift detected for '{}'", rec.task_id),
                KnowledgeCategory::Fact,
                report.summary.clone(),
                rec.task_id,
                "delayed-feedback-monitor",
                vec![],
                "proxy-calibration",
                VerificationStatus::Verified,
                9_500,
                task.access_scope,
            );
        }
        Ok(report)
    }

    pub fn retroactive_revoke_target(
        &self,
        principal: &Principal,
        task_id: &str,
        goal_contract_id: Option<&str>,
        to_version_id: &str,
        reason: &str,
    ) -> Result<TaskBestPointer, RsiError> {
        let ptr = self.rollback_target_as(principal, task_id, to_version_id, reason)?;
        let task = self.kernel.store.get_task(task_id)?;

        let op = Operation {
            id: new_operation_id(),
            task_id: task_id.to_string(),
            goal_rev_id: task.current_goal_rev_id,
            work_item_id: None,
            run_id: None,
            kind: "retroactive_revoke".to_string(),
            target: to_version_id.to_string(),
            authorization_id: format!("owner:{}", principal.id),
            idempotency_key: format!("revoke:{task_id}:{to_version_id}:{}", ptr.version),
            input_digest: sha256_hex(reason.as_bytes()),
            authorization_scope: format!("task:{task_id}"),
            one_shot_strict: true,
            state: OperationState::Confirmed,
            dispatch_attempts: 1,
            provider_id: "owner-governance".to_string(),
            remote_op_id: None,
            receipt_ref: None,
            impact_scope: Some(reason.to_string()),
            error_note: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        self.kernel.store.insert_operation(&op)?;

        if let Some(cid) = goal_contract_id {
            let mut c = self.kernel.store.get_goal_contract(cid)?;
            c.status = GoalContractStatus::Revoked;
            c.updated_at = Utc::now();
            self.kernel
                .store
                .upsert_goal_contract(&c, "RetroactivelyRevoked")?;
        }
        Ok(ptr)
    }

    pub fn record_onboarding_cost(
        &self,
        task_id: &str,
        generation: u32,
        target_type: rsi_core::CandidateKind,
        wall_ms: u64,
        tokens_used: u64,
        human_interventions: u32,
    ) -> Result<OnboardingCostRecord, RsiError> {
        // Composite onboarding cost balances wall time, tokens, and human interventions.
        let composite_cost = (wall_ms as f64) * 0.001
            + (tokens_used as f64) * 0.01
            + (human_interventions as f64) * 100.0;
        let rec = OnboardingCostRecord {
            id: new_onboarding_cost_id(),
            generation,
            task_id: task_id.to_string(),
            target_type,
            wall_ms,
            tokens_used,
            human_interventions,
            composite_cost,
            created_at: Utc::now(),
        };
        self.kernel.store.insert_onboarding_cost(&rec)?;
        Ok(rec)
    }

    pub fn evaluate_onboarding_cost_trend(
        &self,
        split_generation: u32,
    ) -> Result<OnboardingTrendReport, RsiError> {
        let all = self.kernel.store.list_onboarding_costs()?;
        let early: Vec<f64> = all
            .iter()
            .filter(|r| r.generation < split_generation)
            .map(|r| r.composite_cost)
            .collect();
        let late: Vec<f64> = all
            .iter()
            .filter(|r| r.generation >= split_generation)
            .map(|r| r.composite_cost)
            .collect();
        if early.is_empty() || late.is_empty() {
            return Err(RsiError::InvalidInput(format!(
                "insufficient onboarding cost samples around split_generation={split_generation} (early={}, late={})",
                early.len(),
                late.len()
            )));
        }
        let (early_median_cost, _) = ExperimentEngine::compute_median_and_iqr_f64(&early);
        let (late_median_cost, _) = ExperimentEngine::compute_median_and_iqr_f64(&late);
        let (sig, z_score, p_value) = ExperimentEngine::mann_whitney_u_significant(
            &early,
            &late,
            MetricDirection::LowerIsBetter,
            0.05,
        );
        Ok(OnboardingTrendReport {
            early_count: early.len(),
            late_count: late.len(),
            early_median_cost,
            late_median_cost,
            significant_reduction: sig && late_median_cost < early_median_cost,
            p_value,
            z_score,
        })
    }
}

struct ExperimentComparisonInput(rsi_evaluation::ExperimentMeasurement);
