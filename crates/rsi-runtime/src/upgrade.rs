use crate::recovery::RecoveryReport;
use crate::scheduler::ActiveReleaseHandle;
use chrono::Utc;
use rsi_core::id::{new_evidence_id, new_proposal_id, new_release_id, next_id, sha256_hex};
use rsi_core::{
    ChangeProposal, EnvironmentSnapshot, Evaluation, EvaluationKind, EvaluationVerdict, Evidence,
    EvidenceOrigin, ExecutionOutcome, ImprovementLevel, OperationState, Principal, ProposalStatus,
    ReleaseState, RsiError, RuntimeRelease, VerificationStatus,
};
use rsi_evaluation::{AcceptanceEngine, ReleaseBenchmarkMetrics};
use rsi_storage::{BlobStore, SqliteStore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::process::Command;

#[derive(Debug, Clone, Copy, Default)]
pub struct ShadowGuard {
    pub allow_external_dispatch: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowVerificationReport {
    pub release_id: String,
    pub proposal_id: String,
    pub candidate_binary: String,
    pub binary_sha256: String,
    pub external_dispatch_blocked: bool,
    pub env_cleared: bool,
    pub network_proxy_blackholed: bool,
    pub temp_dir_isolated: bool,
    pub isolation_note: String,
    pub recovery_ok: bool,
    pub recovery_report: RecoveryReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateEvalSpec {
    pub worktree: PathBuf,
    pub build_cmd: Option<(PathBuf, Vec<String>)>,
    pub test_cmd: Option<(PathBuf, Vec<String>)>,
    pub binary_override: Option<PathBuf>,
    pub suite_name: String,
    pub timeout_secs: u64,
    pub require_measurable_gain: bool,
    pub min_relative_gain: f64,
    #[serde(default)]
    pub baseline_commit_sha: Option<String>,
    #[serde(default)]
    pub candidate_commit_sha: Option<String>,
    #[serde(default)]
    pub freeze_baseline_tests: bool,
    #[serde(default)]
    pub protect_eval_paths: bool,
    #[serde(default)]
    pub bench_samples: usize,
    #[serde(default)]
    pub sandbox_command: Vec<String>,
    #[serde(default)]
    pub require_sandbox: bool,
}

impl CandidateEvalSpec {
    pub fn for_worktree(worktree: impl Into<PathBuf>) -> Self {
        Self {
            worktree: worktree.into(),
            build_cmd: None,
            test_cmd: None,
            binary_override: None,
            suite_name: "cargo-workspace-and-handoff-bench".to_string(),
            timeout_secs: 300,
            require_measurable_gain: false,
            min_relative_gain: 0.0,
            baseline_commit_sha: None,
            candidate_commit_sha: None,
            freeze_baseline_tests: true,
            protect_eval_paths: true,
            bench_samples: 10,
            sandbox_command: Vec::new(),
            require_sandbox: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateEvaluationReport {
    pub release_id: String,
    pub baseline_release_id: String,
    pub baseline_metrics: ReleaseBenchmarkMetrics,
    pub candidate_metrics: ReleaseBenchmarkMetrics,
    pub regressions: Vec<String>,
    pub evaluation: Evaluation,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackReport {
    pub restored_release_id: String,
    pub displaced_release_id: String,
    pub preserved_operations_after_snapshot: usize,
    pub preserved_budget_entries_after_snapshot: usize,
}

#[derive(Clone)]
pub struct UpgradeSupervisor {
    store: SqliteStore,
    data_dir: PathBuf,
    active_release: Arc<RwLock<ActiveReleaseHandle>>,
}

impl UpgradeSupervisor {
    pub fn new(
        store: SqliteStore,
        data_dir: PathBuf,
        active_release: Arc<RwLock<ActiveReleaseHandle>>,
    ) -> Self {
        Self {
            store,
            data_dir,
            active_release,
        }
    }

    pub fn ensure_initial_release(&self) -> Result<RuntimeRelease, RsiError> {
        let existing = self.store.list_runtime_releases()?;
        let actives: Vec<&RuntimeRelease> = existing
            .iter()
            .filter(|r| r.state == ReleaseState::Active)
            .collect();
        if actives.len() > 1 {
            return Err(RsiError::IntegrityViolation(format!(
                "expected at most 1 Active release, found {}",
                actives.len()
            )));
        }
        if let Some(active) = actives.first() {
            return Ok((*active).clone());
        }
        if !existing.is_empty() {
            return Err(RsiError::IntegrityViolation(
                "runtime_releases table is non-empty but has no Active release".to_string(),
            ));
        }

        let now = Utc::now();
        let rel = RuntimeRelease {
            id: "V0.0.0".to_string(),
            version_label: "V0.0.0".to_string(),
            state: ReleaseState::Active,
            parent_release_id: None,
            proposal_id: None,
            artifact_ref: None,
            binary_sha256: None,
            commit_sha: None,
            git_branch: None,
            dispatch_owner_token: Some(next_id("own")),
            snapshot_event_seq: self.store.latest_event_seq()?,
            comparison_eval_id: None,
            decision_reason: Some("Initial V0 baseline release".to_string()),
            created_at: now,
            updated_at: now,
        };
        self.store.upsert_runtime_release(&rel, "Initialized")?;
        Ok(rel)
    }

    pub fn active_release(&self) -> Result<RuntimeRelease, RsiError> {
        let releases = self.store.list_runtime_releases()?;
        releases
            .into_iter()
            .find(|r| r.state == ReleaseState::Active)
            .ok_or_else(|| RsiError::NotFound {
                entity: "ActiveRuntimeRelease",
                id: "active".to_string(),
            })
    }

    pub fn register_release_binary(
        &self,
        release_id: &str,
        binary_path: &Path,
        principal: &Principal,
    ) -> Result<RuntimeRelease, RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot register release binary; Owner required",
                principal.id, principal.kind
            )));
        }
        let mut rel = self.store.get_runtime_release(release_id)?;
        if !binary_path.is_file() {
            return Err(RsiError::NotFound {
                entity: "ReleaseBinary",
                id: binary_path.display().to_string(),
            });
        }
        let (archived_path, archived_sha) =
            archive_release_binary(&self.data_dir, release_id, binary_path)?;
        rel.artifact_ref = Some(archived_path.display().to_string());
        rel.binary_sha256 = Some(archived_sha);
        rel.updated_at = Utc::now();
        self.store
            .upsert_runtime_release(&rel, "BinaryRegistered")?;
        Ok(rel)
    }

    pub fn register_initial_binary_if_missing(
        &self,
        binary_path: &Path,
    ) -> Result<RuntimeRelease, RsiError> {
        let mut rel = self.store.get_runtime_release("V0.0.0")?;
        if rel.artifact_ref.is_none() && binary_path.is_file() {
            let (archived_path, archived_sha) =
                archive_release_binary(&self.data_dir, &rel.id, binary_path)?;
            rel.artifact_ref = Some(archived_path.display().to_string());
            rel.binary_sha256 = Some(archived_sha);
            rel.updated_at = Utc::now();
            self.store
                .upsert_runtime_release(&rel, "BaselineBinaryRegistered")?;
        }
        Ok(rel)
    }

    pub fn ensure_release_commit_sha(
        &self,
        release_id: &str,
        commit_sha: &str,
    ) -> Result<RuntimeRelease, RsiError> {
        let mut rel = self.store.get_runtime_release(release_id)?;
        if rel.commit_sha.is_none() {
            rel.commit_sha = Some(commit_sha.to_string());
            rel.updated_at = Utc::now();
            self.store
                .upsert_runtime_release(&rel, "CommitShaRecorded")?;
        }
        Ok(rel)
    }

    pub fn measure_release_baseline(
        &self,
        release_id: &str,
        spec: &CandidateEvalSpec,
        blobs: &BlobStore,
    ) -> Result<ReleaseBenchmarkMetrics, RsiError> {
        let rel = self.store.get_runtime_release(release_id)?;
        let mut effective_spec = spec.clone();
        if let Ok(Some(raw_pol)) = self.store.get_meta("autonomous_policy") {
            if let Ok(pol) = serde_json::from_str::<rsi_core::AutonomousPolicy>(&raw_pol) {
                if spec.bench_samples < pol.min_bench_samples as usize {
                    return Err(RsiError::InvalidInput(format!(
                        "bench_samples ({}) is below AutonomousPolicy min_bench_samples ({})",
                        spec.bench_samples, pol.min_bench_samples
                    )));
                }
                if pol.isolation_mode == rsi_core::IsolationMode::ExternalSandbox {
                    if effective_spec.sandbox_command.is_empty() {
                        effective_spec.sandbox_command = pol.sandbox_command;
                    }
                    effective_spec.require_sandbox = true;
                }
            }
        }
        if effective_spec.binary_override.is_none() {
            if let Some(ref art) = rel.artifact_ref {
                let p = PathBuf::from(art);
                if p.is_file() {
                    effective_spec.binary_override = Some(p);
                }
            }
        }
        if effective_spec.baseline_commit_sha.is_none() {
            effective_spec.baseline_commit_sha = rel.commit_sha.clone();
        }
        if effective_spec.candidate_commit_sha.is_none() {
            effective_spec.candidate_commit_sha = rel.commit_sha.clone();
        }
        let (mut metrics, log_bytes) = measure_worktree_suite(&effective_spec)?;
        metrics.commit_sha = effective_spec
            .candidate_commit_sha
            .clone()
            .or(rel.commit_sha);
        if let Some(ref expected_sha) = rel.binary_sha256 {
            if !metrics.binary_sha256.is_empty() && &metrics.binary_sha256 != expected_sha {
                return Err(RsiError::IntegrityViolation(format!(
                    "baseline binary checksum mismatch for '{}': release has {}, measured {}",
                    release_id, expected_sha, metrics.binary_sha256
                )));
            }
        }
        let blob_wr = blobs.write_blob(&log_bytes)?;
        let record = serde_json::json!({
            "metrics": metrics,
            "log_blob": blob_wr.rel_path,
            "log_sha256": blob_wr.sha256,
        });
        let serialized = serde_json::to_string(&record)
            .map_err(|e| RsiError::StorageError(format!("serialize baseline metrics: {e}")))?;
        self.store.set_meta(
            &format!("baseline_metrics:{release_id}:{}", spec.suite_name),
            &serialized,
        )?;
        Ok(metrics)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_candidate_worktree(
        &self,
        release_id: &str,
        task_id: &str,
        work_item_id: &str,
        spec: &CandidateEvalSpec,
        baseline_spec: Option<&CandidateEvalSpec>,
        blobs: &BlobStore,
    ) -> Result<CandidateEvaluationReport, RsiError> {
        let policy_opt: Option<rsi_core::AutonomousPolicy> = self
            .store
            .get_meta("autonomous_policy")?
            .and_then(|raw| serde_json::from_str(&raw).ok());
        if let Some(ref pol) = policy_opt {
            if spec.bench_samples < pol.min_bench_samples as usize {
                return Err(RsiError::InvalidInput(format!(
                    "bench_samples ({}) is below AutonomousPolicy min_bench_samples ({})",
                    spec.bench_samples, pol.min_bench_samples
                )));
            }
        }

        let active = self.active_release()?;
        let mut candidate = self.store.get_runtime_release(release_id)?;
        let task = self.store.get_task(task_id)?;
        let harness = self
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;

        let active_bin_opt = active
            .artifact_ref
            .as_deref()
            .map(PathBuf::from)
            .filter(|p| p.is_file());
        let expected_stats_method =
            format!("warmup1+median_iqr_mwu_n{}", spec.bench_samples.max(3));
        let baseline_key = format!("baseline_metrics:{}:{}", active.id, spec.suite_name);
        let stored_baseline_opt: Option<ReleaseBenchmarkMetrics> =
            match self.store.get_meta(&baseline_key)? {
                Some(raw) => {
                    let parsed: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
                        RsiError::IntegrityViolation(format!(
                            "parse stored baseline metrics '{baseline_key}': {e}"
                        ))
                    })?;
                    let metrics_val = parsed.get("metrics").cloned().unwrap_or(parsed);
                    let m: ReleaseBenchmarkMetrics =
                        serde_json::from_value(metrics_val).map_err(|e| {
                            RsiError::IntegrityViolation(format!(
                                "decode stored baseline metrics '{baseline_key}': {e}"
                            ))
                        })?;
                    let matches_active = active
                        .binary_sha256
                        .as_deref()
                        .is_none_or(|sha| m.binary_sha256 == sha);
                    let matches_commit = active
                        .commit_sha
                        .as_deref()
                        .is_none_or(|sha| m.commit_sha.as_deref().is_none_or(|mc| mc == sha));
                    let matches_stats =
                        active_bin_opt.is_some() || m.stats_method == expected_stats_method;
                    let valid_baseline = m.build_ok
                        && m.tests_ok
                        && m.handoff_assertions_ok
                        && m.tests_counted_exact
                        && !m.passed_test_names.is_empty();
                    if matches_active && matches_commit && matches_stats && valid_baseline {
                        Some(m)
                    } else {
                        None
                    }
                }
                None => None,
            };

        let mut baseline_metrics = match stored_baseline_opt {
            Some(m) => m,
            None => match baseline_spec {
                Some(bspec) => self.measure_release_baseline(&active.id, bspec, blobs)?,
                None => {
                    return Err(RsiError::AcceptanceRejected(format!(
                        "missing valid baseline metrics for '{}' suite '{}'; run release benchmark-baseline first",
                        active.id, spec.suite_name
                    )));
                }
            },
        };

        let mut effective_spec = spec.clone();
        if let Some(ref pol) = policy_opt {
            if pol.isolation_mode == rsi_core::IsolationMode::ExternalSandbox {
                if effective_spec.sandbox_command.is_empty() {
                    effective_spec.sandbox_command = pol.sandbox_command.clone();
                }
                effective_spec.require_sandbox = true;
            }
        }
        if effective_spec.candidate_commit_sha.is_none() {
            effective_spec.candidate_commit_sha = candidate.commit_sha.clone();
        }
        if effective_spec.baseline_commit_sha.is_none() {
            effective_spec.baseline_commit_sha = active.commit_sha.clone();
        }
        if effective_spec.binary_override.is_none() && candidate.artifact_ref.is_some() {
            effective_spec.binary_override = candidate.artifact_ref.as_deref().map(PathBuf::from);
        }

        let can_interleave = active_bin_opt.is_some()
            && active.binary_sha256.is_some()
            && baseline_metrics.build_ok
            && baseline_metrics.tests_ok;

        let (mut candidate_metrics, mut log_bytes) = measure_worktree_suite_internal(
            &effective_spec,
            Some((&self.data_dir, &candidate.id)),
            !can_interleave,
        )?;
        candidate_metrics.commit_sha = effective_spec
            .candidate_commit_sha
            .clone()
            .or_else(|| candidate.commit_sha.clone());

        if let Some(ref pre_sha) = candidate.binary_sha256 {
            if !candidate_metrics.binary_sha256.is_empty()
                && pre_sha != &candidate_metrics.binary_sha256
            {
                return Err(RsiError::IntegrityViolation(format!(
                    "candidate release '{}' binary changed after registration: expected {}, evaluated {}",
                    candidate.id, pre_sha, candidate_metrics.binary_sha256
                )));
            }
        }

        if can_interleave && candidate_metrics.build_ok && !candidate_metrics.binary_path.is_empty()
        {
            let active_bin = active_bin_opt.as_ref().expect("checked above");
            let expected_base_sha = active.binary_sha256.as_deref().expect("checked above");
            let base_bytes = std::fs::read(active_bin).map_err(|e| {
                RsiError::IntegrityViolation(format!(
                    "read baseline binary '{}' for interleaved bench: {e}",
                    active_bin.display()
                ))
            })?;
            let actual_base_sha = sha256_hex(&base_bytes);
            if actual_base_sha != expected_base_sha {
                return Err(RsiError::IntegrityViolation(format!(
                    "baseline binary '{}' checksum mismatch before interleaved bench: expected {}, got {}",
                    active_bin.display(),
                    expected_base_sha,
                    actual_base_sha
                )));
            }

            let cand_bin = Path::new(&candidate_metrics.binary_path);
            let pre_interleave_sha = sha256_hex(&std::fs::read(cand_bin).map_err(|e| {
                RsiError::IntegrityViolation(format!(
                    "read archived candidate binary '{}' before interleaved bench: {e}",
                    cand_bin.display()
                ))
            })?);
            if pre_interleave_sha != candidate_metrics.binary_sha256 {
                return Err(RsiError::IntegrityViolation(format!(
                    "candidate binary '{}' drifted before interleaved bench",
                    cand_bin.display()
                )));
            }

            let n_samples = effective_spec.bench_samples.max(3);
            let timeout = Duration::from_secs(effective_spec.timeout_secs.max(10));
            let interleaved = run_interleaved_ab_bench(
                active_bin,
                cand_bin,
                n_samples,
                timeout,
                &effective_spec.sandbox_command,
                effective_spec.require_sandbox,
            )?;

            let post_interleave_sha = sha256_hex(&std::fs::read(cand_bin).map_err(|e| {
                RsiError::IntegrityViolation(format!(
                    "read archived candidate binary '{}' after interleaved bench: {e}",
                    cand_bin.display()
                ))
            })?);
            if post_interleave_sha != candidate_metrics.binary_sha256 {
                return Err(RsiError::IntegrityViolation(format!(
                    "candidate binary '{}' drifted after interleaved bench: expected {}, got {}",
                    cand_bin.display(),
                    candidate_metrics.binary_sha256,
                    post_interleave_sha
                )));
            }

            log_bytes.extend_from_slice(&interleaved.log);
            let interleaved_method = format!("interleaved_abba_warmup1_mwu_n{n_samples}");

            baseline_metrics.bench_samples_ms = interleaved.a_samples_ms;
            baseline_metrics.bench_median_ms = interleaved.a_median_ms;
            baseline_metrics.bench_iqr_ms = interleaved.a_iqr_ms;
            baseline_metrics.handoff_recovery_wall_ms = interleaved.a_median_ms.round() as u64;
            baseline_metrics.primary_metric_value = interleaved.a_median_ms;
            baseline_metrics.bench_step_breakdown_ms = interleaved.a_step_breakdown_ms;
            if interleaved.a_payload_bytes > 0 {
                baseline_metrics.handoff_payload_bytes = interleaved.a_payload_bytes;
            }
            baseline_metrics.handoff_assertions_ok &=
                interleaved.a_bench_ok && interleaved.a_assertions_ok;
            baseline_metrics.tests_ok &= interleaved.a_bench_ok && interleaved.a_assertions_ok;
            baseline_metrics.stats_method = interleaved_method.clone();

            candidate_metrics.bench_samples_ms = interleaved.b_samples_ms;
            candidate_metrics.bench_median_ms = interleaved.b_median_ms;
            candidate_metrics.bench_iqr_ms = interleaved.b_iqr_ms;
            candidate_metrics.handoff_recovery_wall_ms = interleaved.b_median_ms.round() as u64;
            candidate_metrics.primary_metric_value = interleaved.b_median_ms;
            candidate_metrics.bench_step_breakdown_ms = interleaved.b_step_breakdown_ms;
            if interleaved.b_payload_bytes > 0 {
                candidate_metrics.handoff_payload_bytes = interleaved.b_payload_bytes;
            }
            candidate_metrics.handoff_assertions_ok =
                interleaved.b_bench_ok && interleaved.b_assertions_ok;
            candidate_metrics.tests_ok &= candidate_metrics.handoff_assertions_ok;
            candidate_metrics.stats_method = interleaved_method.clone();
            candidate_metrics.benchmark_signature = sha256_hex(
                format!(
                    "{}:{}:{}:{}",
                    effective_spec.suite_name,
                    std::env::consts::OS,
                    interleaved_method,
                    candidate_metrics.binary_sha256
                )
                .as_bytes(),
            );
        }

        if !candidate_metrics.binary_path.is_empty()
            && !candidate_metrics.binary_sha256.is_empty()
            && candidate.artifact_ref.is_none()
        {
            candidate.artifact_ref = Some(candidate_metrics.binary_path.clone());
            candidate.binary_sha256 = Some(candidate_metrics.binary_sha256.clone());
        }

        let blob_wr = blobs.write_blob(&log_bytes)?;
        let ev = Evidence {
            id: new_evidence_id(),
            task_id: task.id.clone(),
            work_item_id: work_item_id.to_string(),
            goal_rev_id: task.current_goal_rev_id.clone(),
            criterion_id: None,
            run_id: None,
            artifact_id: None,
            tested_artifact_version: Some(candidate.version_label.clone()),
            origin: EvidenceOrigin::Observed,
            outcome: if candidate_metrics.build_ok
                && candidate_metrics.tests_ok
                && candidate_metrics.handoff_assertions_ok
            {
                ExecutionOutcome::Passed
            } else {
                ExecutionOutcome::Failed
            },
            verification: VerificationStatus::Verified,
            summary: format!(
                "Kernel evaluator on '{}': build_ok={}, tests_ok={} ({} passed / {} failed), {}={:.4} (baseline {:.4})",
                spec.worktree.display(),
                candidate_metrics.build_ok,
                candidate_metrics.tests_ok,
                candidate_metrics.tests_passed,
                candidate_metrics.tests_failed,
                candidate_metrics.primary_metric_name,
                candidate_metrics.primary_metric_value,
                baseline_metrics.primary_metric_value
            ),
            input_digest: sha256_hex(
                format!(
                    "{}:{}:{}",
                    spec.suite_name, baseline_metrics.binary_sha256, candidate_metrics.binary_sha256
                )
                .as_bytes(),
            ),
            environment: EnvironmentSnapshot {
                os: std::env::consts::OS.to_string(),
                runtime_release_id: candidate.id.clone(),
                provider_id: "kernel-evaluator".to_string(),
                provider_version: Some("v0-kernel-eval".to_string()),
                model_version: None,
                workspace_ref: Some(spec.worktree.display().to_string()),
                extra: BTreeMap::from([
                    ("baseline_release_id".to_string(), active.id.clone()),
                    (
                        "evaluated_binary_sha256".to_string(),
                        candidate_metrics.binary_sha256.clone(),
                    ),
                ]),
            },
            blob_rel_path: Some(blob_wr.rel_path),
            sha256: Some(blob_wr.sha256),
            receipt_ref: None,
            created_at: Utc::now(),
        };
        self.store.insert_evidence(&ev)?;
        let evidence_ids = vec![ev.id.clone()];

        let (evaluation, regressions) = AcceptanceEngine::evaluate_release_comparison_from_metrics(
            &task.id,
            work_item_id,
            &task.current_goal_rev_id,
            &harness.evaluation.policy_rev_id,
            "independent_kernel_evaluator",
            &active.id,
            &candidate.id,
            &spec.suite_name,
            &baseline_metrics,
            &candidate_metrics,
            evidence_ids.clone(),
            2.0,
            spec.require_measurable_gain,
            spec.min_relative_gain,
        );
        self.store.insert_evaluation(&evaluation)?;

        candidate.comparison_eval_id = Some(evaluation.id.clone());
        if candidate.artifact_ref.is_none()
            && !candidate_metrics.binary_path.is_empty()
            && !candidate_metrics.binary_sha256.is_empty()
        {
            candidate.artifact_ref = Some(candidate_metrics.binary_path.clone());
            candidate.binary_sha256 = Some(candidate_metrics.binary_sha256.clone());
        }
        candidate.updated_at = Utc::now();
        let expected_state = candidate.state;
        let updated = self.store.conditional_update_runtime_release(
            &candidate,
            expected_state,
            "CandidateEvaluated",
        )?;
        if !updated {
            return Err(RsiError::InvalidStateTransition {
                entity: "RuntimeRelease",
                id: candidate.id,
                from: "Changed".to_string(),
                to: "Evaluated".to_string(),
            });
        }

        Ok(CandidateEvaluationReport {
            release_id: candidate.id,
            baseline_release_id: active.id,
            baseline_metrics,
            candidate_metrics,
            regressions,
            evaluation,
            evidence_ids,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn propose_change(
        &self,
        task_id: impl Into<String>,
        level: ImprovementLevel,
        target: impl Into<String>,
        hypothesis: impl Into<String>,
        expected_benefit: impl Into<String>,
        cost_estimate: impl Into<String>,
        verification_plan: impl Into<String>,
        activation_plan: impl Into<String>,
        rollback_plan: impl Into<String>,
    ) -> Result<ChangeProposal, RsiError> {
        let task_id = task_id.into();
        let task = self.store.get_task(&task_id)?;
        let harness = self
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;
        if !harness.improvement.allow_proposals {
            return Err(RsiError::PermissionDenied(format!(
                "task '{task_id}' harness prohibits change proposals"
            )));
        }
        if level == ImprovementLevel::L4Kernel && !harness.capabilities.allow_self_modification {
            return Err(RsiError::PermissionDenied(format!(
                "task '{task_id}' harness prohibits L4Kernel self-modification proposals"
            )));
        }
        let now = Utc::now();
        let prop = ChangeProposal {
            id: new_proposal_id(),
            task_id,
            level,
            target: target.into(),
            hypothesis: hypothesis.into(),
            expected_benefit: expected_benefit.into(),
            cost_estimate: cost_estimate.into(),
            verification_plan: verification_plan.into(),
            activation_plan: activation_plan.into(),
            rollback_plan: rollback_plan.into(),
            candidate_release_id: None,
            status: ProposalStatus::Draft,
            decision_reason: None,
            created_at: now,
            updated_at: now,
        };
        self.store.upsert_change_proposal(&prop, "Proposed")?;
        Ok(prop)
    }

    pub fn register_candidate_release(
        &self,
        proposal_id: &str,
        version_label: impl Into<String>,
        artifact_ref: Option<String>,
        comparison_eval_id: Option<String>,
    ) -> Result<RuntimeRelease, RsiError> {
        self.register_candidate_release_internal(
            proposal_id,
            version_label,
            artifact_ref,
            comparison_eval_id,
            None,
            None,
        )
    }

    pub fn register_candidate_release_for_commit(
        &self,
        proposal_id: &str,
        version_label: impl Into<String>,
        commit_sha: Option<String>,
        git_branch: Option<String>,
    ) -> Result<RuntimeRelease, RsiError> {
        self.register_candidate_release_internal(
            proposal_id,
            version_label,
            None,
            None,
            commit_sha,
            git_branch,
        )
    }

    fn register_candidate_release_internal(
        &self,
        proposal_id: &str,
        version_label: impl Into<String>,
        artifact_ref: Option<String>,
        comparison_eval_id: Option<String>,
        commit_sha: Option<String>,
        git_branch: Option<String>,
    ) -> Result<RuntimeRelease, RsiError> {
        let mut prop = self.store.get_change_proposal(proposal_id)?;
        let active = self.active_release()?;
        let release_id = new_release_id();

        let (archived_ref, binary_sha256) = match &artifact_ref {
            Some(path_str) => {
                let p = Path::new(path_str);
                if p.is_file() {
                    let (archived, sha) = archive_release_binary(&self.data_dir, &release_id, p)?;
                    (Some(archived.display().to_string()), Some(sha))
                } else {
                    return Err(RsiError::NotFound {
                        entity: "CandidateBinary",
                        id: path_str.clone(),
                    });
                }
            }
            None => (None, None),
        };

        let now = Utc::now();
        let rel = RuntimeRelease {
            id: release_id,
            version_label: version_label.into(),
            state: ReleaseState::Candidate,
            parent_release_id: Some(active.id),
            proposal_id: Some(prop.id.clone()),
            artifact_ref: archived_ref,
            binary_sha256,
            commit_sha,
            git_branch,
            dispatch_owner_token: None,
            snapshot_event_seq: self.store.latest_event_seq()?,
            comparison_eval_id,
            decision_reason: None,
            created_at: now,
            updated_at: now,
        };
        self.store
            .upsert_runtime_release(&rel, "CandidateRegistered")?;
        prop.candidate_release_id = Some(rel.id.clone());
        prop.updated_at = now;
        self.store
            .upsert_change_proposal(&prop, "CandidateAttached")?;
        Ok(rel)
    }

    /// Runs shadow verification in an isolated temp copy of the database and blobs,
    /// spawning the candidate binary with `--shadow-mode recover --json`.
    /// Production runtime state (`tasks`, `sessions`, `runs`, `work_items`, `leases`, `operations`) is never modified.
    pub async fn shadow_verify_candidate(
        &self,
        release_id: &str,
        guard: ShadowGuard,
    ) -> Result<ShadowVerificationReport, RsiError> {
        if guard.allow_external_dispatch {
            return Err(RsiError::PermissionDenied(
                "shadow verification MUST NOT permit external dispatch".to_string(),
            ));
        }

        let mut rel = self.store.get_runtime_release(release_id)?;
        let proposal_id = rel.proposal_id.clone().ok_or_else(|| {
            RsiError::InvalidInput(format!("release '{release_id}' has no proposal_id"))
        })?;
        let mut prop = self.store.get_change_proposal(&proposal_id)?;

        let bin_path_str = rel.artifact_ref.clone().ok_or_else(|| {
            RsiError::InvalidInput(format!(
                "candidate release '{release_id}' has no artifact_ref binary to shadow-verify"
            ))
        })?;
        let expected_sha = rel.binary_sha256.clone().ok_or_else(|| {
            RsiError::IntegrityViolation(format!(
                "candidate release '{release_id}' missing binary_sha256"
            ))
        })?;
        let bin_path = Path::new(&bin_path_str);
        let actual_bytes = std::fs::read(bin_path).map_err(|e| {
            RsiError::IntegrityViolation(format!("read candidate binary '{bin_path_str}': {e}"))
        })?;
        let actual_sha = sha256_hex(&actual_bytes);
        if actual_sha != expected_sha {
            return Err(RsiError::IntegrityViolation(format!(
                "candidate binary checksum mismatch: expected {expected_sha}, got {actual_sha}"
            )));
        }

        // Prepare isolated shadow copy of state.db (via VACUUM INTO) and blobs/.
        let shadow_dir = std::env::temp_dir().join(format!("rsi-shadow-{}", next_id("shd")));
        std::fs::create_dir_all(&shadow_dir)
            .map_err(|e| RsiError::StorageError(format!("create shadow dir: {e}")))?;

        let cleanup = || {
            let _ = std::fs::remove_dir_all(&shadow_dir);
        };

        if let Err(e) = self.store.snapshot_to_file(&shadow_dir.join("state.db")) {
            cleanup();
            return Err(e);
        }
        let src_blobs = self.data_dir.join("blobs");
        if src_blobs.exists() {
            if let Err(e) = copy_dir_recursive(&src_blobs, &shadow_dir.join("blobs")) {
                cleanup();
                return Err(RsiError::StorageError(format!("copy blobs to shadow: {e}")));
            }
        }

        let pre_event_seq = self.store.latest_event_seq()?;

        let pol_opt: Option<rsi_core::AutonomousPolicy> = self
            .store
            .get_meta("autonomous_policy")?
            .and_then(|raw| serde_json::from_str(&raw).ok());
        let (sandbox_cmd, require_sandbox) = pol_opt
            .as_ref()
            .filter(|p| p.isolation_mode == rsi_core::IsolationMode::ExternalSandbox)
            .map(|p| (p.sandbox_command.clone(), true))
            .unwrap_or_default();

        let shadow_args = vec![
            "--data-dir".to_string(),
            shadow_dir.display().to_string(),
            "--allow-in-repo-data-dir".to_string(),
            "--shadow-mode".to_string(),
            "--json".to_string(),
            "recover".to_string(),
        ];
        let mut cmd = match build_sandboxed_tokio_command(
            bin_path,
            &shadow_args,
            &sandbox_cmd,
            require_sandbox,
        ) {
            Ok(c) => c,
            Err(e) => {
                cleanup();
                return Err(e);
            }
        };
        apply_strict_tokio_isolation(&mut cmd, &shadow_dir);
        cmd.current_dir(&shadow_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let output_res = tokio::time::timeout(Duration::from_secs(15), cmd.output()).await;
        cleanup();

        let post_event_seq = self.store.latest_event_seq()?;
        if post_event_seq != pre_event_seq {
            return Err(RsiError::IntegrityViolation(format!(
                "shadow verification unexpectedly mutated production event log ({pre_event_seq} -> {post_event_seq})"
            )));
        }

        let output = match output_res {
            Err(_) => {
                return Err(RsiError::ProviderError(
                    "candidate binary shadow verification timed out".to_string(),
                ))
            }
            Ok(Err(e)) => {
                return Err(RsiError::ProviderError(format!(
                    "failed to spawn candidate binary '{bin_path_str}': {e}"
                )))
            }
            Ok(Ok(o)) => o,
        };

        if !output.status.success() {
            return Err(RsiError::IntegrityViolation(format!(
                "candidate shadow verification exited {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )));
        }

        let recovery_report: RecoveryReport =
            serde_json::from_slice(&output.stdout).map_err(|e| {
                RsiError::ProtocolError(format!("parse candidate shadow RecoveryReport: {e}"))
            })?;

        let recovery_ok = recovery_report.integrity.missing_artifact_blobs.is_empty()
            && recovery_report.integrity.missing_evidence_blobs.is_empty()
            && recovery_report.integrity.ownership_mismatches.is_empty();

        if !recovery_ok {
            return Err(RsiError::IntegrityViolation(
                "shadow verification failed integrity checks on isolated copy".to_string(),
            ));
        }

        if rel.state != ReleaseState::Candidate {
            return Err(RsiError::InvalidStateTransition {
                entity: "RuntimeRelease",
                id: rel.id,
                from: format!("{:?}", rel.state),
                to: "ShadowVerified".to_string(),
            });
        }

        rel.state = ReleaseState::ShadowVerified;
        rel.updated_at = Utc::now();
        if !self.store.conditional_update_runtime_release(
            &rel,
            ReleaseState::Candidate,
            "ShadowVerified",
        )? {
            return Err(RsiError::InvalidStateTransition {
                entity: "RuntimeRelease",
                id: rel.id,
                from: "NonCandidate".to_string(),
                to: "ShadowVerified".to_string(),
            });
        }

        prop.status = ProposalStatus::ShadowVerified;
        prop.updated_at = Utc::now();
        self.store.upsert_change_proposal(&prop, "ShadowVerified")?;

        Ok(ShadowVerificationReport {
            release_id: rel.id,
            proposal_id: prop.id,
            candidate_binary: bin_path_str,
            binary_sha256: actual_sha,
            external_dispatch_blocked: true,
            env_cleared: true,
            network_proxy_blackholed: true,
            temp_dir_isolated: true,
            isolation_note: if require_sandbox {
                format!(
                    "ExternalSandbox wrapper ({}) + env_clear with isolated temp/cwd and blackholed proxies",
                    sandbox_cmd.join(" ")
                )
            } else {
                "process-env isolation (env_clear with minimal OS vars, isolated temp/cwd, blackholed proxies, same OS user; configure ExternalSandbox for OS-level boundary)".to_string()
            },
            recovery_ok,
            recovery_report,
        })
    }

    pub fn controlled_switch(
        &self,
        candidate_release_id: &str,
        principal: &Principal,
        reason: &str,
    ) -> Result<RuntimeRelease, RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot switch active runtime release; Owner required",
                principal.id, principal.kind
            )));
        }
        self.controlled_switch_authorized(candidate_release_id, &principal.id, reason)
    }

    pub fn controlled_switch_for_supervisor(
        &self,
        candidate_release_id: &str,
        reason: &str,
    ) -> Result<RuntimeRelease, RsiError> {
        let raw_pol = self.store.get_meta("autonomous_policy")?.ok_or_else(|| {
            RsiError::PermissionDenied(
                "supervised auto-switch denied: no AutonomousPolicy configured".to_string(),
            )
        })?;
        let policy: rsi_core::AutonomousPolicy = serde_json::from_str(&raw_pol)
            .map_err(|e| RsiError::IntegrityViolation(format!("parse AutonomousPolicy: {e}")))?;
        if !policy.allow_auto_adopt {
            return Err(RsiError::PermissionDenied(
                "supervised auto-switch denied: AutonomousPolicy allow_auto_adopt is false"
                    .to_string(),
            ));
        }
        if policy.isolation_mode == rsi_core::IsolationMode::ProcessEnvOnly
            && !policy.allow_unsandboxed_auto_adopt
        {
            return Err(RsiError::PermissionDenied(
                "supervised auto-switch denied: ProcessEnvOnly without allow_unsandboxed_auto_adopt; configure ExternalSandbox first".to_string(),
            ));
        }
        self.controlled_switch_authorized(candidate_release_id, "supervisor:auto-adopt", reason)
    }

    fn controlled_switch_authorized(
        &self,
        candidate_release_id: &str,
        actor_id: &str,
        reason: &str,
    ) -> Result<RuntimeRelease, RsiError> {
        let mut candidate = self.store.get_runtime_release(candidate_release_id)?;
        if candidate.state != ReleaseState::ShadowVerified {
            return Err(RsiError::InvalidStateTransition {
                entity: "RuntimeRelease",
                id: candidate.id,
                from: format!("{:?}", candidate.state),
                to: "Active".to_string(),
            });
        }

        let bin_path_str = candidate.artifact_ref.as_deref().ok_or_else(|| {
            RsiError::IntegrityViolation(format!(
                "candidate release '{}' missing artifact_ref before switch",
                candidate.id
            ))
        })?;
        let expected_sha = candidate.binary_sha256.as_deref().ok_or_else(|| {
            RsiError::IntegrityViolation(format!(
                "candidate release '{}' missing binary_sha256 before switch",
                candidate.id
            ))
        })?;
        let disk_bytes = std::fs::read(bin_path_str).map_err(|e| {
            RsiError::IntegrityViolation(format!(
                "read candidate binary '{bin_path_str}' before switch: {e}"
            ))
        })?;
        let actual_sha = sha256_hex(&disk_bytes);
        if actual_sha != expected_sha {
            return Err(RsiError::IntegrityViolation(format!(
                "candidate binary '{bin_path_str}' modified before switch: expected {expected_sha}, got {actual_sha}"
            )));
        }

        let eval_id = candidate.comparison_eval_id.as_ref().ok_or_else(|| {
            RsiError::AcceptanceRejected(
                "candidate release lacks comparison_eval_id before switch".to_string(),
            )
        })?;
        let proposal_id = candidate.proposal_id.as_ref().ok_or_else(|| {
            RsiError::InvalidInput("candidate release lacks proposal_id".to_string())
        })?;
        let mut prop = self.store.get_change_proposal(proposal_id)?;
        let evals = self.store.list_evaluations_for_task(&prop.task_id)?;
        let eval = evals
            .into_iter()
            .find(|e| &e.id == eval_id)
            .ok_or_else(|| RsiError::NotFound {
                entity: "Evaluation",
                id: eval_id.clone(),
            })?;

        let mut prev_active = self.active_release()?;
        match &eval.kind {
            EvaluationKind::ReleaseComparison {
                baseline_release_id,
                candidate_release_id: cmp_cand_id,
                regressions_detected,
                ..
            } => {
                if baseline_release_id != &prev_active.id || cmp_cand_id != &candidate.id {
                    return Err(RsiError::AcceptanceRejected(format!(
                        "comparison evaluation '{eval_id}' targets ({baseline_release_id} -> {cmp_cand_id}), expected ({} -> {})",
                        prev_active.id, candidate.id
                    )));
                }
                if *regressions_detected || eval.verdict != EvaluationVerdict::Accepted {
                    return Err(RsiError::AcceptanceRejected(format!(
                        "comparison evaluation '{eval_id}' has regressions or non-Accepted verdict"
                    )));
                }
            }
            EvaluationKind::WorkItemAcceptance | EvaluationKind::TargetComparison { .. } => {
                return Err(RsiError::AcceptanceRejected(format!(
                    "evaluation '{eval_id}' is not ReleaseComparison"
                )));
            }
        }

        let task_evs = self.store.list_evidences_for_task(&prop.task_id)?;
        for eid in &eval.evidence_ids {
            let ev = task_evs.iter().find(|e| &e.id == eid).ok_or_else(|| {
                RsiError::IntegrityViolation(format!("missing comparison evidence '{eid}'"))
            })?;
            if ev.origin != EvidenceOrigin::Observed
                || ev.verification != VerificationStatus::Verified
            {
                return Err(RsiError::AcceptanceRejected(format!(
                    "comparison evidence '{eid}' is not Observed+Verified"
                )));
            }
            if let Some(eval_sha) = ev.environment.extra.get("evaluated_binary_sha256") {
                if eval_sha != expected_sha {
                    return Err(RsiError::IntegrityViolation(format!(
                        "comparison evidence '{eid}' evaluated binary {eval_sha}, candidate has {expected_sha}"
                    )));
                }
            }
        }

        let prev_owner_tok = prev_active.dispatch_owner_token.clone().unwrap_or_default();
        prev_active.state = ReleaseState::Stable;
        prev_active.dispatch_owner_token = None;
        prev_active.updated_at = Utc::now();

        let new_owner_token = next_id("own");
        candidate.state = ReleaseState::Active;
        candidate.dispatch_owner_token = Some(new_owner_token.clone());
        candidate.snapshot_event_seq = self.store.latest_event_seq()?;
        candidate.decision_reason = Some(format!("Adopted by {actor_id}: {reason}"));
        candidate.updated_at = Utc::now();

        prop.status = ProposalStatus::Adopted;
        prop.decision_reason = candidate.decision_reason.clone();
        prop.updated_at = Utc::now();

        self.store
            .atomic_switch_release(&prev_active, &prev_owner_tok, &candidate, &prop)?;

        if let Ok(mut guard) = self.active_release.write() {
            guard.release_id = candidate.id.clone();
            guard.owner_token = new_owner_token;
        }

        Ok(candidate)
    }

    pub fn reject_candidate(
        &self,
        candidate_release_id: &str,
        reason: &str,
    ) -> Result<RuntimeRelease, RsiError> {
        let mut candidate = self.store.get_runtime_release(candidate_release_id)?;
        let expected_state = candidate.state;
        if !matches!(
            expected_state,
            ReleaseState::Candidate | ReleaseState::ShadowVerified
        ) {
            return Err(RsiError::InvalidStateTransition {
                entity: "RuntimeRelease",
                id: candidate.id,
                from: format!("{expected_state:?}"),
                to: "Rejected".to_string(),
            });
        }
        candidate.state = ReleaseState::Rejected;
        candidate.decision_reason = Some(reason.to_string());
        candidate.updated_at = Utc::now();
        if !self.store.conditional_update_runtime_release(
            &candidate,
            expected_state,
            "CandidateRejected",
        )? {
            return Err(RsiError::InvalidStateTransition {
                entity: "RuntimeRelease",
                id: candidate.id,
                from: "Changed".to_string(),
                to: "Rejected".to_string(),
            });
        }

        if let Some(pid) = &candidate.proposal_id {
            let mut prop = self.store.get_change_proposal(pid)?;
            prop.status = ProposalStatus::Rejected;
            prop.decision_reason = Some(reason.to_string());
            prop.updated_at = Utc::now();
            self.store.upsert_change_proposal(&prop, "Rejected")?;
        }
        Ok(candidate)
    }

    pub fn rollback_to_release(
        &self,
        target_release_id: &str,
        principal: &Principal,
        reason: &str,
    ) -> Result<RollbackReport, RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot rollback runtime release; Owner required",
                principal.id, principal.kind
            )));
        }
        self.rollback_to_release_authorized(target_release_id, &principal.id, reason)
    }

    pub fn rollback_to_release_supervised(
        &self,
        target_release_id: &str,
        reason: &str,
    ) -> Result<RollbackReport, RsiError> {
        self.rollback_to_release_authorized(target_release_id, "supervisor:auto-rollback", reason)
    }

    fn rollback_to_release_authorized(
        &self,
        target_release_id: &str,
        actor_id: &str,
        reason: &str,
    ) -> Result<RollbackReport, RsiError> {
        let mut active = self.active_release()?;
        if active.id == target_release_id {
            return Err(RsiError::InvalidInput(
                "target release is already Active".to_string(),
            ));
        }

        let mut target = self.store.get_runtime_release(target_release_id)?;
        if !matches!(target.state, ReleaseState::Stable | ReleaseState::Active) {
            return Err(RsiError::InvalidStateTransition {
                entity: "RuntimeRelease",
                id: target.id,
                from: format!("{:?}", target.state),
                to: "Active (Rollback)".to_string(),
            });
        }
        if let (Some(ref path), Some(ref expected_sha)) =
            (&target.artifact_ref, &target.binary_sha256)
        {
            let bytes = std::fs::read(path).map_err(|e| {
                RsiError::IntegrityViolation(format!("read rollback target binary '{path}': {e}"))
            })?;
            let actual = sha256_hex(&bytes);
            if &actual != expected_sha {
                return Err(RsiError::IntegrityViolation(format!(
                    "rollback target binary '{path}' checksum mismatch: expected {expected_sha}, got {actual}"
                )));
            }
        }

        let all_ops = self.store.list_operations(None)?;
        let preserved_ops = all_ops
            .iter()
            .filter(|op| op.state != OperationState::Prepared || op.created_at >= target.created_at)
            .count();

        let mut preserved_budget = 0usize;
        for task in self.store.list_tasks()? {
            preserved_budget += self
                .store
                .list_budget_entries(&task.id)?
                .into_iter()
                .filter(|b| b.created_at >= target.created_at)
                .count();
        }

        active.state = ReleaseState::RolledBack;
        active.dispatch_owner_token = None;
        active.decision_reason = Some(format!("Rolled back by {actor_id}: {reason}"));
        active.updated_at = Utc::now();

        let mut prop_opt = None;
        if let Some(pid) = &active.proposal_id {
            if let Ok(mut prop) = self.store.get_change_proposal(pid) {
                prop.status = ProposalStatus::RolledBack;
                prop.decision_reason = active.decision_reason.clone();
                prop.updated_at = Utc::now();
                prop_opt = Some(prop);
            }
        }

        let new_owner_token = next_id("own");
        target.state = ReleaseState::Active;
        target.dispatch_owner_token = Some(new_owner_token.clone());
        target.decision_reason = Some(format!("Restored by {actor_id}: {reason}"));
        target.updated_at = Utc::now();

        self.store
            .atomic_rollback_release(&active, &target, prop_opt.as_ref())?;

        if let Ok(mut guard) = self.active_release.write() {
            guard.release_id = target.id.clone();
            guard.owner_token = new_owner_token;
        }

        Ok(RollbackReport {
            restored_release_id: target.id,
            displaced_release_id: active.id,
            preserved_operations_after_snapshot: preserved_ops,
            preserved_budget_entries_after_snapshot: preserved_budget,
        })
    }
}

fn archive_release_binary(
    data_dir: &Path,
    release_id: &str,
    src: &Path,
) -> Result<(PathBuf, String), RsiError> {
    if !src.is_file() {
        return Err(RsiError::NotFound {
            entity: "ReleaseBinary",
            id: src.display().to_string(),
        });
    }
    let rel_dir = data_dir.join("releases").join(release_id);
    std::fs::create_dir_all(&rel_dir)
        .map_err(|e| RsiError::StorageError(format!("create release archive dir: {e}")))?;
    let exe_name = if std::env::consts::EXE_EXTENSION.is_empty() {
        "rsi".to_string()
    } else {
        format!("rsi.{}", std::env::consts::EXE_EXTENSION)
    };
    let dest = rel_dir.join(exe_name);
    let same_file = match (std::fs::canonicalize(src), std::fs::canonicalize(&dest)) {
        (Ok(a), Ok(b)) => a == b,
        _ => src == dest,
    };
    if !same_file {
        if dest.exists() {
            if let Ok(meta) = std::fs::metadata(&dest) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        perms.set_mode(0o755);
                    }
                    #[cfg(not(unix))]
                    #[allow(clippy::permissions_set_readonly_false)]
                    {
                        perms.set_readonly(false);
                    }
                    let _ = std::fs::set_permissions(&dest, perms);
                }
            }
        }
        std::fs::copy(src, &dest).map_err(|e| {
            RsiError::StorageError(format!(
                "archive release binary '{}' -> '{}': {e}",
                src.display(),
                dest.display()
            ))
        })?;
    }
    if let Ok(meta) = std::fs::metadata(&dest) {
        let mut perms = meta.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o555);
        }
        #[cfg(not(unix))]
        {
            perms.set_readonly(true);
        }
        let _ = std::fs::set_permissions(&dest, perms);
    }
    let bytes = std::fs::read(&dest).map_err(|e| {
        RsiError::IntegrityViolation(format!("read archived binary '{}': {e}", dest.display()))
    })?;
    Ok((dest, sha256_hex(&bytes)))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn apply_strict_tokio_isolation(cmd: &mut Command, temp_root: &Path) {
    let keep: Vec<(&str, Option<std::ffi::OsString>)> = ["PATH", "SYSTEMROOT", "WINDIR", "COMSPEC"]
        .into_iter()
        .map(|k| (k, std::env::var_os(k)))
        .collect();
    cmd.env_clear();
    for (k, val_opt) in keep {
        if let Some(v) = val_opt {
            cmd.env(k, v);
        }
    }
    cmd.env("TEMP", temp_root)
        .env("TMP", temp_root)
        .env("TMPDIR", temp_root)
        .env("HOME", temp_root)
        .env("USERPROFILE", temp_root)
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "")
        .env("LLMRSI_SHADOW_ISOLATED", "1");
}

fn apply_strict_std_isolation(cmd: &mut StdCommand, temp_root: &Path) {
    let keep: Vec<(&str, Option<std::ffi::OsString>)> = ["PATH", "SYSTEMROOT", "WINDIR", "COMSPEC"]
        .into_iter()
        .map(|k| (k, std::env::var_os(k)))
        .collect();
    cmd.env_clear();
    for (k, val_opt) in keep {
        if let Some(v) = val_opt {
            cmd.env(k, v);
        }
    }
    cmd.env("TEMP", temp_root)
        .env("TMP", temp_root)
        .env("TMPDIR", temp_root)
        .env("HOME", temp_root)
        .env("USERPROFILE", temp_root)
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "")
        .env("LLMRSI_SHADOW_ISOLATED", "1");
}

pub(crate) fn apply_build_isolation(
    cmd: &mut StdCommand,
    temp_root: &Path,
    cargo_target_dir: &Path,
) {
    for (k, _) in std::env::vars_os() {
        let key = k.to_string_lossy();
        if key.starts_with("LLMRSI_")
            || key.starts_with("DSH_")
            || key.starts_with("OPENAI_")
            || key.starts_with("ANTHROPIC_")
            || key.starts_with("GEMINI_")
        {
            cmd.env_remove(&k);
        }
    }
    cmd.env_remove("CARGO_TARGET_DIR")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
        .env("CARGO_TARGET_DIR", cargo_target_dir)
        .env("TEMP", temp_root)
        .env("TMP", temp_root)
        .env("TMPDIR", temp_root)
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "");
}

pub fn build_sandboxed_std_command(
    program: &Path,
    args: &[String],
    sandbox_command: &[String],
    require_sandbox: bool,
) -> Result<StdCommand, RsiError> {
    if require_sandbox && sandbox_command.is_empty() {
        return Err(RsiError::PermissionDenied(
            "ExternalSandbox mode requires non-empty sandbox_command; refusing direct host execution"
                .to_string(),
        ));
    }
    let mut cmd = if let Some((sb_prog, sb_rest)) = sandbox_command.split_first() {
        let mut c = StdCommand::new(sb_prog);
        c.args(sb_rest);
        c.arg(program);
        c
    } else {
        StdCommand::new(program)
    };
    cmd.args(args);
    Ok(cmd)
}

pub fn build_sandboxed_tokio_command(
    program: &Path,
    args: &[String],
    sandbox_command: &[String],
    require_sandbox: bool,
) -> Result<Command, RsiError> {
    if require_sandbox && sandbox_command.is_empty() {
        return Err(RsiError::PermissionDenied(
            "ExternalSandbox mode requires non-empty sandbox_command; refusing direct host execution"
                .to_string(),
        ));
    }
    let mut cmd = if let Some((sb_prog, sb_rest)) = sandbox_command.split_first() {
        let mut c = Command::new(sb_prog);
        c.args(sb_rest);
        c.arg(program);
        c
    } else {
        Command::new(program)
    };
    cmd.args(args);
    Ok(cmd)
}

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    type Handle = *mut c_void;
    type Bool = i32;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const ACTIVE_PROCESS_LIMIT: u32 = 128;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct JobObjectBasicLimitInformation {
        PerProcessUserTimeLimit: i64,
        PerJobUserTimeLimit: i64,
        LimitFlags: u32,
        MinimumWorkingSetSize: usize,
        MaximumWorkingSetSize: usize,
        ActiveProcessLimit: u32,
        Affinity: usize,
        PriorityClass: u32,
        SchedulingClass: u32,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    struct IoCounters {
        ReadOperationCount: u64,
        WriteOperationCount: u64,
        OtherOperationCount: u64,
        ReadTransferCount: u64,
        WriteTransferCount: u64,
        OtherTransferCount: u64,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    struct JobObjectExtendedLimitInformation {
        BasicLimitInformation: JobObjectBasicLimitInformation,
        IoInfo: IoCounters,
        ProcessMemoryLimit: usize,
        JobMemoryLimit: usize,
        PeakProcessMemoryUsed: usize,
        PeakJobMemoryUsed: usize,
    }

    unsafe extern "system" {
        fn CreateJobObjectW(lpJobAttributes: *const c_void, lpName: *const u16) -> Handle;
        fn SetInformationJobObject(
            hJob: Handle,
            JobObjectInformationClass: u32,
            lpJobObjectInformation: *const c_void,
            cbJobObjectInformationLength: u32,
        ) -> Bool;
        fn AssignProcessToJobObject(hJob: Handle, hProcess: Handle) -> Bool;
        fn TerminateJobObject(hJob: Handle, uExitCode: u32) -> Bool;
        fn CloseHandle(hObject: Handle) -> Bool;
    }

    pub struct WindowsJobGuard {
        handle: Handle,
        assigned: bool,
    }

    impl WindowsJobGuard {
        pub fn create_and_assign(child: &std::process::Child) -> Option<Self> {
            unsafe {
                let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if handle.is_null() {
                    return None;
                }
                let mut info: JobObjectExtendedLimitInformation = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags =
                    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                info.BasicLimitInformation.ActiveProcessLimit = ACTIVE_PROCESS_LIMIT;
                let set_ok = SetInformationJobObject(
                    handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&raw const info).cast::<c_void>(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                );
                if set_ok == 0 {
                    let _ = CloseHandle(handle);
                    return None;
                }
                let assign_ok = AssignProcessToJobObject(handle, child.as_raw_handle());
                if assign_ok == 0 {
                    let _ = CloseHandle(handle);
                    return None;
                }
                Some(Self {
                    handle,
                    assigned: true,
                })
            }
        }

        pub fn terminate(&self) {
            if self.assigned && !self.handle.is_null() {
                unsafe {
                    let _ = TerminateJobObject(self.handle, 1);
                }
            }
        }
    }

    impl Drop for WindowsJobGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    if self.assigned {
                        let _ = TerminateJobObject(self.handle, 1);
                    }
                    let _ = CloseHandle(self.handle);
                }
                self.handle = std::ptr::null_mut();
            }
        }
    }
}

fn kill_process_tree(child: &mut std::process::Child) {
    #[cfg(windows)]
    {
        let pid = child.id().to_string();
        let _ = StdCommand::new("taskkill")
            .args(["/F", "/T", "/PID", &pid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let pid = child.id() as i32;
        if pid > 0 {
            unsafe {
                let _ = kill(-pid, 9);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

pub fn run_std_cmd_with_timeout(
    cmd: StdCommand,
    timeout: Duration,
) -> Result<(bool, Vec<u8>, u64), RsiError> {
    run_std_cmd_with_timeout_and_stdin(cmd, timeout, None)
}

pub fn run_std_cmd_with_timeout_and_stdin(
    mut cmd: StdCommand,
    timeout: Duration,
    stdin_bytes: Option<&[u8]>,
) -> Result<(bool, Vec<u8>, u64), RsiError> {
    use std::io::{Read, Write};
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe extern "C" {
            fn setpgid(pid: i32, pgid: i32) -> i32;
        }
        unsafe {
            cmd.pre_exec(|| {
                let _ = setpgid(0, 0);
                Ok(())
            });
        }
    }
    let started = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| RsiError::ProviderError(format!("spawn evaluator command: {e}")))?;

    #[cfg(windows)]
    let job_guard = win_job::WindowsJobGuard::create_and_assign(&child);

    let t_in = stdin_bytes.map(|bytes| {
        let payload = bytes.to_vec();
        let mut in_pipe = child.stdin.take();
        std::thread::spawn(move || {
            if let Some(ref mut w) = in_pipe {
                let _ = w.write_all(&payload);
                let _ = w.flush();
            }
            drop(in_pipe);
        })
    });

    let mut out_pipe = child
        .stdout
        .take()
        .ok_or_else(|| RsiError::ProviderError("missing stdout pipe".to_string()))?;
    let mut err_pipe = child
        .stderr
        .take()
        .ok_or_else(|| RsiError::ProviderError("missing stderr pipe".to_string()))?;

    let t_out = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        buf
    });
    let t_err = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        buf
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    #[cfg(windows)]
                    if let Some(ref j) = job_guard {
                        j.terminate();
                    }
                    kill_process_tree(&mut child);
                    if let Some(h) = t_in {
                        let _ = h.join();
                    }
                    let _ = t_out.join();
                    let _ = t_err.join();
                    return Err(RsiError::ProviderError(format!(
                        "evaluator command timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                #[cfg(windows)]
                if let Some(ref j) = job_guard {
                    j.terminate();
                }
                kill_process_tree(&mut child);
                if let Some(h) = t_in {
                    let _ = h.join();
                }
                let _ = t_out.join();
                let _ = t_err.join();
                return Err(RsiError::ProviderError(format!(
                    "wait evaluator command: {e}"
                )));
            }
        }
    };

    if let Some(h) = t_in {
        let _ = h.join();
    }
    let wall_ms = (started.elapsed().as_millis() as u64).max(1);
    let mut combined = t_out.join().unwrap_or_default();
    let err_bytes = t_err.join().unwrap_or_default();
    #[cfg(windows)]
    drop(job_guard);
    if !err_bytes.is_empty() {
        combined.extend_from_slice(b"\n--- stderr ---\n");
        combined.extend_from_slice(&err_bytes);
    }
    Ok((status.success(), combined, wall_ms))
}

struct ParsedTestSummary {
    passed: u32,
    failed: u32,
    exact: bool,
    passed_names: Vec<String>,
    failed_names: Vec<String>,
}

fn parse_cargo_test_output(output: &[u8]) -> ParsedTestSummary {
    let text = String::from_utf8_lossy(output);
    let mut total_passed = 0u32;
    let mut total_failed = 0u32;
    let mut saw_cargo_line = false;
    let mut passed_names = Vec::new();
    let mut failed_names = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim().trim_matches('"').trim();
        if trimmed.starts_with("test result:") {
            saw_cargo_line = true;
            let tokens: Vec<&str> = trimmed.split_whitespace().collect();
            for w in tokens.windows(2) {
                let num_str = w[0];
                let label = w[1].trim_end_matches(';');
                if let Ok(n) = num_str.parse::<u32>() {
                    if label == "passed" {
                        total_passed = total_passed.saturating_add(n);
                    } else if label == "failed" {
                        total_failed = total_failed.saturating_add(n);
                    }
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("test ") {
            if let Some(name) = rest.strip_suffix(" ... ok") {
                let clean = name.trim();
                if !clean.is_empty() {
                    passed_names.push(clean.to_string());
                }
            } else if let Some(name) = rest.strip_suffix(" ... FAILED") {
                let clean = name.trim();
                if !clean.is_empty() {
                    failed_names.push(clean.to_string());
                }
            }
        }
    }

    let exact = saw_cargo_line
        && passed_names.len() as u32 == total_passed
        && failed_names.len() as u32 == total_failed;

    ParsedTestSummary {
        passed: total_passed,
        failed: total_failed,
        exact,
        passed_names,
        failed_names,
    }
}

fn stdout_only_slice(combined: &[u8]) -> &[u8] {
    let marker = b"\n--- stderr ---\n";
    if let Some(pos) = combined.windows(marker.len()).position(|w| w == marker) {
        &combined[..pos]
    } else {
        combined
    }
}

struct BenchRunResult {
    all_ok: bool,
    assertions_ok: bool,
    total_ms: u64,
    step_ms: BTreeMap<String, u64>,
    handoff_payload_bytes: u64,
    log: Vec<u8>,
}

pub(crate) struct InterleavedBenchResult {
    pub(crate) a_bench_ok: bool,
    pub(crate) a_assertions_ok: bool,
    pub(crate) a_samples_ms: Vec<u64>,
    pub(crate) a_median_ms: f64,
    pub(crate) a_iqr_ms: f64,
    pub(crate) a_step_breakdown_ms: BTreeMap<String, f64>,
    pub(crate) a_payload_bytes: u64,
    pub(crate) b_bench_ok: bool,
    pub(crate) b_assertions_ok: bool,
    pub(crate) b_samples_ms: Vec<u64>,
    pub(crate) b_median_ms: f64,
    pub(crate) b_iqr_ms: f64,
    pub(crate) b_step_breakdown_ms: BTreeMap<String, f64>,
    pub(crate) b_payload_bytes: u64,
    pub(crate) log: Vec<u8>,
}

fn run_handoff_recovery_bench(
    binary: &Path,
    bench_root: &Path,
    timeout: Duration,
    sandbox_command: &[String],
    require_sandbox: bool,
) -> BenchRunResult {
    let data_dir = bench_root.join("data");
    let token_path = bench_root.join("owner.token");
    let mut log = Vec::new();
    let started = Instant::now();
    let nonce = next_id("bnch");
    let decision_token = format!("bench-ok-{nonce}");
    let next_token = format!("verify-{nonce}");

    let steps: Vec<(&str, Vec<String>)> = vec![
        (
            "init",
            vec![
                "--data-dir".into(),
                data_dir.display().to_string(),
                "--allow-in-repo-data-dir".into(),
                "init".into(),
                "--owner-token-out".into(),
                token_path.display().to_string(),
            ],
        ),
        (
            "bootstrap",
            vec![
                "--data-dir".into(),
                data_dir.display().to_string(),
                "--allow-in-repo-data-dir".into(),
                "--principal-kind".into(),
                "owner".into(),
                "--owner-token-file".into(),
                token_path.display().to_string(),
                "bootstrap-task000".into(),
                "--demo-simulated".into(),
            ],
        ),
        (
            "tick",
            vec![
                "--data-dir".into(),
                data_dir.display().to_string(),
                "--allow-in-repo-data-dir".into(),
                "run".into(),
                "tick".into(),
            ],
        ),
        (
            "checkpoint",
            vec![
                "--data-dir".into(),
                data_dir.display().to_string(),
                "--allow-in-repo-data-dir".into(),
                "handoff".into(),
                "checkpoint".into(),
                "TASK-000".into(),
                "--decision".into(),
                decision_token.clone(),
                "--next".into(),
                next_token.clone(),
            ],
        ),
        (
            "recover",
            vec![
                "--data-dir".into(),
                data_dir.display().to_string(),
                "--allow-in-repo-data-dir".into(),
                "--json".into(),
                "recover".into(),
            ],
        ),
        (
            "handoff_build",
            vec![
                "--data-dir".into(),
                data_dir.display().to_string(),
                "--allow-in-repo-data-dir".into(),
                "--json".into(),
                "handoff".into(),
                "build".into(),
                "TASK-000".into(),
            ],
        ),
    ];

    let mut all_ok = true;
    let mut recover_json: Option<serde_json::Value> = None;
    let mut handoff_json: Option<serde_json::Value> = None;
    let mut step_ms = BTreeMap::new();
    let mut handoff_payload_bytes = 0u64;

    for (idx, (step_name, args)) in steps.into_iter().enumerate() {
        let mut cmd =
            match build_sandboxed_std_command(binary, &args, sandbox_command, require_sandbox) {
                Ok(c) => c,
                Err(e) => {
                    log.extend_from_slice(format!("bench sandbox error: {e}\n").as_bytes());
                    all_ok = false;
                    break;
                }
            };
        apply_strict_std_isolation(&mut cmd, bench_root);
        cmd.current_dir(bench_root);
        match run_std_cmd_with_timeout(cmd, timeout) {
            Ok((ok, out, ms)) => {
                step_ms.insert(step_name.to_string(), ms);
                log.extend_from_slice(out.as_slice());
                log.push(b'\n');
                if !ok {
                    all_ok = false;
                    break;
                }
                let stdout_slice = stdout_only_slice(&out);
                if idx == 4 {
                    recover_json = serde_json::from_slice(stdout_slice).ok();
                } else if idx == 5 {
                    handoff_payload_bytes = stdout_slice.len() as u64;
                    handoff_json = serde_json::from_slice(stdout_slice).ok();
                }
            }
            Err(e) => {
                log.extend_from_slice(format!("bench error: {e}\n").as_bytes());
                all_ok = false;
                break;
            }
        }
    }

    let elapsed = (started.elapsed().as_millis() as u64).max(1);
    let recover_ok = recover_json.as_ref().is_some_and(|v| {
        v.get("schema_version").and_then(|s| s.as_str()) == Some("2")
            && v.pointer("/integrity/missing_artifact_blobs")
                .and_then(|a| a.as_array())
                .is_some_and(|a| a.is_empty())
            && v.pointer("/integrity/missing_evidence_blobs")
                .and_then(|a| a.as_array())
                .is_some_and(|a| a.is_empty())
            && v.pointer("/integrity/ownership_mismatches")
                .and_then(|a| a.as_array())
                .is_some_and(|a| a.is_empty())
    });
    let handoff_ok = handoff_json.as_ref().is_some_and(|v| {
        v.get("task_id").and_then(|s| s.as_str()) == Some("TASK-000")
            && v.get("decisions")
                .and_then(|a| a.as_array())
                .is_some_and(|a| {
                    a.iter()
                        .any(|d| d.as_str() == Some(decision_token.as_str()))
                })
            && v.get("next_steps")
                .and_then(|a| a.as_array())
                .is_some_and(|a| a.iter().any(|n| n.as_str() == Some(next_token.as_str())))
            && v.get("work_items")
                .and_then(|a| a.as_array())
                .is_some_and(|a| !a.is_empty())
            && v.get("unresolved_operations")
                .and_then(|a| a.as_array())
                .is_some_and(|a| a.is_empty())
    });
    let assertions_ok = all_ok && recover_ok && handoff_ok;
    BenchRunResult {
        all_ok,
        assertions_ok,
        total_ms: elapsed,
        step_ms,
        handoff_payload_bytes,
        log,
    }
}

pub(crate) fn run_interleaved_ab_bench(
    base_binary: &Path,
    cand_binary: &Path,
    n_samples: usize,
    timeout: Duration,
    sandbox_command: &[String],
    require_sandbox: bool,
) -> Result<InterleavedBenchResult, RsiError> {
    let temp_root = std::env::temp_dir().join(format!("rsi-abba-{}", next_id("ab")));
    std::fs::create_dir_all(&temp_root)
        .map_err(|e| RsiError::StorageError(format!("create interleaved bench dir: {e}")))?;
    let mut guard = EvalCheckoutGuard {
        repo: None,
        checkout: None,
        temp_root: temp_root.clone(),
    };
    let _ = &mut guard;

    let mut log = Vec::new();
    let warm_a_dir = temp_root.join("warmup_a");
    let warm_b_dir = temp_root.join("warmup_b");
    let _ = std::fs::create_dir_all(&warm_a_dir);
    let _ = std::fs::create_dir_all(&warm_b_dir);

    let warm_a = run_handoff_recovery_bench(
        base_binary,
        &warm_a_dir,
        timeout,
        sandbox_command,
        require_sandbox,
    );
    log.extend_from_slice(b"\n=== INTERLEAVED WARMUP BASELINE A ===\n");
    log.extend_from_slice(&warm_a.log);

    let warm_b = run_handoff_recovery_bench(
        cand_binary,
        &warm_b_dir,
        timeout,
        sandbox_command,
        require_sandbox,
    );
    log.extend_from_slice(b"\n=== INTERLEAVED WARMUP CANDIDATE B ===\n");
    log.extend_from_slice(&warm_b.log);

    let mut a_bench_ok = warm_a.all_ok;
    let mut a_assertions_ok = warm_a.assertions_ok;
    let mut b_bench_ok = warm_b.all_ok;
    let mut b_assertions_ok = warm_b.assertions_ok;

    let mut a_samples_ms = Vec::with_capacity(n_samples);
    let mut b_samples_ms = Vec::with_capacity(n_samples);
    let mut a_steps: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut b_steps: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut a_payload_bytes = 0u64;
    let mut b_payload_bytes = 0u64;

    for idx in 0..n_samples {
        let dir_a = temp_root.join(format!("s{idx}_a"));
        let dir_b = temp_root.join(format!("s{idx}_b"));
        let _ = std::fs::create_dir_all(&dir_a);
        let _ = std::fs::create_dir_all(&dir_b);

        if idx % 2 == 0 {
            let ra = run_handoff_recovery_bench(
                base_binary,
                &dir_a,
                timeout,
                sandbox_command,
                require_sandbox,
            );
            log.extend_from_slice(format!("\n=== INTERLEAVED {idx} A ===\n").as_bytes());
            log.extend_from_slice(&ra.log);
            a_bench_ok &= ra.all_ok;
            a_assertions_ok &= ra.assertions_ok;
            a_samples_ms.push(ra.total_ms);
            for (k, v) in ra.step_ms {
                a_steps.entry(k).or_default().push(v);
            }
            if ra.handoff_payload_bytes > 0 {
                a_payload_bytes = ra.handoff_payload_bytes;
            }

            let rb = run_handoff_recovery_bench(
                cand_binary,
                &dir_b,
                timeout,
                sandbox_command,
                require_sandbox,
            );
            log.extend_from_slice(format!("\n=== INTERLEAVED {idx} B ===\n").as_bytes());
            log.extend_from_slice(&rb.log);
            b_bench_ok &= rb.all_ok;
            b_assertions_ok &= rb.assertions_ok;
            b_samples_ms.push(rb.total_ms);
            for (k, v) in rb.step_ms {
                b_steps.entry(k).or_default().push(v);
            }
            if rb.handoff_payload_bytes > 0 {
                b_payload_bytes = rb.handoff_payload_bytes;
            }
        } else {
            let rb = run_handoff_recovery_bench(
                cand_binary,
                &dir_b,
                timeout,
                sandbox_command,
                require_sandbox,
            );
            log.extend_from_slice(format!("\n=== INTERLEAVED {idx} B ===\n").as_bytes());
            log.extend_from_slice(&rb.log);
            b_bench_ok &= rb.all_ok;
            b_assertions_ok &= rb.assertions_ok;
            b_samples_ms.push(rb.total_ms);
            for (k, v) in rb.step_ms {
                b_steps.entry(k).or_default().push(v);
            }
            if rb.handoff_payload_bytes > 0 {
                b_payload_bytes = rb.handoff_payload_bytes;
            }

            let ra = run_handoff_recovery_bench(
                base_binary,
                &dir_a,
                timeout,
                sandbox_command,
                require_sandbox,
            );
            log.extend_from_slice(format!("\n=== INTERLEAVED {idx} A ===\n").as_bytes());
            log.extend_from_slice(&ra.log);
            a_bench_ok &= ra.all_ok;
            a_assertions_ok &= ra.assertions_ok;
            a_samples_ms.push(ra.total_ms);
            for (k, v) in ra.step_ms {
                a_steps.entry(k).or_default().push(v);
            }
            if ra.handoff_payload_bytes > 0 {
                a_payload_bytes = ra.handoff_payload_bytes;
            }
        }
    }

    let (a_median_ms, a_iqr_ms) = rsi_evaluation::compute_median_and_iqr(&a_samples_ms);
    let (b_median_ms, b_iqr_ms) = rsi_evaluation::compute_median_and_iqr(&b_samples_ms);
    let mut a_step_breakdown_ms = BTreeMap::new();
    for (k, vals) in a_steps {
        let (med, _) = rsi_evaluation::compute_median_and_iqr(&vals);
        a_step_breakdown_ms.insert(k, med);
    }
    let mut b_step_breakdown_ms = BTreeMap::new();
    for (k, vals) in b_steps {
        let (med, _) = rsi_evaluation::compute_median_and_iqr(&vals);
        b_step_breakdown_ms.insert(k, med);
    }

    Ok(InterleavedBenchResult {
        a_bench_ok,
        a_assertions_ok,
        a_samples_ms,
        a_median_ms,
        a_iqr_ms,
        a_step_breakdown_ms,
        a_payload_bytes,
        b_bench_ok,
        b_assertions_ok,
        b_samples_ms,
        b_median_ms,
        b_iqr_ms,
        b_step_breakdown_ms,
        b_payload_bytes,
        log,
    })
}

struct EvalCheckoutGuard {
    repo: Option<PathBuf>,
    checkout: Option<PathBuf>,
    temp_root: PathBuf,
}

impl Drop for EvalCheckoutGuard {
    fn drop(&mut self) {
        if let (Some(ref repo), Some(ref checkout)) = (&self.repo, &self.checkout) {
            crate::git_ops::remove_detached_worktree(repo, checkout);
        }
        let _ = std::fs::remove_dir_all(&self.temp_root);
    }
}

pub(crate) fn measure_worktree_suite(
    spec: &CandidateEvalSpec,
) -> Result<(ReleaseBenchmarkMetrics, Vec<u8>), RsiError> {
    measure_worktree_suite_internal(spec, None, true)
}

pub(crate) fn measure_worktree_suite_internal(
    spec: &CandidateEvalSpec,
    archive_target: Option<(&Path, &str)>,
    run_solo_bench: bool,
) -> Result<(ReleaseBenchmarkMetrics, Vec<u8>), RsiError> {
    if !spec.worktree.is_dir() {
        return Err(RsiError::InvalidInput(format!(
            "candidate worktree '{}' is not a directory",
            spec.worktree.display()
        )));
    }

    let temp_root = std::env::temp_dir().join(format!("rsi-eval-{}", next_id("evl")));
    std::fs::create_dir_all(&temp_root)
        .map_err(|e| RsiError::StorageError(format!("create eval temp dir: {e}")))?;

    let mut guard = EvalCheckoutGuard {
        repo: None,
        checkout: None,
        temp_root: temp_root.clone(),
    };

    let mut full_log = Vec::new();
    let eval_dir = if let Some(ref cand_sha) = spec.candidate_commit_sha {
        if crate::git_ops::is_git_repo(&spec.worktree) {
            if spec.protect_eval_paths {
                if let Some(ref base_sha) = spec.baseline_commit_sha {
                    if base_sha != cand_sha {
                        let changed = crate::git_ops::changed_files_between(
                            &spec.worktree,
                            base_sha,
                            cand_sha,
                        )?;
                        for f in &changed {
                            if crate::git_ops::is_protected_eval_path(f) {
                                return Err(RsiError::AcceptanceRejected(format!(
                                    "candidate commit {cand_sha} modified protected evaluation/test path '{f}'"
                                )));
                            }
                        }
                    }
                }
            }
            let checkout_dir = temp_root.join("checkout");
            crate::git_ops::export_commit_snapshot(&spec.worktree, cand_sha, &checkout_dir)?;
            guard.repo = Some(spec.worktree.clone());
            guard.checkout = Some(checkout_dir.clone());

            if spec.freeze_baseline_tests {
                if let Some(ref base_sha) = spec.baseline_commit_sha {
                    if base_sha != cand_sha {
                        let pinned =
                            crate::git_ops::overlay_baseline_test_paths(&checkout_dir, base_sha)?;
                        if !pinned.is_empty() {
                            full_log.extend_from_slice(
                                format!(
                                    "=== PINNED {} BASELINE TEST/EVAL PATHS FROM {} ===\n",
                                    pinned.len(),
                                    base_sha
                                )
                                .as_bytes(),
                            );
                        }
                    }
                }
            }
            checkout_dir
        } else {
            spec.worktree.clone()
        }
    } else {
        spec.worktree.clone()
    };

    let timeout = Duration::from_secs(spec.timeout_secs.max(10));
    let exe_name = if std::env::consts::EXE_EXTENSION.is_empty() {
        "rsi".to_string()
    } else {
        format!("rsi.{}", std::env::consts::EXE_EXTENSION)
    };
    let cargo_target_dir = temp_root.join("cargo-target");
    let expected_built_bin = cargo_target_dir.join("debug").join(&exe_name);
    if let Some(parent) = expected_built_bin.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let (build_ok, build_wall_ms) = if let Some((prog, args)) = &spec.build_cmd {
        let mut cmd =
            build_sandboxed_std_command(prog, args, &spec.sandbox_command, spec.require_sandbox)?;
        apply_build_isolation(&mut cmd, &temp_root, &cargo_target_dir);
        cmd.env("LLMRSI_KERNEL_BUILD_OUT", &expected_built_bin);
        cmd.current_dir(&eval_dir);
        let (ok, out, ms) = run_std_cmd_with_timeout(cmd, timeout)?;
        full_log.extend_from_slice(b"=== BUILD ===\n");
        full_log.extend_from_slice(&out);
        (ok, ms)
    } else if spec.binary_override.is_none() {
        let cargo_args = vec![
            "build".to_string(),
            "--offline".to_string(),
            "-p".to_string(),
            "rsi-cli".to_string(),
            "--bin".to_string(),
            "rsi".to_string(),
        ];
        let mut cmd = build_sandboxed_std_command(
            Path::new("cargo"),
            &cargo_args,
            &spec.sandbox_command,
            spec.require_sandbox,
        )?;
        apply_build_isolation(&mut cmd, &temp_root, &cargo_target_dir);
        cmd.current_dir(&eval_dir);
        let (ok, out, ms) = run_std_cmd_with_timeout(cmd, timeout)?;
        full_log.extend_from_slice(b"=== BUILD ===\n");
        full_log.extend_from_slice(&out);
        (ok, ms)
    } else {
        (true, 1)
    };

    let candidate_bin = spec
        .binary_override
        .clone()
        .unwrap_or_else(|| expected_built_bin.clone());

    let (bin_exists, binary_path, binary_sha256) = if candidate_bin.is_file() {
        let bytes = std::fs::read(&candidate_bin).map_err(|e| {
            RsiError::IntegrityViolation(format!(
                "read evaluated binary '{}': {e}",
                candidate_bin.display()
            ))
        })?;
        (
            true,
            candidate_bin.display().to_string(),
            sha256_hex(&bytes),
        )
    } else {
        (false, String::new(), String::new())
    };
    let effective_build_ok = build_ok && bin_exists;

    let (test_cmd_ok, parsed_summary, tests_wall_ms) = if let Some((prog, args)) = &spec.test_cmd {
        let mut cmd =
            build_sandboxed_std_command(prog, args, &spec.sandbox_command, spec.require_sandbox)?;
        apply_build_isolation(&mut cmd, &temp_root, &cargo_target_dir);
        cmd.current_dir(&eval_dir);
        let (ok, out, ms) = run_std_cmd_with_timeout(cmd, timeout)?;
        full_log.extend_from_slice(b"\n=== TESTS ===\n");
        full_log.extend_from_slice(&out);
        let summary = parse_cargo_test_output(&out);
        (ok, summary, ms)
    } else {
        let test_args = vec![
            "test".to_string(),
            "--offline".to_string(),
            "--workspace".to_string(),
        ];
        let mut cmd = build_sandboxed_std_command(
            Path::new("cargo"),
            &test_args,
            &spec.sandbox_command,
            spec.require_sandbox,
        )?;
        apply_build_isolation(&mut cmd, &temp_root, &cargo_target_dir);
        cmd.current_dir(&eval_dir);
        let (ok, out, ms) = run_std_cmd_with_timeout(cmd, timeout)?;
        full_log.extend_from_slice(b"\n=== TESTS ===\n");
        full_log.extend_from_slice(&out);
        let summary = parse_cargo_test_output(&out);
        (ok, summary, ms)
    };

    let n_samples = spec.bench_samples.max(3);
    let mut bench_samples_ms = Vec::new();
    let mut step_samples: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut handoff_payload_bytes = 0u64;

    let (bench_ok, handoff_assertions_ok) = if bin_exists && run_solo_bench {
        let warmup_root = temp_root.join("bench_warmup");
        let _ = std::fs::create_dir_all(&warmup_root);
        let warmup = run_handoff_recovery_bench(
            &candidate_bin,
            &warmup_root,
            timeout,
            &spec.sandbox_command,
            spec.require_sandbox,
        );
        full_log.extend_from_slice(b"\n=== HANDOFF BENCH WARMUP ===\n");
        full_log.extend_from_slice(&warmup.log);

        let mut all_bench_ok = warmup.all_ok;
        let mut all_assertions_ok = warmup.assertions_ok;
        for run_idx in 0..n_samples {
            let bench_root = temp_root.join(format!("bench_{run_idx}"));
            let _ = std::fs::create_dir_all(&bench_root);
            let res = run_handoff_recovery_bench(
                &candidate_bin,
                &bench_root,
                timeout,
                &spec.sandbox_command,
                spec.require_sandbox,
            );
            full_log.extend_from_slice(format!("\n=== HANDOFF BENCH {run_idx} ===\n").as_bytes());
            full_log.extend_from_slice(&res.log);
            all_bench_ok &= res.all_ok;
            all_assertions_ok &= res.assertions_ok;
            bench_samples_ms.push(res.total_ms);
            for (k, v) in res.step_ms {
                step_samples.entry(k).or_default().push(v);
            }
            if res.handoff_payload_bytes > 0 {
                handoff_payload_bytes = res.handoff_payload_bytes;
            }
        }
        (all_bench_ok, all_assertions_ok)
    } else if bin_exists {
        (true, true)
    } else {
        (false, false)
    };

    if bin_exists && effective_build_ok {
        let post_bytes = std::fs::read(&candidate_bin).map_err(|e| {
            RsiError::IntegrityViolation(format!(
                "re-read candidate binary '{}' after tests/bench: {e}",
                candidate_bin.display()
            ))
        })?;
        let post_sha = sha256_hex(&post_bytes);
        if post_sha != binary_sha256 {
            return Err(RsiError::IntegrityViolation(format!(
                "candidate binary '{}' changed during test/bench (built {}, post {})",
                candidate_bin.display(),
                binary_sha256,
                post_sha
            )));
        }
    }

    let (bench_median_ms, bench_iqr_ms) = rsi_evaluation::compute_median_and_iqr(&bench_samples_ms);
    let mut bench_step_breakdown_ms = BTreeMap::new();
    for (step_name, vals) in step_samples {
        let (med, _) = rsi_evaluation::compute_median_and_iqr(&vals);
        bench_step_breakdown_ms.insert(step_name, med);
    }
    let handoff_recovery_wall_ms = bench_median_ms.round() as u64;
    let primary_metric_name = "handoff_recovery_median_ms".to_string();
    let primary_metric_value = bench_median_ms;
    let lower_is_better = true;
    let stats_method = format!("warmup1+median_iqr_mwu_n{n_samples}");

    let (mut passed_names, failed_names) =
        (parsed_summary.passed_names, parsed_summary.failed_names);
    passed_names.sort();
    let mut failed_names = failed_names;
    failed_names.sort();

    let (final_binary_path, final_binary_sha256) = if bin_exists && effective_build_ok {
        if let Some((data_dir, release_id)) = archive_target {
            let (archived, archived_sha) =
                archive_release_binary(data_dir, release_id, &candidate_bin)?;
            if archived_sha != binary_sha256 {
                return Err(RsiError::IntegrityViolation(format!(
                    "archived binary '{}' checksum {} != built checksum {}",
                    archived.display(),
                    archived_sha,
                    binary_sha256
                )));
            }
            (archived.display().to_string(), archived_sha)
        } else {
            (binary_path, binary_sha256)
        }
    } else {
        (binary_path, binary_sha256)
    };

    let benchmark_signature = sha256_hex(
        format!(
            "{}:{}:{}:{}",
            spec.suite_name,
            std::env::consts::OS,
            stats_method,
            final_binary_sha256
        )
        .as_bytes(),
    );

    let metrics = ReleaseBenchmarkMetrics {
        build_ok: effective_build_ok,
        build_wall_ms,
        tests_ok: test_cmd_ok
            && bench_ok
            && handoff_assertions_ok
            && parsed_summary.failed == 0
            && parsed_summary.passed > 0,
        tests_passed: parsed_summary.passed,
        tests_failed: parsed_summary.failed,
        tests_counted_exact: parsed_summary.exact,
        tests_wall_ms,
        handoff_recovery_wall_ms,
        handoff_assertions_ok,
        primary_metric_name,
        primary_metric_value,
        lower_is_better,
        benchmark_signature,
        binary_path: final_binary_path,
        binary_sha256: final_binary_sha256,
        passed_test_names: passed_names,
        failed_test_names: failed_names,
        bench_samples_ms,
        bench_median_ms,
        bench_iqr_ms,
        bench_step_breakdown_ms,
        handoff_payload_bytes,
        commit_sha: spec.candidate_commit_sha.clone(),
        stats_method,
    };
    Ok((metrics, full_log))
}
