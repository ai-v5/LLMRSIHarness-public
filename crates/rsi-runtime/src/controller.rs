use crate::git_ops;
use crate::upgrade::{
    apply_build_isolation, build_sandboxed_std_command, run_std_cmd_with_timeout, CandidateEvalSpec,
};
use crate::RuntimeKernel;
use chrono::Utc;
use rsi_core::id::{new_artifact_id, new_evidence_id, new_run_id, next_id, sha256_hex};
use rsi_core::{
    AcceptanceCriterion, AccessScope, Artifact, ArtifactKind, AutonomousPolicy, ControllerPhase,
    ControllerState, CriterionVerificationKind, DeliveryStatus, EnvironmentSnapshot,
    EvaluationVerdict, Evidence, EvidenceOrigin, ExecutionOutcome, ExpectedArtifactSpec,
    GoalRevision, HandoffStage, ImprovementLevel, IsolationMode, KnowledgeCategory, LeaseMode,
    OperationState, PendingHandoff, Principal, ProposalStatus, ReceiptRef, ResourceRequest,
    ResourceUsage, RsiError, Run, RunStatus, Task, TaskKind, VerificationStatus, WorkItem,
    WorkItemStatus,
};
use rsi_evaluation::{
    FilesystemDeliveryVerifier, KernelArtifactChecksumVerifier, ReleaseBenchmarkMetrics,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct AutonomyStepConfig {
    pub task_id: String,
    pub repo_worktree: PathBuf,
    pub suite_name: String,
    pub candidate_build_cmd: Option<(PathBuf, Vec<String>)>,
    pub candidate_binary_override: Option<PathBuf>,
    pub candidate_test_cmd: Option<(PathBuf, Vec<String>)>,
    pub verifier_cmd: Option<(PathBuf, Vec<String>)>,
    pub baseline_binary_override: Option<PathBuf>,
    pub baseline_test_cmd: Option<(PathBuf, Vec<String>)>,
    pub worktree_staging_root: Option<PathBuf>,
    pub verifier_timeout_secs: u64,
    pub bench_samples: Option<usize>,
    pub freeze_baseline_tests: bool,
}

impl AutonomyStepConfig {
    pub fn for_worktree(task_id: impl Into<String>, repo_worktree: impl Into<PathBuf>) -> Self {
        Self {
            task_id: task_id.into(),
            repo_worktree: repo_worktree.into(),
            suite_name: "cargo-workspace-and-handoff-bench".to_string(),
            candidate_build_cmd: None,
            candidate_binary_override: None,
            candidate_test_cmd: None,
            verifier_cmd: None,
            baseline_binary_override: None,
            baseline_test_cmd: None,
            worktree_staging_root: None,
            verifier_timeout_secs: 180,
            bench_samples: None,
            freeze_baseline_tests: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycleReport {
    pub state: ControllerState,
    pub action_taken: String,
    pub switched_to_release_id: Option<String>,
    pub side_tasks_completed: Vec<String>,
    pub reconciled_ops: Vec<String>,
    pub verified_work_items: Vec<String>,
    pub reworked_work_items: Vec<String>,
}

struct ReviewPassSummary {
    verified: Vec<String>,
    reworked: Vec<String>,
    completed_side_tasks: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CriterionCheckLine {
    criterion_id: String,
    outcome: String,
    #[serde(default)]
    summary: Option<String>,
}

fn parse_structured_criterion_results(output: &[u8]) -> Vec<(String, ExecutionOutcome, String)> {
    let text = String::from_utf8_lossy(output);
    let mut per_criterion: BTreeMap<String, (ExecutionOutcome, String, bool)> = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim().trim_matches('"').trim();
        if let Some(json_str) = trimmed.strip_prefix("RSI_CRITERION_RESULT=") {
            if let Ok(parsed) = serde_json::from_str::<CriterionCheckLine>(json_str) {
                let outcome = match parsed.outcome.to_ascii_lowercase().as_str() {
                    "passed" | "pass" | "ok" => ExecutionOutcome::Passed,
                    _ => ExecutionOutcome::Failed,
                };
                let summary = parsed.summary.unwrap_or_else(|| {
                    format!("Criterion {}: {}", parsed.criterion_id, parsed.outcome)
                });
                match per_criterion.get_mut(&parsed.criterion_id) {
                    Some((prev_out, prev_sum, conflicted)) => {
                        if *prev_out != outcome {
                            *conflicted = true;
                            *prev_out = ExecutionOutcome::Failed;
                            *prev_sum = format!(
                                "Conflicting structured criterion results for '{}' (fail-closed)",
                                parsed.criterion_id
                            );
                        } else if !*conflicted {
                            *prev_sum = summary;
                        }
                    }
                    None => {
                        per_criterion.insert(parsed.criterion_id, (outcome, summary, false));
                    }
                }
            }
        }
    }
    per_criterion
        .into_iter()
        .map(|(cid, (outcome, summary, _))| (cid, outcome, summary))
        .collect()
}

fn contains_token(haystack: &str, word: &str) -> bool {
    haystack
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == word)
}

fn contains_non_ascii_or_subword(haystack: &str, kw: &str) -> bool {
    haystack.contains(kw)
}

fn is_non_functional_criterion(c: &AcceptanceCriterion) -> bool {
    match &c.verification_kind {
        CriterionVerificationKind::QuantitativeMetric { .. }
        | CriterionVerificationKind::ExternalManifest => return true,
        CriterionVerificationKind::CommandExitCode => {}
    }
    let combined = format!(
        "{} {}",
        c.id.to_ascii_lowercase(),
        c.description.to_ascii_lowercase()
    );
    [
        "latency",
        "memory",
        "throughput",
        "bench",
        "p99",
        "p95",
        "speedup",
        "overhead",
        "footprint",
        "bytes",
        "性能",
        "延迟",
        "时延",
        "吞吐",
        "内存",
        "加速",
        "耗时",
        "指标",
    ]
    .iter()
    .any(|kw| contains_non_ascii_or_subword(&combined, kw))
        || ["ms", "rps", "qps", "cpu"]
            .iter()
            .any(|tok| contains_token(&combined, tok))
        || combined.contains("ms ")
        || combined.ends_with("ms")
}

fn is_correctness_criterion(c: &AcceptanceCriterion) -> bool {
    if !matches!(
        c.verification_kind,
        CriterionVerificationKind::CommandExitCode
    ) {
        return false;
    }
    if is_non_functional_criterion(c) {
        return false;
    }
    let combined = format!(
        "{} {}",
        c.id.to_ascii_lowercase(),
        c.description.to_ascii_lowercase()
    );
    [
        "correct",
        "unit",
        "functional",
        "observed",
        "handoff",
        "checkpoint",
        "正确",
        "测试",
        "回归",
    ]
    .iter()
    .any(|kw| combined.contains(kw))
}

pub struct AutonomousController {
    kernel: RuntimeKernel,
}

impl AutonomousController {
    pub fn new(kernel: RuntimeKernel) -> Self {
        Self { kernel }
    }

    pub fn load_or_init_state(&self, task_id: &str) -> Result<ControllerState, RsiError> {
        let key = format!("controller_state:{task_id}");
        if let Some(raw) = self.kernel.store.get_meta(&key)? {
            let st: ControllerState = serde_json::from_str(&raw).map_err(|e| {
                RsiError::IntegrityViolation(format!("parse controller state '{key}': {e}"))
            })?;
            return Ok(st);
        }
        let active = self.kernel.upgrade.active_release()?;
        let st = ControllerState {
            task_id: task_id.to_string(),
            generation: 0,
            attempt_count: 0,
            phase: ControllerPhase::Observe,
            active_release_id: active.id,
            active_binary_sha256: active.binary_sha256,
            active_commit_sha: active.commit_sha,
            current_proposal_id: None,
            current_candidate_release_id: None,
            current_work_item_id: None,
            current_candidate_worktree: None,
            current_candidate_branch: None,
            current_candidate_commit_sha: None,
            pending_handoff: None,
            confirmed_handoff_ids: Vec::new(),
            rejected_candidate_commit_shas: Vec::new(),
            consecutive_no_gain: 0,
            confirmed_gain_generations: 0,
            total_cycles: 0,
            stop_reason: None,
            next_wake_condition: None,
            last_error: None,
            updated_at: Utc::now(),
        };
        self.save_state(&st)?;
        Ok(st)
    }

    fn save_state(&self, st: &ControllerState) -> Result<(), RsiError> {
        let key = format!("controller_state:{}", st.task_id);
        let raw = serde_json::to_string(st)
            .map_err(|e| RsiError::StorageError(format!("serialize controller state: {e}")))?;
        self.kernel.store.set_meta(&key, &raw)?;
        Ok(())
    }

    pub fn confirm_handoff(
        &self,
        task_id: &str,
        handoff_id: &str,
        repo_worktree: Option<&Path>,
    ) -> Result<ControllerState, RsiError> {
        let _ = self.confirm_handoff_staged(task_id, handoff_id, None, "startup", repo_worktree)?;
        self.confirm_handoff_staged(task_id, handoff_id, None, "stable", repo_worktree)
    }

    pub fn confirm_handoff_staged(
        &self,
        task_id: &str,
        handoff_id: &str,
        confirm_token: Option<&str>,
        stage: &str,
        repo_worktree: Option<&Path>,
    ) -> Result<ControllerState, RsiError> {
        let mut state = self.load_or_init_state(task_id)?;
        if state
            .confirmed_handoff_ids
            .iter()
            .any(|id| id == handoff_id)
        {
            return Ok(state);
        }
        let mut pending = state
            .pending_handoff
            .clone()
            .ok_or_else(|| RsiError::NotFound {
                entity: "PendingHandoff",
                id: handoff_id.to_string(),
            })?;
        if pending.handoff_id != handoff_id {
            return Err(RsiError::InvalidInput(format!(
                "pending handoff mismatch: expected '{}', got '{handoff_id}'",
                pending.handoff_id
            )));
        }
        if !pending.confirm_token.is_empty()
            && confirm_token != Some(pending.confirm_token.as_str())
        {
            return Err(RsiError::PermissionDenied(format!(
                "invalid or missing supervisor confirm_token for handoff '{handoff_id}'"
            )));
        }

        let active = self.kernel.upgrade.active_release()?;
        if active.id != pending.to_release_id {
            return Err(RsiError::IntegrityViolation(format!(
                "cannot confirm handoff '{}': Active release is '{}', expected '{}'",
                handoff_id, active.id, pending.to_release_id
            )));
        }
        if pending.to_binary_sha256.is_some() && active.binary_sha256 != pending.to_binary_sha256 {
            return Err(RsiError::IntegrityViolation(format!(
                "cannot confirm handoff '{}': Active binary SHA-256 {:?} != expected {:?}",
                handoff_id, active.binary_sha256, pending.to_binary_sha256
            )));
        }
        if active
            .dispatch_owner_token
            .as_deref()
            .is_none_or(str::is_empty)
        {
            return Err(RsiError::IntegrityViolation(format!(
                "cannot confirm handoff '{}': Active release '{}' missing dispatch_owner_token",
                handoff_id, active.id
            )));
        }

        match stage {
            "startup" => {
                if pending.stage == HandoffStage::PendingFirstWork {
                    return Ok(state);
                }
                // R5-01: Keep repo_worktree HEAD at the prior stable commit during PendingFirstWork
                // so a crash-on-first-work rollback never needs git reset --hard.
                pending.stage = HandoffStage::PendingFirstWork;
                state.generation = pending.target_generation;
                state.active_release_id = active.id.clone();
                state.active_binary_sha256 = active.binary_sha256.clone();
                state.active_commit_sha = pending.to_commit_sha.clone().or(active.commit_sha);
                state.consecutive_no_gain = 0;
                state.pending_handoff = Some(pending);
                state.current_proposal_id = None;
                state.current_candidate_release_id = None;
                state.current_work_item_id = None;
                state.current_candidate_worktree = None;
                state.current_candidate_branch = None;
                state.current_candidate_commit_sha = None;
                state.rejected_candidate_commit_shas.clear();
                state.phase = ControllerPhase::Observe;
                state.next_wake_condition = None;
                state.last_error = None;
                state.updated_at = Utc::now();
                self.save_state(&state)?;
                Ok(state)
            }
            "stable" => {
                if pending.stage == HandoffStage::PendingStartup {
                    return Err(RsiError::InvalidStateTransition {
                        entity: "PendingHandoff",
                        id: handoff_id.to_string(),
                        from: "PendingStartup".to_string(),
                        to: "ConfirmedStable".to_string(),
                    });
                }
                // R5-02: Fail closed unless real first-work verification evidence is persisted and valid.
                if !pending.first_work_verified {
                    return Err(RsiError::IntegrityViolation(format!(
                        "cannot confirm stable handoff '{}': first_work_verified is false (first real work not completed cleanly)",
                        handoff_id
                    )));
                }
                let ev_id = pending.first_work_evidence_id.as_deref().ok_or_else(|| {
                    RsiError::IntegrityViolation(format!(
                        "cannot confirm stable handoff '{}': missing first_work_evidence_id",
                        handoff_id
                    ))
                })?;
                let first_ev = self
                    .kernel
                    .store
                    .list_evidences_for_task(task_id)?
                    .into_iter()
                    .find(|e| e.id == ev_id)
                    .ok_or_else(|| RsiError::IntegrityViolation(format!(
                        "cannot confirm stable handoff '{}': first-work evidence '{}' not found in SQLite",
                        handoff_id, ev_id
                    )))?;
                if first_ev.origin != EvidenceOrigin::Observed
                    || first_ev.outcome != ExecutionOutcome::Passed
                    || first_ev.verification != VerificationStatus::Verified
                    || first_ev.environment.runtime_release_id != pending.to_release_id
                {
                    return Err(RsiError::IntegrityViolation(format!(
                        "cannot confirm stable handoff '{}': first-work evidence '{}' failed integrity check",
                        handoff_id, ev_id
                    )));
                }
                if let (Some(rel_path), Some(expected_sha)) =
                    (&first_ev.blob_rel_path, &first_ev.sha256)
                {
                    let _ = self.kernel.blobs.read_and_verify(rel_path, expected_sha)?;
                }
                if let (Some(repo), Some(ref to_sha)) = (repo_worktree, &pending.to_commit_sha) {
                    if git_ops::is_git_repo(repo) {
                        git_ops::adopt_candidate_commit(repo, to_sha)?;
                    }
                }
                if let (Some(repo), Some(ref br)) = (repo_worktree, &pending.to_branch) {
                    if git_ops::is_git_repo(repo) {
                        git_ops::delete_branch(repo, br);
                    }
                }
                state.generation = pending.target_generation;
                state.confirmed_gain_generations = state
                    .confirmed_gain_generations
                    .max(pending.target_generation);
                state.active_release_id = active.id.clone();
                state.active_binary_sha256 = active.binary_sha256.clone();
                state.active_commit_sha = pending.to_commit_sha.or(active.commit_sha);
                state.consecutive_no_gain = 0;
                state.pending_handoff = None;
                state.confirmed_handoff_ids.push(handoff_id.to_string());
                state.rejected_candidate_commit_shas.clear();
                if !matches!(
                    state.phase,
                    ControllerPhase::Completed | ControllerPhase::Stopped
                ) {
                    state.phase = ControllerPhase::Observe;
                }
                state.next_wake_condition = None;
                state.last_error = None;
                state.updated_at = Utc::now();

                let _ = self.kernel.knowledge.add_entry(
                    format!(
                        "Takeover confirmed: {} -> {} (gen {})",
                        pending.from_release_id, active.id, state.generation
                    ),
                    KnowledgeCategory::Experience,
                    format!(
                        "Handoff '{}' confirmed active binary '{}' (sha256={:?}, commit={:?}) at generation {}",
                        handoff_id,
                        active.id,
                        state.active_binary_sha256,
                        state.active_commit_sha,
                        state.generation
                    ),
                    task_id.to_string(),
                    "autonomous-controller",
                    vec![],
                    "self-iteration",
                    VerificationStatus::Verified,
                    9_500,
                    AccessScope::TaskPrivate(task_id.to_string()),
                );
                self.save_state(&state)?;
                Ok(state)
            }
            other => Err(RsiError::InvalidInput(format!(
                "invalid confirm-handoff stage '{other}'; expected 'startup' or 'stable'"
            ))),
        }
    }

    fn check_worktree_scope(worktree: &Path, policy: &AutonomousPolicy) -> Result<(), RsiError> {
        let Some(ref root_str) = policy.allowed_worktree_root else {
            return Ok(());
        };
        let canon_root =
            std::fs::canonicalize(root_str).unwrap_or_else(|_| PathBuf::from(root_str));
        let canon_wt = std::fs::canonicalize(worktree).unwrap_or_else(|_| worktree.to_path_buf());
        if !canon_wt.starts_with(&canon_root) {
            return Err(RsiError::PermissionDenied(format!(
                "worktree '{}' is outside authorized allowed_worktree_root '{}'",
                canon_wt.display(),
                canon_root.display()
            )));
        }
        Ok(())
    }

    fn check_budget_exhausted(&self, task_id: &str) -> Result<Option<String>, RsiError> {
        let task = self.kernel.store.get_task(task_id)?;
        let harness = self
            .kernel
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;
        let snap = self.kernel.budget.snapshot(task_id, &harness.resources)?;
        if let Some(lim) = snap.tokens_limit {
            if snap.tokens_used >= lim {
                return Ok(Some(format!(
                    "token budget exhausted ({} >= {lim})",
                    snap.tokens_used
                )));
            }
        }
        if let Some(lim) = snap.cost_usd_micros_limit {
            if snap.cost_usd_micros_used >= lim {
                return Ok(Some(format!(
                    "cost budget exhausted ({} >= {lim})",
                    snap.cost_usd_micros_used
                )));
            }
        }
        if let Some(lim) = snap.wall_ms_limit {
            if snap.wall_ms_used >= lim {
                return Ok(Some(format!(
                    "wall_ms budget exhausted ({} >= {lim})",
                    snap.wall_ms_used
                )));
            }
        }
        if let Some(lim) = snap.external_requests_limit {
            if snap.external_requests_used >= lim {
                return Ok(Some(format!(
                    "external_requests budget exhausted ({} >= {lim})",
                    snap.external_requests_used
                )));
            }
        }
        Ok(None)
    }

    async fn reconcile_inflight_operations(&self) -> Result<Vec<String>, RsiError> {
        let mut reconciled = Vec::new();
        for op in self.kernel.store.list_operations(None)? {
            if !matches!(
                op.state,
                OperationState::Unknown
                    | OperationState::Unresolved
                    | OperationState::Acknowledged
                    | OperationState::Running
            ) {
                continue;
            }
            let Ok(provider) = self.kernel.providers.get(&op.provider_id) else {
                continue;
            };
            let updated = self
                .kernel
                .ledger
                .reconcile_operation_readonly(&op.id, provider.as_ref())
                .await?;
            reconciled.push(format!("{}:{:?}", updated.id, updated.state));

            if let Some(ref wi_id) = updated.work_item_id {
                if let Ok(mut wi) = self.kernel.store.get_work_item(wi_id) {
                    if updated.state == OperationState::Confirmed {
                        // R5-04: Recover late artifact + evidence + run status cleanly from Confirmed ops.
                        let existing_arts =
                            self.kernel.store.list_artifacts_for_work_item(&wi.id)?;
                        if existing_arts.is_empty() {
                            if let Some(ref remote_op_id) = updated.remote_op_id {
                                if let Some((art_name, art_kind, bytes)) =
                                    provider.recover_confirmed_artifact(remote_op_id).await?
                                {
                                    let wr = self.kernel.blobs.write_blob(&bytes)?;
                                    let active_rel_id = self.kernel.upgrade.active_release()?.id;
                                    let task = self.kernel.store.get_task(&wi.task_id)?;
                                    let runs = self.kernel.store.list_runs_for_task(&wi.task_id)?;
                                    let run_id = if let Some(mut run) = runs.into_iter().find(|r| {
                                        r.work_item_id == wi.id
                                            && matches!(
                                                r.status,
                                                RunStatus::Unknown
                                                    | RunStatus::Running
                                                    | RunStatus::Succeeded
                                            )
                                    }) {
                                        if run.status != RunStatus::Succeeded {
                                            run.status = RunStatus::Succeeded;
                                            run.finished_at = Some(Utc::now());
                                            let _ = self
                                                .kernel
                                                .store
                                                .upsert_run(&run, "ReconciledConfirmed");
                                        }
                                        run.id
                                    } else {
                                        let harness = self
                                            .kernel
                                            .store
                                            .get_harness_revision(&task.current_harness_rev_id)?;
                                        let new_run = Run {
                                            id: new_run_id(),
                                            task_id: wi.task_id.clone(),
                                            work_item_id: wi.id.clone(),
                                            goal_rev_id: wi.goal_rev_id.clone(),
                                            harness_rev_id: task.current_harness_rev_id.clone(),
                                            eval_policy_rev_id: harness
                                                .evaluation
                                                .policy_rev_id
                                                .clone(),
                                            agent_id: wi.assigned_agent_id.clone().unwrap_or_else(
                                                || "provider-reconcile".to_string(),
                                            ),
                                            session_id: "reconciled".to_string(),
                                            provider_id: op.provider_id.clone(),
                                            status: RunStatus::Succeeded,
                                            input_digest: op.input_digest.clone(),
                                            environment: EnvironmentSnapshot {
                                                os: std::env::consts::OS.to_string(),
                                                runtime_release_id: active_rel_id.clone(),
                                                provider_id: op.provider_id.clone(),
                                                provider_version: None,
                                                model_version: None,
                                                workspace_ref: wi.workspace_dir.clone(),
                                                extra: BTreeMap::new(),
                                            },
                                            usage: ResourceUsage::default(),
                                            claimed_outcome: None,
                                            remote_run_id: Some(remote_op_id.clone()),
                                            started_at: op.created_at,
                                            finished_at: Some(Utc::now()),
                                            cancel_requested_at: None,
                                            cancel_confirmed_at: None,
                                        };
                                        let _ = self
                                            .kernel
                                            .store
                                            .upsert_run(&new_run, "ReconciledConfirmed");
                                        new_run.id
                                    };
                                    let art = Artifact {
                                        id: new_artifact_id(),
                                        task_id: wi.task_id.clone(),
                                        work_item_id: wi.id.clone(),
                                        run_id: run_id.clone(),
                                        goal_rev_id: wi.goal_rev_id.clone(),
                                        name: art_name,
                                        kind: art_kind,
                                        version: "1.0.0".to_string(),
                                        blob_rel_path: wr.rel_path.clone(),
                                        sha256: wr.sha256.clone(),
                                        size_bytes: wr.size_bytes,
                                        access_scope: task.access_scope.clone(),
                                        created_at: Utc::now(),
                                    };
                                    self.kernel.store.insert_artifact(&art)?;
                                    let ev = Evidence {
                                        id: new_evidence_id(),
                                        task_id: wi.task_id.clone(),
                                        work_item_id: wi.id.clone(),
                                        goal_rev_id: wi.goal_rev_id.clone(),
                                        criterion_id: None,
                                        run_id: Some(run_id),
                                        artifact_id: Some(art.id.clone()),
                                        tested_artifact_version: Some(art.version.clone()),
                                        origin: EvidenceOrigin::Observed,
                                        outcome: ExecutionOutcome::Passed,
                                        verification: VerificationStatus::Unverified,
                                        summary: format!(
                                            "Recovered late confirmed artifact '{}' for operation '{}'",
                                            art.name, updated.id
                                        ),
                                        input_digest: sha256_hex(wi.description.as_bytes()),
                                        environment: EnvironmentSnapshot {
                                            os: std::env::consts::OS.to_string(),
                                            runtime_release_id: active_rel_id,
                                            provider_id: op.provider_id.clone(),
                                            provider_version: None,
                                            model_version: None,
                                            workspace_ref: wi.workspace_dir.clone(),
                                            extra: BTreeMap::new(),
                                        },
                                        blob_rel_path: Some(wr.rel_path.clone()),
                                        sha256: Some(wr.sha256.clone()),
                                        receipt_ref: Some(ReceiptRef {
                                            receipt_id: updated.id.clone(),
                                            rel_path: wr.rel_path,
                                            sha256: wr.sha256,
                                            access_scope: task.access_scope.clone(),
                                        }),
                                        created_at: Utc::now(),
                                    };
                                    self.kernel.store.insert_evidence(&ev)?;
                                }
                            }
                        } else if let Ok(runs) = self.kernel.store.list_runs_for_task(&wi.task_id) {
                            for mut run in runs {
                                if run.work_item_id == wi.id
                                    && matches!(run.status, RunStatus::Unknown | RunStatus::Running)
                                {
                                    run.status = RunStatus::Succeeded;
                                    run.finished_at = Some(Utc::now());
                                    let _ =
                                        self.kernel.store.upsert_run(&run, "ReconciledConfirmed");
                                }
                            }
                        }
                    }
                    if updated.state == OperationState::Confirmed
                        && wi.status == WorkItemStatus::Blocked
                    {
                        let has_outputs = !self
                            .kernel
                            .store
                            .list_artifacts_for_work_item(&wi.id)?
                            .is_empty()
                            && !self
                                .kernel
                                .store
                                .list_evidences_for_work_item(&wi.id)?
                                .is_empty();
                        if has_outputs {
                            let expected_ver = wi.version;
                            wi.version += 1;
                            wi.status = WorkItemStatus::InReview;
                            wi.blocked_reason = None;
                            wi.updated_at = Utc::now();
                            let _ = self.kernel.store.conditional_update_work_item(
                                &wi,
                                expected_ver,
                                Some(WorkItemStatus::Blocked),
                                "ReconciledOpToInReview",
                            )?;
                        }
                        if let Some(ref rid) = updated.run_id {
                            let _ = self.kernel.leases.release_leases_for_holder(rid);
                        }
                        let _ = self.kernel.leases.release_leases_for_holder(&wi.id);
                    } else if updated.state == OperationState::ConfirmedFailed {
                        if let Some(ref rid) = updated.run_id {
                            if let Ok(mut run) = self.kernel.store.get_run(rid) {
                                run.status = RunStatus::Failed;
                                run.finished_at = Some(Utc::now());
                                let _ = self.kernel.store.upsert_run(&run, "ReconciledFailed");
                            }
                            let _ = self.kernel.leases.release_leases_for_holder(rid);
                        }
                        let _ = self.kernel.leases.release_leases_for_holder(&wi.id);
                    }
                }
            }
        }
        Ok(reconciled)
    }

    pub fn run_kernel_check(
        &self,
        worktree: &Path,
        cfg: &AutonomyStepConfig,
    ) -> Result<(bool, Vec<u8>, String), RsiError> {
        let policy = self.kernel.get_autonomous_policy()?;
        self.run_kernel_check_for_task(&cfg.task_id, worktree, cfg, policy.as_ref())
    }

    pub fn run_kernel_check_with_policy(
        &self,
        worktree: &Path,
        cfg: &AutonomyStepConfig,
        policy: Option<&AutonomousPolicy>,
    ) -> Result<(bool, Vec<u8>, String), RsiError> {
        self.run_kernel_check_for_task(&cfg.task_id, worktree, cfg, policy)
    }

    pub fn run_kernel_check_for_task(
        &self,
        task_id: &str,
        worktree: &Path,
        cfg: &AutonomyStepConfig,
        policy: Option<&AutonomousPolicy>,
    ) -> Result<(bool, Vec<u8>, String), RsiError> {
        let task_cfg = self.kernel.get_task_autonomous_config(task_id)?;
        let (prog, args, timeout_secs): (PathBuf, Vec<String>, u64) = if let Some(ref tc) = task_cfg
        {
            if let Some(ref p) = tc.verifier_program {
                (
                    PathBuf::from(p),
                    tc.verifier_args.clone(),
                    cfg.verifier_timeout_secs.max(1),
                )
            } else if task_id == cfg.task_id {
                if let Some((ref p, ref a)) = cfg.verifier_cmd {
                    (p.clone(), a.clone(), cfg.verifier_timeout_secs.max(1))
                } else if let Some((ref p, ref a)) = cfg.candidate_test_cmd {
                    (p.clone(), a.clone(), cfg.verifier_timeout_secs.max(1))
                } else {
                    (
                        PathBuf::from("cargo"),
                        vec![
                            "test".to_string(),
                            "--offline".to_string(),
                            "--workspace".to_string(),
                        ],
                        cfg.verifier_timeout_secs.max(1),
                    )
                }
            } else {
                let msg = format!(
                        "G-01: task '{task_id}' has no TaskAutonomousConfig verifier_program; refusing to inherit verifier_cmd from '{}'",
                        cfg.task_id
                    );
                return Ok((false, msg.as_bytes().to_vec(), msg));
            }
        } else if task_id == cfg.task_id {
            if let Some((ref p, ref a)) = cfg.verifier_cmd {
                (p.clone(), a.clone(), cfg.verifier_timeout_secs.max(1))
            } else if let Some((ref p, ref a)) = cfg.candidate_test_cmd {
                (p.clone(), a.clone(), cfg.verifier_timeout_secs.max(1))
            } else {
                (
                    PathBuf::from("cargo"),
                    vec![
                        "test".to_string(),
                        "--offline".to_string(),
                        "--workspace".to_string(),
                    ],
                    cfg.verifier_timeout_secs.max(1),
                )
            }
        } else {
            let msg = format!(
                    "G-01: task '{task_id}' has no TaskAutonomousConfig verifier_program; refusing to inherit verifier_cmd from '{}'",
                    cfg.task_id
                );
            return Ok((false, msg.as_bytes().to_vec(), msg));
        };
        let (sandbox_cmd, require_sandbox) = policy
            .filter(|p| p.isolation_mode == IsolationMode::ExternalSandbox)
            .map(|p| (p.sandbox_command.as_slice(), true))
            .unwrap_or((&[], false));

        let temp_root = std::env::temp_dir().join(format!("rsi-vfy-{}", next_id("vfy")));
        std::fs::create_dir_all(&temp_root)
            .map_err(|e| RsiError::StorageError(format!("create verifier temp dir: {e}")))?;
        let cargo_target_dir = temp_root.join("cargo-target");

        let mut cmd = build_sandboxed_std_command(&prog, &args, sandbox_cmd, require_sandbox)?;
        apply_build_isolation(&mut cmd, &temp_root, &cargo_target_dir);
        cmd.current_dir(worktree);

        let timeout = Duration::from_secs(timeout_secs);
        let res = run_std_cmd_with_timeout(cmd, timeout);
        let _ = std::fs::remove_dir_all(&temp_root);

        let (ok, combined, wall_ms) = res?;
        let summary = format!(
            "Kernel verifier '{}' in '{}' finished in {wall_ms}ms (ok={ok})",
            prog.display(),
            worktree.display(),
        );
        Ok((ok, combined, summary))
    }

    #[allow(clippy::too_many_arguments)]
    fn record_kernel_criterion_evidences(
        &self,
        wi: &WorkItem,
        task: &Task,
        goal: &GoalRevision,
        criteria_refs: &[&AcceptanceCriterion],
        latest_art: Option<&Artifact>,
        existing_evs: &[Evidence],
        worktree: &Path,
        cfg: &AutonomyStepConfig,
    ) -> Result<(), RsiError> {
        let missing_criteria: Vec<&AcceptanceCriterion> = criteria_refs
            .iter()
            .copied()
            .filter(|crit| {
                !existing_evs.iter().any(|e| {
                    e.goal_rev_id == goal.id
                        && e.criterion_id.as_deref() == Some(crit.id.as_str())
                        && e.origin == EvidenceOrigin::Observed
                        && e.verification == VerificationStatus::Verified
                        && latest_art.is_none_or(|a| {
                            e.artifact_id.as_deref() == Some(a.id.as_str())
                                && e.tested_artifact_version.as_deref() == Some(a.version.as_str())
                        })
                })
            })
            .collect();

        let target_unscoped = criteria_refs.is_empty()
            && !existing_evs.iter().any(|e| {
                e.goal_rev_id == goal.id
                    && e.origin == EvidenceOrigin::Observed
                    && e.verification == VerificationStatus::Verified
            });

        if missing_criteria.is_empty() && !target_unscoped {
            return Ok(());
        }

        let policy = self.kernel.get_autonomous_policy()?;
        let (cmd_ok, log_bytes, summary) =
            self.run_kernel_check_for_task(&task.id, worktree, cfg, policy.as_ref())?;
        let wr = self.kernel.blobs.write_blob(&log_bytes)?;
        let structured = parse_structured_criterion_results(&log_bytes);
        let active_id = self.kernel.upgrade.active_release()?.id;

        let make_ev = |cid: Option<String>, outcome: ExecutionOutcome, sum: String| -> Evidence {
            Evidence {
                id: new_evidence_id(),
                task_id: wi.task_id.clone(),
                work_item_id: wi.id.clone(),
                goal_rev_id: goal.id.clone(),
                criterion_id: cid,
                run_id: None,
                artifact_id: latest_art.map(|a| a.id.clone()),
                tested_artifact_version: latest_art.map(|a| a.version.clone()),
                origin: EvidenceOrigin::Observed,
                outcome,
                verification: VerificationStatus::Verified,
                summary: sum,
                input_digest: sha256_hex(wi.description.as_bytes()),
                environment: EnvironmentSnapshot {
                    os: std::env::consts::OS.to_string(),
                    runtime_release_id: active_id.clone(),
                    provider_id: "kernel-evaluator".to_string(),
                    provider_version: Some("v0-kernel".to_string()),
                    model_version: None,
                    workspace_ref: Some(worktree.display().to_string()),
                    extra: BTreeMap::from([("task_id".to_string(), task.id.clone())]),
                },
                blob_rel_path: Some(wr.rel_path.clone()),
                sha256: Some(wr.sha256.clone()),
                receipt_ref: None,
                created_at: Utc::now(),
            }
        };

        if !structured.is_empty() {
            for crit in &missing_criteria {
                if let Some((_, parsed_outcome, csum)) =
                    structured.iter().find(|(id, _, _)| id == &crit.id)
                {
                    let (final_outcome, final_sum) = if !cmd_ok {
                        (
                            ExecutionOutcome::Failed,
                            format!("{csum} (verifier exited non-zero: {summary})"),
                        )
                    } else {
                        (*parsed_outcome, csum.clone())
                    };
                    let ev = make_ev(Some(crit.id.clone()), final_outcome, final_sum);
                    self.kernel.store.insert_evidence(&ev)?;
                }
            }
        } else if missing_criteria.len() == 1 {
            let crit = missing_criteria[0];
            if !cmd_ok {
                let ev = make_ev(Some(crit.id.clone()), ExecutionOutcome::Failed, summary);
                self.kernel.store.insert_evidence(&ev)?;
            } else if !is_non_functional_criterion(crit) {
                let ev = make_ev(Some(crit.id.clone()), ExecutionOutcome::Passed, summary);
                self.kernel.store.insert_evidence(&ev)?;
            }
        } else if missing_criteria.len() > 1 {
            // Never stamp one generic exit code onto multiple distinct criteria.
            let correctness_matches: Vec<&AcceptanceCriterion> = missing_criteria
                .iter()
                .copied()
                .filter(|c| is_correctness_criterion(c))
                .collect();
            if correctness_matches.len() == 1 {
                let outcome = if cmd_ok {
                    ExecutionOutcome::Passed
                } else {
                    ExecutionOutcome::Failed
                };
                let ev = make_ev(
                    Some(correctness_matches[0].id.clone()),
                    outcome,
                    format!("{summary} (matched correctness criterion only)"),
                );
                self.kernel.store.insert_evidence(&ev)?;
            }
        } else if target_unscoped {
            let outcome = if cmd_ok {
                ExecutionOutcome::Passed
            } else {
                ExecutionOutcome::Failed
            };
            let ev = make_ev(None, outcome, summary);
            self.kernel.store.insert_evidence(&ev)?;
        }

        Ok(())
    }

    fn execute_kernel_builtin_roles(
        &self,
        cfg: &AutonomyStepConfig,
    ) -> Result<Vec<String>, RsiError> {
        let mut processed = Vec::new();
        let agents = self.kernel.store.list_agents()?;
        let task = self.kernel.store.get_task(&cfg.task_id)?;
        let harness = self
            .kernel
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;
        let goal = self
            .kernel
            .store
            .get_goal_revision(&task.current_goal_rev_id)?;

        for mut wi in self.kernel.store.list_work_items_for_task(&cfg.task_id)? {
            if wi.status != WorkItemStatus::Ready {
                continue;
            }
            if wi.role_id != "evaluator" && wi.role_id != "maintainer" {
                continue;
            }
            let has_agent = wi.assigned_agent_id.is_some()
                || agents.iter().any(|a| {
                    a.active
                        && (a.roles.is_empty() || a.roles.contains(&wi.role_id))
                        && harness
                            .capabilities
                            .allowed_providers
                            .contains(&a.provider_id)
                });
            if has_agent {
                continue;
            }

            let expected_ver = wi.version;
            wi.version += 1;
            wi.assigned_agent_id = Some(format!("kernel-builtin-{}", wi.role_id));
            wi.status = WorkItemStatus::InReview;
            wi.updated_at = Utc::now();
            if !self.kernel.store.conditional_update_work_item(
                &wi,
                expected_ver,
                Some(WorkItemStatus::Ready),
                "KernelBuiltinExecuted",
            )? {
                continue;
            }

            let worktree = wi
                .workspace_dir
                .as_deref()
                .map(Path::new)
                .unwrap_or(&cfg.repo_worktree);

            let policy = self.kernel.get_autonomous_policy()?;
            let (ok, log_bytes, summary) =
                self.run_kernel_check_for_task(&task.id, worktree, cfg, policy.as_ref())?;
            let mut produced_arts = Vec::new();
            for exp in wi
                .expected_artifacts
                .iter()
                .filter(|e| matches!(e.kind, ArtifactKind::Log | ArtifactKind::Report))
                .take(1)
            {
                let wr = self.kernel.blobs.write_blob(&log_bytes)?;
                let art = Artifact {
                    id: new_artifact_id(),
                    task_id: wi.task_id.clone(),
                    work_item_id: wi.id.clone(),
                    run_id: format!("run_kernel_{}", wi.id),
                    goal_rev_id: wi.goal_rev_id.clone(),
                    name: exp.name.clone(),
                    kind: exp.kind,
                    version: exp.required_version.clone(),
                    blob_rel_path: wr.rel_path,
                    sha256: wr.sha256,
                    size_bytes: wr.size_bytes,
                    access_scope: task.access_scope.clone(),
                    created_at: Utc::now(),
                };
                self.kernel.store.insert_artifact(&art)?;
                produced_arts.push(art);
            }

            let criteria_refs: Vec<&AcceptanceCriterion> = if wi.acceptance_criterion_ids.is_empty()
            {
                goal.acceptance_criteria.iter().collect()
            } else {
                goal.acceptance_criteria
                    .iter()
                    .filter(|c| wi.acceptance_criterion_ids.contains(&c.id))
                    .collect()
            };

            let structured = parse_structured_criterion_results(&log_bytes);
            let blob_wr = self.kernel.blobs.write_blob(&log_bytes)?;
            let active_id = self.kernel.upgrade.active_release()?.id;
            let first_art = produced_arts.first();

            let make_ev =
                |cid: Option<String>, outcome: ExecutionOutcome, sum: String| -> Evidence {
                    Evidence {
                        id: new_evidence_id(),
                        task_id: wi.task_id.clone(),
                        work_item_id: wi.id.clone(),
                        goal_rev_id: wi.goal_rev_id.clone(),
                        criterion_id: cid,
                        run_id: None,
                        artifact_id: first_art.map(|a| a.id.clone()),
                        tested_artifact_version: first_art.map(|a| a.version.clone()),
                        origin: EvidenceOrigin::Observed,
                        outcome,
                        verification: VerificationStatus::Verified,
                        summary: sum,
                        input_digest: sha256_hex(wi.description.as_bytes()),
                        environment: EnvironmentSnapshot {
                            os: std::env::consts::OS.to_string(),
                            runtime_release_id: active_id.clone(),
                            provider_id: "kernel-evaluator".to_string(),
                            provider_version: Some("v0-kernel".to_string()),
                            model_version: None,
                            workspace_ref: Some(worktree.display().to_string()),
                            extra: BTreeMap::from([("task_id".to_string(), task.id.clone())]),
                        },
                        blob_rel_path: Some(blob_wr.rel_path.clone()),
                        sha256: Some(blob_wr.sha256.clone()),
                        receipt_ref: None,
                        created_at: Utc::now(),
                    }
                };

            if !structured.is_empty() {
                for crit in &criteria_refs {
                    if let Some((_, parsed_outcome, csum)) =
                        structured.iter().find(|(id, _, _)| id == &crit.id)
                    {
                        let (final_outcome, final_sum) = if !ok {
                            (
                                ExecutionOutcome::Failed,
                                format!("{csum} (verifier exited non-zero: {summary})"),
                            )
                        } else {
                            (*parsed_outcome, csum.clone())
                        };
                        let ev = make_ev(Some(crit.id.clone()), final_outcome, final_sum);
                        self.kernel.store.insert_evidence(&ev)?;
                    }
                }
            } else if criteria_refs.is_empty() {
                let outcome = if ok {
                    ExecutionOutcome::Passed
                } else {
                    ExecutionOutcome::Failed
                };
                let ev = make_ev(None, outcome, summary);
                self.kernel.store.insert_evidence(&ev)?;
            } else if criteria_refs.len() == 1 {
                let crit = criteria_refs[0];
                if !ok {
                    let ev = make_ev(Some(crit.id.clone()), ExecutionOutcome::Failed, summary);
                    self.kernel.store.insert_evidence(&ev)?;
                } else if !is_non_functional_criterion(crit) {
                    let ev = make_ev(Some(crit.id.clone()), ExecutionOutcome::Passed, summary);
                    self.kernel.store.insert_evidence(&ev)?;
                }
            } else {
                let correctness_matches: Vec<&AcceptanceCriterion> = criteria_refs
                    .iter()
                    .copied()
                    .filter(|c| is_correctness_criterion(c))
                    .collect();
                if correctness_matches.len() == 1 {
                    let outcome = if ok {
                        ExecutionOutcome::Passed
                    } else {
                        ExecutionOutcome::Failed
                    };
                    let ev = make_ev(Some(correctness_matches[0].id.clone()), outcome, summary);
                    self.kernel.store.insert_evidence(&ev)?;
                }
            }
            processed.push(wi.id);
        }
        Ok(processed)
    }

    fn verify_and_evaluate_in_review(
        &self,
        cfg: &AutonomyStepConfig,
        policy: &AutonomousPolicy,
        state: &mut ControllerState,
    ) -> Result<ReviewPassSummary, RsiError> {
        let mut verified = Vec::new();
        let mut reworked = Vec::new();
        let mut completed_side_tasks = Vec::new();

        let reviewer = Principal::agent("kernel-reviewer", Some("evaluator".into()));
        let checksum_verifier = KernelArtifactChecksumVerifier;
        let fs_verifier = FilesystemDeliveryVerifier;

        for task in self.kernel.store.list_tasks()? {
            if task.status != rsi_core::TaskStatus::Active {
                continue;
            }
            let goal = self
                .kernel
                .store
                .get_goal_revision(&task.current_goal_rev_id)?;
            let items = self.kernel.store.list_work_items_for_task(&task.id)?;

            for wi in items {
                if wi.status != WorkItemStatus::InReview {
                    continue;
                }

                let arts = self.kernel.store.list_artifacts_for_work_item(&wi.id)?;
                let latest_art = wi.expected_artifacts.first().and_then(|exp| {
                    arts.iter()
                        .filter(|a| a.name == exp.name && a.kind == exp.kind)
                        .max_by_key(|a| a.created_at)
                });

                // B2: Commit isolated candidate git worktree changes before kernel review.
                let mut git_commit_failed = false;
                if state.current_work_item_id.as_deref() == Some(wi.id.as_str())
                    && state.current_candidate_commit_sha.is_none()
                {
                    if let Some(ref cand_wt_str) = state.current_candidate_worktree {
                        let cand_wt = Path::new(cand_wt_str);
                        let base_sha = match &state.active_commit_sha {
                            Some(s) => s.clone(),
                            None => git_ops::head_commit_sha(&cfg.repo_worktree)?,
                        };
                        let msg = format!(
                            "LLMRSIHarness candidate gen {} attempt {}",
                            state.generation + 1,
                            state.attempt_count
                        );
                        match git_ops::commit_candidate_changes(cand_wt, &base_sha, &msg) {
                            Ok((cand_sha, changed_files)) => {
                                if state.rejected_candidate_commit_shas.contains(&cand_sha) {
                                    git_commit_failed = true;
                                    let err_summary = format!(
                                        "Git commit gate failed: rework did not advance beyond previously rejected commit '{cand_sha}'"
                                    );
                                    let wr =
                                        self.kernel.blobs.write_blob(err_summary.as_bytes())?;
                                    let active_id = self.kernel.upgrade.active_release()?.id;
                                    let ev = Evidence {
                                        id: new_evidence_id(),
                                        task_id: wi.task_id.clone(),
                                        work_item_id: wi.id.clone(),
                                        goal_rev_id: goal.id.clone(),
                                        criterion_id: goal
                                            .acceptance_criteria
                                            .first()
                                            .map(|c| c.id.clone()),
                                        run_id: None,
                                        artifact_id: latest_art.map(|a| a.id.clone()),
                                        tested_artifact_version: latest_art
                                            .map(|a| a.version.clone()),
                                        origin: EvidenceOrigin::Observed,
                                        outcome: ExecutionOutcome::Failed,
                                        verification: VerificationStatus::Verified,
                                        summary: err_summary,
                                        input_digest: sha256_hex(wi.description.as_bytes()),
                                        environment: EnvironmentSnapshot {
                                            os: std::env::consts::OS.to_string(),
                                            runtime_release_id: active_id,
                                            provider_id: "kernel-git-gate".to_string(),
                                            provider_version: Some("v0-kernel".to_string()),
                                            model_version: None,
                                            workspace_ref: Some(cand_wt.display().to_string()),
                                            extra: BTreeMap::new(),
                                        },
                                        blob_rel_path: Some(wr.rel_path),
                                        sha256: Some(wr.sha256),
                                        receipt_ref: None,
                                        created_at: Utc::now(),
                                    };
                                    self.kernel.store.insert_evidence(&ev)?;
                                } else {
                                    let commit_doc = serde_json::json!({
                                        "baseline_commit_sha": base_sha,
                                        "candidate_commit_sha": cand_sha,
                                        "branch": state.current_candidate_branch,
                                        "changed_files": changed_files,
                                    });
                                    let bytes =
                                        serde_json::to_vec_pretty(&commit_doc).unwrap_or_default();
                                    let wr = self.kernel.blobs.write_blob(&bytes)?;
                                    let patch_art = Artifact {
                                        id: new_artifact_id(),
                                        task_id: wi.task_id.clone(),
                                        work_item_id: wi.id.clone(),
                                        run_id: format!("run_commit_{}", wi.id),
                                        goal_rev_id: wi.goal_rev_id.clone(),
                                        name: "candidate-commit.json".to_string(),
                                        kind: ArtifactKind::Patch,
                                        version: "1.0.0".to_string(),
                                        blob_rel_path: wr.rel_path,
                                        sha256: wr.sha256,
                                        size_bytes: wr.size_bytes,
                                        access_scope: task.access_scope.clone(),
                                        created_at: Utc::now(),
                                    };
                                    self.kernel.store.insert_artifact(&patch_art)?;
                                    state.current_candidate_commit_sha = Some(cand_sha);
                                }
                            }
                            Err(commit_err) => {
                                git_commit_failed = true;
                                let err_summary = format!("Git commit gate failed: {commit_err}");
                                let wr = self.kernel.blobs.write_blob(err_summary.as_bytes())?;
                                let active_id = self.kernel.upgrade.active_release()?.id;
                                let ev = Evidence {
                                    id: new_evidence_id(),
                                    task_id: wi.task_id.clone(),
                                    work_item_id: wi.id.clone(),
                                    goal_rev_id: goal.id.clone(),
                                    criterion_id: goal
                                        .acceptance_criteria
                                        .first()
                                        .map(|c| c.id.clone()),
                                    run_id: None,
                                    artifact_id: latest_art.map(|a| a.id.clone()),
                                    tested_artifact_version: latest_art.map(|a| a.version.clone()),
                                    origin: EvidenceOrigin::Observed,
                                    outcome: ExecutionOutcome::Failed,
                                    verification: VerificationStatus::Verified,
                                    summary: err_summary,
                                    input_digest: sha256_hex(wi.description.as_bytes()),
                                    environment: EnvironmentSnapshot {
                                        os: std::env::consts::OS.to_string(),
                                        runtime_release_id: active_id,
                                        provider_id: "kernel-git-gate".to_string(),
                                        provider_version: Some("v0-kernel".to_string()),
                                        model_version: None,
                                        workspace_ref: Some(cand_wt.display().to_string()),
                                        extra: BTreeMap::new(),
                                    },
                                    blob_rel_path: Some(wr.rel_path),
                                    sha256: Some(wr.sha256),
                                    receipt_ref: None,
                                    created_at: Utc::now(),
                                };
                                self.kernel.store.insert_evidence(&ev)?;
                            }
                        }
                    }
                }

                for expected in &wi.expected_artifacts {
                    if let Some(target) = &expected.delivery_target {
                        let already_confirmed = wi.deliveries.iter().any(|d| {
                            d.status == DeliveryStatus::Confirmed && d.target_location == *target
                        });
                        if !already_confirmed {
                            if let Some(art) = arts
                                .iter()
                                .filter(|a| a.name == expected.name && a.kind == expected.kind)
                                .max_by_key(|a| a.created_at)
                            {
                                let _ = self.kernel.verify_delivery(
                                    &wi.id,
                                    target,
                                    &art.version,
                                    &art.sha256,
                                    &reviewer,
                                    &fs_verifier,
                                )?;
                            }
                        }
                    }
                }

                let evs = self.kernel.store.list_evidences_for_work_item(&wi.id)?;
                for ev in &evs {
                    if ev.verification == VerificationStatus::Unverified {
                        let _ = self.kernel.verify_evidence(
                            &ev.id,
                            ev.criterion_id.as_deref(),
                            &reviewer,
                            &checksum_verifier,
                        )?;
                    }
                }

                let criteria_refs: Vec<&AcceptanceCriterion> =
                    if wi.acceptance_criterion_ids.is_empty() {
                        goal.acceptance_criteria.iter().collect()
                    } else {
                        goal.acceptance_criteria
                            .iter()
                            .filter(|c| wi.acceptance_criterion_ids.contains(&c.id))
                            .collect()
                    };
                let needs_observed = criteria_refs
                    .iter()
                    .any(|c| c.min_evidence_origin >= EvidenceOrigin::Observed);

                if needs_observed && !git_commit_failed {
                    let wi_worktree_opt: Option<PathBuf> =
                        wi.workspace_dir.as_deref().map(PathBuf::from).or_else(|| {
                            if task.id == cfg.task_id {
                                Some(cfg.repo_worktree.clone())
                            } else {
                                None
                            }
                        });
                    if let Some(ref wi_worktree) = wi_worktree_opt {
                        let updated_evs = self.kernel.store.list_evidences_for_work_item(&wi.id)?;
                        self.record_kernel_criterion_evidences(
                            &wi,
                            &task,
                            &goal,
                            &criteria_refs,
                            latest_art,
                            &updated_evs,
                            wi_worktree,
                            cfg,
                        )?;
                    }
                }

                let (updated_wi, eval) = self.kernel.evaluate_work_item(&wi.id, &reviewer)?;
                verified.push(format!("{}:{:?}", updated_wi.id, eval.verdict));

                if eval.verdict != EvaluationVerdict::Accepted {
                    let depth = self.kernel.rework_chain_len(&updated_wi.id)?;
                    if depth < policy.max_rework_per_root
                        && updated_wi.operation_intent_id.is_none()
                    {
                        let rw = self.kernel.create_rework_work_item(
                            &updated_wi.id,
                            &Principal::system(),
                            format!("{}-rw-{}", updated_wi.local_id, depth + 1),
                            format!("Auto-rework: {}", eval.rationale),
                        )?;
                        reworked.push(rw.id);
                    }
                }
            }

            self.kernel.scheduler.refresh_ready_work_items()?;

            if task.kind == TaskKind::OneShot && self.kernel.complete_oneshot_task(&task.id).is_ok()
            {
                completed_side_tasks.push(task.id);
            }
        }

        Ok(ReviewPassSummary {
            verified,
            reworked,
            completed_side_tasks,
        })
    }

    fn run_first_work_self_verification(
        &self,
        cfg: &AutonomyStepConfig,
        state: &mut ControllerState,
    ) -> Result<(), RsiError> {
        let Some(mut pending) = state.pending_handoff.clone() else {
            return Ok(());
        };
        if pending.stage != HandoffStage::PendingFirstWork || pending.first_work_verified {
            return Ok(());
        }
        let active = self.kernel.upgrade.active_release()?;
        if active.id != pending.to_release_id {
            return Err(RsiError::IntegrityViolation(format!(
                "first-work verification: active release '{}' != pending.to_release_id '{}'",
                active.id, pending.to_release_id
            )));
        }
        if let Some(ref exp_sha) = pending.to_binary_sha256 {
            if active.binary_sha256.as_deref() != Some(exp_sha.as_str()) {
                return Err(RsiError::IntegrityViolation(format!(
                    "first-work verification: active binary hash {:?} != expected {}",
                    active.binary_sha256, exp_sha
                )));
            }
            if let Some(ref bin_path) = active.artifact_ref {
                if Path::new(bin_path).exists() {
                    let bytes = std::fs::read(bin_path).map_err(|e| {
                        RsiError::StorageError(format!(
                            "read active binary '{}' for first-work check: {e}",
                            bin_path
                        ))
                    })?;
                    let disk_sha = sha256_hex(&bytes);
                    if disk_sha != *exp_sha {
                        return Err(RsiError::IntegrityViolation(format!(
                            "first-work verification: on-disk binary sha256 '{}' != expected '{}'",
                            disk_sha, exp_sha
                        )));
                    }
                }
            }
        }
        if let Some(ref to_sha) = pending.to_commit_sha {
            if git_ops::is_git_repo(&cfg.repo_worktree)
                && !git_ops::commit_exists(&cfg.repo_worktree, to_sha)
            {
                return Err(RsiError::IntegrityViolation(format!(
                    "first-work verification: target commit '{}' missing in '{}'",
                    to_sha,
                    cfg.repo_worktree.display()
                )));
            }
        }

        let task = self.kernel.store.get_task(&cfg.task_id)?;
        let cp = self.kernel.checkpoints.create_checkpoint(
            &cfg.task_id,
            vec![format!(
                "First-work startup verified for release {} (gen {})",
                active.id, pending.target_generation
            )],
            vec![format!("Proceeding under handoff '{}'", pending.handoff_id)],
            vec![],
            Some(format!("handoff_id={}", pending.handoff_id)),
        )?;
        let recovered_cps = self.kernel.store.list_checkpoints_for_task(&cfg.task_id)?;
        if !recovered_cps.iter().any(|c| c.id == cp.id) {
            return Err(RsiError::IntegrityViolation(format!(
                "first-work verification: checkpoint '{}' did not round-trip in SQLite",
                cp.id
            )));
        }

        let proof_payload = serde_json::json!({
            "handoff_id": pending.handoff_id,
            "to_release_id": pending.to_release_id,
            "to_commit_sha": pending.to_commit_sha,
            "to_binary_sha256": pending.to_binary_sha256,
            "checkpoint_id": cp.id,
            "confirm_token_digest": sha256_hex(pending.confirm_token.as_bytes()),
            "verified_at": Utc::now(),
        });
        let proof_bytes = serde_json::to_vec_pretty(&proof_payload)
            .map_err(|e| RsiError::StorageError(format!("serialize first-work proof: {e}")))?;
        let wr = self.kernel.blobs.write_blob(&proof_bytes)?;
        let wi_id = state
            .current_work_item_id
            .clone()
            .unwrap_or_else(|| format!("handoff:{}", pending.handoff_id));
        let ev = Evidence {
            id: new_evidence_id(),
            task_id: cfg.task_id.clone(),
            work_item_id: wi_id,
            goal_rev_id: task.current_goal_rev_id,
            criterion_id: None,
            run_id: None,
            artifact_id: None,
            tested_artifact_version: None,
            origin: EvidenceOrigin::Observed,
            outcome: ExecutionOutcome::Passed,
            verification: VerificationStatus::Verified,
            summary: format!(
                "First-work self-verification passed for release '{}' (handoff '{}', checkpoint '{}')",
                active.id, pending.handoff_id, cp.id
            ),
            input_digest: sha256_hex(pending.handoff_id.as_bytes()),
            environment: EnvironmentSnapshot {
                os: std::env::consts::OS.to_string(),
                runtime_release_id: active.id.clone(),
                provider_id: "autonomous-controller-first-work".to_string(),
                provider_version: Some("v0-kernel".to_string()),
                model_version: None,
                workspace_ref: Some(cfg.repo_worktree.display().to_string()),
                extra: BTreeMap::from([("checkpoint_id".to_string(), cp.id)]),
            },
            blob_rel_path: Some(wr.rel_path),
            sha256: Some(wr.sha256),
            receipt_ref: None,
            created_at: Utc::now(),
        };
        self.kernel.store.insert_evidence(&ev)?;

        pending.first_work_verified = true;
        pending.first_work_evidence_id = Some(ev.id);
        state.pending_handoff = Some(pending);
        self.save_state(state)?;
        Ok(())
    }

    fn build_specs(
        &self,
        cfg: &AutonomyStepConfig,
        policy: &AutonomousPolicy,
        state: &ControllerState,
    ) -> Result<(CandidateEvalSpec, CandidateEvalSpec), RsiError> {
        if let Some(req_n) = cfg.bench_samples {
            if req_n < policy.min_bench_samples as usize {
                return Err(RsiError::InvalidInput(format!(
                    "bench_samples ({req_n}) is below AutonomousPolicy min_bench_samples ({})",
                    policy.min_bench_samples
                )));
            }
        }
        let n_samples = cfg
            .bench_samples
            .unwrap_or(policy.min_bench_samples as usize)
            .max(3);
        let require_sandbox = policy.isolation_mode == IsolationMode::ExternalSandbox;

        let mut base_spec = CandidateEvalSpec::for_worktree(&cfg.repo_worktree);
        base_spec.suite_name = cfg.suite_name.clone();
        base_spec.binary_override = cfg.baseline_binary_override.clone();
        base_spec.test_cmd = cfg.baseline_test_cmd.clone();
        base_spec.baseline_commit_sha = state.active_commit_sha.clone();
        base_spec.candidate_commit_sha = state.active_commit_sha.clone();
        base_spec.freeze_baseline_tests = cfg.freeze_baseline_tests;
        base_spec.protect_eval_paths = policy.protect_eval_paths;
        base_spec.bench_samples = n_samples;
        base_spec.sandbox_command = policy.sandbox_command.clone();
        base_spec.require_sandbox = require_sandbox;

        let mut cand_spec = CandidateEvalSpec::for_worktree(&cfg.repo_worktree);
        cand_spec.suite_name = cfg.suite_name.clone();
        cand_spec.build_cmd = cfg.candidate_build_cmd.clone();
        cand_spec.binary_override = cfg.candidate_binary_override.clone();
        cand_spec.test_cmd = cfg.candidate_test_cmd.clone();
        cand_spec.require_measurable_gain = policy.require_measurable_gain;
        cand_spec.min_relative_gain = policy.min_relative_gain;
        cand_spec.baseline_commit_sha = state.active_commit_sha.clone();
        cand_spec.candidate_commit_sha = state.current_candidate_commit_sha.clone();
        cand_spec.freeze_baseline_tests = cfg.freeze_baseline_tests;
        cand_spec.protect_eval_paths = policy.protect_eval_paths;
        cand_spec.bench_samples = n_samples;
        cand_spec.sandbox_command = policy.sandbox_command.clone();
        cand_spec.require_sandbox = require_sandbox;

        Ok((base_spec, cand_spec))
    }

    fn has_unresolved_or_inflight_work(
        &self,
        task_id: &str,
        work_item_id: &str,
    ) -> Result<bool, RsiError> {
        let has_inflight_op = self
            .kernel
            .store
            .list_operations(Some(task_id))?
            .into_iter()
            .any(|op| {
                op.work_item_id.as_deref() == Some(work_item_id)
                    && matches!(
                        op.state,
                        OperationState::Dispatching
                            | OperationState::Acknowledged
                            | OperationState::Running
                            | OperationState::Unknown
                            | OperationState::Unresolved
                    )
            });
        if has_inflight_op {
            return Ok(true);
        }
        let has_inflight_run = self
            .kernel
            .store
            .list_runs_for_task(task_id)?
            .into_iter()
            .any(|r| {
                r.work_item_id == work_item_id
                    && matches!(r.status, RunStatus::Running | RunStatus::Unknown)
            });
        Ok(has_inflight_run)
    }

    fn discard_active_candidate(&self, cfg: &AutonomyStepConfig, state: &mut ControllerState) {
        if let Some(ref wt) = state.current_candidate_worktree {
            if let Err(err) = git_ops::discard_candidate_worktree(
                &cfg.repo_worktree,
                Path::new(wt),
                cfg.worktree_staging_root.as_deref(),
                state.current_candidate_branch.as_deref(),
            ) {
                state.last_error = Some(format!("discard candidate worktree failed: {err}"));
            }
        } else if let Some(ref br) = state.current_candidate_branch {
            git_ops::delete_branch(&cfg.repo_worktree, br);
        }
        state.current_candidate_worktree = None;
        state.current_candidate_branch = None;
        state.current_candidate_commit_sha = None;
        state.current_candidate_release_id = None;
        state.current_proposal_id = None;
        state.current_work_item_id = None;
        state.rejected_candidate_commit_shas.clear();
    }

    pub async fn step(&self, cfg: &AutonomyStepConfig) -> Result<CycleReport, RsiError> {
        let policy = self.kernel.get_autonomous_policy()?.ok_or_else(|| {
            RsiError::PermissionDenied(
                "AutonomousPolicy not configured; run 'autonomy configure' as Owner first"
                    .to_string(),
            )
        })?;
        Self::check_worktree_scope(&cfg.repo_worktree, &policy)?;

        let mut state = self.load_or_init_state(&cfg.task_id)?;
        let active = self.kernel.upgrade.active_release()?;

        // P0-01 + R4-06: Two-phase handoff reconciliation on resume/startup.
        // Never allow step() to self-confirm a PendingStartup handoff: supervisor confirmation is required.
        if let Some(pending) = state.pending_handoff.clone() {
            if active.id == pending.to_release_id {
                if pending.stage == HandoffStage::PendingStartup {
                    return Err(RsiError::InvalidStateTransition {
                        entity: "PendingHandoff",
                        id: pending.handoff_id,
                        from: "PendingStartup".to_string(),
                        to: "RunWithoutSupervisorConfirm".to_string(),
                    });
                }
            } else if active.id == pending.from_release_id {
                state.pending_handoff = None;
                state.active_release_id = active.id.clone();
                state.active_binary_sha256 = active.binary_sha256.clone();
                state.active_commit_sha = active.commit_sha.clone();
                self.save_state(&state)?;
            }
        }

        if state.active_release_id != active.id {
            state.active_release_id = active.id.clone();
            state.active_binary_sha256 = active.binary_sha256.clone();
            if active.commit_sha.is_some() {
                state.active_commit_sha = active.commit_sha.clone();
            }
            self.save_state(&state)?;
        }

        if state.active_commit_sha.is_none() && git_ops::is_git_repo(&cfg.repo_worktree) {
            let head = git_ops::head_commit_sha(&cfg.repo_worktree)?;
            state.active_commit_sha = Some(head.clone());
            let _ = self
                .kernel
                .upgrade
                .ensure_release_commit_sha(&active.id, &head)?;
            self.save_state(&state)?;
        }

        // Crash reconciliation: if WorkItem for a generation attempt exists on disk without saved state pointer, recover it.
        let handoff_ready_for_work = state.pending_handoff.as_ref().is_none_or(|p| {
            p.stage == HandoffStage::PendingFirstWork && p.to_release_id == active.id
        });
        if state.current_work_item_id.is_none() && handoff_ready_for_work {
            let existing_items = self.kernel.store.list_work_items_for_task(&cfg.task_id)?;
            if let Some(orphaned_wi) = existing_items.into_iter().rev().find(|w| {
                w.local_id.starts_with("GEN-")
                    && w.role_id == "implementer"
                    && matches!(
                        w.status,
                        WorkItemStatus::Planned
                            | WorkItemStatus::Ready
                            | WorkItemStatus::InProgress
                            | WorkItemStatus::InReview
                    )
            }) {
                state.current_work_item_id = Some(orphaned_wi.id.clone());
                state.current_candidate_worktree = orphaned_wi.workspace_dir.clone();
                if state.current_candidate_branch.is_none() {
                    state.current_candidate_branch = orphaned_wi
                        .description
                        .lines()
                        .find_map(|l| l.strip_prefix("CandidateBranch: ").map(str::to_string));
                }
                if state.current_proposal_id.is_none() {
                    if let Some(prop) = self
                        .kernel
                        .store
                        .list_change_proposals()?
                        .into_iter()
                        .rev()
                        .find(|p| p.task_id == cfg.task_id && p.status == ProposalStatus::Draft)
                    {
                        state.current_candidate_release_id = prop.candidate_release_id.clone();
                        state.current_proposal_id = Some(prop.id);
                    }
                }
                self.save_state(&state)?;
            }
        }

        if let Some(ref stop_path) = policy.stop_file {
            if Path::new(stop_path).exists() {
                state.phase = ControllerPhase::Stopped;
                state.stop_reason = Some(format!("emergency stop file '{}' present", stop_path));
                state.updated_at = Utc::now();
                self.save_state(&state)?;
                return Ok(CycleReport {
                    state,
                    action_taken: "stopped_by_stop_file".to_string(),
                    switched_to_release_id: None,
                    side_tasks_completed: vec![],
                    reconciled_ops: vec![],
                    verified_work_items: vec![],
                    reworked_work_items: vec![],
                });
            }
        }

        if state.total_cycles >= policy.max_total_cycles {
            state.phase = ControllerPhase::Stopped;
            state.stop_reason = Some(format!(
                "max_total_cycles ({}) reached",
                policy.max_total_cycles
            ));
            state.updated_at = Utc::now();
            self.save_state(&state)?;
            return Ok(CycleReport {
                state,
                action_taken: "stopped_max_cycles".to_string(),
                switched_to_release_id: None,
                side_tasks_completed: vec![],
                reconciled_ops: vec![],
                verified_work_items: vec![],
                reworked_work_items: vec![],
            });
        }

        if state.consecutive_no_gain >= policy.max_consecutive_no_gain {
            state.phase = ControllerPhase::Stopped;
            state.stop_reason = Some(format!(
                "consecutive_no_gain ({}) reached limit",
                state.consecutive_no_gain
            ));
            state.updated_at = Utc::now();
            self.save_state(&state)?;
            return Ok(CycleReport {
                state,
                action_taken: "stopped_no_gain".to_string(),
                switched_to_release_id: None,
                side_tasks_completed: vec![],
                reconciled_ops: vec![],
                verified_work_items: vec![],
                reworked_work_items: vec![],
            });
        }

        if let Some(budget_reason) = self.check_budget_exhausted(&cfg.task_id)? {
            state.phase = ControllerPhase::Stopped;
            state.stop_reason = Some(budget_reason);
            state.updated_at = Utc::now();
            self.save_state(&state)?;
            return Ok(CycleReport {
                state,
                action_taken: "stopped_budget_exhausted".to_string(),
                switched_to_release_id: None,
                side_tasks_completed: vec![],
                reconciled_ops: vec![],
                verified_work_items: vec![],
                reworked_work_items: vec![],
            });
        }

        state.total_cycles = state.total_cycles.saturating_add(1);
        let reconciled_ops = self.reconcile_inflight_operations().await?;
        let tick_rep = self.kernel.scheduler.tick().await?;
        let builtin_ran = self.execute_kernel_builtin_roles(cfg)?;
        let ReviewPassSummary {
            verified: mut verified_work_items,
            reworked: reworked_work_items,
            completed_side_tasks: side_tasks_completed,
        } = self.verify_and_evaluate_in_review(cfg, &policy, &mut state)?;
        verified_work_items.extend(builtin_ran);
        self.run_first_work_self_verification(cfg, &mut state)?;

        let mut switched_to_release_id = None;
        let mut action_taken =
            if !tick_rep.executed_run_ids.is_empty() || !verified_work_items.is_empty() {
                "dispatched_and_verified".to_string()
            } else {
                "observed_idle".to_string()
            };

        // R4-05: Follow rework child replacement and invalidate prior commit SHA / candidate release.
        if let Some(ref cur_wi_id) = state.current_work_item_id {
            let items = self.kernel.store.list_work_items_for_task(&cfg.task_id)?;
            if let Some(rework_child) = items.iter().find(|w| {
                w.parent_work_item_id.as_deref() == Some(cur_wi_id.as_str())
                    && !matches!(
                        w.status,
                        WorkItemStatus::Rejected | WorkItemStatus::Cancelled
                    )
            }) {
                if let Some(old_sha) = state.current_candidate_commit_sha.take() {
                    if !state.rejected_candidate_commit_shas.contains(&old_sha) {
                        state.rejected_candidate_commit_shas.push(old_sha);
                    }
                }
                if let Some(old_rel_id) = state.current_candidate_release_id.take() {
                    let _ = self
                        .kernel
                        .upgrade
                        .reject_candidate(&old_rel_id, "superseded by auto-rework child work item");
                }
                state.current_work_item_id = Some(rework_child.id.clone());
            }
        }

        // Compare, shadow-verify, and switch (pending confirmation) once candidate impl item is Accepted.
        if let Some(cand_wi_id) = state.current_work_item_id.clone() {
            let cand_wi = self.kernel.store.get_work_item(&cand_wi_id)?;
            if cand_wi.status == WorkItemStatus::Accepted && state.current_proposal_id.is_some() {
                let prop_id = state.current_proposal_id.clone().unwrap();
                if git_ops::is_git_repo(&cfg.repo_worktree)
                    && state.current_candidate_commit_sha.is_none()
                {
                    if let Some(ref cand_id) = state.current_candidate_release_id {
                        let _ = self
                            .kernel
                            .upgrade
                            .reject_candidate(cand_id, "missing candidate commit SHA");
                    } else if let Ok(mut prop) = self.kernel.store.get_change_proposal(&prop_id) {
                        prop.status = ProposalStatus::Rejected;
                        prop.decision_reason = Some("missing candidate commit SHA".to_string());
                        prop.updated_at = Utc::now();
                        let _ = self.kernel.store.upsert_change_proposal(&prop, "Rejected");
                    }
                    self.discard_active_candidate(cfg, &mut state);
                    state.consecutive_no_gain += 1;
                    state.last_error =
                        Some("candidate missing committed git SHA before comparison".to_string());
                    state.phase = ControllerPhase::Observe;
                    action_taken = "rejected_missing_candidate_commit".to_string();
                } else {
                    let cand_id = match state.current_candidate_release_id.clone() {
                        Some(id) => id,
                        None => {
                            let rel = self.kernel.upgrade.register_candidate_release_for_commit(
                                &prop_id,
                                format!("B{}", state.generation + 1),
                                state.current_candidate_commit_sha.clone(),
                                state.current_candidate_branch.clone(),
                            )?;
                            state.current_candidate_release_id = Some(rel.id.clone());
                            self.save_state(&state)?;
                            rel.id
                        }
                    };

                    state.phase = ControllerPhase::Compare;
                    let (base_spec, cand_spec) = self.build_specs(cfg, &policy, &state)?;
                    match self.kernel.upgrade.evaluate_candidate_worktree(
                        &cand_id,
                        &cfg.task_id,
                        &cand_wi.id,
                        &cand_spec,
                        Some(&base_spec),
                        &self.kernel.blobs,
                    ) {
                        Ok(cmp_rep)
                            if cmp_rep.evaluation.verdict == EvaluationVerdict::Accepted =>
                        {
                            match self
                                .kernel
                                .upgrade
                                .shadow_verify_candidate(&cand_id, crate::ShadowGuard::default())
                                .await
                            {
                                Ok(shadow_rep) if policy.allow_auto_adopt => {
                                    if let Some(ref cand_wt) = state.current_candidate_worktree {
                                        // Remove temp worktree dir while keeping branch/commit until handoff confirmation.
                                        let _ = git_ops::discard_candidate_worktree(
                                            &cfg.repo_worktree,
                                            Path::new(cand_wt),
                                            cfg.worktree_staging_root.as_deref(),
                                            None,
                                        );
                                    }
                                    // Finalize any prior PendingFirstWork handoff now that this release earned B_{n+1}.
                                    if let Some(prev_hnd) = state.pending_handoff.take() {
                                        if let (true, Some(ref prev_to_sha)) =
                                            (prev_hnd.first_work_verified, &prev_hnd.to_commit_sha)
                                        {
                                            if git_ops::is_git_repo(&cfg.repo_worktree) {
                                                git_ops::adopt_candidate_commit(
                                                    &cfg.repo_worktree,
                                                    prev_to_sha,
                                                )?;
                                            }
                                        }
                                        state.confirmed_gain_generations = state
                                            .confirmed_gain_generations
                                            .max(prev_hnd.target_generation);
                                        if !state
                                            .confirmed_handoff_ids
                                            .contains(&prev_hnd.handoff_id)
                                        {
                                            state
                                                .confirmed_handoff_ids
                                                .push(prev_hnd.handoff_id.clone());
                                        }
                                        if let Some(ref br) = prev_hnd.to_branch {
                                            if git_ops::is_git_repo(&cfg.repo_worktree) {
                                                git_ops::delete_branch(&cfg.repo_worktree, br);
                                            }
                                        }
                                    }
                                    let pending = PendingHandoff {
                                        handoff_id: next_id("hnd"),
                                        from_release_id: active.id.clone(),
                                        from_commit_sha: state.active_commit_sha.clone(),
                                        to_release_id: cand_id.clone(),
                                        to_binary_sha256: Some(shadow_rep.binary_sha256),
                                        to_commit_sha: state.current_candidate_commit_sha.clone(),
                                        to_branch: state.current_candidate_branch.clone(),
                                        target_generation: state.generation + 1,
                                        from_generation: state.generation,
                                        stage: HandoffStage::PendingStartup,
                                        confirm_token: next_id("htok"),
                                        proposal_id: Some(prop_id.clone()),
                                        first_work_evidence_id: None,
                                        first_work_verified: false,
                                        created_at: Utc::now(),
                                    };
                                    state.pending_handoff = Some(pending);
                                    state.current_candidate_worktree = None;
                                    state.phase = ControllerPhase::ReadyToSwitch;
                                    self.save_state(&state)?;

                                    let reason = format!(
                                        "Autonomous gen {} candidate switch (eval {}, awaiting startup confirm)",
                                        state.generation + 1,
                                        cmp_rep.evaluation.id
                                    );
                                    match self
                                        .kernel
                                        .upgrade
                                        .controlled_switch_for_supervisor(&cand_id, &reason)
                                    {
                                        Ok(adopted) => {
                                            switched_to_release_id = Some(adopted.id);
                                            action_taken =
                                                "adopted_pending_handoff_confirmation".to_string();
                                        }
                                        Err(switch_err) => {
                                            state.pending_handoff = None;
                                            let _ = self.kernel.upgrade.reject_candidate(
                                                &cand_id,
                                                &format!("switch failed: {switch_err}"),
                                            );
                                            self.discard_active_candidate(cfg, &mut state);
                                            state.consecutive_no_gain += 1;
                                            state.last_error = Some(switch_err.to_string());
                                            state.phase = ControllerPhase::Observe;
                                            action_taken = "rejected_switch_failure".to_string();
                                        }
                                    }
                                }
                                Ok(_) => {
                                    if let Some(ref cand_wt) = state.current_candidate_worktree {
                                        let _ = git_ops::discard_candidate_worktree(
                                            &cfg.repo_worktree,
                                            Path::new(cand_wt),
                                            cfg.worktree_staging_root.as_deref(),
                                            None,
                                        );
                                    }
                                    state.current_candidate_worktree = None;
                                    state.phase = ControllerPhase::ReadyToSwitch;
                                    state.next_wake_condition =
                                        Some("awaiting_owner_switch_approval".to_string());
                                    action_taken = "shadow_verified_awaiting_owner".to_string();
                                }
                                Err(err) => {
                                    let _ = self.kernel.upgrade.reject_candidate(
                                        &cand_id,
                                        &format!("shadow failed: {err}"),
                                    );
                                    self.discard_active_candidate(cfg, &mut state);
                                    state.consecutive_no_gain += 1;
                                    state.last_error = Some(err.to_string());
                                    state.phase = ControllerPhase::Observe;
                                    action_taken = "rejected_shadow_failure".to_string();
                                }
                            }
                        }
                        Ok(cmp_rep) => {
                            let _ = self
                                .kernel
                                .upgrade
                                .reject_candidate(&cand_id, &cmp_rep.evaluation.rationale);
                            let _ = self.kernel.knowledge.add_entry(
                                format!("Rejected candidate {cand_id}"),
                                KnowledgeCategory::Experience,
                                cmp_rep.evaluation.rationale.clone(),
                                cfg.task_id.clone(),
                                "autonomous-controller",
                                cmp_rep.evidence_ids,
                                "candidate-comparison",
                                VerificationStatus::Verified,
                                9_000,
                                AccessScope::TaskPrivate(cfg.task_id.clone()),
                            );
                            self.discard_active_candidate(cfg, &mut state);
                            state.consecutive_no_gain += 1;
                            state.last_error = Some(cmp_rep.evaluation.rationale);
                            state.phase = ControllerPhase::Observe;
                            action_taken = "rejected_candidate_comparison".to_string();
                        }
                        Err(err) => {
                            let _ = self
                                .kernel
                                .upgrade
                                .reject_candidate(&cand_id, &format!("eval error: {err}"));
                            self.discard_active_candidate(cfg, &mut state);
                            state.consecutive_no_gain += 1;
                            state.last_error = Some(err.to_string());
                            state.phase = ControllerPhase::Observe;
                            action_taken = "rejected_eval_error".to_string();
                        }
                    }
                }
            } else if matches!(
                cand_wi.status,
                WorkItemStatus::Rejected | WorkItemStatus::Blocked
            ) && reworked_work_items.is_empty()
            {
                // R4-04: Never discard candidate worktree/proposal while an operation/run is in-flight or Unknown/Unresolved.
                if cand_wi.status == WorkItemStatus::Blocked
                    && self.has_unresolved_or_inflight_work(&cfg.task_id, &cand_wi.id)?
                {
                    state.next_wake_condition =
                        Some("candidate_quarantined_unresolved_operation".to_string());
                    action_taken = "quarantined_unresolved_candidate".to_string();
                } else {
                    let reason = cand_wi
                        .blocked_reason
                        .clone()
                        .unwrap_or_else(|| "implementation item blocked/rejected".to_string());
                    if let Some(ref cand_id) = state.current_candidate_release_id {
                        let _ = self.kernel.upgrade.reject_candidate(cand_id, &reason);
                    } else if let Some(ref pid) = state.current_proposal_id {
                        if let Ok(mut prop) = self.kernel.store.get_change_proposal(pid) {
                            prop.status = ProposalStatus::Rejected;
                            prop.decision_reason = Some(reason.clone());
                            prop.updated_at = Utc::now();
                            let _ = self.kernel.store.upsert_change_proposal(&prop, "Rejected");
                        }
                    }
                    self.discard_active_candidate(cfg, &mut state);
                    state.consecutive_no_gain += 1;
                    state.last_error = Some(reason);
                    state.phase = ControllerPhase::Observe;
                    action_taken = "rejected_blocked_implementation".to_string();
                }
            }
        }

        // Autonomous planning only when no active candidate/pending_startup & no runnable items remain,
        // and stop-loss / cycle limits have not already been reached on this cycle.
        let can_plan_with_handoff = state.pending_handoff.as_ref().is_none_or(|p| {
            p.stage == HandoffStage::PendingFirstWork && p.to_release_id == active.id
        });
        if switched_to_release_id.is_none()
            && can_plan_with_handoff
            && state.current_work_item_id.is_none()
            && state.current_candidate_release_id.is_none()
            && state.consecutive_no_gain < policy.max_consecutive_no_gain
            && state.total_cycles < policy.max_total_cycles
        {
            let task_items = self.kernel.store.list_work_items_for_task(&cfg.task_id)?;
            let has_pending_work = task_items.iter().any(|w| {
                matches!(
                    w.status,
                    WorkItemStatus::Planned
                        | WorkItemStatus::Ready
                        | WorkItemStatus::InProgress
                        | WorkItemStatus::InReview
                )
            });
            if !has_pending_work {
                if state.generation >= policy.max_generations
                    && state
                        .pending_handoff
                        .as_ref()
                        .is_none_or(|p| p.first_work_verified)
                {
                    state.phase = ControllerPhase::Completed;
                    state.stop_reason = Some(format!(
                        "completed target {} generations cleanly",
                        policy.max_generations
                    ));
                    action_taken = "completed_max_generations".to_string();
                } else {
                    let (base_spec, _) = self.build_specs(cfg, &policy, &state)?;
                    let base_key =
                        format!("baseline_metrics:{}:{}", active.id, base_spec.suite_name);
                    if self.kernel.store.get_meta(&base_key)?.is_none() {
                        let _ = self.kernel.upgrade.measure_release_baseline(
                            &active.id,
                            &base_spec,
                            &self.kernel.blobs,
                        )?;
                    }
                    let planned = self.plan_next_generation(cfg, &policy, &mut state)?;
                    if planned {
                        action_taken = format!("planned_attempt_{}", state.attempt_count);
                    } else if state.phase == ControllerPhase::Stopped {
                        action_taken = "stopped_no_viable_route".to_string();
                    }
                }
            }
        }

        state.updated_at = Utc::now();
        self.save_state(&state)?;

        Ok(CycleReport {
            state,
            action_taken,
            switched_to_release_id,
            side_tasks_completed,
            reconciled_ops,
            verified_work_items,
            reworked_work_items,
        })
    }

    pub fn select_improvement_route(
        &self,
        cfg: &AutonomyStepConfig,
        policy: &AutonomousPolicy,
        state: &ControllerState,
    ) -> Result<Option<(String, String, String, String)>, RsiError> {
        let task = self.kernel.store.get_task(&cfg.task_id)?;
        let harness = self
            .kernel
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;
        let snap = self
            .kernel
            .budget
            .snapshot(&cfg.task_id, &harness.resources)?;
        if let Some(lim) = snap.tokens_limit {
            if snap.tokens_used.saturating_add(100) > lim {
                return Ok(None);
            }
        }
        if let Some(lim) = snap.external_requests_limit {
            if snap.external_requests_used.saturating_add(1) > lim {
                return Ok(None);
            }
        }

        let base_key = format!(
            "baseline_metrics:{}:{}",
            state.active_release_id, cfg.suite_name
        );
        let baseline_opt: Option<ReleaseBenchmarkMetrics> = self
            .kernel
            .store
            .get_meta(&base_key)?
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .and_then(|v| serde_json::from_value(v.get("metrics").cloned().unwrap_or(v)).ok());

        let knowledge = self
            .kernel
            .knowledge
            .search_for_task(&cfg.task_id, None, None)?;
        let rejected_targets: HashSet<String> = self
            .kernel
            .store
            .list_change_proposals()?
            .into_iter()
            .filter(|p| {
                p.task_id == cfg.task_id
                    && p.status == ProposalStatus::Rejected
                    && p.cost_estimate
                        .contains(state.active_commit_sha.as_deref().unwrap_or(""))
            })
            .map(|p| p.target)
            .collect();

        // Build evidence-backed candidate routes from measured telemetry + verified external knowledge.
        // Each candidate: (score_weight_ms, target_module, route_label, diagnostic_reason)
        let mut candidates: Vec<(f64, String, String, String)> = Vec::new();
        let eval_target = if policy.protect_eval_paths {
            "crates/rsi-runtime/src/handoff.rs".to_string()
        } else {
            "crates/rsi-evaluation/src/acceptance.rs".to_string()
        };

        // Low-priority fallback hints from empirically Verified non-planner knowledge only.
        for k in knowledge.iter().rev().take(16) {
            if k.verification != VerificationStatus::Verified
                || k.source_agent_id == "autonomous-planner"
            {
                continue;
            }
            let txt = format!("{} {}", k.title, k.content).to_ascii_lowercase();
            let (cand_target, route) = if txt.contains("handoff")
                && (txt.contains("latency") || txt.contains("slow") || txt.contains("payload"))
            {
                (
                    "crates/rsi-runtime/src/handoff.rs".to_string(),
                    "handoff_build_latency",
                )
            } else if txt.contains("recover") && (txt.contains("slow") || txt.contains("scan")) {
                (
                    "crates/rsi-runtime/src/recovery.rs".to_string(),
                    "startup_recovery_scan",
                )
            } else if txt.contains("eval")
                && (txt.contains("overhead") || txt.contains("repeated") || txt.contains("slow"))
            {
                (eval_target.clone(), "evaluation_cache_and_reuse")
            } else {
                continue;
            };
            if policy.protect_eval_paths && git_ops::is_protected_eval_path(&cand_target) {
                continue;
            }
            candidates.push((
                1.0,
                cand_target,
                route.to_string(),
                format!("Knowledge observation '{}' ({})", k.title, k.content),
            ));
        }

        let mut base_med = 0.0;
        let mut base_iqr = 0.0;
        let mut payload_bytes = 0u64;
        let mut tests_passed = 0u32;
        if let Some(ref bm) = baseline_opt {
            base_med = bm.bench_median_ms;
            base_iqr = bm.bench_iqr_ms;
            payload_bytes = bm.handoff_payload_bytes;
            tests_passed = bm.tests_passed;

            for (step, &ms) in &bm.bench_step_breakdown_ms {
                if ms <= 0.0 {
                    continue;
                }
                let share = if base_med > 0.0 {
                    (ms / base_med) * 100.0
                } else {
                    0.0
                };
                let target = match step.as_str() {
                    "handoff_build" | "checkpoint" => "crates/rsi-runtime/src/handoff.rs",
                    "recover" => "crates/rsi-runtime/src/recovery.rs",
                    "tick" => "crates/rsi-runtime/src/scheduler.rs",
                    "init" | "bootstrap" => "crates/rsi-storage/src/sqlite.rs",
                    _ => "crates/rsi-runtime/src/lib.rs",
                };
                if policy.protect_eval_paths && git_ops::is_protected_eval_path(target) {
                    continue;
                }
                candidates.push((
                    ms,
                    target.to_string(),
                    step.clone(),
                    format!(
                        "Step '{step}' median={ms:.2}ms ({share:.1}% of {base_med:.2}ms total)"
                    ),
                ));
            }
        }

        // Deduplicate by target keeping highest weight, skip targets rejected on current commit.
        let mut best_by_target: BTreeMap<String, (f64, String, String)> = BTreeMap::new();
        for (weight, target, route, reason) in candidates {
            if rejected_targets.contains(&target) {
                continue;
            }
            match best_by_target.get(&target) {
                Some((w, _, _)) if *w >= weight => {}
                _ => {
                    best_by_target.insert(target, (weight, route, reason));
                }
            }
        }

        let Some((best_target, (best_w, best_route, best_reason))) = best_by_target
            .into_iter()
            .max_by(|a, b| a.1 .0.total_cmp(&b.1 .0))
        else {
            return Ok(None);
        };

        let commit_ref = state
            .active_commit_sha
            .as_deref()
            .unwrap_or("uncommitted-baseline");
        let min_gain_pct = policy.min_relative_gain * 100.0;
        let hypothesis = format!(
            "Observed bottleneck in '{best_target}' (route={best_route}, {best_reason}) on release {} (commit {commit_ref}): baseline median={base_med:.2}ms, IQR={base_iqr:.2}ms, handoff_payload_bytes={payload_bytes}, tests_passed={tests_passed}. Hypothesis: optimizing '{best_route}' in '{best_target}' will reduce median runtime by >= {min_gain_pct:.1}% under identical inputs without regressing any of the {tests_passed} baseline tests.",
            state.active_release_id
        );
        let expected_benefit = format!(
            "Reduce {best_route} cost (currently {best_w:.2}ms) so primary metric handoff_recovery_median_ms drops >= {min_gain_pct:.1}% vs baseline {base_med:.2}ms (Mann-Whitney U p <= 0.05)."
        );
        let verification_plan = format!(
            "Freeze baseline tests from {commit_ref}, build candidate commit cleanly in isolated checkout, run all >= {tests_passed} named tests plus warmup+N={} benchmark samples.",
            cfg.bench_samples.unwrap_or(policy.min_bench_samples as usize).max(3)
        );
        Ok(Some((
            best_target,
            hypothesis,
            expected_benefit,
            verification_plan,
        )))
    }

    fn plan_next_generation(
        &self,
        cfg: &AutonomyStepConfig,
        policy: &AutonomousPolicy,
        state: &mut ControllerState,
    ) -> Result<bool, RsiError> {
        let Some((target, hypothesis, expected_benefit, verification_plan)) =
            self.select_improvement_route(cfg, policy, state)?
        else {
            state.phase = ControllerPhase::Stopped;
            state.stop_reason =
                Some("no viable non-rejected improvement route or insufficient budget".to_string());
            return Ok(false);
        };

        if !git_ops::is_git_repo(&cfg.repo_worktree) {
            return Err(RsiError::InvalidInput(format!(
                "repo_worktree '{}' must be a git repository for code-modifying RSI generations",
                cfg.repo_worktree.display()
            )));
        }
        if !git_ops::is_working_tree_clean(&cfg.repo_worktree)? {
            return Err(RsiError::InvalidStateTransition {
                entity: "GitRepo",
                id: cfg.repo_worktree.display().to_string(),
                from: "Dirty".to_string(),
                to: "PlanGeneration".to_string(),
            });
        }
        let head = git_ops::head_commit_sha(&cfg.repo_worktree)?;
        let active_rel = self.kernel.upgrade.active_release()?;
        let pending_fw_from_sha = state.pending_handoff.as_ref().and_then(|p| {
            if p.stage == HandoffStage::PendingFirstWork && p.to_release_id == active_rel.id {
                p.from_commit_sha.as_deref()
            } else {
                None
            }
        });
        if let Some(ref rel_sha) = active_rel.commit_sha {
            let head_at_prior_stable = pending_fw_from_sha == Some(head.as_str())
                && git_ops::commit_exists(&cfg.repo_worktree, rel_sha);
            if rel_sha != &head && !head_at_prior_stable {
                return Err(RsiError::IntegrityViolation(format!(
                    "repo HEAD '{head}' drifted from active release '{}' commit '{rel_sha}'",
                    active_rel.id
                )));
            }
        }
        if let Some(ref state_sha) = state.active_commit_sha {
            let head_at_prior_stable = pending_fw_from_sha == Some(head.as_str())
                && git_ops::commit_exists(&cfg.repo_worktree, state_sha);
            if state_sha != &head && !head_at_prior_stable {
                return Err(RsiError::IntegrityViolation(format!(
                    "repo HEAD '{head}' drifted from controller active_commit_sha '{state_sha}'"
                )));
            }
        }
        let base_sha = match &state.active_commit_sha {
            Some(s) => s.clone(),
            None => {
                state.active_commit_sha = Some(head.clone());
                head
            }
        };

        let next_gen = state.generation + 1;
        state.attempt_count = state.attempt_count.saturating_add(1);
        let attempt = state.attempt_count;

        let prop = self.kernel.upgrade.propose_change(
            &cfg.task_id,
            ImprovementLevel::L4Kernel,
            &target,
            &hypothesis,
            &expected_benefit,
            format!("base_commit={base_sha}, bounded_by_policy_and_budget"),
            &verification_plan,
            "Two-phase supervisor switch with startup health + identity confirmation",
            "Atomic SQLite + git rollback to prior Stable release",
        )?;

        let staging_base = cfg
            .worktree_staging_root
            .clone()
            .unwrap_or_else(|| std::env::temp_dir().join("rsi-worktrees"));
        let wt_dir = staging_base.join(format!("attempt-{attempt}-gen-{next_gen}"));
        let branch = format!("rsi/gen-{next_gen}-attempt-{attempt}");
        git_ops::create_candidate_worktree(&cfg.repo_worktree, &base_sha, &branch, &wt_dir)?;

        let task = self.kernel.store.get_task(&cfg.task_id)?;
        let harness = self
            .kernel
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;
        let (exp_name, exp_kind) = if harness
            .capabilities
            .allowed_providers
            .iter()
            .any(|p| p == "dsh")
        {
            ("dsh-result.txt".to_string(), ArtifactKind::Report)
        } else {
            ("command-output.log".to_string(), ArtifactKind::Log)
        };

        let _ = self.kernel.knowledge.add_entry(
            format!("Gen {next_gen} Attempt {attempt} Diagnosis: {target}"),
            KnowledgeCategory::WorkingMemory,
            hypothesis.clone(),
            cfg.task_id.clone(),
            "autonomous-planner",
            vec![],
            "next-generation-planning",
            VerificationStatus::Unverified,
            7_500,
            AccessScope::TaskPrivate(cfg.task_id.clone()),
        )?;

        let _ = self.kernel.checkpoints.create_checkpoint(
            &cfg.task_id,
            vec![format!(
                "Baseline release={} commit={}",
                state.active_release_id, base_sha
            )],
            vec![format!(
                "Implement evidence-selected change in {} (branch {}, worktree {})",
                target,
                branch,
                wt_dir.display()
            )],
            vec![],
            Some(hypothesis.clone()),
        )?;

        let wi = self.kernel.add_work_item(crate::AddWorkItemParams {
            local_id: Some(format!("GEN-{next_gen}-A{attempt}-IMPL")),
            task_id: cfg.task_id.clone(),
            title: format!("Autonomous Gen {next_gen} attempt {attempt} ({target})"),
            description: format!(
                "{hypothesis}\nExpected benefit: {expected_benefit}\nVerification plan: {verification_plan}\nBaselineCommit: {base_sha}\nCandidateBranch: {branch}\nCandidateWorktree: {}\nTargetModule: {target}\nGeneration: {next_gen}\nAttempt: {attempt}",
                wt_dir.display()
            ),
            role_id: "implementer".to_string(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![ResourceRequest {
                resource_id: "workspace".to_string(),
                scope: format!("repo:worktree:gen-{next_gen}-a{attempt}"),
                mode: LeaseMode::ExclusiveWrite,
                ttl_ms: 120_000,
            }],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: exp_name,
                kind: exp_kind,
                required_version: "1.0.0".to_string(),
                delivery_target: None,
            }],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })?;
        let _ = self
            .kernel
            .bind_work_item_workspace_dir(&wi.id, wt_dir.display().to_string())?;

        state.phase = ControllerPhase::Implement;
        state.current_proposal_id = Some(prop.id);
        state.current_candidate_release_id = None;
        state.current_work_item_id = Some(wi.id);
        state.current_candidate_worktree = Some(wt_dir.display().to_string());
        state.current_candidate_branch = Some(branch);
        state.current_candidate_commit_sha = None;
        self.save_state(state)?;
        Ok(true)
    }

    pub async fn run_until_handoff_or_stop(
        &self,
        cfg: &AutonomyStepConfig,
        max_steps: usize,
    ) -> Result<CycleReport, RsiError> {
        let mut idle_streak = 0usize;
        let mut last_report: Option<CycleReport> = None;

        for _ in 0..max_steps.max(1) {
            let rep = self.step(cfg).await?;
            let done = rep.switched_to_release_id.is_some()
                || matches!(
                    rep.state.phase,
                    ControllerPhase::Completed | ControllerPhase::Stopped
                )
                || rep.action_taken == "shadow_verified_awaiting_owner";
            let was_idle = matches!(
                rep.action_taken.as_str(),
                "observed_idle" | "quarantined_unresolved_candidate"
            ) && rep.verified_work_items.is_empty()
                && rep.reworked_work_items.is_empty()
                && rep.reconciled_ops.is_empty();
            last_report = Some(rep);
            if done {
                break;
            }
            if was_idle {
                idle_streak += 1;
                if idle_streak >= 3 {
                    if let Some(ref mut r) = last_report {
                        r.state.next_wake_condition =
                            Some("no_runnable_work_or_missing_agent".to_string());
                        self.save_state(&r.state)?;
                    }
                    break;
                }
            } else {
                idle_streak = 0;
            }
        }

        last_report
            .ok_or_else(|| RsiError::InvalidInput("max_steps must be at least 1".to_string()))
    }
}
