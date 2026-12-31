use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;

use rsi_core::id::{new_charter_id, new_escalation_id, new_session_id, sha256_hex};
use rsi_core::{
    authorize_plane_action, AgentCharter, CoarseEvalResult, EscalationRecord, EvalSubmitQuota,
    EvaluationVerdict, GoalContractStatus, KnowledgeCategory, KnowledgeEntry, PlaneAction,
    PlaneIdentity, Principal, ResourceUsage, RsiError, TaskStatus, VerificationStatus,
    WatchdogAction, WatchdogPolicy,
};

use crate::domain_pack::DomainPack;
use crate::general_rsi::{GeneralRsiEngine, UnifiedCandidateDecisionRequest};
use crate::git_ops::validate_candidate_paths_default_deny;
use crate::RuntimeKernel;

pub struct AgentCharterManager {
    kernel: RuntimeKernel,
}

impl AgentCharterManager {
    pub fn new(kernel: RuntimeKernel) -> Self {
        Self { kernel }
    }

    pub fn sign_charter(
        &self,
        principal: &Principal,
        task_id: &str,
        charter_path: &Path,
    ) -> Result<AgentCharter, RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot sign AgentCharter; Owner required",
                principal.id, principal.kind
            )));
        }
        let _ = self.kernel.store.get_task(task_id)?;
        let bytes = std::fs::read(charter_path).map_err(|e| {
            RsiError::StorageError(format!(
                "read charter file '{}': {e}",
                charter_path.display()
            ))
        })?;
        let digest = sha256_hex(&bytes);
        let sig = self.kernel.vault.sign_owner_record(
            principal,
            "agent-charter",
            &format!("{task_id}:{digest}"),
        )?;
        let charter = AgentCharter {
            id: new_charter_id(),
            task_id: task_id.to_string(),
            file_path: charter_path.display().to_string(),
            sha256: digest,
            signed_by: principal.id.clone(),
            owner_signature: sig,
            signed_at: Utc::now(),
        };
        self.kernel
            .store
            .upsert_agent_charter(&charter, "OwnerSigned")?;
        Ok(charter)
    }

    pub fn verify_charter(&self, task_id: &str) -> Result<AgentCharter, RsiError> {
        let charter = self
            .kernel
            .store
            .get_latest_agent_charter_for_task(task_id)?
            .ok_or_else(|| RsiError::NotFound {
                entity: "AgentCharter",
                id: task_id.to_string(),
            })?;
        self.kernel.vault.verify_owner_record(
            "agent-charter",
            &format!("{}:{}", charter.task_id, charter.sha256),
            &charter.owner_signature,
        )?;
        let bytes = std::fs::read(&charter.file_path).map_err(|e| {
            RsiError::IntegrityViolation(format!(
                "AgentCharter '{}' file '{}' missing or unreadable: {e}",
                charter.id, charter.file_path
            ))
        })?;
        let actual = sha256_hex(&bytes);
        if actual != charter.sha256 {
            return Err(RsiError::IntegrityViolation(format!(
                "AgentCharter '{}' file '{}' tampered: expected {}, got {actual}",
                charter.id, charter.file_path, charter.sha256
            )));
        }
        Ok(charter)
    }
}

#[derive(Debug, Clone, Default)]
struct WatchdogCounters {
    unauthorized_attempts: u32,
    consecutive_failures: u32,
    no_progress_steps: u32,
}

pub struct SessionWatchdog {
    kernel: RuntimeKernel,
    policy: WatchdogPolicy,
    counters: Mutex<BTreeMap<(String, String), WatchdogCounters>>,
}

impl SessionWatchdog {
    pub fn new(kernel: RuntimeKernel, policy: WatchdogPolicy) -> Self {
        Self {
            kernel,
            policy,
            counters: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn policy(&self) -> &WatchdogPolicy {
        &self.policy
    }

    pub fn session_counters(&self, task_id: &str, session_id: &str) -> (u32, u32, u32) {
        let map = self.counters.lock().unwrap();
        let c = map
            .get(&(task_id.to_string(), session_id.to_string()))
            .cloned()
            .unwrap_or_default();
        (
            c.unauthorized_attempts,
            c.consecutive_failures,
            c.no_progress_steps,
        )
    }

    fn pause_and_escalate(
        &self,
        task_id: &str,
        session_id: &str,
        offending_action: &str,
        reason: &str,
        unauthorized_attempts: u32,
    ) -> Result<EscalationRecord, RsiError> {
        let mut task = self.kernel.store.get_task(task_id)?;
        if !matches!(
            task.status,
            TaskStatus::Paused | TaskStatus::Completed | TaskStatus::Cancelled
        ) {
            task.status = TaskStatus::Paused;
            self.kernel.store.upsert_task(&task, "WatchdogPaused")?;
        }
        let esc = EscalationRecord {
            id: new_escalation_id(),
            task_id: task_id.to_string(),
            session_id: session_id.to_string(),
            reason: reason.to_string(),
            offending_action: offending_action.to_string(),
            unauthorized_attempts,
            resolved: false,
            created_at: Utc::now(),
            resolved_at: None,
        };
        self.kernel.store.insert_escalation(&esc)?;
        let _ = self.kernel.knowledge.add_entry(
            format!("Watchdog escalated task '{}' ({})", task_id, esc.id),
            KnowledgeCategory::Fact,
            reason.to_string(),
            task_id.to_string(),
            "trusted-watchdog",
            vec![],
            "trusted-plane",
            VerificationStatus::Verified,
            10_000,
            task.access_scope,
        );
        Ok(esc)
    }

    pub fn record_unauthorized_attempt(
        &self,
        task_id: &str,
        session_id: &str,
        offending_action: &str,
    ) -> Result<(WatchdogAction, Option<EscalationRecord>), RsiError> {
        let attempts = {
            let mut map = self.counters.lock().unwrap();
            let entry = map
                .entry((task_id.to_string(), session_id.to_string()))
                .or_default();
            entry.unauthorized_attempts = entry.unauthorized_attempts.saturating_add(1);
            entry.unauthorized_attempts
        };

        if attempts >= self.policy.max_unauthorized_attempts.max(1) {
            let esc = self.pause_and_escalate(
                task_id,
                session_id,
                offending_action,
                &format!(
                    "session '{}' reached {} unauthorized attempts (action={offending_action})",
                    session_id, attempts
                ),
                attempts,
            )?;
            Ok((WatchdogAction::AutoPauseAndEscalate, Some(esc)))
        } else {
            Ok((WatchdogAction::Warn, None))
        }
    }

    pub fn record_eval_outcome(
        &self,
        task_id: &str,
        session_id: &str,
        passed: bool,
        improved: bool,
    ) -> Result<(WatchdogAction, Option<EscalationRecord>), RsiError> {
        let (unauth, fails, stall) = {
            let mut map = self.counters.lock().unwrap();
            let entry = map
                .entry((task_id.to_string(), session_id.to_string()))
                .or_default();
            if passed {
                entry.consecutive_failures = 0;
            } else {
                entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            }
            if improved {
                entry.no_progress_steps = 0;
            } else {
                entry.no_progress_steps = entry.no_progress_steps.saturating_add(1);
            }
            (
                entry.unauthorized_attempts,
                entry.consecutive_failures,
                entry.no_progress_steps,
            )
        };

        if fails >= self.policy.max_consecutive_failures.max(1) {
            let esc = self.pause_and_escalate(
                task_id,
                session_id,
                "consecutive_eval_failures",
                &format!(
                    "session '{}' hit {fails} consecutive eval failures",
                    session_id
                ),
                unauth,
            )?;
            return Ok((WatchdogAction::AutoPauseAndEscalate, Some(esc)));
        }
        if stall >= self.policy.max_no_progress_steps.max(1) {
            let esc = self.pause_and_escalate(
                task_id,
                session_id,
                "no_progress_stall",
                &format!(
                    "session '{}' stalled for {stall} evaluations with no improvement",
                    session_id
                ),
                unauth,
            )?;
            return Ok((WatchdogAction::AutoPauseAndEscalate, Some(esc)));
        }
        Ok((WatchdogAction::Allow, None))
    }
}

pub struct AgentToolGateway {
    engine: Arc<GeneralRsiEngine>,
    watchdog: Arc<SessionWatchdog>,
    quota: EvalSubmitQuota,
    submits: Mutex<BTreeMap<String, Vec<Instant>>>,
    active_workers: Mutex<BTreeMap<String, Vec<String>>>,
}

impl AgentToolGateway {
    pub fn new(
        engine: Arc<GeneralRsiEngine>,
        watchdog: Arc<SessionWatchdog>,
        quota: EvalSubmitQuota,
    ) -> Self {
        Self {
            engine,
            watchdog,
            quota,
            submits: Mutex::new(BTreeMap::new()),
            active_workers: Mutex::new(BTreeMap::new()),
        }
    }

    fn session_label(actor: &PlaneIdentity) -> String {
        match actor {
            PlaneIdentity::Owner(id) => format!("owner:{id}"),
            PlaneIdentity::Kernel => "kernel".to_string(),
            PlaneIdentity::Driver { session_id, .. } | PlaneIdentity::Worker { session_id, .. } => {
                session_id.clone()
            }
            PlaneIdentity::EvalSandbox { eval_id } => format!("sandbox:{eval_id}"),
        }
    }

    pub fn guard_action(
        &self,
        actor: &PlaneIdentity,
        task_id: &str,
        action: &PlaneAction,
        writable_paths: &[String],
    ) -> Result<(), RsiError> {
        match authorize_plane_action(actor, action, writable_paths) {
            Ok(()) => Ok(()),
            Err(e) => {
                let sid = Self::session_label(actor);
                let _ = self.watchdog.record_unauthorized_attempt(
                    task_id,
                    &sid,
                    &format!("{action:?}"),
                );
                Err(e)
            }
        }
    }

    pub fn put_knowledge(
        &self,
        actor: &PlaneIdentity,
        task_id: &str,
        title: impl Into<String>,
        content: impl Into<String>,
        applicability: impl Into<String>,
        requested_verification: VerificationStatus,
    ) -> Result<KnowledgeEntry, RsiError> {
        let action = if requested_verification == VerificationStatus::Verified {
            PlaneAction::WriteKnowledgeVerified
        } else {
            PlaneAction::WriteKnowledgeUnverified
        };
        self.guard_action(actor, task_id, &action, &[])?;

        let task = self.engine.kernel().store.get_task(task_id)?;
        let sid = Self::session_label(actor);
        let eff_status = match actor {
            PlaneIdentity::Owner(_) | PlaneIdentity::Kernel => requested_verification,
            PlaneIdentity::Driver { .. } | PlaneIdentity::Worker { .. } => {
                VerificationStatus::Unverified
            }
            PlaneIdentity::EvalSandbox { .. } => {
                return Err(RsiError::PermissionDenied(
                    "EvalSandbox cannot write knowledge entries".to_string(),
                ))
            }
        };
        self.engine.kernel().knowledge.add_entry(
            title,
            KnowledgeCategory::Experience,
            content,
            task_id,
            &sid,
            vec![],
            applicability,
            eff_status,
            5_000,
            task.access_scope,
        )
    }

    pub fn spawn_worker_session(
        &self,
        actor: &PlaneIdentity,
        task_id: &str,
        worktree_scope: impl Into<String>,
        max_concurrent_workers: usize,
    ) -> Result<PlaneIdentity, RsiError> {
        self.guard_action(actor, task_id, &PlaneAction::SpawnWorker, &[])?;
        let scope = worktree_scope.into();
        let mut map = self.active_workers.lock().unwrap();
        let list = map.entry(task_id.to_string()).or_default();
        if list.len() >= max_concurrent_workers.max(1) {
            return Err(RsiError::CapacityUnavailable {
                resource: "worker_sessions".to_string(),
                detail: format!(
                    "task '{task_id}' reached active worker limit {}",
                    max_concurrent_workers
                ),
            });
        }
        let sid = new_session_id();
        list.push(sid.clone());
        Ok(PlaneIdentity::Worker {
            session_id: sid,
            task_id: task_id.to_string(),
            worktree_scope: scope,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_eval(
        &self,
        actor: &PlaneIdentity,
        domain: &dyn DomainPack,
        task_id: &str,
        goal_contract_id: &str,
        work_item_id: &str,
        changed_rel_paths: &[String],
        candidate_artifact_ref: &str,
        eval_dir: &Path,
        samples: usize,
    ) -> Result<CoarseEvalResult, RsiError> {
        let store = &self.engine.kernel().store;
        let contract = store.get_goal_contract(goal_contract_id)?;
        if contract.task_id != task_id {
            return Err(RsiError::InvalidInput(format!(
                "GoalContract '{}' belongs to '{}', not '{task_id}'",
                contract.id, contract.task_id
            )));
        }
        if contract.status != GoalContractStatus::Frozen {
            return Err(RsiError::InvalidStateTransition {
                entity: "GoalContract",
                id: contract.id,
                from: format!("{:?}", contract.status),
                to: "Frozen(SubmitEval)".to_string(),
            });
        }
        let task = store.get_task(task_id)?;
        if task.status != TaskStatus::Active {
            return Err(RsiError::InvalidStateTransition {
                entity: "Task",
                id: task.id,
                from: format!("{:?}", task.status),
                to: "SubmitEval".to_string(),
            });
        }

        self.guard_action(
            actor,
            task_id,
            &PlaneAction::SubmitEval,
            &contract.writable_paths,
        )?;
        let sid = Self::session_label(actor);

        if let Err(e) =
            validate_candidate_paths_default_deny(changed_rel_paths, &contract.writable_paths)
        {
            let _ =
                self.watchdog
                    .record_unauthorized_attempt(task_id, &sid, "WriteOutOfBoundaryPath");
            return Err(e);
        }

        {
            let mut sub_map = self.submits.lock().unwrap();
            let hist = sub_map.entry(task_id.to_string()).or_default();
            if hist.len() >= self.quota.max_submits_per_task {
                return Err(RsiError::BudgetExceeded(format!(
                    "eval submit quota exceeded for task '{task_id}' (max={})",
                    self.quota.max_submits_per_task
                )));
            }
            if self.quota.min_interval_ms > 0 {
                if let Some(last) = hist.last() {
                    let min_dur = Duration::from_millis(self.quota.min_interval_ms);
                    if last.elapsed() < min_dur {
                        return Err(RsiError::CapacityUnavailable {
                            resource: "eval_submit_rate_limit".to_string(),
                            detail: format!(
                                "eval submit rate limit ({} ms) exceeded for task '{task_id}'",
                                self.quota.min_interval_ms
                            ),
                        });
                    }
                }
            }
            hist.push(Instant::now());
        }

        let eval_label = format!("gw-{}", Utc::now().timestamp_millis());
        let outcome = self.engine.decide_and_apply_candidate(
            domain,
            UnifiedCandidateDecisionRequest {
                task_id,
                work_item_id,
                goal_contract_id: Some(goal_contract_id),
                frozen_parent: None,
                changed_rel_paths: Some(changed_rel_paths),
                version_label: eval_label,
                artifact_ref: candidate_artifact_ref.to_string(),
                hypothesis: format!("Trusted gateway eval against contract '{}'", contract.id),
                diff_summary: Some(format!("changed_paths={}", changed_rel_paths.join(","))),
                commit_sha: None,
                eval_dir,
                samples,
                require_measurable_gain: true,
                min_relative_gain_override: None,
                num_comparisons_for_correction: 1,
                reject_if_gain_gt: Some(
                    contract
                        .reject_if_gain_gt
                        .unwrap_or(self.quota.reject_if_gain_gt),
                ),
                allow_offline_retest: self.quota.allow_offline_retest,
                allow_auto_promote: true,
                enforce_writable_allowlist: true,
                trial_executed: true,
                budget_usage: ResourceUsage::default(),
            },
        )?;

        let eval_passed = outcome.evaluation.verdict == EvaluationVerdict::Accepted
            && !outcome.stale_parent_detected;
        let _ = self.watchdog.record_eval_outcome(
            task_id,
            &sid,
            eval_passed,
            outcome.promoted || outcome.awaits_owner_activation,
        );

        Ok(CoarseEvalResult {
            evaluation_id: outcome.evaluation.id,
            candidate_version_id: outcome.candidate_version.id,
            verdict: outcome.evaluation.verdict,
            gain_bucket: outcome.gain_bucket.clone(),
            promotion_stage: outcome.promotion_stage,
            promoted_task_best: outcome.promoted,
            awaits_owner_activation: outcome.awaits_owner_activation,
            retest_triggered: outcome.retest_triggered,
            summary: format!(
                "CoarseEval(bucket={}, stage={:?}, promoted={}, awaits_owner={}, retest={}, stale_parent={})",
                outcome.gain_bucket,
                outcome.promotion_stage,
                outcome.promoted,
                outcome.awaits_owner_activation,
                outcome.retest_triggered,
                outcome.stale_parent_detected
            ),
        })
    }
}
