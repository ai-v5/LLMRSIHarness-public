use crate::budget::BudgetManager;
use crate::handoff::CheckpointManager;
use crate::knowledge::KnowledgeManager;
use crate::leases::LeaseManager;
use crate::ledger::OperationLedger;
use chrono::Utc;
use rsi_core::id::{new_artifact_id, new_evidence_id, new_run_id, new_session_id, sha256_hex};
use rsi_core::{
    evaluate_dependency_state, AccessScope, Artifact, DeliveryRecord, DeliveryStatus,
    DependencyReadiness, Evidence, EvidenceOrigin, GoalRevision, HarnessRevision, LeaseMode,
    MetricValue, Operation, OperationState, ResourceUsage, RsiError, Run, RunStatus, Session,
    SessionStatus, TaskStatus, VerificationStatus, WorkItem, WorkItemStatus,
};
use rsi_protocol::{
    AuthorizationGrant, CreateSessionRequest, Provider, ProviderTrustClass, SubmitWorkRequest,
    WorkSubmissionResult,
};
use rsi_providers::{execution::ExecutionWorkItem, ProviderRegistry};
use rsi_storage::{BlobStore, SqliteStore};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, RwLock};
use tokio::task::JoinSet;

#[derive(Debug, Clone)]
pub struct ActiveReleaseHandle {
    pub release_id: String,
    pub owner_token: String,
}

#[derive(Debug, Clone)]
pub struct TickReport {
    pub executed_run_ids: Vec<String>,
    pub review_ready_work_items: Vec<String>,
    pub failed_or_blocked_work_items: Vec<String>,
    pub skipped_due_to_conflict_or_budget: Vec<String>,
}

#[derive(Clone)]
pub struct Scheduler {
    store: SqliteStore,
    blobs: BlobStore,
    leases: LeaseManager,
    budget: BudgetManager,
    ledger: OperationLedger,
    checkpoints: CheckpointManager,
    knowledge: KnowledgeManager,
    providers: ProviderRegistry,
    active_release: Arc<RwLock<ActiveReleaseHandle>>,
    shadow_mode: bool,
    runtime_lock: Option<Arc<rsi_storage::DataDirLock>>,
}

// A rules excerpt is only usable with the exact full copy from this attempt.
// Recheck after a capacity wait or restart, even on an ordinary scheduler tick.
fn verify_rules_copy(item: &WorkItem) -> Result<(), RsiError> {
    let mismatch = || {
        RsiError::IntegrityViolation(
            "missing or changed full rules.md for execution excerpt; no work submitted".into(),
        )
    };
    let original = item
        .working_rules_range
        .clone()
        .and_then(|span| item.description.get(span))
        .ok_or_else(mismatch)?;
    let workspace = item
        .workspace_dir
        .as_deref()
        .filter(|dir| !dir.is_empty())
        .ok_or_else(mismatch)?;
    let path = std::path::Path::new(workspace).join("rules.md");
    let meta = std::fs::symlink_metadata(&path).map_err(|_| mismatch())?;
    if !meta.is_file()
        || meta.len() != original.len() as u64
        || std::fs::read(&path).map_err(|_| mismatch())? != original.as_bytes()
    {
        return Err(mismatch());
    }
    Ok(())
}

impl Scheduler {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: SqliteStore,
        blobs: BlobStore,
        leases: LeaseManager,
        budget: BudgetManager,
        ledger: OperationLedger,
        checkpoints: CheckpointManager,
        knowledge: KnowledgeManager,
        providers: ProviderRegistry,
        active_release: Arc<RwLock<ActiveReleaseHandle>>,
        shadow_mode: bool,
    ) -> Self {
        Self {
            store,
            blobs,
            leases,
            budget,
            ledger,
            checkpoints,
            knowledge,
            providers,
            active_release,
            shadow_mode,
            runtime_lock: None,
        }
    }

    pub(crate) fn bind_runtime(mut self, lock: Arc<rsi_storage::DataDirLock>) -> Self {
        self.runtime_lock = Some(lock);
        self
    }

    fn runtime_task(&self) -> Result<Option<&str>, RsiError> {
        match &self.runtime_lock {
            Some(lock) => lock.recovery_scope(),
            None => Ok(None),
        }
    }

    fn current_release(&self) -> Result<ActiveReleaseHandle, RsiError> {
        self.active_release
            .read()
            .map(|g| g.clone())
            .map_err(|e| RsiError::StorageError(format!("active release lock poisoned: {e}")))
    }

    pub fn refresh_ready_work_items(&self) -> Result<Vec<String>, RsiError> {
        let scope = self.runtime_task()?;
        let all_items = self.store.list_all_work_items()?;
        let mut by_task: HashMap<String, Vec<WorkItem>> = HashMap::new();
        for wi in all_items {
            if scope.is_some_and(|tid| tid != wi.task_id) {
                continue;
            }
            by_task.entry(wi.task_id.clone()).or_default().push(wi);
        }

        let mut promoted = Vec::new();
        for (task_id, items) in by_task {
            let Ok(task) = self.store.get_task(&task_id) else {
                continue;
            };
            let Ok(harness) = self
                .store
                .get_harness_revision(&task.current_harness_rev_id)
            else {
                continue;
            };
            let evaluations = self.store.list_evaluations_for_task(&task_id)?;
            let by_id: HashMap<String, WorkItem> =
                items.iter().map(|w| (w.id.clone(), w.clone())).collect();

            for mut item in items {
                if item.status != WorkItemStatus::Planned {
                    continue;
                }
                match evaluate_dependency_state(
                    &item,
                    &by_id,
                    &evaluations,
                    &harness.evaluation.policy_rev_id,
                ) {
                    DependencyReadiness::Ready => {
                        let expected_ver = item.version;
                        item.version += 1;
                        item.status = WorkItemStatus::Ready;
                        item.blocked_reason = None;
                        item.updated_at = Utc::now();
                        if self.store.conditional_update_work_item(
                            &item,
                            expected_ver,
                            Some(WorkItemStatus::Planned),
                            "PromotedToReady",
                        )? {
                            promoted.push(item.id);
                        }
                    }
                    DependencyReadiness::BlockedByCancelled(dep) => {
                        let expected_ver = item.version;
                        item.version += 1;
                        item.status = WorkItemStatus::Blocked;
                        item.blocked_reason = Some(format!("dependency '{dep}' was cancelled"));
                        item.updated_at = Utc::now();
                        let _ = self.store.conditional_update_work_item(
                            &item,
                            expected_ver,
                            Some(WorkItemStatus::Planned),
                            "BlockedByCancelledDep",
                        )?;
                    }
                    DependencyReadiness::BlockedByStaleGoal(dep) => {
                        let reason = format!(
                            "dependency '{dep}' was accepted under an older goal revision and requires cross-revision evaluation"
                        );
                        if item.blocked_reason.as_deref() != Some(reason.as_str()) {
                            let expected_ver = item.version;
                            item.version += 1;
                            item.blocked_reason = Some(reason);
                            item.updated_at = Utc::now();
                            let _ = self.store.conditional_update_work_item(
                                &item,
                                expected_ver,
                                Some(WorkItemStatus::Planned),
                                "WaitingStaleDependencyEval",
                            )?;
                        }
                    }
                    DependencyReadiness::Waiting => {}
                }
            }
        }
        Ok(promoted)
    }

    pub async fn tick(&self) -> Result<TickReport, RsiError> {
        self.tick_for_task(None).await
    }

    pub async fn tick_for_task(&self, task_filter: Option<&str>) -> Result<TickReport, RsiError> {
        if self.shadow_mode {
            return Err(RsiError::PermissionDenied(
                "scheduler dispatch is forbidden in shadow mode".to_string(),
            ));
        }

        let scope = self.runtime_task()?;
        if matches!((scope, task_filter), (Some(a), Some(b)) if a != b) {
            return Err(RsiError::PermissionDenied(
                "scheduler cannot cross its task lock".into(),
            ));
        }
        let task_filter = scope.or(task_filter);
        self.refresh_ready_work_items()?;
        let release_handle = self.current_release()?;

        let tasks = self.store.list_tasks()?;
        let active_tasks: HashMap<String, _> = tasks
            .into_iter()
            .filter(|t| t.status == TaskStatus::Active)
            .map(|t| (t.id.clone(), t))
            .collect();

        let mut per_task_queues: HashMap<String, VecDeque<WorkItem>> = HashMap::new();
        for item in self.store.list_all_work_items()? {
            if item.status == WorkItemStatus::Ready
                && active_tasks.contains_key(&item.task_id)
                && task_filter.is_none_or(|tid| item.task_id == tid)
            {
                per_task_queues
                    .entry(item.task_id.clone())
                    .or_default()
                    .push_back(item);
            }
        }

        let mut task_ids: Vec<String> = per_task_queues.keys().cloned().collect();
        task_ids.sort_by(|a, b| {
            let pa = active_tasks[a].priority;
            let pb = active_tasks[b].priority;
            pb.cmp(&pa).then_with(|| a.cmp(b))
        });

        let mut round_robin_candidates = Vec::new();
        loop {
            let mut progressed = false;
            for tid in &task_ids {
                if let Some(q) = per_task_queues.get_mut(tid) {
                    if let Some(item) = q.pop_front() {
                        round_robin_candidates.push(item);
                        progressed = true;
                    }
                }
            }
            if !progressed {
                break;
            }
        }

        let mut skipped = Vec::new();
        let mut scheduled_batches = Vec::new();
        let mut per_task_dispatched: HashMap<String, u32> = HashMap::new();
        let mut claimed_physical_workdirs: HashSet<String> = HashSet::new();

        for item in round_robin_candidates {
            let task = &active_tasks[&item.task_id];
            let harness = self
                .store
                .get_harness_revision(&task.current_harness_rev_id)?;
            let goal = self.store.get_goal_revision(&task.current_goal_rev_id)?;

            if !harness.workflow.allow_parallel_independent
                && per_task_dispatched.get(&task.id).copied().unwrap_or(0) >= 1
            {
                continue;
            }

            let prior_runs: usize = self
                .store
                .list_runs_for_task(&task.id)?
                .into_iter()
                .filter(|r| r.work_item_id == item.id)
                .count();
            if prior_runs >= harness.workflow.max_iterations.max(1) as usize {
                let mut blocked = item.clone();
                let expected_ver = blocked.version;
                blocked.version += 1;
                blocked.status = WorkItemStatus::Blocked;
                blocked.blocked_reason = Some(format!(
                    "max_iterations ({}) reached for work item",
                    harness.workflow.max_iterations
                ));
                blocked.updated_at = Utc::now();
                let _ = self.store.conditional_update_work_item(
                    &blocked,
                    expected_ver,
                    Some(WorkItemStatus::Ready),
                    "MaxIterationsReached",
                )?;
                skipped.push(format!("{}: max_iterations reached", item.id));
                continue;
            }

            let agent_id = match &item.assigned_agent_id {
                Some(id) => id.clone(),
                None => {
                    let agents = self.store.list_agents()?;
                    match agents.into_iter().find(|a| {
                        a.active
                            && (a.roles.is_empty() || a.roles.contains(&item.role_id))
                            && harness
                                .capabilities
                                .allowed_providers
                                .contains(&a.provider_id)
                    }) {
                        Some(a) => a.id,
                        None => {
                            skipped.push(format!(
                                "{}: no authorized active agent for role '{}'",
                                item.id, item.role_id
                            ));
                            continue;
                        }
                    }
                }
            };
            let agent = self.store.get_agent(&agent_id)?;
            if !harness
                .capabilities
                .allowed_providers
                .contains(&agent.provider_id)
            {
                skipped.push(format!(
                    "{}: provider '{}' not allowed in harness",
                    item.id, agent.provider_id
                ));
                continue;
            }
            let provider = self.providers.get(&agent.provider_id)?;

            if provider.capabilities().side_effecting
                && !harness.capabilities.allow_external_dispatch
            {
                skipped.push(format!(
                    "{}: external dispatch disabled in harness",
                    item.id
                ));
                continue;
            }

            let is_exclusive_write = item
                .resource_requests
                .iter()
                .any(|r| r.mode == LeaseMode::ExclusiveWrite);
            let physical_workdir_key = item
                .workspace_dir
                .as_deref()
                .map(std::path::Path::new)
                .or_else(|| provider.workspace_path())
                .map(|p| {
                    std::fs::canonicalize(p)
                        .unwrap_or_else(|_| p.to_path_buf())
                        .display()
                        .to_string()
                });
            if is_exclusive_write {
                if let Some(ref key) = physical_workdir_key {
                    if !claimed_physical_workdirs.insert(key.clone()) {
                        skipped.push(format!(
                            "{}: physical workdir '{}' already claimed by concurrent exclusive writer",
                            item.id, key
                        ));
                        continue;
                    }
                }
            }

            let run_id = new_run_id();
            let mut estimate = item.estimated_usage.clone();
            if provider.capabilities().side_effecting && estimate.external_requests.is_unknown() {
                estimate.external_requests = MetricValue::Measured(1);
            }

            let (claimed_wi, leases) = match self.store.atomic_claim_work_item(
                &item.id,
                &task.id,
                &release_handle.owner_token,
                &run_id,
                &agent.id,
                harness.resources.max_concurrency,
                &item.resource_requests,
                &harness.resources,
                &estimate,
            ) {
                Ok(res) => res,
                Err(err) => {
                    skipped.push(format!("{}: {err}", item.id));
                    continue;
                }
            };

            *per_task_dispatched.entry(task.id.clone()).or_insert(0) += 1;
            scheduled_batches.push((
                claimed_wi,
                run_id,
                goal,
                harness,
                agent.id,
                provider,
                leases,
                release_handle.clone(),
            ));
        }

        let mut join_set = JoinSet::new();
        for (item, run_id, goal, harness, agent_id, provider, leases, rel_handle) in
            scheduled_batches
        {
            let scheduler = self.clone();
            join_set.spawn(async move {
                let lease_ids: Vec<String> = leases.iter().map(|l| l.id.clone()).collect();
                let workspace_ref = item
                    .workspace_dir
                    .as_ref()
                    .map(|dir| format!("workdir:{dir}"))
                    .or_else(|| {
                        item.resource_requests
                            .first()
                            .map(|r| format!("{}:{}", r.resource_id, r.scope))
                    });
                scheduler
                    .execute_reserved_item(
                        item,
                        run_id,
                        goal,
                        harness,
                        agent_id,
                        provider,
                        workspace_ref,
                        lease_ids,
                        rel_handle,
                    )
                    .await
            });
        }

        let mut report = TickReport {
            executed_run_ids: Vec::new(),
            review_ready_work_items: Vec::new(),
            failed_or_blocked_work_items: Vec::new(),
            skipped_due_to_conflict_or_budget: skipped,
        };

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok((run_id, work_item_id, in_review))) => {
                    report.executed_run_ids.push(run_id);
                    if in_review {
                        report.review_ready_work_items.push(work_item_id);
                    } else {
                        report.failed_or_blocked_work_items.push(work_item_id);
                    }
                }
                Ok(Err(err)) => {
                    tracing::warn!("work item execution error: {err}");
                }
                Err(join_err) => {
                    tracing::error!("worker join error: {join_err}");
                }
            }
        }

        self.refresh_ready_work_items()?;
        Ok(report)
    }

    pub async fn run_until_idle(&self, max_ticks: usize) -> Result<Vec<TickReport>, RsiError> {
        let mut reports = Vec::new();
        for _ in 0..max_ticks {
            let rep = self.tick().await?;
            let did_work = !rep.executed_run_ids.is_empty();
            reports.push(rep);
            if !did_work {
                break;
            }
        }
        Ok(reports)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_reserved_item(
        &self,
        mut item: WorkItem,
        run_id: String,
        goal: GoalRevision,
        harness: HarnessRevision,
        agent_id: String,
        provider: Arc<dyn Provider>,
        workspace_ref: Option<String>,
        lease_ids: Vec<String>,
        release_handle: ActiveReleaseHandle,
    ) -> Result<(String, String, bool), RsiError> {
        let claimed_version = item.version;
        let input_digest = sha256_hex(
            format!(
                "{}:{}:{}:{}",
                item.id, goal.id, harness.id, item.description
            )
            .as_bytes(),
        );

        let caps = provider.capabilities();
        let intent_id = item
            .operation_intent_id
            .clone()
            .unwrap_or_else(|| format!("work_submit:{}", item.id));
        let mut side_effect_op: Option<Operation> = None;
        if caps.side_effecting {
            let op_payload = serde_json::json!({
                "task_id": item.task_id,
                "intent_id": intent_id,
            });
            let op_res = (|| -> Result<Operation, RsiError> {
                let op = self.ledger.prepare_operation(
                    &item.task_id,
                    &goal.id,
                    Some(item.id.clone()),
                    Some(run_id.clone()),
                    "submit_work",
                    "submit_work",
                    &intent_id,
                    &op_payload,
                    "authorized_work_submit",
                    true,
                    provider.id(),
                )?;
                let serialized = serde_json::to_vec(&op_payload)
                    .map_err(|e| RsiError::InvalidInput(format!("serialize op: {e}")))?;
                let actual_digest = sha256_hex(&serialized);
                self.store.begin_operation_dispatch(
                    &op.id,
                    provider.id(),
                    &release_handle.owner_token,
                    &actual_digest,
                )
            })();
            match op_res {
                Ok(dispatched) => side_effect_op = Some(dispatched),
                Err(err) => {
                    let _ = self.leases.release_all(&lease_ids);
                    let _ = self.budget.release_reservation(&item.task_id, &run_id);
                    let expected_ver = item.version;
                    item.version += 1;
                    item.claimed_run_id = None;
                    item.status = WorkItemStatus::Blocked;
                    item.blocked_reason = Some(format!("one-shot dispatch blocked: {err}"));
                    item.updated_at = Utc::now();
                    let _ = self.store.conditional_update_work_item(
                        &item,
                        expected_ver,
                        Some(WorkItemStatus::InProgress),
                        "BlockedOneShotDispatch",
                    );
                    return Ok((run_id, item.id, false));
                }
            }
        }

        let session_id = new_session_id();
        let grant = AuthorizationGrant {
            grant_id: format!("grant_{}", run_id),
            granted_by: release_handle.owner_token.clone(),
            scope: item.task_id.clone(),
        };

        // Project after fencing the intent (so the real operation is in the
        // handoff), but before creating a remote session or submitting any work.
        let execution = (|| {
            let packet = self.checkpoints.build_handoff(
                &item.task_id,
                &item.role_id,
                &self.budget,
                &self.knowledge,
            )?;
            let mut ctx = serde_json::to_value(packet)
                .map_err(|e| RsiError::InvalidInput(format!("serialize handoff: {e}")))?;
            ctx["operation_intent_id"] = serde_json::json!(intent_id);
            ctx["expected_artifacts"] = serde_json::json!(item.expected_artifacts);
            if let Some(op) = &side_effect_op {
                ctx["operation_id"] = serde_json::json!(op.id);
                ctx["idempotency_key"] = serde_json::json!(op.idempotency_key);
            }
            let view = ExecutionWorkItem::project(
                SubmitWorkRequest {
                    run_id: run_id.clone(),
                    task_id: item.task_id.clone(),
                    work_item_id: item.id.clone(),
                    goal_rev_id: goal.id.clone(),
                    harness_rev_id: harness.id.clone(),
                    session_id: session_id.clone(),
                    remote_session_id: None,
                    title: item.title.clone(),
                    instruction: item.description.clone(),
                    input_digest: input_digest.clone(),
                    workspace_ref: workspace_ref.clone(),
                    handoff_context: Some(ctx),
                    grant: grant.clone(),
                },
                item.working_rules_range.clone(),
                provider.workspace_path(),
            )?;
            if view.request.instruction.len() < item.description.len() {
                verify_rules_copy(&item)?;
            }
            Ok::<_, RsiError>(view)
        })();
        let remote = if execution.is_ok() {
            provider
                .create_session(CreateSessionRequest {
                    task_id: item.task_id.clone(),
                    agent_id: agent_id.clone(),
                    role_id: item.role_id.clone(),
                    grant,
                })
                .await
                .map(|s| Some(s.remote_session_id))
        } else {
            Ok(None)
        };
        let remote_session_id = match remote {
            Ok(id) => id,
            Err(err) => {
                let _ = self.leases.release_all(&lease_ids);
                let _ = self.budget.release_reservation(&item.task_id, &run_id);
                if let Some(mut op) = side_effect_op {
                    op.state = OperationState::Unknown;
                    op.error_note = Some(err.to_string());
                    op.updated_at = Utc::now();
                    let _ = self.store.update_operation(&op, "MarkedUnknown");
                }
                let expected_ver = item.version;
                item.version += 1;
                item.status = WorkItemStatus::Blocked;
                item.blocked_reason = Some(format!("create_session error: {err}"));
                item.updated_at = Utc::now();
                let _ = self.store.conditional_update_work_item(
                    &item,
                    expected_ver,
                    Some(WorkItemStatus::InProgress),
                    "Blocked",
                );
                return Ok((run_id, item.id, false));
            }
        };

        let now = Utc::now();
        let session = Session {
            id: session_id,
            task_id: item.task_id.clone(),
            agent_id: agent_id.clone(),
            provider_id: provider.id().to_string(),
            remote_session_id,
            status: SessionStatus::Active,
            created_at: now,
            updated_at: now,
        };
        self.store.upsert_session(&session, "Created")?;

        let mut run = Run {
            id: run_id.clone(),
            task_id: item.task_id.clone(),
            work_item_id: item.id.clone(),
            goal_rev_id: goal.id.clone(),
            harness_rev_id: harness.id.clone(),
            eval_policy_rev_id: harness.evaluation.policy_rev_id.clone(),
            agent_id: agent_id.clone(),
            session_id: session.id.clone(),
            provider_id: provider.id().to_string(),
            status: RunStatus::Running,
            input_digest: input_digest.clone(),
            environment: rsi_core::EnvironmentSnapshot {
                os: std::env::consts::OS.to_string(),
                runtime_release_id: release_handle.release_id.clone(),
                provider_id: provider.id().to_string(),
                provider_version: caps.version.clone(),
                model_version: None,
                workspace_ref: workspace_ref.clone(),
                extra: Default::default(),
            },
            usage: Default::default(),
            claimed_outcome: None,
            remote_run_id: None,
            started_at: Utc::now(),
            finished_at: None,
            cancel_requested_at: None,
            cancel_confirmed_at: None,
        };
        match &execution {
            Ok(view) => run.environment.extra.extend(view.measurements.clone()),
            Err(err) => {
                run.environment
                    .extra
                    .insert("execution_rejected".into(), err.to_string());
            }
        }
        self.store.upsert_run(&run, "Started")?;
        let submit_res = match execution {
            Ok(mut view) => {
                view.request.remote_session_id = session.remote_session_id.clone();
                provider.submit_work(view.request).await
            }
            // A deterministic local rejection has no uncertain remote effect.
            // Settle the original attempt once through the ordinary failure path.
            Err(err) => Ok(WorkSubmissionResult {
                remote_run_id: None,
                succeeded: false,
                timed_out: false,
                process_exit_confirmed: true,
                claimed_outcome: Some(err.to_string()),
                artifacts: vec![],
                evidences: vec![],
                usage: ResourceUsage {
                    tokens: MetricValue::Measured(0),
                    cost_usd_micros: MetricValue::Measured(0),
                    wall_ms: MetricValue::Measured(0),
                    gpu_ms: MetricValue::Measured(0),
                    external_requests: MetricValue::Measured(0),
                },
                environment: run.environment.clone(),
                error_message: Some(err.to_string()),
            }),
        };

        let mut ses_done = session;
        ses_done.status = SessionStatus::Terminated;
        ses_done.updated_at = Utc::now();
        self.store.upsert_session(&ses_done, "Terminated")?;

        let result = match submit_res {
            Ok(r) => r,
            Err(err) => {
                let _ = self.leases.release_all(&lease_ids);
                run.status = if caps.side_effecting {
                    RunStatus::Unknown
                } else {
                    RunStatus::Failed
                };
                run.finished_at = Some(Utc::now());
                run.claimed_outcome = Some(err.to_string());
                self.store.upsert_run(&run, "FailedOrUnknown")?;
                let _ = self.budget.settle_reservation(
                    &item.task_id,
                    &run_id,
                    Some(&run.id),
                    &ResourceUsage::default(),
                );

                if let Some(mut op) = side_effect_op {
                    op.state = OperationState::Unknown;
                    op.error_note = Some(err.to_string());
                    op.impact_scope = Some(format!(
                        "submit_work error on '{}' for '{}'; do not auto-retry",
                        provider.id(),
                        item.id
                    ));
                    op.updated_at = Utc::now();
                    let _ = self.store.update_operation(&op, "MarkedUnknown");
                }

                let expected_ver = item.version;
                item.version += 1;
                item.status = WorkItemStatus::Blocked;
                item.blocked_reason = Some(format!("provider error: {err}"));
                item.updated_at = Utc::now();
                let _ = self.store.conditional_update_work_item(
                    &item,
                    expected_ver,
                    Some(WorkItemStatus::InProgress),
                    "Blocked",
                );
                return Ok((run.id, item.id, false));
            }
        };

        if let Some(mut op) = side_effect_op {
            op.state = if result.succeeded {
                OperationState::Confirmed
            } else if result.timed_out {
                OperationState::Unknown
            } else {
                OperationState::ConfirmedFailed
            };
            op.remote_op_id = result.remote_run_id.clone();
            op.error_note = result.error_message.clone();
            op.updated_at = Utc::now();
            self.store.update_operation(&op, "SubmitWorkSettled")?;
        }

        // Authoritative kernel environment stamping.
        let mut merged_env = result.environment.clone();
        merged_env.os = std::env::consts::OS.to_string();
        merged_env.runtime_release_id = release_handle.release_id.clone();
        merged_env.provider_id = provider.id().to_string();
        merged_env.extra.remove("execution_rejected");
        merged_env.extra.extend(run.environment.extra.clone());

        run.remote_run_id = result.remote_run_id.clone();
        run.usage = result.usage.clone();
        run.environment = merged_env.clone();
        run.claimed_outcome = result.claimed_outcome.clone();
        run.status = if result.timed_out && !result.process_exit_confirmed {
            RunStatus::Unknown
        } else if result.succeeded {
            RunStatus::Succeeded
        } else {
            RunStatus::Failed
        };
        run.finished_at = Some(Utc::now());
        self.store.upsert_run(&run, "Finished")?;

        self.budget
            .settle_reservation(&item.task_id, &run_id, Some(&run.id), &result.usage)?;

        if result.timed_out && !result.process_exit_confirmed {
            self.leases.quarantine_leases_by_ids(&lease_ids)?;
        } else {
            self.leases.release_all(&lease_ids)?;
        }

        let kernel_origin = match caps.trust_class {
            ProviderTrustClass::SimulatedTestDouble => EvidenceOrigin::Simulated,
            ProviderTrustClass::KernelLocalCommand => EvidenceOrigin::Observed,
            ProviderTrustClass::ExternalPlugin | ProviderTrustClass::RemoteBackend => {
                EvidenceOrigin::Estimated
            }
        };

        let mut artifact_ids_by_name = HashMap::new();
        let mut new_deliveries = Vec::new();
        for art_payload in result.artifacts {
            let blob_wr = self.blobs.write_blob(&art_payload.content_bytes)?;
            let art = Artifact {
                id: new_artifact_id(),
                task_id: item.task_id.clone(),
                work_item_id: item.id.clone(),
                run_id: run.id.clone(),
                goal_rev_id: goal.id.clone(),
                name: art_payload.name.clone(),
                kind: art_payload.kind,
                version: art_payload.version.clone(),
                blob_rel_path: blob_wr.rel_path,
                sha256: blob_wr.sha256.clone(),
                size_bytes: blob_wr.size_bytes,
                access_scope: AccessScope::TaskPrivate(item.task_id.clone()),
                created_at: Utc::now(),
            };
            self.store.insert_artifact(&art)?;
            artifact_ids_by_name.insert(art.name.clone(), art.id.clone());

            if let Some(claimed_target) = art_payload.claimed_delivery_target {
                new_deliveries.push(DeliveryRecord {
                    requirement_id: None,
                    artifact_id: Some(art.id.clone()),
                    artifact_kind: art.kind,
                    target_location: claimed_target,
                    version: art.version.clone(),
                    sha256: Some(art.sha256.clone()),
                    status: DeliveryStatus::DispatchedPendingConfirm,
                    receipt_ref: None,
                    verified_by: None,
                    updated_at: Utc::now(),
                });
            }
        }

        for ev_payload in result.evidences {
            let (blob_rel_path, sha256) = if let Some(bytes) = &ev_payload.raw_log_bytes {
                let wr = self.blobs.write_blob(bytes)?;
                (Some(wr.rel_path), Some(wr.sha256))
            } else {
                (None, None)
            };
            let artifact_id = ev_payload
                .artifact_name
                .as_ref()
                .and_then(|name| artifact_ids_by_name.get(name).cloned());

            let ev = Evidence {
                id: new_evidence_id(),
                task_id: item.task_id.clone(),
                work_item_id: item.id.clone(),
                goal_rev_id: goal.id.clone(),
                criterion_id: ev_payload.criterion_id,
                run_id: Some(run.id.clone()),
                artifact_id,
                tested_artifact_version: ev_payload.tested_artifact_version,
                origin: kernel_origin,
                outcome: ev_payload.claimed_outcome,
                verification: VerificationStatus::Unverified,
                summary: ev_payload.summary,
                input_digest: input_digest.clone(),
                environment: merged_env.clone(),
                blob_rel_path,
                sha256,
                receipt_ref: None,
                created_at: Utc::now(),
            };
            self.store.insert_evidence(&ev)?;
        }

        // Optimistic concurrency check: reload live WorkItem so stale runs NEVER overwrite
        // mid-flight goal revisions, pauses, or cancellations.
        let latest_wi = self.store.get_work_item(&item.id)?;
        if latest_wi.version != claimed_version
            || latest_wi.goal_rev_id != goal.id
            || latest_wi.status != WorkItemStatus::InProgress
        {
            return Ok((run.id, item.id, false));
        }

        let mut next_wi = latest_wi;
        next_wi.version += 1;
        next_wi.updated_at = Utc::now();
        if !new_deliveries.is_empty() {
            next_wi.delivery_status = DeliveryStatus::DispatchedPendingConfirm;
            next_wi.deliveries.extend(new_deliveries);
        }

        let (target_status, event_name, in_review) =
            if result.timed_out && !result.process_exit_confirmed {
                next_wi.blocked_reason =
                    Some("timed out and process exit unconfirmed; lease quarantined".to_string());
                (WorkItemStatus::Blocked, "BlockedTimeoutUnconfirmed", false)
            } else if !result.succeeded {
                next_wi.blocked_reason = result.error_message;
                (WorkItemStatus::Blocked, "BlockedRunFailed", false)
            } else {
                next_wi.blocked_reason = None;
                (WorkItemStatus::InReview, "InReview", true)
            };
        next_wi.status = target_status;

        let applied = self.store.conditional_update_work_item(
            &next_wi,
            claimed_version,
            Some(WorkItemStatus::InProgress),
            event_name,
        )?;
        Ok((run.id, item.id, applied && in_review))
    }
}
