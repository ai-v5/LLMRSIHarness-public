use crate::budget::BudgetManager;
use crate::leases::LeaseManager;
use chrono::Utc;
use rsi_core::{OperationState, RsiError, RunStatus, SessionStatus, WorkItemStatus};
use rsi_storage::{BlobStore, IntegrityCheckReport, SqliteStore};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub schema_version: String,
    pub recovered_dispatching_to_unknown: Vec<String>,
    pub prepared_operations_pending: Vec<String>,
    pub unresolved_or_unknown_operations: Vec<String>,
    pub marked_lost_sessions: Vec<String>,
    pub marked_unknown_runs: Vec<String>,
    pub quarantined_scopes: Vec<String>,
    pub blocked_unknown_work_items: Vec<String>,
    pub review_ready_work_items: Vec<String>,
    pub resumable_work_items: Vec<String>,
    pub integrity: IntegrityCheckReport,
}

impl RecoveryReport {
    /// No reconciliation was attempted. Retain real integrity findings only.
    pub(crate) fn catalog(store: &SqliteStore, blobs: &BlobStore) -> Result<Self, RsiError> {
        Ok(Self {
            schema_version: store.schema_version()?,
            recovered_dispatching_to_unknown: vec![],
            prepared_operations_pending: vec![],
            unresolved_or_unknown_operations: vec![],
            marked_lost_sessions: vec![],
            marked_unknown_runs: vec![],
            quarantined_scopes: vec![],
            blocked_unknown_work_items: vec![],
            review_ready_work_items: vec![],
            resumable_work_items: vec![],
            integrity: store.inspect_blob_integrity(blobs)?,
        })
    }
}

pub struct RecoveryManager;

impl RecoveryManager {
    pub fn recover_on_startup(
        store: &SqliteStore,
        blobs: &BlobStore,
        leases: &LeaseManager,
        budget: &BudgetManager,
    ) -> Result<RecoveryReport, RsiError> {
        Self::recover_on_startup_for_task(store, blobs, leases, budget, None)
    }

    pub fn recover_on_startup_for_task(
        store: &SqliteStore,
        blobs: &BlobStore,
        leases: &LeaseManager,
        budget: &BudgetManager,
        task_scope: Option<&str>,
    ) -> Result<RecoveryReport, RsiError> {
        let data_dir = store
            .db_path()
            .parent()
            .ok_or_else(|| RsiError::InvalidInput("missing database parent for recovery".into()))?;
        let lock = match task_scope {
            Some(task) => rsi_storage::DataDirLock::acquire_for_task(data_dir, task)?,
            None => rsi_storage::DataDirLock::acquire(data_dir)?,
        };
        Self::recover_locked(store, blobs, leases, budget, &lock)
    }

    pub(crate) fn recover_locked(
        store: &SqliteStore,
        blobs: &BlobStore,
        leases: &LeaseManager,
        budget: &BudgetManager,
        lock: &rsi_storage::DataDirLock,
    ) -> Result<RecoveryReport, RsiError> {
        let task_scope = lock.recovery_scope()?;
        let schema_version = store.schema_version()?;

        let mut recovered_dispatching_to_unknown = Vec::new();
        let mut prepared_operations_pending = Vec::new();
        let mut unresolved_or_unknown_operations = Vec::new();
        let mut affected_holder_ids: Vec<String> = Vec::new();
        let mut unknown_work_item_ids: HashSet<String> = HashSet::new();
        let mut op_work_item_ids: HashSet<String> = HashSet::new();

        for mut op in store.list_operations(task_scope)? {
            if let Some(ref wi) = op.work_item_id {
                op_work_item_ids.insert(wi.clone());
            }
            match op.state {
                OperationState::Dispatching => {
                    op.state = OperationState::Unknown;
                    op.error_note = Some(
                        "runtime restarted while operation was Dispatching; cannot prove unsent"
                            .to_string(),
                    );
                    op.impact_scope = Some(format!(
                        "target '{}' quarantined pending read-only reconciliation for '{}'",
                        op.target, op.idempotency_key
                    ));
                    op.updated_at = Utc::now();
                    store.update_operation(&op, "RecoveredDispatchingToUnknown")?;
                    recovered_dispatching_to_unknown.push(op.id.clone());
                    unresolved_or_unknown_operations.push(op.id.clone());
                    if let Some(rid) = op.run_id {
                        affected_holder_ids.push(rid);
                    }
                    if let Some(wi) = op.work_item_id {
                        affected_holder_ids.push(wi.clone());
                        unknown_work_item_ids.insert(wi);
                    }
                }
                OperationState::Prepared => {
                    prepared_operations_pending.push(op.id);
                }
                OperationState::Unknown
                | OperationState::Unresolved
                | OperationState::Acknowledged
                | OperationState::Running => {
                    unresolved_or_unknown_operations.push(op.id);
                    if let Some(rid) = op.run_id {
                        affected_holder_ids.push(rid);
                    }
                    if let Some(wi) = op.work_item_id {
                        affected_holder_ids.push(wi.clone());
                        unknown_work_item_ids.insert(wi);
                    }
                }
                _ => {}
            }
        }

        let mut marked_lost_sessions = Vec::new();
        for mut ses in store.list_sessions()? {
            if task_scope.is_some_and(|t| ses.task_id != t) {
                continue;
            }
            if ses.status == SessionStatus::Active {
                ses.status = SessionStatus::Lost;
                ses.updated_at = Utc::now();
                store.upsert_session(&ses, "MarkedLostOnRestart")?;
                marked_lost_sessions.push(ses.id);
            }
        }

        let mut marked_unknown_runs = Vec::new();
        let mut run_work_item_ids: HashSet<String> = HashSet::new();
        for mut run in store.list_all_runs()? {
            if task_scope.is_some_and(|t| run.task_id != t) {
                continue;
            }
            run_work_item_ids.insert(run.work_item_id.clone());
            if matches!(run.status, RunStatus::Running | RunStatus::Reserved) {
                run.status = RunStatus::Unknown;
                run.finished_at = Some(Utc::now());
                store.upsert_run(&run, "MarkedUnknownOnRestart")?;
                marked_unknown_runs.push(run.id.clone());
                affected_holder_ids.push(run.id);
                affected_holder_ids.push(run.work_item_id.clone());
                unknown_work_item_ids.insert(run.work_item_id.clone());
            } else if run.status == RunStatus::Unknown {
                affected_holder_ids.push(run.id);
                affected_holder_ids.push(run.work_item_id.clone());
                unknown_work_item_ids.insert(run.work_item_id.clone());
            }
        }

        affected_holder_ids.sort();
        affected_holder_ids.dedup();
        let mut quarantined_scopes = if affected_holder_ids.is_empty() {
            Vec::new()
        } else {
            leases.quarantine_leases_for_holders(&affected_holder_ids)?
        };
        if task_scope.is_none() {
            let mut expired = leases.quarantine_expired_leases()?;
            quarantined_scopes.append(&mut expired);
        }
        quarantined_scopes.sort();
        quarantined_scopes.dedup();

        let integrity = match task_scope {
            Some(task_id) => store.verify_task_blob_integrity(blobs, task_id)?,
            None => store.verify_blob_integrity(blobs)?,
        };

        let mut blocked_unknown_work_items = Vec::new();
        let mut review_ready_work_items = Vec::new();
        let mut resumable_work_items = Vec::new();

        for mut wi in store.list_all_work_items()? {
            if task_scope.is_some_and(|t| wi.task_id != t) {
                continue;
            }
            if wi.status == WorkItemStatus::InProgress {
                let expected_ver = wi.version;
                wi.version += 1;
                wi.updated_at = Utc::now();
                if unknown_work_item_ids.contains(&wi.id) {
                    wi.status = WorkItemStatus::Blocked;
                    wi.blocked_reason = Some(
                        "interrupted run/operation in Unknown state; requires read-only reconciliation or explicit owner unblock"
                            .to_string(),
                    );
                    let _ = store.conditional_update_work_item(
                        &wi,
                        expected_ver,
                        Some(WorkItemStatus::InProgress),
                        "BlockedUnknownOnRecovery",
                    )?;
                    blocked_unknown_work_items.push(wi.id.clone());
                    continue;
                }

                let has_outputs = !store.list_artifacts_for_work_item(&wi.id)?.is_empty()
                    || !store.list_evidences_for_work_item(&wi.id)?.is_empty();
                if has_outputs {
                    wi.status = WorkItemStatus::InReview;
                    let _ = store.conditional_update_work_item(
                        &wi,
                        expected_ver,
                        Some(WorkItemStatus::InProgress),
                        "RecoveredToInReview",
                    )?;
                    review_ready_work_items.push(wi.id.clone());
                    continue;
                }

                if !run_work_item_ids.contains(&wi.id) && !op_work_item_ids.contains(&wi.id) {
                    if let Some(ref claimed_run) = wi.claimed_run_id {
                        let _ = leases.release_leases_for_holder(claimed_run);
                        let _ = budget.release_reservation(&wi.task_id, claimed_run);
                    }
                    let _ = leases.release_leases_for_holder(&wi.id);
                    wi.claimed_run_id = None;
                    wi.status = WorkItemStatus::Ready;
                    let _ = store.conditional_update_work_item(
                        &wi,
                        expected_ver,
                        Some(WorkItemStatus::InProgress),
                        "RecoveredUnsentToReady",
                    )?;
                } else {
                    wi.status = WorkItemStatus::Blocked;
                    wi.blocked_reason = Some(
                        "prior run/operation exists without verified outputs; inspect before retry"
                            .to_string(),
                    );
                    let _ = store.conditional_update_work_item(
                        &wi,
                        expected_ver,
                        Some(WorkItemStatus::InProgress),
                        "BlockedOnRecovery",
                    )?;
                    blocked_unknown_work_items.push(wi.id.clone());
                    continue;
                }
            }
            if wi.status == WorkItemStatus::Ready {
                resumable_work_items.push(wi.id);
            } else if wi.status == WorkItemStatus::InReview {
                review_ready_work_items.push(wi.id);
            }
        }

        Ok(RecoveryReport {
            schema_version,
            recovered_dispatching_to_unknown,
            prepared_operations_pending,
            unresolved_or_unknown_operations,
            marked_lost_sessions,
            marked_unknown_runs,
            quarantined_scopes,
            blocked_unknown_work_items,
            review_ready_work_items,
            resumable_work_items,
            integrity,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsi_core::{
        AcceptanceStage, AccessScope, DeliveryStatus, EnvironmentSnapshot, LeaseMode, MetricValue,
        Operation, ResourceBudgetSpec, ResourceRequest, ResourceUsage, Run, Task, TaskKind,
        TaskStatus, WorkItem,
    };
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    #[test]
    fn task_scoped_recovery_never_mutates_other_running_task() {
        let dir = TempDir::new().unwrap();
        let store = SqliteStore::open(dir.path()).unwrap();
        let blobs = BlobStore::new(dir.path().join("blobs")).unwrap();
        let leases = LeaseManager::new(store.clone());
        let budget = BudgetManager::new(store.clone());
        let now = Utc::now();

        for tid in ["TASK-A", "TASK-B"] {
            store
                .upsert_task(
                    &Task {
                        id: tid.to_string(),
                        title: tid.to_string(),
                        kind: TaskKind::LongRunning,
                        status: TaskStatus::Active,
                        priority: 100,
                        waiting_reason: None,
                        unblock_condition: None,
                        current_goal_rev_id: format!("grev_{tid}"),
                        current_harness_rev_id: format!("hrev_{tid}"),
                        access_scope: AccessScope::TaskPrivate(tid.to_string()),
                        created_at: now,
                        updated_at: now,
                    },
                    "TaskCreated",
                )
                .unwrap();
        }

        let wi_a = WorkItem {
            id: "wi_task_a".to_string(),
            local_id: "L1".to_string(),
            task_id: "TASK-A".to_string(),
            goal_rev_id: "grev_TASK-A".to_string(),
            harness_rev_id: "hrev_TASK-A".to_string(),
            version: 1,
            title: "In-flight work".to_string(),
            description: "Running worker".to_string(),
            working_rules_range: None,
            role_id: "implementer".to_string(),
            assigned_agent_id: Some("agt_a".to_string()),
            claimed_run_id: Some("run_task_a".to_string()),
            parent_work_item_id: None,
            operation_intent_id: Some("op_task_a".to_string()),
            workspace_dir: None,
            status: WorkItemStatus::InProgress,
            acceptance_stage: AcceptanceStage::PendingArtifact,
            delivery_status: DeliveryStatus::Pending,
            delivered_location: None,
            delivered_version: None,
            deliveries: vec![],
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: ResourceUsage::default(),
            blocked_reason: None,
            created_at: now,
            updated_at: now,
        };
        store.insert_work_item(&wi_a).unwrap();

        let run_a = Run {
            id: "run_task_a".to_string(),
            task_id: "TASK-A".to_string(),
            work_item_id: "wi_task_a".to_string(),
            goal_rev_id: "grev_TASK-A".to_string(),
            harness_rev_id: "hrev_TASK-A".to_string(),
            eval_policy_rev_id: "evalpol_default_v1".to_string(),
            agent_id: "agt_a".to_string(),
            session_id: "ses_a".to_string(),
            provider_id: "dsh".to_string(),
            status: RunStatus::Running,
            input_digest: "sha".to_string(),
            environment: EnvironmentSnapshot {
                os: "windows".to_string(),
                runtime_release_id: "V0.0.0".to_string(),
                provider_id: "dsh".to_string(),
                provider_version: None,
                model_version: None,
                workspace_ref: None,
                extra: BTreeMap::new(),
            },
            usage: ResourceUsage::default(),
            claimed_outcome: None,
            remote_run_id: None,
            started_at: now,
            finished_at: None,
            cancel_requested_at: None,
            cancel_confirmed_at: None,
        };
        store.upsert_run(&run_a, "RunStarted").unwrap();
        store
            .insert_evidence(&rsi_core::Evidence {
                id: "ev_task_a".into(),
                task_id: wi_a.task_id.clone(),
                work_item_id: wi_a.id.clone(),
                goal_rev_id: wi_a.goal_rev_id.clone(),
                criterion_id: None,
                run_id: Some(run_a.id.clone()),
                artifact_id: None,
                tested_artifact_version: None,
                origin: rsi_core::EvidenceOrigin::Observed,
                outcome: rsi_core::ExecutionOutcome::Passed,
                verification: rsi_core::VerificationStatus::Verified,
                summary: "A is still publishing its evidence".into(),
                input_digest: run_a.input_digest.clone(),
                environment: run_a.environment.clone(),
                blob_rel_path: Some("not-yet-published".into()),
                sha256: Some("expected".into()),
                receipt_ref: None,
                created_at: now,
            })
            .unwrap();

        let op_a = Operation {
            id: "op_task_a".to_string(),
            task_id: "TASK-A".to_string(),
            goal_rev_id: "grev_TASK-A".to_string(),
            work_item_id: Some("wi_task_a".to_string()),
            run_id: Some("run_task_a".to_string()),
            kind: "submit_work".to_string(),
            target: "target".to_string(),
            authorization_id: "auth_a".to_string(),
            idempotency_key: "idem_a".to_string(),
            input_digest: "sha".to_string(),
            authorization_scope: "scope".to_string(),
            one_shot_strict: true,
            state: OperationState::Dispatching,
            dispatch_attempts: 1,
            provider_id: "dsh".to_string(),
            remote_op_id: None,
            receipt_ref: None,
            impact_scope: None,
            error_note: None,
            created_at: now,
            updated_at: now,
        };
        store.insert_operation(&op_a).unwrap();

        let acquired = leases
            .acquire_all(
                "TASK-A",
                "run_task_a",
                &[ResourceRequest {
                    resource_id: "gpu:0".to_string(),
                    scope: "gpu:0".to_string(),
                    mode: LeaseMode::ExclusiveWrite,
                    ttl_ms: 60_000,
                }],
            )
            .unwrap();
        let budget_spec = ResourceBudgetSpec {
            max_tokens: None,
            max_cost_usd_micros: None,
            max_wall_ms: None,
            max_gpu_ms: None,
            max_external_requests: None,
            max_concurrency: 1,
            block_on_unknown_usage: false,
        };
        let reserved = ResourceUsage {
            tokens: MetricValue::Measured(100),
            wall_ms: MetricValue::Measured(1000),
            external_requests: MetricValue::Measured(1),
            gpu_ms: MetricValue::Unknown,
            cost_usd_micros: MetricValue::Unknown,
        };
        budget
            .reserve("TASK-A", "run_task_a", &budget_spec, &reserved)
            .unwrap();

        // A global startup used to acquire a different file and recover Task A
        // while its runtime still held the task lock.
        let active = rsi_storage::DataDirLock::acquire_for_task(dir.path(), "TASK-A").unwrap();
        let global = crate::RuntimeKernel::open(dir.path());
        assert_eq!(
            store.get_operation("op_task_a").unwrap().state,
            OperationState::Dispatching
        );
        assert!(matches!(global, Err(RsiError::LockUnavailable(_))));
        let catalog = crate::RuntimeKernel::open_catalog(
            dir.path(),
            rsi_providers::ProviderRegistry::with_defaults(),
        )
        .unwrap();
        assert!(catalog.last_recovery.marked_unknown_runs.is_empty());
        assert!(matches!(
            catalog.recover_on_startup(),
            Err(RsiError::PermissionDenied(_))
        ));
        drop(catalog);
        assert!(matches!(
            RecoveryManager::recover_on_startup(&store, &blobs, &leases, &budget),
            Err(RsiError::LockUnavailable(_))
        ));
        let other = crate::RuntimeKernel::open_with_providers_for_task(
            dir.path(),
            rsi_providers::ProviderRegistry::with_defaults(),
            "TASK-B",
        )
        .unwrap();
        assert!(other
            .recover_on_startup()
            .unwrap()
            .marked_unknown_runs
            .is_empty());
        let scheduler = other.scheduler.clone();
        drop(other);
        drop(active);
        assert!(matches!(
            crate::RuntimeKernel::open(dir.path()),
            Err(RsiError::LockUnavailable(_))
        ));
        assert!(matches!(
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(scheduler.tick_for_task(Some("TASK-A"))),
            Err(RsiError::PermissionDenied(_))
        ));
        drop(scheduler);

        // Task B restarts twice while Task A is actively Dispatching/Running.
        for _ in 0..2 {
            let rep = RecoveryManager::recover_on_startup_for_task(
                &store,
                &blobs,
                &leases,
                &budget,
                Some("TASK-B"),
            )
            .unwrap();
            assert!(rep.recovered_dispatching_to_unknown.is_empty());
            assert!(rep.marked_unknown_runs.is_empty());
            assert!(rep.blocked_unknown_work_items.is_empty());
            assert!(rep.resumable_work_items.is_empty());
            assert!(rep.integrity.missing_evidence_blobs.is_empty());
            assert_eq!(
                store.list_evidences_for_task("TASK-A").unwrap()[0].verification,
                rsi_core::VerificationStatus::Verified
            );
        }

        // Verify Task A's WorkItem, Run, Operation, Lease, and Budget reservation are completely untouched.
        let wi_after = store.get_work_item("wi_task_a").unwrap();
        assert_eq!(wi_after.status, WorkItemStatus::InProgress);
        assert_eq!(wi_after.claimed_run_id.as_deref(), Some("run_task_a"));

        let run_after = store.get_run("run_task_a").unwrap();
        assert_eq!(run_after.status, RunStatus::Running);

        let op_after = store.get_operation("op_task_a").unwrap();
        assert_eq!(op_after.state, OperationState::Dispatching);

        let active_leases = store.list_leases().unwrap();
        assert_eq!(active_leases.len(), 1);
        assert_eq!(active_leases[0].id, acquired[0].id);
        assert!(!active_leases[0].released && !active_leases[0].quarantined);

        let snap = budget.snapshot("TASK-A", &budget_spec).unwrap();
        assert_eq!(snap.tokens_reserved, 100);

        // After the holder exits, full recovery must still quarantine uncertain work.
        let recovered = crate::RuntimeKernel::open(dir.path()).unwrap();
        assert_eq!(
            recovered.last_recovery.recovered_dispatching_to_unknown,
            ["op_task_a"]
        );
        assert_eq!(
            store.get_operation("op_task_a").unwrap().state,
            OperationState::Unknown
        );
        assert_eq!(
            store.get_run("run_task_a").unwrap().status,
            RunStatus::Unknown
        );
        assert!(store.list_leases().unwrap()[0].quarantined);
        assert_eq!(
            recovered.last_recovery.integrity.missing_evidence_blobs,
            ["ev_task_a"]
        );
        assert_eq!(
            store.list_evidences_for_task("TASK-A").unwrap()[0].verification,
            rsi_core::VerificationStatus::MissingBlob
        );
    }
}
