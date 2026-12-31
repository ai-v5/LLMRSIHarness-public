pub mod budget;
pub mod controller;
pub mod declarative_pack;
pub mod domain_pack;
pub mod general_rsi;
pub mod git_ops;
pub mod goal_compiler;
pub mod handoff;
pub mod knowledge;
pub mod leases;
pub mod ledger;
pub mod recovery;
pub mod revisions;
mod round_feedback;
pub mod scheduler;
pub mod trusted_plane;
pub mod upgrade;

pub use budget::BudgetManager;
pub use controller::{AutonomousController, AutonomyStepConfig, CycleReport};
pub use declarative_pack::{
    compute_manifest_digest, CompositeDomainPack, CrossEvalReport, DeclarativeDomainPack,
    EvaluatorSelfCheckSpec, ExternalPackFile, PackRegistry,
};
pub use domain_pack::{
    DomainComparisonOutcome, DomainEvalOutcome, DomainPack, OperatorDomainPack,
    SchedulerPolicyConfig, SchedulerPolicyDomainPack, SelfHarnessDomainPack, WorkloadJob,
};
pub use general_rsi::{
    AutonomousTargetLoopConfig, AutonomousTargetLoopReport, AutonomousTargetStepReport,
    CandidateCycleOutcome, CandidateCycleParams, GeneralRsiEngine, InfiniteTargetLoopConfig,
    InfiniteTargetLoopReport, InfiniteWakeTickOutcome, L2StrategyComparisonReport, L2StrategySpec,
    OnboardingTrendReport, UnifiedCandidateDecisionOutcome, UnifiedCandidateDecisionRequest,
};
pub use goal_compiler::{CompileGoalParams, GoalAdmissionGuard, GoalCompiler, PortfolioAllocator};
pub use handoff::CheckpointManager;
pub use knowledge::KnowledgeManager;
pub use leases::LeaseManager;
pub use ledger::{DispatchCrashHook, OperationLedger};
pub use recovery::{RecoveryManager, RecoveryReport};
pub use revisions::RevisionManager;
pub use rsi_evaluation::ReleaseBenchmarkMetrics;
pub use scheduler::{ActiveReleaseHandle, Scheduler, TickReport};
pub use trusted_plane::{AgentCharterManager, AgentToolGateway, SessionWatchdog};
pub use upgrade::{
    CandidateEvalSpec, CandidateEvaluationReport, RollbackReport, ShadowGuard,
    ShadowVerificationReport, UpgradeSupervisor,
};

use chrono::Utc;
use rsi_core::id::{new_agent_id, new_goal_rev_id, new_harness_rev_id, new_work_item_id};
use rsi_core::{
    validate_work_item_dependencies, AcceptanceCriterion, AcceptanceStage, AccessScope, Agent,
    AutonomousPolicy, CapabilityPolicy, DeliveryRecord, DeliveryRequirement, DeliveryStatus,
    Evaluation, EvaluationPolicySpec, EvaluationVerdict, Evidence, ExpectedArtifactSpec,
    GoalRevision, HarnessRevision, ImprovementPolicySpec, IsolationMode, KnowledgePolicy,
    OrganizationSpec, Principal, ResourceBudgetSpec, ResourceRequest, ResourceUsage, RoleSpec,
    RsiError, Task, TaskAutonomousConfig, TaskKind, TaskStatus, WorkItem, WorkItemStatus,
    WorkflowSpec,
};
use rsi_evaluation::{
    AcceptanceEngine, DeliveryVerifier, EvidenceMatrixReport, EvidenceMatrixReporter,
    EvidenceVerifier,
};
use rsi_providers::ProviderRegistry;
use rsi_storage::{BlobStore, DataDirLock, HoldoutVault, SqliteStore};
use std::path::Path;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone)]
pub struct CreateTaskParams {
    pub id: String,
    pub title: String,
    pub kind: TaskKind,
    pub priority: u32,
    pub objective: String,
    pub constraints: Vec<String>,
    pub acceptance_criteria: Vec<AcceptanceCriterion>,
    pub delivery_requirements: Vec<DeliveryRequirement>,
    pub roles: Vec<RoleSpec>,
    pub allowed_providers: Vec<String>,
    pub allow_external_dispatch: bool,
    pub allow_self_modification: bool,
    pub allow_proposals: bool,
    pub resources: ResourceBudgetSpec,
    pub access_scope: AccessScope,
    pub allow_cross_task_read: bool,
    pub allow_export: bool,
    pub authorized_by: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct AddWorkItemParams {
    pub local_id: Option<String>,
    pub task_id: String,
    pub title: String,
    pub description: String,
    pub role_id: String,
    pub assigned_agent_id: Option<String>,
    pub dependencies: Vec<String>,
    pub resource_requests: Vec<ResourceRequest>,
    pub expected_artifacts: Vec<ExpectedArtifactSpec>,
    pub acceptance_criterion_ids: Vec<String>,
    pub estimated_usage: Option<ResourceUsage>,
}

#[derive(Clone)]
pub struct RuntimeKernel {
    _lock: Arc<DataDirLock>,
    pub store: SqliteStore,
    pub blobs: BlobStore,
    pub vault: HoldoutVault,
    pub providers: ProviderRegistry,
    pub leases: LeaseManager,
    pub budget: BudgetManager,
    pub ledger: OperationLedger,
    pub revisions: RevisionManager,
    pub knowledge: KnowledgeManager,
    pub checkpoints: CheckpointManager,
    pub upgrade: UpgradeSupervisor,
    pub scheduler: Scheduler,
    pub active_release: Arc<RwLock<ActiveReleaseHandle>>,
    pub last_recovery: RecoveryReport,
    pub shadow_mode: bool,
}

#[derive(Clone, Copy)]
enum Startup<'a> {
    Global,
    Task(&'a str),
    Catalog,
}

impl RuntimeKernel {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, RsiError> {
        Self::open_with_providers(data_dir, ProviderRegistry::with_defaults())
    }

    pub fn open_with_providers(
        data_dir: impl AsRef<Path>,
        providers: ProviderRegistry,
    ) -> Result<Self, RsiError> {
        Self::open_internal(data_dir.as_ref(), providers, false, Startup::Global)
    }

    /// For catalog administration and inspection only. Does not recover, schedule
    /// or reconcile jobs. Execution must use the global or task-scoped constructor.
    pub fn open_catalog(
        data_dir: impl AsRef<Path>,
        providers: ProviderRegistry,
    ) -> Result<Self, RsiError> {
        Self::open_internal(data_dir.as_ref(), providers, true, Startup::Catalog)
    }

    pub fn open_with_providers_for_task(
        data_dir: impl AsRef<Path>,
        providers: ProviderRegistry,
        task_id: &str,
    ) -> Result<Self, RsiError> {
        Self::open_internal(data_dir.as_ref(), providers, false, Startup::Task(task_id))
    }

    pub fn open_shadow(data_dir: impl AsRef<Path>) -> Result<Self, RsiError> {
        Self::open_internal(
            data_dir.as_ref(),
            ProviderRegistry::with_defaults(),
            true,
            Startup::Global,
        )
    }

    fn open_internal(
        data_dir: &Path,
        providers: ProviderRegistry,
        shadow_mode: bool,
        startup: Startup<'_>,
    ) -> Result<Self, RsiError> {
        let lock = Arc::new(match startup {
            Startup::Task(tid) => DataDirLock::acquire_for_task(data_dir, tid)?,
            Startup::Global => DataDirLock::acquire(data_dir)?,
            Startup::Catalog => DataDirLock::acquire_catalog(data_dir)?,
        });
        let store = SqliteStore::open(data_dir)?;
        let blobs = BlobStore::new(data_dir)?;
        let vault = HoldoutVault::new(data_dir)?;
        let leases = LeaseManager::new(store.clone());
        let budget = BudgetManager::new(store.clone());
        let ledger = OperationLedger::new(store.clone(), blobs.clone());
        let revisions = RevisionManager::new(store.clone());
        let knowledge = KnowledgeManager::new(store.clone());
        let checkpoints = CheckpointManager::new(store.clone());

        let active_release_handle = Arc::new(RwLock::new(ActiveReleaseHandle {
            release_id: String::new(),
            owner_token: String::new(),
        }));
        let upgrade = UpgradeSupervisor::new(
            store.clone(),
            data_dir.to_path_buf(),
            active_release_handle.clone(),
        );
        let active_rel = upgrade.ensure_initial_release()?;
        if let Ok(mut guard) = active_release_handle.write() {
            guard.release_id = active_rel.id.clone();
            guard.owner_token = active_rel.dispatch_owner_token.clone().unwrap_or_default();
        }

        let last_recovery = match startup {
            Startup::Catalog => RecoveryReport::catalog(&store, &blobs)?,
            Startup::Global | Startup::Task(_) => {
                RecoveryManager::recover_locked(&store, &blobs, &leases, &budget, &lock)?
            }
        };

        let scheduler = Scheduler::new(
            store.clone(),
            blobs.clone(),
            leases.clone(),
            budget.clone(),
            ledger.clone(),
            checkpoints.clone(),
            knowledge.clone(),
            providers.clone(),
            active_release_handle.clone(),
            shadow_mode,
        )
        .bind_runtime(lock.clone());

        Ok(Self {
            _lock: lock,
            store,
            blobs,
            vault,
            providers,
            leases,
            budget,
            ledger,
            revisions,
            knowledge,
            checkpoints,
            upgrade,
            scheduler,
            active_release: active_release_handle,
            last_recovery,
            shadow_mode,
        })
    }

    pub fn current_owner_token(&self) -> Result<String, RsiError> {
        self.active_release
            .read()
            .map(|g| g.owner_token.clone())
            .map_err(|e| RsiError::StorageError(format!("active release lock poisoned: {e}")))
    }

    pub fn init_owner_credential(&self, raw_token: &str) -> Result<bool, RsiError> {
        if raw_token.trim().is_empty() {
            return Err(RsiError::InvalidInput(
                "owner credential token must not be empty".to_string(),
            ));
        }
        let digest = rsi_core::id::sha256_hex(raw_token.trim().as_bytes());
        self.store.set_meta_if_absent("owner_auth_sha256", &digest)
    }

    pub fn has_owner_credential(&self) -> Result<bool, RsiError> {
        Ok(self.store.get_meta("owner_auth_sha256")?.is_some())
    }

    pub fn verify_owner_credential(
        &self,
        principal_id: &str,
        raw_token: &str,
    ) -> Result<Principal, RsiError> {
        let Some(expected) = self.store.get_meta("owner_auth_sha256")? else {
            return Err(RsiError::PermissionDenied(
                "no owner credential initialized in runtime store; run init first".to_string(),
            ));
        };
        let actual = rsi_core::id::sha256_hex(raw_token.trim().as_bytes());
        if actual != expected {
            return Err(RsiError::PermissionDenied(
                "invalid owner credential token".to_string(),
            ));
        }
        Ok(Principal::owner(principal_id))
    }

    pub fn recover_on_startup(&self) -> Result<RecoveryReport, RsiError> {
        RecoveryManager::recover_locked(
            &self.store,
            &self.blobs,
            &self.leases,
            &self.budget,
            &self._lock,
        )
    }

    pub fn set_autonomous_policy(
        &self,
        policy: &AutonomousPolicy,
        principal: &Principal,
    ) -> Result<(), RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot set AutonomousPolicy; Owner required",
                principal.id, principal.kind
            )));
        }
        if policy.allow_auto_adopt
            && policy.isolation_mode == IsolationMode::ProcessEnvOnly
            && !policy.allow_unsandboxed_auto_adopt
        {
            return Err(RsiError::PermissionDenied(
                "allow_auto_adopt requires IsolationMode::ExternalSandbox or explicit allow_unsandboxed_auto_adopt".to_string(),
            ));
        }
        if policy.isolation_mode == IsolationMode::ExternalSandbox
            && policy.sandbox_command.is_empty()
        {
            return Err(RsiError::InvalidInput(
                "IsolationMode::ExternalSandbox requires non-empty sandbox_command".to_string(),
            ));
        }
        if policy.require_measurable_gain && policy.min_bench_samples < 3 {
            return Err(RsiError::InvalidInput(
                "min_bench_samples must be at least 3 when require_measurable_gain is enabled"
                    .to_string(),
            ));
        }
        if !policy.min_relative_gain.is_finite() || policy.min_relative_gain < 0.0 {
            return Err(RsiError::InvalidInput(
                "min_relative_gain must be finite and nonnegative".to_string(),
            ));
        }
        if policy.rsi_mode && !policy.require_measurable_gain {
            return Err(RsiError::InvalidInput(
                "rsi_mode requires require_measurable_gain=true"
                    .to_string(),
            ));
        }
        let json = serde_json::to_string(policy)
            .map_err(|e| RsiError::StorageError(format!("serialize AutonomousPolicy: {e}")))?;
        self.store.set_meta("autonomous_policy", &json)
    }

    pub fn get_autonomous_policy(&self) -> Result<Option<AutonomousPolicy>, RsiError> {
        match self.store.get_meta("autonomous_policy")? {
            Some(raw) => {
                let pol: AutonomousPolicy = serde_json::from_str(&raw).map_err(|e| {
                    RsiError::IntegrityViolation(format!("parse AutonomousPolicy: {e}"))
                })?;
                Ok(Some(pol))
            }
            None => Ok(None),
        }
    }

    pub fn set_task_autonomous_config(
        &self,
        cfg: &TaskAutonomousConfig,
        principal: &Principal,
    ) -> Result<(), RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot set TaskAutonomousConfig; Owner required",
                principal.id, principal.kind
            )));
        }
        let _ = self.store.get_task(&cfg.task_id)?;
        if cfg.allow_kernel_upgrade {
            let pol = self.get_autonomous_policy()?.ok_or_else(|| {
                RsiError::PermissionDenied(
                    "allow_kernel_upgrade requires configured global AutonomousPolicy".to_string(),
                )
            })?;
            if !pol.allow_auto_adopt {
                return Err(RsiError::PermissionDenied(
                    "task allow_kernel_upgrade cannot exceed global AutonomousPolicy allow_auto_adopt=false".to_string(),
                ));
            }
        }
        let key = format!("task_autonomy_cfg:{}", cfg.task_id);
        let json = serde_json::to_string(cfg)
            .map_err(|e| RsiError::StorageError(format!("serialize TaskAutonomousConfig: {e}")))?;
        self.store.set_meta(&key, &json)
    }

    pub fn get_task_autonomous_config(
        &self,
        task_id: &str,
    ) -> Result<Option<TaskAutonomousConfig>, RsiError> {
        let key = format!("task_autonomy_cfg:{task_id}");
        match self.store.get_meta(&key)? {
            Some(raw) => {
                let cfg: TaskAutonomousConfig = serde_json::from_str(&raw).map_err(|e| {
                    RsiError::IntegrityViolation(format!("parse TaskAutonomousConfig '{key}': {e}"))
                })?;
                Ok(Some(cfg))
            }
            None => Ok(None),
        }
    }

    pub fn bind_work_item_operation_intent(
        &self,
        work_item_id: &str,
        intent_id: impl Into<String>,
    ) -> Result<WorkItem, RsiError> {
        let mut wi = self.store.get_work_item(work_item_id)?;
        let expected_ver = wi.version;
        wi.version += 1;
        wi.operation_intent_id = Some(intent_id.into());
        wi.updated_at = Utc::now();
        if !self.store.conditional_update_work_item(
            &wi,
            expected_ver,
            None,
            "BoundOperationIntent",
        )? {
            return Err(RsiError::RevisionMismatch(format!(
                "concurrent modification while binding operation_intent_id on '{}'",
                wi.id
            )));
        }
        Ok(wi)
    }

    pub fn bind_work_item_workspace_dir(
        &self,
        work_item_id: &str,
        workspace_dir: impl Into<String>,
    ) -> Result<WorkItem, RsiError> {
        let mut wi = self.store.get_work_item(work_item_id)?;
        let expected_ver = wi.version;
        wi.version += 1;
        wi.workspace_dir = Some(workspace_dir.into());
        wi.updated_at = Utc::now();
        if !self
            .store
            .conditional_update_work_item(&wi, expected_ver, None, "BoundWorkspaceDir")?
        {
            return Err(RsiError::RevisionMismatch(format!(
                "concurrent modification while binding workspace_dir on '{}'",
                wi.id
            )));
        }
        Ok(wi)
    }

    pub fn create_task(&self, params: CreateTaskParams) -> Result<Task, RsiError> {
        let now = Utc::now();
        let goal_id = new_goal_rev_id();
        let harness_id = new_harness_rev_id();

        let goal = GoalRevision {
            id: goal_id.clone(),
            task_id: params.id.clone(),
            version: 1,
            parent_rev_id: None,
            objective: params.objective,
            constraints: params.constraints,
            acceptance_criteria: params.acceptance_criteria,
            delivery_requirements: params.delivery_requirements,
            authorized_by: params.authorized_by.clone(),
            reason: params.reason.clone(),
            created_at: now,
        };

        let harness = HarnessRevision {
            id: harness_id.clone(),
            task_id: params.id.clone(),
            version: 1,
            parent_rev_id: None,
            organization: OrganizationSpec {
                roles: params.roles,
                handoff_rules: vec!["authoritative_state_from_sqlite".to_string()],
            },
            workflow: WorkflowSpec {
                allow_parallel_independent: true,
                require_review_before_accept: true,
                max_iterations: 16,
            },
            capabilities: CapabilityPolicy {
                allowed_providers: params.allowed_providers,
                allowed_tools: vec![],
                allow_external_dispatch: params.allow_external_dispatch,
                allow_self_modification: params.allow_self_modification,
            },
            resources: params.resources,
            knowledge: KnowledgePolicy {
                default_scope: params.access_scope.clone(),
                allow_cross_task_read: params.allow_cross_task_read,
                allow_export: params.allow_export,
            },
            evaluation: EvaluationPolicySpec {
                policy_rev_id: "epol_v1".to_string(),
                evaluator_id: "independent_acceptance_engine".to_string(),
                protected_independent_acceptance: true,
                require_cross_eval_on_policy_change: true,
            },
            improvement: ImprovementPolicySpec {
                allow_proposals: params.allow_proposals,
                require_controlled_switch: true,
                allow_auto_low_risk: false,
            },
            authorized_by: params.authorized_by,
            reason: params.reason,
            created_at: now,
        };

        let task = Task {
            id: params.id,
            title: params.title,
            kind: params.kind,
            status: TaskStatus::Active,
            priority: params.priority,
            waiting_reason: None,
            unblock_condition: None,
            current_goal_rev_id: goal_id,
            current_harness_rev_id: harness_id,
            access_scope: params.access_scope,
            created_at: now,
            updated_at: now,
        };

        self.store
            .create_task_with_revisions(&task, &goal, &harness)?;
        Ok(task)
    }

    pub fn set_task_waiting(
        &self,
        task_id: &str,
        reason: impl Into<String>,
        unblock_condition: impl Into<String>,
    ) -> Result<Task, RsiError> {
        let mut task = self.store.get_task(task_id)?;
        task.status = TaskStatus::Waiting;
        task.waiting_reason = Some(reason.into());
        task.unblock_condition = Some(unblock_condition.into());
        task.updated_at = Utc::now();
        self.store.upsert_task(&task, "SetWaiting")?;
        Ok(task)
    }

    pub fn register_agent(
        &self,
        id: Option<String>,
        name: impl Into<String>,
        provider_id: impl Into<String>,
        roles: Vec<String>,
    ) -> Result<Agent, RsiError> {
        let agent = Agent {
            id: id.unwrap_or_else(new_agent_id),
            name: name.into(),
            provider_id: provider_id.into(),
            roles,
            active: true,
            created_at: Utc::now(),
        };
        self.store.upsert_agent(&agent, "Registered")?;
        Ok(agent)
    }

    pub fn add_work_item(&self, params: AddWorkItemParams) -> Result<WorkItem, RsiError> {
        self.add_work_item_with_rules(params, None)
    }

    fn add_work_item_with_rules(
        &self,
        params: AddWorkItemParams,
        workspace_rules: Option<(String, std::ops::Range<usize>)>,
    ) -> Result<WorkItem, RsiError> {
        let (workspace_dir, working_rules_range) = workspace_rules.unzip();
        let task = self.store.get_task(&params.task_id)?;
        let existing = self.store.list_work_items_for_task(&task.id)?;
        let wi_id = new_work_item_id();
        let local_id = params.local_id.unwrap_or_else(|| wi_id.clone());

        let mut resolved_deps = Vec::with_capacity(params.dependencies.len());
        for dep_ref in &params.dependencies {
            if let Some(found) = existing
                .iter()
                .find(|w| w.id == *dep_ref || w.local_id == *dep_ref)
            {
                resolved_deps.push(found.id.clone());
            } else {
                return Err(RsiError::NotFound {
                    entity: "WorkItem dependency",
                    id: dep_ref.clone(),
                });
            }
        }

        validate_work_item_dependencies(&existing, &wi_id, &resolved_deps)?;

        let status = if resolved_deps.is_empty() {
            WorkItemStatus::Ready
        } else {
            WorkItemStatus::Planned
        };
        let requires_delivery = params
            .expected_artifacts
            .iter()
            .any(|a| a.delivery_target.is_some());
        let now = Utc::now();

        let item = WorkItem {
            id: wi_id,
            local_id,
            task_id: task.id,
            goal_rev_id: task.current_goal_rev_id,
            harness_rev_id: task.current_harness_rev_id,
            version: 1,
            title: params.title,
            description: params.description,
            working_rules_range,
            role_id: params.role_id,
            assigned_agent_id: params.assigned_agent_id,
            claimed_run_id: None,
            parent_work_item_id: None,
            operation_intent_id: None,
            workspace_dir,
            status,
            acceptance_stage: AcceptanceStage::PendingArtifact,
            delivery_status: if requires_delivery {
                DeliveryStatus::Pending
            } else {
                DeliveryStatus::NotRequired
            },
            delivered_location: None,
            delivered_version: None,
            deliveries: vec![],
            dependencies: resolved_deps,
            resource_requests: params.resource_requests,
            expected_artifacts: params.expected_artifacts,
            acceptance_criterion_ids: params.acceptance_criterion_ids,
            estimated_usage: params.estimated_usage.unwrap_or_default(),
            blocked_reason: None,
            created_at: now,
            updated_at: now,
        };
        self.store.insert_work_item(&item)?;
        Ok(item)
    }

    pub fn verify_evidence(
        &self,
        evidence_id: &str,
        criterion_id: Option<&str>,
        reviewer: &Principal,
        verifier: &dyn EvidenceVerifier,
    ) -> Result<Evidence, RsiError> {
        let mut ev = self
            .store
            .list_all_evidences()?
            .into_iter()
            .find(|e| e.id == evidence_id)
            .ok_or_else(|| RsiError::NotFound {
                entity: "Evidence",
                id: evidence_id.to_string(),
            })?;
        let wi = self.store.get_work_item(&ev.work_item_id)?;
        if wi.assigned_agent_id.as_deref() == Some(reviewer.id.as_str()) {
            return Err(RsiError::PermissionDenied(format!(
                "reviewer '{}' cannot independently verify their own work item '{}'",
                reviewer.id, wi.id
            )));
        }

        if let Some(cid) = criterion_id {
            ev.criterion_id = Some(cid.to_string());
        }
        let artifact = match &ev.artifact_id {
            Some(aid) => self
                .store
                .list_artifacts_for_work_item(&ev.work_item_id)?
                .into_iter()
                .find(|a| &a.id == aid),
            None => None,
        };
        ev.verification = verifier.verify_evidence(&ev, artifact.as_ref(), &self.blobs)?;
        self.store.update_evidence(&ev, "IndependentlyVerified")?;
        Ok(ev)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_delivery(
        &self,
        work_item_id: &str,
        target_location: &str,
        expected_version: &str,
        expected_sha256: &str,
        reviewer: &Principal,
        verifier: &dyn DeliveryVerifier,
    ) -> Result<WorkItem, RsiError> {
        let mut wi = self.store.get_work_item(work_item_id)?;
        if wi.assigned_agent_id.as_deref() == Some(reviewer.id.as_str()) {
            return Err(RsiError::PermissionDenied(format!(
                "reviewer '{}' cannot confirm delivery for own work item '{}'",
                reviewer.id, wi.id
            )));
        }
        let ok = verifier.verify_delivery(target_location, expected_version, expected_sha256)?;
        let expected_ver = wi.version;
        wi.version += 1;
        wi.updated_at = Utc::now();

        let matched = wi
            .deliveries
            .iter_mut()
            .find(|d| d.target_location == target_location && d.version == expected_version);
        match matched {
            Some(rec) => {
                rec.status = if ok {
                    DeliveryStatus::Confirmed
                } else {
                    DeliveryStatus::Failed
                };
                rec.sha256 = Some(expected_sha256.to_string());
                rec.verified_by = Some(reviewer.id.clone());
                rec.updated_at = Utc::now();
            }
            None => {
                let kind = wi
                    .expected_artifacts
                    .iter()
                    .find(|a| a.delivery_target.as_deref() == Some(target_location))
                    .map(|a| a.kind)
                    .unwrap_or(rsi_core::ArtifactKind::Report);
                wi.deliveries.push(DeliveryRecord {
                    requirement_id: None,
                    artifact_id: None,
                    artifact_kind: kind,
                    target_location: target_location.to_string(),
                    version: expected_version.to_string(),
                    sha256: Some(expected_sha256.to_string()),
                    status: if ok {
                        DeliveryStatus::Confirmed
                    } else {
                        DeliveryStatus::Failed
                    },
                    receipt_ref: None,
                    verified_by: Some(reviewer.id.clone()),
                    updated_at: Utc::now(),
                });
            }
        }

        if ok {
            wi.delivery_status = DeliveryStatus::Confirmed;
            wi.delivered_location = Some(target_location.to_string());
            wi.delivered_version = Some(expected_version.to_string());
        } else {
            wi.delivery_status = DeliveryStatus::Failed;
        }

        let updated = self.store.conditional_update_work_item(
            &wi,
            expected_ver,
            None,
            if ok {
                "DeliveryVerifiedConfirmed"
            } else {
                "DeliveryVerificationFailed"
            },
        )?;
        if !updated {
            return Err(RsiError::RevisionMismatch(format!(
                "work item '{}' modified concurrently during verify_delivery",
                wi.id
            )));
        }
        Ok(wi)
    }

    pub fn evaluate_work_item(
        &self,
        work_item_id: &str,
        reviewer: &Principal,
    ) -> Result<(WorkItem, Evaluation), RsiError> {
        let mut wi = self.store.get_work_item(work_item_id)?;
        let task = self.store.get_task(&wi.task_id)?;
        let goal = self.store.get_goal_revision(&task.current_goal_rev_id)?;
        let harness = self
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;
        let arts = self.store.list_artifacts_for_work_item(&wi.id)?;
        let evs = self.store.list_evidences_for_work_item(&wi.id)?;
        let latest_run = self
            .store
            .list_runs_for_task(&task.id)?
            .into_iter()
            .filter(|r| r.work_item_id == wi.id)
            .max_by_key(|r| r.started_at);
        let latest_run_status = latest_run.as_ref().map(|r| r.status);

        let outcome = AcceptanceEngine::evaluate_work_item(
            &wi,
            &goal,
            &harness,
            &reviewer.id,
            wi.assigned_agent_id.as_deref(),
            latest_run_status,
            &arts,
            &evs,
            &self.blobs,
        );
        self.store.insert_evaluation(&outcome.evaluation)?;

        let expected_ver = wi.version;
        wi.version += 1;
        wi.acceptance_stage = outcome.stage;
        wi.updated_at = Utc::now();
        if outcome.evaluation.verdict == EvaluationVerdict::Accepted {
            wi.status = WorkItemStatus::Accepted;
            wi.blocked_reason = None;
            let updated =
                self.store
                    .conditional_update_work_item(&wi, expected_ver, None, "Accepted")?;
            if !updated {
                return Err(RsiError::RevisionMismatch(format!(
                    "work item '{}' modified concurrently during acceptance",
                    wi.id
                )));
            }
        } else {
            wi.status = WorkItemStatus::Rejected;
            wi.blocked_reason = Some(outcome.evaluation.rationale.clone());
            let updated =
                self.store
                    .conditional_update_work_item(&wi, expected_ver, None, "Rejected")?;
            if !updated {
                return Err(RsiError::RevisionMismatch(format!(
                    "work item '{}' modified concurrently during rejection",
                    wi.id
                )));
            }
        }

        Ok((wi, outcome.evaluation))
    }

    pub fn unblock_work_item(
        &self,
        work_item_id: &str,
        principal: &Principal,
        reason: &str,
    ) -> Result<WorkItem, RsiError> {
        let mut wi = self.store.get_work_item(work_item_id)?;
        if !matches!(
            wi.status,
            WorkItemStatus::Blocked | WorkItemStatus::Paused | WorkItemStatus::Rejected
        ) {
            return Err(RsiError::InvalidStateTransition {
                entity: "WorkItem",
                id: wi.id,
                from: format!("{:?}", wi.status),
                to: "Ready".to_string(),
            });
        }

        let has_unknown_run = self
            .store
            .list_runs_for_task(&wi.task_id)?
            .into_iter()
            .any(|r| r.work_item_id == wi.id && r.status == rsi_core::RunStatus::Unknown);
        let unresolved_op = self
            .store
            .list_operations(Some(&wi.task_id))?
            .into_iter()
            .find(|op| {
                op.work_item_id.as_deref() == Some(wi.id.as_str())
                    && matches!(
                        op.state,
                        rsi_core::OperationState::Unknown
                            | rsi_core::OperationState::Unresolved
                            | rsi_core::OperationState::Dispatching
                    )
            });

        if (has_unknown_run || unresolved_op.is_some()) && !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "work item '{}' has Unknown run/operation and requires Owner to unblock",
                wi.id
            )));
        }

        if let Some(op) = unresolved_op {
            if op.one_shot_strict {
                return Err(RsiError::OneShotResendBlocked {
                    op_id: op.id,
                    idempotency_key: op.idempotency_key,
                    reason: format!(
                        "work item '{}' still has unresolved one-shot operation in state {:?}; resolve the operation in the ledger or create a rework WorkItem via work rework",
                        wi.id, op.state
                    ),
                });
            }
        }

        let expected_ver = wi.version;
        wi.version += 1;
        wi.status = if wi.dependencies.is_empty() {
            WorkItemStatus::Ready
        } else {
            WorkItemStatus::Planned
        };
        wi.blocked_reason = Some(format!("Unblocked by {}: {reason}", principal.id));
        wi.updated_at = Utc::now();
        let updated =
            self.store
                .conditional_update_work_item(&wi, expected_ver, None, "Unblocked")?;
        if !updated {
            return Err(RsiError::RevisionMismatch(format!(
                "work item '{}' modified concurrently during unblock",
                wi.id
            )));
        }
        Ok(wi)
    }

    pub fn rework_chain_len(&self, work_item_id: &str) -> Result<u32, RsiError> {
        let mut depth = 0u32;
        let mut current = self.store.get_work_item(work_item_id)?;
        while let Some(ref pid) = current.parent_work_item_id {
            depth = depth.saturating_add(1);
            if depth > 64 {
                break;
            }
            current = self.store.get_work_item(pid)?;
        }
        Ok(depth)
    }

    pub fn create_rework_work_item(
        &self,
        rejected_work_item_id: &str,
        principal: &Principal,
        new_local_id: impl Into<String>,
        new_description: impl Into<String>,
    ) -> Result<WorkItem, RsiError> {
        let prev = self.store.get_work_item(rejected_work_item_id)?;
        if !matches!(
            prev.status,
            WorkItemStatus::Rejected | WorkItemStatus::Blocked
        ) {
            return Err(RsiError::InvalidStateTransition {
                entity: "WorkItem",
                id: prev.id,
                from: format!("{:?}", prev.status),
                to: "Rework".to_string(),
            });
        }
        let has_unresolved_op = self
            .store
            .list_operations(Some(&prev.task_id))?
            .into_iter()
            .any(|op| {
                op.work_item_id.as_deref() == Some(prev.id.as_str())
                    && op.one_shot_strict
                    && matches!(
                        op.state,
                        rsi_core::OperationState::Dispatching
                            | rsi_core::OperationState::Acknowledged
                            | rsi_core::OperationState::Running
                            | rsi_core::OperationState::Unknown
                            | rsi_core::OperationState::Unresolved
                    )
            });
        let inherited_intent = if prev.operation_intent_id.is_some() {
            prev.operation_intent_id.clone()
        } else if has_unresolved_op {
            Some(format!("work_submit:{}", prev.id))
        } else {
            None
        };
        let task = self.store.get_task(&prev.task_id)?;
        let wi_id = new_work_item_id();
        let now = Utc::now();
        let rework = WorkItem {
            id: wi_id,
            local_id: new_local_id.into(),
            task_id: task.id,
            goal_rev_id: task.current_goal_rev_id,
            harness_rev_id: task.current_harness_rev_id,
            version: 1,
            title: format!("Rework: {}", prev.title),
            description: format!(
                "{} (rework requested by {} from '{}')",
                new_description.into(),
                principal.id,
                prev.local_id
            ),
            working_rules_range: None,
            role_id: prev.role_id,
            assigned_agent_id: None,
            claimed_run_id: None,
            parent_work_item_id: Some(prev.id),
            operation_intent_id: inherited_intent,
            workspace_dir: prev.workspace_dir,
            status: if prev.dependencies.is_empty() {
                WorkItemStatus::Ready
            } else {
                WorkItemStatus::Planned
            },
            acceptance_stage: AcceptanceStage::PendingArtifact,
            delivery_status: prev.delivery_status,
            delivered_location: None,
            delivered_version: None,
            deliveries: vec![],
            dependencies: prev.dependencies,
            resource_requests: prev.resource_requests,
            expected_artifacts: prev.expected_artifacts,
            acceptance_criterion_ids: prev.acceptance_criterion_ids,
            estimated_usage: prev.estimated_usage,
            blocked_reason: None,
            created_at: now,
            updated_at: now,
        };
        self.store.insert_work_item(&rework)?;
        Ok(rework)
    }

    pub fn complete_oneshot_task(&self, task_id: &str) -> Result<Task, RsiError> {
        let mut task = self.store.get_task(task_id)?;
        let goal = self.store.get_goal_revision(&task.current_goal_rev_id)?;
        let harness = self
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;
        let work_items = self.store.list_work_items_for_task(task_id)?;
        let evals = self.store.list_evaluations_for_task(task_id)?;
        let arts = self.store.list_all_artifacts()?;
        let evs = self.store.list_evidences_for_task(task_id)?;

        AcceptanceEngine::check_oneshot_task_completion(
            &task,
            &goal,
            &harness,
            &work_items,
            &evals,
            &arts,
            &evs,
            &self.blobs,
        )?;
        task.status = TaskStatus::Completed;
        task.updated_at = Utc::now();
        self.store.upsert_task(&task, "Completed")?;
        Ok(task)
    }

    pub fn evidence_matrix(&self, task_id: &str) -> Result<EvidenceMatrixReport, RsiError> {
        let _ = self.store.get_task(task_id)?;
        let evs = self.store.list_evidences_for_task(task_id)?;
        Ok(EvidenceMatrixReporter::build(task_id, &evs))
    }
}
