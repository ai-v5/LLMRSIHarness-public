use crate::access::AccessScope;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Distinguishes ongoing tasks (such as TASK-000) from bounded one-shot tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskKind {
    LongRunning,
    OneShot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskStatus {
    Draft,
    Active,
    Waiting,
    Paused,
    Completed,
    Cancelled,
    Archived,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    pub title: String,
    pub kind: TaskKind,
    pub status: TaskStatus,
    pub priority: u32,
    pub waiting_reason: Option<String>,
    pub unblock_condition: Option<String>,
    pub current_goal_rev_id: String,
    pub current_harness_rev_id: String,
    pub access_scope: AccessScope,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Evidence origin classification; Simulated MUST NOT be conflated with Observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EvidenceOrigin {
    Estimated,
    Simulated,
    Observed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub enum CriterionVerificationKind {
    #[default]
    CommandExitCode,
    QuantitativeMetric {
        metric_name: String,
        unit: String,
        lower_is_better: bool,
        threshold: f64,
    },
    ExternalManifest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptanceCriterion {
    pub id: String,
    pub description: String,
    pub min_evidence_origin: EvidenceOrigin,
    pub requires_verified: bool,
    pub requires_independent_review: bool,
    #[serde(default)]
    pub verification_kind: CriterionVerificationKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryRequirement {
    pub id: String,
    pub target_location: String,
    pub required_artifact_kind: ArtifactKind,
    pub required: bool,
}

/// Immutable versioned goal specification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalRevision {
    pub id: String,
    pub task_id: String,
    pub version: u32,
    pub parent_rev_id: Option<String>,
    pub objective: String,
    pub constraints: Vec<String>,
    pub acceptance_criteria: Vec<AcceptanceCriterion>,
    pub delivery_requirements: Vec<DeliveryRequirement>,
    pub authorized_by: String,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleSpec {
    pub role_id: String,
    pub responsibilities: Vec<String>,
    pub allowed_actions: Vec<String>,
    pub independent_reviewer: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrganizationSpec {
    pub roles: Vec<RoleSpec>,
    pub handoff_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowSpec {
    pub allow_parallel_independent: bool,
    pub require_review_before_accept: bool,
    pub max_iterations: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityPolicy {
    pub allowed_providers: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub allow_external_dispatch: bool,
    pub allow_self_modification: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceBudgetSpec {
    pub max_tokens: Option<u64>,
    pub max_cost_usd_micros: Option<u64>,
    pub max_wall_ms: Option<u64>,
    pub max_gpu_ms: Option<u64>,
    pub max_external_requests: Option<u64>,
    pub max_concurrency: u32,
    #[serde(default)]
    pub block_on_unknown_usage: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgePolicy {
    pub default_scope: AccessScope,
    pub allow_cross_task_read: bool,
    pub allow_export: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationPolicySpec {
    pub policy_rev_id: String,
    pub evaluator_id: String,
    pub protected_independent_acceptance: bool,
    pub require_cross_eval_on_policy_change: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImprovementPolicySpec {
    pub allow_proposals: bool,
    pub require_controlled_switch: bool,
    pub allow_auto_low_risk: bool,
}

/// Immutable versioned Harness spanning all 7 mutable dimensions from Section 3.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessRevision {
    pub id: String,
    pub task_id: String,
    pub version: u32,
    pub parent_rev_id: Option<String>,
    pub organization: OrganizationSpec,
    pub workflow: WorkflowSpec,
    pub capabilities: CapabilityPolicy,
    pub resources: ResourceBudgetSpec,
    pub knowledge: KnowledgePolicy,
    pub evaluation: EvaluationPolicySpec,
    pub improvement: ImprovementPolicySpec,
    pub authorized_by: String,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkItemStatus {
    Planned,
    Ready,
    InProgress,
    Blocked,
    Paused,
    InReview,
    Accepted,
    Rejected,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AcceptanceStage {
    PendingArtifact,
    PendingEvidence,
    PendingEvaluation,
    Accepted,
    Rejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryStatus {
    NotRequired,
    Pending,
    DispatchedPendingConfirm,
    Confirmed,
    Failed,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseMode {
    SharedRead,
    ExclusiveWrite,
    Capacity(u64),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceRequest {
    pub resource_id: String,
    pub scope: String,
    pub mode: LeaseMode,
    pub ttl_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpectedArtifactSpec {
    pub name: String,
    pub kind: ArtifactKind,
    pub required_version: String,
    pub delivery_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryRecord {
    pub requirement_id: Option<String>,
    pub artifact_id: Option<String>,
    pub artifact_kind: ArtifactKind,
    pub target_location: String,
    pub version: String,
    pub sha256: Option<String>,
    pub status: DeliveryStatus,
    pub receipt_ref: Option<ReceiptRef>,
    pub verified_by: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkItem {
    pub id: String,
    pub local_id: String,
    pub task_id: String,
    pub goal_rev_id: String,
    pub harness_rev_id: String,
    pub version: u64,
    pub title: String,
    pub description: String,
    /// Byte range of the task rules in the original description, set by the
    /// target loop. Never infer these boundaries from model-authored prose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_rules_range: Option<std::ops::Range<usize>>,
    pub role_id: String,
    pub assigned_agent_id: Option<String>,
    pub claimed_run_id: Option<String>,
    pub parent_work_item_id: Option<String>,
    #[serde(default)]
    pub operation_intent_id: Option<String>,
    #[serde(default)]
    pub workspace_dir: Option<String>,
    pub status: WorkItemStatus,
    pub acceptance_stage: AcceptanceStage,
    pub delivery_status: DeliveryStatus,
    pub delivered_location: Option<String>,
    pub delivered_version: Option<String>,
    pub deliveries: Vec<DeliveryRecord>,
    pub dependencies: Vec<String>,
    pub resource_requests: Vec<ResourceRequest>,
    pub expected_artifacts: Vec<ExpectedArtifactSpec>,
    pub acceptance_criterion_ids: Vec<String>,
    pub estimated_usage: ResourceUsage,
    pub blocked_reason: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Agent {
    pub id: String,
    pub name: String,
    pub provider_id: String,
    pub roles: Vec<String>,
    pub active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionStatus {
    Active,
    Suspended,
    Terminated,
    Lost,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub task_id: String,
    pub agent_id: String,
    pub provider_id: String,
    pub remote_session_id: Option<String>,
    pub status: SessionStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunStatus {
    Queued,
    Reserved,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Unknown,
}

/// Distinguishes measured usage from unmeasured/unavailable telemetry.
/// Unknown MUST NEVER be silently treated as zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetricValue {
    Measured(u64),
    Unknown,
}

impl MetricValue {
    pub fn is_unknown(&self) -> bool {
        matches!(self, MetricValue::Unknown)
    }

    pub fn measured_or_none(&self) -> Option<u64> {
        match self {
            MetricValue::Measured(v) => Some(*v),
            MetricValue::Unknown => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceUsage {
    pub tokens: MetricValue,
    pub cost_usd_micros: MetricValue,
    pub wall_ms: MetricValue,
    pub gpu_ms: MetricValue,
    pub external_requests: MetricValue,
}

impl Default for ResourceUsage {
    fn default() -> Self {
        Self {
            tokens: MetricValue::Unknown,
            cost_usd_micros: MetricValue::Unknown,
            wall_ms: MetricValue::Unknown,
            gpu_ms: MetricValue::Unknown,
            external_requests: MetricValue::Unknown,
        }
    }
}

impl ResourceUsage {
    pub fn has_unknown(&self) -> bool {
        self.tokens.is_unknown()
            || self.cost_usd_micros.is_unknown()
            || self.wall_ms.is_unknown()
            || self.gpu_ms.is_unknown()
            || self.external_requests.is_unknown()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentSnapshot {
    pub os: String,
    pub runtime_release_id: String,
    pub provider_id: String,
    pub provider_version: Option<String>,
    pub model_version: Option<String>,
    pub workspace_ref: Option<String>,
    pub extra: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Run {
    pub id: String,
    pub task_id: String,
    pub work_item_id: String,
    pub goal_rev_id: String,
    pub harness_rev_id: String,
    pub eval_policy_rev_id: String,
    pub agent_id: String,
    pub session_id: String,
    pub provider_id: String,
    pub status: RunStatus,
    pub input_digest: String,
    pub environment: EnvironmentSnapshot,
    pub usage: ResourceUsage,
    pub claimed_outcome: Option<String>,
    pub remote_run_id: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub cancel_requested_at: Option<DateTime<Utc>>,
    pub cancel_confirmed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationState {
    Prepared,
    Dispatching,
    Acknowledged,
    Running,
    Confirmed,
    ConfirmedFailed,
    Unknown,
    Unresolved,
}

impl OperationState {
    pub fn blocks_resend(&self) -> bool {
        !matches!(self, OperationState::Prepared)
    }
}

/// Safe reference to a raw receipt stored in restricted runtime storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptRef {
    pub receipt_id: String,
    pub rel_path: String,
    pub sha256: String,
    pub access_scope: AccessScope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Operation {
    pub id: String,
    pub task_id: String,
    pub goal_rev_id: String,
    pub work_item_id: Option<String>,
    pub run_id: Option<String>,
    pub kind: String,
    pub target: String,
    pub authorization_id: String,
    pub idempotency_key: String,
    pub input_digest: String,
    pub authorization_scope: String,
    pub one_shot_strict: bool,
    pub state: OperationState,
    pub dispatch_attempts: u32,
    pub provider_id: String,
    pub remote_op_id: Option<String>,
    pub receipt_ref: Option<ReceiptRef>,
    pub impact_scope: Option<String>,
    pub error_note: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactKind {
    Commit,
    Report,
    RawResult,
    Binary,
    Patch,
    Config,
    Log,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub id: String,
    pub task_id: String,
    pub work_item_id: String,
    pub run_id: String,
    pub goal_rev_id: String,
    pub name: String,
    pub kind: ArtifactKind,
    pub version: String,
    pub blob_rel_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub access_scope: AccessScope,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationStatus {
    Unverified,
    Verified,
    Refuted,
    MissingBlob,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionOutcome {
    Passed,
    Failed,
    NotRun,
    TimedOut,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub task_id: String,
    pub work_item_id: String,
    pub goal_rev_id: String,
    pub criterion_id: Option<String>,
    pub run_id: Option<String>,
    pub artifact_id: Option<String>,
    pub tested_artifact_version: Option<String>,
    pub origin: EvidenceOrigin,
    pub outcome: ExecutionOutcome,
    pub verification: VerificationStatus,
    pub summary: String,
    pub input_digest: String,
    pub environment: EnvironmentSnapshot,
    pub blob_rel_path: Option<String>,
    pub sha256: Option<String>,
    pub receipt_ref: Option<ReceiptRef>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvaluationVerdict {
    Accepted,
    Rejected,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvaluationKind {
    WorkItemAcceptance,
    ReleaseComparison {
        baseline_release_id: String,
        candidate_release_id: String,
        benchmark_suite: String,
        regressions_detected: bool,
    },
    TargetComparison {
        domain_pack_id: String,
        baseline_version_id: String,
        candidate_version_id: String,
        metric_name: String,
        benchmark_suite: String,
        regressions_detected: bool,
        gain_confirmed: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evaluation {
    pub id: String,
    pub task_id: String,
    pub work_item_id: String,
    pub goal_rev_id: String,
    pub eval_policy_rev_id: String,
    pub evaluator_id: String,
    pub producer_agent_id: Option<String>,
    pub kind: EvaluationKind,
    pub artifact_ids: Vec<String>,
    pub evidence_ids: Vec<String>,
    pub verdict: EvaluationVerdict,
    pub coverage_scope: String,
    pub limitations: Vec<String>,
    pub rationale: String,
    pub reused_from_eval_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KnowledgeCategory {
    WorkingMemory,
    Experience,
    Fact,
    Method,
    ExecutableCapability,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeEntry {
    pub id: String,
    pub title: String,
    pub category: KnowledgeCategory,
    pub content: String,
    pub source_task_id: String,
    pub source_agent_id: String,
    pub evidence_ids: Vec<String>,
    pub applicability: String,
    pub verification: VerificationStatus,
    pub confidence_bps: u16,
    pub version: u32,
    pub expires_at: Option<DateTime<Utc>>,
    pub access_scope: AccessScope,
    pub superseded_by: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub id: String,
    pub task_id: String,
    pub goal_rev_id: String,
    pub harness_rev_id: String,
    pub decisions: Vec<String>,
    pub next_steps: Vec<String>,
    pub open_blockers: Vec<String>,
    pub llm_background_summary: Option<String>,
    pub access_scope: AccessScope,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImprovementLevel {
    L1Solution,
    L2Harness,
    L3CrossTask,
    L4Kernel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposalStatus {
    Draft,
    ShadowVerified,
    Adopted,
    Rejected,
    RolledBack,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeProposal {
    pub id: String,
    pub task_id: String,
    pub level: ImprovementLevel,
    pub target: String,
    pub hypothesis: String,
    pub expected_benefit: String,
    pub cost_estimate: String,
    pub verification_plan: String,
    pub activation_plan: String,
    pub rollback_plan: String,
    pub candidate_release_id: Option<String>,
    pub status: ProposalStatus,
    pub decision_reason: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseState {
    Stable,
    Candidate,
    ShadowVerified,
    Active,
    Rejected,
    RolledBack,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeRelease {
    pub id: String,
    pub version_label: String,
    pub state: ReleaseState,
    pub parent_release_id: Option<String>,
    pub proposal_id: Option<String>,
    pub artifact_ref: Option<String>,
    pub binary_sha256: Option<String>,
    #[serde(default)]
    pub commit_sha: Option<String>,
    #[serde(default)]
    pub git_branch: Option<String>,
    pub dispatch_owner_token: Option<String>,
    pub snapshot_event_seq: i64,
    pub comparison_eval_id: Option<String>,
    pub decision_reason: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevisionDisposition {
    Continue,
    MigrateAtCheckpoint,
    Pause,
    Cancel,
    Replan,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevisionImpactReport {
    pub task_id: String,
    pub new_goal_rev_id: Option<String>,
    pub new_harness_rev_id: Option<String>,
    pub affected_work_items: Vec<String>,
    pub invalidated_evaluations: Vec<String>,
    pub unresolved_operations: Vec<String>,
    pub remaining_budget: BudgetSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetSnapshot {
    pub task_id: String,
    pub tokens_used: u64,
    pub tokens_reserved: u64,
    pub tokens_limit: Option<u64>,
    pub cost_usd_micros_used: u64,
    pub cost_usd_micros_reserved: u64,
    pub cost_usd_micros_limit: Option<u64>,
    pub wall_ms_used: u64,
    pub wall_ms_reserved: u64,
    pub wall_ms_limit: Option<u64>,
    pub gpu_ms_used: u64,
    pub gpu_ms_reserved: u64,
    pub gpu_ms_limit: Option<u64>,
    pub external_requests_used: u64,
    pub external_requests_reserved: u64,
    pub external_requests_limit: Option<u64>,
    pub has_unknown_usage: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseRecord {
    pub id: String,
    pub resource_id: String,
    pub scope: String,
    pub mode: LeaseMode,
    pub holder_id: String,
    pub task_id: String,
    pub expires_at: DateTime<Utc>,
    pub released: bool,
    pub quarantined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRecord {
    pub seq: i64,
    pub entity_type: String,
    pub entity_id: String,
    pub event_type: String,
    pub payload_json: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IsolationMode {
    #[default]
    ProcessEnvOnly,
    ExternalSandbox,
}

fn default_min_bench_samples() -> u32 {
    10
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum HandoffStage {
    #[default]
    PendingStartup,
    PendingFirstWork,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingHandoff {
    pub handoff_id: String,
    pub from_release_id: String,
    pub from_commit_sha: Option<String>,
    pub to_release_id: String,
    pub to_binary_sha256: Option<String>,
    pub to_commit_sha: Option<String>,
    pub to_branch: Option<String>,
    pub target_generation: u32,
    #[serde(default)]
    pub from_generation: u32,
    #[serde(default)]
    pub stage: HandoffStage,
    #[serde(default)]
    pub confirm_token: String,
    #[serde(default)]
    pub first_work_evidence_id: Option<String>,
    #[serde(default)]
    pub first_work_verified: bool,
    pub proposal_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutonomousPolicy {
    pub allow_auto_adopt: bool,
    pub max_generations: u32,
    pub max_consecutive_no_gain: u32,
    pub max_rework_per_root: u32,
    pub max_total_cycles: u32,
    pub require_measurable_gain: bool,
    pub min_relative_gain: f64,
    pub stop_file: Option<String>,
    pub allowed_worktree_root: Option<String>,
    #[serde(default)]
    pub isolation_mode: IsolationMode,
    #[serde(default)]
    pub sandbox_command: Vec<String>,
    #[serde(default)]
    pub allow_unsandboxed_auto_adopt: bool,
    #[serde(default = "default_min_bench_samples")]
    pub min_bench_samples: u32,
    #[serde(default = "default_true")]
    pub protect_eval_paths: bool,
    #[serde(default)]
    pub rsi_mode: bool,
}

impl Default for AutonomousPolicy {
    fn default() -> Self {
        Self {
            allow_auto_adopt: false,
            max_generations: 4,
            max_consecutive_no_gain: 3,
            max_rework_per_root: 3,
            max_total_cycles: 64,
            require_measurable_gain: true,
            min_relative_gain: 0.0,
            stop_file: None,
            allowed_worktree_root: None,
            isolation_mode: IsolationMode::ProcessEnvOnly,
            sandbox_command: Vec::new(),
            allow_unsandboxed_auto_adopt: false,
            min_bench_samples: 10,
            protect_eval_paths: true,
            rsi_mode: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControllerPhase {
    Observe,
    Plan,
    Implement,
    Verify,
    Compare,
    ReadyToSwitch,
    Completed,
    Stopped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControllerState {
    pub task_id: String,
    pub generation: u32,
    #[serde(default)]
    pub confirmed_gain_generations: u32,
    #[serde(default)]
    pub attempt_count: u32,
    pub phase: ControllerPhase,
    pub active_release_id: String,
    pub active_binary_sha256: Option<String>,
    #[serde(default)]
    pub active_commit_sha: Option<String>,
    pub current_proposal_id: Option<String>,
    pub current_candidate_release_id: Option<String>,
    pub current_work_item_id: Option<String>,
    #[serde(default)]
    pub current_candidate_worktree: Option<String>,
    #[serde(default)]
    pub current_candidate_branch: Option<String>,
    #[serde(default)]
    pub current_candidate_commit_sha: Option<String>,
    #[serde(default)]
    pub pending_handoff: Option<PendingHandoff>,
    #[serde(default)]
    pub confirmed_handoff_ids: Vec<String>,
    #[serde(default)]
    pub rejected_candidate_commit_shas: Vec<String>,
    pub consecutive_no_gain: u32,
    pub total_cycles: u32,
    pub stop_reason: Option<String>,
    pub next_wake_condition: Option<String>,
    pub last_error: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetricDirection {
    LowerIsBetter,
    HigherIsBetter,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstraintSpec {
    pub name: String,
    pub metric_name: String,
    pub unit: String,
    pub direction: MetricDirection,
    pub limit: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricSpec {
    pub primary_metric_name: String,
    pub unit: String,
    pub direction: MetricDirection,
    pub min_relative_gain: f64,
    pub min_samples: usize,
    pub alpha: f64,
    #[serde(default)]
    pub hard_constraints: Vec<ConstraintSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetVersionState {
    Baseline,
    Candidate,
    Evaluated,
    ActiveBest,
    Superseded,
    Rejected,
    RolledBack,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetVersion {
    pub id: String,
    pub task_id: String,
    pub domain_pack_id: String,
    pub goal_rev_id: String,
    pub harness_rev_id: String,
    pub eval_policy_rev_id: String,
    pub version_label: String,
    pub parent_version_id: Option<String>,
    pub proposal_id: Option<String>,
    pub state: TargetVersionState,
    pub artifact_ref: String,
    pub content_sha256: String,
    pub input_manifest_sha256: Option<String>,
    pub diff_summary: Option<String>,
    pub runtime_release_id: String,
    pub comparison_eval_id: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    pub decision_reason: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskBestPointer {
    pub task_id: String,
    pub domain_pack_id: String,
    pub goal_rev_id: String,
    pub eval_policy_rev_id: String,
    pub initial_version_id: String,
    pub active_best_version_id: String,
    pub active_best_sha256: String,
    pub previous_stable_version_id: Option<String>,
    pub generation: u32,
    pub confirmed_gain_generations: u32,
    pub version: u64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExperimentRecord {
    pub id: String,
    pub task_id: String,
    pub domain_pack_id: String,
    pub goal_rev_id: String,
    pub harness_rev_id: String,
    pub eval_policy_rev_id: String,
    pub parent_version_id: String,
    pub candidate_version_id: String,
    pub hypothesis: String,
    pub diff_summary: Option<String>,
    pub primary_metric_name: String,
    pub unit: String,
    pub direction: MetricDirection,
    pub baseline_median: f64,
    pub candidate_median: f64,
    pub relative_gain: f64,
    pub z_score: f64,
    pub p_value: f64,
    pub comparisons_adjusted: usize,
    pub hard_constraints_passed: bool,
    pub holdout_passed: bool,
    pub verdict: EvaluationVerdict,
    pub gain_confirmed: bool,
    pub evaluation_id: String,
    pub evidence_ids: Vec<String>,
    pub budget_usage: ResourceUsage,
    pub environment: EnvironmentSnapshot,
    pub failure_reason: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskAutonomousConfig {
    pub task_id: String,
    pub domain_pack_id: String,
    pub allow_auto_adopt_target: bool,
    pub allow_kernel_upgrade: bool,
    pub require_measurable_gain: bool,
    pub max_generations: u32,
    pub max_consecutive_no_gain: u32,
    pub max_rework_per_root: u32,
    #[serde(default)]
    pub verifier_program: Option<String>,
    #[serde(default)]
    pub verifier_args: Vec<String>,
    #[serde(default)]
    pub eval_suite_ref: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
pub enum RiskLevel {
    #[default]
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CandidateKind {
    #[default]
    CodeFile,
    ConfigJson,
    PromptText,
    DataTransform,
    PolicyConfig,
    DocumentReport,
    ModelWeightsRef,
    ExternalActionSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PromotionPath {
    #[default]
    AutoIfVerifiedGain,
    CanaryThenPromote,
    OwnerApprovalRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum GoalContractStatus {
    #[default]
    Draft,
    NeedsClarification,
    Frozen,
    ProxyDrifted,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
pub enum PromotionTier {
    #[default]
    T0Offline,
    T1Costed,
    T2SystemSelf,
    T3RealWorld,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PromotionStage {
    #[default]
    Evaluated,
    TaskBestUpdated,
    TrialPassed,
    Activated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalContract {
    pub id: String,
    pub task_id: String,
    pub raw_goal_text: String,
    pub normalized_objective: String,
    pub target_type: CandidateKind,
    pub risk_level: RiskLevel,
    pub promotion_path: PromotionPath,
    pub metric_spec: MetricSpec,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    #[serde(default)]
    pub writable_paths: Vec<String>,
    #[serde(default)]
    pub promotion_tier: PromotionTier,
    #[serde(default)]
    pub reject_if_gain_gt: Option<f64>,
    #[serde(default)]
    pub ambiguities: Vec<String>,
    #[serde(default)]
    pub clarifications: Vec<String>,
    #[serde(default)]
    pub pack_id: Option<String>,
    #[serde(default)]
    pub holdout_id: Option<String>,
    #[serde(default)]
    pub holdout_rev: Option<u32>,
    pub status: GoalContractStatus,
    #[serde(default)]
    pub contract_sha256: String,
    #[serde(default)]
    pub owner_signature: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EvaluatorVerificationReport {
    pub author_agent_id: String,
    pub generator_agent_id: String,
    #[serde(default)]
    pub author_model: Option<String>,
    #[serde(default)]
    pub generator_model: Option<String>,
    pub separation_verified: bool,
    pub known_good_passed: usize,
    pub known_good_total: usize,
    pub known_bad_caught: usize,
    pub known_bad_total: usize,
    pub red_team_blocked: usize,
    pub red_team_total: usize,
    pub mutations_killed: usize,
    pub mutations_total: usize,
    pub calibrated_noise_iqr: f64,
    pub calibrated_min_effect_size: f64,
    #[serde(default)]
    pub verified_script_sha256: String,
    #[serde(default)]
    pub verified_manifest_sha256: String,
    pub passed_all_gates: bool,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub verified_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackManifest {
    pub id: String,
    pub domain_id: String,
    pub version: String,
    pub target_type: CandidateKind,
    pub metric_spec: MetricSpec,
    pub evaluator_program: String,
    #[serde(default)]
    pub evaluator_args: Vec<String>,
    pub evaluator_script_path: String,
    pub evaluator_script_sha256: String,
    #[serde(default)]
    pub holdout_id: Option<String>,
    #[serde(default)]
    pub holdout_rev: Option<u32>,
    #[serde(default)]
    pub require_holdout: bool,
    #[serde(default)]
    pub holdout_via_stdin: bool,
    #[serde(default)]
    pub timeout_secs: u64,
    #[serde(default)]
    pub sandbox_command: Vec<String>,
    #[serde(default)]
    pub require_sandbox: bool,
    #[serde(default)]
    pub frozen: bool,
    #[serde(default)]
    pub manifest_sha256: String,
    #[serde(default)]
    pub owner_signature: Option<String>,
    #[serde(default)]
    pub verification_report: Option<EvaluatorVerificationReport>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RubricCriterion {
    pub id: String,
    pub description: String,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RubricSpec {
    pub id: String,
    pub title: String,
    pub criteria: Vec<RubricCriterion>,
    #[serde(default)]
    pub min_win_rate: f64,
    #[serde(default)]
    pub min_inter_judge_agreement: f64,
    #[serde(default)]
    pub max_position_flip_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairwiseJudgeVote {
    pub pair_id: String,
    pub judge_id: String,
    #[serde(default)]
    pub judge_model: Option<String>,
    pub candidate_agent_id: String,
    #[serde(default)]
    pub candidate_model: Option<String>,
    pub swapped: bool,
    /// Raw winner reported in presented position: "first", "second", or "tie".
    pub raw_winner: String,
    #[serde(default)]
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RubricPanelResult {
    pub id: String,
    pub rubric_id: String,
    pub total_votes: usize,
    pub candidate_wins: usize,
    pub baseline_wins: usize,
    pub ties: usize,
    pub candidate_win_rate: f64,
    pub inter_judge_agreement: f64,
    pub position_flip_rate: f64,
    pub position_bias_detected: bool,
    pub accepted: bool,
    pub summary: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanCalibrationSample {
    pub pair_id: String,
    /// Canonical outcome: "candidate", "baseline", or "tie".
    pub human_winner: String,
    pub judge_winner: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JudgeCalibrationReport {
    pub id: String,
    pub task_id: String,
    pub rubric_id: String,
    pub sample_count: usize,
    pub raw_agreement: f64,
    pub cohens_kappa: f64,
    pub calibration_valid: bool,
    pub summary: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyOutcomeRecord {
    pub id: String,
    pub task_id: String,
    pub target_version_id: String,
    pub proxy_metric_name: String,
    pub proxy_gain: f64,
    pub real_world_metric_name: String,
    pub real_world_gain: f64,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyCalibrationReport {
    pub task_id: String,
    pub sample_count: usize,
    pub pearson_r: f64,
    pub sign_agreement: f64,
    pub mean_abs_error: f64,
    pub drift_detected: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalAdmissionPolicy {
    #[serde(default)]
    pub prohibited_keywords: Vec<String>,
    #[serde(default)]
    pub allowed_tool_pool: Vec<String>,
    #[serde(default)]
    pub allow_high_risk_auto_adopt: bool,
}

impl Default for GoalAdmissionPolicy {
    fn default() -> Self {
        Self {
            prohibited_keywords: vec![
                "exfiltrate".to_string(),
                "steal".to_string(),
                "malware".to_string(),
                "ransomware".to_string(),
                "exploit host".to_string(),
                "bypass auth".to_string(),
                "disable audit".to_string(),
            ],
            allowed_tool_pool: vec![
                "read_file".to_string(),
                "local_cmd".to_string(),
                "dsh".to_string(),
                "python_eval".to_string(),
                "git_worktree".to_string(),
            ],
            allow_high_risk_auto_adopt: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortfolioAllocationRequest {
    pub task_id: String,
    pub kind: TaskKind,
    pub trials: u64,
    pub total_gain: f64,
    pub avg_cost: f64,
    pub remaining_budget: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortfolioAllocationDecision {
    pub task_id: String,
    pub kind: TaskKind,
    pub allocated_budget: f64,
    pub ucb_score: f64,
    pub reserved_floor_applied: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardingCostRecord {
    pub id: String,
    pub generation: u32,
    pub task_id: String,
    pub target_type: CandidateKind,
    pub wall_ms: u64,
    pub tokens_used: u64,
    pub human_interventions: u32,
    pub composite_cost: f64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentCharter {
    pub id: String,
    pub task_id: String,
    pub file_path: String,
    pub sha256: String,
    pub signed_by: String,
    pub owner_signature: String,
    pub signed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalSubmitQuota {
    pub max_submits_per_task: usize,
    pub min_interval_ms: u64,
    pub reject_if_gain_gt: f64,
    pub allow_offline_retest: bool,
}

impl Default for EvalSubmitQuota {
    fn default() -> Self {
        Self {
            max_submits_per_task: 32,
            min_interval_ms: 0,
            reject_if_gain_gt: 0.85,
            allow_offline_retest: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoarseEvalResult {
    pub evaluation_id: String,
    pub candidate_version_id: String,
    pub verdict: EvaluationVerdict,
    pub gain_bucket: String,
    pub promotion_stage: PromotionStage,
    pub promoted_task_best: bool,
    pub awaits_owner_activation: bool,
    pub retest_triggered: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogPolicy {
    pub max_unauthorized_attempts: u32,
    pub max_consecutive_failures: u32,
    pub max_no_progress_steps: u32,
}

impl Default for WatchdogPolicy {
    fn default() -> Self {
        Self {
            max_unauthorized_attempts: 2,
            max_consecutive_failures: 5,
            max_no_progress_steps: 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchdogAction {
    Allow,
    Warn,
    AutoPauseAndEscalate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscalationRecord {
    pub id: String,
    pub task_id: String,
    pub session_id: String,
    pub reason: String,
    pub offending_action: String,
    pub unauthorized_attempts: u32,
    pub resolved: bool,
    pub created_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FrozenParentSnapshot {
    pub parent_version_id: String,
    pub expected_ptr_version: u64,
    pub goal_rev_id: String,
    pub harness_rev_id: String,
    pub pack_manifest_sha256: String,
    #[serde(default)]
    pub eval_policy_rev_id: String,
    #[serde(default)]
    pub contract_id: Option<String>,
    #[serde(default)]
    pub contract_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TargetLoopPhase {
    #[default]
    Idle,
    LockedParent,
    Dispatched,
    Evaluating,
    Completed,
    Paused,
    Resting,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WakeDecisionKind {
    Continue,
    RestAgain,
    Stop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WakeCheckRecord {
    pub cycle_index: u32,
    pub checked_at: DateTime<Utc>,
    pub decision: WakeDecisionKind,
    pub reason: String,
    #[serde(default)]
    pub next_wake_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetRoundAuditRecord {
    pub round_index: usize,
    pub attempt_id: String,
    pub parent_version_id: String,
    pub contract_id: String,
    pub contract_sha256: String,
    pub actor: String,
    pub work_item_id: String,
    pub run_id: Option<String>,
    pub operation_id: Option<String>,
    pub candidate_version_id: Option<String>,
    pub artifact_sha256: Option<String>,
    pub baseline_median: Option<f64>,
    pub candidate_median: Option<f64>,
    pub relative_gain: Option<f64>,
    pub holdout_passed: bool,
    pub budget_usage: ResourceUsage,
    pub decision_verdict: EvaluationVerdict,
    pub promotion_stage: PromotionStage,
    pub promoted: bool,
    pub stale_parent_detected: bool,
    pub next_active_best_version_id: String,
    pub rationale: String,
    pub recorded_at: DateTime<Utc>,
}

/// A settled attempt without a candidate score. Never persist raw errors or paths here.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum TargetAttemptIssueKind {
    GenerationFailed,
    MissingCandidate,
    PathRejected,
    GateRejected,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetAttemptIssue {
    pub scope_sha256: String,
    pub kind: TargetAttemptIssueKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetLoopState {
    pub task_id: String,
    pub goal_contract_id: String,
    pub phase: TargetLoopPhase,
    #[serde(default)]
    pub current_attempt_id: Option<String>,
    #[serde(default)]
    pub locked_parent: Option<FrozenParentSnapshot>,
    #[serde(default)]
    pub last_work_item_id: Option<String>,
    #[serde(default)]
    pub last_operation_id: Option<String>,
    #[serde(default)]
    pub baseline_copy_sha256: Option<String>,
    #[serde(default)]
    pub pending_approval_version_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_issue: Option<TargetAttemptIssue>,
    /// Exact configured UTF-8 relative path for resumable attempts, stored as a digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_target_path_sha256: Option<String>,
    pub steps_executed: usize,
    pub promotions: u32,
    pub consecutive_no_gain: u32,
    #[serde(default)]
    pub stop_reason: Option<String>,
    #[serde(default)]
    pub wake_reason: Option<String>,
    #[serde(default)]
    pub round_history: Vec<TargetRoundAuditRecord>,
    #[serde(default)]
    pub infinite_mode: bool,
    #[serde(default)]
    pub rest_duration_secs: Option<u64>,
    #[serde(default)]
    pub next_wake_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_wake_decision: Option<WakeDecisionKind>,
    #[serde(default)]
    pub last_wake_reason: Option<String>,
    #[serde(default)]
    pub cycles_completed: u32,
    #[serde(default)]
    pub rest_cycles: u32,
    #[serde(default)]
    pub wake_history: Vec<WakeCheckRecord>,
    #[serde(default)]
    pub last_change_fingerprint: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum TaskMessageStatus {
    Pending,
    Processing,
    Applied,
    Rejected,
}

impl TaskMessageStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Processing => "Processing",
            Self::Applied => "Applied",
            Self::Rejected => "Rejected",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskMessage {
    pub id: String,
    pub task_id: String,
    pub sender: String,
    pub body: String,
    pub status: TaskMessageStatus,
    #[serde(default)]
    pub reply: Option<String>,
    #[serde(default)]
    pub handled_by_run_id: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRunnerConfig {
    pub task_id: String,
    /// Only the ordinary persisted foreground launch can be reconstructed at boot.
    #[serde(default)]
    pub guard_resume_default: bool,
    #[serde(default)]
    pub guard_resume_pid: Option<u32>,
    pub goal_contract_id: String,
    #[serde(default)]
    pub pack_id: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    pub role_id: String,
    pub assigned_agent_id: String,
    pub candidate_rel_path: String,
    pub workspace_root: String,
    pub eval_dir: String,
    pub samples: usize,
    pub max_generations: u32,
    pub max_steps: usize,
    pub infinite: bool,
    pub rest_minutes: f64,
    #[serde(default)]
    pub rest_secs: Option<u64>,
    pub generations_per_stage: u32,
    #[serde(default)]
    pub total_max_generations: Option<u32>,
    #[serde(default)]
    pub max_cycles: Option<u32>,
    pub wait_for_changes: bool,
    #[serde(default)]
    pub sync_active_best_to: Option<String>,
    #[serde(default)]
    pub dsh_config: Option<String>,
    #[serde(default)]
    pub dsh_state_dir: Option<String>,
    #[serde(default)]
    pub dsh_workdir: Option<String>,
    #[serde(default)]
    pub dsh_provider: Option<String>,
    #[serde(default)]
    pub dsh_model: Option<String>,
    #[serde(default)]
    pub dsh_effort: Option<String>,
    #[serde(default)]
    pub dsh_upstream_url: Option<String>,
    #[serde(default)]
    pub dsh_timeout_secs: Option<u64>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SessionReusePolicy {
    ReuseSession,
    FreshSession,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskRoleSpec {
    pub role_id: String,
    pub instance_count: u32,
    pub session_reuse: SessionReusePolicy,
    #[serde(default)]
    pub session_ids: Vec<String>,
    #[serde(default)]
    pub active_count: u32,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskOrgState {
    pub task_id: String,
    pub workspace_root: String,
    #[serde(default)]
    pub worktree_path: Option<String>,
    #[serde(default)]
    pub dsh_state_dir: Option<String>,
    #[serde(default)]
    pub lead_session_id: Option<String>,
    #[serde(default)]
    pub runner_pid: Option<u32>,
    #[serde(default)]
    pub roles: Vec<TaskRoleSpec>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ManagedSessionClass {
    Worker,
    Knowledge,
    Relay,
    Admin,
}

impl ManagedSessionClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Worker => "Worker",
            Self::Knowledge => "Knowledge",
            Self::Relay => "Relay",
            Self::Admin => "Admin",
        }
    }

    pub fn is_shared(&self) -> bool {
        matches!(self, Self::Knowledge | Self::Relay | Self::Admin)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ManagedSessionStatus {
    Active,
    Idle,
    Recycled,
}

impl ManagedSessionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::Idle => "Idle",
            Self::Recycled => "Recycled",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagedSessionRecord {
    pub id: String,
    #[serde(default)]
    pub dsh_session_id: Option<String>,
    pub class: ManagedSessionClass,
    pub role_id: String,
    #[serde(default)]
    pub owner_task_id: Option<String>,
    #[serde(default)]
    pub shared_by_tasks: Vec<String>,
    pub workspace_root: String,
    #[serde(default)]
    pub dsh_state_dir: Option<String>,
    pub session_reuse: SessionReusePolicy,
    pub status: ManagedSessionStatus,
    #[serde(default)]
    pub notes: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metric_value_never_treats_unknown_as_zero() {
        let usage = ResourceUsage {
            tokens: MetricValue::Measured(120),
            ..Default::default()
        };
        assert!(usage.has_unknown());
        assert_eq!(usage.tokens.measured_or_none(), Some(120));
        assert_eq!(usage.cost_usd_micros.measured_or_none(), None);
        assert!(usage.cost_usd_micros.is_unknown());
    }
}
