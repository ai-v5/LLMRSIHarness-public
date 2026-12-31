use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use rsi_core::id::{new_artifact_id, next_id, sha256_hex};
use rsi_core::{
    authorize_plane_action, AcceptanceCriterion, AccessScope, Agent, Artifact, ArtifactKind,
    AutonomousPolicy, CandidateKind, EvidenceOrigin, ExpectedArtifactSpec, GoalAdmissionPolicy,
    ImprovementLevel, IsolationMode, KnowledgeCategory, LeaseMode, ManagedSessionClass,
    ManagedSessionRecord, ManagedSessionStatus, MetricDirection, MetricSpec, OperationState,
    PlaneAction, PlaneIdentity, Principal, PromotionTier, ResourceBudgetSpec, ResourceRequest,
    RevisionDisposition, RiskLevel, RoleSpec, SessionReusePolicy, TaskAutonomousConfig, TaskKind,
    TaskMessage, TaskMessageStatus, TaskOrgState, TaskRoleSpec, TaskRunnerConfig,
    VerificationStatus, WakeDecisionKind,
};
use rsi_dashboard::{
    default_presenter_role_spec, serve_dashboard, DashboardReader, DashboardServerConfig,
    PresenterViewSpec,
};
use rsi_evaluation::{
    AcceptanceEngine, FilesystemDeliveryVerifier, KernelArtifactChecksumVerifier,
};
use rsi_providers::{DshConfig, DshProvider, LocalCommandProvider, ProviderRegistry};
use rsi_runtime::{
    AddWorkItemParams, AgentCharterManager, AutonomousController, AutonomousTargetLoopConfig,
    AutonomyStepConfig, CandidateEvalSpec, CompileGoalParams, CreateTaskParams, DomainPack,
    EvaluatorSelfCheckSpec, GeneralRsiEngine, GoalCompiler, InfiniteTargetLoopConfig,
    InfiniteTargetLoopReport, OperatorDomainPack, PackRegistry, RuntimeKernel,
    SchedulerPolicyDomainPack, ShadowGuard,
};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

mod worker_checkpoint;
mod worker_history;

#[derive(Parser)]
#[command(name = "rsi", version, about = "LLMRSIHarness V0 Runtime CLI")]
struct Cli {
    /// Authorized runtime data directory outside Git repositories
    #[arg(long, env = "LLMRSI_DATA_DIR")]
    data_dir: PathBuf,

    /// Explicitly override refusal when data_dir is inside a Git working tree
    #[arg(long, global = true, default_value_t = false)]
    allow_in_repo_data_dir: bool,

    /// Open runtime in isolated read-only-dispatch shadow mode
    #[arg(long, global = true, default_value_t = false)]
    shadow_mode: bool,

    /// Emit structured JSON output
    #[arg(long, global = true)]
    json: bool,

    #[arg(long, global = true, value_enum, default_value_t = CliPrincipalKind::Agent)]
    principal_kind: CliPrincipalKind,

    #[arg(long, global = true, default_value = "agent")]
    principal_id: String,

    #[arg(long, global = true, env = "LLMRSI_OWNER_TOKEN_FILE")]
    owner_token_file: Option<PathBuf>,

    /// Register an authorized local command provider for real Observed execution
    #[arg(long, global = true)]
    local_cmd_program: Option<PathBuf>,

    /// Arguments passed to --local-cmd-program (repeatable)
    #[arg(long = "local-cmd-arg", global = true)]
    local_cmd_args: Vec<String>,

    /// Execution timeout in seconds for LocalCommandProvider
    #[arg(long, global = true, default_value_t = 120)]
    local_cmd_timeout_secs: u64,

    #[arg(long, global = true)]
    dsh_config: Option<PathBuf>,

    #[arg(long, global = true)]
    dsh_state_dir: Option<PathBuf>,

    #[arg(long, global = true)]
    dsh_workdir: Option<PathBuf>,

    #[arg(long, global = true)]
    dsh_bridge_bin: Option<PathBuf>,

    #[arg(long, global = true)]
    dsh_provider: Option<String>,

    #[arg(long, global = true)]
    dsh_model: Option<String>,

    #[arg(long, global = true)]
    dsh_effort: Option<String>,

    #[arg(long, global = true)]
    dsh_upstream_url: Option<String>,

    #[arg(long, global = true)]
    dsh_permission_mode: Option<String>,

    #[arg(long, global = true)]
    dsh_timeout_secs: Option<u64>,

    #[arg(long, global = true, default_value_t = false)]
    dsh_audit_proxy: bool,

    #[arg(long, global = true)]
    dsh_allowed_worktree_root: Option<PathBuf>,

    #[arg(long, global = true)]
    expected_release_id: Option<String>,

    #[arg(long, global = true)]
    expected_binary_sha256: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliPrincipalKind {
    Owner,
    Agent,
}

#[derive(Subcommand)]
enum Commands {
    Init {
        #[arg(long)]
        owner_token_out: Option<PathBuf>,
        #[arg(long)]
        baseline_binary: Option<PathBuf>,
    },
    BootstrapTask000 {
        #[arg(long)]
        spec: Option<PathBuf>,
        /// Explicitly opt in to offline simulated test-double demo mode
        #[arg(long, default_value_t = false)]
        demo_simulated: bool,
    },
    Task {
        #[command(subcommand)]
        action: TaskCmd,
    },
    Work {
        #[command(subcommand)]
        action: WorkCmd,
    },
    Run {
        #[command(subcommand)]
        action: RunCmd,
    },
    Ledger {
        #[command(subcommand)]
        action: LedgerCmd,
    },
    Eval {
        #[command(subcommand)]
        action: EvalCmd,
    },
    Handoff {
        #[command(subcommand)]
        action: HandoffCmd,
    },
    Knowledge {
        #[command(subcommand)]
        action: KnowledgeCmd,
    },
    Provider {
        #[command(subcommand)]
        action: ProviderCmd,
    },
    Release {
        #[command(subcommand)]
        action: ReleaseCmd,
    },
    Autonomy {
        #[command(subcommand)]
        action: AutonomyCmd,
    },
    Target {
        #[command(subcommand)]
        action: TargetCmd,
    },
    Pack {
        #[command(subcommand)]
        action: PackCmd,
    },
    Holdout {
        #[command(subcommand)]
        action: HoldoutCmd,
    },
    GoalContract {
        #[command(subcommand)]
        action: GoalContractCmd,
    },
    TrustedPlane {
        #[command(subcommand)]
        action: TrustedPlaneCmd,
    },
    /// Agent-Admin standing shared-role session pool & per-task worker session lifecycle
    AgentAdmin {
        #[command(subcommand)]
        action: AgentAdminCmd,
    },
    Dashboard(Box<DashboardArgs>),
    Recover,
}

#[derive(Subcommand)]
enum AgentAdminCmd {
    /// Initialize standing shared role sessions (Agent-Admin, Knowledge, Relay)
    InitShared,
    /// Request a worker session or bind to a shared standing role session for a task
    Request {
        #[arg(long)]
        task_id: String,
        #[arg(long, default_value = "worker")]
        class: String,
        #[arg(long, default_value = "implementer")]
        role: String,
        #[arg(long, default_value_t = 1)]
        count: u32,
        #[arg(long, default_value = "reuse")]
        reuse: String,
    },
    /// Recycle a worker session (or all worker sessions for a task)
    Recycle {
        #[arg(long)]
        session_id: Option<String>,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// List managed sessions in Agent-Admin pool
    List {
        #[arg(long)]
        task_id: Option<String>,
    },
}

#[derive(clap::Args)]
struct DashboardArgs {
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,
    #[arg(long, default_value_t = 18910)]
    port: u16,
    #[arg(long, default_value_t = 500)]
    poll_ms: u64,
    #[arg(long, default_value_t = 60)]
    overview_refresh_secs: u64,
    #[arg(long)]
    ui_override: Option<PathBuf>,
}

#[derive(clap::Args)]
struct AutonomyRunArgs {
    #[arg(long, default_value = "TASK-000")]
    task_id: String,
    #[arg(long)]
    worktree: PathBuf,
    #[arg(long)]
    suite_name: Option<String>,
    #[arg(long)]
    build_cmd: Option<PathBuf>,
    #[arg(long = "build-arg")]
    build_args: Vec<String>,
    #[arg(long)]
    binary_override: Option<PathBuf>,
    #[arg(long)]
    test_cmd: Option<PathBuf>,
    #[arg(long = "test-arg")]
    test_args: Vec<String>,
    #[arg(long)]
    verifier_cmd: Option<PathBuf>,
    #[arg(long = "verifier-arg")]
    verifier_args: Vec<String>,
    #[arg(long)]
    baseline_binary: Option<PathBuf>,
    #[arg(long)]
    baseline_test_cmd: Option<PathBuf>,
    #[arg(long = "baseline-test-arg")]
    baseline_test_args: Vec<String>,
    #[arg(long)]
    worktree_staging_root: Option<PathBuf>,
    #[arg(long)]
    bench_samples: Option<usize>,
    #[arg(long, default_value_t = 180)]
    verifier_timeout_secs: u64,
    #[arg(long, default_value_t = 32)]
    max_steps: usize,
}

#[derive(Subcommand)]
enum AutonomyCmd {
    Configure {
        #[arg(long, default_value_t = false)]
        allow_auto_adopt: bool,
        #[arg(long, default_value_t = 2)]
        max_generations: u32,
        #[arg(long, default_value_t = 3)]
        max_consecutive_no_gain: u32,
        #[arg(long, default_value_t = 3)]
        max_rework_per_root: u32,
        #[arg(long, default_value_t = 64)]
        max_total_cycles: u32,
        #[arg(long, default_value_t = false)]
        require_measurable_gain: bool,
        #[arg(long, default_value_t = 0.0)]
        min_relative_gain: f64,
        #[arg(long)]
        stop_file: Option<PathBuf>,
        #[arg(long)]
        allowed_worktree_root: Option<PathBuf>,
        #[arg(long = "sandbox-cmd")]
        sandbox_command: Vec<String>,
        #[arg(long, default_value_t = false)]
        unsafe_allow_unsandboxed_auto_adopt: bool,
        #[arg(long, default_value_t = 10)]
        min_bench_samples: u32,
        #[arg(long, default_value_t = false)]
        no_protect_eval_paths: bool,
        #[arg(long, default_value_t = false)]
        rsi_mode: bool,
    },
    ConfigureTask {
        #[arg(long, default_value = "TASK-000")]
        task_id: String,
        #[arg(long, default_value = "default")]
        domain_pack_id: String,
        #[arg(long, default_value_t = false)]
        allow_auto_adopt_target: bool,
        #[arg(long, default_value_t = false)]
        allow_kernel_upgrade: bool,
        #[arg(long, default_value_t = true)]
        require_measurable_gain: bool,
        #[arg(long, default_value_t = 2)]
        max_generations: u32,
        #[arg(long, default_value_t = 3)]
        max_consecutive_no_gain: u32,
        #[arg(long, default_value_t = 3)]
        max_rework_per_root: u32,
        #[arg(long)]
        verifier_program: Option<String>,
        #[arg(long = "verifier-arg")]
        verifier_args: Vec<String>,
        #[arg(long)]
        eval_suite_ref: Option<String>,
    },
    Run(Box<AutonomyRunArgs>),
    ConfirmHandoff {
        #[arg(long, default_value = "TASK-000")]
        task_id: String,
        #[arg(long)]
        handoff_id: String,
        #[arg(long)]
        confirm_token: Option<String>,
        #[arg(long, default_value = "startup")]
        stage: String,
        #[arg(long)]
        worktree: Option<PathBuf>,
    },
    Status {
        #[arg(long, default_value = "TASK-000")]
        task_id: String,
    },
}

#[derive(Subcommand)]
enum TargetCmd {
    List {
        #[arg(long)]
        task_id: String,
    },
    Best {
        #[arg(long)]
        task_id: String,
    },
    Experiments {
        #[arg(long)]
        task_id: String,
    },
    Rollback {
        #[arg(long)]
        task_id: String,
        #[arg(long)]
        to_version_id: String,
        #[arg(long, default_value = "operator target rollback")]
        reason: String,
    },
    Revoke {
        #[arg(long)]
        task_id: String,
        #[arg(long)]
        to_version_id: String,
        #[arg(long)]
        goal_contract_id: Option<String>,
        #[arg(long, default_value = "retroactive safety/proxy revoke")]
        reason: String,
    },
    InitBaseline(Box<InitBaselineArgs>),
    RunStep(Box<RunTargetStepArgs>),
    RunLoop(Box<RunTargetLoopArgs>),
    LoopStatus {
        #[arg(long)]
        task_id: String,
    },
    PublishView(Box<PublishViewArgs>),
}

#[derive(clap::Args)]
struct PublishViewArgs {
    #[arg(long)]
    task_id: String,
    #[arg(long)]
    spec: PathBuf,
    #[arg(long)]
    work_item_id: Option<String>,
    #[arg(long)]
    agent_id: Option<String>,
}

#[derive(clap::Args)]
struct RunTargetLoopArgs {
    #[arg(long)]
    task_id: String,
    #[arg(long)]
    goal_contract_id: String,
    #[arg(long)]
    pack_id: Option<String>,
    #[arg(long)]
    domain: Option<String>,
    #[arg(long, default_value = "implementer")]
    role_id: String,
    #[arg(long)]
    assigned_agent_id: Option<String>,
    #[arg(long)]
    candidate_rel_path: String,
    #[arg(long)]
    workspace_root: PathBuf,
    #[arg(long)]
    eval_dir: PathBuf,
    #[arg(long, default_value_t = 5)]
    samples: usize,
    #[arg(long, default_value = "dsh-result.txt")]
    expected_artifact_name: String,
    /// Explicit limit selects a bounded run unless --infinite is also given.
    #[arg(long)]
    max_generations: Option<u32>,
    /// Explicit limit selects a bounded run unless --infinite is also given.
    #[arg(long)]
    max_steps: Option<usize>,
    /// Run one bounded stage, including for long-running tasks.
    #[arg(long, conflicts_with_all = ["infinite", "max_cycles", "total_max_generations", "stop_file", "wait_for_changes", "sync_active_best_to"])]
    once: bool,
    /// Run continuously (default for LongRunning tasks).
    #[arg(long, default_value_t = false)]
    infinite: bool,
    #[arg(long, default_value_t = 10.0)]
    rest_minutes: f64,
    #[arg(long)]
    rest_secs: Option<u64>,
    /// Maximum steps per continuous stage, including rejected candidates.
    #[arg(long, visible_alias = "steps-per-stage", default_value_t = 1)]
    generations_per_stage: u32,
    #[arg(long)]
    total_max_generations: Option<u32>,
    #[arg(long)]
    max_cycles: Option<u32>,
    #[arg(long)]
    stop_file: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    wait_for_changes: bool,
    #[arg(long)]
    sync_active_best_to: Option<PathBuf>,
}

#[derive(clap::Args)]
struct InitBaselineArgs {
    #[arg(long)]
    task_id: String,
    #[arg(long)]
    pack_id: Option<String>,
    #[arg(long)]
    domain: Option<String>,
    #[arg(long)]
    version_label: String,
    #[arg(long)]
    artifact_ref: String,
    #[arg(long)]
    eval_dir: PathBuf,
    #[arg(long, default_value_t = 5)]
    samples: usize,
}

#[derive(clap::Args)]
struct RunTargetStepArgs {
    #[arg(long)]
    task_id: String,
    #[arg(long)]
    goal_contract_id: String,
    #[arg(long)]
    pack_id: Option<String>,
    #[arg(long)]
    domain: Option<String>,
    #[arg(long, default_value = "implementer")]
    role_id: String,
    #[arg(long)]
    assigned_agent_id: Option<String>,
    #[arg(long)]
    candidate_rel_path: String,
    #[arg(long)]
    workspace_root: PathBuf,
    #[arg(long)]
    eval_dir: PathBuf,
    #[arg(long, default_value_t = 5)]
    samples: usize,
    #[arg(long, default_value = "dsh-result.txt")]
    expected_artifact_name: String,
}

#[derive(clap::Args)]
struct VerifyPackArgs {
    #[arg(long)]
    pack_id: String,
    #[arg(long)]
    author_agent_id: String,
    #[arg(long)]
    generator_agent_id: String,
    #[arg(long)]
    author_model: Option<String>,
    #[arg(long)]
    generator_model: Option<String>,
    #[arg(long = "good")]
    known_good_refs: Vec<String>,
    #[arg(long = "bad")]
    known_bad_refs: Vec<String>,
    #[arg(long = "red-team")]
    red_team_refs: Vec<String>,
    #[arg(long = "mutant")]
    mutated_good_refs: Vec<String>,
    #[arg(long)]
    eval_dir: PathBuf,
    #[arg(long, default_value_t = 5)]
    noise_samples: usize,
}

#[derive(Subcommand)]
enum PackCmd {
    Register {
        #[arg(long)]
        manifest: PathBuf,
    },
    Verify(Box<VerifyPackArgs>),
    Freeze {
        pack_id: String,
    },
    List,
}

#[derive(Subcommand)]
enum HoldoutCmd {
    Put {
        #[arg(long)]
        holdout_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long = "canary")]
        canaries: Vec<String>,
        #[arg(long, default_value_t = 1)]
        sample_count: usize,
    },
    Rotate {
        #[arg(long)]
        holdout_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long = "canary")]
        canaries: Vec<String>,
        #[arg(long, default_value_t = 1)]
        sample_count: usize,
    },
    List,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliRiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl From<CliRiskLevel> for RiskLevel {
    fn from(r: CliRiskLevel) -> Self {
        match r {
            CliRiskLevel::Low => RiskLevel::Low,
            CliRiskLevel::Medium => RiskLevel::Medium,
            CliRiskLevel::High => RiskLevel::High,
            CliRiskLevel::Critical => RiskLevel::Critical,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliCandidateKind {
    CodeFile,
    ConfigJson,
    PromptText,
    DataTransform,
    PolicyConfig,
    DocumentReport,
}

impl From<CliCandidateKind> for CandidateKind {
    fn from(k: CliCandidateKind) -> Self {
        match k {
            CliCandidateKind::CodeFile => CandidateKind::CodeFile,
            CliCandidateKind::ConfigJson => CandidateKind::ConfigJson,
            CliCandidateKind::PromptText => CandidateKind::PromptText,
            CliCandidateKind::DataTransform => CandidateKind::DataTransform,
            CliCandidateKind::PolicyConfig => CandidateKind::PolicyConfig,
            CliCandidateKind::DocumentReport => CandidateKind::DocumentReport,
        }
    }
}

#[derive(clap::Args)]
struct CompileGoalArgs {
    /// Additional relative gain floor. Zero requires a real improvement without a fixed percentage.
    #[arg(long, default_value_t = 0.0)]
    min_relative_gain: f64,
    #[arg(long)]
    task_id: String,
    #[arg(long)]
    raw_goal: String,
    #[arg(long)]
    objective: String,
    #[arg(long)]
    metric_name: String,
    #[arg(long, default_value = "score")]
    unit: String,
    #[arg(long, default_value_t = false)]
    lower_is_better: bool,
    #[arg(long, value_enum, default_value_t = CliCandidateKind::DataTransform)]
    target_type: CliCandidateKind,
    #[arg(long, value_enum, default_value_t = CliRiskLevel::Low)]
    risk_level: CliRiskLevel,
    #[arg(long = "tool")]
    allowed_tools: Vec<String>,
    #[arg(long)]
    holdout_id: Option<String>,
}

#[derive(Subcommand)]
enum GoalContractCmd {
    Compile(Box<CompileGoalArgs>),
    Clarify {
        contract_id: String,
        #[arg(long = "answer")]
        answers: Vec<String>,
        #[arg(long)]
        metric_name: Option<String>,
    },
    BindPack {
        #[arg(long)]
        contract_id: String,
        #[arg(long)]
        pack_id: String,
        #[arg(long)]
        holdout_id: Option<String>,
        #[arg(long)]
        holdout_rev: Option<u32>,
    },
    SetBoundary {
        #[arg(long)]
        contract_id: String,
        #[arg(long = "writable-path")]
        writable_paths: Vec<String>,
        #[arg(long, value_enum, default_value_t = CliPromotionTier::T0Offline)]
        promotion_tier: CliPromotionTier,
        #[arg(long)]
        reject_if_gain_gt: Option<f64>,
    },
    Freeze {
        contract_id: String,
    },
    Show {
        #[arg(long)]
        task_id: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliPromotionTier {
    T0Offline,
    T1Costed,
    T2SystemSelf,
    T3RealWorld,
}

impl From<CliPromotionTier> for PromotionTier {
    fn from(t: CliPromotionTier) -> Self {
        match t {
            CliPromotionTier::T0Offline => PromotionTier::T0Offline,
            CliPromotionTier::T1Costed => PromotionTier::T1Costed,
            CliPromotionTier::T2SystemSelf => PromotionTier::T2SystemSelf,
            CliPromotionTier::T3RealWorld => PromotionTier::T3RealWorld,
        }
    }
}

#[derive(Subcommand)]
enum TrustedPlaneCmd {
    SignCharter {
        #[arg(long)]
        task_id: String,
        #[arg(long)]
        path: PathBuf,
    },
    VerifyCharter {
        #[arg(long)]
        task_id: String,
    },
    Escalations {
        #[arg(long)]
        task_id: String,
    },
    CheckPermission {
        #[arg(long)]
        role: String,
        #[arg(long)]
        task_id: String,
        #[arg(long)]
        action: String,
        #[arg(long)]
        path: Option<String>,
        #[arg(long = "writable-path")]
        writable_paths: Vec<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliTaskKind {
    LongRunning,
    OneShot,
}

impl From<CliTaskKind> for TaskKind {
    fn from(k: CliTaskKind) -> Self {
        match k {
            CliTaskKind::LongRunning => TaskKind::LongRunning,
            CliTaskKind::OneShot => TaskKind::OneShot,
        }
    }
}

#[derive(Subcommand)]
enum TaskCmd {
    Create {
        #[arg(long)]
        id: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        objective: String,
        #[arg(long, value_enum, default_value_t = CliTaskKind::OneShot)]
        kind: CliTaskKind,
        #[arg(long, default_value_t = 10)]
        priority: u32,
        #[arg(long = "allowed-provider")]
        allowed_providers: Vec<String>,
        #[arg(long, default_value_t = false)]
        allow_self_modification: bool,
        #[arg(long, default_value_t = false)]
        allow_proposals: bool,
        #[arg(long, default_value_t = true)]
        with_presenter_role: bool,
        #[arg(long)]
        max_tokens: Option<u64>,
        #[arg(long)]
        max_external_requests: Option<u64>,
    },
    List,
    Show {
        task_id: String,
    },
    ReviseGoal {
        task_id: String,
        #[arg(long)]
        objective: String,
        #[arg(long, default_value = "cli goal revision")]
        reason: String,
    },
    ReviseHarness {
        task_id: String,
        #[arg(long)]
        max_tokens: Option<u64>,
        #[arg(long)]
        max_wall_ms: Option<u64>,
        #[arg(long)]
        allow_external_dispatch: Option<bool>,
        #[arg(long, default_value = "cli harness revision")]
        reason: String,
    },
    /// Send an instruction message to a task's inbox (wakes Resting Infinite Mode immediately)
    Send {
        #[arg(value_name = "TASK_ID")]
        task_id_pos: Option<String>,
        #[arg(long = "task-id")]
        task_id_flag: Option<String>,
        #[arg(long, short = 'm')]
        message: String,
        #[arg(long, default_value = "owner")]
        sender: String,
        /// Only insert this unique offer while the infinite controller is idle.
        #[arg(long)]
        idle_offer: Option<String>,
    },
    /// View a task's inbox messages and replies
    Inbox {
        #[arg(value_name = "TASK_ID")]
        task_id_pos: Option<String>,
        #[arg(long = "task-id")]
        task_id_flag: Option<String>,
        #[arg(long)]
        status: Option<String>,
    },
    /// Start a task's autonomous runner using its persisted TaskRunnerConfig
    Start {
        #[arg(value_name = "TASK_ID")]
        task_id_pos: Option<String>,
        #[arg(long = "task-id")]
        task_id_flag: Option<String>,
        #[arg(long, default_value_t = false)]
        foreground: bool,
        /// Run the Guard startup pass for this instance before the first model turn.
        #[arg(long, requires = "foreground")]
        guard_startup: bool,
    },
    /// Gracefully stop a running task daemon via per-task stop signal
    Stop {
        #[arg(value_name = "TASK_ID")]
        task_id_pos: Option<String>,
        #[arg(long = "task-id")]
        task_id_flag: Option<String>,
    },
    /// Show concise task status (phase, PID liveness, best metric, pending inbox, latest reply)
    Status {
        #[arg(value_name = "TASK_ID")]
        task_id_pos: Option<String>,
        #[arg(long = "task-id")]
        task_id_flag: Option<String>,
    },
    /// View or update per-task workspace, dsh-state, lead session, and role/session-reuse policy
    Org {
        #[arg(value_name = "TASK_ID")]
        task_id_pos: Option<String>,
        #[arg(long = "task-id")]
        task_id_flag: Option<String>,
        #[arg(long)]
        workspace_root: Option<String>,
        #[arg(long)]
        dsh_state_dir: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        instances: Option<u32>,
        #[arg(long)]
        session_reuse: Option<String>,
    },
    /// Launch independent worker DSH processes in parallel from Agent-Admin managed worker pool
    LaunchWorkers {
        /// Select exactly one existing Agent Admin pool member for a bounded run.
        #[arg(long)]
        member_id: Option<String>,
        #[arg(value_name = "TASK_ID")]
        task_id_pos: Option<String>,
        #[arg(long = "task-id")]
        task_id_flag: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long, default_value_t = 8)]
        max_workers: usize,
        #[arg(long)]
        assignments_file: Option<PathBuf>,
        #[arg(long)]
        prompt: Option<String>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        infinite: bool,
        #[arg(long, default_value_t = 30)]
        rest_secs: u64,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Offline history check for an approved rolling handoff. Reads the expected binding from stdin.
    #[command(hide = true)]
    CheckWorkerHistory,
    /// Internal foreground infinite worker runner loop (invoked by `task launch-workers`)
    WorkerLoop {
        #[arg(long)]
        spec_file: PathBuf,
        /// Owner only. Leave a legacy interrupted round unresolved and start a new round after it.
        #[arg(long)]
        after_interrupted_round: Option<u64>,
        /// Owner adjudicated a pre-boot local interruption. Preserve it and use a fresh session at N+1.
        #[arg(long, conflicts_with = "after_interrupted_round")]
        fresh_after_reboot: Option<u64>,
        /// Restrict a recovered submit executor to independent local review only.
        #[arg(long, requires = "fresh_after_reboot")]
        local_review_only: bool,
    },
}

#[derive(Subcommand)]
enum WorkCmd {
    Add {
        #[arg(long)]
        task_id: String,
        #[arg(long)]
        local_id: Option<String>,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, default_value = "implementer")]
        role_id: String,
        #[arg(long = "dep")]
        dependencies: Vec<String>,
        #[arg(long)]
        expected_artifact: Option<String>,
        #[arg(long, default_value = "1.0.0")]
        required_version: String,
    },
    List {
        task_id: String,
    },
    Show {
        work_item_id: String,
    },
    Unblock {
        work_item_id: String,
        #[arg(long)]
        reason: String,
    },
    Rework {
        work_item_id: String,
        #[arg(long)]
        local_id: String,
        #[arg(long)]
        description: String,
    },
}

#[derive(Subcommand)]
enum RunCmd {
    Tick,
    RunIdle {
        #[arg(long, default_value_t = 16)]
        max_ticks: usize,
    },
    List {
        task_id: Option<String>,
    },
}

#[derive(Subcommand)]
enum LedgerCmd {
    List {
        task_id: Option<String>,
    },
    Reconcile {
        op_id: String,
        #[arg(long)]
        provider_id: Option<String>,
    },
    Resolve {
        op_id: String,
        #[arg(long)]
        confirmed_success: bool,
        #[arg(long)]
        note: String,
    },
}

#[derive(Subcommand)]
enum EvalCmd {
    VerifyEvidence {
        evidence_id: String,
        #[arg(long)]
        criterion_id: Option<String>,
    },
    VerifyDelivery {
        work_item_id: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        sha256: String,
    },
    Accept {
        work_item_id: String,
    },
    Report {
        task_id: String,
    },
    Reuse {
        work_item_id: String,
        prior_eval_id: String,
    },
}

#[derive(Subcommand)]
enum HandoffCmd {
    Checkpoint {
        task_id: String,
        #[arg(long = "decision")]
        decisions: Vec<String>,
        #[arg(long = "next")]
        next_steps: Vec<String>,
        #[arg(long)]
        summary: Option<String>,
    },
    Build {
        task_id: String,
        #[arg(long, default_value = "implementer")]
        role_id: String,
    },
}

#[derive(Subcommand)]
enum KnowledgeCmd {
    Add {
        #[arg(long)]
        task_id: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        content: String,
        #[arg(long, default_value_t = false)]
        public: bool,
    },
    Search {
        #[arg(long)]
        task_id: String,
        #[arg(long)]
        query: Option<String>,
    },
}

#[derive(Subcommand)]
enum ProviderCmd {
    List,
    Probe {
        provider_id: String,
    },
    RegisterAgent {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        provider_id: String,
        #[arg(long = "role")]
        roles: Vec<String>,
    },
}

#[derive(Subcommand)]
enum ReleaseCmd {
    List,
    Propose {
        #[arg(long)]
        task_id: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        hypothesis: String,
        #[arg(long)]
        version_label: String,
        #[arg(long)]
        artifact_ref: Option<String>,
        #[arg(long)]
        comparison_eval_id: Option<String>,
    },
    ShadowVerify {
        release_id: String,
    },
    RegisterBaseline {
        #[arg(long)]
        binary: PathBuf,
        #[arg(long, default_value = "V0.0.0")]
        release_id: String,
    },
    BenchmarkBaseline {
        #[arg(long)]
        worktree: PathBuf,
        #[arg(long, default_value = "V0.0.0")]
        release_id: String,
        #[arg(long)]
        binary: Option<PathBuf>,
        #[arg(long)]
        test_cmd: Option<PathBuf>,
        #[arg(long = "test-arg")]
        test_args: Vec<String>,
        #[arg(long, default_value_t = 10)]
        bench_samples: usize,
        #[arg(long)]
        commit_sha: Option<String>,
    },
    EvaluateCandidate {
        release_id: String,
        #[arg(long)]
        task_id: String,
        #[arg(long)]
        work_item_id: String,
        #[arg(long)]
        worktree: PathBuf,
        #[arg(long)]
        baseline_worktree: Option<PathBuf>,
        #[arg(long)]
        binary: Option<PathBuf>,
        #[arg(long)]
        test_cmd: Option<PathBuf>,
        #[arg(long = "test-arg")]
        test_args: Vec<String>,
        #[arg(long, default_value_t = 10)]
        bench_samples: usize,
        #[arg(long)]
        commit_sha: Option<String>,
    },
    Switch {
        release_id: String,
        #[arg(long, default_value = "controlled candidate adoption")]
        reason: String,
        #[arg(long)]
        repo_worktree: Option<PathBuf>,
    },
    Rollback {
        target_release_id: String,
        #[arg(long, default_value = "controlled rollback")]
        reason: String,
    },
}

#[derive(Deserialize)]
struct BootstrapFile {
    task: BootstrapTask,
    #[serde(default)]
    acceptance_criteria: Vec<BootstrapCriterion>,
    #[serde(default)]
    work_items: Vec<BootstrapWorkItem>,
}

#[derive(Deserialize)]
struct BootstrapTask {
    id: String,
    title: String,
    kind: String,
    priority: u32,
    objective: String,
    #[serde(default)]
    constraints: Vec<String>,
}

#[derive(Deserialize)]
struct BootstrapCriterion {
    id: String,
    description: String,
    min_evidence_origin: String,
    requires_verified: bool,
    requires_independent_review: bool,
}

#[derive(Deserialize)]
struct BootstrapWorkItem {
    id: String,
    title: String,
    description: String,
    role_id: String,
    #[serde(default)]
    dependencies: Vec<String>,
    resource_scope: String,
    resource_mode: String,
    #[serde(default)]
    expected_artifact_name: Option<String>,
    #[serde(default)]
    expected_artifact_kind: Option<String>,
}

const DEFAULT_TASK000_TOML: &str = include_str!("../../../examples/task000_bootstrap.toml");

fn is_inside_git_repo(path: &Path) -> bool {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut cur: Option<&Path> = Some(abs.as_path());
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return true;
        }
        cur = dir.parent();
    }
    false
}

fn print_out<T: serde::Serialize>(json_mode: bool, value: &T, human: &str) -> Result<()> {
    if json_mode {
        println!("{}", serde_json::to_string_pretty(value)?);
    } else {
        println!("{human}");
    }
    Ok(())
}

fn absolutize_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    }
}

fn is_path_inside_dir(candidate: &Path, dir: &Path) -> bool {
    let abs_dir = absolutize_path(dir);
    let abs_cand = absolutize_path(candidate);
    let canon_dir = std::fs::canonicalize(&abs_dir).unwrap_or(abs_dir);
    let canon_cand = abs_cand
        .parent()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .map(|cp| match abs_cand.file_name() {
            Some(f) => cp.join(f),
            None => cp,
        })
        .unwrap_or(abs_cand);
    canon_cand == canon_dir || canon_cand.starts_with(&canon_dir)
}

fn default_owner_token_path(data_dir: &Path) -> PathBuf {
    let abs = absolutize_path(data_dir);
    let canon = std::fs::canonicalize(&abs).unwrap_or(abs);
    let digest = sha256_hex(canon.to_string_lossy().as_bytes());
    let short_hash = &digest[..16];

    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|p| p.join("LLMRSIHarness").join("secrets"))
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .map(PathBuf::from)
                .map(|p| p.join(".llmrsi-secrets"))
        })
        .unwrap_or_else(|| std::env::temp_dir().join("llmrsi-secrets"));

    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .map(|p| p.join("llmrsi-harness").join("secrets"))
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .map(|p| p.join(".config").join("llmrsi-harness").join("secrets"))
        })
        .unwrap_or_else(|| std::env::temp_dir().join("llmrsi-secrets"));

    base.join(format!("{short_hash}.owner-token"))
}

fn write_owner_token_file(path: &Path, token: &str) -> Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    std::fs::write(path, format!("{token}\n"))
        .with_context(|| format!("write owner token file '{}'", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        if let Ok(user) = std::env::var("USERNAME") {
            if !user.is_empty() {
                let mut icacls_cmd = std::process::Command::new("icacls");
                icacls_cmd
                    .arg(path)
                    .args(["/inheritance:r", "/grant:r", &format!("{user}:(F)")])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
                {
                    use std::os::windows::process::CommandExt;
                    const CREATE_NO_WINDOW: u32 = 0x08000000;
                    icacls_cmd.creation_flags(CREATE_NO_WINDOW);
                }
                let _ = icacls_cmd.status();
            }
        }
    }
    Ok(())
}

fn resolve_dsh_config(cli: &Cli, policy: Option<&AutonomousPolicy>) -> Result<Option<DshConfig>> {
    if cli.dsh_workdir.is_none() && cli.dsh_config.is_none() {
        return Ok(None);
    }
    let workdir = match &cli.dsh_workdir {
        Some(w) => w.clone(),
        None => {
            let cfg_path = cli.dsh_config.as_ref().expect("checked above");
            let raw = std::fs::read_to_string(cfg_path)
                .with_context(|| format!("read --dsh-config '{}'", cfg_path.display()))?;
            let val: serde_json::Value = serde_json::from_str(&raw)
                .with_context(|| format!("parse --dsh-config '{}'", cfg_path.display()))?;
            val.get("workdir")
                .and_then(|v| v.as_str())
                .map(PathBuf::from)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "--dsh-workdir omitted and '{}' lacks a 'workdir' string",
                        cfg_path.display()
                    )
                })?
        }
    };
    let state_dir = cli
        .dsh_state_dir
        .clone()
        .unwrap_or_else(|| cli.data_dir.join("dsh-state"));
    let mut cfg = DshConfig::new(state_dir, workdir);
    if let Some(ref bin) = cli.dsh_bridge_bin {
        cfg.bridge_bin = bin.clone();
    }
    cfg.config_path = cli.dsh_config.clone();
    cfg.provider = cli.dsh_provider.clone();
    cfg.model = cli.dsh_model.clone();
    cfg.effort = cli.dsh_effort.as_deref().map(capped_effort).map(String::from);
    cfg.upstream_url = cli.dsh_upstream_url.clone();
    if let Some(perm) = cli.dsh_permission_mode.clone() {
        cfg.permission_mode = Some(perm);
    }
    cfg.audit_proxy = cli.dsh_audit_proxy;
    cfg.allowed_worktree_root = cli.dsh_allowed_worktree_root.clone();
    if let Some(secs) = cli.dsh_timeout_secs {
        cfg.timeout_secs = secs;
    }
    if let Some(pol) = policy {
        if pol.isolation_mode == IsolationMode::ExternalSandbox {
            if pol.sandbox_command.is_empty() {
                bail!("AutonomousPolicy specifies ExternalSandbox but sandbox_command is empty");
            }
            cfg.sandbox_command = pol.sandbox_command.clone();
            cfg.require_sandbox = true;
        }
    }
    Ok(Some(cfg))
}

fn main() -> Result<()> {
    let handle = std::thread::Builder::new()
        .name("rsi-main".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(8 * 1024 * 1024)
                .build()
                .map_err(anyhow::Error::from)?
                .block_on(async_main())
        })
        .context("spawn rsi-main thread")?;
    handle
        .join()
        .map_err(|_| anyhow::anyhow!("rsi-main thread panicked"))?
}

async fn async_main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    if let Commands::Task {
        action: TaskCmd::CheckWorkerHistory,
    } = &cli.command
    {
        // A candidate must be able to inspect its predecessor's history without
        // opening the live store, initiating recovery, or taking a Worker lock.
        let next =
            worker_checkpoint::check_handoff(&std::env::current_dir()?, std::io::stdin().lock())
                .map_err(|_| anyhow::anyhow!("Worker history preflight failed"))?;
        println!("worker-history-v1 {next}");
        return Ok(());
    }
    if !cli.allow_in_repo_data_dir && is_inside_git_repo(&cli.data_dir) {
        bail!(
            "refusing to place runtime data inside a Git repository ({}); pass an out-of-repo --data-dir or LLMRSI_DATA_DIR",
            cli.data_dir.display()
        );
    }

    if let Commands::Dashboard(args) = cli.command {
        let mut cfg = DashboardServerConfig::new(&cli.data_dir, args.port);
        cfg.bind_addr = args.bind;
        cfg.poll_ms = args.poll_ms.max(100);
        cfg.overview_refresh_secs = args.overview_refresh_secs;
        cfg.ui_override = args.ui_override;
        eprintln!(
            "Starting LLMRSIHarness live dashboard on http://{}:{} (data_dir={})",
            cfg.bind_addr,
            cfg.port,
            cfg.data_dir.display()
        );
        serve_dashboard(cfg)?;
        return Ok(());
    }

    let persisted_policy: Option<AutonomousPolicy> =
        match rsi_storage::SqliteStore::read_meta_readonly(&cli.data_dir, "autonomous_policy")? {
            Some(raw) => Some(
                serde_json::from_str(&raw)
                    .context("parse persisted AutonomousPolicy from state.db")?,
            ),
            None => None,
        };

    if let Commands::Task { ref action } = cli.command {
        match action {
            TaskCmd::Stop {
                task_id_pos,
                task_id_flag,
            } => {
                let tid = resolve_task_id_arg(task_id_pos.as_deref(), task_id_flag.as_deref())?;
                return handle_task_stop(&cli, &tid);
            }
            TaskCmd::Status {
                task_id_pos,
                task_id_flag,
            } => {
                let tid = task_id_flag.as_deref().or(task_id_pos.as_deref());
                return handle_task_status(&cli, tid);
            }
            TaskCmd::Start {
                task_id_pos,
                task_id_flag,
                foreground,
                guard_startup,
            } => {
                let tid = resolve_task_id_arg(task_id_pos.as_deref(), task_id_flag.as_deref())?;
                if *guard_startup
                    && (!cfg!(windows) || cli.shadow_mode || tid != "TASK-RSI-HARNESS-GUARD")
                {
                    bail!("startup recovery requires the registered Windows Guard");
                }
                let store = rsi_storage::SqliteStore::open(&cli.data_dir)?;
                let cfg = store
                    .get_task_runner_config(&tid)?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "no TaskRunnerConfig persisted for '{tid}'; run `rsi target run-loop --task-id {tid} ...` once to register its config"
                        )
                    })?;
                if *guard_startup
                    && (cfg.task_id != tid
                        || !cfg.infinite
                        || store.get_task(&tid)?.status != rsi_core::TaskStatus::Active)
                {
                    bail!("inactive Guard");
                }
                drop(store);
                return handle_task_start(&cli, &cfg, *foreground, *guard_startup).await;
            }
            TaskCmd::Send {
                task_id_pos,
                task_id_flag,
                message,
                sender,
                idle_offer,
            } => {
                let task_id = resolve_task_id_arg(task_id_pos.as_deref(), task_id_flag.as_deref())?;
                let store = rsi_storage::SqliteStore::open(&cli.data_dir)?;
                let _ = store.get_task(&task_id)?;
                let now = Utc::now();
                let id = if let Some(key) = idle_offer {
                    if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit())
                        || cli.shadow_mode || cli.data_dir.join("STOP").try_exists()?
                        || runner_stop_path(&cli.data_dir, &task_id).try_exists()?
                    {
                        bail!("invalid or stopped idle offer");
                    }
                    format!("tmsg_offer_{}", key.to_ascii_lowercase())
                } else {
                    next_id("tmsg")
                };
                let msg = TaskMessage {
                    id,
                    task_id: task_id.clone(),
                    sender: sender.clone(),
                    body: message.clone(),
                    status: TaskMessageStatus::Pending,
                    reply: None,
                    handled_by_run_id: None,
                    created_at: now,
                    updated_at: now,
                };
                if idle_offer.is_some() {
                    store.insert_idle_offer(&msg)?;
                } else {
                    store.insert_task_message(&msg)?;
                }
                return print_out(
                    cli.json,
                    &msg,
                    &format!("Sent message {} to {} (status=Pending)", msg.id, task_id),
                );
            }
            TaskCmd::Inbox {
                task_id_pos,
                task_id_flag,
                status,
            } => {
                let task_id = resolve_task_id_arg(task_id_pos.as_deref(), task_id_flag.as_deref())?;
                let filter = match status.as_deref().map(|s| s.to_ascii_lowercase()).as_deref() {
                    Some("pending") => Some(TaskMessageStatus::Pending),
                    Some("processing") => Some(TaskMessageStatus::Processing),
                    Some("applied") => Some(TaskMessageStatus::Applied),
                    Some("rejected") => Some(TaskMessageStatus::Rejected),
                    Some(other) => bail!("unknown inbox status filter '{other}'"),
                    None => None,
                };
                let store = rsi_storage::SqliteStore::open(&cli.data_dir)?;
                let msgs = store.list_task_messages(&task_id, filter)?;
                let summary = if msgs.is_empty() {
                    format!("Inbox for {task_id} is empty.")
                } else {
                    msgs.iter()
                        .map(|m| {
                            format!(
                                "[{}] {:?} from {}: {}{}",
                                m.id,
                                m.status,
                                m.sender,
                                m.body,
                                m.reply
                                    .as_deref()
                                    .map(|r| format!("\n  -> reply: {r}"))
                                    .unwrap_or_default()
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                return print_out(cli.json, &msgs, &summary);
            }
            TaskCmd::Org {
                task_id_pos,
                task_id_flag,
                workspace_root,
                dsh_state_dir,
                role,
                instances,
                session_reuse,
            } => {
                let task_id = resolve_task_id_arg(task_id_pos.as_deref(), task_id_flag.as_deref())?;
                let store = rsi_storage::SqliteStore::open(&cli.data_dir)?;
                let mut org = store
                    .get_task_org_state(&task_id)?
                    .unwrap_or_else(|| default_task_org_state(&task_id, None, None));
                let mut changed = false;
                if let Some(ws) = workspace_root {
                    org.workspace_root = ws.clone();
                    changed = true;
                }
                if let Some(ds) = dsh_state_dir {
                    org.dsh_state_dir = Some(ds.clone());
                    changed = true;
                }
                if let Some(rname) = role {
                    let reuse = match session_reuse
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase())
                        .as_deref()
                    {
                        Some("fresh") | Some("freshsession") => SessionReusePolicy::FreshSession,
                        _ => SessionReusePolicy::ReuseSession,
                    };
                    let cnt = instances.unwrap_or(1).max(1);
                    if let Some(existing) = org.roles.iter_mut().find(|r| r.role_id == *rname) {
                        existing.instance_count = cnt;
                        existing.session_reuse = reuse;
                    } else {
                        org.roles.push(TaskRoleSpec {
                            role_id: rname.clone(),
                            instance_count: cnt,
                            session_reuse: reuse,
                            session_ids: Vec::new(),
                            active_count: 0,
                            notes: None,
                        });
                    }
                    changed = true;
                }
                if changed {
                    org.updated_at = Utc::now();
                    store.upsert_task_org_state(&org)?;
                }
                let txt = format!(
                    "Task {} org: ws={} dsh_state={} lead_session={} roles={}",
                    org.task_id,
                    org.workspace_root,
                    org.dsh_state_dir.as_deref().unwrap_or("-"),
                    org.lead_session_id.as_deref().unwrap_or("-"),
                    org.roles
                        .iter()
                        .map(|r| format!(
                            "{}x{}({:?})",
                            r.role_id, r.instance_count, r.session_reuse
                        ))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                return print_out(cli.json, &org, &txt);
            }
            TaskCmd::LaunchWorkers {
                member_id,
                task_id_pos,
                task_id_flag,
                role,
                max_workers,
                assignments_file,
                prompt,
                infinite,
                rest_secs,
                force,
            } => {
                let tid = resolve_task_id_arg(task_id_pos.as_deref(), task_id_flag.as_deref())?;
                return handle_task_launch_workers(
                    &cli,
                    &tid,
                    role.as_deref(),
                    member_id.as_deref(),
                    *max_workers,
                    assignments_file.as_deref(),
                    prompt.as_deref(),
                    *infinite,
                    *rest_secs,
                    *force,
                );
            }
            TaskCmd::WorkerLoop {
                spec_file,
                after_interrupted_round,
                fresh_after_reboot,
                local_review_only,
            } => {
                return handle_task_worker_loop(
                    &cli,
                    spec_file,
                    *after_interrupted_round,
                    *fresh_after_reboot,
                    *local_review_only,
                );
            }
            _ => {}
        }
    }

    if let Commands::AgentAdmin { ref action } = cli.command {
        let store = rsi_storage::SqliteStore::open(&cli.data_dir)?;
        return handle_agent_admin(&cli, &store, action);
    }

    if let Commands::Target {
        action: TargetCmd::RunLoop(ref loop_args),
    } = cli.command
    {
        let continuous = loop_args.infinite
            || (!loop_args.once
                && loop_args.max_steps.is_none()
                && loop_args.max_generations.is_none()
                && rsi_storage::SqliteStore::open(&cli.data_dir)?
                    .get_task(&loop_args.task_id)?
                    .kind
                    == TaskKind::LongRunning);
        if continuous {
            return run_infinite_cli_loop(&cli, persisted_policy.as_ref(), loop_args, false).await;
        }
        if loop_args.max_cycles.is_some()
            || loop_args.total_max_generations.is_some()
            || loop_args.stop_file.is_some()
            || loop_args.wait_for_changes
            || loop_args.sync_active_best_to.is_some()
        {
            bail!("loop controls require a continuous run; specify --infinite explicitly with stage limits");
        }
    }

    if cli.shadow_mode
        && matches!(
            &cli.command,
            Commands::Ledger {
                action: LedgerCmd::Resolve { .. }
            }
        )
    {
        bail!("ledger resolve cannot run in shadow mode");
    }
    let task_scope = infer_task_scope(&cli.command);
    let (kernel, dsh_configured) =
        open_kernel_for_cli_impl(&cli, persisted_policy.as_ref(), task_scope, None)?;

    let principal = match cli.principal_kind {
        CliPrincipalKind::Agent => Principal::agent(&cli.principal_id, None),
        CliPrincipalKind::Owner => {
            let token_path = cli.owner_token_file.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "permission denied: --principal-kind owner requires --owner-token-file or LLMRSI_OWNER_TOKEN_FILE"
                )
            })?;
            let raw_token = std::fs::read_to_string(token_path)
                .with_context(|| format!("read owner token file '{}'", token_path.display()))?;
            kernel.verify_owner_credential(&cli.principal_id, &raw_token)?
        }
    };

    if let Some(ref exp_rel) = cli.expected_release_id {
        let active = kernel.upgrade.active_release()?;
        if &active.id != exp_rel {
            bail!(
                "active release mismatch: expected '{}', database has '{}'",
                exp_rel,
                active.id
            );
        }
    }
    if let Some(ref exp_sha) = cli.expected_binary_sha256 {
        let exe_path = std::env::current_exe().context("resolve current executable")?;
        let exe_bytes = std::fs::read(&exe_path)
            .with_context(|| format!("read executable '{}'", exe_path.display()))?;
        let actual_sha = sha256_hex(&exe_bytes);
        if &actual_sha != exp_sha {
            bail!(
                "running binary checksum mismatch for '{}': expected {}, got {}",
                exe_path.display(),
                exp_sha,
                actual_sha
            );
        }
    }

    match cli.command {
        Commands::Init {
            owner_token_out,
            baseline_binary,
        } => {
            let mut token_out_written = None;
            if !kernel.has_owner_credential()? {
                let token = rsi_core::id::new_secret_token();
                let out_path =
                    owner_token_out.unwrap_or_else(|| default_owner_token_path(&cli.data_dir));
                if is_path_inside_dir(&out_path, &cli.data_dir) || is_inside_git_repo(&out_path) {
                    bail!(
                        "refusing --owner-token-out '{}' inside data_dir or a Git repository; store owner token in a private location unreadable to agents",
                        out_path.display()
                    );
                }
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                write_owner_token_file(&out_path, &token)?;
                kernel.init_owner_credential(&token)?;
                token_out_written = Some(out_path);
            }
            let bin_to_reg = match baseline_binary {
                Some(p) => p,
                None => std::env::current_exe().context("resolve current executable for V0.0.0")?,
            };
            let active = kernel
                .upgrade
                .register_initial_binary_if_missing(&bin_to_reg)?;
            let payload = serde_json::json!({
                "active_release": active,
                "owner_token_file": token_out_written.as_ref().map(|p| p.display().to_string()),
            });
            print_out(
                cli.json,
                &payload,
                &format!(
                    "Initialized runtime at {} (active release: {}, owner_token_file: {})",
                    cli.data_dir.display(),
                    active.id,
                    token_out_written
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "already-initialized".to_string())
                ),
            )?;
        }
        Commands::BootstrapTask000 {
            spec,
            demo_simulated,
        } => {
            if !principal.is_owner() {
                bail!("permission denied: bootstrap-task000 requires --principal-kind owner with valid --owner-token-file");
            }
            let raw = match spec {
                Some(path) => std::fs::read_to_string(&path)
                    .with_context(|| format!("read bootstrap spec {}", path.display()))?,
                None => DEFAULT_TASK000_TOML.to_string(),
            };
            let parsed: BootstrapFile = toml::from_str(&raw).context("parse bootstrap TOML")?;
            let kind = if parsed.task.kind.eq_ignore_ascii_case("LongRunning") {
                TaskKind::LongRunning
            } else {
                TaskKind::OneShot
            };

            let (allowed_providers, allow_ext, min_origin) = if demo_simulated {
                (vec!["test-double".into()], false, EvidenceOrigin::Simulated)
            } else if dsh_configured {
                (
                    vec!["dsh".into(), "local-cmd".into(), "jsonrpc-echo".into()],
                    true,
                    EvidenceOrigin::Observed,
                )
            } else {
                (
                    vec!["local-cmd".into(), "jsonrpc-echo".into()],
                    false,
                    EvidenceOrigin::Observed,
                )
            };

            let criteria = parsed
                .acceptance_criteria
                .into_iter()
                .map(|c| {
                    let parsed_origin = match c.min_evidence_origin.as_str() {
                        "Observed" => EvidenceOrigin::Observed,
                        "Estimated" => EvidenceOrigin::Estimated,
                        _ => EvidenceOrigin::Simulated,
                    };
                    AcceptanceCriterion {
                        id: c.id,
                        description: c.description,
                        min_evidence_origin: if demo_simulated {
                            min_origin
                        } else {
                            parsed_origin.max(min_origin)
                        },
                        requires_verified: c.requires_verified,
                        requires_independent_review: c.requires_independent_review,
                        verification_kind: Default::default(),
                    }
                })
                .collect();

            let task = kernel.create_task(CreateTaskParams {
                id: parsed.task.id.clone(),
                title: parsed.task.title,
                kind,
                priority: parsed.task.priority,
                objective: parsed.task.objective,
                constraints: parsed.task.constraints,
                acceptance_criteria: criteria,
                delivery_requirements: vec![],
                roles: vec![
                    RoleSpec {
                        role_id: "architect".into(),
                        responsibilities: vec!["define handoff".into()],
                        allowed_actions: vec!["read".into(), "propose".into()],
                        independent_reviewer: false,
                    },
                    RoleSpec {
                        role_id: "implementer".into(),
                        responsibilities: vec!["implement work items".into()],
                        allowed_actions: vec!["write_worktree".into()],
                        independent_reviewer: false,
                    },
                    RoleSpec {
                        role_id: "evaluator".into(),
                        responsibilities: vec!["verify".into()],
                        allowed_actions: vec!["evaluate".into()],
                        independent_reviewer: true,
                    },
                    RoleSpec {
                        role_id: "maintainer".into(),
                        responsibilities: vec!["adopt or reject".into()],
                        allowed_actions: vec!["switch".into(), "rollback".into()],
                        independent_reviewer: true,
                    },
                ],
                allowed_providers,
                allow_external_dispatch: allow_ext,
                allow_self_modification: true,
                allow_proposals: true,
                resources: ResourceBudgetSpec {
                    max_tokens: Some(100_000),
                    max_cost_usd_micros: Some(10_000_000),
                    max_wall_ms: Some(600_000),
                    max_gpu_ms: None,
                    max_external_requests: Some(20),
                    max_concurrency: 4,
                    block_on_unknown_usage: false,
                },
                access_scope: AccessScope::TaskPrivate(parsed.task.id.clone()),
                allow_cross_task_read: true,
                allow_export: false,
                authorized_by: principal.id.clone(),
                reason: "Initial TASK-000 bootstrap".into(),
            })?;

            if demo_simulated {
                kernel.register_agent(
                    Some("agt_sim_default".into()),
                    "sim-worker",
                    "test-double",
                    vec![
                        "architect".into(),
                        "implementer".into(),
                        "evaluator".into(),
                        "maintainer".into(),
                    ],
                )?;
            } else {
                if dsh_configured {
                    kernel.register_agent(
                        Some("agt_dsh_implementer".into()),
                        "dsh-worker",
                        "dsh",
                        vec!["architect".into(), "implementer".into()],
                    )?;
                }
                if cli.local_cmd_program.is_some() {
                    kernel.register_agent(
                        Some("agt_local_cmd".into()),
                        "local-cmd-worker",
                        "local-cmd",
                        vec![
                            "architect".into(),
                            "implementer".into(),
                            "evaluator".into(),
                            "maintainer".into(),
                        ],
                    )?;
                }
            }

            for wi in parsed.work_items {
                let mode = match wi.resource_mode.as_str() {
                    "ExclusiveWrite" => LeaseMode::ExclusiveWrite,
                    _ => LeaseMode::SharedRead,
                };
                let expected_art = if let Some(ref name) = wi.expected_artifact_name {
                    let kind = match wi.expected_artifact_kind.as_deref() {
                        Some("Report") => ArtifactKind::Report,
                        Some("Binary") => ArtifactKind::Binary,
                        Some("Patch") => ArtifactKind::Patch,
                        _ => ArtifactKind::Log,
                    };
                    ExpectedArtifactSpec {
                        name: name.clone(),
                        kind,
                        required_version: "1.0.0".into(),
                        delivery_target: None,
                    }
                } else if demo_simulated {
                    ExpectedArtifactSpec {
                        name: "deliverable.txt".into(),
                        kind: ArtifactKind::Report,
                        required_version: "1.0.0".into(),
                        delivery_target: None,
                    }
                } else if dsh_configured
                    && matches!(wi.role_id.as_str(), "architect" | "implementer")
                {
                    ExpectedArtifactSpec {
                        name: "dsh-result.txt".into(),
                        kind: ArtifactKind::Report,
                        required_version: "1.0.0".into(),
                        delivery_target: None,
                    }
                } else if wi.role_id == "evaluator" {
                    ExpectedArtifactSpec {
                        name: "verification-report.log".into(),
                        kind: ArtifactKind::Log,
                        required_version: "1.0.0".into(),
                        delivery_target: None,
                    }
                } else if wi.role_id == "maintainer" {
                    ExpectedArtifactSpec {
                        name: "comparison-report.log".into(),
                        kind: ArtifactKind::Log,
                        required_version: "1.0.0".into(),
                        delivery_target: None,
                    }
                } else {
                    ExpectedArtifactSpec {
                        name: "command-output.log".into(),
                        kind: ArtifactKind::Log,
                        required_version: "1.0.0".into(),
                        delivery_target: None,
                    }
                };
                kernel.add_work_item(AddWorkItemParams {
                    local_id: Some(wi.id),
                    task_id: task.id.clone(),
                    title: wi.title,
                    description: wi.description,
                    role_id: wi.role_id,
                    assigned_agent_id: None,
                    dependencies: wi.dependencies,
                    resource_requests: vec![ResourceRequest {
                        resource_id: "workspace".into(),
                        scope: wi.resource_scope,
                        mode,
                        ttl_ms: 30_000,
                    }],
                    expected_artifacts: vec![expected_art],
                    acceptance_criterion_ids: vec![],
                    estimated_usage: None,
                })?;
            }

            print_out(
                cli.json,
                &task,
                &format!(
                    "Bootstrapped {} (demo_simulated={})",
                    task.id, demo_simulated
                ),
            )?;
        }
        Commands::Task { action } => match action {
            TaskCmd::Create {
                id,
                title,
                objective,
                kind,
                priority,
                allowed_providers,
                allow_self_modification,
                allow_proposals,
                with_presenter_role,
                max_tokens,
                max_external_requests,
            } => {
                if !principal.is_owner() {
                    bail!("permission denied: task create requires --principal-kind owner with valid --owner-token-file");
                }
                let providers = if allowed_providers.is_empty() {
                    vec!["local-cmd".into()]
                } else {
                    allowed_providers
                };
                let roles = if with_presenter_role {
                    vec![default_presenter_role_spec()]
                } else {
                    vec![]
                };
                let is_dsh = providers.iter().any(|p| p == "dsh");
                let task = kernel.create_task(CreateTaskParams {
                    id: id.clone(),
                    title,
                    kind: kind.into(),
                    priority,
                    objective,
                    constraints: vec![],
                    acceptance_criteria: vec![],
                    delivery_requirements: vec![],
                    roles,
                    allowed_providers: providers,
                    allow_external_dispatch: true,
                    allow_self_modification: allow_self_modification || id == "TASK-000",
                    allow_proposals: allow_proposals || id == "TASK-000",
                    resources: ResourceBudgetSpec {
                        max_tokens: if is_dsh {
                            max_tokens
                        } else {
                            Some(max_tokens.unwrap_or(50_000))
                        },
                        max_cost_usd_micros: if is_dsh { None } else { Some(5_000_000) },
                        max_wall_ms: if is_dsh { None } else { Some(300_000) },
                        max_gpu_ms: None,
                        max_external_requests: if is_dsh {
                            max_external_requests
                        } else {
                            Some(max_external_requests.unwrap_or(10))
                        },
                        max_concurrency: 2,
                        block_on_unknown_usage: false,
                    },
                    access_scope: AccessScope::TaskPrivate(id),
                    allow_cross_task_read: false,
                    allow_export: false,
                    authorized_by: principal.id.clone(),
                    reason: "cli create".into(),
                })?;

                // Auto-allocate a dedicated lead/worker session via Agent-Admin;
                // if Agent-Admin is absent, fall back to a standing shared session.
                let has_agent_admin = kernel.store.get_task("TASK-AGENT-ADMIN").is_ok()
                    || kernel
                        .store
                        .get_managed_session("mses_shared_agent_admin")?
                        .is_some();
                let mut org = default_task_org_state(&task.id, None, None);
                if has_agent_admin {
                    let now = Utc::now();
                    let sid = next_id("mses");
                    let rec = ManagedSessionRecord {
                        id: sid.clone(),
                        dsh_session_id: None,
                        class: ManagedSessionClass::Worker,
                        role_id: "implementer".to_string(),
                        owner_task_id: Some(task.id.clone()),
                        shared_by_tasks: Vec::new(),
                        workspace_root: org.workspace_root.clone(),
                        dsh_state_dir: org.dsh_state_dir.clone(),
                        session_reuse: SessionReusePolicy::ReuseSession,
                        status: ManagedSessionStatus::Active,
                        notes: Some(format!(
                            "Auto-allocated via Agent-Admin on create of {}",
                            task.id
                        )),
                        created_at: now,
                        updated_at: now,
                    };
                    kernel
                        .store
                        .upsert_managed_session(&rec, "SessionAllocated")?;
                    let _ = sync_managed_session_agent(&kernel.store, &rec);
                    org.lead_session_id = Some(sid);
                    org.updated_at = now;
                    kernel.store.upsert_task_org_state(&org)?;
                } else if let Some(mut shared) = kernel
                    .store
                    .get_managed_session("mses_shared_relay")?
                    .or(kernel.store.get_managed_session("mses_shared_knowledge")?)
                {
                    if !shared.shared_by_tasks.iter().any(|t| t == &task.id) {
                        shared.shared_by_tasks.push(task.id.clone());
                        shared.updated_at = Utc::now();
                        kernel
                            .store
                            .upsert_managed_session(&shared, "SessionSharedBound")?;
                    }
                    org.lead_session_id = Some(shared.id);
                    org.updated_at = Utc::now();
                    kernel.store.upsert_task_org_state(&org)?;
                }

                print_out(cli.json, &task, &format!("Created task {}", task.id))?;
            }
            TaskCmd::List => {
                let tasks = kernel.store.list_tasks()?;
                let summary = tasks
                    .iter()
                    .map(|t| format!("{} [{:?}] ({:?}) - {}", t.id, t.kind, t.status, t.title))
                    .collect::<Vec<_>>()
                    .join("\n");
                print_out(cli.json, &tasks, &summary)?;
            }
            TaskCmd::Show { task_id } => {
                let task = kernel.store.get_task(&task_id)?;
                let goal = kernel.store.get_goal_revision(&task.current_goal_rev_id)?;
                let harness = kernel
                    .store
                    .get_harness_revision(&task.current_harness_rev_id)?;
                let payload = serde_json::json!({
                    "task": task,
                    "goal": goal,
                    "harness": harness,
                });
                print_out(cli.json, &payload, &serde_json::to_string_pretty(&payload)?)?;
            }
            TaskCmd::ReviseGoal {
                task_id,
                objective,
                reason,
            } => {
                let cur_task = kernel.store.get_task(&task_id)?;
                let cur_goal = kernel
                    .store
                    .get_goal_revision(&cur_task.current_goal_rev_id)?;
                let (new_goal, impact) = kernel.revisions.revise_goal(
                    &task_id,
                    &principal,
                    objective,
                    cur_goal.constraints,
                    cur_goal.acceptance_criteria,
                    cur_goal.delivery_requirements,
                    reason,
                    RevisionDisposition::Replan,
                    &kernel.budget,
                )?;
                let payload = serde_json::json!({ "goal": new_goal, "impact": impact });
                print_out(
                    cli.json,
                    &payload,
                    &format!("Revised goal for {task_id} -> v{}", new_goal.version),
                )?;
            }
            TaskCmd::ReviseHarness {
                task_id,
                max_tokens,
                max_wall_ms,
                allow_external_dispatch,
                reason,
            } => {
                let cur_task = kernel.store.get_task(&task_id)?;
                let cur_h = kernel
                    .store
                    .get_harness_revision(&cur_task.current_harness_rev_id)?;
                let mut res = cur_h.resources;
                if let Some(m) = max_tokens {
                    res.max_tokens = Some(m);
                }
                if let Some(w) = max_wall_ms {
                    res.max_wall_ms = Some(w);
                }
                let mut cap = cur_h.capabilities;
                if let Some(ext) = allow_external_dispatch {
                    cap.allow_external_dispatch = ext;
                }
                let (new_h, impact) = kernel.revisions.revise_harness(
                    &task_id,
                    &principal,
                    None,
                    None,
                    Some(cap),
                    Some(res),
                    None,
                    None,
                    None,
                    reason,
                    RevisionDisposition::Continue,
                    &kernel.budget,
                )?;
                let payload = serde_json::json!({ "harness": new_h, "impact": impact });
                print_out(
                    cli.json,
                    &payload,
                    &format!("Revised harness for {task_id} -> v{}", new_h.version),
                )?;
            }
            TaskCmd::Send { .. }
            | TaskCmd::Inbox { .. }
            | TaskCmd::Start { .. }
            | TaskCmd::Stop { .. }
            | TaskCmd::Status { .. }
            | TaskCmd::Org { .. }
            | TaskCmd::LaunchWorkers { .. }
            | TaskCmd::CheckWorkerHistory
            | TaskCmd::WorkerLoop { .. } => unreachable!(),
        },
        Commands::Work { action } => match action {
            WorkCmd::Add {
                task_id,
                local_id,
                title,
                description,
                role_id,
                dependencies,
                expected_artifact,
                required_version,
            } => {
                let expected_artifacts = match expected_artifact {
                    Some(name) => vec![ExpectedArtifactSpec {
                        name,
                        kind: ArtifactKind::Log,
                        required_version,
                        delivery_target: None,
                    }],
                    None => vec![],
                };
                let wi = kernel.add_work_item(AddWorkItemParams {
                    local_id,
                    task_id,
                    title,
                    description,
                    role_id,
                    assigned_agent_id: None,
                    dependencies,
                    resource_requests: vec![],
                    expected_artifacts,
                    acceptance_criterion_ids: vec![],
                    estimated_usage: None,
                })?;
                print_out(
                    cli.json,
                    &wi,
                    &format!("Added work item {} ({})", wi.id, wi.local_id),
                )?;
            }
            WorkCmd::List { task_id } => {
                let items = kernel.store.list_work_items_for_task(&task_id)?;
                let summary = items
                    .iter()
                    .map(|w| {
                        format!(
                            "{} ({}) [{:?}] deps={:?} - {}",
                            w.id, w.local_id, w.status, w.dependencies, w.title
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                print_out(cli.json, &items, &summary)?;
            }
            WorkCmd::Show { work_item_id } => {
                let wi = kernel.store.get_work_item(&work_item_id)?;
                print_out(cli.json, &wi, &serde_json::to_string_pretty(&wi)?)?;
            }
            WorkCmd::Unblock {
                work_item_id,
                reason,
            } => {
                let wi = kernel.unblock_work_item(&work_item_id, &principal, &reason)?;
                print_out(
                    cli.json,
                    &wi,
                    &format!("Unblocked {} -> {:?}", wi.id, wi.status),
                )?;
            }
            WorkCmd::Rework {
                work_item_id,
                local_id,
                description,
            } => {
                let wi = kernel.create_rework_work_item(
                    &work_item_id,
                    &principal,
                    local_id,
                    description,
                )?;
                print_out(
                    cli.json,
                    &wi,
                    &format!("Created rework work item {} ({})", wi.id, wi.local_id),
                )?;
            }
        },
        Commands::Run { action } => match action {
            RunCmd::Tick => {
                let rep = kernel.scheduler.tick().await?;
                print_out(
                    cli.json,
                    &serde_json::json!({
                        "executed_run_ids": rep.executed_run_ids,
                        "review_ready_work_items": rep.review_ready_work_items,
                        "failed_or_blocked_work_items": rep.failed_or_blocked_work_items,
                        "skipped": rep.skipped_due_to_conflict_or_budget,
                    }),
                    &format!(
                        "Tick executed {} run(s), in_review {:?}",
                        rep.executed_run_ids.len(),
                        rep.review_ready_work_items
                    ),
                )?;
            }
            RunCmd::RunIdle { max_ticks } => {
                let reps = kernel.scheduler.run_until_idle(max_ticks).await?;
                let total_runs: usize = reps.iter().map(|r| r.executed_run_ids.len()).sum();
                print_out(
                    cli.json,
                    &serde_json::json!({ "ticks": reps.len(), "total_runs": total_runs }),
                    &format!("Ran {} tick(s), {} total run(s)", reps.len(), total_runs),
                )?;
            }
            RunCmd::List { task_id } => {
                let runs = match task_id {
                    Some(tid) => kernel.store.list_runs_for_task(&tid)?,
                    None => kernel.store.list_all_runs()?,
                };
                let summary = runs
                    .iter()
                    .map(|r| {
                        format!(
                            "{} [{:?}] work={} provider={}",
                            r.id, r.status, r.work_item_id, r.provider_id
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                print_out(cli.json, &runs, &summary)?;
            }
        },
        Commands::Ledger { action } => match action {
            LedgerCmd::List { task_id } => {
                let ops = kernel.store.list_operations(task_id.as_deref())?;
                let summary = ops
                    .iter()
                    .map(|o| {
                        format!(
                            "{} [{:?}] attempts={} key={}",
                            o.id, o.state, o.dispatch_attempts, o.idempotency_key
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                print_out(cli.json, &ops, &summary)?;
            }
            LedgerCmd::Reconcile { op_id, provider_id } => {
                let op = kernel.store.get_operation(&op_id)?;
                let pid = provider_id.unwrap_or(op.provider_id);
                let provider = kernel.providers.get(&pid)?;
                let updated = kernel
                    .ledger
                    .reconcile_operation_readonly(&op_id, provider.as_ref())
                    .await?;
                print_out(
                    cli.json,
                    &updated,
                    &format!("Reconciled {} -> {:?}", updated.id, updated.state),
                )?;
            }
            LedgerCmd::Resolve {
                op_id,
                confirmed_success,
                note,
            } => {
                // The Owner is adjudicating just this operation, not restarting
                // the entire runtime. Exclude its task runner during resolution.
                if !principal.is_owner() || cli.shadow_mode {
                    bail!("ledger resolve requires a non-shadow Owner");
                }
                let operation = kernel.store.get_operation(&op_id)?;
                let _task_lock =
                    rsi_storage::DataDirLock::acquire_for_task(&cli.data_dir, &operation.task_id)?;
                let final_state = if confirmed_success {
                    OperationState::Confirmed
                } else {
                    OperationState::ConfirmedFailed
                };
                let updated = kernel.ledger.resolve_unresolved_operation(
                    &op_id,
                    &principal,
                    &note,
                    final_state,
                )?;
                print_out(
                    cli.json,
                    &updated,
                    &format!("Resolved {} -> {:?}", updated.id, updated.state),
                )?;
            }
        },
        Commands::Eval { action } => match action {
            EvalCmd::VerifyEvidence {
                evidence_id,
                criterion_id,
            } => {
                let verifier = KernelArtifactChecksumVerifier;
                let ev = kernel.verify_evidence(
                    &evidence_id,
                    criterion_id.as_deref(),
                    &principal,
                    &verifier,
                )?;
                print_out(
                    cli.json,
                    &ev,
                    &format!("Verified evidence {} -> {:?}", ev.id, ev.verification),
                )?;
            }
            EvalCmd::VerifyDelivery {
                work_item_id,
                target,
                version,
                sha256,
            } => {
                let verifier = FilesystemDeliveryVerifier;
                let wi = kernel.verify_delivery(
                    &work_item_id,
                    &target,
                    &version,
                    &sha256,
                    &principal,
                    &verifier,
                )?;
                print_out(
                    cli.json,
                    &wi,
                    &format!("Delivery check {} -> {:?}", wi.id, wi.delivery_status),
                )?;
            }
            EvalCmd::Accept { work_item_id } => {
                let (wi, eval) = kernel.evaluate_work_item(&work_item_id, &principal)?;
                let payload = serde_json::json!({ "work_item": wi, "evaluation": eval });
                print_out(
                    cli.json,
                    &payload,
                    &format!(
                        "Evaluated {}: {:?} ({})",
                        wi.id, eval.verdict, eval.rationale
                    ),
                )?;
            }
            EvalCmd::Report { task_id } => {
                let report = kernel.evidence_matrix(&task_id)?;
                print_out(
                    cli.json,
                    &report,
                    &format!(
                        "Evidence matrix for {} | sim_passed={} | obs_passed={} | obs_failed={} | obs_not_run={} | missing_blobs={}",
                        report.task_id,
                        report.simulated_passed_verified,
                        report.observed_passed_verified,
                        report.observed_failed,
                        report.observed_not_run,
                        report.missing_blob_count
                    ),
                )?;
            }
            EvalCmd::Reuse {
                work_item_id,
                prior_eval_id,
            } => {
                let wi = kernel.store.get_work_item(&work_item_id)?;
                let task = kernel.store.get_task(&wi.task_id)?;
                let goal = kernel.store.get_goal_revision(&task.current_goal_rev_id)?;
                let harness = kernel
                    .store
                    .get_harness_revision(&task.current_harness_rev_id)?;
                let prior = kernel
                    .store
                    .list_evaluations_for_task(&task.id)?
                    .into_iter()
                    .find(|e| e.id == prior_eval_id)
                    .context("prior_eval_id not found")?;
                let arts = kernel.store.list_artifacts_for_work_item(&wi.id)?;
                let evs = kernel.store.list_evidences_for_work_item(&wi.id)?;
                let new_eval = AcceptanceEngine::evaluate_cross_revision_reuse(
                    &wi,
                    &goal,
                    &harness,
                    &principal.id,
                    &prior,
                    &arts,
                    &evs,
                    &kernel.blobs,
                );
                kernel.store.insert_evaluation(&new_eval)?;
                print_out(
                    cli.json,
                    &new_eval,
                    &format!(
                        "Cross-revision evaluation {} -> {:?}",
                        new_eval.id, new_eval.verdict
                    ),
                )?;
            }
        },
        Commands::Handoff { action } => match action {
            HandoffCmd::Checkpoint {
                task_id,
                decisions,
                next_steps,
                summary,
            } => {
                let cp = kernel.checkpoints.create_checkpoint(
                    &task_id,
                    decisions,
                    next_steps,
                    vec![],
                    summary,
                )?;
                print_out(cli.json, &cp, &format!("Saved checkpoint {}", cp.id))?;
            }
            HandoffCmd::Build { task_id, role_id } => {
                let pkt = kernel.checkpoints.build_handoff(
                    &task_id,
                    &role_id,
                    &kernel.budget,
                    &kernel.knowledge,
                )?;
                print_out(
                    cli.json,
                    &pkt,
                    &format!(
                        "HandoffPacket for {} role={} work_items={} unresolved_ops={} knowledge={}",
                        pkt.task_id,
                        pkt.target_role_id,
                        pkt.work_items.len(),
                        pkt.unresolved_operations.len(),
                        pkt.authorized_knowledge.len()
                    ),
                )?;
            }
        },
        Commands::Knowledge { action } => match action {
            KnowledgeCmd::Add {
                task_id,
                title,
                content,
                public,
            } => {
                let scope = if public {
                    AccessScope::Public
                } else {
                    AccessScope::TaskPrivate(task_id.clone())
                };
                let entry = kernel.knowledge.add_entry(
                    title,
                    KnowledgeCategory::Fact,
                    content,
                    task_id,
                    "cli",
                    vec![],
                    "general",
                    VerificationStatus::Unverified,
                    8_000,
                    scope,
                )?;
                print_out(cli.json, &entry, &format!("Added knowledge {}", entry.id))?;
            }
            KnowledgeCmd::Search { task_id, query } => {
                let entries = kernel
                    .knowledge
                    .search_for_task(&task_id, query.as_deref(), None)?;
                let summary = entries
                    .iter()
                    .map(|e| format!("{} [{:?}] {}", e.id, e.access_scope, e.title))
                    .collect::<Vec<_>>()
                    .join("\n");
                print_out(cli.json, &entries, &summary)?;
            }
        },
        Commands::Provider { action } => match action {
            ProviderCmd::List => {
                let caps = kernel.providers.list_capabilities();
                let summary = caps
                    .iter()
                    .map(|c| {
                        format!(
                            "{} ({}, {:?}) - {}",
                            c.provider_id, c.provider_kind, c.trust_class, c.verification_note
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                print_out(cli.json, &caps, &summary)?;
            }
            ProviderCmd::Probe { provider_id } => {
                let provider = kernel.providers.get(&provider_id)?;
                let report = provider.probe().await?;
                print_out(
                    cli.json,
                    &report,
                    &format!(
                        "{}: reachable={} verified={} ({})",
                        report.provider_id, report.reachable, report.verified, report.detail
                    ),
                )?;
            }
            ProviderCmd::RegisterAgent {
                id,
                name,
                provider_id,
                roles,
            } => {
                let agt = kernel.register_agent(id, name, provider_id, roles)?;
                print_out(cli.json, &agt, &format!("Registered agent {}", agt.id))?;
            }
        },
        Commands::Release { action } => match action {
            ReleaseCmd::List => {
                let rels = kernel.store.list_runtime_releases()?;
                let summary = rels
                    .iter()
                    .map(|r| format!("{} ({}) [{:?}]", r.id, r.version_label, r.state))
                    .collect::<Vec<_>>()
                    .join("\n");
                print_out(cli.json, &rels, &summary)?;
            }
            ReleaseCmd::Propose {
                task_id,
                target,
                hypothesis,
                version_label,
                artifact_ref,
                comparison_eval_id,
            } => {
                let prop = kernel.upgrade.propose_change(
                    task_id,
                    ImprovementLevel::L4Kernel,
                    target,
                    hypothesis,
                    "improve handoff/runtime reliability",
                    "bounded V0 development cost",
                    "shadow verify + comparison eval",
                    "controlled switch",
                    "rollback preserving operation ledger",
                )?;
                let rel = kernel.upgrade.register_candidate_release(
                    &prop.id,
                    version_label,
                    artifact_ref,
                    comparison_eval_id,
                )?;
                let payload = serde_json::json!({ "proposal": prop, "release": rel });
                print_out(
                    cli.json,
                    &payload,
                    &format!(
                        "Registered candidate release {} ({})",
                        rel.id, rel.version_label
                    ),
                )?;
            }
            ReleaseCmd::ShadowVerify { release_id } => {
                let rep = kernel
                    .upgrade
                    .shadow_verify_candidate(&release_id, ShadowGuard::default())
                    .await?;
                print_out(
                    cli.json,
                    &rep,
                    &format!(
                        "Shadow verified {} (external_dispatch_blocked={}, recovery_ok={})",
                        rep.release_id, rep.external_dispatch_blocked, rep.recovery_ok
                    ),
                )?;
            }
            ReleaseCmd::RegisterBaseline { binary, release_id } => {
                let rel =
                    kernel
                        .upgrade
                        .register_release_binary(&release_id, &binary, &principal)?;
                print_out(
                    cli.json,
                    &rel,
                    &format!(
                        "Registered binary for {} ({})",
                        rel.id,
                        rel.artifact_ref.as_deref().unwrap_or("")
                    ),
                )?;
            }
            ReleaseCmd::BenchmarkBaseline {
                worktree,
                release_id,
                binary,
                test_cmd,
                test_args,
                bench_samples,
                commit_sha,
            } => {
                let mut spec = CandidateEvalSpec::for_worktree(worktree);
                spec.binary_override = binary;
                if let Some(pol) = kernel.get_autonomous_policy()? {
                    if bench_samples < pol.min_bench_samples as usize {
                        bail!(
                            "--bench-samples ({bench_samples}) is below AutonomousPolicy min_bench_samples ({})",
                            pol.min_bench_samples
                        );
                    }
                    if pol.isolation_mode == IsolationMode::ExternalSandbox {
                        spec.sandbox_command = pol.sandbox_command;
                        spec.require_sandbox = true;
                    }
                }
                spec.bench_samples = bench_samples.max(3);
                spec.baseline_commit_sha = commit_sha.clone();
                spec.candidate_commit_sha = commit_sha;
                if let Some(cmd) = test_cmd {
                    spec.test_cmd = Some((cmd, test_args));
                }
                let metrics =
                    kernel
                        .upgrade
                        .measure_release_baseline(&release_id, &spec, &kernel.blobs)?;
                print_out(
                    cli.json,
                    &metrics,
                    &format!(
                        "Measured baseline {}: build_ok={}, tests_ok={} ({} passed / {} failed), median={}ms (IQR={:.2}ms, N={})",
                        release_id,
                        metrics.build_ok,
                        metrics.tests_ok,
                        metrics.tests_passed,
                        metrics.tests_failed,
                        metrics.handoff_recovery_wall_ms,
                        metrics.bench_iqr_ms,
                        metrics.bench_samples_ms.len()
                    ),
                )?;
            }
            ReleaseCmd::EvaluateCandidate {
                release_id,
                task_id,
                work_item_id,
                worktree,
                baseline_worktree,
                binary,
                test_cmd,
                test_args,
                bench_samples,
                commit_sha,
            } => {
                let mut spec = CandidateEvalSpec::for_worktree(worktree);
                spec.binary_override = binary.clone();
                let pol_opt = kernel.get_autonomous_policy()?;
                if let Some(ref pol) = pol_opt {
                    if bench_samples < pol.min_bench_samples as usize {
                        bail!(
                            "--bench-samples ({bench_samples}) is below AutonomousPolicy min_bench_samples ({})",
                            pol.min_bench_samples
                        );
                    }
                    if pol.isolation_mode == IsolationMode::ExternalSandbox {
                        spec.sandbox_command = pol.sandbox_command.clone();
                        spec.require_sandbox = true;
                    }
                }
                spec.bench_samples = bench_samples.max(3);
                spec.candidate_commit_sha = commit_sha;
                if let Some(cmd) = test_cmd.clone() {
                    spec.test_cmd = Some((cmd, test_args.clone()));
                }
                let base_spec = baseline_worktree.map(|bw| {
                    let mut b = CandidateEvalSpec::for_worktree(bw);
                    b.binary_override = binary;
                    b.bench_samples = bench_samples.max(3);
                    if let Some(ref pol) = pol_opt {
                        if pol.isolation_mode == IsolationMode::ExternalSandbox {
                            b.sandbox_command = pol.sandbox_command.clone();
                            b.require_sandbox = true;
                        }
                    }
                    if let Some(cmd) = test_cmd {
                        b.test_cmd = Some((cmd, test_args));
                    }
                    b
                });
                let rep = kernel.upgrade.evaluate_candidate_worktree(
                    &release_id,
                    &task_id,
                    &work_item_id,
                    &spec,
                    base_spec.as_ref(),
                    &kernel.blobs,
                )?;
                print_out(
                    cli.json,
                    &rep,
                    &format!(
                        "Evaluated candidate {} vs {}: verdict={:?}, regressions={:?}",
                        rep.release_id,
                        rep.baseline_release_id,
                        rep.evaluation.verdict,
                        rep.regressions
                    ),
                )?;
            }
            ReleaseCmd::Switch {
                release_id,
                reason,
                repo_worktree,
            } => {
                let rel = kernel
                    .upgrade
                    .controlled_switch(&release_id, &principal, &reason)?;
                if let (Some(wt), Some(sha)) = (repo_worktree.as_deref(), rel.commit_sha.as_deref())
                {
                    if rsi_runtime::git_ops::is_git_repo(wt) {
                        rsi_runtime::git_ops::adopt_candidate_commit(wt, sha)?;
                        if let Some(br) = rel.git_branch.as_deref() {
                            rsi_runtime::git_ops::delete_branch(wt, br);
                        }
                    }
                }
                print_out(
                    cli.json,
                    &rel,
                    &format!(
                        "Switched active release to {} ({})",
                        rel.id, rel.version_label
                    ),
                )?;
            }
            ReleaseCmd::Rollback {
                target_release_id,
                reason,
            } => {
                let rep =
                    kernel
                        .upgrade
                        .rollback_to_release(&target_release_id, &principal, &reason)?;
                print_out(
                    cli.json,
                    &rep,
                    &format!(
                        "Rolled back to {} (preserved {} ops, {} budget entries)",
                        rep.restored_release_id,
                        rep.preserved_operations_after_snapshot,
                        rep.preserved_budget_entries_after_snapshot
                    ),
                )?;
            }
        },
        Commands::Autonomy { action } => match action {
            AutonomyCmd::Configure {
                allow_auto_adopt,
                max_generations,
                max_consecutive_no_gain,
                max_rework_per_root,
                max_total_cycles,
                require_measurable_gain,
                min_relative_gain,
                stop_file,
                allowed_worktree_root,
                sandbox_command,
                unsafe_allow_unsandboxed_auto_adopt,
                min_bench_samples,
                no_protect_eval_paths,
                rsi_mode,
            } => {
                let isolation_mode = if sandbox_command.is_empty() {
                    IsolationMode::ProcessEnvOnly
                } else {
                    IsolationMode::ExternalSandbox
                };
                let policy = AutonomousPolicy {
                    allow_auto_adopt,
                    max_generations,
                    max_consecutive_no_gain,
                    max_rework_per_root,
                    max_total_cycles,
                    require_measurable_gain,
                    min_relative_gain,
                    stop_file: stop_file.map(|p| p.display().to_string()),
                    allowed_worktree_root: allowed_worktree_root.map(|p| p.display().to_string()),
                    isolation_mode,
                    sandbox_command,
                    allow_unsandboxed_auto_adopt: unsafe_allow_unsandboxed_auto_adopt,
                    min_bench_samples,
                    protect_eval_paths: !no_protect_eval_paths,
                    rsi_mode,
                };
                kernel.set_autonomous_policy(&policy, &principal)?;
                print_out(
                    cli.json,
                    &policy,
                    &format!(
                        "Configured AutonomousPolicy (allow_auto_adopt={}, rsi_mode={}, isolation={:?}, max_generations={})",
                        policy.allow_auto_adopt, policy.rsi_mode, policy.isolation_mode, policy.max_generations
                    ),
                )?;
            }
            AutonomyCmd::ConfigureTask {
                task_id,
                domain_pack_id,
                allow_auto_adopt_target,
                allow_kernel_upgrade,
                require_measurable_gain,
                max_generations,
                max_consecutive_no_gain,
                max_rework_per_root,
                verifier_program,
                verifier_args,
                eval_suite_ref,
            } => {
                let tcfg = TaskAutonomousConfig {
                    task_id: task_id.clone(),
                    domain_pack_id,
                    allow_auto_adopt_target,
                    allow_kernel_upgrade,
                    require_measurable_gain,
                    max_generations,
                    max_consecutive_no_gain,
                    max_rework_per_root,
                    verifier_program,
                    verifier_args,
                    eval_suite_ref,
                    updated_at: Utc::now(),
                };
                kernel.set_task_autonomous_config(&tcfg, &principal)?;
                print_out(
                    cli.json,
                    &tcfg,
                    &format!(
                        "Configured TaskAutonomousConfig for '{}' (domain={}, verifier={:?})",
                        tcfg.task_id, tcfg.domain_pack_id, tcfg.verifier_program
                    ),
                )?;
            }
            AutonomyCmd::Run(run_args) => {
                let AutonomyRunArgs {
                    task_id,
                    worktree,
                    suite_name,
                    build_cmd,
                    build_args,
                    binary_override,
                    test_cmd,
                    test_args,
                    verifier_cmd,
                    verifier_args,
                    baseline_binary,
                    baseline_test_cmd,
                    baseline_test_args,
                    worktree_staging_root,
                    bench_samples,
                    verifier_timeout_secs,
                    max_steps,
                } = *run_args;
                let mut cfg = AutonomyStepConfig::for_worktree(&task_id, worktree);
                if let Some(s) = suite_name {
                    cfg.suite_name = s;
                }
                if let Some(p) = build_cmd {
                    cfg.candidate_build_cmd = Some((p, build_args));
                }
                cfg.candidate_binary_override = binary_override;
                if let Some(p) = test_cmd {
                    cfg.candidate_test_cmd = Some((p, test_args));
                }
                if let Some(p) = verifier_cmd {
                    cfg.verifier_cmd = Some((p, verifier_args));
                }
                cfg.baseline_binary_override = baseline_binary;
                if let Some(p) = baseline_test_cmd {
                    cfg.baseline_test_cmd = Some((p, baseline_test_args));
                }
                cfg.worktree_staging_root = worktree_staging_root;
                cfg.bench_samples = bench_samples;
                cfg.verifier_timeout_secs = verifier_timeout_secs;
                let controller = AutonomousController::new(kernel);
                let rep = controller
                    .run_until_handoff_or_stop(&cfg, max_steps)
                    .await?;
                print_out(
                    cli.json,
                    &rep,
                    &format!(
                        "Autonomy phase={:?} gen={} cycles={} action={} switched={:?} stop_reason={:?}",
                        rep.state.phase,
                        rep.state.generation,
                        rep.state.total_cycles,
                        rep.action_taken,
                        rep.switched_to_release_id,
                        rep.state.stop_reason
                    ),
                )?;
                let should_handoff = rep.switched_to_release_id.is_some();
                drop(controller);
                if should_handoff {
                    std::process::exit(42);
                }
            }
            AutonomyCmd::ConfirmHandoff {
                task_id,
                handoff_id,
                confirm_token,
                stage,
                worktree,
            } => {
                let controller = AutonomousController::new(kernel);
                let st = controller.confirm_handoff_staged(
                    &task_id,
                    &handoff_id,
                    confirm_token.as_deref(),
                    &stage,
                    worktree.as_deref(),
                )?;
                print_out(
                    cli.json,
                    &st,
                    &format!(
                        "Confirmed handoff '{}' (stage={}) for task '{}' (generation={}, active={})",
                        handoff_id, stage, st.task_id, st.generation, st.active_release_id
                    ),
                )?;
            }
            AutonomyCmd::Status { task_id } => {
                let policy = kernel.get_autonomous_policy()?;
                let controller = AutonomousController::new(kernel);
                let state = controller.load_or_init_state(&task_id)?;
                let payload = serde_json::json!({ "policy": policy, "state": state });
                print_out(cli.json, &payload, &serde_json::to_string_pretty(&payload)?)?;
            }
        },
        Commands::Target { action } => match action {
            TargetCmd::List { task_id } => {
                let versions = kernel.store.list_target_versions_for_task(&task_id)?;
                print_out(
                    cli.json,
                    &versions,
                    &format!("Found {} target versions for '{}'", versions.len(), task_id),
                )?;
            }
            TargetCmd::Best { task_id } => {
                let ptr = kernel.store.get_task_best_pointer(&task_id)?;
                print_out(cli.json, &ptr, &serde_json::to_string_pretty(&ptr)?)?;
            }
            TargetCmd::Experiments { task_id } => {
                let exps = kernel.store.list_experiment_records_for_task(&task_id)?;
                print_out(
                    cli.json,
                    &exps,
                    &format!("Found {} experiment records for '{}'", exps.len(), task_id),
                )?;
            }
            TargetCmd::Rollback {
                task_id,
                to_version_id,
                reason,
            } => {
                let engine = GeneralRsiEngine::new(kernel);
                let ptr =
                    engine.rollback_target_as(&principal, &task_id, &to_version_id, &reason)?;
                print_out(
                    cli.json,
                    &ptr,
                    &format!(
                        "Rolled back target pointer for '{}' to '{}' (ptr version={})",
                        ptr.task_id, ptr.active_best_version_id, ptr.version
                    ),
                )?;
            }
            TargetCmd::Revoke {
                task_id,
                to_version_id,
                goal_contract_id,
                reason,
            } => {
                let engine = GeneralRsiEngine::new(kernel);
                let ptr = engine.retroactive_revoke_target(
                    &principal,
                    &task_id,
                    goal_contract_id.as_deref(),
                    &to_version_id,
                    &reason,
                )?;
                print_out(
                    cli.json,
                    &ptr,
                    &format!(
                        "Retroactively revoked target pointer for '{}' to '{}' (ptr version={})",
                        ptr.task_id, ptr.active_best_version_id, ptr.version
                    ),
                )?;
            }
            TargetCmd::InitBaseline(args) => {
                let InitBaselineArgs {
                    task_id,
                    pack_id,
                    domain,
                    version_label,
                    artifact_ref,
                    eval_dir,
                    samples,
                } = *args;
                let dom = resolve_domain_pack(&kernel, pack_id.as_deref(), domain.as_deref())?;
                let engine = GeneralRsiEngine::new(kernel);
                let (ver, ptr) = engine.init_baseline(
                    &task_id,
                    dom.as_ref(),
                    version_label,
                    artifact_ref,
                    None,
                    &eval_dir,
                    samples,
                )?;
                let payload = serde_json::json!({ "baseline": ver, "best_pointer": ptr });
                print_out(
                    cli.json,
                    &payload,
                    &format!(
                        "Initialized baseline '{}' ({}) on '{}' (ptr version={})",
                        ver.version_label, ver.id, ptr.task_id, ptr.version
                    ),
                )?;
            }
            TargetCmd::RunStep(args) => {
                let RunTargetStepArgs {
                    task_id,
                    goal_contract_id,
                    pack_id,
                    domain,
                    role_id,
                    assigned_agent_id,
                    candidate_rel_path,
                    workspace_root,
                    eval_dir,
                    samples,
                    expected_artifact_name,
                } = *args;
                let dom = resolve_domain_pack(&kernel, pack_id.as_deref(), domain.as_deref())?;
                let engine = GeneralRsiEngine::new(kernel);
                let step = engine
                    .run_autonomous_target_step(
                        dom.as_ref(),
                        &AutonomousTargetLoopConfig {
                            task_id,
                            goal_contract_id,
                            role_id,
                            assigned_agent_id,
                            candidate_rel_path,
                            workspace_root,
                            eval_dir,
                            bench_samples: samples,
                            require_measurable_gain: true,
                            min_relative_gain_override: None,
                            expected_artifact_name,
                            expected_artifact_kind: ArtifactKind::Report,
                            max_generations: 1,
                            max_steps: 1,
                        },
                    )
                    .await?;
                print_out(
                    cli.json,
                    &step,
                    &format!(
                        "Target step work_item='{}' promoted={} awaiting_owner={} ({})",
                        step.work_item_id,
                        step.promoted,
                        step.awaiting_owner_approval,
                        step.rationale
                    ),
                )?;
            }
            TargetCmd::RunLoop(args) => {
                let RunTargetLoopArgs {
                    task_id,
                    goal_contract_id,
                    pack_id,
                    domain,
                    role_id,
                    assigned_agent_id,
                    candidate_rel_path,
                    workspace_root,
                    eval_dir,
                    samples,
                    expected_artifact_name,
                    max_generations,
                    max_steps,
                    once: _,
                    infinite,
                    rest_minutes,
                    rest_secs,
                    generations_per_stage,
                    total_max_generations,
                    max_cycles,
                    stop_file,
                    wait_for_changes,
                    sync_active_best_to,
                } = *args;
                let dom = resolve_domain_pack(&kernel, pack_id.as_deref(), domain.as_deref())?;
                let engine = GeneralRsiEngine::new(kernel);
                let stage_cfg = AutonomousTargetLoopConfig {
                    task_id,
                    goal_contract_id,
                    role_id,
                    assigned_agent_id,
                    candidate_rel_path,
                    workspace_root,
                    eval_dir,
                    bench_samples: samples,
                    require_measurable_gain: true,
                    min_relative_gain_override: None,
                    expected_artifact_name,
                    expected_artifact_kind: ArtifactKind::Report,
                    max_generations: max_generations.unwrap_or(2),
                    max_steps: max_steps.unwrap_or(6),
                };
                if infinite {
                    let rest_duration = rest_secs.map(Duration::from_secs).unwrap_or_else(|| {
                        Duration::from_secs_f64((rest_minutes.max(0.0) * 60.0).max(0.0))
                    });
                    let report = engine
                        .run_infinite_target_loop(
                            dom.as_ref(),
                            &InfiniteTargetLoopConfig {
                                stage: stage_cfg,
                                rest_duration,
                                generations_per_stage,
                                total_max_generations,
                                max_cycles,
                                stop_file: stop_file.or_else(|| Some(cli.data_dir.join("STOP"))),
                                sleep_poll_interval: Duration::from_secs(2),
                                wait_for_changes,
                                sync_active_best_to,
                            },
                        )
                        .await?;
                    print_out(
                        cli.json,
                        &report,
                        &format!(
                            "Infinite loop cycles={} rest_cycles={} steps={} active_best={} (gen={}) stop_reason={}",
                            report.cycles_completed,
                            report.rest_cycles,
                            report.total_steps_executed,
                            report.final_best_pointer.active_best_version_id,
                            report.final_best_pointer.generation,
                            report.stop_reason
                        ),
                    )?;
                } else {
                    let report = engine
                        .run_autonomous_target_loop(dom.as_ref(), &stage_cfg)
                        .await?;
                    print_out(
                        cli.json,
                        &report,
                        &format!(
                            "Target loop steps={} promotions={} active_best={} (gen={}) stop_reason={}",
                            report.steps_executed,
                            report.promotions,
                            report.final_best_pointer.active_best_version_id,
                            report.final_best_pointer.generation,
                            report.stop_reason
                        ),
                    )?;
                }
            }
            TargetCmd::LoopStatus { task_id } => {
                let st = kernel.store.get_target_loop_state(&task_id)?;
                print_out(cli.json, &st, &serde_json::to_string_pretty(&st)?)?;
            }
            TargetCmd::PublishView(args) => {
                let PublishViewArgs {
                    task_id,
                    spec,
                    work_item_id,
                    agent_id,
                } = *args;
                let raw = std::fs::read_to_string(&spec)
                    .with_context(|| format!("read presenter spec '{}'", spec.display()))?;
                let parsed: PresenterViewSpec =
                    serde_json::from_str(&raw).context("parse PresenterViewSpec JSON")?;
                if parsed.task_id != task_id {
                    bail!(
                        "PresenterViewSpec.task_id '{}' != --task-id '{}'",
                        parsed.task_id,
                        task_id
                    );
                }
                parsed.validate()?;
                let task = kernel.store.get_task(&task_id)?;
                let canonical = serde_json::to_vec_pretty(&parsed)?;
                let wr = kernel.blobs.write_blob(&canonical)?;
                let art = Artifact {
                    id: new_artifact_id(),
                    task_id: task.id.clone(),
                    work_item_id: work_item_id
                        .unwrap_or_else(|| format!("presenter_manual_{}", Utc::now().timestamp())),
                    run_id: agent_id
                        .as_deref()
                        .map(|a| format!("presenter_{a}"))
                        .unwrap_or_else(|| "presenter_view".to_string()),
                    goal_rev_id: task.current_goal_rev_id,
                    name: "dashboard-view.json".to_string(),
                    kind: ArtifactKind::Report,
                    version: format!("view-{}", Utc::now().timestamp()),
                    blob_rel_path: wr.rel_path,
                    sha256: wr.sha256,
                    size_bytes: wr.size_bytes,
                    access_scope: task.access_scope,
                    created_at: Utc::now(),
                };
                kernel.store.insert_artifact(&art)?;
                print_out(
                    cli.json,
                    &art,
                    &format!(
                        "Published dashboard-view.json artifact '{}' for task '{}' ({} bytes)",
                        art.id, task_id, art.size_bytes
                    ),
                )?;
            }
        },
        Commands::Pack { action } => {
            let registry = PackRegistry::new(
                kernel.store.clone(),
                kernel.vault.clone(),
                kernel.blobs.clone(),
            );
            match action {
                PackCmd::Register { manifest } => {
                    let loaded = PackRegistry::load_external_manifest_file(&manifest)?;
                    let saved = registry.register_draft_pack(loaded)?;
                    print_out(
                        cli.json,
                        &saved,
                        &format!(
                            "Registered draft PackManifest '{}' (domain={}, sha256={})",
                            saved.id, saved.domain_id, saved.manifest_sha256
                        ),
                    )?;
                }
                PackCmd::Verify(args) => {
                    let VerifyPackArgs {
                        pack_id,
                        author_agent_id,
                        generator_agent_id,
                        author_model,
                        generator_model,
                        known_good_refs,
                        known_bad_refs,
                        red_team_refs,
                        mutated_good_refs,
                        eval_dir,
                        noise_samples,
                    } = *args;
                    let rep = registry.verify_evaluator_pack(
                        &pack_id,
                        &EvaluatorSelfCheckSpec {
                            author_agent_id,
                            generator_agent_id,
                            author_model,
                            generator_model,
                            known_good_refs,
                            known_bad_refs,
                            red_team_refs,
                            mutated_good_refs,
                            noise_eval_samples: noise_samples,
                        },
                        &eval_dir,
                    )?;
                    print_out(
                        cli.json,
                        &rep,
                        &format!(
                            "Verified PackManifest '{}' passed_all_gates={} notes={:?}",
                            pack_id, rep.passed_all_gates, rep.notes
                        ),
                    )?;
                }
                PackCmd::Freeze { pack_id } => {
                    let frozen = registry.freeze_pack_manifest(&principal, &pack_id)?;
                    print_out(
                        cli.json,
                        &frozen,
                        &format!(
                            "Frozen PackManifest '{}' (sha256={})",
                            frozen.id, frozen.manifest_sha256
                        ),
                    )?;
                }
                PackCmd::List => {
                    let list = kernel.store.list_pack_manifests()?;
                    print_out(
                        cli.json,
                        &list,
                        &format!("Found {} PackManifest(s)", list.len()),
                    )?;
                }
            }
        }
        Commands::Holdout { action } => match action {
            HoldoutCmd::Put {
                holdout_id,
                file,
                canaries,
                sample_count,
            } => {
                let bytes = std::fs::read(&file)
                    .with_context(|| format!("read holdout payload file '{}'", file.display()))?;
                let entry = kernel.vault.put_holdout(
                    &principal,
                    &holdout_id,
                    &bytes,
                    canaries,
                    sample_count,
                )?;
                print_out(
                    cli.json,
                    &entry,
                    &format!(
                        "Stored holdout '{}' rev {} (sha256={})",
                        entry.holdout_id, entry.rev, entry.sha256
                    ),
                )?;
            }
            HoldoutCmd::Rotate {
                holdout_id,
                file,
                canaries,
                sample_count,
            } => {
                let bytes = std::fs::read(&file)
                    .with_context(|| format!("read holdout payload file '{}'", file.display()))?;
                let entry = kernel.vault.rotate_holdout(
                    &principal,
                    &holdout_id,
                    &bytes,
                    canaries,
                    sample_count,
                )?;
                print_out(
                    cli.json,
                    &entry,
                    &format!(
                        "Rotated holdout '{}' to rev {} (sha256={})",
                        entry.holdout_id, entry.rev, entry.sha256
                    ),
                )?;
            }
            HoldoutCmd::List => {
                let entries = kernel.vault.list_entries()?;
                print_out(
                    cli.json,
                    &entries,
                    &format!("Found {} vault holdout(s)", entries.len()),
                )?;
            }
        },
        Commands::GoalContract { action } => {
            let compiler = GoalCompiler::new(kernel.store.clone(), kernel.knowledge.clone());
            match action {
                GoalContractCmd::Compile(args) => {
                    let CompileGoalArgs {
                        min_relative_gain,
                        task_id,
                        raw_goal,
                        objective,
                        metric_name,
                        unit,
                        lower_is_better,
                        target_type,
                        risk_level,
                        allowed_tools,
                        holdout_id,
                    } = *args;
                    if !min_relative_gain.is_finite() || min_relative_gain < 0.0 {
                        bail!("min-relative-gain must be finite and nonnegative");
                    }
                    let c = compiler.compile_goal(
                        &GoalAdmissionPolicy::default(),
                        CompileGoalParams {
                            task_id,
                            raw_goal_text: raw_goal,
                            normalized_objective: objective,
                            target_type: target_type.into(),
                            risk_level: risk_level.into(),
                            metric_spec: MetricSpec {
                                primary_metric_name: metric_name,
                                unit,
                                direction: if lower_is_better {
                                    MetricDirection::LowerIsBetter
                                } else {
                                    MetricDirection::HigherIsBetter
                                },
                                min_relative_gain,
                                min_samples: 5,
                                alpha: 0.05,
                                hard_constraints: vec![],
                            },
                            allowed_tools,
                            explicit_ambiguities: vec![],
                            holdout_id,
                            holdout_rev: None,
                        },
                    )?;
                    print_out(
                        cli.json,
                        &c,
                        &format!(
                            "Compiled GoalContract '{}' (status={:?}, risk={:?}, promotion={:?})",
                            c.id, c.status, c.risk_level, c.promotion_path
                        ),
                    )?;
                }
                GoalContractCmd::Clarify {
                    contract_id,
                    answers,
                    metric_name,
                } => {
                    let c = compiler.resolve_clarification(
                        &principal,
                        &contract_id,
                        answers,
                        metric_name,
                    )?;
                    print_out(
                        cli.json,
                        &c,
                        &format!("Clarified GoalContract '{}' (status={:?})", c.id, c.status),
                    )?;
                }
                GoalContractCmd::BindPack {
                    contract_id,
                    pack_id,
                    holdout_id,
                    holdout_rev,
                } => {
                    let c = compiler.bind_pack_to_contract(
                        &principal,
                        &contract_id,
                        &pack_id,
                        holdout_id,
                        holdout_rev,
                    )?;
                    print_out(
                        cli.json,
                        &c,
                        &format!(
                            "Bound PackManifest '{}' to GoalContract '{}' (sha256={})",
                            pack_id, c.id, c.contract_sha256
                        ),
                    )?;
                }
                GoalContractCmd::SetBoundary {
                    contract_id,
                    writable_paths,
                    promotion_tier,
                    reject_if_gain_gt,
                } => {
                    let c = compiler.set_contract_boundary(
                        &principal,
                        &contract_id,
                        writable_paths,
                        promotion_tier.into(),
                        reject_if_gain_gt,
                    )?;
                    print_out(
                        cli.json,
                        &c,
                        &format!(
                            "Updated boundary on GoalContract '{}' (tier={:?}, paths={:?})",
                            c.id, c.promotion_tier, c.writable_paths
                        ),
                    )?;
                }
                GoalContractCmd::Freeze { contract_id } => {
                    let c = compiler.freeze_contract(&principal, &contract_id)?;
                    print_out(
                        cli.json,
                        &c,
                        &format!(
                            "Frozen GoalContract '{}' (sha256={})",
                            c.id, c.contract_sha256
                        ),
                    )?;
                }
                GoalContractCmd::Show { task_id } => {
                    let list = kernel.store.list_goal_contracts_for_task(&task_id)?;
                    print_out(
                        cli.json,
                        &list,
                        &format!("Found {} GoalContract(s) for '{}'", list.len(), task_id),
                    )?;
                }
            }
        }
        Commands::TrustedPlane { action } => match action {
            TrustedPlaneCmd::SignCharter { task_id, path } => {
                let mgr = AgentCharterManager::new(kernel);
                let c = mgr.sign_charter(&principal, &task_id, &path)?;
                print_out(
                    cli.json,
                    &c,
                    &format!(
                        "Signed AgentCharter '{}' for task '{}' (sha256={})",
                        c.id, c.task_id, c.sha256
                    ),
                )?;
            }
            TrustedPlaneCmd::VerifyCharter { task_id } => {
                let mgr = AgentCharterManager::new(kernel);
                let c = mgr.verify_charter(&task_id)?;
                print_out(
                    cli.json,
                    &c,
                    &format!(
                        "Verified AgentCharter '{}' for task '{}' (sha256={})",
                        c.id, c.task_id, c.sha256
                    ),
                )?;
            }
            TrustedPlaneCmd::Escalations { task_id } => {
                let list = kernel.store.list_escalations_for_task(&task_id)?;
                print_out(
                    cli.json,
                    &list,
                    &format!("Found {} escalation(s) for '{}'", list.len(), task_id),
                )?;
            }
            TrustedPlaneCmd::CheckPermission {
                role,
                task_id,
                action,
                path,
                writable_paths,
            } => {
                let identity = match role.to_ascii_lowercase().as_str() {
                    "owner" => PlaneIdentity::Owner(principal.id.clone()),
                    "kernel" => PlaneIdentity::Kernel,
                    "driver" => PlaneIdentity::Driver {
                        session_id: "cli-driver".to_string(),
                        task_id: task_id.clone(),
                    },
                    "worker" => PlaneIdentity::Worker {
                        session_id: "cli-worker".to_string(),
                        task_id: task_id.clone(),
                        worktree_scope: "cli-wt".to_string(),
                    },
                    "sandbox" | "eval-sandbox" => PlaneIdentity::EvalSandbox {
                        eval_id: "cli-eval".to_string(),
                    },
                    other => bail!("unknown plane role '{other}'"),
                };
                let plane_action = match action.as_str() {
                    "modify_goal_contract" => PlaneAction::ModifyGoalContract,
                    "modify_evaluator" => PlaneAction::ModifyEvaluatorOrHoldout,
                    "sign_charter" => PlaneAction::SignAgentCharter,
                    "modify_l4b" => PlaneAction::ModifyL4bTrustedCore,
                    "promote_t2_t3" => PlaneAction::PromoteT2OrT3,
                    "promote_t0_t1" => PlaneAction::PromoteT0OrT1TaskBest,
                    "submit_eval" => PlaneAction::SubmitEval,
                    "read_holdout" => PlaneAction::ReadHoldoutRaw,
                    "write_knowledge_verified" => PlaneAction::WriteKnowledgeVerified,
                    "write_knowledge_unverified" => PlaneAction::WriteKnowledgeUnverified,
                    "execute_one_shot" => PlaneAction::ExecuteOneShotOp,
                    "spawn_worker" => PlaneAction::SpawnWorker,
                    "pause_escalate" => PlaneAction::PauseOrEscalateTask,
                    "write_worktree" => PlaneAction::WriteWorktreePath {
                        path: path.unwrap_or_default(),
                    },
                    other => bail!("unknown plane action '{other}'"),
                };
                let allowed = authorize_plane_action(&identity, &plane_action, &writable_paths);
                match allowed {
                    Ok(()) => {
                        let payload =
                            serde_json::json!({ "allowed": true, "role": role, "action": action });
                        print_out(cli.json, &payload, "ALLOWED")?;
                    }
                    Err(e) => {
                        let payload =
                            serde_json::json!({ "allowed": false, "error": e.to_string() });
                        print_out(cli.json, &payload, &format!("DENIED: {e}"))?;
                        std::process::exit(2);
                    }
                }
            }
        },
        Commands::Dashboard(_) => unreachable!("handled before RuntimeKernel::open"),
        Commands::AgentAdmin { .. } => unreachable!("handled before RuntimeKernel::open"),
        Commands::Recover => {
            let report = &kernel.last_recovery;
            print_out(
                cli.json,
                report,
                &format!(
                    "Recovery schema={} dispatching->unknown={} unresolved_ops={} resumable_work={}",
                    report.schema_version,
                    report.recovered_dispatching_to_unknown.len(),
                    report.unresolved_or_unknown_operations.len(),
                    report.resumable_work_items.len()
                ),
            )?;
        }
    }

    Ok(())
}

// Configuration and inspection are not evidence of a runtime restart.
fn catalog_command(cmd: &Commands) -> bool {
    matches!(
        cmd,
        Commands::Pack { .. }
            | Commands::Holdout { .. }
            | Commands::GoalContract { .. }
            | Commands::Provider {
                action: ProviderCmd::List | ProviderCmd::RegisterAgent { .. }
            }
            | Commands::Task {
                action: TaskCmd::List | TaskCmd::Show { .. }
            }
            | Commands::Work {
                action: WorkCmd::List { .. } | WorkCmd::Show { .. }
            }
            | Commands::Run {
                action: RunCmd::List { .. }
            }
            | Commands::Ledger {
                action: LedgerCmd::List { .. } | LedgerCmd::Resolve { .. }
            }
            | Commands::Eval {
                action: EvalCmd::Report { .. }
            }
            | Commands::Target {
                action: TargetCmd::List { .. }
                    | TargetCmd::Best { .. }
                    | TargetCmd::Experiments { .. }
                    | TargetCmd::LoopStatus { .. }
            }
    )
}

fn infer_task_scope(cmd: &Commands) -> Option<&str> {
    match cmd {
        Commands::Task { action } => match action {
            TaskCmd::Create { id, .. } => Some(id.as_str()),
            TaskCmd::Show { task_id }
            | TaskCmd::ReviseGoal { task_id, .. }
            | TaskCmd::ReviseHarness { task_id, .. } => Some(task_id.as_str()),
            _ => None,
        },
        Commands::Target { action } => match action {
            TargetCmd::List { task_id }
            | TargetCmd::Best { task_id }
            | TargetCmd::Experiments { task_id }
            | TargetCmd::Rollback { task_id, .. }
            | TargetCmd::Revoke { task_id, .. }
            | TargetCmd::LoopStatus { task_id } => Some(task_id.as_str()),
            TargetCmd::InitBaseline(args) => Some(args.task_id.as_str()),
            TargetCmd::RunStep(args) => Some(args.task_id.as_str()),
            TargetCmd::RunLoop(args) => Some(args.task_id.as_str()),
            TargetCmd::PublishView(args) => Some(args.task_id.as_str()),
        },
        Commands::Work {
            action: WorkCmd::Add { task_id, .. } | WorkCmd::List { task_id },
        }
        | Commands::Run {
            action: RunCmd::List {
                task_id: Some(task_id),
            },
        } => Some(task_id.as_str()),
        _ => None,
    }
}

fn open_kernel_for_task(
    cli: &Cli,
    persisted_policy: Option<&AutonomousPolicy>,
    task_id: &str,
    effort_override: Option<&str>,
) -> Result<(RuntimeKernel, bool)> {
    open_kernel_for_cli_impl(cli, persisted_policy, Some(task_id), effort_override)
}

fn capped_effort(value: &str) -> &str {
    match value.trim().to_ascii_lowercase().as_str() {
        "max" | "xhigh" => "high",
        _ => value.trim(),
    }
}

#[test]
fn effort_ceiling_preserves_lower_levels() {
    for level in ["off", "minimal", "low", "medium", "high"] {
        assert_eq!(capped_effort(level), level);
    }
    for level in ["max", "XHIGH", " MAX "] {
        assert_eq!(capped_effort(level), "high");
    }
}

fn resolve_dynamic_effort(data_dir: &Path, task_id: &str, base: Option<&str>) -> Option<String> {
    if let Some(level) = base {
        return Some(capped_effort(level).to_string());
    }
    if let Ok(store) = rsi_storage::SqliteStore::open(data_dir) {
        if let Ok(Some(rcfg)) = store.get_task_runner_config(task_id) {
            if rcfg.dsh_model.as_deref() == Some("auto-model") {
                return Some("high".to_string());
            }
        }
        let has_pending = store
            .list_task_messages(task_id, Some(TaskMessageStatus::Pending))
            .map(|m| !m.is_empty())
            .unwrap_or(false);
        let stalled = store
            .get_target_loop_state(task_id)
            .ok()
            .flatten()
            .is_some_and(|st| st.consecutive_no_gain >= 2);
        if has_pending || stalled {
            return Some("high".to_string());
        }
    }
    base.map(str::to_string)
}

fn open_kernel_for_cli_impl(
    cli: &Cli,
    persisted_policy: Option<&AutonomousPolicy>,
    task_scope: Option<&str>,
    effort_override: Option<&str>,
) -> Result<(RuntimeKernel, bool)> {
    let mut dsh_cfg = resolve_dsh_config(cli, persisted_policy)?;
    if let (Some(ref mut cfg), Some(eff)) = (&mut dsh_cfg, effort_override) {
        cfg.effort = Some(eff.to_string());
    }
    let dsh_configured = dsh_cfg.is_some();
    let kernel = if cli.shadow_mode {
        RuntimeKernel::open_shadow(&cli.data_dir).with_context(|| {
            format!(
                "failed to open shadow runtime kernel at {}",
                cli.data_dir.display()
            )
        })?
    } else {
        let registry = ProviderRegistry::with_defaults();
        if let Some(ref prog) = cli.local_cmd_program {
            let (effective_prog, effective_args) = match persisted_policy {
                Some(pol) if pol.isolation_mode == IsolationMode::ExternalSandbox => {
                    let Some((sb_prog, sb_rest)) = pol.sandbox_command.split_first() else {
                        bail!(
                            "ExternalSandbox mode requires non-empty sandbox_command for local-cmd"
                        );
                    };
                    let mut wrapped_args: Vec<String> = sb_rest.to_vec();
                    wrapped_args.push(prog.display().to_string());
                    wrapped_args.extend(cli.local_cmd_args.clone());
                    (PathBuf::from(sb_prog), wrapped_args)
                }
                _ => (prog.clone(), cli.local_cmd_args.clone()),
            };
            registry.register(Arc::new(LocalCommandProvider::new(
                "local-cmd",
                effective_prog,
                effective_args,
                None,
                Duration::from_secs(cli.local_cmd_timeout_secs.max(1)),
            )));
        }
        if let Some(cfg) = dsh_cfg {
            registry.register(Arc::new(DshProvider::with_config(cfg)));
        }
        match task_scope {
            _ if catalog_command(&cli.command) => {
                RuntimeKernel::open_catalog(&cli.data_dir, registry)
            }
            Some(tid) => RuntimeKernel::open_with_providers_for_task(&cli.data_dir, registry, tid),
            None => RuntimeKernel::open_with_providers(&cli.data_dir, registry),
        }
        .with_context(|| {
            format!(
                "failed to open runtime kernel at {}",
                cli.data_dir.display()
            )
        })?
    };
    Ok((kernel, dsh_configured))
}

#[cfg(windows)]
fn guard_startup_pass(data: &Path) -> Result<()> {
    use std::os::windows::process::CommandExt;
    let status = std::process::Command::new("python.exe")
        .args([
            "-I",
            "-B",
            "-c",
            include_str!("../../../deploy/guard_startup.py"),
            "--peers",
            "--data-dir",
        ])
        .arg(std::path::absolute(data)?)
        .arg("--runner")
        .arg(std::env::current_exe()?)
        .creation_flags(0x08000000)
        .status()?;
    if !status.success() {
        bail!("inspect Guard startup report");
    }
    Ok(())
}

async fn run_infinite_cli_loop(
    cli: &Cli,
    persisted_policy: Option<&AutonomousPolicy>,
    args: &RunTargetLoopArgs,
    guard_startup: bool,
) -> Result<()> {
    let rest_duration = args
        .rest_secs
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs_f64((args.rest_minutes.max(0.0) * 60.0).max(0.0)));
    let stop_path = args
        .stop_file
        .clone()
        .unwrap_or_else(|| cli.data_dir.join("STOP"));
    let task_stop_path = runner_stop_path(&cli.data_dir, &args.task_id);
    if stop_path.exists() || task_stop_path.exists() || cli.data_dir.join("STOP").exists() {
        bail!("stop requested; refusing to launch");
    }
    if read_live_runner_pid(&cli.data_dir, &args.task_id)
        .is_some_and(|pid| pid != std::process::id())
    {
        bail!("another runner is active for this task");
    }
    if let Some(parent) = task_stop_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(
        runner_pid_path(&cli.data_dir, &args.task_id),
        std::process::id().to_string(),
    );
    // A replacement process must not turn a scheduled rest into a model request.
    if let Some(raw) = std::env::var_os("RSI_HANDOFF_WAKE_UTC") {
        let wake = raw.to_str().context("invalid handoff time")?
            .parse::<chrono::DateTime<Utc>>()?;
        while Utc::now() < wake {
            if stop_path.try_exists()? || task_stop_path.try_exists()?
                || cli.data_dir.join("STOP").try_exists()?
                || handoff_requested(&cli.data_dir, &args.task_id)?
            {
                return Ok(());
            }
            if rsi_storage::SqliteStore::latest_pending_task_message_id_readonly(
                &cli.data_dir, &args.task_id,
            )?.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    let mut runner_cfg_saved = false;
    let inf_cfg = InfiniteTargetLoopConfig {
        stage: AutonomousTargetLoopConfig {
            task_id: args.task_id.clone(),
            goal_contract_id: args.goal_contract_id.clone(),
            role_id: args.role_id.clone(),
            assigned_agent_id: args.assigned_agent_id.clone(),
            candidate_rel_path: args.candidate_rel_path.clone(),
            workspace_root: args.workspace_root.clone(),
            eval_dir: args.eval_dir.clone(),
            bench_samples: args.samples,
            require_measurable_gain: true,
            min_relative_gain_override: None,
            expected_artifact_name: args.expected_artifact_name.clone(),
            expected_artifact_kind: ArtifactKind::Report,
            max_generations: args.max_generations.unwrap_or(2),
            max_steps: args.max_steps.unwrap_or(6),
        },
        rest_duration,
        generations_per_stage: args.generations_per_stage,
        total_max_generations: args.total_max_generations,
        max_cycles: args.max_cycles,
        stop_file: Some(stop_path.clone()),
        sleep_poll_interval: Duration::from_secs(2),
        wait_for_changes: args.wait_for_changes,
        sync_active_best_to: args.sync_active_best_to.clone(),
    };

    let mut total_wake_checks: u32 = 0;
    let mut cycles_completed: u32 = 0;
    let mut rest_cycles: u32 = 0;
    let mut total_steps: usize = 0;
    let mut total_promotions: u32 = 0;
    let mut last_goal_rev: Option<String> = None;
    let mut last_harness_rev: Option<String> = None;
    let mut blocked_seen_pending_msg_id: Option<String> = None;

    loop {
        if stop_path.exists() || task_stop_path.exists() {
            let _ = std::fs::remove_file(&task_stop_path);
            let _ = std::fs::remove_file(runner_pid_path(&cli.data_dir, &args.task_id));
            return Ok(());
        }
        if handoff_requested(&cli.data_dir, &args.task_id)? {
            return Ok(());
        }
        let dyn_effort =
            resolve_dynamic_effort(&cli.data_dir, &args.task_id, cli.dsh_effort.as_deref());
        let (kernel, _) = loop {
            match open_kernel_for_task(cli, persisted_policy, &args.task_id, dyn_effort.as_deref())
            {
                Ok(pair) => break pair,
                Err(e)
                    if e.to_string().contains("already locked")
                        || e.to_string().contains("LockUnavailable") =>
                {
                    if stop_path.exists() || task_stop_path.exists() {
                        let _ = std::fs::remove_file(&task_stop_path);
                        let _ = std::fs::remove_file(runner_pid_path(&cli.data_dir, &args.task_id));
                        return Ok(());
                    }
                    if handoff_requested(&cli.data_dir, &args.task_id)? {
                        return Ok(());
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Err(e) => return Err(e),
            }
        };
        if !runner_cfg_saved {
            let existing_cfg = kernel
                .store
                .get_task_runner_config(&args.task_id)
                .ok()
                .flatten();
            let mut rcfg = build_runner_config(cli, args);
            rcfg.infinite = true;
            if let Some(old) = existing_cfg {
                if rcfg.dsh_config.is_none() {
                    rcfg.dsh_config = old.dsh_config;
                }
                if rcfg.dsh_state_dir.is_none() {
                    rcfg.dsh_state_dir = old.dsh_state_dir;
                }
                if rcfg.dsh_workdir.is_none() {
                    rcfg.dsh_workdir = old.dsh_workdir;
                }
                if rcfg.dsh_provider.is_none() {
                    rcfg.dsh_provider = old.dsh_provider;
                }
                if rcfg.dsh_model.is_none() {
                    rcfg.dsh_model = old.dsh_model;
                }
                if rcfg.dsh_effort.is_none() {
                    rcfg.dsh_effort = old.dsh_effort;
                }
                if rcfg.dsh_upstream_url.is_none() {
                    rcfg.dsh_upstream_url = old.dsh_upstream_url;
                }
                if rcfg.dsh_timeout_secs.is_none() {
                    rcfg.dsh_timeout_secs = old.dsh_timeout_secs;
                }
            }
            kernel.store.upsert_task_runner_config(&rcfg)?;
            let mut org = kernel
                .store
                .get_task_org_state(&args.task_id)
                .ok()
                .flatten()
                .unwrap_or_else(|| {
                    default_task_org_state(
                        &args.task_id,
                        Some(&rcfg.workspace_root),
                        rcfg.dsh_state_dir.as_deref(),
                    )
                });
            org.workspace_root = rcfg.workspace_root.clone();
            if rcfg.dsh_state_dir.is_some() {
                org.dsh_state_dir = rcfg.dsh_state_dir.clone();
            }
            org.runner_pid = Some(std::process::id());
            org.updated_at = Utc::now();
            let _ = kernel.store.upsert_task_org_state(&org);
            runner_cfg_saved = true;
            // This pass is owned by the locked Guard, before the first provider
            // request. A peer cannot recursively initiate another pass.
            if guard_startup && args.task_id == "TASK-RSI-HARNESS-GUARD" {
                #[cfg(windows)]
                if guard_startup_pass(&cli.data_dir).is_err() {
                    eprintln!("Guard startup incomplete. Inspect runner status and receipts.");
                }
            }
        }

        let dom = resolve_domain_pack(&kernel, args.pack_id.as_deref(), args.domain.as_deref())?;
        let engine = GeneralRsiEngine::new(kernel);
        let tick = engine
            .run_infinite_wake_tick(
                dom.as_ref(),
                &inf_cfg,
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
            let final_st = engine
                .kernel()
                .store
                .get_target_loop_state(&inf_cfg.stage.task_id)?;
            let final_best_pointer = engine
                .kernel()
                .store
                .get_task_best_pointer(&inf_cfg.stage.task_id)?
                .ok_or_else(|| {
                    anyhow::anyhow!("missing TaskBestPointer for '{}'", inf_cfg.stage.task_id)
                })?;
            let report = InfiniteTargetLoopReport {
                cycles_completed,
                rest_cycles,
                total_steps_executed: total_steps,
                total_promotions,
                stop_reason: tick.reason,
                final_best_pointer,
                wake_history: final_st.map(|s| s.wake_history).unwrap_or_default(),
            };
            drop(dom);
            drop(engine);
            let _ = std::fs::remove_file(runner_pid_path(&cli.data_dir, &args.task_id));
            print_out(
                cli.json,
                &report,
                &format!(
                    "Infinite loop cycles={} rest_cycles={} steps={} active_best={} (gen={}) stop_reason={}",
                    report.cycles_completed,
                    report.rest_cycles,
                    report.total_steps_executed,
                    report.final_best_pointer.active_best_version_id,
                    report.final_best_pointer.generation,
                    report.stop_reason
                ),
            )?;
            return Ok(());
        }

        if tick.decision == WakeDecisionKind::RestAgain {
            if is_blocking_wake_reason(&tick.reason) {
                blocked_seen_pending_msg_id =
                    rsi_storage::SqliteStore::latest_pending_task_message_id_readonly(
                        &cli.data_dir,
                        &args.task_id,
                    )
                    .unwrap_or(None);
            } else {
                blocked_seen_pending_msg_id = None;
            }
        } else if tick.decision == WakeDecisionKind::Continue {
            blocked_seen_pending_msg_id = None;
        }

        let wake_at = tick.next_wake_at;
        drop(dom);
        drop(engine);

        if let Some(target_wake) = wake_at {
            while Utc::now() < target_wake {
                if stop_path.exists() || task_stop_path.exists() {
                    break;
                }
                if handoff_requested(&cli.data_dir, &args.task_id)? {
                    return Ok(());
                }
                let latest_pending_id =
                    rsi_storage::SqliteStore::latest_pending_task_message_id_readonly(
                        &cli.data_dir,
                        &args.task_id,
                    )
                    .unwrap_or(None);
                if should_early_wake_for_inbox(
                    latest_pending_id.as_deref(),
                    blocked_seen_pending_msg_id.as_deref(),
                ) {
                    break;
                }
                let rem = (target_wake - Utc::now())
                    .to_std()
                    .unwrap_or(Duration::ZERO);
                if rem.is_zero() {
                    break;
                }
                tokio::time::sleep(rem.min(Duration::from_secs(1))).await;
            }
        }
    }
}

fn resolve_task_id_arg(pos: Option<&str>, flag: Option<&str>) -> Result<String> {
    flag.or(pos).map(|s| s.to_string()).ok_or_else(|| {
        anyhow::anyhow!("missing TASK_ID (pass positional <TASK_ID> or --task-id <TASK_ID>)")
    })
}

// A controller-only handoff must never broadcast a task stop to Workers.
fn handoff_requested(data_dir: &Path, task_id: &str) -> std::io::Result<bool> {
    data_dir.join("runners")
        .join(format!("{task_id}.{}.handoff", std::process::id()))
        .try_exists()
}

fn runner_pid_path(data_dir: &Path, task_id: &str) -> PathBuf {
    data_dir.join("runners").join(format!("{task_id}.pid"))
}

fn runner_stop_path(data_dir: &Path, task_id: &str) -> PathBuf {
    data_dir.join("runners").join(format!("{task_id}.stop"))
}

fn runner_log_path(data_dir: &Path, task_id: &str) -> PathBuf {
    data_dir.join("runners").join(format!("{task_id}.log"))
}

fn is_pid_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        let mut tl_cmd = std::process::Command::new("tasklist");
        tl_cmd.args(["/FI", &format!("PID eq {pid}"), "/NH"]);
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            tl_cmd.creation_flags(CREATE_NO_WINDOW);
        }
        if let Ok(out) = tl_cmd.output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            return txt.contains(&pid.to_string());
        }
        false
    }
    #[cfg(not(windows))]
    {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }
}

fn read_live_runner_pid(data_dir: &Path, task_id: &str) -> Option<u32> {
    let raw = std::fs::read_to_string(runner_pid_path(data_dir, task_id)).ok()?;
    let pid: u32 = raw.trim().parse().ok()?;
    if is_pid_alive(pid) {
        Some(pid)
    } else {
        None
    }
}

fn sync_managed_session_agent(
    store: &rsi_storage::SqliteStore,
    rec: &ManagedSessionRecord,
) -> Result<()> {
    let agt_id = format!("agt_{}", rec.id);
    let agt_name = match &rec.owner_task_id {
        Some(tid) => format!("{}:{} ({})", tid, rec.role_id, rec.class.as_str()),
        None => format!("shared:{} ({})", rec.role_id, rec.class.as_str()),
    };
    let agt = Agent {
        id: agt_id,
        name: agt_name,
        provider_id: "dsh".to_string(),
        roles: vec![rec.role_id.clone(), rec.class.as_str().to_string()],
        active: rec.status != ManagedSessionStatus::Recycled,
        created_at: rec.created_at,
    };
    store.upsert_agent(&agt, "AgentSyncedFromPool")?;
    Ok(())
}

fn handle_agent_admin(
    cli: &Cli,
    store: &rsi_storage::SqliteStore,
    action: &AgentAdminCmd,
) -> Result<()> {
    let ensure_shared_sessions = || -> Result<Vec<ManagedSessionRecord>> {
        let now = Utc::now();
        let specs = [
            (
                "mses_shared_agent_admin",
                ManagedSessionClass::Admin,
                "agent_admin",
                "SHARED-AGENT-ADMIN",
                "Standing Agent-Admin session managing worker allocation, recycling, and token/session attribution",
            ),
            (
                "mses_shared_knowledge",
                ManagedSessionClass::Knowledge,
                "knowledge",
                "SHARED-KNOWLEDGE",
                "Standing shared Knowledge accumulation session reused across RSI tasks",
            ),
            (
                "mses_shared_relay",
                ManagedSessionClass::Relay,
                "relay",
                "SHARED-RELAY",
                "Standing shared Relay/coordination session reused across RSI tasks",
            ),
        ];
        let mut out = Vec::new();
        for (id, class, role_id, dir_name, note) in specs {
            let ws = format!("rsi-tasks/{dir_name}/ws");
            let ds = format!("rsi-tasks/{dir_name}/dsh-state");
            let _ = std::fs::create_dir_all(&ws);
            let _ = std::fs::create_dir_all(&ds);
            let rec = match store.get_managed_session(id)? {
                Some(mut existing) => {
                    if existing.status == ManagedSessionStatus::Recycled {
                        existing.status = ManagedSessionStatus::Active;
                        existing.updated_at = now;
                        store.upsert_managed_session(&existing, "SharedSessionActivated")?;
                    }
                    existing
                }
                None => {
                    let fresh = ManagedSessionRecord {
                        id: id.to_string(),
                        dsh_session_id: None,
                        class,
                        role_id: role_id.to_string(),
                        owner_task_id: None,
                        shared_by_tasks: Vec::new(),
                        workspace_root: ws,
                        dsh_state_dir: Some(ds),
                        session_reuse: SessionReusePolicy::ReuseSession,
                        status: ManagedSessionStatus::Active,
                        notes: Some(note.to_string()),
                        created_at: now,
                        updated_at: now,
                    };
                    store.upsert_managed_session(&fresh, "SharedSessionInitialized")?;
                    fresh
                }
            };
            let _ = sync_managed_session_agent(store, &rec);
            out.push(rec);
        }
        Ok(out)
    };

    match action {
        AgentAdminCmd::InitShared => {
            let shared = ensure_shared_sessions()?;
            if let Ok(all) = store.list_managed_sessions(None) {
                for m in &all {
                    let _ = sync_managed_session_agent(store, m);
                }
            }
            let text = shared
                .iter()
                .map(|m| {
                    format!(
                        "{} [{}] role={} ws={} status={:?}",
                        m.id,
                        m.class.as_str(),
                        m.role_id,
                        m.workspace_root,
                        m.status
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            print_out(cli.json, &shared, &text)
        }
        AgentAdminCmd::Request {
            task_id,
            class,
            role,
            count,
            reuse,
        } => {
            let _ = store.get_task(task_id)?;
            let parsed_class = match class.to_ascii_lowercase().as_str() {
                "worker" => ManagedSessionClass::Worker,
                "knowledge" => ManagedSessionClass::Knowledge,
                "relay" => ManagedSessionClass::Relay,
                "admin" | "agent-admin" => ManagedSessionClass::Admin,
                other => {
                    bail!("unknown session class '{other}'; expected worker|knowledge|relay|admin")
                }
            };
            if parsed_class.is_shared() {
                let shared = ensure_shared_sessions()?;
                let mut target = shared
                    .into_iter()
                    .find(|m| m.class == parsed_class)
                    .ok_or_else(|| {
                        anyhow::anyhow!("missing standing session for {parsed_class:?}")
                    })?;
                if !target.shared_by_tasks.iter().any(|t| t == task_id) {
                    target.shared_by_tasks.push(task_id.clone());
                    target.updated_at = Utc::now();
                    store.upsert_managed_session(&target, "SharedSessionBound")?;
                }
                let _ = sync_managed_session_agent(store, &target);
                return print_out(
                    cli.json,
                    &target,
                    &format!(
                        "Bound task {} to shared standing {} session {} (shared_by={:?})",
                        task_id,
                        target.class.as_str(),
                        target.id,
                        target.shared_by_tasks
                    ),
                );
            }

            let session_reuse = match reuse.to_ascii_lowercase().as_str() {
                "fresh" | "freshsession" => SessionReusePolicy::FreshSession,
                _ => SessionReusePolicy::ReuseSession,
            };
            let n = (*count).max(1);
            let now = Utc::now();
            let ws = format!("rsi-tasks/{task_id}/ws");
            let ds = format!("rsi-tasks/{task_id}/dsh-state");
            let _ = std::fs::create_dir_all(&ws);
            let _ = std::fs::create_dir_all(&ds);

            let mut allocated = Vec::new();
            for _ in 0..n {
                let rec = ManagedSessionRecord {
                    id: next_id("mses"),
                    dsh_session_id: None,
                    class: ManagedSessionClass::Worker,
                    role_id: role.clone(),
                    owner_task_id: Some(task_id.clone()),
                    shared_by_tasks: Vec::new(),
                    workspace_root: ws.clone(),
                    dsh_state_dir: Some(ds.clone()),
                    session_reuse,
                    status: ManagedSessionStatus::Active,
                    notes: Some(format!("Allocated via Agent-Admin for {task_id}")),
                    created_at: now,
                    updated_at: now,
                };
                store.upsert_managed_session(&rec, "WorkerSessionAllocated")?;
                let _ = sync_managed_session_agent(store, &rec);
                allocated.push(rec);
            }

            let mut org = store
                .get_task_org_state(task_id)?
                .unwrap_or_else(|| default_task_org_state(task_id, Some(&ws), Some(&ds)));
            let total_role_active = store
                .list_managed_sessions(Some(task_id))?
                .into_iter()
                .filter(|m| {
                    m.class == ManagedSessionClass::Worker
                        && m.role_id == *role
                        && m.status != ManagedSessionStatus::Recycled
                })
                .count() as u32;
            if let Some(existing_role) = org.roles.iter_mut().find(|r| r.role_id == *role) {
                existing_role.instance_count = total_role_active.max(1);
                existing_role.active_count = total_role_active;
                existing_role.session_reuse = session_reuse;
            } else {
                org.roles.push(TaskRoleSpec {
                    role_id: role.clone(),
                    instance_count: total_role_active.max(1),
                    session_reuse,
                    session_ids: Vec::new(),
                    active_count: total_role_active,
                    notes: Some("Allocated by Agent-Admin".to_string()),
                });
            }
            org.updated_at = Utc::now();
            store.upsert_task_org_state(&org)?;

            let text = allocated
                .iter()
                .map(|m| {
                    format!(
                        "Allocated worker {} for {} role={} reuse={:?}",
                        m.id, task_id, m.role_id, m.session_reuse
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            print_out(cli.json, &allocated, &text)
        }
        AgentAdminCmd::Recycle {
            session_id,
            task_id,
            force,
        } => {
            if session_id.is_none() && task_id.is_none() {
                bail!("pass --session-id <ID> or --task-id <TASK_ID> to recycle");
            }
            let now = Utc::now();
            let mut recycled = Vec::new();
            if let Some(sid) = session_id {
                let mut rec = store
                    .get_managed_session(sid)?
                    .ok_or_else(|| anyhow::anyhow!("managed session '{sid}' not found"))?;
                if rec.class.is_shared() && !*force {
                    bail!(
                        "refusing to recycle standing shared {} session '{}' without --force",
                        rec.class.as_str(),
                        rec.id
                    );
                }
                rec.status = ManagedSessionStatus::Recycled;
                rec.updated_at = now;
                store.upsert_managed_session(&rec, "SessionRecycled")?;
                let _ = sync_managed_session_agent(store, &rec);
                recycled.push(rec);
            } else if let Some(tid) = task_id {
                for mut rec in store.list_managed_sessions(Some(tid))? {
                    if rec.class == ManagedSessionClass::Worker
                        && rec.owner_task_id.as_deref() == Some(tid.as_str())
                        && rec.status != ManagedSessionStatus::Recycled
                    {
                        rec.status = ManagedSessionStatus::Recycled;
                        rec.updated_at = now;
                        store.upsert_managed_session(&rec, "SessionRecycled")?;
                        let _ = sync_managed_session_agent(store, &rec);
                        recycled.push(rec);
                    }
                }
            }
            print_out(
                cli.json,
                &recycled,
                &format!("Recycled {} managed session(s)", recycled.len()),
            )
        }
        AgentAdminCmd::List { task_id } => {
            let rows = store.list_managed_sessions(task_id.as_deref())?;
            let text = if rows.is_empty() {
                "No managed sessions in Agent-Admin pool.".to_string()
            } else {
                rows.iter()
                    .map(|m| {
                        let scope = if m.class.is_shared() {
                            format!("shared_by=[{}]", m.shared_by_tasks.join(","))
                        } else {
                            format!("owner={}", m.owner_task_id.as_deref().unwrap_or("-"))
                        };
                        format!(
                            "{} | {} | role={} | {} | reuse={:?} | status={:?} | dsh={}",
                            m.id,
                            m.class.as_str(),
                            m.role_id,
                            scope,
                            m.session_reuse,
                            m.status,
                            m.dsh_session_id.as_deref().unwrap_or("-")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            print_out(cli.json, &rows, &text)
        }
    }
}

fn default_task_org_state(
    task_id: &str,
    workspace_root: Option<&str>,
    dsh_state_dir: Option<&str>,
) -> TaskOrgState {
    TaskOrgState {
        task_id: task_id.to_string(),
        workspace_root: workspace_root
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("rsi-tasks/{task_id}/ws")),
        worktree_path: Some(format!("rsi-tasks/{task_id}")),
        dsh_state_dir: dsh_state_dir
            .map(|s| s.to_string())
            .or_else(|| Some(format!("rsi-tasks/{task_id}/dsh-state"))),
        lead_session_id: None,
        runner_pid: None,
        roles: vec![
            TaskRoleSpec {
                role_id: "task_lead".to_string(),
                instance_count: 1,
                session_reuse: SessionReusePolicy::ReuseSession,
                session_ids: Vec::new(),
                active_count: 1,
                notes: Some("Autonomous task lead deciding roles & session reuse".to_string()),
            },
            TaskRoleSpec {
                role_id: "implementer".to_string(),
                instance_count: 1,
                session_reuse: SessionReusePolicy::ReuseSession,
                session_ids: Vec::new(),
                active_count: 0,
                notes: Some("Worker role for candidate generation".to_string()),
            },
        ],
        updated_at: Utc::now(),
    }
}

fn build_runner_config(cli: &Cli, args: &RunTargetLoopArgs) -> TaskRunnerConfig {
    TaskRunnerConfig {
        task_id: args.task_id.clone(),
        guard_resume_pid: Some(std::process::id()),
        guard_resume_default: args.stop_file.is_none()
            && args.expected_artifact_name == "dsh-result.txt"
            && cli.dsh_bridge_bin.is_none()
            && !cli.dsh_audit_proxy
            && cli.dsh_allowed_worktree_root.is_none()
            && cli.local_cmd_program.is_none()
            && cli.expected_release_id.is_none()
            && cli.expected_binary_sha256.is_none()
            && matches!(cli.principal_kind, CliPrincipalKind::Agent)
            && cli.principal_id == "agent"
            && cli
                .dsh_permission_mode
                .as_deref()
                .is_none_or(|p| p == "danger-full-access")
            && !cli.shadow_mode
            && !cli.allow_in_repo_data_dir,
        goal_contract_id: args.goal_contract_id.clone(),
        pack_id: args.pack_id.clone(),
        domain: args.domain.clone(),
        role_id: args.role_id.clone(),
        assigned_agent_id: args
            .assigned_agent_id
            .clone()
            .unwrap_or_else(|| "agt_dsh_impl".to_string()),
        candidate_rel_path: args.candidate_rel_path.clone(),
        workspace_root: args.workspace_root.display().to_string(),
        eval_dir: args.eval_dir.display().to_string(),
        samples: args.samples,
        max_generations: args.max_generations.unwrap_or(2),
        max_steps: args.max_steps.unwrap_or(6),
        infinite: args.infinite,
        rest_minutes: args.rest_minutes,
        rest_secs: args.rest_secs,
        generations_per_stage: args.generations_per_stage,
        total_max_generations: args.total_max_generations,
        max_cycles: args.max_cycles,
        wait_for_changes: args.wait_for_changes,
        sync_active_best_to: args
            .sync_active_best_to
            .as_ref()
            .map(|p| p.display().to_string()),
        dsh_config: cli.dsh_config.as_ref().map(|p| p.display().to_string()),
        dsh_state_dir: cli.dsh_state_dir.as_ref().map(|p| p.display().to_string()),
        dsh_workdir: cli.dsh_workdir.as_ref().map(|p| p.display().to_string()),
        dsh_provider: cli.dsh_provider.clone(),
        dsh_model: cli.dsh_model.clone(),
        dsh_effort: cli.dsh_effort.clone(),
        dsh_upstream_url: cli.dsh_upstream_url.clone(),
        dsh_timeout_secs: cli.dsh_timeout_secs,
        updated_at: Utc::now(),
    }
}

fn handle_task_stop(cli: &Cli, task_id: &str) -> Result<()> {
    let stop_file = runner_stop_path(&cli.data_dir, task_id);
    if let Some(parent) = stop_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(
        &stop_file,
        format!("stop requested at {}\n", Utc::now().to_rfc3339()),
    )?;
    let pid = read_live_runner_pid(&cli.data_dir, task_id);
    let payload = serde_json::json!({
        "task_id": task_id,
        "stop_file": stop_file.display().to_string(),
        "live_pid": pid,
    });
    print_out(
        cli.json,
        &payload,
        &format!(
            "Stop signal written for {} at {} (live_pid={:?})",
            task_id,
            stop_file.display(),
            pid
        ),
    )
}

fn handle_task_status(cli: &Cli, task_id: Option<&str>) -> Result<()> {
    let reader = DashboardReader::new(&cli.data_dir);
    let ov = reader.fleet_overview()?;
    let cards: Vec<_> = match task_id {
        Some(tid) => ov.tasks.into_iter().filter(|c| c.id == tid).collect(),
        None => ov.tasks,
    };
    if let Some(tid) = task_id {
        if cards.is_empty() {
            bail!("task '{tid}' not found");
        }
    }
    let rows: Vec<serde_json::Value> = cards
        .iter()
        .map(|c| {
            let pid = read_live_runner_pid(&cli.data_dir, &c.id);
            serde_json::json!({
                "task_id": c.id,
                "title": c.title,
                "status": c.status,
                "phase": c.phase,
                "runner_pid": pid,
                "runner_alive": pid.is_some(),
                "generation": c.generation,
                "latest_relative_gain": c.latest_relative_gain,
                "pending_inbox_count": c.pending_inbox_count,
                "latest_inbox_reply": c.latest_inbox_reply,
                "stop_reason": c.stop_reason,
                "next_wake_at": c.next_wake_at,
            })
        })
        .collect();
    let text = rows
        .iter()
        .map(|r| {
            format!(
                "{} | phase={} | alive={} (pid={}) | gen={} | pending_inbox={} | latest_reply={}",
                r["task_id"].as_str().unwrap_or(""),
                r["phase"].as_str().unwrap_or(""),
                r["runner_alive"].as_bool().unwrap_or(false),
                r["runner_pid"]
                    .as_u64()
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                r["generation"].as_u64().unwrap_or(0),
                r["pending_inbox_count"].as_u64().unwrap_or(0),
                r["latest_inbox_reply"].as_str().unwrap_or("-")
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    print_out(cli.json, &rows, &text)
}

async fn handle_task_start(
    cli: &Cli,
    cfg: &TaskRunnerConfig,
    foreground: bool,
    guard_startup: bool,
) -> Result<()> {
    let stop_file = runner_stop_path(&cli.data_dir, &cfg.task_id);
    if stop_file.exists() || cli.data_dir.join("STOP").exists() {
        bail!("stop requested; refusing to restart");
    }
    if let Some(pid) = read_live_runner_pid(&cli.data_dir, &cfg.task_id) {
        let payload = serde_json::json!({
            "task_id": cfg.task_id,
            "already_running": true,
            "pid": pid,
        });
        return print_out(
            cli.json,
            &payload,
            &format!("Task {} is already running (pid={pid})", cfg.task_id),
        );
    }

    if foreground {
        let mut fg_cli = Cli {
            data_dir: cli.data_dir.clone(),
            allow_in_repo_data_dir: cli.allow_in_repo_data_dir,
            shadow_mode: cli.shadow_mode,
            json: cli.json,
            principal_kind: cli.principal_kind,
            principal_id: cli.principal_id.clone(),
            owner_token_file: cli.owner_token_file.clone(),
            local_cmd_program: cli.local_cmd_program.clone(),
            local_cmd_args: cli.local_cmd_args.clone(),
            local_cmd_timeout_secs: cli.local_cmd_timeout_secs,
            dsh_bridge_bin: cli.dsh_bridge_bin.clone(),
            dsh_config: cli
                .dsh_config
                .clone()
                .or_else(|| cfg.dsh_config.as_ref().map(PathBuf::from)),
            dsh_state_dir: cli
                .dsh_state_dir
                .clone()
                .or_else(|| cfg.dsh_state_dir.as_ref().map(PathBuf::from)),
            dsh_workdir: cli
                .dsh_workdir
                .clone()
                .or_else(|| cfg.dsh_workdir.as_ref().map(PathBuf::from)),
            dsh_provider: cli
                .dsh_provider
                .clone()
                .or_else(|| cfg.dsh_provider.clone()),
            dsh_model: cli.dsh_model.clone().or_else(|| cfg.dsh_model.clone()),
            dsh_effort: cli.dsh_effort.clone().or_else(|| cfg.dsh_effort.clone()),
            dsh_upstream_url: cli
                .dsh_upstream_url
                .clone()
                .or_else(|| cfg.dsh_upstream_url.clone()),
            dsh_permission_mode: cli
                .dsh_permission_mode
                .clone()
                .or_else(|| Some("danger-full-access".to_string())),
            dsh_timeout_secs: cli.dsh_timeout_secs.or(cfg.dsh_timeout_secs),
            dsh_audit_proxy: cli.dsh_audit_proxy,
            dsh_allowed_worktree_root: cli.dsh_allowed_worktree_root.clone(),
            expected_release_id: cli.expected_release_id.clone(),
            expected_binary_sha256: cli.expected_binary_sha256.clone(),
            command: Commands::Task {
                action: TaskCmd::Status {
                    task_id_pos: None,
                    task_id_flag: None,
                },
            },
        };
        let _ = &mut fg_cli;
        let args = RunTargetLoopArgs {
            task_id: cfg.task_id.clone(),
            goal_contract_id: cfg.goal_contract_id.clone(),
            pack_id: cfg.pack_id.clone(),
            domain: cfg.domain.clone(),
            role_id: cfg.role_id.clone(),
            assigned_agent_id: Some(cfg.assigned_agent_id.clone()),
            candidate_rel_path: cfg.candidate_rel_path.clone(),
            workspace_root: PathBuf::from(&cfg.workspace_root),
            eval_dir: PathBuf::from(&cfg.eval_dir),
            samples: cfg.samples,
            expected_artifact_name: "dsh-result.txt".to_string(),
            max_generations: Some(cfg.max_generations),
            max_steps: Some(cfg.max_steps),
            once: false,
            infinite: true,
            rest_minutes: cfg.rest_minutes,
            rest_secs: cfg.rest_secs,
            generations_per_stage: cfg.generations_per_stage,
            total_max_generations: cfg.total_max_generations,
            max_cycles: cfg.max_cycles,
            stop_file: None,
            wait_for_changes: cfg.wait_for_changes,
            sync_active_best_to: cfg.sync_active_best_to.as_ref().map(PathBuf::from),
        };
        let persisted_policy: Option<AutonomousPolicy> =
            match rsi_storage::SqliteStore::read_meta_readonly(&cli.data_dir, "autonomous_policy")?
            {
                Some(raw) => Some(serde_json::from_str(&raw)?),
                None => None,
            };
        return run_infinite_cli_loop(&fg_cli, persisted_policy.as_ref(), &args, guard_startup)
            .await;
    }

    let exe = std::env::current_exe().context("resolve current rsi executable")?;
    let log_path = runner_log_path(&cli.data_dir, &cfg.task_id);
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let stdout_f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    let stderr_f = stdout_f.try_clone()?;

    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("--data-dir").arg(&cli.data_dir);
    if cli.allow_in_repo_data_dir {
        cmd.arg("--allow-in-repo-data-dir");
    }
    if let Some(v) = cfg
        .dsh_config
        .as_deref()
        .or_else(|| cli.dsh_config.as_ref().and_then(|p| p.to_str()))
    {
        cmd.arg("--dsh-config").arg(v);
    }
    if let Some(v) = cfg
        .dsh_state_dir
        .as_deref()
        .or_else(|| cli.dsh_state_dir.as_ref().and_then(|p| p.to_str()))
    {
        cmd.arg("--dsh-state-dir").arg(v);
    }
    if let Some(v) = cfg
        .dsh_workdir
        .as_deref()
        .or_else(|| cli.dsh_workdir.as_ref().and_then(|p| p.to_str()))
    {
        cmd.arg("--dsh-workdir").arg(v);
    }
    if let Some(ref v) = cfg.dsh_provider.as_ref().or(cli.dsh_provider.as_ref()) {
        cmd.arg("--dsh-provider").arg(v);
    }
    if let Some(ref v) = cfg.dsh_model.as_ref().or(cli.dsh_model.as_ref()) {
        cmd.arg("--dsh-model").arg(v);
    }
    if let Some(v) = cfg.dsh_effort.as_ref().or(cli.dsh_effort.as_ref()) {
        cmd.arg("--dsh-effort").arg(capped_effort(v));
    }
    if let Some(ref v) = cfg
        .dsh_upstream_url
        .as_ref()
        .or(cli.dsh_upstream_url.as_ref())
    {
        cmd.arg("--dsh-upstream-url").arg(v);
    }
    if let Some(v) = cfg.dsh_timeout_secs.or(cli.dsh_timeout_secs) {
        cmd.arg("--dsh-timeout-secs").arg(v.to_string());
    }
    cmd.args([
        "target",
        "run-loop",
        "--task-id",
        &cfg.task_id,
        "--goal-contract-id",
        &cfg.goal_contract_id,
        "--role-id",
        &cfg.role_id,
        "--assigned-agent-id",
        &cfg.assigned_agent_id,
        "--candidate-rel-path",
        &cfg.candidate_rel_path,
        "--workspace-root",
        &cfg.workspace_root,
        "--eval-dir",
        &cfg.eval_dir,
        "--samples",
        &cfg.samples.to_string(),
        "--max-generations",
        &cfg.max_generations.to_string(),
        "--max-steps",
        &cfg.max_steps.to_string(),
        "--infinite",
        "--rest-minutes",
        &cfg.rest_minutes.to_string(),
        "--generations-per-stage",
        &cfg.generations_per_stage.to_string(),
    ]);
    if let Some(ref pid) = cfg.pack_id {
        cmd.args(["--pack-id", pid]);
    }
    if let Some(ref dom) = cfg.domain {
        cmd.args(["--domain", dom]);
    }
    if let Some(rs) = cfg.rest_secs {
        cmd.args(["--rest-secs", &rs.to_string()]);
    }
    if let Some(tg) = cfg.total_max_generations {
        cmd.args(["--total-max-generations", &tg.to_string()]);
    }
    if let Some(mc) = cfg.max_cycles {
        cmd.args(["--max-cycles", &mc.to_string()]);
    }
    if cfg.wait_for_changes {
        cmd.arg("--wait-for-changes");
    }
    if let Some(ref s) = cfg.sync_active_best_to {
        cmd.args(["--sync-active-best-to", s]);
    }
    cmd.stdout(stdout_f).stderr(stderr_f);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x00000200;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
    let child = cmd.spawn().context("spawn detached task runner")?;
    let pid = child.id();
    std::fs::write(
        runner_pid_path(&cli.data_dir, &cfg.task_id),
        pid.to_string(),
    )?;
    let payload = serde_json::json!({
        "task_id": cfg.task_id,
        "started": true,
        "pid": pid,
        "log_path": log_path.display().to_string(),
    });
    print_out(
        cli.json,
        &payload,
        &format!(
            "Started {} daemon (pid={}, log={})",
            cfg.task_id,
            pid,
            log_path.display()
        ),
    )
}

#[derive(Debug, Clone, Deserialize)]
struct WorkerAssignmentInput {
    slug: String,
    #[serde(default = "default_worker_host")]
    host: String,
    #[serde(default)]
    npu_id: usize,
    code_dir: String,
    #[serde(default)]
    baseline_score: f64,
    #[serde(default = "default_leader_score")]
    leader_score: f64,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    ledger_path: Option<String>,
}

fn default_worker_host() -> String {
    "127.0.0.1".to_string()
}

fn default_leader_score() -> f64 {
    100.0
}

#[derive(Debug, Clone, serde::Serialize, Deserialize)]
struct WorkerLaunchSpec {
    task_id: String,
    worker_id: String,
    role_id: String,
    slug: String,
    host: String,
    npu_id: usize,
    code_dir: String,
    worker_dir: String,
    dsh_state_dir: String,
    dsh_bridge_bin: String,
    dsh_config: Option<String>,
    dsh_provider: Option<String>,
    dsh_model: Option<String>,
    dsh_effort: Option<String>,
    dsh_upstream_url: Option<String>,
    session_reuse: SessionReusePolicy,
    baseline_score: f64,
    leader_score: f64,
    ledger_path: String,
    rest_secs: u64,
    infinite: bool,
    extra_prompt: Option<String>,
}

#[derive(Debug, Default)]
struct WorkerSlugBenchStats {
    bench_count: usize,
    baseline_ms: Option<f64>,
    best_ms: Option<f64>,
    speedup: f64,
    est_score_100: f64,
    weighted_pts_4: f64,
}

fn read_worker_slug_bench_stats(
    ledger_path: &Path,
    task_id: &str,
    slug: &str,
    baseline_score: f64,
) -> WorkerSlugBenchStats {
    let mut stats = WorkerSlugBenchStats {
        bench_count: 0,
        baseline_ms: None,
        best_ms: None,
        speedup: 1.0,
        est_score_100: baseline_score.clamp(0.0, 100.0),
        weighted_pts_4: (4.0 * baseline_score / 100.0).clamp(0.0, 4.0),
    };
    let Ok(raw) = std::fs::read_to_string(ledger_path) else {
        return stats;
    };
    let mut medians = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if val.get("slug").and_then(|v| v.as_str()) != Some(slug) {
            continue;
        }
        if val.get("measurement_kind").is_some_and(|v| v != "contest")
            || val.get("task_id").is_some_and(|v| v != task_id)
        {
            continue;
        }
        // Match the offline reconciliation rules. Legacy measurements with no
        // lease fields remain readable, but a build cannot attest to a release.
        if val.get("lease_evidence").is_some_and(|v| v != "confirmed")
            || ((val.get("lease_id").is_some() || val.get("released_ok").is_some())
                && val.get("released_ok").and_then(|v| v.as_bool()) != Some(true))
        {
            continue;
        }
        if val.get("submit_allowed").and_then(|v| v.as_bool()) != Some(false) {
            continue;
        }
        if val.get("build_ok").and_then(|v| v.as_bool()) != Some(true)
            || val.get("example_ok").and_then(|v| v.as_bool()) != Some(true)
        {
            continue;
        }
        let Some(arr) = val.get("sample_repeat_ms").and_then(|v| v.as_array()) else {
            continue;
        };
        let mut nums: Vec<f64> = arr
            .iter()
            .filter_map(|x| x.as_f64())
            .filter(|&x| x > 0.0)
            .collect();
        if nums.is_empty() {
            continue;
        }
        nums.sort_by(|a, b| a.total_cmp(b));
        let center = nums.len() / 2;
        let mid = if nums.len().is_multiple_of(2) {
            (nums[center - 1] + nums[center]) / 2.0
        } else {
            nums[center]
        };
        medians.push(mid);
    }
    stats.bench_count = medians.len();
    if let Some(&first_ms) = medians.first() {
        let best_ms = medians.iter().copied().fold(first_ms, f64::min);
        stats.baseline_ms = Some(first_ms);
        stats.best_ms = Some(best_ms);
        if best_ms > 0.0 && best_ms < first_ms {
            stats.speedup = first_ms / best_ms;
            stats.est_score_100 = (baseline_score * stats.speedup).min(100.0);
        }
        stats.weighted_pts_4 = (4.0 * stats.est_score_100 / 100.0).clamp(0.0, 4.0);
    }
    stats
}

fn is_blocking_wake_reason(reason: &str) -> bool {
    reason.starts_with("unresolved_operation_pending")
        || reason.starts_with("awaiting_owner_approval")
        || reason.starts_with("task_status_")
        || reason.starts_with("budget_exhausted")
}

fn should_early_wake_for_inbox(latest_id: Option<&str>, blocked_seen_id: Option<&str>) -> bool {
    match latest_id {
        Some(id) => blocked_seen_id != Some(id),
        None => false,
    }
}
// Persist intent before any external side effect. A crash leaves a visible
// recovery checkpoint; never infer that an attempt was unsent from a lost PID.
fn reserve_worker_attempt(
    worker: &Path,
    state: &Path,
    run_key: &str,
    attempt: &str,
    prompt: &Path,
) -> Result<PathBuf> {
    use std::io::Write;
    let pending = worker.join("worker.pending.json");
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&pending)
        .context("Worker already has an unsettled attempt or cannot persist intent")?;
    let record = serde_json::json!({"run_key":run_key,"attempt_id":attempt});
    writeln!(file, "{record}")?;
    file.sync_all()?;
    check_worker_artifacts(state, run_key, prompt)?;
    Ok(pending)
}

fn worker_file_present(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn check_worker_artifacts(state: &Path, run_key: &str, prompt: &Path) -> Result<()> {
    if worker_file_present(prompt)?
        || worker_file_present(&state.join(format!("{run_key}.events.jsonl")))?
        || worker_file_present(&state.join(format!("{run_key}.result.txt")))?
    {
        bail!("prior Worker run artifacts exist; reconcile the original receipt before resuming");
    }
    Ok(())
}

fn worker_launch_round(
    dir: &Path,
    worker_id: &str,
    slug: &str,
    bound: Option<String>,
    bound_to_runner: bool,
) -> Result<u64> {
    let path = dir.join("experiment_history.jsonl");
    let history = worker_checkpoint::History::load(&path)?;
    worker_resume_id(bound, &history, worker_id, slug, bound_to_runner)?;
    let round = history.next_round()?;
    check_worker_artifacts(
        &dir.join("dsh-state"),
        &format!("w_{worker_id}_r{round}"),
        &dir.join(format!("round_{round}.prompt.txt")),
    )?;
    if worker_file_present(&dir.join("worker.pending.json"))? {
        bail!("unsettled Worker attempt; reconcile worker.pending.json");
    }
    history.verify(&path)?;
    Ok(round)
}

// Only a receipt from this worker can authorize resuming a DSH session.
// Older runtimes copied an unrelated internal runner session into this field.
fn worker_resume_id(
    bound: Option<String>,
    history: &worker_checkpoint::History,
    worker_id: &str,
    expected_slug: &str,
    bound_to_runner: bool,
) -> Result<Option<String>> {
    let Some(id) = bound else { return Ok(None) };
    if bound_to_runner {
        // Ignore only a proven internal session, never guess from a prefix.
        // No historical request is repeated or modified here.
        return Ok(None);
    }
    if history.verifies(worker_id, expected_slug, &id) {
        return Ok(Some(id));
    }
    bail!("unverified Worker session binding: check the original receipt before resuming")
}

// An admission cancellation has no DSH session result. Only the preceding,
// successfully completed turn can authorize reuse of its existing binding.
fn resume_after_admission_cancel(
    data: &Path,
    spec_file: &Path,
    spec: &WorkerLaunchSpec,
    key: &str,
    id: &str,
) -> Result<String> {
    let worker = Path::new(&spec.worker_dir);
    let state = Path::new(&spec.dsh_state_dir);
    let wid = &spec.worker_id;
    let Some(n) = key
        .strip_prefix(&format!("w_{wid}_r"))
        .and_then(|s| s.parse::<u64>().ok())
    else {
        bail!("invalid admission key")
    };
    if n < 2
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || !spec.infinite
        || worker.join("worker.pending.json").try_exists()?
        || state.join(format!("{key}.events.jsonl")).try_exists()?
        || state.join(format!("{key}.result.txt")).try_exists()?
    {
        bail!("admission was not cleanly withdrawn")
    }
    let home = data.parent().context("missing instance")?;
    let dir = home.join("live-controls-v1/migrations").join(key);
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("state.json"))?)?;
    let bytes = std::fs::read(dir.join("cancelled-intent.json"))?;
    let intent: serde_json::Value = serde_json::from_slice(&bytes)?;
    let ticket = receipt["ticket"]
        .as_str()
        .context("missing admission ticket")?;
    let base = ticket
        .strip_suffix(".queued")
        .context("not a legacy ticket")?;
    let (rank, pid) = base.split_once('-').context("bad ticket")?;
    let queue = home
        .join("task-library")
        .join(&spec.task_id)
        .join("admission");
    if rank.len() != 22
        || !rank.bytes().all(|b| b.is_ascii_digit())
        || pid.parse::<u32>().is_err()
        || !queue.join(format!("{base}.cancelled")).is_file()
        || queue.join(ticket).try_exists()?
        || receipt["key"] != key
        || receipt["worker"] != wid.as_str()
        || intent["run_key"] != key
        || receipt["spec"] != sha256_hex(&std::fs::read(spec_file)?)
        || receipt["intent"] != sha256_hex(&bytes)
        || std::fs::read_to_string(dir.join("stop.used"))? != key
    {
        bail!("unverified admission cancellation")
    }
    let history = std::fs::read_to_string(worker.join("experiment_history.jsonl"))?;
    let mut rows = history.lines().rev().filter(|l| !l.trim().is_empty());
    let cancelled: serde_json::Value =
        serde_json::from_str(rows.next().context("missing cancellation")?)?;
    let prev: serde_json::Value = serde_json::from_str(rows.next().context("missing prior turn")?)?;
    let prior_key = format!("w_{wid}_r{}", n - 1);
    let log = std::fs::read_to_string(state.join(format!("{prior_key}.events.jsonl")))?;
    let summary: serde_json::Value =
        serde_json::from_str(log.lines().last().context("missing summary")?)?;
    if cancelled["round"] != n
        || cancelled["run_key"] != key
        || cancelled["attempt_id"] != intent["attempt_id"]
        || cancelled["round_ok"] != false
        || !cancelled["finish_reason"].is_null()
        || !cancelled["err_note"]
            .as_str()
            .is_some_and(|s| s.contains("exit code: 73"))
        || prev["round"] != n - 1
        || prev["slug"] != spec.slug
        || prev["run_key"] != prior_key
        || prev["round_ok"] != true
        || prev["finish_reason"] != "completed"
        || prev["session_id"] != id
        || summary["kind"] != "turn/summary"
        || summary["run_key"] != prior_key
        || summary["finish_reason"] != "completed"
        || summary["session_id"] != id
        || summary["audit_mismatch"] == true
    {
        bail!("prior turn or cancellation evidence mismatch")
    }
    Ok(id.to_owned())
}

fn bridge_error_kind(stderr: &[u8]) -> &'static str {
    let tail = &stderr[stderr.len().saturating_sub(4096)..];
    let msg = String::from_utf8_lossy(tail).to_ascii_lowercase();
    if msg.contains("session")
        && (msg.contains("not found")
            || msg.contains("not exist")
            || msg.contains("unknown session"))
    {
        "session_unavailable"
    } else if msg.contains("reasoning effort") {
        "effort_error"
    } else if msg.contains("memory allocation") || msg.contains("memoryerror") {
        "memory_error"
    } else if msg.contains("traceback") {
        "bridge_exception"
    } else {
        "unclassified"
    }
}

fn worker_delay_secs(rest: u64, failures: u32) -> u64 {
    if failures == 0 {
        return rest;
    }
    let base = rest.max(5);
    base.saturating_mul(1u64 << failures.saturating_sub(1).min(8))
        .min(base.max(600))
}

fn worker_round_succeeded(exit_ok: bool, finish_reason: Option<&str>) -> bool {
    exit_ok && rsi_providers::dsh::is_success_finish_reason(finish_reason)
}

fn worker_outcome_known(started: bool, success: bool, finish: Option<&str>) -> bool {
    !started
        || success
        || matches!(
            finish,
            Some("error" | "max-tokens" | "cancelled" | "canceled")
        )
}

fn parse_dsh_bridge_receipt(
    stdout: &[u8],
    events_jsonl_path: &Path,
) -> (Option<String>, Option<String>) {
    let mut sid: Option<String> = None;
    let mut finish: Option<String> = None;
    let conflict = || (None, Some("conflict".to_string()));
    let expected = events_jsonl_path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".events.jsonl"));
    let events = match std::fs::read_to_string(events_jsonl_path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(_) => return conflict(),
    };
    let output = String::from_utf8_lossy(stdout);
    for (source, is_event) in [(output.as_ref(), false), (events.as_str(), true)] {
        for line in source.lines().filter(|l| !l.trim().is_empty()) {
            let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
                if is_event {
                    return conflict();
                }
                continue;
            };
            if is_event
                && !matches!(
                    val.get("kind").and_then(|v| v.as_str()),
                    Some("turn/summary" | "summary")
                )
            {
                continue;
            }
            let Some(reason) = val
                .get("finish_reason")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|v| !v.is_empty())
            else {
                if is_event {
                    return conflict();
                }
                continue;
            };
            if val.get("run_key").is_some_and(|v| v.as_str() != expected) {
                return conflict();
            }
            let reason = reason.to_ascii_lowercase();
            if finish.as_ref().is_some_and(|seen| seen != &reason) {
                return conflict();
            }
            finish = Some(reason);
            if let Some(id) = val
                .get("session_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                if sid.as_deref().is_some_and(|seen| seen != id) {
                    return conflict();
                }
                sid = Some(id.to_owned());
            }
        }
    }
    (sid, finish)
}

fn validate_round_self_score(
    self_score_path: &Path,
    expected_slug: &str,
    expected_round: u64,
    expected_attempt_id: &str,
) -> (Option<serde_json::Value>, bool) {
    let val = match worker_checkpoint::self_score(self_score_path) {
        Ok(Some(value)) => value,
        Ok(None) => return (None, false),
        Err(_) => return (None, true),
    };
    let round_ok = val.get("round").and_then(|v| v.as_u64()) == Some(expected_round);
    let attempt_ok = val
        .get("attempt_id")
        .and_then(|v| v.as_str())
        .is_some_and(|a| a == expected_attempt_id);
    if round_ok && attempt_ok && val.get("slug").and_then(|v| v.as_str()) == Some(expected_slug) {
        (Some(val), false)
    } else {
        (None, true)
    }
}

fn supervised_worker(
    exe: &Path,
    supervisor: Option<&std::ffi::OsStr>,
) -> Result<std::process::Command> {
    if let Some(path) = supervisor {
        let path = Path::new(path);
        anyhow::ensure!(
            path.is_absolute() && path.is_file(),
            "invalid Worker supervisor"
        );
        let mut cmd = std::process::Command::new(path);
        cmd.arg(exe);
        return Ok(cmd);
    }
    Ok(std::process::Command::new(exe))
}

#[test]
fn worker_supervision_uses_explicit_program() {
    let exe = std::env::current_exe().unwrap();
    let direct = supervised_worker(&exe, None).unwrap();
    assert_eq!(direct.get_program(), exe.as_os_str());
    assert!(supervised_worker(&exe, Some(std::ffi::OsStr::new("relative"))).is_err());
    let file = tempfile::NamedTempFile::new().unwrap();
    let wrapped = supervised_worker(&exe, Some(file.path().as_os_str())).unwrap();
    assert_eq!(wrapped.get_program(), file.path().as_os_str());
    assert_eq!(wrapped.get_args().next(), Some(exe.as_os_str()));
}

#[allow(clippy::too_many_arguments)]
fn handle_task_launch_workers(
    cli: &Cli,
    task_id: &str,
    role_filter: Option<&str>,
    member_id: Option<&str>,
    max_workers: usize,
    assignments_file: Option<&Path>,
    prompt_override: Option<&str>,
    infinite: bool,
    rest_secs: u64,
    force: bool,
) -> Result<()> {
    let store = rsi_storage::SqliteStore::open(&cli.data_dir)?;
    let _ = store.get_task(task_id)?;
    let runner_cfg = store.get_task_runner_config(task_id)?;
    let mut workers: Vec<ManagedSessionRecord> = store
        .list_managed_sessions(Some(task_id))?
        .into_iter()
        .filter(|m| {
            m.class == ManagedSessionClass::Worker
                && m.status != ManagedSessionStatus::Recycled
                && role_filter.map(|r| m.role_id == r).unwrap_or(true)
                && member_id.is_none_or(|id| m.id == id && m.owner_task_id.as_deref() == Some(task_id)
                    && m.status == ManagedSessionStatus::Active)
        })
        .collect();
    workers.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    if workers.is_empty() {
        bail!("no active worker managed_sessions found for '{task_id}' (run `rsi agent-admin request` first)");
    }

    let assignments: Vec<WorkerAssignmentInput> = if let Some(path) = assignments_file {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read assignments file '{}'", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("parse assignments file '{}'", path.display()))?
    } else {
        Vec::new()
    };

    if member_id.is_some() && (workers.len() != 1 || role_filter.is_none()
        || assignments.len() != 1 || infinite || force || max_workers != 1) {
        bail!("member selection requires one role, one assignment, bounded execution and no force");
    }
    let target_count = if assignments.is_empty() {
        workers.len().min(max_workers.max(1))
    } else {
        workers.len().min(assignments.len()).min(max_workers.max(1))
    };

    // Pair assignments stably by existing (task_id, slug) binding in worker_spec.json first.
    let workers_root = PathBuf::from("rsi-tasks").join(task_id).join("workers");
    let mut existing_slug_by_worker: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for w in &workers {
        let sp = workers_root.join(&w.id).join("worker_spec.json");
        if let Ok(raw) = std::fs::read_to_string(&sp) {
            if let Ok(spec) = serde_json::from_str::<WorkerLaunchSpec>(&raw) {
                if spec.task_id == task_id {
                    existing_slug_by_worker.insert(w.id.clone(), spec.slug);
                }
            }
        }
    }
    let mut pairs: Vec<(ManagedSessionRecord, Option<WorkerAssignmentInput>, usize)> = Vec::new();
    let mut used_worker_ids = std::collections::HashSet::new();
    if assignments.is_empty() {
        for (idx, w) in workers.iter().take(target_count).enumerate() {
            used_worker_ids.insert(w.id.clone());
            pairs.push((w.clone(), None, idx));
        }
    } else {
        let mut unmatched_indices = Vec::new();
        for (idx, assign) in assignments.iter().take(target_count).enumerate() {
            if let Some(w) = workers.iter().find(|w| {
                !used_worker_ids.contains(&w.id)
                    && existing_slug_by_worker.get(&w.id).map(|s| s.as_str()) == Some(&assign.slug)
            }) {
                used_worker_ids.insert(w.id.clone());
                pairs.push((w.clone(), Some(assign.clone()), idx));
            } else {
                unmatched_indices.push(idx);
            }
        }
        for idx in unmatched_indices {
            if let Some(w) = workers.iter().find(|w| {
                !used_worker_ids.contains(&w.id) && !existing_slug_by_worker.contains_key(&w.id)
            }) {
                used_worker_ids.insert(w.id.clone());
                pairs.push((w.clone(), Some(assignments[idx].clone()), idx));
            } else {
                bail!("no unbound Worker available for the requested assignment");
            }
        }
        pairs.sort_by_key(|(_, _, idx)| *idx);
    }

    let exe = std::env::current_exe().context("resolve current rsi executable")?;
    if assignments.is_empty()
        && workers
            .iter()
            .take(target_count)
            .any(|w| w.role_id == "op_optimizer")
    {
        bail!("op_optimizer needs an explicit problem assignment; no placeholder benchmark slugs");
    }
    let default_ledger = cli
        .data_dir
        .parent()
        .unwrap_or(&cli.data_dir)
        .join("worker-ledger")
        .join("local_bench_history.jsonl");
    let bridge_bin = cli
        .dsh_bridge_bin
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "dsh-bridge".to_string());
    let dsh_config = cli
        .dsh_config
        .as_ref()
        .map(|p| p.display().to_string())
        .or_else(|| runner_cfg.as_ref().and_then(|c| c.dsh_config.clone()));
    let dsh_provider = cli
        .dsh_provider
        .clone()
        .or_else(|| runner_cfg.as_ref().and_then(|c| c.dsh_provider.clone()));
    let dsh_model = cli
        .dsh_model
        .clone()
        .or_else(|| runner_cfg.as_ref().and_then(|c| c.dsh_model.clone()));
    let dsh_effort = cli
        .dsh_effort
        .clone()
        .or_else(|| runner_cfg.as_ref().and_then(|c| c.dsh_effort.clone()));
    let dsh_upstream_url = cli
        .dsh_upstream_url
        .clone()
        .or_else(|| runner_cfg.as_ref().and_then(|c| c.dsh_upstream_url.clone()));

    let mut runner_sessions: Option<std::collections::HashSet<String>> = None;
    let mut launched = Vec::new();
    for (worker, assign_opt, idx) in pairs {
        let mut ms = worker;
        let is_auto_model = dsh_model.as_deref() == Some("auto-model");
        let role_effort = match dsh_effort.as_deref() {
            Some(level) => Some(capped_effort(level).to_string()),
            None if is_auto_model => Some("high".to_string()),
            None => match ms.role_id.as_str() {
                "op_optimizer" | "discoverer" | "reviewer" => Some("high".to_string()),
                "intel_ledger" | "task_page_optimizer" | "implementer" | "guardian" => {
                    Some("medium".to_string())
                }
                _ => None,
            },
        };
        let assign = assign_opt.as_ref();
        let slug = assign
            .map(|a| a.slug.clone())
            .unwrap_or_else(|| format!("worker_{}", idx));
        let host = assign
            .map(|a| a.host.clone())
            .unwrap_or_else(default_worker_host);
        let npu_id = assign.map(|a| a.npu_id).unwrap_or(idx);
        let fallback_dir = PathBuf::from("rsi-tasks").join(task_id).join("ws");
        let code_dir = assign
            .map(|a| a.code_dir.clone())
            .unwrap_or_else(|| fallback_dir.display().to_string());
        let worker_dir = workers_root.join(&ms.id);
        let dsh_state_dir = worker_dir.join("dsh-state");
        let spec_path = worker_dir.join("worker_spec.json");

        if worker_dir.join("STOP").exists() && !force {
            launched.push(serde_json::json!({
                "worker_id": ms.id,
                "role_id": ms.role_id,
                "slug": slug,
                "host": host,
                "npu_id": npu_id,
                "already_running": false,
                "stopped_by_file": true,
                "spec_file": spec_path.display().to_string(),
            }));
            continue;
        }
        if let Ok(pid_raw) = std::fs::read_to_string(worker_dir.join("worker.pid")) {
            if let Ok(existing_pid) = pid_raw.trim().parse::<u32>() {
                if existing_pid > 0 && is_pid_alive(existing_pid) {
                    if force {
                        let _ = std::fs::remove_file(worker_dir.join("STOP"));
                    }
                    launched.push(serde_json::json!({
                        "worker_id": ms.id,
                        "role_id": ms.role_id,
                        "slug": slug,
                        "host": host,
                        "npu_id": npu_id,
                        "pid": existing_pid,
                        "already_running": true,
                        "spec_file": spec_path.display().to_string(),
                    }));
                    continue;
                }
            }
        }

        // Validate before clearing STOP or replacing this Worker's launch
        // spec. The child independently validates its own restart snapshot.
        let bound = match ms.session_reuse {
            SessionReusePolicy::ReuseSession => ms.dsh_session_id.clone(),
            SessionReusePolicy::FreshSession => None,
        };
        if bound.is_some() && runner_sessions.is_none() {
            runner_sessions = Some(
                store
                    .list_runs_for_task(task_id)?
                    .into_iter()
                    .map(|r| r.session_id)
                    .collect(),
            );
        }
        let internal = bound.as_ref().is_some_and(|id| {
            runner_sessions.as_ref().is_some_and(|ids| ids.contains(id))
        });
        let resume_round = worker_launch_round(&worker_dir, &ms.id, &slug, bound, internal)
            .with_context(|| format!("check Worker history for {}", ms.id))?;
        std::fs::create_dir_all(&dsh_state_dir)
            .with_context(|| format!("create worker dsh_state '{}'", dsh_state_dir.display()))?;
        if force {
            let _ = std::fs::remove_file(worker_dir.join("STOP"));
        }
        let spec = WorkerLaunchSpec {
            task_id: task_id.to_string(),
            worker_id: ms.id.clone(),
            role_id: ms.role_id.clone(),
            slug: slug.clone(),
            host: host.clone(),
            npu_id,
            code_dir: code_dir.clone(),
            worker_dir: worker_dir.display().to_string(),
            dsh_state_dir: dsh_state_dir.display().to_string(),
            dsh_bridge_bin: bridge_bin.clone(),
            dsh_config: dsh_config.clone(),
            dsh_provider: dsh_provider.clone(),
            dsh_model: dsh_model.clone(),
            dsh_effort: role_effort,
            dsh_upstream_url: dsh_upstream_url.clone(),
            session_reuse: ms.session_reuse,
            baseline_score: assign.map(|a| a.baseline_score).unwrap_or(0.0),
            leader_score: assign.map(|a| a.leader_score).unwrap_or(100.0),
            ledger_path: assign
                .and_then(|a| a.ledger_path.clone())
                .unwrap_or_else(|| {
                    if ms.role_id == "op_optimizer" {
                        default_ledger.display().to_string()
                    } else {
                        worker_dir
                            .join("role_bench_history.jsonl")
                            .display()
                            .to_string()
                    }
                }),
            rest_secs: rest_secs.max(5),
            infinite,
            extra_prompt: assign
                .and_then(|a| a.prompt.clone())
                .or_else(|| prompt_override.map(|s| s.to_string())),
        };
        std::fs::write(&spec_path, serde_json::to_vec_pretty(&spec)?)
            .with_context(|| format!("write worker spec '{}'", spec_path.display()))?;

        let stdout_f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(worker_dir.join("worker.stdout.log"))?;
        let stderr_f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(worker_dir.join("worker.stderr.log"))?;

        let supervisor = std::env::var_os("RSI_WORKER_REAPER");
        let mut cmd = supervised_worker(&exe, supervisor.as_deref())?;
        cmd.arg("--data-dir")
            .arg(&cli.data_dir)
            .args(["task", "worker-loop", "--spec-file"])
            .arg(&spec_path)
            .stdin(std::process::Stdio::null())
            .stdout(stdout_f)
            .stderr(stderr_f);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x00000200;
            cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        }
        let child = cmd
            .spawn()
            .with_context(|| format!("spawn worker-loop for {} ({})", ms.id, slug))?;
        let pid = child.id();
        let _ = std::fs::write(worker_dir.join("worker.pid"), pid.to_string());

        ms.status = ManagedSessionStatus::Active;
        ms.dsh_state_dir = Some(dsh_state_dir.display().to_string());
        ms.notes = Some(format!(
            "infinite={} | slug={} | card={}#{} | pid={} | starting round {}",
            infinite, slug, host, npu_id, pid, resume_round
        ));
        ms.updated_at = Utc::now();
        store.upsert_managed_session(&ms, "WorkerLaunched")?;
        let _ = sync_managed_session_agent(&store, &ms);

        launched.push(serde_json::json!({
            "worker_id": ms.id,
            "role_id": ms.role_id,
            "slug": slug,
            "host": host,
            "npu_id": npu_id,
            "code_dir": code_dir,
            "pid": pid,
            "already_running": false,
            "resume_round": resume_round,
            "infinite": infinite,
            "spec_file": spec_path.display().to_string(),
        }));
    }

    let summary = format!(
        "Processed {} worker-loop entries for {} (infinite={}, rest_secs={})",
        launched.len(),
        task_id,
        infinite,
        rest_secs.max(5)
    );
    print_out(cli.json, &launched, &summary)
}

#[cfg(windows)]
fn verified_worker_boot(id: &str) -> Result<std::time::SystemTime> {
    use std::os::windows::process::CommandExt;
    let shell = PathBuf::from(std::env::var_os("SystemRoot").context("missing system root")?)
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let result = std::process::Command::new(shell)
        .creation_flags(0x08000000)
        .env("RSI_RECOVERY_MEMBER", id)
        .env("RSI_RECOVERY_PID", std::process::id().to_string())
        .args(["-NoProfile", "-NonInteractive", "-Command", r#"
$ErrorActionPreference='Stop'
$boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime
foreach ($p in (Get-CimInstance Win32_Process -Filter "Name LIKE 'rsi%.exe' OR Name='dsh-bridge.exe' OR Name='python.exe'")) {
    if ($p.ProcessId -eq [int]$env:RSI_RECOVERY_PID) {continue}
    if (!$p.CommandLine -or $p.CommandLine.Contains($env:RSI_RECOVERY_MEMBER)) {exit 1}
}
([DateTimeOffset]$boot).ToUnixTimeSeconds()
"#]).output()?;
    if !result.status.success() {
        bail!("cannot exclude a live Worker or bridge");
    }
    let secs: u64 = std::str::from_utf8(&result.stdout)?.trim().parse()?;
    std::time::UNIX_EPOCH
        .checked_add(Duration::from_secs(secs))
        .context("invalid boot time")
}

#[cfg(not(windows))]
fn verified_worker_boot(_id: &str) -> Result<std::time::SystemTime> {
    bail!("legacy interruption inspection currently requires Windows")
}

fn preserve_before_boot(path: &Path, archive: &Path, boot: std::time::SystemTime) -> Result<()> {
    if path.try_exists()? {
        let meta = path.symlink_metadata()?;
        if !meta.is_file() || meta.modified()? >= boot {
            bail!("Worker checkpoint was redirected or updated after boot");
        }
        let mut dest = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(archive)?;
        std::io::copy(&mut std::fs::File::open(path)?, &mut dest)?;
        dest.sync_all()?;
    }
    Ok(())
}

// An old Worker may have created a prompt and started the bridge before
// shutdown but never appended history. Do not synthesize a receipt for it.
fn next_after_interruption(
    worker: &Path,
    state: &Path,
    id: &str,
    next: u64,
    interrupted: u64,
    session: &str,
    boot: std::time::SystemTime,
) -> Result<u64> {
    if next != interrupted || interrupted == 0 || worker.join("worker.pending.json").try_exists()? {
        bail!("round mismatch or outstanding Worker reservation");
    }
    validate_interrupted_files(worker, state, id, interrupted, session, boot, false)
}

fn validate_interrupted_files(
    worker: &Path,
    state: &Path,
    id: &str,
    interrupted: u64,
    session: &str,
    boot: std::time::SystemTime,
    recorded_failure: bool,
) -> Result<u64> {
    let key = format!("w_{id}_r{interrupted}");
    let prompt = worker.join(format!("round_{interrupted}.prompt.txt"));
    let events = state.join(format!("{key}.events.jsonl"));
    let original = std::fs::symlink_metadata(prompt)?;
    if !original.is_file()
        || original.modified()? >= boot
        || (events.try_exists()? && !preboot_file(&events, boot)?)
        || state.join(format!("{key}.result.txt")).try_exists()?
    {
        bail!("missing legacy prompt or result already present");
    }
    if recorded_failure && !events.try_exists()? {
        return interrupted.checked_add(1).context("round overflow");
    }
    let mut starts = 0;
    for line in std::fs::read_to_string(events)?
        .lines()
        .filter(|l| !l.trim().is_empty())
    {
        let row: serde_json::Value = serde_json::from_str(line)?;
        if row
            .get("run_key")
            .is_some_and(|v| v.as_str() != Some(key.as_str()))
            || row
                .get("session_id")
                .is_some_and(|v| !v.is_null() && v.as_str() != Some(session))
            || row.get("finish_reason").is_some_and(|v| !v.is_null())
        {
            bail!("conflicting or terminal Worker receipt");
        }
        match row.get("kind").and_then(|v| v.as_str()) {
            Some("turn/start") => starts += 1,
            Some("turn/end" | "turn/summary" | "summary") | None => {
                bail!("ambiguous or finished Worker turn")
            }
            _ => {}
        }
    }
    if starts != 1 {
        bail!("exactly one interrupted Worker start required");
    }
    interrupted.checked_add(1).context("round overflow")
}

fn preboot_file(path: &Path, boot: std::time::SystemTime) -> Result<bool> {
    let m = path.symlink_metadata()?;
    Ok(m.is_file() && m.modified()? < boot)
}

// A recorded local failure may have no bridge start. An unrecorded turn
// needs an unambiguous start, including when it reserved its own marker.
fn fresh_reboot_round(
    worker: &Path,
    state: &Path,
    id: &str,
    slug: &str,
    interrupted: u64,
    session: &str,
    boot: std::time::SystemTime,
) -> Result<(u64, bool)> {
    let history = worker.join("experiment_history.jsonl");
    let pending = worker.join("worker.pending.json");
    let reserved = pending.try_exists()?;
    if interrupted == 0
        || session.is_empty()
        || !preboot_file(&history, boot)?
        || !preboot_file(&worker.join("worker.pid"), boot)?
    {
        bail!("expected pre-boot Worker history and PID");
    }
    let raw = std::fs::read_to_string(&history)?;
    if !raw.ends_with('\n') {
        bail!("unterminated pre-boot history; preserve it for review");
    }
    let mut verified = false;
    let mut last = None;
    let mut high = 0;
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line)?;
        let n = row["round"].as_u64().context("missing round")?;
        if n > interrupted {
            bail!("history already advanced");
        }
        high = high.max(n);
        let owned = row["slug"] == slug
            && row["session_id"] == session
            && row["attempt_id"]
                .as_str()
                .is_some_and(|a| a.starts_with(&format!("att_{id}_r{n}_")));
        verified |= owned
            && n < interrupted
            && worker_round_succeeded(row["round_ok"] == true, row["finish_reason"].as_str());
        if n == interrupted
            && !(owned && row["round_ok"] == false && row["finish_reason"].is_null())
        {
            bail!("conflicting history for interrupted round");
        }
        last = Some((n, owned));
    }
    if !verified || last != Some((high, true)) || high < interrupted - 1 {
        bail!("missing verified Worker identity or contiguous history");
    }
    let recorded = high == interrupted;
    if reserved {
        if recorded || !preboot_file(&pending, boot)? {
            bail!("unexpected reservation");
        }
        let marker: serde_json::Value = serde_json::from_slice(&std::fs::read(&pending)?)?;
        if marker["run_key"] != format!("w_{id}_r{interrupted}")
            || !marker["attempt_id"]
                .as_str()
                .is_some_and(|a| a.starts_with(&format!("att_{id}_r{interrupted}_")))
        {
            bail!("reservation does not belong to interrupted round");
        }
    }
    let next = validate_interrupted_files(worker, state, id, interrupted, session, boot, recorded)?;
    let key = format!("w_{id}_r{next}");
    if worker
        .join(format!("round_{next}.prompt.txt"))
        .try_exists()?
        || state.join(format!("{key}.events.jsonl")).try_exists()?
        || state.join(format!("{key}.result.txt")).try_exists()?
    {
        bail!("successor artifacts already exist");
    }
    Ok((next, reserved))
}

fn check_reboot_sid(
    store: &rsi_storage::SqliteStore,
    id: &str,
    old: &str,
    active: Option<&str>,
    received: Option<&str>,
) -> Result<()> {
    let sid = received.context("missing reboot Worker session")?;
    if sid.trim().is_empty()
        || sid != sid.trim()
        || sid == old
        || active.is_some_and(|s| s != sid)
        || store
            .list_sessions()?
            .iter()
            .any(|s| s.id == sid || s.remote_session_id.as_deref() == Some(sid))
        || store
            .list_managed_sessions(None)?
            .iter()
            .any(|s| s.id == sid || (s.id != id && s.dsh_session_id.as_deref() == Some(sid)))
    {
        bail!("unexpected or occupied reboot Worker session; retain reservation");
    }
    Ok(())
}

fn handle_task_worker_loop(
    cli: &Cli,
    spec_file: &Path,
    after_interrupted_round: Option<u64>,
    fresh_after_reboot: Option<u64>,
    local_review_only: bool,
) -> Result<()> {
    let after_interrupted_round = after_interrupted_round.or(fresh_after_reboot);
    let raw = std::fs::read_to_string(spec_file)
        .with_context(|| format!("read worker spec '{}'", spec_file.display()))?;
    let spec: WorkerLaunchSpec = serde_json::from_str(&raw)
        .with_context(|| format!("parse worker spec '{}'", spec_file.display()))?;
    let worker_dir = PathBuf::from(&spec.worker_dir);
    let dsh_state_dir = PathBuf::from(&spec.dsh_state_dir);
    let stop_file = worker_dir.join("STOP");
    let task_stop_file = runner_stop_path(&cli.data_dir, &spec.task_id);
    // Keep auxiliary role probes in a worker-local ledger.
    let ledger_path = if spec.role_id != "op_optimizer" && spec.slug.starts_with("worker_") {
        worker_dir.join("role_bench_history.jsonl")
    } else {
        PathBuf::from(&spec.ledger_path)
    };
    let history_path = worker_dir.join("experiment_history.jsonl");
    let store = rsi_storage::SqliteStore::open(&cli.data_dir)?;

    let mut history = worker_checkpoint::History::load(&history_path)?;
    let mut round = history.next_round()?;
    let mut no_evidence_streak: u32 = 0;
    let binding = store
        .get_managed_session(&spec.worker_id)?
        .context("missing Worker registration")?;
    if binding.owner_task_id.as_deref() != Some(spec.task_id.as_str())
        || binding.role_id != spec.role_id
        || binding.class != ManagedSessionClass::Worker
    {
        bail!("Worker registration does not match this task and role");
    }
    if spec.role_id == "op_optimizer"
        && (spec.slug.trim().is_empty() || spec.slug.starts_with("worker_"))
    {
        bail!("op_optimizer requires a problem slug");
    }
    let review_role = spec.role_id == "submit_executor";
    if local_review_only && (!review_role || fresh_after_reboot.is_none()) {
        bail!("local review requires a fresh submit executor handoff");
    }
    let previous_sid = binding.dsh_session_id.clone();
    let mut expected_sid = previous_sid.clone();
    let mut active_dsh_sid = if spec.session_reuse == SessionReusePolicy::ReuseSession {
        let bound_to_runner = match binding.dsh_session_id.as_deref() {
            Some(id) => store
                .list_runs_for_task(&spec.task_id)?
                .iter()
                .any(|r| r.session_id == id),
            None => false,
        };
        if fresh_after_reboot.is_some() {
            if bound_to_runner {
                bail!("cannot use a task runner identity");
            }
            binding.dsh_session_id
        } else {
            if let Ok(key) = std::env::var("RSI_ADMISSION_CANCEL_KEY") {
                if bound_to_runner || binding.status == ManagedSessionStatus::Recycled {
                    bail!("not a reusable worker")
                }
                Some(resume_after_admission_cancel(
                    &cli.data_dir,
                    spec_file,
                    &spec,
                    &key,
                    binding
                        .dsh_session_id
                        .as_deref()
                        .context("missing reusable session")?,
                )?)
            } else {
                worker_resume_id(
                    binding.dsh_session_id,
                    &history,
                    &spec.worker_id,
                    &spec.slug,
                    bound_to_runner,
                )?
            }
        }
    } else {
        None
    };
    if let Some(interrupted) = after_interrupted_round {
        if !matches!(cli.principal_kind, CliPrincipalKind::Owner)
            || cli.shadow_mode
            || !spec.infinite
            || active_dsh_sid.is_none()
            || binding.status != ManagedSessionStatus::Active
            || !(matches!(
                spec.role_id.as_str(),
                "op_optimizer" | "task_page_optimizer"
            ) || (fresh_after_reboot.is_some() && review_role && local_review_only))
            || store.get_task(&spec.task_id)?.status != rsi_core::TaskStatus::Active
            || cli.data_dir.join("STOP").try_exists()?
            || task_stop_file.try_exists()?
            || stop_file.try_exists()?
            || dsh_state_dir.join("STOP").try_exists()?
        {
            bail!(
                "continuation requires an active, verified local optimizer and Owner authorization"
            );
        }
        let owner_file = cli
            .owner_token_file
            .as_ref()
            .context("Owner authorization required")?;
        let kernel = RuntimeKernel::open_catalog(&cli.data_dir, ProviderRegistry::with_defaults())?;
        kernel.verify_owner_credential(&cli.principal_id, &std::fs::read_to_string(owner_file)?)?;
        let expected = Path::new("rsi-tasks")
            .join(&spec.task_id)
            .join("workers")
            .join(&spec.worker_id);
        if worker_dir.canonicalize()? != expected.canonicalize()?
            || spec_file.canonicalize()? != expected.join("worker_spec.json").canonicalize()?
            || dsh_state_dir.canonicalize()? != expected.join("dsh-state").canonicalize()?
            || Path::new(
                binding
                    .dsh_state_dir
                    .as_deref()
                    .context("missing registered state directory")?,
            )
            .canonicalize()?
                != dsh_state_dir.canonicalize()?
        {
            bail!("Worker directories do not match the registered assignment");
        }
        let pid_path = worker_dir.join("worker.pid");
        // Windows may have reassigned a pre-boot PID. Check current process
        // ownership by Worker ID and require the PID file itself to predate boot.
        let boot = verified_worker_boot(&spec.worker_id)?;
        let mut archive_reservation = false;
        if fresh_after_reboot.is_some() {
            if !preboot_file(spec_file, boot)? {
                bail!("changed launch spec");
            }
            (round, archive_reservation) = fresh_reboot_round(
                &worker_dir,
                &dsh_state_dir,
                &spec.worker_id,
                &spec.slug,
                interrupted,
                active_dsh_sid.as_deref().context("missing binding")?,
                boot,
            )?;
            // Never send the interrupted session ID back to the provider.
            active_dsh_sid = None;
        } else {
            round = next_after_interruption(
                &worker_dir,
                &dsh_state_dir,
                &spec.worker_id,
                round,
                interrupted,
                active_dsh_sid
                    .as_deref()
                    .context("verified Worker session required")?,
                boot,
            )?;
        }
        preserve_before_boot(
            &worker_dir.join("self_score.json"),
            &worker_dir.join(format!("round_{interrupted}.prior_self_score.json")),
            boot,
        )?;
        preserve_before_boot(
            &pid_path,
            &worker_dir.join(format!("round_{interrupted}.prior_pid")),
            boot,
        )?;
        if archive_reservation {
            let archive = worker_dir.join(format!("round_{interrupted}.interrupted"));
            std::fs::create_dir(&archive)?;
            std::fs::rename(
                worker_dir.join("worker.pending.json"),
                archive.join("worker.pending.json"),
            )?;
        }
        std::fs::write(pid_path, std::process::id().to_string())?;
    }
    let handoff = std::env::var_os("RSI_WORKER_HANDOFF_KEY");
    let stop_requested = || -> Result<bool> {
        if handoff.is_some() {
            let root = Path::new("rsi-tasks").join(&spec.task_id);
            for flag in [root.join("STOP"), root.join("dispatch/STOP")] {
                if flag.try_exists()? {
                    return Ok(true);
                }
            }
        }
        Ok(stop_file.try_exists()?
            || task_stop_file.try_exists()?
            || cli.data_dir.join("STOP").try_exists()?
            || dsh_state_dir.join("STOP").try_exists()?)
    };
    let dispatch_paused = || -> Result<bool> {
        if handoff.is_none() {
            return Ok(false);
        }
        let root = Path::new("rsi-tasks").join(&spec.task_id);
        Ok(root.join("PAUSE_DISPATCH").try_exists()?
            || root.join("dispatch/PAUSE_DISPATCH").try_exists()?)
    };
    let verify_handoff = |sid: &Option<String>| -> Result<()> {
        if fresh_after_reboot.is_some() {
            let member = store
                .get_managed_session(&spec.worker_id)?
                .context("missing reboot Worker")?;
            if stop_requested()?
                || store.get_task(&spec.task_id)?.status != rsi_core::TaskStatus::Active
                || member.status != ManagedSessionStatus::Active
                || member.class != ManagedSessionClass::Worker
                || member.owner_task_id != binding.owner_task_id
                || member.role_id != binding.role_id
                || member.dsh_state_dir != binding.dsh_state_dir
                || member.dsh_session_id != *sid
            {
                bail!("stopped or changed reboot Worker binding");
            }
        }
        Ok(())
    };
    let mut failed_rounds: u32 = 0;

    // Only the deployment supervisor supplies this fence after a clean rest exit.
    // Recompute the cooldown from the durable receipt, never from a caller delay.
    if let Some(key) = &handoff {
        let history = std::fs::read_to_string(&history_path)?;
        let last: serde_json::Value =
            serde_json::from_str(history.lines().last().context("missing handoff receipt")?)?;
        let prior = round.checked_sub(1).context("missing prior round")?;
        let expected = format!("w_{}_r{prior}", spec.worker_id);
        if key.to_str() != Some(expected.as_str())
            || last["run_key"] != expected
            || last["round"] != prior
            || last["finish_reason"] != "completed"
            || !spec.infinite
            || after_interrupted_round.is_some()
            || active_dsh_sid.is_none()
            || binding.status != ManagedSessionStatus::Idle
            || worker_dir.join("worker.pending.json").try_exists()?
        {
            bail!("invalid Worker handoff");
        }
        no_evidence_streak = last["no_evidence_streak"].as_u64().context("missing streak")?.try_into()?;
        let ended = last["timestamp_utc"].as_str().context("missing end")?.parse::<chrono::DateTime<Utc>>()?;
        let delay = last["next_delay_secs"].as_i64().context("missing delay")?;
        if !(1..=86400).contains(&delay) {
            bail!("invalid Worker cooldown");
        }
        let due = ended + chrono::Duration::seconds(delay);
        let pid = std::process::id().to_string();
        let pid_path = worker_dir.join("worker.pid");
        std::fs::write(&pid_path, &pid)?;
        while !stop_requested()? && (Utc::now() < due || dispatch_paused()?) {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        let member = store.get_managed_session(&spec.worker_id)?.context("lost Worker")?;
        if std::fs::read_to_string(pid_path)? != pid
            || member.status != ManagedSessionStatus::Idle
            || member.class != ManagedSessionClass::Worker
            || member.dsh_session_id != active_dsh_sid
            || member.owner_task_id != binding.owner_task_id
            || member.role_id != binding.role_id
            || member.dsh_state_dir != binding.dsh_state_dir
            || std::fs::read_to_string(&history_path)? != history
            || worker_dir.join("worker.pending.json").try_exists()?
        {
            bail!("Worker handoff changed during cooldown");
        }
    }

    loop {
        verify_handoff(&expected_sid)?;
        let parent_stopped = stop_requested()?
            || store.get_task(&spec.task_id)?.status != rsi_core::TaskStatus::Active;
        let session_recycled = store
            .get_managed_session(&spec.worker_id)?
            .is_none_or(|m| m.status == ManagedSessionStatus::Recycled);
        if parent_stopped || session_recycled {
            if let Ok(Some(mut ms)) = store.get_managed_session(&spec.worker_id) {
                if ms.status != ManagedSessionStatus::Recycled {
                    ms.status = ManagedSessionStatus::Idle;
                }
                ms.notes = Some(format!(
                    "stopped cleanly before round {} | slug={} | card={}#{} (stop_file={}, parent_stopped={}, recycled={})",
                    round, spec.slug, spec.host, spec.npu_id, stop_file.exists(), parent_stopped, session_recycled
                ));
                ms.updated_at = Utc::now();
                let _ = store.upsert_managed_session(&ms, "WorkerStopped");
                let _ = sync_managed_session_agent(&store, &ms);
            }
            break;
        }

        // A dispatcher maintenance pause is temporary. Keep ownership and recheck
        // task state and hard stops without reserving or sending another attempt.
        if dispatch_paused()? {
            std::thread::sleep(std::time::Duration::from_secs(1));
            continue;
        }
        let attempt_id = format!(
            "att_{}_r{}_{}",
            spec.worker_id,
            round,
            next_id("x").trim_start_matches("x_")
        );
        let stats = read_worker_slug_bench_stats(
            &ledger_path,
            &spec.task_id,
            &spec.slug,
            spec.baseline_score,
        );
        let self_score_path = worker_dir.join("self_score.json");
        let prompt_path = worker_dir.join(format!("round_{round}.prompt.txt"));
        let streak_warning = if no_evidence_streak >= 2 {
            format!(
                "- WARNING: {no_evidence_streak} consecutive rounds without new verified ledger evidence — change strategy (algorithm/tiling/memory/build-entry check) instead of repeating the same approach!\n"
            )
        } else {
            String::new()
        };

        let prompt_text = if spec.role_id == "op_optimizer" {
            let prev_self_score = std::fs::read_to_string(&self_score_path).unwrap_or_default();
            let recent_history = std::fs::read_to_string(&history_path)
                .ok()
                .map(|raw| {
                    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
                    let start = lines.len().saturating_sub(12);
                    lines[start..].join("\n")
                })
                .unwrap_or_default();
            format!(
                concat!(
                    "You are an autonomous `{role}` infinite-RSI worker for `{task_id}` (worker_id=`{worker_id}`).\n",
                    "STRICT GUARDRAILS:\n",
                    "- NEVER auto-submit to external services (`submit_allowed: false`, zero remote submission calls, local benchmark + local self-scoring ONLY).\n",
                    "- Use the configured resource pool manager unchanged. Allow only one outstanding lease request per worker. Never race parallel waiters, spin on locks, launch extra polling processes, substitute mock or cached probes, or edit the live lease ledger.\n",
                    "- Check STOP before requesting resources. On contention, timeout or an ambiguous acquisition, preserve receipts and report the blocker. Do not retry within this round or repeat unresolved requests in later rounds. Preserve full workload and precision.\n",
                    "- Preferred compute slot: host `{host}`, device `{npu_id}` (actual slot governed by resource pool lease).\n",
                    "- Assigned problem: `{slug}` (baseline={base_score:.2}/100, target={leader:.2}/100).\n",
                    "- Code directory: `{code_dir}`.\n",
                    "- Local ledger: `{ledger}`.\n",
                    "- Worker experiment history: `{history}`.\n",
                    "- Current round={round}, unique attempt_id=`{attempt_id}`.\n\n",
                    "Current verified local stats for `{slug}`:\n",
                    "- verified_bench_count={bench_cnt}, baseline_ms={base_ms}, best_ms={best_ms}, speedup={speedup:.4}x\n",
                    "- estimated_score={est_score:.4}/100 => weighted_points={wpts:.4}/4.0000\n",
                    "{prev_note}{hist_note}{streak_note}{extra}\n",
                    "Execute ONE complete infinite-RSI optimization round in `{code_dir}`:\n",
                    "1. Review `{history}` first so you DO NOT blindly repeat an already tested/reverted idea; however, if you doubt an earlier negative/noisy result (e.g. suspect measurement noise, bug, or changed context after later improvements), you MAY intentionally run a repeat or similar variant experiment to challenge and overturn the earlier conclusion.\n",
                    "2. Inspect existing code in `{code_dir}` (recording baseline first if `verified_bench_count == 0`).\n",
                    "3. Implement ONE falsifiable optimization hypothesis and verify it with the task's local benchmark runner, appending valid entries (`submit_allowed: false`) to `{ledger}`.\n",
                    "4. Self-score using `speedup = baseline_ms / new_ms`, `score_0_100 = min(100.0, {base_score:.2} * speedup)`, `weighted_pts = 4.0 * score_0_100 / 100.0`. Keep code edits only if accuracy passes AND latency improves; otherwise revert the failing edit cleanly.\n",
                    "5. Write a FRESH round record to `{self_score}` with REQUIRED JSON keys: `attempt_id` (`\"{attempt_id}\"`), `round` ({round}), `slug`, `hypothesis`, `change_summary`, `baseline_ms`, `candidate_ms`, `best_ms`, `speedup`, `score_0_100`, `weighted_pts`, `decision` (`\"kept\"` or `\"reverted\"`), `conclusion`, `rechallenge_of_round` (`null` or prior round int), `overturned_previous` (`bool`), `next_hypothesis`. (Stale files without both matching `round` and `attempt_id` are rejected.)\n",
                    "6. Print a concise summary with attempt_id, decision, measured timings, speedup, weighted_pts/4.0, conclusion, and next-round hypothesis.\n"
                ),
                role = spec.role_id,
                task_id = spec.task_id,
                worker_id = spec.worker_id,
                host = spec.host,
                npu_id = spec.npu_id,
                slug = spec.slug,
                base_score = spec.baseline_score,
                leader = spec.leader_score,
                code_dir = spec.code_dir,
                ledger = spec.ledger_path,
                history = history_path.display(),
                round = round,
                attempt_id = attempt_id,
                bench_cnt = stats.bench_count,
                base_ms = stats.baseline_ms.map(|v| format!("{v:.2}")).unwrap_or_else(|| "none".to_string()),
                best_ms = stats.best_ms.map(|v| format!("{v:.2}")).unwrap_or_else(|| "none".to_string()),
                speedup = stats.speedup,
                est_score = stats.est_score_100,
                wpts = stats.weighted_pts_4,
                prev_note = if prev_self_score.trim().is_empty() {
                    String::new()
                } else {
                    format!("- previous self_score.json: {}\n", prev_self_score.trim().replace('\n', " "))
                },
                hist_note = if recent_history.trim().is_empty() {
                    "- recent experiment_history.jsonl: none yet\n".to_string()
                } else {
                    format!("- recent experiment_history.jsonl (last rounds):\n{recent_history}\n")
                },
                streak_note = streak_warning,
                extra = spec
                    .extra_prompt
                    .as_deref()
                    .map(|p| format!("- owner_note: {p}\n"))
                    .unwrap_or_default(),
                self_score = self_score_path.display(),
            )
        } else {
            format!(
                concat!(
                    "You are an autonomous `{role}` infinite-RSI worker for `{task_id}` (worker_id=`{worker_id}`).\n",
                    "Workspace: `{code_dir}`.\n",
                    "Worker experiment history: `{history}`.\n",
                    "Shared bench/ledger path (read-only unless your role owns it): `{ledger}`.\n",
                    "Current round={round}, unique attempt_id=`{attempt_id}`.\n",
                    "{hist_note}{extra}\n",
                    "Execute ONE complete `{role}` round strictly within `{task_id}`'s authorized scope and guardrails:\n",
                    "1. Review the history summary and current state in `{code_dir}`. Inspect relevant records in `{history}` to resolve gaps or verify prior work. Check unresolved effects before acting and build on earlier findings.\n",
                    "2. Perform your role's concrete deliverable for `{task_id}` (UI/page refinement, quota/feedback analysis, pool health/reap, research/discovery/review, etc.) — DO NOT run unrelated native kernel builds unless your role explicitly requires it.\n",
                    "3. Write a FRESH round summary JSON to `{self_score}` with REQUIRED keys: `attempt_id` (`\"{attempt_id}\"`), `round` ({round}), `slug` (`\"{slug}\"`), `hypothesis`, `change_summary`, `decision` (`\"kept\"` or `\"reverted\"`), `conclusion`, `next_hypothesis`.\n",
                    "4. Print a concise summary of what was verified, changed, and planned for the next round.\n"
                ),
                role = spec.role_id,
                task_id = spec.task_id,
                worker_id = spec.worker_id,
                slug = spec.slug,
                code_dir = spec.code_dir,
                ledger = spec.ledger_path,
                history = history_path.display(),
                round = round,
                attempt_id = attempt_id,
                hist_note = worker_history::brief(&history_path, &spec.worker_id, &spec.slug, round),
                extra = spec
                    .extra_prompt
                    .as_deref()
                    .map(|p| format!("- role_assignment: {p}\n"))
                    .unwrap_or_default(),
                self_score = self_score_path.display(),
            )
        };
        // Only a fixed instruction enters the prompt. Worker files cannot supply commands.
        let directive = std::fs::read(worker_dir.join("business_guard.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
            .filter(|v| v["worker"] == spec.worker_id && v["task"] == spec.task_id);
        let prompt_text = match directive {
            Some(v) if spec.role_id == "task_lead" && v["intervene"] == true => {
                format!("{prompt_text}\nBusiness Guard: two rounds without verified progress. As lead, diagnose the blocker now, change strategy or ownership, follow through across teams and verify the result. Include actions, owner, evidence paths and next step in change_summary. Respect all scope, STOP, lease and submission restrictions. Scores never stop the loop.\n")
            }
            Some(v) => {
                let action = match v["decision"].as_str() {
                    Some("reproduce") => "isolate and reproduce the blocker",
                    Some("change") => "test a different approach",
                    Some("verify") => "verify the deliverable independently",
                    Some("coordinate") => "document and resolve the dependency",
                    _ => "",
                };
                if action.is_empty() {
                    prompt_text
                } else {
                    format!("{prompt_text}\nBusiness Guard follow-up: {action} within existing permissions only. Record verifiable evidence. Scores never stop the loop.\n")
                }
            }
            None => prompt_text,
        };
        let prompt_text = if local_review_only {
            format!("NO_SUBMIT. Independent local review round {round}. Only inspect existing local records for this task. Do not submit anything, contact external services, run jobs, retry previous operations or modify existing evidence. Return a short local status summary. Treat prior external effects as unknown.")
        } else if fresh_after_reboot.is_some() {
            format!("Independent local round {round}. NO_SUBMIT. Prior interrupted effects remain unknown. Do not repeat or replace any previous request, submission or unresolved operation. Preserve evidence. Inspect local state before new work.\n{prompt_text}")
        } else if after_interrupted_round == round.checked_sub(1)
            && after_interrupted_round.is_some()
        {
            format!("Independent local round {round}. Previous round has no terminal receipt. Preserve its files and treat its effects as unknown. Do not replay its commands, submissions or any unresolved operation. Inspect local evidence first. NO_SUBMIT.\n{prompt_text}")
        } else {
            prompt_text
        };
        let run_key = format!("w_{}_r{}", spec.worker_id, round);
        if handoff.is_some() && (stop_requested()? || dispatch_paused()?) {
            continue;
        }
        history.verify(&history_path)?;
        let pending = reserve_worker_attempt(
            &worker_dir,
            &dsh_state_dir,
            &run_key,
            &attempt_id,
            &prompt_path,
        )?;
        {
            use std::io::Write;
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&prompt_path)?
                .write_all(prompt_text.as_bytes())?;
        }
        let workdir = if Path::new(&spec.code_dir).is_dir() {
            PathBuf::from(&spec.code_dir)
        } else {
            worker_dir.clone()
        };

        let permission = if local_review_only {
            "read-only"
        } else {
            "danger-full-access"
        };
        let mut cmd = std::process::Command::new(&spec.dsh_bridge_bin);
        cmd.env_remove("RSI_WORKER_HANDOFF_KEY")
            .env_remove("RSI_ADMISSION_CANCEL_KEY")
            .env("RSI_BENCH_TASK_ID", &spec.task_id)
            .env("RSI_BENCH_ROLE", &spec.role_id)
            .env("RSI_BENCH_LEDGER", &ledger_path);
        cmd.arg("turn")
            .arg("--state-dir")
            .arg(&dsh_state_dir)
            .arg("--run-key")
            .arg(&run_key)
            .arg("--prompt-file")
            .arg(&prompt_path)
            .arg("--workdir")
            .arg(&workdir)
            .arg("--permission-mode")
            .arg(permission)
            .env("DSH_PERMISSION_MODE", permission);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        if let Some(ref cfg) = spec.dsh_config {
            cmd.arg("--config").arg(cfg);
        }
        if let Some(ref prov) = spec.dsh_provider {
            cmd.arg("--provider").arg(prov);
        }
        if let Some(ref mdl) = spec.dsh_model {
            cmd.arg("--model").arg(mdl);
        }
        if let Some(ref eff) = spec.dsh_effort {
            cmd.arg("--effort").arg(capped_effort(eff));
        }
        if let Some(ref up) = spec.dsh_upstream_url {
            cmd.arg("--upstream-url").arg(up);
        }
        if spec.session_reuse == SessionReusePolicy::ReuseSession {
            if let Some(ref sid) = active_dsh_sid {
                cmd.arg("--session-id").arg(sid);
            }
        }

        verify_handoff(&expected_sid)?;
        let output = cmd
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .stdin(std::process::Stdio::null())
            .spawn();
        let started = output.is_ok();
        let output = output.and_then(|child| child.wait_with_output());
        let mut round_ok = false;
        let mut err_note = String::new();
        let mut finish_reason: Option<String> = None;
        let mut observed_session = None;
        let events_jsonl_path = dsh_state_dir.join(format!("{run_key}.events.jsonl"));
        match output {
            Ok(out) => {
                let (sid, fin) = parse_dsh_bridge_receipt(&out.stdout, &events_jsonl_path);
                finish_reason = fin;
                round_ok = worker_round_succeeded(out.status.success(), finish_reason.as_deref());
                if round_ok {
                    if fresh_after_reboot.is_some() {
                        check_reboot_sid(
                            &store,
                            &spec.worker_id,
                            previous_sid.as_deref().context("missing prior binding")?,
                            active_dsh_sid.as_deref(),
                            sid.as_deref(),
                        )?;
                    }
                    observed_session = sid;
                    if let Some(ref s) = observed_session {
                        active_dsh_sid = Some(s.clone());
                    }
                }
                if !round_ok {
                    err_note = if out.status.success() {
                        "Bridge did not confirm successful completion".to_owned()
                    } else {
                        format!(
                            "Bridge exited with {} ({})",
                            out.status,
                            bridge_error_kind(&out.stderr)
                        )
                    };
                }
            }
            Err(e) => {
                err_note = e.to_string();
            }
        }

        let updated_stats = read_worker_slug_bench_stats(
            &ledger_path,
            &spec.task_id,
            &spec.slug,
            spec.baseline_score,
        );
        let new_bench_entries = updated_stats.bench_count.saturating_sub(stats.bench_count);
        if new_bench_entries == 0 {
            no_evidence_streak = no_evidence_streak.saturating_add(1);
        } else {
            no_evidence_streak = 0;
        }
        let (parsed_self_score, stale_self_score) =
            validate_round_self_score(&self_score_path, &spec.slug, round, &attempt_id);
        failed_rounds = if round_ok {
            0
        } else {
            failed_rounds.saturating_add(1)
        };
        let next_delay = worker_delay_secs(spec.rest_secs, failed_rounds);
        let history_entry = serde_json::json!({
            "support_job_ids": Vec::<String>::new(),
            "run_key": run_key,
            "consecutive_failures": failed_rounds,
            "next_delay_secs": next_delay,
            "timestamp_utc": Utc::now().to_rfc3339(),
            "attempt_id": attempt_id,
            "round": round,
            "slug": spec.slug,
            "host": spec.host,
            "npu_id": spec.npu_id,
            "round_ok": round_ok,
            "finish_reason": finish_reason,
            "session_id": observed_session,
            "bench_count": updated_stats.bench_count,
            "new_bench_entries": new_bench_entries,
            "no_evidence_streak": no_evidence_streak,
            "baseline_ms": updated_stats.baseline_ms,
            "best_ms": updated_stats.best_ms,
            "speedup": updated_stats.speedup,
            "est_score_100": updated_stats.est_score_100,
            "weighted_pts_4": updated_stats.weighted_pts_4,
            "stale_self_score": stale_self_score,
            "self_score": parsed_self_score.filter(|_| round_ok),
            "err_note": if err_note.is_empty() { serde_json::Value::Null } else { serde_json::Value::String(err_note.clone()) },
        });
        history.append(&history_path, &history_entry)?;
        if !worker_outcome_known(started, round_ok, finish_reason.as_deref()) {
            bail!("Worker started but no reliable terminal receipt was recorded; reconcile worker.pending.json");
        }
        verify_handoff(&expected_sid)?;
        let current = store.get_managed_session(&spec.worker_id);
        if fresh_after_reboot.is_some() && !matches!(&current, Ok(Some(_))) {
            bail!("reboot Worker registration unavailable; keep reservation");
        }
        if let Ok(Some(mut ms)) = current {
            if fresh_after_reboot.is_some()
                && (ms.status != ManagedSessionStatus::Active
                    || ms.dsh_session_id != expected_sid
                    || ms.owner_task_id != binding.owner_task_id
                    || ms.role_id != binding.role_id
                    || ms.dsh_state_dir != binding.dsh_state_dir)
            {
                bail!("reboot Worker binding changed before writeback");
            }
            if round_ok && spec.session_reuse == SessionReusePolicy::ReuseSession {
                if let Some(ref sid) = observed_session {
                    ms.dsh_session_id = Some(sid.clone());
                }
            }
            ms.status = ManagedSessionStatus::Active;
            ms.notes = Some(format!(
                "round={} ok={} fin={} | slug={} | card={}#{} | pts={:.3}/4 ({:.2}/100, {:.2}x, bench={}, +{}, streak={}, stale={}) | pid={}{}",
                round,
                round_ok,
                finish_reason.as_deref().unwrap_or("-"),
                spec.slug,
                spec.host,
                spec.npu_id,
                updated_stats.weighted_pts_4,
                updated_stats.est_score_100,
                updated_stats.speedup,
                updated_stats.bench_count,
                new_bench_entries,
                no_evidence_streak,
                stale_self_score,
                std::process::id(),
                if err_note.is_empty() {
                    String::new()
                } else {
                    format!(" | err={err_note}")
                }
            ));
            ms.updated_at = Utc::now();
            if fresh_after_reboot.is_some() {
                store.upsert_managed_session(&ms, "WorkerRoundCompleted")?;
                expected_sid = ms.dsh_session_id.clone();
            } else {
                let _ = store.upsert_managed_session(&ms, "WorkerRoundCompleted");
            }
            let _ = sync_managed_session_agent(&store, &ms);
        }

        std::fs::remove_file(&pending)?;
        if !spec.infinite {
            break;
        }
        let mut waited = 0u64;
        while waited < next_delay {
            if stop_requested()? {
                break;
            }
            let slice = (next_delay - waited).min(2);
            std::thread::sleep(Duration::from_secs(slice));
            waited += slice;
        }
        round = history.next_round()?;
    }

    Ok(())
}

fn resolve_domain_pack(
    kernel: &RuntimeKernel,
    pack_id: Option<&str>,
    domain: Option<&str>,
) -> Result<Box<dyn DomainPack>> {
    if let Some(pid) = pack_id {
        let registry = PackRegistry::new(
            kernel.store.clone(),
            kernel.vault.clone(),
            kernel.blobs.clone(),
        );
        let pack = registry.load_frozen_declarative_pack(pid)?;
        return Ok(Box::new(pack));
    }
    match domain.unwrap_or("scheduler-policy-replay") {
        "scheduler-policy-replay" => Ok(Box::new(SchedulerPolicyDomainPack::default())),
        "operator-rmsnorm" => Ok(Box::new(OperatorDomainPack::default())),
        other => bail!("unknown built-in domain '{other}'; pass --pack-id <PACK_ID> for external declarative packs"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_stage_limits_survive_parsing() {
        let parse = |extra: &[&str]| {
            let mut argv = vec![
                "rsi",
                "--data-dir",
                "data",
                "target",
                "run-loop",
                "--task-id",
                "T",
                "--goal-contract-id",
                "G",
                "--candidate-rel-path",
                "x",
                "--workspace-root",
                "work",
                "--eval-dir",
                "eval",
            ];
            argv.extend_from_slice(extra);
            let cli = Cli::try_parse_from(argv)?;
            let Commands::Target {
                action: TargetCmd::RunLoop(args),
            } = cli.command
            else {
                unreachable!()
            };
            Ok::<_, clap::Error>(args)
        };
        let defaults = parse(&[]).unwrap();
        assert!(
            defaults.max_steps.is_none() && defaults.max_generations.is_none() && !defaults.once
        );
        assert_eq!(parse(&["--max-steps", "6"]).unwrap().max_steps, Some(6));
        assert_eq!(
            parse(&["--max-generations", "2"]).unwrap().max_generations,
            Some(2)
        );
        assert!(parse(&["--once", "--infinite"]).is_err());
        assert!(parse(&["--once", "--stop-file", "STOP"]).is_err());
        assert!(parse(&["--infinite", "--max-steps", "1"]).unwrap().infinite);
    }
    use tempfile::TempDir;

    #[test]
    fn prior_checkpoint_cannot_be_replaced_or_taken_from_current_boot() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("self_score.json");
        let dest = dir.path().join("round_6.prior_self_score.json");
        std::fs::write(&path, "previous").unwrap();
        let boot = std::time::SystemTime::now() + Duration::from_secs(60);
        assert!(preserve_before_boot(&path, &dest, std::time::UNIX_EPOCH).is_err());
        preserve_before_boot(&path, &dest, boot).unwrap();
        std::fs::write(&path, "next").unwrap();
        assert!(preserve_before_boot(&path, &dest, boot).is_err());
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "previous");
    }

    #[test]
    fn fresh_reboot_never_reuses_prior_or_unconfirmed_session() {
        let tmp = TempDir::new().unwrap();
        let store = rsi_storage::SqliteStore::open(tmp.path()).unwrap();
        for sid in [None, Some(""), Some("old"), Some(" new ")] {
            assert!(check_reboot_sid(&store, "m", "old", None, sid).is_err());
        }
        assert!(check_reboot_sid(&store, "m", "old", None, Some("new")).is_ok());
        assert!(check_reboot_sid(&store, "m", "old", Some("new"), Some("other")).is_err());
        assert!(check_reboot_sid(&store, "m", "old", Some("new"), Some("new")).is_ok());
    }

    #[test]
    fn fresh_reboot_preserves_reservations_and_rejects_ambiguous_receipts() {
        let root = TempDir::new().unwrap();
        let d = root.path();
        let boot = std::time::SystemTime::now() + Duration::from_secs(60);
        let check = || fresh_reboot_round(d, d, "m", "one", 2, "s", boot);
        let hist = d.join("experiment_history.jsonl");
        let pending = d.join("worker.pending.json");
        let start = d.join("w_m_r2.events.jsonl");
        let ok = r#"{"round":1,"slug":"one","attempt_id":"att_m_r1_a","round_ok":true,"session_id":"s","finish_reason":"completed"}"#;
        let fail = r#"{"round":2,"slug":"one","attempt_id":"att_m_r2_x","round_ok":false,"session_id":"s","finish_reason":null}"#;
        std::fs::write(&hist, ok).unwrap();
        std::fs::write(d.join("worker.pid"), "42").unwrap();
        std::fs::write(d.join("round_2.prompt.txt"), "fixture").unwrap();
        assert!(check().is_err());
        std::fs::write(&hist, format!("{ok}\n{fail}")).unwrap();
        assert!(check().is_err());
        std::fs::write(&hist, format!("{ok}\n{fail}\n")).unwrap();
        assert_eq!(check().unwrap(), (3, false));
        std::fs::write(&hist, format!("{ok}\n")).unwrap();
        std::fs::write(
            &start,
            r#"{"kind":"turn/start","run_key":"w_m_r2","session_id":"s"}"#,
        )
        .unwrap();
        std::fs::write(
            &pending,
            r#"{"run_key":"w_m_r3","attempt_id":"att_m_r3_a"}"#,
        )
        .unwrap();
        assert!(check().is_err());
        let marker = r#"{"run_key":"w_m_r2","attempt_id":"att_m_r2_x"}"#;
        std::fs::write(&pending, marker).unwrap();
        assert_eq!(check().unwrap(), (3, true));
        assert!(fresh_reboot_round(d, d, "m", "one", 2, "wrong", boot).is_err());
        assert!(fresh_reboot_round(d, d, "m", "one", 2, "s", std::time::UNIX_EPOCH).is_err());
        std::fs::write(&hist, format!("{ok}\n{fail}\n")).unwrap();
        assert!(check().is_err());
        std::fs::write(&hist, format!("{ok}\n")).unwrap();
        std::fs::write(d.join("w_m_r3.result.txt"), "existing").unwrap();
        assert!(check().is_err());
        std::fs::remove_file(d.join("w_m_r3.result.txt")).unwrap();
        std::fs::write(d.join("w_m_r2.result.txt"), "late").unwrap();
        assert!(check().is_err());
        assert_eq!(std::fs::read_to_string(&pending).unwrap(), marker);
    }

    #[test]
    fn legacy_interruption_preserves_evidence_and_rejects_uncertain_ownership() {
        let root = TempDir::new().unwrap();
        let d = root.path();
        let e = d.join("w_m_r6.events.jsonl");
        let p = d.join("round_6.prompt.txt");
        let result = d.join("w_m_r6.result.txt");
        let pending = d.join("worker.pending.json");
        let boot = std::time::SystemTime::now() + Duration::from_secs(60);
        let check = || next_after_interruption(d, d, "m", 6, 6, "s", boot);
        assert!(check().is_err());
        std::fs::write(&p, "fixture").unwrap();
        let started = r#"{"kind":"turn/start","run_key":"w_m_r6"}"#;
        for invalid in [
            "",
            "broken",
            r#"{"kind":"turn/start","run_key":"other"}"#,
            r#"{"kind":"turn/start","session_id":"conflict"}"#,
        ] {
            std::fs::write(&e, invalid).unwrap();
            assert!(check().is_err());
        }
        for end in ["turn/summary", "summary", "turn/end", "turn/start"] {
            std::fs::write(
                &e,
                format!("{started}\n{}", serde_json::json!({"kind":end})),
            )
            .unwrap();
            assert!(check().is_err());
        }
        std::fs::write(&e, started).unwrap();
        assert_eq!(check().unwrap(), 7);
        assert!(next_after_interruption(d, d, "m", 6, 7, "s", boot).is_err());
        assert!(next_after_interruption(d, d, "m", 6, 6, "s", std::time::UNIX_EPOCH).is_err());
        assert_eq!(std::fs::read_to_string(&e).unwrap(), started);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "fixture");
        std::fs::write(&result, "fixture").unwrap();
        assert!(check().is_err());
        std::fs::remove_file(result).unwrap();
        std::fs::write(pending, "fixture").unwrap();
        assert!(check().is_err());
    }

    #[test]
    fn parse_dsh_bridge_receipt_reads_stdout_and_events_jsonl() {
        let dir = TempDir::new().unwrap();
        let ev = dir.path().join("r1.events.jsonl");
        std::fs::write(
            &ev,
            concat!(
                "{\"kind\":\"turn/start\"}\n",
                "{\"kind\":\"turn/summary\",\"session_id\":\"ses_ev_1\",\"finish_reason\":\"stop\"}\n"
            ),
        )
        .unwrap();

        let (sid1, fin1) = parse_dsh_bridge_receipt(b"not json\n", &ev);
        assert_eq!(sid1.as_deref(), Some("ses_ev_1"));
        assert_eq!(fin1.as_deref(), Some("stop"));

        let (sid2, fin2) = parse_dsh_bridge_receipt(
            br#"{"session_id":"ses_out_2","finish_reason":"end_turn"}"#,
            &dir.path().join("stdout.events.jsonl"),
        );
        assert_eq!(sid2.as_deref(), Some("ses_out_2"));
        assert_eq!(fin2.as_deref(), Some("end_turn"));
        for output in [
            r#"{"session_id":"ses_ev_1","finish_reason":"error"}"#,
            r#"{"session_id":"other","finish_reason":"stop"}"#,
            r#"{"run_key":"wrong","finish_reason":"stop"}"#,
        ] {
            assert_eq!(
                parse_dsh_bridge_receipt(output.as_bytes(), &ev),
                (None, Some("conflict".into()))
            );
        }
    }

    #[test]
    fn unclear_outcomes_retain_intent() {
        for reason in [
            None,
            Some("unknown"),
            Some("conflict"),
            Some("completed"),
            Some("unexpected"),
        ] {
            assert!(!worker_outcome_known(true, false, reason));
        }
        assert!(worker_outcome_known(true, true, Some("completed")));
        assert!(worker_outcome_known(true, false, Some("error")));
        assert!(worker_outcome_known(false, false, None));
    }

    #[test]
    fn worker_needs_both_a_clean_exit_and_a_success_receipt() {
        for reason in ["completed", "stop", "end_turn", "done"] {
            assert!(worker_round_succeeded(true, Some(reason)));
            assert!(!worker_round_succeeded(false, Some(reason)));
        }
        for reason in [None, Some("error"), Some("max-tokens"), Some("unknown")] {
            assert!(!worker_round_succeeded(true, reason));
        }
    }

    #[test]
    fn worker_ignores_unconfirmed_leases_in_counts_and_speedups() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("bench.jsonl");
        let row = |ms: u32, evidence: serde_json::Value| {
            let mut value = serde_json::json!({
                "task_id": "T", "slug": "one", "submit_allowed": false, "ok": true,
                "build_ok": true, "example_ok": true, "sample_repeat_ms": [ms, ms, ms]
            });
            value
                .as_object_mut()
                .unwrap()
                .extend(evidence.as_object().unwrap().clone());
            value.to_string()
        };
        let records = [
            row(
                50,
                serde_json::json!({"lease_id":"old", "released_ok":false}),
            ),
            row(10, serde_json::json!({})),
            row(1, serde_json::json!({"lease_id":"missing"})),
            row(1, serde_json::json!({"released_ok":"true"})),
            row(
                1,
                serde_json::json!({"lease_evidence":"remote_outcome_unknown","released_ok":true}),
            ),
            row(1, serde_json::json!({"released_ok":false})),
            row(
                1,
                serde_json::json!({"measurement_kind":"lease_unconfirmed","released_ok":true}),
            ),
            row(8, serde_json::json!({"lease_id":"a","released_ok":true})),
            row(
                5,
                serde_json::json!({"lease_id":"b","released_ok":true,"lease_evidence":"confirmed"}),
            ),
        ];
        std::fs::write(&path, records.join("\n")).unwrap();
        let stats = read_worker_slug_bench_stats(&path, "T", "one", 20.0);
        assert_eq!(stats.bench_count, 3);
        assert_eq!(stats.baseline_ms, Some(10.0));
        assert_eq!(stats.best_ms, Some(5.0));
        assert_eq!(stats.speedup, 2.0);
        assert_eq!(stats.est_score_100, 40.0);
    }

    #[test]
    fn worker_median_matches_even_sample_pairs() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("bench.jsonl");
        std::fs::write(&path, r#"{"slug":"one","build_ok":true,"example_ok":true,"submit_allowed":false,"sample_repeat_ms":[10,4,8,2]}"#).unwrap();
        assert_eq!(
            read_worker_slug_bench_stats(&path, "T", "one", 1.0).baseline_ms,
            Some(6.0)
        );
    }

    #[test]
    fn worker_intent_blocks_parallel_launch_and_orphaned_receipts() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let prompt = root.join("round.txt");
        let first = reserve_worker_attempt(root, root, "run", "att", &prompt).unwrap();
        assert!(reserve_worker_attempt(root, root, "run", "other", &prompt).is_err());
        assert!(reserve_worker_attempt(root, root, "run2", "other", &prompt).is_err());
        std::fs::remove_file(first).unwrap();
        std::fs::write(root.join("run.events.jsonl"), "{}").unwrap();
        assert!(reserve_worker_attempt(root, root, "run", "new", &prompt).is_err());
        assert!(!prompt.exists());
    }

    #[test]
    fn launch_checks_reservations_binding_and_successor_artifacts_without_writing() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        let state = dir.join("dsh-state");
        let check = || worker_launch_round(dir, "w", "one", Some("s".into()), false);
        assert!(check().is_err());
        assert_eq!(worker_launch_round(dir, "w", "one", None, false).unwrap(), 1);
        assert!(!state.exists());
        std::fs::create_dir(&state).unwrap();
        let history = dir.join("experiment_history.jsonl");
        let row = serde_json::json!({
            "round":2, "slug":"one", "run_key":"w_w_r2", "attempt_id":"att_w_r2_x",
            "session_id":"s", "round_ok":true, "finish_reason":"completed"
        }).to_string();
        std::fs::write(&history, &row).unwrap();
        assert_eq!(check().unwrap(), 3);
        for marker in [
            dir.join("worker.pending.json"),
            dir.join("round_3.prompt.txt"),
            state.join("w_w_r3.events.jsonl"),
            state.join("w_w_r3.result.txt"),
        ] {
            std::fs::write(&marker, "unresolved").unwrap();
            assert!(check().is_err());
            assert_eq!(std::fs::read_to_string(&history).unwrap(), row);
            assert_eq!(std::fs::read_to_string(&marker).unwrap(), "unresolved");
            std::fs::remove_file(&marker).unwrap();
        }
    }

    #[test]
    fn admission_cancellation_must_have_real_prior_receipt_and_no_dispatch() {
        use std::fs;
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        let data = dir.join("data");
        let queue = dir.join("task-library/TASK-X/admission");
        let proof = dir.join("live-controls-v1/migrations/w_worker_r2");
        fs::create_dir_all(&proof).unwrap();
        fs::create_dir_all(&queue).unwrap();
        let spec = WorkerLaunchSpec {
            task_id: "TASK-X".into(),
            worker_id: "worker".into(),
            slug: "solver".into(),
            role_id: "solver".into(),
            host: "fixture".into(),
            npu_id: 0,
            code_dir: String::new(),
            worker_dir: dir.display().to_string(),
            dsh_state_dir: dir.display().to_string(),
            dsh_bridge_bin: String::new(),
            dsh_config: None,
            dsh_provider: None,
            dsh_model: None,
            dsh_effort: None,
            dsh_upstream_url: None,
            session_reuse: SessionReusePolicy::ReuseSession,
            baseline_score: 0.,
            leader_score: 0.,
            ledger_path: String::new(),
            rest_secs: 60,
            infinite: true,
            extra_prompt: None,
        };
        let file = dir.join("worker_spec.json");
        let key = "w_worker_r2";
        let intent = serde_json::json!({"run_key":key,"attempt_id":"att_worker_r2_test"}).to_string();
        let cfg = serde_json::to_vec(&spec).unwrap();
        fs::write(&file, &cfg).unwrap();
        fs::write(proof.join("stop.used"), key).unwrap();
        fs::write(proof.join("cancelled-intent.json"), &intent).unwrap();
        let ticket = "0000000000000000000001-2.queued";
        fs::write(proof.join("state.json"),serde_json::json!({
            "worker":"worker","key":key,"ticket":ticket,"spec":sha256_hex(&cfg),"intent":sha256_hex(intent.as_bytes())
        }).to_string()).unwrap();
        let first = serde_json::json!({"slug":"solver","round":1,"round_ok":true,"run_key":"w_worker_r1",
            "session_id":"fixture","finish_reason":"completed","kind":"turn/summary"});
        let last = serde_json::json!({"round":2,"run_key":key,"attempt_id":"att_worker_r2_test",
            "round_ok":false,"err_note":"exit code: 73"});
        fs::write(
            dir.join("experiment_history.jsonl"),
            format!("{first}\n{last}\n"),
        )
        .unwrap();
        fs::write(dir.join("w_worker_r1.events.jsonl"), first.to_string()).unwrap();
        let check = |id: &str| resume_after_admission_cancel(&data, &file, &spec, key, id);
        assert!(check("fixture").is_err());
        fs::write(queue.join(ticket).with_extension("cancelled"), "").unwrap();
        assert!(check("other").is_err());
        assert_eq!(check("fixture").unwrap(), "fixture");
        fs::write(dir.join("w_worker_r2.events.jsonl"), "{}").unwrap();
        assert!(check("fixture").is_err());
    }

    #[test]
    fn resume_uses_own_verified_history_only() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let load = || worker_checkpoint::History::load(&path).unwrap();
        assert_eq!(
            worker_resume_id(Some("ses_runner".into()), &load(), "w", "one", true).unwrap(),
            None
        );
        assert!(worker_resume_id(Some("dsh".into()), &load(), "w", "one", false).is_err());
        let mut row = serde_json::json!({
            "round":3, "run_key":"w_w_r3", "slug":"one", "attempt_id":"att_w_r3_x",
            "session_id":"dsh", "round_ok":true, "finish_reason":"error"
        });
        std::fs::write(&path, row.to_string()).unwrap();
        assert!(worker_resume_id(Some("dsh".into()), &load(), "w", "one", false).is_err());
        row["finish_reason"] = serde_json::json!("completed");
        std::fs::write(&path, row.to_string()).unwrap();
        assert_eq!(
            worker_resume_id(Some("dsh".into()), &load(), "w", "one", false)
                .unwrap()
                .as_deref(),
            Some("dsh")
        );
        assert!(worker_resume_id(Some("dsh".into()), &load(), "w", "other", false).is_err());
        assert!(worker_resume_id(Some("dsh".into()), &load(), "other", "one", false).is_err());
    }

    #[test]
    fn failures_back_off_and_never_emit_raw_tracebacks() {
        assert_eq!(worker_delay_secs(30, 0), 30);
        assert_eq!(worker_delay_secs(30, 2), 60);
        assert_eq!(worker_delay_secs(30, 50), 600);
        assert_eq!(worker_delay_secs(1800, 50), 1800);
        assert_eq!(
            bridge_error_kind(b"Traceback ... session not found"),
            "session_unavailable"
        );
        assert_eq!(
            bridge_error_kind(b"Traceback ... private message"),
            "bridge_exception"
        );
    }

    #[test]
    fn checkpoint_resume_and_stale_self_score_checks() {
        let dir = TempDir::new().unwrap();
        let hist = dir.path().join("experiment_history.jsonl");
        let next = || {
            worker_checkpoint::History::load(&hist)
                .unwrap()
                .next_round()
                .unwrap()
        };
        assert_eq!(next(), 1);
        std::fs::write(&hist, "{\"round\":1}\n{\"round\":4}\n").unwrap();
        assert_eq!(next(), 5);

        let ss = dir.path().join("self_score.json");
        assert_eq!(
            validate_round_self_score(&ss, "one", 5, "att_new"),
            (None, false)
        );
        std::fs::write(
            &ss,
            r#"{"slug":"one","round":4,"round":5,"attempt_id":"att_new"}"#,
        )
        .unwrap();
        assert_eq!(
            validate_round_self_score(&ss, "one", 5, "att_new"),
            (None, true)
        );
        std::fs::write(&ss, r#"{"slug":"one","round":3,"attempt_id":"att_old"}"#).unwrap();
        let (stale_val, is_stale) = validate_round_self_score(&ss, "one", 5, "att_new");
        assert!(stale_val.is_none());
        assert!(is_stale);
        assert!(validate_round_self_score(&ss, "one", 3, "att_new").1);
        assert!(validate_round_self_score(&ss, "one", 5, "att_old").1);

        std::fs::write(
            &ss,
            r#"{"slug":"one","round":5,"attempt_id":"att_new","decision":"kept"}"#,
        )
        .unwrap();
        let (fresh_val, is_stale2) = validate_round_self_score(&ss, "one", 5, "att_new");
        assert!(validate_round_self_score(&ss, "two", 5, "att_new").1);
        assert!(fresh_val.is_some());
        assert!(!is_stale2);
    }

    #[test]
    fn blocked_wake_deduplicates_already_seen_pending_message() {
        assert!(!should_early_wake_for_inbox(Some("m1"), Some("m1")));
        assert!(should_early_wake_for_inbox(Some("m2"), Some("m1")));
        assert!(!should_early_wake_for_inbox(None, Some("m1")));
        assert!(is_blocking_wake_reason("unresolved_operation_pending"));
        assert!(!is_blocking_wake_reason("no_changes"));
    }
}
