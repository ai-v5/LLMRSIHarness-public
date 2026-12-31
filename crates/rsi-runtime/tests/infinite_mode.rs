use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use rsi_core::{
    AcceptanceCriterion, AccessScope, ArtifactKind, CandidateKind, CriterionVerificationKind,
    EvidenceOrigin, GoalAdmissionPolicy, Principal, ResourceBudgetSpec, RiskLevel, RoleSpec,
    TargetLoopPhase, TargetLoopState, TaskKind, TaskStatus, WakeDecisionKind,
};
use rsi_providers::{DshConfig, DshProvider, ProviderRegistry};
use rsi_runtime::{
    AutonomousTargetLoopConfig, CompileGoalParams, CreateTaskParams, DomainPack, GeneralRsiEngine,
    GoalCompiler, InfiniteTargetLoopConfig, RuntimeKernel, SchedulerPolicyConfig,
    SchedulerPolicyDomainPack,
};
use tempfile::TempDir;

fn owner() -> Principal {
    Principal::owner("owner-1")
}

fn find_compiled_bin(name: &str, package: &str, bin: &str) -> PathBuf {
    let exe_suffix = std::env::consts::EXE_SUFFIX;
    let file_name = format!("{name}{exe_suffix}");
    let mut dir = std::env::current_exe().unwrap();
    dir.pop();
    if dir.ends_with("deps") {
        dir.pop();
    }
    let candidate = dir.join(&file_name);
    if candidate.exists() {
        return candidate;
    }
    let status = Command::new("cargo")
        .args(["build", "--offline", "-p", package, "--bin", bin])
        .status()
        .expect("run cargo build offline");
    assert!(
        status.success(),
        "cargo build -p {package} --bin {bin} failed"
    );
    candidate
}

fn base_task_params(id: &str) -> CreateTaskParams {
    CreateTaskParams {
        id: id.to_string(),
        title: format!("Task {id}"),
        kind: TaskKind::LongRunning,
        priority: 100,
        objective: format!("Infinite Mode Task {id}"),
        constraints: vec![],
        acceptance_criteria: vec![AcceptanceCriterion {
            id: "C1".to_string(),
            description: "Observed verified result".to_string(),
            min_evidence_origin: EvidenceOrigin::Observed,
            requires_verified: true,
            requires_independent_review: true,
            verification_kind: CriterionVerificationKind::CommandExitCode,
        }],
        delivery_requirements: vec![],
        roles: vec![RoleSpec {
            role_id: "implementer".to_string(),
            responsibilities: vec!["implement".to_string()],
            allowed_actions: vec!["write".to_string()],
            independent_reviewer: false,
        }],
        allowed_providers: vec!["local-cmd".to_string(), "dsh".to_string()],
        allow_external_dispatch: true,
        allow_self_modification: false,
        allow_proposals: true,
        resources: ResourceBudgetSpec {
            max_tokens: Some(5_000_000),
            max_cost_usd_micros: Some(5_000_000),
            max_wall_ms: Some(5_000_000),
            max_gpu_ms: None,
            max_external_requests: Some(500),
            max_concurrency: 2,
            block_on_unknown_usage: false,
        },
        access_scope: AccessScope::TaskPrivate(id.to_string()),
        allow_cross_task_read: false,
        allow_export: false,
        authorized_by: "owner-1".to_string(),
        reason: "infinite-mode test".to_string(),
    }
}

fn setup_infinite_harness(
    parent: &Path,
    task_id: &str,
) -> (
    RuntimeKernel,
    SchedulerPolicyDomainPack,
    String,
    PathBuf,
    PathBuf,
) {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let data_dir = parent.join("data");
    let pol_dir = parent.join("policies");
    let eval_dir = parent.join("eval");
    let ws_root = parent.join("ws");
    let dsh_state = parent.join("dsh-state");
    let counter_file = parent.join("turns.txt");
    std::fs::create_dir_all(&pol_dir).unwrap();
    std::fs::create_dir_all(&ws_root).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();

    let bridge_py = parent.join("inf_bridge.py");
    let bridge_src = format!(
        r#"import json, sys
from pathlib import Path
args = sys.argv[1:]
sub = args[0]
def get_arg(flag): return args[args.index(flag) + 1] if flag in args else None
if sub == "doctor":
    print(json.dumps({{"deepseek_harness_installed": True, "dsh_bin_found": True}}))
    sys.exit(0)
if sub == "turn":
    workdir = Path(get_arg("--workdir"))
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    cf = Path(r"{}")
    n = int(cf.read_text().strip()) + 1 if cf.exists() else 1
    cf.write_text(str(n))
    cand = workdir / "policy.json"
    if n == 1:
        pol = {{"max_concurrency": 2, "priority_weight": 1.2, "aging_rate_per_tick": 1.3, "max_wait_ticks_hint": 20}}
    else:
        pol = {{"max_concurrency": 2, "priority_weight": 2.0, "aging_rate_per_tick": 1.5, "max_wait_ticks_hint": 20}}
    cand.write_text(json.dumps(pol))
    res = state_dir / f"{{run_key}}.result.txt"
    ev = state_dir / f"{{run_key}}.events.jsonl"
    res.write_text("done")
    s = {{"run_key": run_key, "session_id": f"s{{n}}", "finish_reason": "stop", "elapsed_seconds": 0.02, "tokens_used": 100, "cost_usd_micros": 400, "result_file": str(res), "events_file": str(ev)}}
    ev.write_text(json.dumps({{"kind": "turn/summary", **s}}) + "\n")
    print(json.dumps(s))
    sys.exit(0)
sys.exit(1)
"#,
        counter_file.display()
    );
    std::fs::write(&bridge_py, bridge_src).unwrap();

    let reg = ProviderRegistry::with_defaults();
    let mut cfg_dsh = DshConfig::new(&dsh_state, &ws_root);
    cfg_dsh.bridge_bin = bridge_py;
    cfg_dsh.allowed_worktree_root = Some(ws_root.clone());
    reg.register(Arc::new(DshProvider::with_config(cfg_dsh)));

    let sched = SchedulerPolicyDomainPack::default();
    let p0 = pol_dir.join("p0.json");
    std::fs::write(
        &p0,
        serde_json::to_string(&SchedulerPolicyConfig {
            max_concurrency: 2,
            priority_weight: 0.0,
            aging_rate_per_tick: 1.0,
            max_wait_ticks_hint: 20,
        })
        .unwrap(),
    )
    .unwrap();

    let kernel = RuntimeKernel::open_with_providers(&data_dir, reg).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    kernel.create_task(base_task_params(task_id)).unwrap();
    kernel
        .register_agent(
            Some("agt_dsh".into()),
            "dsh",
            "dsh",
            vec!["implementer".into()],
        )
        .unwrap();

    let compiler = GoalCompiler::new(kernel.store.clone(), kernel.knowledge.clone());
    let contract = compiler
        .compile_goal(
            &GoalAdmissionPolicy::default(),
            CompileGoalParams {
                task_id: task_id.to_string(),
                raw_goal_text: "Minimize p95".into(),
                normalized_objective: "Minimize p95".into(),
                target_type: CandidateKind::PolicyConfig,
                risk_level: RiskLevel::Low,
                metric_spec: sched.primary_metric(),
                allowed_tools: vec!["dsh".into()],
                explicit_ambiguities: vec![],
                holdout_id: None,
                holdout_rev: None,
            },
        )
        .unwrap();
    if task_id == "T-GATE-REST" {
        compiler
            .set_contract_boundary(
                &owner(),
                &contract.id,
                vec!["policy.json".into()],
                rsi_core::PromotionTier::T0Offline,
                None,
            )
            .unwrap();
    }
    let frozen = compiler.freeze_contract(&owner(), &contract.id).unwrap();

    let eng = GeneralRsiEngine::new(kernel.clone());
    eng.init_baseline(
        task_id,
        &sched,
        "P0",
        p0.display().to_string(),
        None,
        &eval_dir,
        5,
    )
    .unwrap();

    (kernel, sched, frozen.id, ws_root, eval_dir)
}

#[tokio::test]
async fn gate_rejection_rests_and_a_new_round_can_succeed() {
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract_id, ws_root, eval_dir) =
        setup_infinite_harness(parent.path(), "T-GATE-REST");
    let eng = GeneralRsiEngine::new(kernel.clone());
    kernel
        .set_task_autonomous_config(
            &rsi_core::TaskAutonomousConfig {
                task_id: "T-GATE-REST".into(),
                domain_pack_id: sched.domain_id().into(),
                allow_auto_adopt_target: true,
                allow_kernel_upgrade: false,
                require_measurable_gain: true,
                max_generations: 3,
                max_consecutive_no_gain: 1,
                max_rework_per_root: 2,
                verifier_program: None,
                verifier_args: vec![],
                eval_suite_ref: None,
                updated_at: Utc::now(),
            },
            &owner(),
        )
        .unwrap();

    let cfg = InfiniteTargetLoopConfig {
        stage: AutonomousTargetLoopConfig {
            task_id: "T-GATE-REST".into(),
            goal_contract_id: contract_id,
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_dsh".into()),
            candidate_rel_path: "policy.json".into(),
            workspace_root: ws_root,
            eval_dir,
            bench_samples: 5,
            require_measurable_gain: true,
            min_relative_gain_override: Some(0.01),
            expected_artifact_name: "dsh-result.txt".into(),
            expected_artifact_kind: ArtifactKind::Report,
            max_generations: 1,
            max_steps: 1,
        },
        rest_duration: Duration::from_millis(120),
        generations_per_stage: 1,
        total_max_generations: None,
        max_cycles: Some(2),
        stop_file: Some(parent.path().join("data").join("STOP")),
        sleep_poll_interval: Duration::from_millis(20),
        wait_for_changes: false,
        sync_active_best_to: None,
    };

    let bridge = parent.path().join("inf_bridge.py");
    let clean = std::fs::read_to_string(&bridge).unwrap();
    let mut policy = kernel
        .get_task_autonomous_config("T-GATE-REST")
        .unwrap()
        .unwrap();
    policy.max_generations = 0;
    kernel
        .set_task_autonomous_config(&policy, &owner())
        .unwrap();
    let blocked = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap();
    assert_eq!(blocked.decision, WakeDecisionKind::RestAgain);
    assert_eq!(blocked.reason, "task_generation_limit_reached (0)");
    assert!(!parent.path().join("turns.txt").exists());
    let mut waiting = kernel
        .store
        .get_target_loop_state("T-GATE-REST")
        .unwrap()
        .unwrap();
    waiting.stop_reason = Some("awaiting_owner_approval".into());
    kernel
        .store
        .upsert_target_loop_state(&waiting, "Approval")
        .unwrap();
    let (_, reason) = eng.evaluate_infinite_wake(&cfg, 0, None, None).unwrap();
    assert_eq!(reason, "awaiting_owner_approval");
    waiting.stop_reason = None;
    kernel
        .store
        .upsert_target_loop_state(&waiting, "Resolved")
        .unwrap();
    policy.max_generations = 3;
    kernel
        .set_task_autonomous_config(&policy, &owner())
        .unwrap();

    let stray = clean.replace(
        "    cand.write_text",
        "    (workdir / 'unexpected.txt').write_text('outside allowed path')\n    cand.write_text",
    );
    std::fs::write(&bridge, stray).unwrap();
    let mut goal = None;
    let mut harness = None;
    let tick = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut goal, &mut harness)
        .await
        .unwrap();
    assert_eq!(tick.reason, "candidate_gate_rejected");
    let mut stalled = kernel
        .store
        .get_target_loop_state("T-GATE-REST")
        .unwrap()
        .unwrap();
    stalled.consecutive_no_gain = 10;
    kernel
        .store
        .upsert_target_loop_state(&stalled, "NoGainStreak")
        .unwrap();
    assert_eq!(tick.promotions, 0);
    let state = kernel
        .store
        .get_target_loop_state("T-GATE-REST")
        .unwrap()
        .unwrap();
    assert_eq!(state.phase, TargetLoopPhase::Resting);
    assert!(state.current_attempt_id.is_none() && state.locked_parent.is_none());
    assert!(state.next_wake_at.is_some());
    let items = kernel
        .store
        .list_work_items_for_task("T-GATE-REST")
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].status, rsi_core::WorkItemStatus::Rejected);
    assert!(items[0].description.contains("sole candidate file"));
    assert!(!items[0].description.contains("AttemptFeedback:"));
    assert!(state.round_history.is_empty());
    assert!(state.locked_target_path_sha256.is_none());
    assert_eq!(
        state.last_attempt_issue.as_ref().unwrap().kind,
        rsi_core::TargetAttemptIssueKind::PathRejected
    );
    let mut legacy = serde_json::to_value(&state).unwrap();
    legacy.as_object_mut().unwrap().remove("last_attempt_issue");
    let decoded = serde_json::from_value::<rsi_core::TargetLoopState>(legacy).unwrap();
    assert!(decoded.last_attempt_issue.is_none());
    assert!(decoded.locked_target_path_sha256.is_none());
    std::fs::write(&bridge, clean).unwrap();
    let next = eng
        .run_infinite_wake_tick(&sched, &cfg, 1, &mut goal, &mut harness)
        .await
        .unwrap();
    assert_eq!(next.steps_executed, 1);
    let settled = kernel
        .store
        .get_target_loop_state("T-GATE-REST")
        .unwrap()
        .unwrap();
    assert!(settled.last_attempt_issue.is_none());
    assert_eq!(settled.round_history.len(), 1);
    let next_item = kernel
        .store
        .get_work_item(settled.last_work_item_id.as_ref().unwrap())
        .unwrap();
    assert!(next_item.description.contains("path check"));
    assert!(!next_item.description.contains("unexpected.txt"));
    assert!(!next_item.description.contains("CandidateFeedback:"));
    assert_eq!(
        kernel
            .store
            .list_work_items_for_task("T-GATE-REST")
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        std::fs::read_to_string(parent.path().join("turns.txt")).unwrap(),
        "2"
    );
}

#[tokio::test]
async fn recovery_keeps_the_bound_target_and_skips_unbound_legacy_feedback() {
    let parent = TempDir::new().unwrap();
    let id = "T-BOUND-TARGET";
    let (kernel, sched, contract, ws, eval) = setup_infinite_harness(parent.path(), id);
    let eng = GeneralRsiEngine::new(kernel.clone());
    let cfg = review_config(parent.path(), id, contract, ws, eval).stage;
    let bridge = parent.path().join("inf_bridge.py");
    let script = std::fs::read_to_string(&bridge).unwrap();
    std::fs::write(
        &bridge,
        script.replace(
            "    cand.write_text(json.dumps(pol))",
            "    cand.rename(workdir / 'misplaced.json')",
        ),
    )
    .unwrap();
    let conn = rusqlite::Connection::open(parent.path().join("data/state.db")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER interrupt BEFORE INSERT ON events WHEN NEW.event_type='MissingCandidateFile'
         BEGIN SELECT RAISE(ABORT, 'interrupted settlement'); END;",
    ).unwrap();
    let err = eng
        .run_autonomous_target_step(&sched, &cfg)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("interrupted settlement"), "{err}");
    conn.execute_batch("DROP TRIGGER interrupt").unwrap();
    let mut checkpoint = kernel.store.get_target_loop_state(id).unwrap().unwrap();
    assert!(checkpoint.current_attempt_id.is_some());
    assert_eq!(
        checkpoint.locked_target_path_sha256,
        Some(rsi_core::id::sha256_hex(b"policy.json"))
    );
    let mut wrong = cfg.clone();
    wrong.candidate_rel_path = "other.json".into();
    let err = eng
        .run_autonomous_target_step(&sched, &wrong)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("target path binding changed"),
        "{err}"
    );
    let still = kernel.store.get_target_loop_state(id).unwrap().unwrap();
    assert_eq!(still.current_attempt_id, checkpoint.current_attempt_id);
    assert_eq!(
        still.locked_target_path_sha256,
        checkpoint.locked_target_path_sha256
    );
    assert!(still.last_attempt_issue.is_none());
    // Simulate an old writer that lacks the two optional fields.
    checkpoint.locked_target_path_sha256 = None;
    kernel
        .store
        .upsert_target_loop_state(&checkpoint, "LegacyFixture")
        .unwrap();
    let err = eng
        .run_autonomous_target_step(&sched, &cfg)
        .await
        .unwrap_err();
    assert!(matches!(err, rsi_core::RsiError::AcceptanceRejected(_)));
    let done = kernel.store.get_target_loop_state(id).unwrap().unwrap();
    assert!(done.current_attempt_id.is_none());
    assert!(done.last_attempt_issue.is_none());
    assert!(done.round_history.is_empty());
    assert_eq!(
        std::fs::read_to_string(parent.path().join("turns.txt")).unwrap(),
        "1"
    );
}

#[tokio::test]
async fn failed_generation_feedback_reaches_next_item_without_replaying_the_run() {
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract, ws, eval) = setup_infinite_harness(parent.path(), "T-FAILED");
    let eng = GeneralRsiEngine::new(kernel.clone());
    let cfg = review_config(parent.path(), "T-FAILED", contract, ws, eval).stage;
    let bridge = parent.path().join("inf_bridge.py");
    let script = std::fs::read_to_string(&bridge).unwrap();
    let modified = script.replace(
        r#""finish_reason": "stop""#,
        r#""finish_reason": ("fixture_failed" if n == 1 else "stop")"#,
    );
    assert_ne!(script, modified);
    std::fs::write(&bridge, modified).unwrap();
    assert!(eng.run_autonomous_target_step(&sched, &cfg).await.is_err());
    let state = kernel
        .store
        .get_target_loop_state("T-FAILED")
        .unwrap()
        .unwrap();
    assert!(state.round_history.is_empty());
    assert_eq!(
        state.last_attempt_issue.unwrap().kind,
        rsi_core::TargetAttemptIssueKind::GenerationFailed
    );
    let step = eng.run_autonomous_target_step(&sched, &cfg).await.unwrap();
    let work = kernel.store.get_work_item(&step.work_item_id).unwrap();
    assert!(work
        .description
        .contains("previous generation run did not succeed"));
    assert!(!work.description.contains("fixture_failed"));
    assert_eq!(
        std::fs::read_to_string(parent.path().join("turns.txt")).unwrap(),
        "2"
    );
}

#[tokio::test]
async fn missing_file_takes_priority_over_an_earlier_unchanged_target() {
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract_id, ws_root, eval_dir) =
        setup_infinite_harness(parent.path(), "T-NO-FILE");
    let eng = GeneralRsiEngine::new(kernel.clone());
    let cfg = review_config(parent.path(), "T-NO-FILE", contract_id, ws_root, eval_dir).stage;
    let bridge = parent.path().join("inf_bridge.py");
    let script = std::fs::read_to_string(&bridge).unwrap();
    std::fs::write(
        &bridge,
        script.replace(
            "    cand.write_text(json.dumps(pol))",
            "    if n == 2: cand.rename(workdir / 'misplaced.json')\n    if n > 2: cand.write_text(json.dumps(pol))",
        ),
    )
    .unwrap();
    let first = eng.run_autonomous_target_step(&sched, &cfg).await.unwrap();
    assert!(!first.promoted);
    assert!(eng.run_autonomous_target_step(&sched, &cfg).await.is_err());
    let state = kernel
        .store
        .get_target_loop_state("T-NO-FILE")
        .unwrap()
        .unwrap();
    assert_eq!(state.round_history.len(), 1);
    assert_eq!(
        state.last_attempt_issue.unwrap().kind,
        rsi_core::TargetAttemptIssueKind::MissingCandidate
    );
    let step = eng.run_autonomous_target_step(&sched, &cfg).await.unwrap();
    let next = kernel.store.get_work_item(&step.work_item_id).unwrap();
    assert!(next.description.contains("without the required file"));
    assert!(!next.description.contains("copied baseline"));
    let state = kernel
        .store
        .get_target_loop_state("T-NO-FILE")
        .unwrap()
        .unwrap();
    assert_eq!(state.round_history.len(), 2);
    assert!(state.last_attempt_issue.is_none());
}

#[tokio::test]
async fn new_work_items_learn_from_unchanged_and_repeated_rejected_targets() {
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract_id, ws_root, eval_dir) =
        setup_infinite_harness(parent.path(), "T-LEARN");
    let eng = GeneralRsiEngine::new(kernel.clone());
    let mut cfg = review_config(parent.path(), "T-LEARN", contract_id, ws_root, eval_dir).stage;
    cfg.max_steps = 4;
    let bridge = parent.path().join("inf_bridge.py");
    let script = std::fs::read_to_string(&bridge).unwrap();
    std::fs::write(
        bridge,
        script.replace("    cand.write_text", "    if n > 1: cand.write_text"),
    )
    .unwrap();
    for expected in [
        None,
        Some("copied baseline"),
        None,
        Some("identical artifact bytes"),
    ] {
        let step = eng.run_autonomous_target_step(&sched, &cfg).await.unwrap();
        assert!(!step.promoted);
        let wi = kernel.store.get_work_item(&step.work_item_id).unwrap();
        assert_eq!(
            wi.description.contains("CandidateFeedback:"),
            expected.is_some()
        );
        if let Some(note) = expected {
            assert!(wi.description.contains(note));
        }
    }
    let state = kernel
        .store
        .get_target_loop_state("T-LEARN")
        .unwrap()
        .unwrap();
    assert_eq!(state.steps_executed, 4);
    assert_eq!(state.round_history.len(), 4);
    assert_eq!(state.promotions, 0);
}

fn insert_owner_message(kernel: &RuntimeKernel, id: &str, body: String) {
    kernel
        .store
        .insert_task_message(&rsi_core::TaskMessage {
            id: "instruction".into(),
            task_id: id.into(),
            sender: "owner".into(),
            body,
            status: rsi_core::TaskMessageStatus::Pending,
            reply: None,
            handled_by_run_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .unwrap();
}

#[tokio::test]
async fn execution_work_item_bounds_bridge_files_without_shortening_originals() {
    use rsi_core::{id::sha256_hex, KnowledgeCategory, VerificationStatus, WorkItem};
    let id = "T-EXEC";
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract, ws, eval) = setup_infinite_harness(parent.path(), id);
    let eng = GeneralRsiEngine::new(kernel.clone());
    let rules_path = ws.join("rules").join(format!("{id}.md"));
    std::fs::create_dir_all(rules_path.parent().unwrap()).unwrap();
    let mut rules = format!(
        "Initial NO_SUBMIT\n{}old note\nPendingInboxMessages:\n{}latest note\n",
        "实验结果🙂\n".repeat(30_000),
        "历史记录\n".repeat(40_000)
    );
    std::fs::write(&rules_path, &rules).unwrap();
    let cfg = review_config(parent.path(), id, contract, ws, eval).stage;
    let bridge = parent.path().join("inf_bridge.py");
    let script = std::fs::read_to_string(&bridge).unwrap();
    std::fs::write(
        &bridge,
        script.replace(
            "    cand.write_text(json.dumps(pol))",
            r#"    assert len(Path(get_arg("--prompt-file")).read_bytes()) <= 32768
    with (workdir / "rules.md").open("ab") as rules:
        rules.write(f"appended {n}\n".encode())
    cand.write_text(json.dumps(pol))"#,
        ),
    )
    .unwrap();
    let mut originals = Vec::new();
    for i in 0..32 {
        let entry = kernel
            .knowledge
            .add_entry(
                format!("note {i}"),
                KnowledgeCategory::Experience,
                "学".repeat(2000),
                id,
                "agt_dsh",
                vec![],
                "this task",
                VerificationStatus::Unverified,
                100,
                AccessScope::TaskPrivate(id.into()),
            )
            .unwrap();
        originals.push(entry);
    }
    for round in 1..=2 {
        if round == 1 {
            insert_owner_message(&kernel, id, "当前指令必须完整保留🙂".into());
        }
        let step = eng.run_autonomous_target_step(&sched, &cfg).await.unwrap();
        assert!(!step.promoted);
        let wi = kernel.store.get_work_item(&step.work_item_id).unwrap();
        assert_eq!(
            &wi.description[wi.working_rules_range.clone().unwrap()],
            rules
        );
        let mut legacy = serde_json::to_value(&wi).unwrap();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("working_rules_range");
        let old: WorkItem = serde_json::from_value(legacy).unwrap();
        assert!(old.working_rules_range.is_none());
        assert_eq!(old.description, wi.description);
        let run = kernel.store.list_runs_for_task(id).unwrap().pop().unwrap();
        assert_eq!(
            run.input_digest,
            sha256_hex(
                format!(
                    "{}:{}:{}:{}",
                    wi.id, run.goal_rev_id, run.harness_rev_id, wi.description
                )
                .as_bytes()
            )
        );
        let file = parent
            .path()
            .join("dsh-state/prompts")
            .join(format!("{}.prompt.txt", run.id));
        let prompt = std::fs::read_to_string(file).unwrap();
        assert!(prompt.len() <= 32_768);
        let extra = &run.environment.extra;
        assert!(
            extra["raw_prompt_bytes"].parse::<usize>().unwrap() > wi.description.len() + 180_000
        );
        assert_eq!(extra["execution_prompt_bytes"], prompt.len().to_string());
        assert_eq!(
            extra["execution_prompt_sha256"],
            sha256_hex(prompt.as_bytes())
        );
        assert!(prompt.contains(&sha256_hex(rules.as_bytes())));
        assert!(prompt.contains("Initial NO_SUBMIT"));
        assert!(prompt.contains("latest note"));
        assert!(prompt.contains("TargetRelPath: policy.json"));
        if round == 1 {
            assert!(prompt.contains("当前指令必须完整保留🙂"));
        } else {
            assert!(prompt.contains("appended 1"));
        }
        let (_, tail) = prompt.split_once("\nHandoffContext:\n").unwrap();
        let ctx: serde_json::Value =
            serde_json::from_str(tail.split_once("\n\nInstruction:\n").unwrap().0).unwrap();
        assert!(
            ctx["execution_omitted"]["authorized_knowledge"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert!(ctx["operation_id"].is_string() && ctx["idempotency_key"].is_string());
        for original in &originals {
            let stored = kernel.store.get_knowledge_entry(&original.id).unwrap();
            assert_eq!(stored.content, original.content);
        }
        rules.push_str(&format!("appended {round}\n"));
        assert_eq!(std::fs::read_to_string(&rules_path).unwrap(), rules);
    }
    assert_eq!(
        std::fs::read_to_string(parent.path().join("turns.txt")).unwrap(),
        "2"
    );
}

#[tokio::test]
async fn execution_work_item_rejects_an_oversized_inbox_before_bridge_dispatch() {
    use rsi_core::{OperationState, RunStatus};
    let id = "T-MANDATORY";
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract, ws, eval) = setup_infinite_harness(parent.path(), id);
    let eng = GeneralRsiEngine::new(kernel.clone());
    let cfg = review_config(parent.path(), id, contract, ws, eval).stage;
    let body = "完整保留\n".repeat(20_000);
    insert_owner_message(&kernel, id, body.clone());
    let error = eng
        .run_autonomous_target_step(&sched, &cfg)
        .await
        .unwrap_err();
    assert!(matches!(error, rsi_core::RsiError::InvalidInput(_)));
    let message = kernel
        .store
        .list_task_messages(id, None)
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(message.status, rsi_core::TaskMessageStatus::Rejected);
    assert!(message.reply.unwrap().contains("32768"));
    assert!(!parent.path().join("turns.txt").exists());
    assert!(!parent.path().join("dsh-state/prompts").exists());
    let runs = kernel.store.list_runs_for_task(id).unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].status, RunStatus::Failed);
    let session = kernel
        .store
        .list_sessions()
        .unwrap()
        .into_iter()
        .find(|s| s.id == runs[0].session_id)
        .unwrap();
    assert!(session.remote_session_id.is_none());
    assert!(runs[0].claimed_outcome.as_ref().unwrap().contains("32768"));
    let raw = kernel.store.get_work_item(&runs[0].work_item_id).unwrap();
    assert!(raw.description.contains(&body));
    let ops = kernel.store.list_operations(Some(id)).unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].state, OperationState::ConfirmedFailed);
    assert!(kernel
        .store
        .list_leases()
        .unwrap()
        .iter()
        .all(|l| l.released));
    let budget = kernel
        .budget
        .snapshot(id, &base_task_params(id).resources)
        .unwrap();
    assert_eq!(budget.external_requests_used, 0);
    assert_eq!(budget.external_requests_reserved, 0);
    assert!(!budget.has_unknown_usage);
    assert!(kernel
        .scheduler
        .tick()
        .await
        .unwrap()
        .executed_run_ids
        .is_empty());
}

#[tokio::test]
async fn execution_work_item_never_replaces_unreadable_original_rules_with_defaults() {
    let id = "T-RULES-INVALID";
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract, ws, eval) = setup_infinite_harness(parent.path(), id);
    let eng = GeneralRsiEngine::new(kernel.clone());
    let path = ws.join("rules").join(format!("{id}.md"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let bytes = b"original\xff";
    std::fs::write(&path, bytes).unwrap();
    insert_owner_message(&kernel, id, "Keep this pending instruction".into());
    let cfg = review_config(parent.path(), id, contract, ws, eval).stage;
    let err = eng
        .run_autonomous_target_step(&sched, &cfg)
        .await
        .unwrap_err();
    assert!(matches!(err, rsi_core::RsiError::StorageError(_)));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert!(!parent.path().join("turns.txt").exists());
    assert!(kernel.store.list_runs_for_task(id).unwrap().is_empty());
    assert_eq!(
        kernel.store.list_task_messages(id, None).unwrap()[0].status,
        rsi_core::TaskMessageStatus::Pending
    );
    std::fs::write(path, "Recovered full rules\n").unwrap();
    let step = eng.run_autonomous_target_step(&sched, &cfg).await.unwrap();
    let wi = kernel.store.get_work_item(&step.work_item_id).unwrap();
    assert!(wi.description.contains("Keep this pending instruction"));
    let runs = kernel.store.list_runs_for_task(id).unwrap();
    assert_eq!(runs.len(), 1);
    let file = parent
        .path()
        .join("dsh-state/prompts")
        .join(format!("{}.prompt.txt", runs[0].id));
    assert!(std::fs::read_to_string(file)
        .unwrap()
        .contains("Keep this pending instruction"));
    assert_eq!(
        std::fs::read_to_string(parent.path().join("turns.txt")).unwrap(),
        "1"
    );
}

#[tokio::test]
async fn execution_work_item_rechecks_the_full_rules_copy_after_capacity_wait() {
    use rsi_core::{RsiError, WorkItemStatus};
    for missing in [true, false] {
        let id = "T-RULES-RESUME";
        let parent = TempDir::new().unwrap();
        let (kernel, sched, contract, ws, eval) = setup_infinite_harness(parent.path(), id);
        let eng = GeneralRsiEngine::new(kernel.clone());
        let path = ws.join("rules").join(format!("{id}.md"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let original = "full source\n".repeat(20_000);
        std::fs::write(&path, &original).unwrap();
        let mut cfg = review_config(parent.path(), id, contract, ws, eval).stage;
        cfg.assigned_agent_id = None;
        let mut agent = kernel.store.get_agent("agt_dsh").unwrap();
        agent.active = false;
        kernel.store.upsert_agent(&agent, "Unavailable").unwrap();
        assert!(matches!(
            eng.run_autonomous_target_step(&sched, &cfg).await,
            Err(RsiError::CapacityUnavailable { .. })
        ));
        let wi = kernel
            .store
            .list_work_items_for_task(id)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(wi.status, WorkItemStatus::Ready);
        assert_eq!(wi.version, 1);
        let copy = Path::new(wi.workspace_dir.as_deref().unwrap()).join("rules.md");
        if missing {
            std::fs::remove_file(copy).unwrap();
        } else {
            std::fs::write(copy, "x".repeat(original.len())).unwrap();
        }
        agent.active = true;
        kernel.store.upsert_agent(&agent, "Available").unwrap();
        let err = eng
            .run_autonomous_target_step(&sched, &cfg)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("missing or changed full rules.md"),
            "{err}"
        );
        assert!(!parent.path().join("turns.txt").exists());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(
            kernel.store.get_work_item(&wi.id).unwrap().description,
            wi.description
        );
    }
}

#[tokio::test]
async fn execution_work_item_never_promotes_a_copied_excerpt_to_task_rules() {
    let id = "T-COPIED";
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract, ws, eval) = setup_infinite_harness(parent.path(), id);
    let eng = GeneralRsiEngine::new(kernel.clone());
    let path = ws.join("rules").join(format!("{id}.md"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let original = "source\n".repeat(32_000);
    std::fs::write(&path, &original).unwrap();
    let cfg = review_config(parent.path(), id, contract, ws, eval).stage;
    insert_owner_message(&kernel, id, "Append a rule".into());
    let bridge = parent.path().join("inf_bridge.py");
    let script = std::fs::read_to_string(&bridge).unwrap().replace(
        "    cand.write_text(json.dumps(pol))",
        r#"    prompt = Path(get_arg("--prompt-file")).read_bytes()
    excerpt = prompt.split(b"WorkingRules (rules.md):\n", 1)[1].split(b"\nPendingInboxMessages:", 1)[0]
    (workdir / "rules.md").write_bytes(excerpt + b"new rule\n")
    (workdir / "inbox_reply.json").write_text(json.dumps({"status":"Applied"}))"#,
    );
    std::fs::write(bridge, script).unwrap();
    let err = eng
        .run_autonomous_target_step(&sched, &cfg)
        .await
        .unwrap_err();
    assert!(matches!(err, rsi_core::RsiError::AcceptanceRejected(_)));
    assert_eq!(std::fs::read_to_string(path).unwrap(), original);
    let message = kernel
        .store
        .list_task_messages(id, None)
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(message.status, rsi_core::TaskMessageStatus::Rejected);
    assert!(message.reply.unwrap().contains("execution excerpt"));
    assert!(kernel
        .store
        .get_target_loop_state(id)
        .unwrap()
        .unwrap()
        .current_attempt_id
        .is_none());
    assert_eq!(
        std::fs::read_to_string(parent.path().join("turns.txt")).unwrap(),
        "1"
    );
}

fn review_config(
    parent: &Path,
    task_id: &str,
    contract_id: String,
    ws_root: PathBuf,
    eval_dir: PathBuf,
) -> InfiniteTargetLoopConfig {
    InfiniteTargetLoopConfig {
        stage: AutonomousTargetLoopConfig {
            task_id: task_id.into(),
            goal_contract_id: contract_id,
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_dsh".into()),
            candidate_rel_path: "policy.json".into(),
            workspace_root: ws_root,
            eval_dir,
            bench_samples: 5,
            require_measurable_gain: true,
            min_relative_gain_override: Some(1000.0),
            expected_artifact_name: "dsh-result.txt".into(),
            expected_artifact_kind: ArtifactKind::Report,
            max_generations: 1,
            max_steps: 3,
        },
        rest_duration: Duration::from_millis(120),
        generations_per_stage: 1,
        total_max_generations: None,
        max_cycles: Some(2),
        stop_file: Some(parent.join("data").join("STOP")),
        sleep_poll_interval: Duration::from_millis(20),
        wait_for_changes: false,
        sync_active_best_to: None,
    }
}

#[tokio::test]
async fn continuous_stage_counts_attempts_even_when_every_candidate_is_rejected() {
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract_id, ws_root, eval_dir) =
        setup_infinite_harness(parent.path(), "T-INF-FLAT");
    let eng = GeneralRsiEngine::new(kernel.clone());

    let cfg = review_config(parent.path(), "T-INF-FLAT", contract_id, ws_root, eval_dir);

    let rep = eng.run_infinite_target_loop(&sched, &cfg).await.unwrap();
    assert_eq!(rep.cycles_completed, 2);
    assert_eq!(rep.total_steps_executed, 2);
    assert_eq!(rep.total_promotions, 0);
    let counter = parent.path().join("turns.txt");
    assert_eq!(std::fs::read_to_string(&counter).unwrap(), "2");
}

#[tokio::test]
async fn infinite_mode_runs_stage_rests_wakes_and_continues_to_next_stage() {
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract_id, ws_root, eval_dir) =
        setup_infinite_harness(parent.path(), "T-INF-1");
    let eng = GeneralRsiEngine::new(kernel.clone());

    let cfg = InfiniteTargetLoopConfig {
        stage: AutonomousTargetLoopConfig {
            task_id: "T-INF-1".into(),
            goal_contract_id: contract_id,
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_dsh".into()),
            candidate_rel_path: "policy.json".into(),
            workspace_root: ws_root,
            eval_dir,
            bench_samples: 5,
            require_measurable_gain: true,
            min_relative_gain_override: Some(0.01),
            expected_artifact_name: "dsh-result.txt".into(),
            expected_artifact_kind: ArtifactKind::Report,
            max_generations: 1,
            max_steps: 1,
        },
        rest_duration: Duration::from_millis(120),
        generations_per_stage: 1,
        total_max_generations: None,
        max_cycles: Some(2),
        stop_file: Some(parent.path().join("data").join("STOP")),
        sleep_poll_interval: Duration::from_millis(20),
        wait_for_changes: false,
        sync_active_best_to: None,
    };

    let rep = eng.run_infinite_target_loop(&sched, &cfg).await.unwrap();
    assert_eq!(rep.cycles_completed, 2);
    assert_eq!(rep.total_steps_executed, 2);
    assert!(rep.total_promotions >= 1);
    assert!(rep
        .wake_history
        .iter()
        .any(|w| w.decision == WakeDecisionKind::Continue));
    assert_eq!(
        rep.wake_history.last().unwrap().decision,
        WakeDecisionKind::Stop
    );
    let persisted = kernel
        .store
        .get_target_loop_state("T-INF-1")
        .unwrap()
        .unwrap();
    assert!(persisted.infinite_mode);
    assert_eq!(persisted.phase, TargetLoopPhase::Stopped);
}

#[tokio::test]
async fn infinite_mode_wakes_and_rests_again_until_blocker_clears() {
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract_id, ws_root, eval_dir) =
        setup_infinite_harness(parent.path(), "T-INF-REST");
    kernel
        .set_task_waiting("T-INF-REST", "waiting for external quota", "quota restored")
        .unwrap();

    let k_bg = kernel.clone();
    let unblocker = thread::spawn(move || {
        thread::sleep(Duration::from_millis(180));
        let mut t = k_bg.store.get_task("T-INF-REST").unwrap();
        t.status = TaskStatus::Active;
        t.waiting_reason = None;
        t.unblock_condition = None;
        t.updated_at = Utc::now();
        k_bg.store.upsert_task(&t, "UnblockedForTest").unwrap();
    });

    let eng = GeneralRsiEngine::new(kernel.clone());
    let cfg = InfiniteTargetLoopConfig {
        stage: AutonomousTargetLoopConfig {
            task_id: "T-INF-REST".into(),
            goal_contract_id: contract_id,
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_dsh".into()),
            candidate_rel_path: "policy.json".into(),
            workspace_root: ws_root,
            eval_dir,
            bench_samples: 5,
            require_measurable_gain: true,
            min_relative_gain_override: Some(0.01),
            expected_artifact_name: "dsh-result.txt".into(),
            expected_artifact_kind: ArtifactKind::Report,
            max_generations: 1,
            max_steps: 1,
        },
        rest_duration: Duration::from_millis(100),
        generations_per_stage: 1,
        total_max_generations: None,
        max_cycles: Some(4),
        stop_file: Some(parent.path().join("data").join("STOP")),
        sleep_poll_interval: Duration::from_millis(20),
        wait_for_changes: false,
        sync_active_best_to: None,
    };

    let rep = eng.run_infinite_target_loop(&sched, &cfg).await.unwrap();
    unblocker.join().unwrap();

    assert!(
        rep.rest_cycles >= 1,
        "expected at least one RestAgain cycle"
    );
    assert!(
        rep.cycles_completed >= 1,
        "expected task to continue once unblocked"
    );
    let decisions: Vec<WakeDecisionKind> = rep.wake_history.iter().map(|w| w.decision).collect();
    assert!(decisions.contains(&WakeDecisionKind::RestAgain));
    assert!(decisions.contains(&WakeDecisionKind::Continue));
}

#[tokio::test]
async fn infinite_mode_interrupts_rest_immediately_on_stop_file() {
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract_id, ws_root, eval_dir) =
        setup_infinite_harness(parent.path(), "T-INF-STOP");
    kernel
        .set_task_waiting("T-INF-STOP", "resting", "external signal")
        .unwrap();

    let stop_path = parent.path().join("data").join("STOP");
    let stop_clone = stop_path.clone();
    let stopper = thread::spawn(move || {
        thread::sleep(Duration::from_millis(120));
        std::fs::write(&stop_clone, b"stop\n").unwrap();
    });

    let eng = GeneralRsiEngine::new(kernel.clone());
    let cfg = InfiniteTargetLoopConfig {
        stage: AutonomousTargetLoopConfig {
            task_id: "T-INF-STOP".into(),
            goal_contract_id: contract_id,
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_dsh".into()),
            candidate_rel_path: "policy.json".into(),
            workspace_root: ws_root,
            eval_dir,
            bench_samples: 5,
            require_measurable_gain: true,
            min_relative_gain_override: Some(0.01),
            expected_artifact_name: "dsh-result.txt".into(),
            expected_artifact_kind: ArtifactKind::Report,
            max_generations: 1,
            max_steps: 1,
        },
        rest_duration: Duration::from_secs(30),
        generations_per_stage: 1,
        total_max_generations: None,
        max_cycles: None,
        stop_file: Some(stop_path),
        sleep_poll_interval: Duration::from_millis(20),
        wait_for_changes: false,
        sync_active_best_to: None,
    };

    let t0 = Instant::now();
    let rep = eng.run_infinite_target_loop(&sched, &cfg).await.unwrap();
    let elapsed = t0.elapsed();
    stopper.join().unwrap();

    assert!(
        elapsed < Duration::from_secs(2),
        "expected STOP file to interrupt 30s rest quickly, took {:?}",
        elapsed
    );
    assert_eq!(rep.stop_reason, "stop_file_detected");
    assert_eq!(
        rep.wake_history.last().unwrap().decision,
        WakeDecisionKind::Stop
    );
    let persisted: TargetLoopState = kernel
        .store
        .get_target_loop_state("T-INF-STOP")
        .unwrap()
        .unwrap();
    assert_eq!(persisted.phase, TargetLoopPhase::Stopped);
}

#[tokio::test]
async fn infinite_mode_waits_for_changes_when_saturated_and_wakes_on_revision() {
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract_id, ws_root, eval_dir) =
        setup_infinite_harness(parent.path(), "T-INF-CHG");

    let mut st = TargetLoopState {
        task_id: "T-INF-CHG".into(),
        goal_contract_id: contract_id.clone(),
        phase: TargetLoopPhase::Completed,
        current_attempt_id: None,
        locked_parent: None,
        last_work_item_id: None,
        last_operation_id: None,
        baseline_copy_sha256: None,
        pending_approval_version_id: None,
        last_attempt_issue: None,
        locked_target_path_sha256: None,
        steps_executed: 1,
        promotions: 1,
        consecutive_no_gain: 0,
        stop_reason: Some("max_generations_reached".into()),
        wake_reason: None,
        round_history: vec![],
        infinite_mode: true,
        rest_duration_secs: Some(0),
        next_wake_at: None,
        last_wake_decision: None,
        last_wake_reason: None,
        cycles_completed: 1,
        rest_cycles: 0,
        wake_history: vec![],
        last_change_fingerprint: None,
        updated_at: Utc::now(),
    };

    let cfg = InfiniteTargetLoopConfig {
        stage: AutonomousTargetLoopConfig {
            task_id: "T-INF-CHG".into(),
            goal_contract_id: contract_id,
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_dsh".into()),
            candidate_rel_path: "policy.json".into(),
            workspace_root: ws_root,
            eval_dir,
            bench_samples: 5,
            require_measurable_gain: true,
            min_relative_gain_override: Some(0.01),
            expected_artifact_name: "dsh-result.txt".into(),
            expected_artifact_kind: ArtifactKind::Report,
            max_generations: 1,
            max_steps: 1,
        },
        rest_duration: Duration::from_millis(80),
        generations_per_stage: 1,
        total_max_generations: None,
        max_cycles: Some(3),
        stop_file: Some(parent.path().join("data").join("STOP")),
        sleep_poll_interval: Duration::from_millis(20),
        wait_for_changes: true,
        sync_active_best_to: None,
    };

    let eng = GeneralRsiEngine::new(kernel.clone());
    let fp1 = eng.compute_change_fingerprint(&cfg).unwrap();
    st.last_change_fingerprint = Some(fp1);
    kernel
        .store
        .upsert_target_loop_state(&st, "SaturatedAtBaseline")
        .unwrap();

    // First wake sees unchanged fingerprint -> RestAgain; then background creates a new task,
    // flipping the fingerprint so the next wake decides Continue and runs a new stage.
    let k_bg = kernel.clone();
    let changer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(130));
        k_bg.create_task(base_task_params("T-NEW-TRIGGER")).unwrap();
    });

    let rep = eng.run_infinite_target_loop(&sched, &cfg).await.unwrap();
    changer.join().unwrap();

    assert!(rep.rest_cycles >= 1, "expected RestAgain while unchanged");
    assert!(
        rep.cycles_completed >= 1,
        "expected Continue after change flipped fingerprint"
    );
    assert!(
        rep.wake_history
            .iter()
            .any(|w| w.decision == WakeDecisionKind::RestAgain
                && w.reason == "no_changes_detected_resting"),
        "expected no_changes_detected_resting in wake_history: {:?}",
        rep.wake_history
    );
    assert!(rep
        .wake_history
        .iter()
        .any(|w| w.decision == WakeDecisionKind::Continue));
}

#[tokio::test]
async fn infinite_mode_wakes_immediately_on_pending_inbox_message() {
    use rsi_core::{TaskMessage, TaskMessageStatus};
    let parent = TempDir::new().unwrap();
    let (kernel, _sched, contract_id, ws_root, eval_dir) =
        setup_infinite_harness(parent.path(), "T-INF-INBOX");

    let cfg = InfiniteTargetLoopConfig {
        stage: AutonomousTargetLoopConfig {
            task_id: "T-INF-INBOX".into(),
            goal_contract_id: contract_id.clone(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_dsh".into()),
            candidate_rel_path: "policy.json".into(),
            workspace_root: ws_root,
            eval_dir,
            bench_samples: 5,
            require_measurable_gain: true,
            min_relative_gain_override: Some(0.01),
            expected_artifact_name: "dsh-result.txt".into(),
            expected_artifact_kind: ArtifactKind::Report,
            max_generations: 1,
            max_steps: 1,
        },
        rest_duration: Duration::from_secs(60),
        generations_per_stage: 1,
        total_max_generations: None,
        max_cycles: Some(2),
        stop_file: Some(parent.path().join("data").join("STOP")),
        sleep_poll_interval: Duration::from_millis(20),
        wait_for_changes: true,
        sync_active_best_to: None,
    };

    let eng = GeneralRsiEngine::new(kernel.clone());
    let fp = eng.compute_change_fingerprint(&cfg).unwrap();
    let st = TargetLoopState {
        task_id: "T-INF-INBOX".into(),
        goal_contract_id: contract_id,
        phase: TargetLoopPhase::Resting,
        current_attempt_id: None,
        locked_parent: None,
        last_work_item_id: None,
        last_operation_id: None,
        baseline_copy_sha256: None,
        pending_approval_version_id: None,
        last_attempt_issue: None,
        locked_target_path_sha256: None,
        steps_executed: 1,
        promotions: 0,
        consecutive_no_gain: 0,
        stop_reason: None,
        wake_reason: None,
        round_history: vec![],
        infinite_mode: true,
        rest_duration_secs: Some(60),
        next_wake_at: None,
        last_wake_decision: None,
        last_wake_reason: None,
        cycles_completed: 0,
        rest_cycles: 1,
        wake_history: vec![],
        last_change_fingerprint: Some(fp),
        updated_at: Utc::now(),
    };
    kernel
        .store
        .upsert_target_loop_state(&st, "RestingUnchanged")
        .unwrap();

    // Without inbox message, wait_for_changes=true with matching fingerprint rests again.
    let (dec1, reason1) = eng.evaluate_infinite_wake(&cfg, 0, None, None).unwrap();
    assert_eq!(dec1, WakeDecisionKind::RestAgain);
    assert_eq!(reason1, "no_changes_detected_resting");

    // Sending a Pending inbox message immediately flips wake decision to Continue.
    let now = Utc::now();
    kernel
        .store
        .insert_task_message(&TaskMessage {
            id: "tmsg_001".into(),
            task_id: "T-INF-INBOX".into(),
            sender: "owner".into(),
            body: "Update rules.md to always verify live state.".into(),
            status: TaskMessageStatus::Pending,
            reply: None,
            handled_by_run_id: None,
            created_at: now,
            updated_at: now,
        })
        .unwrap();

    assert!(
        rsi_storage::SqliteStore::has_pending_task_messages_readonly(
            &parent.path().join("data"),
            "T-INF-INBOX"
        )
        .unwrap()
    );
    let (dec2, reason2) = eng.evaluate_infinite_wake(&cfg, 0, None, None).unwrap();
    assert_eq!(dec2, WakeDecisionKind::Continue);
    assert!(reason2.starts_with("pending_inbox_messages"));
}

// Interrupt real transactions in a private SQLite instance. Only the local
// fixture bridge can run, and its counter survives closing the kernel.
async fn resume_interrupted_review(event: &str, wait: bool) {
    use rsi_core::{EvaluationVerdict, TaskMessage, TaskMessageStatus, WorkItemStatus};
    let id = "T-REVIEW";
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract_id, ws, eval) = setup_infinite_harness(parent.path(), id);
    let mut cfg = review_config(parent.path(), id, contract_id, ws, eval);
    cfg.max_cycles = None;
    cfg.wait_for_changes = wait;
    let data = parent.path().join("data");
    let turns = parent.path().join("turns.txt");
    let send = |k: &RuntimeKernel, mid: &str| {
        k.store
            .insert_task_message(&TaskMessage {
                id: mid.into(),
                task_id: id.into(),
                sender: "owner".into(),
                body: "Evaluate the candidate".into(),
                status: TaskMessageStatus::Pending,
                reply: None,
                handled_by_run_id: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            })
            .unwrap();
    };
    send(&kernel, "legacy");
    kernel.store.claim_pending_task_messages(id, None).unwrap();
    send(&kernel, "first");
    let conn = rusqlite::Connection::open(data.join("state.db")).unwrap();
    conn.execute_batch(&format!(
        "CREATE TRIGGER interrupt BEFORE INSERT ON events WHEN NEW.event_type='{event}'
         BEGIN SELECT RAISE(ABORT, 'interrupted review'); END;"
    ))
    .unwrap();
    let eng = GeneralRsiEngine::new(kernel.clone());
    let err = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("interrupted review"), "{err}");
    conn.execute_batch("DROP TRIGGER interrupt").unwrap();
    drop(conn);
    let before = kernel.store.get_target_loop_state(id).unwrap().unwrap();
    let attempt = before.current_attempt_id.unwrap();
    let work = before.last_work_item_id.unwrap();
    assert_eq!(
        kernel.store.get_work_item(&work).unwrap().status,
        WorkItemStatus::InReview
    );
    assert_eq!(
        kernel
            .store
            .list_task_messages(id, Some(TaskMessageStatus::Processing))
            .unwrap()
            .len(),
        2
    );
    assert_eq!(std::fs::read_to_string(&turns).unwrap(), "1");
    let providers = kernel.providers.clone();
    drop(eng);
    drop(kernel);
    let kernel = RuntimeKernel::open_with_providers(&data, providers).unwrap();
    let eng = GeneralRsiEngine::new(kernel.clone());
    if wait {
        let mut wrong = cfg.clone();
        wrong.stage.workspace_root = parent.path().join("different");
        let err = eng
            .run_infinite_wake_tick(&sched, &wrong, 0, &mut None, &mut None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("binding changed"));
        assert!(!wrong.stage.workspace_root.exists());
        let mut changed_target = cfg.clone();
        changed_target.stage.candidate_rel_path = "different.json".into();
        let err = eng
            .run_infinite_wake_tick(&sched, &changed_target, 0, &mut None, &mut None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("target path binding changed"));
        let mut op = kernel
            .store
            .list_operations(Some(id))
            .unwrap()
            .pop()
            .unwrap();
        op.state = rsi_core::OperationState::Unknown;
        kernel
            .store
            .update_operation(&op, "SimulateUncertainReceipt")
            .unwrap();
        let held = eng
            .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
            .await
            .unwrap();
        assert_eq!(held.decision, WakeDecisionKind::RestAgain);
        assert_eq!(held.reason, "unresolved_operation_pending");
        assert_eq!(
            kernel
                .store
                .get_target_loop_state(id)
                .unwrap()
                .unwrap()
                .current_attempt_id
                .as_ref(),
            Some(&attempt)
        );
        op.state = rsi_core::OperationState::Confirmed;
        kernel
            .store
            .update_operation(&op, "SimulateReceiptArrival")
            .unwrap();
        kernel.set_task_waiting(id, "hold", "release").unwrap();
        let rest = eng
            .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
            .await
            .unwrap();
        assert_eq!(rest.decision, WakeDecisionKind::RestAgain);
        let mut task = kernel.store.get_task(id).unwrap();
        task.status = TaskStatus::Active;
        task.waiting_reason = None;
        task.unblock_condition = None;
        kernel.store.upsert_task(&task, "Released").unwrap();
        let mut st = kernel.store.get_target_loop_state(id).unwrap().unwrap();
        st.last_change_fingerprint = Some(eng.compute_change_fingerprint(&cfg).unwrap());
        kernel
            .store
            .upsert_target_loop_state(&st, "Unchanged")
            .unwrap();
    }
    let recovered = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap();
    assert_eq!(recovered.steps_executed, 1);
    assert_eq!(
        std::fs::read_to_string(&turns).unwrap(),
        "1",
        "duplicate dispatch"
    );
    let state = kernel.store.get_target_loop_state(id).unwrap().unwrap();
    assert!(state.current_attempt_id.is_none());
    assert_eq!(state.round_history.len(), 1);
    let first = &state.round_history[0];
    assert_eq!(first.attempt_id, attempt);
    assert_eq!(first.work_item_id, work);
    assert_eq!(first.decision_verdict, EvaluationVerdict::Rejected);
    assert_eq!(
        kernel.store.get_work_item(&work).unwrap().status,
        WorkItemStatus::Rejected
    );
    let messages = kernel.store.list_task_messages(id, None).unwrap();
    assert_eq!(messages[0].status, TaskMessageStatus::Processing);
    assert!(messages[0].handled_by_run_id.is_none());
    assert_eq!(messages[1].status, TaskMessageStatus::Rejected);
    assert_eq!(messages[1].handled_by_run_id, first.run_id);
    let candidate = first.candidate_version_id.as_ref().unwrap();
    if wait {
        assert_eq!(
            eng.evaluate_infinite_wake(&cfg, 1, None, None).unwrap().0,
            WakeDecisionKind::RestAgain
        );
    }
    send(&kernel, "second");
    let next = eng
        .run_infinite_wake_tick(&sched, &cfg, 1, &mut None, &mut None)
        .await
        .unwrap();
    assert_eq!(next.steps_executed, 1);
    assert_eq!(std::fs::read_to_string(&turns).unwrap(), "2");
    let after = kernel.store.get_target_loop_state(id).unwrap().unwrap();
    assert_eq!(
        (
            after.steps_executed,
            after.promotions,
            after.round_history.len()
        ),
        (2, 0, 2)
    );
    let second = &after.round_history[1];
    assert_ne!(second.attempt_id, attempt);
    assert_eq!(second.parent_version_id, first.next_active_best_version_id);
    let wi2 = kernel.store.get_work_item(&second.work_item_id).unwrap();
    assert!(wi2.description.contains(candidate));
    assert_eq!(wi2.status, WorkItemStatus::Rejected);
    assert_eq!(kernel.store.list_work_items_for_task(id).unwrap().len(), 2);
    assert_eq!(kernel.store.list_runs_for_task(id).unwrap().len(), 2);
    let evaluations = kernel.store.list_evaluations_for_task(id).unwrap();
    assert_eq!(evaluations.len(), 2);
    let experiments = kernel.store.list_experiment_records_for_task(id).unwrap();
    assert_eq!(experiments.len(), 3); // Frozen baseline plus exactly two comparisons.
    assert_eq!(
        experiments
            .iter()
            .filter(|e| e.parent_version_id == e.candidate_version_id)
            .count(),
        1
    );
    let ops = kernel.store.list_operations(Some(id)).unwrap();
    assert_eq!(ops.len(), 2);
    for round in &after.round_history {
        let evaluation = evaluations
            .iter()
            .find(|e| e.work_item_id == round.work_item_id)
            .unwrap();
        let experiment = experiments
            .iter()
            .find(|e| e.evaluation_id == evaluation.id)
            .unwrap();
        assert_eq!(experiment.parent_version_id, round.parent_version_id);
        assert_eq!(
            Some(&experiment.candidate_version_id),
            round.candidate_version_id.as_ref()
        );
        assert_eq!(experiment.evidence_ids, evaluation.evidence_ids);
        assert!(!experiment.evidence_ids.is_empty() && !experiment.gain_confirmed);
        let op = ops
            .iter()
            .find(|o| Some(&o.id) == round.operation_id.as_ref())
            .unwrap();
        assert_eq!(op.dispatch_attempts, 1);
        assert_eq!(op.run_id, round.run_id);
    }
}

#[tokio::test]
async fn review_survives_wait_after_provider_completion() {
    resume_interrupted_review("Evaluating", true).await;
}

#[tokio::test]
async fn review_reconciles_item_after_failed_status_write() {
    resume_interrupted_review("StepRejected", false).await;
}

#[tokio::test]
async fn review_consumes_committed_decision_only_once() {
    resume_interrupted_review("RoundCompleted", false).await;
}

#[tokio::test]
async fn review_records_committed_promotion_at_cap_without_new_work() {
    let id = "T-REVIEW-CAP";
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract_id, ws, eval) = setup_infinite_harness(parent.path(), id);
    let mut cfg = review_config(parent.path(), id, contract_id, ws, eval);
    cfg.stage.min_relative_gain_override = Some(0.01);
    cfg.stage.bench_samples = 12;
    cfg.total_max_generations = Some(1);
    cfg.generations_per_stage = 3;
    let bridge = parent.path().join("inf_bridge.py");
    let code = std::fs::read_to_string(&bridge)
        .unwrap()
        .replace("if n == 1:", "if False:");
    std::fs::write(bridge, code).unwrap();
    let conn = rusqlite::Connection::open(parent.path().join("data/state.db")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER interrupt BEFORE INSERT ON events WHEN NEW.event_type='StepAccepted'
         BEGIN SELECT RAISE(ABORT, 'interrupted promotion'); END;",
    )
    .unwrap();
    let eng = GeneralRsiEngine::new(kernel.clone());
    let err = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("interrupted promotion"), "{err}");
    conn.execute_batch("DROP TRIGGER interrupt").unwrap();
    let ptr = kernel.store.get_task_best_pointer(id).unwrap().unwrap();
    assert_eq!(ptr.confirmed_gain_generations, 1);
    let checkpoint = kernel.store.get_target_loop_state(id).unwrap().unwrap();
    let work = checkpoint.last_work_item_id.unwrap();
    assert_eq!(
        kernel.store.get_work_item(&work).unwrap().status,
        rsi_core::WorkItemStatus::InReview
    );
    let stop = cfg.stop_file.as_ref().unwrap();
    std::fs::write(stop, "stop").unwrap();
    let stopped = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap();
    assert_eq!(stopped.decision, WakeDecisionKind::Stop);
    assert_eq!(stopped.reason, "stop_file_detected");
    std::fs::remove_file(stop).unwrap();
    let eval = kernel
        .store
        .list_evaluations_for_task(id)
        .unwrap()
        .pop()
        .unwrap();
    let original = kernel
        .store
        .list_evidences_for_work_item(&work)
        .unwrap()
        .into_iter()
        .find(|ev| eval.evidence_ids.contains(&ev.id))
        .unwrap();
    let mut refuted = original.clone();
    refuted.verification = rsi_core::VerificationStatus::Refuted;
    kernel
        .store
        .update_evidence(&refuted, "RefutedForTest")
        .unwrap();
    let err = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("invalid comparison evidence"));
    assert_eq!(
        kernel
            .store
            .get_target_loop_state(id)
            .unwrap()
            .unwrap()
            .promotions,
        0
    );
    kernel
        .store
        .update_evidence(&original, "RestoredForTest")
        .unwrap();
    let recovered = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap();
    assert_eq!((recovered.steps_executed, recovered.promotions), (1, 1));
    let state = kernel.store.get_target_loop_state(id).unwrap().unwrap();
    assert_eq!(
        (
            state.steps_executed,
            state.promotions,
            state.round_history.len()
        ),
        (1, 1, 1)
    );
    let record = &state.round_history[0];
    assert_eq!(record.work_item_id, work);
    assert_eq!(
        record.candidate_version_id.as_ref(),
        Some(&ptr.active_best_version_id)
    );
    assert_eq!(
        record.artifact_sha256.as_ref(),
        Some(&ptr.active_best_sha256)
    );
    assert!(record.holdout_passed && record.promoted);
    assert_eq!(
        kernel.store.get_work_item(&work).unwrap().status,
        rsi_core::WorkItemStatus::Accepted
    );
    let (decision, reason) = eng.evaluate_infinite_wake(&cfg, 1, None, None).unwrap();
    assert_eq!(decision, WakeDecisionKind::Stop);
    assert!(reason.starts_with("total_max_generations_reached"));
    assert_eq!(
        kernel
            .store
            .get_task_best_pointer(id)
            .unwrap()
            .unwrap()
            .version,
        ptr.version
    );
    assert_eq!(
        std::fs::read_to_string(parent.path().join("turns.txt")).unwrap(),
        "1"
    );
    assert_eq!(kernel.store.list_evaluations_for_task(id).unwrap().len(), 1);
}

#[tokio::test]
async fn inbox_survives_capacity_wait_and_atomic_settlement_failure() {
    use rsi_core::{TaskMessage, TaskMessageStatus, WorkItemStatus};
    let id = "T-CLAIM";
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract, ws, eval) = setup_infinite_harness(parent.path(), id);
    let mut cfg = review_config(parent.path(), id, contract, ws, eval);
    cfg.stage.assigned_agent_id = None;
    cfg.wait_for_changes = true;
    let mut agent = kernel.store.get_agent("agt_dsh").unwrap();
    agent.active = false;
    kernel.store.upsert_agent(&agent, "Unavailable").unwrap();
    kernel
        .store
        .insert_task_message(&TaskMessage {
            id: "msg".into(),
            task_id: id.into(),
            sender: "owner".into(),
            body: "Update rules".into(),
            status: TaskMessageStatus::Pending,
            reply: None,
            handled_by_run_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .unwrap();
    let eng = GeneralRsiEngine::new(kernel.clone());
    let tick = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap();
    assert_eq!(tick.reason, "awaiting_resource");
    let message = || {
        kernel
            .store
            .list_task_messages(id, None)
            .unwrap()
            .pop()
            .unwrap()
    };
    assert_eq!(message().status, TaskMessageStatus::Processing);
    let state = kernel.store.get_target_loop_state(id).unwrap().unwrap();
    assert_eq!(
        kernel
            .store
            .resume_attempt_messages(id, state.current_attempt_id.as_deref().unwrap())
            .unwrap()
            .0,
        [message()]
    );
    assert!(kernel.store.list_runs_for_task(id).unwrap().is_empty());
    let work = state.last_work_item_id.unwrap();
    let bridge = parent.path().join("inf_bridge.py");
    let code = std::fs::read_to_string(&bridge).unwrap().replace(
        "cand.write_text(json.dumps(pol))",
        "(workdir / 'rules.md').write_text('Updated rules')",
    );
    std::fs::write(bridge, code).unwrap();
    agent.active = true;
    kernel.store.upsert_agent(&agent, "Available").unwrap();
    let conn = rusqlite::Connection::open(parent.path().join("data/state.db")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER interrupt BEFORE INSERT ON events
         WHEN NEW.entity_type='TargetLoopState' AND NEW.event_type='InboxApplied'
         BEGIN SELECT RAISE(ABORT, 'interrupted settlement'); END;",
    )
    .unwrap();
    let err = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("interrupted settlement"), "{err}");
    conn.execute_batch("DROP TRIGGER interrupt").unwrap();
    assert_eq!(message().status, TaskMessageStatus::Processing);
    assert_eq!(
        kernel.store.get_work_item(&work).unwrap().status,
        WorkItemStatus::InReview
    );
    let done = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap();
    assert_eq!(done.steps_executed, 1);
    assert_eq!(message().status, TaskMessageStatus::Applied);
    assert_eq!(
        kernel.store.get_work_item(&work).unwrap().status,
        WorkItemStatus::Accepted
    );
    assert_eq!(kernel.store.list_work_items_for_task(id).unwrap().len(), 1);
    assert_eq!(
        std::fs::read_to_string(parent.path().join("turns.txt")).unwrap(),
        "1"
    );
}

#[tokio::test]
async fn owner_hold_survives_stop_and_restart() {
    let id = "T-PENDING";
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract, ws, eval) = setup_infinite_harness(parent.path(), id);
    let mut cfg = review_config(parent.path(), id, contract, ws, eval);
    cfg.stage.min_relative_gain_override = Some(0.01);
    cfg.stage.bench_samples = 12;
    kernel
        .set_task_autonomous_config(
            &rsi_core::TaskAutonomousConfig {
                task_id: id.into(),
                domain_pack_id: sched.domain_id().into(),
                allow_auto_adopt_target: false,
                allow_kernel_upgrade: false,
                require_measurable_gain: true,
                max_generations: 3,
                max_consecutive_no_gain: 1,
                max_rework_per_root: 2,
                verifier_program: None,
                verifier_args: vec![],
                eval_suite_ref: None,
                updated_at: Utc::now(),
            },
            &owner(),
        )
        .unwrap();
    let eng = GeneralRsiEngine::new(kernel.clone());
    let first = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap();
    assert_eq!(first.reason, "awaiting_owner_approval");
    let hold = kernel
        .store
        .get_target_loop_state(id)
        .unwrap()
        .unwrap()
        .pending_approval_version_id;
    assert!(hold.is_some());
    let stop = cfg.stop_file.as_ref().unwrap();
    std::fs::write(stop, "stop").unwrap();
    let stopped = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap();
    assert_eq!(stopped.decision, WakeDecisionKind::Stop);
    std::fs::remove_file(stop).unwrap();
    let resumed = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap();
    assert_eq!(resumed.reason, "awaiting_owner_approval");
    assert_eq!(resumed.decision, WakeDecisionKind::RestAgain);
    let bounded = eng
        .run_autonomous_target_loop(&sched, &cfg.stage)
        .await
        .unwrap();
    assert_eq!(bounded.stop_reason, "awaiting_owner_approval");
    assert_eq!(
        kernel
            .store
            .get_target_loop_state(id)
            .unwrap()
            .unwrap()
            .pending_approval_version_id,
        hold
    );
    assert_eq!(
        std::fs::read_to_string(parent.path().join("turns.txt")).unwrap(),
        "1"
    );
}

async fn check_resumed_configuration(wait_for_capacity: bool) {
    let id = "T-RECONFIGURED";
    let parent = TempDir::new().unwrap();
    let (kernel, sched, contract, ws, eval) = setup_infinite_harness(parent.path(), id);
    let rules = ws.join("rules").join(format!("{id}.md"));
    let mut org = rsi_core::TaskOrgState {
        task_id: id.into(),
        workspace_root: ws.display().to_string(),
        worktree_path: None,
        dsh_state_dir: None,
        lead_session_id: Some("original".into()),
        runner_pid: None,
        roles: vec![],
        updated_at: Utc::now(),
    };
    kernel.store.upsert_task_org_state(&org).unwrap();
    let mut cfg = review_config(parent.path(), id, contract, ws, eval);
    let eng = GeneralRsiEngine::new(kernel.clone());
    if wait_for_capacity {
        cfg.stage.assigned_agent_id = None;
        let mut agent = kernel.store.get_agent("agt_dsh").unwrap();
        agent.active = false;
        kernel.store.upsert_agent(&agent, "Unavailable").unwrap();
        let tick = eng
            .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
            .await
            .unwrap();
        assert_eq!(tick.reason, "awaiting_resource");
        agent.active = true;
        kernel.store.upsert_agent(&agent, "Available").unwrap();
    } else {
        let conn = rusqlite::Connection::open(parent.path().join("data/state.db")).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER interrupt BEFORE INSERT ON events WHEN NEW.event_type='Evaluating'
         BEGIN SELECT RAISE(ABORT, 'stop after generation'); END;",
        )
        .unwrap();
        let err = eng
            .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("stop after generation"));
        conn.execute_batch("DROP TRIGGER interrupt").unwrap();
    }
    org.lead_session_id = Some("new".into());
    kernel.store.upsert_task_org_state(&org).unwrap();
    std::fs::write(&rules, "new rules").unwrap();
    let recovered = eng
        .run_infinite_wake_tick(&sched, &cfg, 0, &mut None, &mut None)
        .await
        .unwrap();
    assert_eq!(recovered.steps_executed, 1);
    assert_eq!(std::fs::read_to_string(rules).unwrap(), "new rules");
    assert_eq!(
        kernel
            .store
            .get_task_org_state(id)
            .unwrap()
            .unwrap()
            .lead_session_id,
        org.lead_session_id
    );
    assert_eq!(
        std::fs::read_to_string(parent.path().join("turns.txt")).unwrap(),
        "1"
    );
}

#[tokio::test]
async fn review_does_not_replay_old_task_configuration() {
    check_resumed_configuration(false).await;
}

#[tokio::test]
async fn capacity_wait_does_not_replay_old_task_configuration() {
    check_resumed_configuration(true).await;
}
