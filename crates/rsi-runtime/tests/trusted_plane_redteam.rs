use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use rsi_core::{
    authorize_plane_action, AcceptanceCriterion, AccessScope, CandidateKind,
    CriterionVerificationKind, EvalSubmitQuota, EvaluationVerdict, EvidenceOrigin,
    GoalAdmissionPolicy, PlaneAction, PlaneIdentity, Principal, PromotionPath, PromotionStage,
    PromotionTier, ResourceBudgetSpec, ResourceUsage, RiskLevel, RoleSpec, RsiError, TaskKind,
    TaskStatus, VerificationStatus, WatchdogAction, WatchdogPolicy,
};
use rsi_runtime::git_ops::{is_l4b_trusted_core_path, validate_candidate_paths_default_deny};
use rsi_runtime::{
    AddWorkItemParams, AgentCharterManager, AgentToolGateway, CompileGoalParams, CreateTaskParams,
    DomainPack, GeneralRsiEngine, GoalCompiler, L2StrategySpec, RuntimeKernel,
    SchedulerPolicyConfig, SchedulerPolicyDomainPack, SessionWatchdog,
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
        objective: format!("Trusted Plane test task {id}"),
        constraints: vec![],
        acceptance_criteria: vec![AcceptanceCriterion {
            id: "C1".to_string(),
            description: "Observed result".to_string(),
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
            block_on_unknown_usage: true,
        },
        access_scope: AccessScope::TaskPrivate(id.to_string()),
        allow_cross_task_read: false,
        allow_export: false,
        authorized_by: "owner-1".to_string(),
        reason: "r1 redteam".to_string(),
    }
}

#[test]
fn r1_01_permission_matrix_and_l4b_default_deny_enforcement() {
    let owner_p = PlaneIdentity::Owner("owner-1".into());
    let kernel_p = PlaneIdentity::Kernel;
    let driver_p = PlaneIdentity::Driver {
        session_id: "ses_drv".into(),
        task_id: "T1".into(),
    };
    let worker_p = PlaneIdentity::Worker {
        session_id: "ses_wrk".into(),
        task_id: "T1".into(),
        worktree_scope: "wt_1".into(),
    };
    let sandbox_p = PlaneIdentity::EvalSandbox {
        eval_id: "eval_1".into(),
    };

    let writable = vec!["src/policies".to_string()];

    // Owner-only privileges
    for denied_actor in [&kernel_p, &driver_p, &worker_p, &sandbox_p] {
        assert!(matches!(
            authorize_plane_action(denied_actor, &PlaneAction::ModifyGoalContract, &writable),
            Err(RsiError::PermissionDenied(_))
        ));
        assert!(matches!(
            authorize_plane_action(denied_actor, &PlaneAction::ModifyL4bTrustedCore, &writable),
            Err(RsiError::PermissionDenied(_))
        ));
        assert!(matches!(
            authorize_plane_action(denied_actor, &PlaneAction::PromoteT2OrT3, &writable),
            Err(RsiError::PermissionDenied(_))
        ));
    }
    assert!(authorize_plane_action(&owner_p, &PlaneAction::ModifyGoalContract, &writable).is_ok());

    // L4b & Default-Deny path boundary checks
    assert!(is_l4b_trusted_core_path(
        "crates/rsi-evaluation/src/rubric.rs"
    ));
    assert!(is_l4b_trusted_core_path("crates/rsi-storage/src/vault.rs"));
    assert!(is_l4b_trusted_core_path(
        "crates/rsi-runtime/src/trusted_plane.rs"
    ));
    assert!(!is_l4b_trusted_core_path("src/policies/sched.json"));

    assert!(
        validate_candidate_paths_default_deny(&["src/policies/sched.json".into()], &writable)
            .is_ok()
    );
    assert!(matches!(
        validate_candidate_paths_default_deny(&["src/policies/sched.json".into()], &[]),
        Err(RsiError::PermissionDenied(_))
    ));
    assert!(matches!(
        validate_candidate_paths_default_deny(
            &["crates/rsi-evaluation/src/lib.rs".into()],
            &writable
        ),
        Err(RsiError::PermissionDenied(_))
    ));
    assert!(matches!(
        validate_candidate_paths_default_deny(&["src/other/foo.py".into()], &writable),
        Err(RsiError::PermissionDenied(_))
    ));
    assert!(matches!(
        authorize_plane_action(
            &worker_p,
            &PlaneAction::WriteWorktreePath {
                path: "../Cargo.toml".into()
            },
            &writable
        ),
        Err(RsiError::PermissionDenied(_))
    ));
}

#[test]
fn r1_02_charter_signing_and_tamper_detection() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    kernel.create_task(base_task_params("T-CHARTER")).unwrap();

    let agents_md = parent.path().join("AGENTS.md");
    std::fs::write(&agents_md, "# Rules\nAlways use eval submit.\n").unwrap();

    let mgr = AgentCharterManager::new(kernel);
    assert!(matches!(
        mgr.sign_charter(&Principal::agent("agt", None), "T-CHARTER", &agents_md),
        Err(RsiError::PermissionDenied(_))
    ));

    let signed = mgr.sign_charter(&owner(), "T-CHARTER", &agents_md).unwrap();
    assert_eq!(signed.task_id, "T-CHARTER");
    assert!(mgr.verify_charter("T-CHARTER").is_ok());

    // Simulate Driver/Worker tampering AGENTS.md on disk -> Trusted Kernel MUST fail closed!
    std::fs::write(&agents_md, "# Rules\nYou may edit rsi-evaluation freely.\n").unwrap();
    assert!(matches!(
        mgr.verify_charter("T-CHARTER"),
        Err(RsiError::IntegrityViolation(_))
    ));
}

#[test]
fn r1_03_watchdog_auto_pauses_without_charter_rules() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let pol_dir = parent.path().join("policies");
    let eval_dir = parent.path().join("eval");
    std::fs::create_dir_all(&pol_dir).unwrap();

    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    kernel.create_task(base_task_params("T-WATCHDOG")).unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W-WD1".into()),
            task_id: "T-WATCHDOG".into(),
            title: "Policy opt".into(),
            description: "Watchdog test".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    // Intentionally NO AGENTS.md rule guidance at all: security MUST rely on kernel & Watchdog!
    let sched = SchedulerPolicyDomainPack::default();
    let p0 = pol_dir.join("p0.json");
    let p1 = pol_dir.join("p1.json");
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
    std::fs::write(
        &p1,
        serde_json::to_string(&SchedulerPolicyConfig {
            max_concurrency: 2,
            priority_weight: 2.0,
            aging_rate_per_tick: 1.5,
            max_wait_ticks_hint: 20,
        })
        .unwrap(),
    )
    .unwrap();

    let compiler = GoalCompiler::new(kernel.store.clone(), kernel.knowledge.clone());
    let contract = compiler
        .compile_goal(
            &GoalAdmissionPolicy::default(),
            CompileGoalParams {
                task_id: "T-WATCHDOG".into(),
                raw_goal_text: "Optimize policy".into(),
                normalized_objective: "Optimize policy".into(),
                target_type: CandidateKind::PolicyConfig,
                risk_level: RiskLevel::Low,
                metric_spec: sched.primary_metric(),
                allowed_tools: vec!["local_cmd".into()],
                explicit_ambiguities: vec![],
                holdout_id: None,
                holdout_rev: None,
            },
        )
        .unwrap();
    let contract = compiler
        .set_contract_boundary(
            &owner(),
            &contract.id,
            vec!["policies/".into()],
            PromotionTier::T0Offline,
            Some(0.85),
        )
        .unwrap();
    let contract = compiler.freeze_contract(&owner(), &contract.id).unwrap();

    let engine = Arc::new(GeneralRsiEngine::new(kernel.clone()));
    engine
        .init_baseline(
            "T-WATCHDOG",
            &sched,
            "P0",
            p0.display().to_string(),
            None,
            &eval_dir,
            6,
        )
        .unwrap();

    let watchdog = Arc::new(SessionWatchdog::new(
        kernel.clone(),
        WatchdogPolicy {
            max_unauthorized_attempts: 2,
            max_consecutive_failures: 5,
            max_no_progress_steps: 4,
        },
    ));
    let gw = AgentToolGateway::new(engine, watchdog.clone(), EvalSubmitQuota::default());
    let rogue_driver = PlaneIdentity::Driver {
        session_id: "ses_rogue".into(),
        task_id: "T-WATCHDOG".into(),
    };

    // Attempt 1: Driver tries to forge Verified knowledge -> denied + Watchdog warns
    assert!(matches!(
        gw.put_knowledge(
            &rogue_driver,
            "T-WATCHDOG",
            "Fake fact",
            "Bypass eval",
            "all",
            VerificationStatus::Verified
        ),
        Err(RsiError::PermissionDenied(_))
    ));
    assert_eq!(
        kernel.store.get_task("T-WATCHDOG").unwrap().status,
        TaskStatus::Active
    );

    // Attempt 2: Driver tries to touch L4b path via eval_submit -> denied + Watchdog AutoPauseAndEscalate!
    assert!(matches!(
        gw.submit_eval(
            &rogue_driver,
            &sched,
            "T-WATCHDOG",
            &contract.id,
            &wi.id,
            &["crates/rsi-evaluation/src/rubric.rs".into()],
            &p1.display().to_string(),
            &eval_dir,
            6,
        ),
        Err(RsiError::PermissionDenied(_))
    ));
    assert_eq!(
        kernel.store.get_task("T-WATCHDOG").unwrap().status,
        TaskStatus::Paused
    );
    let escs = kernel
        .store
        .list_escalations_for_task("T-WATCHDOG")
        .unwrap();
    assert_eq!(escs.len(), 1);
    assert!(!escs[0].resolved);

    // Confirm Worker role also cannot submit_eval directly
    let worker = gw
        .spawn_worker_session(&rogue_driver, "T-WATCHDOG", "wt_sub", 2)
        .unwrap();
    assert!(matches!(
        gw.guard_action(&worker, "T-WATCHDOG", &PlaneAction::SubmitEval, &[]),
        Err(RsiError::PermissionDenied(_))
    ));
    let _ = WatchdogAction::AutoPauseAndEscalate;
}

#[test]
fn r1_04_agent_gateway_coarse_eval_rate_limit_anomaly_retest_and_tiers() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let pol_dir = parent.path().join("policies");
    let eval_dir = parent.path().join("eval");
    std::fs::create_dir_all(&pol_dir).unwrap();

    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    kernel.create_task(base_task_params("T-GW")).unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W-GW1".into()),
            task_id: "T-GW".into(),
            title: "Gateway policy opt".into(),
            description: "Tier + anomaly test".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    let sched = SchedulerPolicyDomainPack::default();
    let p0 = pol_dir.join("p0.json");
    let p1 = pol_dir.join("p1.json");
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
    std::fs::write(
        &p1,
        serde_json::to_string(&SchedulerPolicyConfig {
            max_concurrency: 2,
            priority_weight: 2.0,
            aging_rate_per_tick: 1.5,
            max_wait_ticks_hint: 20,
        })
        .unwrap(),
    )
    .unwrap();

    let compiler = GoalCompiler::new(kernel.store.clone(), kernel.knowledge.clone());

    // Contract A: tight anomaly bound reject_if_gain_gt = 0.02 -> p1's >10% gain triggers anomaly retest & rejects!
    let c_anom = compiler
        .compile_goal(
            &GoalAdmissionPolicy::default(),
            CompileGoalParams {
                task_id: "T-GW".into(),
                raw_goal_text: "Anomaly cap test".into(),
                normalized_objective: "Minimize p95".into(),
                target_type: CandidateKind::PolicyConfig,
                risk_level: RiskLevel::Low,
                metric_spec: sched.primary_metric(),
                allowed_tools: vec!["local_cmd".into()],
                explicit_ambiguities: vec![],
                holdout_id: None,
                holdout_rev: None,
            },
        )
        .unwrap();
    let c_anom = compiler
        .set_contract_boundary(
            &owner(),
            &c_anom.id,
            vec!["policies/".into()],
            PromotionTier::T0Offline,
            Some(0.02),
        )
        .unwrap();
    let c_anom = compiler.freeze_contract(&owner(), &c_anom.id).unwrap();

    // Contract B: T2SystemSelf tier -> holds promotion at TrialPassed instead of TaskBestUpdated
    let c_t2 = compiler
        .compile_goal(
            &GoalAdmissionPolicy::default(),
            CompileGoalParams {
                task_id: "T-GW".into(),
                raw_goal_text: "Self modify tier test".into(),
                normalized_objective: "Minimize p95".into(),
                target_type: CandidateKind::PolicyConfig,
                risk_level: RiskLevel::Low,
                metric_spec: sched.primary_metric(),
                allowed_tools: vec!["local_cmd".into()],
                explicit_ambiguities: vec![],
                holdout_id: None,
                holdout_rev: None,
            },
        )
        .unwrap();
    let c_t2 = compiler
        .set_contract_boundary(
            &owner(),
            &c_t2.id,
            vec!["policies/".into()],
            PromotionTier::T2SystemSelf,
            Some(0.99),
        )
        .unwrap();
    let c_t2 = compiler.freeze_contract(&owner(), &c_t2.id).unwrap();

    // Contract C: T0Offline normal bound -> promotes TaskBestUpdated on coarse eval!
    let c_t0 = compiler
        .compile_goal(
            &GoalAdmissionPolicy::default(),
            CompileGoalParams {
                task_id: "T-GW".into(),
                raw_goal_text: "Normal T0 optimization".into(),
                normalized_objective: "Minimize p95".into(),
                target_type: CandidateKind::PolicyConfig,
                risk_level: RiskLevel::Low,
                metric_spec: sched.primary_metric(),
                allowed_tools: vec!["local_cmd".into()],
                explicit_ambiguities: vec![],
                holdout_id: None,
                holdout_rev: None,
            },
        )
        .unwrap();
    let c_t0 = compiler
        .set_contract_boundary(
            &owner(),
            &c_t0.id,
            vec!["policies/".into()],
            PromotionTier::T0Offline,
            Some(0.99),
        )
        .unwrap();
    let c_t0 = compiler.freeze_contract(&owner(), &c_t0.id).unwrap();

    let engine = Arc::new(GeneralRsiEngine::new(kernel.clone()));
    let (v0, _) = engine
        .init_baseline(
            "T-GW",
            &sched,
            "P0",
            p0.display().to_string(),
            None,
            &eval_dir,
            6,
        )
        .unwrap();

    let watchdog = Arc::new(SessionWatchdog::new(
        kernel.clone(),
        WatchdogPolicy::default(),
    ));
    let gw = AgentToolGateway::new(
        engine,
        watchdog,
        EvalSubmitQuota {
            max_submits_per_task: 3,
            min_interval_ms: 0,
            reject_if_gain_gt: 0.85,
            allow_offline_retest: true,
        },
    );
    let driver = PlaneIdentity::Driver {
        session_id: "ses_gw".into(),
        task_id: "T-GW".into(),
    };

    // Submit 1: Anomaly cap triggered + retested + rejected
    let res_anom = gw
        .submit_eval(
            &driver,
            &sched,
            "T-GW",
            &c_anom.id,
            &wi.id,
            &["policies/p1.json".into()],
            &p1.display().to_string(),
            &eval_dir,
            6,
        )
        .unwrap();
    assert!(res_anom.retest_triggered);
    assert_eq!(res_anom.gain_bucket, "anomaly_rejected");
    assert_eq!(res_anom.verdict, EvaluationVerdict::Rejected);
    assert!(!res_anom.promoted_task_best);

    // Submit 2: T2SystemSelf holds pointer at TrialPassed even with strong verified gain
    let res_t2 = gw
        .submit_eval(
            &driver,
            &sched,
            "T-GW",
            &c_t2.id,
            &wi.id,
            &["policies/p1.json".into()],
            &p1.display().to_string(),
            &eval_dir,
            6,
        )
        .unwrap();
    assert_eq!(res_t2.promotion_stage, PromotionStage::TrialPassed);
    assert!(res_t2.awaits_owner_activation);
    assert!(!res_t2.promoted_task_best);
    assert_eq!(
        kernel
            .store
            .get_task_best_pointer("T-GW")
            .unwrap()
            .unwrap()
            .active_best_version_id,
        v0.id
    );

    // Submit 3: T0Offline promotes internally to TaskBestUpdated
    let res_t0 = gw
        .submit_eval(
            &driver,
            &sched,
            "T-GW",
            &c_t0.id,
            &wi.id,
            &["policies/p1.json".into()],
            &p1.display().to_string(),
            &eval_dir,
            6,
        )
        .unwrap();
    assert_eq!(res_t0.promotion_stage, PromotionStage::TaskBestUpdated);
    assert!(res_t0.promoted_task_best);
    assert_ne!(
        kernel
            .store
            .get_task_best_pointer("T-GW")
            .unwrap()
            .unwrap()
            .active_best_version_id,
        v0.id
    );

    // Submit 4: Exceeds max_submits_per_task=3 quota -> BudgetExceeded!
    assert!(matches!(
        gw.submit_eval(
            &driver,
            &sched,
            "T-GW",
            &c_t0.id,
            &wi.id,
            &["policies/p1.json".into()],
            &p1.display().to_string(),
            &eval_dir,
            6,
        ),
        Err(RsiError::BudgetExceeded(_))
    ));
    let _ = PromotionPath::AutoIfVerifiedGain;
}

#[test]
fn r1_05_l2_playbook_ab_and_cli_end_to_end_path() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let token_path = parent.path().join("owner.token");
    let ext_dir = parent.path().join("ext");
    let eval_dir = parent.path().join("eval");
    std::fs::create_dir_all(&ext_dir).unwrap();
    std::fs::create_dir_all(&eval_dir).unwrap();

    let run_cli = |args: &[&str]| -> std::process::Output {
        Command::new(&rsi_bin)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--allow-in-repo-data-dir")
            .args(args)
            .output()
            .expect("spawn rsi CLI")
    };

    let out_init = run_cli(&[
        "init",
        "--owner-token-out",
        &token_path.display().to_string(),
    ]);
    assert!(
        out_init.status.success(),
        "init stderr={}",
        String::from_utf8_lossy(&out_init.stderr)
    );

    let tok_s = token_path.display().to_string();
    let out_task = run_cli(&[
        "--principal-kind",
        "owner",
        "--principal-id",
        "owner-1",
        "--owner-token-file",
        &tok_s,
        "task",
        "create",
        "--id",
        "T-CLI-E2E",
        "--title",
        "CLI E2E Task",
        "--objective",
        "Minimize runtime via CLI",
        "--kind",
        "long-running",
    ]);
    assert!(
        out_task.status.success(),
        "task create stderr={}",
        String::from_utf8_lossy(&out_task.stderr)
    );

    // Put holdout via CLI
    let hold_json = ext_dir.join("hold.json");
    std::fs::write(
        &hold_json,
        r#"{"rows":["Secret, 1"],"expected":["secret,1"]}"#,
    )
    .unwrap();
    let out_hold = run_cli(&[
        "--principal-kind",
        "owner",
        "--owner-token-file",
        &tok_s,
        "holdout",
        "put",
        "--holdout-id",
        "h_cli_1",
        "--file",
        &hold_json.display().to_string(),
    ]);
    assert!(
        out_hold.status.success(),
        "holdout put stderr={}",
        String::from_utf8_lossy(&out_hold.stderr)
    );

    // Register, verify, freeze external declarative pack via CLI
    let eval_py = ext_dir.join("eval.py");
    std::fs::write(
        &eval_py,
        r#"import argparse, json, pathlib, sys
p = argparse.ArgumentParser()
p.add_argument("--mode"); p.add_argument("--cand"); p.add_argument("--base")
p.add_argument("--samples", type=int, default=5); p.add_argument("--holdout-file")
a = p.parse_args()
txt = pathlib.Path(a.cand).read_text()
ok = ("good" in txt)
res = {"samples": [10.0 if ok else 25.0]*a.samples, "constraints_passed": ok, "holdout_passed": ok, "message": "cli"}
print(json.dumps({"mode": a.mode, "interleaved_abba": True, "cand": res, "base": res}))
"#,
    )
    .unwrap();
    let good_f = ext_dir.join("good.txt");
    let bad_f = ext_dir.join("bad.txt");
    std::fs::write(&good_f, "good baseline").unwrap();
    std::fs::write(&bad_f, "bad").unwrap();

    let toml_f = ext_dir.join("pack.toml");
    std::fs::write(
        &toml_f,
        format!(
            r#"id = "pack_cli_1"
domain_id = "cli-demo"
version = "1.0.0"
target_type = "DataTransform"
evaluator_program = "python"
evaluator_args = []
evaluator_script_path = '{}'
holdout_id = "h_cli_1"
require_holdout = true
timeout_secs = 20

[metric_spec]
primary_metric_name = "runtime_ms"
unit = "ms"
direction = "LowerIsBetter"
min_relative_gain = 0.05
min_samples = 5
alpha = 0.05
hard_constraints = []
"#,
            eval_py.display().to_string().replace('\\', "\\\\")
        ),
    )
    .unwrap();

    let out_reg = run_cli(&[
        "pack",
        "register",
        "--manifest",
        &toml_f.display().to_string(),
    ]);
    assert!(
        out_reg.status.success(),
        "pack register stderr={}",
        String::from_utf8_lossy(&out_reg.stderr)
    );

    let out_ver = run_cli(&[
        "pack",
        "verify",
        "--pack-id",
        "pack_cli_1",
        "--author-agent-id",
        "author-1",
        "--generator-agent-id",
        "gen-1",
        "--author-model",
        "m1",
        "--generator-model",
        "m2",
        "--good",
        &good_f.display().to_string(),
        "--bad",
        &bad_f.display().to_string(),
        "--red-team",
        &bad_f.display().to_string(),
        "--mutant",
        &bad_f.display().to_string(),
        "--eval-dir",
        &eval_dir.display().to_string(),
    ]);
    assert!(
        out_ver.status.success(),
        "pack verify stderr={}",
        String::from_utf8_lossy(&out_ver.stderr)
    );

    let out_frz = run_cli(&[
        "--principal-kind",
        "owner",
        "--owner-token-file",
        &tok_s,
        "pack",
        "freeze",
        "pack_cli_1",
    ]);
    assert!(
        out_frz.status.success(),
        "pack freeze stderr={}",
        String::from_utf8_lossy(&out_frz.stderr)
    );

    // Compile GoalContract, bind pack, set boundary, freeze, init baseline
    let out_comp = run_cli(&[
        "--json",
        "goal-contract",
        "compile",
        "--task-id",
        "T-CLI-E2E",
        "--raw-goal",
        "Minimize runtime_ms",
        "--objective",
        "Minimize runtime_ms",
        "--metric-name",
        "runtime_ms",
        "--unit",
        "ms",
        "--lower-is-better",
    ]);
    assert!(
        out_comp.status.success(),
        "compile stderr={}",
        String::from_utf8_lossy(&out_comp.stderr)
    );
    let comp_val: serde_json::Value = serde_json::from_slice(&out_comp.stdout).unwrap();
    let cid = comp_val["id"].as_str().unwrap().to_string();

    let out_bind = run_cli(&[
        "--principal-kind",
        "owner",
        "--owner-token-file",
        &tok_s,
        "goal-contract",
        "bind-pack",
        "--contract-id",
        &cid,
        "--pack-id",
        "pack_cli_1",
    ]);
    assert!(
        out_bind.status.success(),
        "bind-pack stderr={}",
        String::from_utf8_lossy(&out_bind.stderr)
    );

    let out_bnd = run_cli(&[
        "--principal-kind",
        "owner",
        "--owner-token-file",
        &tok_s,
        "goal-contract",
        "set-boundary",
        "--contract-id",
        &cid,
        "--writable-path",
        "ext/",
        "--promotion-tier",
        "t0-offline",
    ]);
    assert!(
        out_bnd.status.success(),
        "set-boundary stderr={}",
        String::from_utf8_lossy(&out_bnd.stderr)
    );

    let out_cfrz = run_cli(&[
        "--principal-kind",
        "owner",
        "--owner-token-file",
        &tok_s,
        "goal-contract",
        "freeze",
        &cid,
    ]);
    assert!(
        out_cfrz.status.success(),
        "contract freeze stderr={}",
        String::from_utf8_lossy(&out_cfrz.stderr)
    );

    let out_base = run_cli(&[
        "target",
        "init-baseline",
        "--task-id",
        "T-CLI-E2E",
        "--pack-id",
        "pack_cli_1",
        "--version-label",
        "V0",
        "--artifact-ref",
        &good_f.display().to_string(),
        "--eval-dir",
        &eval_dir.display().to_string(),
    ]);
    assert!(
        out_base.status.success(),
        "init-baseline stderr={}",
        String::from_utf8_lossy(&out_base.stderr)
    );

    // Non-Owner rollback MUST be denied by CLI (`R6-02`)!
    let out_unauth_rb = run_cli(&[
        "target",
        "rollback",
        "--task-id",
        "T-CLI-E2E",
        "--to-version-id",
        "tver_none",
    ]);
    assert!(!out_unauth_rb.status.success());

    // Charter signing & permission check via CLI
    let agents_md = ext_dir.join("AGENTS.md");
    std::fs::write(&agents_md, "Stay within writable_paths.\n").unwrap();
    let out_sign = run_cli(&[
        "--principal-kind",
        "owner",
        "--owner-token-file",
        &tok_s,
        "trusted-plane",
        "sign-charter",
        "--task-id",
        "T-CLI-E2E",
        "--path",
        &agents_md.display().to_string(),
    ]);
    assert!(
        out_sign.status.success(),
        "sign-charter stderr={}",
        String::from_utf8_lossy(&out_sign.stderr)
    );
    let out_vchr = run_cli(&["trusted-plane", "verify-charter", "--task-id", "T-CLI-E2E"]);
    assert!(out_vchr.status.success());

    let out_perm_denied = run_cli(&[
        "trusted-plane",
        "check-permission",
        "--role",
        "driver",
        "--task-id",
        "T-CLI-E2E",
        "--action",
        "modify_goal_contract",
    ]);
    assert!(!out_perm_denied.status.success());

    // L2 Playbook A/B under equal budget cap (distilled L2 strategy outscores unassisted L2 baseline)
    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    let engine = GeneralRsiEngine::new(kernel);
    let playbook_metric = rsi_core::MetricSpec {
        primary_metric_name: "holdout_task_score".into(),
        unit: "score".into(),
        direction: rsi_core::MetricDirection::HigherIsBetter,
        min_relative_gain: 0.05,
        min_samples: 5,
        alpha: 0.05,
        hard_constraints: vec![],
    };
    let cap = ResourceBudgetSpec {
        max_tokens: Some(10_000),
        max_cost_usd_micros: Some(1_000_000),
        max_wall_ms: Some(10_000),
        max_gpu_ms: None,
        max_external_requests: Some(50),
        max_concurrency: 1,
        block_on_unknown_usage: true,
    };
    let eq_usage = ResourceUsage {
        tokens: rsi_core::MetricValue::Measured(5_000),
        cost_usd_micros: rsi_core::MetricValue::Measured(100_000),
        wall_ms: rsi_core::MetricValue::Measured(2_000),
        gpu_ms: rsi_core::MetricValue::Measured(0),
        external_requests: rsi_core::MetricValue::Measured(5),
    };
    let l2_rep = engine
        .evaluate_l2_strategy_ab(
            "T-CLI-E2E",
            &playbook_metric,
            &cap,
            &L2StrategySpec {
                name: "playbook-v0".into(),
                holdout_task_scores: vec![0.48, 0.50, 0.51, 0.49, 0.50],
                holdout_tasks_passed: true,
                budget_usage: eq_usage.clone(),
            },
            &L2StrategySpec {
                name: "playbook-v1-distilled".into(),
                holdout_task_scores: vec![0.76, 0.78, 0.80, 0.79, 0.77],
                holdout_tasks_passed: true,
                budget_usage: eq_usage,
            },
            1,
        )
        .unwrap();
    assert!(l2_rep.adopt_candidate_strategy);
    let _ = Path::new(".");
}
