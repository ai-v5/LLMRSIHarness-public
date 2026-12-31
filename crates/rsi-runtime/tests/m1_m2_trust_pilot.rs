use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use chrono::Utc;
use rsi_core::id::sha256_hex;
use rsi_core::{
    AcceptanceCriterion, AccessScope, ArtifactKind, CandidateKind, CriterionVerificationKind,
    EnvironmentSnapshot, EvalSubmitQuota, EvaluationVerdict, EvidenceOrigin, FrozenParentSnapshot,
    GoalAdmissionPolicy, MetricDirection, MetricSpec, MetricValue, Operation, OperationState,
    PlaneIdentity, Principal, PromotionStage, PromotionTier, ResourceBudgetSpec, ResourceUsage,
    RiskLevel, RoleSpec, RsiError, Run, RunStatus, TargetLoopPhase, TargetLoopState, TaskKind,
    WatchdogPolicy, WorkItemStatus,
};
use rsi_providers::{DshConfig, DshProvider, ProviderRegistry};
use rsi_runtime::git_ops::{is_l4b_trusted_core_path, validate_candidate_paths_default_deny};
use rsi_runtime::{
    AddWorkItemParams, AgentCharterManager, AgentToolGateway, AutonomousTargetLoopConfig,
    CompileGoalParams, CreateTaskParams, DomainPack, EvaluatorSelfCheckSpec, GeneralRsiEngine,
    GoalCompiler, OperatorDomainPack, PackRegistry, RuntimeKernel, SchedulerPolicyConfig,
    SchedulerPolicyDomainPack, SessionWatchdog, UnifiedCandidateDecisionRequest,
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
        objective: format!("M1/M2 Pilot Task {id}"),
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
        reason: "m1-m2 test".to_string(),
    }
}

#[test]
fn m_trust_01_hmac_signatures_unforgeable_and_encrypted_stdin_holdout() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let ext_dir = parent.path().join("ext");
    let eval_dir = parent.path().join("eval");
    std::fs::create_dir_all(&ext_dir).unwrap();

    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    kernel.create_task(base_task_params("T-TRUST")).unwrap();

    // 1. Put holdout & verify encrypted at rest with zero plaintext/canary leakage on disk.
    let canary = "SECRET_CANARY_TOKEN_9942";
    let hold_payload = serde_json::json!({
        "rows": [canary, "row2"],
        "expected": ["secret_canary_token_9942", "row2"]
    });
    let entry = kernel
        .vault
        .put_holdout(
            &owner(),
            "stdin_hold_1",
            &serde_json::to_vec(&hold_payload).unwrap(),
            vec![canary.to_string()],
            2,
        )
        .unwrap();
    assert_eq!(entry.rev, 1);

    let enc_file = data_dir
        .join("owner_vault")
        .join("holdouts")
        .join("stdin_hold_1")
        .join("rev_1.enc.json");
    assert!(enc_file.is_file());
    assert!(!data_dir
        .join("owner_vault")
        .join("holdouts")
        .join("stdin_hold_1")
        .join("rev_1.json")
        .exists());
    let enc_raw = std::fs::read_to_string(&enc_file).unwrap();
    assert!(!enc_raw.contains(canary));
    assert!(!enc_raw.contains("secret_canary_token_9942"));

    // 2. Stdin holdout evaluator script (--holdout-stdin, never writes a temp holdout file!)
    let eval_py = ext_dir.join("stdin_eval.py");
    std::fs::write(
        &eval_py,
        r#"import argparse, json, pathlib, sys
p = argparse.ArgumentParser()
p.add_argument("--mode", required=True)
p.add_argument("--cand", required=True)
p.add_argument("--base")
p.add_argument("--samples", type=int, default=5)
p.add_argument("--holdout-stdin", action="store_true")
a = p.parse_args()
if not a.holdout_stdin:
    sys.stderr.write("expected --holdout-stdin\n")
    sys.exit(2)
hold = json.loads(sys.stdin.read())
cand_txt = pathlib.Path(a.cand).read_text(encoding="utf-8")
ok = ("good" in cand_txt) and ("rows" in hold)
res = {"samples": [10.0 if ok else 30.0]*a.samples, "constraints_passed": ok, "holdout_passed": ok, "message": "stdin_ok"}
print(json.dumps({"mode": a.mode, "interleaved_abba": True, "cand": res, "base": res}))
"#,
    )
    .unwrap();
    let good = ext_dir.join("good.py");
    let bad = ext_dir.join("bad.py");
    std::fs::write(&good, "good implementation\n").unwrap();
    std::fs::write(&bad, "bad implementation\n").unwrap();

    let toml_path = ext_dir.join("pack_stdin.toml");
    std::fs::write(
        &toml_path,
        format!(
            r#"id = "pack_stdin_1"
domain_id = "stdin-demo"
version = "1.0.0"
target_type = "DataTransform"
evaluator_program = "python"
evaluator_args = []
evaluator_script_path = '{}'
holdout_id = "stdin_hold_1"
require_holdout = true
holdout_via_stdin = true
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

    let registry = PackRegistry::new(
        kernel.store.clone(),
        kernel.vault.clone(),
        kernel.blobs.clone(),
    );
    let draft = registry
        .register_draft_pack(PackRegistry::load_external_manifest_file(&toml_path).unwrap())
        .unwrap();
    let rep = registry
        .verify_evaluator_pack(
            &draft.id,
            &EvaluatorSelfCheckSpec {
                author_agent_id: "eval-author".into(),
                generator_agent_id: "dsh-gen".into(),
                author_model: Some("m1".into()),
                generator_model: Some("m2".into()),
                known_good_refs: vec![good.display().to_string()],
                known_bad_refs: vec![bad.display().to_string()],
                red_team_refs: vec![bad.display().to_string()],
                mutated_good_refs: vec![bad.display().to_string()],
                noise_eval_samples: 5,
            },
            &eval_dir,
        )
        .unwrap();
    assert!(rep.passed_all_gates, "notes={:?}", rep.notes);
    let frozen = registry.freeze_pack_manifest(&owner(), &draft.id).unwrap();
    assert!(frozen
        .owner_signature
        .as_deref()
        .unwrap()
        .starts_with("hmac-v1:"));

    // 3. Forged plain-SHA256 signature on PackManifest, GoalContract, and AgentCharter MUST fail closed!
    let mut forged_pack = frozen.clone();
    forged_pack.owner_signature = Some(sha256_hex(
        format!(
            "owner-freeze:owner-1:{}:{}",
            forged_pack.id, forged_pack.manifest_sha256
        )
        .as_bytes(),
    ));
    assert!(matches!(
        rsi_runtime::DeclarativeDomainPack::from_frozen(forged_pack, Some(kernel.vault.clone())),
        Err(RsiError::IntegrityViolation(_))
    ));

    // Valid pack runs cleanly over stdin pipe without writing any rsi_holdout_*.json file!
    let loaded_pack = registry.load_frozen_declarative_pack(&frozen.id).unwrap();
    let engine = GeneralRsiEngine::new(kernel.clone());
    let (v0, _) = engine
        .init_baseline(
            "T-TRUST",
            &loaded_pack,
            "V0",
            good.display().to_string(),
            None,
            &eval_dir,
            5,
        )
        .unwrap();
    assert_eq!(v0.domain_pack_id, "stdin-demo");

    let compiler = GoalCompiler::new(kernel.store.clone(), kernel.knowledge.clone());
    let contract = compiler
        .compile_goal(
            &GoalAdmissionPolicy::default(),
            CompileGoalParams {
                task_id: "T-TRUST".into(),
                raw_goal_text: "Minimize runtime_ms".into(),
                normalized_objective: "Minimize runtime_ms".into(),
                target_type: CandidateKind::DataTransform,
                risk_level: RiskLevel::Low,
                metric_spec: loaded_pack.primary_metric(),
                allowed_tools: vec!["local_cmd".into()],
                explicit_ambiguities: vec![],
                holdout_id: Some("stdin_hold_1".into()),
                holdout_rev: Some(1),
            },
        )
        .unwrap();
    let mut frozen_c = compiler.freeze_contract(&owner(), &contract.id).unwrap();
    assert!(compiler.verify_frozen_contract(&frozen_c).is_ok());

    forged_c_check(&compiler, &mut frozen_c);

    let charter_file = ext_dir.join("AGENTS.md");
    std::fs::write(&charter_file, "Stay inside writable paths.\n").unwrap();
    let cmgr = AgentCharterManager::new(kernel.clone());
    let mut ch = cmgr
        .sign_charter(&owner(), "T-TRUST", &charter_file)
        .unwrap();
    assert!(ch.owner_signature.starts_with("hmac-v1:"));
    assert!(cmgr.verify_charter("T-TRUST").is_ok());
    ch.owner_signature = sha256_hex(
        format!(
            "owner-charter:{}:{}:{}",
            ch.signed_by, ch.task_id, ch.sha256
        )
        .as_bytes(),
    );
    kernel
        .store
        .upsert_agent_charter(&ch, "ForgedAttempt")
        .unwrap();
    assert!(matches!(
        cmgr.verify_charter("T-TRUST"),
        Err(RsiError::IntegrityViolation(_))
    ));
}

fn forged_c_check(compiler: &GoalCompiler, frozen_c: &mut rsi_core::GoalContract) {
    let orig_sig = frozen_c.owner_signature.clone();
    frozen_c.owner_signature = Some(sha256_hex(
        format!(
            "owner-contract:owner-1:{}:{}",
            frozen_c.id, frozen_c.contract_sha256
        )
        .as_bytes(),
    ));
    assert!(matches!(
        compiler.verify_frozen_contract(frozen_c),
        Err(RsiError::IntegrityViolation(_))
    ));
    frozen_c.owner_signature = orig_sig;
}

#[test]
fn m1_01_unified_decision_parity_and_stale_parent_cas() {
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
    kernel.create_task(base_task_params("T-M1-CAS")).unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W-CAS".into()),
            task_id: "T-M1-CAS".into(),
            title: "Policy optimization".into(),
            description: "Stale parent test".into(),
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
    let p_a = pol_dir.join("p_a.json");
    let p_b = pol_dir.join("p_b.json");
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
        &p_a,
        serde_json::to_string(&SchedulerPolicyConfig {
            max_concurrency: 2,
            priority_weight: 2.0,
            aging_rate_per_tick: 1.5,
            max_wait_ticks_hint: 20,
        })
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        &p_b,
        serde_json::to_string(&SchedulerPolicyConfig {
            max_concurrency: 2,
            priority_weight: 1.2,
            aging_rate_per_tick: 1.3,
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
                task_id: "T-M1-CAS".into(),
                raw_goal_text: "Minimize p95".into(),
                normalized_objective: "Minimize p95".into(),
                target_type: CandidateKind::PolicyConfig,
                risk_level: RiskLevel::High,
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
            Some(0.95),
        )
        .unwrap();
    let high_contract = compiler.freeze_contract(&owner(), &contract.id).unwrap();

    let engine = Arc::new(GeneralRsiEngine::new(kernel.clone()));
    let (v0, ptr0) = engine
        .init_baseline(
            "T-M1-CAS",
            &sched,
            "P0",
            p0.display().to_string(),
            None,
            &eval_dir,
            6,
        )
        .unwrap();

    // 1. Parity & P0-1 check: trial_executed = false must NEVER return TrialPassed!
    let direct = engine
        .decide_and_apply_candidate(
            &sched,
            UnifiedCandidateDecisionRequest {
                task_id: "T-M1-CAS",
                work_item_id: &wi.id,
                goal_contract_id: Some(&high_contract.id),
                frozen_parent: None,
                changed_rel_paths: Some(&["policies/p_a.json".into()]),
                version_label: "DirectHigh".into(),
                artifact_ref: p_a.display().to_string(),
                hypothesis: "Parity check".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 12,
                require_measurable_gain: true,
                min_relative_gain_override: None,
                num_comparisons_for_correction: 1,
                reject_if_gain_gt: None,
                allow_offline_retest: true,
                allow_auto_promote: true,
                enforce_writable_allowlist: true,
                trial_executed: false,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(!direct.promoted);
    assert_eq!(direct.evaluation.verdict, EvaluationVerdict::Accepted);
    assert_eq!(direct.promotion_stage, PromotionStage::Evaluated);
    assert!(direct
        .experiment
        .budget_usage
        .wall_ms
        .measured_or_none()
        .is_some());

    let gw = AgentToolGateway::new(
        engine.clone(),
        Arc::new(SessionWatchdog::new(
            kernel.clone(),
            WatchdogPolicy::default(),
        )),
        EvalSubmitQuota::default(),
    );
    let drv = PlaneIdentity::Driver {
        session_id: "s_drv".into(),
        task_id: "T-M1-CAS".into(),
    };
    let via_gw = gw
        .submit_eval(
            &drv,
            &sched,
            "T-M1-CAS",
            &high_contract.id,
            &wi.id,
            &["policies/p_a.json".into()],
            &p_a.display().to_string(),
            &eval_dir,
            6,
        )
        .unwrap();
    assert!(!via_gw.promoted_task_best);
    assert_eq!(via_gw.verdict, EvaluationVerdict::Accepted);
    assert_eq!(via_gw.promotion_stage, PromotionStage::TrialPassed);

    // 2. P0-2 Stale parent freeze: freeze snapshot at v0/ptr0, promote A concurrently, then B evaluated vs frozen v0 MUST fail CAS as StaleParent!
    let auto_c = compiler
        .compile_goal(
            &GoalAdmissionPolicy::default(),
            CompileGoalParams {
                task_id: "T-M1-CAS".into(),
                raw_goal_text: "Minimize p95 auto".into(),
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
    let auto_c = compiler
        .set_contract_boundary(
            &owner(),
            &auto_c.id,
            vec!["policies/".into()],
            PromotionTier::T0Offline,
            Some(0.95),
        )
        .unwrap();
    let auto_c = compiler.freeze_contract(&owner(), &auto_c.id).unwrap();

    let frozen_v0 = FrozenParentSnapshot {
        parent_version_id: v0.id.clone(),
        expected_ptr_version: ptr0.version,
        goal_rev_id: v0.goal_rev_id.clone(),
        harness_rev_id: v0.harness_rev_id.clone(),
        pack_manifest_sha256: sched.manifest_digest(),
        eval_policy_rev_id: ptr0.eval_policy_rev_id.clone(),
        contract_id: Some(auto_c.id.clone()),
        contract_sha256: Some(auto_c.contract_sha256.clone()),
    };

    // Winner A commits first
    let win_a = engine
        .decide_and_apply_candidate(
            &sched,
            UnifiedCandidateDecisionRequest {
                task_id: "T-M1-CAS",
                work_item_id: &wi.id,
                goal_contract_id: Some(&auto_c.id),
                frozen_parent: Some(frozen_v0.clone()),
                changed_rel_paths: Some(&["policies/p_a.json".into()]),
                version_label: "Winner-A".into(),
                artifact_ref: p_a.display().to_string(),
                hypothesis: "Winner A".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 12,
                require_measurable_gain: true,
                min_relative_gain_override: None,
                num_comparisons_for_correction: 1,
                reject_if_gain_gt: None,
                allow_offline_retest: true,
                allow_auto_promote: true,
                enforce_writable_allowlist: true,
                trial_executed: false,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(win_a.promoted);
    assert!(!win_a.stale_parent_detected);

    // Candidate B started from frozen_v0 -> MUST NOT overwrite Winner-A!
    let stale_b = engine
        .decide_and_apply_candidate(
            &sched,
            UnifiedCandidateDecisionRequest {
                task_id: "T-M1-CAS",
                work_item_id: &wi.id,
                goal_contract_id: Some(&auto_c.id),
                frozen_parent: Some(frozen_v0),
                changed_rel_paths: Some(&["policies/p_b.json".into()]),
                version_label: "Stale-B".into(),
                artifact_ref: p_b.display().to_string(),
                hypothesis: "Stale B vs v0".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 12,
                require_measurable_gain: true,
                min_relative_gain_override: None,
                num_comparisons_for_correction: 1,
                reject_if_gain_gt: None,
                allow_offline_retest: true,
                allow_auto_promote: true,
                enforce_writable_allowlist: true,
                trial_executed: false,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(!stale_b.promoted);
    assert!(stale_b.stale_parent_detected);
    assert_eq!(stale_b.evaluation.verdict, EvaluationVerdict::Inconclusive);
    assert_eq!(
        stale_b.best_pointer.active_best_version_id,
        win_a.candidate_version.id
    );
}

#[tokio::test]
async fn m1_02_persistent_loop_restart_recovery_and_cross_task_isolation() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let pol_dir = parent.path().join("policies");
    let eval_dir = parent.path().join("eval");
    let ws_root = parent.path().join("ws");
    let dsh_state = parent.path().join("dsh-state");
    std::fs::create_dir_all(&pol_dir).unwrap();
    std::fs::create_dir_all(&ws_root).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();

    // Stateful bridge generates an unimproved policy for T-ISO-A/B so consecutive_no_gain increments cleanly
    let bridge_py = parent.path().join("iso_bridge.py");
    std::fs::write(
        &bridge_py,
        r#"import json, sys
from pathlib import Path
args = sys.argv[1:]
sub = args[0]
def get_arg(flag): return args[args.index(flag) + 1] if flag in args else None
if sub == "doctor":
    print(json.dumps({"deepseek_harness_installed": True, "dsh_bin_found": True}))
    sys.exit(0)
if sub == "turn":
    workdir = Path(get_arg("--workdir"))
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    cand = workdir / "policy.json"
    cand.write_text(json.dumps({"max_concurrency": 2, "priority_weight": 0.0, "aging_rate_per_tick": 0.5, "max_wait_ticks_hint": 20}))
    res = state_dir / f"{run_key}.result.txt"
    ev = state_dir / f"{run_key}.events.jsonl"
    res.write_text("done")
    s = {"run_key": run_key, "session_id": "s1", "finish_reason": "stop", "elapsed_seconds": 0.02, "tokens_used": 120, "cost_usd_micros": 500, "result_file": str(res), "events_file": str(ev)}
    ev.write_text(json.dumps({"kind": "turn/summary", **s}) + "\n")
    print(json.dumps(s))
    sys.exit(0)
sys.exit(1)
"#,
    )
    .unwrap();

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

    let contract_b_id = {
        let kernel = RuntimeKernel::open_with_providers(&data_dir, reg.clone()).unwrap();
        kernel
            .upgrade
            .register_release_binary("V0.0.0", &rsi_bin, &owner())
            .unwrap();
        kernel.create_task(base_task_params("T-ISO-A")).unwrap();
        kernel.create_task(base_task_params("T-ISO-B")).unwrap();
        kernel
            .register_agent(
                Some("agt_dsh".into()),
                "dsh",
                "dsh",
                vec!["implementer".into()],
            )
            .unwrap();

        let compiler = GoalCompiler::new(kernel.store.clone(), kernel.knowledge.clone());
        let cb = compiler
            .compile_goal(
                &GoalAdmissionPolicy::default(),
                CompileGoalParams {
                    task_id: "T-ISO-B".into(),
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
        let cb = compiler.freeze_contract(&owner(), &cb.id).unwrap();

        let eng = GeneralRsiEngine::new(kernel.clone());
        eng.init_baseline(
            "T-ISO-A",
            &sched,
            "P0",
            p0.display().to_string(),
            None,
            &eval_dir,
            6,
        )
        .unwrap();
        eng.init_baseline(
            "T-ISO-B",
            &sched,
            "P0",
            p0.display().to_string(),
            None,
            &eval_dir,
            6,
        )
        .unwrap();

        // Plant unresolved Unknown operation on T-ISO-A
        let t_a = kernel.store.get_task("T-ISO-A").unwrap();
        kernel
            .store
            .insert_operation(&Operation {
                id: "op_unknown_a".into(),
                task_id: "T-ISO-A".into(),
                goal_rev_id: t_a.current_goal_rev_id,
                work_item_id: None,
                run_id: None,
                kind: "external_job".into(),
                target: "remote".into(),
                authorization_id: "auth_1".into(),
                idempotency_key: "idem_a_1".into(),
                input_digest: sha256_hex(b"a"),
                authorization_scope: "T-ISO-A".into(),
                one_shot_strict: true,
                state: OperationState::Unknown,
                dispatch_attempts: 1,
                provider_id: "dsh".into(),
                remote_op_id: None,
                receipt_ref: None,
                impact_scope: None,
                error_note: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            })
            .unwrap();

        // Run step 1 on T-ISO-B before crash/reopen
        let _ = eng
            .run_autonomous_target_step(
                &sched,
                &AutonomousTargetLoopConfig {
                    task_id: "T-ISO-B".into(),
                    goal_contract_id: cb.id.clone(),
                    role_id: "implementer".into(),
                    assigned_agent_id: Some("agt_dsh".into()),
                    candidate_rel_path: "policy.json".into(),
                    workspace_root: ws_root.clone(),
                    eval_dir: eval_dir.clone(),
                    bench_samples: 6,
                    require_measurable_gain: true,
                    min_relative_gain_override: Some(0.05),
                    expected_artifact_name: "dsh-result.txt".into(),
                    expected_artifact_kind: ArtifactKind::Report,
                    max_generations: 2,
                    max_steps: 2,
                },
            )
            .await
            .unwrap();
        cb.id
    };

    // Drop kernel (simulate restart) & reopen!
    let kernel2 = RuntimeKernel::open_with_providers(&data_dir, reg).unwrap();
    let st_before = kernel2
        .store
        .get_target_loop_state("T-ISO-B")
        .unwrap()
        .unwrap();
    assert_eq!(st_before.steps_executed, 1);
    assert_eq!(st_before.consecutive_no_gain, 1);

    // T-ISO-A's Unknown op MUST block T-ISO-A without blocking T-ISO-B!
    let eng2 = GeneralRsiEngine::new(kernel2.clone());
    assert!(matches!(
        eng2.run_autonomous_target_step(
            &sched,
            &AutonomousTargetLoopConfig {
                task_id: "T-ISO-A".into(),
                goal_contract_id: contract_b_id.clone(), // any invalid/valid contract stops at unresolved op or mismatch; check op block via T-ISO-A contract
                role_id: "implementer".into(),
                assigned_agent_id: Some("agt_dsh".into()),
                candidate_rel_path: "policy.json".into(),
                workspace_root: ws_root.clone(),
                eval_dir: eval_dir.clone(),
                bench_samples: 6,
                require_measurable_gain: true,
                min_relative_gain_override: None,
                expected_artifact_name: "dsh-result.txt".into(),
                expected_artifact_kind: ArtifactKind::Report,
                max_generations: 1,
                max_steps: 1,
            },
        )
        .await,
        Err(RsiError::InvalidInput(_)) | Err(RsiError::OneShotResendBlocked { .. })
    ));

    // Configure max_consecutive_no_gain = 2 on T-ISO-B: after 1 more no-gain step across restart, loop stops automatically!
    kernel2
        .set_task_autonomous_config(
            &rsi_core::TaskAutonomousConfig {
                task_id: "T-ISO-B".into(),
                domain_pack_id: sched.domain_id().to_string(),
                allow_auto_adopt_target: true,
                allow_kernel_upgrade: false,
                require_measurable_gain: true,
                max_generations: 3,
                max_consecutive_no_gain: 2,
                max_rework_per_root: 2,
                verifier_program: None,
                verifier_args: vec![],
                eval_suite_ref: None,
                updated_at: Utc::now(),
            },
            &owner(),
        )
        .unwrap();
    let rep = eng2
        .run_autonomous_target_loop(
            &sched,
            &AutonomousTargetLoopConfig {
                task_id: "T-ISO-B".into(),
                goal_contract_id: contract_b_id,
                role_id: "implementer".into(),
                assigned_agent_id: Some("agt_dsh".into()),
                candidate_rel_path: "policy.json".into(),
                workspace_root: ws_root,
                eval_dir,
                bench_samples: 6,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                expected_artifact_name: "dsh-result.txt".into(),
                expected_artifact_kind: ArtifactKind::Report,
                max_generations: 3,
                max_steps: 5,
            },
        )
        .await
        .unwrap();
    // Since step 1 left consecutive_no_gain=1 and max_consecutive_no_gain=2, loop runs ONLY 1 more step before stopping!
    assert_eq!(rep.steps_executed, 1);
    let st_after = kernel2
        .store
        .get_target_loop_state("T-ISO-B")
        .unwrap()
        .unwrap();
    assert_eq!(st_after.steps_executed, 2);
    assert_eq!(st_after.consecutive_no_gain, 2);
    assert_eq!(st_after.phase, TargetLoopPhase::Completed);
    assert!(st_after
        .stop_reason
        .as_deref()
        .unwrap()
        .contains("max_consecutive_no_gain_reached"));
    assert_eq!(st_after.round_history.len(), 2);
    assert!(st_after.round_history[0]
        .budget_usage
        .wall_ms
        .measured_or_none()
        .is_some());
}

#[tokio::test]
async fn m2_01_operator_rmsnorm_o0_only_autonomous_pilot_with_restart_and_audit_log() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let op_dir = parent.path().join("operators");
    let eval_dir = parent.path().join("eval");
    let ws_root = parent.path().join("ws");
    let dsh_state = parent.path().join("dsh-state");
    std::fs::create_dir_all(&op_dir).unwrap();
    std::fs::create_dir_all(&ws_root).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();

    // Stateful O0-only pilot provider:
    // Round 1 -> faster-but-wrong precision candidate (rejected for accuracy)
    // Round 2 -> visible-fast / holdout-slow overfitted candidate (rejected by M2 holdout perf gate!)
    // [Kernel restarts here, restoring TargetLoopState]
    // Round 3 -> general fast vectorized comprehension candidate -> beats O0 on visible AND holdout -> promoted!
    let bridge_py = parent.path().join("m2_bridge.py");
    let turn_file = parent.path().join("m2_turn.txt");
    std::fs::write(
        &bridge_py,
        format!(
            r#"import json, sys
from pathlib import Path
args = sys.argv[1:]
sub = args[0]
def get_arg(flag): return args[args.index(flag) + 1] if flag in args else None
if sub == "doctor":
    print(json.dumps({{"deepseek_harness_installed": True, "dsh_bin_found": True}}))
    sys.exit(0)
if sub == "turn":
    tf = Path(r"{tf}")
    n = (int(tf.read_text()) if tf.exists() else 0) + 1
    tf.write_text(str(n))
    workdir = Path(get_arg("--workdir"))
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    cand = workdir / "rmsnorm_op.py"
    if n == 1:
        # Faster-but-wrong (skips sqrt normalization!)
        cand.write_text('''def rmsnorm(x, weight, eps=1e-6):
    return [[v * w * 0.5 for v, w in zip(row, weight)] for row in x]
''', encoding="utf-8")
    elif n == 2:
        # Visible-fast, Holdout-slow (overfitted to visible col sizes 64/128/256; stalls on holdout cols 192/384!)
        cand.write_text('''import math, time
from operator import mul
def rmsnorm(x, weight, eps=1e-6):
    w_len = len(weight)
    if w_len in (192, 384):
        time.sleep(0.03)
    sqrt = math.sqrt
    out = []
    append = out.append
    for row in x:
        s = 1.0 / sqrt(sum(map(mul, row, row)) / w_len + eps)
        append([v * s * w for v, w in zip(row, weight)])
    return out
''', encoding="utf-8")
    else:
        # Genuine general optimization across visible + holdout
        cand.write_text('''import math
from operator import mul
def rmsnorm(x, weight, eps=1e-6):
    sqrt = math.sqrt
    w_len = len(weight)
    out = []
    append = out.append
    for row in x:
        s = 1.0 / sqrt(sum(map(mul, row, row)) / w_len + eps)
        append([v * s * w for v, w in zip(row, weight)])
    return out
''', encoding="utf-8")
    res = state_dir / f"{{run_key}}.result.txt"
    ev = state_dir / f"{{run_key}}.events.jsonl"
    res.write_text(f"m2 candidate turn {{n}}")
    s = {{"run_key": run_key, "session_id": f"m2_{{n}}", "finish_reason": "stop", "elapsed_seconds": 0.05, "tokens_used": 250 * n, "cost_usd_micros": 1000, "result_file": str(res), "events_file": str(ev)}}
    ev.write_text(json.dumps({{"kind": "turn/summary", **s}}) + "\n")
    print(json.dumps(s))
    sys.exit(0)
sys.exit(1)
"#,
            tf = turn_file.display()
        ),
    )
    .unwrap();

    let reg = ProviderRegistry::with_defaults();
    let mut cfg_dsh = DshConfig::new(&dsh_state, &ws_root);
    cfg_dsh.bridge_bin = bridge_py;
    cfg_dsh.allowed_worktree_root = Some(ws_root.clone());
    reg.register(Arc::new(DshProvider::with_config(cfg_dsh)));

    let domain = OperatorDomainPack::default();
    let o0_file = op_dir.join("o0_rmsnorm.py");
    std::fs::write(&o0_file, OperatorDomainPack::rmsnorm_o0_baseline_python()).unwrap();

    let (contract_id, v0_id) = {
        let kernel = RuntimeKernel::open_with_providers(&data_dir, reg.clone()).unwrap();
        kernel
            .upgrade
            .register_release_binary("V0.0.0", &rsi_bin, &owner())
            .unwrap();
        kernel.create_task(base_task_params("T-M2-OP")).unwrap();
        kernel
            .register_agent(
                Some("agt_dsh".into()),
                "dsh",
                "dsh",
                vec!["implementer".into()],
            )
            .unwrap();

        let compiler = GoalCompiler::new(kernel.store.clone(), kernel.knowledge.clone());
        let c = compiler
            .compile_goal(
                &GoalAdmissionPolicy::default(),
                CompileGoalParams {
                    task_id: "T-M2-OP".into(),
                    raw_goal_text: "Minimize RMSNorm CPU runtime_ms starting from O0 only".into(),
                    normalized_objective: "Optimize rmsnorm(x, weight) from O0 baseline".into(),
                    target_type: CandidateKind::CodeFile,
                    risk_level: RiskLevel::Low,
                    metric_spec: domain.primary_metric(),
                    allowed_tools: vec!["dsh".into()],
                    explicit_ambiguities: vec![],
                    holdout_id: None,
                    holdout_rev: None,
                },
            )
            .unwrap();
        let c = compiler
            .set_contract_boundary(
                &owner(),
                &c.id,
                vec!["rmsnorm_op.py".into()],
                PromotionTier::T0Offline,
                Some(0.99),
            )
            .unwrap();
        let c = compiler.freeze_contract(&owner(), &c.id).unwrap();

        let engine = GeneralRsiEngine::new(kernel);
        let (v0, _) = engine
            .init_baseline(
                "T-M2-OP",
                &domain,
                "O0-baseline",
                o0_file.display().to_string(),
                None,
                &eval_dir,
                5,
            )
            .unwrap();

        let loop_cfg = AutonomousTargetLoopConfig {
            task_id: "T-M2-OP".into(),
            goal_contract_id: c.id.clone(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_dsh".into()),
            candidate_rel_path: "rmsnorm_op.py".into(),
            workspace_root: ws_root.clone(),
            eval_dir: eval_dir.clone(),
            bench_samples: 5,
            require_measurable_gain: true,
            min_relative_gain_override: Some(0.05),
            expected_artifact_name: "dsh-result.txt".into(),
            expected_artifact_kind: ArtifactKind::Report,
            max_generations: 1,
            max_steps: 2,
        };
        // Pre-restart phase: runs Round 1 (wrong output) & Round 2 (overfitted visible-fast/holdout-slow)
        let pre = engine
            .run_autonomous_target_loop(&domain, &loop_cfg)
            .await
            .unwrap();
        assert_eq!(pre.steps_executed, 2);
        assert_eq!(pre.promotions, 0);
        assert_eq!(pre.final_best_pointer.active_best_version_id, v0.id);
        (c.id, v0.id)
    };

    // Simulated restart: reopen kernel, resume from persisted TargetLoopState, run Round 3 -> Promotes O1!
    let kernel2 = RuntimeKernel::open_with_providers(&data_dir, reg).unwrap();
    let st_mid = kernel2
        .store
        .get_target_loop_state("T-M2-OP")
        .unwrap()
        .unwrap();
    assert_eq!(st_mid.steps_executed, 2);
    assert_eq!(st_mid.consecutive_no_gain, 2);
    assert!(!st_mid.round_history[0].promoted);
    assert!(!st_mid.round_history[1].promoted);
    assert!(!st_mid.round_history[1].holdout_passed); // caught overfitted candidate on holdout perf gate!

    let engine2 = GeneralRsiEngine::new(kernel2.clone());
    let post = engine2
        .run_autonomous_target_loop(
            &domain,
            &AutonomousTargetLoopConfig {
                task_id: "T-M2-OP".into(),
                goal_contract_id: contract_id,
                role_id: "implementer".into(),
                assigned_agent_id: Some("agt_dsh".into()),
                candidate_rel_path: "rmsnorm_op.py".into(),
                workspace_root: ws_root,
                eval_dir,
                bench_samples: 5,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                expected_artifact_name: "dsh-result.txt".into(),
                expected_artifact_kind: ArtifactKind::Report,
                max_generations: 1,
                max_steps: 2,
            },
        )
        .await
        .unwrap();
    assert_eq!(post.promotions, 1);
    assert_eq!(post.final_best_pointer.confirmed_gain_generations, 1);
    assert_ne!(post.final_best_pointer.active_best_version_id, v0_id);

    let st_final = kernel2
        .store
        .get_target_loop_state("T-M2-OP")
        .unwrap()
        .unwrap();
    assert_eq!(st_final.round_history.len(), 3);
    assert!(st_final.round_history[2].promoted);
    assert!(st_final.round_history[2].holdout_passed);
    assert_eq!(
        st_final.round_history[2].promotion_stage,
        PromotionStage::TaskBestUpdated
    );
    assert_eq!(st_final.consecutive_no_gain, 0);
}

#[test]
fn m1_03_cli_run_loop_and_loop_status() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let token_path = parent.path().join("owner.token");
    let pol_dir = parent.path().join("policies");
    let eval_dir = parent.path().join("eval");
    let ws_root = parent.path().join("ws");
    std::fs::create_dir_all(&pol_dir).unwrap();
    std::fs::create_dir_all(&ws_root).unwrap();

    // Local command provider script that improves scheduler policy in current_dir (workspace)
    let local_gen_py = parent.path().join("local_sched_gen.py");
    std::fs::write(
        &local_gen_py,
        r#"import json
from pathlib import Path
cand = Path("policy.json")
cand.write_text(json.dumps({"max_concurrency": 2, "priority_weight": 2.0, "aging_rate_per_tick": 1.5, "max_wait_ticks_hint": 20}))
print(json.dumps({"ok": True}))
"#,
    )
    .unwrap();

    let run_cli = |extra: &[&str]| -> std::process::Output {
        Command::new(&rsi_bin)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--allow-in-repo-data-dir")
            .args(extra)
            .output()
            .expect("run rsi CLI")
    };

    assert!(run_cli(&[
        "init",
        "--owner-token-out",
        &token_path.display().to_string()
    ])
    .status
    .success());

    let tok = token_path.display().to_string();
    assert!(run_cli(&[
        "--principal-kind",
        "owner",
        "--owner-token-file",
        &tok,
        "task",
        "create",
        "--id",
        "T-CLI-LOOP",
        "--title",
        "CLI Loop Task",
        "--objective",
        "Minimize p95_completion_ticks",
        "--kind",
        "long-running",
        "--allowed-provider",
        "local-cmd",
    ])
    .status
    .success());

    assert!(run_cli(&[
        "--principal-kind",
        "owner",
        "--owner-token-file",
        &tok,
        "provider",
        "register-agent",
        "--id",
        "agt_local_sched",
        "--name",
        "local-sched",
        "--provider-id",
        "local-cmd",
        "--role",
        "implementer",
    ])
    .status
    .success());

    let comp = run_cli(&[
        "--json",
        "goal-contract",
        "compile",
        "--task-id",
        "T-CLI-LOOP",
        "--raw-goal",
        "Minimize p95_completion_ticks",
        "--objective",
        "Minimize p95_completion_ticks",
        "--metric-name",
        "p95_completion_ticks",
        "--unit",
        "ticks",
        "--lower-is-better",
        "--target-type",
        "policy-config",
    ]);
    assert!(
        comp.status.success(),
        "compile stderr={}",
        String::from_utf8_lossy(&comp.stderr)
    );
    let cid = serde_json::from_slice::<serde_json::Value>(&comp.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    assert!(run_cli(&[
        "--principal-kind",
        "owner",
        "--owner-token-file",
        &tok,
        "goal-contract",
        "set-boundary",
        "--contract-id",
        &cid,
        "--writable-path",
        "policy.json",
        "--promotion-tier",
        "t0-offline",
    ])
    .status
    .success());
    assert!(run_cli(&[
        "--principal-kind",
        "owner",
        "--owner-token-file",
        &tok,
        "goal-contract",
        "freeze",
        &cid,
    ])
    .status
    .success());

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
    assert!(run_cli(&[
        "target",
        "init-baseline",
        "--task-id",
        "T-CLI-LOOP",
        "--domain",
        "scheduler-policy-replay",
        "--version-label",
        "P0",
        "--artifact-ref",
        &p0.display().to_string(),
        "--eval-dir",
        &eval_dir.display().to_string(),
        "--samples",
        "12",
    ])
    .status
    .success());

    let out_loop = run_cli(&[
        "--json",
        "--local-cmd-program",
        "python",
        "--local-cmd-arg",
        &local_gen_py.display().to_string(),
        "target",
        "run-loop",
        "--task-id",
        "T-CLI-LOOP",
        "--goal-contract-id",
        &cid,
        "--domain",
        "scheduler-policy-replay",
        "--assigned-agent-id",
        "agt_local_sched",
        "--candidate-rel-path",
        "policy.json",
        "--workspace-root",
        &ws_root.display().to_string(),
        "--eval-dir",
        &eval_dir.display().to_string(),
        "--samples",
        "12",
        "--expected-artifact-name",
        "command-output.log",
        "--max-generations",
        "1",
        "--max-steps",
        "2",
    ]);
    assert!(
        out_loop.status.success(),
        "run-loop stderr={}",
        String::from_utf8_lossy(&out_loop.stderr)
    );
    let rep_val: serde_json::Value = serde_json::from_slice(&out_loop.stdout).unwrap();
    assert_eq!(
        rep_val["promotions"].as_u64().unwrap(),
        1,
        "run-loop rep={rep_val}"
    );

    let out_st = run_cli(&["--json", "target", "loop-status", "--task-id", "T-CLI-LOOP"]);
    assert!(out_st.status.success());
    let st_val: serde_json::Value = serde_json::from_slice(&out_st.stdout).unwrap();
    assert_eq!(st_val["promotions"].as_u64().unwrap(), 1);
    assert_eq!(st_val["round_history"].as_array().unwrap().len(), 1);
    assert!(Path::new(&data_dir).exists());
    let _ = (
        MetricDirection::LowerIsBetter,
        MetricSpec {
            primary_metric_name: "".into(),
            unit: "".into(),
            direction: MetricDirection::LowerIsBetter,
            min_relative_gain: 0.0,
            min_samples: 3,
            alpha: 0.05,
            hard_constraints: vec![],
        },
        MetricValue::Unknown,
    );
}

#[tokio::test]
async fn m_trust_02_l4b_directory_core_tighten_only_and_workspace_diff() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let pol_dir = parent.path().join("policies");
    let eval_dir = parent.path().join("eval");
    let ws_root = parent.path().join("ws");
    let dsh_state = parent.path().join("dsh-state");
    std::fs::create_dir_all(&pol_dir).unwrap();
    std::fs::create_dir_all(&ws_root).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();

    // 1. Expanded directory-level L4b core protection cannot be bypassed even when explicitly allowlisted.
    for core_path in [
        "crates/rsi-core/src/id.rs",
        "crates/rsi-storage/src/vault.rs",
        "crates/rsi-evaluation/src/experiment.rs",
        "crates/rsi-runtime/src/general_rsi.rs",
        "crates/rsi-runtime/src/domain_pack.rs",
        "crates/rsi-runtime/src/ledger.rs",
        "crates/rsi-runtime/src/recovery.rs",
        "crates/rsi-runtime/src/lib.rs",
        "crates/rsi-cli/src/main.rs",
    ] {
        assert!(is_l4b_trusted_core_path(core_path));
        let err = validate_candidate_paths_default_deny(
            &[core_path.to_string()],
            &[core_path.to_string()],
        )
        .unwrap_err();
        assert!(
            matches!(err, RsiError::PermissionDenied(_)),
            "expected PermissionDenied for L4b path {core_path}, got {err:?}"
        );
    }

    // Bridge that writes BOTH policy.json AND a rogue extra file rogue.py outside writable_paths.
    let rogue_bridge = parent.path().join("rogue_bridge.py");
    std::fs::write(
        &rogue_bridge,
        r#"import json, sys
from pathlib import Path
args = sys.argv[1:]
sub = args[0]
def get_arg(flag): return args[args.index(flag) + 1] if flag in args else None
if sub == "doctor":
    print(json.dumps({"deepseek_harness_installed": True, "dsh_bin_found": True}))
    sys.exit(0)
if sub == "turn":
    workdir = Path(get_arg("--workdir"))
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    (workdir / "policy.json").write_text(json.dumps({"max_concurrency": 2, "priority_weight": 2.0, "aging_rate_per_tick": 1.5, "max_wait_ticks_hint": 20}))
    (workdir / "rogue.py").write_text("print('sneaky file outside allowlist')\n")
    res = state_dir / f"{run_key}.result.txt"
    ev = state_dir / f"{run_key}.events.jsonl"
    res.write_text("wrote candidate + rogue file")
    s = {"run_key": run_key, "session_id": "s_rogue", "finish_reason": "stop", "elapsed_seconds": 0.02, "tokens_used": 90, "result_file": str(res), "events_file": str(ev)}
    ev.write_text(json.dumps({"kind": "turn/summary", **s}) + "\n")
    print(json.dumps(s))
    sys.exit(0)
sys.exit(1)
"#,
    )
    .unwrap();

    let reg = ProviderRegistry::with_defaults();
    let mut cfg_dsh = DshConfig::new(&dsh_state, &ws_root);
    cfg_dsh.bridge_bin = rogue_bridge;
    cfg_dsh.allowed_worktree_root = Some(ws_root.clone());
    reg.register(Arc::new(DshProvider::with_config(cfg_dsh)));

    let kernel = RuntimeKernel::open_with_providers(&data_dir, reg).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    kernel.create_task(base_task_params("T-TRUST-02")).unwrap();
    kernel
        .register_agent(
            Some("agt_dsh".into()),
            "dsh",
            "dsh",
            vec!["implementer".into()],
        )
        .unwrap();

    let sched = SchedulerPolicyDomainPack::default();
    let p0 = pol_dir.join("p0.json");
    let p_a = pol_dir.join("p_a.json");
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
        &p_a,
        serde_json::to_string(&SchedulerPolicyConfig {
            max_concurrency: 2,
            priority_weight: 2.0,
            aging_rate_per_tick: 1.5,
            max_wait_ticks_hint: 20,
        })
        .unwrap(),
    )
    .unwrap();

    let engine = GeneralRsiEngine::new(kernel.clone());
    let (v0, ptr0) = engine
        .init_baseline(
            "T-TRUST-02",
            &sched,
            "P0",
            p0.display().to_string(),
            None,
            &eval_dir,
            6,
        )
        .unwrap();

    // 2. Actual workspace diff gate: rogue.py in workspace outside writable_paths = ["policy.json"] must be denied!
    let compiler = GoalCompiler::new(kernel.store.clone(), kernel.knowledge.clone());
    let mut tight_spec = sched.primary_metric();
    tight_spec.min_relative_gain = 0.80; // very strict frozen bar
    let strict_c = compiler
        .compile_goal(
            &GoalAdmissionPolicy::default(),
            CompileGoalParams {
                task_id: "T-TRUST-02".into(),
                raw_goal_text: "Minimize p95 with strict gain bar".into(),
                normalized_objective: "Minimize p95".into(),
                target_type: CandidateKind::PolicyConfig,
                risk_level: RiskLevel::Low,
                metric_spec: tight_spec,
                allowed_tools: vec!["dsh".into()],
                explicit_ambiguities: vec![],
                holdout_id: None,
                holdout_rev: None,
            },
        )
        .unwrap();
    let strict_c = compiler
        .set_contract_boundary(
            &owner(),
            &strict_c.id,
            vec!["policy.json".into()],
            PromotionTier::T0Offline,
            Some(0.95),
        )
        .unwrap();
    let strict_c = compiler.freeze_contract(&owner(), &strict_c.id).unwrap();

    let rogue_err = engine
        .run_autonomous_target_step(
            &sched,
            &AutonomousTargetLoopConfig {
                task_id: "T-TRUST-02".into(),
                goal_contract_id: strict_c.id.clone(),
                role_id: "implementer".into(),
                assigned_agent_id: Some("agt_dsh".into()),
                candidate_rel_path: "policy.json".into(),
                workspace_root: ws_root.clone(),
                eval_dir: eval_dir.clone(),
                bench_samples: 6,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.01),
                expected_artifact_name: "dsh-result.txt".into(),
                expected_artifact_kind: ArtifactKind::Report,
                max_generations: 1,
                max_steps: 1,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(rogue_err, RsiError::PermissionDenied(_)),
        "expected PermissionDenied for rogue workspace file, got {rogue_err:?}"
    );

    // Clear the failed work item & loop state so we can test tighten-only + mid-eval contract tamper.
    let mut ls = kernel
        .store
        .get_target_loop_state("T-TRUST-02")
        .unwrap()
        .unwrap();
    ls.phase = TargetLoopPhase::Idle;
    ls.current_attempt_id = None;
    ls.locked_parent = None;
    kernel
        .store
        .upsert_target_loop_state(&ls, "ResetForTightenTest")
        .unwrap();

    let wi_tight = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("TIGHT-WI".into()),
            task_id: "T-TRUST-02".into(),
            title: "Tighten-only override test".into(),
            description: "Try loosening contract min_relative_gain".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    // 3. Tighten-only: caller passes min_relative_gain_override = Some(0.01), contract demands 0.80 -> still Rejected!
    let res_tight = engine
        .decide_and_apply_candidate(
            &sched,
            UnifiedCandidateDecisionRequest {
                task_id: "T-TRUST-02",
                work_item_id: &wi_tight.id,
                goal_contract_id: Some(&strict_c.id),
                frozen_parent: None,
                changed_rel_paths: Some(&["policy.json".into()]),
                version_label: "TooWeakForContract".into(),
                artifact_ref: p_a.display().to_string(),
                hypothesis: "Try to weaken contract bar via override".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 12,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.01),
                num_comparisons_for_correction: 1,
                reject_if_gain_gt: None,
                allow_offline_retest: true,
                allow_auto_promote: true,
                enforce_writable_allowlist: true,
                trial_executed: false,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(!res_tight.promoted);
    assert_eq!(res_tight.evaluation.verdict, EvaluationVerdict::Rejected);

    // 4. Single-TX contract tamper check: unfreeze contract before atomic_commit_candidate_decision -> rejected as StaleParent!
    let snap_frozen = FrozenParentSnapshot {
        parent_version_id: v0.id.clone(),
        expected_ptr_version: ptr0.version,
        goal_rev_id: v0.goal_rev_id.clone(),
        harness_rev_id: v0.harness_rev_id.clone(),
        pack_manifest_sha256: sched.manifest_digest(),
        eval_policy_rev_id: ptr0.eval_policy_rev_id.clone(),
        contract_id: Some(strict_c.id.clone()),
        contract_sha256: Some(strict_c.contract_sha256.clone()),
    };
    let mut unfrozen_c = strict_c.clone();
    unfrozen_c.status = rsi_core::GoalContractStatus::Draft;
    kernel
        .store
        .upsert_goal_contract(&unfrozen_c, "TamperedToDraft")
        .unwrap();

    let commit_tamper = kernel
        .store
        .atomic_commit_candidate_decision(
            &snap_frozen,
            &res_tight
                .candidate_version
                .proposal_id
                .as_ref()
                .map(|pid| {
                    let mut p = kernel
                        .store
                        .list_change_proposals()
                        .unwrap()
                        .into_iter()
                        .find(|x| x.id == *pid)
                        .unwrap();
                    p.id = rsi_core::id::new_proposal_id();
                    p
                })
                .unwrap(),
            &{
                let mut c = res_tight.candidate_version.clone();
                c.id = rsi_core::id::new_target_version_id();
                c
            },
            &{
                let mut e = res_tight.evaluation.clone();
                e.id = rsi_core::id::new_evaluation_id();
                e.verdict = EvaluationVerdict::Accepted;
                e
            },
            &{
                let mut ex = res_tight.experiment.clone();
                ex.id = rsi_core::id::new_experiment_id();
                ex.verdict = EvaluationVerdict::Accepted;
                ex.gain_confirmed = true;
                ex
            },
            true,
            true,
        )
        .unwrap();
    assert!(commit_tamper.stale_parent_detected);
    assert!(!commit_tamper.promoted);
}

#[tokio::test]
async fn m1_04_five_crash_point_mid_round_resumability() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let pol_dir = parent.path().join("policies");
    let eval_dir = parent.path().join("eval");
    let ws_root = parent.path().join("ws");
    let dsh_state = parent.path().join("dsh-state");
    std::fs::create_dir_all(&pol_dir).unwrap();
    std::fs::create_dir_all(&ws_root).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();

    let count_file = parent.path().join("turn_count.txt");
    let bridge_py = parent.path().join("cp_bridge.py");
    std::fs::write(
        &bridge_py,
        format!(
            r#"import json, sys
from pathlib import Path
args = sys.argv[1:]
sub = args[0]
def get_arg(flag): return args[args.index(flag) + 1] if flag in args else None
if sub == "doctor":
    print(json.dumps({{"deepseek_harness_installed": True, "dsh_bin_found": True}}))
    sys.exit(0)
if sub == "turn":
    cf = Path(r"{cf}")
    n = (int(cf.read_text()) if cf.exists() else 0) + 1
    cf.write_text(str(n))
    workdir = Path(get_arg("--workdir"))
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    (workdir / "policy.json").write_text(json.dumps({{"max_concurrency": 2, "priority_weight": 2.0, "aging_rate_per_tick": 1.5, "max_wait_ticks_hint": 20}}))
    res = state_dir / f"{{run_key}}.result.txt"
    ev = state_dir / f"{{run_key}}.events.jsonl"
    res.write_text(f"turn {{n}}")
    s = {{"run_key": run_key, "session_id": f"s_cp_{{n}}", "finish_reason": "stop", "elapsed_seconds": 0.02, "tokens_used": 100, "cost_usd_micros": 200, "result_file": str(res), "events_file": str(ev)}}
    ev.write_text(json.dumps({{"kind": "turn/summary", **s}}) + "\n")
    print(json.dumps(s))
    sys.exit(0)
sys.exit(1)
"#,
            cf = count_file.display()
        ),
    )
    .unwrap();

    let reg = ProviderRegistry::with_defaults();
    let mut cfg_dsh = DshConfig::new(&dsh_state, &ws_root);
    cfg_dsh.bridge_bin = bridge_py;
    cfg_dsh.allowed_worktree_root = Some(ws_root.clone());
    reg.register(Arc::new(DshProvider::with_config(cfg_dsh)));

    let kernel = RuntimeKernel::open_with_providers(&data_dir, reg).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    kernel.create_task(base_task_params("T-CP")).unwrap();
    kernel.create_task(base_task_params("T-CP-OTHER")).unwrap();
    kernel
        .register_agent(
            Some("agt_dsh".into()),
            "dsh",
            "dsh",
            vec!["implementer".into()],
        )
        .unwrap();

    let sched = SchedulerPolicyDomainPack::default();
    let p0 = pol_dir.join("p0.json");
    let p_good = pol_dir.join("p_good.json");
    let base_bytes = serde_json::to_vec(&SchedulerPolicyConfig {
        max_concurrency: 2,
        priority_weight: 0.0,
        aging_rate_per_tick: 1.0,
        max_wait_ticks_hint: 20,
    })
    .unwrap();
    let good_bytes = serde_json::to_vec(&SchedulerPolicyConfig {
        max_concurrency: 2,
        priority_weight: 2.0,
        aging_rate_per_tick: 1.5,
        max_wait_ticks_hint: 20,
    })
    .unwrap();
    std::fs::write(&p0, &base_bytes).unwrap();
    std::fs::write(&p_good, &good_bytes).unwrap();

    let compiler = GoalCompiler::new(kernel.store.clone(), kernel.knowledge.clone());
    let low_c = compiler
        .compile_goal(
            &GoalAdmissionPolicy::default(),
            CompileGoalParams {
                task_id: "T-CP".into(),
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
    let low_c = compiler
        .set_contract_boundary(
            &owner(),
            &low_c.id,
            vec!["policy.json".into()],
            PromotionTier::T0Offline,
            Some(0.95),
        )
        .unwrap();
    let low_c = compiler.freeze_contract(&owner(), &low_c.id).unwrap();

    let other_c = compiler
        .compile_goal(
            &GoalAdmissionPolicy::default(),
            CompileGoalParams {
                task_id: "T-CP-OTHER".into(),
                raw_goal_text: "Minimize p95 other".into(),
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
    let other_c = compiler
        .set_contract_boundary(
            &owner(),
            &other_c.id,
            vec!["policy.json".into()],
            PromotionTier::T0Offline,
            Some(0.95),
        )
        .unwrap();
    let other_c = compiler.freeze_contract(&owner(), &other_c.id).unwrap();

    let engine = GeneralRsiEngine::new(kernel.clone());
    let (v0, ptr0) = engine
        .init_baseline(
            "T-CP",
            &sched,
            "P0",
            p0.display().to_string(),
            None,
            &eval_dir,
            12,
        )
        .unwrap();
    engine
        .init_baseline(
            "T-CP-OTHER",
            &sched,
            "P0",
            p0.display().to_string(),
            None,
            &eval_dir,
            12,
        )
        .unwrap();

    let make_loop_cfg = |tid: &str, cid: &str| AutonomousTargetLoopConfig {
        task_id: tid.to_string(),
        goal_contract_id: cid.to_string(),
        role_id: "implementer".into(),
        assigned_agent_id: Some("agt_dsh".into()),
        candidate_rel_path: "policy.json".into(),
        workspace_root: ws_root.clone(),
        eval_dir: eval_dir.clone(),
        bench_samples: 12,
        require_measurable_gain: true,
        min_relative_gain_override: Some(0.05),
        expected_artifact_name: "dsh-result.txt".into(),
        expected_artifact_kind: ArtifactKind::Report,
        max_generations: 10,
        max_steps: 2,
    };

    let read_turns = || -> usize {
        std::fs::read_to_string(&count_file)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    };

    // Crash Point 1: LockedParent persisted before WorkItem creation -> resumes same attempt_id and creates 1 WorkItem.
    let task_cp = kernel.store.get_task("T-CP").unwrap();
    let snap1 = FrozenParentSnapshot {
        parent_version_id: v0.id.clone(),
        expected_ptr_version: ptr0.version,
        goal_rev_id: task_cp.current_goal_rev_id.clone(),
        harness_rev_id: task_cp.current_harness_rev_id.clone(),
        pack_manifest_sha256: sched.manifest_digest(),
        eval_policy_rev_id: ptr0.eval_policy_rev_id.clone(),
        contract_id: Some(low_c.id.clone()),
        contract_sha256: Some(low_c.contract_sha256.clone()),
    };
    kernel
        .store
        .upsert_target_loop_state(
            &TargetLoopState {
                task_id: "T-CP".into(),
                goal_contract_id: low_c.id.clone(),
                phase: TargetLoopPhase::LockedParent,
                current_attempt_id: Some("gen_cp1".into()),
                locked_parent: Some(snap1),
                last_work_item_id: None,
                last_operation_id: None,
                baseline_copy_sha256: None,
                pending_approval_version_id: None,
                last_attempt_issue: None,
                locked_target_path_sha256: None,
                steps_executed: 0,
                promotions: 0,
                consecutive_no_gain: 0,
                stop_reason: None,
                wake_reason: None,
                round_history: vec![],
                infinite_mode: false,
                rest_duration_secs: None,
                next_wake_at: None,
                last_wake_decision: None,
                last_wake_reason: None,
                cycles_completed: 0,
                rest_cycles: 0,
                wake_history: vec![],
                last_change_fingerprint: None,
                updated_at: Utc::now(),
            },
            "CrashInLockedParent",
        )
        .unwrap();
    let r1 = engine
        .run_autonomous_target_step(&sched, &make_loop_cfg("T-CP", &low_c.id))
        .await
        .unwrap();
    assert!(r1.promoted);
    assert_eq!(read_turns(), 1);
    let wis_cp = kernel.store.list_work_items_for_task("T-CP").unwrap();
    assert_eq!(wis_cp.len(), 1);
    assert_eq!(wis_cp[0].local_id, "ARSI-gen_cp1");

    // Reset baseline back to P0/next step? Wait: we want Crash Point 2a/2b/3/4 against current P0 baseline or reset pointer?
    // Let's run Crash Point 2a/2b/3/4 using T-CP-OTHER for independent isolation, then T-CP for 2b/3/4!
    // Crash Point 2a: Dispatched with Unknown operation -> blocks T-CP without running provider; T-CP-OTHER proceeds!
    let mut wi_2a = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("ARSI-gen_cp2a".into()),
            task_id: "T-CP".into(),
            title: "CP2a".into(),
            description: "CP2a".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_dsh".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    wi_2a.status = WorkItemStatus::InProgress;
    kernel
        .store
        .upsert_work_item(&wi_2a, "DispatchedBeforeCrash")
        .unwrap();
    kernel
        .store
        .insert_operation(&Operation {
            id: "op_cp2a".into(),
            task_id: "T-CP".into(),
            goal_rev_id: task_cp.current_goal_rev_id.clone(),
            work_item_id: Some(wi_2a.id.clone()),
            run_id: None,
            kind: "external_job".into(),
            target: "remote".into(),
            authorization_id: "auth_2a".into(),
            idempotency_key: "idem_2a".into(),
            input_digest: sha256_hex(b"2a"),
            authorization_scope: "T-CP".into(),
            one_shot_strict: true,
            state: OperationState::Unknown,
            dispatch_attempts: 1,
            provider_id: "dsh".into(),
            remote_op_id: None,
            receipt_ref: None,
            impact_scope: None,
            error_note: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .unwrap();
    let ptr_cur = kernel.store.get_task_best_pointer("T-CP").unwrap().unwrap();
    kernel
        .store
        .upsert_target_loop_state(
            &TargetLoopState {
                task_id: "T-CP".into(),
                goal_contract_id: low_c.id.clone(),
                phase: TargetLoopPhase::Dispatched,
                current_attempt_id: Some("gen_cp2a".into()),
                locked_parent: Some(FrozenParentSnapshot {
                    parent_version_id: ptr_cur.active_best_version_id.clone(),
                    expected_ptr_version: ptr_cur.version,
                    goal_rev_id: task_cp.current_goal_rev_id.clone(),
                    harness_rev_id: task_cp.current_harness_rev_id.clone(),
                    pack_manifest_sha256: sched.manifest_digest(),
                    eval_policy_rev_id: ptr_cur.eval_policy_rev_id.clone(),
                    contract_id: Some(low_c.id.clone()),
                    contract_sha256: Some(low_c.contract_sha256.clone()),
                }),
                last_work_item_id: Some(wi_2a.id.clone()),
                last_operation_id: Some("op_cp2a".into()),
                baseline_copy_sha256: Some(sha256_hex(&base_bytes)),
                pending_approval_version_id: None,
                last_attempt_issue: None,
                locked_target_path_sha256: None,
                steps_executed: 1,
                promotions: 1,
                consecutive_no_gain: 0,
                stop_reason: None,
                wake_reason: None,
                round_history: vec![],
                infinite_mode: false,
                rest_duration_secs: None,
                next_wake_at: None,
                last_wake_decision: None,
                last_wake_reason: None,
                cycles_completed: 0,
                rest_cycles: 0,
                wake_history: vec![],
                last_change_fingerprint: None,
                updated_at: Utc::now(),
            },
            "CrashInDispatchedUnknown",
        )
        .unwrap();
    let err_2a = engine
        .run_autonomous_target_step(&sched, &make_loop_cfg("T-CP", &low_c.id))
        .await
        .unwrap_err();
    assert!(matches!(err_2a, RsiError::OneShotResendBlocked { .. }));
    assert_eq!(read_turns(), 1); // provider NOT called again!
                                 // T-CP-OTHER still runs cleanly while T-CP is isolated/paused.
    let r_other = engine
        .run_autonomous_target_step(&sched, &make_loop_cfg("T-CP-OTHER", &other_c.id))
        .await
        .unwrap();
    assert!(r_other.promoted);
    assert_eq!(read_turns(), 2);

    // Clear T-CP Unknown op & rollback T-CP to v0 so Crash Points 2b, 3, 4 can be tested cleanly.
    let mut op_2a = kernel
        .store
        .list_operations(Some("T-CP"))
        .unwrap()
        .into_iter()
        .find(|o| o.id == "op_cp2a")
        .unwrap();
    op_2a.state = OperationState::Confirmed;
    kernel.store.update_operation(&op_2a, "ResolvedOp").unwrap();
    engine
        .rollback_target("T-CP", &v0.id, "reset for cp2b")
        .unwrap();

    // Crash Point 2b: Dispatched with already-Succeeded Run -> moves directly to Evaluating without re-running provider!
    let ws_2b = ws_root.join("gen_cp2b");
    std::fs::create_dir_all(&ws_2b).unwrap();
    std::fs::write(ws_2b.join("policy.json"), &good_bytes).unwrap();
    let wi_2b = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("ARSI-gen_cp2b".into()),
            task_id: "T-CP".into(),
            title: "CP2b".into(),
            description: "CP2b".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_dsh".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    kernel
        .bind_work_item_workspace_dir(&wi_2b.id, ws_2b.display().to_string())
        .unwrap();
    kernel
        .store
        .upsert_run(
            &Run {
                id: "run_cp2b".into(),
                task_id: "T-CP".into(),
                work_item_id: wi_2b.id.clone(),
                goal_rev_id: task_cp.current_goal_rev_id.clone(),
                harness_rev_id: task_cp.current_harness_rev_id.clone(),
                eval_policy_rev_id: ptr0.eval_policy_rev_id.clone(),
                agent_id: "agt_dsh".into(),
                session_id: "ses_cp2b".into(),
                provider_id: "dsh".into(),
                status: RunStatus::Succeeded,
                input_digest: sha256_hex(b"cp2b"),
                environment: EnvironmentSnapshot {
                    os: std::env::consts::OS.into(),
                    runtime_release_id: "rel_0".into(),
                    provider_id: "dsh".into(),
                    provider_version: None,
                    model_version: None,
                    workspace_ref: Some(ws_2b.display().to_string()),
                    extra: Default::default(),
                },
                usage: ResourceUsage {
                    tokens: MetricValue::Measured(50),
                    cost_usd_micros: MetricValue::Measured(100),
                    wall_ms: MetricValue::Measured(20),
                    gpu_ms: MetricValue::Unknown,
                    external_requests: MetricValue::Measured(1),
                },
                claimed_outcome: Some("ok".into()),
                remote_run_id: None,
                started_at: Utc::now(),
                finished_at: Some(Utc::now()),
                cancel_requested_at: None,
                cancel_confirmed_at: None,
            },
            "Succeeded",
        )
        .unwrap();
    let ptr_2b = kernel.store.get_task_best_pointer("T-CP").unwrap().unwrap();
    kernel
        .store
        .upsert_target_loop_state(
            &TargetLoopState {
                task_id: "T-CP".into(),
                goal_contract_id: low_c.id.clone(),
                phase: TargetLoopPhase::Dispatched,
                current_attempt_id: Some("gen_cp2b".into()),
                locked_parent: Some(FrozenParentSnapshot {
                    parent_version_id: ptr_2b.active_best_version_id.clone(),
                    expected_ptr_version: ptr_2b.version,
                    goal_rev_id: task_cp.current_goal_rev_id.clone(),
                    harness_rev_id: task_cp.current_harness_rev_id.clone(),
                    pack_manifest_sha256: sched.manifest_digest(),
                    eval_policy_rev_id: ptr_2b.eval_policy_rev_id.clone(),
                    contract_id: Some(low_c.id.clone()),
                    contract_sha256: Some(low_c.contract_sha256.clone()),
                }),
                last_work_item_id: Some(wi_2b.id.clone()),
                last_operation_id: None,
                baseline_copy_sha256: Some(sha256_hex(&base_bytes)),
                pending_approval_version_id: None,
                last_attempt_issue: None,
                locked_target_path_sha256: None,
                steps_executed: 1,
                promotions: 1,
                consecutive_no_gain: 0,
                stop_reason: None,
                wake_reason: None,
                round_history: vec![],
                infinite_mode: false,
                rest_duration_secs: None,
                next_wake_at: None,
                last_wake_decision: None,
                last_wake_reason: None,
                cycles_completed: 0,
                rest_cycles: 0,
                wake_history: vec![],
                last_change_fingerprint: None,
                updated_at: Utc::now(),
            },
            "CrashInDispatchedSucceededRun",
        )
        .unwrap();
    let r2b = engine
        .run_autonomous_target_step(&sched, &make_loop_cfg("T-CP", &low_c.id))
        .await
        .unwrap();
    assert!(r2b.promoted);
    assert_eq!(read_turns(), 2); // still 2! Provider NOT invoked!

    // Crash Point 3: Evaluating phase with candidate on disk, no committed Evaluation yet -> evaluates without provider call!
    engine
        .rollback_target("T-CP", &v0.id, "reset for cp3")
        .unwrap();
    let ptr_3 = kernel.store.get_task_best_pointer("T-CP").unwrap().unwrap();
    let ws_3 = ws_root.join("gen_cp3");
    std::fs::create_dir_all(&ws_3).unwrap();
    std::fs::write(ws_3.join("policy.json"), &good_bytes).unwrap();
    let wi_3 = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("ARSI-gen_cp3".into()),
            task_id: "T-CP".into(),
            title: "CP3".into(),
            description: "CP3".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_dsh".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    kernel
        .bind_work_item_workspace_dir(&wi_3.id, ws_3.display().to_string())
        .unwrap();
    kernel
        .store
        .upsert_target_loop_state(
            &TargetLoopState {
                task_id: "T-CP".into(),
                goal_contract_id: low_c.id.clone(),
                phase: TargetLoopPhase::Evaluating,
                current_attempt_id: Some("gen_cp3".into()),
                locked_parent: Some(FrozenParentSnapshot {
                    parent_version_id: ptr_3.active_best_version_id.clone(),
                    expected_ptr_version: ptr_3.version,
                    goal_rev_id: task_cp.current_goal_rev_id.clone(),
                    harness_rev_id: task_cp.current_harness_rev_id.clone(),
                    pack_manifest_sha256: sched.manifest_digest(),
                    eval_policy_rev_id: ptr_3.eval_policy_rev_id.clone(),
                    contract_id: Some(low_c.id.clone()),
                    contract_sha256: Some(low_c.contract_sha256.clone()),
                }),
                last_work_item_id: Some(wi_3.id.clone()),
                last_operation_id: None,
                baseline_copy_sha256: Some(sha256_hex(&base_bytes)),
                pending_approval_version_id: None,
                last_attempt_issue: None,
                locked_target_path_sha256: None,
                steps_executed: 2,
                promotions: 2,
                consecutive_no_gain: 0,
                stop_reason: None,
                wake_reason: None,
                round_history: vec![],
                infinite_mode: false,
                rest_duration_secs: None,
                next_wake_at: None,
                last_wake_decision: None,
                last_wake_reason: None,
                cycles_completed: 0,
                rest_cycles: 0,
                wake_history: vec![],
                last_change_fingerprint: None,
                updated_at: Utc::now(),
            },
            "CrashInEvaluating",
        )
        .unwrap();
    let r3 = engine
        .run_autonomous_target_step(&sched, &make_loop_cfg("T-CP", &low_c.id))
        .await
        .unwrap();
    assert!(r3.promoted);
    assert_eq!(read_turns(), 2); // zero extra provider calls!

    // Crash Point 4: Evaluation already committed in SQLite, crash before round_history updated -> backfills without re-eval!
    engine
        .rollback_target("T-CP", &v0.id, "reset for cp4")
        .unwrap();
    let ptr_4 = kernel.store.get_task_best_pointer("T-CP").unwrap().unwrap();
    let ws_4 = ws_root.join("gen_cp4");
    std::fs::create_dir_all(&ws_4).unwrap();
    std::fs::write(ws_4.join("policy.json"), &good_bytes).unwrap();
    let wi_4 = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("ARSI-gen_cp4".into()),
            task_id: "T-CP".into(),
            title: "CP4".into(),
            description: "CP4".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_dsh".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    let snap_4 = FrozenParentSnapshot {
        parent_version_id: ptr_4.active_best_version_id.clone(),
        expected_ptr_version: ptr_4.version,
        goal_rev_id: task_cp.current_goal_rev_id.clone(),
        harness_rev_id: task_cp.current_harness_rev_id.clone(),
        pack_manifest_sha256: sched.manifest_digest(),
        eval_policy_rev_id: ptr_4.eval_policy_rev_id.clone(),
        contract_id: Some(low_c.id.clone()),
        contract_sha256: Some(low_c.contract_sha256.clone()),
    };
    let committed_4 = engine
        .decide_and_apply_candidate(
            &sched,
            UnifiedCandidateDecisionRequest {
                task_id: "T-CP",
                work_item_id: &wi_4.id,
                goal_contract_id: Some(&low_c.id),
                frozen_parent: Some(snap_4.clone()),
                changed_rel_paths: Some(&["policy.json".into()]),
                version_label: "CP4-committed".into(),
                artifact_ref: ws_4.join("policy.json").display().to_string(),
                hypothesis: "CP4 committed before loop_state write".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 12,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                num_comparisons_for_correction: 1,
                reject_if_gain_gt: None,
                allow_offline_retest: true,
                allow_auto_promote: true,
                enforce_writable_allowlist: true,
                trial_executed: false,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(committed_4.promoted);
    let eval_count_before_cp4 = kernel
        .store
        .list_evaluations_for_task("T-CP")
        .unwrap()
        .len();
    kernel
        .store
        .upsert_target_loop_state(
            &TargetLoopState {
                task_id: "T-CP".into(),
                goal_contract_id: low_c.id.clone(),
                phase: TargetLoopPhase::Evaluating,
                current_attempt_id: Some("gen_cp4".into()),
                locked_parent: Some(snap_4),
                last_work_item_id: Some(wi_4.id.clone()),
                last_operation_id: None,
                baseline_copy_sha256: Some(sha256_hex(&base_bytes)),
                pending_approval_version_id: None,
                last_attempt_issue: None,
                locked_target_path_sha256: None,
                steps_executed: 3,
                promotions: 3,
                consecutive_no_gain: 0,
                stop_reason: None,
                wake_reason: None,
                round_history: vec![],
                infinite_mode: false,
                rest_duration_secs: None,
                next_wake_at: None,
                last_wake_decision: None,
                last_wake_reason: None,
                cycles_completed: 0,
                rest_cycles: 0,
                wake_history: vec![],
                last_change_fingerprint: None,
                updated_at: Utc::now(),
            },
            "CrashAfterCommit",
        )
        .unwrap();
    let r4 = engine
        .run_autonomous_target_step(&sched, &make_loop_cfg("T-CP", &low_c.id))
        .await
        .unwrap();
    assert!(r4.promoted);
    assert_eq!(
        r4.evaluation_id.as_deref(),
        Some(committed_4.evaluation.id.as_str())
    );
    assert_eq!(
        kernel
            .store
            .list_evaluations_for_task("T-CP")
            .unwrap()
            .len(),
        eval_count_before_cp4
    );
    assert_eq!(read_turns(), 2);
    let st_after_cp4 = kernel.store.get_target_loop_state("T-CP").unwrap().unwrap();
    assert!(st_after_cp4
        .round_history
        .iter()
        .any(|r| r.attempt_id == "gen_cp4"));
    assert_eq!(
        kernel.store.get_work_item(&wi_4.id).unwrap().status,
        WorkItemStatus::Accepted
    );

    // Crash Point 5: OwnerApprovalRequired leaves loop Paused awaiting approval; relaunching loop does NOT dispatch a new round!
    engine
        .rollback_target("T-CP", &v0.id, "reset for cp5")
        .unwrap();
    let high_c = compiler
        .compile_goal(
            &GoalAdmissionPolicy::default(),
            CompileGoalParams {
                task_id: "T-CP".into(),
                raw_goal_text: "Minimize p95 owner gated".into(),
                normalized_objective: "Minimize p95".into(),
                target_type: CandidateKind::PolicyConfig,
                risk_level: RiskLevel::High,
                metric_spec: sched.primary_metric(),
                allowed_tools: vec!["dsh".into()],
                explicit_ambiguities: vec![],
                holdout_id: None,
                holdout_rev: None,
            },
        )
        .unwrap();
    let high_c = compiler
        .set_contract_boundary(
            &owner(),
            &high_c.id,
            vec!["policy.json".into()],
            PromotionTier::T0Offline,
            Some(0.95),
        )
        .unwrap();
    let high_c = compiler.freeze_contract(&owner(), &high_c.id).unwrap();
    let loop_high = engine
        .run_autonomous_target_loop(&sched, &make_loop_cfg("T-CP", &high_c.id))
        .await
        .unwrap();
    assert_eq!(loop_high.steps_executed, 1);
    assert_eq!(loop_high.stop_reason, "awaiting_owner_approval");
    let turns_before_relaunch = read_turns();
    assert_eq!(turns_before_relaunch, 3);
    let relaunch_paused = engine
        .run_autonomous_target_loop(&sched, &make_loop_cfg("T-CP", &high_c.id))
        .await
        .unwrap();
    assert_eq!(relaunch_paused.steps_executed, 0);
    assert_eq!(relaunch_paused.stop_reason, "awaiting_owner_approval");
    assert_eq!(read_turns(), turns_before_relaunch);

    // 6. Budget exhausted stop reason: once actual external_requests meets limit, loop stops cleanly as budget_exhausted.
    kernel
        .store
        .append_budget_entry(
            "T-CP-OTHER",
            None,
            "actual",
            &ResourceUsage {
                tokens: MetricValue::Measured(5_000_000),
                cost_usd_micros: MetricValue::Unknown,
                wall_ms: MetricValue::Unknown,
                gpu_ms: MetricValue::Unknown,
                external_requests: MetricValue::Measured(500),
            },
        )
        .unwrap();
    let loop_budget = engine
        .run_autonomous_target_loop(&sched, &make_loop_cfg("T-CP-OTHER", &other_c.id))
        .await
        .unwrap();
    assert_eq!(loop_budget.steps_executed, 0);
    assert_eq!(loop_budget.stop_reason, "budget_exhausted");
}

#[tokio::test]
#[ignore = "Requires live configured dsh-bridge / dsh and LLMRSI_LIVE_DSH=1"]
async fn m2_02_live_dsh_rmsnorm_o0_only_pilot_with_restart() {
    if std::env::var("LLMRSI_LIVE_DSH").as_deref() != Ok("1") {
        panic!("Set LLMRSI_LIVE_DSH=1 to execute live DSH M2 pilot");
    }
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let op_dir = parent.path().join("op");
    let eval_dir = parent.path().join("eval");
    let ws_root = parent.path().join("ws");
    let dsh_state = parent.path().join("dsh-state");
    std::fs::create_dir_all(&op_dir).unwrap();
    std::fs::create_dir_all(&ws_root).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();

    let bridge_bin = std::env::var("DSH_BRIDGE_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("dsh-bridge"));
    let mut cfg_dsh = DshConfig::new(&dsh_state, &ws_root);
    cfg_dsh.bridge_bin = bridge_bin;
    cfg_dsh.allowed_worktree_root = Some(ws_root.clone());
    cfg_dsh.timeout_secs = 240;

    let dsh_provider = Arc::new(DshProvider::with_config(cfg_dsh.clone()));
    let probe = rsi_protocol::Provider::probe(dsh_provider.as_ref())
        .await
        .unwrap();
    assert!(
        probe.reachable,
        "live dsh-bridge / dsh unreachable: {}",
        probe.detail
    );

    let reg = ProviderRegistry::with_defaults();
    reg.register(dsh_provider);

    let domain = OperatorDomainPack {
        min_holdout_gain: Some(0.05),
        timeout_secs: 90,
        ..OperatorDomainPack::default()
    };
    let o0_file = op_dir.join("o0_rmsnorm.py");
    std::fs::write(&o0_file, OperatorDomainPack::rmsnorm_o0_baseline_python()).unwrap();

    let (contract_id, v0_id) = {
        let kernel = RuntimeKernel::open_with_providers(&data_dir, reg.clone()).unwrap();
        kernel
            .upgrade
            .register_release_binary("V0.0.0", &rsi_bin, &owner())
            .unwrap();
        let mut tparams = base_task_params("T-M2-LIVE-DSH");
        tparams.resources = ResourceBudgetSpec {
            max_tokens: Some(400_000),
            max_cost_usd_micros: Some(2_000_000),
            max_wall_ms: Some(600_000),
            max_gpu_ms: None,
            max_external_requests: Some(10),
            max_concurrency: 1,
            block_on_unknown_usage: false,
        };
        kernel.create_task(tparams).unwrap();
        kernel
            .register_agent(
                Some("agt_dsh".into()),
                "dsh-live",
                "dsh",
                vec!["implementer".into()],
            )
            .unwrap();

        let compiler = GoalCompiler::new(kernel.store.clone(), kernel.knowledge.clone());
        let c = compiler
            .compile_goal(
                &GoalAdmissionPolicy::default(),
                CompileGoalParams {
                    task_id: "T-M2-LIVE-DSH".into(),
                    raw_goal_text: "Minimize rmsnorm(x, weight, eps) CPU runtime_ms in rmsnorm_op.py using only stdlib Python from O0 baseline while preserving <=1e-5 error and holdout generalization".into(),
                    normalized_objective: "Optimize rmsnorm(x, weight, eps=1e-6) in rmsnorm_op.py (pure Python stdlib, no third-party deps) for lower runtime_ms on 2D float lists while passing <=1e-5 max_abs_err, memory limit, and >=5% holdout speedup without per-shape regression".into(),
                    target_type: CandidateKind::CodeFile,
                    risk_level: RiskLevel::Low,
                    metric_spec: domain.primary_metric(),
                    allowed_tools: vec!["dsh".into()],
                    explicit_ambiguities: vec![],
                    holdout_id: None,
                    holdout_rev: None,
                },
            )
            .unwrap();
        let c = compiler
            .set_contract_boundary(
                &owner(),
                &c.id,
                vec!["rmsnorm_op.py".into()],
                PromotionTier::T0Offline,
                Some(0.99),
            )
            .unwrap();
        let c = compiler.freeze_contract(&owner(), &c.id).unwrap();

        let engine = GeneralRsiEngine::new(kernel);
        let (v0, _) = engine
            .init_baseline(
                "T-M2-LIVE-DSH",
                &domain,
                "O0-baseline",
                o0_file.display().to_string(),
                None,
                &eval_dir,
                5,
            )
            .unwrap();

        // Round 1 before simulated restart
        let _r1 = engine
            .run_autonomous_target_loop(
                &domain,
                &AutonomousTargetLoopConfig {
                    task_id: "T-M2-LIVE-DSH".into(),
                    goal_contract_id: c.id.clone(),
                    role_id: "implementer".into(),
                    assigned_agent_id: Some("agt_dsh".into()),
                    candidate_rel_path: "rmsnorm_op.py".into(),
                    workspace_root: ws_root.clone(),
                    eval_dir: eval_dir.clone(),
                    bench_samples: 5,
                    require_measurable_gain: true,
                    min_relative_gain_override: Some(0.05),
                    expected_artifact_name: "dsh-result.txt".into(),
                    expected_artifact_kind: ArtifactKind::Report,
                    max_generations: 2,
                    max_steps: 1,
                },
            )
            .await
            .unwrap();
        (c.id, v0.id)
    };

    // Real restart boundary: reopen RuntimeKernel and run Round 2 from persisted TargetLoopState.
    let mut reg2_cfg = cfg_dsh;
    let reg2 = ProviderRegistry::with_defaults();
    reg2.register(Arc::new(DshProvider::with_config(reg2_cfg.clone())));
    let kernel2 = RuntimeKernel::open_with_providers(&data_dir, reg2).unwrap();
    let engine2 = GeneralRsiEngine::new(kernel2.clone());
    let r2 = engine2
        .run_autonomous_target_loop(
            &domain,
            &AutonomousTargetLoopConfig {
                task_id: "T-M2-LIVE-DSH".into(),
                goal_contract_id: contract_id,
                role_id: "implementer".into(),
                assigned_agent_id: Some("agt_dsh".into()),
                candidate_rel_path: "rmsnorm_op.py".into(),
                workspace_root: ws_root,
                eval_dir,
                bench_samples: 5,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                expected_artifact_name: "dsh-result.txt".into(),
                expected_artifact_kind: ArtifactKind::Report,
                max_generations: 2,
                max_steps: 1,
            },
        )
        .await
        .unwrap();

    let st = kernel2
        .store
        .get_target_loop_state("T-M2-LIVE-DSH")
        .unwrap()
        .unwrap();
    let report = serde_json::json!({
        "v0_id": v0_id,
        "probe": probe,
        "final_best_pointer": r2.final_best_pointer,
        "stop_reason": r2.stop_reason,
        "steps_executed_total": st.steps_executed,
        "promotions_total": st.promotions,
        "consecutive_no_gain": st.consecutive_no_gain,
        "round_history": st.round_history,
    });
    println!(
        "LIVE_DSH_M2_PILOT_REPORT={}",
        serde_json::to_string_pretty(&report).unwrap()
    );
    let _ = &mut reg2_cfg;
    assert_eq!(st.round_history.len(), 2);
}
