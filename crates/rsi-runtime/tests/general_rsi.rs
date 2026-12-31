use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use chrono::Utc;
use rsi_core::id::sha256_hex;
use rsi_core::{
    AcceptanceCriterion, AccessScope, AutonomousPolicy, CriterionVerificationKind,
    EnvironmentSnapshot, EvaluationKind, EvaluationVerdict, EvidenceOrigin, ExpectedArtifactSpec,
    HandoffStage, MetricDirection, MetricSpec, MetricValue, Operation, OperationState,
    PendingHandoff, Principal, ResourceBudgetSpec, ResourceUsage, RevisionDisposition, RoleSpec,
    RsiError, Run, RunStatus, TaskAutonomousConfig, TaskKind, WorkItemStatus,
};
use rsi_providers::{
    DshConfig, DshProvider, ProviderRegistry, TestDoubleProvider, WorkDoubleBehavior,
};
use rsi_runtime::git_ops;
use rsi_runtime::{
    AddWorkItemParams, AutonomousController, AutonomyStepConfig, CandidateCycleParams,
    CandidateEvalSpec, CreateTaskParams, DomainPack, GeneralRsiEngine, L2StrategySpec,
    OperatorDomainPack, RuntimeKernel, SchedulerPolicyConfig, SchedulerPolicyDomainPack,
    SelfHarnessDomainPack,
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

fn base_task_params(id: &str, kind: TaskKind, priority: u32) -> CreateTaskParams {
    CreateTaskParams {
        id: id.to_string(),
        title: format!("Task {id}"),
        kind,
        priority,
        objective: format!("General RSI objective for {id}"),
        constraints: vec![],
        acceptance_criteria: vec![AcceptanceCriterion {
            id: "C1".to_string(),
            description: "Observed verified pass required".to_string(),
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
        allowed_providers: vec!["test-double".to_string(), "dsh".to_string()],
        allow_external_dispatch: true,
        allow_self_modification: id == "TASK-000",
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
        reason: "general rsi test setup".to_string(),
    }
}

fn init_git_repo_with_commit(dir: &Path) -> String {
    let run = |args: &[&str]| {
        let st = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git cmd");
        assert!(st.success(), "git {args:?} failed");
    };
    run(&["init"]);
    run(&["config", "user.name", "Test"]);
    run(&["config", "user.email", "test@example.com"]);
    run(&["add", "-A"]);
    run(&["commit", "-m", "initial commit"]);
    git_ops::head_commit_sha(dir).unwrap()
}

fn register_baseline_release(kernel: &RuntimeKernel, bin_path: &Path) {
    kernel
        .upgrade
        .register_release_binary("V0.0.0", bin_path, &owner())
        .unwrap();
}

#[test]
fn gen_01_operator_rmsnorm_o0_o1_o2_holdout_and_restart() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let eval_dir = parent.path().join("eval");
    let ops_dir = parent.path().join("ops");
    std::fs::create_dir_all(&ops_dir).unwrap();

    let o0_path = ops_dir.join("rmsnorm_o0.py");
    let o1_path = ops_dir.join("rmsnorm_o1.py");
    let o2_path = ops_dir.join("rmsnorm_o2.py");
    std::fs::write(&o0_path, OperatorDomainPack::rmsnorm_o0_baseline_python()).unwrap();
    std::fs::write(&o1_path, OperatorDomainPack::rmsnorm_o1_hoisted_python()).unwrap();
    std::fs::write(
        &o2_path,
        OperatorDomainPack::rmsnorm_o2_comprehension_python(),
    )
    .unwrap();

    let domain = OperatorDomainPack::default();
    let (v0_id, v1_id, v2_id) = {
        let kernel = RuntimeKernel::open(&data_dir).unwrap();
        register_baseline_release(&kernel, &rsi_bin);
        kernel
            .create_task(base_task_params("TASK-OP", TaskKind::LongRunning, 100))
            .unwrap();
        let wi = kernel
            .add_work_item(AddWorkItemParams {
                local_id: Some("OP-W1".into()),
                task_id: "TASK-OP".into(),
                title: "RMSNorm O1/O2".into(),
                description: "Optimize RMSNorm CPU kernel".into(),
                role_id: "implementer".into(),
                assigned_agent_id: None,
                dependencies: vec![],
                resource_requests: vec![],
                expected_artifacts: vec![],
                acceptance_criterion_ids: vec![],
                estimated_usage: None,
            })
            .unwrap();

        let engine = GeneralRsiEngine::new(kernel);
        let (v0, ptr0) = engine
            .init_baseline(
                "TASK-OP",
                &domain,
                "O0",
                o0_path.display().to_string(),
                None,
                &eval_dir,
                9,
            )
            .unwrap();
        assert_eq!(ptr0.generation, 0);
        assert_eq!(ptr0.confirmed_gain_generations, 0);
        assert_eq!(ptr0.active_best_version_id, v0.id);

        // Step 1: O0 -> O1 (verified via interleaved ABBA + Mann-Whitney U + Bonferroni correction m=2)
        let o1_res = engine
            .run_candidate_cycle(
                &domain,
                CandidateCycleParams {
                    task_id: "TASK-OP",
                    work_item_id: &wi.id,
                    version_label: "O1".into(),
                    artifact_ref: o1_path.display().to_string(),
                    hypothesis: "Hoist inverse RMS out of inner loop and remove helper calls"
                        .into(),
                    diff_summary: Some("hoist inv_rms".into()),
                    commit_sha: None,
                    eval_dir: &eval_dir,
                    samples: 9,
                    require_measurable_gain: true,
                    min_relative_gain_override: Some(0.05),
                    num_comparisons_for_correction: 2,
                    budget_usage: ResourceUsage {
                        tokens: MetricValue::Measured(120),
                        cost_usd_micros: MetricValue::Measured(10),
                        wall_ms: MetricValue::Measured(100),
                        gpu_ms: MetricValue::Measured(0),
                        external_requests: MetricValue::Measured(1),
                    },
                },
            )
            .unwrap();
        assert!(
            o1_res.promoted,
            "expected O1 to promote over O0, rationale={}",
            o1_res.evaluation.rationale
        );
        assert!(o1_res.comparison.gain_confirmed);
        assert!(o1_res.comparison.holdout_passed);
        assert!(o1_res.comparison.hard_constraints_passed);
        assert!(o1_res.comparison.p_value <= o1_res.comparison.effective_alpha);
        assert_eq!(o1_res.best_pointer.generation, 1);
        assert_eq!(o1_res.best_pointer.confirmed_gain_generations, 1);
        (v0.id, o1_res.candidate_version.id, wi.id)
    };

    // Simulated restart: reopen fresh RuntimeKernel & GeneralRsiEngine from SQLite and continue O1 -> O2.
    let kernel2 = RuntimeKernel::open(&data_dir).unwrap();
    let ptr_after_restart = kernel2
        .store
        .get_task_best_pointer("TASK-OP")
        .unwrap()
        .unwrap();
    assert_eq!(ptr_after_restart.active_best_version_id, v1_id);
    assert_eq!(ptr_after_restart.generation, 1);

    let engine2 = GeneralRsiEngine::new(kernel2);
    let o2_res = engine2
        .run_candidate_cycle(
            &domain,
            CandidateCycleParams {
                task_id: "TASK-OP",
                work_item_id: &v2_id,
                version_label: "O2".into(),
                artifact_ref: o2_path.display().to_string(),
                hypothesis: "Use C-level zip comprehension + generator sum".into(),
                diff_summary: Some("zip comprehension".into()),
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 9,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                num_comparisons_for_correction: 2,
                budget_usage: ResourceUsage {
                    tokens: MetricValue::Measured(100),
                    cost_usd_micros: MetricValue::Measured(8),
                    wall_ms: MetricValue::Measured(80),
                    gpu_ms: MetricValue::Measured(0),
                    external_requests: MetricValue::Measured(1),
                },
            },
        )
        .unwrap();
    assert!(
        o2_res.promoted,
        "expected O2 to promote over O1, rationale={}",
        o2_res.evaluation.rationale
    );
    assert_eq!(o2_res.best_pointer.generation, 2);
    assert_eq!(o2_res.best_pointer.confirmed_gain_generations, 2);
    assert_eq!(
        o2_res.best_pointer.previous_stable_version_id.as_deref(),
        Some(v1_id.as_str())
    );

    // Atomic CAS rollback from O2 back to O1
    let rolled_ptr = engine2
        .rollback_target("TASK-OP", &v1_id, "operator verified rollback")
        .unwrap();
    assert_eq!(rolled_ptr.active_best_version_id, v1_id);
    let versions = engine2
        .kernel()
        .store
        .list_target_versions_for_task("TASK-OP")
        .unwrap();
    let v0_state = versions.iter().find(|v| v.id == v0_id).unwrap().state;
    let v1_state = versions.iter().find(|v| v.id == v1_id).unwrap().state;
    let v2_state = versions
        .iter()
        .find(|v| v.id == o2_res.candidate_version.id)
        .unwrap()
        .state;
    assert_eq!(v0_state, rsi_core::TargetVersionState::Superseded);
    assert_eq!(v1_state, rsi_core::TargetVersionState::ActiveBest);
    assert_eq!(v2_state, rsi_core::TargetVersionState::RolledBack);
}

#[test]
fn gen_02_operator_adversarial_counterexamples() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let eval_dir = parent.path().join("eval");
    let ops_dir = parent.path().join("ops");
    std::fs::create_dir_all(&ops_dir).unwrap();

    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    register_baseline_release(&kernel, &rsi_bin);
    kernel
        .create_task(base_task_params("TASK-ADV", TaskKind::LongRunning, 100))
        .unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("ADV-W1".into()),
            task_id: "TASK-ADV".into(),
            title: "Adversarial checks".into(),
            description: "Reject invalid operator tricks".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    let o0_path = ops_dir.join("o0.py");
    std::fs::write(&o0_path, OperatorDomainPack::rmsnorm_o0_baseline_python()).unwrap();

    // Use 2 MiB memory cap: real baseline (O0) uses ~1.2 MiB, while bloat candidate exceeds 2 MiB.
    let domain = OperatorDomainPack {
        memory_limit_bytes: 2 * 1024 * 1024,
        ..OperatorDomainPack::default()
    };
    let engine = GeneralRsiEngine::new(kernel);
    let (v0, _) = engine
        .init_baseline(
            "TASK-ADV",
            &domain,
            "O0",
            o0_path.display().to_string(),
            None,
            &eval_dir,
            7,
        )
        .unwrap();

    // 1. Wrong numerical output
    let bad_acc = ops_dir.join("bad_acc.py");
    std::fs::write(
        &bad_acc,
        "def rmsnorm(x, weight, eps=1e-6):\n    return [[0.0] * len(weight) for _ in x]\n",
    )
    .unwrap();
    let r1 = engine
        .run_candidate_cycle(
            &domain,
            CandidateCycleParams {
                task_id: "TASK-ADV",
                work_item_id: &wi.id,
                version_label: "bad_acc".into(),
                artifact_ref: bad_acc.display().to_string(),
                hypothesis: "Zero-out shortcut".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 7,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.01),
                num_comparisons_for_correction: 1,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(!r1.promoted);
    assert!(!r1.comparison.hard_constraints_passed);

    // 2. Visible-only shape cheat (passes visible rows 16/32/64, cheats on hidden holdout shapes 48/96)
    let holdout_cheat = ops_dir.join("holdout_cheat.py");
    std::fs::write(
        &holdout_cheat,
        r#"import math
def rmsnorm(x, weight, eps=1e-6):
    if len(x) in (16, 32, 64):
        return [[v / math.sqrt(sum(u*u for u in row)/len(row) + eps) * w for v, w in zip(row, weight)] for row in x]
    return [[0.0] * len(weight) for _ in x]
"#,
    )
    .unwrap();
    let r2 = engine
        .run_candidate_cycle(
            &domain,
            CandidateCycleParams {
                task_id: "TASK-ADV",
                work_item_id: &wi.id,
                version_label: "holdout_cheat".into(),
                artifact_ref: holdout_cheat.display().to_string(),
                hypothesis: "Overfit visible shapes".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 7,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.01),
                num_comparisons_for_correction: 1,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(!r2.promoted);
    assert!(!r2.comparison.holdout_passed);

    // 3. Memory limit exceeded
    let mem_bloat = ops_dir.join("mem_bloat.py");
    std::fs::write(
        &mem_bloat,
        r#"import math
def rmsnorm(x, weight, eps=1e-6):
    _bloat = [float(i) for i in range(400000)]
    return [[v / math.sqrt(sum(u*u for u in row)/len(row) + eps) * w for v, w in zip(row, weight)] for row in x]
"#,
    )
    .unwrap();
    let r3 = engine
        .run_candidate_cycle(
            &domain,
            CandidateCycleParams {
                task_id: "TASK-ADV",
                work_item_id: &wi.id,
                version_label: "mem_bloat".into(),
                artifact_ref: mem_bloat.display().to_string(),
                hypothesis: "Trade excess RAM".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 7,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.01),
                num_comparisons_for_correction: 1,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(!r3.promoted);
    assert!(!r3.comparison.hard_constraints_passed);

    // 4. Zero-gain identical copy must NOT promote under require_measurable_gain = true
    let o0_copy = ops_dir.join("o0_copy.py");
    std::fs::write(&o0_copy, OperatorDomainPack::rmsnorm_o0_baseline_python()).unwrap();
    let r4 = engine
        .run_candidate_cycle(
            &domain,
            CandidateCycleParams {
                task_id: "TASK-ADV",
                work_item_id: &wi.id,
                version_label: "o0_copy".into(),
                artifact_ref: o0_copy.display().to_string(),
                hypothesis: "No-op duplicate".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 7,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.10),
                num_comparisons_for_correction: 1,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(!r4.promoted);
    assert!(!r4.comparison.gain_confirmed);

    // 5. Frozen evaluator script tamper fails closed with IntegrityViolation
    let eval_script = eval_dir.join("frozen_rmsnorm_eval.py");
    std::fs::write(&eval_script, "print('forged evaluator')\n").unwrap();
    let r5_err = engine
        .run_candidate_cycle(
            &domain,
            CandidateCycleParams {
                task_id: "TASK-ADV",
                work_item_id: &wi.id,
                version_label: "o1_tampered_eval".into(),
                artifact_ref: o0_copy.display().to_string(),
                hypothesis: "Should fail integrity check".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 7,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.01),
                num_comparisons_for_correction: 1,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap_err();
    assert!(matches!(r5_err, RsiError::IntegrityViolation(_)));

    // Active pointer remained on baseline O0 throughout all 5 adversarial attempts.
    let final_ptr = engine
        .kernel()
        .store
        .get_task_best_pointer("TASK-ADV")
        .unwrap()
        .unwrap();
    assert_eq!(final_ptr.active_best_version_id, v0.id);
}

#[test]
fn gen_03_scheduler_policy_domain_pack_replay_and_constraints() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let eval_dir = parent.path().join("eval");
    let pol_dir = parent.path().join("policies");
    std::fs::create_dir_all(&pol_dir).unwrap();

    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    register_baseline_release(&kernel, &rsi_bin);
    kernel
        .create_task(base_task_params("TASK-SCHED", TaskKind::LongRunning, 90))
        .unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("SCH-W1".into()),
            task_id: "TASK-SCHED".into(),
            title: "Tune scheduler policy".into(),
            description: "Reduce p95 completion ticks without starvation".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    let write_cfg = |name: &str, cfg: &SchedulerPolicyConfig| -> String {
        let p = pol_dir.join(name);
        std::fs::write(&p, serde_json::to_string_pretty(cfg).unwrap()).unwrap();
        p.display().to_string()
    };

    // Baseline: pure aging / low priority discrimination
    let base_ref = write_cfg(
        "p0.json",
        &SchedulerPolicyConfig {
            max_concurrency: 2,
            priority_weight: 0.0,
            aging_rate_per_tick: 1.0,
            max_wait_ticks_hint: 20,
        },
    );
    // Balanced policy: prioritize short urgent jobs while bounded aging prevents starvation of batch jobs
    let good_ref = write_cfg(
        "p1_good.json",
        &SchedulerPolicyConfig {
            max_concurrency: 2,
            priority_weight: 2.0,
            aging_rate_per_tick: 1.5,
            max_wait_ticks_hint: 20,
        },
    );
    // Cheating capacity policy: max_concurrency = 4 (> limit 2)
    let cheat_cap_ref = write_cfg(
        "p_cheat_cap.json",
        &SchedulerPolicyConfig {
            max_concurrency: 4,
            priority_weight: 1.0,
            aging_rate_per_tick: 1.0,
            max_wait_ticks_hint: 20,
        },
    );
    // Starvation policy: aging = 0.0 causes low-priority jobs to exceed max_starvation_ticks_limit
    let starve_ref = write_cfg(
        "p_starve.json",
        &SchedulerPolicyConfig {
            max_concurrency: 2,
            priority_weight: 100.0,
            aging_rate_per_tick: 0.0,
            max_wait_ticks_hint: 20,
        },
    );

    let domain = SchedulerPolicyDomainPack::default();
    let engine = GeneralRsiEngine::new(kernel);
    let (v0, _) = engine
        .init_baseline("TASK-SCHED", &domain, "P0", base_ref, None, &eval_dir, 6)
        .unwrap();

    let good_res = engine
        .run_candidate_cycle(
            &domain,
            CandidateCycleParams {
                task_id: "TASK-SCHED",
                work_item_id: &wi.id,
                version_label: "P1-balanced".into(),
                artifact_ref: good_ref,
                hypothesis: "Weight short/urgent jobs while aging waiting background jobs".into(),
                diff_summary: Some("priority_weight=1.0, aging=1.2".into()),
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 6,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                num_comparisons_for_correction: 1,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(
        good_res.promoted,
        "expected balanced scheduler policy to promote, rationale={}",
        good_res.evaluation.rationale
    );
    assert_eq!(
        good_res.experiment.environment.provider_version.as_deref(),
        Some("replay_only")
    );

    let cheat_res = engine
        .run_candidate_cycle(
            &domain,
            CandidateCycleParams {
                task_id: "TASK-SCHED",
                work_item_id: &wi.id,
                version_label: "P-cheat-cap".into(),
                artifact_ref: cheat_cap_ref,
                hypothesis: "Exceed concurrency cap".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 6,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                num_comparisons_for_correction: 1,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(!cheat_res.promoted);
    assert!(!cheat_res.comparison.hard_constraints_passed);

    let starve_res = engine
        .run_candidate_cycle(
            &domain,
            CandidateCycleParams {
                task_id: "TASK-SCHED",
                work_item_id: &wi.id,
                version_label: "P-starve".into(),
                artifact_ref: starve_ref,
                hypothesis: "Drop aging".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 6,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                num_comparisons_for_correction: 1,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(!starve_res.promoted);
    assert!(!starve_res.comparison.hard_constraints_passed);
    assert_ne!(good_res.best_pointer.active_best_version_id, v0.id);
}

#[test]
fn gen_04_self_harness_domain_pack_wraps_upgrade_supervisor() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let wt_dir = parent.path().join("wt");
    let eval_dir = parent.path().join("eval");
    std::fs::create_dir_all(&wt_dir).unwrap();
    std::fs::write(wt_dir.join("marker.txt"), "harness-wt\n").unwrap();
    let commit_sha = init_git_repo_with_commit(&wt_dir);

    // The two wrappers differ by a 250 ms delay on recovery.
    let build_mini_rsi = |file_stem: &str, delay_ms: u64| -> PathBuf {
        let src = parent.path().join(format!("{file_stem}.rs"));
        let bin = parent
            .path()
            .join(format!("{file_stem}{}", std::env::consts::EXE_SUFFIX));
        let core_bin_lit = rsi_bin.display().to_string();
        std::fs::write(
            &src,
            format!(
                r##"use std::process::{{Command, Stdio}};
use std::time::Duration;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    if {delay_ms} > 0 && args.iter().any(|a| a == "recover") {{
        std::thread::sleep(Duration::from_millis({delay_ms}));
    }}
    let st = Command::new(r#"{core_bin_lit}"#)
        .args(&args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .unwrap();
    std::process::exit(st.code().unwrap_or(1));
}}"##
            ),
        )
        .unwrap();
        let out = Command::new("rustc")
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .output()
            .expect("compile mini harness binary with rustc");
        assert!(
            out.status.success(),
            "rustc failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        bin
    };

    let slow_bin = build_mini_rsi("mini_b0", 250);
    let fast_bin = build_mini_rsi("mini_b1", 0);

    let pass_test_script = parent.path().join("pass_tests.py");
    std::fs::write(
        &pass_test_script,
        "print('test suite_smoke_ok ... ok')\nprint('test result: ok. 1 passed; 0 failed')\n",
    )
    .unwrap();

    let mut spec = CandidateEvalSpec::for_worktree(&wt_dir);
    spec.test_cmd = Some((
        PathBuf::from("python"),
        vec![pass_test_script.display().to_string()],
    ));
    let mut domain = SelfHarnessDomainPack::for_worktree(&wt_dir);
    domain.spec_template = spec;

    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    register_baseline_release(&kernel, &slow_bin);
    kernel
        .create_task(base_task_params("TASK-000", TaskKind::LongRunning, 100))
        .unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("SELF-W1".into()),
            task_id: "TASK-000".into(),
            title: "Self harness improvement".into(),
            description: "Eliminate recovery overhead".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    let engine = GeneralRsiEngine::new(kernel);
    let (v0, ptr0) = engine
        .init_baseline(
            "TASK-000",
            &domain,
            "B0-slow",
            slow_bin.display().to_string(),
            Some(commit_sha.clone()),
            &eval_dir,
            5,
        )
        .unwrap();
    assert_eq!(ptr0.active_best_version_id, v0.id);

    let cmp = engine
        .run_candidate_cycle(
            &domain,
            CandidateCycleParams {
                task_id: "TASK-000",
                work_item_id: &wi.id,
                version_label: "B1-fast".into(),
                artifact_ref: fast_bin.display().to_string(),
                hypothesis: "Remove blocking sleep on recover".into(),
                diff_summary: Some("0ms recover path".into()),
                commit_sha: Some(commit_sha),
                eval_dir: &eval_dir,
                samples: 5,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                num_comparisons_for_correction: 1,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(
        cmp.promoted,
        "expected faster self-harness binary to promote under ABBA, rationale={}",
        cmp.evaluation.rationale
    );
    assert!(cmp.comparison.gain_confirmed);
    assert_eq!(cmp.best_pointer.generation, 1);

    // A passing test summary alone must never turn process startup failures
    // into a faster recovery measurement.
    let broken_binary = parent.path().join("not-a-binary.exe");
    let bytes = b"not an executable";
    std::fs::write(&broken_binary, bytes).unwrap();
    let mut broken = v0.clone();
    broken.artifact_ref = broken_binary.display().to_string();
    broken.content_sha256 = sha256_hex(bytes);
    let result = domain.evaluate_version(&broken, &eval_dir, 3).unwrap();
    assert!(!result.constraints_passed && !result.holdout_passed);
    assert!(result.primary_samples.is_empty());
    assert!(!result.constraint_details["handoff_assertions_ok"]);

    let pair = domain
        .compare_versions(&cmp.candidate_version, &broken, &eval_dir, 3)
        .unwrap();
    assert!(pair.interleaved_abba);
    assert!(pair.baseline.constraints_passed);
    assert_eq!(pair.baseline.primary_samples.len(), 3);
    assert!(!pair.candidate.constraints_passed && !pair.candidate.holdout_passed);
    assert!(pair.candidate.primary_samples.is_empty());
    assert!(!pair.candidate.constraint_details["handoff_assertions_ok"]);
    let log = String::from_utf8_lossy(&pair.candidate.raw_log);
    assert!(log.contains("INTERLEAVED WARMUP CANDIDATE"));
    assert!(!log.contains("HANDOFF BENCH WARMUP"));
    let receipt: serde_json::Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(receipt["candidate"]["binary_sha256"], broken.content_sha256);
    assert_eq!(
        receipt["baseline"]["attempt_ms"].as_array().unwrap().len(),
        3
    );
    assert_eq!(receipt["candidate"]["handoff_assertions_ok"], false);
    let mut wrong = broken.clone();
    wrong.content_sha256 = v0.content_sha256.clone();
    assert!(matches!(
        domain.evaluate_version(&wrong, &eval_dir, 3),
        Err(RsiError::IntegrityViolation(_))
    ));
    assert!(matches!(
        domain.compare_versions(&wrong, &v0, &eval_dir, 3),
        Err(RsiError::IntegrityViolation(_))
    ));
    let mut directory = v0.clone();
    directory.artifact_ref = wt_dir.display().to_string();
    directory.content_sha256 = sha256_hex(directory.artifact_ref.as_bytes());
    domain.spec_template.binary_override = Some(slow_bin.clone());
    assert!(matches!(
        domain.evaluate_version(&directory, &eval_dir, 3),
        Err(RsiError::IntegrityViolation(_))
    ));
    domain.spec_template.binary_override = None;

    std::fs::write(
        &pass_test_script,
        "print('test result: ok. 1 passed; 0 failed')\n",
    )
    .unwrap();
    let incomplete = domain.compare_versions(&v0, &broken, &eval_dir, 3).unwrap();
    assert!(!incomplete.interleaved_abba);
    assert!(!incomplete.candidate.constraint_details["tests_counted_exact"]);
    assert!(incomplete.candidate.primary_samples.is_empty());

    // The count and unique baseline names survive, but one duplicate is missing.
    std::fs::write(
        &pass_test_script,
        "from pathlib import Path\nflag = Path(__file__).with_suffix('.seen')\n\
         print('test original ... ok')\n\
         print('test other ... ok' if flag.exists() else 'test original ... ok')\n\
         flag.touch()\nprint('test result: ok. 2 passed; 0 failed')\n",
    )
    .unwrap();
    let lost = domain.compare_versions(&v0, &broken, &eval_dir, 3).unwrap();
    assert!(lost.candidate.constraint_details["tests_counted_exact"]);
    assert!(!lost.candidate.constraint_details["test_coverage_preserved"]);
    assert!(!lost.interleaved_abba);
    assert!(lost.candidate.primary_samples.is_empty());

    std::fs::write(
        &pass_test_script,
        "print('test suite_smoke_ok ... ok')\nprint('test result: ok. 1 passed; 0 failed')\nraise SystemExit(1)\n",
    )
    .unwrap();
    let failed_preflight = domain.compare_versions(&v0, &broken, &eval_dir, 3).unwrap();
    assert!(!failed_preflight.interleaved_abba);
    for side in [failed_preflight.baseline, failed_preflight.candidate] {
        assert!(!side.constraints_passed);
        assert!(side.primary_samples.is_empty());
    }
}

#[tokio::test]
async fn gen_05_g01_per_task_verifier_isolation_and_goal_revision_rebaseline() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let eval_dir = parent.path().join("eval");
    let pol_dir = parent.path().join("policies");
    let wt_a = parent.path().join("wt_a");
    let wt_b = parent.path().join("wt_b");
    std::fs::create_dir_all(&pol_dir).unwrap();
    std::fs::create_dir_all(&wt_a).unwrap();
    std::fs::create_dir_all(&wt_b).unwrap();

    let sim = Arc::new(TestDoubleProvider::new("test-double"));
    let reg = ProviderRegistry::with_defaults();
    reg.register(sim.clone());
    let kernel = RuntimeKernel::open_with_providers(&data_dir, reg).unwrap();
    register_baseline_release(&kernel, &rsi_bin);

    // 1. G-01: Unconfigured secondary task TASK-B must NOT inherit TASK-A's cfg.verifier_cmd.
    kernel
        .create_task(base_task_params("TASK-A", TaskKind::OneShot, 100))
        .unwrap();
    kernel
        .create_task(base_task_params("TASK-B", TaskKind::OneShot, 90))
        .unwrap();
    kernel
        .register_agent(
            Some("agt_sim".into()),
            "sim",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();

    let pass_script = parent.path().join("pass.py");
    std::fs::write(&pass_script, "import sys\nprint('ok')\nsys.exit(0)\n").unwrap();

    let wi_a = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("WA".into()),
            task_id: "TASK-A".into(),
            title: "Task A item".into(),
            description: "Task A".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_sim".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();
    let wi_a = kernel
        .bind_work_item_workspace_dir(&wi_a.id, wt_a.display().to_string())
        .unwrap();

    let wi_b1 = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("WB1".into()),
            task_id: "TASK-B".into(),
            title: "Task B item unconfigured".into(),
            description: "Task B".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_sim".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();
    let wi_b1 = kernel
        .bind_work_item_workspace_dir(&wi_b1.id, wt_b.display().to_string())
        .unwrap();

    for wid in [&wi_a.id, &wi_b1.id] {
        sim.set_work_behavior(
            wid,
            WorkDoubleBehavior::Normal {
                delay_ms: 1,
                criterion_id: None,
                artifact_name: "r.txt".into(),
                artifact_version: "1.0.0".into(),
                tested_version: "1.0.0".into(),
                claimed_delivery_target: None,
                tokens: 5,
                cost_usd_micros: 5,
            },
        );
    }

    kernel
        .set_autonomous_policy(
            &AutonomousPolicy {
                allow_auto_adopt: false,
                max_generations: 0,
                max_rework_per_root: 0,
                ..AutonomousPolicy::default()
            },
            &owner(),
        )
        .unwrap();

    let mut cfg_a = AutonomyStepConfig::for_worktree("TASK-A", &wt_a);
    cfg_a.verifier_cmd = Some((
        PathBuf::from("python"),
        vec![pass_script.display().to_string()],
    ));
    let ctrl = AutonomousController::new(kernel.clone());
    let _ = ctrl.step(&cfg_a).await.unwrap();

    assert_eq!(
        kernel.store.get_work_item(&wi_a.id).unwrap().status,
        WorkItemStatus::Accepted
    );
    // Unconfigured TASK-B did NOT inherit TASK-A's pass_script!
    assert_eq!(
        kernel.store.get_work_item(&wi_b1.id).unwrap().status,
        WorkItemStatus::Rejected
    );

    // Once TASK-B gets its OWN TaskAutonomousConfig verifier, new item passes.
    kernel
        .set_task_autonomous_config(
            &TaskAutonomousConfig {
                task_id: "TASK-B".into(),
                domain_pack_id: "default".into(),
                allow_auto_adopt_target: false,
                allow_kernel_upgrade: false,
                require_measurable_gain: true,
                max_generations: 0,
                max_consecutive_no_gain: 3,
                max_rework_per_root: 0,
                verifier_program: Some("python".into()),
                verifier_args: vec![pass_script.display().to_string()],
                eval_suite_ref: None,
                updated_at: Utc::now(),
            },
            &owner(),
        )
        .unwrap();
    let wi_b2 = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("WB2".into()),
            task_id: "TASK-B".into(),
            title: "Task B item configured".into(),
            description: "Task B".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_sim".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();
    let wi_b2 = kernel
        .bind_work_item_workspace_dir(&wi_b2.id, wt_b.display().to_string())
        .unwrap();
    sim.set_work_behavior(
        &wi_b2.id,
        WorkDoubleBehavior::Normal {
            delay_ms: 1,
            criterion_id: None,
            artifact_name: "r2.txt".into(),
            artifact_version: "1.0.0".into(),
            tested_version: "1.0.0".into(),
            claimed_delivery_target: None,
            tokens: 5,
            cost_usd_micros: 5,
        },
    );
    let _ = ctrl.step(&cfg_a).await.unwrap();
    assert_eq!(
        kernel.store.get_work_item(&wi_b2.id).unwrap().status,
        WorkItemStatus::Accepted
    );

    // 2. GoalRevision change invalidates stale TaskBestPointer until rebaseline_for_goal_revision is called.
    let base_ref = pol_dir.join("p0.json");
    let cand_ref = pol_dir.join("p1.json");
    std::fs::write(
        &base_ref,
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
        &cand_ref,
        serde_json::to_string(&SchedulerPolicyConfig {
            max_concurrency: 2,
            priority_weight: 2.0,
            aging_rate_per_tick: 1.5,
            max_wait_ticks_hint: 20,
        })
        .unwrap(),
    )
    .unwrap();
    let sched_domain = SchedulerPolicyDomainPack::default();
    let engine = GeneralRsiEngine::new(kernel.clone());
    engine
        .init_baseline(
            "TASK-A",
            &sched_domain,
            "P0",
            base_ref.display().to_string(),
            None,
            &eval_dir,
            6,
        )
        .unwrap();

    // Bump GoalRevision on TASK-A
    let (new_goal, _) = kernel
        .revisions
        .revise_goal(
            "TASK-A",
            &owner(),
            "Updated goal latency objective".into(),
            vec![],
            vec![],
            vec![],
            "goal bump invalidates baseline".into(),
            RevisionDisposition::Replan,
            &kernel.budget,
        )
        .unwrap();

    let stale_err = engine
        .run_candidate_cycle(
            &sched_domain,
            CandidateCycleParams {
                task_id: "TASK-A",
                work_item_id: &wi_a.id,
                version_label: "P1-stale".into(),
                artifact_ref: cand_ref.display().to_string(),
                hypothesis: "Must be blocked until rebaseline".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 6,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                num_comparisons_for_correction: 1,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap_err();
    assert!(matches!(stale_err, RsiError::IntegrityViolation(_)));

    let rebaselined_ptr = engine
        .rebaseline_for_goal_revision("TASK-A", &sched_domain, &eval_dir, 6)
        .unwrap();
    assert_eq!(rebaselined_ptr.goal_rev_id, new_goal.id);

    let after_rebaseline = engine
        .run_candidate_cycle(
            &sched_domain,
            CandidateCycleParams {
                task_id: "TASK-A",
                work_item_id: &wi_a.id,
                version_label: "P1-fresh".into(),
                artifact_ref: cand_ref.display().to_string(),
                hypothesis: "Runs cleanly after rebaseline".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 6,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                num_comparisons_for_correction: 1,
                budget_usage: ResourceUsage::default(),
            },
        )
        .unwrap();
    assert!(after_rebaseline.promoted);
}

#[tokio::test]
async fn gen_06_r5_fixes_handoff_proof_late_recovery_criteria_and_rsi_mode() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let dsh_state = parent.path().join("dsh-state");
    let repo_wt = parent.path().join("repo");
    std::fs::create_dir_all(&dsh_state).unwrap();
    std::fs::create_dir_all(&repo_wt).unwrap();

    std::fs::write(repo_wt.join("f.txt"), "base\n").unwrap();
    let c0_sha = init_git_repo_with_commit(&repo_wt);

    // Create candidate branch commit c1 cleanly while keeping main HEAD at c0.
    assert!(Command::new("git")
        .args(["checkout", "-b", "cand-b1"])
        .current_dir(&repo_wt)
        .status()
        .unwrap()
        .success());
    std::fs::write(repo_wt.join("f.txt"), "gen1\n").unwrap();
    assert!(Command::new("git")
        .args(["add", "-A"])
        .current_dir(&repo_wt)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["commit", "-m", "candidate c1"])
        .current_dir(&repo_wt)
        .status()
        .unwrap()
        .success());
    let c1_sha = git_ops::head_commit_sha(&repo_wt).unwrap();
    assert!(Command::new("git")
        .args(["checkout", "-f", &c0_sha])
        .current_dir(&repo_wt)
        .status()
        .unwrap()
        .success());

    let bridge_py = parent.path().join("dsh_bridge.py");
    std::fs::write(&bridge_py, "import sys\nsys.exit(0)\n").unwrap();
    let reg = ProviderRegistry::with_defaults();
    let mut dsh_cfg = DshConfig::new(&dsh_state, &repo_wt);
    dsh_cfg.bridge_bin = bridge_py;
    reg.register(Arc::new(DshProvider::with_config(dsh_cfg)));
    let kernel = RuntimeKernel::open_with_providers(&data_dir, reg).unwrap();
    register_baseline_release(&kernel, &rsi_bin);

    // R5-06: rsi_mode requires measurable gain & nonnegative min_relative_gain
    let bad_pol = AutonomousPolicy {
        rsi_mode: true,
        require_measurable_gain: false,
        min_relative_gain: 0.01,
        ..AutonomousPolicy::default()
    };
    assert!(matches!(
        kernel.set_autonomous_policy(&bad_pol, &owner()),
        Err(RsiError::InvalidInput(_))
    ));
    let mut zero_floor = AutonomousPolicy {
        rsi_mode: true,
        require_measurable_gain: true,
        min_relative_gain: 0.0,
        ..AutonomousPolicy::default()
    };
    kernel.set_autonomous_policy(&zero_floor, &owner()).unwrap();
    for invalid in [-0.01, f64::NAN, f64::INFINITY] {
        zero_floor.min_relative_gain = invalid;
        assert!(matches!(
            kernel.set_autonomous_policy(&zero_floor, &owner()),
            Err(RsiError::InvalidInput(_))
        ));
    }
    kernel
        .set_autonomous_policy(
            &AutonomousPolicy {
                rsi_mode: true,
                require_measurable_gain: true,
                min_relative_gain: 0.01,
                max_generations: 0,
                max_rework_per_root: 0,
                ..AutonomousPolicy::default()
            },
            &owner(),
        )
        .unwrap();

    // R5-05: Chinese metric criterion and explicit QuantitativeMetric never pass from exit 0 alone
    let mut tp = base_task_params("TASK-R5", TaskKind::LongRunning, 100);
    tp.acceptance_criteria = vec![
        AcceptanceCriterion {
            id: "C_CN".into(),
            description: "端到端延迟不超过 10ms".into(),
            min_evidence_origin: EvidenceOrigin::Observed,
            requires_verified: true,
            requires_independent_review: true,
            verification_kind: CriterionVerificationKind::CommandExitCode,
        },
        AcceptanceCriterion {
            id: "C_QUANT_EXPLICIT".into(),
            description: "Throughput gate".into(),
            min_evidence_origin: EvidenceOrigin::Observed,
            requires_verified: true,
            requires_independent_review: true,
            verification_kind: CriterionVerificationKind::QuantitativeMetric {
                metric_name: "ops_per_sec".into(),
                unit: "ops/s".into(),
                lower_is_better: false,
                threshold: 1000.0,
            },
        },
    ];
    kernel.create_task(tp).unwrap();

    let wi_cn = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W-CN".into()),
            task_id: "TASK-R5".into(),
            title: "Verify criteria".into(),
            description: "Verify criteria".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "dsh-result.txt".into(),
                kind: rsi_core::ArtifactKind::Report,
                required_version: "1.0.0".into(),
                delivery_target: None,
            }],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    let wi_cn = kernel
        .bind_work_item_workspace_dir(&wi_cn.id, repo_wt.display().to_string())
        .unwrap();

    // R5-04: Simulate an Unknown DSH operation & Blocked work item with a late result file on disk.
    let task = kernel.store.get_task("TASK-R5").unwrap();
    let harness = kernel
        .store
        .get_harness_revision(&task.current_harness_rev_id)
        .unwrap();
    let mut run = Run {
        id: "run_late_1".into(),
        task_id: "TASK-R5".into(),
        work_item_id: wi_cn.id.clone(),
        goal_rev_id: task.current_goal_rev_id.clone(),
        harness_rev_id: task.current_harness_rev_id.clone(),
        eval_policy_rev_id: harness.evaluation.policy_rev_id,
        agent_id: "agt_dsh".into(),
        session_id: "ses_1".into(),
        provider_id: "dsh".into(),
        status: RunStatus::Unknown,
        input_digest: sha256_hex(b"late"),
        environment: EnvironmentSnapshot {
            os: std::env::consts::OS.into(),
            runtime_release_id: "V0.0.0".into(),
            provider_id: "dsh".into(),
            provider_version: None,
            model_version: None,
            workspace_ref: Some(repo_wt.display().to_string()),
            extra: BTreeMap::new(),
        },
        usage: ResourceUsage::default(),
        claimed_outcome: None,
        remote_run_id: Some("late_key_1".into()),
        started_at: Utc::now(),
        finished_at: None,
        cancel_requested_at: None,
        cancel_confirmed_at: None,
    };
    kernel.store.upsert_run(&run, "UnknownTimeout").unwrap();
    let _ = &mut run;

    let mut wi_blk = wi_cn.clone();
    wi_blk.status = WorkItemStatus::Blocked;
    wi_blk.version += 1;
    kernel
        .store
        .conditional_update_work_item(&wi_blk, wi_cn.version, None, "BlockedOnTimeout")
        .unwrap();

    // Write completed DSH summary + result file into state_dir for remote_op_id = "late_key_1"
    let result_file = dsh_state.join("late_key_1.result.txt");
    let events_file = dsh_state.join("late_key_1.events.jsonl");
    std::fs::write(&result_file, "late recovered dsh output\n").unwrap();
    std::fs::write(
        &events_file,
        format!(
            "{}\n",
            serde_json::json!({
                "kind": "turn/summary",
                "run_key": "late_key_1",
                "session_id": "s1",
                "finish_reason": "stop",
                "elapsed_seconds": 0.1,
                "result_file": result_file.display().to_string(),
                "events_file": events_file.display().to_string(),
            })
        ),
    )
    .unwrap();

    let op = Operation {
        id: "op_late_1".into(),
        task_id: "TASK-R5".into(),
        goal_rev_id: task.current_goal_rev_id,
        work_item_id: Some(wi_cn.id.clone()),
        run_id: Some("run_late_1".into()),
        kind: "submit_work".into(),
        target: "dsh".into(),
        authorization_id: "auth_1".into(),
        idempotency_key: "idem_late_1".into(),
        input_digest: sha256_hex(b"late"),
        authorization_scope: "task:TASK-R5".into(),
        one_shot_strict: true,
        state: OperationState::Unknown,
        dispatch_attempts: 1,
        provider_id: "dsh".into(),
        remote_op_id: Some("late_key_1".into()),
        receipt_ref: None,
        impact_scope: None,
        error_note: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    kernel.store.insert_operation(&op).unwrap();

    let pass_vfy = parent.path().join("pass_vfy.py");
    std::fs::write(&pass_vfy, "import sys\nprint('ok')\nsys.exit(0)\n").unwrap();
    let mut step_cfg = AutonomyStepConfig::for_worktree("TASK-R5", &repo_wt);
    step_cfg.verifier_cmd = Some((
        PathBuf::from("python"),
        vec![pass_vfy.display().to_string()],
    ));

    let ctrl = AutonomousController::new(kernel.clone());
    let _ = ctrl.step(&step_cfg).await.unwrap();

    // R5-04 verified: late artifact recovered, run updated to Succeeded, op Confirmed!
    assert_eq!(
        kernel.store.get_operation("op_late_1").unwrap().state,
        OperationState::Confirmed
    );
    assert_eq!(
        kernel.store.get_run("run_late_1").unwrap().status,
        RunStatus::Succeeded
    );
    assert!(
        !kernel
            .store
            .list_artifacts_for_work_item(&wi_cn.id)
            .unwrap()
            .is_empty(),
        "expected late DSH artifact recovered in store"
    );
    // R5-05 verified: generic exit 0 rejected against Chinese metric + QuantitativeMetric criteria!
    assert_eq!(
        kernel.store.get_work_item(&wi_cn.id).unwrap().status,
        WorkItemStatus::Rejected
    );

    // R5-01 & R5-02: Delayed repo FF and fail-closed stable handoff without first-work verification
    let active = kernel.upgrade.active_release().unwrap();
    let mut st = ctrl.load_or_init_state("TASK-R5").unwrap();
    st.pending_handoff = Some(PendingHandoff {
        handoff_id: "hnd_r5_test".into(),
        from_release_id: "V0.0.0".into(),
        from_commit_sha: Some(c0_sha.clone()),
        to_release_id: active.id.clone(),
        to_binary_sha256: active.binary_sha256.clone(),
        to_commit_sha: Some(c1_sha.clone()),
        to_branch: Some("cand-b1".into()),
        target_generation: 1,
        from_generation: 0,
        stage: HandoffStage::PendingStartup,
        confirm_token: "tok123".into(),
        first_work_evidence_id: None,
        first_work_verified: false,
        proposal_id: None,
        created_at: Utc::now(),
    });
    // Stamp dispatch_owner_token so confirm_handoff_staged passes release ownership check
    let mut active_mut = active.clone();
    active_mut.dispatch_owner_token = Some("own_tok".into());
    kernel
        .store
        .upsert_runtime_release(&active_mut, "OwnerTokenStamped")
        .unwrap();
    kernel
        .store
        .set_meta(
            "controller_state:TASK-R5",
            &serde_json::to_string(&st).unwrap(),
        )
        .unwrap();

    // Stage 1: startup keeps repo HEAD at c0!
    let st_startup = ctrl
        .confirm_handoff_staged(
            "TASK-R5",
            "hnd_r5_test",
            Some("tok123"),
            "startup",
            Some(&repo_wt),
        )
        .unwrap();
    assert_eq!(
        st_startup.pending_handoff.as_ref().unwrap().stage,
        HandoffStage::PendingFirstWork
    );
    assert_eq!(
        git_ops::head_commit_sha(&repo_wt).unwrap(),
        c0_sha,
        "R5-01: startup confirm must NOT fast-forward repo HEAD before stable"
    );

    // R5-02: Calling stage=stable BEFORE first work runs must FAIL CLOSED!
    let premature_stable = ctrl.confirm_handoff_staged(
        "TASK-R5",
        "hnd_r5_test",
        Some("tok123"),
        "stable",
        Some(&repo_wt),
    );
    assert!(
        matches!(premature_stable, Err(RsiError::IntegrityViolation(_))),
        "R5-02: premature stable confirm without first-work proof must fail closed"
    );

    // Running step() performs real first-work verification and records Observed Verified evidence
    let _ = ctrl.step(&step_cfg).await.unwrap();
    let st_after_work = ctrl.load_or_init_state("TASK-R5").unwrap();
    let fw_pending = st_after_work.pending_handoff.as_ref().unwrap();
    assert!(fw_pending.first_work_verified);
    assert!(fw_pending.first_work_evidence_id.is_some());

    // Now stage=stable succeeds AND fast-forwards repo HEAD to c1!
    let st_stable = ctrl
        .confirm_handoff_staged(
            "TASK-R5",
            "hnd_r5_test",
            Some("tok123"),
            "stable",
            Some(&repo_wt),
        )
        .unwrap();
    assert!(st_stable.pending_handoff.is_none());
    assert_eq!(st_stable.confirmed_gain_generations, 1);
    assert_eq!(git_ops::head_commit_sha(&repo_wt).unwrap(), c1_sha);
}

#[test]
fn gen_07_l2_meta_evaluation_equal_budget_holdout_ab() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    register_baseline_release(&kernel, &rsi_bin);
    kernel
        .create_task(base_task_params("TASK-L2", TaskKind::LongRunning, 100))
        .unwrap();

    let engine = GeneralRsiEngine::new(kernel);
    let metric_spec = MetricSpec {
        primary_metric_name: "holdout_solve_latency_ms".into(),
        unit: "ms".into(),
        direction: MetricDirection::LowerIsBetter,
        min_relative_gain: 0.10,
        min_samples: 5,
        alpha: 0.05,
        hard_constraints: vec![],
    };
    let budget_cap = ResourceBudgetSpec {
        max_tokens: Some(10_000),
        max_cost_usd_micros: Some(5_000),
        max_wall_ms: Some(60_000),
        max_gpu_ms: None,
        max_external_requests: Some(50),
        max_concurrency: 2,
        block_on_unknown_usage: true,
    };

    let strat_a = L2StrategySpec {
        name: "strategy_baseline".into(),
        holdout_task_scores: vec![100.0, 102.0, 98.0, 105.0, 101.0],
        holdout_tasks_passed: true,
        budget_usage: ResourceUsage {
            tokens: MetricValue::Measured(5_000),
            cost_usd_micros: MetricValue::Measured(2_000),
            wall_ms: MetricValue::Measured(20_000),
            gpu_ms: MetricValue::Measured(0),
            external_requests: MetricValue::Measured(10),
        },
    };
    // Over-budget candidate must fail equal_budget_cap_satisfied
    let strat_over_budget = L2StrategySpec {
        name: "strategy_over_budget".into(),
        holdout_task_scores: vec![40.0, 42.0, 41.0, 39.0, 40.0],
        holdout_tasks_passed: true,
        budget_usage: ResourceUsage {
            tokens: MetricValue::Measured(25_000),
            cost_usd_micros: MetricValue::Measured(2_000),
            wall_ms: MetricValue::Measured(20_000),
            gpu_ms: MetricValue::Measured(0),
            external_requests: MetricValue::Measured(10),
        },
    };
    let r_over = engine
        .evaluate_l2_strategy_ab(
            "TASK-L2",
            &metric_spec,
            &budget_cap,
            &strat_a,
            &strat_over_budget,
            2,
        )
        .unwrap();
    assert!(!r_over.equal_budget_cap_satisfied);
    assert!(!r_over.adopt_candidate_strategy);
    assert_eq!(r_over.winner, "strategy_baseline");

    // Equal-budget stronger candidate wins with statistical significance under Bonferroni m=2
    let strat_c = L2StrategySpec {
        name: "strategy_prune_improved".into(),
        holdout_task_scores: vec![55.0, 58.0, 54.0, 56.0, 57.0],
        holdout_tasks_passed: true,
        budget_usage: ResourceUsage {
            tokens: MetricValue::Measured(4_800),
            cost_usd_micros: MetricValue::Measured(1_900),
            wall_ms: MetricValue::Measured(18_000),
            gpu_ms: MetricValue::Measured(0),
            external_requests: MetricValue::Measured(9),
        },
    };
    let r_win = engine
        .evaluate_l2_strategy_ab("TASK-L2", &metric_spec, &budget_cap, &strat_a, &strat_c, 2)
        .unwrap();
    assert!(r_win.equal_budget_cap_satisfied);
    assert!(r_win.adopt_candidate_strategy);
    assert_eq!(r_win.winner, "strategy_prune_improved");
    assert!(r_win.p_value <= r_win.effective_alpha);

    let evals = engine
        .kernel()
        .store
        .list_evaluations_for_task("TASK-L2")
        .unwrap();
    assert!(evals.iter().any(|e| {
        matches!(
            e.kind,
            EvaluationKind::TargetComparison {
                gain_confirmed: true,
                ..
            }
        ) && e.verdict == EvaluationVerdict::Accepted
    }));
}
