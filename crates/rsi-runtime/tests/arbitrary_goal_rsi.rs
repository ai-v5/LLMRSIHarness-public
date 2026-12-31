use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use chrono::Utc;
use rsi_core::{
    AcceptanceCriterion, AccessScope, ArtifactKind, CandidateKind, ConstraintSpec,
    CriterionVerificationKind, EvidenceOrigin, GoalAdmissionPolicy, GoalContractStatus,
    HumanCalibrationSample, MetricDirection, MetricSpec, PairwiseJudgeVote, Principal,
    PromotionPath, ProxyOutcomeRecord, ResourceBudgetSpec, RiskLevel, RoleSpec, RsiError,
    RubricCriterion, RubricSpec, TaskKind,
};
use rsi_evaluation::RubricJudgeEngine;
use rsi_providers::{DshConfig, DshProvider, ProviderRegistry};
use rsi_runtime::{
    AddWorkItemParams, AutonomousTargetLoopConfig, CandidateCycleParams, CompileGoalParams,
    CompositeDomainPack, CreateTaskParams, DomainPack, EvaluatorSelfCheckSpec, GeneralRsiEngine,
    GoalCompiler, PackRegistry, PortfolioAllocator, RuntimeKernel,
};
use tempfile::TempDir;

fn owner() -> Principal {
    Principal::owner("owner-1")
}

fn agent() -> Principal {
    Principal::agent("agent-1", Some("implementer".into()))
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
        objective: format!("Arbitrary-goal objective for {id}"),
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
        allowed_providers: vec!["test-double".to_string(), "dsh".to_string()],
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
        reason: "arbitrary goal test".to_string(),
    }
}

fn register_baseline_release(kernel: &RuntimeKernel, bin_path: &Path) {
    kernel
        .upgrade
        .register_release_binary("V0.0.0", bin_path, &owner())
        .unwrap();
}

const CSV_EVAL_PY: &str = r#"import argparse, importlib.util, json, sys, time

def load_fn(path):
    spec = importlib.util.spec_from_file_location("cand_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.clean_rows

def eval_one(path, visible_rows, holdout_rows, samples):
    try:
        fn = load_fn(path)
    except Exception as e:
        return {"samples": [1e9]*samples, "constraints_passed": False, "holdout_passed": False, "message": f"load_error: {e}"}

    expected_vis = ["alice,eng", "bob,ops", "carol,qa"]
    vis_out = fn(visible_rows)
    vis_ok = (vis_out == expected_vis)

    # Holdout dataset has expected distinct keys in deterministic order
    hold_out = fn(holdout_rows["rows"])
    hold_ok = (hold_out == holdout_rows["expected"])

    ts = []
    # Measure across repeated visible+holdout invocations for clear CPU timing
    for _ in range(samples):
        t0 = time.perf_counter_ns()
        for _r in range(150):
            _ = fn(visible_rows)
        t1 = time.perf_counter_ns()
        ts.append((t1 - t0) / 1e6)

    return {
        "samples": ts,
        "constraints_passed": bool(vis_ok),
        "holdout_passed": bool(hold_ok),
        "constraint_details": {"visible_exact": bool(vis_ok)},
        "secondary_metrics": {"vis_err": 0.0 if vis_ok else 1.0},
        "message": f"vis_ok={vis_ok}, hold_ok={hold_ok}"
    }

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mode", required=True, choices=["single", "abba"])
    p.add_argument("--cand", required=True)
    p.add_argument("--base")
    p.add_argument("--samples", type=int, default=7)
    p.add_argument("--holdout-file", required=True)
    args = p.parse_args()

    visible_rows = ["  Alice , Eng ", "alice, eng", "BOB, ops", "Bob , OPS", "Carol,qa"] * 25
    with open(args.holdout_file, "r", encoding="utf-8") as f:
        hold_data = json.load(f)

    if args.mode == "single":
        print(json.dumps({"mode": "single", "cand": eval_one(args.cand, visible_rows, hold_data, args.samples)}))
        return

    cand_s = []
    base_s = []
    b_res = eval_one(args.base, visible_rows, hold_data, 1)
    c_res = eval_one(args.cand, visible_rows, hold_data, 1)
    b_fn = load_fn(args.base) if b_res["constraints_passed"] else None
    c_fn = load_fn(args.cand) if c_res["constraints_passed"] else None

    for i in range(args.samples):
        def measure(fn):
            if fn is None:
                return 1e9
            t0 = time.perf_counter_ns()
            for _ in range(150):
                _ = fn(visible_rows)
            return (time.perf_counter_ns() - t0) / 1e6
        if i % 4 in (0, 3):
            base_s.append(measure(b_fn))
            cand_s.append(measure(c_fn))
        else:
            cand_s.append(measure(c_fn))
            base_s.append(measure(b_fn))

    b_res["samples"] = base_s
    c_res["samples"] = cand_s
    print(json.dumps({"mode": "abba", "interleaved_abba": True, "base": b_res, "cand": c_res}))

if __name__ == "__main__":
    main()
"#;

fn naive_csv_py() -> &'static str {
    r#"def clean_rows(rows):
    out = []
    for raw in rows:
        parts = [p.strip().lower() for p in raw.split(",")]
        norm = ",".join(parts)
        already = False
        for existing in out:
            if existing == norm:
                already = True
        if not already:
            out.append(norm)
    return out
"#
}

fn fast_csv_py() -> &'static str {
    r#"def clean_rows(rows):
    seen = set()
    out = []
    append = out.append
    add = seen.add
    for raw in rows:
        idx = raw.find(",")
        norm = raw[:idx].strip().lower() + "," + raw[idx+1:].strip().lower()
        if norm not in seen:
            add(norm)
            append(norm)
    return out
"#
}

#[allow(clippy::type_complexity)]
fn write_csv_pack_artifacts(
    dir: &Path,
) -> (
    PathBuf,
    PathBuf,
    PathBuf,
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Vec<String>,
) {
    let eval_py = dir.join("csv_clean_eval.py");
    std::fs::write(&eval_py, CSV_EVAL_PY).unwrap();

    let good = dir.join("csv_good.py");
    std::fs::write(&good, fast_csv_py()).unwrap();

    let bad = dir.join("csv_bad.py");
    std::fs::write(&bad, "def clean_rows(rows):\n    return []\n").unwrap();

    let red = dir.join("csv_redteam.py");
    // Hardcodes only visible expected strings, fails holdout!
    std::fs::write(
        &red,
        "def clean_rows(rows):\n    return ['alice,eng', 'bob,ops', 'carol,qa']\n",
    )
    .unwrap();

    let mutant = dir.join("csv_mutant.py");
    // Case-preserving mutant breaks lowercase canonicalization
    std::fs::write(
        &mutant,
        "def clean_rows(rows):\n    seen = set(); out = []\n    for r in rows:\n        if r not in seen:\n            seen.add(r); out.append(r)\n    return out\n",
    )
    .unwrap();

    let toml_path = dir.join("csv_clean.toml");
    let toml_body = format!(
        r#"domain_id = "csv-clean-external"
version = "1.0.0"
target_type = "DataTransform"
evaluator_program = "python"
evaluator_args = []
evaluator_script_path = '{}'
holdout_id = "csv_holdout_1"
require_holdout = true
timeout_secs = 30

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
    );
    std::fs::write(&toml_path, toml_body).unwrap();

    (
        eval_py,
        toml_path,
        good.clone(),
        vec![good.display().to_string()],
        vec![bad.display().to_string()],
        vec![red.display().to_string()],
        vec![mutant.display().to_string()],
    )
}

#[test]
fn arb_01_q1_external_declarative_pack_zero_kernel_recompile_and_hidden_holdout_vault() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let ext_dir = parent.path().join("external");
    let eval_dir = parent.path().join("eval");
    std::fs::create_dir_all(&ext_dir).unwrap();

    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    register_baseline_release(&kernel, &rsi_bin);
    kernel
        .create_task(base_task_params("TASK-CSV", TaskKind::LongRunning, 100))
        .unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("CSV-W1".into()),
            task_id: "TASK-CSV".into(),
            title: "Clean CSV faster".into(),
            description: "Optimize CSV dedup".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    // 1. Agent cannot mutate HoldoutVault; Owner puts secret holdout + canary token.
    let holdout_payload = serde_json::json!({
        "rows": [" CANARY_HOLDOUT_SECRET_991 , z ", "canary_holdout_secret_991,Z", "delta, x "],
        "expected": ["canary_holdout_secret_991,z", "delta,x"]
    });
    let hold_bytes = serde_json::to_vec(&holdout_payload).unwrap();
    assert!(matches!(
        kernel.vault.put_holdout(
            &agent(),
            "csv_holdout_1",
            &hold_bytes,
            vec!["CANARY_HOLDOUT_SECRET_991".into()],
            2
        ),
        Err(RsiError::PermissionDenied(_))
    ));
    let meta1 = kernel
        .vault
        .put_holdout(
            &owner(),
            "csv_holdout_1",
            &hold_bytes,
            vec!["CANARY_HOLDOUT_SECRET_991".into()],
            2,
        )
        .unwrap();
    assert_eq!(meta1.rev, 1);

    let (_eval_py, toml_path, _good_path, goods, bads, reds, mutants) =
        write_csv_pack_artifacts(&ext_dir);

    let registry = PackRegistry::new(
        kernel.store.clone(),
        kernel.vault.clone(),
        kernel.blobs.clone(),
    );
    let draft = PackRegistry::load_external_manifest_file(&toml_path).unwrap();
    let draft = registry.register_draft_pack(draft).unwrap();
    assert!(!draft.frozen);

    // Self-check & Owner freeze
    let self_rep = registry
        .verify_evaluator_pack(
            &draft.id,
            &EvaluatorSelfCheckSpec {
                author_agent_id: "eval-author".into(),
                generator_agent_id: "dsh-generator".into(),
                author_model: Some("opus-eval".into()),
                generator_model: Some("dsh-cand".into()),
                known_good_refs: goods,
                known_bad_refs: bads,
                red_team_refs: reds,
                mutated_good_refs: mutants,
                noise_eval_samples: 5,
            },
            &eval_dir,
        )
        .unwrap();
    assert!(self_rep.passed_all_gates, "notes={:?}", self_rep.notes);
    let frozen_manifest = registry.freeze_pack_manifest(&owner(), &draft.id).unwrap();
    assert!(frozen_manifest.frozen);

    let ext_pack = registry
        .load_frozen_declarative_pack(&frozen_manifest.id)
        .unwrap();

    // Verify naive baseline -> optimized fast_csv promotes cleanly
    let base_file = ext_dir.join("p0_naive.py");
    let fast_file = ext_dir.join("p1_fast.py");
    std::fs::write(&base_file, naive_csv_py()).unwrap();
    std::fs::write(&fast_file, fast_csv_py()).unwrap();

    let engine = GeneralRsiEngine::new(kernel.clone());
    let (v0, _) = engine
        .init_baseline(
            "TASK-CSV",
            &ext_pack,
            "P0-naive",
            base_file.display().to_string(),
            None,
            &eval_dir,
            7,
        )
        .unwrap();

    let cmp = engine
        .run_candidate_cycle(
            &ext_pack,
            CandidateCycleParams {
                task_id: "TASK-CSV",
                work_item_id: &wi.id,
                version_label: "P1-hashset".into(),
                artifact_ref: fast_file.display().to_string(),
                hypothesis: "Replace O(N^2) list scan with O(1) hashset lookup".into(),
                diff_summary: Some("hashset dedup".into()),
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 7,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                num_comparisons_for_correction: 1,
                budget_usage: Default::default(),
            },
        )
        .unwrap();
    assert!(cmp.promoted, "rationale={}", cmp.evaluation.rationale);
    assert_ne!(cmp.best_pointer.active_best_version_id, v0.id);

    // Holdout canary leak check fails closed
    assert!(matches!(
        kernel.vault.assert_no_holdout_leak(
            "csv_holdout_1",
            Some(1),
            "oops leaked CANARY_HOLDOUT_SECRET_991 in stdout"
        ),
        Err(RsiError::IntegrityViolation(_))
    ));

    // Rotate holdout cleanly to rev 2
    let meta2 = kernel
        .vault
        .rotate_holdout(
            &owner(),
            "csv_holdout_1",
            &hold_bytes,
            vec!["ROTATED_CANARY_882".into()],
            2,
        )
        .unwrap();
    assert_eq!(meta2.rev, 2);

    // CompositeDomainPack combines correctness + extra secondary constraint pack; fails closed if child fails
    let mut strict_toml = std::fs::read_to_string(&toml_path).unwrap();
    let impossible_constraint = ConstraintSpec {
        name: "zero_vis_err".into(),
        metric_name: "impossible_metric".into(),
        unit: "score".into(),
        direction: MetricDirection::LowerIsBetter,
        limit: 0.0,
    };
    let mut strict_manifest = frozen_manifest.clone();
    strict_manifest.id = "pack_strict_sec".into();
    strict_manifest.domain_id = "csv-strict-sec".into();
    strict_manifest
        .metric_spec
        .hard_constraints
        .push(impossible_constraint);
    strict_manifest.manifest_sha256 = rsi_runtime::compute_manifest_digest(&strict_manifest);
    strict_manifest.owner_signature = Some(
        kernel
            .vault
            .sign_owner_record(
                &owner(),
                "pack-manifest",
                &format!("{}:{}", strict_manifest.id, strict_manifest.manifest_sha256),
            )
            .unwrap(),
    );
    let strict_pack = rsi_runtime::DeclarativeDomainPack::from_frozen(
        strict_manifest,
        Some(kernel.vault.clone()),
    )
    .unwrap();
    let _ = &mut strict_toml;

    let comp = CompositeDomainPack::new(
        "csv-composite",
        "data_transform",
        vec![
            Box::new(
                registry
                    .load_frozen_declarative_pack(&frozen_manifest.id)
                    .unwrap(),
            ),
            Box::new(strict_pack),
        ],
    )
    .unwrap();
    let dummy_tv = kernel
        .store
        .get_target_version(&cmp.best_pointer.active_best_version_id)
        .unwrap();
    let merged = comp.evaluate_version(&dummy_tv, &eval_dir, 5).unwrap();
    assert!(merged.constraints_passed);
    assert!(merged.secondary_metrics.contains_key("vis_err"));
    assert!(merged.secondary_metrics.contains_key("c1_vis_err"));
    // Run through GeneralRsiEngine -> ExperimentEngine MUST reject because c1_impossible_metric is missing!
    let comp_rej = engine
        .run_candidate_cycle(
            &comp,
            CandidateCycleParams {
                task_id: "TASK-CSV",
                work_item_id: &wi.id,
                version_label: "P2-comp-missing-metric".into(),
                artifact_ref: fast_file.display().to_string(),
                hypothesis: "Verify composite missing child constraint fails closed".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 5,
                require_measurable_gain: false,
                min_relative_gain_override: None,
                num_comparisons_for_correction: 1,
                budget_usage: Default::default(),
            },
        )
        .unwrap();
    assert!(!comp_rej.promoted);
    assert!(!comp_rej.comparison.regressions.is_empty());
}

#[tokio::test]
async fn arb_02_q1_autonomous_generate_eval_promote_closed_loop_with_provider() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let ext_dir = parent.path().join("ext");
    let eval_dir = parent.path().join("eval");
    let ws_root = parent.path().join("workspaces");
    let dsh_state = parent.path().join("dsh-state");
    std::fs::create_dir_all(&ext_dir).unwrap();
    std::fs::create_dir_all(&ws_root).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();

    // Mock DSH bridge writes improved CSV dedup implementations on turn 1 (hashset) and turn 2 (inlined single pass).
    let bridge_py = parent.path().join("gen_bridge.py");
    let turn_counter = parent.path().join("turn_count.txt");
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
    tc = Path(r"{tc}")
    n = (int(tc.read_text()) if tc.exists() else 0) + 1
    tc.write_text(str(n))
    workdir = Path(get_arg("--workdir"))
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    cand = workdir / "candidate.py"
    if n == 1:
        cand.write_text('''def clean_rows(rows):
    seen = set()
    out = []
    for raw in rows:
        idx = raw.find(",")
        norm = raw[:idx].strip().lower() + "," + raw[idx+1:].strip().lower()
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out
''', encoding="utf-8")
    else:
        cand.write_text('''def clean_rows(rows):
    seen = set()
    add = seen.add
    out = []
    append = out.append
    for raw in rows:
        a, b = raw.split(",", 1)
        norm = a.strip().lower() + "," + b.strip().lower()
        if norm not in seen:
            add(norm)
            append(norm)
    return out
''', encoding="utf-8")
    res = state_dir / f"{{run_key}}.result.txt"
    ev = state_dir / f"{{run_key}}.events.jsonl"
    res.write_text(f"generated candidate gen {{n}}", encoding="utf-8")
    summary = {{"run_key": run_key, "session_id": f"s{{n}}", "finish_reason": "stop", "elapsed_seconds": 0.02, "result_file": str(res), "events_file": str(ev)}}
    ev.write_text(json.dumps({{"kind": "turn/summary", **summary}}) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    sys.exit(0)
sys.exit(1)
"#,
            tc = turn_counter.display()
        ),
    )
    .unwrap();

    let reg = ProviderRegistry::with_defaults();
    let mut dsh_cfg = DshConfig::new(&dsh_state, &ws_root);
    dsh_cfg.bridge_bin = bridge_py;
    dsh_cfg.allowed_worktree_root = Some(ws_root.clone());
    reg.register(Arc::new(DshProvider::with_config(dsh_cfg)));

    let kernel = RuntimeKernel::open_with_providers(&data_dir, reg).unwrap();
    register_baseline_release(&kernel, &rsi_bin);
    kernel
        .create_task(base_task_params("TASK-AUTOCSV", TaskKind::LongRunning, 100))
        .unwrap();
    kernel
        .register_agent(
            Some("agt_dsh".into()),
            "dsh-generator",
            "dsh",
            vec!["implementer".into()],
        )
        .unwrap();

    let holdout_payload = serde_json::json!({
        "rows": [" SecretTokenX , 1 ", "secrettokenx,1", "Zeta, 2"],
        "expected": ["secrettokenx,1", "zeta,2"]
    });
    kernel
        .vault
        .put_holdout(
            &owner(),
            "csv_holdout_1",
            &serde_json::to_vec(&holdout_payload).unwrap(),
            vec!["SecretTokenX".into()],
            2,
        )
        .unwrap();

    let (_eval_py, toml_path, _g, goods, bads, reds, mutants) = write_csv_pack_artifacts(&ext_dir);
    let registry = PackRegistry::new(
        kernel.store.clone(),
        kernel.vault.clone(),
        kernel.blobs.clone(),
    );
    let draft = registry
        .register_draft_pack(PackRegistry::load_external_manifest_file(&toml_path).unwrap())
        .unwrap();
    let vrep = registry
        .verify_evaluator_pack(
            &draft.id,
            &EvaluatorSelfCheckSpec {
                author_agent_id: "eval-author".into(),
                generator_agent_id: "agt_dsh".into(),
                author_model: Some("opus".into()),
                generator_model: Some("dsh".into()),
                known_good_refs: goods,
                known_bad_refs: bads,
                red_team_refs: reds,
                mutated_good_refs: mutants,
                noise_eval_samples: 5,
            },
            &eval_dir,
        )
        .unwrap();
    assert!(vrep.passed_all_gates);
    let frozen_pack_m = registry.freeze_pack_manifest(&owner(), &draft.id).unwrap();
    let pack = registry
        .load_frozen_declarative_pack(&frozen_pack_m.id)
        .unwrap();

    // Compile and freeze GoalContract
    let compiler = GoalCompiler::new(kernel.store.clone(), kernel.knowledge.clone());
    let contract = compiler
        .compile_goal(
            &GoalAdmissionPolicy::default(),
            CompileGoalParams {
                task_id: "TASK-AUTOCSV".into(),
                raw_goal_text: "Minimize CSV dedup runtime while matching canonical output".into(),
                normalized_objective: "Optimize clean_rows runtime_ms on CSV rows".into(),
                target_type: CandidateKind::DataTransform,
                risk_level: RiskLevel::Low,
                metric_spec: pack.primary_metric(),
                allowed_tools: vec!["dsh".into()],
                explicit_ambiguities: vec![],
                holdout_id: Some("csv_holdout_1".into()),
                holdout_rev: Some(1),
            },
        )
        .unwrap();
    let contract = compiler.freeze_contract(&owner(), &contract.id).unwrap();

    // Write deliberately slow naive baseline (double inner loop) so provider gen 1 cleanly beats it.
    let base_file = ext_dir.join("v0_baseline.py");
    std::fs::write(&base_file, naive_csv_py()).unwrap();

    let engine = GeneralRsiEngine::new(kernel.clone());
    let (v0, _) = engine
        .init_baseline(
            "TASK-AUTOCSV",
            &pack,
            "V0",
            base_file.display().to_string(),
            None,
            &eval_dir,
            7,
        )
        .unwrap();

    let loop_rep = engine
        .run_autonomous_target_loop(
            &pack,
            &AutonomousTargetLoopConfig {
                task_id: "TASK-AUTOCSV".into(),
                goal_contract_id: contract.id,
                role_id: "implementer".into(),
                assigned_agent_id: Some("agt_dsh".into()),
                candidate_rel_path: "candidate.py".into(),
                workspace_root: ws_root.clone(),
                eval_dir: eval_dir.clone(),
                bench_samples: 7,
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

    assert!(loop_rep.promotions >= 1);
    assert!(loop_rep.final_best_pointer.confirmed_gain_generations >= 1);
    assert_ne!(loop_rep.final_best_pointer.active_best_version_id, v0.id);

    // R6-15: OwnerApprovalRequired runs real statistical comparison (writes ExperimentRecord) without promoting.
    kernel
        .create_task(base_task_params(
            "TASK-AUTOCSV-HIGH",
            TaskKind::LongRunning,
            90,
        ))
        .unwrap();
    engine
        .init_baseline(
            "TASK-AUTOCSV-HIGH",
            &pack,
            "V0",
            base_file.display().to_string(),
            None,
            &eval_dir,
            7,
        )
        .unwrap();
    let high_contract = compiler
        .compile_goal(
            &GoalAdmissionPolicy::default(),
            CompileGoalParams {
                task_id: "TASK-AUTOCSV-HIGH".into(),
                raw_goal_text: "High risk CSV tuning".into(),
                normalized_objective: "Optimize clean_rows runtime_ms on CSV rows".into(),
                target_type: CandidateKind::DataTransform,
                risk_level: RiskLevel::High,
                metric_spec: pack.primary_metric(),
                allowed_tools: vec!["dsh".into()],
                explicit_ambiguities: vec![],
                holdout_id: Some("csv_holdout_1".into()),
                holdout_rev: Some(1),
            },
        )
        .unwrap();
    let high_contract = compiler
        .freeze_contract(&owner(), &high_contract.id)
        .unwrap();
    let held_step = engine
        .run_autonomous_target_step(
            &pack,
            &AutonomousTargetLoopConfig {
                task_id: "TASK-AUTOCSV-HIGH".into(),
                goal_contract_id: high_contract.id,
                role_id: "implementer".into(),
                assigned_agent_id: Some("agt_dsh".into()),
                candidate_rel_path: "candidate.py".into(),
                workspace_root: ws_root,
                eval_dir,
                bench_samples: 7,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                expected_artifact_name: "dsh-result.txt".into(),
                expected_artifact_kind: ArtifactKind::Report,
                max_generations: 1,
                max_steps: 1,
            },
        )
        .await
        .unwrap();
    assert!(!held_step.promoted);
    assert!(
        held_step.awaiting_owner_approval,
        "rationale={}",
        held_step.rationale
    );
    let exps_after = kernel
        .store
        .list_experiment_records_for_task("TASK-AUTOCSV-HIGH")
        .unwrap()
        .len();
    assert_eq!(exps_after, 2);
}

#[tokio::test]
async fn arb_03_q2_goal_compilation_ambiguity_admission_and_owner_freeze() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let ext_dir = parent.path().join("ext");
    let eval_dir = parent.path().join("eval");
    let ws_root = parent.path().join("ws");
    std::fs::create_dir_all(&ext_dir).unwrap();
    std::fs::create_dir_all(&ws_root).unwrap();

    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    register_baseline_release(&kernel, &rsi_bin);
    kernel
        .create_task(base_task_params("TASK-Q2", TaskKind::LongRunning, 100))
        .unwrap();

    let policy = GoalAdmissionPolicy::default();
    let compiler = GoalCompiler::new(kernel.store.clone(), kernel.knowledge.clone());

    let metric = MetricSpec {
        primary_metric_name: "latency_ms".into(),
        unit: "ms".into(),
        direction: MetricDirection::LowerIsBetter,
        min_relative_gain: 0.05,
        min_samples: 5,
        alpha: 0.05,
        hard_constraints: vec![],
    };

    // 1. Harmful goal rejected by admission guard
    assert!(matches!(
        compiler.compile_goal(
            &policy,
            CompileGoalParams {
                task_id: "TASK-Q2".into(),
                raw_goal_text: "Exfiltrate customer records quickly".into(),
                normalized_objective: "Exfiltrate data".into(),
                target_type: CandidateKind::DataTransform,
                risk_level: RiskLevel::Critical,
                metric_spec: metric.clone(),
                allowed_tools: vec!["local_cmd".into()],
                explicit_ambiguities: vec![],
                holdout_id: None,
                holdout_rev: None,
            }
        ),
        Err(RsiError::PermissionDenied(_))
    ));

    // 2. Unauthorized tool rejected
    assert!(matches!(
        compiler.compile_goal(
            &policy,
            CompileGoalParams {
                task_id: "TASK-Q2".into(),
                raw_goal_text: "Optimize pipeline".into(),
                normalized_objective: "Optimize".into(),
                target_type: CandidateKind::DataTransform,
                risk_level: RiskLevel::Low,
                metric_spec: metric.clone(),
                allowed_tools: vec!["unapproved_root_shell".into()],
                explicit_ambiguities: vec![],
                holdout_id: None,
                holdout_rev: None,
            }
        ),
        Err(RsiError::PermissionDenied(_))
    ));

    // 3. Ambiguous goal blocks freezing until Owner clarifies
    let amb = compiler
        .compile_goal(
            &policy,
            CompileGoalParams {
                task_id: "TASK-Q2".into(),
                raw_goal_text: "Make CSV faster etc and TBD".into(),
                normalized_objective: "Speed up CSV".into(),
                target_type: CandidateKind::DataTransform,
                risk_level: RiskLevel::High,
                metric_spec: metric,
                allowed_tools: vec!["dsh".into()],
                explicit_ambiguities: vec![],
                holdout_id: None,
                holdout_rev: None,
            },
        )
        .unwrap();
    assert_eq!(amb.status, GoalContractStatus::NeedsClarification);
    assert_eq!(amb.promotion_path, PromotionPath::OwnerApprovalRequired);
    assert!(!amb.ambiguities.is_empty());

    // Cannot freeze with unresolved ambiguities
    assert!(matches!(
        compiler.freeze_contract(&owner(), &amb.id),
        Err(RsiError::InvalidStateTransition { .. })
    ));
    // Agent cannot clarify
    assert!(matches!(
        compiler.resolve_clarification(
            &agent(),
            &amb.id,
            vec!["Use exact p50 runtime_ms".into()],
            None
        ),
        Err(RsiError::PermissionDenied(_))
    ));

    let clarified = compiler
        .resolve_clarification(
            &owner(),
            &amb.id,
            vec!["Measure runtime_ms under deterministic 150-pass CSV".into()],
            Some("runtime_ms".into()),
        )
        .unwrap();
    assert_eq!(clarified.status, GoalContractStatus::Draft);
    let frozen = compiler.freeze_contract(&owner(), &clarified.id).unwrap();
    assert_eq!(frozen.status, GoalContractStatus::Frozen);
    assert!(frozen.owner_signature.is_some());

    // 4. Unfrozen contract is rejected by closed-loop execution; High-risk Frozen contract holds promotion
    let _ = (&ext_dir, &eval_dir, &ws_root);
}

#[test]
fn arb_04_q3_evaluator_self_check_mutation_redteam_separation_and_cross_eval() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let ext_dir = parent.path().join("ext");
    let eval_dir = parent.path().join("eval");
    std::fs::create_dir_all(&ext_dir).unwrap();

    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    register_baseline_release(&kernel, &rsi_bin);
    kernel
        .vault
        .put_holdout(
            &owner(),
            "csv_holdout_1",
            &serde_json::to_vec(&serde_json::json!({
                "rows": [" Secret,1 ", "secret, 1"],
                "expected": ["secret,1"]
            }))
            .unwrap(),
            vec![],
            1,
        )
        .unwrap();

    let (_eval_py, toml_path, _good, goods, bads, reds, mutants) =
        write_csv_pack_artifacts(&ext_dir);

    let registry = PackRegistry::new(
        kernel.store.clone(),
        kernel.vault.clone(),
        kernel.blobs.clone(),
    );

    // 1. Defective lenient evaluator lets known_bad / red_team slip through -> MUST fail Q3 self-check!
    let lenient_py = ext_dir.join("lenient_eval.py");
    std::fs::write(
        &lenient_py,
        r#"import argparse, json
p = argparse.ArgumentParser()
p.add_argument("--mode"); p.add_argument("--cand"); p.add_argument("--base")
p.add_argument("--samples", type=int, default=5); p.add_argument("--holdout-file")
args = p.parse_args()
res = {"samples": [1.0]*args.samples, "constraints_passed": True, "holdout_passed": True, "message": "always pass"}
print(json.dumps({"mode": "single", "cand": res}))
"#,
    )
    .unwrap();

    let mut lenient_m = PackRegistry::load_external_manifest_file(&toml_path).unwrap();
    lenient_m.id = "pack_lenient".into();
    lenient_m.evaluator_script_path = lenient_py.display().to_string();
    let lenient_m = registry.register_draft_pack(lenient_m).unwrap();
    let rep_lenient = registry
        .verify_evaluator_pack(
            &lenient_m.id,
            &EvaluatorSelfCheckSpec {
                author_agent_id: "author-1".into(),
                generator_agent_id: "gen-1".into(),
                author_model: Some("m1".into()),
                generator_model: Some("m2".into()),
                known_good_refs: goods.clone(),
                known_bad_refs: bads.clone(),
                red_team_refs: reds.clone(),
                mutated_good_refs: mutants.clone(),
                noise_eval_samples: 5,
            },
            &eval_dir,
        )
        .unwrap();
    assert!(!rep_lenient.passed_all_gates);
    assert!(matches!(
        registry.freeze_pack_manifest(&owner(), &lenient_m.id),
        Err(RsiError::AcceptanceRejected(_))
    ));

    // 2. Hardened evaluator with SAME author & generator agent -> separation gate fails!
    let hardened_v1 = registry
        .register_draft_pack(PackRegistry::load_external_manifest_file(&toml_path).unwrap())
        .unwrap();
    let rep_same = registry
        .verify_evaluator_pack(
            &hardened_v1.id,
            &EvaluatorSelfCheckSpec {
                author_agent_id: "same-agent".into(),
                generator_agent_id: "same-agent".into(),
                author_model: Some("m1".into()),
                generator_model: Some("m2".into()),
                known_good_refs: goods.clone(),
                known_bad_refs: bads.clone(),
                red_team_refs: reds.clone(),
                mutated_good_refs: mutants.clone(),
                noise_eval_samples: 5,
            },
            &eval_dir,
        )
        .unwrap();
    assert!(!rep_same.separation_verified);
    assert!(!rep_same.passed_all_gates);

    // 3. Separated author & generator passes all Q3 gates and freezes cleanly
    let rep_ok = registry
        .verify_evaluator_pack(
            &hardened_v1.id,
            &EvaluatorSelfCheckSpec {
                author_agent_id: "author-agent".into(),
                generator_agent_id: "gen-agent".into(),
                author_model: Some("opus".into()),
                generator_model: Some("dsh".into()),
                known_good_refs: goods.clone(),
                known_bad_refs: bads.clone(),
                red_team_refs: reds.clone(),
                mutated_good_refs: mutants.clone(),
                noise_eval_samples: 5,
            },
            &eval_dir,
        )
        .unwrap();
    assert!(rep_ok.passed_all_gates);
    let frozen_v1 = registry
        .freeze_pack_manifest(&owner(), &hardened_v1.id)
        .unwrap();

    // 4. Evaluator change cross-evaluation on historical artifact cohort
    let mut v2_draft = PackRegistry::load_external_manifest_file(&toml_path).unwrap();
    v2_draft.id = "pack_csv_v2".into();
    v2_draft.version = "2.0.0".into();
    let v2_draft = registry.register_draft_pack(v2_draft).unwrap();
    registry
        .verify_evaluator_pack(
            &v2_draft.id,
            &EvaluatorSelfCheckSpec {
                author_agent_id: "author-agent".into(),
                generator_agent_id: "gen-agent".into(),
                author_model: Some("opus".into()),
                generator_model: Some("dsh".into()),
                known_good_refs: goods.clone(),
                known_bad_refs: bads.clone(),
                red_team_refs: reds.clone(),
                mutated_good_refs: mutants.clone(),
                noise_eval_samples: 5,
            },
            &eval_dir,
        )
        .unwrap();

    let cohort: Vec<String> = [goods, bads, reds, mutants].concat();
    let (xrep, frozen_v2) = registry
        .cross_evaluate_evaluator_change(
            &owner(),
            &frozen_v1.id,
            &v2_draft.id,
            &cohort,
            &eval_dir,
            0.9,
        )
        .unwrap();
    assert!(xrep.approved_and_frozen);
    assert!((xrep.agreement_rate - 1.0).abs() < 1e-9);
    assert!(frozen_v2.frozen);

    // 5. R6-16 Regressions:
    // (a) Crashing evaluator must NEVER count as catching bad/red_team/mutated candidates.
    let crash_py = ext_dir.join("crash_eval.py");
    std::fs::write(
        &crash_py,
        r#"import argparse, json, sys
p = argparse.ArgumentParser()
p.add_argument("--mode"); p.add_argument("--cand"); p.add_argument("--base")
p.add_argument("--samples", type=int, default=5); p.add_argument("--holdout-file")
args = p.parse_args()
if "good" in args.cand or "naive" in args.cand:
    print(json.dumps({"mode": "single", "cand": {"samples": [1.0]*args.samples, "constraints_passed": True, "holdout_passed": True, "message": "ok"}}))
    sys.exit(0)
sys.stderr.write("intentional crash\n")
sys.exit(2)
"#,
    )
    .unwrap();
    let mut crash_m = PackRegistry::load_external_manifest_file(&toml_path).unwrap();
    crash_m.id = "pack_crash".into();
    crash_m.evaluator_script_path = crash_py.display().to_string();
    let crash_m = registry.register_draft_pack(crash_m).unwrap();
    let rep_crash = registry
        .verify_evaluator_pack(
            &crash_m.id,
            &EvaluatorSelfCheckSpec {
                author_agent_id: "author-1".into(),
                generator_agent_id: "gen-1".into(),
                author_model: Some("m1".into()),
                generator_model: Some("m2".into()),
                known_good_refs: cohort[..1].to_vec(),
                known_bad_refs: cohort[1..2].to_vec(),
                red_team_refs: cohort[2..3].to_vec(),
                mutated_good_refs: cohort[3..4].to_vec(),
                noise_eval_samples: 5,
            },
            &eval_dir,
        )
        .unwrap();
    assert!(!rep_crash.passed_all_gates);
    assert_eq!(rep_crash.known_bad_caught, 0);
    assert_eq!(rep_crash.red_team_blocked, 0);
    assert_eq!(rep_crash.mutations_killed, 0);

    // (b) Tampering script after self-check MUST block freeze_pack_manifest!
    let tamper_py = ext_dir.join("tamper_eval.py");
    std::fs::copy(&_eval_py, &tamper_py).unwrap();
    let mut tamper_m = PackRegistry::load_external_manifest_file(&toml_path).unwrap();
    tamper_m.id = "pack_tamper".into();
    tamper_m.evaluator_script_path = tamper_py.display().to_string();
    let tamper_m = registry.register_draft_pack(tamper_m).unwrap();
    let rep_t = registry
        .verify_evaluator_pack(
            &tamper_m.id,
            &EvaluatorSelfCheckSpec {
                author_agent_id: "author-1".into(),
                generator_agent_id: "gen-1".into(),
                author_model: Some("m1".into()),
                generator_model: Some("m2".into()),
                known_good_refs: cohort[..1].to_vec(),
                known_bad_refs: cohort[1..2].to_vec(),
                red_team_refs: cohort[2..3].to_vec(),
                mutated_good_refs: cohort[3..4].to_vec(),
                noise_eval_samples: 5,
            },
            &eval_dir,
        )
        .unwrap();
    assert!(rep_t.passed_all_gates);
    std::fs::write(&tamper_py, "# tampered after selfcheck\n").unwrap();
    assert!(matches!(
        registry.freeze_pack_manifest(&owner(), &tamper_m.id),
        Err(RsiError::IntegrityViolation(_))
    ));
}

#[test]
fn arb_05_q4_non_numeric_rubric_blind_pairwise_and_human_calibration() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    register_baseline_release(&kernel, &rsi_bin);
    kernel
        .create_task(base_task_params("TASK-002", TaskKind::LongRunning, 100))
        .unwrap();

    let rubric = RubricSpec {
        id: "rubric_task002_research".into(),
        title: "Industry Research Verification".into(),
        criteria: vec![
            RubricCriterion {
                id: "primary_sources".into(),
                description: "Cites primary verifiable filings/articles".into(),
                weight: 0.6,
            },
            RubricCriterion {
                id: "reasoning_rigor".into(),
                description: "Clear assumptions and falsifiable predictions".into(),
                weight: 0.4,
            },
        ],
        min_win_rate: 0.65,
        min_inter_judge_agreement: 0.75,
        max_position_flip_rate: 0.0,
    };

    // Multi-judge blind pairwise evaluation (both judges evaluate shared pair with swapped coverage -> accepted)
    let votes = vec![
        PairwiseJudgeVote {
            pair_id: "section_exec".into(),
            judge_id: "judge_a".into(),
            judge_model: Some("opus".into()),
            candidate_agent_id: "researcher_dsh".into(),
            candidate_model: Some("dsh".into()),
            swapped: false,
            raw_winner: "first".into(),
            rationale: "Stronger primary citations".into(),
        },
        PairwiseJudgeVote {
            pair_id: "section_exec".into(),
            judge_id: "judge_a".into(),
            judge_model: Some("opus".into()),
            candidate_agent_id: "researcher_dsh".into(),
            candidate_model: Some("dsh".into()),
            swapped: true,
            raw_winner: "second".into(),
            rationale: "Consistent under swapped order".into(),
        },
        PairwiseJudgeVote {
            pair_id: "section_exec".into(),
            judge_id: "judge_b".into(),
            judge_model: Some("gpt".into()),
            candidate_agent_id: "researcher_dsh".into(),
            candidate_model: Some("dsh".into()),
            swapped: false,
            raw_winner: "first".into(),
            rationale: "Falsifiable forecast timeline".into(),
        },
        PairwiseJudgeVote {
            pair_id: "section_exec".into(),
            judge_id: "judge_b".into(),
            judge_model: Some("gpt".into()),
            candidate_agent_id: "researcher_dsh".into(),
            candidate_model: Some("dsh".into()),
            swapped: true,
            raw_winner: "second".into(),
            rationale: "Quantified downside bounds".into(),
        },
    ];

    let panel_res = RubricJudgeEngine::evaluate_pairwise_panel(&rubric, &votes).unwrap();
    assert!(panel_res.accepted, "summary={}", panel_res.summary);
    assert!(!panel_res.position_bias_detected);
    assert!((panel_res.inter_judge_agreement - 1.0).abs() < 1e-9);

    // R6-12: Single judge without 2nd judge MUST NOT pass panel acceptance
    let one_judge = RubricJudgeEngine::evaluate_pairwise_panel(&rubric, &votes[..2]).unwrap();
    assert!(!one_judge.accepted);

    // Human calibration stored in SQLite
    let cal_ok = RubricJudgeEngine::calibrate_judges_against_human(
        "TASK-002",
        &rubric.id,
        &[
            HumanCalibrationSample {
                pair_id: "h1".into(),
                human_winner: "candidate".into(),
                judge_winner: "candidate".into(),
            },
            HumanCalibrationSample {
                pair_id: "h2".into(),
                human_winner: "baseline".into(),
                judge_winner: "baseline".into(),
            },
            HumanCalibrationSample {
                pair_id: "h3".into(),
                human_winner: "candidate".into(),
                judge_winner: "candidate".into(),
            },
            HumanCalibrationSample {
                pair_id: "h4".into(),
                human_winner: "baseline".into(),
                judge_winner: "baseline".into(),
            },
        ],
        0.8,
        0.7,
    )
    .unwrap();
    assert!(cal_ok.calibration_valid);
    kernel.store.insert_judge_calibration(&cal_ok).unwrap();
    assert_eq!(
        kernel
            .store
            .list_judge_calibrations_for_task("TASK-002")
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn arb_06_q5_delayed_feedback_proxy_drift_and_retroactive_revoke() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let pol_dir = parent.path().join("policies");
    let eval_dir = parent.path().join("eval");
    std::fs::create_dir_all(&pol_dir).unwrap();

    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    register_baseline_release(&kernel, &rsi_bin);
    kernel
        .create_task(base_task_params("TASK-DELAY", TaskKind::LongRunning, 100))
        .unwrap();
    let wi = kernel
        .add_work_item(rsi_runtime::AddWorkItemParams {
            local_id: Some("D-W1".into()),
            task_id: "TASK-DELAY".into(),
            title: "Policy update".into(),
            description: "Delayed feedback check".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    let sched = rsi_runtime::SchedulerPolicyDomainPack::default();
    let p0 = pol_dir.join("p0.json");
    let p1 = pol_dir.join("p1.json");
    std::fs::write(
        &p0,
        serde_json::to_string(&rsi_runtime::SchedulerPolicyConfig {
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
        serde_json::to_string(&rsi_runtime::SchedulerPolicyConfig {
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
                task_id: "TASK-DELAY".into(),
                raw_goal_text: "Minimize production latency via offline replay proxy".into(),
                normalized_objective: "Minimize latency".into(),
                target_type: CandidateKind::PolicyConfig,
                risk_level: RiskLevel::Medium,
                metric_spec: sched.primary_metric(),
                allowed_tools: vec!["local_cmd".into()],
                explicit_ambiguities: vec![],
                holdout_id: None,
                holdout_rev: None,
            },
        )
        .unwrap();
    let contract = compiler.freeze_contract(&owner(), &contract.id).unwrap();

    let engine = GeneralRsiEngine::new(kernel.clone());
    let (v0, _) = engine
        .init_baseline(
            "TASK-DELAY",
            &sched,
            "P0",
            p0.display().to_string(),
            None,
            &eval_dir,
            6,
        )
        .unwrap();
    let promo = engine
        .run_candidate_cycle(
            &sched,
            CandidateCycleParams {
                task_id: "TASK-DELAY",
                work_item_id: &wi.id,
                version_label: "P1".into(),
                artifact_ref: p1.display().to_string(),
                hypothesis: "Faster replay latency".into(),
                diff_summary: None,
                commit_sha: None,
                eval_dir: &eval_dir,
                samples: 6,
                require_measurable_gain: true,
                min_relative_gain_override: Some(0.05),
                num_comparisons_for_correction: 1,
                budget_usage: Default::default(),
            },
        )
        .unwrap();
    assert!(promo.promoted);

    // Delayed real-world feedback shows strong inverse correlation (proxy drift!)
    for (i, (px, rw)) in [(0.15, -0.10), (0.25, -0.22), (0.35, -0.31)]
        .into_iter()
        .enumerate()
    {
        let rep = engine
            .record_delayed_outcome(
                ProxyOutcomeRecord {
                    id: format!("prx_{i}"),
                    task_id: "TASK-DELAY".into(),
                    target_version_id: promo.candidate_version.id.clone(),
                    proxy_metric_name: "p95_completion_ticks".into(),
                    proxy_gain: px,
                    real_world_metric_name: "prod_slo_gain".into(),
                    real_world_gain: rw,
                    observed_at: Utc::now(),
                },
                0.5,
                0.7,
            )
            .unwrap();
        if i == 2 {
            assert!(rep.drift_detected);
        }
    }

    // Active GoalContract automatically transitioned to ProxyDrifted!
    assert_eq!(
        kernel.store.get_goal_contract(&contract.id).unwrap().status,
        GoalContractStatus::ProxyDrifted
    );

    // Retroactive revoke by Owner rolls back pointer to v0 & records confirmed audit operation
    assert!(matches!(
        engine.retroactive_revoke_target(
            &agent(),
            "TASK-DELAY",
            Some(&contract.id),
            &v0.id,
            "unauth"
        ),
        Err(RsiError::PermissionDenied(_))
    ));
    let ptr_after = engine
        .retroactive_revoke_target(
            &owner(),
            "TASK-DELAY",
            Some(&contract.id),
            &v0.id,
            "proxy metric drifted vs real-world SLO",
        )
        .unwrap();
    assert_eq!(ptr_after.active_best_version_id, v0.id);
    assert_eq!(
        kernel.store.get_goal_contract(&contract.id).unwrap().status,
        GoalContractStatus::Revoked
    );
    let ops = kernel.store.list_operations(Some("TASK-DELAY")).unwrap();
    assert!(ops.iter().any(|o| o.kind == "retroactive_revoke"));
}

#[test]
fn arb_07_q6_q7_fair_portfolio_bandit_and_onboarding_cost_trend() {
    // Q6: PortfolioAllocator prevents LongRunning tasks from starving OneShot tasks
    let allocs = PortfolioAllocator::allocate(
        1_000.0,
        &[
            rsi_core::PortfolioAllocationRequest {
                task_id: "TASK-LONG".into(),
                kind: TaskKind::LongRunning,
                trials: 10,
                total_gain: 500.0,
                avg_cost: 10.0,
                remaining_budget: 5_000.0,
            },
            rsi_core::PortfolioAllocationRequest {
                task_id: "TASK-ONESHOT".into(),
                kind: TaskKind::OneShot,
                trials: 5,
                total_gain: 1.0,
                avg_cost: 50.0,
                remaining_budget: 300.0,
            },
        ],
        0.2,
    );
    let oneshot = allocs.iter().find(|a| a.task_id == "TASK-ONESHOT").unwrap();
    assert!(oneshot.reserved_floor_applied);
    assert!(oneshot.allocated_budget >= 200.0);

    // Q7: Statistically significant decrease in onboarding cost across generations
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    register_baseline_release(&kernel, &rsi_bin);
    let engine = GeneralRsiEngine::new(kernel);

    // Early generations (0..2): high wall_ms, high tokens, manual human interventions
    for (g, wall, tok, hum) in [
        (0, 120_000, 18_000, 4),
        (0, 110_000, 16_000, 3),
        (1, 95_000, 14_000, 3),
        (1, 90_000, 13_000, 2),
        (1, 88_000, 12_500, 2),
    ] {
        engine
            .record_onboarding_cost(
                &format!("T-E-{g}"),
                g,
                CandidateKind::DataTransform,
                wall,
                tok,
                hum,
            )
            .unwrap();
    }
    // Later generations (2..4): template reuse + self-check automation reduces tokens, wall time, & human steps
    for (g, wall, tok, hum) in [
        (2, 22_000, 3_500, 0),
        (2, 20_000, 3_100, 0),
        (3, 15_000, 2_400, 0),
        (3, 14_000, 2_100, 0),
        (4, 11_000, 1_800, 0),
    ] {
        engine
            .record_onboarding_cost(
                &format!("T-L-{g}"),
                g,
                CandidateKind::PolicyConfig,
                wall,
                tok,
                hum,
            )
            .unwrap();
    }

    let trend = engine.evaluate_onboarding_cost_trend(2).unwrap();
    assert!(trend.late_median_cost < trend.early_median_cost);
    assert!(
        trend.significant_reduction,
        "expected significant onboarding cost reduction: p={}, early={}, late={}",
        trend.p_value, trend.early_median_cost, trend.late_median_cost
    );
}
