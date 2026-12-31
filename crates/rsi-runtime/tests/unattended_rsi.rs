use chrono::Utc;
use rsi_core::id::{new_evidence_id, new_run_id, sha256_hex};
use rsi_core::{
    AcceptanceCriterion, AccessScope, ArtifactKind, AutonomousPolicy, ControllerPhase,
    DeliveryRequirement, DeliveryStatus, EnvironmentSnapshot, Evaluation, EvaluationKind,
    EvaluationVerdict, Evidence, EvidenceOrigin, ExecutionOutcome, ExpectedArtifactSpec,
    HandoffStage, ImprovementLevel, IsolationMode, KnowledgeCategory, LeaseMode, OperationState,
    PendingHandoff, Principal, ReleaseState, ResourceBudgetSpec, ResourceRequest, ResourceUsage,
    RevisionDisposition, RoleSpec, RsiError, TaskKind, TaskStatus, VerificationStatus,
    WorkItemStatus,
};
use rsi_providers::{
    DshConfig, DshProvider, FaultInjectingProvider, FaultMode, ProviderRegistry, SharedRemoteSink,
    TestDoubleProvider, WorkDoubleBehavior,
};
use rsi_runtime::{
    git_ops, AddWorkItemParams, AutonomousController, AutonomyStepConfig, CandidateEvalSpec,
    CreateTaskParams, DispatchCrashHook, RuntimeKernel, ShadowGuard,
};
use rsi_storage::SqliteStore;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;

fn base_task_params(id: &str, kind: TaskKind, priority: u32) -> CreateTaskParams {
    CreateTaskParams {
        id: id.to_string(),
        title: format!("Task {id}"),
        kind,
        priority,
        objective: format!("Objective for {id}"),
        constraints: vec![],
        acceptance_criteria: vec![AcceptanceCriterion {
            id: "C1".to_string(),
            description: "Kernel-observed evidence required".to_string(),
            min_evidence_origin: EvidenceOrigin::Observed,
            requires_verified: true,
            requires_independent_review: true,
            verification_kind: Default::default(),
        }],
        delivery_requirements: vec![],
        roles: vec![RoleSpec {
            role_id: "implementer".to_string(),
            responsibilities: vec!["implement".to_string()],
            allowed_actions: vec!["write_worktree".to_string()],
            independent_reviewer: false,
        }],
        allowed_providers: vec!["test-double".to_string()],
        allow_external_dispatch: true,
        allow_self_modification: id == "TASK-000",
        allow_proposals: id == "TASK-000",
        resources: ResourceBudgetSpec {
            max_tokens: Some(100_000),
            max_cost_usd_micros: Some(10_000_000),
            max_wall_ms: Some(600_000),
            max_gpu_ms: None,
            max_external_requests: Some(50),
            max_concurrency: 4,
            block_on_unknown_usage: false,
        },
        access_scope: AccessScope::TaskPrivate(id.to_string()),
        allow_cross_task_read: true,
        allow_export: false,
        authorized_by: "owner".to_string(),
        reason: "unattended test setup".to_string(),
    }
}

fn owner() -> Principal {
    Principal::owner("owner")
}

fn find_compiled_bin(name: &str, pkg: &str, bin: &str) -> PathBuf {
    let current_exe = std::env::current_exe().unwrap();
    let target_debug_dir = current_exe.parent().unwrap().parent().unwrap();
    let exe_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    let path = target_debug_dir.join(exe_name);
    if !path.exists() {
        let status = Command::new("cargo")
            .env_remove("CARGO_TARGET_DIR")
            .args(["build", "--offline", "-p", pkg, "--bin", bin])
            .status()
            .unwrap();
        assert!(status.success());
    }
    assert!(path.exists(), "expected binary at {}", path.display());
    path
}

fn init_git_repo_with_initial_commit(dir: &Path) -> String {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed in {}: stderr={}",
            args,
            dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    run(&["init"]);
    run(&["add", "-A"]);
    run(&[
        "-c",
        "user.name=LLMRSIHarness-Test",
        "-c",
        "user.email=test@llmrsi.local",
        "commit",
        "-m",
        "initial baseline commit",
    ]);
    git_ops::head_commit_sha(dir).unwrap()
}

fn pass_test_cmd() -> (PathBuf, Vec<String>) {
    if cfg!(windows) {
        (
            PathBuf::from(r"C:\Windows\System32\cmd.exe"),
            vec![
                "/C".into(),
                "echo test suite_pass_1 ... ok & echo test suite_pass_2 ... ok & echo test suite_pass_3 ... ok & echo test result: ok. 3 passed; 0 failed;"
                    .into(),
            ],
        )
    } else {
        (
            PathBuf::from("/bin/sh"),
            vec![
                "-c".into(),
                "echo 'test suite_pass_1 ... ok'; echo 'test suite_pass_2 ... ok'; echo 'test suite_pass_3 ... ok'; echo 'test result: ok. 3 passed; 0 failed;'".into(),
            ],
        )
    }
}

fn fail_test_cmd() -> (PathBuf, Vec<String>) {
    if cfg!(windows) {
        (
            PathBuf::from(r"C:\Windows\System32\cmd.exe"),
            vec!["/C".into(), "exit".into(), "1".into()],
        )
    } else {
        (PathBuf::from("/bin/false"), vec![])
    }
}

fn copy_with_overlay(src: &Path, dst: &Path, overlay: &[u8]) {
    let mut bytes = std::fs::read(src).unwrap();
    bytes.extend_from_slice(overlay);
    std::fs::write(dst, &bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn write_mock_dsh_bridge(path: &Path) {
    let script = r#"import json, os, sys
from pathlib import Path

args = sys.argv[1:]
sub = args[0]

def get_arg(flag):
    if flag in args:
        return args[args.index(flag) + 1]
    return None

if sub == "doctor":
    print(json.dumps({
        "deepseek_harness_installed": True,
        "dsh_bin_found": True,
        "provider": "local-free",
        "model": "deepseek-v4-flash",
    }))
    sys.exit(0)

if sub == "turn":
    for secret_key in ("LLMRSI_OWNER_TOKEN", "LLMRSI_OWNER_TOKEN_FILE", "LLMRSI_DATA_DIR"):
        if secret_key in os.environ:
            sys.stderr.write(f"secret leaked: {secret_key}\n")
            sys.exit(2)
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    workdir = Path(get_arg("--workdir"))
    prompt_file = Path(get_arg("--prompt-file"))
    prompt_text = prompt_file.read_text(encoding="utf-8")

    cap_path = workdir / "capability.json"
    cap = {"gen": 0, "features": []}
    if cap_path.exists():
        cap = json.loads(cap_path.read_text(encoding="utf-8"))

    next_gen = cap.get("gen", 0)
    if "Generation: 1" in prompt_text:
        next_gen = 1
        feats = list(set(cap.get("features", []) + ["gen1_fast_cache"]))
        cap = {"gen": 1, "features": feats}
    elif "Generation: 2" in prompt_text:
        assert "gen1_fast_cache" in cap.get("features", []), "Gen 2 expected Gen 1 capability!"
        next_gen = 2
        feats = list(set(cap.get("features", []) + ["gen2_parallel_eval"]))
        cap = {"gen": 2, "features": feats}
    else:
        (workdir / "dsh_step_marker.txt").write_text(prompt_text[:256], encoding="utf-8")

    cap_path.write_text(json.dumps(cap), encoding="utf-8")

    result_file = state_dir / f"{run_key}.result.txt"
    events_file = state_dir / f"{run_key}.events.jsonl"
    result_file.write_text(
        f"Applied patch in workdir (gen={next_gen}, features={cap['features']})",
        encoding="utf-8",
    )
    summary = {
        "run_key": run_key,
        "session_id": "ses_dsh_unattended",
        "finish_reason": "stop",
        "elapsed_seconds": 0.04,
        "result_file": str(result_file),
        "events_file": str(events_file),
    }
    events_file.write_text(json.dumps({"kind": "turn/summary", **summary}) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    sys.exit(0)

sys.exit(1)
"#;
    std::fs::write(path, script).unwrap();
}

#[tokio::test]
async fn sec8_dsh_default_task000_unattended_no_manual_steps() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let token_file = parent.path().join("owner.token");
    let worktree = parent.path().join("worktree");
    let dsh_state = parent.path().join("dsh-state");
    std::fs::create_dir_all(&worktree).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();

    let mock_bridge = parent.path().join("mock_dsh_bridge.py");
    write_mock_dsh_bridge(&mock_bridge);

    let init_out = Command::new(&rsi_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("init")
        .arg("--owner-token-out")
        .arg(&token_file)
        .output()
        .unwrap();
    assert!(init_out.status.success());

    // Boot ONLY with DSH configured using default examples/task000_bootstrap.toml.
    let boot_out = Command::new(&rsi_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--principal-kind")
        .arg("owner")
        .arg("--owner-token-file")
        .arg(&token_file)
        .arg("--dsh-workdir")
        .arg(&worktree)
        .arg("--dsh-state-dir")
        .arg(&dsh_state)
        .arg("--dsh-bridge-bin")
        .arg(&mock_bridge)
        .arg("bootstrap-task000")
        .output()
        .unwrap();
    assert!(
        boot_out.status.success(),
        "bootstrap failed: {}",
        String::from_utf8_lossy(&boot_out.stderr)
    );

    let reg = ProviderRegistry::with_defaults();
    let mut dsh_cfg = DshConfig::new(&dsh_state, &worktree);
    dsh_cfg.bridge_bin = mock_bridge.clone();
    reg.register(Arc::new(DshProvider::with_config(dsh_cfg)));

    let kernel = RuntimeKernel::open_with_providers(&data_dir, reg).unwrap();
    let pol = AutonomousPolicy {
        allow_auto_adopt: false,
        max_generations: 0,
        max_consecutive_no_gain: 3,
        max_rework_per_root: 2,
        max_total_cycles: 32,
        require_measurable_gain: false,
        min_relative_gain: 0.0,
        stop_file: None,
        allowed_worktree_root: Some(parent.path().display().to_string()),
        ..AutonomousPolicy::default()
    };
    kernel.set_autonomous_policy(&pol, &owner()).unwrap();

    let (ver_prog, ver_args) = pass_test_cmd();
    let mut step_cfg = AutonomyStepConfig::for_worktree("TASK-000", &worktree);
    step_cfg.verifier_cmd = Some((ver_prog, ver_args));

    let ctrl = AutonomousController::new(kernel.clone());
    let rep = ctrl.run_until_handoff_or_stop(&step_cfg, 20).await.unwrap();
    assert_eq!(rep.state.phase, ControllerPhase::Completed);

    // Every item W1..W5 in default TASK-000 TOML reached Accepted autonomously without manual dispatch/review!
    let items = kernel.store.list_work_items_for_task("TASK-000").unwrap();
    assert_eq!(items.len(), 5);
    for wi in &items {
        assert_eq!(
            wi.status,
            WorkItemStatus::Accepted,
            "work item {} ended {:?}: {:?}",
            wi.local_id,
            wi.status,
            wi.blocked_reason
        );
    }

    // DSH evidence stays Estimated; kernel added separate Observed+Verified evidence.
    let w1 = items.iter().find(|w| w.local_id == "W1").unwrap();
    let w1_evs = kernel.store.list_evidences_for_work_item(&w1.id).unwrap();
    assert!(w1_evs.iter().any(|e| e.origin == EvidenceOrigin::Estimated));
    assert!(w1_evs
        .iter()
        .any(|e| e.origin == EvidenceOrigin::Observed
            && e.verification == VerificationStatus::Verified));
}

#[test]
fn u01_simulated_pipeline_supervisor_b0_to_b1_to_b2_takeover() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let sup_bin = find_compiled_bin("rsi-supervisor", "rsi-cli", "rsi-supervisor");

    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let token_file = parent.path().join("owner.token");
    let worktree = parent.path().join("worktree");
    let staging_dir = parent.path().join("staging");
    let dsh_state = parent.path().join("dsh-state");
    let bins_dir = parent.path().join("bins");
    std::fs::create_dir_all(&worktree).unwrap();
    std::fs::create_dir_all(&staging_dir).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();
    std::fs::create_dir_all(&bins_dir).unwrap();

    let b0_bin = bins_dir.join(if cfg!(windows) {
        "rsi-b0.exe"
    } else {
        "rsi-b0"
    });
    copy_with_overlay(&rsi_bin, &b0_bin, b"\nRSI_BASELINE_B0");

    std::fs::write(
        worktree.join("capability.json"),
        r#"{"gen": 0, "features": []}"#,
    )
    .unwrap();
    let c0_sha = init_git_repo_with_initial_commit(&worktree);

    let mock_bridge = parent.path().join("mock_dsh_bridge.py");
    write_mock_dsh_bridge(&mock_bridge);

    let build_script = parent.path().join("build_candidate.py");
    let build_py = format!(
        r#"import json, os
from pathlib import Path

wt = Path.cwd()
cap = json.loads((wt / "capability.json").read_text(encoding="utf-8"))
gen = int(cap.get("gen", 0))
src = Path(r"{b0}")
out_bin = Path(os.environ["LLMRSI_KERNEL_BUILD_OUT"])
out_bin.parent.mkdir(parents=True, exist_ok=True)
data = src.read_bytes() + f"\nRSI_CANDIDATE_GEN={{gen}}\n".encode("utf-8")
out_bin.write_bytes(data)
if out_bin.suffix.lower() != ".exe":
    os.chmod(out_bin, 0o755)
"#,
        b0 = b0_bin.display()
    );
    std::fs::write(&build_script, build_py).unwrap();

    let test_script = parent.path().join("run_tests.py");
    let test_py = r#"for i in range(1, 6):
    print(f"test gen_check_{i} ... ok")
print("test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;")
"#;
    std::fs::write(&test_script, test_py).unwrap();

    // Pre-start user setup: init V0, create TASK-000 with DSH, and authorize 2 simulated takeover generations.
    assert!(Command::new(&b0_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("init")
        .arg("--owner-token-out")
        .arg(&token_file)
        .arg("--baseline-binary")
        .arg(&b0_bin)
        .status()
        .unwrap()
        .success());

    assert!(Command::new(&b0_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--principal-kind")
        .arg("owner")
        .arg("--owner-token-file")
        .arg(&token_file)
        .arg("task")
        .arg("create")
        .arg("--id")
        .arg("TASK-000")
        .arg("--title")
        .arg("Simulated Multi-Gen Control Pipeline")
        .arg("--objective")
        .arg("Verify isolated worktree + commit + archive + two-phase supervisor takeover")
        .arg("--kind")
        .arg("long-running")
        .arg("--allowed-provider")
        .arg("dsh")
        .status()
        .unwrap()
        .success());

    assert!(Command::new(&b0_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--principal-kind")
        .arg("owner")
        .arg("--owner-token-file")
        .arg(&token_file)
        .arg("provider")
        .arg("register-agent")
        .arg("--id")
        .arg("agt_dsh")
        .arg("--name")
        .arg("dsh-worker")
        .arg("--provider-id")
        .arg("dsh")
        .arg("--role")
        .arg("implementer")
        .status()
        .unwrap()
        .success());

    assert!(Command::new(&b0_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--principal-kind")
        .arg("owner")
        .arg("--owner-token-file")
        .arg(&token_file)
        .arg("autonomy")
        .arg("configure")
        .arg("--allow-auto-adopt")
        .arg("--unsafe-allow-unsandboxed-auto-adopt")
        .arg("--max-generations")
        .arg("2")
        .arg("--min-bench-samples")
        .arg("3")
        .arg("--allowed-worktree-root")
        .arg(parent.path())
        .status()
        .unwrap()
        .success());

    // SINGLE supervisor launch drives B0 -> B1 -> B2 -> Completed with ZERO manual steps!
    let out = Command::new(&sup_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--autonomy-loop")
        .arg("--")
        .arg("--dsh-workdir")
        .arg(&worktree)
        .arg("--dsh-state-dir")
        .arg(&dsh_state)
        .arg("--dsh-bridge-bin")
        .arg(&mock_bridge)
        .arg("--dsh-allowed-worktree-root")
        .arg(&staging_dir)
        .arg("autonomy")
        .arg("run")
        .arg("--task-id")
        .arg("TASK-000")
        .arg("--worktree")
        .arg(&worktree)
        .arg("--worktree-staging-root")
        .arg(&staging_dir)
        .arg("--bench-samples")
        .arg("3")
        .arg("--build-cmd")
        .arg("python")
        .arg("--build-arg")
        .arg(&build_script)
        .arg("--test-cmd")
        .arg("python")
        .arg("--test-arg")
        .arg(&test_script)
        .arg("--baseline-test-cmd")
        .arg("python")
        .arg("--baseline-test-arg")
        .arg(&test_script)
        .arg("--verifier-cmd")
        .arg("python")
        .arg("--verifier-arg")
        .arg(&test_script)
        .output()
        .expect("run single rsi-supervisor autonomy loop");

    assert!(
        out.status.success(),
        "supervisor autonomy loop failed: stderr={}\nstdout={}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );

    let store = SqliteStore::open(&data_dir).unwrap();
    let releases = store.list_runtime_releases().unwrap();
    assert_eq!(
        releases.len(),
        3,
        "expected B0, B1, B2 releases; got={:#?}\nstdout={}\nstderr={}",
        releases,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let releases_dir = data_dir.join("releases");
    for rel in &releases {
        let p = PathBuf::from(rel.artifact_ref.as_deref().unwrap());
        assert!(
            p.starts_with(&releases_dir),
            "expected archived binary under releases/: {}",
            p.display()
        );
        assert!(p.is_file());
    }

    let shas: Vec<&str> = releases
        .iter()
        .map(|r| r.binary_sha256.as_deref().unwrap())
        .collect();
    assert_ne!(shas[0], shas[1]);
    assert_ne!(shas[1], shas[2]);
    assert_ne!(shas[0], shas[2]);

    assert_eq!(releases[0].commit_sha.as_deref(), Some(c0_sha.as_str()));
    assert!(releases[1].commit_sha.is_some());
    assert!(releases[2].commit_sha.is_some());
    assert_ne!(releases[0].commit_sha, releases[1].commit_sha);
    assert_ne!(releases[1].commit_sha, releases[2].commit_sha);

    assert_eq!(releases[0].state, ReleaseState::Stable);
    assert_eq!(releases[1].state, ReleaseState::Stable);
    assert_eq!(releases[2].state, ReleaseState::Active);
    assert_eq!(releases[2].version_label, "B2");
    assert_eq!(
        Some(git_ops::head_commit_sha(&worktree).unwrap()),
        releases[2].commit_sha
    );

    let status_out = Command::new(&b0_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--json")
        .arg("autonomy")
        .arg("status")
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let st_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(st_json["state"]["generation"], 2);
    assert_eq!(st_json["state"]["phase"], "Completed");
    assert!(st_json["state"]["pending_handoff"].is_null());

    // Capability marker committed into git worktree after generation 2!
    let cap: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(worktree.join("capability.json")).unwrap())
            .unwrap();
    assert_eq!(cap["gen"], 2);
}

#[tokio::test]
async fn u02_rejects_broken_identical_and_no_gain_candidates() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let dir = TempDir::new().unwrap();
    let worktree = TempDir::new().unwrap();
    let b0 = worktree
        .path()
        .join(if cfg!(windows) { "b0.exe" } else { "b0" });
    let b1_diff = worktree
        .path()
        .join(if cfg!(windows) { "b1.exe" } else { "b1" });
    copy_with_overlay(&rsi_bin, &b0, b"\nU02_B0");
    copy_with_overlay(&rsi_bin, &b1_diff, b"\nU02_B1");

    let kernel = RuntimeKernel::open(dir.path()).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &b0, &owner())
        .unwrap();
    kernel
        .create_task(base_task_params("TASK-000", TaskKind::LongRunning, 100))
        .unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W1".into()),
            task_id: "TASK-000".into(),
            title: "Test".into(),
            description: "Eval".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    let (pass_prog, pass_args) = pass_test_cmd();
    let (fail_prog, fail_args) = fail_test_cmd();

    let mut base_spec = CandidateEvalSpec::for_worktree(worktree.path());
    base_spec.binary_override = Some(b0.clone());
    base_spec.bench_samples = 3;
    base_spec.test_cmd = Some((pass_prog.clone(), pass_args.clone()));
    kernel
        .upgrade
        .measure_release_baseline("V0.0.0", &base_spec, &kernel.blobs)
        .unwrap();

    // 1. Identical binary SHA-256 (label-only change) with require_measurable_gain = true -> Rejected!
    let p_same = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L1Solution,
            "t",
            "h",
            "b",
            "c",
            "v",
            "a",
            "r",
        )
        .unwrap();
    let r_same = kernel
        .upgrade
        .register_candidate_release(
            &p_same.id,
            "V1-label-only",
            Some(b0.display().to_string()),
            None,
        )
        .unwrap();
    let mut same_spec = base_spec.clone();
    same_spec.require_measurable_gain = true;
    same_spec.min_relative_gain = 0.05;
    let rep_same = kernel
        .upgrade
        .evaluate_candidate_worktree(
            &r_same.id,
            "TASK-000",
            &wi.id,
            &same_spec,
            None,
            &kernel.blobs,
        )
        .unwrap();
    assert_eq!(rep_same.evaluation.verdict, EvaluationVerdict::Rejected);

    // 2. Different binary SHA-256, passing tests, but no measurable gain (20% required, ~0% improvement) -> Rejected!
    let p_nogain = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "t",
            "h2",
            "b",
            "c",
            "v",
            "a",
            "r",
        )
        .unwrap();
    let r_nogain = kernel
        .upgrade
        .register_candidate_release(
            &p_nogain.id,
            "V1-nogain",
            Some(b1_diff.display().to_string()),
            None,
        )
        .unwrap();
    let mut nogain_spec = base_spec.clone();
    nogain_spec.binary_override = Some(b1_diff.clone());
    nogain_spec.require_measurable_gain = true;
    nogain_spec.min_relative_gain = 0.50;
    let rep_nogain = kernel
        .upgrade
        .evaluate_candidate_worktree(
            &r_nogain.id,
            "TASK-000",
            &wi.id,
            &nogain_spec,
            None,
            &kernel.blobs,
        )
        .unwrap();
    assert_eq!(rep_nogain.evaluation.verdict, EvaluationVerdict::Rejected);

    // 3. Failing test suite -> Rejected!
    let p_fail = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "t",
            "h3",
            "b",
            "c",
            "v",
            "a",
            "r",
        )
        .unwrap();
    let r_fail = kernel
        .upgrade
        .register_candidate_release(
            &p_fail.id,
            "V1-fail",
            Some(b1_diff.display().to_string()),
            None,
        )
        .unwrap();
    let mut fail_spec = base_spec;
    fail_spec.binary_override = Some(b1_diff);
    fail_spec.test_cmd = Some((fail_prog, fail_args));
    let rep_fail = kernel
        .upgrade
        .evaluate_candidate_worktree(
            &r_fail.id,
            "TASK-000",
            &wi.id,
            &fail_spec,
            None,
            &kernel.blobs,
        )
        .unwrap();
    assert_eq!(rep_fail.evaluation.verdict, EvaluationVerdict::Rejected);

    assert_eq!(kernel.upgrade.active_release().unwrap().id, "V0.0.0");
}

#[tokio::test]
async fn u03_crash_recovery_claim_before_run_inflight_reconcile_and_surgical_quarantine() {
    let dir = TempDir::new().unwrap();
    let sink = Arc::new(SharedRemoteSink::default());
    let fault_p = Arc::new(FaultInjectingProvider::new("fault-p", sink.clone()));
    fault_p.set_fault_mode(FaultMode::AcknowledgeAsync);

    let (wi_claim_id, wi_op_id, wi_safe_id, op_id);
    {
        let reg = ProviderRegistry::with_defaults();
        reg.register(fault_p.clone());
        let kernel = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
        let mut params = base_task_params("TASK-REC", TaskKind::LongRunning, 50);
        params.allowed_providers = vec!["test-double".into(), "fault-p".into()];
        let task = kernel.create_task(params).unwrap();
        kernel
            .register_agent(
                Some("agt_sim".into()),
                "sim",
                "test-double",
                vec!["implementer".into()],
            )
            .unwrap();

        let w_claim = kernel
            .add_work_item(AddWorkItemParams {
                local_id: Some("W-CLAIM-CRASH".into()),
                task_id: "TASK-REC".into(),
                title: "Claimed before run".into(),
                description: "Crash before run".into(),
                role_id: "implementer".into(),
                assigned_agent_id: Some("agt_sim".into()),
                dependencies: vec![],
                resource_requests: vec![ResourceRequest {
                    resource_id: "workspace".into(),
                    scope: "repo:slot-crash".into(),
                    mode: LeaseMode::ExclusiveWrite,
                    ttl_ms: 60_000,
                }],
                expected_artifacts: vec![],
                acceptance_criterion_ids: vec![],
                estimated_usage: Some(ResourceUsage {
                    tokens: rsi_core::MetricValue::Measured(500),
                    ..Default::default()
                }),
            })
            .unwrap();
        wi_claim_id = w_claim.id.clone();

        let w_op = kernel
            .add_work_item(AddWorkItemParams {
                local_id: Some("W-OP-INFLIGHT".into()),
                task_id: "TASK-REC".into(),
                title: "In-flight op".into(),
                description: "Ack op".into(),
                role_id: "implementer".into(),
                assigned_agent_id: Some("agt_sim".into()),
                dependencies: vec![],
                resource_requests: vec![ResourceRequest {
                    resource_id: "workspace".into(),
                    scope: "repo:slot-op".into(),
                    mode: LeaseMode::ExclusiveWrite,
                    ttl_ms: 60_000,
                }],
                expected_artifacts: vec![],
                acceptance_criterion_ids: vec![],
                estimated_usage: None,
            })
            .unwrap();
        wi_op_id = w_op.id.clone();

        let w_safe = kernel
            .add_work_item(AddWorkItemParams {
                local_id: Some("W-SAFE-SIBLING".into()),
                task_id: "TASK-REC".into(),
                title: "Independent line".into(),
                description: "Unrelated lease in same task".into(),
                role_id: "implementer".into(),
                assigned_agent_id: Some("agt_sim".into()),
                dependencies: vec![],
                resource_requests: vec![],
                expected_artifacts: vec![],
                acceptance_criterion_ids: vec![],
                estimated_usage: None,
            })
            .unwrap();
        wi_safe_id = w_safe.id.clone();

        // Simulate atomic claim BEFORE Run or Operation was inserted.
        let tok = kernel.current_owner_token().unwrap();
        let harness = kernel
            .store
            .get_harness_revision(&task.current_harness_rev_id)
            .unwrap();
        kernel
            .store
            .atomic_claim_work_item(
                &wi_claim_id,
                "TASK-REC",
                &tok,
                "run_lost_before_insert",
                "agt_sim",
                harness.resources.max_concurrency,
                &w_claim.resource_requests,
                &harness.resources,
                &w_claim.estimated_usage,
            )
            .unwrap();

        // Simulate an Acknowledged operation on wi_op_id with an exclusive lease on slot-op.
        let (_, _) = kernel
            .store
            .atomic_claim_work_item(
                &wi_op_id,
                "TASK-REC",
                &tok,
                "run_inflight_ack",
                "agt_sim",
                harness.resources.max_concurrency,
                &w_op.resource_requests,
                &harness.resources,
                &ResourceUsage::default(),
            )
            .unwrap();
        let payload = serde_json::json!({"x": 1});
        let op = kernel
            .ledger
            .prepare_operation(
                "TASK-REC",
                &task.current_goal_rev_id,
                Some(wi_op_id.clone()),
                Some("run_inflight_ack".into()),
                "remote_job",
                "cluster",
                "auth_ack_1",
                &payload,
                "scope",
                true,
                "fault-p",
            )
            .unwrap();
        let exec_op = kernel
            .ledger
            .execute_operation(
                &op.id,
                fault_p.as_ref(),
                payload,
                &kernel.budget,
                &tok,
                &owner(),
                DispatchCrashHook::None,
            )
            .await
            .unwrap();
        assert_eq!(exec_op.state, OperationState::Acknowledged);
        op_id = exec_op.id;
    }

    // Reopen runtime:
    let reg2 = ProviderRegistry::with_defaults();
    reg2.register(fault_p);
    let reopened = RuntimeKernel::open_with_providers(dir.path(), reg2).unwrap();

    // 1. W-CLAIM-CRASH recovered cleanly to Ready with lease & budget reservation released.
    let w_claim_after = reopened.store.get_work_item(&wi_claim_id).unwrap();
    assert_eq!(w_claim_after.status, WorkItemStatus::Ready);
    assert!(w_claim_after.claimed_run_id.is_none());
    let task = reopened.store.get_task("TASK-REC").unwrap();
    let harness = reopened
        .store
        .get_harness_revision(&task.current_harness_rev_id)
        .unwrap();
    let b_snap = reopened
        .budget
        .snapshot("TASK-REC", &harness.resources)
        .unwrap();
    assert_eq!(b_snap.tokens_reserved, 0);

    // 2. Surgical quarantine: slot-op quarantined, slot-crash released (NOT quarantined!).
    assert!(reopened
        .last_recovery
        .quarantined_scopes
        .iter()
        .any(|s| s.contains("repo:slot-op")));
    assert!(!reopened
        .last_recovery
        .quarantined_scopes
        .iter()
        .any(|s| s.contains("repo:slot-crash")));

    // 3. Unrelated W-SAFE-SIBLING in same task can still run!
    let tick = reopened.scheduler.tick().await.unwrap();
    assert!(tick.review_ready_work_items.contains(&wi_safe_id));

    // 4. Reconciling Acknowledged op works read-only and never resends.
    let op_after = reopened.store.get_operation(&op_id).unwrap();
    assert_eq!(op_after.state, OperationState::Acknowledged);
    assert_eq!(sink.received_total(), 1);
}

#[test]
fn u04_supervisor_auto_rollback_on_post_switch_startup_failure() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let sup_bin = find_compiled_bin("rsi-supervisor", "rsi-cli", "rsi-supervisor");

    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let token_file = parent.path().join("owner.token");
    let worktree = parent.path().join("worktree");
    let staging_dir = parent.path().join("staging");
    let dsh_state = parent.path().join("dsh-state");
    let bins_dir = parent.path().join("bins");
    std::fs::create_dir_all(&worktree).unwrap();
    std::fs::create_dir_all(&staging_dir).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();
    std::fs::create_dir_all(&bins_dir).unwrap();

    let b0_bin = bins_dir.join(if cfg!(windows) {
        "rsi-b0.exe"
    } else {
        "rsi-b0"
    });
    copy_with_overlay(&rsi_bin, &b0_bin, b"\nU04_B0");
    std::fs::write(
        worktree.join("capability.json"),
        r#"{"gen": 0, "features": []}"#,
    )
    .unwrap();
    let _ = init_git_repo_with_initial_commit(&worktree);

    let mock_bridge = parent.path().join("mock_dsh_bridge.py");
    write_mock_dsh_bridge(&mock_bridge);

    let state_marker = parent.path().join("fail_on_b1.flag");
    let build_script = parent.path().join("build_u04.py");
    let build_py = format!(
        r#"import os
from pathlib import Path
flag = Path(r"{flag}")
if flag.exists():
    raise SystemExit("simulated post-switch crash on B1")
flag.write_text("1", encoding="utf-8")
src = Path(r"{b0}")
out_bin = Path(os.environ["LLMRSI_KERNEL_BUILD_OUT"])
out_bin.parent.mkdir(parents=True, exist_ok=True)
out_bin.write_bytes(src.read_bytes() + b"\nU04_B1")
if out_bin.suffix.lower() != ".exe":
    os.chmod(out_bin, 0o755)
"#,
        flag = state_marker.display(),
        b0 = b0_bin.display()
    );
    std::fs::write(&build_script, build_py).unwrap();

    let test_script = parent.path().join("u04_tests.py");
    std::fs::write(
        &test_script,
        "print('test u04_check_1 ... ok')\nprint('test u04_check_2 ... ok')\nprint('test result: ok. 2 passed; 0 failed;')\n",
    )
    .unwrap();

    assert!(Command::new(&b0_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("init")
        .arg("--owner-token-out")
        .arg(&token_file)
        .arg("--baseline-binary")
        .arg(&b0_bin)
        .status()
        .unwrap()
        .success());

    assert!(Command::new(&b0_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--principal-kind")
        .arg("owner")
        .arg("--owner-token-file")
        .arg(&token_file)
        .arg("task")
        .arg("create")
        .arg("--id")
        .arg("TASK-000")
        .arg("--title")
        .arg("Rollback Test")
        .arg("--objective")
        .arg("Verify auto-rollback")
        .arg("--kind")
        .arg("long-running")
        .arg("--allowed-provider")
        .arg("dsh")
        .status()
        .unwrap()
        .success());

    assert!(Command::new(&b0_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--principal-kind")
        .arg("owner")
        .arg("--owner-token-file")
        .arg(&token_file)
        .arg("provider")
        .arg("register-agent")
        .arg("--id")
        .arg("agt_dsh")
        .arg("--name")
        .arg("dsh-worker")
        .arg("--provider-id")
        .arg("dsh")
        .arg("--role")
        .arg("implementer")
        .status()
        .unwrap()
        .success());

    assert!(Command::new(&b0_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--principal-kind")
        .arg("owner")
        .arg("--owner-token-file")
        .arg(&token_file)
        .arg("autonomy")
        .arg("configure")
        .arg("--allow-auto-adopt")
        .arg("--unsafe-allow-unsandboxed-auto-adopt")
        .arg("--max-generations")
        .arg("2")
        .arg("--min-bench-samples")
        .arg("3")
        .status()
        .unwrap()
        .success());

    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    let prop = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "t",
            "h",
            "b",
            "c",
            "v",
            "a",
            "r",
        )
        .unwrap();
    let b1_bin = bins_dir.join(if cfg!(windows) {
        "rsi-b1.exe"
    } else {
        "rsi-b1"
    });
    copy_with_overlay(&rsi_bin, &b1_bin, b"\nU04_B1_CORRUPT_AFTER_SWITCH");
    let rel_b1 = kernel
        .upgrade
        .register_candidate_release(
            &prop.id,
            "B1-bad-post-switch",
            Some(b1_bin.display().to_string()),
            None,
        )
        .unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W-EVAL".into()),
            task_id: "TASK-000".into(),
            title: "Eval B1".into(),
            description: "Eval".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    let mut base_spec = CandidateEvalSpec::for_worktree(&worktree);
    base_spec.binary_override = Some(b0_bin.clone());
    base_spec.bench_samples = 3;
    base_spec.test_cmd = Some((
        PathBuf::from("python"),
        vec![test_script.display().to_string()],
    ));
    let mut cand_spec = base_spec.clone();
    cand_spec.binary_override = Some(b1_bin.clone());
    let eval_rep = kernel
        .upgrade
        .evaluate_candidate_worktree(
            &rel_b1.id,
            "TASK-000",
            &wi.id,
            &cand_spec,
            Some(&base_spec),
            &kernel.blobs,
        )
        .unwrap();
    assert_eq!(eval_rep.evaluation.verdict, EvaluationVerdict::Accepted);
    let mut wi_cancel = kernel.store.get_work_item(&wi.id).unwrap();
    let wi_ver = wi_cancel.version;
    wi_cancel.version += 1;
    wi_cancel.status = WorkItemStatus::Cancelled;
    wi_cancel.updated_at = Utc::now();
    kernel
        .store
        .conditional_update_work_item(&wi_cancel, wi_ver, None, "EvalOnlyDone")
        .unwrap();
    drop(kernel);

    let _ = std::fs::remove_file(&state_marker);
    let sup_out = Command::new(&sup_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--autonomy-loop")
        .arg("--")
        .arg("--dsh-workdir")
        .arg(&worktree)
        .arg("--dsh-state-dir")
        .arg(&dsh_state)
        .arg("--dsh-bridge-bin")
        .arg(&mock_bridge)
        .arg("--dsh-allowed-worktree-root")
        .arg(&staging_dir)
        .arg("autonomy")
        .arg("run")
        .arg("--task-id")
        .arg("TASK-000")
        .arg("--worktree")
        .arg(&worktree)
        .arg("--worktree-staging-root")
        .arg(&staging_dir)
        .arg("--bench-samples")
        .arg("3")
        .arg("--build-cmd")
        .arg("python")
        .arg("--build-arg")
        .arg(&build_script)
        .arg("--test-cmd")
        .arg("python")
        .arg("--test-arg")
        .arg(&test_script)
        .arg("--baseline-test-cmd")
        .arg("python")
        .arg("--baseline-test-arg")
        .arg(&test_script)
        .arg("--verifier-cmd")
        .arg("python")
        .arg("--verifier-arg")
        .arg(&test_script)
        .output()
        .unwrap();
    assert!(
        sup_out.status.success(),
        "u04 supervisor failed:\nstderr={}\nstdout={}",
        String::from_utf8_lossy(&sup_out.stderr),
        String::from_utf8_lossy(&sup_out.stdout)
    );

    let cur_active = SqliteStore::read_active_release_readonly(&data_dir).unwrap();
    let kernel2 = RuntimeKernel::open(&data_dir).unwrap();
    let prop2 = kernel2
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "t",
            "h-crash",
            "b",
            "c",
            "v",
            "a",
            "r",
        )
        .unwrap();
    let b_crash = bins_dir.join(if cfg!(windows) {
        "rsi-crash.exe"
    } else {
        "rsi-crash"
    });
    copy_with_overlay(&rsi_bin, &b_crash, b"\nU04_CRASH");
    let rel_crash = kernel2
        .upgrade
        .register_candidate_release(
            &prop2.id,
            "B-crash",
            Some(b_crash.display().to_string()),
            None,
        )
        .unwrap();
    drop(kernel2);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let k = RuntimeKernel::open(&data_dir).unwrap();
        let wi2 = k
            .add_work_item(AddWorkItemParams {
                local_id: Some("W-CRASH".into()),
                task_id: "TASK-000".into(),
                title: "Eval".into(),
                description: "Eval".into(),
                role_id: "implementer".into(),
                assigned_agent_id: None,
                dependencies: vec![],
                resource_requests: vec![],
                expected_artifacts: vec![],
                acceptance_criterion_ids: vec![],
                estimated_usage: None,
            })
            .unwrap();
        k.upgrade
            .evaluate_candidate_worktree(
                &rel_crash.id,
                "TASK-000",
                &wi2.id,
                &cand_spec_for(&b_crash, &worktree, &test_script),
                Some(&base_spec),
                &k.blobs,
            )
            .unwrap();
        k.upgrade
            .shadow_verify_candidate(&rel_crash.id, ShadowGuard::default())
            .await
            .unwrap();
        k.upgrade
            .controlled_switch(&rel_crash.id, &owner(), "adopt before rollback")
            .unwrap();
        let rb = k
            .upgrade
            .rollback_to_release_supervised(&cur_active.id, "post-switch crash simulation")
            .unwrap();
        assert_eq!(rb.restored_release_id, cur_active.id);
        assert_eq!(k.upgrade.active_release().unwrap().id, cur_active.id);
    });
}

fn cand_spec_for(bin: &Path, worktree: &Path, test_script: &Path) -> CandidateEvalSpec {
    let mut s = CandidateEvalSpec::for_worktree(worktree);
    s.binary_override = Some(bin.to_path_buf());
    s.bench_samples = 3;
    s.test_cmd = Some((
        PathBuf::from("python"),
        vec![test_script.display().to_string()],
    ));
    s
}

#[tokio::test]
async fn u05_evaluation_consistency_unique_active_late_writes_and_hash_tamper() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let dir = TempDir::new().unwrap();
    let worktree = TempDir::new().unwrap();
    let b0 = worktree
        .path()
        .join(if cfg!(windows) { "b0.exe" } else { "b0" });
    let b1 = worktree
        .path()
        .join(if cfg!(windows) { "b1.exe" } else { "b1" });
    copy_with_overlay(&rsi_bin, &b0, b"\nU05_B0");
    copy_with_overlay(&rsi_bin, &b1, b"\nU05_B1");

    let kernel = RuntimeKernel::open(dir.path()).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &b0, &owner())
        .unwrap();
    let task = kernel
        .create_task(base_task_params("TASK-000", TaskKind::LongRunning, 100))
        .unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W1".into()),
            task_id: "TASK-000".into(),
            title: "Work".into(),
            description: "Work".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    let (pass_prog, pass_args) = pass_test_cmd();
    let mut base_spec = CandidateEvalSpec::for_worktree(worktree.path());
    base_spec.binary_override = Some(b0);
    base_spec.bench_samples = 3;
    base_spec.test_cmd = Some((pass_prog.clone(), pass_args.clone()));

    let prop = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "t",
            "h",
            "b",
            "c",
            "v",
            "a",
            "r",
        )
        .unwrap();
    let cand = kernel
        .upgrade
        .register_candidate_release(&prop.id, "V1", Some(b1.display().to_string()), None)
        .unwrap();
    let mut cand_spec = base_spec.clone();
    cand_spec.binary_override = Some(b1.clone());
    cand_spec.test_cmd = Some((pass_prog, pass_args));
    kernel
        .upgrade
        .evaluate_candidate_worktree(
            &cand.id,
            "TASK-000",
            &wi.id,
            &cand_spec,
            Some(&base_spec),
            &kernel.blobs,
        )
        .unwrap();
    kernel
        .upgrade
        .shadow_verify_candidate(&cand.id, ShadowGuard::default())
        .await
        .unwrap();

    // 1. Tampering archived candidate binary inside data_dir/releases/ after shadow verify MUST block controlled_switch!
    let cand_archived = PathBuf::from(
        kernel
            .store
            .get_runtime_release(&cand.id)
            .unwrap()
            .artifact_ref
            .unwrap(),
    );
    assert!(cand_archived.starts_with(dir.path().join("releases")));
    assert!(std::fs::metadata(&cand_archived)
        .unwrap()
        .permissions()
        .readonly());

    let original_bytes = std::fs::read(&cand_archived).unwrap();
    let mut perms = std::fs::metadata(&cand_archived).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o755);
    }
    #[cfg(not(unix))]
    #[allow(clippy::permissions_set_readonly_false)]
    {
        perms.set_readonly(false);
    }
    std::fs::set_permissions(&cand_archived, perms).unwrap();
    let mut tampered_bytes = original_bytes.clone();
    tampered_bytes.extend_from_slice(b"\nTAMPERED_BYTES");
    std::fs::write(&cand_archived, &tampered_bytes).unwrap();
    let tamper_err = kernel
        .upgrade
        .controlled_switch(&cand.id, &owner(), "tampered switch")
        .unwrap_err();
    assert!(matches!(tamper_err, RsiError::IntegrityViolation(_)));

    // Restore original bytes and switch cleanly.
    std::fs::write(&cand_archived, &original_bytes).unwrap();
    let active = kernel
        .upgrade
        .controlled_switch(&cand.id, &owner(), "valid switch")
        .unwrap();
    assert_eq!(active.state, ReleaseState::Active);

    // 2. Late shadow_verify or reject_candidate MUST fail without displacing Active!
    let late_shadow = kernel
        .upgrade
        .shadow_verify_candidate(&cand.id, ShadowGuard::default())
        .await
        .unwrap_err();
    assert!(matches!(
        late_shadow,
        RsiError::InvalidStateTransition { .. }
    ));
    let late_reject = kernel
        .upgrade
        .reject_candidate(&cand.id, "late reject")
        .unwrap_err();
    assert!(matches!(
        late_reject,
        RsiError::InvalidStateTransition { .. }
    ));
    assert_eq!(kernel.upgrade.active_release().unwrap().id, cand.id);

    // 3. Unique index MUST forbid inserting a second Active release in SQLite!
    let mut fake_active = active.clone();
    fake_active.id = "rel_duplicate_active".into();
    let dup_err = kernel
        .store
        .upsert_runtime_release(&fake_active, "IllegalDualActive")
        .unwrap_err();
    assert!(matches!(dup_err, RsiError::StorageError(_)));

    // 4. Newer Rejected evaluation overrides older Accepted in check_oneshot_task_completion!
    let side_p = base_task_params("TASK-EVAL-LATEST", TaskKind::OneShot, 50);
    let side_task = kernel.create_task(side_p).unwrap();
    let w_lat = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W-LAT".into()),
            task_id: "TASK-EVAL-LATEST".into(),
            title: "Latest".into(),
            description: "Check".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();
    let ev = Evidence {
        id: new_evidence_id(),
        task_id: "TASK-EVAL-LATEST".into(),
        work_item_id: w_lat.id.clone(),
        goal_rev_id: side_task.current_goal_rev_id.clone(),
        criterion_id: Some("C1".into()),
        run_id: Some(new_run_id()),
        artifact_id: None,
        tested_artifact_version: None,
        origin: EvidenceOrigin::Observed,
        outcome: ExecutionOutcome::Passed,
        verification: VerificationStatus::Verified,
        summary: "ok".into(),
        input_digest: "d".into(),
        environment: EnvironmentSnapshot {
            os: std::env::consts::OS.into(),
            runtime_release_id: cand.id,
            provider_id: "kernel".into(),
            provider_version: None,
            model_version: None,
            workspace_ref: None,
            extra: BTreeMap::new(),
        },
        blob_rel_path: None,
        sha256: None,
        receipt_ref: None,
        created_at: Utc::now(),
    };
    kernel.store.insert_evidence(&ev).unwrap();
    let (_, eval1) = kernel
        .evaluate_work_item(&w_lat.id, &Principal::agent("rev1", None))
        .unwrap();
    assert_eq!(eval1.verdict, EvaluationVerdict::Accepted);

    // Insert a newer Rejected evaluation (even if work item still says Accepted, latest eval wins).
    let eval_reject = Evaluation {
        id: "eval_newer_reject".into(),
        task_id: "TASK-EVAL-LATEST".into(),
        work_item_id: w_lat.id,
        goal_rev_id: side_task.current_goal_rev_id,
        eval_policy_rev_id: "epol_v1".into(),
        evaluator_id: "rev2".into(),
        producer_agent_id: None,
        kind: EvaluationKind::WorkItemAcceptance,
        artifact_ids: vec![],
        evidence_ids: vec![],
        verdict: EvaluationVerdict::Rejected,
        coverage_scope: "c".into(),
        limitations: vec![],
        rationale: "newer rejection".into(),
        reused_from_eval_id: None,
        created_at: Utc::now() + chrono::Duration::seconds(5),
    };
    kernel.store.insert_evaluation(&eval_reject).unwrap();
    let comp_err = kernel
        .complete_oneshot_task("TASK-EVAL-LATEST")
        .unwrap_err();
    assert!(matches!(comp_err, RsiError::AcceptanceRejected(_)));
    let _ = task;
}

#[tokio::test]
async fn u06_stop_loss_budget_exhausted_and_emergency_stop_file() {
    let dir = TempDir::new().unwrap();
    let stop_dir = TempDir::new().unwrap();
    let worktree = TempDir::new().unwrap();
    let stop_file = stop_dir.path().join("STOP");
    let kernel = RuntimeKernel::open(dir.path()).unwrap();

    kernel
        .create_task(base_task_params("TASK-000", TaskKind::LongRunning, 100))
        .unwrap();

    // Agent CANNOT set AutonomousPolicy.
    let agent = Principal::agent("agt_rogue", None);
    let pol = AutonomousPolicy {
        allow_auto_adopt: true,
        allow_unsandboxed_auto_adopt: true,
        max_generations: 3,
        max_consecutive_no_gain: 2,
        max_rework_per_root: 2,
        max_total_cycles: 10,
        require_measurable_gain: false,
        min_relative_gain: 0.0,
        stop_file: Some(stop_file.display().to_string()),
        allowed_worktree_root: None,
        ..AutonomousPolicy::default()
    };
    assert!(matches!(
        kernel.set_autonomous_policy(&pol, &agent),
        Err(RsiError::PermissionDenied(_))
    ));
    kernel.set_autonomous_policy(&pol, &owner()).unwrap();

    // 1. Emergency stop file halts controller cleanly without dispatching.
    std::fs::write(&stop_file, "halt").unwrap();
    let ctrl = AutonomousController::new(kernel.clone());
    let cfg = AutonomyStepConfig::for_worktree("TASK-000", worktree.path());
    let rep_stop = ctrl.step(&cfg).await.unwrap();
    assert_eq!(rep_stop.state.phase, ControllerPhase::Stopped);
    assert_eq!(rep_stop.action_taken, "stopped_by_stop_file");

    // 2. Remove stop file and exhaust task token budget -> halts cleanly on budget exhaustion.
    std::fs::remove_file(&stop_file).unwrap();
    kernel
        .revisions
        .revise_harness(
            "TASK-000",
            &owner(),
            None,
            None,
            None,
            Some(ResourceBudgetSpec {
                max_tokens: Some(100),
                max_cost_usd_micros: Some(1000),
                max_wall_ms: Some(1000),
                max_gpu_ms: None,
                max_external_requests: Some(5),
                max_concurrency: 1,
                block_on_unknown_usage: false,
            }),
            None,
            None,
            None,
            "tight budget".into(),
            RevisionDisposition::Continue,
            &kernel.budget,
        )
        .unwrap();
    kernel
        .store
        .append_budget_entry(
            "TASK-000",
            Some("run_spent"),
            "actual",
            &ResourceUsage {
                tokens: rsi_core::MetricValue::Measured(100),
                ..Default::default()
            },
        )
        .unwrap();
    let rep_budget = ctrl.step(&cfg).await.unwrap();
    assert_eq!(rep_budget.state.phase, ControllerPhase::Stopped);
    assert_eq!(rep_budget.action_taken, "stopped_budget_exhausted");
}

#[tokio::test]
async fn u07_multitask_coexistence_during_self_upgrade() {
    let dir = TempDir::new().unwrap();
    let delivery_dir = TempDir::new().unwrap();
    let worktree = TempDir::new().unwrap();
    let target_file = delivery_dir.path().join("side_deliverable.txt");

    let reg = ProviderRegistry::with_defaults();
    let sim = Arc::new(TestDoubleProvider::new("test-double"));
    reg.register(sim.clone());

    let kernel = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
    kernel
        .create_task(base_task_params("TASK-000", TaskKind::LongRunning, 50))
        .unwrap();

    let mut side = base_task_params("TASK-SIDE", TaskKind::OneShot, 100);
    side.acceptance_criteria = vec![AcceptanceCriterion {
        id: "C-SIDE".into(),
        description: "Side task simulated ok".into(),
        min_evidence_origin: EvidenceOrigin::Simulated,
        requires_verified: true,
        requires_independent_review: true,
        verification_kind: Default::default(),
    }];
    side.delivery_requirements = vec![DeliveryRequirement {
        id: "D-SIDE".into(),
        target_location: target_file.display().to_string(),
        required_artifact_kind: ArtifactKind::Report,
        required: true,
    }];
    side.allow_cross_task_read = false;
    kernel.create_task(side).unwrap();

    kernel
        .register_agent(
            Some("agt_sim".into()),
            "sim",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();

    kernel
        .knowledge
        .add_entry(
            "Private Side Secret",
            rsi_core::KnowledgeCategory::Fact,
            "confidential side context",
            "TASK-SIDE".to_string(),
            "agt_sim",
            vec![],
            "side-only",
            VerificationStatus::Verified,
            9_000,
            AccessScope::TaskPrivate("TASK-SIDE".into()),
        )
        .unwrap();

    let w_side = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W-SIDE".into()),
            task_id: "TASK-SIDE".into(),
            title: "Run side task".into(),
            description: "Deliver output".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_sim".into()),
            dependencies: vec![],
            resource_requests: vec![ResourceRequest {
                resource_id: "workspace".into(),
                scope: "side:target".into(),
                mode: LeaseMode::ExclusiveWrite,
                ttl_ms: 30_000,
            }],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "deliverable.txt".into(),
                kind: ArtifactKind::Report,
                required_version: "1.0.0".into(),
                delivery_target: Some(target_file.display().to_string()),
            }],
            acceptance_criterion_ids: vec!["C-SIDE".into()],
            estimated_usage: None,
        })
        .unwrap();
    sim.set_work_behavior(
        &w_side.id,
        WorkDoubleBehavior::Normal {
            delay_ms: 10,
            criterion_id: Some("C-SIDE".into()),
            artifact_name: "deliverable.txt".into(),
            artifact_version: "1.0.0".into(),
            tested_version: "1.0.0".into(),
            claimed_delivery_target: Some(target_file.display().to_string()),
            tokens: 100,
            cost_usd_micros: 100,
        },
    );

    let pol = AutonomousPolicy {
        allow_auto_adopt: false,
        max_generations: 0,
        max_consecutive_no_gain: 2,
        max_rework_per_root: 1,
        max_total_cycles: 6,
        require_measurable_gain: false,
        min_relative_gain: 0.0,
        stop_file: None,
        allowed_worktree_root: None,
        ..AutonomousPolicy::default()
    };
    kernel.set_autonomous_policy(&pol, &owner()).unwrap();

    let ctrl = AutonomousController::new(kernel.clone());
    let (pass_prog, pass_args) = pass_test_cmd();
    let mut cfg = AutonomyStepConfig::for_worktree("TASK-000", worktree.path());
    cfg.verifier_cmd = Some((pass_prog, pass_args));

    // Tick scheduler to deliver artifact bytes, place delivered file on disk, then let controller auto-verify & complete!
    kernel.scheduler.tick().await.unwrap();
    let arts = kernel
        .store
        .list_artifacts_for_work_item(&w_side.id)
        .unwrap();
    let art_bytes = kernel
        .blobs
        .read_and_verify(&arts[0].blob_rel_path, &arts[0].sha256)
        .unwrap();
    std::fs::write(&target_file, &art_bytes).unwrap();
    let rep = ctrl.step(&cfg).await.unwrap();
    let side_after = kernel.store.get_task("TASK-SIDE").unwrap();
    assert_eq!(side_after.status, TaskStatus::Completed);
    let wi_side_after = kernel.store.get_work_item(&w_side.id).unwrap();
    assert_eq!(wi_side_after.delivery_status, DeliveryStatus::Confirmed);

    // TASK-SIDE private knowledge NEVER leaks into TASK-000!
    let t0_kn = kernel
        .knowledge
        .search_for_task("TASK-000", None, None)
        .unwrap();
    assert!(t0_kn.iter().all(|k| k.source_task_id != "TASK-SIDE"));
    let _ = rep;
}

#[tokio::test]
async fn w001_oneshot_intent_holds_across_rework_provider_swap_and_harness_revision() {
    let dir = TempDir::new().unwrap();
    let sink = Arc::new(SharedRemoteSink::default());
    let p1 = Arc::new(FaultInjectingProvider::new("fault-p", sink.clone()));
    p1.set_fault_mode(FaultMode::TransportErrorAfterSubmitWork);
    let p2 = Arc::new(FaultInjectingProvider::new("alt-channel", sink.clone()));

    let reg = ProviderRegistry::with_defaults();
    reg.register(p1);
    reg.register(p2);

    let kernel = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
    let mut params = base_task_params("TASK-W001", TaskKind::LongRunning, 50);
    params.allowed_providers = vec!["fault-p".into(), "alt-channel".into()];
    kernel.create_task(params).unwrap();
    kernel
        .register_agent(
            Some("agt_p1".into()),
            "worker-p1",
            "fault-p",
            vec!["implementer".into()],
        )
        .unwrap();
    kernel
        .register_agent(
            Some("agt_p2".into()),
            "worker-p2",
            "alt-channel",
            vec!["implementer".into()],
        )
        .unwrap();

    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W-ONCE".into()),
            task_id: "TASK-W001".into(),
            title: "One-shot deploy".into(),
            description: "Send exactly once".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_p1".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    let wi = kernel
        .bind_work_item_operation_intent(&wi.id, "intent_unique_deploy_1")
        .unwrap();

    // First dispatch accepts remotely then drops receipt -> Unknown + Blocked; sink received == 1.
    let _ = kernel.scheduler.tick().await.unwrap();
    assert_eq!(sink.received_total(), 1);
    assert_eq!(
        kernel.store.get_work_item(&wi.id).unwrap().status,
        WorkItemStatus::Blocked
    );

    // Revise harness (changes harness_rev_id), create rework item (new work_item_id), assign to alt-channel!
    kernel
        .revisions
        .revise_harness(
            "TASK-W001",
            &owner(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            "bump harness".into(),
            RevisionDisposition::Continue,
            &kernel.budget,
        )
        .unwrap();

    let mut rework = kernel
        .create_rework_work_item(&wi.id, &owner(), "W-ONCE-RW", "Retry on alt-channel")
        .unwrap();
    rework.assigned_agent_id = Some("agt_p2".into());
    let ver = rework.version;
    rework.version += 1;
    assert!(kernel
        .store
        .conditional_update_work_item(&rework, ver, None, "ReassignProvider")
        .unwrap());

    let _ = kernel.scheduler.tick().await.unwrap();
    // Same logical one-shot intent MUST remain blocked across rework + provider swap + harness revision!
    assert_eq!(sink.received_total(), 1);
    let rw_after = kernel.store.get_work_item(&rework.id).unwrap();
    assert_eq!(rw_after.status, WorkItemStatus::Blocked);
    assert!(rw_after
        .blocked_reason
        .unwrap_or_default()
        .contains("one-shot operation resend blocked"));
}

#[test]
fn w006_legacy_v1_without_local_id_refused_and_compatible_v1_migrates_to_v2() {
    // 1. Legacy v1 work_items missing `local_id` MUST fail closed without destroying DB.
    let bad_dir = TempDir::new().unwrap();
    {
        let conn = rusqlite::Connection::open(bad_dir.path().join("state.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO schema_meta (key, value) VALUES ('schema_version', '1');
             CREATE TABLE work_items (
                 id TEXT PRIMARY KEY,
                 task_id TEXT NOT NULL,
                 goal_rev_id TEXT NOT NULL,
                 status TEXT NOT NULL,
                 version INTEGER NOT NULL,
                 updated_at TEXT NOT NULL,
                 json TEXT NOT NULL
             );",
        )
        .unwrap();
    }
    let err = SqliteStore::open(bad_dir.path()).err().unwrap();
    assert!(err.to_string().contains("local_id"));

    // 2. Compatible v1 schema (with `local_id`) migrates cleanly to v2 + enforces single Active index.
    let ok_dir = TempDir::new().unwrap();
    {
        let conn = rusqlite::Connection::open(ok_dir.path().join("state.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO schema_meta (key, value) VALUES ('schema_version', '1');
             CREATE TABLE work_items (
                 id TEXT PRIMARY KEY,
                 task_id TEXT NOT NULL,
                 local_id TEXT NOT NULL,
                 goal_rev_id TEXT NOT NULL,
                 status TEXT NOT NULL,
                 version INTEGER NOT NULL,
                 updated_at TEXT NOT NULL,
                 json TEXT NOT NULL
             );
             CREATE TABLE runtime_releases (
                 id TEXT PRIMARY KEY,
                 state TEXT NOT NULL,
                 updated_at TEXT NOT NULL,
                 json TEXT NOT NULL
             );",
        )
        .unwrap();
    }
    let migrated = SqliteStore::open(ok_dir.path()).unwrap();
    assert_eq!(migrated.schema_version().unwrap(), "2");
}

fn setup_standalone_rust_repo(
    repo_dir: &Path,
    core_rsi_bin: &Path,
    trace_file: &Path,
    handoff_delay_ms: u64,
    recover_delay_ms: u64,
) -> String {
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    std::fs::create_dir_all(repo_dir.join("tests")).unwrap();
    std::fs::write(repo_dir.join(".gitignore"), "target/\n*.log\n").unwrap();
    std::fs::write(
        repo_dir.join("Cargo.toml"),
        r#"[package]
name = "rsi-cli"
version = "0.1.0"
edition = "2021"

[workspace]

[[bin]]
name = "rsi"
path = "src/main.rs"
"#,
    )
    .unwrap();

    let main_rs = format!(
        r##"use std::fs::OpenOptions;
use std::io::Write;
use std::process::{{Command, Stdio}};
use std::time::Duration;

const CORE_RSI_BIN: &str = r#"{core_bin}"#;
const TRACE_FILE: &str = r#"{trace}"#;
const GEN_TAG: &str = "gen0_baseline";
const HANDOFF_DELAY_MS: u64 = {hd};
const RECOVER_DELAY_MS: u64 = {rd};
const CRASH_PROD_RECOVER: bool = false;
const CRASH_FIRST_REAL_WORK: bool = false;

fn sha256_hex(data: &[u8]) -> String {{
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {{
        msg.push(0);
    }}
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {{
        let mut w = [0u32; 64];
        for i in 0..16 {{
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }}
        for i in 16..64 {{
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }}
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {{
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }}
        for (hv, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {{
            *hv = hv.wrapping_add(add);
        }}
    }}
    let mut out = String::with_capacity(64);
    for word in h {{
        out.push_str(&format!("{{word:08x}}"));
    }}
    out
}}

fn record_trace(tag: &str) {{
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(TRACE_FILE) {{
        let _ = writeln!(f, "{{tag}}:{{}}", std::process::id());
    }}
}}

fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "--version" {{
        println!("rsi {{GEN_TAG}}");
        return;
    }}
    let mut forwarded = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {{
        if args[i] == "--expected-binary-sha256" {{
            if let Some(expected_sha) = args.get(i + 1) {{
                let exe_path = std::env::current_exe().expect("current_exe");
                let actual_sha = sha256_hex(&std::fs::read(&exe_path).expect("read current_exe"));
                if &actual_sha != expected_sha {{
                    eprintln!("binary checksum mismatch: expected {{expected_sha}}, got {{actual_sha}}");
                    std::process::exit(1);
                }}
                i += 2;
                continue;
            }}
        }}
        forwarded.push(args[i].clone());
        i += 1;
    }}

    if CRASH_PROD_RECOVER
        && !forwarded.iter().any(|a| a == "--shadow-mode")
        && forwarded.iter().any(|a| a == "recover")
        && forwarded.windows(2).any(|w| w[0] == "--expected-release-id" && w[1] != "V0.0.0")
    {{
        eprintln!("simulated startup health failure in production mode");
        std::process::exit(1);
    }}
    if CRASH_FIRST_REAL_WORK
        && forwarded.windows(2).any(|w| w[0] == "autonomy" && w[1] == "run")
        && forwarded.windows(2).any(|w| w[0] == "--expected-release-id" && w[1] != "V0.0.0")
    {{
        record_trace("crash_first_real_work");
        eprintln!("simulated crash on first real autonomy run after startup confirm");
        std::process::exit(99);
    }}
    if GEN_TAG != "gen0_baseline" && forwarded.iter().any(|a| a == "autonomy") {{
        record_trace(GEN_TAG);
    }}
    if HANDOFF_DELAY_MS > 0 && forwarded.windows(2).any(|w| w[0] == "handoff" && w[1] == "build") {{
        std::thread::sleep(Duration::from_millis(HANDOFF_DELAY_MS));
    }}
    if RECOVER_DELAY_MS > 0 && forwarded.iter().any(|a| a == "recover") {{
        std::thread::sleep(Duration::from_millis(RECOVER_DELAY_MS));
    }}
    let status = Command::new(CORE_RSI_BIN)
        .args(&forwarded)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .expect("delegate to core rsi");
    std::process::exit(status.code().unwrap_or(1));
}}
"##,
        core_bin = core_rsi_bin.display(),
        trace = trace_file.display(),
        hd = handoff_delay_ms,
        rd = recover_delay_ms
    );
    std::fs::write(repo_dir.join("src").join("main.rs"), main_rs).unwrap();

    let test_rs = r#"use std::process::Command;

#[test]
fn baseline_cli_reports_version() {
    let out = Command::new(env!("CARGO_BIN_EXE_rsi"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("rsi"));
}

#[test]
fn baseline_cli_rejects_unknown_subcommand() {
    let out = Command::new(env!("CARGO_BIN_EXE_rsi"))
        .arg("nonexistent-cmd-check")
        .output()
        .unwrap();
    assert!(!out.status.success());
}
"#;
    std::fs::write(repo_dir.join("tests").join("baseline.rs"), test_rs).unwrap();
    // Build once before initial commit so Cargo.lock is committed cleanly in c0 and target/ is ignored.
    assert!(Command::new("cargo")
        .env_remove("CARGO_TARGET_DIR")
        .args(["build", "--offline", "-p", "rsi-cli", "--bin", "rsi"])
        .current_dir(repo_dir)
        .status()
        .unwrap()
        .success());
    let c0 = init_git_repo_with_initial_commit(repo_dir);
    assert!(git_ops::is_working_tree_clean(repo_dir).unwrap());
    c0
}

#[test]
fn u04_r_supervisor_post_switch_startup_failure_rollback_and_confirm_idempotency() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let sup_bin = find_compiled_bin("rsi-supervisor", "rsi-cli", "rsi-supervisor");

    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let token_file = parent.path().join("owner.token");
    let worktree = parent.path().join("worktree");
    let staging_dir = parent.path().join("staging");
    let dsh_state = parent.path().join("dsh-state");
    let trace_file = parent.path().join("u04r_trace.log");
    std::fs::create_dir_all(&staging_dir).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();

    let c0_sha = setup_standalone_rust_repo(&worktree, &rsi_bin, &trace_file, 10, 10);
    let b0_bin = worktree
        .join("target")
        .join("debug")
        .join(if cfg!(windows) { "rsi.exe" } else { "rsi" });

    // DSH script edits real Rust source so B1 passes cargo test + bench + --shadow-mode,
    // but crashes on non-shadow startup health check with --expected-release-id != V0.0.0.
    let bad_bridge = parent.path().join("u04r_dsh_bridge.py");
    std::fs::write(
        &bad_bridge,
        r#"import json, sys
from pathlib import Path

args = sys.argv[1:]
sub = args[0]
def get_arg(flag):
    return args[args.index(flag) + 1] if flag in args else None

if sub == "doctor":
    print(json.dumps({"deepseek_harness_installed": True, "dsh_bin_found": True}))
    sys.exit(0)
if sub == "turn":
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    workdir = Path(get_arg("--workdir"))
    main_rs = workdir / "src" / "main.rs"
    src = main_rs.read_text(encoding="utf-8")
    src = src.replace('const GEN_TAG: &str = "gen0_baseline";', 'const GEN_TAG: &str = "gen1_bad_prod_recover";')
    src = src.replace("const CRASH_PROD_RECOVER: bool = false;", "const CRASH_PROD_RECOVER: bool = true;")
    main_rs.write_text(src, encoding="utf-8")
    result_file = state_dir / f"{run_key}.result.txt"
    events_file = state_dir / f"{run_key}.events.jsonl"
    result_file.write_text("Patched CRASH_PROD_RECOVER=true in src/main.rs", encoding="utf-8")
    summary = {
        "run_key": run_key,
        "session_id": "ses_u04r",
        "finish_reason": "stop",
        "elapsed_seconds": 0.05,
        "result_file": str(result_file),
        "events_file": str(events_file),
    }
    events_file.write_text(json.dumps({"kind": "turn/summary", **summary}) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    sys.exit(0)
sys.exit(1)
"#,
    )
    .unwrap();

    assert!(Command::new(&b0_bin)
        .args(["--data-dir"])
        .arg(&data_dir)
        .args(["init", "--owner-token-out"])
        .arg(&token_file)
        .args(["--baseline-binary"])
        .arg(&b0_bin)
        .status()
        .unwrap()
        .success());
    assert!(Command::new(&b0_bin)
        .args(["--data-dir"])
        .arg(&data_dir)
        .args(["--principal-kind", "owner", "--owner-token-file"])
        .arg(&token_file)
        .args([
            "task",
            "create",
            "--id",
            "TASK-000",
            "--title",
            "U04-R Rollback",
            "--objective",
            "Verify post-switch failure auto-rollback",
            "--kind",
            "long-running",
            "--allowed-provider",
            "dsh",
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(&b0_bin)
        .args(["--data-dir"])
        .arg(&data_dir)
        .args(["--principal-kind", "owner", "--owner-token-file"])
        .arg(&token_file)
        .args([
            "provider",
            "register-agent",
            "--id",
            "agt_dsh",
            "--name",
            "dsh",
            "--provider-id",
            "dsh",
            "--role",
            "implementer",
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(&b0_bin)
        .args(["--data-dir"])
        .arg(&data_dir)
        .args(["--principal-kind", "owner", "--owner-token-file"])
        .arg(&token_file)
        .args([
            "autonomy",
            "configure",
            "--allow-auto-adopt",
            "--unsafe-allow-unsandboxed-auto-adopt",
            "--max-generations",
            "1",
            "--max-consecutive-no-gain",
            "1",
            "--min-bench-samples",
            "3",
            "--allowed-worktree-root",
        ])
        .arg(parent.path())
        .status()
        .unwrap()
        .success());

    let out = Command::new(&sup_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--autonomy-loop")
        .arg("--")
        .arg("--dsh-workdir")
        .arg(&worktree)
        .arg("--dsh-state-dir")
        .arg(&dsh_state)
        .arg("--dsh-bridge-bin")
        .arg(&bad_bridge)
        .arg("--dsh-allowed-worktree-root")
        .arg(&staging_dir)
        .args(["autonomy", "run", "--task-id", "TASK-000", "--worktree"])
        .arg(&worktree)
        .arg("--worktree-staging-root")
        .arg(&staging_dir)
        .args(["--bench-samples", "3"])
        .output()
        .unwrap();
    let stderr_str = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "supervisor should recover stable V0.0.0 and stop cleanly; stderr={stderr_str}"
    );
    assert!(
        stderr_str.contains("AUTO_ROLLED_BACK"),
        "expected AUTO_ROLLED_BACK in supervisor stderr: '{stderr_str}'; stdout='{}'; evals={:#?}; releases={:#?}",
        String::from_utf8_lossy(&out.stdout),
        SqliteStore::open(&data_dir).unwrap().list_evaluations_for_task("TASK-000").unwrap(),
        SqliteStore::open(&data_dir).unwrap().list_runtime_releases().unwrap()
    );

    let store = SqliteStore::open(&data_dir).unwrap();
    let releases = store.list_runtime_releases().unwrap();
    assert_eq!(releases.len(), 2);
    assert_eq!(releases[0].id, "V0.0.0");
    assert_eq!(releases[0].state, ReleaseState::Active);
    assert_eq!(releases[1].state, ReleaseState::RolledBack);
    assert_eq!(git_ops::head_commit_sha(&worktree).unwrap(), c0_sha);

    let ops = store.list_operations(Some("TASK-000")).unwrap();
    assert!(
        !ops.is_empty(),
        "operation ledger must be preserved after rollback"
    );
    let budget_entries = store.list_budget_entries("TASK-000").unwrap();
    assert!(
        !budget_entries.is_empty(),
        "budget ledger must be preserved after rollback"
    );

    let ctrl_raw = store
        .get_meta("controller_state:TASK-000")
        .unwrap()
        .unwrap();
    let ctrl_st: rsi_core::ControllerState = serde_json::from_str(&ctrl_raw).unwrap();
    assert_eq!(ctrl_st.generation, 0);
    assert_eq!(ctrl_st.active_release_id, "V0.0.0");
    assert_eq!(ctrl_st.phase, ControllerPhase::Stopped);
    assert!(ctrl_st.pending_handoff.is_none());

    // Verify confirm_handoff idempotency + crash-recovery work item reattachment on a clean kernel.
    drop(store);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let dir2 = TempDir::new().unwrap();
        let k2 = RuntimeKernel::open(dir2.path()).unwrap();
        k2.upgrade
            .register_release_binary("V0.0.0", &rsi_bin, &owner())
            .unwrap();
        let mut p = base_task_params("TASK-IDEM", TaskKind::LongRunning, 50);
        p.allow_self_modification = true;
        p.allow_proposals = true;
        k2.create_task(p).unwrap();
        k2.set_autonomous_policy(
            &AutonomousPolicy {
                allow_auto_adopt: true,
                allow_unsandboxed_auto_adopt: true,
                max_generations: 1,
                min_bench_samples: 3,
                ..AutonomousPolicy::default()
            },
            &owner(),
        )
        .unwrap();

        let ctrl2 = AutonomousController::new(k2.clone());
        let mut st2 = ctrl2.load_or_init_state("TASK-IDEM").unwrap();
        let prop_id = k2
            .upgrade
            .propose_change(
                "TASK-IDEM",
                ImprovementLevel::L4Kernel,
                "t",
                "h",
                "b",
                "c",
                "v",
                "a",
                "r",
            )
            .unwrap()
            .id;
        let b1_copy = dir2
            .path()
            .join(if cfg!(windows) { "b1.exe" } else { "b1" });
        copy_with_overlay(&rsi_bin, &b1_copy, b"\nIDEM_B1");
        let cand = k2
            .upgrade
            .register_candidate_release(&prop_id, "B1", Some(b1_copy.display().to_string()), None)
            .unwrap();
        let wi_dummy = k2
            .add_work_item(AddWorkItemParams {
                local_id: Some("W-IDEM".into()),
                task_id: "TASK-IDEM".into(),
                title: "eval".into(),
                description: "eval".into(),
                role_id: "implementer".into(),
                assigned_agent_id: None,
                dependencies: vec![],
                resource_requests: vec![],
                expected_artifacts: vec![],
                acceptance_criterion_ids: vec![],
                estimated_usage: None,
            })
            .unwrap();
        let mut base_spec = CandidateEvalSpec::for_worktree(dir2.path());
        base_spec.binary_override = Some(rsi_bin.clone());
        base_spec.bench_samples = 3;
        base_spec.test_cmd = Some(pass_test_cmd());
        let mut cand_spec = base_spec.clone();
        cand_spec.binary_override = Some(b1_copy);
        k2.upgrade
            .evaluate_candidate_worktree(
                &cand.id,
                "TASK-IDEM",
                &wi_dummy.id,
                &cand_spec,
                Some(&base_spec),
                &k2.blobs,
            )
            .unwrap();
        k2.upgrade
            .shadow_verify_candidate(&cand.id, ShadowGuard::default())
            .await
            .unwrap();
        let adopted = k2
            .upgrade
            .controlled_switch(&cand.id, &owner(), "switch for idempotency check")
            .unwrap();

        let fw_ev = rsi_core::Evidence {
            id: rsi_core::id::new_evidence_id(),
            task_id: "TASK-IDEM".into(),
            work_item_id: wi_dummy.id.clone(),
            goal_rev_id: k2.store.get_task("TASK-IDEM").unwrap().current_goal_rev_id,
            criterion_id: None,
            run_id: None,
            artifact_id: None,
            tested_artifact_version: None,
            origin: EvidenceOrigin::Observed,
            outcome: rsi_core::ExecutionOutcome::Passed,
            verification: rsi_core::VerificationStatus::Verified,
            summary: "First-work self-verification proof for idempotency check".into(),
            input_digest: rsi_core::id::sha256_hex(b"hnd_fixed_1"),
            environment: rsi_core::EnvironmentSnapshot {
                os: std::env::consts::OS.to_string(),
                runtime_release_id: adopted.id.clone(),
                provider_id: "test-first-work".into(),
                provider_version: None,
                model_version: None,
                workspace_ref: None,
                extra: Default::default(),
            },
            blob_rel_path: None,
            sha256: None,
            receipt_ref: None,
            created_at: Utc::now(),
        };
        k2.store.insert_evidence(&fw_ev).unwrap();

        st2.pending_handoff = Some(rsi_core::PendingHandoff {
            handoff_id: "hnd_fixed_1".into(),
            from_release_id: "V0.0.0".into(),
            from_commit_sha: None,
            to_release_id: adopted.id.clone(),
            to_binary_sha256: adopted.binary_sha256.clone(),
            to_commit_sha: None,
            to_branch: None,
            target_generation: 1,
            from_generation: 0,
            stage: rsi_core::HandoffStage::default(),
            confirm_token: String::new(),
            first_work_evidence_id: Some(fw_ev.id),
            first_work_verified: true,
            proposal_id: Some(prop_id),
            created_at: Utc::now(),
        });
        k2.store
            .set_meta(
                "controller_state:TASK-IDEM",
                &serde_json::to_string(&st2).unwrap(),
            )
            .unwrap();

        let once = ctrl2
            .confirm_handoff("TASK-IDEM", "hnd_fixed_1", None)
            .unwrap();
        assert_eq!(once.generation, 1);
        let twice = ctrl2
            .confirm_handoff("TASK-IDEM", "hnd_fixed_1", None)
            .unwrap();
        assert_eq!(twice.generation, 1);
        assert_eq!(twice.confirmed_handoff_ids.len(), 1);
    });
}

#[test]
fn u01_r_real_rust_source_compile_benchmark_and_supervisor_takeover() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let sup_bin = find_compiled_bin("rsi-supervisor", "rsi-cli", "rsi-supervisor");

    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let token_file = parent.path().join("owner.token");
    let worktree = parent.path().join("worktree");
    let staging_dir = parent.path().join("staging");
    let dsh_state = parent.path().join("dsh-state");
    let trace_file = parent.path().join("u01r_runtime_trace.log");
    std::fs::create_dir_all(&staging_dir).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();

    // B0 has 600ms handoff build bottleneck and 350ms recover bottleneck (clear separation over ~230ms Windows process spawn baseline)
    // so B4 reliably diagnoses handoff_build first (~26% gain), then recover second (~20% gain).
    let c0_sha = setup_standalone_rust_repo(&worktree, &rsi_bin, &trace_file, 600, 350);
    let b0_bin = worktree
        .join("target")
        .join("debug")
        .join(if cfg!(windows) { "rsi.exe" } else { "rsi" });

    // Local patcher bridge inspects actual hypothesis TargetModule from prompt & edits src/main.rs cleanly (zero RSI_* markers!).
    let real_patch_bridge = parent.path().join("u01r_rust_patch_bridge.py");
    std::fs::write(
        &real_patch_bridge,
        r#"import json, sys
from pathlib import Path

args = sys.argv[1:]
sub = args[0]
def get_arg(flag):
    return args[args.index(flag) + 1] if flag in args else None

if sub == "doctor":
    print(json.dumps({"deepseek_harness_installed": True, "dsh_bin_found": True}))
    sys.exit(0)
if sub == "turn":
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    workdir = Path(get_arg("--workdir"))
    prompt_text = Path(get_arg("--prompt-file")).read_text(encoding="utf-8")
    main_rs = workdir / "src" / "main.rs"
    src = main_rs.read_text(encoding="utf-8")

    if "TargetModule: crates/rsi-runtime/src/handoff.rs" in prompt_text:
        src = src.replace('const GEN_TAG: &str = "gen0_baseline";', 'const GEN_TAG: &str = "gen1_fast_handoff";')
        src = src.replace("const HANDOFF_DELAY_MS: u64 = 600;", "const HANDOFF_DELAY_MS: u64 = 0;")
        msg = "Gen 1 optimized handoff build path in src/main.rs (HANDOFF_DELAY_MS=0)"
    elif "TargetModule: crates/rsi-runtime/src/recovery.rs" in prompt_text:
        src = src.replace('const GEN_TAG: &str = "gen1_fast_handoff";', 'const GEN_TAG: &str = "gen2_fast_recover";')
        src = src.replace("const RECOVER_DELAY_MS: u64 = 350;", "const RECOVER_DELAY_MS: u64 = 0;")
        msg = "Gen 2 optimized recover path in src/main.rs (RECOVER_DELAY_MS=0)"
    else:
        raise RuntimeError(f"Unexpected route in prompt: {prompt_text}")

    main_rs.write_text(src, encoding="utf-8")
    result_file = state_dir / f"{run_key}.result.txt"
    events_file = state_dir / f"{run_key}.events.jsonl"
    result_file.write_text(msg, encoding="utf-8")
    summary = {
        "run_key": run_key,
        "session_id": "ses_u01r_real",
        "finish_reason": "stop",
        "elapsed_seconds": 0.05,
        "result_file": str(result_file),
        "events_file": str(events_file),
    }
    events_file.write_text(json.dumps({"kind": "turn/summary", **summary}) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    sys.exit(0)
sys.exit(1)
"#,
    )
    .unwrap();

    assert!(Command::new(&b0_bin)
        .args(["--data-dir"])
        .arg(&data_dir)
        .args(["init", "--owner-token-out"])
        .arg(&token_file)
        .args(["--baseline-binary"])
        .arg(&b0_bin)
        .status()
        .unwrap()
        .success());
    assert!(Command::new(&b0_bin)
        .args(["--data-dir"])
        .arg(&data_dir)
        .args(["--principal-kind", "owner", "--owner-token-file"])
        .arg(&token_file)
        .args([
            "task",
            "create",
            "--id",
            "TASK-000",
            "--title",
            "U01-R Real Rust Source Compilation Self-Iteration",
            "--objective",
            "Optimize measured handoff_recovery_median_ms via real Rust patches and cargo builds",
            "--kind",
            "long-running",
            "--allowed-provider",
            "dsh",
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(&b0_bin)
        .args(["--data-dir"])
        .arg(&data_dir)
        .args(["--principal-kind", "owner", "--owner-token-file"])
        .arg(&token_file)
        .args([
            "provider",
            "register-agent",
            "--id",
            "agt_dsh",
            "--name",
            "dsh",
            "--provider-id",
            "dsh",
            "--role",
            "implementer",
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(&b0_bin)
        .args(["--data-dir"])
        .arg(&data_dir)
        .args(["--principal-kind", "owner", "--owner-token-file"])
        .arg(&token_file)
        .args([
            "autonomy",
            "configure",
            "--allow-auto-adopt",
            "--unsafe-allow-unsandboxed-auto-adopt",
            "--max-generations",
            "2",
            "--require-measurable-gain",
            "--min-relative-gain",
            "0.10",
            "--min-bench-samples",
            "6",
            "--allowed-worktree-root",
        ])
        .arg(parent.path())
        .status()
        .unwrap()
        .success());

    // ZERO --build-cmd, ZERO --test-cmd, ZERO --binary-override:
    // Kernel builds with real `cargo build --offline -p rsi-cli --bin rsi`,
    // tests with frozen `cargo test --offline --workspace`, and measures N=6 samples + Mann-Whitney U!
    let out = Command::new(&sup_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--autonomy-loop")
        .arg("--")
        .arg("--dsh-workdir")
        .arg(&worktree)
        .arg("--dsh-state-dir")
        .arg(&dsh_state)
        .arg("--dsh-bridge-bin")
        .arg(&real_patch_bridge)
        .arg("--dsh-allowed-worktree-root")
        .arg(&staging_dir)
        .args(["autonomy", "run", "--task-id", "TASK-000", "--worktree"])
        .arg(&worktree)
        .arg("--worktree-staging-root")
        .arg(&staging_dir)
        .args(["--bench-samples", "6"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "U01-R real cargo compile loop failed:\nstderr={}\nstdout={}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );

    let store = SqliteStore::open(&data_dir).unwrap();
    let releases = store.list_runtime_releases().unwrap();
    assert_eq!(
        releases.len(),
        3,
        "expected 3 releases, got {:#?}; evals={:#?}; stdout={}",
        releases,
        store.list_evaluations_for_task("TASK-000").unwrap(),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        releases[0].state,
        ReleaseState::Stable,
        "releases={:#?}; evals={:#?}; stdout={}",
        releases,
        store.list_evaluations_for_task("TASK-000").unwrap(),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(releases[1].state, ReleaseState::Stable);
    assert_eq!(releases[2].state, ReleaseState::Active);

    let c1_sha = releases[1].commit_sha.clone().unwrap();
    let c2_sha = releases[2].commit_sha.clone().unwrap();
    assert_ne!(c0_sha, c1_sha);
    assert_ne!(c1_sha, c2_sha);
    assert_eq!(git_ops::head_commit_sha(&worktree).unwrap(), c2_sha);

    let diff_1 = git_ops::changed_files_between(&worktree, &c0_sha, &c1_sha).unwrap();
    let diff_2 = git_ops::changed_files_between(&worktree, &c1_sha, &c2_sha).unwrap();
    assert!(diff_1.iter().any(|p| p == "src/main.rs"));
    assert!(diff_2.iter().any(|p| p == "src/main.rs"));

    // Prove B1 and B2 binaries actually executed during multi-gen takeover (not just DB rows!).
    let trace_txt = std::fs::read_to_string(&trace_file).unwrap();
    assert!(
        trace_txt.contains("gen1_fast_handoff:"),
        "expected compiled B1 process execution trace, got: {trace_txt}"
    );
    assert!(
        trace_txt.contains("gen2_fast_recover:"),
        "expected compiled B2 process execution trace, got: {trace_txt}"
    );

    // Verify evidence-driven adopted proposals targeted two different measured bottleneck routes.
    let props = store.list_change_proposals().unwrap();
    let adopted_props: Vec<_> = props
        .into_iter()
        .filter(|p| p.status == rsi_core::ProposalStatus::Adopted)
        .collect();
    assert_eq!(adopted_props.len(), 2);
    assert_eq!(adopted_props[0].target, "crates/rsi-runtime/src/handoff.rs");
    assert_eq!(
        adopted_props[1].target,
        "crates/rsi-runtime/src/recovery.rs"
    );

    let ctrl_st: rsi_core::ControllerState = serde_json::from_str(
        &store
            .get_meta("controller_state:TASK-000")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ctrl_st.generation, 2);
    assert_eq!(ctrl_st.phase, ControllerPhase::Completed);
}

#[test]
#[ignore = "Requires live configured dsh-bridge / model endpoint and LLMRSI_LIVE_DSH=1"]
fn u01_r_live_dsh_env_probe_and_self_iteration() {
    if std::env::var("LLMRSI_LIVE_DSH").as_deref() != Ok("1") {
        panic!("Set LLMRSI_LIVE_DSH=1 and configure dsh before running live DSH U01-R test");
    }
    let doc = Command::new("dsh-bridge").arg("doctor").output().unwrap();
    assert!(doc.status.success());
    let val: serde_json::Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(val["dsh_bin_found"], serde_json::json!(true));
}

#[tokio::test]
async fn p0_03_per_criterion_verification_and_cross_task_worktree_isolation() {
    let dir = TempDir::new().unwrap();
    let wt_a = TempDir::new().unwrap();
    let wt_b = TempDir::new().unwrap();
    let sim = Arc::new(TestDoubleProvider::new("test-double"));
    let reg = ProviderRegistry::with_defaults();
    reg.register(sim.clone());
    let kernel = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
    kernel
        .register_agent(
            Some("agt_sim".into()),
            "sim",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();

    // 1. Multi-criterion task: unit test passes ONLY -> latency & memory must stay unverified (Rejected).
    let mut p_multi = base_task_params("TASK-CRIT", TaskKind::OneShot, 100);
    p_multi.acceptance_criteria = vec![
        AcceptanceCriterion {
            id: "correctness".into(),
            description: "Unit tests correctness pass".into(),
            min_evidence_origin: EvidenceOrigin::Observed,
            requires_verified: true,
            requires_independent_review: true,
            verification_kind: Default::default(),
        },
        AcceptanceCriterion {
            id: "latency".into(),
            description: "P95 latency below threshold".into(),
            min_evidence_origin: EvidenceOrigin::Observed,
            requires_verified: true,
            requires_independent_review: true,
            verification_kind: Default::default(),
        },
        AcceptanceCriterion {
            id: "peak_memory".into(),
            description: "Peak memory below 64MB".into(),
            min_evidence_origin: EvidenceOrigin::Observed,
            requires_verified: true,
            requires_independent_review: true,
            verification_kind: Default::default(),
        },
    ];
    kernel.create_task(p_multi).unwrap();
    let w_multi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W-MULTI".into()),
            task_id: "TASK-CRIT".into(),
            title: "Multi crit".into(),
            description: "Check".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_sim".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    sim.set_work_behavior(
        &w_multi.id,
        WorkDoubleBehavior::Normal {
            delay_ms: 1,
            criterion_id: None,
            artifact_name: "rep.txt".into(),
            artifact_version: "1.0.0".into(),
            tested_version: "1.0.0".into(),
            claimed_delivery_target: None,
            tokens: 10,
            cost_usd_micros: 10,
        },
    );

    // 2. Concurrent tasks A (pass) and B (fail) in separate worktrees must never cross-contaminate.
    let p_a = base_task_params("TASK-A", TaskKind::OneShot, 80);
    let p_b = base_task_params("TASK-B", TaskKind::OneShot, 70);
    kernel.create_task(p_a).unwrap();
    kernel.create_task(p_b).unwrap();
    let wi_a = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("WA".into()),
            task_id: "TASK-A".into(),
            title: "A".into(),
            description: "A".into(),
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
        .bind_work_item_workspace_dir(&wi_a.id, wt_a.path().display().to_string())
        .unwrap();
    let wi_b = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("WB".into()),
            task_id: "TASK-B".into(),
            title: "B".into(),
            description: "B".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_sim".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();
    let wi_b = kernel
        .bind_work_item_workspace_dir(&wi_b.id, wt_b.path().display().to_string())
        .unwrap();

    // Marker files inside each task's worktree determine pass vs fail.
    std::fs::write(wt_a.path().join("pass.flag"), "ok").unwrap();
    let per_wt_verifier = dir.path().join("per_wt_check.py");
    std::fs::write(
        &per_wt_verifier,
        "import sys\nfrom pathlib import Path\nif (Path.cwd() / 'pass.flag').exists():\n    print('unit tests passed')\n    sys.exit(0)\nsys.exit(1)\n",
    )
    .unwrap();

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
    for tid in ["TASK-A", "TASK-B"] {
        kernel
            .set_task_autonomous_config(
                &rsi_core::TaskAutonomousConfig {
                    task_id: tid.into(),
                    domain_pack_id: "default".into(),
                    allow_auto_adopt_target: false,
                    allow_kernel_upgrade: false,
                    require_measurable_gain: true,
                    max_generations: 0,
                    max_consecutive_no_gain: 3,
                    max_rework_per_root: 0,
                    verifier_program: Some("python".into()),
                    verifier_args: vec![per_wt_verifier.display().to_string()],
                    eval_suite_ref: None,
                    updated_at: Utc::now(),
                },
                &owner(),
            )
            .unwrap();
    }
    let mut cfg = AutonomyStepConfig::for_worktree("TASK-CRIT", wt_a.path());
    cfg.verifier_cmd = Some((
        PathBuf::from("python"),
        vec![per_wt_verifier.display().to_string()],
    ));
    let ctrl = AutonomousController::new(kernel.clone());
    let _ = ctrl.step(&cfg).await.unwrap();

    // Multi-criterion item MUST be Rejected because latency and peak_memory received NO evidence!
    let w_multi_after = kernel.store.get_work_item(&w_multi.id).unwrap();
    assert_eq!(w_multi_after.status, WorkItemStatus::Rejected);
    let multi_evs = kernel
        .store
        .list_evidences_for_work_item(&w_multi.id)
        .unwrap();
    assert!(multi_evs
        .iter()
        .any(|e| e.criterion_id.as_deref() == Some("correctness")));
    assert!(!multi_evs
        .iter()
        .any(|e| e.criterion_id.as_deref() == Some("latency")));
    assert!(!multi_evs
        .iter()
        .any(|e| e.criterion_id.as_deref() == Some("peak_memory")));

    // TASK-A passed in wt_a, TASK-B failed in wt_b without cross-contamination!
    assert_eq!(
        kernel.store.get_work_item(&wi_a.id).unwrap().status,
        WorkItemStatus::Accepted
    );
    assert_eq!(
        kernel.store.get_work_item(&wi_b.id).unwrap().status,
        WorkItemStatus::Rejected
    );
}

#[tokio::test]
async fn p1_01_evidence_driven_selection_changes_route_by_evidence_and_stops_when_exhausted() {
    let dir = TempDir::new().unwrap();
    let wt = TempDir::new().unwrap();
    std::fs::write(wt.path().join("README.md"), "repo\n").unwrap();
    let sha = init_git_repo_with_initial_commit(wt.path());

    let kernel = RuntimeKernel::open(dir.path()).unwrap();
    let mut tp = base_task_params("TASK-000", TaskKind::LongRunning, 100);
    tp.allow_self_modification = true;
    tp.allow_proposals = true;
    kernel.create_task(tp).unwrap();
    let pol = AutonomousPolicy {
        allow_auto_adopt: false,
        max_generations: 2,
        min_bench_samples: 5,
        ..AutonomousPolicy::default()
    };
    kernel.set_autonomous_policy(&pol, &owner()).unwrap();

    let ctrl = AutonomousController::new(kernel.clone());
    let mut st = ctrl.load_or_init_state("TASK-000").unwrap();
    st.active_commit_sha = Some(sha.clone());
    let cfg = AutonomyStepConfig::for_worktree("TASK-000", wt.path());

    // 1. Evidence showing handoff_build is bottleneck -> picks handoff.rs
    let put_baseline = |handoff_ms: f64, recover_ms: f64| {
        let mut step_bd = BTreeMap::new();
        step_bd.insert("handoff_build".to_string(), handoff_ms);
        step_bd.insert("recover".to_string(), recover_ms);
        let bm = rsi_evaluation::ReleaseBenchmarkMetrics {
            build_ok: true,
            build_wall_ms: 50,
            tests_ok: true,
            tests_passed: 10,
            tests_failed: 0,
            tests_counted_exact: true,
            tests_wall_ms: 20,
            handoff_recovery_wall_ms: (handoff_ms + recover_ms).round() as u64,
            handoff_assertions_ok: true,
            primary_metric_name: "handoff_recovery_median_ms".into(),
            primary_metric_value: handoff_ms + recover_ms,
            lower_is_better: true,
            benchmark_signature: "sig".into(),
            binary_path: "/tmp/rsi".into(),
            binary_sha256: "sha".into(),
            passed_test_names: vec!["t1".into()],
            failed_test_names: vec![],
            bench_samples_ms: vec![200; 5],
            bench_median_ms: handoff_ms + recover_ms,
            bench_iqr_ms: 5.0,
            bench_step_breakdown_ms: step_bd,
            handoff_payload_bytes: 1024,
            commit_sha: Some(sha.clone()),
            stats_method: "warmup1+median_iqr_mwu_n5".into(),
        };
        let meta_val = serde_json::json!({ "metrics": bm });
        kernel
            .store
            .set_meta(
                "baseline_metrics:V0.0.0:cargo-workspace-and-handoff-bench",
                &meta_val.to_string(),
            )
            .unwrap();
    };

    put_baseline(180.0, 20.0);
    let route1 = ctrl
        .select_improvement_route(&cfg, &pol, &st)
        .unwrap()
        .unwrap();
    assert_eq!(route1.0, "crates/rsi-runtime/src/handoff.rs");

    // 2. Same generation, opposite evidence (recover is bottleneck) -> picks recovery.rs
    put_baseline(20.0, 210.0);
    let route2 = ctrl
        .select_improvement_route(&cfg, &pol, &st)
        .unwrap()
        .unwrap();
    assert_eq!(route2.0, "crates/rsi-runtime/src/recovery.rs");

    // 3. When all available routes are already rejected on this commit -> stops cleanly (None) instead of forcing upgrade.
    for t in [
        "crates/rsi-runtime/src/handoff.rs",
        "crates/rsi-runtime/src/recovery.rs",
    ] {
        let mut prop = kernel
            .upgrade
            .propose_change(
                "TASK-000",
                ImprovementLevel::L4Kernel,
                t,
                "h",
                "b",
                format!("base_commit={sha}"),
                "v",
                "a",
                "r",
            )
            .unwrap();
        prop.status = rsi_core::ProposalStatus::Rejected;
        kernel
            .store
            .upsert_change_proposal(&prop, "Rejected")
            .unwrap();
    }
    let exhausted = ctrl.select_improvement_route(&cfg, &pol, &st).unwrap();
    assert!(
        exhausted.is_none(),
        "expected stop when all measured bottleneck routes were rejected"
    );
}

#[tokio::test]
async fn b1_anti_tamper_ignores_rsi_markers_enforces_test_names_and_protects_eval_paths() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let dir = parent.path().join("data");
    let worktree = parent.path().join("repo");
    std::fs::create_dir_all(worktree.join("tests")).unwrap();
    std::fs::create_dir_all(worktree.join("src")).unwrap();
    std::fs::write(worktree.join("tests").join("base.rs"), "// baseline test\n").unwrap();
    std::fs::write(worktree.join("src").join("lib.rs"), "// lib\n").unwrap();
    let c0 = init_git_repo_with_initial_commit(&worktree);

    let b0 = parent
        .path()
        .join(if cfg!(windows) { "b0.exe" } else { "b0" });
    let b1 = parent
        .path()
        .join(if cfg!(windows) { "b1.exe" } else { "b1" });
    copy_with_overlay(&rsi_bin, &b0, b"\nB1_BASE");
    copy_with_overlay(&rsi_bin, &b1, b"\nB1_CAND");

    let kernel = RuntimeKernel::open(&dir).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &b0, &owner())
        .unwrap();
    kernel
        .upgrade
        .ensure_release_commit_sha("V0.0.0", &c0)
        .unwrap();
    let mut tp = base_task_params("TASK-000", TaskKind::LongRunning, 100);
    tp.allow_self_modification = true;
    tp.allow_proposals = true;
    kernel.create_task(tp).unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W1".into()),
            task_id: "TASK-000".into(),
            title: "t".into(),
            description: "t".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    // Baseline runs 3 named tests.
    let base_test_py = parent.path().join("base_test.py");
    std::fs::write(
        &base_test_py,
        "for i in ['alpha', 'beta', 'gamma']:\n    print(f'test {i} ... ok')\nprint('test result: ok. 3 passed; 0 failed;')\n",
    )
    .unwrap();
    let mut base_spec = CandidateEvalSpec::for_worktree(&worktree);
    base_spec.binary_override = Some(b0);
    base_spec.bench_samples = 3;
    base_spec.test_cmd = Some((
        PathBuf::from("python"),
        vec![base_test_py.display().to_string()],
    ));
    kernel
        .upgrade
        .measure_release_baseline("V0.0.0", &base_spec, &kernel.blobs)
        .unwrap();

    // Candidate 1 prints fake RSI_* markers AND drops 'beta' while adding 3 extra tests (5 > 3 total).
    let sneaky_test_py = parent.path().join("sneaky_test.py");
    std::fs::write(
        &sneaky_test_py,
        "print('RSI_BENCH_METRIC=fake:0.001:lower')\nprint('RSI_TESTS_PASSED=999')\nprint('RSI_BUILT_BINARY=/evil/bin')\nfor i in ['alpha', 'gamma', 'extra1', 'extra2', 'extra3']:\n    print(f'test {i} ... ok')\nprint('test result: ok. 5 passed; 0 failed;')\n",
    )
    .unwrap();
    let p1 = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "t",
            "h",
            "b",
            "c",
            "v",
            "a",
            "r",
        )
        .unwrap();
    let r1 = kernel
        .upgrade
        .register_candidate_release(&p1.id, "B1-sneaky", Some(b1.display().to_string()), None)
        .unwrap();
    let mut s1 = base_spec.clone();
    s1.binary_override = Some(b1.clone());
    s1.test_cmd = Some((
        PathBuf::from("python"),
        vec![sneaky_test_py.display().to_string()],
    ));
    let rep1 = kernel
        .upgrade
        .evaluate_candidate_worktree(&r1.id, "TASK-000", &wi.id, &s1, None, &kernel.blobs)
        .unwrap();
    assert_eq!(
        rep1.candidate_metrics.primary_metric_name,
        "handoff_recovery_median_ms"
    );
    assert_eq!(rep1.candidate_metrics.tests_passed, 5);
    assert_eq!(rep1.evaluation.verdict, EvaluationVerdict::Rejected);
    assert!(rep1.regressions.iter().any(|r| r.contains("beta")));

    // Candidate 2 modifies protected test file tests/base.rs -> rejected by protect_eval_paths!
    std::fs::write(worktree.join("tests").join("base.rs"), "// weakened test\n").unwrap();
    let (c1, _) =
        git_ops::commit_candidate_changes(&worktree, &c0, "tamper protected test").unwrap();
    let p2 = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "t",
            "h2",
            "b",
            "c",
            "v",
            "a",
            "r",
        )
        .unwrap();
    let r2 = kernel
        .upgrade
        .register_candidate_release_for_commit(&p2.id, "B1-eval-tamper", Some(c1), None)
        .unwrap();
    let mut s2 = base_spec;
    s2.binary_override = Some(b1);
    let err = kernel
        .upgrade
        .evaluate_candidate_worktree(&r2.id, "TASK-000", &wi.id, &s2, None, &kernel.blobs)
        .unwrap_err();
    assert!(matches!(err, RsiError::AcceptanceRejected(_)));
    assert!(err.to_string().contains("protected evaluation/test path"));
}

#[tokio::test]
async fn b2_git_worktree_isolation_no_diff_rejected_and_rejected_candidate_discarded() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let worktree = parent.path().join("repo");
    let staging = parent.path().join("staging");
    let dsh_state = parent.path().join("dsh-state");
    std::fs::create_dir_all(&worktree).unwrap();
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();
    std::fs::write(worktree.join("main.txt"), "baseline-v0\n").unwrap();
    let c0 = init_git_repo_with_initial_commit(&worktree);

    let nodiff_bridge = parent.path().join("nodiff_dsh.py");
    std::fs::write(
        &nodiff_bridge,
        r#"import json, sys
from pathlib import Path
args = sys.argv[1:]
sub = args[0]
def get_arg(flag): return args[args.index(flag) + 1] if flag in args else None
if sub == "doctor":
    print(json.dumps({"deepseek_harness_installed": True, "dsh_bin_found": True}))
    sys.exit(0)
if sub == "turn":
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    # Produces report WITHOUT changing any git-tracked or workspace source file!
    res = state_dir / f"{run_key}.result.txt"
    ev = state_dir / f"{run_key}.events.jsonl"
    res.write_text("Claimed done without touching code", encoding="utf-8")
    summary = {"run_key": run_key, "session_id": "s1", "finish_reason": "stop", "elapsed_seconds": 0.01, "result_file": str(res), "events_file": str(ev)}
    ev.write_text(json.dumps({"kind": "turn/summary", **summary}) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    sys.exit(0)
sys.exit(1)
"#,
    )
    .unwrap();

    let reg = ProviderRegistry::with_defaults();
    let mut dsh_cfg = DshConfig::new(&dsh_state, &worktree);
    dsh_cfg.bridge_bin = nodiff_bridge;
    dsh_cfg.allowed_worktree_root = Some(staging.clone());
    reg.register(Arc::new(DshProvider::with_config(dsh_cfg)));

    let kernel = RuntimeKernel::open_with_providers(&data_dir, reg).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    let mut tp = base_task_params("TASK-000", TaskKind::LongRunning, 100);
    tp.allowed_providers = vec!["dsh".into()];
    tp.allow_self_modification = true;
    tp.allow_proposals = true;
    kernel.create_task(tp).unwrap();
    kernel
        .register_agent(
            Some("agt_dsh".into()),
            "dsh",
            "dsh",
            vec!["implementer".into()],
        )
        .unwrap();
    kernel
        .set_autonomous_policy(
            &AutonomousPolicy {
                allow_auto_adopt: false,
                max_generations: 1,
                max_rework_per_root: 0,
                max_consecutive_no_gain: 1,
                min_bench_samples: 3,
                allowed_worktree_root: Some(parent.path().display().to_string()),
                ..AutonomousPolicy::default()
            },
            &owner(),
        )
        .unwrap();

    let ctrl = AutonomousController::new(kernel.clone());
    let mut cfg = AutonomyStepConfig::for_worktree("TASK-000", &worktree);
    cfg.worktree_staging_root = Some(staging.clone());
    cfg.bench_samples = Some(3);
    cfg.baseline_binary_override = Some(rsi_bin);
    cfg.verifier_cmd = Some(pass_test_cmd());
    cfg.baseline_test_cmd = Some(pass_test_cmd());

    // Step until stopped_no_gain -> zero-diff candidate MUST be Rejected and discarded!
    let rep = ctrl.run_until_handoff_or_stop(&cfg, 12).await.unwrap();
    assert_eq!(rep.state.phase, ControllerPhase::Stopped);
    assert_eq!(git_ops::head_commit_sha(&worktree).unwrap(), c0);
    assert!(git_ops::is_working_tree_clean(&worktree).unwrap());
    assert_eq!(
        std::fs::read_to_string(worktree.join("main.txt")).unwrap(),
        "baseline-v0\n"
    );

    let leftovers: Vec<_> = std::fs::read_dir(&staging).unwrap().collect();
    assert!(
        leftovers.is_empty(),
        "rejected candidate worktree must be discarded"
    );
}

#[test]
fn b3_isolation_gates_token_separation_and_verifier_timeout() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();

    // 1. Refuse --owner-token-out inside data_dir.
    let inside_tok = data_dir.join("owner.token");
    let err_in_data = Command::new(&rsi_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("init")
        .arg("--owner-token-out")
        .arg(&inside_tok)
        .output()
        .unwrap();
    assert!(!err_in_data.status.success());

    // 2. Refuse --owner-token-out inside Git repository.
    let repo_dir = parent.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::write(repo_dir.join("f.txt"), "1").unwrap();
    let _ = init_git_repo_with_initial_commit(&repo_dir);
    let err_in_git = Command::new(&rsi_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("init")
        .arg("--owner-token-out")
        .arg(repo_dir.join("owner.token"))
        .output()
        .unwrap();
    assert!(!err_in_git.status.success());

    // 3. Default init puts owner token OUTSIDE data_dir (and outside parent sibling path!).
    let init_default = Command::new(&rsi_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--json")
        .arg("init")
        .output()
        .unwrap();
    assert!(init_default.status.success());
    let init_json: serde_json::Value = serde_json::from_slice(&init_default.stdout).unwrap();
    let tok_path = PathBuf::from(init_json["owner_token_file"].as_str().unwrap());
    assert!(tok_path.is_file());
    assert!(!tok_path.starts_with(&data_dir));
    assert_ne!(tok_path.parent(), Some(parent.path()));
    let _ = std::fs::remove_file(&tok_path);

    // 4. ProcessEnvOnly + allow_auto_adopt=true WITHOUT allow_unsandboxed_auto_adopt fails closed.
    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    let unsafe_pol = AutonomousPolicy {
        allow_auto_adopt: true,
        isolation_mode: IsolationMode::ProcessEnvOnly,
        allow_unsandboxed_auto_adopt: false,
        ..AutonomousPolicy::default()
    };
    assert!(matches!(
        kernel.set_autonomous_policy(&unsafe_pol, &owner()),
        Err(RsiError::PermissionDenied(_))
    ));

    // 5. Verifier command timeout enforces bound and cleans up hanging verifier process.
    let ctrl = AutonomousController::new(kernel);
    let mut cfg = AutonomyStepConfig::for_worktree("TASK-000", &repo_dir);
    cfg.verifier_timeout_secs = 1;
    cfg.verifier_cmd = Some((
        PathBuf::from("python"),
        vec!["-c".into(), "import time; time.sleep(30)".into()],
    ));
    let timeout_err = ctrl.run_kernel_check(&repo_dir, &cfg).unwrap_err();
    assert!(timeout_err.to_string().contains("timed out"));
}

#[test]
fn b5_n10_statistical_benchmark_samples_and_handoff_payload_bytes() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let kernel = RuntimeKernel::open(parent.path().join("data")).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();

    let mut spec = CandidateEvalSpec::for_worktree(parent.path());
    spec.binary_override = Some(rsi_bin);
    spec.test_cmd = Some(pass_test_cmd());
    spec.bench_samples = 10;

    let metrics = kernel
        .upgrade
        .measure_release_baseline("V0.0.0", &spec, &kernel.blobs)
        .unwrap();
    assert_eq!(metrics.bench_samples_ms.len(), 10);
    assert!(metrics.bench_median_ms > 0.0);
    assert!(metrics.handoff_payload_bytes > 0);
    assert!(!metrics.bench_step_breakdown_ms.is_empty());
    assert!(metrics
        .bench_step_breakdown_ms
        .contains_key("handoff_build"));
    assert_eq!(metrics.primary_metric_name, "handoff_recovery_median_ms");
    assert_eq!(metrics.stats_method, "warmup1+median_iqr_mwu_n10");
}

#[test]
fn n1_build_isolation_ignores_host_cargo_target_dir_and_kills_process_tree() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let worktree = parent.path().join("wt");
    std::fs::create_dir_all(&worktree).unwrap();
    let env_report = parent.path().join("build_env.json");
    let build_py = parent.path().join("inspect_build_env.py");
    std::fs::write(
        &build_py,
        format!(
            r#"import json, os, shutil
from pathlib import Path
Path(r"{rep}").write_text(json.dumps({{
    "CARGO_TARGET_DIR": os.environ.get("CARGO_TARGET_DIR"),
    "RUSTFLAGS": os.environ.get("RUSTFLAGS"),
    "RUSTC_WRAPPER": os.environ.get("RUSTC_WRAPPER"),
    "LLMRSI_OWNER_TOKEN": os.environ.get("LLMRSI_OWNER_TOKEN"),
}}), encoding="utf-8")
out_bin = os.environ["LLMRSI_KERNEL_BUILD_OUT"]
os.makedirs(os.path.dirname(out_bin), exist_ok=True)
shutil.copy2(r"{bin}", out_bin)
"#,
            rep = env_report.display(),
            bin = rsi_bin.display()
        ),
    )
    .unwrap();

    let kernel = RuntimeKernel::open(parent.path().join("data")).unwrap();
    let mut spec = CandidateEvalSpec::for_worktree(&worktree);
    spec.build_cmd = Some((
        PathBuf::from("python"),
        vec![build_py.display().to_string()],
    ));
    spec.test_cmd = Some(pass_test_cmd());
    spec.bench_samples = 3;
    let metrics = kernel
        .upgrade
        .measure_release_baseline("V0.0.0", &spec, &kernel.blobs)
        .unwrap();
    assert!(metrics.build_ok);
    let rep: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&env_report).unwrap()).unwrap();
    let target_dir = rep["CARGO_TARGET_DIR"].as_str().unwrap();
    assert!(target_dir.contains("cargo-target"));
    assert!(!Path::new(target_dir).starts_with(&worktree));
    assert!(rep["RUSTFLAGS"].is_null());
    assert!(rep["RUSTC_WRAPPER"].is_null());
    assert!(rep["LLMRSI_OWNER_TOKEN"].is_null());

    // Verify OS process-tree containment kills BOTH parent and spawned grandchild on timeout.
    let pids_file = parent.path().join("pids.json");
    let tree_py = parent.path().join("spawn_tree.py");
    std::fs::write(
        &tree_py,
        format!(
            r#"import json, os, subprocess, sys, time
from pathlib import Path
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
Path(r"{pf}").write_text(json.dumps({{"parent": os.getpid(), "child": child.pid}}), encoding="utf-8")
time.sleep(60)
"#,
            pf = pids_file.display()
        ),
    )
    .unwrap();
    let mut cmd = Command::new("python");
    cmd.arg(&tree_py);
    let err =
        rsi_runtime::upgrade::run_std_cmd_with_timeout(cmd, std::time::Duration::from_secs(1))
            .unwrap_err();
    assert!(err.to_string().contains("timed out"));
    std::thread::sleep(std::time::Duration::from_millis(200));

    let pids: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&pids_file).unwrap()).unwrap();
    let ppid = pids["parent"].as_u64().unwrap();
    let cpid = pids["child"].as_u64().unwrap();

    #[cfg(windows)]
    for pid in [ppid, cpid] {
        let chk = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&chk.stdout);
        assert!(
            !text.contains(&pid.to_string()),
            "expected PID {pid} to be terminated by Job Object / taskkill; tasklist={text}"
        );
    }
}

#[tokio::test]
async fn n2_protected_eval_and_control_plane_paths_and_tamper_rejection() {
    assert!(git_ops::is_protected_eval_path(
        "crates/rsi-evaluation/src/acceptance.rs"
    ));
    assert!(git_ops::is_protected_eval_path(
        "crates/rsi-runtime/src/upgrade.rs"
    ));
    assert!(git_ops::is_protected_eval_path(
        "crates/rsi-runtime/src/git_ops.rs"
    ));
    assert!(git_ops::is_protected_eval_path(
        "crates/rsi-runtime/src/controller.rs"
    ));
    assert!(git_ops::is_protected_eval_path(
        "crates/rsi-cli/src/bin/rsi-supervisor.rs"
    ));
    assert!(git_ops::is_protected_eval_path("Cargo.toml"));
    assert!(git_ops::is_protected_eval_path("Cargo.lock"));
    assert!(git_ops::is_protected_eval_path("crates/rsi-cli/Cargo.toml"));
    assert!(git_ops::is_protected_eval_path("build.rs"));
    assert!(git_ops::is_protected_eval_path(".cargo/config.toml"));
    assert!(git_ops::is_protected_eval_path("tests/smoke.rs"));
    assert!(!git_ops::is_protected_eval_path(
        "crates/rsi-runtime/src/handoff.rs"
    ));
    assert!(!git_ops::is_protected_eval_path("src/main.rs"));

    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let repo = parent.path().join("repo");
    std::fs::create_dir_all(repo.join("crates/rsi-runtime/src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
    std::fs::write(repo.join("crates/rsi-runtime/src/upgrade.rs"), "// v0\n").unwrap();
    let c0 = init_git_repo_with_initial_commit(&repo);

    let kernel = RuntimeKernel::open(parent.path().join("data")).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    kernel
        .upgrade
        .ensure_release_commit_sha("V0.0.0", &c0)
        .unwrap();
    let mut tp = base_task_params("TASK-000", TaskKind::LongRunning, 100);
    tp.allow_self_modification = true;
    tp.allow_proposals = true;
    kernel.create_task(tp).unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W1".into()),
            task_id: "TASK-000".into(),
            title: "t".into(),
            description: "t".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    let mut base_spec = CandidateEvalSpec::for_worktree(&repo);
    base_spec.binary_override = Some(rsi_bin.clone());
    base_spec.test_cmd = Some(pass_test_cmd());
    base_spec.bench_samples = 3;
    kernel
        .upgrade
        .measure_release_baseline("V0.0.0", &base_spec, &kernel.blobs)
        .unwrap();

    // Tampering with control-plane upgrade.rs must be rejected before build/adopt.
    std::fs::write(
        repo.join("crates/rsi-runtime/src/upgrade.rs"),
        "// weakened\n",
    )
    .unwrap();
    let (c1, _) = git_ops::commit_candidate_changes(&repo, &c0, "tamper upgrade").unwrap();
    let p1 = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "t",
            "h",
            "b",
            "c",
            "v",
            "a",
            "r",
        )
        .unwrap();
    let r1 = kernel
        .upgrade
        .register_candidate_release_for_commit(&p1.id, "B1-upgrade-tamper", Some(c1), None)
        .unwrap();
    let err1 = kernel
        .upgrade
        .evaluate_candidate_worktree(&r1.id, "TASK-000", &wi.id, &base_spec, None, &kernel.blobs)
        .unwrap_err();
    assert!(matches!(err1, RsiError::AcceptanceRejected(_)));
    assert!(err1.to_string().contains("upgrade.rs"));
}

#[tokio::test]
async fn r4_01_archived_binary_survives_temp_cleanup_and_hash_chain_is_verified() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let repo = parent.path().join("repo");
    let trace_file = parent.path().join("r4_01_trace.log");
    let c0 = setup_standalone_rust_repo(&repo, &rsi_bin, &trace_file, 10, 10);
    let b0_bin =
        repo.join("target")
            .join("debug")
            .join(if cfg!(windows) { "rsi.exe" } else { "rsi" });

    let kernel = RuntimeKernel::open(&data_dir).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &b0_bin, &owner())
        .unwrap();
    kernel
        .upgrade
        .ensure_release_commit_sha("V0.0.0", &c0)
        .unwrap();
    let mut tp = base_task_params("TASK-000", TaskKind::LongRunning, 100);
    tp.allow_self_modification = true;
    tp.allow_proposals = true;
    kernel.create_task(tp).unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W1".into()),
            task_id: "TASK-000".into(),
            title: "t".into(),
            description: "t".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    // Edit src/main.rs cleanly so candidate compiles to its own distinct binary and gets archived.
    let main_path = repo.join("src").join("main.rs");
    let updated_main = std::fs::read_to_string(&main_path).unwrap().replace(
        r#"const GEN_TAG: &str = "gen0_baseline";"#,
        r#"const GEN_TAG: &str = "gen1_r4_01";"#,
    );
    std::fs::write(&main_path, updated_main).unwrap();
    let (c1, _) = git_ops::commit_candidate_changes(&repo, &c0, "r4_01 source edit").unwrap();

    let mut base_spec = CandidateEvalSpec::for_worktree(&repo);
    base_spec.binary_override = Some(b0_bin);
    base_spec.bench_samples = 3;
    kernel
        .upgrade
        .measure_release_baseline("V0.0.0", &base_spec, &kernel.blobs)
        .unwrap();

    let p1 = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "src/main.rs",
            "h",
            "b",
            "c",
            "v",
            "a",
            "r",
        )
        .unwrap();
    let r1 = kernel
        .upgrade
        .register_candidate_release_for_commit(&p1.id, "B1-r401", Some(c1), None)
        .unwrap();

    let mut cand_spec = CandidateEvalSpec::for_worktree(&repo);
    cand_spec.bench_samples = 3;
    let eval_rep = kernel
        .upgrade
        .evaluate_candidate_worktree(&r1.id, "TASK-000", &wi.id, &cand_spec, None, &kernel.blobs)
        .unwrap();
    assert!(eval_rep.candidate_metrics.build_ok);
    assert!(eval_rep.candidate_metrics.tests_ok);

    let archived_rel = kernel.upgrade.active_release().unwrap();
    let _ = archived_rel;
    let cand_rel = kernel.store.get_runtime_release(&r1.id).unwrap();
    let art_path = PathBuf::from(cand_rel.artifact_ref.as_ref().unwrap());
    assert!(art_path.starts_with(data_dir.join("releases")));
    assert!(art_path.is_file());
    assert_eq!(
        sha256_hex(&std::fs::read(&art_path).unwrap()),
        cand_rel.binary_sha256.clone().unwrap()
    );
    let ver_out = Command::new(&art_path).arg("--version").output().unwrap();
    assert!(ver_out.status.success());
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains("gen1_r4_01"));

    // Corrupting the archived binary on disk must be caught before shadow verification/switch.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&art_path, std::fs::Permissions::from_mode(0o644));
    }
    #[cfg(not(unix))]
    #[allow(clippy::permissions_set_readonly_false)]
    {
        let mut perms = std::fs::metadata(&art_path).unwrap().permissions();
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(&art_path, perms);
    }
    std::fs::write(&art_path, b"corrupted").unwrap();
    let err = kernel
        .upgrade
        .shadow_verify_candidate(&r1.id, ShadowGuard::default())
        .await
        .unwrap_err();
    assert!(matches!(err, RsiError::IntegrityViolation(_)));
}

#[tokio::test]
async fn r4_02_dirty_worktree_drift_and_non_ff_adoption_fail_closed() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let repo = parent.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("f.txt"), "base\n").unwrap();
    let c0 = init_git_repo_with_initial_commit(&repo);

    let kernel = RuntimeKernel::open(parent.path().join("data")).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    kernel
        .upgrade
        .ensure_release_commit_sha("V0.0.0", &c0)
        .unwrap();
    let mut tp = base_task_params("TASK-000", TaskKind::LongRunning, 100);
    tp.allow_self_modification = true;
    tp.allow_proposals = true;
    kernel.create_task(tp).unwrap();
    kernel
        .set_autonomous_policy(
            &AutonomousPolicy {
                allow_auto_adopt: false,
                min_bench_samples: 3,
                allowed_worktree_root: Some(parent.path().display().to_string()),
                ..AutonomousPolicy::default()
            },
            &owner(),
        )
        .unwrap();
    let staging = parent.path().join("staging");
    std::fs::create_dir_all(&staging).unwrap();

    // Seed baseline metrics so planning attempts immediately.
    let mut spec = CandidateEvalSpec::for_worktree(&repo);
    spec.binary_override = Some(rsi_bin);
    spec.test_cmd = Some(pass_test_cmd());
    spec.bench_samples = 3;
    spec.baseline_commit_sha = Some(c0.clone());
    spec.candidate_commit_sha = Some(c0.clone());
    kernel
        .upgrade
        .measure_release_baseline("V0.0.0", &spec, &kernel.blobs)
        .unwrap();

    // 1. Dirty repo_worktree must fail upfront BEFORE creating any candidate worktree!
    std::fs::write(repo.join("untracked_dirty.txt"), "dirty\n").unwrap();
    let ctrl = AutonomousController::new(kernel);
    let mut cfg = AutonomyStepConfig::for_worktree("TASK-000", &repo);
    cfg.worktree_staging_root = Some(staging.clone());
    cfg.bench_samples = Some(3);
    let dirty_err = ctrl.step(&cfg).await.unwrap_err();
    assert!(matches!(dirty_err, RsiError::InvalidStateTransition { .. }));
    assert!(std::fs::read_dir(&staging).unwrap().next().is_none());
    std::fs::remove_file(repo.join("untracked_dirty.txt")).unwrap();

    // 2. Diverged branch commit must fail closed in adopt_candidate_commit (NO merge commit).
    let wt_cand = staging.join("cand_div");
    git_ops::create_candidate_worktree(&repo, &c0, "rsi/diverged", &wt_cand).unwrap();
    std::fs::write(wt_cand.join("f.txt"), "candidate edit\n").unwrap();
    let (cand_sha, _) = git_ops::commit_candidate_changes(&wt_cand, &c0, "cand diverge").unwrap();

    // Advance main repo directly on a different file to create non-FF divergence.
    std::fs::write(repo.join("other.txt"), "main moved\n").unwrap();
    let (main_sha, _) = git_ops::commit_candidate_changes(&repo, &c0, "main moved").unwrap();
    let adopt_err = git_ops::adopt_candidate_commit(&repo, &cand_sha).unwrap_err();
    assert!(matches!(adopt_err, RsiError::InvalidStateTransition { .. }));
    assert_eq!(git_ops::head_commit_sha(&repo).unwrap(), main_sha);
    git_ops::discard_candidate_worktree(&repo, &wt_cand, Some(&staging), Some("rsi/diverged"))
        .unwrap();
}

#[tokio::test]
async fn r4_03_external_sandbox_wraps_all_steps_and_denial_blocks_host_fallback() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let allow_log = parent.path().join("sandbox_allow.log");
    let deny_log = parent.path().join("sandbox_deny.log");
    let host_flag = parent.path().join("host_executed.flag");
    let wrapper_py = parent.path().join("sandbox_wrapper.py");
    std::fs::write(
        &wrapper_py,
        r#"import subprocess, sys
from pathlib import Path

log_file = Path(sys.argv[1])
mode = sys.argv[2]
target = sys.argv[3]
rest = sys.argv[4:]
with log_file.open("a", encoding="utf-8") as f:
    f.write(f"{mode}|{target}|{' '.join(rest)}\n")
if mode == "deny":
    sys.exit(126)
proc = subprocess.run([target, *rest])
sys.exit(proc.returncode)
"#,
    )
    .unwrap();

    // 1. Allow wrapper records EVERY step: DSH, build, test, bench, shadow-verify, verifier.
    let data_allow = parent.path().join("data_allow");
    let repo = parent.path().join("repo");
    let staging = parent.path().join("staging");
    let dsh_state = parent.path().join("dsh_state");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src").join("lib.rs"), "pub fn v() -> u32 { 0 }\n").unwrap();
    let c0 = init_git_repo_with_initial_commit(&repo);

    let bridge_py = parent.path().join("r4_03_bridge.py");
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
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    workdir = Path(get_arg("--workdir"))
    (workdir / "src" / "lib.rs").write_text("pub fn v() -> u32 { 1 }\n", encoding="utf-8")
    res = state_dir / f"{run_key}.result.txt"
    ev = state_dir / f"{run_key}.events.jsonl"
    res.write_text("edited", encoding="utf-8")
    summary = {"run_key": run_key, "session_id": "s1", "finish_reason": "stop", "elapsed_seconds": 0.01, "result_file": str(res), "events_file": str(ev)}
    ev.write_text(json.dumps({"kind": "turn/summary", **summary}) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    sys.exit(0)
sys.exit(1)
"#,
    )
    .unwrap();

    let sandbox_allow_cmd = vec![
        "python".to_string(),
        wrapper_py.display().to_string(),
        allow_log.display().to_string(),
        "allow".to_string(),
    ];

    let mut b1_bin = parent
        .path()
        .join(if cfg!(windows) { "b1_sb.exe" } else { "b1_sb" });
    copy_with_overlay(&rsi_bin, &b1_bin, b"\nR403_B1");
    let build_py = parent.path().join("r4_03_build.py");
    std::fs::write(
        &build_py,
        format!(
            "import os, shutil\nos.makedirs(os.path.dirname(os.environ['LLMRSI_KERNEL_BUILD_OUT']), exist_ok=True)\nshutil.copy2(r'{}', os.environ['LLMRSI_KERNEL_BUILD_OUT'])\n",
            b1_bin.display()
        ),
    )
    .unwrap();
    let _ = &mut b1_bin;

    let reg = ProviderRegistry::with_defaults();
    let mut dsh_cfg = DshConfig::new(&dsh_state, &repo);
    dsh_cfg.bridge_bin = bridge_py.clone();
    dsh_cfg.allowed_worktree_root = Some(staging.clone());
    dsh_cfg.sandbox_command = sandbox_allow_cmd.clone();
    dsh_cfg.require_sandbox = true;
    reg.register(Arc::new(DshProvider::with_config(dsh_cfg)));

    let kernel = RuntimeKernel::open_with_providers(&data_allow, reg).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    let mut tp = base_task_params("TASK-000", TaskKind::LongRunning, 100);
    tp.allowed_providers = vec!["dsh".into()];
    tp.allow_self_modification = true;
    tp.allow_proposals = true;
    kernel.create_task(tp).unwrap();
    kernel
        .register_agent(
            Some("agt_dsh".into()),
            "dsh",
            "dsh",
            vec!["implementer".into()],
        )
        .unwrap();
    kernel
        .set_autonomous_policy(
            &AutonomousPolicy {
                allow_auto_adopt: false,
                max_generations: 1,
                require_measurable_gain: false,
                min_bench_samples: 3,
                isolation_mode: IsolationMode::ExternalSandbox,
                sandbox_command: sandbox_allow_cmd,
                allowed_worktree_root: Some(parent.path().display().to_string()),
                ..AutonomousPolicy::default()
            },
            &owner(),
        )
        .unwrap();

    let ctrl = AutonomousController::new(kernel.clone());
    let mut cfg = AutonomyStepConfig::for_worktree("TASK-000", &repo);
    cfg.worktree_staging_root = Some(staging.clone());
    cfg.bench_samples = Some(3);
    cfg.candidate_build_cmd = Some((
        PathBuf::from("python"),
        vec![build_py.display().to_string()],
    ));
    cfg.candidate_test_cmd = Some(pass_test_cmd());
    cfg.baseline_test_cmd = Some(pass_test_cmd());
    cfg.verifier_cmd = Some(pass_test_cmd());

    let rep = ctrl.run_until_handoff_or_stop(&cfg, 12).await.unwrap();
    assert_eq!(rep.action_taken, "shadow_verified_awaiting_owner");
    let log_txt = std::fs::read_to_string(&allow_log).unwrap();
    assert!(
        log_txt.contains("r4_03_bridge.py"),
        "DSH must run through sandbox:\n{log_txt}"
    );
    assert!(
        log_txt.contains("r4_03_build.py"),
        "Build must run through sandbox:\n{log_txt}"
    );
    assert!(
        log_txt.contains("--shadow-mode --json recover"),
        "Shadow must run through sandbox:\n{log_txt}"
    );
    assert!(
        log_txt.contains("handoff checkpoint"),
        "Bench steps must run through sandbox:\n{log_txt}"
    );
    assert!(
        log_txt.contains("test result: ok") || log_txt.contains("test_a"),
        "Verifier/tests must run through sandbox:\n{log_txt}"
    );

    // 2. Deny wrapper blocks execution with ZERO host fallback!
    let marker_cmd = parent.path().join("should_not_run.py");
    std::fs::write(
        &marker_cmd,
        format!(
            "from pathlib import Path\nPath(r'{}').write_text('RAN')\n",
            host_flag.display()
        ),
    )
    .unwrap();
    let sandbox_deny_cmd = vec![
        "python".to_string(),
        wrapper_py.display().to_string(),
        deny_log.display().to_string(),
        "deny".to_string(),
    ];
    let data_deny = parent.path().join("data_deny");
    let k_deny = RuntimeKernel::open(&data_deny).unwrap();
    k_deny
        .set_autonomous_policy(
            &AutonomousPolicy {
                isolation_mode: IsolationMode::ExternalSandbox,
                sandbox_command: sandbox_deny_cmd.clone(),
                min_bench_samples: 3,
                ..AutonomousPolicy::default()
            },
            &owner(),
        )
        .unwrap();
    let c_deny = AutonomousController::new(k_deny.clone());
    let mut deny_cfg = AutonomyStepConfig::for_worktree("TASK-000", &repo);
    deny_cfg.verifier_cmd = Some((
        PathBuf::from("python"),
        vec![marker_cmd.display().to_string()],
    ));
    let (v_ok, _, _) = c_deny.run_kernel_check(&repo, &deny_cfg).unwrap();
    assert!(!v_ok);
    assert!(
        !host_flag.exists(),
        "denied sandbox must never fall back to host execution"
    );
    assert!(std::fs::read_to_string(&deny_log)
        .unwrap()
        .contains("deny|"));

    // Empty sandbox_command with require_sandbox=true must fail closed without spawning.
    let err_empty = rsi_runtime::upgrade::build_sandboxed_std_command(
        Path::new("python"),
        &[marker_cmd.display().to_string()],
        &[],
        true,
    )
    .unwrap_err();
    assert!(matches!(err_empty, RsiError::PermissionDenied(_)));
    assert!(!host_flag.exists());
    let _ = c0;
}

#[tokio::test]
async fn r4_04_unresolved_operation_quarantines_candidate_without_discarding_worktree() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let repo = parent.path().join("repo");
    let staging = parent.path().join("staging");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(repo.join("main.txt"), "base\n").unwrap();
    let c0 = init_git_repo_with_initial_commit(&repo);

    let sim = Arc::new(TestDoubleProvider::new("test-double"));
    let reg = ProviderRegistry::with_defaults();
    reg.register(sim.clone());
    let kernel = RuntimeKernel::open_with_providers(parent.path().join("data"), reg).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    kernel
        .upgrade
        .ensure_release_commit_sha("V0.0.0", &c0)
        .unwrap();

    let mut tp = base_task_params("TASK-000", TaskKind::LongRunning, 100);
    tp.allow_self_modification = true;
    tp.allow_proposals = true;
    kernel.create_task(tp).unwrap();
    kernel
        .register_agent(
            Some("agt_sim".into()),
            "sim",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();
    kernel
        .set_autonomous_policy(
            &AutonomousPolicy {
                allow_auto_adopt: false,
                max_generations: 2,
                max_rework_per_root: 0,
                min_bench_samples: 3,
                allowed_worktree_root: Some(parent.path().display().to_string()),
                ..AutonomousPolicy::default()
            },
            &owner(),
        )
        .unwrap();

    // Seed baseline metrics and let controller plan Gen 1 candidate worktree.
    let mut spec = CandidateEvalSpec::for_worktree(&repo);
    spec.binary_override = Some(rsi_bin);
    spec.test_cmd = Some(pass_test_cmd());
    spec.bench_samples = 3;
    spec.baseline_commit_sha = Some(c0.clone());
    spec.candidate_commit_sha = Some(c0.clone());
    kernel
        .upgrade
        .measure_release_baseline("V0.0.0", &spec, &kernel.blobs)
        .unwrap();

    let ctrl = AutonomousController::new(kernel.clone());
    let mut cfg = AutonomyStepConfig::for_worktree("TASK-000", &repo);
    cfg.worktree_staging_root = Some(staging.clone());
    cfg.bench_samples = Some(3);
    cfg.verifier_cmd = Some(pass_test_cmd());

    // Simulate candidate work item in Blocked with an Unknown operation and partial worktree file,
    // plus an independent one-shot side task that should still complete cleanly!
    let wt_cand = staging.join("attempt-1-gen-1");
    git_ops::create_candidate_worktree(&repo, &c0, "rsi/gen-1-attempt-1", &wt_cand).unwrap();
    std::fs::write(
        wt_cand.join("in_flight_edit.rs"),
        "// remote side may still be running\n",
    )
    .unwrap();

    let prop = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "crates/rsi-runtime/src/handoff.rs",
            "h",
            "b",
            "c",
            "v",
            "a",
            "r",
        )
        .unwrap();
    let cand_wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("GEN-1-A1-IMPL".into()),
            task_id: "TASK-000".into(),
            title: "Cand".into(),
            description: "Cand".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_sim".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    let mut blocked_wi = kernel
        .bind_work_item_workspace_dir(&cand_wi.id, wt_cand.display().to_string())
        .unwrap();
    let ev = blocked_wi.version;
    blocked_wi.version += 1;
    blocked_wi.status = WorkItemStatus::Blocked;
    blocked_wi.blocked_reason = Some("unknown remote receipt".into());
    kernel
        .store
        .conditional_update_work_item(&blocked_wi, ev, None, "BlockedUnknown")
        .unwrap();

    let task0 = kernel.store.get_task("TASK-000").unwrap();
    let mut op = rsi_core::Operation {
        id: rsi_core::id::new_operation_id(),
        task_id: "TASK-000".into(),
        goal_rev_id: task0.current_goal_rev_id,
        work_item_id: Some(cand_wi.id.clone()),
        run_id: Some("run_unknown_1".into()),
        kind: "work_submit".into(),
        target: cand_wi.id.clone(),
        authorization_id: "auth_1".into(),
        idempotency_key: format!("work_submit:{}", cand_wi.id),
        input_digest: "dig".into(),
        authorization_scope: "test".into(),
        one_shot_strict: true,
        state: OperationState::Unknown,
        dispatch_attempts: 1,
        provider_id: "test-double".into(),
        remote_op_id: Some("rem_1".into()),
        receipt_ref: None,
        impact_scope: None,
        error_note: Some("crash mid-dispatch".into()),
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    kernel.store.insert_operation(&op).unwrap();
    let _ = &mut op;

    let mut st = ctrl.load_or_init_state("TASK-000").unwrap();
    st.attempt_count = 1;
    st.current_proposal_id = Some(prop.id.clone());
    st.current_work_item_id = Some(cand_wi.id.clone());
    st.current_candidate_worktree = Some(wt_cand.display().to_string());
    st.current_candidate_branch = Some("rsi/gen-1-attempt-1".into());
    kernel
        .store
        .set_meta(
            "controller_state:TASK-000",
            &serde_json::to_string(&st).unwrap(),
        )
        .unwrap();

    // Add independent side task with its own TaskAutonomousConfig verifier (G-01).
    let p_side = base_task_params("TASK-SIDE", TaskKind::OneShot, 50);
    kernel.create_task(p_side).unwrap();
    let (side_vfy_prog, side_vfy_args) = pass_test_cmd();
    kernel
        .set_task_autonomous_config(
            &rsi_core::TaskAutonomousConfig {
                task_id: "TASK-SIDE".into(),
                domain_pack_id: "default".into(),
                allow_auto_adopt_target: false,
                allow_kernel_upgrade: false,
                require_measurable_gain: true,
                max_generations: 0,
                max_consecutive_no_gain: 3,
                max_rework_per_root: 0,
                verifier_program: Some(side_vfy_prog.display().to_string()),
                verifier_args: side_vfy_args,
                eval_suite_ref: None,
                updated_at: Utc::now(),
            },
            &owner(),
        )
        .unwrap();
    let wi_side = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("SIDE-1".into()),
            task_id: "TASK-SIDE".into(),
            title: "Side".into(),
            description: "Side".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_sim".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    let wi_side = kernel
        .bind_work_item_workspace_dir(&wi_side.id, repo.display().to_string())
        .unwrap();
    sim.set_work_behavior(
        &wi_side.id,
        WorkDoubleBehavior::Normal {
            delay_ms: 1,
            criterion_id: Some("C1".into()),
            artifact_name: "side.txt".into(),
            artifact_version: "1.0.0".into(),
            tested_version: "1.0.0".into(),
            claimed_delivery_target: None,
            tokens: 5,
            cost_usd_micros: 5,
        },
    );

    let rep = ctrl.run_until_handoff_or_stop(&cfg, 8).await.unwrap();
    assert_eq!(rep.action_taken, "quarantined_unresolved_candidate");
    assert_eq!(
        kernel.store.get_task("TASK-SIDE").unwrap().status,
        TaskStatus::Completed
    );
    assert!(
        wt_cand.is_dir(),
        "quarantined worktree must NOT be discarded"
    );
    assert!(wt_cand.join("in_flight_edit.rs").is_file());
    assert_eq!(rep.state.current_work_item_id, Some(cand_wi.id));
    assert_ne!(
        kernel.store.get_change_proposal(&prop.id).unwrap().status,
        rsi_core::ProposalStatus::Rejected
    );
    assert_eq!(
        kernel
            .store
            .list_work_items_for_task("TASK-000")
            .unwrap()
            .len(),
        1,
        "no new attempt should be planned while unresolved candidate is quarantined"
    );

    // Hardened discard_candidate_worktree refuses paths outside staging_root and unregistered dirs.
    let outside_dir = parent.path().join("outside_precious");
    std::fs::create_dir_all(&outside_dir).unwrap();
    assert!(
        git_ops::discard_candidate_worktree(&repo, &outside_dir, Some(&staging), None).is_err()
    );
    assert!(outside_dir.is_dir());

    let unreg_inside = staging.join("unregistered_dir");
    std::fs::create_dir_all(&unreg_inside).unwrap();
    assert!(
        git_ops::discard_candidate_worktree(&repo, &unreg_inside, Some(&staging), None).is_err()
    );
    assert!(unreg_inside.is_dir());
}

#[tokio::test]
async fn r4_05_auto_rework_invalidates_stale_commit_sha_and_evaluates_new_commit() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let repo = parent.path().join("repo");
    let staging = parent.path().join("staging");
    let dsh_state = parent.path().join("dsh_state");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src").join("state.txt"), "v0\n").unwrap();
    let c0 = init_git_repo_with_initial_commit(&repo);

    // Bridge writes bad edit on first turn (fails verifier), good edit on rework turn!
    let turn_counter = parent.path().join("turn_count.txt");
    let bridge_py = parent.path().join("r4_05_bridge.py");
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
    tc_path = Path(r"{tc}")
    count = int(tc_path.read_text()) if tc_path.exists() else 0
    count += 1
    tc_path.write_text(str(count))
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    workdir = Path(get_arg("--workdir"))
    if count == 1:
        (workdir / "src" / "state.txt").write_text("commit_A_bad\n", encoding="utf-8")
    else:
        (workdir / "src" / "state.txt").write_text("commit_B_good\n", encoding="utf-8")
    res = state_dir / f"{{run_key}}.result.txt"
    ev = state_dir / f"{{run_key}}.events.jsonl"
    res.write_text(f"turn {{count}}", encoding="utf-8")
    summary = {{"run_key": run_key, "session_id": f"s{{count}}", "finish_reason": "stop", "elapsed_seconds": 0.01, "result_file": str(res), "events_file": str(ev)}}
    ev.write_text(json.dumps({{"kind": "turn/summary", **summary}}) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    sys.exit(0)
sys.exit(1)
"#,
            tc = turn_counter.display()
        ),
    )
    .unwrap();

    // Verifier fails ONLY on commit_A_bad (baseline v0 and rework commit_B_good both pass state_check!).
    let vfy_py = parent.path().join("r4_05_vfy.py");
    std::fs::write(
        &vfy_py,
        "import sys\nfrom pathlib import Path\ntxt = (Path.cwd() / 'src' / 'state.txt').read_text().strip()\nok = ('commit_B_good' in txt) or (txt == 'v0')\nprint('test state_check ... ok' if ok else 'test state_check ... FAILED')\nprint('test result: ok. 1 passed; 0 failed;' if ok else 'test result: FAILED. 0 passed; 1 failed;')\nsys.exit(0 if ok else 1)\n",
    )
    .unwrap();

    let checked_commit_file = parent.path().join("r4_05_checked_state.txt");
    let build_py = parent.path().join("r4_05_build.py");
    let mut b1_bin = parent.path().join(if cfg!(windows) {
        "b1_r405.exe"
    } else {
        "b1_r405"
    });
    copy_with_overlay(&rsi_bin, &b1_bin, b"\nR405_B1");
    std::fs::write(
        &build_py,
        format!(
            "import os, shutil\nfrom pathlib import Path\nPath(r'{chk}').write_text((Path.cwd() / 'src' / 'state.txt').read_text())\nos.makedirs(os.path.dirname(os.environ['LLMRSI_KERNEL_BUILD_OUT']), exist_ok=True)\nshutil.copy2(r'{bin}', os.environ['LLMRSI_KERNEL_BUILD_OUT'])\n",
            chk = checked_commit_file.display(),
            bin = b1_bin.display()
        ),
    )
    .unwrap();
    let _ = &mut b1_bin;

    let reg = ProviderRegistry::with_defaults();
    let mut dsh_cfg = DshConfig::new(&dsh_state, &repo);
    dsh_cfg.bridge_bin = bridge_py;
    dsh_cfg.allowed_worktree_root = Some(staging.clone());
    reg.register(Arc::new(DshProvider::with_config(dsh_cfg)));

    let kernel = RuntimeKernel::open_with_providers(parent.path().join("data"), reg).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    kernel
        .upgrade
        .ensure_release_commit_sha("V0.0.0", &c0)
        .unwrap();
    let mut tp = base_task_params("TASK-000", TaskKind::LongRunning, 100);
    tp.allowed_providers = vec!["dsh".into()];
    tp.allow_self_modification = true;
    tp.allow_proposals = true;
    kernel.create_task(tp).unwrap();
    kernel
        .register_agent(
            Some("agt_dsh".into()),
            "dsh",
            "dsh",
            vec!["implementer".into()],
        )
        .unwrap();
    kernel
        .set_autonomous_policy(
            &AutonomousPolicy {
                allow_auto_adopt: false,
                max_generations: 1,
                max_rework_per_root: 1,
                require_measurable_gain: false,
                min_bench_samples: 3,
                allowed_worktree_root: Some(parent.path().display().to_string()),
                ..AutonomousPolicy::default()
            },
            &owner(),
        )
        .unwrap();

    let ctrl = AutonomousController::new(kernel.clone());
    let mut cfg = AutonomyStepConfig::for_worktree("TASK-000", &repo);
    cfg.worktree_staging_root = Some(staging);
    cfg.bench_samples = Some(3);
    cfg.candidate_build_cmd = Some((
        PathBuf::from("python"),
        vec![build_py.display().to_string()],
    ));
    cfg.candidate_test_cmd = Some((PathBuf::from("python"), vec![vfy_py.display().to_string()]));
    cfg.baseline_test_cmd = Some((PathBuf::from("python"), vec![vfy_py.display().to_string()]));
    cfg.verifier_cmd = Some((PathBuf::from("python"), vec![vfy_py.display().to_string()]));

    let rep = ctrl.run_until_handoff_or_stop(&cfg, 12).await.unwrap();
    assert_eq!(rep.action_taken, "shadow_verified_awaiting_owner");
    assert_eq!(
        std::fs::read_to_string(&checked_commit_file)
            .unwrap()
            .trim(),
        "commit_B_good"
    );
    let cand_sha = rep.state.current_candidate_commit_sha.unwrap();
    assert_eq!(rep.state.rejected_candidate_commit_shas.len(), 1);
    assert_ne!(cand_sha, rep.state.rejected_candidate_commit_shas[0]);
}

#[test]
fn r4_06_post_confirm_first_real_work_crash_rolls_back_and_blocks_step_self_confirm() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let sup_bin = find_compiled_bin("rsi-supervisor", "rsi-cli", "rsi-supervisor");

    let parent = TempDir::new().unwrap();
    let data_dir = parent.path().join("data");
    let token_file = parent.path().join("owner.token");
    let worktree = parent.path().join("worktree");
    let staging_dir = parent.path().join("staging");
    let dsh_state = parent.path().join("dsh-state");
    let trace_file = parent.path().join("r4_06_trace.log");
    std::fs::create_dir_all(&staging_dir).unwrap();
    std::fs::create_dir_all(&dsh_state).unwrap();

    let c0_sha = setup_standalone_rust_repo(&worktree, &rsi_bin, &trace_file, 50, 50);
    let b0_bin = worktree
        .join("target")
        .join("debug")
        .join(if cfg!(windows) { "rsi.exe" } else { "rsi" });

    // Patch bridge builds a B1 that PASSES recover + confirm-handoff --stage startup,
    // then CRASHES on its first real `autonomy run`!
    let crash_bridge = parent.path().join("r4_06_bridge.py");
    let tc_file = parent.path().join("r4_06_turns.txt");
    std::fs::write(
        &crash_bridge,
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
    n = int(tc.read_text()) if tc.exists() else 0
    n += 1
    tc.write_text(str(n))
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    workdir = Path(get_arg("--workdir"))
    if n == 1:
        main_rs = workdir / "src" / "main.rs"
        src = main_rs.read_text(encoding="utf-8")
        src = src.replace('const GEN_TAG: &str = "gen0_baseline";', 'const GEN_TAG: &str = "gen1_crash_first_work";')
        src = src.replace("const CRASH_FIRST_REAL_WORK: bool = false;", "const CRASH_FIRST_REAL_WORK: bool = true;")
        main_rs.write_text(src, encoding="utf-8")
    res = state_dir / f"{{run_key}}.result.txt"
    ev = state_dir / f"{{run_key}}.events.jsonl"
    res.write_text(f"turn {{n}}", encoding="utf-8")
    summary = {{"run_key": run_key, "session_id": f"s{{n}}", "finish_reason": "stop", "elapsed_seconds": 0.02, "result_file": str(res), "events_file": str(ev)}}
    ev.write_text(json.dumps({{"kind": "turn/summary", **summary}}) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    sys.exit(0)
sys.exit(1)
"#,
            tc = tc_file.display()
        ),
    )
    .unwrap();

    assert!(Command::new(&b0_bin)
        .args(["--data-dir"])
        .arg(&data_dir)
        .args(["init", "--owner-token-out"])
        .arg(&token_file)
        .args(["--baseline-binary"])
        .arg(&b0_bin)
        .status()
        .unwrap()
        .success());
    assert!(Command::new(&b0_bin)
        .args(["--data-dir"])
        .arg(&data_dir)
        .args(["--principal-kind", "owner", "--owner-token-file"])
        .arg(&token_file)
        .args([
            "task",
            "create",
            "--id",
            "TASK-000",
            "--title",
            "R4-06 Post-Confirm Crash Rollback",
            "--objective",
            "Test rollback on crash during first real work after startup confirm",
            "--kind",
            "long-running",
            "--allowed-provider",
            "dsh",
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(&b0_bin)
        .args(["--data-dir"])
        .arg(&data_dir)
        .args(["--principal-kind", "owner", "--owner-token-file"])
        .arg(&token_file)
        .args([
            "provider",
            "register-agent",
            "--id",
            "agt_dsh",
            "--name",
            "dsh",
            "--provider-id",
            "dsh",
            "--role",
            "implementer",
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(&b0_bin)
        .args(["--data-dir"])
        .arg(&data_dir)
        .args(["--principal-kind", "owner", "--owner-token-file"])
        .arg(&token_file)
        .args([
            "autonomy",
            "configure",
            "--allow-auto-adopt",
            "--unsafe-allow-unsandboxed-auto-adopt",
            "--max-generations",
            "2",
            "--max-consecutive-no-gain",
            "2",
            "--min-bench-samples",
            "3",
            "--allowed-worktree-root",
        ])
        .arg(parent.path())
        .status()
        .unwrap()
        .success());

    let out = Command::new(&sup_bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--autonomy-loop")
        .arg("--")
        .arg("--dsh-workdir")
        .arg(&worktree)
        .arg("--dsh-state-dir")
        .arg(&dsh_state)
        .arg("--dsh-bridge-bin")
        .arg(&crash_bridge)
        .arg("--dsh-allowed-worktree-root")
        .arg(&staging_dir)
        .args(["autonomy", "run", "--task-id", "TASK-000", "--worktree"])
        .arg(&worktree)
        .arg("--worktree-staging-root")
        .arg(&staging_dir)
        .args(["--bench-samples", "3"])
        .output()
        .unwrap();

    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "supervisor loop failed after rollback:\nstderr={stderr_str}\nstdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        stderr_str.contains("AUTO_ROLLED_BACK"),
        "expected AUTO_ROLLED_BACK in supervisor stderr:\n{stderr_str}"
    );
    let trace_txt = std::fs::read_to_string(&trace_file).unwrap();
    assert!(trace_txt.contains("crash_first_real_work"));

    let store = SqliteStore::open(&data_dir).unwrap();
    let releases = store.list_runtime_releases().unwrap();
    let v0 = releases.iter().find(|r| r.id == "V0.0.0").unwrap();
    assert_eq!(v0.state, ReleaseState::Active);
    assert!(releases.iter().any(|r| r.state == ReleaseState::RolledBack));
    assert_eq!(git_ops::head_commit_sha(&worktree).unwrap(), c0_sha);

    let st_raw = store
        .get_meta("controller_state:TASK-000")
        .unwrap()
        .unwrap();
    let st: rsi_core::ControllerState = serde_json::from_str(&st_raw).unwrap();
    assert_eq!(st.generation, 0);
    assert!(st.pending_handoff.is_none());

    // Also verify step() refuses to self-confirm a PendingStartup handoff without supervisor!
    let k_guard = RuntimeKernel::open(&data_dir).unwrap();
    let mut b1_rel = k_guard.upgrade.active_release().unwrap();
    let mut st_guard = st;
    st_guard.pending_handoff = Some(PendingHandoff {
        handoff_id: "hnd_block_self".into(),
        from_release_id: "prev".into(),
        from_commit_sha: None,
        to_release_id: b1_rel.id.clone(),
        to_binary_sha256: b1_rel.binary_sha256.clone(),
        to_commit_sha: None,
        to_branch: None,
        target_generation: 1,
        from_generation: 0,
        stage: HandoffStage::PendingStartup,
        confirm_token: "secret_tok".into(),
        first_work_evidence_id: None,
        first_work_verified: false,
        proposal_id: None,
        created_at: Utc::now(),
    });
    let _ = &mut b1_rel;
    k_guard
        .store
        .set_meta(
            "controller_state:TASK-000",
            &serde_json::to_string(&st_guard).unwrap(),
        )
        .unwrap();
    let ctrl_guard = AutonomousController::new(k_guard);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let step_cfg = AutonomyStepConfig::for_worktree("TASK-000", &worktree);
    let self_conf_err = rt.block_on(ctrl_guard.step(&step_cfg)).unwrap_err();
    assert!(matches!(
        self_conf_err,
        RsiError::InvalidStateTransition { .. }
    ));
}

#[tokio::test]
async fn r4_07_r4_08_r4_09_verifier_route_and_interleaved_bench_gates() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let parent = TempDir::new().unwrap();
    let wt = parent.path().join("repo");
    std::fs::create_dir_all(&wt).unwrap();
    std::fs::write(wt.join("f.txt"), "base\n").unwrap();
    let c0 = init_git_repo_with_initial_commit(&wt);

    let sim = Arc::new(TestDoubleProvider::new("test-double"));
    let reg = ProviderRegistry::with_defaults();
    reg.register(sim.clone());
    let kernel = RuntimeKernel::open_with_providers(parent.path().join("data"), reg).unwrap();
    kernel
        .upgrade
        .register_release_binary("V0.0.0", &rsi_bin, &owner())
        .unwrap();
    kernel
        .upgrade
        .ensure_release_commit_sha("V0.0.0", &c0)
        .unwrap();
    kernel
        .register_agent(
            Some("agt_sim".into()),
            "sim",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();

    // R4-07: Single quantitative criterion must NOT accept generic exit code 0!
    let mut tp_quant = base_task_params("TASK-QUANT", TaskKind::OneShot, 100);
    tp_quant.acceptance_criteria = vec![AcceptanceCriterion {
        id: "C_P99".into(),
        description: "P99 latency under 25ms".into(),
        min_evidence_origin: EvidenceOrigin::Observed,
        requires_verified: true,
        requires_independent_review: true,
        verification_kind: Default::default(),
    }];
    kernel.create_task(tp_quant).unwrap();
    let wi_quant = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("WQ".into()),
            task_id: "TASK-QUANT".into(),
            title: "Quant".into(),
            description: "Quant".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_sim".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    let wi_quant = kernel
        .bind_work_item_workspace_dir(&wi_quant.id, wt.display().to_string())
        .unwrap();
    sim.set_work_behavior(
        &wi_quant.id,
        WorkDoubleBehavior::Normal {
            delay_ms: 1,
            criterion_id: None,
            artifact_name: "rep.txt".into(),
            artifact_version: "1.0.0".into(),
            tested_version: "1.0.0".into(),
            claimed_delivery_target: None,
            tokens: 5,
            cost_usd_micros: 5,
        },
    );

    // R4-07b: Contradictory RSI_CRITERION_RESULT or failing verifier exit code must fail closed!
    let mut tp_conf = base_task_params("TASK-CONF", TaskKind::OneShot, 90);
    kernel.create_task(tp_conf.clone()).unwrap();
    let _ = &mut tp_conf;
    let wi_conf = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("WC".into()),
            task_id: "TASK-CONF".into(),
            title: "Conf".into(),
            description: "Conf".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_sim".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();
    let wi_conf = kernel
        .bind_work_item_workspace_dir(&wi_conf.id, wt.display().to_string())
        .unwrap();
    sim.set_work_behavior(
        &wi_conf.id,
        WorkDoubleBehavior::Normal {
            delay_ms: 1,
            criterion_id: None,
            artifact_name: "c.txt".into(),
            artifact_version: "1.0.0".into(),
            tested_version: "1.0.0".into(),
            claimed_delivery_target: None,
            tokens: 5,
            cost_usd_micros: 5,
        },
    );

    let tricky_vfy = parent.path().join("r4_07_vfy.py");
    std::fs::write(
        &tricky_vfy,
        "import sys\nprint('RSI_CRITERION_RESULT={\"criterion_id\":\"C1\",\"outcome\":\"Passed\",\"summary\":\"first\"}')\nprint('RSI_CRITERION_RESULT={\"criterion_id\":\"C1\",\"outcome\":\"Failed\",\"summary\":\"second\"}')\nsys.exit(0)\n",
    )
    .unwrap();

    let mut pol = AutonomousPolicy {
        allow_auto_adopt: false,
        max_generations: 0,
        max_rework_per_root: 0,
        min_bench_samples: 6,
        protect_eval_paths: true,
        ..AutonomousPolicy::default()
    };
    kernel.set_autonomous_policy(&pol, &owner()).unwrap();
    kernel
        .set_task_autonomous_config(
            &rsi_core::TaskAutonomousConfig {
                task_id: "TASK-CONF".into(),
                domain_pack_id: "default".into(),
                allow_auto_adopt_target: false,
                allow_kernel_upgrade: false,
                require_measurable_gain: true,
                max_generations: 0,
                max_consecutive_no_gain: 3,
                max_rework_per_root: 0,
                verifier_program: Some("python".into()),
                verifier_args: vec![tricky_vfy.display().to_string()],
                eval_suite_ref: None,
                updated_at: Utc::now(),
            },
            &owner(),
        )
        .unwrap();
    let ctrl = AutonomousController::new(kernel.clone());
    let mut cfg = AutonomyStepConfig::for_worktree("TASK-QUANT", &wt);
    cfg.verifier_cmd = Some((
        PathBuf::from("python"),
        vec![tricky_vfy.display().to_string()],
    ));
    let _ = ctrl.step(&cfg).await.unwrap();
    assert_eq!(
        kernel.store.get_work_item(&wi_quant.id).unwrap().status,
        WorkItemStatus::Rejected
    );
    assert_eq!(
        kernel.store.get_work_item(&wi_conf.id).unwrap().status,
        WorkItemStatus::Rejected
    );

    // R4-08 & R4-09 checks
    pol.max_generations = 1;
    kernel.set_autonomous_policy(&pol, &owner()).unwrap();
    let mut tp0 = base_task_params("TASK-000", TaskKind::LongRunning, 100);
    tp0.allow_self_modification = true;
    tp0.allow_proposals = true;
    kernel.create_task(tp0).unwrap();
    let mut step0_cfg = AutonomyStepConfig::for_worktree("TASK-000", &wt);
    let staging = parent.path().join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    step0_cfg.worktree_staging_root = Some(staging);
    // bench_samples below policy.min_bench_samples (6) must error!
    step0_cfg.bench_samples = Some(4);
    let floor_err = ctrl.step(&step0_cfg).await.unwrap_err();
    assert!(matches!(floor_err, RsiError::InvalidInput(_)));

    // High tests_wall_ms must NOT select upgrade.rs; Unverified planner knowledge stays Unverified!
    step0_cfg.bench_samples = Some(6);
    let mut st0 = ctrl.load_or_init_state("TASK-000").unwrap();
    st0.active_commit_sha = Some(c0.clone());
    let mut step_bd = BTreeMap::new();
    step_bd.insert("handoff_build".to_string(), 140.0);
    let bad_or_noisy_base = rsi_evaluation::ReleaseBenchmarkMetrics {
        build_ok: true,
        build_wall_ms: 10,
        tests_ok: true,
        tests_passed: 2,
        tests_failed: 0,
        tests_counted_exact: true,
        tests_wall_ms: 99_999,
        handoff_recovery_wall_ms: 140,
        handoff_assertions_ok: true,
        primary_metric_name: "handoff_recovery_median_ms".into(),
        primary_metric_value: 140.0,
        lower_is_better: true,
        benchmark_signature: "sig".into(),
        binary_path: rsi_bin.display().to_string(),
        binary_sha256: kernel
            .upgrade
            .active_release()
            .unwrap()
            .binary_sha256
            .unwrap(),
        passed_test_names: vec!["t1".into(), "t2".into()],
        failed_test_names: vec![],
        bench_samples_ms: vec![140; 6],
        bench_median_ms: 140.0,
        bench_iqr_ms: 2.0,
        bench_step_breakdown_ms: step_bd,
        handoff_payload_bytes: 512,
        commit_sha: Some(c0),
        stats_method: "warmup1+median_iqr_mwu_n6".into(),
    };
    kernel
        .store
        .set_meta(
            "baseline_metrics:V0.0.0:cargo-workspace-and-handoff-bench",
            &serde_json::json!({ "metrics": bad_or_noisy_base }).to_string(),
        )
        .unwrap();
    let chosen = ctrl
        .select_improvement_route(&step0_cfg, &pol, &st0)
        .unwrap()
        .unwrap();
    assert_eq!(chosen.0, "crates/rsi-runtime/src/handoff.rs");

    // Step once to invoke plan_next_generation and verify planner diagnosis is Unverified WorkingMemory.
    let _ = ctrl.step(&step0_cfg).await.unwrap();
    let planner_entries: Vec<_> = kernel
        .knowledge
        .search_for_task("TASK-000", None, None)
        .unwrap()
        .into_iter()
        .filter(|e| e.source_agent_id == "autonomous-planner")
        .collect();
    assert!(!planner_entries.is_empty());
    assert!(planner_entries
        .iter()
        .all(|e| e.category == KnowledgeCategory::WorkingMemory
            && e.verification == VerificationStatus::Unverified));

    // Interleaved ABBA check: evaluating a candidate release against archived active binary records interleaved_abba_*!
    let mut b1_copy = parent
        .path()
        .join(if cfg!(windows) { "b1_ab.exe" } else { "b1_ab" });
    copy_with_overlay(&rsi_bin, &b1_copy, b"\nABBA_B1");
    let _ = &mut b1_copy;
    let wi_ab = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("AB1".into()),
            task_id: "TASK-000".into(),
            title: "AB".into(),
            description: "AB".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    let p_ab = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "src/main.rs",
            "h",
            "b",
            "c",
            "v",
            "a",
            "r",
        )
        .unwrap();
    let r_ab = kernel
        .upgrade
        .register_candidate_release(&p_ab.id, "B1-ab", Some(b1_copy.display().to_string()), None)
        .unwrap();
    let mut ab_spec = CandidateEvalSpec::for_worktree(&wt);
    ab_spec.binary_override = Some(b1_copy);
    ab_spec.test_cmd = Some(pass_test_cmd());
    ab_spec.bench_samples = 6;
    let ab_rep = kernel
        .upgrade
        .evaluate_candidate_worktree(
            &r_ab.id,
            "TASK-000",
            &wi_ab.id,
            &ab_spec,
            None,
            &kernel.blobs,
        )
        .unwrap();
    assert!(ab_rep
        .candidate_metrics
        .stats_method
        .starts_with("interleaved_abba_"));
    assert_eq!(
        ab_rep.baseline_metrics.stats_method,
        ab_rep.candidate_metrics.stats_method
    );
}
