use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

fn run_cmd(bin: &str, data_dir: &Path, args: &[&str]) -> Output {
    Command::new(bin)
        .arg("--data-dir")
        .arg(data_dir)
        .args(args)
        .output()
        .expect("execute rsi binary")
}

#[test]
fn global_recovery_excludes_live_task_kernels_but_catalog_queries_do_not() {
    use rsi_storage::DataDirLock;
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("data");
    let bin = env!("CARGO_BIN_EXE_rsi");
    let first = DataDirLock::acquire_for_task(&root, "A").unwrap();
    let second = DataDirLock::acquire_for_task(&root, "B").unwrap();
    assert!(DataDirLock::acquire_for_task(&root, "A").is_err());
    for args in [
        ["task", "list"],
        ["pack", "list"],
        ["run", "list"],
        ["ledger", "list"],
    ] {
        let result = run_cmd(bin, &root, &args);
        assert!(
            result.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let blocked = run_cmd(bin, &root, &["recover"]);
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("cannot overlap"));
    drop(first);
    assert!(DataDirLock::acquire(&root).is_err());
    drop(second);
    let exclusive = DataDirLock::acquire(&root).unwrap();
    assert!(DataDirLock::acquire_for_task(&root, "C").is_err());
    drop(exclusive);
    assert!(run_cmd(bin, &root, &["recover"]).status.success());
}

#[test]
fn adjudication_locks_only_the_selected_task_without_global_recovery() {
    use rsi_core::{Operation, OperationState};
    use rsi_storage::{DataDirLock, SqliteStore};
    let temp = TempDir::new().unwrap();
    let data = temp.path().join("data");
    let owner = temp.path().join("owner.token");
    let bin = env!("CARGO_BIN_EXE_rsi");
    assert!(run_cmd(
        bin,
        &data,
        &["init", "--owner-token-out", owner.to_str().unwrap()]
    )
    .status
    .success());
    let db = SqliteStore::open(&data).unwrap();
    let now = chrono::Utc::now();
    for (id, state) in [
        ("a", OperationState::Unknown),
        ("b", OperationState::Dispatching),
    ] {
        db.insert_operation(&Operation {
            id: id.into(),
            task_id: id.into(),
            goal_rev_id: "g".into(),
            work_item_id: None,
            run_id: None,
            kind: "submit_work".into(),
            target: "local".into(),
            authorization_id: "auth".into(),
            idempotency_key: id.into(),
            input_digest: "fixture".into(),
            authorization_scope: "task".into(),
            one_shot_strict: true,
            state,
            dispatch_attempts: 1,
            provider_id: "dsh".into(),
            remote_op_id: None,
            receipt_ref: None,
            impact_scope: None,
            error_note: None,
            created_at: now,
            updated_at: now,
        })
        .unwrap();
    }
    let shadow = run_cmd(
        bin,
        &data,
        &[
            "--shadow-mode",
            "--principal-kind",
            "owner",
            "--owner-token-file",
            owner.to_str().unwrap(),
            "ledger",
            "resolve",
            "a",
            "--note",
            "must refuse",
        ],
    );
    assert!(!shadow.status.success());
    assert!(String::from_utf8_lossy(&shadow.stderr)
        .contains("ledger resolve cannot run in shadow mode"));
    assert_eq!(
        db.get_operation("b").unwrap().state,
        OperationState::Dispatching
    );
    let _running = DataDirLock::acquire_for_task(&data, "b").unwrap();
    let same_task = DataDirLock::acquire_for_task(&data, "a").unwrap();
    let resolve = [
        "--principal-kind",
        "owner",
        "--owner-token-file",
        owner.to_str().unwrap(),
        "ledger",
        "resolve",
        "a",
        "--note",
        "local non-delivery",
    ];
    assert!(!run_cmd(bin, &data, &resolve).status.success());
    drop(same_task);
    assert!(!run_cmd(bin, &data, &resolve[4..]).status.success());
    assert_eq!(
        db.get_operation("a").unwrap().state,
        OperationState::Unknown
    );
    assert!(run_cmd(bin, &data, &resolve).status.success());
    assert_eq!(
        db.get_operation("a").unwrap().state,
        OperationState::ConfirmedFailed
    );
    assert_eq!(db.get_operation("a").unwrap().dispatch_attempts, 1);
    assert_eq!(
        db.get_operation("b").unwrap().state,
        OperationState::Dispatching
    );
    assert!(!run_cmd(bin, &data, &resolve).status.success());
}

#[test]
fn cli_enforces_owner_auth_runs_local_cmd_and_supervisor_switches_and_rolls_back() {
    let bin = env!("CARGO_BIN_EXE_rsi");
    let sup_bin = env!("CARGO_BIN_EXE_rsi-supervisor");
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    // Refuse runtime data directory inside Git repository unless explicitly overridden.
    let in_repo_dir = repo_root.join(".rsi-runtime-data");
    let refuse_out = Command::new(bin)
        .arg("--data-dir")
        .arg(&in_repo_dir)
        .arg("init")
        .output()
        .expect("run rsi init in-repo");
    assert!(!refuse_out.status.success());
    assert!(
        String::from_utf8_lossy(&refuse_out.stderr).contains("Git repository"),
        "expected refusal message, got: {}",
        String::from_utf8_lossy(&refuse_out.stderr)
    );
    assert!(!in_repo_dir.exists(), "must not create in-repo runtime dir");

    // 1. G4 Owner token enforcement + Demo lifecycle.
    let demo_parent = TempDir::new().unwrap();
    let demo_dir = demo_parent.path().join("demo-data");
    let token_path = demo_parent.path().join("owner.token");
    let wrong_token_path = demo_parent.path().join("wrong.token");
    std::fs::write(&wrong_token_path, "rsi_own_invalid_token\n").unwrap();

    let init_out = run_cmd(
        bin,
        &demo_dir,
        &[
            "init",
            "--owner-token-out",
            &token_path.display().to_string(),
        ],
    );
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(token_path.is_file());

    // Default principal is Agent and MUST be rejected on Owner commands.
    let agent_boot = run_cmd(bin, &demo_dir, &["bootstrap-task000", "--demo-simulated"]);
    assert!(!agent_boot.status.success());

    // --principal-kind owner WITHOUT --owner-token-file MUST be rejected.
    let no_tok_boot = run_cmd(
        bin,
        &demo_dir,
        &[
            "--principal-kind",
            "owner",
            "bootstrap-task000",
            "--demo-simulated",
        ],
    );
    assert!(!no_tok_boot.status.success());

    // --principal-kind owner with WRONG token file MUST be rejected.
    let bad_tok_boot = run_cmd(
        bin,
        &demo_dir,
        &[
            "--principal-kind",
            "owner",
            "--owner-token-file",
            &wrong_token_path.display().to_string(),
            "bootstrap-task000",
            "--demo-simulated",
        ],
    );
    assert!(!bad_tok_boot.status.success());

    // Valid Owner token succeeds.
    let tok_str = token_path.display().to_string();
    let run_owner = |args: &[&str]| -> String {
        let mut full = vec![
            "--principal-kind",
            "owner",
            "--owner-token-file",
            tok_str.as_str(),
        ];
        full.extend_from_slice(args);
        let out = run_cmd(bin, &demo_dir, &full);
        assert!(
            out.status.success(),
            "owner rsi {:?} failed: stderr={}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    assert!(run_owner(&["bootstrap-task000", "--demo-simulated"]).contains("TASK-000"));
    assert!(
        String::from_utf8_lossy(&run_cmd(bin, &demo_dir, &["task", "list"]).stdout)
            .contains("TASK-000")
    );
    assert!(
        String::from_utf8_lossy(&run_cmd(bin, &demo_dir, &["run", "tick"]).stdout)
            .contains("executed 1 run")
    );
    assert!(String::from_utf8_lossy(
        &run_cmd(bin, &demo_dir, &["handoff", "build", "TASK-000"]).stdout
    )
    .contains("HandoffPacket for TASK-000"));

    // 2. G3 Supervisor launcher + V0 baseline + V1 kernel eval + switch + tamper rejection + rollback.
    let sup_out = Command::new(sup_bin)
        .arg("--data-dir")
        .arg(&demo_dir)
        .arg("--")
        .arg("--json")
        .arg("recover")
        .output()
        .expect("run rsi-supervisor");
    assert!(
        sup_out.status.success(),
        "supervisor recover failed: {}",
        String::from_utf8_lossy(&sup_out.stderr)
    );
    assert!(String::from_utf8_lossy(&sup_out.stdout).contains("\"schema_version\": \"2\""));

    let worktree_dir = TempDir::new().unwrap();
    let v1_bin_copy = worktree_dir.path().join(if cfg!(windows) {
        "rsi-v1.exe"
    } else {
        "rsi-v1"
    });
    std::fs::copy(bin, &v1_bin_copy).unwrap();

    let (test_prog, test_arg): (&str, Vec<&str>) = if cfg!(windows) {
        (
            r"C:\Windows\System32\cmd.exe",
            vec![
                "/C",
                "echo test smoke_1 ... ok & echo test result: ok. 1 passed; 0 failed;",
            ],
        )
    } else {
        (
            "/bin/sh",
            vec![
                "-c",
                "echo 'test smoke_1 ... ok'; echo 'test result: ok. 1 passed; 0 failed;'",
            ],
        )
    };

    let mut bench_args = vec![
        "release".to_string(),
        "benchmark-baseline".to_string(),
        "--worktree".to_string(),
        worktree_dir.path().display().to_string(),
        "--binary".to_string(),
        bin.to_string(),
        "--bench-samples".to_string(),
        "3".to_string(),
        "--test-cmd".to_string(),
        test_prog.to_string(),
    ];
    for a in &test_arg {
        bench_args.push("--test-arg".to_string());
        bench_args.push(a.to_string());
    }
    let bench_refs: Vec<&str> = bench_args.iter().map(String::as_str).collect();
    let bench_out = run_cmd(bin, &demo_dir, &bench_refs);
    assert!(
        bench_out.status.success(),
        "benchmark-baseline failed: {}",
        String::from_utf8_lossy(&bench_out.stderr)
    );

    let prop_json = run_owner(&[
        "--json",
        "release",
        "propose",
        "--task-id",
        "TASK-000",
        "--target",
        "cli",
        "--hypothesis",
        "V1 candidate binary",
        "--version-label",
        "V1.0.0",
        "--artifact-ref",
        &v1_bin_copy.display().to_string(),
    ]);
    let prop_val: serde_json::Value = serde_json::from_str(&prop_json).unwrap();
    let cand_id = prop_val["release"]["id"].as_str().unwrap().to_string();

    let work_json = String::from_utf8_lossy(
        &run_cmd(bin, &demo_dir, &["--json", "work", "list", "TASK-000"]).stdout,
    )
    .to_string();
    let works: Vec<serde_json::Value> = serde_json::from_str(&work_json).unwrap();
    let wi_id = works[0]["id"].as_str().unwrap().to_string();

    let mut eval_args = vec![
        "release".to_string(),
        "evaluate-candidate".to_string(),
        cand_id.clone(),
        "--task-id".to_string(),
        "TASK-000".to_string(),
        "--work-item-id".to_string(),
        wi_id,
        "--worktree".to_string(),
        worktree_dir.path().display().to_string(),
        "--binary".to_string(),
        v1_bin_copy.display().to_string(),
        "--bench-samples".to_string(),
        "3".to_string(),
        "--test-cmd".to_string(),
        test_prog.to_string(),
    ];
    for a in &test_arg {
        eval_args.push("--test-arg".to_string());
        eval_args.push(a.to_string());
    }
    let eval_refs: Vec<&str> = eval_args.iter().map(String::as_str).collect();
    let eval_out = run_cmd(bin, &demo_dir, &eval_refs);
    assert!(
        eval_out.status.success(),
        "evaluate-candidate failed: {}",
        String::from_utf8_lossy(&eval_out.stderr)
    );

    let shadow_out = run_cmd(bin, &demo_dir, &["release", "shadow-verify", &cand_id]);
    assert!(
        shadow_out.status.success(),
        "shadow-verify failed: {}",
        String::from_utf8_lossy(&shadow_out.stderr)
    );

    // Agent CANNOT switch release.
    let agent_switch = run_cmd(bin, &demo_dir, &["release", "switch", &cand_id]);
    assert!(!agent_switch.status.success());

    // Owner switches release -> supervisor launches V1.
    assert!(run_owner(&["release", "switch", &cand_id]).contains("Switched active release"));
    let print_v1 = Command::new(sup_bin)
        .arg("--data-dir")
        .arg(&demo_dir)
        .arg("--print-active-only")
        .output()
        .unwrap();
    assert!(print_v1.status.success());
    let print_v1_json: serde_json::Value = serde_json::from_slice(&print_v1.stdout).unwrap();
    assert_eq!(print_v1_json["release_id"].as_str(), Some(cand_id.as_str()));
    let archived_v1_path = PathBuf::from(print_v1_json["artifact_ref"].as_str().unwrap());

    // Tampering with archived V1 binary MUST make rsi-supervisor refuse to launch.
    if let Ok(meta) = std::fs::metadata(&archived_v1_path) {
        let mut perms = meta.permissions();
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
        let _ = std::fs::set_permissions(&archived_v1_path, perms);
    }
    std::fs::write(&archived_v1_path, b"tampered-binary").unwrap();
    let tampered = Command::new(sup_bin)
        .arg("--data-dir")
        .arg(&demo_dir)
        .arg("--print-active-only")
        .output()
        .unwrap();
    assert!(!tampered.status.success());
    assert!(String::from_utf8_lossy(&tampered.stderr).contains("checksum mismatch"));

    // Owner rollback restores V0.0.0 and rsi-supervisor executes V0 cleanly.
    assert!(run_owner(&["release", "rollback", "V0.0.0"]).contains("Rolled back to V0.0.0"));
    let print_v0 = Command::new(sup_bin)
        .arg("--data-dir")
        .arg(&demo_dir)
        .arg("--print-active-only")
        .output()
        .unwrap();
    assert!(print_v0.status.success());
    assert!(String::from_utf8_lossy(&print_v0.stdout).contains("V0.0.0"));

    // 3. Real local OS command execution path via CLI WITHOUT test-double.
    let real_parent = TempDir::new().unwrap();
    let real_dir = real_parent.path().join("real-data");
    let real_tok = real_parent.path().join("real-owner.token");
    let (prog, prog_args): (&str, Vec<&str>) = if cfg!(windows) {
        (
            r"C:\Windows\System32\cmd.exe",
            vec!["/C", "echo", "real-cli-ok"],
        )
    } else {
        ("/bin/echo", vec!["real-cli-ok"])
    };

    let mut base_args = vec![
        "--data-dir".to_string(),
        real_dir.display().to_string(),
        "--local-cmd-program".to_string(),
        prog.to_string(),
    ];
    for a in prog_args {
        base_args.push("--local-cmd-arg".to_string());
        base_args.push(a.to_string());
    }

    let run_real = |cmd_args: &[&str]| -> String {
        let mut args = base_args.clone();
        args.extend(cmd_args.iter().map(|s| s.to_string()));
        let out = Command::new(bin)
            .args(&args)
            .output()
            .expect("run real cli");
        assert!(
            out.status.success(),
            "real rsi {:?} failed: stderr={}",
            cmd_args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    run_real(&["init", "--owner-token-out", &real_tok.display().to_string()]);
    run_real(&[
        "--principal-kind",
        "owner",
        "--owner-token-file",
        &real_tok.display().to_string(),
        "bootstrap-task000",
    ]);
    run_real(&["run", "tick"]);
    let eval_rep = run_real(&["eval", "report", "TASK-000"]);
    assert!(eval_rep.contains("sim_passed=0"));
}
