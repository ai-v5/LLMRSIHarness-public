//! The offline command only reads history, even with outstanding work.
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn probe(root: &Path, input: &[u8]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsi"));
    cmd.current_dir(root)
        .env_clear()
        .env("TOKIO_WORKER_THREADS", "1")
        .arg("--data-dir")
        .arg(root.join("unused"))
        .args(["task", "check-worker-history"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in ["SYSTEMROOT", "WINDIR", "TEMP", "TMP"] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn context() -> Value {
    json!({
        "task_id": "TASK-ONE",
        "worker_id": "mses_test",
        "slug": "one",
        "session_id": "bound-example",
        "attempt_id": "att_mses_test_r3_first",
        "next_round": 4
    })
}

fn receipt(n: u64) -> String {
    json!({
        "slug":"one", "session_id":"bound-example",
        "round":n, "run_key":format!("w_mses_test_r{n}"),
        "attempt_id":format!("att_mses_test_r{n}_first"),
        "round_ok":true, "finish_reason":"completed"
    })
    .to_string()
}

fn denied(root: &Path, input: &[u8]) {
    let out = probe(root, input);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(text.contains("Worker history preflight failed"));
    assert!(!text.contains("bound-example"));
    assert!(!text.contains("att_mses_test"));
    assert!(!root.join("unused").exists());
}

#[test]
fn validates_a_gap_without_opening_state_or_settling_pending_work() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let worker = root.join("rsi-tasks/TASK-ONE/workers/mses_test");
    fs::create_dir_all(&worker).unwrap();
    let pending = worker.join("worker.pending.json");
    fs::write(&pending, "preserve").unwrap();
    let history = worker.join("experiment_history.jsonl");
    let request = context().to_string();
    denied(root, request.as_bytes());
    assert!(!history.exists());
    let prior = format!("{}\r\n{}", receipt(1), receipt(3));
    fs::write(&history, &prior).unwrap();
    let out = probe(root, request.as_bytes());
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        "worker-history-v1 4"
    );
    for (field, invalid) in [
        ("slug", json!("other")),
        ("session_id", json!("other")),
        ("attempt_id", json!("att_mses_test_r3_second")),
        ("next_round", json!(3)),
        ("worker_id", json!("mses_test/../mses_test")),
        ("task_id", json!("TASK-ONE/../TASK-ONE")),
        ("unexpected", json!(1)),
    ] {
        let mut wrong = context();
        wrong[field] = invalid;
        denied(root, wrong.to_string().as_bytes());
    }
    denied(
        root,
        br#"["TASK-ONE","mses_test","one","bound-example","att_mses_test_r3_first",4]"#,
    );
    denied(root, format!("{request}{}", " ".repeat(16384)).as_bytes());
    assert_eq!(fs::read_to_string(&pending).unwrap(), "preserve");
    assert_eq!(fs::read_to_string(&history).unwrap(), prior);
    assert_eq!(fs::read_dir(&worker).unwrap().count(), 2);
    assert_eq!(fs::read_dir(root).unwrap().count(), 1);
}

#[test]
fn bad_earlier_lines_cannot_hide_behind_a_valid_tail() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let worker = root.join("rsi-tasks/TASK-ONE/workers/mses_test");
    fs::create_dir_all(&worker).unwrap();
    let file = worker.join("experiment_history.jsonl");
    for row in [
        receipt(3),
        receipt(4),
        r#"{"round":1,"round":2}"#.to_owned(),
        r#"{"round":1,"slug":[]}"#.to_owned(),
        "{".to_owned(),
    ] {
        let raw = format!("{row}\n{}\n", receipt(3));
        fs::write(&file, &raw).unwrap();
        denied(root, context().to_string().as_bytes());
        assert_eq!(fs::read_to_string(&file).unwrap(), raw);
    }
}
