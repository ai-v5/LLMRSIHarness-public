use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use rsi_core::{
    id::new_artifact_id, AccessScope, Artifact, ArtifactKind, ResourceBudgetSpec, TargetLoopPhase,
    TargetLoopState, TaskKind, WakeCheckRecord, WakeDecisionKind,
};
use rsi_dashboard::{
    default_presenter_role_spec, spawn_dashboard_for_test, AgentRoleAnnotation,
    DashboardServerConfig, PresenterKpi, PresenterSection, PresenterViewSpec,
    DEFAULT_DASHBOARD_HTML, PRESENTER_SCHEMA_VERSION,
};
use rsi_runtime::{AddWorkItemParams, CreateTaskParams, RuntimeKernel};

fn default_create_task_params(id: &str, title: &str) -> CreateTaskParams {
    CreateTaskParams {
        id: id.to_string(),
        title: title.to_string(),
        kind: TaskKind::LongRunning,
        priority: 100,
        objective: "Verify dashboard live telemetry".to_string(),
        constraints: vec![],
        acceptance_criteria: vec![],
        delivery_requirements: vec![],
        roles: vec![default_presenter_role_spec()],
        allowed_providers: vec!["echo".to_string()],
        allow_external_dispatch: false,
        allow_self_modification: false,
        allow_proposals: false,
        resources: ResourceBudgetSpec {
            max_tokens: Some(1_000_000),
            max_cost_usd_micros: Some(5_000_000),
            max_wall_ms: Some(300_000),
            max_gpu_ms: None,
            max_external_requests: Some(100),
            max_concurrency: 2,
            block_on_unknown_usage: false,
        },
        access_scope: AccessScope::TaskPrivate(id.to_string()),
        allow_cross_task_read: false,
        allow_export: false,
        authorized_by: "owner".to_string(),
        reason: "dashboard integration test".to_string(),
    }
}

fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect dashboard");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .expect("write HTTP request");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read HTTP response");
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .expect("valid HTTP header/body separator");
    let status_line = head.lines().next().expect("status line");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric status code");
    (code, body.to_string())
}

fn read_next_sse_snapshot(reader: &mut BufReader<TcpStream>) -> serde_json::Value {
    let mut event_name = String::new();
    let mut data_buf = String::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read SSE line");
        assert!(n > 0, "unexpected EOF while waiting for SSE snapshot frame");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if !data_buf.is_empty() {
                assert_eq!(event_name, "snapshot");
                return serde_json::from_str(&data_buf).expect("parse SSE snapshot JSON");
            }
            event_name.clear();
            continue;
        }
        if let Some(ev) = trimmed.strip_prefix("event:") {
            event_name = ev.trim().to_string();
        } else if let Some(d) = trimmed.strip_prefix("data:") {
            if !data_buf.is_empty() {
                data_buf.push('\n');
            }
            data_buf.push_str(d.trim_start());
        }
    }
}

#[test]
fn concurrent_wal_read_while_kernel_holds_lock_and_writes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kernel = RuntimeKernel::open(dir.path()).expect("open kernel with DataDirLock");
    kernel
        .create_task(default_create_task_params("TASK-WAL-1", "First WAL Task"))
        .expect("create first task");

    let mut cfg = DashboardServerConfig::new(dir.path(), 0);
    cfg.poll_ms = 100;
    let mut handle = spawn_dashboard_for_test(cfg).expect("spawn dashboard");

    let (health_code, _) = http_get(handle.addr, "/api/health");
    assert_eq!(health_code, 200);

    let (code1, body1) = http_get(handle.addr, "/api/overview");
    assert_eq!(code1, 200);
    let ov1: serde_json::Value = serde_json::from_str(&body1).expect("parse overview 1");
    let seq1 = ov1["event_seq"].as_i64().expect("event_seq 1");
    assert_eq!(ov1["tasks"].as_array().expect("tasks array").len(), 1);

    kernel
        .create_task(default_create_task_params("TASK-WAL-2", "Second WAL Task"))
        .expect("create second task while kernel holds lock");

    let (code2, body2) = http_get(handle.addr, "/api/overview");
    assert_eq!(code2, 200);
    let ov2: serde_json::Value = serde_json::from_str(&body2).expect("parse overview 2");
    let seq2 = ov2["event_seq"].as_i64().expect("event_seq 2");
    assert!(
        seq2 > seq1,
        "expected event_seq to advance ({seq2} > {seq1})"
    );
    assert_eq!(ov2["tasks"].as_array().expect("tasks array").len(), 2);

    handle.stop();
}

#[test]
fn overview_task_snapshot_agent_graph_and_404() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kernel = RuntimeKernel::open(dir.path()).expect("open kernel");
    kernel
        .create_task(default_create_task_params(
            "TASK-GRAPH-1",
            "Agent Graph Test",
        ))
        .expect("create task");
    let agent = kernel
        .register_agent(
            Some("agt_presenter_1".to_string()),
            "Presenter Worker",
            "echo",
            vec!["presenter".to_string()],
        )
        .expect("register agent");
    kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("WI-1".to_string()),
            task_id: "TASK-GRAPH-1".to_string(),
            title: "Build dashboard summary".to_string(),
            description: "Synthesize snapshot".to_string(),
            role_id: "presenter".to_string(),
            assigned_agent_id: Some(agent.id.clone()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .expect("add work item");

    let mut handle =
        spawn_dashboard_for_test(DashboardServerConfig::new(dir.path(), 0)).expect("spawn");

    let (code, body) = http_get(handle.addr, "/api/tasks/TASK-GRAPH-1");
    assert_eq!(code, 200);
    let snap: serde_json::Value = serde_json::from_str(&body).expect("parse task snapshot");
    let nodes = snap["agent_graph"]["nodes"]
        .as_array()
        .expect("agent_graph nodes");
    let edges = snap["agent_graph"]["edges"]
        .as_array()
        .expect("agent_graph edges");
    assert!(
        nodes
            .iter()
            .any(|n| n["id"] == "plane:owner" && n["role"] == "owner"),
        "expected owner node"
    );
    assert!(
        nodes.iter().any(|n| n["kind"] == "kernel"),
        "expected kernel node"
    );
    assert!(
        nodes.iter().any(|n| n["kind"] == "work_item"),
        "expected work_item node"
    );
    assert!(
        nodes
            .iter()
            .any(|n| n["id"] == "agent:agt_presenter_1" && n["kind"] == "agent"),
        "expected registered presenter agent node"
    );
    assert!(
        nodes
            .iter()
            .any(|n| n["id"] == "plane:dashboard" && n["kind"] == "dashboard"),
        "expected live dashboard node"
    );
    assert!(!edges.is_empty(), "expected non-empty agent_graph edges");

    let (not_found_code, _) = http_get(handle.addr, "/api/tasks/NO-SUCH-TASK");
    assert_eq!(not_found_code, 404);

    handle.stop();
}

#[test]
fn sse_stream_pushes_initial_and_live_mutation_under_1500ms() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kernel = RuntimeKernel::open(dir.path()).expect("open kernel");
    kernel
        .create_task(default_create_task_params("TASK-SSE-1", "SSE Timing Test"))
        .expect("create task");

    let mut cfg = DashboardServerConfig::new(dir.path(), 0);
    cfg.poll_ms = 100;
    let mut handle = spawn_dashboard_for_test(cfg).expect("spawn");

    let mut stream = TcpStream::connect(handle.addr).expect("connect SSE");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set SSE timeout");
    let req = format!(
        "GET /api/stream?task_id=TASK-SSE-1 HTTP/1.1\r\nHost: {}\r\nAccept: text/event-stream\r\n\r\n",
        handle.addr
    );
    stream.write_all(req.as_bytes()).expect("send SSE request");

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .expect("read SSE status line");
    assert!(
        status_line.contains("200"),
        "unexpected SSE status line: {status_line}"
    );
    loop {
        let mut hdr = String::new();
        reader.read_line(&mut hdr).expect("read SSE header");
        if hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
            break;
        }
    }

    let first = read_next_sse_snapshot(&mut reader);
    let seq1 = first["event_seq"].as_i64().expect("initial event_seq");

    let start = Instant::now();
    let kernel_clone = kernel.clone();
    let mutator = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        kernel_clone
            .add_work_item(AddWorkItemParams {
                local_id: Some("WI-LIVE".to_string()),
                task_id: "TASK-SSE-1".to_string(),
                title: "Trigger live SSE push".to_string(),
                description: "Live mutation".to_string(),
                role_id: "implementer".to_string(),
                assigned_agent_id: None,
                dependencies: vec![],
                resource_requests: vec![],
                expected_artifacts: vec![],
                acceptance_criterion_ids: vec![],
                estimated_usage: None,
            })
            .expect("mutate DB");
    });

    let second = read_next_sse_snapshot(&mut reader);
    let elapsed = start.elapsed();
    mutator.join().expect("mutator thread join");

    let seq2 = second["event_seq"].as_i64().expect("second event_seq");
    assert!(seq2 > seq1, "expected seq2 > seq1 ({seq2} > {seq1})");
    assert!(
        elapsed < Duration::from_millis(1500),
        "expected SSE push within 1500ms, got {:?}",
        elapsed
    );

    drop(reader);
    handle.stop();
}

#[test]
fn presenter_view_auto_fallback_and_artifact_override() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kernel = RuntimeKernel::open(dir.path()).expect("open kernel");
    let task = kernel
        .create_task(default_create_task_params(
            "TASK-PV-1",
            "Presenter Override",
        ))
        .expect("create task");

    let mut handle =
        spawn_dashboard_for_test(DashboardServerConfig::new(dir.path(), 0)).expect("spawn");

    let (code1, body1) = http_get(handle.addr, "/api/tasks/TASK-PV-1");
    assert_eq!(code1, 200);
    let snap1: serde_json::Value = serde_json::from_str(&body1).expect("parse initial snap");
    assert_eq!(snap1["presenter_view_source"], "auto_synthesized");

    let spec = PresenterViewSpec {
        schema_version: PRESENTER_SCHEMA_VERSION.to_string(),
        task_id: "TASK-PV-1".to_string(),
        domain_label: "Custom Test Domain".to_string(),
        headline: "Published Presenter Headline".to_string(),
        summary_markdown: "**All systems nominal.**".to_string(),
        agent_annotations: vec![AgentRoleAnnotation {
            role_or_agent: "agt_presenter_custom".to_string(),
            responsibility: "Translate task progress".to_string(),
            current_status: "Active".to_string(),
        }],
        kpis: vec![PresenterKpi {
            label: "Score".to_string(),
            value: "99.5".to_string(),
            unit: Some("pts".to_string()),
            delta: Some("+12%".to_string()),
            tone: "good".to_string(),
        }],
        sections: vec![PresenterSection::Callout {
            title: "Presenter Note".to_string(),
            tone: "info".to_string(),
            body: "Rendered via dashboard-view.json artifact".to_string(),
        }],
        updated_at: Utc::now(),
    };
    spec.validate().expect("valid presenter spec");
    let bytes = serde_json::to_vec_pretty(&spec).expect("serialize spec");
    let wr = kernel.blobs.write_blob(&bytes).expect("write spec blob");
    let art = Artifact {
        id: new_artifact_id(),
        task_id: task.id.clone(),
        work_item_id: "wi_presenter_override".to_string(),
        run_id: "presenter_agt_custom".to_string(),
        goal_rev_id: task.current_goal_rev_id.clone(),
        name: "dashboard-view.json".to_string(),
        kind: ArtifactKind::Report,
        version: "view-1".to_string(),
        blob_rel_path: wr.rel_path,
        sha256: wr.sha256,
        size_bytes: wr.size_bytes,
        access_scope: task.access_scope.clone(),
        created_at: Utc::now(),
    };
    kernel
        .store
        .insert_artifact(&art)
        .expect("insert presenter artifact");

    let (code2, body2) = http_get(handle.addr, "/api/tasks/TASK-PV-1");
    assert_eq!(code2, 200);
    let snap2: serde_json::Value = serde_json::from_str(&body2).expect("parse override snap");
    assert_eq!(snap2["presenter_view_source"], "agent_artifact");
    assert_eq!(
        snap2["presenter_view"]["headline"],
        "Published Presenter Headline"
    );
    assert_eq!(
        snap2["presenter_view"]["domain_label"],
        "Custom Test Domain"
    );

    handle.stop();
}

#[test]
fn embedded_dsh_evolved_html_meets_self_contained_contract() {
    let lower = DEFAULT_DASHBOARD_HTML.to_ascii_lowercase();
    assert!(lower.contains("<!doctype html>"));
    assert!(DEFAULT_DASHBOARD_HTML.contains("EventSource"));
    assert!(DEFAULT_DASHBOARD_HTML.contains("/api/stream"));
    assert!(DEFAULT_DASHBOARD_HTML.contains("/api/overview"));
    assert!(DEFAULT_DASHBOARD_HTML.contains("/api/tasks/"));
    assert!(lower.contains("<svg"));
    assert!(DEFAULT_DASHBOARD_HTML.contains("presenter_view"));
    assert!(!lower.contains("<script src=\"http"));
    assert!(!lower.contains("<link rel=\"stylesheet\" href=\"http"));
    assert!(!DEFAULT_DASHBOARD_HTML.contains("TASK-VIS-DASHBOARD"));
    assert!(!DEFAULT_DASHBOARD_HTML.contains("TASK-HOLDOUT"));
}

#[test]
fn dashboard_exposes_infinite_mode_resting_state_and_wake_history() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kernel = RuntimeKernel::open(dir.path()).expect("open kernel");
    kernel
        .create_task(default_create_task_params(
            "TASK-INF-VIS",
            "Infinite Resting Visibility",
        ))
        .expect("create task");

    let next_wake = Utc::now() + chrono::Duration::minutes(10);
    kernel
        .store
        .upsert_target_loop_state(
            &TargetLoopState {
                task_id: "TASK-INF-VIS".into(),
                goal_contract_id: "gcon_test".into(),
                phase: TargetLoopPhase::Resting,
                current_attempt_id: None,
                locked_parent: None,
                last_work_item_id: None,
                last_operation_id: None,
                baseline_copy_sha256: None,
                pending_approval_version_id: None,
                last_attempt_issue: None,
                locked_target_path_sha256: None,
                steps_executed: 2,
                promotions: 1,
                consecutive_no_gain: 0,
                stop_reason: Some("stage_completed".into()),
                wake_reason: Some("stage_done_resting_600s".into()),
                round_history: vec![],
                infinite_mode: true,
                rest_duration_secs: Some(600),
                next_wake_at: Some(next_wake),
                last_wake_decision: Some(WakeDecisionKind::RestAgain),
                last_wake_reason: Some("awaiting_cooldown".into()),
                cycles_completed: 2,
                rest_cycles: 1,
                wake_history: vec![WakeCheckRecord {
                    cycle_index: 1,
                    checked_at: Utc::now(),
                    decision: WakeDecisionKind::RestAgain,
                    reason: "awaiting_cooldown".into(),
                    next_wake_at: Some(next_wake),
                }],
                last_change_fingerprint: None,
                updated_at: Utc::now(),
            },
            "EnteringRest",
        )
        .expect("upsert resting loop state");

    let mut handle =
        spawn_dashboard_for_test(DashboardServerConfig::new(dir.path(), 0)).expect("spawn");

    let (ov_code, ov_body) = http_get(handle.addr, "/api/overview");
    assert_eq!(ov_code, 200);
    let ov: serde_json::Value = serde_json::from_str(&ov_body).expect("parse overview");
    let card = ov["tasks"]
        .as_array()
        .expect("tasks array")
        .iter()
        .find(|t| t["id"] == "TASK-INF-VIS")
        .expect("infinite task card");
    assert_eq!(card["infinite_mode"], true);
    assert_eq!(card["phase"], "Resting");
    assert!(card["next_wake_at"].is_string());

    let (tk_code, tk_body) = http_get(handle.addr, "/api/tasks/TASK-INF-VIS");
    assert_eq!(tk_code, 200);
    let snap: serde_json::Value = serde_json::from_str(&tk_body).expect("parse task snapshot");
    assert_eq!(snap["loop_state"]["infinite_mode"], true);
    assert_eq!(snap["loop_state"]["rest_duration_secs"], 600);
    assert_eq!(
        snap["loop_state"]["wake_history"]
            .as_array()
            .expect("wake_history")
            .len(),
        1
    );
    let pv_kpis = snap["presenter_view"]["kpis"].as_array().expect("kpis");
    assert!(
        pv_kpis.iter().any(|k| k["label"] == "Infinite Mode"),
        "expected Infinite Mode KPI in auto presenter view"
    );

    handle.stop();
}
