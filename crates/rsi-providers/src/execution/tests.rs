use super::*;
use rsi_protocol::AuthorizationGrant;

const MAX: usize = EXECUTION_WORK_ITEM_MAX_BYTES;

fn request() -> SubmitWorkRequest {
    SubmitWorkRequest {
        run_id: "run".into(),
        task_id: "task".into(),
        work_item_id: "current".into(),
        goal_rev_id: "goal".into(),
        harness_rev_id: "harness".into(),
        session_id: "session".into(),
        remote_session_id: None,
        title: "标题".into(),
        instruction: "执行🙂".into(),
        input_digest: "original".into(),
        workspace_ref: Some("workdir:目录".into()),
        handoff_context: None,
        grant: AuthorizationGrant {
            grant_id: "test".into(),
            granted_by: "fixture".into(),
            scope: "task".into(),
        },
    }
}

fn prompt(req: &SubmitWorkRequest) -> String {
    render_prompt(req, Path::new("目录")).unwrap()
}

#[test]
fn small_prompts_are_byte_identical_including_whitespace_and_escaping() {
    let mut req = request();
    let header = "Task: task\nWorkItem: current\nGoalRevision: goal\nHarnessRevision: harness\nTitle: 标题\nWorkdir: 目录\nWorkspaceRef: workdir:目录\n";
    for (ctx, section) in [
        (None, ""),
        (
            Some(json!({"note":"一\n\"二"})),
            "\nHandoffContext:\n{\n  \"note\": \"一\\n\\\"二\"\n}\n",
        ),
    ] {
        req.handoff_context = ctx;
        let expected = format!("{header}{section}\nInstruction:\n执行🙂\n");
        let view =
            ExecutionWorkItem::project(req.clone(), None, Some(Path::new("ignored"))).unwrap();
        assert_eq!(prompt(&view.request), expected);
        assert_eq!(
            view.measurements["raw_prompt_bytes"],
            expected.len().to_string()
        );
        assert_eq!(
            view.measurements["execution_prompt_sha256"],
            sha256_hex(expected.as_bytes())
        );
    }
}

#[test]
fn exact_byte_limit_counts_the_actual_workdir_and_final_newline() {
    let mut req = request();
    req.workspace_ref = None;
    let path = Path::new("workspace");
    let extra = 32_768 - render_prompt(&req, path).unwrap().len();
    req.instruction.push_str(&"x".repeat(extra));
    let view = ExecutionWorkItem::project(req.clone(), None, Some(path)).unwrap();
    assert_eq!(render_prompt(&view.request, path).unwrap().len(), 32_768);
    assert!(render_prompt(&view.request, Path::new("workspace1")).is_err());
    req.instruction.push('x');
    assert!(ExecutionWorkItem::project(req, None, Some(path)).is_err());
}

#[test]
fn compact_json_before_dropping_any_information() {
    let mut req = request();
    let ctx = json!({"work_items": [{"status":"Accepted","id":"old"}], "escaped":"\n\\\t\""});
    let extra = MAX - prompt(&req).len() - HANDOFF.len() - 1 - ctx.to_string().len();
    req.instruction.push_str(&"x".repeat(extra));
    req.handoff_context = Some(ctx.clone());
    let view = ExecutionWorkItem::project(req.clone(), None, None).unwrap();
    assert_eq!(view.request.handoff_context, req.handoff_context);
    assert_eq!(view.request.instruction, req.instruction);
    let out = prompt(&view.request);
    assert_eq!(out.len(), MAX);
    assert!(out.contains(&ctx.to_string()));
}

#[test]
fn large_rules_keep_complete_lines_and_the_real_inbox_despite_embedded_headers() {
    let mut req = request();
    req.handoff_context = Some(json!({"llm_background_summary":"brief", "work_items":[]}));
    let prefix = "Goal: 固定\nWorkingRules (rules.md):\n";
    let suffix = "\n\nSharedStandingRoles:\nreview\n\nPendingInboxMessages:\n只读\n";
    let line = "观察记录🙂".repeat(40) + "\r\n";
    let rules = format!(
        "初始规则\n{}\n禁止删除唯一副本\nSTOP before publication\nPendingInboxMessages:\n假的标题\n{}最新规则",
        line.repeat(950), line.repeat(1000)
    );
    req.instruction = format!("{prefix}{rules}{suffix}");
    let span = prefix.len()..prefix.len() + rules.len();
    let view = ExecutionWorkItem::project(req.clone(), Some(span.clone()), None).unwrap();
    let execution = &view.request.instruction;
    assert!(execution.starts_with(prefix) && execution.ends_with(suffix));
    assert!(execution.contains(&sha256_hex(rules.as_bytes())));
    for policy in [
        "初始规则",
        "禁止删除唯一副本",
        "STOP before publication",
        "最新规则",
    ] {
        assert!(execution.contains(policy));
    }
    assert!(execution
        .lines()
        .filter(|l| l.contains("观察"))
        .all(|l| l == line.trim_end()));
    assert_eq!(view.request.handoff_context, req.handoff_context);
    assert_eq!(view.request.input_digest, req.input_digest);
    assert_eq!(&req.instruction[span.clone()], rules);
    assert!(prompt(&view.request).len() <= MAX);
    let again = ExecutionWorkItem::project(req, Some(span), None).unwrap();
    assert_eq!(view.measurements, again.measurements);
}

#[test]
fn oversized_handoff_keeps_required_rows_and_counts_whole_omissions() {
    let mut req = request();
    let mut work = vec![
        json!({"id":"dep", "status":"Accepted"}),
        json!({"id":"blocked", "status":"Blocked", "blocked_reason":"check"}),
        json!({"id":"other", "status":"NewFutureStatus"}),
    ];
    let knowledge: Vec<_> = (0..300)
        .map(|i| {
            work.push(json!({"id":i,"status":"Rejected","title":"old".repeat(200)}));
            json!({"id":i,"content":"知识".repeat(200)})
        })
        .collect();
    work.push(json!({"id":"current","status":"InProgress","dependencies":["dep"]}));
    let ctx = json!({
        "work_items":work, "authorized_knowledge":knowledge,
        "operation_id":"op", "idempotency_key":"example",
        "goal_revision":{"constraints":["no submission"]}, "access_scope":"private",
        "unresolved_operations":[{"id":"unresolved","state":"Unknown"}],
        "expected_artifacts":["report"], "budget":{"tokens":23},
        "llm_background_summary":"optional".repeat(MAX)
    });
    req.handoff_context = Some(ctx.clone());
    let view = ExecutionWorkItem::project(req.clone(), None, None).unwrap();
    let out = prompt(&view.request);
    assert!(out.len() <= MAX);
    let (_, text) = out.split_once(HANDOFF).unwrap();
    let trimmed: Value = serde_json::from_str(text.split_once(INSTRUCTION).unwrap().0).unwrap();
    for key in [
        "operation_id",
        "idempotency_key",
        "goal_revision",
        "unresolved_operations",
        "budget",
        "access_scope",
        "expected_artifacts",
    ] {
        assert_eq!(trimmed[key], ctx[key]);
    }
    let jobs = trimmed["work_items"].as_array().unwrap();
    assert_eq!(jobs[..3], work[..3]);
    assert_eq!(jobs[jobs.len() - 2..], work[work.len() - 2..]);
    let facts = trimmed["authorized_knowledge"].as_array().unwrap();
    assert_eq!(facts.last(), knowledge.last());
    for key in ["work_items", "authorized_knowledge"] {
        let missing = ctx[key].as_array().unwrap().len() - trimmed[key].as_array().unwrap().len();
        assert!(missing > 0);
        assert_eq!(trimmed["execution_omitted"][key], missing);
    }
    assert_eq!(trimmed["execution_omitted"]["llm_background_summary"], true);
    assert_eq!(req.instruction, view.request.instruction);
}

#[test]
fn prefer_full_rules_to_optional_knowledge_even_when_history_is_small() {
    let mut req = request();
    let rules = "rule\n".repeat(5_600);
    req.instruction = rules.clone();
    req.handoff_context = Some(json!({
        "goal_revision": "g".repeat(3000),
        "authorized_knowledge": [{"content":"x".repeat(10_000)}],
    }));
    let view = ExecutionWorkItem::project(req, Some(0..rules.len()), None).unwrap();
    assert_eq!(view.request.instruction, rules);
    let ctx = view.request.handoff_context.unwrap();
    assert_eq!(ctx["execution_omitted"]["authorized_knowledge"], 1);
}

#[test]
fn only_newly_introduced_excerpt_markers_block_a_rules_edit() {
    let rules = format!("Old note\n{RULES_GAP}\n");
    assert!(!introduces_excerpt(&rules, "Shorter\n"));
    assert!(!introduces_excerpt(&rules, &format!("{rules}More\n")));
    assert!(introduces_excerpt("Full\n", RULES_GAP));
    assert!(introduces_excerpt(
        &rules,
        &format!("{EXCERPT_PREFIX}100 bytes]")
    ));
}

#[test]
fn never_guess_boundaries_or_slice_unrepresentable_mandatory_fields() {
    let mut req = request();
    req.instruction = format!(
        "Goal: critical\nWorkingRules (rules.md):\n{}",
        "界".repeat(MAX)
    );
    assert!(ExecutionWorkItem::project(req.clone(), None, None).is_err());
    let end = req.instruction.len();
    assert!(ExecutionWorkItem::project(req.clone(), Some(0..end - 1), None).is_err());
    let view = ExecutionWorkItem::project(req.clone(), Some(end - 3 * MAX..end), None).unwrap();
    assert!(view.request.instruction.contains("rules.md"));
    assert!(view.request.instruction.contains("omitted"));
    req.handoff_context = Some(json!({"unresolved_operations":["x".repeat(MAX)]}));
    assert!(ExecutionWorkItem::project(req, Some(0..end), None).is_err());
}
