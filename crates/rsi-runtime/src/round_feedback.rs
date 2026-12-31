//! Summarize candidate attempts that a list of evaluation records cannot distinguish.
//! Never forward raw audit rationale, task messages, evaluator output or hidden inputs.

use rsi_core::{
    id::sha256_hex, normalize_rel_path, EvaluationVerdict, FrozenParentSnapshot,
    TargetAttemptIssue, TargetAttemptIssueKind, TargetRoundAuditRecord,
};

const WINDOW: usize = 6;

fn scope(task: &str, target: &str, parent: &FrozenParentSnapshot) -> Option<String> {
    if task.is_empty()
        || target.is_empty()
        || parent.parent_version_id.is_empty()
        || parent.contract_id.as_deref().unwrap_or_default().is_empty()
        || parent
            .contract_sha256
            .as_deref()
            .unwrap_or_default()
            .is_empty()
    {
        return None;
    }
    // Use a structured tuple, so paths and identifiers cannot collide at separators.
    let bytes = serde_json::to_vec(&(task, target, parent)).ok()?;
    Some(sha256_hex(&bytes))
}

pub(crate) fn attempt_issue(
    task: &str,
    target: &str,
    parent: &FrozenParentSnapshot,
    kind: TargetAttemptIssueKind,
) -> Option<TargetAttemptIssue> {
    Some(TargetAttemptIssue {
        scope_sha256: scope(task, target, parent)?,
        kind,
    })
}

pub(crate) fn issue_feedback(
    issue: &TargetAttemptIssue,
    task: &str,
    target: &str,
    parent: &FrozenParentSnapshot,
) -> &'static str {
    if scope(task, target, parent).as_ref() != Some(&issue.scope_sha256) {
        return "";
    }
    match issue.kind {
        TargetAttemptIssueKind::GenerationFailed =>
            "\nAttemptFeedback: The previous generation run did not succeed. Verify this attempt's inputs and completion. Do not replay prior operations.",
        TargetAttemptIssueKind::MissingCandidate =>
            "\nAttemptFeedback: The previous attempt finished without the required file. Verify TargetRelPath exists under this Workdir before finishing.",
        TargetAttemptIssueKind::PathRejected =>
            "\nAttemptFeedback: A changed path failed the previous candidate's path check. Verify the scope of every generated file before finishing.",
        TargetAttemptIssueKind::GateRejected =>
            "\nAttemptFeedback: The previous candidate was rejected by a gate without a completed round audit. Check public constraints before retrying. Preserve all gates.",
        TargetAttemptIssueKind::Unknown => "",
    }
}

pub(crate) fn workspace_note(target: &str, writable: &[String]) -> &'static str {
    if writable.is_empty() {
        return "";
    }
    if !rsi_core::path_matches_writable_allowlist(target, writable) {
        return "\nWorkspace: TargetRelPath conflicts with the write boundary. Report the configuration conflict. Do not change permissions or select an alternate target.";
    }
    if writable.len() == 1
        && normalize_rel_path(&writable[0]).trim_end_matches('/') == normalize_rel_path(target)
    {
        return "\nWorkspace: TargetRelPath is the sole candidate file. Keep checks in memory where possible. Extra logs, reports or scripts in Workdir can block evaluation. Preserve required control files.";
    }
    "\nWorkspace: Check all candidate files against GoalContract.writable_paths. Extra test artifacts in Workdir can block evaluation. Preserve required control files."
}

pub(crate) fn candidate_feedback(
    history: &[TargetRoundAuditRecord],
    parent: &FrozenParentSnapshot,
    baseline: Option<&str>,
) -> String {
    let (Some(contract), Some(digest)) = (&parent.contract_id, &parent.contract_sha256) else {
        return String::new();
    };
    if contract.is_empty() || digest.is_empty() || parent.parent_version_id.is_empty() {
        return String::new();
    }
    // Inbox-only steps do not produce a candidate audit record. Count candidates, not turns.
    let mut recent: Vec<&TargetRoundAuditRecord> = Vec::with_capacity(WINDOW);
    for r in history.iter().rev().take(WINDOW) {
        if r.parent_version_id != parent.parent_version_id
            || r.next_active_best_version_id != parent.parent_version_id
            || &r.contract_id != contract
            || &r.contract_sha256 != digest
            || r.promoted
            || r.stale_parent_detected
            || r.decision_verdict != EvaluationVerdict::Rejected
            || r.attempt_id.is_empty()
            || recent
                .iter()
                .any(|prev| prev.attempt_id == r.attempt_id || prev.round_index <= r.round_index)
        {
            break;
        }
        let Some(sha) = &r.artifact_sha256 else { break };
        if sha.len() != 64 || !sha.bytes().all(|c| c.is_ascii_hexdigit()) {
            break;
        }
        recent.push(r);
    }
    let Some(last) = recent.first() else {
        return String::new();
    };
    let same = recent
        .iter()
        .take_while(|r| {
            r.artifact_sha256 == last.artifact_sha256
                && r.candidate_version_id.is_some() == last.candidate_version_id.is_some()
        })
        .count();
    let note = if last.candidate_version_id.is_none() && last.artifact_sha256.as_deref() == baseline
    {
        format!(
            "Recent audited candidates matching the copied baseline byte for byte: {same}. \
             Check TargetRelPath in this attempt's workdir. Verify a substantive change with a public check before finishing. \
             If blocked, report the blocker. Avoid cosmetic changes."
        )
    } else if same >= 2 && last.candidate_version_id.is_some() {
        format!(
            "The last {same} rejected candidates had identical artifact bytes. \
             Check that the intended edit reached TargetRelPath. Test a different hypothesis before another evaluation. \
             Explain any deliberate replication."
        )
    } else {
        let flat = recent
            .iter()
            .take_while(|r| {
                r.candidate_version_id.is_some()
                    // An empty measurement series can be represented by a zero median.
                    && r.baseline_median.is_some_and(|v| v.is_finite() && v != 0.0)
                    && r.baseline_median == r.candidate_median
            })
            .count();
        if flat < 3 {
            return String::new();
        }
        format!(
            "The last {flat} rejected candidates tied their baseline median. \
             Identify a remaining constraint or bottleneck using public evidence, then test one change. \
             A tie does not establish a ceiling. Preserve the evaluator and acceptance criteria."
        )
    };
    format!("\nCandidateFeedback: {note}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsi_core::PromotionStage;

    fn parent() -> FrozenParentSnapshot {
        FrozenParentSnapshot {
            parent_version_id: "p".into(),
            expected_ptr_version: 0,
            contract_id: Some("c".into()),
            contract_sha256: Some("a".repeat(64)),
            goal_rev_id: "goal".into(),
            harness_rev_id: "h".into(),
            pack_manifest_sha256: "f".repeat(64),
            eval_policy_rev_id: "e".into(),
        }
    }

    #[test]
    fn previous_issue_is_specific_to_the_frozen_attempt_scope() {
        let p = parent();
        let issue = attempt_issue(
            "t",
            "dir/private.py",
            &p,
            TargetAttemptIssueKind::PathRejected,
        )
        .unwrap();
        let tip = issue_feedback(&issue, "t", "dir/private.py", &p);
        assert!(issue_feedback(&issue, "t", r"dir\private.py", &p).is_empty());
        assert!(tip.contains("path check"));
        assert!(!tip.contains("private.py"));
        assert!(tip.len() <= 240);
        let stored = serde_json::to_string(&issue).unwrap();
        assert!(!stored.contains("private.py"));
        assert_eq!(issue.scope_sha256.len(), 64);
        assert!(issue_feedback(&issue, "t2", "dir/private.py", &p).is_empty());
        assert!(issue_feedback(&issue, "t", "other", &p).is_empty());
        for changed in [
            FrozenParentSnapshot {
                parent_version_id: "v2".into(),
                ..p.clone()
            },
            FrozenParentSnapshot {
                expected_ptr_version: 3,
                ..p.clone()
            },
            FrozenParentSnapshot {
                goal_rev_id: "g2".into(),
                ..p.clone()
            },
            FrozenParentSnapshot {
                contract_id: None,
                ..p.clone()
            },
            FrozenParentSnapshot {
                contract_sha256: Some("b".repeat(64)),
                ..p.clone()
            },
            FrozenParentSnapshot {
                harness_rev_id: "h2".into(),
                ..p.clone()
            },
            FrozenParentSnapshot {
                pack_manifest_sha256: "0".repeat(64),
                ..p.clone()
            },
            FrozenParentSnapshot {
                eval_policy_rev_id: "e2".into(),
                ..p.clone()
            },
        ] {
            assert!(issue_feedback(&issue, "t", "dir/private.py", &changed).is_empty());
        }
        let unknown = serde_json::from_str::<TargetAttemptIssue>(
            &stored.replace("PathRejected", "FutureKind"),
        )
        .unwrap();
        assert!(issue_feedback(&unknown, "t", "dir/private.py", &p).is_empty());
    }

    #[test]
    fn prompt_respects_the_existing_target_and_control_files() {
        assert!(workspace_note("p", &[]).is_empty());
        let exact = workspace_note("dir/p", &[r".\dir\p".into()]);
        assert!(exact.contains("sole candidate file"));
        assert!(exact.contains("control files"));
        for paths in [vec!["dir/".into()], vec!["dir/p".into(), "other".into()]] {
            let msg = workspace_note("dir/p", &paths);
            assert!(msg.contains("writable_paths"));
            assert!(!msg.contains("sole"));
        }
        for (target, allowed) in [("p", "unrelated"), ("tests/p", "tests/")] {
            let msg = workspace_note(target, &[allowed.into()]);
            assert!(msg.contains("configuration conflict"));
            assert!(!msg.contains(allowed));
        }
    }

    fn rejected(n: usize) -> TargetRoundAuditRecord {
        TargetRoundAuditRecord {
            round_index: n,
            attempt_id: format!("a{n}"),
            parent_version_id: "p".into(),
            next_active_best_version_id: "p".into(),
            contract_id: "c".into(),
            contract_sha256: "a".repeat(64),
            actor: "actor".into(),
            work_item_id: format!("w{n}"),
            run_id: None,
            operation_id: None,
            candidate_version_id: Some(format!("v{n}")),
            artifact_sha256: Some(format!("{n:064x}")),
            baseline_median: Some(1.0),
            candidate_median: Some(1.0),
            relative_gain: Some(0.0),
            holdout_passed: false,
            budget_usage: Default::default(),
            decision_verdict: EvaluationVerdict::Rejected,
            promotion_stage: PromotionStage::Evaluated,
            promoted: false,
            stale_parent_detected: false,
            rationale: "raw rationale must stay local".into(),
            recorded_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn bounded_ties_use_only_same_scope_audited_candidates() {
        let mut h: Vec<_> = (1..=20).map(rejected).collect();
        let hint = candidate_feedback(&h, &parent(), None);
        assert!(hint.contains("last 6 rejected candidates tied"));
        assert!(!hint.contains("raw rationale"));
        assert!(candidate_feedback(&h[..2], &parent(), None).is_empty());
        h[17].stale_parent_detected = true;
        assert!(candidate_feedback(&h, &parent(), None).is_empty());
        h[17] = rejected(18);
        h[18].contract_sha256 = "b".repeat(64);
        assert!(candidate_feedback(&h, &parent(), None).is_empty());
        h[18] = rejected(19);
        h[19].parent_version_id = "other".into();
        assert!(candidate_feedback(&h, &parent(), None).is_empty());
        h[19] = rejected(20);
        h[19].candidate_median = Some(0.8);
        assert!(candidate_feedback(&h, &parent(), None).is_empty());
        h[19].baseline_median = Some(0.0);
        h[19].candidate_median = Some(0.0);
        assert!(candidate_feedback(&h, &parent(), None).is_empty());
    }

    #[test]
    fn duplicate_attempt_and_malformed_hash_do_not_trigger_repetition() {
        let a = rejected(1);
        let mut b = a.clone();
        b.round_index = 2;
        let mut h = [a, b];
        assert!(candidate_feedback(&h, &parent(), None).is_empty());
        h[1].attempt_id = "b".into();
        assert!(candidate_feedback(&h, &parent(), None).contains("identical artifact"));
        h[1].promoted = true;
        assert!(candidate_feedback(&h, &parent(), None).is_empty());
        h[1].promoted = false;
        h[1].artifact_sha256 = Some("x".repeat(64));
        h[1].candidate_version_id = None;
        assert!(candidate_feedback(&h, &parent(), Some(&"x".repeat(64))).is_empty());
    }
}
