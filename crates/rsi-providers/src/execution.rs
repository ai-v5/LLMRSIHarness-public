//! The persisted WorkItem and the authorization digest always describe the original.
//! Only this per-run projection is passed to execution backends.
use rsi_core::{id::sha256_hex, RsiError};
use rsi_protocol::SubmitWorkRequest;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    ops::Range,
    path::Path,
};

pub const EXECUTION_WORK_ITEM_MAX_BYTES: usize = 32 * 1024;

#[cfg(test)]
mod tests;

pub struct ExecutionWorkItem {
    pub request: SubmitWorkRequest,
    pub measurements: BTreeMap<String, String>,
}

fn too_large() -> RsiError {
    RsiError::InvalidInput(format!(
        "mandatory execution work item exceeds {EXECUTION_WORK_ITEM_MAX_BYTES} UTF-8 bytes; no work submitted"
    ))
}

fn header(req: &SubmitWorkRequest, workdir: &Path) -> String {
    format!(
        "Task: {}\nWorkItem: {}\nGoalRevision: {}\nHarnessRevision: {}\nTitle: {}\nWorkdir: {}\nWorkspaceRef: {}\n",
        req.task_id, req.work_item_id, req.goal_rev_id, req.harness_rev_id, req.title,
        workdir.display(), req.workspace_ref.as_deref().unwrap_or("unset"),
    )
}

const HANDOFF: &str = "\nHandoffContext:\n";
const INSTRUCTION: &str = "\nInstruction:\n";

fn envelope_bytes(header: &str, handoff: bool) -> usize {
    header.len() + if handoff { HANDOFF.len() + 1 } else { 0 } + INSTRUCTION.len() + 1
}

fn pretty(ctx: &Value) -> String {
    serde_json::to_string_pretty(ctx).unwrap_or_else(|_| ctx.to_string())
}

/// Final check at the DSH boundary, including the actual effective workdir,
/// JSON escaping, separators and final newline. Preserve small prompts byte for byte.
pub(crate) fn render_prompt(req: &SubmitWorkRequest, workdir: &Path) -> Result<String, RsiError> {
    let mut out = header(req, workdir);
    let fixed = envelope_bytes(&out, req.handoff_context.is_some()) + req.instruction.len();
    let available = EXECUTION_WORK_ITEM_MAX_BYTES
        .checked_sub(fixed)
        .ok_or_else(too_large)?;
    if let Some(ctx) = &req.handoff_context {
        out.push_str(HANDOFF);
        let text = pretty(ctx);
        if text.len() <= available {
            out.push_str(&text);
        } else {
            out.push_str(&ctx.to_string());
        }
        out.push('\n');
    }
    out.push_str(INSTRUCTION);
    out.push_str(&req.instruction);
    out.push('\n');
    if out.len() > EXECUTION_WORK_ITEM_MAX_BYTES {
        return Err(too_large());
    }
    Ok(out)
}

impl ExecutionWorkItem {
    pub fn project(
        mut request: SubmitWorkRequest,
        rules: Option<Range<usize>>,
        default_workdir: Option<&Path>,
    ) -> Result<Self, RsiError> {
        let workdir = request
            .workspace_ref
            .as_deref()
            .and_then(|r| r.strip_prefix("workdir:"))
            .map(Path::new)
            .or(default_workdir)
            .unwrap_or_else(|| Path::new(""));
        let envelope = envelope_bytes(
            &header(&request, workdir),
            request.handoff_context.is_some(),
        );
        let original = envelope
            + request.instruction.len()
            + request
                .handoff_context
                .as_ref()
                .map_or(0, |c| pretty(c).len());
        if original > EXECUTION_WORK_ITEM_MAX_BYTES {
            let budget = EXECUTION_WORK_ITEM_MAX_BYTES
                .checked_sub(envelope)
                .ok_or_else(too_large)?;
            let mut rules_budget = budget;
            if let Some(ctx) = &mut request.handoff_context {
                let compact = ctx.to_string().len();
                if compact + request.instruction.len() > budget {
                    let range_len = rules.as_ref().map_or(0, |r| r.len());
                    let fixed = request
                        .instruction
                        .len()
                        .checked_sub(range_len)
                        .ok_or_else(too_large)?;
                    let room = budget.checked_sub(fixed).ok_or_else(too_large)?;
                    if compact > room / 4 || range_len <= room {
                        trim_history(ctx, &request.work_item_id, room, range_len)?;
                    }
                }
                rules_budget = budget
                    .checked_sub(ctx.to_string().len())
                    .ok_or_else(too_large)?;
            }
            if request.instruction.len() > rules_budget {
                let span = rules.ok_or_else(too_large)?;
                let original_rules = request.instruction.get(span.clone()).ok_or_else(|| {
                    RsiError::IntegrityViolation("invalid original working rules range".into())
                })?;
                let keep = rules_budget
                    .checked_sub(request.instruction.len() - span.len())
                    .ok_or_else(too_large)?;
                let selected = rules_excerpt(original_rules, keep)?;
                request.instruction.replace_range(span, &selected);
            }
        }
        let prompt = render_prompt(&request, workdir)?;
        let measurements = BTreeMap::from([
            ("raw_prompt_bytes".into(), original.to_string()),
            ("execution_prompt_bytes".into(), prompt.len().to_string()),
            (
                "execution_prompt_sha256".into(),
                sha256_hex(prompt.as_bytes()),
            ),
        ]);
        Ok(Self {
            request,
            measurements,
        })
    }
}

// The store returns both lists oldest first. Reserve space for live work,
// blockers, dependencies, permissions, unresolved operations and all other
// non-history fields. Never truncate a JSON value or reorder retained rows.
fn trim_history(
    ctx: &mut Value,
    current: &str,
    room: usize,
    rules_len: usize,
) -> Result<(), RsiError> {
    let Some(map) = ctx.as_object_mut() else {
        return Ok(());
    };
    let mut take_rows = |key: &str| {
        map.get_mut(key)
            .and_then(Value::as_array_mut)
            .map(std::mem::take)
            .unwrap_or_default()
    };
    let work = take_rows("work_items");
    let knowledge = take_rows("authorized_knowledge");
    let knowledge_count = knowledge.len();
    let dependencies = work
        .iter()
        .find(|w| w["id"] == current)
        .and_then(|w| w["dependencies"].as_array());
    let active = |w: &Value| {
        w["id"] == current
            || dependencies.is_some_and(|d| d.contains(&w["id"]))
            || !matches!(
                w["status"].as_str(),
                Some("Accepted" | "Rejected" | "Cancelled")
            )
    };
    let mut retained = vec![false; work.len()];
    let mut required = 0;
    for (keep, row) in retained.iter_mut().zip(&work) {
        if active(row) {
            *keep = true;
            required += row.to_string().len() + 1;
        }
    }
    if retained.iter().all(|keep| *keep)
        && knowledge.is_empty()
        && map.get("llm_background_summary").is_none_or(Value::is_null)
    {
        if let Some(rows) = map.get_mut("work_items").and_then(Value::as_array_mut) {
            *rows = work;
        }
        return Ok(());
    }
    // Reserve the longest possible counters before filling the remaining budget.
    let mut omitted = json!({"work_items": work.len(), "authorized_knowledge": knowledge.len()});
    if let Some(summary) = map
        .get_mut("llm_background_summary")
        .filter(|s| !s.is_null())
    {
        *summary = Value::Null;
        omitted["llm_background_summary"] = json!(true);
    }
    map.insert("execution_omitted".into(), omitted);
    let spare = room
        .checked_sub(ctx.to_string().len() + required.saturating_sub(1))
        .ok_or_else(too_large)?;
    // Keep the complete rules if they fit; otherwise leave most space for
    // rules, with up to one quarter for recent results and knowledge.
    let mut left = spare.checked_sub(rules_len).unwrap_or(spare / 4);
    let knowledge_share = if knowledge.is_empty() { 0 } else { left / 2 };
    for (keep, row) in retained.iter_mut().zip(&work).rev() {
        if !*keep {
            let cost = row.to_string().len() + 1;
            if cost <= left.saturating_sub(knowledge_share) {
                *keep = true;
                left -= cost;
            }
        }
    }
    let mut selected = Vec::new();
    for row in knowledge.into_iter().rev() {
        let cost = row.to_string().len() + 1;
        if cost <= left {
            selected.push(row);
            left -= cost;
        }
    }
    selected.reverse();
    let n = work.len();
    let selected_work: Vec<_> = work
        .into_iter()
        .zip(retained)
        .filter_map(|(row, keep)| keep.then_some(row))
        .collect();
    ctx["execution_omitted"]["work_items"] = json!(n - selected_work.len());
    if let Some(rows) = ctx.get_mut("work_items").and_then(Value::as_array_mut) {
        *rows = selected_work;
    }
    ctx["execution_omitted"]["authorized_knowledge"] = json!(knowledge_count - selected.len());
    if let Some(rows) = ctx
        .get_mut("authorized_knowledge")
        .and_then(Value::as_array_mut)
    {
        *rows = selected;
    }
    Ok(())
}

fn is_policy_line(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    [
        "NO_SUBMIT",
        "STOP",
        "NEVER",
        "MUST",
        "OWNER",
        "ROLLBACK",
        "DO NOT",
        "禁止",
        "不得",
        "严禁",
        "必须",
        "回退",
        "回滚",
        "负责人",
        "停止",
        "只读",
    ]
    .iter()
    .any(|word| upper.contains(word))
}

const EXCERPT_PREFIX: &str = "[Execution excerpt of rules.md, original ";
const RULES_GAP: &str = "[... omitted rules, see rules.md ...]";

/// Reject newly copied projection markers, without prohibiting intentional
/// edits that make the underlying rules file shorter.
pub fn introduces_excerpt(original: &str, updated: &str) -> bool {
    [EXCERPT_PREFIX, RULES_GAP]
        .iter()
        .any(|marker| updated.matches(marker).count() > original.matches(marker).count())
}

fn rules_excerpt(rules: &str, budget: usize) -> Result<String, RsiError> {
    let notice = format!(
        "{EXCERPT_PREFIX}{} UTF-8 bytes, SHA-256 {}. \
         Full rules remain binding in Workdir/rules.md. Check applicable sections and their scope \
         before acting. If constraints are unclear, stop. Never replace the file with this excerpt.]\n",
        rules.len(), sha256_hex(rules.as_bytes())
    );
    let gap = format!("\n{RULES_GAP}\n");
    let space = budget
        .checked_sub(notice.len() + gap.len())
        .ok_or_else(too_large)?;
    // Preserve whole lines. Reserve a quarter for initial policy and half for
    // the latest guidance, then look for distinct constraints in the middle.
    let first = rules.as_bytes()[..space / 4]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |i| i + 1);
    let mut tail = rules.len();
    for line in rules[first..].split_inclusive('\n').rev() {
        if rules.len() - tail + line.len() > space / 2 {
            break;
        }
        tail -= line.len();
    }
    let mut remaining = space - first - (rules.len() - tail);
    let mut spans = Vec::new();
    spans.push(tail..rules.len());
    let mut seen = HashSet::new();
    let mut end = tail;
    for line in rules[first..tail].split_inclusive('\n').rev() {
        let start = end - line.len();
        let cost = line.len() + gap.len();
        if cost <= remaining && is_policy_line(line) && seen.insert(line) {
            spans.push(start..end);
            remaining -= cost;
        }
        end = start;
    }
    // Spend unused space extending the recent context. Render in source order.
    let tail_limit = spans.get(1).map_or(first, |span| span.end);
    for line in rules[tail_limit..tail].split_inclusive('\n').rev() {
        if line.len() > remaining {
            break;
        }
        spans[0].start -= line.len();
        remaining -= line.len();
    }
    let mut out = notice;
    out.push_str(&rules[..first]);
    let mut cursor = first;
    for span in spans.into_iter().rev() {
        if cursor < span.start {
            out.push_str(&gap);
        }
        cursor = span.end;
        out.push_str(&rules[span]);
    }
    Ok(out)
}
