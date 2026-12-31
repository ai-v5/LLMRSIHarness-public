use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rsi_core::{
    Agent, Artifact, BudgetSnapshot, EscalationRecord, EventRecord, ExperimentRecord, GoalContract,
    HarnessRevision, ManagedSessionRecord, ManagedSessionStatus, Operation, OperationState,
    RsiError, Run, RunStatus, RuntimeRelease, Session, TargetLoopState, TargetVersion, Task,
    TaskBestPointer, TaskMessage, TaskMessageStatus, TaskOrgState, TaskStatus, WorkItem,
    WorkItemStatus,
};
use rsi_storage::BlobStore;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::presenter::{synthesize_default_presenter_spec, PresenterViewSpec};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskSummaryCard {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub status: String,
    pub priority: u32,
    pub phase: String,
    pub stop_reason: Option<String>,
    pub domain_pack_id: Option<String>,
    pub generation: u32,
    pub confirmed_gain_generations: u32,
    pub active_best_version_id: Option<String>,
    pub latest_relative_gain: Option<f64>,
    pub work_items_count: usize,
    pub runs_count: usize,
    pub unresolved_ops: usize,
    pub has_presenter_view: bool,
    pub infinite_mode: bool,
    pub next_wake_at: Option<DateTime<Utc>>,
    pub last_wake_decision: Option<String>,
    pub cycles_completed: u32,
    pub pending_inbox_count: usize,
    pub latest_inbox_reply: Option<String>,
    pub runner_pid: Option<u32>,
    pub workspace_root: Option<String>,
    pub dsh_state_dir: Option<String>,
    pub lead_session_id: Option<String>,
    pub role_count: usize,
    #[serde(default)]
    pub light_state: String,
    #[serde(default)]
    pub active_agents_count: usize,
    #[serde(default)]
    pub total_agents_count: usize,
    #[serde(default)]
    pub goal_progress_pct: Option<f64>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DshSessionUsage {
    pub session_id: String,
    pub task_id: Option<String>,
    pub agent_id: Option<String>,
    pub live: bool,
    pub turn_count: u64,
    pub step_count: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub generation_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DshUsageSummary {
    pub source_path: String,
    pub total_sessions: usize,
    pub live_sessions: usize,
    pub attributed_sessions: usize,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub total_generation_ms: u64,
    pub sessions: Vec<DshSessionUsage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkItemAnomaly {
    pub task_id: String,
    pub work_item_id: String,
    pub work_status: String,
    pub run_id: Option<String>,
    pub run_status: Option<String>,
    pub operation_id: String,
    pub operation_state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetOverview {
    pub generated_at: DateTime<Utc>,
    pub event_seq: i64,
    pub active_release: Option<RuntimeRelease>,
    pub tasks: Vec<TaskSummaryCard>,
    pub agents: Vec<Agent>,
    pub dsh_usage: Option<DshUsageSummary>,
    pub managed_sessions: Vec<ManagedSessionRecord>,
    #[serde(default)]
    pub work_item_anomalies: Vec<WorkItemAnomaly>,
    #[serde(default)]
    pub cache_refresh_secs: u64,
    pub recent_events: Vec<EventRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentGraphNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub role: Option<String>,
    pub status: String,
    pub meta: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentGraphEdge {
    pub from: String,
    pub to: String,
    pub label: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentGraph {
    pub nodes: Vec<AgentGraphNode>,
    pub edges: Vec<AgentGraphEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskDashboardSnapshot {
    pub generated_at: DateTime<Utc>,
    pub event_seq: i64,
    pub task: Task,
    pub goal_contract: Option<GoalContract>,
    pub best_pointer: Option<TaskBestPointer>,
    pub loop_state: Option<TargetLoopState>,
    pub agent_graph: AgentGraph,
    pub work_items: Vec<WorkItem>,
    pub runs: Vec<Run>,
    pub operations: Vec<Operation>,
    pub target_versions: Vec<TargetVersion>,
    pub experiments: Vec<ExperimentRecord>,
    pub budget: Option<BudgetSnapshot>,
    pub escalations: Vec<EscalationRecord>,
    pub inbox_messages: Vec<TaskMessage>,
    pub pending_inbox_count: usize,
    pub org_state: Option<TaskOrgState>,
    pub dsh_sessions: Vec<DshSessionUsage>,
    pub managed_sessions: Vec<ManagedSessionRecord>,
    #[serde(default)]
    pub work_item_anomalies: Vec<WorkItemAnomaly>,
    pub events: Vec<EventRecord>,
    pub presenter_view: PresenterViewSpec,
    pub presenter_view_source: String,
}

#[derive(Debug, Clone)]
pub struct DashboardReader {
    data_dir: PathBuf,
    db_path: PathBuf,
}

impl DashboardReader {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        let dir = data_dir.as_ref().to_path_buf();
        let db_path = dir.join("state.db");
        Self {
            data_dir: dir,
            db_path,
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    fn open_readonly(&self) -> Result<Connection, RsiError> {
        if !self.db_path.is_file() {
            return Err(RsiError::NotFound {
                entity: "state.db",
                id: self.db_path.display().to_string(),
            });
        }
        let conn = Connection::open_with_flags(
            &self.db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| RsiError::StorageError(format!("open readonly state.db: {e}")))?;
        let _ = conn.busy_timeout(Duration::from_millis(1000));
        Ok(conn)
    }

    fn parse_json_rows<T: DeserializeOwned>(
        conn: &Connection,
        sql: &str,
        params_slice: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<T>, RsiError> {
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| RsiError::StorageError(format!("prepare dashboard query: {e}")))?;
        let rows = stmt
            .query_map(params_slice, |r| r.get::<_, String>(0))
            .map_err(|e| RsiError::StorageError(format!("query dashboard rows: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            let raw = item.map_err(|e| RsiError::StorageError(format!("read row: {e}")))?;
            if let Ok(parsed) = serde_json::from_str::<T>(&raw) {
                out.push(parsed);
            }
        }
        Ok(out)
    }

    fn load_task_messages(conn: &Connection, task_id: &str) -> Vec<TaskMessage> {
        let Ok(mut stmt) = conn.prepare(
            "SELECT json FROM task_messages WHERE task_id = ?1 ORDER BY created_at ASC, rowid ASC",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![task_id], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for item in rows.flatten() {
            if let Ok(parsed) = serde_json::from_str::<TaskMessage>(&item) {
                out.push(parsed);
            }
        }
        out
    }

    fn load_dsh_usage(conn: &Connection) -> Option<DshUsageSummary> {
        let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
        let ledger_path = PathBuf::from(home)
            .join(".dsh")
            .join("token-usage-ledger.json");
        let raw = std::fs::read_to_string(&ledger_path).ok()?;
        let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
        let sessions_obj = val.get("sessions")?.as_object()?;

        let mut attr_map: std::collections::HashMap<String, (String, Option<String>)> =
            std::collections::HashMap::new();
        if let Ok(all_ses) =
            Self::parse_json_rows::<Session>(conn, "SELECT json FROM sessions", &[])
        {
            for s in all_ses {
                attr_map.insert(s.id.clone(), (s.task_id.clone(), Some(s.agent_id.clone())));
                attr_map.insert(
                    format!("session-{}", s.id),
                    (s.task_id.clone(), Some(s.agent_id.clone())),
                );
                if let Some(ref rs) = s.remote_session_id {
                    attr_map.insert(rs.clone(), (s.task_id.clone(), Some(s.agent_id.clone())));
                    attr_map.insert(
                        format!("session-{rs}"),
                        (s.task_id.clone(), Some(s.agent_id.clone())),
                    );
                }
            }
        }
        for m in Self::load_managed_sessions(conn) {
            let task_label = if m.class.is_shared() {
                format!("shared:{}", m.role_id)
            } else {
                m.owner_task_id
                    .clone()
                    .unwrap_or_else(|| "unattributed".to_string())
            };
            attr_map
                .entry(m.id.clone())
                .or_insert_with(|| (task_label.clone(), Some(m.role_id.clone())));
            if let Some(ref dsid) = m.dsh_session_id {
                attr_map
                    .entry(dsid.clone())
                    .or_insert_with(|| (task_label.clone(), Some(m.role_id.clone())));
                attr_map
                    .entry(format!("session-{dsid}"))
                    .or_insert_with(|| (task_label, Some(m.role_id)));
            }
        }
        if let Ok(all_orgs) =
            Self::parse_json_rows::<TaskOrgState>(conn, "SELECT json FROM task_org_states", &[])
        {
            for org in all_orgs {
                if let Some(ref lid) = org.lead_session_id {
                    attr_map
                        .entry(lid.clone())
                        .or_insert_with(|| (org.task_id.clone(), Some("task_lead".to_string())));
                }
                for role in org.roles {
                    for sid in role.session_ids {
                        attr_map
                            .entry(sid)
                            .or_insert_with(|| (org.task_id.clone(), Some(role.role_id.clone())));
                    }
                }
            }
        }

        let mut rows = Vec::with_capacity(sessions_obj.len());
        let mut total_in = 0u64;
        let mut total_out = 0u64;
        let mut total_cache = 0u64;
        let mut total_gen_ms = 0u64;
        let mut live_count = 0usize;
        let mut attr_count = 0usize;

        for (sid, info) in sessions_obj {
            let live = info.get("live").and_then(|v| v.as_bool()).unwrap_or(false);
            let turn_count = info.get("turnCount").and_then(|v| v.as_u64()).unwrap_or(0);
            let step_count = info.get("stepCount").and_then(|v| v.as_u64()).unwrap_or(0);
            let generation_ms = info
                .get("generationMs")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let updated_at_ms = info.get("updatedAt").and_then(|v| v.as_u64()).unwrap_or(0);
            let mut in_tok = 0u64;
            let mut out_tok = 0u64;
            let mut cache_tok = 0u64;
            if let Some(days) = info.get("days").and_then(|v| v.as_object()) {
                for day in days.values() {
                    in_tok += day.get("inputTokens").and_then(|v| v.as_u64()).unwrap_or(0);
                    out_tok += day
                        .get("outputTokens")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    cache_tok += day
                        .get("cacheReadTokens")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                }
            }
            if live {
                live_count += 1;
            }
            total_in += in_tok;
            total_out += out_tok;
            total_cache += cache_tok;
            total_gen_ms += generation_ms;
            let (task_id, agent_id) = match attr_map.get(sid) {
                Some((tid, aid)) => {
                    attr_count += 1;
                    (Some(tid.clone()), aid.clone())
                }
                None => (None, None),
            };
            rows.push(DshSessionUsage {
                session_id: sid.clone(),
                task_id,
                agent_id,
                live,
                turn_count,
                step_count,
                input_tokens: in_tok,
                output_tokens: out_tok,
                cache_read_tokens: cache_tok,
                generation_ms,
                updated_at_ms,
            });
        }
        rows.sort_by(|a, b| {
            b.live
                .cmp(&a.live)
                .then_with(|| b.task_id.is_some().cmp(&a.task_id.is_some()))
                .then_with(|| b.updated_at_ms.cmp(&a.updated_at_ms))
        });
        let total_sessions = rows.len();
        rows.truncate(100);
        Some(DshUsageSummary {
            source_path: ledger_path.display().to_string(),
            total_sessions,
            live_sessions: live_count,
            attributed_sessions: attr_count,
            total_input_tokens: total_in,
            total_output_tokens: total_out,
            total_cache_read_tokens: total_cache,
            total_generation_ms: total_gen_ms,
            sessions: rows,
        })
    }

    fn load_managed_sessions(conn: &Connection) -> Vec<ManagedSessionRecord> {
        let Ok(mut stmt) =
            conn.prepare("SELECT json FROM managed_sessions ORDER BY class ASC, updated_at DESC")
        else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for item in rows.flatten() {
            if let Ok(parsed) = serde_json::from_str::<ManagedSessionRecord>(&item) {
                out.push(parsed);
            }
        }
        out
    }

    fn load_task_org_state(conn: &Connection, task_id: &str) -> Option<TaskOrgState> {
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM task_org_states WHERE task_id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .ok()?;
        raw.and_then(|j| serde_json::from_str::<TaskOrgState>(&j).ok())
    }

    pub fn latest_event_seq(&self) -> Result<i64, RsiError> {
        let conn = self.open_readonly()?;
        let seq: i64 = conn
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM events", [], |r| r.get(0))
            .map_err(|e| RsiError::StorageError(format!("query max event seq: {e}")))?;
        Ok(seq)
    }

    fn load_events(conn: &Connection, limit: usize) -> Result<Vec<EventRecord>, RsiError> {
        let mut stmt = conn
            .prepare(
                "SELECT seq, entity_type, entity_id, event_type, payload_json, created_at
                 FROM events ORDER BY seq DESC LIMIT ?1",
            )
            .map_err(|e| RsiError::StorageError(format!("prepare events: {e}")))?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                let ts_str: String = r.get(5)?;
                let created_at = DateTime::parse_from_rfc3339(&ts_str)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now());
                Ok(EventRecord {
                    seq: r.get(0)?,
                    entity_type: r.get(1)?,
                    entity_id: r.get(2)?,
                    event_type: r.get(3)?,
                    payload_json: r.get(4)?,
                    created_at,
                })
            })
            .map_err(|e| RsiError::StorageError(format!("query events: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| RsiError::StorageError(format!("read event row: {e}")))?);
        }
        out.reverse();
        Ok(out)
    }

    fn read_presenter_artifact(
        &self,
        conn: &Connection,
        task_id: &str,
    ) -> Result<Option<PresenterViewSpec>, RsiError> {
        let artifacts: Vec<Artifact> = Self::parse_json_rows(
            conn,
            "SELECT json FROM artifacts WHERE task_id = ?1 ORDER BY created_at DESC",
            &[&task_id],
        )?;
        let Some(art) = artifacts
            .into_iter()
            .find(|a| a.name == "dashboard-view.json")
        else {
            return Ok(None);
        };
        let blobs = BlobStore::new(&self.data_dir)?;
        let bytes = blobs.read_and_verify(&art.blob_rel_path, &art.sha256)?;
        let spec: PresenterViewSpec = serde_json::from_slice(&bytes)
            .map_err(|e| RsiError::IntegrityViolation(format!("parse dashboard-view.json: {e}")))?;
        spec.validate()?;
        Ok(Some(spec))
    }

    fn compute_budget_snapshot(
        conn: &Connection,
        task: &Task,
    ) -> Result<Option<BudgetSnapshot>, RsiError> {
        let harness_raw: Option<String> = conn
            .query_row(
                "SELECT json FROM harness_revisions WHERE id = ?1",
                params![task.current_harness_rev_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load harness revision: {e}")))?;
        let Some(hraw) = harness_raw else {
            return Ok(None);
        };
        let harness: HarnessRevision = serde_json::from_str(&hraw)
            .map_err(|e| RsiError::StorageError(format!("parse harness revision: {e}")))?;
        let spec = &harness.resources;

        let mut stmt = conn
            .prepare(
                "SELECT entry_kind, tokens, cost_usd_micros, wall_ms, gpu_ms, external_requests, has_unknown
                 FROM budget_ledger WHERE task_id = ?1",
            )
            .map_err(|e| RsiError::StorageError(format!("prepare budget_ledger: {e}")))?;
        let rows = stmt
            .query_map(params![task.id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, i64>(6)? != 0,
                ))
            })
            .map_err(|e| RsiError::StorageError(format!("query budget_ledger: {e}")))?;

        let mut tokens_used = 0u64;
        let mut tokens_reserved = 0u64;
        let mut cost_used = 0u64;
        let mut cost_reserved = 0u64;
        let mut wall_used = 0u64;
        let mut wall_reserved = 0u64;
        let mut gpu_used = 0u64;
        let mut gpu_reserved = 0u64;
        let mut ext_used = 0u64;
        let mut ext_reserved = 0u64;
        let mut has_unknown = false;

        for r in rows {
            let (kind, tok, cost, wall, gpu, ext, unk) =
                r.map_err(|e| RsiError::StorageError(format!("read budget row: {e}")))?;
            if kind == "actual" {
                tokens_used = tokens_used.saturating_add(tok.unwrap_or(0).max(0) as u64);
                cost_used = cost_used.saturating_add(cost.unwrap_or(0).max(0) as u64);
                wall_used = wall_used.saturating_add(wall.unwrap_or(0).max(0) as u64);
                gpu_used = gpu_used.saturating_add(gpu.unwrap_or(0).max(0) as u64);
                ext_used = ext_used.saturating_add(ext.unwrap_or(0).max(0) as u64);
                if unk {
                    has_unknown = true;
                }
            } else if kind == "reserve" {
                tokens_reserved = tokens_reserved.saturating_add(tok.unwrap_or(0).max(0) as u64);
                cost_reserved = cost_reserved.saturating_add(cost.unwrap_or(0).max(0) as u64);
                wall_reserved = wall_reserved.saturating_add(wall.unwrap_or(0).max(0) as u64);
                gpu_reserved = gpu_reserved.saturating_add(gpu.unwrap_or(0).max(0) as u64);
                ext_reserved = ext_reserved.saturating_add(ext.unwrap_or(0).max(0) as u64);
            }
        }

        Ok(Some(BudgetSnapshot {
            task_id: task.id.clone(),
            tokens_used,
            tokens_reserved,
            tokens_limit: spec.max_tokens,
            cost_usd_micros_used: cost_used,
            cost_usd_micros_reserved: cost_reserved,
            cost_usd_micros_limit: spec.max_cost_usd_micros,
            wall_ms_used: wall_used,
            wall_ms_reserved: wall_reserved,
            wall_ms_limit: spec.max_wall_ms,
            gpu_ms_used: gpu_used,
            gpu_ms_reserved: gpu_reserved,
            gpu_ms_limit: spec.max_gpu_ms,
            external_requests_used: ext_used,
            external_requests_reserved: ext_reserved,
            external_requests_limit: spec.max_external_requests,
            has_unknown_usage: has_unknown,
        }))
    }

    pub fn fleet_overview(&self) -> Result<FleetOverview, RsiError> {
        let conn = self.open_readonly()?;
        let event_seq: i64 = conn
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM events", [], |r| r.get(0))
            .map_err(|e| RsiError::StorageError(format!("query max seq: {e}")))?;

        let releases: Vec<RuntimeRelease> =
            Self::parse_json_rows(&conn, "SELECT json FROM runtime_releases", &[])?;
        let active_release = releases
            .into_iter()
            .find(|r| format!("{:?}", r.state) == "Active");

        let tasks: Vec<Task> = Self::parse_json_rows(
            &conn,
            "SELECT json FROM tasks ORDER BY priority DESC, id ASC",
            &[],
        )?;
        let agents: Vec<Agent> =
            Self::parse_json_rows(&conn, "SELECT json FROM agents ORDER BY id ASC", &[])?;
        let recent_events = Self::load_events(&conn, 40)?;
        let managed_sessions = Self::load_managed_sessions(&conn);

        let mut cards = Vec::with_capacity(tasks.len());
        let mut work_item_anomalies = Vec::new();
        for t in tasks {
            let ptr: Option<TaskBestPointer> = conn
                .query_row(
                    "SELECT json FROM task_best_pointers WHERE task_id = ?1",
                    params![t.id],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| RsiError::StorageError(format!("load pointer: {e}")))?
                .and_then(|raw| serde_json::from_str(&raw).ok());

            let loop_st: Option<TargetLoopState> = conn
                .query_row(
                    "SELECT json FROM target_loop_states WHERE task_id = ?1",
                    params![t.id],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| RsiError::StorageError(format!("load loop_state: {e}")))?
                .and_then(|raw| serde_json::from_str(&raw).ok());

            let task_wis: Vec<WorkItem> = Self::parse_json_rows(
                &conn,
                "SELECT json FROM work_items WHERE task_id = ?1",
                &[&t.id],
            )?;
            let task_runs: Vec<Run> =
                Self::parse_json_rows(&conn, "SELECT json FROM runs WHERE task_id = ?1", &[&t.id])?;
            let work_items_count = task_wis.len();
            let runs_count = task_runs.len();

            let ops: Vec<Operation> = Self::parse_json_rows(
                &conn,
                "SELECT json FROM operations WHERE task_id = ?1",
                &[&t.id],
            )?;
            let task_anomalies = Self::detect_work_item_anomalies(&task_wis, &task_runs, &ops);
            let has_anomaly = !task_anomalies.is_empty();
            work_item_anomalies.extend(task_anomalies);
            let unresolved_ops = ops
                .iter()
                .filter(|op| {
                    matches!(
                        op.state,
                        OperationState::Dispatching
                            | OperationState::Acknowledged
                            | OperationState::Running
                            | OperationState::Unknown
                            | OperationState::Unresolved
                    )
                })
                .count();

            let exps: Vec<ExperimentRecord> = Self::parse_json_rows(
                &conn,
                "SELECT json FROM experiment_records WHERE task_id = ?1 ORDER BY created_at ASC",
                &[&t.id],
            )?;
            let latest_relative_gain = exps.last().map(|e| e.relative_gain);

            let arts: Vec<Artifact> = Self::parse_json_rows(
                &conn,
                "SELECT json FROM artifacts WHERE task_id = ?1",
                &[&t.id],
            )?;
            let has_presenter_view = arts.iter().any(|a| a.name == "dashboard-view.json");

            let infinite_mode = loop_st.as_ref().is_some_and(|s| s.infinite_mode);
            let next_wake_at = loop_st.as_ref().and_then(|s| s.next_wake_at);
            let last_wake_decision = loop_st
                .as_ref()
                .and_then(|s| s.last_wake_decision.map(|d| format!("{d:?}")));
            let cycles_completed = loop_st.as_ref().map(|s| s.cycles_completed).unwrap_or(0);
            let msgs = Self::load_task_messages(&conn, &t.id);
            let pending_inbox_count = msgs
                .iter()
                .filter(|m| m.status == TaskMessageStatus::Pending)
                .count();
            let latest_inbox_reply = msgs.iter().rev().find_map(|m| m.reply.clone());
            let org_st = Self::load_task_org_state(&conn, &t.id);

            let phase_str = loop_st
                .as_ref()
                .map(|s| format!("{:?}", s.phase))
                .unwrap_or_else(|| "Idle".to_string());
            let stop_reason = loop_st.and_then(|s| s.stop_reason);
            let owned_ms: Vec<&ManagedSessionRecord> = managed_sessions
                .iter()
                .filter(|m| {
                    m.owner_task_id.as_deref() == Some(t.id.as_str())
                        && m.status != ManagedSessionStatus::Recycled
                })
                .collect();
            let active_owned = owned_ms
                .iter()
                .filter(|m| m.status == ManagedSessionStatus::Active)
                .count();
            let total_agents_count = if !owned_ms.is_empty() {
                owned_ms.len()
            } else {
                org_st
                    .as_ref()
                    .map(|o| {
                        o.roles
                            .iter()
                            .map(|r| r.instance_count as usize)
                            .sum::<usize>()
                    })
                    .unwrap_or(0)
            };
            let is_phase_running = matches!(
                phase_str.as_str(),
                "Dispatched" | "Evaluating" | "Executing"
            );
            let active_agents_count = if !owned_ms.is_empty() {
                active_owned
            } else if is_phase_running {
                1
            } else {
                0
            };
            let goal_progress_pct = if t.status == TaskStatus::Completed {
                Some(100.0)
            } else {
                let best_exp = ptr.as_ref().and_then(|p| {
                    exps.iter()
                        .rfind(|e| e.candidate_version_id == p.active_best_version_id)
                });
                best_exp.or_else(|| exps.last()).and_then(|e| {
                    let u = e.unit.to_ascii_lowercase();
                    if u == "score" || u == "%" || u == "pct" {
                        Some(e.candidate_median.clamp(0.0, 100.0))
                    } else {
                        None
                    }
                })
            };
            let stop_lower = stop_reason.as_deref().unwrap_or("").to_ascii_lowercase();
            let light_state = if t.status == TaskStatus::Completed {
                "done".to_string()
            } else if t.status == TaskStatus::Cancelled
                || stop_lower.contains("fail")
                || stop_lower.contains("error")
                || stop_lower.contains("exhaust")
            {
                "failed".to_string()
            } else if matches!(t.status, TaskStatus::Waiting | TaskStatus::Paused)
                || (phase_str == "Resting"
                    && (unresolved_ops > 0
                        || has_anomaly
                        || stop_lower.contains("unresolved")
                        || stop_lower.contains("awaiting_owner_approval")
                        || stop_lower.contains("blocked")))
            {
                "blocked".to_string()
            } else if is_phase_running || active_owned > 0 {
                "running".to_string()
            } else {
                "sleeping".to_string()
            };

            cards.push(TaskSummaryCard {
                id: t.id,
                title: t.title,
                kind: format!("{:?}", t.kind),
                status: format!("{:?}", t.status),
                priority: t.priority,
                phase: phase_str,
                stop_reason,
                domain_pack_id: ptr.as_ref().map(|p| p.domain_pack_id.clone()),
                generation: ptr.as_ref().map(|p| p.generation).unwrap_or(0),
                confirmed_gain_generations: ptr
                    .as_ref()
                    .map(|p| p.confirmed_gain_generations)
                    .unwrap_or(0),
                active_best_version_id: ptr.map(|p| p.active_best_version_id),
                latest_relative_gain,
                work_items_count,
                runs_count,
                unresolved_ops,
                has_presenter_view,
                infinite_mode,
                next_wake_at,
                last_wake_decision,
                cycles_completed,
                pending_inbox_count,
                latest_inbox_reply,
                runner_pid: org_st.as_ref().and_then(|o| o.runner_pid),
                workspace_root: org_st.as_ref().map(|o| o.workspace_root.clone()),
                dsh_state_dir: org_st.as_ref().and_then(|o| o.dsh_state_dir.clone()),
                lead_session_id: org_st.as_ref().and_then(|o| o.lead_session_id.clone()),
                role_count: org_st.as_ref().map(|o| o.roles.len()).unwrap_or(0),
                light_state,
                active_agents_count,
                total_agents_count,
                goal_progress_pct,
                updated_at: t.updated_at,
            });
        }

        let dsh_usage = Self::load_dsh_usage(&conn);
        Ok(FleetOverview {
            generated_at: Utc::now(),
            event_seq,
            active_release,
            tasks: cards,
            agents,
            dsh_usage,
            managed_sessions,
            work_item_anomalies,
            cache_refresh_secs: 0,
            recent_events,
        })
    }

    fn detect_work_item_anomalies(
        work_items: &[WorkItem],
        runs: &[Run],
        ops: &[Operation],
    ) -> Vec<WorkItemAnomaly> {
        let mut anomalies = Vec::new();
        for op in ops {
            let Some(ref wi_id) = op.work_item_id else {
                continue;
            };
            let Some(wi) = work_items.iter().find(|w| &w.id == wi_id) else {
                continue;
            };
            if wi.status != WorkItemStatus::Ready {
                continue;
            }
            let linked_run = op
                .run_id
                .as_deref()
                .and_then(|rid| runs.iter().find(|r| r.id == rid));
            let op_active = matches!(
                op.state,
                OperationState::Dispatching
                    | OperationState::Acknowledged
                    | OperationState::Running
                    | OperationState::Unknown
                    | OperationState::Unresolved
            );
            let run_active = linked_run.is_some_and(|r| {
                matches!(
                    r.status,
                    RunStatus::Running | RunStatus::Reserved | RunStatus::Unknown
                )
            });
            if op_active || run_active {
                anomalies.push(WorkItemAnomaly {
                    task_id: wi.task_id.clone(),
                    work_item_id: wi.id.clone(),
                    work_status: format!("{:?}", wi.status),
                    run_id: op.run_id.clone(),
                    run_status: linked_run.map(|r| format!("{:?}", r.status)),
                    operation_id: op.id.clone(),
                    operation_state: format!("{:?}", op.state),
                });
            }
        }
        anomalies
    }

    #[allow(clippy::too_many_arguments)]
    fn build_agent_graph(
        task: &Task,
        contract: Option<&GoalContract>,
        harness: Option<&HarnessRevision>,
        pointer: Option<&TaskBestPointer>,
        agents: &[Agent],
        sessions: &[Session],
        work_items: &[WorkItem],
        runs: &[Run],
        has_presenter_artifact: bool,
    ) -> AgentGraph {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        let mut seen_nodes = BTreeSet::new();
        let mut push_node = |n: AgentGraphNode| {
            if seen_nodes.insert(n.id.clone()) {
                nodes.push(n);
            }
        };

        push_node(AgentGraphNode {
            id: "plane:owner".into(),
            kind: "authority".into(),
            label: "Owner Authority".into(),
            role: Some("owner".into()),
            status: contract
                .map(|c| format!("{:?}", c.status))
                .unwrap_or_else(|| "active".into()),
            meta: serde_json::json!({
                "task_id": task.id,
                "contract_id": contract.map(|c| &c.id),
            }),
        });

        push_node(AgentGraphNode {
            id: "plane:kernel".into(),
            kind: "kernel".into(),
            label: "Trusted Kernel / Eval".into(),
            role: Some("evaluator".into()),
            status: pointer
                .map(|p| format!("gen {} CAS", p.generation))
                .unwrap_or_else(|| "ready".into()),
            meta: serde_json::json!({
                "active_best": pointer.map(|p| &p.active_best_version_id),
                "domain_pack_id": pointer.map(|p| &p.domain_pack_id),
            }),
        });

        edges.push(AgentGraphEdge {
            from: "plane:owner".into(),
            to: "plane:kernel".into(),
            label: contract
                .map(|c| format!("{} ({:?})", c.id, c.promotion_path))
                .unwrap_or_else(|| "Goal + Policy".into()),
            kind: "authority".into(),
        });

        let mut role_to_agent: Vec<(String, String)> = Vec::new();
        for ag in agents {
            let task_sessions: Vec<&Session> =
                sessions.iter().filter(|s| s.agent_id == ag.id).collect();
            let active_runs = runs.iter().filter(|r| r.agent_id == ag.id).count();
            let node_id = format!("agent:{}", ag.id);
            push_node(AgentGraphNode {
                id: node_id.clone(),
                kind: "agent".into(),
                label: ag.name.clone(),
                role: ag.roles.first().cloned(),
                status: if !ag.active {
                    "inactive".into()
                } else if !task_sessions.is_empty() {
                    format!("{:?}", task_sessions[task_sessions.len() - 1].status)
                } else {
                    "idle".into()
                },
                meta: serde_json::json!({
                    "provider_id": ag.provider_id,
                    "roles": ag.roles,
                    "sessions": task_sessions.len(),
                    "runs": active_runs,
                }),
            });
            for r in &ag.roles {
                role_to_agent.push((r.clone(), node_id.clone()));
            }
            edges.push(AgentGraphEdge {
                from: "plane:kernel".into(),
                to: node_id.clone(),
                label: format!("dispatch ({})", ag.provider_id),
                kind: "dispatch".into(),
            });
            if ag.roles.iter().any(|r| r == "presenter") {
                push_node(AgentGraphNode {
                    id: "plane:dashboard".into(),
                    kind: "dashboard".into(),
                    label: "Live Task Dashboard".into(),
                    role: Some("presenter".into()),
                    status: if has_presenter_artifact {
                        "custom_view".into()
                    } else {
                        "auto_view".into()
                    },
                    meta: serde_json::json!({ "task_id": task.id }),
                });
                edges.push(AgentGraphEdge {
                    from: node_id,
                    to: "plane:dashboard".into(),
                    label: "publish dashboard-view.json".into(),
                    kind: "present".into(),
                });
            }
        }

        if let Some(h) = harness {
            for role in &h.organization.roles {
                if role.role_id == "presenter"
                    && !role_to_agent.iter().any(|(r, _)| r == "presenter")
                {
                    let role_node = format!("role:{}", role.role_id);
                    push_node(AgentGraphNode {
                        id: role_node.clone(),
                        kind: "role".into(),
                        label: "Role: presenter".into(),
                        role: Some("presenter".into()),
                        status: if has_presenter_artifact {
                            "published".into()
                        } else {
                            "auto_synthesized".into()
                        },
                        meta: serde_json::json!({ "responsibilities": role.responsibilities }),
                    });
                    push_node(AgentGraphNode {
                        id: "plane:dashboard".into(),
                        kind: "dashboard".into(),
                        label: "Live Task Dashboard".into(),
                        role: Some("presenter".into()),
                        status: if has_presenter_artifact {
                            "custom_view".into()
                        } else {
                            "auto_view".into()
                        },
                        meta: serde_json::json!({ "task_id": task.id }),
                    });
                    edges.push(AgentGraphEdge {
                        from: "plane:kernel".into(),
                        to: role_node.clone(),
                        label: "snapshot".into(),
                        kind: "present".into(),
                    });
                    edges.push(AgentGraphEdge {
                        from: role_node,
                        to: "plane:dashboard".into(),
                        label: "render".into(),
                        kind: "present".into(),
                    });
                }
            }
        }

        for wi in work_items
            .iter()
            .rev()
            .take(12)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            let wi_node = format!("wi:{}", wi.id);
            push_node(AgentGraphNode {
                id: wi_node.clone(),
                kind: "work_item".into(),
                label: format!("{} · {}", wi.local_id, wi.title),
                role: Some(wi.role_id.clone()),
                status: format!("{:?}", wi.status),
                meta: serde_json::json!({
                    "id": wi.id,
                    "acceptance_stage": wi.acceptance_stage,
                }),
            });
            if let Some(ref ag_id) = wi.assigned_agent_id {
                let src = format!("agent:{ag_id}");
                if agents.iter().any(|a| a.id == *ag_id) {
                    edges.push(AgentGraphEdge {
                        from: src,
                        to: wi_node.clone(),
                        label: wi.role_id.clone(),
                        kind: "assigned".into(),
                    });
                }
            } else if let Some((_, ag_node)) = role_to_agent.iter().find(|(r, _)| r == &wi.role_id)
            {
                edges.push(AgentGraphEdge {
                    from: ag_node.clone(),
                    to: wi_node.clone(),
                    label: wi.role_id.clone(),
                    kind: "assigned".into(),
                });
            }
            for dep in &wi.dependencies {
                edges.push(AgentGraphEdge {
                    from: format!("wi:{dep}"),
                    to: wi_node.clone(),
                    label: "depends_on".into(),
                    kind: "dependency".into(),
                });
            }
            edges.push(AgentGraphEdge {
                from: wi_node,
                to: "plane:kernel".into(),
                label: "verify".into(),
                kind: "evaluate".into(),
            });
        }

        AgentGraph { nodes, edges }
    }

    pub fn task_snapshot(&self, task_id: &str) -> Result<TaskDashboardSnapshot, RsiError> {
        let conn = self.open_readonly()?;
        let event_seq: i64 = conn
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM events", [], |r| r.get(0))
            .map_err(|e| RsiError::StorageError(format!("query max seq: {e}")))?;

        let task_raw: Option<String> = conn
            .query_row(
                "SELECT json FROM tasks WHERE id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("query task: {e}")))?;
        let Some(traw) = task_raw else {
            return Err(RsiError::NotFound {
                entity: "Task",
                id: task_id.to_string(),
            });
        };
        let task: Task = serde_json::from_str(&traw)
            .map_err(|e| RsiError::StorageError(format!("parse task '{task_id}': {e}")))?;

        let harness: Option<HarnessRevision> = conn
            .query_row(
                "SELECT json FROM harness_revisions WHERE id = ?1",
                params![task.current_harness_rev_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load harness: {e}")))?
            .and_then(|raw| serde_json::from_str(&raw).ok());

        let contracts: Vec<GoalContract> = Self::parse_json_rows(
            &conn,
            "SELECT json FROM goal_contracts WHERE task_id = ?1 ORDER BY updated_at DESC",
            &[&task_id],
        )?;
        let goal_contract = contracts.into_iter().next();

        let best_pointer: Option<TaskBestPointer> = conn
            .query_row(
                "SELECT json FROM task_best_pointers WHERE task_id = ?1",
                params![task_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load best_pointer: {e}")))?
            .and_then(|raw| serde_json::from_str(&raw).ok());

        let loop_state: Option<TargetLoopState> = conn
            .query_row(
                "SELECT json FROM target_loop_states WHERE task_id = ?1",
                params![task_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load loop_state: {e}")))?
            .and_then(|raw| serde_json::from_str(&raw).ok());

        let work_items: Vec<WorkItem> = Self::parse_json_rows(
            &conn,
            "SELECT json FROM work_items WHERE task_id = ?1 ORDER BY rowid ASC",
            &[&task_id],
        )?;
        let runs: Vec<Run> = Self::parse_json_rows(
            &conn,
            "SELECT json FROM runs WHERE task_id = ?1 ORDER BY started_at ASC",
            &[&task_id],
        )?;
        let operations: Vec<Operation> = Self::parse_json_rows(
            &conn,
            "SELECT json FROM operations WHERE task_id = ?1 ORDER BY updated_at ASC",
            &[&task_id],
        )?;
        let target_versions: Vec<TargetVersion> = Self::parse_json_rows(
            &conn,
            "SELECT json FROM target_versions WHERE task_id = ?1 ORDER BY created_at ASC",
            &[&task_id],
        )?;
        let experiments: Vec<ExperimentRecord> = Self::parse_json_rows(
            &conn,
            "SELECT json FROM experiment_records WHERE task_id = ?1 ORDER BY created_at ASC",
            &[&task_id],
        )?;
        let escalations: Vec<EscalationRecord> = Self::parse_json_rows(
            &conn,
            "SELECT json FROM escalations WHERE task_id = ?1 ORDER BY created_at DESC",
            &[&task_id],
        )?;
        let inbox_messages = Self::load_task_messages(&conn, task_id);
        let pending_inbox_count = inbox_messages
            .iter()
            .filter(|m| m.status == TaskMessageStatus::Pending)
            .count();
        let org_state = Self::load_task_org_state(&conn, task_id);
        let agents: Vec<Agent> =
            Self::parse_json_rows(&conn, "SELECT json FROM agents ORDER BY id ASC", &[])?;
        let sessions: Vec<Session> = Self::parse_json_rows(
            &conn,
            "SELECT json FROM sessions WHERE task_id = ?1 ORDER BY updated_at ASC",
            &[&task_id],
        )?;
        let budget = Self::compute_budget_snapshot(&conn, &task)?;

        let all_events = Self::load_events(&conn, 250)?;
        let related_ids: BTreeSet<String> = std::iter::once(task.id.clone())
            .chain(work_items.iter().map(|w| w.id.clone()))
            .chain(runs.iter().map(|r| r.id.clone()))
            .chain(target_versions.iter().map(|v| v.id.clone()))
            .collect();
        let events: Vec<EventRecord> = all_events
            .into_iter()
            .filter(|ev| related_ids.contains(&ev.entity_id) || ev.payload_json.contains(&task.id))
            .rev()
            .take(80)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();

        let (presenter_view, presenter_view_source) =
            match self.read_presenter_artifact(&conn, task_id)? {
                Some(spec) => (spec, "agent_artifact".to_string()),
                None => (
                    synthesize_default_presenter_spec(
                        &task,
                        goal_contract.as_ref(),
                        best_pointer.as_ref(),
                        loop_state.as_ref(),
                        &work_items,
                        &runs,
                        &target_versions,
                        &experiments,
                        budget.as_ref(),
                    ),
                    "auto_synthesized".to_string(),
                ),
            };

        let agent_graph = Self::build_agent_graph(
            &task,
            goal_contract.as_ref(),
            harness.as_ref(),
            best_pointer.as_ref(),
            &agents,
            &sessions,
            &work_items,
            &runs,
            presenter_view_source == "agent_artifact",
        );

        let dsh_sessions = Self::load_dsh_usage(&conn)
            .map(|u| {
                if task_id == "TASK-DSH-ADMIN" || task_id == "TASK-AGENT-ADMIN" {
                    u.sessions
                } else {
                    u.sessions
                        .into_iter()
                        .filter(|s| s.task_id.as_deref() == Some(task_id))
                        .collect()
                }
            })
            .unwrap_or_default();
        let all_managed = Self::load_managed_sessions(&conn);
        let managed_sessions: Vec<ManagedSessionRecord> =
            if task_id == "TASK-DSH-ADMIN" || task_id == "TASK-AGENT-ADMIN" {
                all_managed
            } else {
                all_managed
                    .into_iter()
                    .filter(|m| {
                        m.owner_task_id.as_deref() == Some(task_id)
                            || m.shared_by_tasks.iter().any(|t| t == task_id)
                    })
                    .collect()
            };

        let work_item_anomalies = Self::detect_work_item_anomalies(&work_items, &runs, &operations);

        Ok(TaskDashboardSnapshot {
            generated_at: Utc::now(),
            event_seq,
            task,
            goal_contract,
            best_pointer,
            loop_state,
            agent_graph,
            work_items,
            runs,
            operations,
            target_versions,
            experiments,
            budget,
            escalations,
            inbox_messages,
            pending_inbox_count,
            org_state,
            dsh_sessions,
            managed_sessions,
            work_item_anomalies,
            events,
            presenter_view,
            presenter_view_source,
        })
    }
}
