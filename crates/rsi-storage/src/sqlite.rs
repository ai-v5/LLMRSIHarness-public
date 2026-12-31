use crate::blobs::BlobStore;
use chrono::{DateTime, Utc};
use rsi_core::id::new_lease_id;
use rsi_core::{
    redact_sensitive_text, scopes_overlap, Agent, AgentCharter, Artifact, ChangeProposal,
    Checkpoint, ControllerPhase, ControllerState, EscalationRecord, Evaluation, EvaluationVerdict,
    EventRecord, Evidence, ExperimentRecord, FrozenParentSnapshot, GoalContract,
    GoalContractStatus, GoalRevision, HarnessRevision, JudgeCalibrationReport, KnowledgeEntry,
    LeaseMode, LeaseRecord, ManagedSessionRecord, OnboardingCostRecord, Operation, OperationState,
    PackManifest, ProposalStatus, ProxyOutcomeRecord, ReleaseState, ResourceBudgetSpec,
    ResourceRequest, ResourceUsage, RsiError, Run, RuntimeRelease, Session, TargetLoopState,
    TargetVersion, TargetVersionState, Task, TaskBestPointer, TaskMessage, TaskMessageStatus,
    TaskOrgState, TaskRunnerConfig, VerificationStatus, WorkItem, WorkItemStatus,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const SCHEMA_VERSION: &str = "2";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetLedgerEntry {
    pub id: i64,
    pub task_id: String,
    pub run_id: Option<String>,
    pub entry_kind: String, // "reserve" | "actual" | "release"
    pub tokens: Option<u64>,
    pub cost_usd_micros: Option<u64>,
    pub wall_ms: Option<u64>,
    pub gpu_ms: Option<u64>,
    pub external_requests: Option<u64>,
    pub has_unknown: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityCheckReport {
    pub missing_artifact_blobs: Vec<String>,
    pub missing_evidence_blobs: Vec<String>,
    pub ownership_mismatches: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitDecisionResult {
    pub pointer: TaskBestPointer,
    pub promoted: bool,
    pub stale_parent_detected: bool,
}

/// Thread-safe SQLite WAL persistence store. Every state mutation writes a state row
/// and an event row inside the same SQLite transaction.
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
    db_path: PathBuf,
}

impl SqliteStore {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, RsiError> {
        let data_dir = data_dir.as_ref();
        std::fs::create_dir_all(data_dir)
            .map_err(|e| RsiError::StorageError(format!("create data_dir: {e}")))?;
        let db_path = data_dir.join("state.db");
        let conn = Connection::open(&db_path)
            .map_err(|e| RsiError::StorageError(format!("open sqlite: {e}")))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| RsiError::StorageError(format!("configure pragmas: {e}")))?;

        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path,
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>, RsiError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT value FROM schema_meta WHERE key = ?1",
            params![key],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| RsiError::StorageError(format!("get schema_meta '{key}': {e}")))
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), RsiError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )
        .map_err(|e| RsiError::StorageError(format!("set schema_meta '{key}': {e}")))?;
        Ok(())
    }

    pub fn set_meta_if_absent(&self, key: &str, value: &str) -> Result<bool, RsiError> {
        let conn = self.lock_conn()?;
        let rows = conn
            .execute(
                "INSERT OR IGNORE INTO schema_meta (key, value) VALUES (?1, ?2)",
                params![key, value],
            )
            .map_err(|e| RsiError::StorageError(format!("set_meta_if_absent '{key}': {e}")))?;
        Ok(rows > 0)
    }

    pub fn list_meta_with_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>, RsiError> {
        let conn = self.lock_conn()?;
        let pattern = format!("{prefix}%");
        let mut stmt = conn
            .prepare("SELECT key, value FROM schema_meta WHERE key LIKE ?1 ORDER BY key ASC")
            .map_err(|e| RsiError::StorageError(format!("prepare list_meta_with_prefix: {e}")))?;
        let rows = stmt
            .query_map(params![pattern], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| RsiError::StorageError(format!("query list_meta_with_prefix: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(
                row.map_err(|e| RsiError::StorageError(format!("read meta prefix row: {e}")))?,
            );
        }
        Ok(out)
    }

    pub fn read_meta_readonly(
        data_dir: impl AsRef<Path>,
        key: &str,
    ) -> Result<Option<String>, RsiError> {
        let db_path = data_dir.as_ref().join("state.db");
        if !db_path.is_file() {
            return Ok(None);
        }
        let flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&db_path, flags)
            .map_err(|e| RsiError::StorageError(format!("open sqlite read-only: {e}")))?;
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("read readonly meta '{key}': {e}")))?;
        Ok(val)
    }

    pub fn read_meta_with_prefix_readonly(
        data_dir: impl AsRef<Path>,
        prefix: &str,
    ) -> Result<Vec<(String, String)>, RsiError> {
        let db_path = data_dir.as_ref().join("state.db");
        if !db_path.is_file() {
            return Err(RsiError::NotFound {
                entity: "RuntimeStateDb",
                id: db_path.display().to_string(),
            });
        }
        let flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&db_path, flags)
            .map_err(|e| RsiError::StorageError(format!("open sqlite read-only: {e}")))?;
        let pattern = format!("{prefix}%");
        let mut stmt = conn
            .prepare("SELECT key, value FROM schema_meta WHERE key LIKE ?1 ORDER BY key ASC")
            .map_err(|e| RsiError::StorageError(format!("prepare readonly meta query: {e}")))?;
        let rows = stmt
            .query_map(params![pattern], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| RsiError::StorageError(format!("query readonly meta: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(
                row.map_err(|e| RsiError::StorageError(format!("read readonly meta row: {e}")))?,
            );
        }
        Ok(out)
    }

    pub fn read_active_release_readonly(
        data_dir: impl AsRef<Path>,
    ) -> Result<RuntimeRelease, RsiError> {
        let db_path = data_dir.as_ref().join("state.db");
        if !db_path.is_file() {
            return Err(RsiError::NotFound {
                entity: "RuntimeStateDb",
                id: db_path.display().to_string(),
            });
        }
        let flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&db_path, flags)
            .map_err(|e| RsiError::StorageError(format!("open sqlite read-only: {e}")))?;
        let mut stmt = conn
            .prepare("SELECT json FROM runtime_releases WHERE state = 'Active'")
            .map_err(|e| RsiError::StorageError(format!("prepare active release query: {e}")))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| RsiError::StorageError(format!("query active release: {e}")))?;
        let mut actives = Vec::new();
        for row in rows {
            let j =
                row.map_err(|e| RsiError::StorageError(format!("read active release row: {e}")))?;
            actives.push(Self::from_json::<RuntimeRelease>(&j)?);
        }
        if actives.len() != 1 {
            return Err(RsiError::IntegrityViolation(format!(
                "expected exactly 1 Active release in {}, found {}",
                db_path.display(),
                actives.len()
            )));
        }
        Ok(actives.into_iter().next().unwrap())
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, RsiError> {
        self.conn
            .lock()
            .map_err(|e| RsiError::StorageError(format!("sqlite mutex poisoned: {e}")))
    }

    fn init_schema(&self) -> Result<(), RsiError> {
        let conn = self.lock_conn()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tasks (
                id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                priority INTEGER NOT NULL,
                current_goal_rev_id TEXT NOT NULL,
                current_harness_rev_id TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS goal_revisions (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS harness_revisions (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS work_items (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                local_id TEXT NOT NULL,
                goal_rev_id TEXT NOT NULL,
                status TEXT NOT NULL,
                version INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL,
                UNIQUE(task_id, local_id)
            );
            CREATE TABLE IF NOT EXISTS agents (
                id TEXT PRIMARY KEY,
                provider_id TEXT NOT NULL,
                active INTEGER NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                provider_id TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS runs (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                work_item_id TEXT NOT NULL,
                goal_rev_id TEXT NOT NULL,
                status TEXT NOT NULL,
                started_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS operations (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                one_shot_strict INTEGER NOT NULL,
                state TEXT NOT NULL,
                dispatch_attempts INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ops_idempotency ON operations(idempotency_key);
            CREATE TABLE IF NOT EXISTS leases (
                id TEXT PRIMARY KEY,
                resource_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                task_id TEXT NOT NULL,
                holder_id TEXT NOT NULL,
                released INTEGER NOT NULL,
                quarantined INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS shared_resources (
                resource_id TEXT PRIMARY KEY,
                total_capacity INTEGER NOT NULL,
                used_capacity INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS budget_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT NOT NULL,
                run_id TEXT,
                entry_kind TEXT NOT NULL,
                tokens INTEGER,
                cost_usd_micros INTEGER,
                wall_ms INTEGER,
                gpu_ms INTEGER,
                external_requests INTEGER,
                has_unknown INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS artifacts (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                work_item_id TEXT NOT NULL,
                run_id TEXT NOT NULL,
                goal_rev_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS evidences (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                work_item_id TEXT NOT NULL,
                run_id TEXT,
                artifact_id TEXT,
                created_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS evaluations (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                work_item_id TEXT NOT NULL,
                goal_rev_id TEXT NOT NULL,
                eval_policy_rev_id TEXT NOT NULL,
                verdict TEXT NOT NULL,
                created_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS knowledge_entries (
                id TEXT PRIMARY KEY,
                source_task_id TEXT NOT NULL,
                category TEXT NOT NULL,
                created_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS checkpoints (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS change_proposals (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS runtime_releases (
                id TEXT PRIMARY KEY,
                state TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS target_versions (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                domain_pack_id TEXT NOT NULL,
                state TEXT NOT NULL,
                created_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_target_versions_task ON target_versions(task_id, domain_pack_id);
            CREATE TABLE IF NOT EXISTS task_best_pointers (
                task_id TEXT PRIMARY KEY,
                domain_pack_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS experiment_records (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                domain_pack_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_experiment_records_task ON experiment_records(task_id, created_at);
            CREATE TABLE IF NOT EXISTS pack_manifests (
                id TEXT PRIMARY KEY,
                domain_id TEXT NOT NULL,
                version TEXT NOT NULL,
                frozen INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pack_manifests_domain ON pack_manifests(domain_id, version);
            CREATE TABLE IF NOT EXISTS goal_contracts (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_goal_contracts_task ON goal_contracts(task_id, updated_at);
            CREATE TABLE IF NOT EXISTS proxy_outcomes (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_proxy_outcomes_task ON proxy_outcomes(task_id, observed_at);
            CREATE TABLE IF NOT EXISTS judge_calibrations (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_judge_calibrations_task ON judge_calibrations(task_id, created_at);
            CREATE TABLE IF NOT EXISTS onboarding_costs (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                generation INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_onboarding_costs_gen ON onboarding_costs(generation, created_at);
            CREATE TABLE IF NOT EXISTS agent_charters (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_agent_charters_task ON agent_charters(task_id, updated_at);
            CREATE TABLE IF NOT EXISTS escalations (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                resolved INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_escalations_task ON escalations(task_id, created_at);
            CREATE TABLE IF NOT EXISTS target_loop_states (
                task_id TEXT PRIMARY KEY,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS task_messages (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                sender TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_task_messages_task ON task_messages(task_id, status, created_at);
            CREATE TABLE IF NOT EXISTS task_runner_configs (
                task_id TEXT PRIMARY KEY,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS task_org_states (
                task_id TEXT PRIMARY KEY,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS managed_sessions (
                id TEXT PRIMARY KEY,
                class TEXT NOT NULL,
                owner_task_id TEXT,
                status TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_managed_sessions_owner ON managed_sessions(owner_task_id, status);
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_entity_seq ON events(entity_type, seq);
            CREATE INDEX IF NOT EXISTS idx_runs_task_started ON runs(task_id, started_at);
            CREATE INDEX IF NOT EXISTS idx_operations_task_state ON operations(task_id, state);
            CREATE INDEX IF NOT EXISTS idx_work_items_task_status ON work_items(task_id, status);",
        )
        .map_err(|e| RsiError::StorageError(format!("init schema: {e}")))?;

        let existing_version: Option<String> = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("check schema version: {e}")))?;

        match existing_version.as_deref() {
            None => {
                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_single_active_release ON runtime_releases(state) WHERE state = 'Active'",
                    [],
                )
                .map_err(|e| RsiError::StorageError(format!("create active release unique index: {e}")))?;
                conn.execute(
                    "INSERT INTO schema_meta (key, value) VALUES ('schema_version', ?1)",
                    params![SCHEMA_VERSION],
                )
                .map_err(|e| RsiError::StorageError(format!("insert schema version: {e}")))?;
            }
            Some("1") => {
                let mut stmt = conn.prepare("PRAGMA table_info(work_items)").map_err(|e| {
                    RsiError::StorageError(format!("inspect work_items table: {e}"))
                })?;
                let cols = stmt
                    .query_map([], |r| r.get::<_, String>(1))
                    .map_err(|e| RsiError::StorageError(format!("read work_items columns: {e}")))?;
                let mut has_local_id = false;
                for col in cols {
                    if col.map_err(|e| RsiError::StorageError(format!("column row: {e}")))?
                        == "local_id"
                    {
                        has_local_id = true;
                        break;
                    }
                }
                drop(stmt);
                if !has_local_id {
                    return Err(RsiError::StorageError(
                        "incompatible legacy v1 work_items table missing local_id column; refusing silent overwrite"
                            .to_string(),
                    ));
                }
                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_single_active_release ON runtime_releases(state) WHERE state = 'Active'",
                    [],
                )
                .map_err(|e| RsiError::StorageError(format!("migrate v1->v2 active release unique index: {e}")))?;
                conn.execute(
                    "UPDATE schema_meta SET value = ?1 WHERE key = 'schema_version'",
                    params![SCHEMA_VERSION],
                )
                .map_err(|e| RsiError::StorageError(format!("bump schema version to v2: {e}")))?;
            }
            Some(v) if v == SCHEMA_VERSION => {
                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_single_active_release ON runtime_releases(state) WHERE state = 'Active'",
                    [],
                )
                .map_err(|e| RsiError::StorageError(format!("ensure active release unique index: {e}")))?;
            }
            Some(v) => {
                return Err(RsiError::StorageError(format!(
                    "incompatible schema_version '{v}', expected '{SCHEMA_VERSION}'"
                )));
            }
        }
        Ok(())
    }

    pub fn schema_version(&self) -> Result<String, RsiError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| RsiError::StorageError(format!("read schema_version: {e}")))
    }

    /// Creates a consistent, self-contained SQLite snapshot at `dest_db_path` via `VACUUM INTO`.
    pub fn snapshot_to_file(&self, dest_db_path: &Path) -> Result<(), RsiError> {
        if dest_db_path.exists() {
            std::fs::remove_file(dest_db_path)
                .map_err(|e| RsiError::StorageError(format!("remove old snapshot: {e}")))?;
        }
        let conn = self.lock_conn()?;
        let dest_str = dest_db_path
            .to_str()
            .ok_or_else(|| RsiError::InvalidInput("non-UTF8 snapshot path".to_string()))?;
        conn.execute("VACUUM INTO ?1", params![dest_str])
            .map_err(|e| RsiError::StorageError(format!("VACUUM INTO snapshot: {e}")))?;
        Ok(())
    }

    /// Fencing check: verifies that `expected_token` matches the single Active RuntimeRelease's
    /// `dispatch_owner_token` inside an active SQLite transaction.
    fn verify_owner_token(tx: &Transaction<'_>, expected_token: &str) -> Result<(), RsiError> {
        let raw: Option<String> = tx
            .query_row(
                "SELECT json FROM runtime_releases WHERE state = 'Active' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("query active release token: {e}")))?;

        let actual_token = match raw {
            Some(j) => {
                let rel: RuntimeRelease = Self::from_json(&j)?;
                rel.dispatch_owner_token
            }
            None => None,
        };

        if actual_token.as_deref() == Some(expected_token) {
            Ok(())
        } else {
            Err(RsiError::FencingTokenMismatch {
                expected: expected_token.to_string(),
                actual: actual_token,
            })
        }
    }

    fn record_event(
        tx: &Transaction<'_>,
        entity_type: &str,
        entity_id: &str,
        event_type: &str,
        payload: &impl Serialize,
    ) -> Result<i64, RsiError> {
        let raw_json = serde_json::to_string(payload)
            .map_err(|e| RsiError::StorageError(format!("serialize event: {e}")))?;
        let clean_json = redact_sensitive_text(&raw_json);
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO events (entity_type, entity_id, event_type, payload_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![entity_type, entity_id, event_type, clean_json, now],
        )
        .map_err(|e| RsiError::StorageError(format!("insert event: {e}")))?;
        Ok(tx.last_insert_rowid())
    }

    fn to_json<T: Serialize>(value: &T) -> Result<String, RsiError> {
        serde_json::to_string(value)
            .map_err(|e| RsiError::StorageError(format!("serialize entity: {e}")))
    }

    fn from_json<T: DeserializeOwned>(json: &str) -> Result<T, RsiError> {
        serde_json::from_str(json)
            .map_err(|e| RsiError::StorageError(format!("deserialize entity: {e}")))
    }

    pub fn latest_event_seq(&self) -> Result<i64, RsiError> {
        let conn = self.lock_conn()?;
        let seq: Option<i64> = conn
            .query_row("SELECT MAX(seq) FROM events", [], |row| row.get(0))
            .map_err(|e| RsiError::StorageError(format!("latest event seq: {e}")))?;
        Ok(seq.unwrap_or(0))
    }

    fn map_event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventRecord> {
        let created_raw: String = row.get(5)?;
        let created_at = DateTime::parse_from_rfc3339(&created_raw)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        Ok(EventRecord {
            seq: row.get(0)?,
            entity_type: row.get(1)?,
            entity_id: row.get(2)?,
            event_type: row.get(3)?,
            payload_json: row.get(4)?,
            created_at,
        })
    }

    pub fn list_events(&self, limit: usize) -> Result<Vec<EventRecord>, RsiError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, entity_type, entity_id, event_type, payload_json, created_at
                 FROM events ORDER BY seq DESC LIMIT ?1",
            )
            .map_err(|e| RsiError::StorageError(format!("prepare list_events: {e}")))?;
        let rows = stmt
            .query_map(params![limit as i64], Self::map_event_row)
            .map_err(|e| RsiError::StorageError(format!("query list_events: {e}")))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| RsiError::StorageError(format!("row list_events: {e}")))?);
        }
        Ok(out)
    }

    /// Incremental event cursor: fetch events strictly after `after_seq` in ascending `seq` order.
    pub fn list_events_since(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> Result<Vec<EventRecord>, RsiError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, entity_type, entity_id, event_type, payload_json, created_at
                 FROM events WHERE seq > ?1 ORDER BY seq ASC LIMIT ?2",
            )
            .map_err(|e| RsiError::StorageError(format!("prepare list_events_since: {e}")))?;
        let rows = stmt
            .query_map(params![after_seq, limit.max(1) as i64], Self::map_event_row)
            .map_err(|e| RsiError::StorageError(format!("query list_events_since: {e}")))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| RsiError::StorageError(format!("row list_events_since: {e}")))?);
        }
        Ok(out)
    }

    // ---- Tasks & Revisions ----

    pub fn create_task_with_revisions(
        &self,
        task: &Task,
        goal_rev: &GoalRevision,
        harness_rev: &HarnessRevision,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;

        let goal_json = Self::to_json(goal_rev)?;
        tx.execute(
            "INSERT INTO goal_revisions (id, task_id, version, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                goal_rev.id,
                goal_rev.task_id,
                goal_rev.version,
                goal_rev.created_at.to_rfc3339(),
                goal_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert goal_rev: {e}")))?;
        Self::record_event(&tx, "GoalRevision", &goal_rev.id, "Created", goal_rev)?;

        let harness_json = Self::to_json(harness_rev)?;
        tx.execute(
            "INSERT INTO harness_revisions (id, task_id, version, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                harness_rev.id,
                harness_rev.task_id,
                harness_rev.version,
                harness_rev.created_at.to_rfc3339(),
                harness_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert harness_rev: {e}")))?;
        Self::record_event(
            &tx,
            "HarnessRevision",
            &harness_rev.id,
            "Created",
            harness_rev,
        )?;

        let task_json = Self::to_json(task)?;
        tx.execute(
            "INSERT INTO tasks (id, status, priority, current_goal_rev_id, current_harness_rev_id, updated_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                task.id,
                format!("{:?}", task.status),
                task.priority,
                task.current_goal_rev_id,
                task.current_harness_rev_id,
                task.updated_at.to_rfc3339(),
                task_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert task: {e}")))?;
        Self::record_event(&tx, "Task", &task.id, "Created", task)?;

        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit task: {e}")))?;
        Ok(())
    }

    pub fn upsert_task(&self, task: &Task, event_type: &str) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let task_json = Self::to_json(task)?;
        tx.execute(
            "INSERT INTO tasks (id, status, priority, current_goal_rev_id, current_harness_rev_id, updated_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
               status = excluded.status,
               priority = excluded.priority,
               current_goal_rev_id = excluded.current_goal_rev_id,
               current_harness_rev_id = excluded.current_harness_rev_id,
               updated_at = excluded.updated_at,
               json = excluded.json",
            params![
                task.id,
                format!("{:?}", task.status),
                task.priority,
                task.current_goal_rev_id,
                task.current_harness_rev_id,
                task.updated_at.to_rfc3339(),
                task_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert task: {e}")))?;
        Self::record_event(&tx, "Task", &task.id, event_type, task)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit upsert_task: {e}")))?;
        Ok(())
    }

    pub fn insert_goal_revision(&self, rev: &GoalRevision) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(rev)?;
        tx.execute(
            "INSERT INTO goal_revisions (id, task_id, version, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rev.id,
                rev.task_id,
                rev.version,
                rev.created_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert goal_revision: {e}")))?;
        Self::record_event(&tx, "GoalRevision", &rev.id, "Created", rev)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit goal_revision: {e}")))?;
        Ok(())
    }

    pub fn insert_harness_revision(&self, rev: &HarnessRevision) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(rev)?;
        tx.execute(
            "INSERT INTO harness_revisions (id, task_id, version, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rev.id,
                rev.task_id,
                rev.version,
                rev.created_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert harness_revision: {e}")))?;
        Self::record_event(&tx, "HarnessRevision", &rev.id, "Created", rev)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit harness_revision: {e}")))?;
        Ok(())
    }

    pub fn get_task(&self, id: &str) -> Result<Task, RsiError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row("SELECT json FROM tasks WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get task: {e}")))?;
        match json {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "Task",
                id: id.to_string(),
            }),
        }
    }

    pub fn list_tasks(&self) -> Result<Vec<Task>, RsiError> {
        self.list_json_rows("SELECT json FROM tasks ORDER BY priority DESC, id ASC")
    }

    pub fn get_goal_revision(&self, id: &str) -> Result<GoalRevision, RsiError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT json FROM goal_revisions WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get goal_revision: {e}")))?;
        match json {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "GoalRevision",
                id: id.to_string(),
            }),
        }
    }

    pub fn list_goal_revisions(&self, task_id: &str) -> Result<Vec<GoalRevision>, RsiError> {
        self.list_json_rows_with_param(
            "SELECT json FROM goal_revisions WHERE task_id = ?1 ORDER BY version ASC",
            task_id,
        )
    }

    pub fn get_harness_revision(&self, id: &str) -> Result<HarnessRevision, RsiError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT json FROM harness_revisions WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get harness_revision: {e}")))?;
        match json {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "HarnessRevision",
                id: id.to_string(),
            }),
        }
    }

    pub fn list_harness_revisions(&self, task_id: &str) -> Result<Vec<HarnessRevision>, RsiError> {
        self.list_json_rows_with_param(
            "SELECT json FROM harness_revisions WHERE task_id = ?1 ORDER BY version ASC",
            task_id,
        )
    }

    // ---- WorkItems ----

    pub fn insert_work_item(&self, item: &WorkItem) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin insert work_item tx: {e}")))?;
        let json = Self::to_json(item)?;
        let res = tx.execute(
            "INSERT INTO work_items (id, task_id, local_id, goal_rev_id, status, version, updated_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                item.id,
                item.task_id,
                item.local_id,
                item.goal_rev_id,
                format!("{:?}", item.status),
                item.version as i64,
                item.updated_at.to_rfc3339(),
                json
            ],
        );
        if let Err(e) = res {
            return Err(RsiError::InvalidInput(format!(
                "work item ({}, {}) already exists or violates uniqueness: {e}",
                item.task_id, item.local_id
            )));
        }
        Self::record_event(&tx, "WorkItem", &item.id, "Created", item)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit insert_work_item: {e}")))?;
        Ok(())
    }

    pub fn upsert_work_item(&self, item: &WorkItem, event_type: &str) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(item)?;
        let rows = tx
            .execute(
                "UPDATE work_items
                 SET goal_rev_id = ?3, status = ?4, version = ?5, updated_at = ?6, json = ?7
                 WHERE id = ?1 AND task_id = ?2",
                params![
                    item.id,
                    item.task_id,
                    item.goal_rev_id,
                    format!("{:?}", item.status),
                    item.version as i64,
                    item.updated_at.to_rfc3339(),
                    json
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("update work_item: {e}")))?;
        if rows == 0 {
            tx.execute(
                "INSERT INTO work_items (id, task_id, local_id, goal_rev_id, status, version, updated_at, json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    item.id,
                    item.task_id,
                    item.local_id,
                    item.goal_rev_id,
                    format!("{:?}", item.status),
                    item.version as i64,
                    item.updated_at.to_rfc3339(),
                    json
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("insert work_item: {e}")))?;
        }
        Self::record_event(&tx, "WorkItem", &item.id, event_type, item)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit work_item: {e}")))?;
        Ok(())
    }

    pub fn conditional_update_work_item(
        &self,
        item: &WorkItem,
        expected_version: u64,
        expected_status: Option<WorkItemStatus>,
        event_type: &str,
    ) -> Result<bool, RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin conditional work_item tx: {e}")))?;
        let json = Self::to_json(item)?;
        let rows = match expected_status {
            Some(st) => {
                tx.execute(
                    "UPDATE work_items
                     SET goal_rev_id = ?4, status = ?5, version = ?6, updated_at = ?7, json = ?8
                     WHERE id = ?1 AND task_id = ?2 AND version = ?3 AND status = ?9",
                    params![
                        item.id,
                        item.task_id,
                        expected_version as i64,
                        item.goal_rev_id,
                        format!("{:?}", item.status),
                        item.version as i64,
                        item.updated_at.to_rfc3339(),
                        json,
                        format!("{:?}", st)
                    ],
                )
                .map_err(|e| RsiError::StorageError(format!("conditional update work_item: {e}")))?
            }
            None => {
                tx.execute(
                    "UPDATE work_items
                     SET goal_rev_id = ?4, status = ?5, version = ?6, updated_at = ?7, json = ?8
                     WHERE id = ?1 AND task_id = ?2 AND version = ?3",
                    params![
                        item.id,
                        item.task_id,
                        expected_version as i64,
                        item.goal_rev_id,
                        format!("{:?}", item.status),
                        item.version as i64,
                        item.updated_at.to_rfc3339(),
                        json
                    ],
                )
                .map_err(|e| RsiError::StorageError(format!("conditional update work_item: {e}")))?
            }
        };
        if rows == 1 {
            Self::record_event(&tx, "WorkItem", &item.id, event_type, item)?;
        }
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit conditional work_item: {e}")))?;
        Ok(rows == 1)
    }

    pub fn get_work_item(&self, id: &str) -> Result<WorkItem, RsiError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT json FROM work_items WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get work_item: {e}")))?;
        match json {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "WorkItem",
                id: id.to_string(),
            }),
        }
    }

    pub fn get_work_item_by_local_id(
        &self,
        task_id: &str,
        local_id: &str,
    ) -> Result<WorkItem, RsiError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT json FROM work_items WHERE task_id = ?1 AND local_id = ?2",
                params![task_id, local_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get work_item_by_local_id: {e}")))?;
        match json {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "WorkItem",
                id: format!("{task_id}/{local_id}"),
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn atomic_claim_work_item(
        &self,
        work_item_id: &str,
        task_id: &str,
        expected_owner_token: &str,
        run_id: &str,
        agent_id: &str,
        max_concurrency: u32,
        resource_requests: &[ResourceRequest],
        budget_spec: &ResourceBudgetSpec,
        budget_estimate: &ResourceUsage,
    ) -> Result<(WorkItem, Vec<LeaseRecord>), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin atomic claim tx: {e}")))?;

        Self::verify_owner_token(&tx, expected_owner_token)?;

        let raw: Option<String> = tx
            .query_row(
                "SELECT json FROM work_items WHERE id = ?1 AND task_id = ?2",
                params![work_item_id, task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load work_item for claim: {e}")))?;

        let mut wi: WorkItem = match raw {
            Some(j) => Self::from_json(&j)?,
            None => {
                return Err(RsiError::NotFound {
                    entity: "WorkItem",
                    id: work_item_id.to_string(),
                })
            }
        };

        if wi.status != WorkItemStatus::Ready {
            return Err(RsiError::InvalidStateTransition {
                entity: "WorkItem",
                id: wi.id,
                from: format!("{:?}", wi.status),
                to: "InProgress".to_string(),
            });
        }

        let active_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM work_items WHERE task_id = ?1 AND status = 'InProgress'",
                params![task_id],
                |r| r.get(0),
            )
            .map_err(|e| RsiError::StorageError(format!("count InProgress items: {e}")))?;
        if active_count >= max_concurrency.max(1) as i64 {
            return Err(RsiError::CapacityUnavailable {
                resource: format!("task:{task_id}:concurrency"),
                detail: format!("InProgress={active_count} >= max_concurrency={max_concurrency}"),
            });
        }

        let mut acquired_leases = Vec::new();
        for req in resource_requests {
            let lease = LeaseRecord {
                id: new_lease_id(),
                resource_id: req.resource_id.clone(),
                scope: req.scope.clone(),
                mode: req.mode,
                holder_id: run_id.to_string(),
                task_id: task_id.to_string(),
                expires_at: Utc::now() + chrono::Duration::milliseconds(req.ttl_ms as i64),
                released: false,
                quarantined: false,
            };
            Self::acquire_lease_in_tx(&tx, &lease)?;
            acquired_leases.push(lease);
        }

        Self::reserve_budget_in_tx(&tx, task_id, run_id, budget_spec, budget_estimate)?;

        wi.version += 1;
        wi.status = WorkItemStatus::InProgress;
        wi.assigned_agent_id = Some(agent_id.to_string());
        wi.claimed_run_id = Some(run_id.to_string());
        wi.updated_at = Utc::now();

        let wi_json = Self::to_json(&wi)?;
        tx.execute(
            "UPDATE work_items
             SET goal_rev_id = ?3, status = ?4, version = ?5, updated_at = ?6, json = ?7
             WHERE id = ?1 AND task_id = ?2",
            params![
                wi.id,
                wi.task_id,
                wi.goal_rev_id,
                format!("{:?}", wi.status),
                wi.version as i64,
                wi.updated_at.to_rfc3339(),
                wi_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("claim update work_item: {e}")))?;
        Self::record_event(&tx, "WorkItem", &wi.id, "Started", &wi)?;

        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit atomic_claim_work_item: {e}")))?;
        Ok((wi, acquired_leases))
    }

    /// Atomically commits a GoalRevision, updates the parent Task pointer, and updates affected WorkItems.
    pub fn atomic_commit_goal_revision(
        &self,
        task: &Task,
        goal_rev: &GoalRevision,
        updated_work_items: &[WorkItem],
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin atomic goal rev tx: {e}")))?;

        let goal_json = Self::to_json(goal_rev)?;
        tx.execute(
            "INSERT INTO goal_revisions (id, task_id, version, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                goal_rev.id,
                goal_rev.task_id,
                goal_rev.version,
                goal_rev.created_at.to_rfc3339(),
                goal_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert goal_rev: {e}")))?;
        Self::record_event(&tx, "GoalRevision", &goal_rev.id, "Created", goal_rev)?;

        let task_json = Self::to_json(task)?;
        tx.execute(
            "UPDATE tasks SET status = ?2, priority = ?3, current_goal_rev_id = ?4, current_harness_rev_id = ?5, updated_at = ?6, json = ?7 WHERE id = ?1",
            params![
                task.id,
                format!("{:?}", task.status),
                task.priority,
                task.current_goal_rev_id,
                task.current_harness_rev_id,
                task.updated_at.to_rfc3339(),
                task_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("update task goal_rev: {e}")))?;
        Self::record_event(&tx, "Task", &task.id, "GoalRevised", task)?;

        for wi in updated_work_items {
            let wi_json = Self::to_json(wi)?;
            tx.execute(
                "UPDATE work_items SET goal_rev_id = ?2, status = ?3, version = ?4, updated_at = ?5, json = ?6 WHERE id = ?1 AND task_id = ?7",
                params![
                    wi.id,
                    wi.goal_rev_id,
                    format!("{:?}", wi.status),
                    wi.version as i64,
                    wi.updated_at.to_rfc3339(),
                    wi_json,
                    wi.task_id
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("update work_item on goal rev: {e}")))?;
            Self::record_event(&tx, "WorkItem", &wi.id, "RevisionImpactUpdated", wi)?;
        }

        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit atomic goal rev: {e}")))?;
        Ok(())
    }

    /// Atomically commits a HarnessRevision, updates the parent Task pointer, and updates affected WorkItems.
    pub fn atomic_commit_harness_revision(
        &self,
        task: &Task,
        harness_rev: &HarnessRevision,
        updated_work_items: &[WorkItem],
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin atomic harness rev tx: {e}")))?;

        let h_json = Self::to_json(harness_rev)?;
        tx.execute(
            "INSERT INTO harness_revisions (id, task_id, version, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                harness_rev.id,
                harness_rev.task_id,
                harness_rev.version,
                harness_rev.created_at.to_rfc3339(),
                h_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert harness_rev: {e}")))?;
        Self::record_event(
            &tx,
            "HarnessRevision",
            &harness_rev.id,
            "Created",
            harness_rev,
        )?;

        let task_json = Self::to_json(task)?;
        tx.execute(
            "UPDATE tasks SET status = ?2, priority = ?3, current_goal_rev_id = ?4, current_harness_rev_id = ?5, updated_at = ?6, json = ?7 WHERE id = ?1",
            params![
                task.id,
                format!("{:?}", task.status),
                task.priority,
                task.current_goal_rev_id,
                task.current_harness_rev_id,
                task.updated_at.to_rfc3339(),
                task_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("update task harness_rev: {e}")))?;
        Self::record_event(&tx, "Task", &task.id, "HarnessRevised", task)?;

        for wi in updated_work_items {
            let wi_json = Self::to_json(wi)?;
            tx.execute(
                "UPDATE work_items SET goal_rev_id = ?2, status = ?3, version = ?4, updated_at = ?5, json = ?6 WHERE id = ?1 AND task_id = ?7",
                params![
                    wi.id,
                    wi.goal_rev_id,
                    format!("{:?}", wi.status),
                    wi.version as i64,
                    wi.updated_at.to_rfc3339(),
                    wi_json,
                    wi.task_id
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("update work_item on harness rev: {e}")))?;
            Self::record_event(&tx, "WorkItem", &wi.id, "RevisionImpactUpdated", wi)?;
        }

        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit atomic harness rev: {e}")))?;
        Ok(())
    }

    pub fn list_work_items_for_task(&self, task_id: &str) -> Result<Vec<WorkItem>, RsiError> {
        self.list_json_rows_with_param(
            "SELECT json FROM work_items WHERE task_id = ?1 ORDER BY rowid ASC",
            task_id,
        )
    }

    pub fn list_all_work_items(&self) -> Result<Vec<WorkItem>, RsiError> {
        self.list_json_rows("SELECT json FROM work_items ORDER BY rowid ASC")
    }

    // ---- Agents, Sessions, Runs ----

    pub fn upsert_agent(&self, agent: &Agent, event_type: &str) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(agent)?;
        tx.execute(
            "INSERT INTO agents (id, provider_id, active, json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
               provider_id = excluded.provider_id,
               active = excluded.active,
               json = excluded.json",
            params![agent.id, agent.provider_id, agent.active as i64, json],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert agent: {e}")))?;
        Self::record_event(&tx, "Agent", &agent.id, event_type, agent)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit agent: {e}")))?;
        Ok(())
    }

    pub fn get_agent(&self, id: &str) -> Result<Agent, RsiError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row("SELECT json FROM agents WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get agent: {e}")))?;
        match json {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "Agent",
                id: id.to_string(),
            }),
        }
    }

    pub fn list_agents(&self) -> Result<Vec<Agent>, RsiError> {
        self.list_json_rows("SELECT json FROM agents ORDER BY id ASC")
    }

    pub fn upsert_session(&self, session: &Session, event_type: &str) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(session)?;
        tx.execute(
            "INSERT INTO sessions (id, task_id, agent_id, provider_id, status, updated_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
               provider_id = excluded.provider_id,
               status = excluded.status,
               updated_at = excluded.updated_at,
               json = excluded.json",
            params![
                session.id,
                session.task_id,
                session.agent_id,
                session.provider_id,
                format!("{:?}", session.status),
                session.updated_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert session: {e}")))?;
        Self::record_event(&tx, "Session", &session.id, event_type, session)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit session: {e}")))?;
        Ok(())
    }

    pub fn list_sessions(&self) -> Result<Vec<Session>, RsiError> {
        self.list_json_rows("SELECT json FROM sessions ORDER BY rowid ASC")
    }

    pub fn upsert_run(&self, run: &Run, event_type: &str) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(run)?;
        tx.execute(
            "INSERT INTO runs (id, task_id, work_item_id, goal_rev_id, status, started_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
               status = excluded.status,
               json = excluded.json",
            params![
                run.id,
                run.task_id,
                run.work_item_id,
                run.goal_rev_id,
                format!("{:?}", run.status),
                run.started_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert run: {e}")))?;
        Self::record_event(&tx, "Run", &run.id, event_type, run)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit run: {e}")))?;
        Ok(())
    }

    pub fn get_run(&self, id: &str) -> Result<Run, RsiError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row("SELECT json FROM runs WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get run: {e}")))?;
        match json {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "Run",
                id: id.to_string(),
            }),
        }
    }

    pub fn list_runs_for_task(&self, task_id: &str) -> Result<Vec<Run>, RsiError> {
        self.list_json_rows_with_param(
            "SELECT json FROM runs WHERE task_id = ?1 ORDER BY started_at ASC",
            task_id,
        )
    }

    pub fn list_all_runs(&self) -> Result<Vec<Run>, RsiError> {
        self.list_json_rows("SELECT json FROM runs ORDER BY started_at ASC")
    }

    // ---- Operations (External Side-Effect Ledger) ----

    pub fn insert_operation(&self, op: &Operation) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(op)?;
        tx.execute(
            "INSERT INTO operations (id, task_id, idempotency_key, one_shot_strict, state, dispatch_attempts, updated_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                op.id,
                op.task_id,
                op.idempotency_key,
                op.one_shot_strict as i64,
                format!("{:?}", op.state),
                op.dispatch_attempts,
                op.updated_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert operation: {e}")))?;
        Self::record_event(&tx, "Operation", &op.id, "Prepared", op)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit insert_operation: {e}")))?;
        Ok(())
    }

    pub fn update_operation(&self, op: &Operation, event_type: &str) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(op)?;
        tx.execute(
            "UPDATE operations SET state = ?2, dispatch_attempts = ?3, updated_at = ?4, json = ?5 WHERE id = ?1",
            params![
                op.id,
                format!("{:?}", op.state),
                op.dispatch_attempts,
                op.updated_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("update operation: {e}")))?;
        Self::record_event(&tx, "Operation", &op.id, event_type, op)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit update_operation: {e}")))?;
        Ok(())
    }

    /// Atomically checks fencing token, one-shot eligibility, and persists `Dispatching` intent before any remote call.
    pub fn begin_operation_dispatch(
        &self,
        op_id: &str,
        provider_id: &str,
        expected_owner_token: &str,
        actual_payload_digest: &str,
    ) -> Result<Operation, RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin immediate tx: {e}")))?;

        Self::verify_owner_token(&tx, expected_owner_token)?;

        let raw: Option<String> = tx
            .query_row(
                "SELECT json FROM operations WHERE id = ?1",
                params![op_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load op for dispatch: {e}")))?;

        let mut op: Operation = match raw {
            Some(j) => Self::from_json(&j)?,
            None => {
                return Err(RsiError::NotFound {
                    entity: "Operation",
                    id: op_id.to_string(),
                })
            }
        };

        if op.input_digest != actual_payload_digest {
            return Err(RsiError::IntegrityViolation(format!(
                "operation '{}' payload digest mismatch (registered {}, actual {})",
                op.id, op.input_digest, actual_payload_digest
            )));
        }

        if op.state != OperationState::Prepared {
            return Err(RsiError::OneShotResendBlocked {
                op_id: op.id,
                idempotency_key: op.idempotency_key,
                reason: format!("operation is already in state {:?}", op.state),
            });
        }

        let strict_prior: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM operations
                 WHERE idempotency_key = ?1
                   AND one_shot_strict = 1
                   AND (dispatch_attempts > 0 OR state != 'Prepared')",
                params![op.idempotency_key],
                |r| r.get(0),
            )
            .map_err(|e| RsiError::StorageError(format!("check strict idempotency_key: {e}")))?;
        if strict_prior > 0 {
            return Err(RsiError::OneShotResendBlocked {
                op_id: op.id,
                idempotency_key: op.idempotency_key,
                reason: "a strict one-shot operation with the same idempotency_key was already dispatched"
                    .to_string(),
            });
        }

        if op.one_shot_strict {
            if op.dispatch_attempts > 0 {
                return Err(RsiError::OneShotResendBlocked {
                    op_id: op.id,
                    idempotency_key: op.idempotency_key,
                    reason: format!("dispatch_attempts is already {}", op.dispatch_attempts),
                });
            }

            let prior_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM operations
                     WHERE idempotency_key = ?1
                       AND (dispatch_attempts > 0 OR state != 'Prepared')",
                    params![op.idempotency_key],
                    |r| r.get(0),
                )
                .map_err(|e| RsiError::StorageError(format!("check idempotency_key: {e}")))?;
            if prior_count > 0 {
                return Err(RsiError::OneShotResendBlocked {
                    op_id: op.id,
                    idempotency_key: op.idempotency_key,
                    reason:
                        "another operation with the same idempotency_key was already dispatched"
                            .to_string(),
                });
            }
        }

        // Only update provider_id while still in Prepared with 0 attempts.
        if op.provider_id != provider_id {
            op.provider_id = provider_id.to_string();
        }
        op.state = OperationState::Dispatching;
        op.dispatch_attempts += 1;
        op.updated_at = Utc::now();

        let json = Self::to_json(&op)?;
        tx.execute(
            "UPDATE operations SET state = ?2, dispatch_attempts = ?3, updated_at = ?4, json = ?5 WHERE id = ?1",
            params![
                op.id,
                format!("{:?}", op.state),
                op.dispatch_attempts,
                op.updated_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("mark Dispatching: {e}")))?;
        Self::record_event(&tx, "Operation", &op.id, "DispatchIntentPersisted", &op)?;

        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit Dispatching: {e}")))?;
        Ok(op)
    }

    pub fn get_operation(&self, id: &str) -> Result<Operation, RsiError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT json FROM operations WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get operation: {e}")))?;
        match json {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "Operation",
                id: id.to_string(),
            }),
        }
    }

    pub fn list_operations(&self, task_id: Option<&str>) -> Result<Vec<Operation>, RsiError> {
        match task_id {
            Some(tid) => self.list_json_rows_with_param(
                "SELECT json FROM operations WHERE task_id = ?1 ORDER BY rowid ASC",
                tid,
            ),
            None => self.list_json_rows("SELECT json FROM operations ORDER BY rowid ASC"),
        }
    }

    // ---- Leases & Shared Resources ----

    pub fn configure_shared_resource(
        &self,
        resource_id: &str,
        total_capacity: u64,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        tx.execute(
            "INSERT INTO shared_resources (resource_id, total_capacity, used_capacity)
             VALUES (?1, ?2, 0)
             ON CONFLICT(resource_id) DO UPDATE SET total_capacity = excluded.total_capacity",
            params![resource_id, total_capacity as i64],
        )
        .map_err(|e| RsiError::StorageError(format!("configure shared_resource: {e}")))?;
        Self::record_event(
            &tx,
            "SharedResource",
            resource_id,
            "Configured",
            &serde_json::json!({"resource_id": resource_id, "total_capacity": total_capacity}),
        )?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit shared_resource: {e}")))?;
        Ok(())
    }

    pub fn get_shared_resource_capacity(
        &self,
        resource_id: &str,
    ) -> Result<Option<(u64, u64)>, RsiError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT total_capacity, used_capacity FROM shared_resources WHERE resource_id = ?1",
            params![resource_id],
            |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
        )
        .optional()
        .map_err(|e| RsiError::StorageError(format!("get shared_resource: {e}")))
    }

    pub fn acquire_lease(&self, lease: &LeaseRecord) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin lease tx: {e}")))?;
        Self::acquire_lease_in_tx(&tx, lease)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit lease: {e}")))?;
        Ok(())
    }

    fn acquire_lease_in_tx(tx: &Transaction<'_>, lease: &LeaseRecord) -> Result<(), RsiError> {
        let now = Utc::now();
        let mut stmt = tx
            .prepare(
                "SELECT json FROM leases
                 WHERE resource_id = ?1 AND released = 0",
            )
            .map_err(|e| RsiError::StorageError(format!("prepare active leases: {e}")))?;
        let existing_rows = stmt
            .query_map(params![lease.resource_id], |r| r.get::<_, String>(0))
            .map_err(|e| RsiError::StorageError(format!("query active leases: {e}")))?;
        let mut active = Vec::new();
        for row in existing_rows {
            let j = row.map_err(|e| RsiError::StorageError(format!("lease row: {e}")))?;
            let rec: LeaseRecord = Self::from_json(&j)?;
            if (rec.quarantined
                || rec.expires_at > now
                || matches!(rec.mode, LeaseMode::ExclusiveWrite))
                && scopes_overlap(&rec.scope, &lease.scope)
            {
                active.push(rec);
            }
        }
        drop(stmt);

        if active.iter().any(|l| l.quarantined) {
            return Err(RsiError::LeaseConflict {
                resource: lease.resource_id.clone(),
                scope: lease.scope.clone(),
                detail: "resource scope is quarantined pending recovery verification".to_string(),
            });
        }

        match lease.mode {
            LeaseMode::SharedRead => {
                if active
                    .iter()
                    .any(|l| matches!(l.mode, LeaseMode::ExclusiveWrite))
                {
                    return Err(RsiError::LeaseConflict {
                        resource: lease.resource_id.clone(),
                        scope: lease.scope.clone(),
                        detail: "exclusive write lease already active or unconfirmed".to_string(),
                    });
                }
            }
            LeaseMode::ExclusiveWrite => {
                if !active.is_empty() {
                    return Err(RsiError::LeaseConflict {
                        resource: lease.resource_id.clone(),
                        scope: lease.scope.clone(),
                        detail: format!(
                            "{} active/unreleased lease(s) conflict with ExclusiveWrite",
                            active.len()
                        ),
                    });
                }
            }
            LeaseMode::Capacity(units) => {
                let cap: Option<(i64, i64)> = tx
                    .query_row(
                        "SELECT total_capacity, used_capacity FROM shared_resources WHERE resource_id = ?1",
                        params![lease.resource_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| RsiError::StorageError(format!("check capacity: {e}")))?;
                let (total, used) = cap.ok_or_else(|| RsiError::CapacityUnavailable {
                    resource: lease.resource_id.clone(),
                    detail: "shared resource not registered".to_string(),
                })?;
                if used + (units as i64) > total {
                    return Err(RsiError::CapacityUnavailable {
                        resource: lease.resource_id.clone(),
                        detail: format!(
                            "requested {units} exceeds remaining capacity {} of {total}",
                            total - used
                        ),
                    });
                }
                tx.execute(
                    "UPDATE shared_resources SET used_capacity = used_capacity + ?2 WHERE resource_id = ?1",
                    params![lease.resource_id, units as i64],
                )
                .map_err(|e| RsiError::StorageError(format!("reserve capacity: {e}")))?;
            }
        }

        let json = Self::to_json(lease)?;
        tx.execute(
            "INSERT INTO leases (id, resource_id, scope, task_id, holder_id, released, quarantined, expires_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                lease.id,
                lease.resource_id,
                lease.scope,
                lease.task_id,
                lease.holder_id,
                lease.released as i64,
                lease.quarantined as i64,
                lease.expires_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert lease: {e}")))?;
        Self::record_event(tx, "Lease", &lease.id, "Acquired", lease)?;
        Ok(())
    }

    pub fn renew_lease(
        &self,
        lease_id: &str,
        new_expires_at: DateTime<Utc>,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin renew_lease tx: {e}")))?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT json FROM leases WHERE id = ?1",
                params![lease_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load lease for renew: {e}")))?;
        let mut lease: LeaseRecord = match raw {
            Some(j) => Self::from_json(&j)?,
            None => {
                return Err(RsiError::NotFound {
                    entity: "Lease",
                    id: lease_id.to_string(),
                })
            }
        };
        if lease.released || lease.quarantined {
            return Err(RsiError::InvalidStateTransition {
                entity: "Lease",
                id: lease.id,
                from: if lease.released {
                    "Released"
                } else {
                    "Quarantined"
                }
                .to_string(),
                to: "Renewed".to_string(),
            });
        }
        lease.expires_at = new_expires_at;
        let json = Self::to_json(&lease)?;
        tx.execute(
            "UPDATE leases SET expires_at = ?2, json = ?3 WHERE id = ?1",
            params![lease.id, lease.expires_at.to_rfc3339(), json],
        )
        .map_err(|e| RsiError::StorageError(format!("update renewed lease: {e}")))?;
        Self::record_event(&tx, "Lease", &lease.id, "Renewed", &lease)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit renew_lease: {e}")))?;
        Ok(())
    }

    pub fn release_lease(&self, lease_id: &str) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin release_lease tx: {e}")))?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT json FROM leases WHERE id = ?1",
                params![lease_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load lease: {e}")))?;
        let mut lease: LeaseRecord = match raw {
            Some(j) => Self::from_json(&j)?,
            None => return Ok(()),
        };
        if !lease.released {
            lease.released = true;
            if let LeaseMode::Capacity(units) = lease.mode {
                tx.execute(
                    "UPDATE shared_resources SET used_capacity = MAX(0, used_capacity - ?2) WHERE resource_id = ?1",
                    params![lease.resource_id, units as i64],
                )
                .map_err(|e| RsiError::StorageError(format!("release capacity: {e}")))?;
            }
            let json = Self::to_json(&lease)?;
            tx.execute(
                "UPDATE leases SET released = 1, json = ?2 WHERE id = ?1",
                params![lease.id, json],
            )
            .map_err(|e| RsiError::StorageError(format!("update lease released: {e}")))?;
            Self::record_event(&tx, "Lease", &lease.id, "Released", &lease)?;
        }
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit release_lease: {e}")))?;
        Ok(())
    }

    pub fn update_lease(&self, lease: &LeaseRecord, event_type: &str) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin update_lease tx: {e}")))?;
        let json = Self::to_json(lease)?;
        tx.execute(
            "UPDATE leases SET released = ?2, quarantined = ?3, json = ?4 WHERE id = ?1",
            params![
                lease.id,
                lease.released as i64,
                lease.quarantined as i64,
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("update lease: {e}")))?;
        Self::record_event(&tx, "Lease", &lease.id, event_type, lease)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit update_lease: {e}")))?;
        Ok(())
    }

    pub fn list_leases(&self) -> Result<Vec<LeaseRecord>, RsiError> {
        self.list_json_rows("SELECT json FROM leases ORDER BY expires_at ASC")
    }

    pub fn release_leases_for_holder(&self, holder_id: &str) -> Result<usize, RsiError> {
        let leases = self.list_leases()?;
        let mut count = 0usize;
        for lease in leases {
            if !lease.released && lease.holder_id == holder_id {
                self.release_lease(&lease.id)?;
                count += 1;
            }
        }
        Ok(count)
    }

    pub fn quarantine_leases_for_holders(
        &self,
        holder_ids: &[String],
    ) -> Result<Vec<String>, RsiError> {
        let leases = self.list_leases()?;
        let mut scopes = Vec::new();
        for mut lease in leases {
            if !lease.released
                && !lease.quarantined
                && holder_ids.iter().any(|h| h == &lease.holder_id)
            {
                lease.quarantined = true;
                self.update_lease(&lease, "QuarantinedByHolder")?;
                scopes.push(format!("{}:{}", lease.resource_id, lease.scope));
            }
        }
        Ok(scopes)
    }

    // ---- Budget Ledger ----

    pub fn append_budget_entry(
        &self,
        task_id: &str,
        run_id: Option<&str>,
        entry_kind: &str,
        usage: &ResourceUsage,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin budget tx: {e}")))?;
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO budget_ledger
             (task_id, run_id, entry_kind, tokens, cost_usd_micros, wall_ms, gpu_ms, external_requests, has_unknown, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                task_id,
                run_id,
                entry_kind,
                usage.tokens.measured_or_none().map(|v| v as i64),
                usage.cost_usd_micros.measured_or_none().map(|v| v as i64),
                usage.wall_ms.measured_or_none().map(|v| v as i64),
                usage.gpu_ms.measured_or_none().map(|v| v as i64),
                usage.external_requests.measured_or_none().map(|v| v as i64),
                usage.has_unknown() as i64,
                now
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert budget_ledger: {e}")))?;
        Self::record_event(
            &tx,
            "BudgetLedger",
            task_id,
            entry_kind,
            &serde_json::json!({
                "task_id": task_id,
                "run_id": run_id,
                "entry_kind": entry_kind,
                "usage": usage,
            }),
        )?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit budget_ledger: {e}")))?;
        Ok(())
    }

    pub fn reserve_budget(
        &self,
        task_id: &str,
        reservation_id: &str,
        spec: &ResourceBudgetSpec,
        estimate: &ResourceUsage,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin reserve_budget tx: {e}")))?;
        Self::reserve_budget_in_tx(&tx, task_id, reservation_id, spec, estimate)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit reserve_budget: {e}")))?;
        Ok(())
    }

    fn reserve_budget_in_tx(
        tx: &Transaction<'_>,
        task_id: &str,
        reservation_id: &str,
        spec: &ResourceBudgetSpec,
        estimate: &ResourceUsage,
    ) -> Result<(), RsiError> {
        let mut stmt = tx
            .prepare(
                "SELECT entry_kind, tokens, cost_usd_micros, wall_ms, gpu_ms, external_requests, has_unknown
                 FROM budget_ledger WHERE task_id = ?1",
            )
            .map_err(|e| RsiError::StorageError(format!("prepare reserve check: {e}")))?;
        let rows = stmt
            .query_map(params![task_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<i64>>(1)?.unwrap_or(0) as u64,
                    r.get::<_, Option<i64>>(2)?.unwrap_or(0) as u64,
                    r.get::<_, Option<i64>>(3)?.unwrap_or(0) as u64,
                    r.get::<_, Option<i64>>(4)?.unwrap_or(0) as u64,
                    r.get::<_, Option<i64>>(5)?.unwrap_or(0) as u64,
                    r.get::<_, i64>(6)? != 0,
                ))
            })
            .map_err(|e| RsiError::StorageError(format!("query reserve check: {e}")))?;

        let mut tok = 0u64;
        let mut cost = 0u64;
        let mut wall = 0u64;
        let mut gpu = 0u64;
        let mut ext = 0u64;
        let mut any_unknown = false;
        for r in rows {
            let (kind, t, c, w, g, e_req, unk) =
                r.map_err(|e| RsiError::StorageError(format!("row reserve check: {e}")))?;
            if kind == "actual" || kind == "reserve" {
                tok = tok.saturating_add(t);
                cost = cost.saturating_add(c);
                wall = wall.saturating_add(w);
                gpu = gpu.saturating_add(g);
                ext = ext.saturating_add(e_req);
                if kind == "actual" && unk {
                    any_unknown = true;
                }
            }
        }
        drop(stmt);

        if spec.block_on_unknown_usage && any_unknown {
            return Err(RsiError::BudgetExceeded(format!(
                "task '{task_id}' has unknown prior usage and policy blocks further dispatch"
            )));
        }

        let est_tok = estimate.tokens.measured_or_none().unwrap_or(0);
        let est_cost = estimate.cost_usd_micros.measured_or_none().unwrap_or(0);
        let est_wall = estimate.wall_ms.measured_or_none().unwrap_or(0);
        let est_gpu = estimate.gpu_ms.measured_or_none().unwrap_or(0);
        let est_ext = estimate.external_requests.measured_or_none().unwrap_or(0);

        if let Some(lim) = spec.max_tokens {
            if tok.saturating_add(est_tok) > lim {
                return Err(RsiError::BudgetExceeded(format!(
                    "task '{task_id}' token usage+reserved ({tok}) + est ({est_tok}) > limit {lim}"
                )));
            }
        }
        if let Some(lim) = spec.max_cost_usd_micros {
            if cost.saturating_add(est_cost) > lim {
                return Err(RsiError::BudgetExceeded(format!(
                    "task '{task_id}' cost ({cost}) + est ({est_cost}) > limit {lim}"
                )));
            }
        }
        if let Some(lim) = spec.max_wall_ms {
            if wall.saturating_add(est_wall) > lim {
                return Err(RsiError::BudgetExceeded(format!(
                    "task '{task_id}' wall_ms ({wall}) + est ({est_wall}) > limit {lim}"
                )));
            }
        }
        if let Some(lim) = spec.max_gpu_ms {
            if gpu.saturating_add(est_gpu) > lim {
                return Err(RsiError::BudgetExceeded(format!(
                    "task '{task_id}' gpu_ms ({gpu}) + est ({est_gpu}) > limit {lim}"
                )));
            }
        }
        if let Some(lim) = spec.max_external_requests {
            if ext.saturating_add(est_ext) > lim {
                return Err(RsiError::BudgetExceeded(format!(
                    "task '{task_id}' external_requests ({ext}) + est ({est_ext}) > limit {lim}"
                )));
            }
        }

        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO budget_ledger
             (task_id, run_id, entry_kind, tokens, cost_usd_micros, wall_ms, gpu_ms, external_requests, has_unknown, created_at)
             VALUES (?1, ?2, 'reserve', ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                task_id,
                reservation_id,
                estimate.tokens.measured_or_none().map(|v| v as i64),
                estimate.cost_usd_micros.measured_or_none().map(|v| v as i64),
                estimate.wall_ms.measured_or_none().map(|v| v as i64),
                estimate.gpu_ms.measured_or_none().map(|v| v as i64),
                estimate.external_requests.measured_or_none().map(|v| v as i64),
                estimate.has_unknown() as i64,
                now
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert budget reserve: {e}")))?;
        Self::record_event(
            tx,
            "BudgetLedger",
            task_id,
            "Reserved",
            &serde_json::json!({ "reservation_id": reservation_id, "estimate": estimate }),
        )?;
        Ok(())
    }

    pub fn settle_budget_reservation(
        &self,
        task_id: &str,
        reservation_id: &str,
        actual_run_id: Option<&str>,
        actual_usage: &ResourceUsage,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin settle_budget tx: {e}")))?;
        tx.execute(
            "DELETE FROM budget_ledger WHERE task_id = ?1 AND run_id = ?2 AND entry_kind = 'reserve'",
            params![task_id, reservation_id],
        )
        .map_err(|e| RsiError::StorageError(format!("delete budget reserve: {e}")))?;

        if let Some(rid) = actual_run_id {
            let existing: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM budget_ledger WHERE task_id = ?1 AND run_id = ?2 AND entry_kind = 'actual'",
                    params![task_id, rid],
                    |r| r.get(0),
                )
                .map_err(|e| RsiError::StorageError(format!("check existing budget actual: {e}")))?;
            if existing > 0 {
                tx.commit().map_err(|e| {
                    RsiError::StorageError(format!("commit idempotent settle: {e}"))
                })?;
                return Ok(());
            }
        }

        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO budget_ledger
             (task_id, run_id, entry_kind, tokens, cost_usd_micros, wall_ms, gpu_ms, external_requests, has_unknown, created_at)
             VALUES (?1, ?2, 'actual', ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                task_id,
                actual_run_id,
                actual_usage.tokens.measured_or_none().map(|v| v as i64),
                actual_usage.cost_usd_micros.measured_or_none().map(|v| v as i64),
                actual_usage.wall_ms.measured_or_none().map(|v| v as i64),
                actual_usage.gpu_ms.measured_or_none().map(|v| v as i64),
                actual_usage.external_requests.measured_or_none().map(|v| v as i64),
                actual_usage.has_unknown() as i64,
                now
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert settled actual: {e}")))?;
        Self::record_event(
            &tx,
            "BudgetLedger",
            task_id,
            "Settled",
            &serde_json::json!({ "reservation_id": reservation_id, "run_id": actual_run_id, "usage": actual_usage }),
        )?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit settle_budget: {e}")))?;
        Ok(())
    }

    pub fn release_budget_reservation(
        &self,
        task_id: &str,
        reservation_id: &str,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin release_reserve tx: {e}")))?;
        tx.execute(
            "DELETE FROM budget_ledger WHERE task_id = ?1 AND run_id = ?2 AND entry_kind = 'reserve'",
            params![task_id, reservation_id],
        )
        .map_err(|e| RsiError::StorageError(format!("release budget reserve: {e}")))?;
        Self::record_event(
            &tx,
            "BudgetLedger",
            task_id,
            "ReservationReleased",
            &serde_json::json!({ "reservation_id": reservation_id }),
        )?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit release_reserve: {e}")))?;
        Ok(())
    }

    pub fn list_budget_entries(&self, task_id: &str) -> Result<Vec<BudgetLedgerEntry>, RsiError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, task_id, run_id, entry_kind, tokens, cost_usd_micros, wall_ms, gpu_ms, external_requests, has_unknown, created_at
                 FROM budget_ledger WHERE task_id = ?1 ORDER BY id ASC",
            )
            .map_err(|e| RsiError::StorageError(format!("prepare budget_ledger: {e}")))?;
        let rows = stmt
            .query_map(params![task_id], |r| {
                let created_raw: String = r.get(10)?;
                let created_at = DateTime::parse_from_rfc3339(&created_raw)
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now());
                Ok(BudgetLedgerEntry {
                    id: r.get(0)?,
                    task_id: r.get(1)?,
                    run_id: r.get(2)?,
                    entry_kind: r.get(3)?,
                    tokens: r.get::<_, Option<i64>>(4)?.map(|v| v as u64),
                    cost_usd_micros: r.get::<_, Option<i64>>(5)?.map(|v| v as u64),
                    wall_ms: r.get::<_, Option<i64>>(6)?.map(|v| v as u64),
                    gpu_ms: r.get::<_, Option<i64>>(7)?.map(|v| v as u64),
                    external_requests: r.get::<_, Option<i64>>(8)?.map(|v| v as u64),
                    has_unknown: r.get::<_, i64>(9)? != 0,
                    created_at,
                })
            })
            .map_err(|e| RsiError::StorageError(format!("query budget_ledger: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| RsiError::StorageError(format!("row budget_ledger: {e}")))?);
        }
        Ok(out)
    }

    // ---- Artifacts, Evidences, Evaluations ----

    pub fn insert_artifact(&self, artifact: &Artifact) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(artifact)?;
        tx.execute(
            "INSERT INTO artifacts (id, task_id, work_item_id, run_id, goal_rev_id, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                artifact.id,
                artifact.task_id,
                artifact.work_item_id,
                artifact.run_id,
                artifact.goal_rev_id,
                artifact.created_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert artifact: {e}")))?;
        Self::record_event(&tx, "Artifact", &artifact.id, "Recorded", artifact)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit artifact: {e}")))?;
        Ok(())
    }

    pub fn list_artifacts_for_work_item(
        &self,
        work_item_id: &str,
    ) -> Result<Vec<Artifact>, RsiError> {
        self.list_json_rows_with_param(
            "SELECT json FROM artifacts WHERE work_item_id = ?1 ORDER BY created_at ASC",
            work_item_id,
        )
    }

    pub fn list_all_artifacts(&self) -> Result<Vec<Artifact>, RsiError> {
        self.list_json_rows("SELECT json FROM artifacts ORDER BY created_at ASC")
    }

    pub fn insert_evidence(&self, ev: &Evidence) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(ev)?;
        tx.execute(
            "INSERT INTO evidences (id, task_id, work_item_id, run_id, artifact_id, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                ev.id,
                ev.task_id,
                ev.work_item_id,
                ev.run_id,
                ev.artifact_id,
                ev.created_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert evidence: {e}")))?;
        Self::record_event(&tx, "Evidence", &ev.id, "Recorded", ev)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit evidence: {e}")))?;
        Ok(())
    }

    pub fn update_evidence(&self, ev: &Evidence, event_type: &str) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(ev)?;
        let changed = tx
            .execute(
                "UPDATE evidences SET json = ?2 WHERE id = ?1 AND task_id = ?3",
                params![ev.id, json, ev.task_id],
            )
            .map_err(|e| RsiError::StorageError(format!("update evidence: {e}")))?;
        if changed != 1 {
            return Err(RsiError::IntegrityViolation(
                "evidence identity changed".into(),
            ));
        }
        Self::record_event(&tx, "Evidence", &ev.id, event_type, ev)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit update_evidence: {e}")))?;
        Ok(())
    }

    pub fn list_evidences_for_work_item(
        &self,
        work_item_id: &str,
    ) -> Result<Vec<Evidence>, RsiError> {
        self.list_json_rows_with_param(
            "SELECT json FROM evidences WHERE work_item_id = ?1 ORDER BY created_at ASC",
            work_item_id,
        )
    }

    pub fn list_evidences_for_task(&self, task_id: &str) -> Result<Vec<Evidence>, RsiError> {
        self.list_json_rows_with_param(
            "SELECT json FROM evidences WHERE task_id = ?1 ORDER BY created_at ASC",
            task_id,
        )
    }

    pub fn list_all_evidences(&self) -> Result<Vec<Evidence>, RsiError> {
        self.list_json_rows("SELECT json FROM evidences ORDER BY created_at ASC")
    }

    pub fn insert_evaluation(&self, eval: &Evaluation) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(eval)?;
        tx.execute(
            "INSERT INTO evaluations (id, task_id, work_item_id, goal_rev_id, eval_policy_rev_id, verdict, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                eval.id,
                eval.task_id,
                eval.work_item_id,
                eval.goal_rev_id,
                eval.eval_policy_rev_id,
                format!("{:?}", eval.verdict),
                eval.created_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert evaluation: {e}")))?;
        Self::record_event(&tx, "Evaluation", &eval.id, "Recorded", eval)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit evaluation: {e}")))?;
        Ok(())
    }

    pub fn list_evaluations_for_task(&self, task_id: &str) -> Result<Vec<Evaluation>, RsiError> {
        self.list_json_rows_with_param(
            "SELECT json FROM evaluations WHERE task_id = ?1 ORDER BY created_at ASC",
            task_id,
        )
    }

    // ---- Knowledge, Checkpoints, Proposals, Releases ----

    pub fn insert_knowledge_entry(&self, entry: &KnowledgeEntry) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(entry)?;
        tx.execute(
            "INSERT INTO knowledge_entries (id, source_task_id, category, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                entry.id,
                entry.source_task_id,
                format!("{:?}", entry.category),
                entry.created_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert knowledge: {e}")))?;
        Self::record_event(&tx, "KnowledgeEntry", &entry.id, "Recorded", entry)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit knowledge: {e}")))?;
        Ok(())
    }

    pub fn get_knowledge_entry(&self, id: &str) -> Result<KnowledgeEntry, RsiError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT json FROM knowledge_entries WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get knowledge: {e}")))?;
        match json {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "KnowledgeEntry",
                id: id.to_string(),
            }),
        }
    }

    pub fn list_all_knowledge(&self) -> Result<Vec<KnowledgeEntry>, RsiError> {
        self.list_json_rows("SELECT json FROM knowledge_entries ORDER BY created_at ASC")
    }

    pub fn insert_checkpoint(&self, cp: &Checkpoint) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(cp)?;
        tx.execute(
            "INSERT INTO checkpoints (id, task_id, created_at, json) VALUES (?1, ?2, ?3, ?4)",
            params![cp.id, cp.task_id, cp.created_at.to_rfc3339(), json],
        )
        .map_err(|e| RsiError::StorageError(format!("insert checkpoint: {e}")))?;
        Self::record_event(&tx, "Checkpoint", &cp.id, "Saved", cp)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit checkpoint: {e}")))?;
        Ok(())
    }

    pub fn list_checkpoints_for_task(&self, task_id: &str) -> Result<Vec<Checkpoint>, RsiError> {
        self.list_json_rows_with_param(
            "SELECT json FROM checkpoints WHERE task_id = ?1 ORDER BY created_at ASC",
            task_id,
        )
    }

    pub fn upsert_change_proposal(
        &self,
        prop: &ChangeProposal,
        event_type: &str,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(prop)?;
        tx.execute(
            "INSERT INTO change_proposals (id, task_id, status, updated_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               status = excluded.status,
               updated_at = excluded.updated_at,
               json = excluded.json",
            params![
                prop.id,
                prop.task_id,
                format!("{:?}", prop.status),
                prop.updated_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert proposal: {e}")))?;
        Self::record_event(&tx, "ChangeProposal", &prop.id, event_type, prop)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit proposal: {e}")))?;
        Ok(())
    }

    pub fn get_change_proposal(&self, id: &str) -> Result<ChangeProposal, RsiError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT json FROM change_proposals WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get proposal: {e}")))?;
        match json {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "ChangeProposal",
                id: id.to_string(),
            }),
        }
    }

    pub fn list_change_proposals(&self) -> Result<Vec<ChangeProposal>, RsiError> {
        self.list_json_rows("SELECT json FROM change_proposals ORDER BY rowid ASC")
    }

    pub fn upsert_runtime_release(
        &self,
        rel: &RuntimeRelease,
        event_type: &str,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| RsiError::StorageError(format!("begin tx: {e}")))?;
        let json = Self::to_json(rel)?;
        tx.execute(
            "INSERT INTO runtime_releases (id, state, updated_at, json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
               state = excluded.state,
               updated_at = excluded.updated_at,
               json = excluded.json",
            params![
                rel.id,
                format!("{:?}", rel.state),
                rel.updated_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert release: {e}")))?;
        Self::record_event(&tx, "RuntimeRelease", &rel.id, event_type, rel)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit release: {e}")))?;
        Ok(())
    }

    pub fn get_runtime_release(&self, id: &str) -> Result<RuntimeRelease, RsiError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT json FROM runtime_releases WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get release: {e}")))?;
        match json {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "RuntimeRelease",
                id: id.to_string(),
            }),
        }
    }

    pub fn list_runtime_releases(&self) -> Result<Vec<RuntimeRelease>, RsiError> {
        self.list_json_rows("SELECT json FROM runtime_releases ORDER BY rowid ASC")
    }

    pub fn conditional_update_runtime_release(
        &self,
        rel: &RuntimeRelease,
        expected_state: ReleaseState,
        event_type: &str,
    ) -> Result<bool, RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin conditional release tx: {e}")))?;
        let json = Self::to_json(rel)?;
        let rows = tx
            .execute(
                "UPDATE runtime_releases SET state = ?2, updated_at = ?3, json = ?4 WHERE id = ?1 AND state = ?5",
                params![
                    rel.id,
                    format!("{:?}", rel.state),
                    rel.updated_at.to_rfc3339(),
                    json,
                    format!("{:?}", expected_state),
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("conditional update release: {e}")))?;
        if rows == 1 {
            Self::record_event(&tx, "RuntimeRelease", &rel.id, event_type, rel)?;
        }
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit conditional release: {e}")))?;
        Ok(rows == 1)
    }

    /// Atomically switches `prev_active` -> Stable and `next_active` -> Active, plus updates `proposal`.
    pub fn atomic_switch_release(
        &self,
        prev_active: &RuntimeRelease,
        expected_prev_owner_token: &str,
        next_active: &RuntimeRelease,
        proposal: &ChangeProposal,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin switch tx: {e}")))?;

        Self::verify_owner_token(&tx, expected_prev_owner_token)?;

        let prev_json = Self::to_json(prev_active)?;
        let prev_rows = tx
            .execute(
                "UPDATE runtime_releases SET state = ?2, updated_at = ?3, json = ?4 WHERE id = ?1 AND state = 'Active'",
                params![
                    prev_active.id,
                    format!("{:?}", prev_active.state),
                    prev_active.updated_at.to_rfc3339(),
                    prev_json
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("demote prev release: {e}")))?;
        if prev_rows != 1 {
            return Err(RsiError::InvalidStateTransition {
                entity: "RuntimeRelease",
                id: prev_active.id.clone(),
                from: "NonActive".to_string(),
                to: "Stable".to_string(),
            });
        }
        Self::record_event(
            &tx,
            "RuntimeRelease",
            &prev_active.id,
            "SupersededToStable",
            prev_active,
        )?;

        let next_json = Self::to_json(next_active)?;
        let next_rows = tx
            .execute(
                "UPDATE runtime_releases SET state = ?2, updated_at = ?3, json = ?4 WHERE id = ?1 AND state = 'ShadowVerified'",
                params![
                    next_active.id,
                    format!("{:?}", next_active.state),
                    next_active.updated_at.to_rfc3339(),
                    next_json
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("activate candidate release: {e}")))?;
        if next_rows != 1 {
            return Err(RsiError::InvalidStateTransition {
                entity: "RuntimeRelease",
                id: next_active.id.clone(),
                from: "NonShadowVerified".to_string(),
                to: "Active".to_string(),
            });
        }
        Self::record_event(
            &tx,
            "RuntimeRelease",
            &next_active.id,
            "ControlledSwitchActivated",
            next_active,
        )?;

        let prop_json = Self::to_json(proposal)?;
        tx.execute(
            "UPDATE change_proposals SET status = ?2, updated_at = ?3, json = ?4 WHERE id = ?1",
            params![
                proposal.id,
                format!("{:?}", proposal.status),
                proposal.updated_at.to_rfc3339(),
                prop_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("adopt proposal: {e}")))?;
        Self::record_event(&tx, "ChangeProposal", &proposal.id, "Adopted", proposal)?;

        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit atomic_switch_release: {e}")))?;
        Ok(())
    }

    /// Atomically rolls back from `displaced_active` to `restored_target`, updating optional proposal.
    pub fn atomic_rollback_release(
        &self,
        displaced_active: &RuntimeRelease,
        restored_target: &RuntimeRelease,
        proposal_opt: Option<&ChangeProposal>,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin rollback tx: {e}")))?;

        let disp_json = Self::to_json(displaced_active)?;
        let disp_rows = tx
            .execute(
                "UPDATE runtime_releases SET state = ?2, updated_at = ?3, json = ?4 WHERE id = ?1 AND state = 'Active'",
                params![
                    displaced_active.id,
                    format!("{:?}", displaced_active.state),
                    displaced_active.updated_at.to_rfc3339(),
                    disp_json
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("rollback displaced release: {e}")))?;
        if disp_rows != 1 {
            return Err(RsiError::InvalidStateTransition {
                entity: "RuntimeRelease",
                id: displaced_active.id.clone(),
                from: "NonActive".to_string(),
                to: "RolledBack".to_string(),
            });
        }
        Self::record_event(
            &tx,
            "RuntimeRelease",
            &displaced_active.id,
            "RolledBackFrom",
            displaced_active,
        )?;

        if let Some(prop) = proposal_opt {
            let prop_json = Self::to_json(prop)?;
            tx.execute(
                "UPDATE change_proposals SET status = ?2, updated_at = ?3, json = ?4 WHERE id = ?1",
                params![
                    prop.id,
                    format!("{:?}", prop.status),
                    prop.updated_at.to_rfc3339(),
                    prop_json
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("rollback proposal: {e}")))?;
            Self::record_event(&tx, "ChangeProposal", &prop.id, "RolledBack", prop)?;
        }

        let rest_json = Self::to_json(restored_target)?;
        let rest_rows = tx
            .execute(
                "UPDATE runtime_releases SET state = ?2, updated_at = ?3, json = ?4 WHERE id = ?1 AND state = 'Stable'",
                params![
                    restored_target.id,
                    format!("{:?}", restored_target.state),
                    restored_target.updated_at.to_rfc3339(),
                    rest_json
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("restore target release: {e}")))?;
        if rest_rows != 1 {
            return Err(RsiError::InvalidStateTransition {
                entity: "RuntimeRelease",
                id: restored_target.id.clone(),
                from: "NonStable".to_string(),
                to: "Active".to_string(),
            });
        }
        Self::record_event(
            &tx,
            "RuntimeRelease",
            &restored_target.id,
            "RollbackRestored",
            restored_target,
        )?;

        let controller_rows: Vec<(String, String)> = {
            let mut stmt = tx
                .prepare("SELECT key, value FROM schema_meta WHERE key LIKE 'controller_state:%'")
                .map_err(|e| {
                    RsiError::StorageError(format!("prepare controller rollback query: {e}"))
                })?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| RsiError::StorageError(format!("query controller rollback: {e}")))?;
            let mut collected = Vec::new();
            for row in rows {
                collected.push(row.map_err(|e| {
                    RsiError::StorageError(format!("read controller rollback row: {e}"))
                })?);
            }
            collected
        };

        for (key, raw_val) in controller_rows {
            let Ok(mut st) = serde_json::from_str::<ControllerState>(&raw_val) else {
                continue;
            };
            let matches_displaced = st.active_release_id == displaced_active.id
                || st
                    .pending_handoff
                    .as_ref()
                    .is_some_and(|h| h.to_release_id == displaced_active.id);
            if matches_displaced {
                if let Some(ref pending) = st.pending_handoff {
                    st.generation = pending.from_generation;
                }
                st.pending_handoff = None;
                st.rejected_candidate_commit_shas.clear();
                st.active_release_id = restored_target.id.clone();
                st.active_binary_sha256 = restored_target.binary_sha256.clone();
                st.active_commit_sha = restored_target.commit_sha.clone();
                st.current_candidate_release_id = None;
                st.current_proposal_id = None;
                st.current_work_item_id = None;
                st.current_candidate_worktree = None;
                st.current_candidate_branch = None;
                st.current_candidate_commit_sha = None;
                st.consecutive_no_gain = st.consecutive_no_gain.saturating_add(1);
                st.phase = ControllerPhase::Observe;
                st.stop_reason = None;
                st.next_wake_condition = None;
                st.last_error = displaced_active.decision_reason.clone();
                st.updated_at = Utc::now();
                let updated_json = Self::to_json(&st)?;
                tx.execute(
                    "INSERT INTO schema_meta (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![key, updated_json],
                )
                .map_err(|e| {
                    RsiError::StorageError(format!("rollback controller state '{key}': {e}"))
                })?;
                Self::record_event(
                    &tx,
                    "ControllerState",
                    &st.task_id,
                    "ControllerStateRolledBack",
                    &st,
                )?;
            }
        }

        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit atomic_rollback_release: {e}")))?;
        Ok(())
    }

    // ---- General RSI TargetVersions, TaskBestPointers & ExperimentRecords ----

    pub fn upsert_target_version(
        &self,
        tv: &TargetVersion,
        event_type: &str,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin upsert target_version tx: {e}")))?;
        let json = Self::to_json(tv)?;
        tx.execute(
            "INSERT INTO target_versions (id, task_id, domain_pack_id, state, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET state = excluded.state, json = excluded.json",
            params![
                tv.id,
                tv.task_id,
                tv.domain_pack_id,
                format!("{:?}", tv.state),
                tv.created_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert target_version: {e}")))?;
        Self::record_event(&tx, "TargetVersion", &tv.id, event_type, tv)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit upsert target_version: {e}")))?;
        Ok(())
    }

    pub fn get_target_version(&self, id: &str) -> Result<TargetVersion, RsiError> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM target_versions WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get target_version: {e}")))?;
        match raw {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "TargetVersion",
                id: id.to_string(),
            }),
        }
    }

    pub fn list_target_versions_for_task(
        &self,
        task_id: &str,
    ) -> Result<Vec<TargetVersion>, RsiError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT json FROM target_versions WHERE task_id = ?1 ORDER BY rowid ASC")
            .map_err(|e| RsiError::StorageError(format!("prepare list target_versions: {e}")))?;
        let rows = stmt
            .query_map(params![task_id], |r| r.get::<_, String>(0))
            .map_err(|e| RsiError::StorageError(format!("query target_versions: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let j = row.map_err(|e| RsiError::StorageError(format!("read target_version: {e}")))?;
            out.push(Self::from_json(&j)?);
        }
        Ok(out)
    }

    pub fn init_task_best_pointer(
        &self,
        baseline: &TargetVersion,
        ptr: &TaskBestPointer,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin init_task_best_pointer tx: {e}")))?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT task_id FROM task_best_pointers WHERE task_id = ?1",
                params![ptr.task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("check existing best pointer: {e}")))?;
        if existing.is_some() {
            return Err(RsiError::InvalidStateTransition {
                entity: "TaskBestPointer",
                id: ptr.task_id.clone(),
                from: "Initialized".to_string(),
                to: "Initialize".to_string(),
            });
        }
        let tv_json = Self::to_json(baseline)?;
        tx.execute(
            "INSERT INTO target_versions (id, task_id, domain_pack_id, state, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                baseline.id,
                baseline.task_id,
                baseline.domain_pack_id,
                format!("{:?}", baseline.state),
                baseline.created_at.to_rfc3339(),
                tv_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert baseline target_version: {e}")))?;
        Self::record_event(
            &tx,
            "TargetVersion",
            &baseline.id,
            "BaselineInitialized",
            baseline,
        )?;

        let ptr_json = Self::to_json(ptr)?;
        tx.execute(
            "INSERT INTO task_best_pointers (task_id, domain_pack_id, version, updated_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                ptr.task_id,
                ptr.domain_pack_id,
                ptr.version as i64,
                ptr.updated_at.to_rfc3339(),
                ptr_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert task_best_pointer: {e}")))?;
        Self::record_event(&tx, "TaskBestPointer", &ptr.task_id, "Initialized", ptr)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit init_task_best_pointer: {e}")))?;
        Ok(())
    }

    pub fn get_task_best_pointer(
        &self,
        task_id: &str,
    ) -> Result<Option<TaskBestPointer>, RsiError> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM task_best_pointers WHERE task_id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get task_best_pointer: {e}")))?;
        match raw {
            Some(j) => Ok(Some(Self::from_json(&j)?)),
            None => Ok(None),
        }
    }

    pub fn atomic_promote_target_version(
        &self,
        expected_parent_version_id: &str,
        expected_ptr_version: u64,
        candidate: &TargetVersion,
        gain_confirmed: bool,
    ) -> Result<TaskBestPointer, RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| {
                RsiError::StorageError(format!("begin atomic_promote_target_version tx: {e}"))
            })?;

        let ptr_raw: Option<String> = tx
            .query_row(
                "SELECT json FROM task_best_pointers WHERE task_id = ?1",
                params![candidate.task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load task_best_pointer: {e}")))?;
        let mut ptr: TaskBestPointer = match ptr_raw {
            Some(j) => Self::from_json(&j)?,
            None => {
                return Err(RsiError::NotFound {
                    entity: "TaskBestPointer",
                    id: candidate.task_id.clone(),
                })
            }
        };

        if ptr.version != expected_ptr_version
            || ptr.active_best_version_id != expected_parent_version_id
        {
            return Err(RsiError::RevisionMismatch(format!(
                "stale candidate '{}' expected parent={} ptr_version={}, current active_best={} ptr_version={}",
                candidate.id,
                expected_parent_version_id,
                expected_ptr_version,
                ptr.active_best_version_id,
                ptr.version
            )));
        }

        let old_raw: String = tx
            .query_row(
                "SELECT json FROM target_versions WHERE id = ?1",
                params![expected_parent_version_id],
                |r| r.get(0),
            )
            .map_err(|e| RsiError::StorageError(format!("load old best target_version: {e}")))?;
        let mut old_best: TargetVersion = Self::from_json(&old_raw)?;
        old_best.state = TargetVersionState::Superseded;
        old_best.updated_at = Utc::now();
        let old_json = Self::to_json(&old_best)?;
        tx.execute(
            "UPDATE target_versions SET state = ?2, json = ?3 WHERE id = ?1",
            params![old_best.id, format!("{:?}", old_best.state), old_json],
        )
        .map_err(|e| RsiError::StorageError(format!("demote old best target_version: {e}")))?;
        Self::record_event(&tx, "TargetVersion", &old_best.id, "Superseded", &old_best)?;

        let mut promoted = candidate.clone();
        promoted.state = TargetVersionState::ActiveBest;
        promoted.updated_at = Utc::now();
        let promoted_json = Self::to_json(&promoted)?;
        tx.execute(
            "INSERT INTO target_versions (id, task_id, domain_pack_id, state, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET state = excluded.state, json = excluded.json",
            params![
                promoted.id,
                promoted.task_id,
                promoted.domain_pack_id,
                format!("{:?}", promoted.state),
                promoted.created_at.to_rfc3339(),
                promoted_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("promote target_version: {e}")))?;
        Self::record_event(
            &tx,
            "TargetVersion",
            &promoted.id,
            "PromotedActiveBest",
            &promoted,
        )?;

        ptr.previous_stable_version_id = Some(old_best.id.clone());
        ptr.active_best_version_id = promoted.id.clone();
        ptr.active_best_sha256 = promoted.content_sha256.clone();
        ptr.generation = ptr.generation.saturating_add(1);
        if gain_confirmed {
            ptr.confirmed_gain_generations = ptr.confirmed_gain_generations.saturating_add(1);
        }
        ptr.version = ptr.version.saturating_add(1);
        ptr.updated_at = Utc::now();
        let new_ptr_json = Self::to_json(&ptr)?;
        let rows = tx
            .execute(
                "UPDATE task_best_pointers SET version = ?2, updated_at = ?3, json = ?4
                 WHERE task_id = ?1 AND version = ?5",
                params![
                    ptr.task_id,
                    ptr.version as i64,
                    ptr.updated_at.to_rfc3339(),
                    new_ptr_json,
                    expected_ptr_version as i64
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("cas update task_best_pointer: {e}")))?;
        if rows != 1 {
            return Err(RsiError::RevisionMismatch(
                "concurrent modification while promoting task_best_pointer".to_string(),
            ));
        }
        Self::record_event(&tx, "TaskBestPointer", &ptr.task_id, "Promoted", &ptr)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit promote target_version: {e}")))?;
        Ok(ptr)
    }

    pub fn atomic_rollback_target_version(
        &self,
        task_id: &str,
        target_version_id: &str,
        reason: &str,
    ) -> Result<TaskBestPointer, RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| {
                RsiError::StorageError(format!("begin atomic_rollback_target_version tx: {e}"))
            })?;

        let ptr_raw: Option<String> = tx
            .query_row(
                "SELECT json FROM task_best_pointers WHERE task_id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load task_best_pointer: {e}")))?;
        let mut ptr: TaskBestPointer = match ptr_raw {
            Some(j) => Self::from_json(&j)?,
            None => {
                return Err(RsiError::NotFound {
                    entity: "TaskBestPointer",
                    id: task_id.to_string(),
                })
            }
        };

        if ptr.active_best_version_id == target_version_id {
            return Err(RsiError::InvalidInput(
                "target version is already ActiveBest".to_string(),
            ));
        }

        let cur_raw: String = tx
            .query_row(
                "SELECT json FROM target_versions WHERE id = ?1 AND task_id = ?2",
                params![ptr.active_best_version_id, task_id],
                |r| r.get(0),
            )
            .map_err(|e| RsiError::StorageError(format!("load active target_version: {e}")))?;
        let mut displaced: TargetVersion = Self::from_json(&cur_raw)?;
        displaced.state = TargetVersionState::RolledBack;
        displaced.decision_reason = Some(reason.to_string());
        displaced.updated_at = Utc::now();
        let disp_json = Self::to_json(&displaced)?;
        tx.execute(
            "UPDATE target_versions SET state = ?2, json = ?3 WHERE id = ?1",
            params![displaced.id, format!("{:?}", displaced.state), disp_json],
        )
        .map_err(|e| RsiError::StorageError(format!("mark displaced target rolled back: {e}")))?;
        Self::record_event(
            &tx,
            "TargetVersion",
            &displaced.id,
            "RolledBack",
            &displaced,
        )?;

        let rest_raw: String = tx
            .query_row(
                "SELECT json FROM target_versions WHERE id = ?1 AND task_id = ?2",
                params![target_version_id, task_id],
                |r| r.get(0),
            )
            .map_err(|e| RsiError::StorageError(format!("load rollback target_version: {e}")))?;
        let mut restored: TargetVersion = Self::from_json(&rest_raw)?;
        if !matches!(
            restored.state,
            TargetVersionState::Baseline
                | TargetVersionState::Superseded
                | TargetVersionState::ActiveBest
        ) {
            return Err(RsiError::InvalidStateTransition {
                entity: "TargetVersion",
                id: restored.id,
                from: format!("{:?}", restored.state),
                to: "ActiveBest".to_string(),
            });
        }
        restored.state = TargetVersionState::ActiveBest;
        restored.decision_reason = Some(format!("Restored by rollback: {reason}"));
        restored.updated_at = Utc::now();
        let rest_json = Self::to_json(&restored)?;
        tx.execute(
            "UPDATE target_versions SET state = ?2, json = ?3 WHERE id = ?1",
            params![restored.id, format!("{:?}", restored.state), rest_json],
        )
        .map_err(|e| RsiError::StorageError(format!("restore target_version: {e}")))?;
        Self::record_event(
            &tx,
            "TargetVersion",
            &restored.id,
            "RollbackRestored",
            &restored,
        )?;

        ptr.active_best_version_id = restored.id.clone();
        ptr.active_best_sha256 = restored.content_sha256.clone();
        ptr.previous_stable_version_id = restored
            .parent_version_id
            .clone()
            .filter(|pid| pid != &restored.id);
        ptr.version = ptr.version.saturating_add(1);
        ptr.updated_at = Utc::now();
        let ptr_json = Self::to_json(&ptr)?;
        tx.execute(
            "UPDATE task_best_pointers SET version = ?2, updated_at = ?3, json = ?4 WHERE task_id = ?1",
            params![ptr.task_id, ptr.version as i64, ptr.updated_at.to_rfc3339(), ptr_json],
        )
        .map_err(|e| RsiError::StorageError(format!("update pointer on rollback: {e}")))?;
        Self::record_event(&tx, "TaskBestPointer", &ptr.task_id, "RolledBack", &ptr)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit rollback target_version: {e}")))?;
        Ok(ptr)
    }

    pub fn atomic_rebaseline_target_version(
        &self,
        expected_active_id: &str,
        expected_ptr_version: u64,
        new_baseline: &TargetVersion,
        new_goal_rev_id: &str,
    ) -> Result<TaskBestPointer, RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin rebaseline tx: {e}")))?;

        let ptr_raw: Option<String> = tx
            .query_row(
                "SELECT json FROM task_best_pointers WHERE task_id = ?1",
                params![new_baseline.task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load task_best_pointer: {e}")))?;
        let mut ptr: TaskBestPointer = match ptr_raw {
            Some(j) => Self::from_json(&j)?,
            None => {
                return Err(RsiError::NotFound {
                    entity: "TaskBestPointer",
                    id: new_baseline.task_id.clone(),
                })
            }
        };
        if ptr.version != expected_ptr_version {
            return Err(RsiError::RevisionMismatch(format!(
                "stale TaskBestPointer version {} != {}",
                expected_ptr_version, ptr.version
            )));
        }
        if ptr.active_best_version_id != expected_active_id {
            return Err(RsiError::RevisionMismatch(format!(
                "active_best_version_id '{}' != expected '{}'",
                ptr.active_best_version_id, expected_active_id
            )));
        }

        let old_raw: String = tx
            .query_row(
                "SELECT json FROM target_versions WHERE id = ?1 AND task_id = ?2",
                params![expected_active_id, new_baseline.task_id],
                |r| r.get(0),
            )
            .map_err(|e| RsiError::StorageError(format!("load old best target_version: {e}")))?;
        let mut old_best: TargetVersion = Self::from_json(&old_raw)?;
        old_best.state = TargetVersionState::Superseded;
        old_best.updated_at = Utc::now();
        let old_json = Self::to_json(&old_best)?;
        tx.execute(
            "UPDATE target_versions SET state = ?2, json = ?3 WHERE id = ?1",
            params![old_best.id, format!("{:?}", old_best.state), old_json],
        )
        .map_err(|e| RsiError::StorageError(format!("demote old best target_version: {e}")))?;
        Self::record_event(&tx, "TargetVersion", &old_best.id, "Superseded", &old_best)?;

        let mut base = new_baseline.clone();
        base.state = TargetVersionState::ActiveBest;
        base.updated_at = Utc::now();
        let base_json = Self::to_json(&base)?;
        tx.execute(
            "INSERT INTO target_versions (id, task_id, domain_pack_id, state, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET state = excluded.state, json = excluded.json",
            params![
                base.id,
                base.task_id,
                base.domain_pack_id,
                format!("{:?}", base.state),
                base.created_at.to_rfc3339(),
                base_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert rebaseline target_version: {e}")))?;
        Self::record_event(&tx, "TargetVersion", &base.id, "Rebaselined", &base)?;

        ptr.previous_stable_version_id = Some(old_best.id.clone());
        ptr.active_best_version_id = base.id.clone();
        ptr.active_best_sha256 = base.content_sha256.clone();
        ptr.goal_rev_id = new_goal_rev_id.to_string();
        ptr.version = ptr.version.saturating_add(1);
        ptr.updated_at = Utc::now();
        let ptr_json = Self::to_json(&ptr)?;
        let rows = tx
            .execute(
                "UPDATE task_best_pointers SET version = ?2, updated_at = ?3, json = ?4
                 WHERE task_id = ?1 AND version = ?5",
                params![
                    ptr.task_id,
                    ptr.version as i64,
                    ptr.updated_at.to_rfc3339(),
                    ptr_json,
                    expected_ptr_version as i64
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("update pointer on rebaseline: {e}")))?;
        if rows != 1 {
            return Err(RsiError::RevisionMismatch(
                "concurrent modification on task_best_pointer rebaseline".to_string(),
            ));
        }
        Self::record_event(
            &tx,
            "TaskBestPointer",
            &ptr.task_id,
            "GoalRebaselined",
            &ptr,
        )?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit rebaseline tx: {e}")))?;
        Ok(ptr)
    }

    pub fn update_task_best_pointer_goal_rev(
        &self,
        task_id: &str,
        expected_ptr_version: u64,
        new_goal_rev_id: &str,
    ) -> Result<TaskBestPointer, RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| {
                RsiError::StorageError(format!("begin update_task_best_pointer_goal_rev tx: {e}"))
            })?;
        let ptr_raw: Option<String> = tx
            .query_row(
                "SELECT json FROM task_best_pointers WHERE task_id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load task_best_pointer: {e}")))?;
        let mut ptr: TaskBestPointer = match ptr_raw {
            Some(j) => Self::from_json(&j)?,
            None => {
                return Err(RsiError::NotFound {
                    entity: "TaskBestPointer",
                    id: task_id.to_string(),
                })
            }
        };
        if ptr.version != expected_ptr_version {
            return Err(RsiError::RevisionMismatch(format!(
                "stale pointer version {} != {}",
                expected_ptr_version, ptr.version
            )));
        }
        ptr.goal_rev_id = new_goal_rev_id.to_string();
        ptr.version = ptr.version.saturating_add(1);
        ptr.updated_at = Utc::now();
        let ptr_json = Self::to_json(&ptr)?;
        let rows = tx
            .execute(
                "UPDATE task_best_pointers SET version = ?2, updated_at = ?3, json = ?4
                 WHERE task_id = ?1 AND version = ?5",
                params![
                    ptr.task_id,
                    ptr.version as i64,
                    ptr.updated_at.to_rfc3339(),
                    ptr_json,
                    expected_ptr_version as i64
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("update pointer goal_rev_id: {e}")))?;
        if rows != 1 {
            return Err(RsiError::RevisionMismatch(
                "concurrent modification on task_best_pointer goal_rev update".to_string(),
            ));
        }
        Self::record_event(
            &tx,
            "TaskBestPointer",
            &ptr.task_id,
            "GoalRebaselined",
            &ptr,
        )?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit pointer goal_rev update: {e}")))?;
        Ok(ptr)
    }

    pub fn insert_experiment_record(&self, rec: &ExperimentRecord) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| {
                RsiError::StorageError(format!("begin insert_experiment_record tx: {e}"))
            })?;
        let json = Self::to_json(rec)?;
        tx.execute(
            "INSERT INTO experiment_records (id, task_id, domain_pack_id, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rec.id,
                rec.task_id,
                rec.domain_pack_id,
                rec.created_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert experiment_record: {e}")))?;
        Self::record_event(&tx, "ExperimentRecord", &rec.id, "Recorded", rec)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit experiment_record: {e}")))?;
        Ok(())
    }

    pub fn list_experiment_records_for_task(
        &self,
        task_id: &str,
    ) -> Result<Vec<ExperimentRecord>, RsiError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT json FROM experiment_records WHERE task_id = ?1 ORDER BY rowid ASC")
            .map_err(|e| RsiError::StorageError(format!("prepare list experiment_records: {e}")))?;
        let rows = stmt
            .query_map(params![task_id], |r| r.get::<_, String>(0))
            .map_err(|e| RsiError::StorageError(format!("query experiment_records: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let j =
                row.map_err(|e| RsiError::StorageError(format!("read experiment_record: {e}")))?;
            out.push(Self::from_json(&j)?);
        }
        Ok(out)
    }

    pub fn upsert_pack_manifest(
        &self,
        pack: &PackManifest,
        event_type: &str,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin upsert_pack_manifest tx: {e}")))?;
        let json = Self::to_json(pack)?;
        tx.execute(
            "INSERT INTO pack_manifests (id, domain_id, version, frozen, updated_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET domain_id = excluded.domain_id, version = excluded.version, frozen = excluded.frozen, updated_at = excluded.updated_at, json = excluded.json",
            params![
                pack.id,
                pack.domain_id,
                pack.version,
                if pack.frozen { 1i64 } else { 0i64 },
                pack.updated_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert pack_manifest: {e}")))?;
        Self::record_event(&tx, "PackManifest", &pack.id, event_type, pack)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit pack_manifest: {e}")))?;
        Ok(())
    }

    pub fn get_pack_manifest(&self, id: &str) -> Result<PackManifest, RsiError> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM pack_manifests WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get pack_manifest: {e}")))?;
        match raw {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "PackManifest",
                id: id.to_string(),
            }),
        }
    }

    pub fn list_pack_manifests(&self) -> Result<Vec<PackManifest>, RsiError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT json FROM pack_manifests ORDER BY rowid ASC")
            .map_err(|e| RsiError::StorageError(format!("prepare list pack_manifests: {e}")))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| RsiError::StorageError(format!("query pack_manifests: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let j = row.map_err(|e| RsiError::StorageError(format!("read pack_manifest: {e}")))?;
            out.push(Self::from_json(&j)?);
        }
        Ok(out)
    }

    pub fn upsert_goal_contract(
        &self,
        contract: &GoalContract,
        event_type: &str,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin upsert_goal_contract tx: {e}")))?;
        let json = Self::to_json(contract)?;
        tx.execute(
            "INSERT INTO goal_contracts (id, task_id, status, updated_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at, json = excluded.json",
            params![
                contract.id,
                contract.task_id,
                format!("{:?}", contract.status),
                contract.updated_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert goal_contract: {e}")))?;
        Self::record_event(&tx, "GoalContract", &contract.id, event_type, contract)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit goal_contract: {e}")))?;
        Ok(())
    }

    pub fn get_goal_contract(&self, id: &str) -> Result<GoalContract, RsiError> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM goal_contracts WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get goal_contract: {e}")))?;
        match raw {
            Some(j) => Self::from_json(&j),
            None => Err(RsiError::NotFound {
                entity: "GoalContract",
                id: id.to_string(),
            }),
        }
    }

    pub fn list_goal_contracts_for_task(
        &self,
        task_id: &str,
    ) -> Result<Vec<GoalContract>, RsiError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT json FROM goal_contracts WHERE task_id = ?1 ORDER BY rowid ASC")
            .map_err(|e| RsiError::StorageError(format!("prepare list goal_contracts: {e}")))?;
        let rows = stmt
            .query_map(params![task_id], |r| r.get::<_, String>(0))
            .map_err(|e| RsiError::StorageError(format!("query goal_contracts: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let j = row.map_err(|e| RsiError::StorageError(format!("read goal_contract: {e}")))?;
            out.push(Self::from_json(&j)?);
        }
        Ok(out)
    }

    pub fn insert_proxy_outcome(&self, rec: &ProxyOutcomeRecord) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin insert_proxy_outcome tx: {e}")))?;
        let json = Self::to_json(rec)?;
        tx.execute(
            "INSERT INTO proxy_outcomes (id, task_id, observed_at, json) VALUES (?1, ?2, ?3, ?4)",
            params![rec.id, rec.task_id, rec.observed_at.to_rfc3339(), json],
        )
        .map_err(|e| RsiError::StorageError(format!("insert proxy_outcome: {e}")))?;
        Self::record_event(&tx, "ProxyOutcome", &rec.id, "Recorded", rec)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit proxy_outcome: {e}")))?;
        Ok(())
    }

    pub fn list_proxy_outcomes_for_task(
        &self,
        task_id: &str,
    ) -> Result<Vec<ProxyOutcomeRecord>, RsiError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT json FROM proxy_outcomes WHERE task_id = ?1 ORDER BY rowid ASC")
            .map_err(|e| RsiError::StorageError(format!("prepare list proxy_outcomes: {e}")))?;
        let rows = stmt
            .query_map(params![task_id], |r| r.get::<_, String>(0))
            .map_err(|e| RsiError::StorageError(format!("query proxy_outcomes: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let j = row.map_err(|e| RsiError::StorageError(format!("read proxy_outcome: {e}")))?;
            out.push(Self::from_json(&j)?);
        }
        Ok(out)
    }

    pub fn insert_judge_calibration(&self, rep: &JudgeCalibrationReport) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| {
                RsiError::StorageError(format!("begin insert_judge_calibration tx: {e}"))
            })?;
        let json = Self::to_json(rep)?;
        tx.execute(
            "INSERT INTO judge_calibrations (id, task_id, created_at, json) VALUES (?1, ?2, ?3, ?4)",
            params![rep.id, rep.task_id, rep.created_at.to_rfc3339(), json],
        )
        .map_err(|e| RsiError::StorageError(format!("insert judge_calibration: {e}")))?;
        Self::record_event(&tx, "JudgeCalibration", &rep.id, "Recorded", rep)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit judge_calibration: {e}")))?;
        Ok(())
    }

    pub fn list_judge_calibrations_for_task(
        &self,
        task_id: &str,
    ) -> Result<Vec<JudgeCalibrationReport>, RsiError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT json FROM judge_calibrations WHERE task_id = ?1 ORDER BY rowid ASC")
            .map_err(|e| RsiError::StorageError(format!("prepare list judge_calibrations: {e}")))?;
        let rows = stmt
            .query_map(params![task_id], |r| r.get::<_, String>(0))
            .map_err(|e| RsiError::StorageError(format!("query judge_calibrations: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let j =
                row.map_err(|e| RsiError::StorageError(format!("read judge_calibration: {e}")))?;
            out.push(Self::from_json(&j)?);
        }
        Ok(out)
    }

    pub fn insert_onboarding_cost(&self, rec: &OnboardingCostRecord) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin insert_onboarding_cost tx: {e}")))?;
        let json = Self::to_json(rec)?;
        tx.execute(
            "INSERT INTO onboarding_costs (id, task_id, generation, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rec.id,
                rec.task_id,
                rec.generation as i64,
                rec.created_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert onboarding_cost: {e}")))?;
        Self::record_event(&tx, "OnboardingCost", &rec.id, "Recorded", rec)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit onboarding_cost: {e}")))?;
        Ok(())
    }

    pub fn list_onboarding_costs(&self) -> Result<Vec<OnboardingCostRecord>, RsiError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT json FROM onboarding_costs ORDER BY generation ASC, rowid ASC")
            .map_err(|e| RsiError::StorageError(format!("prepare list onboarding_costs: {e}")))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| RsiError::StorageError(format!("query onboarding_costs: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let j =
                row.map_err(|e| RsiError::StorageError(format!("read onboarding_cost: {e}")))?;
            out.push(Self::from_json(&j)?);
        }
        Ok(out)
    }

    pub fn upsert_agent_charter(
        &self,
        charter: &AgentCharter,
        event_type: &str,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin upsert_agent_charter tx: {e}")))?;
        let json = Self::to_json(charter)?;
        tx.execute(
            "INSERT INTO agent_charters (id, task_id, updated_at, json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET updated_at = excluded.updated_at, json = excluded.json",
            params![
                charter.id,
                charter.task_id,
                charter.signed_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert agent_charter: {e}")))?;
        Self::record_event(&tx, "AgentCharter", &charter.id, event_type, charter)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit agent_charter: {e}")))?;
        Ok(())
    }

    pub fn get_latest_agent_charter_for_task(
        &self,
        task_id: &str,
    ) -> Result<Option<AgentCharter>, RsiError> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM agent_charters WHERE task_id = ?1 ORDER BY rowid DESC LIMIT 1",
                params![task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get latest agent_charter: {e}")))?;
        raw.map(|j| Self::from_json(&j)).transpose()
    }

    pub fn insert_escalation(&self, esc: &EscalationRecord) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin insert_escalation tx: {e}")))?;
        let json = Self::to_json(esc)?;
        tx.execute(
            "INSERT INTO escalations (id, task_id, resolved, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                esc.id,
                esc.task_id,
                if esc.resolved { 1i64 } else { 0i64 },
                esc.created_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert escalation: {e}")))?;
        Self::record_event(&tx, "Escalation", &esc.id, "Created", esc)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit escalation: {e}")))?;
        Ok(())
    }

    pub fn list_escalations_for_task(
        &self,
        task_id: &str,
    ) -> Result<Vec<EscalationRecord>, RsiError> {
        self.list_json_rows_with_param(
            "SELECT json FROM escalations WHERE task_id = ?1 ORDER BY rowid ASC",
            task_id,
        )
    }

    pub fn resolve_escalation(&self, esc_id: &str) -> Result<EscalationRecord, RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin resolve_escalation tx: {e}")))?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT json FROM escalations WHERE id = ?1",
                params![esc_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load escalation: {e}")))?;
        let mut esc: EscalationRecord = match raw {
            Some(j) => Self::from_json(&j)?,
            None => {
                return Err(RsiError::NotFound {
                    entity: "Escalation",
                    id: esc_id.to_string(),
                })
            }
        };
        esc.resolved = true;
        esc.resolved_at = Some(Utc::now());
        let json = Self::to_json(&esc)?;
        tx.execute(
            "UPDATE escalations SET resolved = 1, json = ?2 WHERE id = ?1",
            params![esc.id, json],
        )
        .map_err(|e| RsiError::StorageError(format!("resolve escalation: {e}")))?;
        Self::record_event(&tx, "Escalation", &esc.id, "Resolved", &esc)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit resolve escalation: {e}")))?;
        Ok(esc)
    }

    pub fn upsert_target_loop_state(
        &self,
        state: &TargetLoopState,
        event_type: &str,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| {
                RsiError::StorageError(format!("begin upsert_target_loop_state tx: {e}"))
            })?;
        Self::write_loop_state(&tx, state, event_type)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit target_loop_state: {e}")))?;
        Ok(())
    }

    fn write_loop_state(
        tx: &Transaction<'_>,
        state: &TargetLoopState,
        event_type: &str,
    ) -> Result<(), RsiError> {
        let json = Self::to_json(state)?;
        tx.execute(
            "INSERT INTO target_loop_states (task_id, updated_at, json)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(task_id) DO UPDATE SET updated_at = excluded.updated_at, json = excluded.json",
            params![state.task_id, state.updated_at.to_rfc3339(), json],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert target_loop_state: {e}")))?;
        Self::record_event(tx, "TargetLoopState", &state.task_id, event_type, state)?;
        Ok(())
    }

    /// Close only the current attempt. A crash must not leave a terminal inbox
    /// reply or work item with an open checkpoint (or the reverse).
    pub fn finish_target_attempt(
        &self,
        mut state: TargetLoopState,
        item_update: Option<(WorkItemStatus, &str)>,
        messages: &[TaskMessage],
        event: &str,
    ) -> Result<(), RsiError> {
        let attempt = state
            .current_attempt_id
            .take()
            .ok_or_else(|| RsiError::IntegrityViolation("no open attempt".into()))?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin attempt settlement: {e}")))?;
        let raw: String = tx
            .query_row(
                "SELECT w.json FROM work_items w JOIN target_loop_states s ON s.task_id=w.task_id
             WHERE w.id=?1 AND w.task_id=?2 AND w.local_id=?3
             AND json_extract(s.json,'$.current_attempt_id')=?4",
                params![
                    state.last_work_item_id,
                    state.task_id,
                    format!("ARSI-{attempt}"),
                    attempt
                ],
                |row| row.get(0),
            )
            .map_err(|e| RsiError::StorageError(format!("load open attempt: {e}")))?;
        let mut item: WorkItem = Self::from_json(&raw)?;
        if item.task_id != state.task_id
            || Some(&item.id) != state.last_work_item_id.as_ref()
            || item.local_id != format!("ARSI-{attempt}")
        {
            return Err(RsiError::IntegrityViolation(
                "work item identity changed".into(),
            ));
        }
        if let Some((status, item_event)) = item_update {
            if item.status != status {
                if !matches!(
                    item.status,
                    WorkItemStatus::InReview | WorkItemStatus::Ready
                ) && !(item.status == WorkItemStatus::Blocked
                    && item_event == "GenerationRunFailed")
                {
                    return Err(RsiError::IntegrityViolation(format!(
                        "cannot settle work item '{}' in {:?}",
                        item.id, item.status
                    )));
                }
                item.status = status;
                item.version += 1;
                item.updated_at = Utc::now();
                let rows = tx
                    .execute(
                        "UPDATE work_items SET status=?1, version=?2, updated_at=?3, json=?4
                     WHERE id=?5 AND task_id=?6 AND version=?7",
                        params![
                            format!("{status:?}"),
                            item.version,
                            item.updated_at.to_rfc3339(),
                            Self::to_json(&item)?,
                            item.id,
                            state.task_id,
                            item.version - 1
                        ],
                    )
                    .map_err(|e| RsiError::StorageError(format!("settle work item: {e}")))?;
                if rows != 1 {
                    return Err(RsiError::RevisionMismatch(
                        "work item changed during settlement".into(),
                    ));
                }
                Self::record_event(&tx, "WorkItem", &item.id, item_event, &item)?;
            }
        }
        for msg in messages {
            if msg.task_id != state.task_id {
                return Err(RsiError::IntegrityViolation(
                    "message claim mismatch".into(),
                ));
            }
            let tag = match msg.status {
                TaskMessageStatus::Applied => "TaskMessageApplied",
                TaskMessageStatus::Rejected => "TaskMessageRejected",
                _ => {
                    return Err(RsiError::IntegrityViolation(
                        "missing message decision".into(),
                    ))
                }
            };
            Self::write_task_message(&tx, msg, tag, Some(&attempt))?;
        }
        state.locked_parent = None;
        state.locked_target_path_sha256 = None;
        state.baseline_copy_sha256 = None;
        state.updated_at = Utc::now();
        Self::write_loop_state(&tx, &state, event)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit attempt settlement: {e}")))
    }

    pub fn get_target_loop_state(
        &self,
        task_id: &str,
    ) -> Result<Option<TargetLoopState>, RsiError> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM target_loop_states WHERE task_id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get target_loop_state: {e}")))?;
        raw.map(|j| Self::from_json(&j)).transpose()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn atomic_commit_candidate_decision(
        &self,
        expected_snapshot: &FrozenParentSnapshot,
        proposal: &ChangeProposal,
        candidate: &TargetVersion,
        evaluation: &Evaluation,
        experiment: &ExperimentRecord,
        promote: bool,
        gain_confirmed: bool,
    ) -> Result<CommitDecisionResult, RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| {
                RsiError::StorageError(format!("begin atomic_commit_candidate_decision tx: {e}"))
            })?;

        let ptr_raw: Option<String> = tx
            .query_row(
                "SELECT json FROM task_best_pointers WHERE task_id = ?1",
                params![candidate.task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load task_best_pointer: {e}")))?;
        let mut ptr: TaskBestPointer = match ptr_raw {
            Some(j) => Self::from_json(&j)?,
            None => {
                return Err(RsiError::NotFound {
                    entity: "TaskBestPointer",
                    id: candidate.task_id.clone(),
                })
            }
        };

        let task_raw: Option<String> = tx
            .query_row(
                "SELECT json FROM tasks WHERE id = ?1",
                params![candidate.task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("load task in decision tx: {e}")))?;
        let task_cur: Task = match task_raw {
            Some(j) => Self::from_json(&j)?,
            None => {
                return Err(RsiError::NotFound {
                    entity: "Task",
                    id: candidate.task_id.clone(),
                })
            }
        };

        let mut stale_reasons: Vec<String> = Vec::new();
        if ptr.version != expected_snapshot.expected_ptr_version
            || ptr.active_best_version_id != expected_snapshot.parent_version_id
        {
            stale_reasons.push(format!(
                "pointer mismatch: expected '{}'@v{}, current '{}'@v{}",
                expected_snapshot.parent_version_id,
                expected_snapshot.expected_ptr_version,
                ptr.active_best_version_id,
                ptr.version
            ));
        }
        if !expected_snapshot.goal_rev_id.is_empty()
            && task_cur.current_goal_rev_id != expected_snapshot.goal_rev_id
        {
            stale_reasons.push(format!(
                "goal_rev_id drifted: expected '{}', current '{}'",
                expected_snapshot.goal_rev_id, task_cur.current_goal_rev_id
            ));
        }
        if !expected_snapshot.harness_rev_id.is_empty()
            && task_cur.current_harness_rev_id != expected_snapshot.harness_rev_id
        {
            stale_reasons.push(format!(
                "harness_rev_id drifted: expected '{}', current '{}'",
                expected_snapshot.harness_rev_id, task_cur.current_harness_rev_id
            ));
        }
        if !expected_snapshot.eval_policy_rev_id.is_empty()
            && ptr.eval_policy_rev_id != expected_snapshot.eval_policy_rev_id
        {
            stale_reasons.push(format!(
                "eval_policy_rev_id drifted: expected '{}', current '{}'",
                expected_snapshot.eval_policy_rev_id, ptr.eval_policy_rev_id
            ));
        }
        if let Some(ref cid) = expected_snapshot.contract_id {
            let c_raw: Option<String> = tx
                .query_row(
                    "SELECT json FROM goal_contracts WHERE id = ?1",
                    params![cid],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| {
                    RsiError::StorageError(format!("load goal_contract in decision tx: {e}"))
                })?;
            match c_raw {
                None => stale_reasons.push(format!("goal_contract '{}' no longer exists", cid)),
                Some(j) => {
                    let cur_c: GoalContract = Self::from_json(&j)?;
                    if cur_c.status != GoalContractStatus::Frozen {
                        stale_reasons.push(format!(
                            "goal_contract '{}' status is {:?} (expected Frozen)",
                            cid, cur_c.status
                        ));
                    }
                    if let Some(ref exp_sha) = expected_snapshot.contract_sha256 {
                        if &cur_c.contract_sha256 != exp_sha {
                            stale_reasons.push(format!(
                                "goal_contract '{}' digest drifted: expected '{}', current '{}'",
                                cid, exp_sha, cur_c.contract_sha256
                            ));
                        }
                    }
                }
            }
        }

        let stale = !stale_reasons.is_empty();

        let now = Utc::now();
        let mut final_prop = proposal.clone();
        let mut final_cand = candidate.clone();
        let mut final_eval = evaluation.clone();
        let mut final_exp = experiment.clone();

        if stale {
            let reason = format!(
                "stale parent/contract snapshot: {}",
                stale_reasons.join("; ")
            );
            final_prop.status = ProposalStatus::Rejected;
            final_prop.decision_reason = Some(reason.clone());
            final_prop.updated_at = now;

            final_cand.state = TargetVersionState::Superseded;
            final_cand.decision_reason = Some(reason.clone());
            final_cand.updated_at = now;

            final_eval.verdict = EvaluationVerdict::Inconclusive;
            final_eval.rationale = format!("StaleParent: {reason}; {}", final_eval.rationale);

            final_exp.verdict = EvaluationVerdict::Inconclusive;
            final_exp.gain_confirmed = false;
            final_exp.failure_reason = Some(reason);
        } else if promote {
            let old_raw: String = tx
                .query_row(
                    "SELECT json FROM target_versions WHERE id = ?1",
                    params![expected_snapshot.parent_version_id],
                    |r| r.get(0),
                )
                .map_err(|e| {
                    RsiError::StorageError(format!("load old best target_version: {e}"))
                })?;
            let mut old_best: TargetVersion = Self::from_json(&old_raw)?;
            old_best.state = TargetVersionState::Superseded;
            old_best.updated_at = now;
            let old_json = Self::to_json(&old_best)?;
            tx.execute(
                "UPDATE target_versions SET state = ?2, json = ?3 WHERE id = ?1",
                params![old_best.id, format!("{:?}", old_best.state), old_json],
            )
            .map_err(|e| RsiError::StorageError(format!("demote old best target_version: {e}")))?;
            Self::record_event(&tx, "TargetVersion", &old_best.id, "Superseded", &old_best)?;

            final_prop.status = ProposalStatus::Adopted;
            final_prop.updated_at = now;
            final_cand.state = TargetVersionState::ActiveBest;
            final_cand.updated_at = now;

            ptr.previous_stable_version_id = Some(old_best.id);
            ptr.active_best_version_id = final_cand.id.clone();
            ptr.active_best_sha256 = final_cand.content_sha256.clone();
            ptr.generation = ptr.generation.saturating_add(1);
            if gain_confirmed {
                ptr.confirmed_gain_generations = ptr.confirmed_gain_generations.saturating_add(1);
            }
            ptr.version = ptr.version.saturating_add(1);
            ptr.updated_at = now;
            let new_ptr_json = Self::to_json(&ptr)?;
            let rows = tx
                .execute(
                    "UPDATE task_best_pointers SET version = ?2, updated_at = ?3, json = ?4
                     WHERE task_id = ?1 AND version = ?5",
                    params![
                        ptr.task_id,
                        ptr.version as i64,
                        ptr.updated_at.to_rfc3339(),
                        new_ptr_json,
                        expected_snapshot.expected_ptr_version as i64
                    ],
                )
                .map_err(|e| {
                    RsiError::StorageError(format!("cas update task_best_pointer: {e}"))
                })?;
            if rows != 1 {
                return Err(RsiError::RevisionMismatch(
                    "concurrent modification during atomic_commit_candidate_decision".to_string(),
                ));
            }
            Self::record_event(&tx, "TaskBestPointer", &ptr.task_id, "Promoted", &ptr)?;
        }

        let prop_json = Self::to_json(&final_prop)?;
        tx.execute(
            "INSERT INTO change_proposals (id, task_id, status, updated_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at, json = excluded.json",
            params![
                final_prop.id,
                final_prop.task_id,
                format!("{:?}", final_prop.status),
                final_prop.updated_at.to_rfc3339(),
                prop_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert proposal in decision tx: {e}")))?;
        Self::record_event(
            &tx,
            "ChangeProposal",
            &final_prop.id,
            "DecisionCommitted",
            &final_prop,
        )?;

        let cand_json = Self::to_json(&final_cand)?;
        tx.execute(
            "INSERT INTO target_versions (id, task_id, domain_pack_id, state, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET state = excluded.state, json = excluded.json",
            params![
                final_cand.id,
                final_cand.task_id,
                final_cand.domain_pack_id,
                format!("{:?}", final_cand.state),
                final_cand.created_at.to_rfc3339(),
                cand_json
            ],
        )
        .map_err(|e| {
            RsiError::StorageError(format!("upsert target_version in decision tx: {e}"))
        })?;
        Self::record_event(
            &tx,
            "TargetVersion",
            &final_cand.id,
            "DecisionCommitted",
            &final_cand,
        )?;

        let eval_json = Self::to_json(&final_eval)?;
        tx.execute(
            "INSERT INTO evaluations (id, task_id, work_item_id, goal_rev_id, eval_policy_rev_id, verdict, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET verdict = excluded.verdict, json = excluded.json",
            params![
                final_eval.id,
                final_eval.task_id,
                final_eval.work_item_id,
                final_eval.goal_rev_id,
                final_eval.eval_policy_rev_id,
                format!("{:?}", final_eval.verdict),
                final_eval.created_at.to_rfc3339(),
                eval_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert evaluation in decision tx: {e}")))?;
        Self::record_event(
            &tx,
            "Evaluation",
            &final_eval.id,
            "DecisionCommitted",
            &final_eval,
        )?;

        let exp_json = Self::to_json(&final_exp)?;
        tx.execute(
            "INSERT INTO experiment_records (id, task_id, domain_pack_id, created_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                final_exp.id,
                final_exp.task_id,
                final_exp.domain_pack_id,
                final_exp.created_at.to_rfc3339(),
                exp_json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert experiment in decision tx: {e}")))?;
        Self::record_event(
            &tx,
            "ExperimentRecord",
            &final_exp.id,
            "Recorded",
            &final_exp,
        )?;

        tx.commit().map_err(|e| {
            RsiError::StorageError(format!("commit atomic_commit_candidate_decision: {e}"))
        })?;
        Ok(CommitDecisionResult {
            pointer: ptr,
            promoted: !stale && promote,
            stale_parent_detected: stale,
        })
    }

    // ---- Blob Integrity Scan ----

    pub fn verify_blob_integrity(
        &self,
        blobs: &BlobStore,
    ) -> Result<IntegrityCheckReport, RsiError> {
        self.check_blob_integrity(blobs, true, None)
    }

    /// Task recovery only holds the named task's lock.
    pub fn verify_task_blob_integrity(
        &self,
        blobs: &BlobStore,
        task_id: &str,
    ) -> Result<IntegrityCheckReport, RsiError> {
        self.check_blob_integrity(blobs, true, Some(task_id))
    }

    /// Collect findings without marking evidence while another task is writing.
    pub fn inspect_blob_integrity(
        &self,
        blobs: &BlobStore,
    ) -> Result<IntegrityCheckReport, RsiError> {
        self.check_blob_integrity(blobs, false, None)
    }

    fn check_blob_integrity(
        &self,
        blobs: &BlobStore,
        mark_missing: bool,
        scope: Option<&str>,
    ) -> Result<IntegrityCheckReport, RsiError> {
        let artifacts: Vec<Artifact> = match scope {
            Some(task_id) => self.list_json_rows_with_param(
                "SELECT json FROM artifacts WHERE task_id = ?1 ORDER BY created_at ASC",
                task_id,
            )?,
            None => self.list_all_artifacts()?,
        };
        let mut missing_artifact_blobs = Vec::new();
        for art in &artifacts {
            if !blobs.verify_blob(&art.blob_rel_path, &art.sha256) {
                missing_artifact_blobs.push(art.id.clone());
            }
        }

        let evidences = match scope {
            Some(task_id) => self.list_evidences_for_task(task_id)?,
            None => self.list_all_evidences()?,
        };
        let mut missing_evidence_blobs = Vec::new();
        for mut ev in evidences {
            if scope.is_some_and(|id| id != ev.task_id) {
                return Err(RsiError::IntegrityViolation(
                    "evidence task mismatch".into(),
                ));
            }
            if let (Some(rel_path), Some(sha)) = (&ev.blob_rel_path, &ev.sha256) {
                if !blobs.verify_blob(rel_path, sha) {
                    missing_evidence_blobs.push(ev.id.clone());
                    if mark_missing && ev.verification != VerificationStatus::MissingBlob {
                        ev.verification = VerificationStatus::MissingBlob;
                        self.update_evidence(&ev, "BlobMissing")?;
                    }
                }
            }
        }

        let mut ownership_mismatches = Vec::new();
        {
            let conn = self.lock_conn()?;
            let mut stmt = conn
                .prepare(
                    "SELECT id, task_id, json FROM work_items WHERE ?1 IS NULL OR task_id = ?1",
                )
                .map_err(|e| RsiError::StorageError(format!("prepare ownership check: {e}")))?;
            let rows = stmt
                .query_map(params![scope], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| RsiError::StorageError(format!("query ownership check: {e}")))?;
            for row in rows {
                let (id, col_task_id, json) =
                    row.map_err(|e| RsiError::StorageError(format!("row ownership check: {e}")))?;
                let wi: WorkItem = Self::from_json(&json)?;
                if wi.task_id != col_task_id || wi.id != id {
                    ownership_mismatches
                        .push(format!("{id}: col={col_task_id}, json={}", wi.task_id));
                }
            }
        }

        Ok(IntegrityCheckReport {
            missing_artifact_blobs,
            missing_evidence_blobs,
            ownership_mismatches,
        })
    }

    // ---- Helpers ----

    fn list_json_rows<T: DeserializeOwned>(&self, sql: &str) -> Result<Vec<T>, RsiError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| RsiError::StorageError(format!("prepare query: {e}")))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| RsiError::StorageError(format!("execute query: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let j = row.map_err(|e| RsiError::StorageError(format!("read row: {e}")))?;
            out.push(Self::from_json(&j)?);
        }
        Ok(out)
    }

    fn list_json_rows_with_param<T: DeserializeOwned>(
        &self,
        sql: &str,
        param: &str,
    ) -> Result<Vec<T>, RsiError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| RsiError::StorageError(format!("prepare query: {e}")))?;
        let rows = stmt
            .query_map(params![param], |r| r.get::<_, String>(0))
            .map_err(|e| RsiError::StorageError(format!("execute query: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let j = row.map_err(|e| RsiError::StorageError(format!("read row: {e}")))?;
            out.push(Self::from_json(&j)?);
        }
        Ok(out)
    }

    pub fn insert_task_message(&self, msg: &TaskMessage) -> Result<(), RsiError> {
        self.insert_message(msg, false)
    }

    pub fn insert_idle_offer(&self, msg: &TaskMessage) -> Result<(), RsiError> {
        self.insert_message(msg, true)
    }

    fn insert_message(&self, msg: &TaskMessage, idle_only: bool) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin insert_task_message tx: {e}")))?;
        if idle_only {
            // A new planning note does not resolve older reviews, unclaimed pre-dispatch
            // records or pre-reboot messages. Do not touch any of those records.
            let ready: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM tasks t JOIN target_loop_states l ON l.task_id=t.id
                 WHERE t.id=?1 AND t.status='Active' AND json_extract(l.json,'$.phase')='Resting'
                 AND json_extract(l.json,'$.infinite_mode')=1
                 AND json_extract(l.json,'$.current_attempt_id') IS NULL
                 AND json_extract(l.json,'$.pending_approval_version_id') IS NULL
                 AND COALESCE(json_extract(l.json,'$.stop_reason'),'') NOT IN
                     ('awaiting_owner_approval','budget_exhausted_waiting_revision')
                 AND NOT EXISTS(SELECT 1 FROM runs WHERE task_id=?1 AND status IN ('Queued','Reserved','Running'))
                 AND NOT EXISTS(SELECT 1 FROM work_items WHERE task_id=?1 AND status='InProgress')
                 AND NOT EXISTS(SELECT 1 FROM operations WHERE task_id=?1
                     AND state NOT IN ('Confirmed','ConfirmedFailed')
                     AND NOT (state='Prepared' AND dispatch_attempts=0))
                 AND NOT EXISTS(SELECT 1 FROM task_messages WHERE task_id=?1
                     AND (status='Pending' OR (status='Processing' AND sender=?2))))",
                params![msg.task_id, msg.sender], |row| row.get(0),
            ).map_err(|e| RsiError::StorageError(format!("idle offer check: {e}")))?;
            if !ready {
                return Err(RsiError::InvalidInput("controller not idle".into()));
            }
        }
        let json = Self::to_json(msg)?;
        tx.execute(
            "INSERT INTO task_messages (id, task_id, sender, status, created_at, updated_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                msg.id,
                msg.task_id,
                msg.sender,
                msg.status.as_str(),
                msg.created_at.to_rfc3339(),
                msg.updated_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("insert task_message: {e}")))?;
        Self::record_event(&tx, "TaskMessage", &msg.id, "TaskMessageSent", msg)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit insert_task_message: {e}")))?;
        Ok(())
    }

    pub fn update_task_message(&self, msg: &TaskMessage, event_type: &str) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin update_task_message tx: {e}")))?;
        Self::write_task_message(&tx, msg, event_type, None)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit update_task_message: {e}")))?;
        Ok(())
    }

    fn write_task_message(
        tx: &Transaction<'_>,
        msg: &TaskMessage,
        event_type: &str,
        attempt_id: Option<&str>,
    ) -> Result<(), RsiError> {
        let json = Self::to_json(msg)?;
        let affected = tx
            .execute(
                "UPDATE task_messages SET status = ?2, updated_at = ?3, json = ?4
                 WHERE id = ?1 AND task_id = ?5 AND (?6 IS NULL OR
                     (status = 'Processing' AND json_extract(json,'$.claimed_by_attempt_id') = ?6))",
                params![
                    msg.id,
                    msg.status.as_str(),
                    msg.updated_at.to_rfc3339(),
                    json,
                    msg.task_id,
                    attempt_id
                ],
            )
            .map_err(|e| RsiError::StorageError(format!("update task_message: {e}")))?;
        if affected == 0 {
            return Err(RsiError::NotFound {
                entity: "TaskMessage",
                id: msg.id.clone(),
            });
        }
        Self::record_event(tx, "TaskMessage", &msg.id, event_type, msg)?;
        Ok(())
    }

    pub fn list_task_messages(
        &self,
        task_id: &str,
        status_filter: Option<TaskMessageStatus>,
    ) -> Result<Vec<TaskMessage>, RsiError> {
        let conn = self.lock_conn()?;
        let mut out = Vec::new();
        if let Some(st) = status_filter {
            let mut stmt = conn
                .prepare(
                    "SELECT json FROM task_messages WHERE task_id = ?1 AND status = ?2 ORDER BY created_at ASC, rowid ASC",
                )
                .map_err(|e| RsiError::StorageError(format!("prepare list_task_messages: {e}")))?;
            let rows = stmt
                .query_map(params![task_id, st.as_str()], |r| r.get::<_, String>(0))
                .map_err(|e| RsiError::StorageError(format!("query list_task_messages: {e}")))?;
            for row in rows {
                let j = row.map_err(|e| RsiError::StorageError(format!("read row: {e}")))?;
                out.push(Self::from_json(&j)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT json FROM task_messages WHERE task_id = ?1 ORDER BY created_at ASC, rowid ASC",
                )
                .map_err(|e| RsiError::StorageError(format!("prepare list_task_messages: {e}")))?;
            let rows = stmt
                .query_map(params![task_id], |r| r.get::<_, String>(0))
                .map_err(|e| RsiError::StorageError(format!("query list_task_messages: {e}")))?;
            for row in rows {
                let j = row.map_err(|e| RsiError::StorageError(format!("read row: {e}")))?;
                out.push(Self::from_json(&j)?);
            }
        }
        Ok(out)
    }

    pub fn claim_pending_task_messages(
        &self,
        task_id: &str,
        run_id: Option<&str>,
    ) -> Result<Vec<TaskMessage>, RsiError> {
        self.claim_messages(task_id, run_id, None, None)
    }

    pub fn resume_attempt_messages(
        &self,
        task_id: &str,
        attempt_id: &str,
    ) -> Result<(Vec<TaskMessage>, Option<String>), RsiError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT json, json_extract(json,'$.claimed_rules_sha256') FROM task_messages
             WHERE task_id=?1 AND status='Processing' AND json_extract(json,'$.claimed_by_attempt_id')=?2
             ORDER BY created_at ASC, rowid ASC",
        ).map_err(|e| RsiError::StorageError(format!("prepare attempt inbox: {e}")))?;
        let rows = stmt
            .query_map(params![task_id, attempt_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| RsiError::StorageError(format!("query attempt inbox: {e}")))?;
        let mut msgs = Vec::new();
        let mut digest = None;
        for row in rows {
            let (raw, sha) =
                row.map_err(|e| RsiError::StorageError(format!("read attempt inbox: {e}")))?;
            if digest.as_ref().is_some_and(|d| d != &sha) {
                return Err(RsiError::IntegrityViolation(
                    "inconsistent inbox claim".into(),
                ));
            }
            digest = Some(sha);
            msgs.push(Self::from_json(&raw)?);
        }
        Ok((msgs, digest))
    }

    pub fn claim_attempt_messages(
        &self,
        task_id: &str,
        attempt_id: &str,
        rules_digest: &str,
    ) -> Result<Vec<TaskMessage>, RsiError> {
        self.claim_messages(task_id, None, Some(attempt_id), Some(rules_digest))
    }

    fn claim_messages(
        &self,
        task_id: &str,
        run_id: Option<&str>,
        attempt_id: Option<&str>,
        rules_digest: Option<&str>,
    ) -> Result<Vec<TaskMessage>, RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| {
                RsiError::StorageError(format!("begin claim_pending_task_messages tx: {e}"))
            })?;
        let mut msgs = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT json FROM task_messages WHERE task_id = ?1 AND status = 'Pending' ORDER BY created_at ASC, rowid ASC",
                )
                .map_err(|e| RsiError::StorageError(format!("prepare claim_pending: {e}")))?;
            let rows = stmt
                .query_map(params![task_id], |r| r.get::<_, String>(0))
                .map_err(|e| RsiError::StorageError(format!("query claim_pending: {e}")))?;
            for row in rows {
                let j = row.map_err(|e| RsiError::StorageError(format!("read row: {e}")))?;
                msgs.push(Self::from_json::<TaskMessage>(&j)?);
            }
        }
        let now = Utc::now();
        for msg in &mut msgs {
            msg.status = TaskMessageStatus::Processing;
            if let Some(rid) = run_id {
                msg.handled_by_run_id = Some(rid.to_string());
            }
            msg.updated_at = now;
            // Keep claim metadata private to the Processing row. A terminal
            // reply replaces it with the ordinary message and the actual run ID.
            let json = Self::to_json(msg)?;
            tx.execute(
                "UPDATE task_messages SET status = 'Processing', updated_at = ?2,
                 json = CASE WHEN ?4 IS NULL THEN ?3 ELSE json_set(?3,
                     '$.claimed_by_attempt_id', ?4, '$.claimed_rules_sha256', ?5) END
                 WHERE id = ?1",
                params![msg.id, now.to_rfc3339(), json, attempt_id, rules_digest],
            )
            .map_err(|e| RsiError::StorageError(format!("claim task_message: {e}")))?;
            Self::record_event(&tx, "TaskMessage", &msg.id, "TaskMessagePickedUp", msg)?;
        }
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit claim_pending: {e}")))?;
        Ok(msgs)
    }

    pub fn latest_pending_task_message_id_readonly(
        data_dir: &Path,
        task_id: &str,
    ) -> Result<Option<String>, RsiError> {
        let db_path = data_dir.join("state.db");
        if !db_path.is_file() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| RsiError::StorageError(format!("open readonly state.db: {e}")))?;
        let _ = conn.busy_timeout(std::time::Duration::from_millis(500));
        let msg_id: Result<String, _> = conn.query_row(
            "SELECT id FROM task_messages WHERE task_id = ?1 AND status = 'Pending' ORDER BY rowid DESC LIMIT 1",
            params![task_id],
            |r| r.get(0),
        );
        match msg_id {
            Ok(id) => Ok(Some(id)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(rusqlite::Error::SqliteFailure(_, Some(msg))) if msg.contains("no such table") => {
                Ok(None)
            }
            Err(e) => Err(RsiError::StorageError(format!(
                "query latest pending task_message: {e}"
            ))),
        }
    }

    pub fn has_pending_task_messages_readonly(
        data_dir: &Path,
        task_id: &str,
    ) -> Result<bool, RsiError> {
        Ok(Self::latest_pending_task_message_id_readonly(data_dir, task_id)?.is_some())
    }

    pub fn upsert_task_runner_config(&self, cfg: &TaskRunnerConfig) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| {
                RsiError::StorageError(format!("begin upsert_task_runner_config tx: {e}"))
            })?;
        let json = Self::to_json(cfg)?;
        tx.execute(
            "INSERT INTO task_runner_configs (task_id, updated_at, json)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(task_id) DO UPDATE SET updated_at = excluded.updated_at, json = excluded.json",
            params![cfg.task_id, cfg.updated_at.to_rfc3339(), json],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert task_runner_config: {e}")))?;
        Self::record_event(
            &tx,
            "TaskRunnerConfig",
            &cfg.task_id,
            "TaskRunnerConfigured",
            cfg,
        )?;
        tx.commit().map_err(|e| {
            RsiError::StorageError(format!("commit upsert_task_runner_config: {e}"))
        })?;
        Ok(())
    }

    pub fn get_task_runner_config(
        &self,
        task_id: &str,
    ) -> Result<Option<TaskRunnerConfig>, RsiError> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM task_runner_configs WHERE task_id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get task_runner_config: {e}")))?;
        raw.map(|j| Self::from_json(&j)).transpose()
    }

    pub fn list_task_runner_configs(&self) -> Result<Vec<TaskRunnerConfig>, RsiError> {
        self.list_json_rows("SELECT json FROM task_runner_configs ORDER BY task_id ASC")
    }

    pub fn upsert_task_org_state(&self, org: &TaskOrgState) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin upsert_task_org_state tx: {e}")))?;
        let json = Self::to_json(org)?;
        tx.execute(
            "INSERT INTO task_org_states (task_id, updated_at, json)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(task_id) DO UPDATE SET updated_at = excluded.updated_at, json = excluded.json",
            params![org.task_id, org.updated_at.to_rfc3339(), json],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert task_org_state: {e}")))?;
        Self::record_event(&tx, "TaskOrgState", &org.task_id, "TaskOrgUpdated", org)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit upsert_task_org_state: {e}")))?;
        Ok(())
    }

    pub fn get_task_org_state(&self, task_id: &str) -> Result<Option<TaskOrgState>, RsiError> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM task_org_states WHERE task_id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get task_org_state: {e}")))?;
        raw.map(|j| Self::from_json(&j)).transpose()
    }

    pub fn list_task_org_states(&self) -> Result<Vec<TaskOrgState>, RsiError> {
        self.list_json_rows("SELECT json FROM task_org_states ORDER BY task_id ASC")
    }

    pub fn upsert_managed_session(
        &self,
        rec: &ManagedSessionRecord,
        event_type: &str,
    ) -> Result<(), RsiError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RsiError::StorageError(format!("begin upsert_managed_session tx: {e}")))?;
        let json = Self::to_json(rec)?;
        tx.execute(
            "INSERT INTO managed_sessions (id, class, owner_task_id, status, updated_at, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
               class = excluded.class,
               owner_task_id = excluded.owner_task_id,
               status = excluded.status,
               updated_at = excluded.updated_at,
               json = excluded.json",
            params![
                rec.id,
                rec.class.as_str(),
                rec.owner_task_id,
                rec.status.as_str(),
                rec.updated_at.to_rfc3339(),
                json
            ],
        )
        .map_err(|e| RsiError::StorageError(format!("upsert managed_session: {e}")))?;
        Self::record_event(&tx, "ManagedSession", &rec.id, event_type, rec)?;
        tx.commit()
            .map_err(|e| RsiError::StorageError(format!("commit upsert_managed_session: {e}")))?;
        Ok(())
    }

    pub fn get_managed_session(&self, id: &str) -> Result<Option<ManagedSessionRecord>, RsiError> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM managed_sessions WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RsiError::StorageError(format!("get managed_session: {e}")))?;
        raw.map(|j| Self::from_json(&j)).transpose()
    }

    pub fn list_managed_sessions(
        &self,
        task_id: Option<&str>,
    ) -> Result<Vec<ManagedSessionRecord>, RsiError> {
        let all: Vec<ManagedSessionRecord> = self.list_json_rows(
            "SELECT json FROM managed_sessions ORDER BY class ASC, updated_at DESC",
        )?;
        match task_id {
            Some(tid) => Ok(all
                .into_iter()
                .filter(|m| {
                    m.owner_task_id.as_deref() == Some(tid)
                        || m.shared_by_tasks.iter().any(|t| t == tid)
                })
                .collect()),
            None => Ok(all),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsi_core::{
        AccessScope, CapabilityPolicy, EvaluationPolicySpec, ImprovementPolicySpec,
        KnowledgePolicy, OrganizationSpec, ResourceBudgetSpec, TaskKind, TaskStatus, WorkflowSpec,
    };
    use tempfile::TempDir;

    fn sample_task(id: &str) -> (Task, GoalRevision, HarnessRevision) {
        let now = Utc::now();
        let goal = GoalRevision {
            id: format!("grev_{id}_1"),
            task_id: id.into(),
            version: 1,
            parent_rev_id: None,
            objective: "Test objective".into(),
            constraints: vec![],
            acceptance_criteria: vec![],
            delivery_requirements: vec![],
            authorized_by: "user".into(),
            reason: "init".into(),
            created_at: now,
        };
        let harness = HarnessRevision {
            id: format!("hrev_{id}_1"),
            task_id: id.into(),
            version: 1,
            parent_rev_id: None,
            organization: OrganizationSpec {
                roles: vec![],
                handoff_rules: vec![],
            },
            workflow: WorkflowSpec {
                allow_parallel_independent: true,
                require_review_before_accept: true,
                max_iterations: 4,
            },
            capabilities: CapabilityPolicy {
                allowed_providers: vec!["test-double".into()],
                allowed_tools: vec![],
                allow_external_dispatch: true,
                allow_self_modification: false,
            },
            resources: ResourceBudgetSpec {
                max_tokens: Some(1000),
                max_cost_usd_micros: Some(100_000),
                max_wall_ms: Some(10_000),
                max_gpu_ms: None,
                max_external_requests: Some(5),
                max_concurrency: 2,
                block_on_unknown_usage: false,
            },
            knowledge: KnowledgePolicy {
                default_scope: AccessScope::TaskPrivate(id.into()),
                allow_cross_task_read: false,
                allow_export: false,
            },
            evaluation: EvaluationPolicySpec {
                policy_rev_id: "epol_v1".into(),
                evaluator_id: "independent".into(),
                protected_independent_acceptance: true,
                require_cross_eval_on_policy_change: true,
            },
            improvement: ImprovementPolicySpec {
                allow_proposals: false,
                require_controlled_switch: true,
                allow_auto_low_risk: false,
            },
            authorized_by: "user".into(),
            reason: "init".into(),
            created_at: now,
        };
        let task = Task {
            id: id.into(),
            title: "Task".into(),
            kind: TaskKind::OneShot,
            status: TaskStatus::Active,
            priority: 10,
            waiting_reason: None,
            unblock_condition: None,
            current_goal_rev_id: goal.id.clone(),
            current_harness_rev_id: harness.id.clone(),
            access_scope: AccessScope::TaskPrivate(id.into()),
            created_at: now,
            updated_at: now,
        };
        (task, goal, harness)
    }

    #[test]
    fn persists_across_reopen_and_detects_corrupted_blob() {
        let dir = TempDir::new().unwrap();
        let blobs = BlobStore::new(dir.path()).unwrap();
        {
            let store = SqliteStore::open(dir.path()).unwrap();
            let (task, goal, harness) = sample_task("T1");
            store
                .create_task_with_revisions(&task, &goal, &harness)
                .unwrap();
            let wr = blobs.write_blob(b"evidence payload").unwrap();
            let ev = Evidence {
                id: "ev_1".into(),
                task_id: "T1".into(),
                work_item_id: "wi_1".into(),
                goal_rev_id: goal.id.clone(),
                criterion_id: None,
                run_id: None,
                artifact_id: None,
                tested_artifact_version: None,
                origin: rsi_core::EvidenceOrigin::Observed,
                outcome: rsi_core::ExecutionOutcome::Passed,
                verification: VerificationStatus::Verified,
                summary: "ok".into(),
                input_digest: "abc".into(),
                environment: rsi_core::EnvironmentSnapshot {
                    os: "windows".into(),
                    runtime_release_id: "V0.0.0".into(),
                    provider_id: "local".into(),
                    provider_version: None,
                    model_version: None,
                    workspace_ref: None,
                    extra: Default::default(),
                },
                blob_rel_path: Some(wr.rel_path.clone()),
                sha256: Some(wr.sha256.clone()),
                receipt_ref: None,
                created_at: Utc::now(),
            };
            store.insert_evidence(&ev).unwrap();
            // Corrupt the blob on disk.
            std::fs::remove_file(dir.path().join(&wr.rel_path)).unwrap();
        }

        let reopened = SqliteStore::open(dir.path()).unwrap();
        let task = reopened.get_task("T1").unwrap();
        assert_eq!(task.id, "T1");
        assert!(!reopened.list_events(10).unwrap().is_empty());

        let integrity = reopened.verify_blob_integrity(&blobs).unwrap();
        assert_eq!(integrity.missing_evidence_blobs, vec!["ev_1".to_string()]);
        let evs = reopened.list_evidences_for_task("T1").unwrap();
        assert_eq!(evs[0].verification, VerificationStatus::MissingBlob);
    }
}
