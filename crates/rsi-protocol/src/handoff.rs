use chrono::{DateTime, Utc};
use rsi_core::{
    AccessScope, BudgetSnapshot, GoalRevision, HarnessRevision, KnowledgeEntry, OperationState,
    ReceiptRef, WorkItemStatus,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffWorkSummary {
    pub id: String,
    pub title: String,
    pub role_id: String,
    pub status: WorkItemStatus,
    pub dependencies: Vec<String>,
    pub blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffOperationSummary {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub state: OperationState,
    pub one_shot_strict: bool,
    pub remote_op_id: Option<String>,
    pub receipt_ref: Option<ReceiptRef>,
    pub impact_scope: Option<String>,
}

/// Authoritative structured handoff packet reconstructed directly from persisted state.
/// Any `llm_background_summary` is strictly supplemental and never overrides authoritative fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffPacket {
    pub task_id: String,
    pub task_title: String,
    pub target_role_id: String,
    pub goal_revision: GoalRevision,
    pub harness_revision: HarnessRevision,
    pub budget: BudgetSnapshot,
    pub work_items: Vec<HandoffWorkSummary>,
    pub unresolved_operations: Vec<HandoffOperationSummary>,
    pub decisions: Vec<String>,
    pub next_steps: Vec<String>,
    pub open_blockers: Vec<String>,
    pub authorized_knowledge: Vec<KnowledgeEntry>,
    pub access_scope: AccessScope,
    pub llm_background_summary: Option<String>,
    pub generated_at: DateTime<Utc>,
}
