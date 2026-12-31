use crate::budget::BudgetManager;
use crate::knowledge::KnowledgeManager;
use chrono::Utc;
use rsi_core::id::new_checkpoint_id;
use rsi_core::{redact_sensitive_text, Checkpoint, OperationState, RsiError};
use rsi_protocol::{HandoffOperationSummary, HandoffPacket, HandoffWorkSummary};
use rsi_storage::SqliteStore;

/// Manages structured checkpoints and authoritative HandoffPacket reconstruction from persisted records.
#[derive(Clone)]
pub struct CheckpointManager {
    store: SqliteStore,
}

impl CheckpointManager {
    pub fn new(store: SqliteStore) -> Self {
        Self { store }
    }

    pub fn create_checkpoint(
        &self,
        task_id: &str,
        decisions: Vec<String>,
        next_steps: Vec<String>,
        open_blockers: Vec<String>,
        llm_background_summary: Option<String>,
    ) -> Result<Checkpoint, RsiError> {
        let task = self.store.get_task(task_id)?;
        let cp = Checkpoint {
            id: new_checkpoint_id(),
            task_id: task.id.clone(),
            goal_rev_id: task.current_goal_rev_id,
            harness_rev_id: task.current_harness_rev_id,
            decisions: decisions
                .into_iter()
                .map(|d| redact_sensitive_text(&d))
                .collect(),
            next_steps: next_steps
                .into_iter()
                .map(|s| redact_sensitive_text(&s))
                .collect(),
            open_blockers: open_blockers
                .into_iter()
                .map(|b| redact_sensitive_text(&b))
                .collect(),
            llm_background_summary: llm_background_summary.map(|s| redact_sensitive_text(&s)),
            access_scope: task.access_scope,
            created_at: Utc::now(),
        };
        self.store.insert_checkpoint(&cp)?;
        Ok(cp)
    }

    /// Reconstructs an authoritative handoff packet directly from SQLite state,
    /// without relying on any prior Session or Agent memory.
    pub fn build_handoff(
        &self,
        task_id: &str,
        target_role_id: &str,
        budget: &BudgetManager,
        knowledge: &KnowledgeManager,
    ) -> Result<HandoffPacket, RsiError> {
        let task = self.store.get_task(task_id)?;
        let goal = self.store.get_goal_revision(&task.current_goal_rev_id)?;
        let harness = self
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;
        let budget_snap = budget.snapshot(task_id, &harness.resources)?;

        let work_items = self
            .store
            .list_work_items_for_task(task_id)?
            .into_iter()
            .map(|w| HandoffWorkSummary {
                id: w.id,
                title: w.title,
                role_id: w.role_id,
                status: w.status,
                dependencies: w.dependencies,
                blocked_reason: w.blocked_reason,
            })
            .collect();

        let unresolved_operations = self
            .store
            .list_operations(Some(task_id))?
            .into_iter()
            .filter(|op| {
                matches!(
                    op.state,
                    OperationState::Prepared
                        | OperationState::Dispatching
                        | OperationState::Acknowledged
                        | OperationState::Running
                        | OperationState::Unknown
                        | OperationState::Unresolved
                )
            })
            .map(|op| HandoffOperationSummary {
                id: op.id,
                kind: op.kind,
                target: op.target,
                state: op.state,
                one_shot_strict: op.one_shot_strict,
                remote_op_id: op.remote_op_id,
                receipt_ref: op.receipt_ref,
                impact_scope: op.impact_scope,
            })
            .collect();

        let latest_cp = self.store.list_checkpoints_for_task(task_id)?.pop();
        let (decisions, next_steps, open_blockers, llm_background_summary) = match latest_cp {
            Some(cp) => (
                cp.decisions,
                cp.next_steps,
                cp.open_blockers,
                cp.llm_background_summary,
            ),
            None => (vec![], vec![], vec![], None),
        };

        let authorized_knowledge = knowledge.search_for_task(task_id, None, None)?;

        Ok(HandoffPacket {
            task_id: task.id,
            task_title: task.title,
            target_role_id: target_role_id.to_string(),
            goal_revision: goal,
            harness_revision: harness,
            budget: budget_snap,
            work_items,
            unresolved_operations,
            decisions,
            next_steps,
            open_blockers,
            authorized_knowledge,
            access_scope: task.access_scope,
            llm_background_summary,
            generated_at: Utc::now(),
        })
    }
}
