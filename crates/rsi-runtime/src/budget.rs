use rsi_core::{BudgetSnapshot, HarnessRevision, ResourceBudgetSpec, ResourceUsage, RsiError};
use rsi_storage::SqliteStore;

#[derive(Clone)]
pub struct BudgetManager {
    store: SqliteStore,
}

impl BudgetManager {
    pub fn new(store: SqliteStore) -> Self {
        Self { store }
    }

    pub fn snapshot(
        &self,
        task_id: &str,
        spec: &ResourceBudgetSpec,
    ) -> Result<BudgetSnapshot, RsiError> {
        let entries = self.store.list_budget_entries(task_id)?;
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

        for e in entries {
            if e.entry_kind == "actual" {
                tokens_used = tokens_used.saturating_add(e.tokens.unwrap_or(0));
                cost_used = cost_used.saturating_add(e.cost_usd_micros.unwrap_or(0));
                wall_used = wall_used.saturating_add(e.wall_ms.unwrap_or(0));
                gpu_used = gpu_used.saturating_add(e.gpu_ms.unwrap_or(0));
                ext_used = ext_used.saturating_add(e.external_requests.unwrap_or(0));
                if e.has_unknown {
                    has_unknown = true;
                }
            } else if e.entry_kind == "reserve" {
                tokens_reserved = tokens_reserved.saturating_add(e.tokens.unwrap_or(0));
                cost_reserved = cost_reserved.saturating_add(e.cost_usd_micros.unwrap_or(0));
                wall_reserved = wall_reserved.saturating_add(e.wall_ms.unwrap_or(0));
                gpu_reserved = gpu_reserved.saturating_add(e.gpu_ms.unwrap_or(0));
                ext_reserved = ext_reserved.saturating_add(e.external_requests.unwrap_or(0));
            }
        }

        Ok(BudgetSnapshot {
            task_id: task_id.to_string(),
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
        })
    }

    pub fn check_within_budget(
        &self,
        task_id: &str,
        harness: &HarnessRevision,
        requested_external_ops: u64,
    ) -> Result<BudgetSnapshot, RsiError> {
        let snap = self.snapshot(task_id, &harness.resources)?;
        if harness.resources.block_on_unknown_usage && snap.has_unknown_usage {
            return Err(RsiError::BudgetExceeded(format!(
                "task '{task_id}' has unknown prior usage and policy blocks further dispatch"
            )));
        }
        if let Some(limit) = snap.tokens_limit {
            if snap.tokens_used.saturating_add(snap.tokens_reserved) >= limit {
                return Err(RsiError::BudgetExceeded(format!(
                    "task '{task_id}' token usage+reserved {} >= limit {limit}",
                    snap.tokens_used.saturating_add(snap.tokens_reserved)
                )));
            }
        }
        if let Some(limit) = snap.cost_usd_micros_limit {
            if snap
                .cost_usd_micros_used
                .saturating_add(snap.cost_usd_micros_reserved)
                >= limit
            {
                return Err(RsiError::BudgetExceeded(format!(
                    "task '{task_id}' cost_usd_micros {} >= limit {limit}",
                    snap.cost_usd_micros_used
                )));
            }
        }
        if let Some(limit) = snap.wall_ms_limit {
            if snap.wall_ms_used.saturating_add(snap.wall_ms_reserved) >= limit {
                return Err(RsiError::BudgetExceeded(format!(
                    "task '{task_id}' wall_ms {} >= limit {limit}",
                    snap.wall_ms_used
                )));
            }
        }
        if let Some(limit) = snap.gpu_ms_limit {
            if snap.gpu_ms_used.saturating_add(snap.gpu_ms_reserved) >= limit {
                return Err(RsiError::BudgetExceeded(format!(
                    "task '{task_id}' gpu_ms {} >= limit {limit}",
                    snap.gpu_ms_used
                )));
            }
        }
        if let Some(limit) = snap.external_requests_limit {
            let total_ext = snap
                .external_requests_used
                .saturating_add(snap.external_requests_reserved)
                .saturating_add(requested_external_ops);
            if total_ext > limit {
                return Err(RsiError::BudgetExceeded(format!(
                    "task '{task_id}' external_requests {total_ext} > limit {limit}"
                )));
            }
        }
        Ok(snap)
    }

    pub fn reserve(
        &self,
        task_id: &str,
        reservation_id: &str,
        spec: &ResourceBudgetSpec,
        estimate: &ResourceUsage,
    ) -> Result<(), RsiError> {
        self.store
            .reserve_budget(task_id, reservation_id, spec, estimate)
    }

    pub fn settle_reservation(
        &self,
        task_id: &str,
        reservation_id: &str,
        actual_run_id: Option<&str>,
        actual_usage: &ResourceUsage,
    ) -> Result<(), RsiError> {
        self.store
            .settle_budget_reservation(task_id, reservation_id, actual_run_id, actual_usage)
    }

    pub fn release_reservation(&self, task_id: &str, reservation_id: &str) -> Result<(), RsiError> {
        self.store
            .release_budget_reservation(task_id, reservation_id)
    }

    pub fn record_actual(
        &self,
        task_id: &str,
        run_id: Option<&str>,
        usage: &ResourceUsage,
    ) -> Result<(), RsiError> {
        self.store
            .append_budget_entry(task_id, run_id, "actual", usage)
    }
}
