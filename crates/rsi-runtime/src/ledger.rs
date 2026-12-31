use crate::budget::BudgetManager;
use chrono::Utc;
use rsi_core::id::{new_operation_id, next_id, sha256_hex};
use rsi_core::{MetricValue, Operation, OperationState, Principal, ResourceUsage, RsiError};
use rsi_protocol::{
    AuthorizationGrant, DispatchOperationRequest, DispatchOutcome, OperationQueryRequest, Provider,
    RemoteOpObservation,
};
use rsi_storage::{BlobStore, SqliteStore};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchCrashHook {
    None,
    CrashAfterIntentBeforeRemoteCall,
}

#[derive(Clone)]
pub struct OperationLedger {
    store: SqliteStore,
    blobs: BlobStore,
}

impl OperationLedger {
    pub fn new(store: SqliteStore, blobs: BlobStore) -> Self {
        Self { store, blobs }
    }

    pub fn derive_idempotency_key(
        task_id: &str,
        authorization_id: &str,
        kind: &str,
        target: &str,
        intent_digest: &str,
    ) -> String {
        sha256_hex(
            format!("{task_id}:{authorization_id}:{kind}:{target}:{intent_digest}").as_bytes(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_operation(
        &self,
        task_id: &str,
        goal_rev_id: &str,
        work_item_id: Option<String>,
        run_id: Option<String>,
        kind: impl Into<String>,
        target: impl Into<String>,
        authorization_id: impl Into<String>,
        payload: &serde_json::Value,
        authorization_scope: impl Into<String>,
        one_shot_strict: bool,
        provider_id: impl Into<String>,
    ) -> Result<Operation, RsiError> {
        let now = Utc::now();
        let kind = kind.into();
        let target = target.into();
        let authorization_id = authorization_id.into();
        let serialized = serde_json::to_vec(payload)
            .map_err(|e| RsiError::InvalidInput(format!("serialize op payload: {e}")))?;
        let input_digest = sha256_hex(&serialized);
        let idempotency_key =
            Self::derive_idempotency_key(task_id, &authorization_id, &kind, &target, &input_digest);
        let op = Operation {
            id: new_operation_id(),
            task_id: task_id.to_string(),
            goal_rev_id: goal_rev_id.to_string(),
            work_item_id,
            run_id,
            kind,
            target,
            authorization_id,
            idempotency_key,
            input_digest,
            authorization_scope: authorization_scope.into(),
            one_shot_strict,
            state: OperationState::Prepared,
            dispatch_attempts: 0,
            provider_id: provider_id.into(),
            remote_op_id: None,
            receipt_ref: None,
            impact_scope: None,
            error_note: None,
            created_at: now,
            updated_at: now,
        };
        self.store.insert_operation(&op)?;
        Ok(op)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn execute_operation(
        &self,
        op_id: &str,
        provider: &dyn Provider,
        payload: serde_json::Value,
        budget: &BudgetManager,
        owner_token: &str,
        principal: &Principal,
        crash_hook: DispatchCrashHook,
    ) -> Result<Operation, RsiError> {
        let existing = self.store.get_operation(op_id)?;
        let task = self.store.get_task(&existing.task_id)?;
        let harness = self
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;

        if !harness.capabilities.allow_external_dispatch {
            return Err(RsiError::PermissionDenied(format!(
                "task '{}' harness '{}' prohibits external dispatch",
                task.id, harness.id
            )));
        }
        if !harness
            .capabilities
            .allowed_providers
            .iter()
            .any(|p| p == provider.id())
        {
            return Err(RsiError::PermissionDenied(format!(
                "provider '{}' is not authorized in harness '{}'",
                provider.id(),
                harness.id
            )));
        }

        let serialized = serde_json::to_vec(&payload)
            .map_err(|e| RsiError::InvalidInput(format!("serialize op payload: {e}")))?;
        let actual_digest = sha256_hex(&serialized);

        let reservation_id = format!("res_op_{}", existing.id);
        let op_estimate = ResourceUsage {
            tokens: MetricValue::Unknown,
            cost_usd_micros: MetricValue::Unknown,
            wall_ms: MetricValue::Unknown,
            gpu_ms: MetricValue::Unknown,
            external_requests: MetricValue::Measured(1),
        };
        budget.reserve(&task.id, &reservation_id, &harness.resources, &op_estimate)?;

        let mut op = match self.store.begin_operation_dispatch(
            op_id,
            provider.id(),
            owner_token,
            &actual_digest,
        ) {
            Ok(op) => op,
            Err(err) => {
                let _ = budget.release_reservation(&task.id, &reservation_id);
                return Err(err);
            }
        };

        if crash_hook == DispatchCrashHook::CrashAfterIntentBeforeRemoteCall {
            let _ = budget.release_reservation(&task.id, &reservation_id);
            return Err(RsiError::StorageError(
                "simulated process crash after persisting Dispatching intent".to_string(),
            ));
        }

        let actual_usage_id = format!("op_actual_{}", op.id);
        budget.settle_reservation(
            &task.id,
            &reservation_id,
            Some(&actual_usage_id),
            &op_estimate,
        )?;

        let req = DispatchOperationRequest {
            operation_id: op.id.clone(),
            task_id: op.task_id.clone(),
            goal_rev_id: op.goal_rev_id.clone(),
            kind: op.kind.clone(),
            target: op.target.clone(),
            idempotency_key: op.idempotency_key.clone(),
            input_digest: op.input_digest.clone(),
            payload,
            grant: AuthorizationGrant {
                grant_id: op.authorization_id.clone(),
                granted_by: principal.id.clone(),
                scope: op.authorization_scope.clone(),
            },
        };

        match provider.dispatch_operation(req).await {
            Ok(resp) => {
                let receipt_id = next_id("rcpt");
                let receipt_ref = self
                    .blobs
                    .write_restricted_receipt(&receipt_id, &resp.raw_receipt)?;
                op.remote_op_id = resp.remote_op_id;
                op.receipt_ref = Some(receipt_ref);
                op.error_note = resp.error_note;
                let (next_state, event_name) = match resp.outcome {
                    DispatchOutcome::Acknowledged => (OperationState::Acknowledged, "Acknowledged"),
                    DispatchOutcome::Running => (OperationState::Running, "Running"),
                    DispatchOutcome::ConfirmedSuccess => (OperationState::Confirmed, "Confirmed"),
                    DispatchOutcome::ConfirmedFailed => {
                        (OperationState::ConfirmedFailed, "ConfirmedFailed")
                    }
                };
                op.state = next_state;
                op.updated_at = Utc::now();
                self.store.update_operation(&op, event_name)?;
                Ok(op)
            }
            Err(err) => {
                op.state = OperationState::Unknown;
                op.error_note = Some(err.to_string());
                op.impact_scope = Some(format!(
                    "target '{}' may have received one-shot operation '{}'",
                    op.target, op.idempotency_key
                ));
                op.updated_at = Utc::now();
                self.store.update_operation(&op, "MarkedUnknown")?;
                Ok(op)
            }
        }
    }

    pub async fn reconcile_operation_readonly(
        &self,
        op_id: &str,
        provider: &dyn Provider,
    ) -> Result<Operation, RsiError> {
        let mut op = self.store.get_operation(op_id)?;
        match op.state {
            OperationState::Unknown
            | OperationState::Acknowledged
            | OperationState::Running
            | OperationState::Unresolved => {}
            other => {
                return Err(RsiError::InvalidStateTransition {
                    entity: "Operation",
                    id: op.id,
                    from: format!("{other:?}"),
                    to: "Reconciled".to_string(),
                });
            }
        }

        let resp = provider
            .query_operation_readonly(OperationQueryRequest {
                operation_id: op.id.clone(),
                idempotency_key: op.idempotency_key.clone(),
                remote_op_id: op.remote_op_id.clone(),
            })
            .await?;

        if let Some(raw) = &resp.raw_receipt {
            let receipt_id = next_id("rcpt");
            op.receipt_ref = Some(self.blobs.write_restricted_receipt(&receipt_id, raw)?);
        }
        if resp.remote_op_id.is_some() {
            op.remote_op_id = resp.remote_op_id;
        }
        op.error_note = Some(resp.note);
        op.updated_at = Utc::now();

        match resp.observation {
            RemoteOpObservation::ConfirmedSuccess => {
                op.state = OperationState::Confirmed;
                op.impact_scope = None;
                self.store.update_operation(&op, "ReconciledConfirmed")?;
            }
            RemoteOpObservation::ConfirmedFailed => {
                op.state = OperationState::ConfirmedFailed;
                self.store
                    .update_operation(&op, "ReconciledConfirmedFailed")?;
            }
            RemoteOpObservation::Running => {
                op.state = OperationState::Running;
                self.store.update_operation(&op, "ReconciledRunning")?;
            }
            RemoteOpObservation::NotFoundOrIndeterminate => {
                op.state = OperationState::Unresolved;
                op.impact_scope = Some(format!(
                    "Remote could not confirm '{}' ({}); manual/authorized verification required before any new action",
                    op.target, op.idempotency_key
                ));
                self.store.update_operation(&op, "MarkedUnresolved")?;
            }
        }
        Ok(op)
    }

    pub fn resolve_unresolved_operation(
        &self,
        op_id: &str,
        principal: &Principal,
        resolution_note: &str,
        final_state: OperationState,
    ) -> Result<Operation, RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) is not authorized to resolve unresolved operations; Owner required",
                principal.id, principal.kind
            )));
        }
        if !matches!(
            final_state,
            OperationState::Confirmed | OperationState::ConfirmedFailed
        ) {
            return Err(RsiError::InvalidInput(
                "unresolved operation can only be resolved to Confirmed or ConfirmedFailed"
                    .to_string(),
            ));
        }
        let mut op = self.store.get_operation(op_id)?;
        if !matches!(
            op.state,
            OperationState::Unknown | OperationState::Unresolved
        ) {
            return Err(RsiError::InvalidStateTransition {
                entity: "Operation",
                id: op.id,
                from: format!("{:?}", op.state),
                to: format!("{final_state:?}"),
            });
        }
        op.state = final_state;
        op.error_note = Some(format!("Resolved by {}: {resolution_note}", principal.id));
        op.updated_at = Utc::now();
        self.store.update_operation(&op, "AuthorizedResolution")?;
        Ok(op)
    }
}
