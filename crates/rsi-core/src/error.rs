use thiserror::Error;

/// Canonical error types across the LLMRSIHarness runtime kernel.
#[derive(Debug, Error)]
pub enum RsiError {
    #[error("not found: {entity} ({id})")]
    NotFound { entity: &'static str, id: String },

    #[error("invalid state transition for {entity} ({id}): {from} -> {to}")]
    InvalidStateTransition {
        entity: &'static str,
        id: String,
        from: String,
        to: String,
    },

    #[error("dependency cycle detected involving work item: {0}")]
    DependencyCycle(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("budget exceeded: {0}")]
    BudgetExceeded(String),

    #[error("shared capacity unavailable for resource '{resource}': {detail}")]
    CapacityUnavailable { resource: String, detail: String },

    #[error("lease conflict on resource '{resource}' scope '{scope}': {detail}")]
    LeaseConflict {
        resource: String,
        scope: String,
        detail: String,
    },

    #[error("one-shot operation resend blocked for '{op_id}' (key '{idempotency_key}'): {reason}")]
    OneShotResendBlocked {
        op_id: String,
        idempotency_key: String,
        reason: String,
    },

    #[error("fencing token mismatch: expected '{expected}', active is {actual:?}")]
    FencingTokenMismatch {
        expected: String,
        actual: Option<String>,
    },

    #[error("runtime data directory lock unavailable: {0}")]
    LockUnavailable(String),

    #[error("integrity violation: {0}")]
    IntegrityViolation(String),

    #[error("acceptance rejected: {0}")]
    AcceptanceRejected(String),

    #[error("delivery not confirmed: {0}")]
    DeliveryNotConfirmed(String),

    #[error("revision mismatch: {0}")]
    RevisionMismatch(String),

    #[error("storage error: {0}")]
    StorageError(String),

    #[error("provider error: {0}")]
    ProviderError(String),

    #[error("protocol error: {0}")]
    ProtocolError(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),
}
