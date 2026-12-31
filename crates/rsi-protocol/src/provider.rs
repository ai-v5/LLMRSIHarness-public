use crate::capability::{ProviderCapabilities, ProviderProbeReport};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rsi_core::{
    ArtifactKind, EnvironmentSnapshot, EvidenceOrigin, ExecutionOutcome, ResourceUsage, RsiError,
};
use serde::{Deserialize, Serialize};

/// Kernel-issued authorization grant attached to provider calls.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationGrant {
    pub grant_id: String,
    pub granted_by: String,
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSessionRequest {
    pub task_id: String,
    pub agent_id: String,
    pub role_id: String,
    pub grant: AuthorizationGrant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteSessionHandle {
    pub remote_session_id: String,
    pub resumed: bool,
    pub created_at: DateTime<Utc>,
}

/// Artifact payload reported by a provider. Delivery claims NEVER auto-confirm delivery;
/// only kernel-side `DeliveryVerifier` can transition DeliveryStatus to `Confirmed`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProducedArtifactPayload {
    pub name: String,
    pub kind: ArtifactKind,
    pub version: String,
    pub content_bytes: Vec<u8>,
    pub claimed_delivery_target: Option<String>,
}

/// Evidence payload reported by a provider. Origin and VerificationStatus are NEVER
/// trusted from provider claims; the kernel derives `origin` from `ProviderTrustClass`
/// and initializes `verification` to `Unverified` until an independent `EvidenceVerifier` checks it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProducedEvidencePayload {
    pub criterion_id: Option<String>,
    pub artifact_name: Option<String>,
    pub tested_artifact_version: Option<String>,
    pub claimed_origin: Option<EvidenceOrigin>,
    pub claimed_outcome: ExecutionOutcome,
    pub summary: String,
    pub raw_log_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitWorkRequest {
    pub run_id: String,
    pub task_id: String,
    pub work_item_id: String,
    pub goal_rev_id: String,
    pub harness_rev_id: String,
    pub session_id: String,
    pub remote_session_id: Option<String>,
    pub title: String,
    pub instruction: String,
    pub input_digest: String,
    pub workspace_ref: Option<String>,
    #[serde(default)]
    pub handoff_context: Option<serde_json::Value>,
    pub grant: AuthorizationGrant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkSubmissionResult {
    pub remote_run_id: Option<String>,
    pub succeeded: bool,
    pub timed_out: bool,
    pub process_exit_confirmed: bool,
    pub claimed_outcome: Option<String>,
    pub artifacts: Vec<ProducedArtifactPayload>,
    pub evidences: Vec<ProducedEvidencePayload>,
    pub usage: ResourceUsage,
    pub environment: EnvironmentSnapshot,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DispatchOperationRequest {
    pub operation_id: String,
    pub task_id: String,
    pub goal_rev_id: String,
    pub kind: String,
    pub target: String,
    pub idempotency_key: String,
    pub input_digest: String,
    pub payload: serde_json::Value,
    pub grant: AuthorizationGrant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DispatchOutcome {
    Acknowledged,
    Running,
    ConfirmedSuccess,
    ConfirmedFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DispatchOperationResponse {
    pub remote_op_id: Option<String>,
    pub outcome: DispatchOutcome,
    pub raw_receipt: serde_json::Value,
    pub error_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationQueryRequest {
    pub operation_id: String,
    pub idempotency_key: String,
    pub remote_op_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteOpObservation {
    ConfirmedSuccess,
    ConfirmedFailed,
    Running,
    NotFoundOrIndeterminate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationQueryResponse {
    pub observation: RemoteOpObservation,
    pub remote_op_id: Option<String>,
    pub raw_receipt: Option<serde_json::Value>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CancelAck {
    pub requested_at: DateTime<Utc>,
    pub confirmed: bool,
    pub confirmed_at: Option<DateTime<Utc>>,
    pub note: String,
}

/// Unified Provider contract for execution backends and local/plugin tools.
#[async_trait]
pub trait Provider: Send + Sync {
    fn id(&self) -> &str;

    fn workspace_path(&self) -> Option<&std::path::Path> {
        None
    }

    fn capabilities(&self) -> ProviderCapabilities;

    async fn probe(&self) -> Result<ProviderProbeReport, RsiError>;

    async fn create_session(
        &self,
        req: CreateSessionRequest,
    ) -> Result<RemoteSessionHandle, RsiError>;

    async fn submit_work(&self, req: SubmitWorkRequest) -> Result<WorkSubmissionResult, RsiError>;

    async fn dispatch_operation(
        &self,
        req: DispatchOperationRequest,
    ) -> Result<DispatchOperationResponse, RsiError>;

    async fn query_operation_readonly(
        &self,
        query: OperationQueryRequest,
    ) -> Result<OperationQueryResponse, RsiError>;

    async fn resume_session(
        &self,
        remote_session_id: &str,
    ) -> Result<RemoteSessionHandle, RsiError>;

    async fn cancel_run(
        &self,
        run_id: &str,
        remote_run_id: Option<&str>,
    ) -> Result<CancelAck, RsiError>;

    async fn recover_confirmed_artifact(
        &self,
        _remote_op_id: &str,
    ) -> Result<Option<(String, ArtifactKind, Vec<u8>)>, RsiError> {
        Ok(None)
    }
}
