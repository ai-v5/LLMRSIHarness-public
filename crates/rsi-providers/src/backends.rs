use async_trait::async_trait;
use chrono::Utc;
use rsi_core::RsiError;
use rsi_protocol::{
    CancelAck, CapabilityState, CreateSessionRequest, DispatchOperationRequest,
    DispatchOperationResponse, OperationQueryRequest, OperationQueryResponse, Provider,
    ProviderCapabilities, ProviderProbeReport, ProviderTrustClass, RemoteOpObservation,
    RemoteSessionHandle, SubmitWorkRequest, WorkSubmissionResult,
};

macro_rules! unverified_backend {
    ($name:ident, $id:expr, $kind:expr, $note:expr) => {
        pub struct $name;

        impl $name {
            pub fn new() -> Self {
                Self
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        #[async_trait]
        impl Provider for $name {
            fn id(&self) -> &str {
                $id
            }

            fn capabilities(&self) -> ProviderCapabilities {
                ProviderCapabilities {
                    provider_id: $id.to_string(),
                    provider_kind: $kind.to_string(),
                    trust_class: ProviderTrustClass::RemoteBackend,
                    side_effecting: true,
                    version: None,
                    environment: std::env::consts::OS.to_string(),
                    verification_note: $note.to_string(),
                    no_implicit_retry: true,
                    discovery: CapabilityState::Unverified,
                    session_create: CapabilityState::Unverified,
                    work_submit: CapabilityState::Unverified,
                    progress_events: CapabilityState::Unverified,
                    status_query: CapabilityState::Unverified,
                    session_resume: CapabilityState::Unverified,
                    cancel_confirm: CapabilityState::Unverified,
                    artifact_refs: CapabilityState::Unverified,
                    usage_reporting: CapabilityState::Unverified,
                    readonly_operation_query: CapabilityState::Unverified,
                }
            }

            async fn probe(&self) -> Result<ProviderProbeReport, RsiError> {
                Ok(ProviderProbeReport {
                    provider_id: $id.to_string(),
                    reachable: false,
                    verified: false,
                    detail: format!(
                        "{}: unverified in public V0 core; requires explicit environment integration and authorization",
                        $id
                    ),
                    capabilities: self.capabilities(),
                })
            }

            async fn create_session(
                &self,
                _req: CreateSessionRequest,
            ) -> Result<RemoteSessionHandle, RsiError> {
                Err(RsiError::PermissionDenied(format!(
                    "provider '{}' is Unverified and has no authorized live transport in public V0",
                    $id
                )))
            }

            async fn submit_work(
                &self,
                _req: SubmitWorkRequest,
            ) -> Result<WorkSubmissionResult, RsiError> {
                Err(RsiError::PermissionDenied(format!(
                    "provider '{}' is Unverified and cannot execute live requests without authorization",
                    $id
                )))
            }

            async fn dispatch_operation(
                &self,
                _req: DispatchOperationRequest,
            ) -> Result<DispatchOperationResponse, RsiError> {
                Err(RsiError::PermissionDenied(format!(
                    "provider '{}' is Unverified and cannot dispatch external operations without authorization",
                    $id
                )))
            }

            async fn query_operation_readonly(
                &self,
                query: OperationQueryRequest,
            ) -> Result<OperationQueryResponse, RsiError> {
                Ok(OperationQueryResponse {
                    observation: RemoteOpObservation::NotFoundOrIndeterminate,
                    remote_op_id: query.remote_op_id,
                    raw_receipt: None,
                    note: format!("provider '{}' is Unverified; cannot confirm remote state", $id),
                })
            }

            async fn resume_session(
                &self,
                _remote_session_id: &str,
            ) -> Result<RemoteSessionHandle, RsiError> {
                Err(RsiError::PermissionDenied(format!(
                    "provider '{}' session resume is Unverified",
                    $id
                )))
            }

            async fn cancel_run(
                &self,
                _run_id: &str,
                _remote_run_id: Option<&str>,
            ) -> Result<CancelAck, RsiError> {
                Ok(CancelAck {
                    requested_at: Utc::now(),
                    confirmed: false,
                    confirmed_at: None,
                    note: format!("provider '{}' cancel is Unverified", $id),
                })
            }
        }
    };
}

unverified_backend!(
    CodexCliProvider,
    "codex",
    "codex-adapter",
    "Codex backend adapter (Unverified until CLI version & authorization are verified)"
);
unverified_backend!(
    AntigravityProvider,
    "antigravity",
    "antigravity-adapter",
    "Antigravity backend adapter (Unverified; developing V0 via Antigravity does not verify runtime integration)"
);
