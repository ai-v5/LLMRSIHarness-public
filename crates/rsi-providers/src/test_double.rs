use async_trait::async_trait;
use chrono::Utc;
use rsi_core::{
    ArtifactKind, EnvironmentSnapshot, EvidenceOrigin, ExecutionOutcome, MetricValue,
    ResourceUsage, RsiError,
};
use rsi_protocol::{
    CancelAck, CapabilityState, CreateSessionRequest, DispatchOperationRequest,
    DispatchOperationResponse, DispatchOutcome, OperationQueryRequest, OperationQueryResponse,
    ProducedArtifactPayload, ProducedEvidencePayload, Provider, ProviderCapabilities,
    ProviderProbeReport, ProviderTrustClass, RemoteOpObservation, RemoteSessionHandle,
    SubmitWorkRequest, WorkSubmissionResult,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub enum WorkDoubleBehavior {
    Normal {
        delay_ms: u64,
        criterion_id: Option<String>,
        artifact_name: String,
        artifact_version: String,
        tested_version: String,
        claimed_delivery_target: Option<String>,
        tokens: u64,
        cost_usd_micros: u64,
    },
    ClaimSuccessWithoutArtifact,
    ClaimSuccessWithVersionMismatch {
        criterion_id: Option<String>,
        produced_version: String,
        tested_version: String,
        artifact_name: String,
    },
    FailRun {
        criterion_id: Option<String>,
        reason: String,
    },
    SimulatedTimeout {
        exit_confirmed: bool,
    },
    HangUntilNotify {
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        inner: Box<WorkDoubleBehavior>,
    },
}

impl Default for WorkDoubleBehavior {
    fn default() -> Self {
        Self::Normal {
            delay_ms: 10,
            criterion_id: Some("C1".to_string()),
            artifact_name: "deliverable.txt".to_string(),
            artifact_version: "1.0.0".to_string(),
            tested_version: "1.0.0".to_string(),
            claimed_delivery_target: None,
            tokens: 150,
            cost_usd_micros: 200,
        }
    }
}

/// Deterministic in-process test double strictly tagged as `ProviderTrustClass::SimulatedTestDouble`.
pub struct TestDoubleProvider {
    provider_id: String,
    default_behavior: Mutex<WorkDoubleBehavior>,
    per_work_behavior: Mutex<HashMap<String, WorkDoubleBehavior>>,
    submitted_runs: AtomicUsize,
}

impl TestDoubleProvider {
    pub fn new(provider_id: impl Into<String>) -> Self {
        Self {
            provider_id: provider_id.into(),
            default_behavior: Mutex::new(WorkDoubleBehavior::default()),
            per_work_behavior: Mutex::new(HashMap::new()),
            submitted_runs: AtomicUsize::new(0),
        }
    }

    pub fn set_default_behavior(&self, behavior: WorkDoubleBehavior) {
        if let Ok(mut guard) = self.default_behavior.lock() {
            *guard = behavior;
        }
    }

    pub fn set_work_behavior(&self, work_item_id: impl Into<String>, behavior: WorkDoubleBehavior) {
        if let Ok(mut guard) = self.per_work_behavior.lock() {
            guard.insert(work_item_id.into(), behavior);
        }
    }

    pub fn submitted_run_count(&self) -> usize {
        self.submitted_runs.load(Ordering::SeqCst)
    }

    fn behavior_for(&self, work_item_id: &str) -> WorkDoubleBehavior {
        if let Ok(guard) = self.per_work_behavior.lock() {
            if let Some(b) = guard.get(work_item_id) {
                return b.clone();
            }
        }
        self.default_behavior
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn execute_behavior<'a>(
        &'a self,
        req: &'a SubmitWorkRequest,
        behavior: WorkDoubleBehavior,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<WorkSubmissionResult, RsiError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let env = EnvironmentSnapshot {
                os: std::env::consts::OS.to_string(),
                runtime_release_id: String::new(),
                provider_id: self.provider_id.clone(),
                provider_version: Some("v0-sim".to_string()),
                model_version: Some("sim-double-1".to_string()),
                workspace_ref: req.workspace_ref.clone(),
                extra: BTreeMap::new(),
            };

            match behavior {
                WorkDoubleBehavior::Normal {
                    delay_ms,
                    criterion_id,
                    artifact_name,
                    artifact_version,
                    tested_version,
                    claimed_delivery_target,
                    tokens,
                    cost_usd_micros,
                } => {
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let content = format!(
                        "simulated artifact for {} ({}) version {}",
                        req.work_item_id, req.title, artifact_version
                    )
                    .into_bytes();
                    let log_bytes = format!(
                        "simulated test pass for {} at version {}",
                        artifact_name, tested_version
                    )
                    .into_bytes();
                    Ok(WorkSubmissionResult {
                        remote_run_id: Some(format!("sim_run_{}", Uuid::new_v4())),
                        succeeded: true,
                        timed_out: false,
                        process_exit_confirmed: true,
                        claimed_outcome: Some("completed".to_string()),
                        artifacts: vec![ProducedArtifactPayload {
                            name: artifact_name.clone(),
                            kind: ArtifactKind::Report,
                            version: artifact_version,
                            content_bytes: content,
                            claimed_delivery_target,
                        }],
                        evidences: vec![ProducedEvidencePayload {
                            criterion_id,
                            artifact_name: Some(artifact_name),
                            tested_artifact_version: Some(tested_version),
                            claimed_origin: Some(EvidenceOrigin::Simulated),
                            claimed_outcome: ExecutionOutcome::Passed,
                            summary: "Simulated check passed".to_string(),
                            raw_log_bytes: Some(log_bytes),
                        }],
                        usage: ResourceUsage {
                            tokens: MetricValue::Measured(tokens),
                            cost_usd_micros: MetricValue::Measured(cost_usd_micros),
                            wall_ms: MetricValue::Measured(delay_ms.max(1)),
                            gpu_ms: MetricValue::Measured(0),
                            external_requests: MetricValue::Measured(0),
                        },
                        environment: env,
                        error_message: None,
                    })
                }
                WorkDoubleBehavior::ClaimSuccessWithoutArtifact => Ok(WorkSubmissionResult {
                    remote_run_id: Some(format!("sim_run_{}", Uuid::new_v4())),
                    succeeded: true,
                    timed_out: false,
                    process_exit_confirmed: true,
                    claimed_outcome: Some("Agent claims work is completely done!".to_string()),
                    artifacts: vec![],
                    evidences: vec![],
                    usage: ResourceUsage {
                        tokens: MetricValue::Measured(50),
                        cost_usd_micros: MetricValue::Measured(50),
                        wall_ms: MetricValue::Measured(5),
                        gpu_ms: MetricValue::Measured(0),
                        external_requests: MetricValue::Measured(0),
                    },
                    environment: env,
                    error_message: None,
                }),
                WorkDoubleBehavior::ClaimSuccessWithVersionMismatch {
                    criterion_id,
                    produced_version,
                    tested_version,
                    artifact_name,
                } => Ok(WorkSubmissionResult {
                    remote_run_id: Some(format!("sim_run_{}", Uuid::new_v4())),
                    succeeded: true,
                    timed_out: false,
                    process_exit_confirmed: true,
                    claimed_outcome: Some("Completed with artifact".to_string()),
                    artifacts: vec![ProducedArtifactPayload {
                        name: artifact_name.clone(),
                        kind: ArtifactKind::Binary,
                        version: produced_version,
                        content_bytes: b"artifact-bytes".to_vec(),
                        claimed_delivery_target: None,
                    }],
                    evidences: vec![ProducedEvidencePayload {
                        criterion_id,
                        artifact_name: Some(artifact_name),
                        tested_artifact_version: Some(tested_version),
                        claimed_origin: Some(EvidenceOrigin::Simulated),
                        claimed_outcome: ExecutionOutcome::Passed,
                        summary: "Tested older version".to_string(),
                        raw_log_bytes: Some(b"old-version-test-log".to_vec()),
                    }],
                    usage: ResourceUsage {
                        tokens: MetricValue::Measured(80),
                        cost_usd_micros: MetricValue::Measured(80),
                        wall_ms: MetricValue::Measured(5),
                        gpu_ms: MetricValue::Measured(0),
                        external_requests: MetricValue::Measured(0),
                    },
                    environment: env,
                    error_message: None,
                }),
                WorkDoubleBehavior::FailRun {
                    criterion_id,
                    reason,
                } => Ok(WorkSubmissionResult {
                    remote_run_id: Some(format!("sim_run_{}", Uuid::new_v4())),
                    succeeded: false,
                    timed_out: false,
                    process_exit_confirmed: true,
                    claimed_outcome: Some(format!("failed: {reason}")),
                    artifacts: vec![],
                    evidences: vec![ProducedEvidencePayload {
                        criterion_id,
                        artifact_name: None,
                        tested_artifact_version: None,
                        claimed_origin: Some(EvidenceOrigin::Simulated),
                        claimed_outcome: ExecutionOutcome::Failed,
                        summary: reason.clone(),
                        raw_log_bytes: Some(reason.as_bytes().to_vec()),
                    }],
                    usage: ResourceUsage {
                        tokens: MetricValue::Measured(30),
                        cost_usd_micros: MetricValue::Measured(30),
                        wall_ms: MetricValue::Measured(5),
                        gpu_ms: MetricValue::Measured(0),
                        external_requests: MetricValue::Measured(0),
                    },
                    environment: env,
                    error_message: Some(reason),
                }),
                WorkDoubleBehavior::SimulatedTimeout { exit_confirmed } => {
                    Ok(WorkSubmissionResult {
                        remote_run_id: Some(format!("sim_run_{}", Uuid::new_v4())),
                        succeeded: false,
                        timed_out: true,
                        process_exit_confirmed: exit_confirmed,
                        claimed_outcome: Some("simulated timeout".to_string()),
                        artifacts: vec![],
                        evidences: vec![ProducedEvidencePayload {
                            criterion_id: None,
                            artifact_name: None,
                            tested_artifact_version: None,
                            claimed_origin: Some(EvidenceOrigin::Simulated),
                            claimed_outcome: ExecutionOutcome::TimedOut,
                            summary: format!("simulated timeout (exit_confirmed={exit_confirmed})"),
                            raw_log_bytes: None,
                        }],
                        usage: ResourceUsage {
                            tokens: MetricValue::Measured(10),
                            cost_usd_micros: MetricValue::Measured(10),
                            wall_ms: MetricValue::Measured(100),
                            gpu_ms: MetricValue::Measured(0),
                            external_requests: MetricValue::Measured(0),
                        },
                        environment: env,
                        error_message: Some("simulated timeout".to_string()),
                    })
                }
                WorkDoubleBehavior::HangUntilNotify {
                    started,
                    release,
                    inner,
                } => {
                    started.notify_one();
                    release.notified().await;
                    self.execute_behavior(req, *inner).await
                }
            }
        })
    }
}

#[async_trait]
impl Provider for TestDoubleProvider {
    fn id(&self) -> &str {
        &self.provider_id
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: self.provider_id.clone(),
            provider_kind: "test-double".to_string(),
            trust_class: ProviderTrustClass::SimulatedTestDouble,
            side_effecting: false,
            version: Some("v0-sim".to_string()),
            environment: "in-process-simulated".to_string(),
            verification_note: "Controlled test double (Simulated evidence only)".to_string(),
            no_implicit_retry: true,
            discovery: CapabilityState::Supported,
            session_create: CapabilityState::Supported,
            work_submit: CapabilityState::Supported,
            progress_events: CapabilityState::Supported,
            status_query: CapabilityState::Supported,
            session_resume: CapabilityState::Supported,
            cancel_confirm: CapabilityState::Supported,
            artifact_refs: CapabilityState::Supported,
            usage_reporting: CapabilityState::Supported,
            readonly_operation_query: CapabilityState::Supported,
        }
    }

    async fn probe(&self) -> Result<ProviderProbeReport, RsiError> {
        Ok(ProviderProbeReport {
            provider_id: self.provider_id.clone(),
            reachable: true,
            verified: false,
            detail: "Simulated test double; does not count as real backend verification"
                .to_string(),
            capabilities: self.capabilities(),
        })
    }

    async fn create_session(
        &self,
        _req: CreateSessionRequest,
    ) -> Result<RemoteSessionHandle, RsiError> {
        Ok(RemoteSessionHandle {
            remote_session_id: format!("sim_ses_{}", Uuid::new_v4()),
            resumed: false,
            created_at: Utc::now(),
        })
    }

    async fn submit_work(&self, req: SubmitWorkRequest) -> Result<WorkSubmissionResult, RsiError> {
        self.submitted_runs.fetch_add(1, Ordering::SeqCst);
        let behavior = self.behavior_for(&req.work_item_id);
        self.execute_behavior(&req, behavior).await
    }

    async fn dispatch_operation(
        &self,
        req: DispatchOperationRequest,
    ) -> Result<DispatchOperationResponse, RsiError> {
        let remote_op_id = format!("sim_op_{}", Uuid::new_v4());
        Ok(DispatchOperationResponse {
            remote_op_id: Some(remote_op_id.clone()),
            outcome: DispatchOutcome::ConfirmedSuccess,
            raw_receipt: serde_json::json!({
                "remote_op_id": remote_op_id,
                "idempotency_key": req.idempotency_key,
                "status": "confirmed"
            }),
            error_note: None,
        })
    }

    async fn query_operation_readonly(
        &self,
        query: OperationQueryRequest,
    ) -> Result<OperationQueryResponse, RsiError> {
        Ok(OperationQueryResponse {
            observation: RemoteOpObservation::NotFoundOrIndeterminate,
            remote_op_id: query.remote_op_id,
            raw_receipt: None,
            note: "TestDoubleProvider has no persistent remote operation log".to_string(),
        })
    }

    async fn resume_session(
        &self,
        remote_session_id: &str,
    ) -> Result<RemoteSessionHandle, RsiError> {
        Ok(RemoteSessionHandle {
            remote_session_id: remote_session_id.to_string(),
            resumed: true,
            created_at: Utc::now(),
        })
    }

    async fn cancel_run(
        &self,
        _run_id: &str,
        _remote_run_id: Option<&str>,
    ) -> Result<CancelAck, RsiError> {
        let now = Utc::now();
        Ok(CancelAck {
            requested_at: now,
            confirmed: true,
            confirmed_at: Some(now),
            note: "simulated cancel confirmed".to_string(),
        })
    }
}

#[derive(Debug, Clone)]
pub enum FaultMode {
    Normal,
    AcknowledgeAsync,
    DropReceiptAfterAccept { queryable: bool },
    FailConfirmed,
    TransportErrorAfterSubmitWork,
}

#[derive(Debug, Clone)]
struct RecordedRemoteOp {
    remote_op_id: String,
    confirmed_success: bool,
    raw_receipt: serde_json::Value,
}

/// Shared remote sink used to verify M0-08 ("total received == 1 across restarts/channels").
#[derive(Default)]
pub struct SharedRemoteSink {
    pub received_count: AtomicUsize,
    records_by_key: Mutex<HashMap<String, RecordedRemoteOp>>,
}

impl SharedRemoteSink {
    pub fn received_total(&self) -> usize {
        self.received_count.load(Ordering::SeqCst)
    }
}

/// Fault-injecting side-effecting test double for verifying lost receipts, async acks, and one-shot safety.
pub struct FaultInjectingProvider {
    provider_id: String,
    fault_mode: Mutex<FaultMode>,
    sink: Arc<SharedRemoteSink>,
}

impl FaultInjectingProvider {
    pub fn new(provider_id: impl Into<String>, sink: Arc<SharedRemoteSink>) -> Self {
        Self {
            provider_id: provider_id.into(),
            fault_mode: Mutex::new(FaultMode::Normal),
            sink,
        }
    }

    pub fn set_fault_mode(&self, mode: FaultMode) {
        if let Ok(mut g) = self.fault_mode.lock() {
            *g = mode;
        }
    }

    pub fn remote_received_count(&self) -> usize {
        self.sink.received_total()
    }
}

#[async_trait]
impl Provider for FaultInjectingProvider {
    fn id(&self) -> &str {
        &self.provider_id
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: self.provider_id.clone(),
            provider_kind: "fault-injecting-double".to_string(),
            trust_class: ProviderTrustClass::SimulatedTestDouble,
            side_effecting: true,
            version: Some("v0-fault".to_string()),
            environment: "in-process-simulated".to_string(),
            verification_note: "Fault-injection double for M0 recovery tests".to_string(),
            no_implicit_retry: true,
            discovery: CapabilityState::Supported,
            session_create: CapabilityState::Supported,
            work_submit: CapabilityState::Supported,
            progress_events: CapabilityState::Supported,
            status_query: CapabilityState::Supported,
            session_resume: CapabilityState::Missing,
            cancel_confirm: CapabilityState::Supported,
            artifact_refs: CapabilityState::Supported,
            usage_reporting: CapabilityState::Supported,
            readonly_operation_query: CapabilityState::Supported,
        }
    }

    async fn probe(&self) -> Result<ProviderProbeReport, RsiError> {
        Ok(ProviderProbeReport {
            provider_id: self.provider_id.clone(),
            reachable: true,
            verified: false,
            detail: "Fault-injecting test double (Simulated)".to_string(),
            capabilities: self.capabilities(),
        })
    }

    async fn create_session(
        &self,
        _req: CreateSessionRequest,
    ) -> Result<RemoteSessionHandle, RsiError> {
        Ok(RemoteSessionHandle {
            remote_session_id: format!("fault_ses_{}", Uuid::new_v4()),
            resumed: false,
            created_at: Utc::now(),
        })
    }

    async fn submit_work(&self, req: SubmitWorkRequest) -> Result<WorkSubmissionResult, RsiError> {
        self.sink.received_count.fetch_add(1, Ordering::SeqCst);
        let mode = self
            .fault_mode
            .lock()
            .map(|g| g.clone())
            .unwrap_or(FaultMode::Normal);
        if matches!(mode, FaultMode::TransportErrorAfterSubmitWork) {
            return Err(RsiError::ProviderError(
                "simulated lost response after remote submit_work accepted".to_string(),
            ));
        }

        Ok(WorkSubmissionResult {
            remote_run_id: Some(format!("fault_run_{}", Uuid::new_v4())),
            succeeded: true,
            timed_out: false,
            process_exit_confirmed: true,
            claimed_outcome: Some("ok".to_string()),
            artifacts: vec![],
            evidences: vec![],
            usage: ResourceUsage::default(),
            environment: EnvironmentSnapshot {
                os: std::env::consts::OS.to_string(),
                runtime_release_id: String::new(),
                provider_id: self.provider_id.clone(),
                provider_version: Some("v0-fault".to_string()),
                model_version: None,
                workspace_ref: req.workspace_ref,
                extra: BTreeMap::new(),
            },
            error_message: None,
        })
    }

    async fn dispatch_operation(
        &self,
        req: DispatchOperationRequest,
    ) -> Result<DispatchOperationResponse, RsiError> {
        let mode = self
            .fault_mode
            .lock()
            .map(|g| g.clone())
            .unwrap_or(FaultMode::Normal);

        self.sink.received_count.fetch_add(1, Ordering::SeqCst);
        let remote_op_id = format!("remote_op_{}", Uuid::new_v4());

        match mode {
            FaultMode::Normal => {
                let raw = serde_json::json!({
                    "remote_op_id": remote_op_id,
                    "idempotency_key": req.idempotency_key,
                    "status": "confirmed"
                });
                if let Ok(mut map) = self.sink.records_by_key.lock() {
                    map.insert(
                        req.idempotency_key,
                        RecordedRemoteOp {
                            remote_op_id: remote_op_id.clone(),
                            confirmed_success: true,
                            raw_receipt: raw.clone(),
                        },
                    );
                }
                Ok(DispatchOperationResponse {
                    remote_op_id: Some(remote_op_id),
                    outcome: DispatchOutcome::ConfirmedSuccess,
                    raw_receipt: raw,
                    error_note: None,
                })
            }
            FaultMode::AcknowledgeAsync => {
                let raw = serde_json::json!({
                    "remote_op_id": remote_op_id,
                    "idempotency_key": req.idempotency_key,
                    "status": "acknowledged_async"
                });
                if let Ok(mut map) = self.sink.records_by_key.lock() {
                    map.insert(
                        req.idempotency_key,
                        RecordedRemoteOp {
                            remote_op_id: remote_op_id.clone(),
                            confirmed_success: true,
                            raw_receipt: raw.clone(),
                        },
                    );
                }
                Ok(DispatchOperationResponse {
                    remote_op_id: Some(remote_op_id),
                    outcome: DispatchOutcome::Acknowledged,
                    raw_receipt: raw,
                    error_note: Some("accepted asynchronously; poll read-only status".to_string()),
                })
            }
            FaultMode::DropReceiptAfterAccept { .. } | FaultMode::TransportErrorAfterSubmitWork => {
                if queryable_flag(&mode) {
                    let raw = serde_json::json!({
                        "remote_op_id": remote_op_id,
                        "idempotency_key": req.idempotency_key,
                        "status": "confirmed_after_dropped_receipt"
                    });
                    if let Ok(mut map) = self.sink.records_by_key.lock() {
                        map.insert(
                            req.idempotency_key,
                            RecordedRemoteOp {
                                remote_op_id,
                                confirmed_success: true,
                                raw_receipt: raw,
                            },
                        );
                    }
                }
                Err(RsiError::ProviderError(
                    "simulated transport failure: receipt lost after remote accept".to_string(),
                ))
            }
            FaultMode::FailConfirmed => {
                let raw = serde_json::json!({
                    "remote_op_id": remote_op_id,
                    "idempotency_key": req.idempotency_key,
                    "status": "confirmed_failed"
                });
                if let Ok(mut map) = self.sink.records_by_key.lock() {
                    map.insert(
                        req.idempotency_key,
                        RecordedRemoteOp {
                            remote_op_id: remote_op_id.clone(),
                            confirmed_success: false,
                            raw_receipt: raw.clone(),
                        },
                    );
                }
                Ok(DispatchOperationResponse {
                    remote_op_id: Some(remote_op_id),
                    outcome: DispatchOutcome::ConfirmedFailed,
                    raw_receipt: raw,
                    error_note: Some("remote rejected operation".to_string()),
                })
            }
        }
    }

    async fn query_operation_readonly(
        &self,
        query: OperationQueryRequest,
    ) -> Result<OperationQueryResponse, RsiError> {
        let found = self
            .sink
            .records_by_key
            .lock()
            .ok()
            .and_then(|map| map.get(&query.idempotency_key).cloned());
        match found {
            Some(rec) => Ok(OperationQueryResponse {
                observation: if rec.confirmed_success {
                    RemoteOpObservation::ConfirmedSuccess
                } else {
                    RemoteOpObservation::ConfirmedFailed
                },
                remote_op_id: Some(rec.remote_op_id),
                raw_receipt: Some(rec.raw_receipt),
                note: "recovered via read-only query".to_string(),
            }),
            None => Ok(OperationQueryResponse {
                observation: RemoteOpObservation::NotFoundOrIndeterminate,
                remote_op_id: query.remote_op_id,
                raw_receipt: None,
                note: "not found on remote; cannot prove it was not received".to_string(),
            }),
        }
    }

    async fn resume_session(
        &self,
        _remote_session_id: &str,
    ) -> Result<RemoteSessionHandle, RsiError> {
        Err(RsiError::ProviderError(
            "FaultInjectingProvider does not support session resume".to_string(),
        ))
    }

    async fn cancel_run(
        &self,
        _run_id: &str,
        _remote_run_id: Option<&str>,
    ) -> Result<CancelAck, RsiError> {
        let now = Utc::now();
        Ok(CancelAck {
            requested_at: now,
            confirmed: true,
            confirmed_at: Some(now),
            note: "cancelled".to_string(),
        })
    }
}

fn queryable_flag(mode: &FaultMode) -> bool {
    matches!(mode, FaultMode::DropReceiptAfterAccept { queryable: true })
}
