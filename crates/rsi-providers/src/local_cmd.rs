use async_trait::async_trait;
use chrono::Utc;
use rsi_core::{
    ArtifactKind, EnvironmentSnapshot, EvidenceOrigin, ExecutionOutcome, MetricValue,
    ResourceUsage, RsiError,
};
use rsi_protocol::{
    CancelAck, CapabilityState, CreateSessionRequest, DispatchOperationRequest,
    DispatchOperationResponse, OperationQueryRequest, OperationQueryResponse,
    ProducedArtifactPayload, ProducedEvidencePayload, Provider, ProviderCapabilities,
    ProviderProbeReport, ProviderTrustClass, RemoteOpObservation, RemoteSessionHandle,
    SubmitWorkRequest, WorkSubmissionResult,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use uuid::Uuid;

pub struct LocalCommandProvider {
    provider_id: String,
    program: PathBuf,
    fixed_args: Vec<String>,
    working_dir: Option<PathBuf>,
    timeout: Duration,
    side_effecting: bool,
}

impl LocalCommandProvider {
    pub fn new(
        provider_id: impl Into<String>,
        program: impl Into<PathBuf>,
        fixed_args: Vec<String>,
        working_dir: Option<PathBuf>,
        timeout: Duration,
    ) -> Self {
        Self {
            provider_id: provider_id.into(),
            program: program.into(),
            fixed_args,
            working_dir,
            timeout,
            side_effecting: false,
        }
    }

    pub fn with_side_effecting(mut self, side_effecting: bool) -> Self {
        self.side_effecting = side_effecting;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[async_trait]
impl Provider for LocalCommandProvider {
    fn id(&self) -> &str {
        &self.provider_id
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: self.provider_id.clone(),
            provider_kind: "local-command".to_string(),
            trust_class: ProviderTrustClass::KernelLocalCommand,
            side_effecting: self.side_effecting,
            version: Some("v0-local-cmd".to_string()),
            environment: std::env::consts::OS.to_string(),
            verification_note: format!(
                "Real local process execution for '{}'",
                self.program.display()
            ),
            no_implicit_retry: true,
            discovery: CapabilityState::Supported,
            session_create: CapabilityState::Supported,
            work_submit: CapabilityState::Supported,
            progress_events: CapabilityState::Missing,
            status_query: CapabilityState::Missing,
            session_resume: CapabilityState::Missing,
            cancel_confirm: CapabilityState::Missing,
            artifact_refs: CapabilityState::Supported,
            usage_reporting: CapabilityState::Supported,
            readonly_operation_query: CapabilityState::Missing,
        }
    }

    async fn probe(&self) -> Result<ProviderProbeReport, RsiError> {
        let exists = self.program.exists();
        Ok(ProviderProbeReport {
            provider_id: self.provider_id.clone(),
            reachable: exists,
            verified: exists,
            detail: if exists {
                format!("Executable found at {}", self.program.display())
            } else {
                format!("Executable not found at {}", self.program.display())
            },
            capabilities: self.capabilities(),
        })
    }

    async fn create_session(
        &self,
        req: CreateSessionRequest,
    ) -> Result<RemoteSessionHandle, RsiError> {
        if req.grant.grant_id.is_empty() {
            return Err(RsiError::PermissionDenied(
                "local command session requires non-empty authorization grant".to_string(),
            ));
        }
        Ok(RemoteSessionHandle {
            remote_session_id: format!("local_ses_{}", Uuid::new_v4()),
            resumed: false,
            created_at: Utc::now(),
        })
    }

    async fn submit_work(&self, req: SubmitWorkRequest) -> Result<WorkSubmissionResult, RsiError> {
        if req.grant.grant_id.is_empty() {
            return Err(RsiError::PermissionDenied(
                "local command execution requires explicit authorization grant".to_string(),
            ));
        }
        let effective_dir: Option<PathBuf> = match req
            .workspace_ref
            .as_deref()
            .and_then(|s| s.strip_prefix("workdir:"))
        {
            Some(dir_str) => {
                let p = PathBuf::from(dir_str);
                if !p.is_dir() {
                    return Err(RsiError::InvalidInput(format!(
                        "local-cmd requested workspace_ref workdir '{}' is not a directory",
                        p.display()
                    )));
                }
                Some(p)
            }
            None => self.working_dir.clone(),
        };

        let start = Instant::now();
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.fixed_args);
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        cmd.kill_on_drop(true);
        if let Some(ref dir) = effective_dir {
            cmd.current_dir(dir);
        }

        let mut child = cmd.spawn().map_err(|e| {
            RsiError::ProviderError(format!("failed to spawn '{}': {e}", self.program.display()))
        })?;

        let mut stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| RsiError::ProviderError("child stdout unavailable".to_string()))?;
        let mut stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| RsiError::ProviderError("child stderr unavailable".to_string()))?;

        let stdout_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = stdout_pipe.read_to_end(&mut buf).await;
            buf
        });
        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = stderr_pipe.read_to_end(&mut buf).await;
            buf
        });

        let wait_res = tokio::time::timeout(self.timeout, child.wait()).await;
        let elapsed_ms = start.elapsed().as_millis() as u64;

        let actual_workspace_ref = effective_dir
            .as_ref()
            .map(|d| d.display().to_string())
            .or_else(|| {
                std::env::current_dir()
                    .ok()
                    .map(|d| d.display().to_string())
            });
        let env = EnvironmentSnapshot {
            os: std::env::consts::OS.to_string(),
            runtime_release_id: String::new(),
            provider_id: self.provider_id.clone(),
            provider_version: Some("v0-local-cmd".to_string()),
            model_version: None,
            workspace_ref: actual_workspace_ref,
            extra: BTreeMap::from([("program".to_string(), self.program.display().to_string())]),
        };

        let usage = ResourceUsage {
            tokens: MetricValue::Unknown,
            cost_usd_micros: MetricValue::Unknown,
            wall_ms: MetricValue::Measured(elapsed_ms.max(1)),
            gpu_ms: MetricValue::Unknown,
            external_requests: MetricValue::Measured(0),
        };

        match wait_res {
            Err(_) => {
                let _ = child.start_kill();
                let exit_confirmed = matches!(
                    tokio::time::timeout(Duration::from_secs(2), child.wait()).await,
                    Ok(Ok(_))
                );
                let stdout_bytes = tokio::time::timeout(Duration::from_millis(500), stdout_task)
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or_default();
                let stderr_bytes = tokio::time::timeout(Duration::from_millis(500), stderr_task)
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or_default();
                let mut combined = stdout_bytes;
                if !stderr_bytes.is_empty() {
                    combined.extend_from_slice(b"\n--- stderr ---\n");
                    combined.extend_from_slice(&stderr_bytes);
                }
                Ok(WorkSubmissionResult {
                    remote_run_id: None,
                    succeeded: false,
                    timed_out: true,
                    process_exit_confirmed: exit_confirmed,
                    claimed_outcome: Some("timed out".to_string()),
                    artifacts: vec![],
                    evidences: vec![ProducedEvidencePayload {
                        criterion_id: None,
                        artifact_name: None,
                        tested_artifact_version: None,
                        claimed_origin: Some(EvidenceOrigin::Observed),
                        claimed_outcome: ExecutionOutcome::TimedOut,
                        summary: format!(
                            "command timed out after {} ms (exit_confirmed={exit_confirmed})",
                            self.timeout.as_millis()
                        ),
                        raw_log_bytes: if combined.is_empty() {
                            None
                        } else {
                            Some(combined)
                        },
                    }],
                    usage,
                    environment: env,
                    error_message: Some("process timed out".to_string()),
                })
            }
            Ok(Err(e)) => {
                stdout_task.abort();
                stderr_task.abort();
                Err(RsiError::ProviderError(format!(
                    "wait failed for '{}': {e}",
                    self.program.display()
                )))
            }
            Ok(Ok(status)) => {
                let stdout_bytes = stdout_task.await.unwrap_or_default();
                let stderr_bytes = stderr_task.await.unwrap_or_default();
                let success = status.success();
                let mut combined = stdout_bytes;
                if !stderr_bytes.is_empty() {
                    combined.extend_from_slice(b"\n--- stderr ---\n");
                    combined.extend_from_slice(&stderr_bytes);
                }
                let artifact_name = "command-output.log".to_string();
                let version = "1.0.0".to_string();
                Ok(WorkSubmissionResult {
                    remote_run_id: Some(format!("proc_{}", Uuid::new_v4())),
                    succeeded: success,
                    timed_out: false,
                    process_exit_confirmed: true,
                    claimed_outcome: Some(format!("exit_code={:?}", status.code())),
                    artifacts: vec![ProducedArtifactPayload {
                        name: artifact_name.clone(),
                        kind: ArtifactKind::Log,
                        version: version.clone(),
                        content_bytes: combined.clone(),
                        claimed_delivery_target: None,
                    }],
                    evidences: vec![ProducedEvidencePayload {
                        criterion_id: None,
                        artifact_name: Some(artifact_name),
                        tested_artifact_version: Some(version),
                        claimed_origin: Some(EvidenceOrigin::Observed),
                        claimed_outcome: if success {
                            ExecutionOutcome::Passed
                        } else {
                            ExecutionOutcome::Failed
                        },
                        summary: format!(
                            "Process '{}' exited with {:?}",
                            self.program.display(),
                            status.code()
                        ),
                        raw_log_bytes: Some(combined),
                    }],
                    usage,
                    environment: env,
                    error_message: if success {
                        None
                    } else {
                        Some(format!("non-zero exit: {:?}", status.code()))
                    },
                })
            }
        }
    }

    async fn dispatch_operation(
        &self,
        _req: DispatchOperationRequest,
    ) -> Result<DispatchOperationResponse, RsiError> {
        Err(RsiError::ProviderError(
            "LocalCommandProvider does not support remote operation dispatch".to_string(),
        ))
    }

    async fn query_operation_readonly(
        &self,
        query: OperationQueryRequest,
    ) -> Result<OperationQueryResponse, RsiError> {
        Ok(OperationQueryResponse {
            observation: RemoteOpObservation::NotFoundOrIndeterminate,
            remote_op_id: query.remote_op_id,
            raw_receipt: None,
            note: "LocalCommandProvider has no remote ledger".to_string(),
        })
    }

    async fn resume_session(
        &self,
        _remote_session_id: &str,
    ) -> Result<RemoteSessionHandle, RsiError> {
        Err(RsiError::ProviderError(
            "LocalCommandProvider does not support session resume".to_string(),
        ))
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
            note: "LocalCommandProvider does not support async cancellation".to_string(),
        })
    }
}
