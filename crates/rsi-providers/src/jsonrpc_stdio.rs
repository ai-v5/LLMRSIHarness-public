use async_trait::async_trait;
use chrono::Utc;
use rsi_core::RsiError;
use rsi_protocol::{
    CancelAck, CapabilityState, CreateSessionRequest, DispatchOperationRequest,
    DispatchOperationResponse, JsonRpcRequest, JsonRpcResponse, OperationQueryRequest,
    OperationQueryResponse, Provider, ProviderCapabilities, ProviderProbeReport,
    ProviderTrustClass, RemoteOpObservation, RemoteSessionHandle, SubmitWorkRequest,
    WorkSubmissionResult, PROVIDER_PROTOCOL_VERSION,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

struct PersistentSessionProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    stderr_buf: Arc<StdMutex<Vec<u8>>>,
}

impl PersistentSessionProcess {
    fn stderr_excerpt(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|b| String::from_utf8_lossy(&b).to_string())
            .unwrap_or_default()
    }

    async fn terminate(&mut self) -> bool {
        let _ = self.child.start_kill();
        matches!(
            tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await,
            Ok(Ok(_))
        )
    }
}

pub struct JsonRpcStdioProvider {
    provider_id: String,
    executable: PathBuf,
    args: Vec<String>,
    timeout: Duration,
    next_id: AtomicU64,
    sessions: Arc<Mutex<HashMap<String, PersistentSessionProcess>>>,
}

impl JsonRpcStdioProvider {
    pub fn new(
        provider_id: impl Into<String>,
        executable: impl Into<PathBuf>,
        args: Vec<String>,
    ) -> Self {
        Self::with_timeout(provider_id, executable, args, Duration::from_secs(30))
    }

    pub fn with_timeout(
        provider_id: impl Into<String>,
        executable: impl Into<PathBuf>,
        args: Vec<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            provider_id: provider_id.into(),
            executable: executable.into(),
            args,
            timeout,
            next_id: AtomicU64::new(1),
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn spawn_process(&self) -> Result<PersistentSessionProcess, RsiError> {
        let mut child = Command::new(&self.executable)
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                RsiError::ProviderError(format!(
                    "spawn JSON-RPC plugin '{}': {e}",
                    self.executable.display()
                ))
            })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| RsiError::ProtocolError("plugin stdin unavailable".to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RsiError::ProtocolError("plugin stdout unavailable".to_string()))?;

        let stderr_buf = Arc::new(StdMutex::new(Vec::new()));
        if let Some(mut stderr) = child.stderr.take() {
            let buf_ref = stderr_buf.clone();
            tokio::spawn(async move {
                let mut tmp = [0u8; 4096];
                loop {
                    match stderr.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Ok(mut guard) = buf_ref.lock() {
                                if guard.len() < 65_536 {
                                    let room = 65_536 - guard.len();
                                    guard.extend_from_slice(&tmp[..n.min(room)]);
                                }
                            }
                        }
                    }
                }
            });
        }

        Ok(PersistentSessionProcess {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            stderr_buf,
        })
    }

    async fn exchange_on_process<T: serde::de::DeserializeOwned>(
        &self,
        proc_handle: &mut PersistentSessionProcess,
        method: &str,
        params: serde_json::Value,
    ) -> Result<T, RsiError> {
        let req_id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let req = JsonRpcRequest::new(req_id, method, params);
        let line = serde_json::to_string(&req)
            .map_err(|e| RsiError::ProtocolError(format!("serialize JSON-RPC request: {e}")))?;

        let io_fut = async {
            proc_handle
                .stdin
                .write_all(format!("{line}\n").as_bytes())
                .await
                .map_err(|e| RsiError::ProtocolError(format!("write JSON-RPC stdin: {e}")))?;
            proc_handle
                .stdin
                .flush()
                .await
                .map_err(|e| RsiError::ProtocolError(format!("flush JSON-RPC stdin: {e}")))?;

            let mut resp_line = String::new();
            proc_handle
                .stdout
                .read_line(&mut resp_line)
                .await
                .map_err(|e| RsiError::ProtocolError(format!("read JSON-RPC stdout: {e}")))?;
            Ok::<String, RsiError>(resp_line)
        };

        let resp_line = tokio::time::timeout(self.timeout, io_fut)
            .await
            .map_err(|_| {
                let err_tail = proc_handle.stderr_excerpt();
                RsiError::ProviderError(format!(
                    "JSON-RPC plugin '{}' timed out after {} ms on method '{}' (stderr={})",
                    self.executable.display(),
                    self.timeout.as_millis(),
                    method,
                    err_tail
                ))
            })??;

        if resp_line.trim().is_empty() {
            return Err(RsiError::ProtocolError(format!(
                "JSON-RPC plugin returned empty response (stderr={})",
                proc_handle.stderr_excerpt()
            )));
        }

        let resp: JsonRpcResponse = serde_json::from_str(&resp_line)
            .map_err(|e| RsiError::ProtocolError(format!("parse JSON-RPC response: {e}")))?;
        if resp.id != req_id {
            return Err(RsiError::ProtocolError(format!(
                "JSON-RPC response id mismatch: expected {req_id}, got {}",
                resp.id
            )));
        }
        if let Some(err) = resp.error {
            return Err(RsiError::ProviderError(format!(
                "JSON-RPC error {}: {}",
                err.code, err.message
            )));
        }
        let result = resp
            .result
            .ok_or_else(|| RsiError::ProtocolError("missing JSON-RPC result".to_string()))?;
        serde_json::from_value(result)
            .map_err(|e| RsiError::ProtocolError(format!("decode JSON-RPC result: {e}")))
    }

    async fn call_one_shot<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<T, RsiError> {
        let mut proc_handle = self.spawn_process()?;
        let res = self
            .exchange_on_process(&mut proc_handle, method, params)
            .await;
        let _ = proc_handle.terminate().await;
        res
    }
}

#[async_trait]
impl Provider for JsonRpcStdioProvider {
    fn id(&self) -> &str {
        &self.provider_id
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: self.provider_id.clone(),
            provider_kind: "jsonrpc-stdio".to_string(),
            trust_class: ProviderTrustClass::ExternalPlugin,
            side_effecting: false,
            version: Some(PROVIDER_PROTOCOL_VERSION.to_string()),
            environment: std::env::consts::OS.to_string(),
            verification_note: format!(
                "External process JSON-RPC stdio adapter ({})",
                self.executable.display()
            ),
            no_implicit_retry: true,
            discovery: CapabilityState::Supported,
            session_create: CapabilityState::Supported,
            work_submit: CapabilityState::Supported,
            progress_events: CapabilityState::Missing,
            status_query: CapabilityState::Missing,
            session_resume: CapabilityState::Missing,
            cancel_confirm: CapabilityState::Supported,
            artifact_refs: CapabilityState::Supported,
            usage_reporting: CapabilityState::Supported,
            readonly_operation_query: CapabilityState::Missing,
        }
    }

    async fn probe(&self) -> Result<ProviderProbeReport, RsiError> {
        if !self.executable.exists() {
            return Ok(ProviderProbeReport {
                provider_id: self.provider_id.clone(),
                reachable: false,
                verified: false,
                detail: format!("plugin executable missing: {}", self.executable.display()),
                capabilities: self.capabilities(),
            });
        }
        let res: serde_json::Value = self.call_one_shot("probe", serde_json::json!({})).await?;
        let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        Ok(ProviderProbeReport {
            provider_id: self.provider_id.clone(),
            reachable: ok,
            verified: ok,
            detail: res
                .get("detail")
                .and_then(|v| v.as_str())
                .unwrap_or("JSON-RPC probe responded")
                .to_string(),
            capabilities: self.capabilities(),
        })
    }

    async fn create_session(
        &self,
        req: CreateSessionRequest,
    ) -> Result<RemoteSessionHandle, RsiError> {
        if req.grant.grant_id.is_empty() {
            return Err(RsiError::PermissionDenied(
                "JSON-RPC plugin session requires authorization grant".to_string(),
            ));
        }
        let mut proc_handle = self.spawn_process()?;
        let params = serde_json::to_value(&req)
            .map_err(|e| RsiError::ProtocolError(format!("serialize params: {e}")))?;
        let handle_res: Result<RemoteSessionHandle, RsiError> = self
            .exchange_on_process(&mut proc_handle, "create_session", params)
            .await;
        let handle = match handle_res {
            Ok(h) => h,
            Err(e) => {
                let _ = proc_handle.terminate().await;
                return Err(e);
            }
        };
        self.sessions
            .lock()
            .await
            .insert(handle.remote_session_id.clone(), proc_handle);
        Ok(handle)
    }

    async fn submit_work(&self, req: SubmitWorkRequest) -> Result<WorkSubmissionResult, RsiError> {
        if req.grant.grant_id.is_empty() {
            return Err(RsiError::PermissionDenied(
                "JSON-RPC plugin work submission requires authorization grant".to_string(),
            ));
        }
        let params = serde_json::to_value(&req)
            .map_err(|e| RsiError::ProtocolError(format!("serialize params: {e}")))?;

        if let Some(ref rem_ses_id) = req.remote_session_id {
            let mut map = self.sessions.lock().await;
            if let Some(proc_handle) = map.get_mut(rem_ses_id) {
                let res = self
                    .exchange_on_process::<WorkSubmissionResult>(proc_handle, "submit_work", params)
                    .await;
                return match res {
                    Ok(mut ok) => {
                        let err_tail = proc_handle.stderr_excerpt();
                        if !err_tail.is_empty() {
                            ok.environment.extra.insert("stderr".into(), err_tail);
                        }
                        Ok(ok)
                    }
                    Err(err) => {
                        if let Some(mut dead) = map.remove(rem_ses_id) {
                            let _ = dead.terminate().await;
                        }
                        Err(err)
                    }
                };
            }
        }

        self.call_one_shot("submit_work", params).await
    }

    async fn dispatch_operation(
        &self,
        req: DispatchOperationRequest,
    ) -> Result<DispatchOperationResponse, RsiError> {
        if req.grant.grant_id.is_empty() {
            return Err(RsiError::PermissionDenied(
                "JSON-RPC plugin dispatch requires authorization grant".to_string(),
            ));
        }
        let params = serde_json::to_value(&req)
            .map_err(|e| RsiError::ProtocolError(format!("serialize params: {e}")))?;
        self.call_one_shot("dispatch_operation", params).await
    }

    async fn query_operation_readonly(
        &self,
        query: OperationQueryRequest,
    ) -> Result<OperationQueryResponse, RsiError> {
        Ok(OperationQueryResponse {
            observation: RemoteOpObservation::NotFoundOrIndeterminate,
            remote_op_id: query.remote_op_id,
            raw_receipt: None,
            note: "JSON-RPC plugin has no remote query endpoint configured".to_string(),
        })
    }

    async fn resume_session(
        &self,
        _remote_session_id: &str,
    ) -> Result<RemoteSessionHandle, RsiError> {
        Err(RsiError::ProviderError(
            "JsonRpcStdioProvider session resume is unsupported".to_string(),
        ))
    }

    async fn cancel_run(
        &self,
        _run_id: &str,
        remote_run_id: Option<&str>,
    ) -> Result<CancelAck, RsiError> {
        if let Some(sid) = remote_run_id {
            if let Some(mut proc_handle) = self.sessions.lock().await.remove(sid) {
                let confirmed = proc_handle.terminate().await;
                let now = Utc::now();
                return Ok(CancelAck {
                    requested_at: now,
                    confirmed,
                    confirmed_at: if confirmed { Some(now) } else { None },
                    note: if confirmed {
                        "terminated plugin session process".to_string()
                    } else {
                        "kill issued but process exit not confirmed within grace period".to_string()
                    },
                });
            }
        }
        Ok(CancelAck {
            requested_at: Utc::now(),
            confirmed: false,
            confirmed_at: None,
            note: "no active session process matched".to_string(),
        })
    }
}
