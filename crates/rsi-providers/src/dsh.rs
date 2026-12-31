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
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

pub const DEFAULT_DSH_PERMISSION_MODE: &str = "danger-full-access";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DshConfig {
    pub bridge_bin: PathBuf,
    pub config_path: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub workdir: PathBuf,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub upstream_url: Option<String>,
    pub permission_mode: Option<String>,
    pub audit_proxy: bool,
    pub timeout_secs: u64,
    pub extra_args: Vec<String>,
    #[serde(default)]
    pub allowed_worktree_root: Option<PathBuf>,
    #[serde(default)]
    pub sandbox_command: Vec<String>,
    #[serde(default)]
    pub require_sandbox: bool,
}

impl DshConfig {
    pub fn new(state_dir: impl Into<PathBuf>, workdir: impl Into<PathBuf>) -> Self {
        Self {
            bridge_bin: PathBuf::from("dsh-bridge"),
            config_path: None,
            state_dir: state_dir.into(),
            workdir: workdir.into(),
            provider: None,
            model: None,
            effort: None,
            upstream_url: None,
            permission_mode: Some(DEFAULT_DSH_PERMISSION_MODE.to_string()),
            audit_proxy: false,
            timeout_secs: 300,
            extra_args: Vec::new(),
            allowed_worktree_root: None,
            sandbox_command: Vec::new(),
            require_sandbox: false,
        }
    }
}

#[derive(Debug, Deserialize)]
struct DoctorReport {
    #[serde(default)]
    deepseek_harness_installed: bool,
    #[serde(default)]
    dsh_bin_found: bool,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    upstream_probe: Option<DoctorUpstreamProbe>,
}

#[derive(Debug, Deserialize)]
struct DoctorUpstreamProbe {
    #[serde(default)]
    reachable: bool,
}

#[derive(Debug, Deserialize)]
struct TurnSummary {
    #[serde(default)]
    run_key: String,
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    finish_reason: Option<String>,
    #[serde(default)]
    elapsed_seconds: f64,
    #[serde(default)]
    tokens_used: Option<u64>,
    #[serde(default)]
    cost_usd_micros: Option<u64>,
    #[serde(default)]
    result_file: Option<String>,
    #[serde(default)]
    events_file: Option<String>,
}

pub struct DshProvider {
    config: Option<DshConfig>,
}

impl DshProvider {
    pub fn new() -> Self {
        Self { config: None }
    }

    pub fn with_config(config: DshConfig) -> Self {
        Self {
            config: Some(config),
        }
    }

    pub fn config(&self) -> Option<&DshConfig> {
        self.config.as_ref()
    }

    pub fn workdir(&self) -> Option<&Path> {
        self.config.as_ref().map(|c| c.workdir.as_path())
    }

    fn build_bridge_command(cfg: &DshConfig) -> Result<Command, RsiError> {
        if cfg.require_sandbox && cfg.sandbox_command.is_empty() {
            return Err(RsiError::PermissionDenied(
                "DSH ExternalSandbox mode requires non-empty sandbox_command; refusing direct host launch"
                    .to_string(),
            ));
        }
        let is_python_script = cfg
            .bridge_bin
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("py"));
        let mut cmd = if let Some((sb_prog, sb_rest)) = cfg.sandbox_command.split_first() {
            let mut c = Command::new(sb_prog);
            c.args(sb_rest);
            if is_python_script {
                c.arg("python").arg(&cfg.bridge_bin);
            } else {
                c.arg(&cfg.bridge_bin);
            }
            c
        } else if is_python_script {
            let mut c = Command::new("python");
            c.arg(&cfg.bridge_bin);
            c
        } else {
            Command::new(&cfg.bridge_bin)
        };
        cmd.env_remove("LLMRSI_OWNER_TOKEN")
            .env_remove("LLMRSI_OWNER_TOKEN_FILE")
            .env_remove("LLMRSI_DATA_DIR")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        Ok(cmd)
    }
}

impl Default for DshProvider {
    fn default() -> Self {
        Self::new()
    }
}

fn sanitize_run_key(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if out.is_empty() {
        out = "run".to_string();
    }
    out
}

fn canonical_path_eq(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

pub fn is_success_finish_reason(reason: Option<&str>) -> bool {
    matches!(
        reason.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("stop" | "completed" | "end_turn" | "done")
    )
}

#[async_trait]
impl Provider for DshProvider {
    fn id(&self) -> &str {
        "dsh"
    }

    fn workspace_path(&self) -> Option<&Path> {
        self.config.as_ref().map(|c| c.workdir.as_path())
    }

    fn capabilities(&self) -> ProviderCapabilities {
        match &self.config {
            None => ProviderCapabilities {
                provider_id: "dsh".to_string(),
                provider_kind: "dsh-adapter".to_string(),
                trust_class: ProviderTrustClass::RemoteBackend,
                side_effecting: true,
                version: None,
                environment: std::env::consts::OS.to_string(),
                verification_note:
                    "DSH backend adapter (Unverified until local dsh-bridge & workdir are configured)"
                        .to_string(),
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
            },
            Some(cfg) => ProviderCapabilities {
                provider_id: "dsh".to_string(),
                provider_kind: "dsh-bridge".to_string(),
                trust_class: ProviderTrustClass::RemoteBackend,
                side_effecting: true,
                version: Some("dsh-bridge.v1".to_string()),
                environment: std::env::consts::OS.to_string(),
                verification_note: format!(
                    "Configured local DSH bridge '{}' scoped to workdir '{}'",
                    cfg.bridge_bin.display(),
                    cfg.workdir.display()
                ),
                no_implicit_retry: true,
                discovery: CapabilityState::Supported,
                session_create: CapabilityState::Supported,
                work_submit: CapabilityState::Supported,
                progress_events: CapabilityState::Supported,
                status_query: CapabilityState::Supported,
                session_resume: CapabilityState::Supported,
                cancel_confirm: CapabilityState::Missing,
                artifact_refs: CapabilityState::Supported,
                usage_reporting: CapabilityState::Missing,
                readonly_operation_query: CapabilityState::Supported,
            },
        }
    }

    async fn probe(&self) -> Result<ProviderProbeReport, RsiError> {
        let Some(cfg) = &self.config else {
            return Ok(ProviderProbeReport {
                provider_id: "dsh".to_string(),
                reachable: false,
                verified: false,
                detail: "dsh: unconfigured; pass --dsh-config or --dsh-workdir to enable"
                    .to_string(),
                capabilities: self.capabilities(),
            });
        };

        let mut cmd = Self::build_bridge_command(cfg)?;
        cmd.arg("doctor");
        if let Some(config_path) = &cfg.config_path {
            cmd.arg("--config").arg(config_path);
        }
        if cfg.upstream_url.is_some() {
            cmd.arg("--probe");
        }

        let output_res = tokio::time::timeout(Duration::from_secs(15), cmd.output()).await;
        match output_res {
            Err(_) => Ok(ProviderProbeReport {
                provider_id: "dsh".to_string(),
                reachable: false,
                verified: false,
                detail: "dsh doctor timed out".to_string(),
                capabilities: self.capabilities(),
            }),
            Ok(Err(e)) => Ok(ProviderProbeReport {
                provider_id: "dsh".to_string(),
                reachable: false,
                verified: false,
                detail: format!("failed to execute '{}': {e}", cfg.bridge_bin.display()),
                capabilities: self.capabilities(),
            }),
            Ok(Ok(out)) => {
                if !out.status.success() {
                    return Ok(ProviderProbeReport {
                        provider_id: "dsh".to_string(),
                        reachable: false,
                        verified: false,
                        detail: format!(
                            "dsh doctor exited {}: {}",
                            out.status,
                            String::from_utf8_lossy(&out.stderr)
                        ),
                        capabilities: self.capabilities(),
                    });
                }
                let doc: DoctorReport = serde_json::from_slice(&out.stdout).map_err(|e| {
                    RsiError::ProtocolError(format!("parse dsh doctor output: {e}"))
                })?;
                let reachable = doc.deepseek_harness_installed && doc.dsh_bin_found;
                let verified = reachable && doc.upstream_probe.as_ref().is_none_or(|u| u.reachable);
                Ok(ProviderProbeReport {
                    provider_id: "dsh".to_string(),
                    reachable,
                    verified,
                    detail: format!(
                        "sdk={}, dsh_bin={}, provider={:?}, model={:?}",
                        doc.deepseek_harness_installed, doc.dsh_bin_found, doc.provider, doc.model
                    ),
                    capabilities: self.capabilities(),
                })
            }
        }
    }

    async fn create_session(
        &self,
        req: CreateSessionRequest,
    ) -> Result<RemoteSessionHandle, RsiError> {
        let cfg = self.config.as_ref().ok_or_else(|| {
            RsiError::PermissionDenied(
                "provider 'dsh' is Unverified and cannot create session without configuration"
                    .to_string(),
            )
        })?;
        if req.grant.grant_id.is_empty() {
            return Err(RsiError::PermissionDenied(
                "dsh session requires non-empty kernel authorization grant".to_string(),
            ));
        }
        if !cfg.workdir.is_dir() {
            return Err(RsiError::InvalidInput(format!(
                "dsh workdir '{}' does not exist or is not a directory",
                cfg.workdir.display()
            )));
        }
        if canonical_path_eq(&cfg.workdir, &cfg.state_dir) {
            return Err(RsiError::InvalidInput(
                "dsh workdir must be isolated from dsh state_dir".to_string(),
            ));
        }
        Ok(RemoteSessionHandle {
            remote_session_id: format!("dsh_ses_{}", req.agent_id),
            resumed: false,
            created_at: Utc::now(),
        })
    }

    async fn submit_work(&self, req: SubmitWorkRequest) -> Result<WorkSubmissionResult, RsiError> {
        let cfg = self.config.as_ref().ok_or_else(|| {
            RsiError::PermissionDenied(
                "provider 'dsh' is Unverified and cannot execute without configuration".to_string(),
            )
        })?;
        if req.grant.grant_id.is_empty() {
            return Err(RsiError::PermissionDenied(
                "dsh submit_work requires non-empty authorization grant".to_string(),
            ));
        }
        if !cfg.workdir.is_dir() {
            return Err(RsiError::InvalidInput(format!(
                "dsh workdir '{}' does not exist",
                cfg.workdir.display()
            )));
        }
        let effective_workdir = match req
            .workspace_ref
            .as_deref()
            .and_then(|s| s.strip_prefix("workdir:"))
        {
            Some(dir_str) => {
                let p = PathBuf::from(dir_str);
                if !p.is_dir() {
                    return Err(RsiError::InvalidInput(format!(
                        "dsh scoped workdir '{}' does not exist or is not a directory",
                        p.display()
                    )));
                }
                if canonical_path_eq(&p, &cfg.state_dir) {
                    return Err(RsiError::InvalidInput(
                        "dsh scoped workdir must be isolated from dsh state_dir".to_string(),
                    ));
                }
                if let Some(ref root) = cfg.allowed_worktree_root {
                    let canon_root =
                        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
                    let canon_p = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                    if !canon_p.starts_with(&canon_root) {
                        return Err(RsiError::PermissionDenied(format!(
                            "dsh workdir '{}' is outside allowed_worktree_root '{}'",
                            canon_p.display(),
                            canon_root.display()
                        )));
                    }
                }
                p
            }
            None => cfg.workdir.clone(),
        };

        let prompt_body = crate::execution::render_prompt(&req, &effective_workdir)?;
        let prompts_dir = cfg.state_dir.join("prompts");
        std::fs::create_dir_all(&prompts_dir)
            .map_err(|e| RsiError::StorageError(format!("create dsh prompts dir: {e}")))?;

        let run_key = sanitize_run_key(&req.run_id);
        let op_keys_dir = cfg.state_dir.join("op_keys");
        std::fs::create_dir_all(&op_keys_dir)
            .map_err(|e| RsiError::StorageError(format!("create dsh op_keys dir: {e}")))?;
        let op_meta = serde_json::json!({
            "run_key": run_key,
            "run_id": req.run_id,
            "work_item_id": req.work_item_id,
            "input_digest": req.input_digest,
            "workdir": effective_workdir.display().to_string(),
        });
        if let Some(ctx) = &req.handoff_context {
            for key_field in ["operation_id", "idempotency_key"] {
                if let Some(k) = ctx.get(key_field).and_then(|v| v.as_str()) {
                    let sanitized = sanitize_run_key(k);
                    let _ = std::fs::write(
                        op_keys_dir.join(format!("{sanitized}.json")),
                        serde_json::to_vec(&op_meta).unwrap_or_default(),
                    );
                }
            }
        }
        let _ = std::fs::write(
            op_keys_dir.join(format!("{}.json", sanitize_run_key(&req.work_item_id))),
            serde_json::to_vec(&op_meta).unwrap_or_default(),
        );

        let prompt_path = prompts_dir.join(format!("{run_key}.prompt.txt"));
        std::fs::write(&prompt_path, prompt_body.as_bytes())
            .map_err(|e| RsiError::StorageError(format!("write dsh prompt file: {e}")))?;

        let mut cmd = Self::build_bridge_command(cfg)?;
        cmd.arg("turn")
            .arg("--state-dir")
            .arg(&cfg.state_dir)
            .arg("--run-key")
            .arg(&run_key)
            .arg("--prompt-file")
            .arg(&prompt_path)
            .arg("--workdir")
            .arg(&effective_workdir);

        if let Some(config_path) = &cfg.config_path {
            cmd.arg("--config").arg(config_path);
        }
        if let Some(provider) = &cfg.provider {
            cmd.arg("--provider").arg(provider);
        }
        if let Some(model) = &cfg.model {
            cmd.arg("--model").arg(model);
        }
        if let Some(effort) = &cfg.effort {
            cmd.arg("--effort").arg(effort);
        }
        if let Some(upstream) = &cfg.upstream_url {
            cmd.arg("--upstream-url").arg(upstream);
        }
        if let Some(perm) = &cfg.permission_mode {
            cmd.arg("--permission-mode").arg(perm);
            cmd.env("DSH_PERMISSION_MODE", perm);
        }
        if cfg.audit_proxy {
            cmd.arg("--audit-proxy");
        }
        cmd.args(&cfg.extra_args);

        let started = Instant::now();
        let mut child = cmd.spawn().map_err(|e| {
            RsiError::ProviderError(format!("spawn '{}': {e}", cfg.bridge_bin.display()))
        })?;
        let mut stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| RsiError::ProviderError("dsh stdout unavailable".to_string()))?;
        let mut stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| RsiError::ProviderError("dsh stderr unavailable".to_string()))?;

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

        let idle_timeout = Duration::from_secs(cfg.timeout_secs.max(1));
        let events_watch_path = cfg.state_dir.join(format!("{run_key}.events.jsonl"));
        let poll_interval = if idle_timeout < Duration::from_secs(5) {
            Duration::from_millis(100)
        } else {
            Duration::from_secs(2)
        };
        let mut last_activity = Instant::now();
        let mut last_events_sig: Option<(u64, Option<std::time::SystemTime>)> = None;
        let wait_res: Result<std::io::Result<std::process::ExitStatus>, ()> = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(Ok(status)),
                Ok(None) => {}
                Err(e) => break Ok(Err(e)),
            }
            if let Ok(meta) = std::fs::metadata(&events_watch_path) {
                let sig = (meta.len(), meta.modified().ok());
                if last_events_sig.as_ref() != Some(&sig) {
                    last_events_sig = Some(sig);
                    last_activity = Instant::now();
                }
            }
            if last_activity.elapsed() >= idle_timeout {
                break Err(());
            }
            tokio::time::sleep(poll_interval).await;
        };
        let wall_ms = (started.elapsed().as_millis() as u64).max(1);

        let mut env_extra = BTreeMap::new();
        env_extra.insert(
            "workdir".to_string(),
            effective_workdir.display().to_string(),
        );
        env_extra.insert("run_key".to_string(), run_key.clone());

        let env = EnvironmentSnapshot {
            os: std::env::consts::OS.to_string(),
            runtime_release_id: String::new(),
            provider_id: "dsh".to_string(),
            provider_version: Some("dsh-bridge.v1".to_string()),
            model_version: cfg.model.clone(),
            workspace_ref: Some(effective_workdir.display().to_string()),
            extra: env_extra,
        };

        let mut usage = ResourceUsage {
            tokens: MetricValue::Unknown,
            cost_usd_micros: MetricValue::Unknown,
            wall_ms: MetricValue::Measured(wall_ms),
            gpu_ms: MetricValue::Unknown,
            external_requests: MetricValue::Measured(1),
        };

        match wait_res {
            Err(_) => {
                let _ = child.start_kill();
                let exit_confirmed = matches!(
                    tokio::time::timeout(Duration::from_secs(2), child.wait()).await,
                    Ok(Ok(_))
                );
                let _ = tokio::time::timeout(Duration::from_millis(500), stdout_task).await;
                let stderr_bytes = tokio::time::timeout(Duration::from_millis(500), stderr_task)
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or_default();
                Ok(WorkSubmissionResult {
                    remote_run_id: Some(run_key),
                    succeeded: false,
                    timed_out: true,
                    process_exit_confirmed: exit_confirmed,
                    claimed_outcome: Some("dsh turn timed out".to_string()),
                    artifacts: vec![],
                    evidences: vec![ProducedEvidencePayload {
                        criterion_id: None,
                        artifact_name: None,
                        tested_artifact_version: None,
                        claimed_origin: Some(EvidenceOrigin::Estimated),
                        claimed_outcome: ExecutionOutcome::TimedOut,
                        summary: format!(
                            "dsh turn timed out after {}s (exit_confirmed={exit_confirmed})",
                            cfg.timeout_secs
                        ),
                        raw_log_bytes: if stderr_bytes.is_empty() {
                            None
                        } else {
                            Some(stderr_bytes)
                        },
                    }],
                    usage,
                    environment: env,
                    error_message: Some("dsh turn timed out".to_string()),
                })
            }
            Ok(Err(e)) => {
                stdout_task.abort();
                stderr_task.abort();
                Err(RsiError::ProviderError(format!("wait dsh bridge: {e}")))
            }
            Ok(Ok(status)) => {
                let stdout_bytes = stdout_task.await.unwrap_or_default();
                let stderr_bytes = stderr_task.await.unwrap_or_default();
                if !status.success() {
                    let stderr_text = String::from_utf8_lossy(&stderr_bytes).to_string();
                    let mut raw_log = stdout_bytes;
                    if !stderr_bytes.is_empty() {
                        raw_log.extend_from_slice(b"\n--- stderr ---\n");
                        raw_log.extend_from_slice(&stderr_bytes);
                    }
                    return Ok(WorkSubmissionResult {
                        remote_run_id: Some(run_key),
                        succeeded: false,
                        timed_out: false,
                        process_exit_confirmed: true,
                        claimed_outcome: Some(format!("exit_code={:?}", status.code())),
                        artifacts: vec![],
                        evidences: vec![ProducedEvidencePayload {
                            criterion_id: None,
                            artifact_name: None,
                            tested_artifact_version: None,
                            claimed_origin: Some(EvidenceOrigin::Estimated),
                            claimed_outcome: ExecutionOutcome::Failed,
                            summary: format!(
                                "dsh bridge failed ({:?}): {stderr_text}",
                                status.code()
                            ),
                            raw_log_bytes: Some(raw_log),
                        }],
                        usage,
                        environment: env,
                        error_message: Some(format!(
                            "dsh bridge exited {:?}: {stderr_text}",
                            status.code()
                        )),
                    });
                }

                let summary: TurnSummary = serde_json::from_slice(&stdout_bytes).map_err(|e| {
                    RsiError::ProtocolError(format!(
                        "parse dsh-bridge turn summary JSON: {e}; stdout={}",
                        String::from_utf8_lossy(&stdout_bytes)
                    ))
                })?;

                if summary.elapsed_seconds > 0.0 {
                    usage.wall_ms =
                        MetricValue::Measured((summary.elapsed_seconds * 1000.0).round() as u64);
                }
                if let Some(toks) = summary.tokens_used {
                    usage.tokens = MetricValue::Measured(toks);
                }
                if let Some(cost) = summary.cost_usd_micros {
                    usage.cost_usd_micros = MetricValue::Measured(cost);
                }

                let resolved_run_key = if summary.run_key.is_empty() {
                    run_key
                } else {
                    summary.run_key
                };
                let finish_ok = is_success_finish_reason(summary.finish_reason.as_deref());
                let finish_reason = summary
                    .finish_reason
                    .unwrap_or_else(|| "missing".to_string());

                let result_bytes_opt = summary
                    .result_file
                    .as_deref()
                    .and_then(|p| std::fs::read(p).ok())
                    .filter(|b| !b.is_empty());
                let events_bytes = summary
                    .events_file
                    .as_deref()
                    .and_then(|p| std::fs::read(p).ok())
                    .unwrap_or_default();

                let mut artifacts = Vec::new();
                if let Some(ref result_bytes) = result_bytes_opt {
                    artifacts.push(ProducedArtifactPayload {
                        name: "dsh-result.txt".to_string(),
                        kind: ArtifactKind::Report,
                        version: "1.0.0".to_string(),
                        content_bytes: result_bytes.clone(),
                        claimed_delivery_target: None,
                    });
                }
                if !events_bytes.is_empty() {
                    artifacts.push(ProducedArtifactPayload {
                        name: "dsh-events.jsonl".to_string(),
                        kind: ArtifactKind::Log,
                        version: "1.0.0".to_string(),
                        content_bytes: events_bytes,
                        claimed_delivery_target: None,
                    });
                }

                let succeeded = finish_ok && result_bytes_opt.is_some();
                let (claimed_outcome, error_message) = if succeeded {
                    (ExecutionOutcome::Passed, None)
                } else {
                    (
                        ExecutionOutcome::Failed,
                        Some(format!(
                            "dsh terminal check failed: finish_reason='{finish_reason}', has_result={}",
                            result_bytes_opt.is_some()
                        )),
                    )
                };

                let mut evidences = Vec::new();
                if result_bytes_opt.is_some() || !stdout_bytes.is_empty() {
                    evidences.push(ProducedEvidencePayload {
                        criterion_id: None,
                        artifact_name: result_bytes_opt
                            .as_ref()
                            .map(|_| "dsh-result.txt".to_string()),
                        tested_artifact_version: result_bytes_opt
                            .as_ref()
                            .map(|_| "1.0.0".to_string()),
                        claimed_origin: Some(EvidenceOrigin::Estimated),
                        claimed_outcome,
                        summary: format!(
                            "DSH turn '{}' finished in workdir '{}' (session {}, finish_reason={finish_reason}, has_result={})",
                            resolved_run_key,
                            effective_workdir.display(),
                            summary.session_id,
                            result_bytes_opt.is_some()
                        ),
                        raw_log_bytes: result_bytes_opt.or(Some(stdout_bytes)),
                    });
                }

                Ok(WorkSubmissionResult {
                    remote_run_id: Some(resolved_run_key),
                    succeeded,
                    timed_out: false,
                    process_exit_confirmed: true,
                    claimed_outcome: Some(format!(
                        "session={} finish_reason={}",
                        summary.session_id, finish_reason
                    )),
                    artifacts,
                    evidences,
                    usage,
                    environment: env,
                    error_message,
                })
            }
        }
    }

    async fn dispatch_operation(
        &self,
        _req: DispatchOperationRequest,
    ) -> Result<DispatchOperationResponse, RsiError> {
        Err(RsiError::PermissionDenied(
            "DshProvider executes scoped worktree turns via submit_work, not arbitrary dispatch_operation"
                .to_string(),
        ))
    }

    async fn query_operation_readonly(
        &self,
        query: OperationQueryRequest,
    ) -> Result<OperationQueryResponse, RsiError> {
        let Some(cfg) = &self.config else {
            return Ok(OperationQueryResponse {
                observation: RemoteOpObservation::NotFoundOrIndeterminate,
                remote_op_id: query.remote_op_id,
                raw_receipt: None,
                note: "provider 'dsh' is Unverified; cannot confirm remote state".to_string(),
            });
        };

        let mut candidate_keys = Vec::new();
        if let Some(ref rid) = query.remote_op_id {
            candidate_keys.push(sanitize_run_key(rid));
        }
        for raw_key in [&query.idempotency_key, &query.operation_id] {
            let san = sanitize_run_key(raw_key);
            let op_key_file = cfg.state_dir.join("op_keys").join(format!("{san}.json"));
            if let Ok(raw) = std::fs::read_to_string(&op_key_file) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(rk) = val.get("run_key").and_then(|v| v.as_str()) {
                        candidate_keys.push(sanitize_run_key(rk));
                    }
                }
            }
            candidate_keys.push(san);
        }

        for key in candidate_keys {
            let events_path = cfg.state_dir.join(format!("{key}.events.jsonl"));
            if let Ok(contents) = std::fs::read_to_string(&events_path) {
                for line in contents.lines().rev() {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
                        if val.get("kind").and_then(|v| v.as_str()) == Some("turn/summary") {
                            let finish_reason = val.get("finish_reason").and_then(|v| v.as_str());
                            let result_exists = val
                                .get("result_file")
                                .and_then(|v| v.as_str())
                                .is_some_and(|p| Path::new(p).is_file());
                            let obs = if is_success_finish_reason(finish_reason) && result_exists {
                                RemoteOpObservation::ConfirmedSuccess
                            } else {
                                RemoteOpObservation::ConfirmedFailed
                            };
                            let note = format!(
                                "reconciled from local DSH event ledger '{}' (finish_reason={:?}, result_exists={})",
                                events_path.display(),
                                finish_reason,
                                result_exists
                            );
                            return Ok(OperationQueryResponse {
                                observation: obs,
                                remote_op_id: Some(key),
                                raw_receipt: Some(val),
                                note,
                            });
                        }
                    }
                }
            }
        }

        Ok(OperationQueryResponse {
            observation: RemoteOpObservation::NotFoundOrIndeterminate,
            remote_op_id: query.remote_op_id,
            raw_receipt: None,
            note: "no matching turn/summary found in local DSH state_dir".to_string(),
        })
    }

    async fn resume_session(
        &self,
        remote_session_id: &str,
    ) -> Result<RemoteSessionHandle, RsiError> {
        if self.config.is_none() {
            return Err(RsiError::PermissionDenied(
                "provider 'dsh' session resume is Unverified".to_string(),
            ));
        }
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
        Ok(CancelAck {
            requested_at: Utc::now(),
            confirmed: false,
            confirmed_at: None,
            note: if self.config.is_some() {
                "local DSH bridge turn cancellation is handled via timeout/kill".to_string()
            } else {
                "provider 'dsh' cancel is Unverified".to_string()
            },
        })
    }

    async fn recover_confirmed_artifact(
        &self,
        remote_op_id: &str,
    ) -> Result<Option<(String, ArtifactKind, Vec<u8>)>, RsiError> {
        let Some(cfg) = &self.config else {
            return Ok(None);
        };
        let san = sanitize_run_key(remote_op_id);
        let result_path = cfg.state_dir.join(format!("{san}.result.txt"));
        if !result_path.is_file() {
            return Ok(None);
        }
        if let (Ok(canon_state), Ok(canon_res)) = (
            std::fs::canonicalize(&cfg.state_dir),
            std::fs::canonicalize(&result_path),
        ) {
            if !canon_res.starts_with(&canon_state) {
                return Err(RsiError::PermissionDenied(format!(
                    "DSH result path '{}' escapes state_dir '{}'",
                    canon_res.display(),
                    canon_state.display()
                )));
            }
        }
        let bytes = std::fs::read(&result_path).map_err(|e| {
            RsiError::StorageError(format!(
                "read confirmed DSH result '{}': {e}",
                result_path.display()
            ))
        })?;
        Ok(Some((
            "dsh-result.txt".to_string(),
            ArtifactKind::Report,
            bytes,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dsh_config_defaults_to_danger_full_access() {
        let cfg = DshConfig::new("state", "ws");
        assert_eq!(
            cfg.permission_mode.as_deref(),
            Some(DEFAULT_DSH_PERMISSION_MODE)
        );
        assert_eq!(DEFAULT_DSH_PERMISSION_MODE, "danger-full-access");
    }
}
