use chrono::Utc;
use rsi_core::{
    ArtifactKind, EnvironmentSnapshot, EvidenceOrigin, ExecutionOutcome, MetricValue, ResourceUsage,
};
use rsi_protocol::{
    JsonRpcError, JsonRpcRequest, JsonRpcResponse, ProducedArtifactPayload,
    ProducedEvidencePayload, RemoteSessionHandle, SubmitWorkRequest, WorkSubmissionResult,
    PROVIDER_PROTOCOL_VERSION,
};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use uuid::Uuid;

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(raw) = line else { break };
        if raw.trim().is_empty() {
            continue;
        }
        let req: Result<JsonRpcRequest, _> = serde_json::from_str(&raw);
        let resp = match req {
            Err(e) => JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id: 0,
                result: None,
                error: Some(JsonRpcError {
                    code: -32700,
                    message: format!("parse error: {e}"),
                    data: None,
                }),
            },
            Ok(req) => handle_request(req),
        };
        let encoded = serde_json::to_string(&resp).unwrap();
        let _ = writeln!(stdout, "{encoded}");
        let _ = stdout.flush();
    }
}

fn handle_request(req: JsonRpcRequest) -> JsonRpcResponse {
    if req.protocol_version != PROVIDER_PROTOCOL_VERSION {
        return JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id: req.id,
            result: None,
            error: Some(JsonRpcError {
                code: -32600,
                message: format!("unsupported protocol version '{}'", req.protocol_version),
                data: None,
            }),
        };
    }

    match req.method.as_str() {
        "probe" => JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id: req.id,
            result: Some(serde_json::json!({
                "ok": true,
                "detail": "rsi-echo-plugin ready (local JSON-RPC stdio process)"
            })),
            error: None,
        },
        "create_session" => {
            let handle = RemoteSessionHandle {
                remote_session_id: format!("rpc_ses_{}", Uuid::new_v4()),
                resumed: false,
                created_at: Utc::now(),
            };
            JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id: req.id,
                result: Some(serde_json::to_value(handle).unwrap()),
                error: None,
            }
        }
        "submit_work" => {
            let work: SubmitWorkRequest = match serde_json::from_value(req.params) {
                Ok(w) => w,
                Err(e) => {
                    return JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: req.id,
                        result: None,
                        error: Some(JsonRpcError {
                            code: -32602,
                            message: format!("invalid submit_work params: {e}"),
                            data: None,
                        }),
                    }
                }
            };
            let artifact_name = "echo-plugin-result.json".to_string();
            let version = "1.0.0".to_string();
            let payload = serde_json::to_vec_pretty(&serde_json::json!({
                "run_id": work.run_id,
                "work_item_id": work.work_item_id,
                "goal_rev_id": work.goal_rev_id,
                "remote_session_id": work.remote_session_id,
                "input_digest": work.input_digest,
                "status": "ok"
            }))
            .unwrap();
            let log_bytes = format!(
                "rsi-echo-plugin executed work_item {} in session {:?}",
                work.work_item_id, work.remote_session_id
            )
            .into_bytes();

            let result = WorkSubmissionResult {
                remote_run_id: Some(format!("rpc_run_{}", Uuid::new_v4())),
                succeeded: true,
                timed_out: false,
                process_exit_confirmed: true,
                claimed_outcome: Some("echo plugin completed".to_string()),
                artifacts: vec![ProducedArtifactPayload {
                    name: artifact_name.clone(),
                    kind: ArtifactKind::RawResult,
                    version: version.clone(),
                    content_bytes: payload,
                    claimed_delivery_target: None,
                }],
                evidences: vec![ProducedEvidencePayload {
                    criterion_id: None,
                    artifact_name: Some(artifact_name),
                    tested_artifact_version: Some(version),
                    claimed_origin: Some(EvidenceOrigin::Observed),
                    claimed_outcome: ExecutionOutcome::Passed,
                    summary: "Real external JSON-RPC stdio process executed work".to_string(),
                    raw_log_bytes: Some(log_bytes),
                }],
                usage: ResourceUsage {
                    tokens: MetricValue::Unknown,
                    cost_usd_micros: MetricValue::Unknown,
                    wall_ms: MetricValue::Measured(5),
                    gpu_ms: MetricValue::Unknown,
                    external_requests: MetricValue::Measured(0),
                },
                environment: EnvironmentSnapshot {
                    os: std::env::consts::OS.to_string(),
                    runtime_release_id: String::new(),
                    provider_id: "jsonrpc-echo".to_string(),
                    provider_version: Some("0.1.0".to_string()),
                    model_version: None,
                    workspace_ref: work.workspace_ref,
                    extra: BTreeMap::from([("transport".into(), "jsonrpc-stdio".into())]),
                },
                error_message: None,
            };

            JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id: req.id,
                result: Some(serde_json::to_value(result).unwrap()),
                error: None,
            }
        }
        other => JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id: req.id,
            result: None,
            error: Some(JsonRpcError {
                code: -32601,
                message: format!("method not found: {other}"),
                data: None,
            }),
        },
    }
}
