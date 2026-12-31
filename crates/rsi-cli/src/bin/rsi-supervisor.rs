use anyhow::{bail, Context, Result};
use clap::Parser;
use rsi_core::id::sha256_hex;
use rsi_core::{ControllerState, HandoffStage, PendingHandoff};
use rsi_runtime::git_ops;
use rsi_runtime::upgrade::run_std_cmd_with_timeout;
use rsi_runtime::RuntimeKernel;
use rsi_storage::SqliteStore;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const HANDOFF_EXIT_CODE: i32 = 42;
const MAX_CONSECUTIVE_ROLLBACKS: usize = 3;

#[derive(Parser)]
#[command(
    name = "rsi-supervisor",
    version,
    about = "LLMRSIHarness supervisor launcher: verifies, launches, health-checks, confirms handoffs, and auto-rolls back Active runtime releases"
)]
struct SupervisorCli {
    #[arg(long, env = "LLMRSI_DATA_DIR")]
    data_dir: PathBuf,

    #[arg(long, default_value_t = false)]
    allow_in_repo_data_dir: bool,

    #[arg(long, default_value_t = false)]
    print_active_only: bool,

    #[arg(long, default_value_t = false)]
    autonomy_loop: bool,

    #[arg(long, default_value_t = 8)]
    max_handoffs: usize,

    #[arg(long, default_value_t = 30)]
    health_check_timeout_secs: u64,

    #[arg(long, default_value_t = 300)]
    first_work_timeout_secs: u64,

    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,
}

#[derive(Clone)]
struct RollbackContext {
    prev_release_id: String,
    to_branch: Option<String>,
}

fn is_inside_git_repo(path: &Path) -> bool {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut cur: Option<&Path> = Some(abs.as_path());
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return true;
        }
        cur = dir.parent();
    }
    false
}

fn verify_active_binary(data_dir: &Path) -> Result<(String, String, PathBuf, String)> {
    let active = SqliteStore::read_active_release_readonly(data_dir)
        .context("read Active release from state.db")?;

    let artifact_ref = active.artifact_ref.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "Active release '{}' ({}) has no artifact_ref binary; run 'rsi release register-baseline'",
            active.id,
            active.version_label
        )
    })?;
    let expected_sha = active.binary_sha256.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "Active release '{}' ({}) missing binary_sha256",
            active.id,
            active.version_label
        )
    })?;

    let bin_path = Path::new(artifact_ref).to_path_buf();
    if !bin_path.is_file() {
        bail!(
            "Active release '{}' binary does not exist at '{}'",
            active.id,
            bin_path.display()
        );
    }
    let bytes = std::fs::read(&bin_path)
        .with_context(|| format!("read Active release binary '{}'", bin_path.display()))?;
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != expected_sha {
        bail!(
            "Active release '{}' binary checksum mismatch for '{}': expected {}, got {}",
            active.id,
            bin_path.display(),
            expected_sha,
            actual_sha
        );
    }
    Ok((active.id, active.version_label, bin_path, actual_sha))
}

fn run_startup_health_check(
    bin_path: &Path,
    data_dir: &Path,
    allow_in_repo: bool,
    release_id: &str,
    expected_sha: &str,
    timeout: Duration,
) -> Result<bool> {
    let mut cmd = Command::new(bin_path);
    cmd.arg("--data-dir").arg(data_dir);
    if allow_in_repo {
        cmd.arg("--allow-in-repo-data-dir");
    }
    cmd.arg("--expected-release-id")
        .arg(release_id)
        .arg("--expected-binary-sha256")
        .arg(expected_sha)
        .arg("--json")
        .arg("recover");
    let Ok((ok, combined, _)) = run_std_cmd_with_timeout(cmd, timeout) else {
        return Ok(false);
    };
    if !ok {
        return Ok(false);
    }
    let marker = b"\n--- stderr ---\n";
    let stdout_slice = if let Some(pos) = combined.windows(marker.len()).position(|w| w == marker) {
        &combined[..pos]
    } else {
        &combined[..]
    };
    let parsed: serde_json::Value = match serde_json::from_slice(stdout_slice) {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    let schema_ok = parsed.get("schema_version").and_then(|s| s.as_str()) == Some("2");
    let no_missing_arts = parsed
        .pointer("/integrity/missing_artifact_blobs")
        .and_then(|a| a.as_array())
        .is_some_and(|a| a.is_empty());
    let no_missing_evs = parsed
        .pointer("/integrity/missing_evidence_blobs")
        .and_then(|a| a.as_array())
        .is_some_and(|a| a.is_empty());
    let no_ownership_mismatch = parsed
        .pointer("/integrity/ownership_mismatches")
        .and_then(|a| a.as_array())
        .is_some_and(|a| a.is_empty());
    Ok(schema_ok && no_missing_arts && no_missing_evs && no_ownership_mismatch)
}

fn find_pending_handoff_for_release(
    data_dir: &Path,
    release_id: &str,
) -> Result<Option<(String, PendingHandoff)>> {
    let entries = SqliteStore::read_meta_with_prefix_readonly(data_dir, "controller_state:")
        .with_context(|| {
            format!(
                "read controller_state metadata from '{}'",
                data_dir.display()
            )
        })?;
    for (key, raw) in entries {
        let st = serde_json::from_str::<ControllerState>(&raw).with_context(|| {
            format!("parse persisted controller_state entry '{key}' during handoff lookup")
        })?;
        if let Some(pending) = st.pending_handoff {
            if pending.to_release_id == release_id {
                return Ok(Some((st.task_id, pending)));
            }
        }
    }
    Ok(None)
}

fn wait_child_with_timeout(
    mut child: Child,
    timeout: Duration,
) -> Result<std::result::Result<ExitStatus, String>> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().context("poll active release child")? {
            return Ok(Ok(status));
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(Err(format!(
                "exceeded first-work timeout ({}s)",
                timeout.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn extract_flag_value(args: &[&str], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    for i in 0..args.len() {
        if args[i] == flag {
            if let Some(val) = args.get(i + 1) {
                return Some((*val).to_string());
            }
        } else if let Some(rest) = args[i].strip_prefix(&prefix) {
            return Some(rest.to_string());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn confirm_handoff_via_new_binary(
    bin_path: &Path,
    data_dir: &Path,
    allow_in_repo: bool,
    release_id: &str,
    expected_sha: &str,
    task_id: &str,
    handoff_id: &str,
    confirm_token: &str,
    stage: &str,
    worktree: Option<&str>,
    timeout: Duration,
) -> bool {
    let mut cmd = Command::new(bin_path);
    cmd.arg("--data-dir").arg(data_dir);
    if allow_in_repo {
        cmd.arg("--allow-in-repo-data-dir");
    }
    cmd.arg("--expected-release-id")
        .arg(release_id)
        .arg("--expected-binary-sha256")
        .arg(expected_sha)
        .arg("autonomy")
        .arg("confirm-handoff")
        .arg("--task-id")
        .arg(task_id)
        .arg("--handoff-id")
        .arg(handoff_id)
        .arg("--stage")
        .arg(stage);
    if !confirm_token.is_empty() {
        cmd.arg("--confirm-token").arg(confirm_token);
    }
    if let Some(wt) = worktree {
        cmd.arg("--worktree").arg(wt);
    }
    match run_std_cmd_with_timeout(cmd, timeout) {
        Ok((ok, combined, _)) => {
            if !ok {
                eprintln!(
                    "rsi-supervisor: confirm-handoff '{}' (stage={}) failed on release '{}': {}",
                    handoff_id,
                    stage,
                    release_id,
                    String::from_utf8_lossy(&combined).trim()
                );
            }
            ok
        }
        Err(e) => {
            eprintln!("rsi-supervisor: confirm-handoff timed out or failed: {e}");
            false
        }
    }
}

fn auto_rollback(data_dir: &Path, prev_release_id: &str, reason: &str) -> Result<()> {
    let kernel = RuntimeKernel::open(data_dir)
        .with_context(|| format!("open kernel for auto-rollback at {}", data_dir.display()))?;
    let rep = kernel
        .upgrade
        .rollback_to_release_supervised(prev_release_id, reason)
        .with_context(|| format!("rollback to '{prev_release_id}'"))?;
    eprintln!(
        "rsi-supervisor: AUTO_ROLLED_BACK from '{}' to '{}' ({})",
        rep.displaced_release_id, rep.restored_release_id, reason
    );
    Ok(())
}

fn perform_rollback_and_verify(
    cli: &SupervisorCli,
    rb: &RollbackContext,
    worktree: Option<&str>,
    reason: &str,
    rollbacks: &mut usize,
    timeout: Duration,
) -> Result<()> {
    auto_rollback(&cli.data_dir, &rb.prev_release_id, reason)?;
    if let Some(wt_str) = worktree {
        let wt = Path::new(wt_str);
        if git_ops::is_git_repo(wt) {
            if let Some(ref br) = rb.to_branch {
                git_ops::delete_branch(wt, br);
            }
        }
    }
    let (restored_id, _label, restored_bin, restored_sha) = verify_active_binary(&cli.data_dir)
        .context("verify restored stable release after auto-rollback")?;
    if !run_startup_health_check(
        &restored_bin,
        &cli.data_dir,
        cli.allow_in_repo_data_dir,
        &restored_id,
        &restored_sha,
        timeout,
    )? {
        bail!("restored release '{restored_id}' failed startup health check after rollback");
    }
    *rollbacks += 1;
    if *rollbacks > MAX_CONSECUTIVE_ROLLBACKS {
        bail!("exceeded max consecutive auto-rollbacks ({MAX_CONSECUTIVE_ROLLBACKS})");
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = SupervisorCli::parse();
    if !cli.allow_in_repo_data_dir && is_inside_git_repo(&cli.data_dir) {
        bail!(
            "refusing runtime data_dir inside Git repository ({}); pass an out-of-repo --data-dir or LLMRSI_DATA_DIR",
            cli.data_dir.display()
        );
    }

    if cli.print_active_only {
        let (release_id, version_label, bin_path, actual_sha) =
            verify_active_binary(&cli.data_dir)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "release_id": release_id,
                "version_label": version_label,
                "artifact_ref": bin_path.display().to_string(),
                "binary_sha256": actual_sha,
                "verified": true,
            }))?
        );
        return Ok(());
    }

    let forward_args: Vec<&str> = cli
        .args
        .iter()
        .skip_while(|a| a.as_str() == "--")
        .map(String::as_str)
        .collect();

    if !cli.autonomy_loop {
        let (release_id, _label, bin_path, actual_sha) = verify_active_binary(&cli.data_dir)?;
        let mut cmd = Command::new(&bin_path);
        cmd.arg("--data-dir").arg(&cli.data_dir);
        if cli.allow_in_repo_data_dir {
            cmd.arg("--allow-in-repo-data-dir");
        }
        cmd.arg("--expected-release-id")
            .arg(&release_id)
            .arg("--expected-binary-sha256")
            .arg(&actual_sha)
            .args(&forward_args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let status = cmd
            .status()
            .with_context(|| format!("launch active release binary '{}'", bin_path.display()))?;
        std::process::exit(status.code().unwrap_or(1));
    }

    let worktree_arg = extract_flag_value(&forward_args, "--worktree");
    let hc_timeout = Duration::from_secs(cli.health_check_timeout_secs.max(1));
    let fw_timeout = Duration::from_secs(cli.first_work_timeout_secs.max(1));
    let mut handoffs = 0usize;
    let mut rollbacks = 0usize;
    let mut rollback_candidate: Option<String> = None;

    loop {
        let (release_id, _label, bin_path, actual_sha) = match verify_active_binary(&cli.data_dir) {
            Ok(v) => v,
            Err(err) => {
                let fallback_ctx = match rollback_candidate.clone() {
                    Some(prev_release_id) => Some(RollbackContext {
                        prev_release_id,
                        to_branch: None,
                    }),
                    None => {
                        let act = SqliteStore::read_active_release_readonly(&cli.data_dir)
                            .with_context(|| {
                                format!(
                                    "read active release during binary recovery at '{}'",
                                    cli.data_dir.display()
                                )
                            })?;
                        find_pending_handoff_for_release(&cli.data_dir, &act.id)?.map(|(_, p)| {
                            RollbackContext {
                                prev_release_id: p.from_release_id,
                                to_branch: p.to_branch,
                            }
                        })
                    }
                };
                if let Some(ref rb) = fallback_ctx {
                    perform_rollback_and_verify(
                        &cli,
                        rb,
                        worktree_arg.as_deref(),
                        &format!("candidate binary verification failed after switch: {err}"),
                        &mut rollbacks,
                        hc_timeout,
                    )?;
                    rollback_candidate = None;
                    continue;
                }
                return Err(err);
            }
        };

        let pending_handoff_opt = find_pending_handoff_for_release(&cli.data_dir, &release_id)?;
        let active_rollback_ctx: Option<RollbackContext> = pending_handoff_opt
            .as_ref()
            .map(|(_, p)| RollbackContext {
                prev_release_id: p.from_release_id.clone(),
                to_branch: p.to_branch.clone(),
            })
            .or_else(|| {
                rollback_candidate
                    .clone()
                    .map(|prev_release_id| RollbackContext {
                        prev_release_id,
                        to_branch: None,
                    })
            });

        if !run_startup_health_check(
            &bin_path,
            &cli.data_dir,
            cli.allow_in_repo_data_dir,
            &release_id,
            &actual_sha,
            hc_timeout,
        )? {
            if let Some(ref rb) = active_rollback_ctx {
                perform_rollback_and_verify(
                    &cli,
                    rb,
                    worktree_arg.as_deref(),
                    "candidate failed startup health check after switch",
                    &mut rollbacks,
                    hc_timeout,
                )?;
                rollback_candidate = None;
                continue;
            }
            bail!(
                "Active release '{}' failed startup health check at '{}'",
                release_id,
                bin_path.display()
            );
        }

        // P0-01 + R4-06: Stage 1 startup confirmation inside the newly launched binary, while
        // KEEPING persisted PendingFirstWork rollback protection across the first real work run.
        if let Some((ref task_id, ref pending)) = pending_handoff_opt {
            if pending.stage == HandoffStage::PendingStartup {
                let confirmed = confirm_handoff_via_new_binary(
                    &bin_path,
                    &cli.data_dir,
                    cli.allow_in_repo_data_dir,
                    &release_id,
                    &actual_sha,
                    task_id,
                    &pending.handoff_id,
                    &pending.confirm_token,
                    "startup",
                    worktree_arg.as_deref(),
                    hc_timeout,
                );
                if !confirmed {
                    let rb = active_rollback_ctx.unwrap_or_else(|| RollbackContext {
                        prev_release_id: pending.from_release_id.clone(),
                        to_branch: pending.to_branch.clone(),
                    });
                    perform_rollback_and_verify(
                        &cli,
                        &rb,
                        worktree_arg.as_deref(),
                        &format!(
                            "candidate '{}' failed startup handoff confirmation '{}'",
                            release_id, pending.handoff_id
                        ),
                        &mut rollbacks,
                        hc_timeout,
                    )?;
                    rollback_candidate = None;
                    continue;
                }
            }
        }

        let mut cmd = Command::new(&bin_path);
        cmd.arg("--data-dir").arg(&cli.data_dir);
        if cli.allow_in_repo_data_dir {
            cmd.arg("--allow-in-repo-data-dir");
        }
        cmd.arg("--expected-release-id")
            .arg(&release_id)
            .arg("--expected-binary-sha256")
            .arg(&actual_sha)
            .args(&forward_args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        let is_first_work_run = pending_handoff_opt.is_some();
        let code: i32 = if is_first_work_run {
            let child = cmd.spawn().with_context(|| {
                format!("launch active release binary '{}'", bin_path.display())
            })?;
            match wait_child_with_timeout(child, fw_timeout)? {
                Ok(status) => status.code().unwrap_or(1),
                Err(timeout_msg) => {
                    if let Some(ref rb) = active_rollback_ctx {
                        perform_rollback_and_verify(
                            &cli,
                            rb,
                            worktree_arg.as_deref(),
                            &format!(
                                "newly switched release timed out on first work: {timeout_msg}"
                            ),
                            &mut rollbacks,
                            hc_timeout,
                        )?;
                        rollback_candidate = None;
                        continue;
                    }
                    bail!(
                        "Active release '{}' timed out during first work: {timeout_msg}",
                        release_id
                    );
                }
            }
        } else {
            let status = cmd.status().with_context(|| {
                format!("launch active release binary '{}'", bin_path.display())
            })?;
            status.code().unwrap_or(1)
        };

        if code == 0 {
            if let Some((ref task_id, ref pending)) =
                find_pending_handoff_for_release(&cli.data_dir, &release_id)?
            {
                let stable_confirmed = confirm_handoff_via_new_binary(
                    &bin_path,
                    &cli.data_dir,
                    cli.allow_in_repo_data_dir,
                    &release_id,
                    &actual_sha,
                    task_id,
                    &pending.handoff_id,
                    &pending.confirm_token,
                    "stable",
                    worktree_arg.as_deref(),
                    hc_timeout,
                );
                if !stable_confirmed {
                    let rb = active_rollback_ctx.unwrap_or_else(|| RollbackContext {
                        prev_release_id: pending.from_release_id.clone(),
                        to_branch: pending.to_branch.clone(),
                    });
                    perform_rollback_and_verify(
                        &cli,
                        &rb,
                        worktree_arg.as_deref(),
                        &format!(
                            "candidate '{}' exited 0 without verified first-work evidence for stable handoff '{}'",
                            release_id, pending.handoff_id
                        ),
                        &mut rollbacks,
                        hc_timeout,
                    )?;
                    rollback_candidate = None;
                    continue;
                }
            }
            return Ok(());
        } else if code == HANDOFF_EXIT_CODE {
            handoffs += 1;
            rollbacks = 0;
            if handoffs > cli.max_handoffs {
                bail!("exceeded max_handoffs ({})", cli.max_handoffs);
            }
            rollback_candidate = Some(release_id);
            continue;
        } else {
            let latest_rb = find_pending_handoff_for_release(&cli.data_dir, &release_id)?
                .map(|(_, p)| RollbackContext {
                    prev_release_id: p.from_release_id,
                    to_branch: p.to_branch,
                })
                .or(active_rollback_ctx);
            if let Some(ref rb) = latest_rb {
                perform_rollback_and_verify(
                    &cli,
                    rb,
                    worktree_arg.as_deref(),
                    &format!("newly switched release exited abnormally with code {code}"),
                    &mut rollbacks,
                    hc_timeout,
                )?;
                rollback_candidate = None;
                continue;
            }
            std::process::exit(code);
        }
    }
}
