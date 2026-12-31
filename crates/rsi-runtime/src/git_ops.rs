use crate::upgrade::run_std_cmd_with_timeout;
use rsi_core::RsiError;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::Duration;

const GIT_TIMEOUT_SECS: u64 = 60;

fn run_git(repo: &Path, args: &[&str]) -> Result<(bool, String), RsiError> {
    let mut cmd = StdCommand::new("git");
    cmd.arg("-C").arg(repo).args(args);
    let (ok, out, _) = run_std_cmd_with_timeout(cmd, Duration::from_secs(GIT_TIMEOUT_SECS))?;
    Ok((ok, String::from_utf8_lossy(&out).to_string()))
}

fn run_git_checked(repo: &Path, args: &[&str], op_desc: &str) -> Result<String, RsiError> {
    let (ok, text) = run_git(repo, args)?;
    if !ok {
        return Err(RsiError::ProviderError(format!(
            "git {op_desc} failed in '{}': {}",
            repo.display(),
            text.trim()
        )));
    }
    Ok(text)
}

pub fn is_git_repo(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    matches!(
        run_git(dir, &["rev-parse", "--is-inside-work-tree"]),
        Ok((true, ref s)) if s.trim() == "true"
    )
}

pub fn head_commit_sha(repo: &Path) -> Result<String, RsiError> {
    let out = run_git_checked(repo, &["rev-parse", "HEAD"], "rev-parse HEAD")?;
    let first_line = out.lines().next().unwrap_or("").trim().to_string();
    if first_line.is_empty() {
        return Err(RsiError::IntegrityViolation(format!(
            "empty HEAD commit SHA in '{}'",
            repo.display()
        )));
    }
    Ok(first_line)
}

pub fn commit_exists(repo: &Path, commit_sha: &str) -> bool {
    let spec = format!("{commit_sha}^{{commit}}");
    matches!(run_git(repo, &["cat-file", "-e", &spec]), Ok((true, _)))
}

pub fn is_working_tree_clean(repo: &Path) -> Result<bool, RsiError> {
    let out = run_git_checked(repo, &["status", "--porcelain"], "status --porcelain")?;
    Ok(out.trim().is_empty())
}

pub fn create_candidate_worktree(
    repo: &Path,
    base_sha: &str,
    branch: &str,
    worktree_dir: &Path,
) -> Result<(), RsiError> {
    if let Some(parent) = worktree_dir.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| RsiError::StorageError(format!("create worktree parent dir: {e}")))?;
    }
    let wt_str = worktree_dir.to_string_lossy().to_string();
    let _ = run_git_checked(
        repo,
        &["worktree", "add", "-b", branch, &wt_str, base_sha],
        "worktree add",
    )?;
    Ok(())
}

pub fn commit_candidate_changes(
    worktree_dir: &Path,
    base_sha: &str,
    message: &str,
) -> Result<(String, Vec<String>), RsiError> {
    let status = run_git_checked(worktree_dir, &["status", "--porcelain"], "status")?;
    if !status.trim().is_empty() {
        run_git_checked(worktree_dir, &["add", "-A"], "add -A")?;
        let mut cmd = StdCommand::new("git");
        cmd.arg("-C").arg(worktree_dir).args([
            "-c",
            "user.name=LLMRSIHarness-Kernel",
            "-c",
            "user.email=kernel@llmrsi.local",
            "commit",
            "-m",
            message,
        ]);
        let (ok, out, _) = run_std_cmd_with_timeout(cmd, Duration::from_secs(GIT_TIMEOUT_SECS))?;
        if !ok {
            return Err(RsiError::ProviderError(format!(
                "git commit failed in '{}': {}",
                worktree_dir.display(),
                String::from_utf8_lossy(&out).trim()
            )));
        }
    }

    let new_sha = head_commit_sha(worktree_dir)?;
    let changed_files = changed_files_between(worktree_dir, base_sha, &new_sha)?;
    if new_sha == base_sha || changed_files.is_empty() {
        return Err(RsiError::AcceptanceRejected(
            "candidate produced no git source changes relative to baseline commit".to_string(),
        ));
    }
    Ok((new_sha, changed_files))
}

pub fn changed_files_between(
    repo: &Path,
    base_sha: &str,
    cand_sha: &str,
) -> Result<Vec<String>, RsiError> {
    if base_sha == cand_sha {
        return Ok(Vec::new());
    }
    let range = format!("{base_sha}..{cand_sha}");
    let out = run_git_checked(repo, &["diff", "--name-only", &range], "diff --name-only")?;
    let mut files = Vec::new();
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "--- stderr ---" {
            break;
        }
        files.push(trimmed.replace('\\', "/"));
    }
    Ok(files)
}

pub fn export_commit_snapshot(
    repo: &Path,
    commit_sha: &str,
    dest_dir: &Path,
) -> Result<(), RsiError> {
    if let Some(parent) = dest_dir.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| RsiError::StorageError(format!("create snapshot parent: {e}")))?;
    }
    let dest_str = dest_dir.to_string_lossy().to_string();
    let _ = run_git_checked(
        repo,
        &["worktree", "add", "--detach", &dest_str, commit_sha],
        "worktree add --detach",
    )?;
    Ok(())
}

fn canonical_or_normalized(p: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    };
    if let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) {
        if let Ok(cp) = std::fs::canonicalize(parent) {
            return cp.join(name);
        }
    }
    abs
}

fn canonical_eq(a: &Path, b: &Path) -> bool {
    canonical_or_normalized(a) == canonical_or_normalized(b)
}

fn list_registered_linked_worktrees(repo: &Path) -> Result<Vec<PathBuf>, RsiError> {
    let out = run_git_checked(
        repo,
        &["worktree", "list", "--porcelain"],
        "worktree list --porcelain",
    )?;
    let canon_repo = canonical_or_normalized(repo);
    let mut linked = Vec::new();
    for line in out.lines() {
        let trimmed = line.trim();
        if let Some(wt_raw) = trimmed.strip_prefix("worktree ") {
            let wt_path = canonical_or_normalized(Path::new(wt_raw.trim()));
            if wt_path != canon_repo {
                linked.push(wt_path);
            }
        }
    }
    Ok(linked)
}

pub fn remove_detached_worktree(repo: &Path, dest_dir: &Path) {
    if canonical_eq(repo, dest_dir) || dest_dir.join(".git").is_dir() {
        return;
    }
    let dest_str = dest_dir.to_string_lossy().to_string();
    let _ = run_git(repo, &["worktree", "remove", "--force", &dest_str]);
    if dest_dir.exists() {
        let _ = std::fs::remove_dir_all(dest_dir);
    }
    let _ = run_git(repo, &["worktree", "prune"]);
}

pub fn is_protected_eval_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let norm = norm.strip_prefix("./").unwrap_or(&norm);
    norm == "crates/rsi-evaluation"
        || norm.starts_with("crates/rsi-evaluation/")
        || norm == "crates/rsi-runtime/src/upgrade.rs"
        || norm == "crates/rsi-runtime/src/git_ops.rs"
        || norm == "crates/rsi-runtime/src/controller.rs"
        || norm == "crates/rsi-cli/src/bin/rsi-supervisor.rs"
        || norm.starts_with("tests/")
        || norm.contains("/tests/")
        || norm == "Cargo.toml"
        || norm.ends_with("/Cargo.toml")
        || norm == "Cargo.lock"
        || norm.ends_with("/Cargo.lock")
        || norm == "build.rs"
        || norm.ends_with("/build.rs")
        || norm == ".cargo"
        || norm.starts_with(".cargo/")
        || norm.contains("/.cargo/")
}

pub fn overlay_baseline_test_paths(
    eval_checkout: &Path,
    base_sha: &str,
) -> Result<Vec<String>, RsiError> {
    let out = run_git_checked(
        eval_checkout,
        &["ls-tree", "-r", "--name-only", base_sha],
        "ls-tree baseline",
    )?;
    let mut matched = Vec::new();
    for line in out.lines() {
        let p = line.trim();
        if p.is_empty() || p == "--- stderr ---" {
            break;
        }
        if is_protected_eval_path(p) {
            matched.push(p.to_string());
        }
    }
    if matched.is_empty() {
        return Ok(matched);
    }
    let mut cmd = StdCommand::new("git");
    cmd.arg("-C")
        .arg(eval_checkout)
        .arg("checkout")
        .arg(base_sha)
        .arg("--");
    for p in &matched {
        cmd.arg(p);
    }
    let (ok, res_out, _) = run_std_cmd_with_timeout(cmd, Duration::from_secs(GIT_TIMEOUT_SECS))?;
    if !ok {
        return Err(RsiError::ProviderError(format!(
            "git checkout baseline test paths failed in '{}': {}",
            eval_checkout.display(),
            String::from_utf8_lossy(&res_out).trim()
        )));
    }
    Ok(matched)
}

pub fn adopt_candidate_commit(repo: &Path, candidate_sha: &str) -> Result<(), RsiError> {
    let head = head_commit_sha(repo)?;
    if head == candidate_sha {
        return Ok(());
    }
    if !is_working_tree_clean(repo)? {
        return Err(RsiError::InvalidStateTransition {
            entity: "GitRepo",
            id: repo.display().to_string(),
            from: "Dirty".to_string(),
            to: format!("FastForward({candidate_sha})"),
        });
    }
    let (ok, out) = run_git(repo, &["merge", "--ff-only", candidate_sha])?;
    if !ok {
        return Err(RsiError::InvalidStateTransition {
            entity: "GitRepo",
            id: repo.display().to_string(),
            from: head,
            to: format!("FastForward({candidate_sha}): {}", out.trim()),
        });
    }
    Ok(())
}

pub fn rollback_fast_forwarded_commit(
    repo: &Path,
    expected_head: &str,
    restore_sha: &str,
) -> Result<(), RsiError> {
    if !is_working_tree_clean(repo)? {
        return Err(RsiError::InvalidStateTransition {
            entity: "GitRepo",
            id: repo.display().to_string(),
            from: "Dirty".to_string(),
            to: format!("RollbackHead({restore_sha})"),
        });
    }
    let head = head_commit_sha(repo)?;
    if head == restore_sha {
        return Ok(());
    }
    if head != expected_head {
        return Err(RsiError::IntegrityViolation(format!(
            "cannot auto-rollback git HEAD in '{}': expected '{expected_head}', found '{head}'",
            repo.display()
        )));
    }
    let _ = run_git_checked(repo, &["reset", "--hard", restore_sha], "reset --hard")?;
    Ok(())
}

pub fn delete_branch(repo: &Path, branch: &str) {
    let _ = run_git(repo, &["branch", "-D", branch]);
}

pub fn discard_candidate_worktree(
    repo: &Path,
    worktree_dir: &Path,
    staging_root: Option<&Path>,
    branch: Option<&str>,
) -> Result<(), RsiError> {
    let canon_wt = canonical_or_normalized(worktree_dir);
    let canon_repo = canonical_or_normalized(repo);
    if canon_wt == canon_repo || worktree_dir.join(".git").is_dir() {
        return Err(RsiError::PermissionDenied(format!(
            "refusing to discard primary git repository '{}'",
            canon_wt.display()
        )));
    }
    if let Some(root) = staging_root {
        let canon_root = canonical_or_normalized(root);
        if canon_wt == canon_root || !canon_wt.starts_with(&canon_root) {
            return Err(RsiError::PermissionDenied(format!(
                "refusing to discard worktree '{}' outside staging_root '{}'",
                canon_wt.display(),
                canon_root.display()
            )));
        }
    }

    let registered = list_registered_linked_worktrees(repo)?;
    let is_registered = registered.iter().any(|p| p == &canon_wt);
    if worktree_dir.exists() && !is_registered {
        return Err(RsiError::PermissionDenied(format!(
            "refusing to discard unregistered path '{}' in '{}'",
            canon_wt.display(),
            repo.display()
        )));
    }
    if is_registered {
        let wt_str = worktree_dir.to_string_lossy().to_string();
        let _ = run_git_checked(
            repo,
            &["worktree", "remove", "--force", &wt_str],
            "worktree remove --force",
        )?;
    }
    if let Some(br) = branch {
        let _ = run_git(repo, &["branch", "-D", br]);
    }
    Ok(())
}

pub const L4B_TRUSTED_CORE_PATHS: &[&str] = rsi_core::L4B_CORE_PREFIXES;

pub fn is_l4b_trusted_core_path(rel_path: &str) -> bool {
    rsi_core::is_l4b_immutable_path(rel_path)
}

pub fn validate_candidate_paths_default_deny(
    changed_files: &[String],
    writable_paths: &[String],
) -> Result<(), RsiError> {
    if writable_paths.is_empty() {
        return Err(RsiError::PermissionDenied(
            "default-deny path boundary: GoalContract.writable_paths is empty".to_string(),
        ));
    }
    for rel in changed_files {
        let norm = rsi_core::normalize_rel_path(rel);
        if is_l4b_trusted_core_path(&norm) {
            return Err(RsiError::PermissionDenied(format!(
                "candidate modified immutable L4b Trusted Core path '{norm}'"
            )));
        }
        if !rsi_core::path_matches_writable_allowlist(&norm, writable_paths) {
            return Err(RsiError::PermissionDenied(format!(
                "candidate modified path '{norm}' outside GoalContract.writable_paths {writable_paths:?}"
            )));
        }
    }
    Ok(())
}
