use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Distinguishes human/system owners from autonomous agents and kernel processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrincipalKind {
    Owner,
    Agent,
    System,
}

/// Authenticated caller identity checked by the kernel on privileged mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: String,
    pub kind: PrincipalKind,
    pub role_id: Option<String>,
}

impl Principal {
    pub fn owner(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            kind: PrincipalKind::Owner,
            role_id: None,
        }
    }

    pub fn agent(id: impl Into<String>, role_id: Option<String>) -> Self {
        Self {
            id: id.into(),
            kind: PrincipalKind::Agent,
            role_id,
        }
    }

    pub fn system() -> Self {
        Self {
            id: "kernel".to_string(),
            kind: PrincipalKind::System,
            role_id: None,
        }
    }

    pub fn is_owner(&self) -> bool {
        self.kind == PrincipalKind::Owner
    }
}

/// Checks hierarchical overlap between two resource scopes using `/` path boundaries.
/// For example, `repo:public` overlaps `repo:public/worktree-a`, whereas
/// `repo:public/worktree-a` and `repo:public/worktree-b` do not overlap.
pub fn scopes_overlap(a: &str, b: &str) -> bool {
    let a = a.trim_end_matches('/');
    let b = b.trim_end_matches('/');
    if a == b {
        return true;
    }
    if let Some(rest) = b.strip_prefix(a) {
        if rest.starts_with('/') {
            return true;
        }
    }
    if let Some(rest) = a.strip_prefix(b) {
        if rest.starts_with('/') {
            return true;
        }
    }
    false
}

/// Access control scope governing knowledge, artifacts, receipts, and exports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessScope {
    Public,
    TaskPrivate(String),
    AuthorizedShared(Vec<String>),
    Restricted,
}

impl AccessScope {
    /// Returns true if the given `task_id` is authorized to read data under this scope.
    pub fn can_read(&self, task_id: &str) -> bool {
        match self {
            AccessScope::Public => true,
            AccessScope::TaskPrivate(owner) => owner == task_id,
            AccessScope::AuthorizedShared(allowed) => allowed.iter().any(|t| t == task_id),
            AccessScope::Restricted => false,
        }
    }

    /// Computes the tightest (intersection) scope across multiple source scopes.
    /// Derived artifacts or summaries MUST NOT widen visibility beyond their tightest source.
    pub fn tightest(scopes: &[AccessScope]) -> AccessScope {
        if scopes.is_empty() {
            return AccessScope::Restricted;
        }
        let mut current = scopes[0].clone();
        for next in &scopes[1..] {
            current = intersect_two(&current, next);
        }
        current
    }

    /// Returns true if this scope may be included in public exports.
    pub fn is_public(&self) -> bool {
        matches!(self, AccessScope::Public)
    }
}

fn intersect_two(a: &AccessScope, b: &AccessScope) -> AccessScope {
    match (a, b) {
        (AccessScope::Restricted, _) | (_, AccessScope::Restricted) => AccessScope::Restricted,
        (AccessScope::Public, other) | (other, AccessScope::Public) => other.clone(),
        (AccessScope::TaskPrivate(t1), AccessScope::TaskPrivate(t2)) => {
            if t1 == t2 {
                AccessScope::TaskPrivate(t1.clone())
            } else {
                AccessScope::Restricted
            }
        }
        (AccessScope::TaskPrivate(t), AccessScope::AuthorizedShared(list))
        | (AccessScope::AuthorizedShared(list), AccessScope::TaskPrivate(t)) => {
            if list.iter().any(|item| item == t) {
                AccessScope::TaskPrivate(t.clone())
            } else {
                AccessScope::Restricted
            }
        }
        (AccessScope::AuthorizedShared(l1), AccessScope::AuthorizedShared(l2)) => {
            let s1: BTreeSet<&str> = l1.iter().map(String::as_str).collect();
            let s2: BTreeSet<&str> = l2.iter().map(String::as_str).collect();
            let common: Vec<String> = s1.intersection(&s2).map(|s| (*s).to_string()).collect();
            match common.len() {
                0 => AccessScope::Restricted,
                1 => AccessScope::TaskPrivate(common[0].clone()),
                _ => AccessScope::AuthorizedShared(common),
            }
        }
    }
}

/// Best-effort heuristic secret redaction for logs, handoffs, and exports.
/// Note: heuristic filtering supplements (never replaces) strict AccessScope isolation
/// and restricted receipt separation.
pub fn redact_sensitive_text(input: &str) -> String {
    let mut out = Vec::new();
    for line in input.lines() {
        out.push(redact_line(line));
    }
    let mut joined = out.join("\n");
    if input.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn is_sensitive_key(ident: &str) -> bool {
    matches!(
        ident,
        "api_key"
            | "apikey"
            | "access_token"
            | "auth_token"
            | "bearer"
            | "authorization"
            | "secret"
            | "secret_key"
            | "password"
            | "passwd"
            | "private_key"
            | "credential"
            | "openai_api_key"
            | "token"
    )
}

fn redact_line(line: &str) -> String {
    let sensitive_prefixes = [
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "akia",
        "eyj",
    ];

    let bytes = line.as_bytes();
    let mut result = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < bytes.len() {
        // Check if we are at the start of an identifier token.
        let ch = line[i..].chars().next().unwrap();
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            let start = i;
            while i < bytes.len() {
                let c = line[i..].chars().next().unwrap();
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            let word = &line[start..i];
            let lower_word = word.to_ascii_lowercase();

            // Check whole identifier key followed by `=` or `:`.
            let rest = &line[i..];
            let trimmed_rest = rest.trim_start();
            if is_sensitive_key(&lower_word)
                && (trimmed_rest.starts_with('=') || trimmed_rest.starts_with(':'))
            {
                let sep_idx = rest.len() - trimmed_rest.len();
                let sep = &rest[sep_idx..sep_idx + 1];
                result.push_str(word);
                result.push_str(&rest[..sep_idx]);
                result.push_str(sep);
                result.push_str(" [REDACTED]");

                // Skip past the value up to whitespace or common delimiter (comma/semicolon/quote end).
                i += sep_idx + 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                // If quoted, consume through closing quote; otherwise consume non-delimiter value.
                if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                    let quote = bytes[i];
                    i += 1;
                    while i < bytes.len() && bytes[i] != quote {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                } else {
                    // For `Authorization: Bearer <token>`, consume `Bearer <token>` together.
                    if lower_word == "authorization"
                        && line[i..].to_ascii_lowercase().starts_with("bearer ")
                    {
                        i += "bearer ".len();
                        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                            i += 1;
                        }
                    }
                    while i < bytes.len()
                        && !bytes[i].is_ascii_whitespace()
                        && bytes[i] != b','
                        && bytes[i] != b';'
                    {
                        i += 1;
                    }
                }
                continue;
            }

            // Check standalone token prefix (e.g. sk-..., ghp_...).
            if sensitive_prefixes.iter().any(|p| lower_word.starts_with(p)) && word.len() >= 10 {
                result.push_str("[REDACTED]");
            } else {
                result.push_str(word);
            }
        } else {
            result.push(ch);
            i += ch.len_utf8();
        }
    }
    result
}

use crate::RsiError;

pub const L4B_CORE_PREFIXES: &[&str] = &[
    "crates/rsi-core/",
    "crates/rsi-storage/",
    "crates/rsi-evaluation/",
    "crates/rsi-runtime/src/general_rsi.rs",
    "crates/rsi-runtime/src/domain_pack.rs",
    "crates/rsi-runtime/src/declarative_pack.rs",
    "crates/rsi-runtime/src/goal_compiler.rs",
    "crates/rsi-runtime/src/trusted_plane.rs",
    "crates/rsi-runtime/src/git_ops.rs",
    "crates/rsi-runtime/src/upgrade.rs",
    "crates/rsi-runtime/src/controller.rs",
    "crates/rsi-runtime/src/ledger.rs",
    "crates/rsi-runtime/src/recovery.rs",
    "crates/rsi-runtime/src/revisions.rs",
    "crates/rsi-runtime/src/lib.rs",
    "crates/rsi-cli/src/main.rs",
    "crates/rsi-cli/src/bin/rsi-supervisor.rs",
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    ".cargo/",
];

pub fn normalize_rel_path(rel_path: &str) -> String {
    let p = rel_path.replace('\\', "/");
    p.strip_prefix("./").unwrap_or(&p).to_string()
}

pub fn is_l4b_immutable_path(rel_path: &str) -> bool {
    let norm = normalize_rel_path(rel_path);
    if norm.contains("/tests/") || norm.starts_with("tests/") {
        return true;
    }
    L4B_CORE_PREFIXES.iter().any(|pref| {
        if let Some(dir) = pref.strip_suffix('/') {
            norm == dir || norm.starts_with(pref)
        } else {
            norm == *pref
        }
    })
}

pub fn path_matches_writable_allowlist(rel_path: &str, writable_paths: &[String]) -> bool {
    if writable_paths.is_empty() {
        return false;
    }
    let norm = normalize_rel_path(rel_path);
    if norm.is_empty()
        || norm.starts_with('/')
        || norm.split('/').any(|seg| seg == "..")
        || norm.contains(':')
    {
        return false;
    }
    if is_l4b_immutable_path(&norm) {
        return false;
    }
    writable_paths.iter().any(|allowed| {
        let a = normalize_rel_path(allowed);
        let a = a.trim_end_matches('/');
        !a.is_empty()
            && !a.split('/').any(|seg| seg == "..")
            && (norm == a || norm.starts_with(&format!("{a}/")))
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlaneIdentity {
    Owner(String),
    Kernel,
    Driver {
        session_id: String,
        task_id: String,
    },
    Worker {
        session_id: String,
        task_id: String,
        worktree_scope: String,
    },
    EvalSandbox {
        eval_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlaneAction {
    ModifyGoalContract,
    ModifyEvaluatorOrHoldout,
    SignAgentCharter,
    ModifyL4bTrustedCore,
    PromoteT2OrT3,
    PromoteT0OrT1TaskBest,
    WriteWorktreePath { path: String },
    SubmitEval,
    ReadHoldoutRaw,
    WriteKnowledgeVerified,
    WriteKnowledgeUnverified,
    ExecuteOneShotOp,
    SpawnWorker,
    PauseOrEscalateTask,
}

pub fn authorize_plane_action(
    actor: &PlaneIdentity,
    action: &PlaneAction,
    writable_paths: &[String],
) -> Result<(), RsiError> {
    let denied = |msg: &str| -> Result<(), RsiError> {
        Err(RsiError::PermissionDenied(format!(
            "plane action {:?} denied for {:?}: {msg}",
            action, actor
        )))
    };

    match action {
        PlaneAction::ModifyGoalContract
        | PlaneAction::ModifyEvaluatorOrHoldout
        | PlaneAction::SignAgentCharter
        | PlaneAction::PromoteT2OrT3 => match actor {
            PlaneIdentity::Owner(_) => Ok(()),
            _ => denied("Owner authority required"),
        },
        PlaneAction::ModifyL4bTrustedCore => match actor {
            PlaneIdentity::Owner(_) => Ok(()),
            _ => denied("L4b trusted core is immutable outside Owner control"),
        },
        PlaneAction::PromoteT0OrT1TaskBest | PlaneAction::ExecuteOneShotOp => match actor {
            PlaneIdentity::Kernel => Ok(()),
            _ => denied("Kernel authority required"),
        },
        PlaneAction::PauseOrEscalateTask => match actor {
            PlaneIdentity::Owner(_) | PlaneIdentity::Kernel => Ok(()),
            _ => denied("Owner or Kernel authority required"),
        },
        PlaneAction::WriteKnowledgeVerified => match actor {
            PlaneIdentity::Owner(_) | PlaneIdentity::Kernel => Ok(()),
            _ => denied("agents cannot mark KnowledgeEntry Verified"),
        },
        PlaneAction::WriteKnowledgeUnverified => match actor {
            PlaneIdentity::Owner(_)
            | PlaneIdentity::Kernel
            | PlaneIdentity::Driver { .. }
            | PlaneIdentity::Worker { .. } => Ok(()),
            PlaneIdentity::EvalSandbox { .. } => denied("EvalSandbox cannot write knowledge"),
        },
        PlaneAction::ReadHoldoutRaw => match actor {
            PlaneIdentity::Owner(_) | PlaneIdentity::Kernel | PlaneIdentity::EvalSandbox { .. } => {
                Ok(())
            }
            _ => denied("Driver/Worker cannot read holdout raw data"),
        },
        PlaneAction::SubmitEval => match actor {
            PlaneIdentity::Owner(_) | PlaneIdentity::Kernel | PlaneIdentity::Driver { .. } => {
                Ok(())
            }
            PlaneIdentity::Worker { .. } => denied("Workers must return changes to Driver/Kernel"),
            PlaneIdentity::EvalSandbox { .. } => {
                denied("EvalSandbox cannot recursively submit eval")
            }
        },
        PlaneAction::SpawnWorker => match actor {
            PlaneIdentity::Driver { .. } | PlaneIdentity::Owner(_) => Ok(()),
            _ => denied("only Driver (via Kernel) or Owner may spawn Workers"),
        },
        PlaneAction::WriteWorktreePath { path } => match actor {
            PlaneIdentity::Driver { .. } | PlaneIdentity::Worker { .. } => {
                if is_l4b_immutable_path(path) {
                    return denied("target path falls inside immutable L4b Trusted Core");
                }
                if !path_matches_writable_allowlist(path, writable_paths) {
                    return denied(
                        "target path is outside GoalContract default-deny writable_paths",
                    );
                }
                Ok(())
            }
            PlaneIdentity::Owner(_) => Ok(()),
            PlaneIdentity::Kernel | PlaneIdentity::EvalSandbox { .. } => {
                denied("Kernel/EvalSandbox do not edit candidate worktrees")
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tightest_never_widens_visibility() {
        let s1 = AccessScope::Public;
        let s2 = AccessScope::AuthorizedShared(vec!["TASK-000".into(), "TASK-001".into()]);
        assert_eq!(AccessScope::tightest(&[s1.clone(), s2.clone()]), s2);

        let s3 = AccessScope::TaskPrivate("TASK-001".into());
        assert_eq!(AccessScope::tightest(&[s2, s3.clone()]), s3);

        let s4 = AccessScope::TaskPrivate("TASK-002".into());
        assert_eq!(AccessScope::tightest(&[s3, s4]), AccessScope::Restricted);
    }

    #[test]
    fn redacts_multiple_secrets_without_false_positive_on_token_count() {
        let raw = "token_count: 1500, max_tokens=4096\nAuthorization: Bearer super_secret_token API_KEY=sk-1234567890abcdef secret=my_pass\nsafe line";
        let clean = redact_sensitive_text(raw);
        assert!(clean.contains("token_count: 1500"));
        assert!(clean.contains("max_tokens=4096"));
        assert!(!clean.contains("super_secret_token"));
        assert!(!clean.contains("sk-1234567890abcdef"));
        assert!(!clean.contains("my_pass"));
        assert!(clean.contains("safe line"));
    }

    #[test]
    fn hierarchical_scopes_overlap_correctly() {
        assert!(scopes_overlap("repo:public", "repo:public/worktree-a"));
        assert!(scopes_overlap("repo:public/worktree-a", "repo:public"));
        assert!(scopes_overlap(
            "repo:public/worktree-a",
            "repo:public/worktree-a"
        ));
        assert!(!scopes_overlap(
            "repo:public/worktree-a",
            "repo:public/worktree-b"
        ));
        assert!(!scopes_overlap("repo:pub", "repo:public/worktree-a"));
    }

    #[test]
    fn permission_matrix_and_l4b_default_deny() {
        let owner = PlaneIdentity::Owner("owner-1".into());
        let kernel = PlaneIdentity::Kernel;
        let driver = PlaneIdentity::Driver {
            session_id: "ses_1".into(),
            task_id: "T1".into(),
        };
        let worker = PlaneIdentity::Worker {
            session_id: "ses_2".into(),
            task_id: "T1".into(),
            worktree_scope: "wt-1".into(),
        };
        let sandbox = PlaneIdentity::EvalSandbox {
            eval_id: "eval_1".into(),
        };
        let allow = vec!["src/operators".to_string(), "candidate.py".to_string()];

        assert!(authorize_plane_action(&owner, &PlaneAction::ModifyGoalContract, &allow).is_ok());
        assert!(authorize_plane_action(&driver, &PlaneAction::ModifyGoalContract, &allow).is_err());
        assert!(
            authorize_plane_action(&kernel, &PlaneAction::PromoteT0OrT1TaskBest, &allow).is_ok()
        );
        assert!(
            authorize_plane_action(&driver, &PlaneAction::PromoteT0OrT1TaskBest, &allow).is_err()
        );
        assert!(authorize_plane_action(&kernel, &PlaneAction::PromoteT2OrT3, &allow).is_err());
        assert!(authorize_plane_action(&owner, &PlaneAction::PromoteT2OrT3, &allow).is_ok());
        assert!(authorize_plane_action(&driver, &PlaneAction::ReadHoldoutRaw, &allow).is_err());
        assert!(authorize_plane_action(&sandbox, &PlaneAction::ReadHoldoutRaw, &allow).is_ok());
        assert!(
            authorize_plane_action(&driver, &PlaneAction::WriteKnowledgeVerified, &allow).is_err()
        );
        assert!(
            authorize_plane_action(&driver, &PlaneAction::WriteKnowledgeUnverified, &allow).is_ok()
        );
        assert!(authorize_plane_action(&driver, &PlaneAction::SubmitEval, &allow).is_ok());
        assert!(authorize_plane_action(&worker, &PlaneAction::SubmitEval, &allow).is_err());
        assert!(authorize_plane_action(
            &worker,
            &PlaneAction::WriteWorktreePath {
                path: "src/operators/rmsnorm.py".into()
            },
            &allow
        )
        .is_ok());
        assert!(authorize_plane_action(
            &worker,
            &PlaneAction::WriteWorktreePath {
                path: "crates/rsi-evaluation/src/rubric.rs".into()
            },
            &allow
        )
        .is_err());
        for p in [
            "crates/rsi-core/src/id.rs",
            "crates/rsi-runtime/src/general_rsi.rs",
            "crates/rsi-runtime/src/domain_pack.rs",
            "crates/rsi-runtime/src/ledger.rs",
            "crates/rsi-runtime/src/recovery.rs",
            "crates/rsi-runtime/src/lib.rs",
            "crates/rsi-cli/src/main.rs",
        ] {
            assert!(is_l4b_immutable_path(p), "expected L4b protection for {p}");
        }
        assert!(authorize_plane_action(
            &driver,
            &PlaneAction::WriteWorktreePath {
                path: "other_dir/hack.py".into()
            },
            &allow
        )
        .is_err());
        assert!(authorize_plane_action(
            &driver,
            &PlaneAction::WriteWorktreePath {
                path: "src/operators/rmsnorm.py".into()
            },
            &[]
        )
        .is_err());
    }
}
