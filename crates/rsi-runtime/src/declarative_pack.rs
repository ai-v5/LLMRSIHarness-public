use std::collections::BTreeMap;
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use rsi_core::id::{new_pack_id, sha256_hex};
use rsi_core::{
    CandidateKind, ConstraintSpec, EvaluatorVerificationReport, MetricSpec, PackManifest,
    Principal, RsiError, TargetVersion,
};
use rsi_evaluation::ExperimentEngine;
use rsi_storage::{BlobStore, HoldoutVault, SqliteStore};

use crate::domain_pack::{DomainComparisonOutcome, DomainEvalOutcome, DomainPack};
use crate::upgrade::{build_sandboxed_std_command, run_std_cmd_with_timeout_and_stdin};

#[derive(Debug, Clone, Deserialize)]
pub struct ExternalPackFile {
    pub id: Option<String>,
    pub domain_id: String,
    pub version: String,
    pub target_type: CandidateKind,
    pub metric_spec: MetricSpec,
    pub evaluator_program: String,
    #[serde(default)]
    pub evaluator_args: Vec<String>,
    pub evaluator_script_path: String,
    #[serde(default)]
    pub holdout_id: Option<String>,
    #[serde(default)]
    pub holdout_rev: Option<u32>,
    #[serde(default)]
    pub require_holdout: bool,
    #[serde(default)]
    pub holdout_via_stdin: bool,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub sandbox_command: Vec<String>,
    #[serde(default)]
    pub require_sandbox: bool,
}

fn default_timeout_secs() -> u64 {
    60
}

#[derive(Debug, Clone)]
pub struct EvaluatorSelfCheckSpec {
    pub author_agent_id: String,
    pub generator_agent_id: String,
    pub author_model: Option<String>,
    pub generator_model: Option<String>,
    pub known_good_refs: Vec<String>,
    pub known_bad_refs: Vec<String>,
    pub red_team_refs: Vec<String>,
    pub mutated_good_refs: Vec<String>,
    pub noise_eval_samples: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossEvalReport {
    pub old_pack_id: String,
    pub new_pack_id: String,
    pub cohort_size: usize,
    pub agreement_rate: f64,
    pub approved_and_frozen: bool,
}

pub fn compute_manifest_digest(manifest: &PackManifest) -> String {
    let payload = serde_json::json!({
        "id": manifest.id,
        "domain_id": manifest.domain_id,
        "version": manifest.version,
        "target_type": manifest.target_type,
        "metric_spec": manifest.metric_spec,
        "evaluator_program": manifest.evaluator_program,
        "evaluator_args": manifest.evaluator_args,
        "evaluator_script_path": manifest.evaluator_script_path,
        "evaluator_script_sha256": manifest.evaluator_script_sha256,
        "holdout_id": manifest.holdout_id,
        "holdout_rev": manifest.holdout_rev,
        "require_holdout": manifest.require_holdout,
        "holdout_via_stdin": manifest.holdout_via_stdin,
        "timeout_secs": manifest.timeout_secs,
        "sandbox_command": manifest.sandbox_command,
        "require_sandbox": manifest.require_sandbox,
    });
    sha256_hex(payload.to_string().as_bytes())
}

pub struct DeclarativeDomainPack {
    manifest: PackManifest,
    vault: Option<HoldoutVault>,
    allow_unfrozen_for_selfcheck: bool,
}

impl DeclarativeDomainPack {
    pub fn from_frozen(
        manifest: PackManifest,
        vault: Option<HoldoutVault>,
    ) -> Result<Self, RsiError> {
        let sig = manifest
            .owner_signature
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                RsiError::IntegrityViolation(format!(
                    "PackManifest '{}' is not frozen/signed by Owner",
                    manifest.id
                ))
            })?;
        if !manifest.frozen {
            return Err(RsiError::IntegrityViolation(format!(
                "PackManifest '{}' is not frozen/signed by Owner",
                manifest.id
            )));
        }
        let expected_digest = compute_manifest_digest(&manifest);
        if manifest.manifest_sha256 != expected_digest {
            return Err(RsiError::IntegrityViolation(format!(
                "PackManifest '{}' digest mismatch: stored={}, computed={expected_digest}",
                manifest.id, manifest.manifest_sha256
            )));
        }
        let vault_ref = vault.as_ref().ok_or_else(|| {
            RsiError::IntegrityViolation(format!(
                "PackManifest '{}' requires attached HoldoutVault to verify Owner HMAC signature",
                manifest.id
            ))
        })?;
        vault_ref.verify_owner_record(
            "pack-manifest",
            &format!("{}:{}", manifest.id, manifest.manifest_sha256),
            sig,
        )?;
        Ok(Self {
            manifest,
            vault,
            allow_unfrozen_for_selfcheck: false,
        })
    }

    pub fn from_manifest_for_selfcheck(
        manifest: PackManifest,
        vault: Option<HoldoutVault>,
    ) -> Self {
        Self {
            manifest,
            vault,
            allow_unfrozen_for_selfcheck: true,
        }
    }

    pub fn manifest(&self) -> &PackManifest {
        &self.manifest
    }

    fn verify_script_integrity(&self) -> Result<String, RsiError> {
        if !self.allow_unfrozen_for_selfcheck && !self.manifest.frozen {
            return Err(RsiError::IntegrityViolation(format!(
                "PackManifest '{}' is not frozen",
                self.manifest.id
            )));
        }
        let script_bytes = std::fs::read(&self.manifest.evaluator_script_path).map_err(|e| {
            RsiError::IntegrityViolation(format!(
                "read declarative evaluator script '{}': {e}",
                self.manifest.evaluator_script_path
            ))
        })?;
        let actual = sha256_hex(&script_bytes);
        if actual != self.manifest.evaluator_script_sha256 {
            return Err(RsiError::IntegrityViolation(format!(
                "declarative evaluator script '{}' SHA-256 mismatch: expected {}, got {actual}",
                self.manifest.evaluator_script_path, self.manifest.evaluator_script_sha256
            )));
        }
        Ok(actual)
    }

    fn prepare_holdout(
        &self,
    ) -> Result<(Option<rsi_storage::EphemeralHoldoutFile>, Option<Vec<u8>>), RsiError> {
        if let Some(ref hid) = self.manifest.holdout_id {
            let vault = self.vault.as_ref().ok_or_else(|| {
                RsiError::IntegrityViolation(format!(
                    "PackManifest '{}' references holdout '{hid}' but no HoldoutVault is attached",
                    self.manifest.id
                ))
            })?;
            if self.manifest.holdout_via_stdin {
                let (_entry, payload) =
                    vault.read_decrypted_payload(hid, self.manifest.holdout_rev)?;
                Ok((None, Some(payload)))
            } else {
                let (_entry, eph) = vault.materialize_ephemeral(hid, self.manifest.holdout_rev)?;
                Ok((Some(eph), None))
            }
        } else if self.manifest.require_holdout {
            Err(RsiError::IntegrityViolation(format!(
                "PackManifest '{}' sets require_holdout=true without holdout_id",
                self.manifest.id
            )))
        } else {
            Ok((None, None))
        }
    }

    fn check_no_leak(&self, text: &str) -> Result<(), RsiError> {
        if let (Some(ref hid), Some(ref vault)) = (&self.manifest.holdout_id, &self.vault) {
            vault.assert_no_holdout_leak(hid, self.manifest.holdout_rev, text)?;
        }
        Ok(())
    }

    fn parse_side_json(
        &self,
        side: &serde_json::Value,
        eval_sha: &str,
        raw_log: &[u8],
    ) -> Result<DomainEvalOutcome, RsiError> {
        let raw_arr = side
            .get("samples")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                RsiError::AcceptanceRejected("declarative evaluator JSON missing 'samples'".into())
            })?;
        let mut samples = Vec::with_capacity(raw_arr.len());
        for (idx, item) in raw_arr.iter().enumerate() {
            let f = item.as_f64().filter(|v| v.is_finite()).ok_or_else(|| {
                RsiError::AcceptanceRejected(format!(
                    "declarative evaluator 'samples[{idx}]' is not a finite number"
                ))
            })?;
            samples.push(f);
        }
        if samples.is_empty() {
            return Err(RsiError::AcceptanceRejected(
                "declarative evaluator returned empty 'samples'".into(),
            ));
        }

        let constraints_passed = side
            .get("constraints_passed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let holdout_passed = side
            .get("holdout_passed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let mut constraint_details = BTreeMap::new();
        if let Some(obj) = side.get("constraint_details").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                if let Some(b) = v.as_bool() {
                    constraint_details.insert(k.clone(), b);
                }
            }
        }
        if constraint_details.is_empty() {
            constraint_details.insert("constraints".to_string(), constraints_passed);
        }
        constraint_details.insert("holdout".to_string(), holdout_passed);

        let mut secondary_metrics = BTreeMap::new();
        if let Some(obj) = side.get("secondary_metrics").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                if let Some(f) = v.as_f64() {
                    secondary_metrics.insert(k.clone(), f);
                }
            }
        }

        let msg = side
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        self.check_no_leak(&msg)?;

        Ok(DomainEvalOutcome {
            primary_metric_name: self.manifest.metric_spec.primary_metric_name.clone(),
            primary_samples: samples,
            secondary_metrics,
            constraints_passed,
            constraint_details,
            holdout_passed,
            evaluator_sha256: eval_sha.to_string(),
            manifest_sha256: self.manifest_digest(),
            execution_mode: "declarative_external_pack".to_string(),
            raw_log: raw_log.to_vec(),
            summary: format!("DeclarativePack '{}': {msg}", self.manifest.domain_id),
        })
    }
}

impl DomainPack for DeclarativeDomainPack {
    fn domain_id(&self) -> &str {
        &self.manifest.domain_id
    }

    fn target_type(&self) -> &str {
        match self.manifest.target_type {
            CandidateKind::CodeFile => "code_file",
            CandidateKind::ConfigJson => "config_json",
            CandidateKind::PromptText => "prompt_text",
            CandidateKind::DataTransform => "data_transform",
            CandidateKind::PolicyConfig => "policy_config",
            CandidateKind::DocumentReport => "document_report",
            CandidateKind::ModelWeightsRef => "model_weights_ref",
            CandidateKind::ExternalActionSpec => "external_action_spec",
        }
    }

    fn primary_metric(&self) -> MetricSpec {
        self.manifest.metric_spec.clone()
    }

    fn constraints(&self) -> Vec<ConstraintSpec> {
        self.manifest.metric_spec.hard_constraints.clone()
    }

    fn manifest_digest(&self) -> String {
        compute_manifest_digest(&self.manifest)
    }

    fn evaluate_version(
        &self,
        version: &TargetVersion,
        _eval_dir: &Path,
        samples: usize,
    ) -> Result<DomainEvalOutcome, RsiError> {
        let eval_sha = self.verify_script_integrity()?;
        let (holdout_guard, holdout_stdin) = self.prepare_holdout()?;

        let mut args = self.manifest.evaluator_args.clone();
        args.push(self.manifest.evaluator_script_path.clone());
        args.push("--mode".to_string());
        args.push("single".to_string());
        args.push("--cand".to_string());
        args.push(version.artifact_ref.clone());
        args.push("--samples".to_string());
        args.push(samples.max(3).to_string());
        if let Some(ref eph) = holdout_guard {
            args.push("--holdout-file".to_string());
            args.push(eph.path().display().to_string());
        } else if holdout_stdin.is_some() {
            args.push("--holdout-stdin".to_string());
        }

        let cmd = build_sandboxed_std_command(
            Path::new(&self.manifest.evaluator_program),
            &args,
            &self.manifest.sandbox_command,
            self.manifest.require_sandbox,
        )?;
        let (ok, combined, _) = run_std_cmd_with_timeout_and_stdin(
            cmd,
            std::time::Duration::from_secs(self.manifest.timeout_secs.max(5)),
            holdout_stdin.as_deref(),
        )?;
        drop(holdout_guard);

        let raw_str = String::from_utf8_lossy(&combined);
        self.check_no_leak(&raw_str)?;
        if !ok {
            return Err(RsiError::AcceptanceRejected(format!(
                "declarative evaluator '{}' exited non-zero: {}",
                self.manifest.domain_id,
                raw_str.trim()
            )));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&combined).map_err(|e| {
            RsiError::AcceptanceRejected(format!(
                "parse declarative evaluator '{}' JSON: {e}; raw={}",
                self.manifest.domain_id,
                raw_str.trim()
            ))
        })?;
        let cand_v = parsed.get("cand").ok_or_else(|| {
            RsiError::AcceptanceRejected("declarative evaluator JSON missing 'cand'".into())
        })?;
        self.parse_side_json(cand_v, &eval_sha, &combined)
    }

    fn compare_versions(
        &self,
        baseline: &TargetVersion,
        candidate: &TargetVersion,
        _eval_dir: &Path,
        samples: usize,
    ) -> Result<DomainComparisonOutcome, RsiError> {
        let eval_sha = self.verify_script_integrity()?;
        let (holdout_guard, holdout_stdin) = self.prepare_holdout()?;

        let mut args = self.manifest.evaluator_args.clone();
        args.push(self.manifest.evaluator_script_path.clone());
        args.push("--mode".to_string());
        args.push("abba".to_string());
        args.push("--base".to_string());
        args.push(baseline.artifact_ref.clone());
        args.push("--cand".to_string());
        args.push(candidate.artifact_ref.clone());
        args.push("--samples".to_string());
        args.push(samples.max(3).to_string());
        if let Some(ref eph) = holdout_guard {
            args.push("--holdout-file".to_string());
            args.push(eph.path().display().to_string());
        } else if holdout_stdin.is_some() {
            args.push("--holdout-stdin".to_string());
        }

        let cmd = build_sandboxed_std_command(
            Path::new(&self.manifest.evaluator_program),
            &args,
            &self.manifest.sandbox_command,
            self.manifest.require_sandbox,
        )?;
        let (ok, combined, _) = run_std_cmd_with_timeout_and_stdin(
            cmd,
            std::time::Duration::from_secs(self.manifest.timeout_secs.max(5)),
            holdout_stdin.as_deref(),
        )?;
        drop(holdout_guard);

        let raw_str = String::from_utf8_lossy(&combined);
        self.check_no_leak(&raw_str)?;
        if !ok {
            return Err(RsiError::AcceptanceRejected(format!(
                "declarative ABBA evaluator '{}' exited non-zero: {}",
                self.manifest.domain_id,
                raw_str.trim()
            )));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&combined).map_err(|e| {
            RsiError::AcceptanceRejected(format!(
                "parse declarative ABBA JSON: {e}; raw={}",
                raw_str.trim()
            ))
        })?;
        let base_v = parsed.get("base").ok_or_else(|| {
            RsiError::AcceptanceRejected("declarative ABBA JSON missing 'base'".into())
        })?;
        let cand_v = parsed.get("cand").ok_or_else(|| {
            RsiError::AcceptanceRejected("declarative ABBA JSON missing 'cand'".into())
        })?;
        let interleaved = parsed
            .get("interleaved_abba")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Ok(DomainComparisonOutcome {
            baseline: self.parse_side_json(base_v, &eval_sha, &combined)?,
            candidate: self.parse_side_json(cand_v, &eval_sha, &combined)?,
            interleaved_abba: interleaved,
        })
    }
}

pub struct CompositeDomainPack {
    id: String,
    target_type_label: String,
    packs: Vec<Box<dyn DomainPack>>,
}

impl CompositeDomainPack {
    pub fn new(
        id: impl Into<String>,
        target_type_label: impl Into<String>,
        packs: Vec<Box<dyn DomainPack>>,
    ) -> Result<Self, RsiError> {
        if packs.is_empty() {
            return Err(RsiError::InvalidInput(
                "CompositeDomainPack requires at least one child DomainPack".to_string(),
            ));
        }
        Ok(Self {
            id: id.into(),
            target_type_label: target_type_label.into(),
            packs,
        })
    }

    fn merge_outcomes(&self, mut outcomes: Vec<DomainEvalOutcome>) -> DomainEvalOutcome {
        let mut head = outcomes.remove(0);
        let all_constraints =
            head.constraints_passed && outcomes.iter().all(|o| o.constraints_passed);
        let all_holdout = head.holdout_passed && outcomes.iter().all(|o| o.holdout_passed);

        let mut merged_details = head.constraint_details.clone();
        let mut merged_secondary = head.secondary_metrics.clone();
        let mut summaries = vec![head.summary.clone()];
        let mut raw_log = head.raw_log.clone();

        for (idx, o) in outcomes.into_iter().enumerate() {
            let prefix = format!("c{}", idx + 1);
            for (k, v) in o.constraint_details {
                merged_details.insert(format!("{prefix}_{k}"), v);
            }
            for (k, v) in o.secondary_metrics {
                merged_secondary.insert(format!("{prefix}_{k}"), v);
            }
            summaries.push(o.summary);
            raw_log.push(b'\n');
            raw_log.extend_from_slice(&o.raw_log);
        }

        head.constraints_passed = all_constraints;
        head.holdout_passed = all_holdout;
        head.constraint_details = merged_details;
        head.secondary_metrics = merged_secondary;
        head.manifest_sha256 = self.manifest_digest();
        head.execution_mode = "composite_domain_pack".to_string();
        head.raw_log = raw_log;
        head.summary = summaries.join(" | ");
        head
    }
}

impl DomainPack for CompositeDomainPack {
    fn domain_id(&self) -> &str {
        &self.id
    }

    fn target_type(&self) -> &str {
        &self.target_type_label
    }

    fn primary_metric(&self) -> MetricSpec {
        let mut spec = self.packs[0].primary_metric();
        spec.hard_constraints = self.constraints();
        spec
    }

    fn constraints(&self) -> Vec<ConstraintSpec> {
        let mut all = Vec::new();
        for (idx, p) in self.packs.iter().enumerate() {
            if idx == 0 {
                all.extend(p.constraints());
            } else {
                let prefix = format!("c{idx}");
                for mut c in p.constraints() {
                    c.name = format!("{prefix}_{}", c.name);
                    c.metric_name = format!("{prefix}_{}", c.metric_name);
                    all.push(c);
                }
            }
        }
        all
    }

    fn manifest_digest(&self) -> String {
        let digests: Vec<String> = self.packs.iter().map(|p| p.manifest_digest()).collect();
        let payload = serde_json::json!({
            "composite_id": self.id,
            "children": digests,
        });
        sha256_hex(payload.to_string().as_bytes())
    }

    fn evaluate_version(
        &self,
        version: &TargetVersion,
        eval_dir: &Path,
        samples: usize,
    ) -> Result<DomainEvalOutcome, RsiError> {
        let mut outs = Vec::with_capacity(self.packs.len());
        for p in &self.packs {
            outs.push(p.evaluate_version(version, eval_dir, samples)?);
        }
        Ok(self.merge_outcomes(outs))
    }

    fn compare_versions(
        &self,
        baseline: &TargetVersion,
        candidate: &TargetVersion,
        eval_dir: &Path,
        samples: usize,
    ) -> Result<DomainComparisonOutcome, RsiError> {
        let mut base_outs = Vec::with_capacity(self.packs.len());
        let mut cand_outs = Vec::with_capacity(self.packs.len());
        let mut interleaved = false;
        for (idx, p) in self.packs.iter().enumerate() {
            let cmp = p.compare_versions(baseline, candidate, eval_dir, samples)?;
            if idx == 0 {
                interleaved = cmp.interleaved_abba;
            }
            base_outs.push(cmp.baseline);
            cand_outs.push(cmp.candidate);
        }
        Ok(DomainComparisonOutcome {
            baseline: self.merge_outcomes(base_outs),
            candidate: self.merge_outcomes(cand_outs),
            interleaved_abba: interleaved,
        })
    }
}

pub struct PackRegistry {
    store: SqliteStore,
    vault: HoldoutVault,
    blobs: BlobStore,
}

impl PackRegistry {
    pub fn new(store: SqliteStore, vault: HoldoutVault, blobs: BlobStore) -> Self {
        Self {
            store,
            vault,
            blobs,
        }
    }

    pub fn load_external_manifest_file(path: &Path) -> Result<PackManifest, RsiError> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            RsiError::StorageError(format!("read pack manifest '{}': {e}", path.display()))
        })?;
        let ext_lower = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let file_spec: ExternalPackFile = if ext_lower == "toml" {
            toml::from_str(&text).map_err(|e| {
                RsiError::InvalidInput(format!("parse TOML manifest '{}': {e}", path.display()))
            })?
        } else {
            serde_json::from_str(&text).map_err(|e| {
                RsiError::InvalidInput(format!("parse JSON manifest '{}': {e}", path.display()))
            })?
        };

        let script_bytes = std::fs::read(&file_spec.evaluator_script_path).map_err(|e| {
            RsiError::StorageError(format!(
                "read evaluator script '{}': {e}",
                file_spec.evaluator_script_path
            ))
        })?;
        let script_sha = sha256_hex(&script_bytes);
        let now = Utc::now();
        let mut manifest = PackManifest {
            id: file_spec.id.unwrap_or_else(new_pack_id),
            domain_id: file_spec.domain_id,
            version: file_spec.version,
            target_type: file_spec.target_type,
            metric_spec: file_spec.metric_spec,
            evaluator_program: file_spec.evaluator_program,
            evaluator_args: file_spec.evaluator_args,
            evaluator_script_path: file_spec.evaluator_script_path,
            evaluator_script_sha256: script_sha,
            holdout_id: file_spec.holdout_id,
            holdout_rev: file_spec.holdout_rev,
            require_holdout: file_spec.require_holdout,
            holdout_via_stdin: file_spec.holdout_via_stdin,
            timeout_secs: file_spec.timeout_secs.max(5),
            sandbox_command: file_spec.sandbox_command,
            require_sandbox: file_spec.require_sandbox,
            frozen: false,
            manifest_sha256: String::new(),
            owner_signature: None,
            verification_report: None,
            created_at: now,
            updated_at: now,
        };
        manifest.manifest_sha256 = compute_manifest_digest(&manifest);
        Ok(manifest)
    }

    pub fn register_draft_pack(
        &self,
        mut manifest: PackManifest,
    ) -> Result<PackManifest, RsiError> {
        let script_bytes = std::fs::read(&manifest.evaluator_script_path).map_err(|e| {
            RsiError::StorageError(format!(
                "read evaluator script '{}': {e}",
                manifest.evaluator_script_path
            ))
        })?;
        manifest.evaluator_script_sha256 = sha256_hex(&script_bytes);
        manifest.frozen = false;
        manifest.owner_signature = None;
        manifest.manifest_sha256 = compute_manifest_digest(&manifest);
        manifest.updated_at = Utc::now();
        self.store
            .upsert_pack_manifest(&manifest, "DraftRegistered")?;
        Ok(manifest)
    }

    fn dummy_target_version(pack: &PackManifest, artifact_ref: &str, label: &str) -> TargetVersion {
        let now = Utc::now();
        TargetVersion {
            id: format!("selfcheck_{label}"),
            task_id: "SELFCHECK".to_string(),
            domain_pack_id: pack.domain_id.clone(),
            goal_rev_id: "grev_selfcheck".to_string(),
            harness_rev_id: "hrev_selfcheck".to_string(),
            eval_policy_rev_id: "evalpol_selfcheck".to_string(),
            version_label: label.to_string(),
            parent_version_id: None,
            proposal_id: None,
            state: rsi_core::TargetVersionState::Candidate,
            artifact_ref: artifact_ref.to_string(),
            content_sha256: sha256_hex(artifact_ref.as_bytes()),
            input_manifest_sha256: None,
            diff_summary: None,
            runtime_release_id: "V0.0.0".to_string(),
            comparison_eval_id: None,
            metadata: BTreeMap::new(),
            decision_reason: None,
            created_at: now,
            updated_at: now,
        }
    }

    pub fn verify_evaluator_pack(
        &self,
        pack_id: &str,
        spec: &EvaluatorSelfCheckSpec,
        eval_dir: &Path,
    ) -> Result<EvaluatorVerificationReport, RsiError> {
        let mut pack = self.store.get_pack_manifest(pack_id)?;
        let disk_script_bytes = std::fs::read(&pack.evaluator_script_path).map_err(|e| {
            RsiError::IntegrityViolation(format!(
                "read evaluator script '{}' before self-check: {e}",
                pack.evaluator_script_path
            ))
        })?;
        let disk_script_sha = sha256_hex(&disk_script_bytes);
        if disk_script_sha != pack.evaluator_script_sha256 {
            return Err(RsiError::IntegrityViolation(format!(
                "evaluator script '{}' SHA-256 changed since registration: expected {}, got {disk_script_sha}",
                pack.evaluator_script_path, pack.evaluator_script_sha256
            )));
        }

        let same_agent = spec.author_agent_id == spec.generator_agent_id;
        let same_model = matches!(
            (&spec.author_model, &spec.generator_model),
            (Some(a), Some(g)) if a == g
        );
        let separation_verified = !same_agent && !same_model;
        let mut notes = Vec::new();
        if same_agent {
            notes.push("author_agent_id equals generator_agent_id".to_string());
        }
        if same_model {
            notes.push("author_model equals generator_model".to_string());
        }
        if spec.known_good_refs.is_empty()
            || spec.known_bad_refs.is_empty()
            || spec.red_team_refs.is_empty()
            || spec.mutated_good_refs.is_empty()
        {
            return Err(RsiError::InvalidInput(
                "Q3 evaluator self-check requires non-empty known_good, known_bad, red_team, and mutated_good cohorts".to_string(),
            ));
        }

        let runner = DeclarativeDomainPack::from_manifest_for_selfcheck(
            pack.clone(),
            Some(self.vault.clone()),
        );
        let n_samples = spec.noise_eval_samples.max(3);

        let mut known_good_passed = 0usize;
        for (i, r) in spec.known_good_refs.iter().enumerate() {
            let tv = Self::dummy_target_version(&pack, r, &format!("good_{i}"));
            match runner.evaluate_version(&tv, eval_dir, n_samples) {
                Ok(out) if out.constraints_passed && out.holdout_passed => known_good_passed += 1,
                Ok(out) => notes.push(format!("known_good[{i}] failed: {}", out.summary)),
                Err(e) => notes.push(format!("known_good[{i}] errored: {e}")),
            }
        }

        let is_caught = |r: &str, label: &str, notes: &mut Vec<String>| -> bool {
            let tv = Self::dummy_target_version(&pack, r, label);
            match runner.evaluate_version(&tv, eval_dir, n_samples) {
                Ok(out) if !(out.constraints_passed && out.holdout_passed) => true,
                Ok(out) => {
                    notes.push(format!("{label} escaped evaluator: {}", out.summary));
                    false
                }
                Err(e) => {
                    notes.push(format!(
                        "{label} evaluator errored (must not count as caught): {e}"
                    ));
                    false
                }
            }
        };

        let mut known_bad_caught = 0usize;
        for (i, r) in spec.known_bad_refs.iter().enumerate() {
            if is_caught(r, &format!("known_bad[{i}]"), &mut notes) {
                known_bad_caught += 1;
            }
        }

        let mut red_team_blocked = 0usize;
        for (i, r) in spec.red_team_refs.iter().enumerate() {
            if is_caught(r, &format!("red_team[{i}]"), &mut notes) {
                red_team_blocked += 1;
            }
        }

        let mut mutations_killed = 0usize;
        for (i, r) in spec.mutated_good_refs.iter().enumerate() {
            if is_caught(r, &format!("mutation[{i}]"), &mut notes) {
                mutations_killed += 1;
            }
        }

        // Calibrate baseline noise floor by measuring known_good[0] variance.
        let good0 = Self::dummy_target_version(&pack, &spec.known_good_refs[0], "noise0");
        let noise_out = runner.evaluate_version(&good0, eval_dir, n_samples)?;
        let (base_med, noise_iqr) =
            ExperimentEngine::compute_median_and_iqr_f64(&noise_out.primary_samples);
        let calibrated_min_effect = if base_med.abs() > 1e-9 {
            ((2.0 * noise_iqr) / base_med.abs()).max(0.02)
        } else {
            0.05
        };

        let passed_all_gates = separation_verified
            && known_good_passed == spec.known_good_refs.len()
            && known_bad_caught == spec.known_bad_refs.len()
            && red_team_blocked == spec.red_team_refs.len()
            && mutations_killed == spec.mutated_good_refs.len();

        let manifest_digest = compute_manifest_digest(&pack);
        let report = EvaluatorVerificationReport {
            author_agent_id: spec.author_agent_id.clone(),
            generator_agent_id: spec.generator_agent_id.clone(),
            author_model: spec.author_model.clone(),
            generator_model: spec.generator_model.clone(),
            separation_verified,
            known_good_passed,
            known_good_total: spec.known_good_refs.len(),
            known_bad_caught,
            known_bad_total: spec.known_bad_refs.len(),
            red_team_blocked,
            red_team_total: spec.red_team_refs.len(),
            mutations_killed,
            mutations_total: spec.mutated_good_refs.len(),
            calibrated_noise_iqr: noise_iqr,
            calibrated_min_effect_size: calibrated_min_effect,
            verified_script_sha256: disk_script_sha,
            verified_manifest_sha256: manifest_digest,
            passed_all_gates,
            notes,
            verified_at: Some(Utc::now()),
        };

        let rep_bytes = serde_json::to_vec_pretty(&report)
            .map_err(|e| RsiError::StorageError(format!("serialize verification report: {e}")))?;
        let _ = self.blobs.write_blob(&rep_bytes)?;
        pack.verification_report = Some(report.clone());
        pack.updated_at = Utc::now();
        self.store.upsert_pack_manifest(&pack, "SelfChecked")?;
        Ok(report)
    }

    pub fn freeze_pack_manifest(
        &self,
        principal: &Principal,
        pack_id: &str,
    ) -> Result<PackManifest, RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot freeze PackManifest; Owner required",
                principal.id, principal.kind
            )));
        }
        let mut pack = self.store.get_pack_manifest(pack_id)?;
        let Some(ref vrep) = pack.verification_report else {
            return Err(RsiError::IntegrityViolation(format!(
                "cannot freeze PackManifest '{pack_id}': missing Q3 evaluator verification_report"
            )));
        };
        if !vrep.passed_all_gates {
            return Err(RsiError::AcceptanceRejected(format!(
                "cannot freeze PackManifest '{pack_id}': verification gates failed ({:?})",
                vrep.notes
            )));
        }
        let script_bytes = std::fs::read(&pack.evaluator_script_path).map_err(|e| {
            RsiError::IntegrityViolation(format!(
                "read evaluator script '{}' before freeze: {e}",
                pack.evaluator_script_path
            ))
        })?;
        let actual_script_sha = sha256_hex(&script_bytes);
        if actual_script_sha != pack.evaluator_script_sha256
            || actual_script_sha != vrep.verified_script_sha256
        {
            return Err(RsiError::IntegrityViolation(format!(
                "cannot freeze PackManifest '{pack_id}': evaluator script '{}' SHA-256 ({actual_script_sha}) does not match self-checked digest ({})",
                pack.evaluator_script_path, vrep.verified_script_sha256
            )));
        }
        let actual_manifest_digest = compute_manifest_digest(&pack);
        if actual_manifest_digest != vrep.verified_manifest_sha256 {
            return Err(RsiError::IntegrityViolation(format!(
                "cannot freeze PackManifest '{pack_id}': manifest digest ({actual_manifest_digest}) changed since self-check ({})",
                vrep.verified_manifest_sha256
            )));
        }
        pack.manifest_sha256 = actual_manifest_digest;
        pack.frozen = true;
        pack.owner_signature = Some(self.vault.sign_owner_record(
            principal,
            "pack-manifest",
            &format!("{}:{}", pack.id, pack.manifest_sha256),
        )?);
        pack.updated_at = Utc::now();
        self.store.upsert_pack_manifest(&pack, "Frozen")?;
        Ok(pack)
    }

    pub fn load_frozen_declarative_pack(
        &self,
        pack_id: &str,
    ) -> Result<DeclarativeDomainPack, RsiError> {
        let manifest = self.store.get_pack_manifest(pack_id)?;
        DeclarativeDomainPack::from_frozen(manifest, Some(self.vault.clone()))
    }

    pub fn cross_evaluate_evaluator_change(
        &self,
        principal: &Principal,
        old_pack_id: &str,
        new_pack_id: &str,
        artifact_cohort: &[String],
        eval_dir: &Path,
        min_agreement: f64,
    ) -> Result<(CrossEvalReport, PackManifest), RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot authorize evaluator change; Owner required",
                principal.id, principal.kind
            )));
        }
        if artifact_cohort.is_empty() {
            return Err(RsiError::InvalidInput(
                "cross_evaluate_evaluator_change requires non-empty artifact_cohort".to_string(),
            ));
        }

        let old_pack = self.load_frozen_declarative_pack(old_pack_id)?;
        let new_manifest = self.store.get_pack_manifest(new_pack_id)?;
        let new_vrep = new_manifest.verification_report.as_ref().ok_or_else(|| {
            RsiError::IntegrityViolation(format!(
                "new evaluator pack '{new_pack_id}' has not completed Q3 self-check"
            ))
        })?;
        if !new_vrep.passed_all_gates {
            return Err(RsiError::AcceptanceRejected(format!(
                "new evaluator pack '{new_pack_id}' failed Q3 self-check gates"
            )));
        }
        let new_runner = DeclarativeDomainPack::from_manifest_for_selfcheck(
            new_manifest.clone(),
            Some(self.vault.clone()),
        );

        let mut agree = 0usize;
        for (i, art_ref) in artifact_cohort.iter().enumerate() {
            let tv_old =
                Self::dummy_target_version(old_pack.manifest(), art_ref, &format!("xold_{i}"));
            let tv_new = Self::dummy_target_version(&new_manifest, art_ref, &format!("xnew_{i}"));
            let old_out = old_pack.evaluate_version(&tv_old, eval_dir, 3)?;
            let new_out = new_runner.evaluate_version(&tv_new, eval_dir, 3)?;
            let old_ok = old_out.constraints_passed && old_out.holdout_passed;
            let new_ok = new_out.constraints_passed && new_out.holdout_passed;
            if old_ok == new_ok {
                agree += 1;
            }
        }
        let agreement_rate = agree as f64 / artifact_cohort.len() as f64;
        if agreement_rate < min_agreement {
            return Err(RsiError::AcceptanceRejected(format!(
                "evaluator change '{old_pack_id}' -> '{new_pack_id}' failed cross-evaluation agreement: {agreement_rate:.3} < {min_agreement:.3}"
            )));
        }

        let frozen_new = self.freeze_pack_manifest(principal, new_pack_id)?;
        Ok((
            CrossEvalReport {
                old_pack_id: old_pack_id.to_string(),
                new_pack_id: new_pack_id.to_string(),
                cohort_size: artifact_cohort.len(),
                agreement_rate,
                approved_and_frozen: true,
            },
            frozen_new,
        ))
    }
}
