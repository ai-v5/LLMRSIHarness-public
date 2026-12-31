use rsi_core::id::sha256_hex;
use rsi_core::{Artifact, Evidence, ExecutionOutcome, RsiError, VerificationStatus};
use rsi_storage::BlobStore;
use std::collections::HashMap;
use std::path::Path;

/// Independent verifier confirming that an expected delivery actually exists at the
/// target location with the expected version/checksum.
pub trait DeliveryVerifier: Send + Sync {
    fn verify_delivery(
        &self,
        target_location: &str,
        expected_version: &str,
        expected_sha256: &str,
    ) -> Result<bool, RsiError>;
}

/// Checks real filesystem targets: file must exist and its SHA-256 must match `expected_sha256`.
pub struct FilesystemDeliveryVerifier;

impl DeliveryVerifier for FilesystemDeliveryVerifier {
    fn verify_delivery(
        &self,
        target_location: &str,
        _expected_version: &str,
        expected_sha256: &str,
    ) -> Result<bool, RsiError> {
        let path = Path::new(target_location);
        if !path.is_file() {
            return Ok(false);
        }
        let bytes = std::fs::read(path)
            .map_err(|e| RsiError::IntegrityViolation(format!("read delivery target: {e}")))?;
        Ok(sha256_hex(&bytes) == expected_sha256)
    }
}

/// Controlled kernel-side delivery verifier for isolated tests (never driven by provider claims).
pub struct TestDeliveryVerifier {
    confirmed_targets: HashMap<String, (String, String)>,
}

impl TestDeliveryVerifier {
    pub fn new() -> Self {
        Self {
            confirmed_targets: HashMap::new(),
        }
    }

    pub fn record_target(
        &mut self,
        target_location: impl Into<String>,
        version: impl Into<String>,
        sha256: impl Into<String>,
    ) {
        self.confirmed_targets
            .insert(target_location.into(), (version.into(), sha256.into()));
    }
}

impl Default for TestDeliveryVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl DeliveryVerifier for TestDeliveryVerifier {
    fn verify_delivery(
        &self,
        target_location: &str,
        expected_version: &str,
        expected_sha256: &str,
    ) -> Result<bool, RsiError> {
        Ok(self
            .confirmed_targets
            .get(target_location)
            .is_some_and(|(ver, sha)| ver == expected_version && sha == expected_sha256))
    }
}

/// Independent verifier checking raw evidence logs, blob integrity, and artifact binding.
pub trait EvidenceVerifier: Send + Sync {
    fn verify_evidence(
        &self,
        evidence: &Evidence,
        artifact: Option<&Artifact>,
        blobs: &BlobStore,
    ) -> Result<VerificationStatus, RsiError>;
}

/// Kernel-side verifier confirming evidence blob checksum, non-empty log, and tested artifact version match.
pub struct KernelArtifactChecksumVerifier;

impl EvidenceVerifier for KernelArtifactChecksumVerifier {
    fn verify_evidence(
        &self,
        evidence: &Evidence,
        artifact: Option<&Artifact>,
        blobs: &BlobStore,
    ) -> Result<VerificationStatus, RsiError> {
        let (Some(rel), Some(sha)) = (&evidence.blob_rel_path, &evidence.sha256) else {
            return Ok(VerificationStatus::Unverified);
        };
        let bytes = match blobs.read_and_verify(rel, sha) {
            Ok(b) => b,
            Err(_) => return Ok(VerificationStatus::MissingBlob),
        };
        if bytes.is_empty() {
            return Ok(VerificationStatus::Refuted);
        }

        if let Some(art) = artifact {
            if !blobs.verify_blob(&art.blob_rel_path, &art.sha256) {
                return Ok(VerificationStatus::MissingBlob);
            }
            if let Some(tested_ver) = &evidence.tested_artifact_version {
                if tested_ver != &art.version {
                    return Ok(VerificationStatus::Refuted);
                }
            } else {
                return Ok(VerificationStatus::Refuted);
            }
        }

        if evidence.outcome == ExecutionOutcome::Passed
            || evidence.outcome == ExecutionOutcome::Failed
        {
            Ok(VerificationStatus::Verified)
        } else {
            Ok(VerificationStatus::Unverified)
        }
    }
}

pub struct KernelCommandEvidenceVerifier {
    program: std::path::PathBuf,
    args: Vec<String>,
    workdir: Option<std::path::PathBuf>,
}

impl KernelCommandEvidenceVerifier {
    pub fn new(
        program: impl Into<std::path::PathBuf>,
        args: Vec<String>,
        workdir: Option<std::path::PathBuf>,
    ) -> Self {
        Self {
            program: program.into(),
            args,
            workdir,
        }
    }
}

impl EvidenceVerifier for KernelCommandEvidenceVerifier {
    fn verify_evidence(
        &self,
        evidence: &Evidence,
        artifact: Option<&Artifact>,
        blobs: &BlobStore,
    ) -> Result<VerificationStatus, RsiError> {
        if let Some(art) = artifact {
            if !blobs.verify_blob(&art.blob_rel_path, &art.sha256) {
                return Ok(VerificationStatus::MissingBlob);
            }
            if evidence.tested_artifact_version.as_deref() != Some(art.version.as_str()) {
                return Ok(VerificationStatus::Refuted);
            }
        }
        if let (Some(rel), Some(sha)) = (&evidence.blob_rel_path, &evidence.sha256) {
            if !blobs.verify_blob(rel, sha) {
                return Ok(VerificationStatus::MissingBlob);
            }
        }

        let mut cmd = std::process::Command::new(&self.program);
        cmd.args(&self.args);
        if let Some(dir) = &self.workdir {
            cmd.current_dir(dir);
        }
        let status = cmd.status().map_err(|e| {
            RsiError::ProviderError(format!(
                "run KernelCommandEvidenceVerifier '{}': {e}",
                self.program.display()
            ))
        })?;
        if status.success() {
            Ok(VerificationStatus::Verified)
        } else {
            Ok(VerificationStatus::Refuted)
        }
    }
}
