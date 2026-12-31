use rsi_core::id::sha256_hex;
use rsi_core::{AccessScope, ReceiptRef, RsiError};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct BlobWriteResult {
    pub rel_path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Content-addressed blob store and restricted receipt store outside Git repositories.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root_dir: PathBuf,
}

impl BlobStore {
    pub fn new(root_dir: impl AsRef<Path>) -> Result<Self, RsiError> {
        let root_dir = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(root_dir.join("blobs").join("sha256"))
            .map_err(|e| RsiError::StorageError(format!("create blobs dir: {e}")))?;
        fs::create_dir_all(root_dir.join("restricted_receipts"))
            .map_err(|e| RsiError::StorageError(format!("create receipts dir: {e}")))?;
        Ok(Self { root_dir })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn write_blob(&self, bytes: &[u8]) -> Result<BlobWriteResult, RsiError> {
        let hash = sha256_hex(bytes);
        let prefix = &hash[..2];
        let rel_path = format!("blobs/sha256/{prefix}/{hash}");
        let abs_path = self.root_dir.join(&rel_path);
        if let Some(parent) = abs_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| RsiError::StorageError(format!("create blob prefix dir: {e}")))?;
        }
        if !abs_path.exists() {
            let tmp_path = abs_path.with_extension(format!("tmp-{}", Uuid::new_v4()));
            fs::write(&tmp_path, bytes)
                .map_err(|e| RsiError::StorageError(format!("write temp blob: {e}")))?;
            fs::rename(&tmp_path, &abs_path)
                .map_err(|e| RsiError::StorageError(format!("rename blob: {e}")))?;
        }
        Ok(BlobWriteResult {
            rel_path,
            sha256: hash,
            size_bytes: bytes.len() as u64,
        })
    }

    pub fn read_and_verify(
        &self,
        rel_path: &str,
        expected_sha256: &str,
    ) -> Result<Vec<u8>, RsiError> {
        let abs_path = self.root_dir.join(rel_path);
        let bytes = fs::read(&abs_path)
            .map_err(|e| RsiError::IntegrityViolation(format!("missing blob '{rel_path}': {e}")))?;
        let actual = sha256_hex(&bytes);
        if actual != expected_sha256 {
            return Err(RsiError::IntegrityViolation(format!(
                "blob checksum mismatch for '{rel_path}': expected {expected_sha256}, got {actual}"
            )));
        }
        Ok(bytes)
    }

    pub fn verify_blob(&self, rel_path: &str, expected_sha256: &str) -> bool {
        self.read_and_verify(rel_path, expected_sha256).is_ok()
    }

    /// Writes a restricted raw operation receipt and returns a safe reference without sensitive content.
    pub fn write_restricted_receipt(
        &self,
        receipt_id: &str,
        payload: &serde_json::Value,
    ) -> Result<ReceiptRef, RsiError> {
        let serialized = serde_json::to_vec_pretty(payload)
            .map_err(|e| RsiError::StorageError(format!("serialize receipt: {e}")))?;
        let sha256 = sha256_hex(&serialized);
        let rel_path = format!("restricted_receipts/{receipt_id}.json");
        let abs_path = self.root_dir.join(&rel_path);
        let tmp_path = abs_path.with_extension(format!("tmp-{}", Uuid::new_v4()));
        fs::write(&tmp_path, &serialized)
            .map_err(|e| RsiError::StorageError(format!("write temp receipt: {e}")))?;
        fs::rename(&tmp_path, &abs_path)
            .map_err(|e| RsiError::StorageError(format!("rename receipt: {e}")))?;

        Ok(ReceiptRef {
            receipt_id: receipt_id.to_string(),
            rel_path,
            sha256,
            access_scope: AccessScope::Restricted,
        })
    }
}
