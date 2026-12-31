use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use rsi_core::id::{
    constant_time_eq_hex, derive_subkey, hex_decode, hex_encode, hmac_sha256_hex, new_secret_token,
    next_id, open_encrypted_payload, seal_encrypted_payload, sha256_hex,
};
use rsi_core::{Principal, RsiError};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoldoutVaultEntry {
    pub holdout_id: String,
    pub rev: u32,
    pub sha256: String,
    pub sample_count: usize,
    pub rotated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredHoldoutPlaintext {
    canary_tokens: Vec<String>,
    payload_utf8: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedHoldoutEnvelope {
    entry: HoldoutVaultEntry,
    nonce_hex: String,
    ciphertext_hex: String,
    mac_hex: String,
}

pub struct EphemeralHoldoutFile {
    path: PathBuf,
}

impl EphemeralHoldoutFile {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralHoldoutFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[derive(Clone)]
pub struct HoldoutVault {
    root: PathBuf,
    sig_key: [u8; 32],
    enc_key: [u8; 32],
    mac_key: [u8; 32],
}

fn lock_down_owner_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    {
        if let Ok(user) = std::env::var("USERNAME") {
            if !user.is_empty() {
                let _ = std::process::Command::new("icacls")
                    .arg(path)
                    .args(["/inheritance:r", "/grant:r", &format!("{user}:(F)")])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
    }
}

impl HoldoutVault {
    pub fn new(data_dir: impl AsRef<Path>) -> Result<Self, RsiError> {
        let owner_vault_dir = data_dir.as_ref().join("owner_vault");
        let root = owner_vault_dir.join("holdouts");
        fs::create_dir_all(&root).map_err(|e| {
            RsiError::StorageError(format!("create holdout vault '{}': {e}", root.display()))
        })?;
        let key_path = owner_vault_dir.join("vault_master.key");
        let master_raw = if key_path.is_file() {
            fs::read_to_string(&key_path).map_err(|e| {
                RsiError::StorageError(format!(
                    "read owner vault key '{}': {e}",
                    key_path.display()
                ))
            })?
        } else {
            let gen =
                sha256_hex(format!("{}:{}", new_secret_token(), new_secret_token()).as_bytes());
            fs::write(&key_path, &gen).map_err(|e| {
                RsiError::StorageError(format!(
                    "write owner vault key '{}': {e}",
                    key_path.display()
                ))
            })?;
            lock_down_owner_file(&key_path);
            gen
        };
        let master_bytes = master_raw.trim().as_bytes();
        Ok(Self {
            root,
            sig_key: derive_subkey(master_bytes, b":owner-hmac-sig-v1"),
            enc_key: derive_subkey(master_bytes, b":holdout-enc-v1"),
            mac_key: derive_subkey(master_bytes, b":holdout-mac-v1"),
        })
    }

    pub fn sign_owner_record(
        &self,
        principal: &Principal,
        domain_tag: &str,
        payload: &str,
    ) -> Result<String, RsiError> {
        Self::require_owner(principal)?;
        let msg = format!("{domain_tag}:{}:{payload}", principal.id);
        let mac = hmac_sha256_hex(&self.sig_key, msg.as_bytes());
        Ok(format!("hmac-v1:{}:{mac}", principal.id))
    }

    pub fn verify_owner_record(
        &self,
        domain_tag: &str,
        payload: &str,
        signature: &str,
    ) -> Result<(), RsiError> {
        let mut parts = signature.splitn(3, ':');
        let ver = parts.next().unwrap_or("");
        let owner_id = parts.next().unwrap_or("");
        let mac = parts.next().unwrap_or("");
        if ver != "hmac-v1" || owner_id.is_empty() || mac.len() != 64 {
            return Err(RsiError::IntegrityViolation(format!(
                "invalid owner HMAC signature format for '{domain_tag}'"
            )));
        }
        let msg = format!("{domain_tag}:{owner_id}:{payload}");
        let expected = hmac_sha256_hex(&self.sig_key, msg.as_bytes());
        if !constant_time_eq_hex(&expected, mac) {
            return Err(RsiError::IntegrityViolation(format!(
                "owner HMAC signature verification failed for '{domain_tag}'"
            )));
        }
        Ok(())
    }

    fn validate_id(id: &str) -> Result<(), RsiError> {
        if id.is_empty()
            || id.contains("..")
            || id.contains('/')
            || id.contains('\\')
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(RsiError::InvalidInput(format!(
                "invalid holdout_id '{id}': must be [a-zA-Z0-9_-]+"
            )));
        }
        Ok(())
    }

    fn require_owner(principal: &Principal) -> Result<(), RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot mutate HoldoutVault; Owner required",
                principal.id, principal.kind
            )));
        }
        Ok(())
    }

    fn latest_rev_on_disk(&self, holdout_id: &str) -> Result<Option<u32>, RsiError> {
        Self::validate_id(holdout_id)?;
        let dir = self.root.join(holdout_id);
        if !dir.is_dir() {
            return Ok(None);
        }
        let mut max_rev: Option<u32> = None;
        for entry in fs::read_dir(&dir)
            .map_err(|e| RsiError::StorageError(format!("read holdout dir: {e}")))?
        {
            let entry = entry
                .map_err(|e| RsiError::StorageError(format!("read holdout dir entry: {e}")))?;
            let fname = entry.file_name();
            let s = fname.to_string_lossy();
            let parsed = s.strip_prefix("rev_").and_then(|r| {
                r.strip_suffix(".enc.json")
                    .or_else(|| r.strip_suffix(".json"))
            });
            if let Some(rest) = parsed {
                if let Ok(rev) = rest.parse::<u32>() {
                    max_rev = Some(max_rev.map_or(rev, |m| m.max(rev)));
                }
            }
        }
        Ok(max_rev)
    }

    fn write_revision(
        &self,
        holdout_id: &str,
        rev: u32,
        payload_bytes: &[u8],
        canary_tokens: Vec<String>,
        sample_count: usize,
    ) -> Result<HoldoutVaultEntry, RsiError> {
        let payload_utf8 = String::from_utf8(payload_bytes.to_vec()).map_err(|e| {
            RsiError::InvalidInput(format!("holdout payload must be UTF-8 JSON/text: {e}"))
        })?;
        let sha256 = sha256_hex(payload_bytes);
        let entry = HoldoutVaultEntry {
            holdout_id: holdout_id.to_string(),
            rev,
            sha256,
            sample_count,
            rotated_at: Utc::now(),
        };
        let pt_struct = StoredHoldoutPlaintext {
            canary_tokens: canary_tokens
                .into_iter()
                .filter(|t| !t.trim().is_empty())
                .collect(),
            payload_utf8,
        };
        let pt_bytes = serde_json::to_vec(&pt_struct)
            .map_err(|e| RsiError::StorageError(format!("serialize holdout plaintext: {e}")))?;
        let nonce = new_secret_token().into_bytes();
        let (ct, mac_hex) = seal_encrypted_payload(&self.enc_key, &self.mac_key, &nonce, &pt_bytes);
        let env = EncryptedHoldoutEnvelope {
            entry: entry.clone(),
            nonce_hex: hex_encode(&nonce),
            ciphertext_hex: hex_encode(&ct),
            mac_hex,
        };
        let dir = self.root.join(holdout_id);
        fs::create_dir_all(&dir)
            .map_err(|e| RsiError::StorageError(format!("create holdout rev dir: {e}")))?;
        let path = dir.join(format!("rev_{rev}.enc.json"));
        let json = serde_json::to_vec_pretty(&env).map_err(|e| {
            RsiError::StorageError(format!("serialize encrypted holdout envelope: {e}"))
        })?;
        fs::write(&path, json)
            .map_err(|e| RsiError::StorageError(format!("write holdout vault rev: {e}")))?;
        Ok(entry)
    }

    pub fn put_holdout(
        &self,
        principal: &Principal,
        holdout_id: &str,
        payload_bytes: &[u8],
        canary_tokens: Vec<String>,
        sample_count: usize,
    ) -> Result<HoldoutVaultEntry, RsiError> {
        Self::require_owner(principal)?;
        Self::validate_id(holdout_id)?;
        if let Some(existing) = self.latest_rev_on_disk(holdout_id)? {
            return Err(RsiError::InvalidStateTransition {
                entity: "HoldoutVault",
                id: holdout_id.to_string(),
                from: format!("Rev({existing})"),
                to: "InitialPut(use rotate_holdout)".to_string(),
            });
        }
        self.write_revision(holdout_id, 1, payload_bytes, canary_tokens, sample_count)
    }

    pub fn rotate_holdout(
        &self,
        principal: &Principal,
        holdout_id: &str,
        payload_bytes: &[u8],
        canary_tokens: Vec<String>,
        sample_count: usize,
    ) -> Result<HoldoutVaultEntry, RsiError> {
        Self::require_owner(principal)?;
        Self::validate_id(holdout_id)?;
        let next_rev = self
            .latest_rev_on_disk(holdout_id)?
            .unwrap_or(0)
            .saturating_add(1);
        self.write_revision(
            holdout_id,
            next_rev,
            payload_bytes,
            canary_tokens,
            sample_count,
        )
    }

    fn load_decrypted(
        &self,
        holdout_id: &str,
        rev: Option<u32>,
    ) -> Result<(HoldoutVaultEntry, StoredHoldoutPlaintext), RsiError> {
        Self::validate_id(holdout_id)?;
        let resolved_rev = match rev {
            Some(r) => r,
            None => self
                .latest_rev_on_disk(holdout_id)?
                .ok_or_else(|| RsiError::NotFound {
                    entity: "HoldoutVaultEntry",
                    id: holdout_id.to_string(),
                })?,
        };
        let enc_path = self
            .root
            .join(holdout_id)
            .join(format!("rev_{resolved_rev}.enc.json"));
        let bytes = fs::read(&enc_path).map_err(|_| RsiError::NotFound {
            entity: "HoldoutVaultEntry",
            id: format!("{holdout_id}@rev_{resolved_rev}"),
        })?;
        let env: EncryptedHoldoutEnvelope = serde_json::from_slice(&bytes)
            .map_err(|e| RsiError::IntegrityViolation(format!("corrupt holdout envelope: {e}")))?;
        let nonce = hex_decode(&env.nonce_hex)?;
        let ct = hex_decode(&env.ciphertext_hex)?;
        let pt_bytes =
            open_encrypted_payload(&self.enc_key, &self.mac_key, &nonce, &ct, &env.mac_hex)?;
        let pt: StoredHoldoutPlaintext = serde_json::from_slice(&pt_bytes)
            .map_err(|e| RsiError::IntegrityViolation(format!("decode holdout plaintext: {e}")))?;
        let actual_sha = sha256_hex(pt.payload_utf8.as_bytes());
        if actual_sha != env.entry.sha256 {
            return Err(RsiError::IntegrityViolation(format!(
                "holdout '{holdout_id}@rev_{resolved_rev}' SHA-256 mismatch: expected {}, got {actual_sha}",
                env.entry.sha256
            )));
        }
        Ok((env.entry, pt))
    }

    pub fn get_entry_meta(
        &self,
        holdout_id: &str,
        rev: Option<u32>,
    ) -> Result<HoldoutVaultEntry, RsiError> {
        Ok(self.load_decrypted(holdout_id, rev)?.0)
    }

    pub fn list_entries(&self) -> Result<Vec<HoldoutVaultEntry>, RsiError> {
        if !self.root.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root)
            .map_err(|e| RsiError::StorageError(format!("read holdouts root: {e}")))?
        {
            let entry =
                entry.map_err(|e| RsiError::StorageError(format!("read holdout entry: {e}")))?;
            if entry.path().is_dir() {
                let id = entry.file_name().to_string_lossy().to_string();
                if let Ok(Some(rev)) = self.latest_rev_on_disk(&id) {
                    if let Ok(meta) = self.get_entry_meta(&id, Some(rev)) {
                        out.push(meta);
                    }
                }
            }
        }
        out.sort_by(|a, b| a.holdout_id.cmp(&b.holdout_id));
        Ok(out)
    }

    pub fn read_decrypted_payload(
        &self,
        holdout_id: &str,
        rev: Option<u32>,
    ) -> Result<(HoldoutVaultEntry, Vec<u8>), RsiError> {
        let (entry, pt) = self.load_decrypted(holdout_id, rev)?;
        Ok((entry, pt.payload_utf8.into_bytes()))
    }

    pub fn materialize_ephemeral(
        &self,
        holdout_id: &str,
        rev: Option<u32>,
    ) -> Result<(HoldoutVaultEntry, EphemeralHoldoutFile), RsiError> {
        let (entry, pt) = self.load_decrypted(holdout_id, rev)?;
        let temp_path = std::env::temp_dir().join(format!("rsi_holdout_{}.json", next_id("eph")));
        fs::write(&temp_path, pt.payload_utf8.as_bytes()).map_err(|e| {
            RsiError::StorageError(format!(
                "materialize ephemeral holdout '{}': {e}",
                temp_path.display()
            ))
        })?;
        Ok((entry, EphemeralHoldoutFile { path: temp_path }))
    }

    pub fn assert_no_holdout_leak(
        &self,
        holdout_id: &str,
        rev: Option<u32>,
        text: &str,
    ) -> Result<(), RsiError> {
        let (_, pt) = self.load_decrypted(holdout_id, rev)?;
        for token in &pt.canary_tokens {
            if text.contains(token.as_str()) {
                return Err(RsiError::IntegrityViolation(format!(
                    "holdout canary token leaked into agent-visible evaluator output for '{holdout_id}'"
                )));
            }
        }
        Ok(())
    }
}
