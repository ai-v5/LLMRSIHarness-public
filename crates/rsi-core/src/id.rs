use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Generates a stable, sortable, prefixed identifier using UUID v7.
pub fn next_id(prefix: &str) -> String {
    format!("{prefix}_{}", Uuid::now_v7())
}

pub fn new_task_id() -> String {
    next_id("tsk")
}

pub fn new_goal_rev_id() -> String {
    next_id("grev")
}

pub fn new_harness_rev_id() -> String {
    next_id("hrev")
}

pub fn new_work_item_id() -> String {
    next_id("wi")
}

pub fn new_agent_id() -> String {
    next_id("agt")
}

pub fn new_session_id() -> String {
    next_id("ses")
}

pub fn new_run_id() -> String {
    next_id("run")
}

pub fn new_operation_id() -> String {
    next_id("op")
}

pub fn new_artifact_id() -> String {
    next_id("art")
}

pub fn new_evidence_id() -> String {
    next_id("ev")
}

pub fn new_evaluation_id() -> String {
    next_id("eval")
}

pub fn new_knowledge_id() -> String {
    next_id("kn")
}

pub fn new_checkpoint_id() -> String {
    next_id("cp")
}

pub fn new_proposal_id() -> String {
    next_id("prop")
}

pub fn new_release_id() -> String {
    next_id("rel")
}

pub fn new_lease_id() -> String {
    next_id("lse")
}

pub fn new_target_version_id() -> String {
    next_id("tver")
}

pub fn new_experiment_id() -> String {
    next_id("exp")
}

pub fn new_pack_id() -> String {
    next_id("pack")
}

pub fn new_goal_contract_id() -> String {
    next_id("gcon")
}

pub fn new_holdout_id() -> String {
    next_id("hld")
}

pub fn new_judge_eval_id() -> String {
    next_id("jdg")
}

pub fn new_proxy_outcome_id() -> String {
    next_id("prx")
}

pub fn new_onboarding_cost_id() -> String {
    next_id("onb")
}

pub fn new_escalation_id() -> String {
    next_id("esc")
}

pub fn new_charter_id() -> String {
    next_id("chr")
}

/// Computes lowercase hexadecimal SHA-256 digest of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn new_secret_token() -> String {
    format!(
        "rsi_own_{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    )
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut hasher = Sha256::new();
        hasher.update(key);
        k_block[..32].copy_from_slice(&hasher.finalize());
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&out);
    mac
}

pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    hex::encode(hmac_sha256(key, data))
}

pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    constant_time_eq_bytes(a.as_bytes(), b.as_bytes())
}

pub fn derive_subkey(master: &[u8], tag: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(master);
    h.update(tag);
    let digest = h.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

pub fn hex_encode(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, crate::RsiError> {
    hex::decode(s)
        .map_err(|e| crate::RsiError::IntegrityViolation(format!("invalid hex payload: {e}")))
}

fn xor_keystream_ctr(enc_key: &[u8], nonce: &[u8], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut counter: u64 = 0;
    let mut offset = 0usize;
    while offset < input.len() {
        let mut h = Sha256::new();
        h.update(enc_key);
        h.update(b"ctr-v1");
        h.update(nonce);
        h.update(counter.to_be_bytes());
        let block = h.finalize();
        let take = (input.len() - offset).min(32);
        for i in 0..take {
            out.push(input[offset + i] ^ block[i]);
        }
        offset += take;
        counter = counter.wrapping_add(1);
    }
    out
}

pub fn seal_encrypted_payload(
    enc_key: &[u8],
    mac_key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, String) {
    let ciphertext = xor_keystream_ctr(enc_key, nonce, plaintext);
    let mut mac_input = Vec::with_capacity(nonce.len() + ciphertext.len());
    mac_input.extend_from_slice(nonce);
    mac_input.extend_from_slice(&ciphertext);
    let mac = hmac_sha256_hex(mac_key, &mac_input);
    (ciphertext, mac)
}

pub fn open_encrypted_payload(
    enc_key: &[u8],
    mac_key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    mac_hex: &str,
) -> Result<Vec<u8>, crate::RsiError> {
    let mut mac_input = Vec::with_capacity(nonce.len() + ciphertext.len());
    mac_input.extend_from_slice(nonce);
    mac_input.extend_from_slice(ciphertext);
    let expected = hmac_sha256_hex(mac_key, &mac_input);
    if !constant_time_eq_hex(&expected, mac_hex) {
        return Err(crate::RsiError::IntegrityViolation(
            "encrypted payload MAC verification failed".to_string(),
        ));
    }
    Ok(xor_keystream_ctr(enc_key, nonce, ciphertext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2104_hmac_sha256_and_encrypt_roundtrip() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let enc_key = b"enc-key-32-bytes-test-0123456789";
        let mac_key = b"mac-key-32-bytes-test-0123456789";
        let nonce = b"nonce-16-bytes!!";
        let pt = b"secret holdout dataset with CANARY_XYZ";
        let (mut ct, tag) = seal_encrypted_payload(enc_key, mac_key, nonce, pt);
        assert_ne!(ct.as_slice(), pt.as_slice());
        let dec = open_encrypted_payload(enc_key, mac_key, nonce, &ct, &tag).unwrap();
        assert_eq!(dec, pt);

        ct[0] ^= 0xff;
        assert!(open_encrypted_payload(enc_key, mac_key, nonce, &ct, &tag).is_err());
    }
}
