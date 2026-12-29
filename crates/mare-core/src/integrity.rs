//! RFC 8785 (JCS) canonicalization, SHA-256 hashing, and Ed25519 signing.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use ed25519_dalek::{
    Signature as Ed25519Sig, Signer as _, SigningKey, Verifier as _, VerifyingKey,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::error::MareError;
use crate::model::{Integrity, MareCard, Signature};

/// Strip the `integrity` block and serialize the JSON document using RFC 8785 (JCS).
pub fn canonical_bytes_for_integrity(value: &Value) -> Result<Vec<u8>, MareError> {
    let mut cloned = value.clone();
    if let Some(obj) = cloned.as_object_mut() {
        obj.remove("integrity");
    }
    serde_json_canonicalizer::to_vec(&cloned).map_err(|e| MareError::Integrity(e.to_string()))
}

/// Serialize any JSON value using RFC 8785 (JCS).
pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>, MareError> {
    serde_json_canonicalizer::to_vec(value).map_err(|e| MareError::Integrity(e.to_string()))
}

/// Compute a `sha256:<hex>` digest over raw bytes.
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("sha256:{}", hex::encode(digest))
}

/// Compute the card's integrity hash over its JCS-canonical form.
pub fn compute_card_hash(value: &Value) -> Result<String, MareError> {
    let bytes = canonical_bytes_for_integrity(value)?;
    Ok(sha256_prefixed(&bytes))
}

/// Set `card.integrity.hash` to the freshly computed JCS SHA-256 digest.
pub fn stamp_hash(card: &mut MareCard) -> Result<String, MareError> {
    let value = serde_json::to_value(&*card)?;
    let hash = compute_card_hash(&value)?;
    match &mut card.integrity {
        Some(integrity) => {
            integrity.canonicalization = "jcs".into();
            integrity.hash = Some(hash.clone());
        }
        None => {
            card.integrity = Some(Integrity {
                canonicalization: "jcs".into(),
                hash: Some(hash.clone()),
                signature: None,
            });
        }
    }
    Ok(hash)
}

/// Verify `integrity.hash` on a parsed JSON card.
/// Returns `Ok(true)` if valid, `Ok(false)` if absent, and `Err` on mismatch.
pub fn verify_hash(value: &Value) -> Result<bool, MareError> {
    let Some(expected) = value
        .get("integrity")
        .and_then(|i| i.get("hash"))
        .and_then(Value::as_str)
    else {
        return Ok(false);
    };
    let actual = compute_card_hash(value)?;
    if actual != expected {
        return Err(MareError::Integrity(format!(
            "hash mismatch: expected {expected}, computed {actual}"
        )));
    }
    Ok(true)
}

/// Generate a fresh Ed25519 keypair as base64url strings `(secret_key, public_key)`.
pub fn generate_keypair() -> Result<(String, String), MareError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|e| MareError::Integrity(format!("failed to read OS randomness: {e}")))?;
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    Ok((
        URL_SAFE_NO_PAD.encode(signing.to_bytes()),
        URL_SAFE_NO_PAD.encode(verifying.to_bytes()),
    ))
}

/// Sign a card using a raw 32-byte Ed25519 secret key (base64url-encoded),
/// stamping both `integrity.hash` and `integrity.signature`.
pub fn sign_card(card: &mut MareCard, secret_key_b64: &str) -> Result<Signature, MareError> {
    let secret_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(secret_key_b64.trim())
        .map_err(|e| MareError::Integrity(format!("invalid secret key encoding: {e}")))?
        .try_into()
        .map_err(|_| MareError::Integrity("Ed25519 secret key must be 32 bytes".into()))?;
    let signing = SigningKey::from_bytes(&secret_bytes);
    let key_id = format!(
        "ed25519:{}",
        URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes())
    );

    let hash = stamp_hash(card)?;
    let value = serde_json::to_value(&*card)?;
    let payload = canonical_bytes_for_integrity(&value)?;
    let sig_bytes = signing.sign(&payload).to_bytes();

    let signature = Signature {
        alg: "ed25519".into(),
        key_id,
        sig: URL_SAFE_NO_PAD.encode(sig_bytes),
        signed_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    };
    card.integrity = Some(Integrity {
        canonicalization: "jcs".into(),
        hash: Some(hash),
        signature: Some(signature.clone()),
    });
    Ok(signature)
}

/// Verify `integrity.signature` against the embedded `ed25519:<b64url>` key
/// or an explicit caller-supplied public key (base64url-encoded).
pub fn verify_signature(value: &Value, public_key_b64: Option<&str>) -> Result<bool, MareError> {
    let Some(sig_obj) = value.get("integrity").and_then(|i| i.get("signature")) else {
        return Ok(false);
    };
    let alg = sig_obj
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| MareError::Integrity("missing integrity.signature.alg".into()))?;
    if alg != "ed25519" {
        return Err(MareError::Integrity(format!(
            "unsupported signature alg: {alg}"
        )));
    }
    let key_b64 = match public_key_b64 {
        Some(k) => k.trim(),
        None => sig_obj
            .get("key_id")
            .and_then(Value::as_str)
            .and_then(|id| id.strip_prefix("ed25519:"))
            .ok_or_else(|| {
                MareError::Integrity("provide --key to verify non-inline key_id".into())
            })?,
    };
    let key_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(key_b64)
        .map_err(|e| MareError::Integrity(format!("invalid public key encoding: {e}")))?
        .try_into()
        .map_err(|_| MareError::Integrity("Ed25519 public key must be 32 bytes".into()))?;
    let verifying = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|e| MareError::Integrity(format!("invalid public key: {e}")))?;

    let sig_b64 = sig_obj
        .get("sig")
        .and_then(Value::as_str)
        .ok_or_else(|| MareError::Integrity("missing integrity.signature.sig".into()))?;
    let sig_bytes: [u8; 64] = URL_SAFE_NO_PAD
        .decode(sig_b64.trim())
        .map_err(|e| MareError::Integrity(format!("invalid signature encoding: {e}")))?
        .try_into()
        .map_err(|_| MareError::Integrity("Ed25519 signature must be 64 bytes".into()))?;
    let sig = Ed25519Sig::from_bytes(&sig_bytes);
    let payload = canonical_bytes_for_integrity(value)?;
    verifying
        .verify(&payload, &sig)
        .map_err(|e| MareError::Integrity(format!("signature verification failed: {e}")))?;
    Ok(true)
}
