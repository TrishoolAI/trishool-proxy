//! Shared fixtures, as the platform's tests/unit/features/receipts/test_check.py defines them.
#![allow(dead_code, clippy::unwrap_used)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Map, Value};
use trishool_receipts::{Attested, Release, StepResult, report_data};

pub fn key() -> SigningKey {
    let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
    SigningKey::from_bytes(&seed)
}

pub fn public() -> [u8; 32] {
    key().verifying_key().to_bytes()
}

pub fn to_text(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn session() -> String {
    to_text(&public())
}

pub const NONCE: &str = "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7";
/// datetime(2026, 12, 6, 4, 0, tzinfo=UTC)
pub const ADMITTED: &str = "2026-12-06T04:00:00+00:00";
pub const ADMITTED_MS: i64 = 1_796_529_600_000;
pub const RECEIVED_MS: i64 = ADMITTED_MS + 5 * 60 * 1000;

pub fn attestation_id() -> String {
    hex::encode(report_data(NONCE, &session(), None).unwrap())
}

pub fn attested() -> Attested {
    Attested {
        session_key: session(),
        nonce: NONCE.into(),
        model_release_id: None,
        verdict: "pass".into(),
        checked_at: ADMITTED.into(),
        revoked_at: None,
        ..Attested::default()
    }
}

pub fn release() -> Release {
    Release {
        name: "r16".into(),
        model_id: "trishool/glm-5.3".into(),
        state: "live".into(),
        manifest_sha256: Some("cd".repeat(32)),
        box_manifest_sha256: None,
        merkle_root: None,
    }
}

pub fn sign_with(signer: &SigningKey, message: &[u8]) -> String {
    to_text(&signer.sign(message).to_bytes())
}

pub fn statuses(results: &[StepResult]) -> Vec<(String, String)> {
    results
        .iter()
        .map(|r| (r.step.clone(), r.status.clone()))
        .collect()
}

pub fn status<'a>(results: &'a [StepResult], step: &str) -> &'a str {
    &results.iter().find(|r| r.step == step).unwrap().status
}

pub fn detail<'a>(results: &'a [StepResult], step: &str) -> &'a str {
    &results.iter().find(|r| r.step == step).unwrap().detail
}

/// `base | changes` for JSON objects.
pub fn merged(base: &Value, changes: Value) -> Map<String, Value> {
    let mut out = base.as_object().unwrap().clone();
    for (k, v) in changes.as_object().unwrap() {
        out.insert(k.clone(), v.clone());
    }
    out
}
