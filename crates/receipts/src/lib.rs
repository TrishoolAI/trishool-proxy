//! Receipt checks on the customer's machine (port of the platform's
//! `features/receipts/check.py` and `check_v2.py`).
//!
//! STUB: the public API below is fixed; the body is being ported.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One step of a receipt check, as the platform's `Result` (`vars(result)` in Python).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepResult {
    pub step: String,
    /// "passed" | "failed" | "skipped"
    pub status: String,
    pub detail: String,
}

/// The box's kept proof, read from the public `GET /v1/attestations/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Attested {
    pub session_key: String,
    pub nonce: String,
    pub model_release_id: Option<String>,
    pub verdict: Value,
    /// RFC 3339 text as the platform sends it.
    pub checked_at: String,
    pub revoked_at: Option<String>,
}

/// What this proxy sealed and opened, for v2's request/response checks. Never logged.
#[derive(Debug, Clone, Default)]
pub struct Sent {
    pub request_blob_b64: String,
    pub plaintext: Vec<u8>,
    pub response_key: Vec<u8>,
    pub answer: Value,
}

pub fn is_v2(receipt: &Value) -> bool {
    receipt.get("v").and_then(Value::as_str).is_some_and(|v| v.contains("v2"))
}

/// The customer-side check: v1 or v2 by the receipt's own version.
pub fn check_for_customer(
    _receipt: &Value,
    _attested: Option<&Attested>,
    _subject: &Value,
    _server_id: &str,
    _sent: Option<&Sent>,
) -> Vec<StepResult> {
    vec![StepResult {
        step: "format".into(),
        status: "failed".into(),
        detail: "receipt checks not built yet".into(),
    }]
}

/// Verified = no step failed (passed or skipped all).
pub fn is_verified(results: &[StepResult]) -> bool {
    !results.is_empty() && results.iter().all(|r| r.status != "failed")
}
