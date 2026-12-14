//! Receipt checks on the customer's machine: a port of the platform's
//! `features/receipts/check.py` (receipt v1) and `check_v2.py` (receipt v2).
//!
//! In plain words: every answer from a box comes with a receipt the box signed. This crate redoes,
//! on the customer's own machine, every check the platform would do, trusting Trishool for nothing
//! it can recompute: the signature is checked with the key the box proved in its hardware check,
//! the proof's binding to that key is recomputed, and the model and weights are compared with the
//! card the customer proved the box with, not with Trishool's release list.
//!
//! The checks run in a fixed order and the first failure stops the rest ("not_run"). A check that
//! has nothing to compare against is "skipped" and says why — never "passed". The step names,
//! order and outcomes are exactly the platform's; the English in `detail` is the platform's too.
//!
//! Phala ACI receipts (`aci/1`) are not checked here: the platform has no customer-side ACI check
//! (they are checked by Phala's own `@phala/aci-verifier`).

mod codec;
pub mod pyjson;
pub mod v1;
pub mod v2;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use v1::{Release, key_id, report_data};
pub use v2::{answer_sha256, proof_commitment};

/// One step of a receipt check, as the platform's `Result` (`vars(result)` in Python).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepResult {
    /// Stable code: format, signature, attestation, quote, compose, gpu, release, weights, hashes,
    /// e2ee, cache, caller, toploc, sanity.
    pub step: String,
    /// The step's plain-words name, e.g. "Key in an attested session".
    pub title: String,
    /// "passed" | "failed" | "skipped" | "not_run" (an earlier step failed).
    pub status: String,
    pub detail: String,
}

/// A step's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Passed,
    Failed,
    Skipped,
    NotRun,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Passed => "passed",
            Status::Failed => "failed",
            Status::Skipped => "skipped",
            Status::NotRun => "not_run",
        }
    }
}

/// The box's kept proof (the platform's `Attested`), read from the public
/// `GET /v1/attestations/{id}`; see [`Attested::from_public`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Attested {
    /// The session key, URL-safe base64 of the 32 raw Ed25519 bytes.
    pub session_key: String,
    pub nonce: String,
    pub model_release_id: Option<String>,
    /// "pass" or "fail".
    pub verdict: String,
    /// ISO 8601 / RFC 3339 text as the platform sends it.
    pub checked_at: String,
    pub revoked_at: Option<String>,
    // What the checkers vouched for (v2's quote, compose and GPU steps). None = unknown, and the
    // step is skipped. Read from the public record's `tee`, `app` and `gpu` blocks (N12).
    #[serde(default)]
    pub tcb_status: Option<String>,
    #[serde(default)]
    pub debug_td: Option<bool>,
    #[serde(default)]
    pub compose_hash: Option<String>,
    #[serde(default)]
    pub nras_passed: Option<bool>,
    #[serde(default)]
    pub gpu_model: Option<String>,
    #[serde(default)]
    pub gpu_count: Option<i64>,
    #[serde(default)]
    pub verifier: Option<String>,
    /// "boot_record" or "nras".
    #[serde(default)]
    pub gpu_proof: Option<String>,
    /// The `trishool.model-weights` RTMR3 event payloads (hex), in order.
    #[serde(default)]
    pub weights_events: Vec<String>,
    #[serde(default)]
    pub attestation_id: Option<String>,
}

impl Attested {
    /// Reads the public `GET /v1/attestations/{id}` body: session_key, nonce, model_release_id,
    /// verdict, checked_at, revoked_at, plus what the checkers vouched for (N12): `verifier`,
    /// `tee.tcb_status`, `tee.debug`, `app.compose_hash` and `gpu.{nras_passed, model, count,
    /// proof}`, so the quote, compose and GPU steps are really checked instead of skipped. A fact
    /// that is absent or null stays unknown (that step is skipped and says why). Err names the
    /// missing or wrong field; a fact of the wrong type is an error, never a pass.
    pub fn from_public(body: &Value) -> Result<Attested, String> {
        let text = |name: &str| -> Result<String, String> {
            body.get(name)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| format!("{name} is missing or not text"))
        };
        let maybe = |name: &str| -> Result<Option<String>, String> {
            match body.get(name) {
                Some(Value::Null) => Ok(None),
                Some(Value::String(s)) if s.is_empty() => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.clone())),
                _ => Err(format!("{name} is missing or not text")),
            }
        };
        // A nested fact: absent or null = unknown; otherwise it must have the right type.
        let nested = |block: &str, name: &str| -> Result<Option<&Value>, String> {
            match body.get(block) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::Object(map)) => Ok(map.get(name).filter(|v| !v.is_null())),
                Some(_) => Err(format!("{block} is not an object")),
            }
        };
        let nested_text = |block: &str, name: &str| -> Result<Option<String>, String> {
            match nested(block, name)? {
                None => Ok(None),
                Some(Value::String(s)) if s.is_empty() => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.clone())),
                Some(_) => Err(format!("{block}.{name} is not text")),
            }
        };
        let nested_bool = |block: &str, name: &str| -> Result<Option<bool>, String> {
            match nested(block, name)? {
                None => Ok(None),
                Some(Value::Bool(b)) => Ok(Some(*b)),
                Some(_) => Err(format!("{block}.{name} is not true or false")),
            }
        };
        let gpu_count = match nested("gpu", "count")? {
            None => None,
            Some(v) => Some(
                v.as_i64()
                    .filter(|n| *n >= 0)
                    .ok_or_else(|| "gpu.count is not a whole number".to_string())?,
            ),
        };
        let verifier = match body.get("verifier") {
            None => None,
            Some(_) => maybe("verifier")?,
        };
        Ok(Attested {
            session_key: text("session_key")?,
            nonce: text("nonce")?,
            model_release_id: maybe("model_release_id")?,
            verdict: text("verdict")?,
            checked_at: text("checked_at")?,
            revoked_at: maybe("revoked_at")?,
            tcb_status: nested_text("tee", "tcb_status")?,
            debug_td: nested_bool("tee", "debug")?,
            compose_hash: nested_text("app", "compose_hash")?,
            nras_passed: nested_bool("gpu", "nras_passed")?,
            gpu_model: nested_text("gpu", "model")?,
            gpu_count,
            verifier,
            gpu_proof: nested_text("gpu", "proof")?,
            attestation_id: match body.get("attestation_id") {
                None => None,
                Some(_) => maybe("attestation_id")?,
            },
            ..Attested::default()
        })
    }
}

/// What this proxy sealed and opened, for v2's request and answer checks. Never logged. A field
/// left None is not compared (the platform's "not given").
#[derive(Debug, Clone, Default)]
pub struct Sent {
    /// The sealed blob as sent, standard base64 (compared with `e2ee.request_blob_sha256`).
    pub request_blob_b64: Option<String>,
    /// The exact JSON bytes that were sealed (compared with `req_sha256`).
    pub plaintext: Option<Vec<u8>>,
    /// The raw one-time response public key (compared with `e2ee.response_key_sha256`).
    pub response_key: Option<Vec<u8>>,
    /// The opened answer JSON, `{"choices":[{"message":{...}}], "proof"?: ...}` (compared with
    /// `resp_sha256`, and its `proof` with `toploc_commitment`).
    pub answer: Option<Value>,
}

/// True for a receipt v2 (`"v": 2`, a whole number).
pub fn is_v2(receipt: &Value) -> bool {
    v2::is_v2(receipt)
}

/// The customer-side check: v1 or v2 by the receipt's own version. `subject` is the proven card's
/// subject (`model_release_id`, `manifest_hash`); `server_id` is the box the customer proved.
/// `sent` is used for v2 only.
pub fn check_for_customer(
    receipt: &Value,
    attested: Option<&Attested>,
    subject: &Value,
    server_id: &str,
    sent: Option<&Sent>,
) -> Vec<StepResult> {
    check_for_customer_with_compose(receipt, attested, subject, server_id, sent, &[])
}

/// [`check_for_customer`] with the customer's own allowed compose hashes (the proxy's approved
/// release), so v2's compose step compares against them instead of being skipped (N12).
/// Hex is compared without case or `0x`. v1 receipts have no compose step and ignore it.
pub fn check_for_customer_with_compose(
    receipt: &Value,
    attested: Option<&Attested>,
    subject: &Value,
    server_id: &str,
    sent: Option<&Sent>,
    allowed_compose: &[String],
) -> Vec<StepResult> {
    if is_v2(receipt) {
        let empty = Sent::default();
        let allowed: Vec<String> = allowed_compose
            .iter()
            .map(|h| {
                let h = h.trim().to_lowercase();
                h.strip_prefix("0x").map(str::to_owned).unwrap_or(h)
            })
            .filter(|h| !h.is_empty())
            .collect();
        v2::check_for_customer_with_compose(
            receipt,
            attested,
            subject,
            server_id,
            sent.unwrap_or(&empty),
            &allowed,
        )
    } else {
        v1::check_for_customer(receipt, attested, subject, server_id)
    }
}

/// Verified = there are results and every one passed or was skipped.
pub fn is_verified(results: &[StepResult]) -> bool {
    !results.is_empty()
        && results
            .iter()
            .all(|r| r.status == Status::Passed.as_str() || r.status == Status::Skipped.as_str())
}

// ---- shared helpers -------------------------------------------------------------------------

const NOT_RUN: &str = "Not checked: an earlier check failed.";

/// Lays the outcomes over the steps in order; after the first failure the rest are "not_run".
pub(crate) fn run_steps(
    steps: &[(&str, &str)],
    outcomes: Vec<(Status, String)>,
) -> Vec<StepResult> {
    let mut queue = outcomes.into_iter();
    let mut stopped = false;
    steps
        .iter()
        .map(|(step, title)| {
            let (status, detail) = if stopped {
                (Status::NotRun, NOT_RUN.to_string())
            } else {
                queue
                    .next()
                    .unwrap_or((Status::NotRun, NOT_RUN.to_string()))
            };
            stopped |= status == Status::Failed;
            StepResult {
                step: (*step).into(),
                title: (*title).into(),
                status: status.as_str().into(),
                detail,
            }
        })
        .collect()
}

/// Marks step `index` failed with `why` and every later step "not_run".
pub(crate) fn fail_at(results: Vec<StepResult>, index: usize, why: &str) -> Vec<StepResult> {
    results
        .into_iter()
        .enumerate()
        .map(|(i, r)| match i {
            i if i < index => r,
            i if i == index => StepResult {
                status: Status::Failed.as_str().into(),
                detail: why.into(),
                ..r
            },
            _ => StepResult {
                status: Status::NotRun.as_str().into(),
                detail: NOT_RUN.into(),
                ..r
            },
        })
        .collect()
}

/// Python's `hmac.compare_digest(a, b)` on text. Python raises on non-ASCII text; here that is
/// simply "not equal", so the step fails (fails closed).
pub(crate) fn eq_text(a: &str, b: &str) -> bool {
    if !a.is_ascii() || !b.is_ascii() || a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Python's `isinstance(v, int) and not isinstance(v, bool)` for a JSON value.
pub(crate) fn is_int(v: &Value) -> bool {
    v.as_i64().is_some() || v.as_u64().is_some()
}

pub(crate) fn int_of(v: &Value) -> Option<i128> {
    v.as_i64()
        .map(i128::from)
        .or_else(|| v.as_u64().map(i128::from))
}

/// Python truthiness of a JSON value.
pub(crate) fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// Python's `str(v)` for the simple values a release name can be.
pub(crate) fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        other => other.to_string(),
    }
}
