//! Receipt v1 (`trishool-receipt-v1`) checks, a port of the platform's `features/receipts/check.py`.
//!
//! In plain words, six questions in this order, stopping at the first "no":
//! 1. format — is it really a v1 receipt (every field, nothing extra, right types)?
//! 2. signature — did the proven box's session key sign exactly these contents?
//! 3. attestation — did that key pass its hardware check before the request, unrevoked?
//! 4. release — is the model release one we may serve (for a customer: the one the box proved)?
//! 5. weights — did the box load the published weights?
//! 6. sanity — are the times in order and the counts not negative?
//!
//! A check with nothing to compare against is "skipped" and says why, never "passed".

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::codec::{from_text, iso_to_ms};
use crate::{Attested, Status, StepResult, eq_text, int_of, is_int, pyjson, run_steps};

pub const VERSION: &str = "trishool-receipt-v1";
const STRINGS: [&str; 9] = [
    "receipt_id",
    "request_id",
    "server_id",
    "worker_id",
    "attestation_id",
    "box_release_id",
    "model_release_id",
    "weights_manifest_hash",
    "session_key_id",
];
const NULLABLE: [&str; 3] = ["client_nonce", "patch_id", "toploc_commitment"];
const OTHER_FIELDS: [&str; 6] = ["v", "tokens", "times", "outcome", "finish_reason", "sig"];
const MAX_STRING: usize = 256;
const MAX_NONCE_BYTES: usize = 64;
const SERVED: [&str; 3] = ["approved", "live", "retiring"];
const REPORT_DATA_DOMAIN: &[u8] = b"trishool-report-data-v1";
const NO_RELEASE: &str = "none";

pub const STEPS: [(&str, &str); 6] = [
    ("format", "Format"),
    ("signature", "Signature"),
    ("attestation", "Session key bound to an attested box"),
    ("release", "Release allowed"),
    ("weights", "Weights hash"),
    ("sanity", "Times and counts"),
];

/// A model release to compare with (the platform's `Release`). For a customer it is built from the
/// card the box proved itself with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub name: String,
    pub model_id: String,
    pub state: String,
    pub manifest_sha256: Option<String>,
    /// SHA-256 of the manifest the hub signed into the box's load (published manifest plus that
    /// box type's engine settings). None when unknown.
    pub box_manifest_sha256: Option<String>,
    /// A Hugging Face release's published Merkle root; None for other releases.
    pub merkle_root: Option<String>,
}

type Outcome = (Status, String);

/// `"ed25519:" + first 32 hex characters of SHA-256(public key)`.
pub fn key_id(public_key: &[u8]) -> String {
    let digest = hex::encode(Sha256::digest(public_key));
    format!("ed25519:{}", &digest[..32])
}

fn field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

/// The 32-byte binding of a challenge to a session key and release (admission's `report_data`).
/// None when the session key is not readable base64.
pub fn report_data(nonce: &str, session_key: &str, release_id: Option<&str>) -> Option<[u8; 32]> {
    let key = from_text(session_key)?;
    let mut input = Vec::new();
    field(&mut input, REPORT_DATA_DOMAIN);
    field(&mut input, nonce.as_bytes());
    field(&mut input, &key);
    field(&mut input, release_id.unwrap_or(NO_RELEASE).as_bytes());
    Some(Sha256::digest(&input).into())
}

/// What the box signed: `"trishool-receipt-v1\n"` + canonical JSON of every field but `sig`.
pub fn signed_bytes(receipt: &Map<String, Value>) -> Vec<u8> {
    let unsigned: Map<String, Value> = receipt
        .iter()
        .filter(|(k, _)| k.as_str() != "sig")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut out = format!("{VERSION}\n").into_bytes();
    out.extend_from_slice(pyjson::dumps(&Value::Object(unsigned)).as_bytes());
    out
}

fn has_exact_keys(map: &Map<String, Value>, names: &[&str]) -> bool {
    map.len() == names.len() && names.iter().all(|n| map.contains_key(*n))
}

fn str_of<'a>(r: &'a Map<String, Value>, name: &str) -> &'a str {
    r.get(name).and_then(Value::as_str).unwrap_or("")
}

/// Exactly the spec's fields and types; a completed receipt has a finish reason and a first token.
pub fn is_well_formed(receipt: &Value) -> bool {
    let Some(r) = receipt.as_object() else {
        return false;
    };
    let fields: Vec<&str> = STRINGS
        .iter()
        .chain(&NULLABLE)
        .chain(&OTHER_FIELDS)
        .copied()
        .collect();
    if !has_exact_keys(r, &fields) || r["v"] != VERSION {
        return false;
    }
    if !r["sig"].is_string() {
        return false;
    }
    if !STRINGS.iter().all(|k| {
        r[*k]
            .as_str()
            .is_some_and(|s| s.chars().count() <= MAX_STRING)
    }) {
        return false;
    }
    if !NULLABLE
        .iter()
        .all(|k| r[*k].is_null() || r[*k].is_string())
    {
        return false;
    }
    if r["client_nonce"]
        .as_str()
        .is_some_and(|n| n.len() > MAX_NONCE_BYTES)
    {
        return false;
    }
    let (Some(tokens), Some(times)) = (r["tokens"].as_object(), r["times"].as_object()) else {
        return false;
    };
    if !has_exact_keys(tokens, &["input", "cached_input", "output"]) || !tokens.values().all(is_int)
    {
        return false;
    }
    if !has_exact_keys(times, &["received_at", "first_token_at", "finished_at"]) {
        return false;
    }
    if !(is_int(&times["received_at"]) && is_int(&times["finished_at"])) {
        return false;
    }
    let first = &times["first_token_at"];
    if !first.is_null() && !is_int(first) {
        return false;
    }
    if !(r["outcome"] == "completed" || r["outcome"] == "interrupted")
        || !finish_ok(&r["finish_reason"])
    {
        return false;
    }
    if r["outcome"] == "completed" {
        return !r["finish_reason"].is_null() && !first.is_null();
    }
    true
}

pub(crate) fn finish_ok(v: &Value) -> bool {
    v.is_null() || v == "stop" || v == "length" || v == "tool_calls"
}

/// Verifies `sig` (URL-safe base64) over `message` with the attested session key; the receipt must
/// name that key. Shared with v2.
pub(crate) fn signature_step(
    named_key_id: &str,
    sig_text: &str,
    message: &[u8],
    attested: Option<&Attested>,
    no_attestation: &str,
) -> Outcome {
    let Some(attested) = attested else {
        return (Status::Failed, no_attestation.into());
    };
    let changed = (
        Status::Failed,
        "The receipt's contents do not match its signature: it was changed after the box signed it."
            .to_string(),
    );
    let Some(key) = from_text(&attested.session_key).filter(|k| k.len() == 32) else {
        return changed;
    };
    if !eq_text(&key_id(&key), named_key_id) {
        return (
            Status::Failed,
            "The receipt names a different signing key from the attested box's.".into(),
        );
    }
    let verified = (|| {
        let key: [u8; 32] = key.as_slice().try_into().ok()?;
        let key = VerifyingKey::from_bytes(&key).ok()?;
        let sig = Signature::from_slice(&from_text(sig_text)?).ok()?;
        key.verify(message, &sig).ok()
    })();
    if verified.is_none() {
        return changed;
    }
    (
        Status::Passed,
        format!("Signed by the box's session key {named_key_id}; the signature checks out."),
    )
}

/// The kept proof vouches for this receipt: it passed, before the request, was not revoked before
/// the answer finished, and its binding recomputes to the receipt's attestation ID. Shared with v2.
pub(crate) fn attestation_step(
    attestation_id: &str,
    times: &Map<String, Value>,
    attested: &Attested,
) -> Outcome {
    if attested.verdict != "pass" {
        return (
            Status::Failed,
            "The hardware check this receipt names was refused.".into(),
        );
    }
    let received = int_of(&times["received_at"]).unwrap_or(0);
    let finished = int_of(&times["finished_at"]).unwrap_or(0);
    let Some(checked) = iso_to_ms(&attested.checked_at) else {
        return (
            Status::Failed,
            "The kept proof's check time can't be read.".into(),
        );
    };
    if i128::from(checked) > received {
        return (
            Status::Failed,
            "The request arrived before the box passed its hardware check.".into(),
        );
    }
    if let Some(revoked) = &attested.revoked_at {
        let Some(revoked) = iso_to_ms(revoked) else {
            return (
                Status::Failed,
                "The kept proof's revoke time can't be read.".into(),
            );
        };
        if i128::from(revoked) < finished {
            return (
                Status::Failed,
                "The box's proof was revoked before this answer finished.".into(),
            );
        }
    }
    let Some(expected) = report_data(
        &attested.nonce,
        &attested.session_key,
        attested.model_release_id.as_deref(),
    ) else {
        return (
            Status::Failed,
            "The kept proof's binding can't be recomputed.".into(),
        );
    };
    if !eq_text(&hex::encode(expected), &attestation_id.to_lowercase()) {
        return (
            Status::Failed,
            "The kept proof is not bound to this session key and challenge.".into(),
        );
    }
    let short: String = attestation_id.chars().take(16).collect();
    (
        Status::Passed,
        format!(
            "Attestation {short}… passed before this request and was not revoked; its report_data \
             recomputes from its challenge and this key."
        ),
    )
}

/// Shared with v2.
pub(crate) fn release_step(
    model_release_id: &str,
    box_release_id: &str,
    release: Option<&Release>,
) -> Outcome {
    let Some(release) = release else {
        return (
            Status::Failed,
            format!("Model release {model_release_id} is not one we published."),
        );
    };
    if !SERVED.contains(&release.state.as_str()) {
        return (
            Status::Failed,
            format!(
                "{} {} is {}: not allowed to serve.",
                release.model_id, release.name, release.state
            ),
        );
    }
    (
        Status::Passed,
        format!(
            "{} {} is {}. Box release {box_release_id} is not checked yet: there is no box-release list.",
            release.model_id, release.name, release.state
        ),
    )
}

fn weights_step(r: &Map<String, Value>, release: &Release) -> Outcome {
    let Some(manifest) = release.manifest_sha256.as_deref().filter(|m| !m.is_empty()) else {
        return (
            Status::Skipped,
            "This release has no published weights manifest (a dev test release), so there is nothing \
             to compare."
                .into(),
        );
    };
    let claimed = str_of(r, "weights_manifest_hash").to_lowercase();
    let matches = [Some(manifest), release.box_manifest_sha256.as_deref()]
        .into_iter()
        .flatten()
        .filter(|h| !h.is_empty())
        .any(|h| eq_text(&h.to_lowercase(), &claimed));
    if !matches {
        return (
            Status::Failed,
            "The box loaded weights whose manifest differs from the one we published.".into(),
        );
    }
    let short: String = manifest.chars().take(12).collect();
    (
        Status::Passed,
        format!("The box loaded the weights we published (manifest {short}…)."),
    )
}

fn sanity_step(r: &Map<String, Value>) -> Outcome {
    let tokens = r["tokens"].as_object();
    if tokens.is_some_and(|t| t.values().any(|v| int_of(v).is_some_and(|n| n < 0))) {
        return (Status::Failed, "A token count is negative.".into());
    }
    times_in_order(&r["times"]).unwrap_or_else(|| {
        (
            Status::Passed,
            "Received ≤ first token ≤ finished; no negative counts.".into(),
        )
    })
}

/// Some(failure) when received ≤ first token ≤ finished does not hold. Shared with v2.
pub(crate) fn times_in_order(times: &Value) -> Option<Outcome> {
    let received = int_of(&times["received_at"])?;
    let finished = int_of(&times["finished_at"])?;
    let first = int_of(&times["first_token_at"]);
    if received > finished || first.is_some_and(|f| !(received <= f && f <= finished)) {
        return Some((Status::Failed, "The times are out of order.".into()));
    }
    None
}

/// Every v1 check's result, in order; after the first failure the rest are "not_run".
pub fn check(
    receipt: &Value,
    attested: Option<&Attested>,
    release: Option<&Release>,
) -> Vec<StepResult> {
    let mut outcomes: Vec<Outcome> = Vec::new();
    match receipt.as_object().filter(|_| is_well_formed(receipt)) {
        None => outcomes.push((
            Status::Failed,
            "This is not a trishool-receipt-v1: a field is missing, extra or of the wrong type."
                .into(),
        )),
        Some(r) => {
            outcomes.push((
                Status::Passed,
                "Every field of a trishool-receipt-v1 is there, with the right types.".into(),
            ));
            outcomes.push(signature_step(
                str_of(r, "session_key_id"),
                str_of(r, "sig"),
                &signed_bytes(r),
                attested,
                "No kept hardware check has this attestation ID, so no key can vouch for it.",
            ));
            let times = r["times"].as_object().cloned().unwrap_or_default();
            if let Some(attested) = attested {
                outcomes.push(attestation_step(
                    str_of(r, "attestation_id"),
                    &times,
                    attested,
                ));
            }
            outcomes.push(release_step(
                str_of(r, "model_release_id"),
                str_of(r, "box_release_id"),
                release,
            ));
            if let Some(release) = release {
                outcomes.push(weights_step(r, release));
            }
            outcomes.push(sanity_step(r));
        }
    }
    run_steps(&STEPS, outcomes)
}

/// The release a customer compares with: the card the box proved itself with (`subject`), when it
/// names the receipt's model release.
fn release_from_card(receipt: &Value, subject: &Value) -> Option<Release> {
    let named = subject.get("model_release_id");
    if !receipt.is_object() || named != receipt.get("model_release_id") {
        return None;
    }
    // Python keeps the card's value as is; a value that is not text would crash its check, so here
    // it is kept as text that can never match (the weights check fails).
    let manifest = match subject.get("manifest_hash") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(v) if !crate::truthy(v) => None,
        Some(_) => Some("(the proven card's weights hash is not text)".into()),
    };
    Some(Release {
        name: named.map_or_else(|| "None".into(), crate::py_str),
        model_id: "The box's proven card names".into(),
        state: "live".into(),
        manifest_sha256: manifest,
        box_manifest_sha256: None,
        merkle_root: None,
    })
}

/// The customer's v1 check: release and weights against the proven card, and the receipt must come
/// from the box the customer proved (else attestation fails).
pub fn check_for_customer(
    receipt: &Value,
    attested: Option<&Attested>,
    subject: &Value,
    proven_server: &str,
) -> Vec<StepResult> {
    let release = release_from_card(receipt, subject);
    let results = check(receipt, attested, release.as_ref());
    let wrong_box = receipt.is_object()
        && receipt.get("server_id").and_then(Value::as_str) != Some(proven_server);
    if !wrong_box
        || results
            .get(2)
            .is_none_or(|r| r.status != Status::Passed.as_str())
    {
        return results;
    }
    crate::fail_at(
        results,
        2,
        "This receipt is from another box than the one you proved.",
    )
}
