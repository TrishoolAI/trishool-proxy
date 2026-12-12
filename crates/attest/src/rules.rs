//! Our own rules over the checkers' answers (port of the platform's admission `service.py`):
//! what dstack-verifier must have said about the CPU for the release we admit, and what a GPU
//! claim must say to pass. Also the boot-record path: a box built after 7 Dec 2026 proves its
//! GPUs with dstack's boot record, whose SHA-256 must be the RTMR3 `gpu-attestation` event in
//! the attestation dstack-verifier just verified. Every refusal code matches the Python.

use base64::Engine;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{ApprovedRelease, Refused};

pub(crate) const BOOT_GPU_FORMAT: &str = "nvidia-nvattest-boottime-json-v1";
const GPU_ATTESTATION_EVENT: &str = "gpu-attestation";
/// Each GPU's claim in the boot record: NVIDIA's local verifier checked these at boot.
const BOOT_CLAIM_CHECKS: [&str; 3] = [
    "x-nvidia-gpu-attestation-report-signature-verified",
    "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
    "x-nvidia-gpu-arch-check",
];

/// What dstack's GPU policy guarantees, read back from the measured event.
enum Want {
    Text(&'static str),
    Flag(bool),
}

const BOOT_EVENT_RULES: [(&str, Want); 5] = [
    ("provider", Want::Text("nvidia")),
    ("cc_mode", Want::Text("on")),
    ("devtools", Want::Flag(false)),
    ("dbgstat", Want::Text("disabled")),
    ("secboot", Want::Flag(true)),
];

pub(crate) fn refused(code: &str) -> Refused {
    Refused::new(code)
}

/// Hex without case or a leading `0x`; anything not text is "".
pub(crate) fn plain_hex(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => strip_0x(&text.to_lowercase()).to_string(),
        _ => String::new(),
    }
}

pub(crate) fn strip_0x(text: &str) -> &str {
    text.strip_prefix("0x").unwrap_or(text)
}

/// Constant-time equality of two byte strings (length may leak, as in Python's compare_digest).
pub(crate) fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Python's `_same_hex`: the expected value must be non-empty, then compared as plain hex.
pub(crate) fn same_hex(value: Option<&Value>, expected: &str) -> bool {
    let expected = strip_0x(&expected.to_lowercase()).to_string();
    !expected.is_empty()
        && value.is_some_and(|v| v.is_string())
        && same_bytes(plain_hex(value).as_bytes(), expected.as_bytes())
}

/// Python's `bytes.fromhex`: pairs of hex digits, ASCII whitespace allowed between pairs.
pub(crate) fn py_fromhex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() || bytes[i] == 0x0b {
            i += 1;
            continue;
        }
        let high = hex_digit(bytes[i])?;
        let low = hex_digit(*bytes.get(i + 1)?)?;
        out.push(high << 4 | low);
        i += 2;
    }
    Some(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    (byte as char)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

fn object(value: Option<&Value>) -> Result<&Map<String, Value>, Refused> {
    value
        .and_then(Value::as_object)
        .ok_or_else(|| refused("bad_evidence"))
}

fn is_true(value: Option<&Value>) -> bool {
    matches!(value, Some(Value::Bool(true)))
}

/// The CPU rules: dstack-verifier proved the quote, event log and OS image; on a platform we
/// admit; for this binding; our OS image, compose, app id and dstack-kms; a TCB we accept.
pub(crate) fn check_cpu(
    answer: &Value,
    report: &[u8; 32],
    release: &ApprovedRelease,
) -> Result<(), Refused> {
    let details = object(answer.get("details"))?;
    let proven = is_true(answer.get("is_valid"))
        && [
            "quote_verified",
            "event_log_verified",
            "os_image_hash_verified",
        ]
        .iter()
        .all(|name| is_true(details.get(*name)));
    if !proven {
        return Err(refused("cpu_proof_invalid"));
    }
    let variant = details.get("tee_variant").and_then(Value::as_str);
    // No vendor is preferred: any TDX host dstack-verifier proved passes unless the release
    // names its own list.
    let admitted = if release.tee_variants.is_empty() {
        variant.is_some_and(is_tdx_variant)
    } else {
        variant.is_some_and(|v| release.tee_variants.iter().any(|t| t == v))
    };
    if !admitted {
        return Err(refused("wrong_tee"));
    }
    let mut expected_report = report.to_vec();
    expected_report.extend([0u8; 32]);
    if !same_hex(details.get("report_data"), &hex::encode(expected_report)) {
        return Err(refused("report_data_mismatch"));
    }
    let app_info = object(details.get("app_info"))?;
    if !same_hex(app_info.get("os_image_hash"), &release.os_image_hash) {
        return Err(refused("wrong_os_image"));
    }
    let compose = plain_hex(app_info.get("compose_hash"));
    let allowed = !compose.is_empty()
        && release
            .compose_hashes
            .iter()
            .any(|h| same_bytes(strip_0x(&h.to_lowercase()).as_bytes(), compose.as_bytes()));
    if !allowed {
        return Err(refused("wrong_compose"));
    }
    if !same_hex(app_info.get("app_id"), &release.app_id) {
        return Err(refused("wrong_app_id"));
    }
    let key_provider = details.get("key_provider").and_then(Value::as_object);
    let Some(key_provider) =
        key_provider.filter(|kp| kp.get("name").and_then(Value::as_str) == Some("kms"))
    else {
        return Err(refused("wrong_key_provider"));
    };
    if !same_hex(key_provider.get("id"), &release.key_provider_id) {
        return Err(refused("wrong_key_provider"));
    }
    if !release.tcb_statuses.is_empty() {
        let status = details.get("tcb_status").and_then(Value::as_str);
        if !status.is_some_and(|s| release.tcb_statuses.iter().any(|t| t == s)) {
            return Err(refused("tcb_out_of_date"));
        }
    }
    let tcb_status = details.get("tcb_status").and_then(|s| s.as_str());
    tracing::info!(tcb_status = ?tcb_status, "attest.cpu_passed");
    Ok(())
}

/// A dstack-verifier variant for Intel TDX on any host: `dstack-tdx`, `dstack-gcp-tdx`, and
/// whatever `dstack-<host>-tdx` comes next.
fn is_tdx_variant(variant: &str) -> bool {
    variant.split('-').next_back() == Some("tdx") && variant.contains('-')
}

/// Whether dstack's measured boot recorded GPUs: a `gpu-attestation` RTMR3 event in the
/// attestation dstack-verifier just verified. A box that sends no GPU proof passes as having no
/// GPU only when this is false.
pub(crate) fn gpus_measured(attestation_hex: &str) -> Result<bool, Refused> {
    let attestation = attestation(attestation_hex)?;
    let events = map_get(&attestation, "stack")
        .and_then(|stack| map_get(stack, "data"))
        .and_then(|data| map_get(data, "runtime_events"));
    let Some(rmpv::Value::Array(events)) = events else {
        return Err(refused("quote_not_attested"));
    };
    Ok(events.iter().any(|event| {
        map_get(event, "event").and_then(rmpv::Value::as_str) == Some(GPU_ATTESTATION_EVENT)
    }))
}

/// A GPU claim passes when NVIDIA measured success and the nonce matched.
pub(crate) fn gpu_passed(claim: &Value) -> bool {
    claim.get("measres").and_then(Value::as_str) == Some("success")
        && is_true(claim.get("x-nvidia-gpu-attestation-report-nonce-match"))
}

fn boot_claim_passed(claim: &Value) -> bool {
    gpu_passed(claim)
        && BOOT_CLAIM_CHECKS
            .iter()
            .all(|name| is_true(claim.get(*name)))
}

/// Python equality of a JSON value with a bool (False == 0 == 0.0, True == 1 == 1.0).
fn py_eq_flag(value: Option<&Value>, want: bool) -> bool {
    py_eq_number(value, i64::from(want))
}

/// Python equality of a JSON value with an int (bools and whole floats count).
fn py_eq_number(value: Option<&Value>, want: i64) -> bool {
    match value {
        Some(Value::Bool(b)) => i64::from(*b) == want,
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i == want
            } else if let Some(u) = n.as_u64() {
                i64::try_from(u).is_ok_and(|u| u == want)
            } else {
                n.as_f64().is_some_and(|f| f == want as f64)
            }
        }
        _ => false,
    }
}

/// The GPUs' claims from dstack's boot record, refused unless the record is the one the
/// measured boot wrote: its SHA-256 is the RTMR3 `gpu-attestation` event in this attestation
/// (which dstack-verifier replayed), the event says CC on with no debug or DevTools, and every
/// GPU passed. `attestation_hex` must be the attestation dstack-verifier verified.
pub(crate) fn boot_gpu_claims(
    bundles: Option<&Value>,
    attestation_hex: &str,
) -> Result<Vec<Value>, Refused> {
    let bundles = match bundles {
        Some(Value::Array(list)) if list.len() == 1 => list,
        _ => return Err(refused("gpu_proof_missing")),
    };
    let bundle = object(bundles.first())?;
    let vendor = bundle.get("vendor").and_then(Value::as_str);
    let format = bundle.get("format").and_then(Value::as_str);
    if vendor != Some("nvidia") || format != Some(BOOT_GPU_FORMAT) {
        return Err(refused("gpu_proof_missing"));
    }
    let record = evidence_bytes(bundle.get("evidence"))?;
    let event = boot_event(attestation_hex)?;
    if !same_hex(
        event.get("evidence_sha256"),
        &hex::encode(Sha256::digest(&record)),
    ) {
        return Err(refused("gpu_record_not_measured"));
    }
    let rules_hold = BOOT_EVENT_RULES.iter().all(|(name, want)| match want {
        Want::Text(text) => event.get(*name).and_then(Value::as_str) == Some(*text),
        Want::Flag(flag) => py_eq_flag(event.get(*name), *flag),
    });
    if !rules_hold {
        return Err(refused("gpu_proof_invalid"));
    }
    let parsed: Value = serde_json::from_slice(&record).map_err(|_| refused("bad_evidence"))?;
    let claims = match object(Some(&parsed))?.get("claims") {
        Some(Value::Array(claims)) if !claims.is_empty() => claims,
        _ => return Err(refused("gpu_count_mismatch")),
    };
    let devices_match =
        i64::try_from(claims.len()).is_ok_and(|n| py_eq_number(event.get("devices"), n));
    if !devices_match {
        return Err(refused("gpu_count_mismatch"));
    }
    let mut nonces: Vec<Option<&Value>> = Vec::with_capacity(claims.len());
    for claim in claims {
        nonces.push(object(Some(claim))?.get("eat_nonce"));
    }
    let one_nonce = nonces.windows(2).all(|pair| pair[0] == pair[1]);
    if !one_nonce || !claims.iter().all(boot_claim_passed) {
        return Err(refused("gpu_proof_invalid"));
    }
    Ok(claims.clone())
}

/// dstack writes bytes as hex in JSON; base64 is accepted too, as the box's own reader does.
fn evidence_bytes(value: Option<&Value>) -> Result<Vec<u8>, Refused> {
    let Some(text) = value.and_then(Value::as_str).filter(|t| !t.is_empty()) else {
        return Err(refused("bad_evidence"));
    };
    if let Some(bytes) = py_fromhex(text) {
        return Ok(bytes);
    }
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| refused("bad_evidence"))
}

/// The one `gpu-attestation` RTMR3 event in dstack's attestation, as a JSON object.
fn boot_event(attestation_hex: &str) -> Result<Map<String, Value>, Refused> {
    let attestation = attestation(attestation_hex)?;
    let events = map_get(&attestation, "stack")
        .and_then(|stack| map_get(stack, "data"))
        .and_then(|data| map_get(data, "runtime_events"));
    let Some(rmpv::Value::Array(events)) = events else {
        return Err(refused("gpu_record_not_measured"));
    };
    let found: Vec<Option<&rmpv::Value>> = events
        .iter()
        .filter(|event| {
            matches!(event, rmpv::Value::Map(_))
                && map_get(event, "event").and_then(rmpv::Value::as_str)
                    == Some(GPU_ATTESTATION_EVENT)
        })
        .map(|event| map_get(event, "payload"))
        .collect();
    let [payload] = found.as_slice() else {
        return Err(refused("gpu_record_not_measured"));
    };
    let parsed: Result<Value, _> = match payload {
        Some(rmpv::Value::Binary(bytes)) => serde_json::from_slice(bytes),
        Some(rmpv::Value::String(text)) => match text.as_str() {
            Some(text) => serde_json::from_str(text),
            None => return Err(refused("gpu_record_not_measured")),
        },
        Some(rmpv::Value::Array(items)) => {
            let bytes: Option<Vec<u8>> = items.iter().map(byte_value).collect();
            serde_json::from_slice(&bytes.unwrap_or_default())
        }
        _ => return Err(refused("gpu_record_not_measured")),
    };
    match parsed {
        Ok(Value::Object(event)) => Ok(event),
        Ok(_) => Err(refused("bad_evidence")),
        Err(_) => Err(refused("gpu_record_not_measured")),
    }
}

/// A byte value in a MessagePack list (Python counts bools as ints, so they are 0 and 1).
fn byte_value(value: &rmpv::Value) -> Option<u8> {
    match value {
        rmpv::Value::Integer(i) => i.as_u64().and_then(|u| u8::try_from(u).ok()),
        rmpv::Value::Boolean(b) => Some(u8::from(*b)),
        _ => None,
    }
}

/// dstack's VersionedAttestation, decoded from MessagePack. Any trailing bytes, text that is
/// not UTF-8, or a map keyed by a list or map is refused, as Python's msgpack would.
fn attestation(attestation_hex: &str) -> Result<rmpv::Value, Refused> {
    let bad = || refused("quote_not_attested");
    let bytes = py_fromhex(attestation_hex).ok_or_else(bad)?;
    let mut reader = bytes.as_slice();
    let value = rmpv::decode::read_value(&mut reader).map_err(|_| bad())?;
    if !reader.is_empty() || !well_formed(&value) {
        return Err(bad());
    }
    Ok(value)
}

fn well_formed(value: &rmpv::Value) -> bool {
    match value {
        rmpv::Value::String(text) => text.is_str(),
        rmpv::Value::Array(items) => items.iter().all(well_formed),
        rmpv::Value::Map(pairs) => pairs.iter().all(|(key, value)| {
            !matches!(key, rmpv::Value::Array(_) | rmpv::Value::Map(_))
                && well_formed(key)
                && well_formed(value)
        }),
        _ => true,
    }
}

/// A MessagePack map's value for a text key; the last one wins, as in a Python dict.
fn map_get<'a>(value: &'a rmpv::Value, key: &str) -> Option<&'a rmpv::Value> {
    let rmpv::Value::Map(pairs) = value else {
        return None;
    };
    pairs
        .iter()
        .rev()
        .find(|(k, _)| k.as_str() == Some(key))
        .map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fromhex_follows_python() {
        assert_eq!(py_fromhex("aB 0c\n"), Some(vec![0xab, 0x0c]));
        assert_eq!(py_fromhex(""), Some(vec![]));
        assert_eq!(py_fromhex("a b"), None);
        assert_eq!(py_fromhex("abc"), None);
        assert_eq!(py_fromhex("zz"), None);
        assert_eq!(py_fromhex("é"), None);
    }

    #[test]
    fn same_hex_ignores_case_and_0x_but_never_matches_empty() {
        assert!(same_hex(Some(&json!("0xABcd")), "abCD"));
        assert!(!same_hex(Some(&json!("")), ""));
        assert!(!same_hex(Some(&json!("")), "0x"));
        assert!(!same_hex(None, "ab"));
        assert!(!same_hex(Some(&json!(5)), "05"));
        assert!(!same_hex(Some(&json!("abcd")), "abce"));
    }

    #[test]
    fn python_equality_counts_bools_and_whole_floats() {
        assert!(py_eq_flag(Some(&json!(false)), false));
        assert!(py_eq_flag(Some(&json!(0)), false));
        assert!(py_eq_flag(Some(&json!(1.0)), true));
        assert!(!py_eq_flag(Some(&json!("false")), false));
        assert!(!py_eq_flag(None, false));
        assert!(py_eq_number(Some(&json!(true)), 1));
        assert!(!py_eq_number(Some(&json!(2)), 1));
    }

    #[test]
    fn gpu_claims_need_success_and_a_true_nonce_match() {
        assert!(gpu_passed(
            &json!({"measres": "success", "x-nvidia-gpu-attestation-report-nonce-match": true})
        ));
        assert!(!gpu_passed(
            &json!({"measres": "success", "x-nvidia-gpu-attestation-report-nonce-match": 1})
        ));
        assert!(!gpu_passed(
            &json!({"measres": "fail", "x-nvidia-gpu-attestation-report-nonce-match": true})
        ));
        assert!(!gpu_passed(&json!("success")));
    }
}
