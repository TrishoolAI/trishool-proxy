//! Our own rules over the checkers' answers (port of the platform's admission `service.py`):
//! what dstack-verifier must have said about the CPU for the release we admit, and what a GPU
//! claim must say to pass. Also the boot-record path: a box built after 7 Dec 2026 proves its
//! GPUs with dstack's boot record, whose SHA-256 must be the RTMR3 `gpu-attestation` event in
//! the attestation dstack-verifier just verified. Every refusal code matches the Python.

use crate::box_card::{BoxCard, card_matches_measured};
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

/// `value` matches one of the comma-separated hex values in `approved` (none = no match).
pub(crate) fn one_of(value: Option<&Value>, approved: &str) -> bool {
    approved
        .split(',')
        .any(|expected| same_hex(value, expected.trim()))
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

/// The CPU rules: dstack-verifier proved the quote, event log and OS image; a TDX host; for this
/// binding; keys from our KMS, or another KMS with the platform's card for exactly what was
/// measured; any optional pins. Firmware (TCB) status is logged, never judged: the platform's
/// verify page states it (VarKrishin, 13 Dec 2026: the proxy only proxies).
pub(crate) fn check_cpu(
    answer: &Value,
    report: &[u8; 32],
    release: &ApprovedRelease,
    box_card: Option<&BoxCard>,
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
    // Optional pins for a customer who wants them (empty = not checked). By default the box is
    // trusted through its key provider: our KMS gives keys only to the OS images and composes the
    // platform allows, so the proxy keeps no copy of that list.
    let app_info = object(details.get("app_info"))?;
    if !release.os_image_hash.trim().is_empty()
        && !one_of(app_info.get("os_image_hash"), &release.os_image_hash)
    {
        return Err(refused("wrong_os_image"));
    }
    let compose = plain_hex(app_info.get("compose_hash"));
    let pinned: Vec<&String> = release
        .compose_hashes
        .iter()
        .filter(|h| !h.trim().is_empty())
        .collect();
    if !pinned.is_empty()
        && !pinned.iter().any(|h| {
            same_bytes(
                strip_0x(&h.trim().to_lowercase()).as_bytes(),
                compose.as_bytes(),
            )
        })
    {
        return Err(refused("wrong_compose"));
    }
    if !release.app_id.trim().is_empty() && !one_of(app_info.get("app_id"), &release.app_id) {
        return Err(refused("wrong_app_id"));
    }
    let key_provider = details.get("key_provider").and_then(Value::as_object);
    let Some(key_provider) =
        key_provider.filter(|kp| kp.get("name").and_then(Value::as_str) == Some("kms"))
    else {
        return Err(refused("wrong_key_provider"));
    };
    // Our KMS gives keys only to the releases the platform allows. Any other KMS (Phala today, others later)
    // doesn't enforce our list, so the platform's signed card must name what was measured.
    if !same_hex(key_provider.get("id"), &release.key_provider_id) {
        let Some(card) = box_card else {
            return Err(refused("box_card_needed"));
        };
        if !card_matches_measured(card, app_info, key_provider.get("id")) {
            return Err(refused("box_card_mismatch"));
        }
    }
    let tcb_status = details.get("tcb_status").and_then(|s| s.as_str());
    tracing::info!(tcb_status = ?tcb_status, "attest.cpu_passed");
    Ok(())
}

/// Intel's TEE type for TDX in a quote header.
const TDX_TEE_TYPE: u32 = 0x81;
/// Offsets inside the TD report body (TDX 1.0 and 1.5 share them).
const TD_ATTRIBUTES_AT: usize = 120;
const REPORT_DATA_AT: usize = 520;
const REPORT_DATA_END: usize = 584;
/// TD_ATTRIBUTES bit 0: the TD runs in debug mode and its host can read its memory.
const DEBUG_BIT: u8 = 0x01;

/// The TDX quote inside the attestation dstack-verifier verified, read by us: dstack-verifier
/// doesn't read the TD attributes. Refused unless it is a TDX quote (version 4, or 5 with a TD
/// report body), carries this request's report_data, and its TD is not in debug mode.
/// Offsets inside the TD report body of MRTD and RTMR0..2, 48 bytes each (trishool-verify's
/// `osOfQuote` reads the same bytes: its offsets add the v4 quote's 48-byte header).
const OS_MEASUREMENTS: [(&str, usize); 4] = [
    ("mrtd", 136),
    ("rtmr0", 328),
    ("rtmr1", 376),
    ("rtmr2", 424),
];

/// Checks the quote (see below) and returns its OS measurements: `{mrtd, rtmr0, rtmr1, rtmr2}`
/// as lowercase hex, read from the quote dstack-verifier verified.
pub(crate) fn check_quote(attestation_hex: &str, report: &[u8; 32]) -> Result<Value, Refused> {
    let bad = || refused("quote_not_attested");
    let attestation = attestation(attestation_hex)?;
    let found = map_get(&attestation, "platform")
        .and_then(|platform| map_get(platform, "data"))
        .and_then(|data| map_get(data, "quote"));
    let quote: Vec<u8> = match found {
        Some(rmpv::Value::Binary(bytes)) => bytes.clone(),
        Some(rmpv::Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                rmpv::Value::Integer(i) => i.as_u64().and_then(|u| u8::try_from(u).ok()),
                _ => None,
            })
            .collect::<Option<_>>()
            .ok_or_else(bad)?,
        _ => return Err(bad()),
    };
    let word = |at: usize| {
        quote
            .get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let tee_type = quote
        .get(4..8)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let body = match (word(0), word(48)) {
        (Some(4), _) => 48,
        // Version 5: a body type (2: TD report 1.0, 3: TD report 1.5) and size before the body.
        (Some(5), Some(2 | 3)) => 54,
        _ => return Err(bad()),
    };
    if tee_type != Some(TDX_TEE_TYPE) || quote.len() < body + REPORT_DATA_END {
        return Err(bad());
    }
    let mut expected = report.to_vec();
    expected.extend([0u8; 32]);
    if !same_bytes(
        &quote[body + REPORT_DATA_AT..body + REPORT_DATA_END],
        &expected,
    ) {
        return Err(refused("report_data_mismatch"));
    }
    if quote[body + TD_ATTRIBUTES_AT] & DEBUG_BIT != 0 {
        return Err(refused("debug_td"));
    }
    let mut os = Map::new();
    for (name, at) in OS_MEASUREMENTS {
        os.insert(
            name.into(),
            Value::String(hex::encode(&quote[body + at..body + at + 48])),
        );
    }
    Ok(Value::Object(os))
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

    const REAL_ATTESTATION: &str =
        include_str!("../tests/fixtures/gcp-tdx-h100-6dec.attestation.hex");
    const REAL_REPORT: &str = include_str!("../tests/fixtures/gcp-tdx-h100-6dec.report_data.hex");

    fn real_report() -> [u8; 32] {
        hex::decode(REAL_REPORT.trim())
            .expect("hex")
            .try_into()
            .expect("32 bytes")
    }

    /// The real attestation with its quote's TD attributes byte set to `value`.
    fn real_with_attributes(value: u8) -> String {
        with_attributes(REAL_ATTESTATION, value)
    }

    fn with_attributes(attestation_hex: &str, value: u8) -> String {
        let mut doc = attestation(attestation_hex.trim()).expect("decodes");
        let rmpv::Value::Map(top) = &mut doc else {
            panic!("map")
        };
        let platform = top
            .iter_mut()
            .find(|(k, _)| k.as_str() == Some("platform"))
            .map(|(_, v)| v)
            .expect("platform");
        let rmpv::Value::Map(platform) = platform else {
            panic!("map")
        };
        let data = platform
            .iter_mut()
            .find(|(k, _)| k.as_str() == Some("data"))
            .map(|(_, v)| v)
            .expect("data");
        let rmpv::Value::Map(data) = data else {
            panic!("map")
        };
        let quote = data
            .iter_mut()
            .find(|(k, _)| k.as_str() == Some("quote"))
            .map(|(_, v)| v)
            .expect("quote");
        let rmpv::Value::Array(bytes) = quote else {
            panic!("list")
        };
        bytes[168] = rmpv::Value::from(value);
        let mut out = vec![];
        rmpv::encode::write_value(&mut out, &doc).expect("msgpack");
        hex::encode(out)
    }

    #[test]
    fn a_real_google_tdx_quote_reads_as_not_debug_and_bound_to_its_report() {
        check_quote(REAL_ATTESTATION.trim(), &real_report()).expect("the real box passes");
        assert_eq!(
            check_quote(REAL_ATTESTATION.trim(), &[0u8; 32])
                .unwrap_err()
                .code,
            "report_data_mismatch"
        );
    }

    #[test]
    fn the_real_quote_with_its_debug_bit_set_is_refused() {
        let debug = real_with_attributes(0x01);
        assert_eq!(
            check_quote(&debug, &real_report()).unwrap_err().code,
            "debug_td"
        );
        // Other attribute bits are not the debug bit.
        check_quote(&real_with_attributes(0x10), &real_report()).expect("not debug");
    }

    // VarKrishin's Phala CPU box 01a26a6d, 12 Dec 2026: its public evidence record on api-dev
    // (attestation d6a5667b…). dstack-0.6.6, Phala bare-metal TDX, no GPU.
    const PHALA_ATTESTATION: &str =
        include_str!("../tests/fixtures/phala-tdx-cpu-12dec.attestation.hex");
    const PHALA_REPORT: &str =
        include_str!("../tests/fixtures/phala-tdx-cpu-12dec.report_data.hex");
    const PHALA_VERIFIER: &str =
        include_str!("../tests/fixtures/phala-tdx-cpu-12dec.verifier.json");

    fn phala_report() -> [u8; 32] {
        hex::decode(PHALA_REPORT.trim())
            .expect("hex")
            .try_into()
            .expect("32 bytes")
    }

    fn phala_answer() -> Value {
        serde_json::from_str(PHALA_VERIFIER).expect("json")
    }

    /// The release the box ran, read from dstack-verifier's own answer.
    fn phala_release() -> ApprovedRelease {
        let details = &phala_answer()["details"];
        let text = |v: &Value| v.as_str().expect("text").to_owned();
        ApprovedRelease {
            os_image_hash: text(&details["app_info"]["os_image_hash"]),
            compose_hashes: vec![text(&details["app_info"]["compose_hash"])],
            app_id: text(&details["app_info"]["app_id"]),
            key_provider_id: text(&details["key_provider"]["id"]),
            tee_variants: vec![],
        }
    }

    #[test]
    fn the_real_phala_cpu_box_passes_as_tdx_with_no_gpus() {
        check_cpu(&phala_answer(), &phala_report(), &phala_release(), None).expect("cpu rules");
        let os = check_quote(PHALA_ATTESTATION.trim(), &phala_report()).expect("quote");
        for name in ["mrtd", "rtmr0", "rtmr1", "rtmr2"] {
            let v = os[name].as_str().unwrap();
            assert_eq!(v.len(), 96, "{name}");
            assert!(v.bytes().any(|b| b != b'0'), "{name} read from the quote");
        }
        assert!(!gpus_measured(PHALA_ATTESTATION.trim()).expect("event log"));
    }

    #[test]
    fn the_real_phala_box_is_refused_for_another_key() {
        let other = [7u8; 32];

        assert_eq!(
            check_quote(PHALA_ATTESTATION.trim(), &other)
                .unwrap_err()
                .code,
            "report_data_mismatch"
        );
        assert_eq!(
            check_cpu(&phala_answer(), &other, &phala_release(), None)
                .unwrap_err()
                .code,
            "report_data_mismatch"
        );
    }

    #[test]
    fn the_real_phala_box_in_debug_mode_is_refused() {
        let debug = with_attributes(PHALA_ATTESTATION, 0x01);

        assert_eq!(
            check_quote(&debug, &phala_report()).unwrap_err().code,
            "debug_td"
        );
    }

    #[test]
    fn the_real_phala_box_passes_with_no_pins_only_its_key_provider() {
        let mut release = phala_release();
        release.os_image_hash = String::new();
        release.compose_hashes = Vec::new();
        release.app_id = String::new();

        check_cpu(&phala_answer(), &phala_report(), &release, None).expect("cpu rules");
    }

    #[test]
    fn the_real_phala_box_passes_when_its_os_image_is_one_of_several_approved() {
        let mut release = phala_release();
        release.os_image_hash = format!("{}, 0x{}", "00".repeat(32), release.os_image_hash);

        check_cpu(&phala_answer(), &phala_report(), &release, None).expect("cpu rules");
    }

    #[test]
    fn the_real_phala_box_passes_with_no_app_id_pinned() {
        let mut release = phala_release();
        release.app_id = String::new();

        check_cpu(&phala_answer(), &phala_report(), &release, None).expect("cpu rules");
    }

    #[test]
    fn the_real_phala_box_passes_when_its_app_id_is_one_of_several_approved() {
        let mut release = phala_release();
        release.app_id = format!("{},{}", "a1".repeat(20), release.app_id);

        check_cpu(&phala_answer(), &phala_report(), &release, None).expect("cpu rules");
    }

    #[test]
    fn the_real_phala_box_on_a_release_not_allowed_is_refused() {
        type Change = fn(&mut ApprovedRelease);
        let cases: [(Change, &str); 6] = [
            (
                |r| r.compose_hashes = vec!["c0".repeat(32)],
                "wrong_compose",
            ),
            (|r| r.os_image_hash = "00".repeat(32), "wrong_os_image"),
            (|r| r.app_id = "a1".repeat(20), "wrong_app_id"),
            (
                |r| r.app_id = format!("{},{}", "a1".repeat(20), "b2".repeat(20)),
                "wrong_app_id",
            ),
            (|r| r.key_provider_id = "ee".repeat(33), "box_card_needed"),
            (
                |r| r.tee_variants = vec!["dstack-gcp-tdx".into()],
                "wrong_tee",
            ),
        ];
        for (change, code) in cases {
            let mut release = phala_release();
            change(&mut release);

            let refused = check_cpu(&phala_answer(), &phala_report(), &release, None).unwrap_err();

            assert_eq!(refused.code, code);
        }
    }
}
