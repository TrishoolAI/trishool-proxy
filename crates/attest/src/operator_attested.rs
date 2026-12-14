//! A operator-attested box (no TEE): proved by the box's own Ed25519 key and vouched for by the
//! platform's signed operator card (operator-attested contract v1, sections 8 and 9).
//!
//! Such a box answers `/attest` with `attestation` and `gpu` empty and a `operator_attested` object:
//! `{"format": "trishool-operator-attested-v1", "box_key": <text>, "sig": <b64url>}`, where `sig` is
//! the box key's Ed25519 signature over the exact ACI statement bytes for the customer's own
//! nonce ([`crate::statement`]). The box key itself means nothing until the platform's operator
//! card, signed with the operator key the customer PINNED in config, names it for this server.
//!
//! Every check must pass, in this order, or the box is refused with a stable code. There is no
//! fall-through to the TEE path and nothing here ever reports a hardware proof as passed.
//!
//! | Code | When |
//! |---|---|
//! | `operator_key_unset` | no operator key is pinned (never trusted on first use) |
//! | `operator_key_invalid` | the pinned key is not a 43-character Ed25519 key text |
//! | `bad_nonce`, `bad_result` | as for TEE boxes; `operator_attested` malformed |
//! | `operator_card_invalid` | card shape, signature, purpose, `tee`/`trust`, `box_key_sha256`, life > 1 h or issued > 5 min ahead |
//! | `operator_card_expired` | card `not_after_ms` ≤ now |
//! | `operator_card_wrong_box` | card `server_id` ≠ the box being sealed to |
//! | `box_key_mismatch` | card `box_key` ≠ `operator_attested.box_key` |
//! | `bad_box_signature` | the box key's signature over this nonce's statement fails |
//! | `card_mismatch`, `card_expired` | the keyset card, exactly as for TEE boxes |

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::binding::{push_json_string, statement};
use crate::rules::{refused, same_bytes};
use crate::{Refused, Trust, Verdict, good_nonce, gpus_fact, read_card};

/// `attest_result.operator_attested.format` and the box evidence format.
pub const OPERATOR_FORMAT: &str = "trishool-operator-attested-v1";
/// The operator card's `purpose`, and the operator key's.
pub const OPERATOR_CARD_PURPOSE: &str = "trishool.operator_card.v1";
/// An operator card is valid this long from `issued_at_ms` (contract section 9).
pub const OPERATOR_CARD_LIFETIME_MS: u64 = 3_600_000;
/// How far ahead of this computer's clock a card's `issued_at_ms` may be.
pub const OPERATOR_CARD_SKEW_MS: u64 = 300_000;
/// How the proxy names this trust level to people.
pub const OPERATOR_TRUST_LABEL: &str = "operator-attested (proved by operator)";

/// The box's answer claims to be operator-attested: it carries a non-null `operator_attested`. Such an
/// answer is only ever checked by [`check_operator_attested`]; [`crate::check`] refuses it.
pub fn is_operator_attested(answer: &Value) -> bool {
    answer
        .get("operator_attested")
        .is_some_and(|v| !v.is_null())
}

/// What a passed operator card says about the box (shown to people; never keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorCard {
    pub server_id: String,
    pub box_key: String,
    pub not_after_ms: u64,
    pub gpu_model: Option<String>,
    pub gpu_count: u64,
    pub gpu_proof: Option<String>,
    pub build_name: Option<String>,
    pub approval_id: Option<String>,
}

/// Checks an operator-attested box's answer for the customer's own `nonce`.
///
/// `card` is the box's keyset card (its SHA-256 must be `keyset_digest`); `operator_card` is the
/// JSON from `GET /v1/public/operator-cards/{server_id}`; `operator_key` is the pinned key text;
/// `server_id` is the box the request will be sealed to.
pub fn check_operator_attested(
    answer: &Value,
    nonce: &str,
    card: &[u8],
    operator_card: &Value,
    operator_key: Option<&str>,
    server_id: &str,
    now_ms: u64,
) -> Result<Verdict, Refused> {
    let pinned = pinned_key(operator_key)?;
    if !good_nonce(nonce) {
        return Err(refused("bad_nonce"));
    }
    let Some(keyset_digest) = answer.get("keyset_digest").and_then(Value::as_str) else {
        return Err(refused("bad_result"));
    };
    let claim = answer
        .get("operator_attested")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("bad_result"))?;
    let claim_text = |name: &str| claim.get(name).and_then(Value::as_str);
    let (Some(OPERATOR_FORMAT), Some(box_key), Some(box_sig)) = (
        claim_text("format"),
        claim_text("box_key"),
        claim_text("sig"),
    ) else {
        return Err(refused("bad_result"));
    };
    let op = check_operator_card(operator_card, &pinned, server_id, now_ms)?;
    if !same_bytes(op.box_key.as_bytes(), box_key.as_bytes()) {
        return Err(refused("box_key_mismatch"));
    }
    verify_box_signature(box_key, box_sig, keyset_digest, nonce)?;
    let keys = read_card(card, keyset_digest, now_ms)?;

    let card_text = |name: &str| {
        keys.fields
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let subject = keys
        .fields
        .get("subject")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let text = |value: Option<&Value>| {
        value
            .and_then(Value::as_str)
            .map_or(Value::Null, |s| json!(s))
    };
    let facts = json!({
        "trust": "operator_attested",
        "tee": false,
        "trust_label": OPERATOR_TRUST_LABEL,
        // No TEE: nothing about the hardware was proved by Intel, NVIDIA or Phala's verifier.
        "hardware_proof": "not_applicable",
        "aci_verifier": "not_applicable",
        "tee_variant": Value::Null,
        "tcb_status": Value::Null,
        "keyset_digest": keyset_digest,
        "release": text(subject.get("release")),
        "model_release_id": text(subject.get("model_release_id")),
        "replica": text(subject.get("replica")),
        "manifest_hash": text(subject.get("manifest_hash")),
        "cpu_tee": "none",
        "gpus": gpus_fact(usize::try_from(op.gpu_count).unwrap_or(usize::MAX)),
        "gpu_count": op.gpu_count,
        "gpu_model": op.gpu_model,
        "gpu_proof": op.gpu_proof,
        "build": op.build_name,
        "approval_id": op.approval_id,
        "card_checked": true,
        "operator_card_checked": true,
    });
    tracing::info!(gpus = op.gpu_count, "attest.operator_attested.passed");
    Ok(Verdict {
        e2e_key: card_text("e2e_key"),
        receipt_key: card_text("receipt_key"),
        subject,
        gpu_count: usize::try_from(op.gpu_count).unwrap_or(usize::MAX),
        tcb_status: None,
        // Reuse ends with whichever card ends first.
        not_after_ms: Some(keys.not_after_ms.min(op.not_after_ms)),
        facts,
        trust: Trust::OperatorAttested,
    })
}

pub(crate) fn pinned_key(operator_key: Option<&str>) -> Result<VerifyingKey, Refused> {
    let text = operator_key.map(str::trim).unwrap_or_default();
    if text.is_empty() {
        return Err(refused("operator_key_unset"));
    }
    key_from_text(text).ok_or_else(|| refused("operator_key_invalid"))
}

/// Ed25519 key text: raw 32 bytes, base64url without padding (43 characters).
pub(crate) fn key_from_text(text: &str) -> Option<VerifyingKey> {
    if text.len() != 43 {
        return None;
    }
    let raw: [u8; 32] = URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&raw).ok()
}

pub(crate) fn signature_from_text(text: &str) -> Option<Signature> {
    let raw: [u8; 64] = URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()?;
    Some(Signature::from_bytes(&raw))
}

/// The box key's signature over the ACI statement for this nonce (contract section 8).
pub fn verify_box_signature(
    box_key: &str,
    sig: &str,
    keyset_digest: &str,
    nonce: &str,
) -> Result<(), Refused> {
    let (Some(key), Some(sig)) = (key_from_text(box_key), signature_from_text(sig)) else {
        return Err(refused("bad_box_signature"));
    };
    key.verify_strict(&statement(keyset_digest, nonce), &sig)
        .map_err(|_| refused("bad_box_signature"))
}

/// The operator card: signed by the pinned key, for this purpose, unexpired, for this server,
/// an operator-attested box (`tee` "none", `trust` "operator_attested"). Returns what it vouches for.
pub fn check_operator_card(
    card: &Value,
    pinned: &VerifyingKey,
    server_id: &str,
    now_ms: u64,
) -> Result<OperatorCard, Refused> {
    let invalid = || refused("operator_card_invalid");
    let fields = card.as_object().ok_or_else(invalid)?;
    let sig = fields
        .get("sig")
        .and_then(Value::as_str)
        .and_then(signature_from_text)
        .ok_or_else(invalid)?;
    let mut unsigned = fields.clone();
    unsigned.remove("sig");
    let bytes = canonical(&Value::Object(unsigned)).ok_or_else(invalid)?;
    pinned.verify_strict(&bytes, &sig).map_err(|_| invalid())?;

    let text = |name: &str| fields.get(name).and_then(Value::as_str);
    if text("purpose") != Some(OPERATOR_CARD_PURPOSE)
        || text("tee") != Some("none")
        || text("trust") != Some("operator_attested")
    {
        return Err(invalid());
    }
    let box_key = text("box_key").ok_or_else(invalid)?;
    let raw = key_from_text(box_key).ok_or_else(invalid)?;
    let digest = hex::encode(Sha256::digest(raw.as_bytes()));
    if text("box_key_sha256").map(str::to_ascii_lowercase) != Some(digest) {
        return Err(invalid());
    }
    let not_after_ms = fields
        .get("not_after_ms")
        .and_then(Value::as_u64)
        .ok_or_else(invalid)?;
    let issued_at_ms = fields
        .get("issued_at_ms")
        .and_then(Value::as_u64)
        .ok_or_else(invalid)?;
    // Valid 1 h from issue: a longer-lived or future-dated card would outlast a revoke.
    if not_after_ms <= issued_at_ms
        || not_after_ms - issued_at_ms > OPERATOR_CARD_LIFETIME_MS
        || issued_at_ms > now_ms.saturating_add(OPERATOR_CARD_SKEW_MS)
    {
        return Err(invalid());
    }
    if not_after_ms <= now_ms {
        return Err(refused("operator_card_expired"));
    }
    let card_server = text("server_id").ok_or_else(invalid)?;
    if server_id.is_empty() || !same_bytes(card_server.as_bytes(), server_id.as_bytes()) {
        return Err(refused("operator_card_wrong_box"));
    }
    let gpu = fields.get("gpu").and_then(Value::as_object);
    let owned = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_string);
    Ok(OperatorCard {
        server_id: card_server.to_string(),
        box_key: box_key.to_string(),
        not_after_ms,
        gpu_model: owned(gpu.and_then(|g| g.get("model"))),
        gpu_count: gpu
            .and_then(|g| g.get("count"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        gpu_proof: owned(fields.get("gpu_proof")),
        build_name: owned(
            fields
                .get("build")
                .and_then(Value::as_object)
                .and_then(|b| b.get("name")),
        ),
        approval_id: owned(fields.get("approval_id")),
    })
}

/// Python's `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False,
/// allow_nan=False)`. `None` for a float anywhere: signed objects never carry floats.
pub fn canonical(value: &Value) -> Option<Vec<u8>> {
    let mut out = String::new();
    write_canonical(&mut out, value)?;
    Some(out.into_bytes())
}

fn write_canonical(out: &mut String, value: &Value) -> Option<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) if n.is_i64() || n.is_u64() => out.push_str(&n.to_string()),
        Value::Number(_) => return None,
        Value::String(s) => push_json_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(out, item)?;
            }
            out.push(']');
        }
        Value::Object(map) => write_object(out, map)?,
    }
    Some(())
}

fn write_object(out: &mut String, map: &Map<String, Value>) -> Option<()> {
    // Python sorts by code point; UTF-8 byte order is the same order.
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    out.push('{');
    for (i, key) in keys.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_string(out, key);
        out.push(':');
        write_canonical(out, &map[key])?;
    }
    out.push('}');
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_sorts_nested_keys_and_refuses_floats() {
        let v = json!({"b": [1, {"z": null, "a": true}], "a": "é\n"});
        assert_eq!(
            canonical(&v).expect("no floats"),
            "{\"a\":\"é\\n\",\"b\":[1,{\"a\":true,\"z\":null}]}".as_bytes()
        );
        assert!(canonical(&json!({"x": 1.5})).is_none());
    }

    #[test]
    fn key_text_must_be_43_characters_of_base64url() {
        assert!(key_from_text("F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4").is_some());
        assert!(key_from_text("F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4=").is_none());
        assert!(key_from_text("").is_none());
    }
}
