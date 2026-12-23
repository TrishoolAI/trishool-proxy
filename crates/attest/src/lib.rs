//! A customer's check of one box's proof (port of the platform's
//! `features/admission/customer_proof.py`). Fails closed: any doubt is a [`Refused`].
//!
//! The box answers `/attest` for the customer's own nonce. The binding is the ACI statement
//! `{keyset_digest, nonce, purpose}`: report_data is its SHA-256 then 32 zero bytes, and the GPU
//! nonce is the same SHA-256. The CPU proof goes through dstack-verifier ([`CpuVerifier`]) with
//! the platform's join-check rules (OS image, compose, app id, our dstack-kms), on any TDX
//! host; the TDX quote inside that attestation is then read here, refusing a debug TD. The GPUs: a box built after 7 Dec 2026 sends `gpu` as "" and is proven by dstack's boot
//! record inside the `attestation` body, checked against the measured RTMR3 event; an older
//! box's GPU evidence goes through NVIDIA NRAS ([`GpuVerifier`]). A box with no GPU (no evidence
//! sent and none measured at boot) passes and says "GPUs: none"; GPUs that are there must pass. With the card's bytes, its hash must
//! equal `keyset_digest` and its keys are returned.
//!
//! Ready-made verifiers: [`DstackVerifierHttp`] (a dstack-verifier service) and [`NrasClient`].

use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

mod binding;
mod box_card;
mod dstack;
mod nras;
mod operator_attested;
mod retry;
mod rules;

pub use binding::{PURPOSE, SECONDS_BELOW, binding, not_after_ms, statement};
pub use box_card::{BOX_CARD_PURPOSE, BoxCard, check_box_card};
pub use dstack::{DSTACK_VERIFIER_DEADLINE, DstackVerifierHttp};
pub use nras::{
    Clock, NRAS_ATTEST_DEADLINE, NRAS_ATTEST_URL, NRAS_KEYS_DEADLINE,
    NRAS_KEYS_REFETCH_GAP_SECONDS, NRAS_KEYS_URL, NrasClient,
};
pub use operator_attested::{
    OPERATOR_CARD_PURPOSE, OPERATOR_FORMAT, OPERATOR_TRUST_LABEL, OperatorCard, canonical,
    check_operator_attested, check_operator_card, is_operator_attested, verify_box_signature,
};
use rules::{
    boot_gpu_claims, check_cpu, check_quote, gpu_passed, gpus_measured, refused, same_bytes,
};

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The GPU evidence format of boxes from before 7 Dec 2026 (checked with NRAS).
pub const GPU_FORMAT: &str = "nvidia-nvattest-collect-evidence-json-v1";
const RESULT_FIELDS: [&str; 4] = ["attestation", "info", "gpu", "keyset_digest"];

/// What a box must prove. Only `key_provider_id` (our KMS) is needed: the KMS gives keys only to
/// the releases the platform allows. The OS image, compose and app id pins are optional extras for
/// a customer who wants them (empty = not checked; each one or more, comma-separated).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovedRelease {
    #[serde(default)]
    pub os_image_hash: String,
    #[serde(default)]
    pub compose_hashes: Vec<String>,
    #[serde(default)]
    pub app_id: String,
    pub key_provider_id: String,
    /// dstack-verifier `tee_variant`s accepted. Empty = any TDX host (`dstack-…tdx`).
    #[serde(default)]
    pub tee_variants: Vec<String>,
}

/// A refusal: `code` is the machine word (e.g. `card_expired`, `wrong_compose`).
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[error("box proof refused: {code}")]
pub struct Refused {
    pub code: String,
}

impl Refused {
    pub fn new(code: impl Into<String>) -> Self {
        Self { code: code.into() }
    }
}

/// How a passed box earned the customer's trust.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    /// Proven by its hardware (Intel TDX + NVIDIA confidential computing).
    #[default]
    Tee,
    /// No TEE: proven by its own box key and vouched for by the platform's signed operator card.
    OperatorAttested,
}

impl Trust {
    /// `true` only for a hardware-proven (TEE) box.
    pub fn is_tee(self) -> bool {
        matches!(self, Trust::Tee)
    }
}

/// What a passed proof tells the customer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Verdict {
    pub e2e_key: Option<String>,
    pub receipt_key: Option<String>,
    pub subject: Value,
    pub gpu_count: usize,
    pub tcb_status: Option<String>,
    pub not_after_ms: Option<u64>,
    /// Facts for the UI's box-proof panel: os_image_hash, compose_hash, app_id,
    /// key_provider_id, tee_variant, tcb_status, advisory_ids, keyset_digest, the card
    /// subject's release / model_release_id / replica / manifest_hash, gpu_count, gpu_proof
    /// (`boot_record` or `nras`), card_checked. Never secrets or keys.
    pub facts: Value,
    /// TEE for [`check`], operator-attested for [`check_operator_attested`].
    #[serde(default)]
    pub trust: Trust,
}

/// `gpus` as the verdict states it: a count, or "none".
pub(crate) fn gpus_fact(count: usize) -> Value {
    if count == 0 {
        json!("none")
    } else {
        json!(count)
    }
}

/// Checks the CPU (TDX) proof: answers dstack-verifier's `/verify` JSON shape.
pub trait CpuVerifier: Send + Sync {
    fn verify<'a>(&'a self, attestation_hex: &'a str) -> BoxFut<'a, Result<Value, Refused>>;
}

/// Checks GPU evidences (old boxes) with NVIDIA NRAS: one claims object per GPU.
pub trait GpuVerifier: Send + Sync {
    fn verify<'a>(
        &'a self,
        evidences: &'a [Value],
        nonce_hex: &'a str,
    ) -> BoxFut<'a, Result<Vec<Value>, Refused>>;
}

/// Checks a box's `attest_result` for the customer's own `nonce` (64 lowercase hex, not all
/// zeros). With `card` (the card's exact bytes) its keys come back in the verdict.
#[allow(clippy::too_many_arguments)] // one call site; each argument is a distinct input of the check
pub async fn check(
    answer: &Value,
    nonce: &str,
    card: Option<&[u8]>,
    release: &ApprovedRelease,
    box_card: Option<&BoxCard>,
    cpu: &dyn CpuVerifier,
    gpu: &dyn GpuVerifier,
    now_ms: u64,
) -> Result<Verdict, Refused> {
    if !good_nonce(nonce) {
        return Err(refused("bad_nonce"));
    }
    // A operator-attested answer is never checked as a TEE one (no fall-through to "trusted").
    if is_operator_attested(answer) {
        return Err(refused("operator_attested_box"));
    }
    let fields = answer.as_object().filter(|a| {
        RESULT_FIELDS
            .iter()
            .all(|name| a.get(*name).is_some_and(Value::is_string))
    });
    let Some(fields) = fields else {
        return Err(refused("bad_result"));
    };
    let text = |name: &str| fields.get(name).and_then(Value::as_str).unwrap_or_default();
    let keyset_digest = text("keyset_digest");
    let parsed_card = match card {
        Some(card) => Some(read_card(card, keyset_digest, now_ms)?),
        None => None,
    };
    let report = binding(&statement(keyset_digest, nonce));
    let attest_body = load(text("attestation"))?;
    let attestation_hex = match attest_body.get("attestation") {
        Some(Value::String(hex)) if !hex.is_empty() => hex.to_lowercase(),
        _ => return Err(refused("bad_result")),
    };
    let attestation_hex = attestation_hex
        .strip_prefix("0x")
        .unwrap_or(&attestation_hex)
        .to_string();
    let gpu_body = text("gpu");
    let evidences = if gpu_body.is_empty() {
        None
    } else {
        Some(gpu_evidences(gpu_body)?)
    };

    let cpu_answer = cpu.verify(&attestation_hex).await?;
    check_cpu(&cpu_answer, &report, release, box_card)?;
    let os_measured = check_quote(&attestation_hex, &report)?;
    let boot_record = attest_body.get("boottime_gpu_evidence").filter(|sent| {
        !matches!(sent, Value::Null) && sent.as_array().is_none_or(|l| !l.is_empty())
    });
    let (claims, proof) = match (&evidences, boot_record) {
        (Some(evidences), _) => (gpu.verify(evidences, &hex::encode(report)).await?, "nras"),
        (None, Some(sent)) => (
            boot_gpu_claims(Some(sent), &attestation_hex)?,
            "boot_record",
        ),
        // No GPU proof sent: a CPU-only box, unless its measured boot saw GPUs.
        (None, None) if gpus_measured(&attestation_hex)? => {
            return Err(refused("gpu_proof_missing"));
        }
        (None, None) => (vec![], "none"),
    };
    let has_no_gpu = proof == "none";
    if (claims.is_empty() && !has_no_gpu) || !claims.iter().all(gpu_passed) {
        return Err(refused("gpu_proof_invalid"));
    }

    let details = cpu_answer.get("details").cloned().unwrap_or(Value::Null);
    let tcb_status = details
        .get("tcb_status")
        .and_then(Value::as_str)
        .map(str::to_string);
    let card_text = |name: &str| {
        parsed_card
            .as_ref()
            .and_then(|c| c.fields.get(name))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let subject = parsed_card
        .as_ref()
        .map(|c| {
            c.fields
                .get("subject")
                .cloned()
                .unwrap_or_else(|| json!({}))
        })
        .unwrap_or_else(|| json!({}));
    let mut facts = facts(
        &details,
        keyset_digest,
        &subject,
        claims.len(),
        proof,
        parsed_card.is_some(),
    );
    // MRTD and RTMR0..2 from the verified quote: what the published release list is checked by.
    if let (Some(f), Some(os)) = (facts.as_object_mut(), os_measured.as_object()) {
        f.extend(os.clone());
    }
    let e2e_key = card_text("e2e_key");
    if let Some(box_card) = box_card {
        // The platform's card names the sealing key it admitted: the box must be sealing to it.
        if !e2e_key_is(e2e_key.as_deref(), &box_card.e2e_key_sha256) {
            return Err(refused("box_card_mismatch"));
        }
    }
    tracing::info!(gpus = claims.len(), proof, "attest.passed");
    Ok(Verdict {
        e2e_key,
        receipt_key: card_text("receipt_key"),
        subject,
        gpu_count: claims.len(),
        tcb_status,
        // Reuse ends with whichever card ends first: once the platform stops vouching for a box
        // on another KMS (its box card ends), the keyset card alone must not keep it trusted.
        not_after_ms: parsed_card.as_ref().map(|c| match box_card {
            Some(b) => c.not_after_ms.min(b.not_after_ms),
            None => c.not_after_ms,
        }),
        facts,
        trust: Trust::Tee,
    })
}

/// SHA-256 of the key's raw bytes (base64url text) is `expected_sha256` (hex).
fn e2e_key_is(key: Option<&str>, expected_sha256: &str) -> bool {
    use base64::Engine as _;
    use sha2::Digest as _;
    let Some(raw) = key.and_then(|k| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(k)
            .ok()
    }) else {
        return false;
    };
    same_bytes(
        hex::encode(sha2::Sha256::digest(raw)).as_bytes(),
        expected_sha256.as_bytes(),
    )
}

/// 64 lowercase hex, not all zeros.
pub(crate) fn good_nonce(nonce: &str) -> bool {
    nonce.len() == 64
        && nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && nonce.bytes().any(|b| b != b'0')
}

pub(crate) struct Card {
    pub(crate) fields: Map<String, Value>,
    pub(crate) not_after_ms: u64,
}

/// The card, if its SHA-256 is the box's `keyset_digest` and it has not expired.
pub(crate) fn read_card(card: &[u8], keyset_digest: &str, now_ms: u64) -> Result<Card, Refused> {
    use sha2::{Digest, Sha256};
    let expected = format!("sha256:{}", hex::encode(Sha256::digest(card)));
    if !same_bytes(expected.as_bytes(), keyset_digest.as_bytes()) {
        return Err(refused("card_mismatch"));
    }
    let Ok(Value::Object(fields)) = serde_json::from_slice::<Value>(card) else {
        return Err(refused("card_mismatch"));
    };
    // Python's int: a whole JSON number (bools count as 0 and 1).
    let not_after: i128 = match fields.get("not_after") {
        Some(Value::Bool(b)) => i128::from(*b),
        Some(Value::Number(n)) if n.is_i64() => n.as_i64().map(i128::from).unwrap_or_default(),
        Some(Value::Number(n)) if n.is_u64() => n.as_u64().map(i128::from).unwrap_or_default(),
        _ => return Err(refused("card_mismatch")),
    };
    let ms = if not_after < i128::from(SECONDS_BELOW) {
        not_after * 1000
    } else {
        not_after
    };
    if ms <= i128::from(now_ms) {
        return Err(refused("card_expired"));
    }
    let not_after_ms = u64::try_from(ms).unwrap_or(u64::MAX);
    Ok(Card {
        fields,
        not_after_ms,
    })
}

/// A JSON object sent as text inside the box's answer.
fn load(text: &str) -> Result<Map<String, Value>, Refused> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(refused("bad_result")),
    }
}

/// The NVIDIA evidence list in an old box's AttestGpu body (hex of a JSON list).
fn gpu_evidences(gpu_body: &str) -> Result<Vec<Value>, Refused> {
    let body = load(gpu_body)?;
    let Some(Value::Array(bundles)) = body.get("bundles") else {
        return Err(refused("bad_result"));
    };
    for bundle in bundles {
        let Some(bundle) = bundle.as_object() else {
            continue;
        };
        let ours = bundle.get("vendor").and_then(Value::as_str) == Some("nvidia")
            && bundle.get("format").and_then(Value::as_str) == Some(GPU_FORMAT);
        if !ours {
            continue;
        }
        let evidence = match bundle.get("evidence") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(text)) => text.clone(),
            Some(_) => return Err(refused("bad_result")),
        };
        let bytes = rules::py_fromhex(&evidence).ok_or_else(|| refused("bad_result"))?;
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(Value::Array(evidences)) if !evidences.is_empty() => return Ok(evidences),
            Ok(_) => continue,
            Err(_) => return Err(refused("bad_result")),
        }
    }
    Err(refused("bad_result"))
}

/// The proof's public facts for the UI. Only text and counts; never keys.
fn facts(
    details: &Value,
    keyset_digest: &str,
    subject: &Value,
    gpu_count: usize,
    proof: &str,
    card_checked: bool,
) -> Value {
    let text = |value: Option<&Value>| {
        value
            .and_then(Value::as_str)
            .map_or(Value::Null, |s| json!(s))
    };
    let app_info = details.get("app_info");
    let key_provider = details.get("key_provider");
    let advisories = details
        .get("advisory_ids")
        .and_then(Value::as_array)
        .map(|ids| {
            ids.iter()
                .filter(|id| id.is_string())
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    json!({
        "os_image_hash": text(app_info.and_then(|a| a.get("os_image_hash"))),
        "compose_hash": text(app_info.and_then(|a| a.get("compose_hash"))),
        "app_id": text(app_info.and_then(|a| a.get("app_id"))),
        "key_provider_id": text(key_provider.and_then(|k| k.get("id"))),
        "tee_variant": text(details.get("tee_variant")),
        "tcb_status": text(details.get("tcb_status")),
        "advisory_ids": advisories,
        "keyset_digest": keyset_digest,
        "release": text(subject.get("release")),
        "model_release_id": text(subject.get("model_release_id")),
        "replica": text(subject.get("replica")),
        "manifest_hash": text(subject.get("manifest_hash")),
        "gpu_count": gpu_count,
        "gpu_proof": proof,
        "card_checked": card_checked,
        "cpu_tee": text(details.get("tee_variant")),
        "gpus": gpus_fact(gpu_count),
        "tee": true,
        "trust": "tee",
    })
}
