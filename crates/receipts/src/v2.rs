//! Receipt v2 (`"v": 2`, `"kind": "trishool-receipt"`) checks, a port of the platform's
//! `features/receipts/check_v2.py`.
//!
//! In plain words, fourteen questions in this order, stopping at the first "no":
//! format; signature (the proven box's session key signed these exact contents); attestation (that
//! key passed its hardware check before the request, unrevoked); quote (Intel TDX quote up to date,
//! debug off); compose (the box ran an allowed app); gpu (NVIDIA vouched for every GPU); release and
//! weights (the model and weights the customer's proven card names); hashes (the request and answer
//! are the ones the box signed for); e2ee (the box opened the sealed blob that was sent and sealed
//! the answer back); cache (the box kept the prompt cache apart per account); caller (the caller's
//! own signature, when there is one); TOPLOC (the proof matches what the box signed); sanity (times
//! in order). A step with nothing to compare is "skipped" and says why — never "passed".

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::codec::{b64decode_validate, fromhex};
use crate::v1::{
    Release, attestation_step, finish_ok, release_step, signature_step, times_in_order,
};
use crate::{
    Attested, Sent, Status, StepResult, eq_text, fail_at, int_of, is_int, pyjson, run_steps, truthy,
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

pub const KIND: &str = "trishool-receipt";
const STRINGS: [&str; 9] = [
    "receipt_id",
    "request_id",
    "endpoint",
    "model",
    "model_release_id",
    "weights_manifest_hash",
    "session_id",
    "key_id",
    "signature",
];
const OTHER_FIELDS: [&str; 17] = [
    "v",
    "kind",
    "method",
    "status",
    "outcome",
    "finish_reason",
    "served_at",
    "times",
    "usage",
    "req_sha256",
    "resp_sha256",
    "caller",
    "served",
    "box",
    "workload_keyset_digest",
    "e2ee",
    "toploc_commitment",
];
/// Fields a receipt may leave out: `cache` (boxes from 7 Dec) and `weights_root` (Hugging Face).
const OPTIONAL: [&str; 2] = ["cache", "weights_root"];
const CACHE_SCOPES: [&str; 3] = ["account", "account_and_customer", "none"];

pub const STEPS: [(&str, &str); 14] = [
    ("format", "Format"),
    ("signature", "Signature"),
    ("attestation", "Key in an attested session"),
    ("quote", "Intel TDX quote and TCB"),
    ("compose", "Compose hash allowed"),
    ("gpu", "GPU proof"),
    ("release", "Release allowed"),
    ("weights", "Weights hash"),
    ("hashes", "Request and response hashes"),
    ("e2ee", "End-to-end encrypted"),
    ("cache", "Cache isolation"),
    ("caller", "Caller signature"),
    ("toploc", "TOPLOC"),
    ("sanity", "Times and counts"),
];

type Outcome = (Status, String);

/// What the customer has to compare (the platform's `mine`): the exact request JSON text, the whole
/// answer JSON, and a sealed request's base64 blob.
#[derive(Debug, Clone, Default)]
pub struct Mine {
    pub request_body: Option<String>,
    pub answer: Option<Value>,
    pub request_blob: Option<String>,
}

fn chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Python's `re.match(r"^[0-9a-f]{64}$", s)` (`$` also matches before one final newline).
fn hex64(s: &str) -> bool {
    let s = s.strip_suffix('\n').unwrap_or(s);
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hex64_value(v: &Value) -> bool {
    v.as_str().is_some_and(hex64)
}

/// `^sha256:[0-9a-f]{64}$`.
fn labelled(v: &Value) -> bool {
    v.as_str()
        .and_then(|s| s.strip_prefix("sha256:"))
        .is_some_and(hex64)
}

pub fn is_v2(receipt: &Value) -> bool {
    receipt
        .get("v")
        .is_some_and(|v| is_int(v) && int_of(v) == Some(2))
}

fn exact_keys(map: &Map<String, Value>, names: &[&str]) -> bool {
    map.len() == names.len() && names.iter().all(|n| map.contains_key(*n))
}

fn exact_ints(v: &Value, names: &[&str]) -> bool {
    v.as_object().is_some_and(|m| {
        exact_keys(m, names) && names.iter().all(|n| int_of(&m[*n]).is_some_and(|i| i >= 0))
    })
}

/// Exactly {salted, scope}; salted is true for every scope but "none".
pub fn cache_well_formed(cache: &Value) -> bool {
    let Some(c) = cache.as_object() else {
        return false;
    };
    let (Some(salted), Some(scope)) = (
        c.get("salted").and_then(Value::as_bool),
        c.get("scope").and_then(Value::as_str),
    ) else {
        return false;
    };
    exact_keys(c, &["salted", "scope"])
        && CACHE_SCOPES.contains(&scope)
        && salted == (scope != "none")
}

fn non_negative_int(v: &Value) -> bool {
    int_of(v).is_some_and(|i| i >= 0)
}

pub fn is_well_formed(receipt: &Value) -> bool {
    if !is_v2(receipt) {
        return false;
    }
    let Some(r) = receipt.as_object() else {
        return false;
    };
    let required: Vec<&str> = STRINGS.iter().chain(&OTHER_FIELDS).copied().collect();
    let non_optional = r.keys().filter(|k| !OPTIONAL.contains(&k.as_str())).count();
    if non_optional != required.len() || !required.iter().all(|k| r.contains_key(*k)) {
        return false;
    }
    if r["kind"] != KIND || r["method"] != "POST" {
        return false;
    }
    if !STRINGS.iter().all(|k| r[*k].is_string()) {
        return false;
    }
    if !(non_negative_int(&r["status"]) && non_negative_int(&r["served_at"])) {
        return false;
    }
    if !(hex64_value(&r["req_sha256"]) && hex64_value(&r["resp_sha256"])) {
        return false;
    }
    for name in ["workload_keyset_digest", "toploc_commitment"] {
        if !r[name].is_null() && !labelled(&r[name]) {
            return false;
        }
    }
    if !exact_ints(
        &r["usage"],
        &["prompt_tokens", "cached_tokens", "completion_tokens"],
    ) {
        return false;
    }
    let Some(times) = r["times"].as_object() else {
        return false;
    };
    if !exact_keys(times, &["received_at", "first_token_at", "finished_at"]) {
        return false;
    }
    if !(non_negative_int(&times["received_at"]) && non_negative_int(&times["finished_at"])) {
        return false;
    }
    let first = &times["first_token_at"];
    if !first.is_null() && !non_negative_int(first) {
        return false;
    }
    if !(r["outcome"] == "completed" || r["outcome"] == "interrupted")
        || !finish_ok(&r["finish_reason"])
    {
        return false;
    }
    if r["outcome"] == "completed" && (r["finish_reason"].is_null() || first.is_null()) {
        return false;
    }
    let Some(served) = r["served"].as_object() else {
        return false;
    };
    if !(exact_keys(served, &["zdr", "tee", "trust", "sealed"])
        && served["zdr"].is_boolean()
        && served["sealed"].is_boolean()
        && served["tee"].is_string()
        && served["trust"].is_string())
    {
        return false;
    }
    let Some(boxed) = r["box"].as_object() else {
        return false;
    };
    if !(exact_keys(boxed, &["server_id", "box_release_id", "attestation_id"])
        && boxed.values().all(Value::is_string))
    {
        return false;
    }
    let caller = &r["caller"];
    if !caller.is_null()
        && !caller.as_object().is_some_and(|c| {
            exact_keys(c, &["key", "time", "nonce", "auth_sha256", "sig"])
                && c.values().all(Value::is_string)
        })
    {
        return false;
    }
    if r.get("cache").is_some_and(|c| !cache_well_formed(c)) {
        return false;
    }
    if r.get("weights_root").is_some_and(|w| !hex64_value(w)) {
        return false;
    }
    e2ee_well_formed(&r["e2ee"], served["sealed"].as_bool().unwrap_or(false))
}

fn e2ee_well_formed(e2ee: &Value, sealed: bool) -> bool {
    if e2ee.is_null() {
        return !sealed;
    }
    let hashes = [
        "kem_ct_sha256",
        "request_blob_sha256",
        "response_key_sha256",
    ];
    sealed
        && e2ee.as_object().is_some_and(|e| {
            exact_keys(
                e,
                &[
                    "scheme",
                    "e2ee_key_id",
                    "kem_ct_sha256",
                    "request_blob_sha256",
                    "response_key_sha256",
                    "response_sealed",
                ],
            ) && e["response_sealed"] == true
                && e["scheme"].is_string()
                && e["e2ee_key_id"].is_string()
                && hashes.iter().all(|h| hex64_value(&e[*h]))
        })
}

/// What the box signed: canonical JSON of every field but `signature` (sorted keys, no spaces,
/// UTF-8, integers only).
pub fn signed_bytes(receipt: &Map<String, Value>) -> Vec<u8> {
    let unsigned: Map<String, Value> = receipt
        .iter()
        .filter(|(k, _)| k.as_str() != "signature")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    pyjson::dumps(&Value::Object(unsigned)).into_bytes()
}

fn s<'a>(r: &'a Map<String, Value>, name: &str) -> &'a str {
    r.get(name).and_then(Value::as_str).unwrap_or("")
}

/// The verifier of a box admitted on the operator-attested branch (no TEE): the platform checked
/// its box key's approval, its images and its GPUs, so those rows say operator-attested.
pub const OPERATOR_ATTESTED: &str = "trishool-operator-attested-v1";
const OPERATOR: &str = "operator-attested (proved by operator)";

fn is_operator_box(a: &Attested) -> bool {
    a.verifier.as_deref() == Some(OPERATOR_ATTESTED)
}

/// The platform's rule (check_v2._quote): the receipt's trust must match how the box was
/// proved. Never skipped for a receipt that claims TEE.
fn quote_step(a: &Attested, served: &Map<String, Value>) -> Outcome {
    let operator_box = is_operator_box(a);
    let says_operator = s(served, "trust") == "operator_attested";
    if operator_box && (!says_operator || s(served, "tee") != "none") {
        return (
            Status::Failed,
            "The box was proved operator-attested (no TEE), but its receipt says TEE.".into(),
        );
    }
    if says_operator && !operator_box {
        return (
            Status::Failed,
            "The receipt says operator-attested, but the box's check was not.".into(),
        );
    }
    if operator_box {
        return (
            Status::Skipped,
            format!("No TEE: {OPERATOR}; its box key is approved by a Trishool admin."),
        );
    }
    if a.tcb_status.is_none() && a.debug_td.is_none() {
        return (
            Status::Skipped,
            "The kept check has no quote facts (a stand-in or an older record).".into(),
        );
    }
    if a.debug_td == Some(true) {
        return (
            Status::Failed,
            "The box's TDX quote says debug mode is on.".into(),
        );
    }
    // Intel firmware is information, never a failure (VarKrishin, 22 Dec, "align receipts too"):
    // the status is noted, as the platform's check and trishool-verify print it.
    let Some(tcb) = a.tcb_status.as_deref() else {
        return (
            Status::Failed,
            "The box's kept quote has no TCB status.".into(),
        );
    };
    let verifier = a
        .verifier
        .as_deref()
        .filter(|v| !v.is_empty())
        .unwrap_or("dstack-verifier");
    (
        Status::Passed,
        format!("Quote valid ({verifier}); TCB {tcb}; debug off."),
    )
}

fn compose_step(a: &Attested, allowed: &[String]) -> Outcome {
    if is_operator_box(a) {
        return (
            Status::Skipped,
            format!("No measured compose: {OPERATOR}; its images match a Trishool build."),
        );
    }
    let Some(compose) = &a.compose_hash else {
        return (
            Status::Skipped,
            "The kept check has no compose hash (a stand-in or an older record).".into(),
        );
    };
    if allowed.is_empty() {
        return (
            Status::Skipped,
            "No compose list is set here to compare with.".into(),
        );
    }
    if !allowed.contains(&compose.to_lowercase()) {
        return (
            Status::Failed,
            format!(
                "Compose {}… is not on the allowed list now.",
                chars(compose, 12)
            ),
        );
    }
    let n = compose.chars().count();
    let tail: String = compose.chars().skip(n.saturating_sub(4)).collect();
    (
        Status::Passed,
        format!("{}…{tail} is an allowed compose.", chars(compose, 8)),
    )
}

/// A non-TEE box's GPU proof: its own signed NVML report, checked by the platform. Never NRAS
/// (N64); the same words as the platform's check.
const SELF_REPORT: &str = "operator-attested, checked by platform (not hardware-signed)";

fn gpu_step(a: &Attested) -> Outcome {
    if a.gpu_proof.as_deref() == Some("self_report") {
        if a.nras_passed != Some(true) {
            return (
                Status::Failed,
                format!("The box's GPU report did not pass ({SELF_REPORT})."),
            );
        }
        let count = a.gpu_count.map_or_else(|| "None".into(), |c| c.to_string());
        let model = a.gpu_model.as_deref().unwrap_or("None");
        return (
            Status::Passed,
            format!("{count}\u{d7} {model}, {SELF_REPORT}."),
        );
    }
    if is_operator_box(a) && a.nras_passed.is_none() {
        let count = a.gpu_count.map_or_else(|| "None".into(), |c| c.to_string());
        let model = a.gpu_model.as_deref().unwrap_or("None");
        return (
            Status::Skipped,
            format!(
                "No NVIDIA evidence: {OPERATOR}; {count} {model} as the box reported them, \
                 matched to its box type."
            ),
        );
    }
    let Some(passed) = a.nras_passed else {
        return (
            Status::Skipped,
            "The kept check has no GPU proof (a stand-in or an older record).".into(),
        );
    };
    let count = a.gpu_count.map_or_else(|| "None".into(), |c| c.to_string());
    let model = a.gpu_model.as_deref().unwrap_or("None");
    if a.gpu_proof.as_deref() == Some("boot_record") {
        if !passed {
            return (
                Status::Failed,
                "The box's boot GPU record did not pass every GPU.".into(),
            );
        }
        return (
            Status::Passed,
            format!(
                "{count} of {count} {model}s passed NVIDIA's check at boot (dstack's boot record, measured \
                 in RTMR3); not a fresh GPU signature."
            ),
        );
    }
    if !passed {
        return (
            Status::Failed,
            "NVIDIA NRAS did not pass every GPU in the box's proof.".into(),
        );
    }
    (
        Status::Passed,
        format!("NVIDIA NRAS: {count} of {count} {model}s passed."),
    )
}

/// (model_release_id, weights_manifest_hash) from each `trishool.model-weights` RTMR3 event payload
/// (hex of JSON); unreadable payloads are left out.
pub fn measured_weights(events: &[String]) -> Vec<(String, String)> {
    events
        .iter()
        .filter_map(|payload| {
            let value: Value = serde_json::from_slice(&fromhex(payload)?).ok()?;
            let release = value.get("model_release_id")?.as_str()?;
            let manifest = value.get("weights_manifest_hash")?.as_str()?;
            Some((release.to_string(), manifest.to_string()))
        })
        .collect()
}

fn weights_step(r: &Map<String, Value>, release: &Release, attested: Option<&Attested>) -> Outcome {
    if let (Some(root), Some(published)) = (
        r.get("weights_root").and_then(Value::as_str),
        release.merkle_root.as_deref(),
    ) && !published.is_empty()
        && !eq_text(root, published)
    {
        return (
            Status::Failed,
            "The box loaded weights whose Merkle root differs from the one we published for this release."
                .into(),
        );
    }
    let lowered = s(r, "weights_manifest_hash").to_lowercase();
    let claimed = lowered.strip_prefix("sha256:").unwrap_or(&lowered);
    let expected: Vec<String> = [
        release.manifest_sha256.as_deref(),
        release.box_manifest_sha256.as_deref(),
    ]
    .into_iter()
    .flatten()
    .filter(|h| !h.is_empty())
    .map(str::to_lowercase)
    .collect();
    if !expected.is_empty() && !expected.iter().any(|h| eq_text(h, claimed)) {
        return (
            Status::Failed,
            "The box loaded weights whose manifest differs from the one we published.".into(),
        );
    }
    let measured = attested
        .map(|a| measured_weights(&a.weights_events))
        .unwrap_or_default();
    let in_quote = if measured.is_empty() {
        ""
    } else {
        let named = (
            s(r, "model_release_id").to_string(),
            s(r, "weights_manifest_hash").to_string(),
        );
        if !measured.contains(&named) {
            return (
                Status::Failed,
                "The weights the box measured into its quote (RTMR3) are not the ones this receipt names.".into(),
            );
        }
        " and measured them into its TDX quote (RTMR3 event trishool.model-weights)"
    };
    let Some(manifest) = release.manifest_sha256.as_deref().filter(|m| !m.is_empty()) else {
        if !in_quote.is_empty() {
            return (
                Status::Passed,
                format!("The box loaded manifest {}…{in_quote}.", chars(claimed, 12)),
            );
        }
        return (
            Status::Skipped,
            "This release has no published weights manifest, so there is nothing to compare."
                .into(),
        );
    };
    let note = if in_quote.is_empty() {
        "; the proof this receipt names has no RTMR3 weights event (older box image, or a proof from before \
         the load)"
    } else {
        in_quote
    };
    (
        Status::Passed,
        format!(
            "The box loaded the weights we published (manifest {}…){note}.",
            chars(manifest, 12)
        ),
    )
}

fn e2ee_step(r: &Map<String, Value>, e2e_key_sha256: Option<&str>, mine: &Mine) -> Outcome {
    let Some(e2ee) = r["e2ee"].as_object() else {
        return (
            Status::Skipped,
            "Not a sealed request: it was sent readable, over TLS to the gateway.".into(),
        );
    };
    if let Some(blob) = &mine.request_blob {
        let Some(raw) = b64decode_validate(blob) else {
            return (
                Status::Failed,
                "The sealed request you pasted is not standard base64.".into(),
            );
        };
        if e2ee["request_blob_sha256"] != hex::encode(Sha256::digest(&raw)) {
            return (
                Status::Failed,
                "The box opened a different sealed blob from the one you sent.".into(),
            );
        }
    }
    let attested_key = chars(e2e_key_sha256.unwrap_or(""), 32);
    let key_note = if !attested_key.is_empty()
        && e2ee["e2ee_key_id"] == format!("mlkem768:{attested_key}").as_str()
    {
        "with the end-to-end key the box declared when it joined"
    } else {
        "with a rotated end-to-end key; check it against the box's current card"
    };
    let matched = if mine.request_blob.is_some() {
        " and matches the blob you sent"
    } else {
        ""
    };
    (
        Status::Passed,
        format!(
            "The box signed that it opened this sealed blob{matched} {key_note}, and sealed the answer to your key."
        ),
    )
}

/// Never "passed" unless the box signed that it salted the cache. A receipt that says nothing, or
/// says "none", is "skipped" with why: the answer is still genuine.
fn cache_step(r: &Map<String, Value>) -> Outcome {
    let Some(cache) = r.get("cache") else {
        return (
            Status::Skipped,
            "This box's image does not state how it salted the prompt cache (an image from before 7 Dec).".into(),
        );
    };
    let scope = cache.get("scope").and_then(Value::as_str).unwrap_or("");
    if scope == "none" {
        return (
            Status::Skipped,
            "Not salted: the box signed that this request reached the engine without a cache salt, so its \
             cached prompt was not kept apart from other accounts'."
                .into(),
        );
    }
    let narrowed = if scope == "account_and_customer" {
        ", mixed with the salt you sealed, so only your requests with that same salt share it"
    } else {
        ""
    };
    (
        Status::Passed,
        format!(
            "Per account: the box salted the engine's prompt cache with your account's salt{narrowed}. Another \
             account cannot reuse or time your cached prompts."
        ),
    )
}

/// `resp_sha256` from an answer as the customer has it: the message text (or every streamed piece
/// joined), "\n", then the canonical JSON of the tool calls (`[]` if none). None when the tool calls
/// are not the shape Python reads (Python would raise).
pub fn answer_sha256(text: &str, tool_calls: Option<&Value>) -> Option<String> {
    let calls: Vec<Value> = match tool_calls {
        Some(v) if truthy(v) => {
            let list = v.as_array()?;
            list.iter()
                .enumerate()
                .map(|(index, call)| {
                    let call = call.as_object()?;
                    let function = match call.get("function") {
                        Some(f) if truthy(f) => f.as_object()?.clone(),
                        _ => Map::new(),
                    };
                    let get =
                        |m: &Map<String, Value>, k: &str, d: Value| m.get(k).cloned().unwrap_or(d);
                    let mut f = Map::new();
                    f.insert("name".into(), get(&function, "name", Value::from("")));
                    f.insert(
                        "arguments".into(),
                        get(&function, "arguments", Value::from("")),
                    );
                    let mut out = Map::new();
                    out.insert("index".into(), get(call, "index", Value::from(index)));
                    out.insert("id".into(), get(call, "id", Value::from("")));
                    out.insert("type".into(), get(call, "type", Value::from("function")));
                    out.insert("function".into(), Value::Object(f));
                    Some(Value::Object(out))
                })
                .collect::<Option<Vec<_>>>()?
        }
        _ => Vec::new(),
    };
    let mut input = text.as_bytes().to_vec();
    input.push(b'\n');
    input.extend_from_slice(pyjson::dumps(&Value::Array(calls)).as_bytes());
    Some(hex::encode(Sha256::digest(&input)))
}

/// The hash of an answer JSON as the platform reads it:
/// `answer.choices[0].message.content` (or "") and its `tool_calls`. None when Python would raise.
fn answer_hash_of(answer: &Map<String, Value>) -> Option<String> {
    let choices = answer.get("choices").filter(|c| truthy(c));
    let first = match choices {
        None => Value::Object(Map::new()),
        Some(Value::Array(list)) => list.first().cloned().unwrap_or(Value::Null),
        Some(_) => return None,
    };
    let first = if truthy(&first) {
        first
    } else {
        Value::Object(Map::new())
    };
    let message = first
        .as_object()?
        .get("message")
        .filter(|m| truthy(m))
        .cloned()
        .unwrap_or(Value::Object(Map::new()));
    let message = message.as_object()?;
    let text = match message.get("content") {
        Some(c) if truthy(c) => c.as_str()?,
        _ => "",
    };
    answer_sha256(text, message.get("tool_calls"))
}

fn hashes_step(r: &Map<String, Value>, mine: &Mine) -> Outcome {
    let request = mine.request_body.as_deref();
    let answer = mine.answer.as_ref().filter(|a| !a.is_null());
    let answer_obj = answer.and_then(Value::as_object);
    if request.is_none() && answer_obj.is_none() {
        return (
            Status::Skipped,
            "Paste the request body you sent and the answer you got to compare them.".into(),
        );
    }
    if let Some(request) = request
        && r["req_sha256"] != hex::encode(Sha256::digest(request.as_bytes()))
    {
        return (
            Status::Failed,
            "The request the box signed for is not the request you pasted.".into(),
        );
    }
    if let Some(answer) = answer_obj {
        let Some(hash) = answer_hash_of(answer) else {
            return (
                Status::Failed,
                "The answer could not be read to compare it with what the box signed.".into(),
            );
        };
        if r["resp_sha256"] != hash {
            return (
                Status::Failed,
                "The answer you pasted is not the answer the box signed.".into(),
            );
        }
    }
    let parts: Vec<&str> = [("request", request.is_some()), ("answer", answer.is_some())]
        .into_iter()
        .filter_map(|(part, given)| given.then_some(part))
        .collect();
    (
        Status::Passed,
        format!("Your {} match what the box signed.", parts.join(" and ")),
    )
}

fn caller_step(r: &Map<String, Value>) -> Outcome {
    let Some(caller) = r["caller"].as_object() else {
        return (
            Status::Skipped,
            "The request was not signed by the caller.".into(),
        );
    };
    if r["served"]["sealed"] == true {
        return (
            Status::Skipped,
            "Signed by the caller; a sealed request's signed body hash is the sealed body's, so check it on \
             your side."
                .into(),
        );
    }
    let c = |k: &str| caller.get(k).and_then(Value::as_str).unwrap_or("");
    let signed = [
        "trishool-caller-v1",
        c("key"),
        c("time"),
        c("nonce"),
        s(r, "endpoint"),
        c("auth_sha256"),
        s(r, "req_sha256"),
    ]
    .join("|");
    let ok = (|| {
        let key: [u8; 32] = fromhex(c("key"))?.try_into().ok()?;
        let key = VerifyingKey::from_bytes(&key).ok()?;
        let sig = Signature::from_slice(&fromhex(c("sig"))?).ok()?;
        key.verify(signed.as_bytes(), &sig).ok()
    })();
    if ok.is_none() {
        return (
            Status::Failed,
            "The caller signature in the receipt does not verify.".into(),
        );
    }
    (
        Status::Passed,
        format!(
            "Signed by caller key {}… for this exact request.",
            chars(c("key"), 16)
        ),
    )
}

/// What the box signs as `toploc_commitment`: "sha256:" + SHA-256 of the `proof` member's
/// canonical JSON.
pub fn proof_commitment(proof: &Value) -> String {
    format!(
        "sha256:{}",
        hex::encode(Sha256::digest(pyjson::dumps(proof).as_bytes()))
    )
}

/// The answer's `proof` against the signed commitment. Never "passed": that the activations match
/// needs the prefill re-run on a GPU.
fn toploc_step(r: &Map<String, Value>, mine: &Mine) -> Outcome {
    let Some(toploc) = r["toploc_commitment"].as_str() else {
        return (
            Status::Skipped,
            "No TOPLOC proof was asked for on this request.".into(),
        );
    };
    let proof = mine
        .answer
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|a| a.get("proof"))
        .filter(|p| !p.is_null());
    let Some(proof) = proof else {
        return (
            Status::Skipped,
            format!(
                "TOPLOC commitment {}…; paste the whole answer to compare its proof.",
                chars(toploc, 20)
            ),
        );
    };
    if !eq_text(&proof_commitment(proof), toploc) {
        return (
            Status::Failed,
            "The answer's TOPLOC proof is not the one the box signed.".into(),
        );
    }
    (
        Status::Skipped,
        "The answer's TOPLOC proof is the one the box signed. That the model computed it needs the prefill \
         re-run on a GPU: scripts/toploc_verify.py."
            .into(),
    )
}

fn sanity_step(r: &Map<String, Value>) -> Outcome {
    if let Some(failed) = times_in_order(&r["times"]) {
        return failed;
    }
    if int_of(&r["served_at"]) != int_of(&r["times"]["finished_at"]) {
        return (Status::Failed, "served_at is not the finish time.".into());
    }
    (
        Status::Passed,
        "Received ≤ first token ≤ finished; no negative counts.".into(),
    )
}

/// Every v2 check, in order. `e2e_key_sha256` is the box's declared end-to-end key hash when known;
/// `allowed_compose` the allowed compose hashes (lowercase); empty = not compared.
pub fn check(
    receipt: &Value,
    attested: Option<&Attested>,
    release: Option<&Release>,
    e2e_key_sha256: Option<&str>,
    mine: &Mine,
    allowed_compose: &[String],
) -> Vec<StepResult> {
    let mut outcomes: Vec<Outcome> = Vec::new();
    match receipt.as_object().filter(|_| is_well_formed(receipt)) {
        None => outcomes.push((
            Status::Failed,
            "This is not a trishool-receipt v2: a field is missing, extra or of the wrong type."
                .into(),
        )),
        Some(r) => {
            outcomes.push((
                Status::Passed,
                "Every field of a trishool-receipt v2 is there, with the right types.".into(),
            ));
            outcomes.push(signature_step(
                s(r, "key_id"),
                s(r, "signature"),
                &signed_bytes(r),
                attested,
                "No kept hardware check has this receipt's attestation ID.",
            ));
            let boxed = r["box"].as_object().cloned().unwrap_or_default();
            if let Some(a) = attested {
                let times = r["times"].as_object().cloned().unwrap_or_default();
                outcomes.push(attestation_step(s(&boxed, "attestation_id"), &times, a));
                let served = r["served"].as_object().cloned().unwrap_or_default();
                outcomes.push(quote_step(a, &served));
                outcomes.push(compose_step(a, allowed_compose));
                outcomes.push(gpu_step(a));
            }
            outcomes.push(release_step(
                s(r, "model_release_id"),
                s(&boxed, "box_release_id"),
                release,
            ));
            if let Some(release) = release {
                outcomes.push(weights_step(r, release, attested));
            }
            outcomes.push(hashes_step(r, mine));
            outcomes.push(e2ee_step(r, e2e_key_sha256, mine));
            outcomes.push(cache_step(r));
            outcomes.push(caller_step(r));
            outcomes.push(toploc_step(r, mine));
            outcomes.push(sanity_step(r));
        }
    }
    run_steps(&STEPS, outcomes)
}

/// What a customer's proxy checks on a sealed answer's v2 receipt, trusting Trishool for nothing it
/// can't recompute: release and weights against the card it proved the box with, the blob and
/// plaintext it sealed, the key it asked the answer sealed to, and the answer it opened.
pub fn check_for_customer(
    receipt: &Value,
    attested: Option<&Attested>,
    subject: &Value,
    proven_server: &str,
    sent: &Sent,
) -> Vec<StepResult> {
    check_for_customer_with_compose(receipt, attested, subject, proven_server, sent, &[])
}

/// [`check_for_customer`] with the customer's allowed compose hashes (lowercase hex, no `0x`).
pub fn check_for_customer_with_compose(
    receipt: &Value,
    attested: Option<&Attested>,
    subject: &Value,
    proven_server: &str,
    sent: &Sent,
    allowed_compose: &[String],
) -> Vec<StepResult> {
    let release = (receipt.is_object()
        && subject.get("model_release_id") == receipt.get("model_release_id"))
    .then(|| {
        let manifest = subject.get("manifest_hash").and_then(Value::as_str);
        Release {
            name: subject
                .get("model_release_id")
                .map_or_else(|| "None".into(), crate::py_str),
            model_id: "The box's proven card names".into(),
            state: "live".into(),
            manifest_sha256: manifest.map(|m| m.strip_prefix("sha256:").unwrap_or(m).to_string()),
            box_manifest_sha256: None,
            merkle_root: None,
        }
    });
    let mine = Mine {
        request_body: None,
        answer: sent.answer.clone(),
        request_blob: sent.request_blob_b64.clone(),
    };
    let results = check(
        receipt,
        attested,
        release.as_ref(),
        None,
        &mine,
        allowed_compose,
    );
    let Some(r) = receipt.as_object().filter(|_| is_well_formed(receipt)) else {
        return results;
    };
    if results.iter().any(|x| x.status == Status::Failed.as_str()) {
        return results;
    }
    let mut problems: Vec<(&str, &str)> = Vec::new();
    if r["box"]["server_id"] != proven_server {
        problems.push((
            "attestation",
            "This receipt is from another box than the one you proved.",
        ));
    }
    if let Some(plaintext) = &sent.plaintext
        && r["req_sha256"] != hex::encode(Sha256::digest(plaintext))
    {
        problems.push((
            "hashes",
            "The box signed for another request than the one you sealed.",
        ));
    }
    if let Some(key) = &sent.response_key {
        let want = r["e2ee"].get("response_key_sha256");
        if want.and_then(Value::as_str) != Some(hex::encode(Sha256::digest(key)).as_str()) {
            problems.push((
                "e2ee",
                "The box sealed the answer to another key than yours.",
            ));
        }
    }
    let Some((step, why)) = problems.first() else {
        return results;
    };
    match results.iter().position(|x| x.step == *step) {
        Some(index) => fail_at(results, index, why),
        None => results,
    }
}
