//! Operator-attested boxes (no TEE), checked against the shared vectors `operator_attested_v1.json`
//! (fixed test seeds: box 0x11…, operator 0x33…). Every refusal first, then the pass.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use trishool_attest::{
    ApprovedRelease, BoxFut, CpuVerifier, GpuVerifier, OPERATOR_FORMAT, Refused, Trust, canonical,
    check, check_operator_attested, is_operator_attested, statement, verify_box_signature,
};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../vectors/operator_attested_v1.json")).expect("json")
}

fn s(v: &Value, key: &str) -> String {
    v[key].as_str().expect("string field").to_string()
}

fn seed(name: &str) -> SigningKey {
    let raw: [u8; 32] = hex::decode(s(&vectors(), name))
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    SigningKey::from_bytes(&raw)
}

fn operator_key() -> String {
    s(&vectors(), "operator_public_key")
}

fn op_card() -> Value {
    vectors()["operator_card"].clone()
}

fn server_id() -> String {
    s(&op_card(), "server_id")
}

/// Inside the vector card's hour.
fn now_ms() -> u64 {
    op_card()["issued_at_ms"].as_u64().expect("ms") + 60_000
}

const NONCE: &str = "1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988";

/// The box's keyset card (what the TEE path checks too): its SHA-256 is keyset_digest.
fn keyset_card() -> Vec<u8> {
    let not_after = now_ms() / 1000 + 7200;
    json!({"e2e_key": "e2e-key-text", "receipt_key": "receipt-key-text", "not_after": not_after,
        "subject": {"release": "night12", "model_release_id": "rel-1"}})
    .to_string()
    .into_bytes()
}

fn digest(card: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(card)))
}

/// A operator-attested answer signed by the vector's box key for `nonce`.
fn answer(nonce: &str) -> Value {
    let kd = digest(&keyset_card());
    let sig = seed("box_private_seed_hex").sign(&statement(&kd, nonce));
    json!({
        "attestation": "", "info": "{}", "gpu": "", "keyset_digest": kd,
        "card": String::from_utf8(keyset_card()).expect("utf8"),
        "operator_attested": {"format": OPERATOR_FORMAT, "box_key": s(&vectors()["customer_attest"], "box_key"),
            "sig": URL_SAFE_NO_PAD.encode(sig.to_bytes())},
    })
}

/// The vector card with `change` applied, re-signed with the operator seed.
fn resigned(change: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Value {
    let mut card = op_card().as_object().expect("object").clone();
    card.remove("sig");
    change(&mut card);
    let sig = seed("operator_private_seed_hex")
        .sign(&canonical(&Value::Object(card.clone())).expect("canonical"));
    card.insert("sig".into(), json!(URL_SAFE_NO_PAD.encode(sig.to_bytes())));
    Value::Object(card)
}

fn run(
    answer: &Value,
    card: &Value,
    key: Option<&str>,
    server: &str,
    now: u64,
) -> Result<trishool_attest::Verdict, Refused> {
    check_operator_attested(answer, NONCE, &keyset_card(), card, key, server, now)
}

fn code(r: Result<trishool_attest::Verdict, Refused>) -> String {
    r.expect_err("must refuse").code
}

// ---------------------------------------------------------------- the shared vectors

#[test]
fn the_vector_box_signature_is_over_the_aci_statement_bytes() {
    let v = vectors()["customer_attest"].clone();
    let bytes = statement(&s(&v, "keyset_digest"), &s(&v, "nonce"));
    assert_eq!(hex::encode(&bytes), s(&v, "statement_hex"));
    verify_box_signature(
        &s(&v, "box_key"),
        &s(&v, "sig"),
        &s(&v, "keyset_digest"),
        &s(&v, "nonce"),
    )
    .expect("vector signature verifies");
    // The same signature for another nonce is a replay.
    let other = "e".repeat(64);
    assert_eq!(
        verify_box_signature(
            &s(&v, "box_key"),
            &s(&v, "sig"),
            &s(&v, "keyset_digest"),
            &other
        )
        .unwrap_err()
        .code,
        "bad_box_signature"
    );
}

#[test]
fn the_vector_operator_card_verifies_with_the_pinned_key() {
    let key = operator_key();
    let pinned = ed25519_dalek::VerifyingKey::from_bytes(
        &URL_SAFE_NO_PAD
            .decode(&key)
            .expect("b64")
            .try_into()
            .expect("32"),
    )
    .expect("key");
    assert_eq!(
        pinned.to_bytes(),
        seed("operator_private_seed_hex").verifying_key().to_bytes()
    );
    let card = trishool_attest::check_operator_card(&op_card(), &pinned, &server_id(), now_ms())
        .expect("vector card passes");
    assert_eq!(card.box_key, s(&vectors()["customer_attest"], "box_key"));
    assert_eq!(card.gpu_count, 1);
    // Re-signing the unchanged vector reproduces its signature byte for byte (canonical JSON).
    assert_eq!(resigned(|_| {})["sig"], op_card()["sig"]);
}

// ---------------------------------------------------------------- refusals

#[test]
fn no_pinned_operator_key_is_refused_never_trusted_on_first_use() {
    let a = answer(NONCE);
    assert_eq!(
        code(run(&a, &op_card(), None, &server_id(), now_ms())),
        "operator_key_unset"
    );
    assert_eq!(
        code(run(&a, &op_card(), Some("  "), &server_id(), now_ms())),
        "operator_key_unset"
    );
    assert_eq!(
        code(run(
            &a,
            &op_card(),
            Some("not-a-key"),
            &server_id(),
            now_ms()
        )),
        "operator_key_invalid"
    );
}

#[test]
fn a_card_signed_by_another_key_is_refused() {
    let other = URL_SAFE_NO_PAD.encode(seed("box_private_seed_hex").verifying_key().to_bytes());
    let a = answer(NONCE);
    assert_eq!(
        code(run(&a, &op_card(), Some(&other), &server_id(), now_ms())),
        "operator_card_invalid"
    );
}

#[test]
fn a_tampered_card_is_refused() {
    let mut card = op_card();
    card["gpu"]["count"] = json!(8);
    let a = answer(NONCE);
    assert_eq!(
        code(run(
            &a,
            &card,
            Some(&operator_key()),
            &server_id(),
            now_ms()
        )),
        "operator_card_invalid"
    );
    let mut unsigned = op_card();
    unsigned.as_object_mut().expect("object").remove("sig");
    assert_eq!(
        code(run(
            &a,
            &unsigned,
            Some(&operator_key()),
            &server_id(),
            now_ms()
        )),
        "operator_card_invalid"
    );
    assert_eq!(
        code(run(
            &a,
            &json!("card"),
            Some(&operator_key()),
            &server_id(),
            now_ms()
        )),
        "operator_card_invalid"
    );
}

#[test]
fn a_signed_card_with_the_wrong_purpose_tee_or_trust_is_refused() {
    let a = answer(NONCE);
    for (field, value) in [
        ("purpose", json!("trishool.something_else.v1")),
        ("tee", json!("tdx")),
        ("trust", json!("tee")),
        ("box_key_sha256", json!("00".repeat(32))),
        ("not_after_ms", json!("soon")),
    ] {
        let card = resigned(|c| {
            c.insert(field.into(), value.clone());
        });
        assert_eq!(
            code(run(
                &a,
                &card,
                Some(&operator_key()),
                &server_id(),
                now_ms()
            )),
            "operator_card_invalid",
            "{field}"
        );
    }
    // A float can't be signed canonically: refused before any signature is trusted.
    let mut floaty = op_card();
    floaty["extra"] = json!(1.5);
    assert_eq!(
        code(run(
            &a,
            &floaty,
            Some(&operator_key()),
            &server_id(),
            now_ms()
        )),
        "operator_card_invalid"
    );
}

#[test]
fn an_expired_card_is_refused() {
    let a = answer(NONCE);
    let after = op_card()["not_after_ms"].as_u64().expect("ms");
    assert_eq!(
        code(run(
            &a,
            &op_card(),
            Some(&operator_key()),
            &server_id(),
            after
        )),
        "operator_card_expired"
    );
    assert_eq!(
        code(run(
            &a,
            &op_card(),
            Some(&operator_key()),
            &server_id(),
            after + 1
        )),
        "operator_card_expired"
    );
}

#[test]
fn a_card_valid_for_more_than_an_hour_or_issued_in_the_future_is_refused() {
    // Cards live 1 h from issue (contract section 9): a longer-lived card would outlast a revoke.
    let a = answer(NONCE);
    let issued = op_card()["issued_at_ms"].as_u64().expect("ms");
    let key = operator_key();
    let long = resigned(|c| {
        c.insert("not_after_ms".into(), json!(issued + 3_600_001));
    });
    assert_eq!(
        code(run(&a, &long, Some(&key), &server_id(), now_ms())),
        "operator_card_invalid"
    );
    let no_issue = resigned(|c| {
        c.remove("issued_at_ms");
    });
    assert_eq!(
        code(run(&a, &no_issue, Some(&key), &server_id(), now_ms())),
        "operator_card_invalid"
    );
    let backwards = resigned(|c| {
        c.insert("issued_at_ms".into(), json!(issued + 3_600_000));
    });
    assert_eq!(
        code(run(&a, &backwards, Some(&key), &server_id(), now_ms())),
        "operator_card_invalid"
    );
    // Issued a year ahead with a 1 h life: refused now, not held for a year.
    let year = 365 * 24 * 3_600_000_u64;
    let future = resigned(|c| {
        c.insert("issued_at_ms".into(), json!(issued + year));
        c.insert("not_after_ms".into(), json!(issued + year + 3_600_000));
    });
    assert_eq!(
        code(run(&a, &future, Some(&key), &server_id(), now_ms())),
        "operator_card_invalid"
    );
    // Exactly 1 h, and a few minutes of clock skew, still pass.
    let skewed = resigned(|c| {
        c.insert("issued_at_ms".into(), json!(now_ms() + 120_000));
        c.insert("not_after_ms".into(), json!(now_ms() + 120_000 + 3_600_000));
    });
    assert!(run(&a, &skewed, Some(&key), &server_id(), now_ms()).is_ok());
    assert!(run(&a, &op_card(), Some(&key), &server_id(), now_ms()).is_ok());
}

#[test]
fn a_card_for_another_server_is_refused() {
    let a = answer(NONCE);
    assert_eq!(
        code(run(
            &a,
            &op_card(),
            Some(&operator_key()),
            "0193a000-0000-7000-8000-000000000002",
            now_ms()
        )),
        "operator_card_wrong_box"
    );
    assert_eq!(
        code(run(&a, &op_card(), Some(&operator_key()), "", now_ms())),
        "operator_card_wrong_box"
    );
}

#[test]
fn a_box_key_the_card_does_not_name_is_refused() {
    let stranger = SigningKey::from_bytes(&[0x44; 32]);
    let mut a = answer(NONCE);
    let kd = s(&a, "keyset_digest");
    a["operator_attested"]["box_key"] =
        json!(URL_SAFE_NO_PAD.encode(stranger.verifying_key().to_bytes()));
    a["operator_attested"]["sig"] =
        json!(URL_SAFE_NO_PAD.encode(stranger.sign(&statement(&kd, NONCE)).to_bytes()));
    assert_eq!(
        code(run(
            &a,
            &op_card(),
            Some(&operator_key()),
            &server_id(),
            now_ms()
        )),
        "box_key_mismatch"
    );
}

#[test]
fn a_signature_for_another_nonce_or_keyset_is_refused() {
    let replay = answer(&"a".repeat(64));
    assert_eq!(
        code(run(
            &replay,
            &op_card(),
            Some(&operator_key()),
            &server_id(),
            now_ms()
        )),
        "bad_box_signature"
    );
    let mut garbled = answer(NONCE);
    garbled["operator_attested"]["sig"] = json!("not-a-signature");
    assert_eq!(
        code(run(
            &garbled,
            &op_card(),
            Some(&operator_key()),
            &server_id(),
            now_ms()
        )),
        "bad_box_signature"
    );
}

#[test]
fn a_keyset_card_that_is_not_the_signed_digest_is_refused() {
    let mut a = answer(NONCE);
    let kd = digest(b"{\"e2e_key\":\"someone-else\"}");
    a["keyset_digest"] = json!(kd);
    a["operator_attested"]["sig"] = json!(
        URL_SAFE_NO_PAD.encode(
            seed("box_private_seed_hex")
                .sign(&statement(&kd, NONCE))
                .to_bytes()
        )
    );
    assert_eq!(
        code(run(
            &a,
            &op_card(),
            Some(&operator_key()),
            &server_id(),
            now_ms()
        )),
        "card_mismatch"
    );
}

#[test]
fn a_malformed_operator_attested_claim_or_nonce_is_refused() {
    for change in [
        json!({"format": "other", "box_key": "x", "sig": "y"}),
        json!({"box_key": "x"}),
        json!("x"),
    ] {
        let mut a = answer(NONCE);
        a["operator_attested"] = change;
        assert_eq!(
            code(run(
                &a,
                &op_card(),
                Some(&operator_key()),
                &server_id(),
                now_ms()
            )),
            "bad_result"
        );
    }
    let a = answer(NONCE);
    let r = check_operator_attested(
        &a,
        "ABC",
        &keyset_card(),
        &op_card(),
        Some(&operator_key()),
        &server_id(),
        now_ms(),
    );
    assert_eq!(code(r), "bad_nonce");
}

struct NeverCalled;

impl CpuVerifier for NeverCalled {
    fn verify<'a>(&'a self, _: &'a str) -> BoxFut<'a, Result<Value, Refused>> {
        panic!("the TEE checker must never see an operator-attested answer")
    }
}

impl GpuVerifier for NeverCalled {
    fn verify<'a>(&'a self, _: &'a [Value], _: &'a str) -> BoxFut<'a, Result<Vec<Value>, Refused>> {
        panic!("the TEE checker must never see an operator-attested answer")
    }
}

#[tokio::test]
async fn the_tee_path_refuses_a_operator_attested_answer_without_running() {
    let a = answer(NONCE);
    assert!(is_operator_attested(&a));
    let release = ApprovedRelease {
        os_image_hash: "aa".into(),
        compose_hashes: vec!["bb".into()],
        app_id: "cc".into(),
        key_provider_id: "dd".into(),
        tee_variants: vec![],
        tcb_statuses: vec![],
    };
    let r = check(
        &a,
        NONCE,
        Some(&keyset_card()),
        &release,
        &NeverCalled,
        &NeverCalled,
        now_ms(),
    )
    .await;
    assert_eq!(r.unwrap_err().code, "operator_attested_box");
    let mut plain = a.clone();
    plain["operator_attested"] = Value::Null;
    assert!(!is_operator_attested(&plain));
}

// ---------------------------------------------------------------- the pass

#[test]
fn a_good_operator_attested_box_passes_as_operator_attested_never_as_tee() {
    let v = run(
        &answer(NONCE),
        &op_card(),
        Some(&operator_key()),
        &server_id(),
        now_ms(),
    )
    .expect("passes");
    assert_eq!(v.trust, Trust::OperatorAttested);
    assert!(!v.trust.is_tee());
    assert_eq!(v.e2e_key.as_deref(), Some("e2e-key-text"));
    assert_eq!(v.receipt_key.as_deref(), Some("receipt-key-text"));
    assert_eq!(v.gpu_count, 1);
    assert_eq!(v.tcb_status, None);
    // Reuse ends with the operator card (1 h), not the keyset card (2 h).
    assert_eq!(v.not_after_ms, op_card()["not_after_ms"].as_u64());
    assert_eq!(v.facts["tee"], json!(false));
    assert_eq!(
        v.facts["trust_label"],
        json!("operator-attested (proved by operator)")
    );
    // No hardware or Phala ACI verdict is ever reported as passed for such a box.
    assert_eq!(v.facts["hardware_proof"], json!("not_applicable"));
    assert_eq!(v.facts["aci_verifier"], json!("not_applicable"));
    assert_eq!(v.subject["release"], json!("night12"));
    // The four facts: no CPU TEE, the GPUs the operator card names, non-TEE, operator trust.
    assert_eq!(v.facts["cpu_tee"], json!("none"));
    assert_eq!(v.facts["gpus"], json!(1));
    assert_eq!(v.facts["trust"], json!("operator_attested"));
    assert_eq!(
        v.hardware_line(),
        "CPU TEE: none · GPUs: 1 · non-TEE · trust: operator_attested"
    );
}
