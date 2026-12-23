//! Port of the platform's tests/unit/features/receipts/test_check_v2.py: the Go-signed shared
//! vector verifies here; the honest receipt passes; tampering, a wrong box proof, wrong bytes, a bad
//! caller signature and a sealed receipt without its proof each fail the right check.
#![allow(clippy::unwrap_used)]

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use trishool_receipts::v2::{self, Mine};
use trishool_receipts::{Attested, Release, Sent, StepResult, is_verified, key_id};

const BODY: &str = r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#;

fn sha(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn answer() -> Value {
    json!({"choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello"}}]})
}

fn blob() -> String {
    STANDARD.encode([0u8; 1200])
}

fn caller_key() -> SigningKey {
    SigningKey::from_bytes(&[0u8; 32])
}

fn sign(receipt: Map<String, Value>, signer: &SigningKey) -> Value {
    let mut receipt = receipt;
    receipt.remove("signature");
    receipt.insert(
        "key_id".into(),
        json!(key_id(&signer.verifying_key().to_bytes())),
    );
    let sig = sign_with(signer, &v2::signed_bytes(&receipt));
    receipt.insert("signature".into(), json!(sig));
    Value::Object(receipt)
}

fn base(sealed: bool) -> Value {
    let times = json!({
        "received_at": RECEIVED_MS,
        "first_token_at": RECEIVED_MS + 300,
        "finished_at": RECEIVED_MS + 2000,
    });
    let mut r = json!({
        "v": 2,
        "kind": "trishool-receipt",
        "receipt_id": format!("rcpt-01JF{}", "0".repeat(22)),
        "request_id": format!("chatcmpl-{}", "0".repeat(32)),
        "endpoint": "/v1/chat/completions",
        "method": "POST",
        "status": 200,
        "outcome": "completed",
        "finish_reason": "stop",
        "served_at": RECEIVED_MS + 2000,
        "times": times,
        "model": "m",
        "model_release_id": "01960000-0000-7000-8000-0000000000aa",
        "weights_manifest_hash": format!("sha256:{}", "cd".repeat(32)),
        "usage": {"prompt_tokens": 12, "cached_tokens": 0, "completion_tokens": 2},
        "req_sha256": sha(BODY.as_bytes()),
        "resp_sha256": trishool_receipts::answer_sha256("Hello", None).unwrap(),
        "caller": null,
        "served": {"zdr": true, "tee": "tdx+h100-cc", "trust": "hardware", "sealed": sealed},
        "box": {"server_id": "s-1", "box_release_id": "r42", "attestation_id": attestation_id()},
        "session_id": format!("sha256:{}", attestation_id()),
        "workload_keyset_digest": null,
        "e2ee": null,
        "toploc_commitment": null,
    });
    if sealed {
        r["e2ee"] = json!({
            "scheme": "mlkem768-hkdf-sha256-chacha20poly1305-gzip",
            "e2ee_key_id": format!("mlkem768:{}", "ab".repeat(16)),
            "kem_ct_sha256": sha(&[0u8; 1088]),
            "request_blob_sha256": sha(&[0u8; 1200]),
            "response_key_sha256": "ef".repeat(32),
            "response_sealed": true,
        });
    }
    r
}

fn honest_with(sealed: bool, changes: Value) -> Value {
    sign(merged(&base(sealed), changes), &key())
}

fn honest() -> Value {
    honest_with(false, json!({}))
}

fn check(receipt: &Value, attested: &Attested, release: &Release, mine: Mine) -> Vec<StepResult> {
    v2::check(receipt, Some(attested), Some(release), None, &mine, &[])
}

fn plain(receipt: &Value) -> Vec<StepResult> {
    check(receipt, &attested(), &release(), Mine::default())
}

fn vector(name: &str) -> Value {
    let path = format!("{}/../../vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_go_signed_vector_verifies_here() {
    let vector = vector("receipt_v2.json");
    let proof = Attested {
        session_key: vector["session_key"].as_str().unwrap().into(),
        nonce: "n".into(),
        ..attested()
    };
    for receipt in vector["receipts"].as_array().unwrap() {
        assert!(v2::is_well_formed(receipt));
        let results = check(receipt, &proof, &release(), Mine::default());
        assert_eq!(status(&results, "signature"), "passed", "{results:?}");
    }
    assert_eq!(
        trishool_receipts::answer_sha256(vector["answer_text"].as_str().unwrap(), None).unwrap(),
        vector["answer_resp_sha256"].as_str().unwrap()
    );
}

#[test]
fn the_honest_receipt_passes_and_says_what_was_skipped() {
    let results = plain(&honest());
    assert!(is_verified(&results));
    let want = [
        ("format", "passed"),
        ("signature", "passed"),
        ("attestation", "passed"),
        ("quote", "skipped"),
        ("compose", "skipped"),
        ("gpu", "skipped"),
        ("release", "passed"),
        ("weights", "passed"),
        ("hashes", "skipped"),
        ("e2ee", "skipped"),
        ("cache", "skipped"),
        ("caller", "skipped"),
        ("toploc", "skipped"),
        ("sanity", "passed"),
    ];
    let want: Vec<(String, String)> = want
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    assert_eq!(statuses(&results), want);
}

#[test]
fn pasted_bytes_that_match_pass_the_hash_check() {
    let mine = Mine {
        request_body: Some(BODY.into()),
        answer: Some(answer()),
        request_blob: None,
    };
    let results = check(&honest(), &attested(), &release(), mine);
    assert_eq!(status(&results, "hashes"), "passed");
    assert_eq!(
        detail(&results, "hashes"),
        "Your request and answer match what the box signed."
    );
}

#[test]
fn an_answer_with_reasoning_still_matches_its_receipt() {
    // A sealed answer now carries the model's reasoning (box protocol v1.2); the receipt's
    // answer hash covers the text and tool calls only, so it still matches.
    let mut with_reasoning = answer();
    with_reasoning["choices"][0]["message"]["reasoning_content"] = json!("Think first.");
    with_reasoning["choices"][0]["message"]["reasoning"] = json!("Think first.");
    let mine = Mine {
        request_body: Some(BODY.into()),
        answer: Some(with_reasoning),
        request_blob: None,
    };
    assert_eq!(
        status(&check(&honest(), &attested(), &release(), mine), "hashes"),
        "passed"
    );
}

#[test]
fn pasted_bytes_that_differ_fail_the_hash_check() {
    let mines = [
        Mine {
            request_body: Some(BODY.replace("hi", "hello")),
            ..Mine::default()
        },
        Mine {
            answer: Some(json!({"choices": [{"index": 0, "message": {"content": "Hellp"}}]})),
            ..Mine::default()
        },
    ];
    for mine in mines {
        assert_eq!(
            status(&check(&honest(), &attested(), &release(), mine), "hashes"),
            "failed"
        );
    }
}

#[test]
fn a_receipt_changed_after_signing_fails_its_signature() {
    let tampers: Vec<fn(&mut Value)> = vec![
        |r| r["usage"]["completion_tokens"] = json!(1),
        |r| r["resp_sha256"] = json!("00".repeat(32)),
        |r| r["req_sha256"] = json!("00".repeat(32)),
        |r| r["served"]["tee"] = json!("none"),
    ];
    for tamper in tampers {
        let mut receipt = honest();
        tamper(&mut receipt);
        let results = plain(&receipt);
        assert_eq!(status(&results, "signature"), "failed");
        assert!(results[2..].iter().all(|r| r.status == "not_run"));
    }
}

#[test]
fn a_sealed_receipt_proves_its_blob_and_a_wrong_blob_fails() {
    let sealed = honest_with(true, json!({}));
    let good = check(
        &sealed,
        &attested(),
        &release(),
        Mine {
            request_blob: Some(blob()),
            ..Mine::default()
        },
    );
    let bad = check(
        &sealed,
        &attested(),
        &release(),
        Mine {
            request_blob: Some(STANDARD.encode([0u8; 10])),
            ..Mine::default()
        },
    );
    assert_eq!(status(&good, "e2ee"), "passed");
    assert!(detail(&good, "e2ee").contains("matches the blob you sent"));
    assert_eq!(status(&bad, "e2ee"), "failed");
}

#[test]
fn a_sealed_receipt_without_its_proof_is_malformed() {
    assert_eq!(
        status(&plain(&honest_with(true, json!({"e2ee": null}))), "format"),
        "failed"
    );
}

#[test]
fn the_callers_signature_is_checked() {
    let caller_hex = hex::encode(caller_key().verifying_key().to_bytes());
    let auth = sha(b"Bearer trsk_x");
    let text = [
        "trishool-caller-v1",
        &caller_hex,
        "1",
        &"ab".repeat(16),
        "/v1/chat/completions",
        &auth,
        &sha(BODY.as_bytes()),
    ]
    .join("|");
    let caller = json!({
        "key": caller_hex,
        "time": "1",
        "nonce": "ab".repeat(16),
        "auth_sha256": auth,
        "sig": hex::encode(caller_key().sign(text.as_bytes()).to_bytes()),
    });
    let mut forged_caller = caller.clone();
    forged_caller["nonce"] = json!("cd".repeat(16));

    let good = plain(&honest_with(false, json!({"caller": caller})));
    let forged = plain(&honest_with(false, json!({"caller": forged_caller})));
    assert_eq!(status(&good, "caller"), "passed");
    assert_eq!(status(&forged, "caller"), "failed");
}

#[test]
fn a_receipt_from_a_box_proven_after_the_request_fails_attestation() {
    let late = Attested {
        checked_at: "2030-12-06T04:00:00+00:00".into(),
        ..attested()
    };
    assert_eq!(
        status(
            &check(&honest(), &late, &release(), Mine::default()),
            "attestation"
        ),
        "failed"
    );
}

#[test]
fn a_receipt_of_the_wrong_shape_fails_format() {
    for broken in [
        json!({"price": 1}),
        json!({"kind": "receipt"}),
        json!({"req_sha256": "zz"}),
        json!({"workload_keyset_digest": "abc"}),
        json!({"served_at": -1}),
    ] {
        assert_eq!(
            status(&plain(&honest_with(false, broken.clone())), "format"),
            "failed",
            "{broken}"
        );
    }
}

fn cache_step(receipt: &Value) -> StepResult {
    plain(receipt)
        .into_iter()
        .find(|r| r.step == "cache")
        .unwrap()
}

#[test]
fn a_salted_receipt_passes_cache_isolation() {
    for scope in ["account", "account_and_customer"] {
        let result = cache_step(&honest_with(
            false,
            json!({"cache": {"salted": true, "scope": scope}}),
        ));
        assert_eq!(result.status, "passed");
        assert!(result.detail.starts_with("Per account"));
        assert_eq!(
            result.detail.contains("salt you sealed"),
            scope == "account_and_customer"
        );
    }
}

#[test]
fn a_request_without_a_salt_never_passes_cache_isolation() {
    let results = plain(&honest_with(
        false,
        json!({"cache": {"salted": false, "scope": "none"}}),
    ));
    assert_eq!(status(&results, "cache"), "skipped");
    assert!(detail(&results, "cache").starts_with("Not salted"));
    assert!(is_verified(&results));
}

#[test]
fn a_receipt_that_says_nothing_about_the_cache_skips_it() {
    let result = cache_step(&honest());
    assert_eq!(result.status, "skipped");
    assert!(result.detail.contains("does not state"));
}

#[test]
fn a_cache_block_of_the_wrong_shape_fails_format() {
    for cache in [
        json!({"salted": true, "scope": "none"}),
        json!({"salted": false, "scope": "account"}),
        json!({"salted": true, "scope": "global"}),
        json!({"salted": true, "scope": "account", "salt": "x"}),
        Value::Null,
        json!("account"),
    ] {
        let results = plain(&honest_with(false, json!({"cache": cache})));
        assert_eq!(status(&results, "format"), "failed");
        assert_eq!(status(&results, "cache"), "not_run");
    }
}

#[test]
fn a_cache_block_added_after_signing_fails_the_signature() {
    let mut receipt = honest();
    receipt["cache"] = json!({"salted": true, "scope": "account"});
    assert_eq!(status(&plain(&receipt), "signature"), "failed");
}

// What the E2E proxy checks on a sealed answer: its own blob, plaintext, key and opened answer.

const PLAINTEXT: &[u8] = br#"{"model":"m","messages":[]}"#;

fn card() -> Value {
    json!({"model_release_id": "01960000-0000-7000-8000-0000000000aa", "manifest_hash": "cd".repeat(32)})
}

fn sealed_for_proxy() -> Value {
    let mut receipt = honest_with(true, json!({}));
    receipt["req_sha256"] = json!(sha(PLAINTEXT));
    receipt["e2ee"]["response_key_sha256"] = json!(sha(&[b'k'; 1184]));
    sign(receipt.as_object().unwrap().clone(), &key())
}

fn sent() -> Sent {
    Sent {
        request_blob_b64: Some(blob()),
        plaintext: Some(PLAINTEXT.to_vec()),
        response_key: Some(vec![b'k'; 1184]),
        answer: Some(answer()),
    }
}

#[test]
fn the_proxy_verifies_its_own_sealed_request_end_to_end() {
    let results = trishool_receipts::check_for_customer(
        &sealed_for_proxy(),
        Some(&attested()),
        &card(),
        "s-1",
        Some(&sent()),
    );
    assert!(is_verified(&results), "{results:?}");
    assert_eq!(status(&results, "e2ee"), "passed");
    assert_eq!(status(&results, "hashes"), "passed");
}

#[test]
fn the_proxy_catches_another_box_another_request_or_another_key() {
    let cases = [
        ("s-2", sent(), "attestation"),
        (
            "s-1",
            Sent {
                plaintext: Some(b"{}".to_vec()),
                ..sent()
            },
            "hashes",
        ),
        (
            "s-1",
            Sent {
                response_key: Some(vec![b'x'; 1184]),
                ..sent()
            },
            "e2ee",
        ),
    ];
    for (proven, sent, step) in cases {
        let results = v2::check_for_customer(
            &sealed_for_proxy(),
            Some(&attested()),
            &card(),
            proven,
            &sent,
        );
        assert_eq!(status(&results, step), "failed", "{step}");
        let at = results.iter().position(|r| r.step == step).unwrap();
        assert!(results[at + 1..].iter().all(|r| r.status == "not_run"));
    }
}

// The proof facts the kept check holds: TDX quote and TCB, compose, GPUs.

fn proven() -> Attested {
    Attested {
        tcb_status: Some("UpToDate".into()),
        debug_td: Some(false),
        compose_hash: Some("f7".repeat(32)),
        nras_passed: Some(true),
        gpu_model: Some("H100".into()),
        gpu_count: Some(8),
        verifier: Some("dstack-verifier 0.6.6 + NVIDIA NRAS v3".into()),
        ..attested()
    }
}

#[test]
fn a_fully_proven_box_passes_quote_compose_and_gpu() {
    let allowed = ["f7".repeat(32)];
    let results = v2::check(
        &honest(),
        Some(&proven()),
        Some(&release()),
        None,
        &Mine::default(),
        &allowed,
    );
    for step in ["quote", "compose", "gpu"] {
        assert_eq!(status(&results, step), "passed");
    }
    assert!(detail(&results, "gpu").contains("8 of 8 H100s"));
}

#[test]
fn a_box_proof_that_falls_short_fails_its_check() {
    let f7 = vec!["f7".repeat(32)];
    let cases = [
        (
            Attested {
                debug_td: Some(true),
                ..proven()
            },
            f7.clone(),
            "quote",
        ),
        (
            Attested {
                tcb_status: None,
                ..proven()
            },
            f7.clone(),
            "quote",
        ),
        (
            Attested {
                tcb_status: Some("OutOfDate".into()),
                debug_td: Some(true),
                ..proven()
            },
            f7.clone(),
            "quote",
        ),
        (proven(), vec!["00".repeat(32)], "compose"),
        (
            Attested {
                nras_passed: Some(false),
                ..proven()
            },
            f7,
            "gpu",
        ),
    ];
    for (proof, allowed, step) in cases {
        let results = v2::check(
            &honest(),
            Some(&proof),
            Some(&release()),
            None,
            &Mine::default(),
            &allowed,
        );
        assert_eq!(status(&results, step), "failed", "{step}");
    }
}

// Intel firmware is information. A valid quote with debug
// off passes whatever its TCB status, and the detail names it, as the platform's check does.
#[test]
fn firmware_status_is_noted_never_a_failure() {
    let allowed = ["f7".repeat(32)];
    for tcb in ["OutOfDate", "ConfigurationNeeded", "SWHardeningNeeded"] {
        let proof = Attested {
            tcb_status: Some(tcb.into()),
            ..proven()
        };
        let results = v2::check(
            &honest(),
            Some(&proof),
            Some(&release()),
            None,
            &Mine::default(),
            &allowed,
        );
        assert_eq!(status(&results, "quote"), "passed", "{tcb}");
        assert_eq!(
            detail(&results, "quote"),
            format!("Quote valid (dstack-verifier 0.6.6 + NVIDIA NRAS v3); TCB {tcb}; debug off.")
        );
    }
}

fn proof() -> Value {
    json!({"toploc": {"proofs": ["AAAA"], "topk": 128, "decode_batching_size": 32}})
}

fn toploc_step(receipt: &Value, answer: Option<Value>) -> StepResult {
    let results = check(
        receipt,
        &attested(),
        &release(),
        Mine {
            answer,
            ..Mine::default()
        },
    );
    results.into_iter().find(|r| r.step == "toploc").unwrap()
}

fn with_proof(proof: Value) -> Value {
    let mut a = answer();
    a["proof"] = proof;
    a
}

#[test]
fn a_pasted_proof_is_compared_with_the_signed_commitment() {
    let receipt = honest_with(
        false,
        json!({"toploc_commitment": trishool_receipts::proof_commitment(&proof())}),
    );
    let mut other_proof = proof();
    other_proof["toploc"]["topk"] = json!(64);

    let same = toploc_step(&receipt, Some(with_proof(proof())));
    let other = toploc_step(&receipt, Some(with_proof(other_proof)));
    let none = toploc_step(&receipt, None);
    let unasked = toploc_step(&honest(), Some(with_proof(proof())));

    assert!(same.status == "skipped" && same.detail.contains("toploc_verify.py"));
    assert_eq!(other.status, "failed");
    assert!(none.status == "skipped" && none.detail.contains("paste the whole answer"));
    assert!(unasked.status == "skipped" && unasked.detail.contains("No TOPLOC proof"));
}

fn root() -> String {
    "ef".repeat(32)
}

#[test]
fn a_receipt_with_the_releases_weights_root_passes_the_weights_check() {
    let rel = Release {
        merkle_root: Some(root()),
        ..release()
    };
    let results = check(
        &honest_with(false, json!({"weights_root": root()})),
        &attested(),
        &rel,
        Mine::default(),
    );
    assert_eq!(status(&results, "format"), "passed");
    assert_ne!(status(&results, "weights"), "failed");
}

#[test]
fn a_receipt_with_another_weights_root_fails_the_weights_check() {
    let rel = Release {
        merkle_root: Some(root()),
        ..release()
    };
    let results = check(
        &honest_with(false, json!({"weights_root": "00".repeat(32)})),
        &attested(),
        &rel,
        Mine::default(),
    );
    assert_eq!(status(&results, "weights"), "failed");
}

#[test]
fn a_malformed_weights_root_is_not_a_v2_receipt() {
    for root in [json!("EF".repeat(32)), json!("ef"), json!(7), Value::Null] {
        assert_eq!(
            status(
                &plain(&honest_with(false, json!({"weights_root": root}))),
                "format"
            ),
            "failed"
        );
    }
}

#[test]
fn a_receipt_without_a_weights_root_stays_valid() {
    let rel = Release {
        merkle_root: Some(root()),
        ..release()
    };
    assert_ne!(
        status(
            &check(&honest(), &attested(), &rel, Mine::default()),
            "weights"
        ),
        "failed"
    );
}

// Added here (not in the Python file).

#[test]
fn weights_measured_into_the_quote_must_be_the_receipts() {
    let event = |release: &str, manifest: &str| {
        hex::encode(
            json!({"model_release_id": release, "weights_manifest_hash": manifest}).to_string(),
        )
    };
    let named = format!("sha256:{}", "cd".repeat(32));
    let good = Attested {
        weights_events: vec![event("01960000-0000-7000-8000-0000000000aa", &named)],
        ..attested()
    };
    let bad = Attested {
        weights_events: vec![event("other", &named), "zz".into()],
        ..attested()
    };
    let ok = check(&honest(), &good, &release(), Mine::default());
    assert_eq!(status(&ok, "weights"), "passed");
    assert!(detail(&ok, "weights").contains("RTMR3 event trishool.model-weights"));
    assert_eq!(
        status(
            &check(&honest(), &bad, &release(), Mine::default()),
            "weights"
        ),
        "failed"
    );
}

#[test]
fn is_v2_needs_the_whole_number_two() {
    assert!(trishool_receipts::is_v2(&json!({"v": 2})));
    for v in [
        json!(2.0),
        json!("2"),
        json!(true),
        json!("trishool-receipt-v2"),
        Value::Null,
    ] {
        assert!(!trishool_receipts::is_v2(&json!({"v": v})), "{v}");
    }
    assert!(!trishool_receipts::is_v2(&json!([2])));
}

#[test]
fn tool_calls_hash_as_python_joins_them() {
    // sha256("" + "\n" + '[{"function":{"arguments":"{}","name":"f"},"id":"c1","index":0,"type":"function"}]')
    let calls = json!([{"id": "c1", "function": {"name": "f", "arguments": "{}"}}]);
    let canonical =
        r#"[{"function":{"arguments":"{}","name":"f"},"id":"c1","index":0,"type":"function"}]"#;
    assert_eq!(
        trishool_receipts::answer_sha256("", Some(&calls)).unwrap(),
        sha(format!("\n{canonical}").as_bytes())
    );
    assert_eq!(
        trishool_receipts::answer_sha256("x", Some(&json!("oops"))),
        None
    );
}

// N12: the proxy's own receipt check reads the quote, compose and GPU facts from the public
// attestation record and compares compose with the customer's own allowed list.

fn public_record(extra: Value) -> Value {
    let mut body = json!({
        "attestation_id": "att-1", "session_key": attested().session_key, "nonce": attested().nonce,
        "model_release_id": attested().model_release_id, "verdict": "pass",
        "checked_at": attested().checked_at, "revoked_at": null,
        "verifier": "dstack-verifier 0.6.6 + NVIDIA NRAS v3",
        "tee": {"variant": "google-tdx", "tcb_status": "UpToDate", "debug": false, "advisory_ids": []},
        "app": {"compose_hash": "F7".repeat(32)},
        "gpu": {"model": "H100", "count": 8, "nras_passed": true, "proof": "nras", "reports": []},
    });
    if let (Some(b), Some(e)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            b.insert(k.clone(), v.clone());
        }
    }
    body
}

#[test]
fn n12_from_public_reads_quote_compose_and_gpu_facts() {
    let a = Attested::from_public(&public_record(json!({}))).unwrap();
    assert_eq!(a.tcb_status.as_deref(), Some("UpToDate"));
    assert_eq!(a.debug_td, Some(false));
    assert_eq!(a.compose_hash.as_deref(), Some("F7".repeat(32).as_str()));
    assert_eq!(a.nras_passed, Some(true));
    assert_eq!(a.gpu_model.as_deref(), Some("H100"));
    assert_eq!(a.gpu_count, Some(8));
    assert_eq!(a.gpu_proof.as_deref(), Some("nras"));
    assert_eq!(a.attestation_id.as_deref(), Some("att-1"));
    assert!(a.verifier.is_some());
}

#[test]
fn n12_a_fact_of_the_wrong_type_is_an_error_never_a_pass() {
    for extra in [
        json!({"tee": {"debug": "no"}}),
        json!({"tee": "x"}),
        json!({"gpu": {"nras_passed": "yes"}}),
        json!({"gpu": {"count": -1}}),
        json!({"app": {"compose_hash": 7}}),
    ] {
        assert!(
            Attested::from_public(&public_record(extra.clone())).is_err(),
            "{extra}"
        );
    }
}

#[test]
fn n12_absent_facts_stay_unknown_for_an_old_record() {
    let a = Attested::from_public(&public_record(
        json!({"tee": null, "app": null, "gpu": null}),
    ))
    .unwrap();
    assert_eq!(
        (a.tcb_status, a.debug_td, a.compose_hash),
        (None, None, None)
    );
    assert_eq!((a.nras_passed, a.gpu_count), (None, None));
}

fn customer(record: Value, allowed: &[String]) -> Vec<StepResult> {
    let a = Attested::from_public(&record).unwrap();
    trishool_receipts::check_for_customer_with_compose(
        &sealed_for_proxy(),
        Some(&a),
        &card(),
        "s-1",
        Some(&sent()),
        allowed,
    )
}

#[test]
fn n12_the_proxy_check_now_passes_quote_compose_and_gpu() {
    let results = customer(
        public_record(json!({})),
        &[format!("0x{}", "f7".repeat(32))],
    );
    assert!(is_verified(&results), "{results:?}");
    for step in ["quote", "compose", "gpu"] {
        assert_eq!(status(&results, step), "passed", "{step}: {results:?}");
    }
}

#[test]
fn n12_a_compose_off_the_customers_list_fails() {
    let results = customer(public_record(json!({})), &["ab".repeat(32)]);
    assert_eq!(status(&results, "compose"), "failed");
    assert!(!is_verified(&results));
}

#[test]
fn n12_a_debug_box_or_failed_gpu_fails() {
    let allowed = ["f7".repeat(32)];
    let debug = customer(
        public_record(json!({"tee": {"tcb_status": "UpToDate", "debug": true}})),
        &allowed,
    );
    assert_eq!(status(&debug, "quote"), "failed");
    let gpu = customer(
        public_record(
            json!({"gpu": {"model": "H100", "count": 8, "nras_passed": false, "proof": "nras"}}),
        ),
        &allowed,
    );
    assert_eq!(status(&gpu, "gpu"), "failed");
}

#[test]
fn n12_no_allowed_list_still_skips_compose_and_says_why() {
    let results = customer(public_record(json!({})), &[]);
    assert_eq!(status(&results, "compose"), "skipped");
    assert_eq!(status(&results, "quote"), "passed");
}

// N36: an operator-attested (non-TEE) box. Its proof has no quote, compose or GPU signature, so
// those rows are skipped and say who vouches, as the platform's check does; everything else is
// still checked. A receipt whose trust differs from how the box was proved fails at `quote`.

fn operator_box() -> Attested {
    Attested {
        verifier: Some(v2::OPERATOR_ATTESTED.into()),
        gpu_model: Some("H100".into()),
        gpu_count: Some(1),
        ..attested()
    }
}

fn sealed_served(served: Value) -> Value {
    let mut receipt = honest_with(true, json!({ "served": served }));
    receipt["req_sha256"] = json!(sha(PLAINTEXT));
    receipt["e2ee"]["response_key_sha256"] = json!(sha(&[b'k'; 1184]));
    sign(receipt.as_object().unwrap().clone(), &key())
}

fn operator_served() -> Value {
    json!({"zdr": true, "tee": "none", "trust": "operator_attested", "sealed": true})
}

#[test]
fn an_operator_attested_receipt_verifies_and_skips_only_the_tee_rows() {
    let results = trishool_receipts::check_for_customer(
        &sealed_served(operator_served()),
        Some(&operator_box()),
        &card(),
        "s-1",
        Some(&sent()),
    );

    assert!(is_verified(&results), "{results:?}");
    for step in ["quote", "compose", "gpu"] {
        assert_eq!(status(&results, step), "skipped", "{step}");
        assert!(
            detail(&results, step).contains("operator-attested"),
            "{step}"
        );
    }
    for step in ["signature", "attestation", "release", "hashes", "e2ee"] {
        assert_eq!(status(&results, step), "passed", "{step}");
    }
    assert_ne!(status(&results, "toploc"), "failed");
}

#[test]
fn a_forged_operator_attested_claim_on_a_tee_box_fails_at_quote() {
    let results = trishool_receipts::check_for_customer(
        &sealed_served(operator_served()),
        Some(&proven()),
        &card(),
        "s-1",
        Some(&sent()),
    );

    assert_eq!(status(&results, "quote"), "failed");
    assert!(!is_verified(&results));
}

#[test]
fn an_operator_box_whose_receipt_claims_tee_fails_at_quote() {
    let claims = [
        json!({"zdr": true, "tee": "tdx+h100-cc", "trust": "hardware", "sealed": true}),
        json!({"zdr": true, "tee": "tdx+h100-cc", "trust": "operator_attested", "sealed": true}),
        json!({"zdr": true, "tee": "none", "trust": "hardware", "sealed": true}),
    ];
    for served in claims {
        let results = trishool_receipts::check_for_customer(
            &sealed_served(served.clone()),
            Some(&operator_box()),
            &card(),
            "s-1",
            Some(&sent()),
        );

        assert_eq!(status(&results, "quote"), "failed", "{served}");
    }
}

#[test]
fn an_operator_box_that_somehow_has_gpu_evidence_is_still_checked() {
    let failing = Attested {
        nras_passed: Some(false),
        ..operator_box()
    };
    let results = trishool_receipts::check_for_customer(
        &sealed_served(operator_served()),
        Some(&failing),
        &card(),
        "s-1",
        Some(&sent()),
    );

    assert_eq!(status(&results, "gpu"), "failed");
}

// N64: a non-TEE box's GPU proof is its own signed NVML self-report, checked by the platform.
// The customer must never read it as NVIDIA NRAS; the wording matches the platform's check.

const SELF_REPORT_LABEL: &str = "operator-attested, checked by platform (not hardware-signed)";

fn self_reported(passed: Option<bool>) -> Attested {
    Attested {
        nras_passed: passed,
        gpu_proof: Some("self_report".into()),
        ..operator_box()
    }
}

fn operator_gpu(box_: &Attested) -> (String, String) {
    let results = trishool_receipts::check_for_customer(
        &sealed_served(operator_served()),
        Some(box_),
        &card(),
        "s-1",
        Some(&sent()),
    );
    (
        status(&results, "gpu").to_string(),
        detail(&results, "gpu").to_string(),
    )
}

#[test]
fn n64_a_passed_self_report_says_self_reported_never_nras() {
    let (status, detail) = operator_gpu(&self_reported(Some(true)));

    assert_eq!(status, "passed");
    assert_eq!(detail, format!("1\u{d7} H100, {SELF_REPORT_LABEL}."));
    assert!(!detail.contains("NRAS"), "{detail}");
    // An operator box's GPUs are "operator-attested", never "self-reported".
    assert!(!detail.contains("self-report"), "{detail}");
}

#[test]
fn n64_a_failed_or_missing_self_report_fails_and_says_so() {
    for passed in [Some(false), None] {
        let (status, detail) = operator_gpu(&self_reported(passed));

        assert_eq!(status, "failed", "{passed:?}");
        assert_eq!(
            detail,
            format!("The box's GPU report did not pass ({SELF_REPORT_LABEL})."),
            "{passed:?}"
        );
    }
}

#[test]
fn n64_a_real_nras_proof_keeps_the_nras_wording() {
    let results = check(&honest(), &proven(), &release(), Mine::default());

    assert!(
        detail(&results, "gpu").starts_with("NVIDIA NRAS: "),
        "{results:?}"
    );
}
