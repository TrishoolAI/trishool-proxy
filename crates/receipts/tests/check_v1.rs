//! Port of the platform's tests/unit/features/receipts/test_check.py: the honest receipt passes
//! every check, and each kind of tampering or doubt fails the right check, with the rest not run.
#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use trishool_receipts::{Attested, Release, is_verified, key_id, v1};

fn sign(receipt: serde_json::Map<String, Value>, signer: &SigningKey) -> Value {
    let mut receipt = receipt;
    receipt.remove("sig");
    let sig = sign_with(signer, &v1::signed_bytes(&receipt));
    receipt.insert("sig".into(), Value::String(sig));
    Value::Object(receipt)
}

fn base() -> Value {
    json!({
        "v": "trishool-receipt-v1",
        "receipt_id": "9f2c".repeat(8),
        "request_id": "01960e7a-3c4d-7f21-8a90-4be1c2d3e4f5",
        "server_id": "s-1",
        "worker_id": "s-1",
        "attestation_id": attestation_id(),
        "box_release_id": "r42",
        "model_release_id": "01960000-0000-7000-8000-0000000000aa",
        "weights_manifest_hash": "cd".repeat(32),
        "session_key_id": key_id(&public()),
        "client_nonce": null,
        "patch_id": null,
        "toploc_commitment": null,
        "tokens": {"input": 1840, "cached_input": 1024, "output": 212},
        "times": {
            "received_at": RECEIVED_MS,
            "first_token_at": RECEIVED_MS + 319,
            "finished_at": RECEIVED_MS + 2548,
        },
        "outcome": "completed",
        "finish_reason": "stop",
    })
}

fn honest_with(changes: Value) -> Value {
    sign(merged(&base(), changes), &key())
}

fn honest() -> Value {
    honest_with(json!({}))
}

fn check(
    receipt: &Value,
    attested: Option<&Attested>,
    release: Option<&Release>,
) -> Vec<trishool_receipts::StepResult> {
    v1::check(receipt, attested, release)
}

#[test]
fn the_honest_receipt_passes_every_check() {
    let results = check(&honest(), Some(&attested()), Some(&release()));
    assert!(results.iter().all(|r| r.status == "passed"), "{results:?}");
    assert_eq!(results.len(), 6);
    assert!(is_verified(&results));
}

#[test]
fn a_receipt_changed_after_signing_fails_the_signature() {
    let tampers: Vec<fn(&mut Value)> = vec![
        |r| r["tokens"]["output"] = json!(12),
        |r| r["model_release_id"] = json!("01960000-0000-7000-8000-0000000000bb"),
        |r| r["times"]["finished_at"] = json!(r["times"]["finished_at"].as_i64().unwrap() + 1),
        |r| r["receipt_id"] = json!("0".repeat(32)),
    ];
    for tamper in tampers {
        let mut receipt = honest();
        tamper(&mut receipt);
        let results = check(&receipt, Some(&attested()), Some(&release()));
        let want: Vec<(String, String)> = [
            ("format", "passed"),
            ("signature", "failed"),
            ("attestation", "not_run"),
            ("release", "not_run"),
            ("weights", "not_run"),
            ("sanity", "not_run"),
        ]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        assert_eq!(statuses(&results), want);
        assert!(!is_verified(&results));
    }
}

#[test]
fn a_receipt_signed_by_another_key_fails_the_signature() {
    let other = SigningKey::from_bytes(&[0u8; 32]);
    let other_public = other.verifying_key().to_bytes();
    let receipt = sign(
        merged(&base(), json!({"session_key_id": key_id(&other_public)})),
        &other,
    );
    let results = check(&receipt, Some(&attested()), Some(&release()));
    assert_eq!(status(&results, "signature"), "failed");
    assert!(results[1].detail.contains("different signing key"));
}

#[test]
fn a_receipt_naming_no_kept_attestation_fails_the_signature() {
    let results = check(&honest(), None, Some(&release()));
    assert_eq!(status(&results, "signature"), "failed");
}

#[test]
fn a_receipt_whose_box_proof_does_not_vouch_for_it_fails_attestation() {
    let cases = [
        (
            Attested {
                verdict: "fail".into(),
                ..attested()
            },
            "was refused",
        ),
        (
            Attested {
                checked_at: "2026-12-06T04:06:00+00:00".into(),
                ..attested()
            },
            "before the box passed",
        ),
        (
            Attested {
                revoked_at: Some("2026-12-06T04:05:00+00:00".into()),
                ..attested()
            },
            "revoked before",
        ),
        (
            Attested {
                nonce: "b8".repeat(32),
                ..attested()
            },
            "not bound",
        ),
    ];
    for (proof, why) in cases {
        let results = check(&honest(), Some(&proof), Some(&release()));
        assert_eq!(status(&results, "attestation"), "failed", "{why}");
        assert!(results[2].detail.contains(why), "{}", results[2].detail);
        assert_eq!(status(&results, "release"), "not_run");
    }
}

#[test]
fn a_release_we_did_not_publish_or_no_longer_serve_fails() {
    let cases = [
        None,
        Some(Release {
            state: "retired".into(),
            ..release()
        }),
        Some(Release {
            state: "draft".into(),
            ..release()
        }),
    ];
    for rel in cases {
        assert_eq!(
            status(
                &check(&honest(), Some(&attested()), rel.as_ref()),
                "release"
            ),
            "failed"
        );
    }
}

#[test]
fn weights_other_than_the_published_manifest_fail() {
    let results = check(
        &honest_with(json!({"weights_manifest_hash": "ef".repeat(32)})),
        Some(&attested()),
        Some(&release()),
    );
    assert_eq!(status(&results, "weights"), "failed");
}

#[test]
fn a_release_with_no_published_manifest_skips_weights_and_says_why() {
    let results = check(
        &honest(),
        Some(&attested()),
        Some(&Release {
            manifest_sha256: None,
            ..release()
        }),
    );
    assert_eq!(status(&results, "weights"), "skipped");
    assert!(results[4].detail.contains("nothing to compare"));
    assert!(is_verified(&results));
}

#[test]
fn times_out_of_order_fail_sanity() {
    for times in [
        json!({"received_at": RECEIVED_MS, "first_token_at": RECEIVED_MS - 1, "finished_at": RECEIVED_MS + 9}),
        json!({"received_at": RECEIVED_MS, "first_token_at": RECEIVED_MS + 10, "finished_at": RECEIVED_MS + 9}),
    ] {
        let results = check(
            &honest_with(json!({"times": times})),
            Some(&attested()),
            Some(&release()),
        );
        assert_eq!(status(&results, "sanity"), "failed");
    }
}

#[test]
fn negative_counts_fail_sanity() {
    let tokens = json!({"input": -1, "cached_input": 0, "output": 1});
    let results = check(
        &honest_with(json!({"tokens": tokens})),
        Some(&attested()),
        Some(&release()),
    );
    assert_eq!(status(&results, "sanity"), "failed");
}

#[test]
fn a_receipt_of_the_wrong_shape_fails_format_and_nothing_else_runs() {
    for broken in [
        json!({"extra": 1}),
        json!({"v": "trishool-receipt-v2"}),
        json!({"tokens": {"input": 1, "output": 1}}),
        json!({"outcome": "completed", "finish_reason": null}),
        json!({"times": {"received_at": 1, "first_token_at": null, "finished_at": 2}}),
        json!({"client_nonce": "x".repeat(65)}),
        json!({"tokens": {"input": true, "cached_input": 0, "output": 1}}),
    ] {
        let results = check(
            &honest_with(broken.clone()),
            Some(&attested()),
            Some(&release()),
        );
        assert_eq!(status(&results, "format"), "failed", "{broken}");
        assert!(results[1..].iter().all(|r| r.status == "not_run"));
    }
}

#[test]
fn not_a_receipt_at_all_fails_format() {
    assert_eq!(
        status(
            &check(&json!(["not", "a", "receipt"]), None, None),
            "format"
        ),
        "failed"
    );
}

#[test]
fn an_interrupted_receipt_needs_no_first_token() {
    let times =
        json!({"received_at": RECEIVED_MS, "first_token_at": null, "finished_at": RECEIVED_MS + 9});
    let receipt =
        honest_with(json!({"outcome": "interrupted", "finish_reason": null, "times": times}));
    assert!(is_verified(&check(
        &receipt,
        Some(&attested()),
        Some(&release())
    )));
}

// What a customer checks on a sealed answer: the box's proven card, not our release list.

fn card() -> Value {
    json!({
        "replica": "s-1",
        "release": "r42",
        "model_release_id": "01960000-0000-7000-8000-0000000000aa",
        "manifest_hash": "cd".repeat(32),
    })
}

#[test]
fn a_sealed_answer_from_the_proven_box_passes_against_its_card() {
    let results =
        trishool_receipts::check_for_customer(&honest(), Some(&attested()), &card(), "s-1", None);
    assert!(is_verified(&results), "{results:?}");
}

#[test]
fn a_receipt_from_another_box_than_the_proven_one_fails() {
    let results =
        trishool_receipts::check_for_customer(&honest(), Some(&attested()), &card(), "s-2", None);
    assert_eq!(status(&results, "attestation"), "failed");
    assert_eq!(status(&results, "release"), "not_run");
}

#[test]
fn a_release_or_weights_other_than_the_card_names_fail() {
    let other_release = Value::Object(merged(
        &card(),
        json!({"model_release_id": "01960000-0000-7000-8000-0000000000bb"}),
    ));
    let other_weights = Value::Object(merged(&card(), json!({"manifest_hash": "ef".repeat(32)})));
    let a = v1::check_for_customer(&honest(), Some(&attested()), &other_release, "s-1");
    let b = v1::check_for_customer(&honest(), Some(&attested()), &other_weights, "s-1");
    assert_eq!(status(&a, "release"), "failed");
    assert_eq!(status(&b, "weights"), "failed");
}

#[test]
fn a_tampered_sealed_receipt_fails_its_signature() {
    let mut receipt = honest();
    receipt["tokens"]["output"] = json!(1);
    let results = v1::check_for_customer(&receipt, Some(&attested()), &card(), "s-1");
    assert_eq!(status(&results, "signature"), "failed");
}

// Added here (not in the Python file): a card whose weights hash is not text fails closed.
#[test]
fn a_card_weights_hash_that_is_not_text_fails_weights() {
    let card = Value::Object(merged(&card(), json!({"manifest_hash": 7})));
    let results = v1::check_for_customer(&honest(), Some(&attested()), &card, "s-1");
    assert_eq!(status(&results, "weights"), "failed");
}

#[test]
fn an_unreadable_proof_time_fails_attestation() {
    let proof = Attested {
        checked_at: "not a time".into(),
        ..attested()
    };
    let results = check(&honest(), Some(&proof), Some(&release()));
    assert_eq!(status(&results, "attestation"), "failed");
}

#[test]
fn from_public_reads_what_the_platform_proxy_reads() {
    let body = json!({
        "session_key": session(), "nonce": NONCE, "model_release_id": null, "verdict": "pass",
        "checked_at": ADMITTED, "revoked_at": null, "tee": {"tcb_status": "UpToDate"},
    });
    // N12: the quote facts are read too (before, only the six basic fields were).
    let want = Attested {
        tcb_status: Some("UpToDate".into()),
        ..attested()
    };
    assert_eq!(Attested::from_public(&body).unwrap(), want);
    assert!(Attested::from_public(&json!({"nonce": "x"})).is_err());
}
