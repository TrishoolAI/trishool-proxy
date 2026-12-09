//! The shared test vectors (platform `shared/vectors/`, copied to `vectors/`): the bytes signed here
//! are the bytes the Go hub and the Python platform sign.
#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use serde_json::{Value, json};
use trishool_receipts::{Attested, key_id, report_data, v1, v2};

fn vector(name: &str) -> Value {
    let path = format!("{}/../../vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn report_data_matches_every_vector() {
    let v = vector("box_protocol_v1.json");
    for case in v["report_data"].as_array().unwrap() {
        let got = report_data(
            case["nonce"].as_str().unwrap(),
            case["session_key"].as_str().unwrap(),
            case["model_release_id"].as_str(),
        )
        .unwrap();
        assert_eq!(
            hex::encode(got),
            case["report_data"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn the_v1_receipt_vector_signs_the_same_bytes_and_verifies() {
    let v = vector("box_protocol_v1.json");
    let receipt = &v["receipt"]["receipt"];
    let signed = v1::signed_bytes(receipt.as_object().unwrap());
    assert_eq!(
        hex::encode(&signed),
        v["receipt"]["signing_input_hex"].as_str().unwrap()
    );
    let canonical = v["receipt"]["canonical"].as_str().unwrap();
    assert_eq!(
        &signed[b"trishool-receipt-v1\n".len()..],
        canonical.as_bytes()
    );

    let session_key = v["public_keys"]["box_session"].as_str().unwrap();
    let case = &v["report_data"][0];
    let proof = Attested {
        session_key: session_key.into(),
        nonce: case["nonce"].as_str().unwrap().into(),
        model_release_id: None,
        verdict: "pass".into(),
        checked_at: "2027-01-15T08:00:00Z".into(), // before received_at 1800000001000
        revoked_at: None,
        ..Attested::default()
    };
    let release = trishool_receipts::Release {
        name: "rel-1".into(),
        model_id: "m".into(),
        state: "live".into(),
        manifest_sha256: Some("cd".repeat(32)),
        box_manifest_sha256: None,
        merkle_root: None,
    };
    let results = v1::check(receipt, Some(&proof), Some(&release));
    assert!(trishool_receipts::is_verified(&results), "{results:?}");

    let card = json!({"model_release_id": "rel-1", "manifest_hash": "cd".repeat(32)});
    let server = receipt["server_id"].as_str().unwrap();
    let results = trishool_receipts::check_for_customer(receipt, Some(&proof), &card, server, None);
    assert!(trishool_receipts::is_verified(&results), "{results:?}");
}

#[test]
fn the_v2_vector_session_key_id_and_signatures_hold() {
    let v = vector("receipt_v2.json");
    let session = v["session_key"].as_str().unwrap();
    let raw = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(session)
            .unwrap()
    };
    for receipt in v["receipts"].as_array().unwrap() {
        assert_eq!(receipt["key_id"], key_id(&raw));
        // Any change to a signed byte breaks it.
        let mut changed = receipt.clone();
        changed["model"] = json!("n");
        let proof = Attested {
            session_key: session.into(),
            nonce: "n".into(),
            ..attested()
        };
        let results = v2::check(
            &changed,
            Some(&proof),
            None,
            None,
            &v2::Mine::default(),
            &[],
        );
        assert_eq!(status(&results, "signature"), "failed");
    }
}

#[test]
fn the_aci_vector_holds_the_same_v2_receipt() {
    // No customer-side ACI check exists in the platform; this only pins that the ACI vector's v2
    // twin is the receipt_v2 vector's first receipt, so both stay in step.
    let aci = vector("aci_receipt.json");
    let v2v = vector("receipt_v2.json");
    assert_eq!(aci["v2_receipt"], v2v["receipts"][0]);
    assert!(v2::is_well_formed(&aci["v2_receipt"]));
}
