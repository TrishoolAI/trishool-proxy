//! The platform's box card against the shared vector `box_card_v1.json` (the same file in
//! trishool-platform): a valid card passes; every refusal has its code.

use serde_json::{Value, json};
use trishool_attest::{BOX_CARD_PURPOSE, check_box_card};

fn vector() -> Value {
    serde_json::from_str(include_str!("../../../vectors/box_card_v1.json")).expect("vector")
}

fn key() -> String {
    vector()["operator_public_key"]
        .as_str()
        .expect("key")
        .to_string()
}

fn now() -> u64 {
    vector()["now_ms"].as_u64().expect("now")
}

const SERVER: &str = "01a26d15-8e66-7a2f-9768-63da25dbf53c";

#[test]
fn the_vector_card_passes_and_names_what_was_admitted() {
    let card = check_box_card(&vector()["card"], Some(&key()), SERVER, now()).expect("passes");

    assert_eq!(vector()["card"]["purpose"], json!(BOX_CARD_PURPOSE));
    assert_eq!(
        (
            card.compose_hash.as_str(),
            card.os_image_hash.as_str(),
            card.profile.as_str()
        ),
        ("c0".repeat(32).as_str(), "e6".repeat(32).as_str(), "phala")
    );
    assert_eq!(card.key_provider_id, "ab".repeat(33));
    assert_eq!(card.e2e_key_sha256, "5e".repeat(32));
}

#[test]
fn every_refusal_has_its_code() {
    let forged = |name: &str, value: Value| {
        let mut card = vector()["card"].clone();
        card[name] = value;
        card
    };
    let not_after = vector()["card"]["not_after_ms"]
        .as_u64()
        .expect("not_after");
    let cases: Vec<(Value, Option<String>, &str, u64, &str)> = vec![
        (
            forged("compose_hash", json!("c1".repeat(32))),
            Some(key()),
            SERVER,
            now(),
            "box_card_invalid",
        ),
        (
            forged("sig", json!("AAAA")),
            Some(key()),
            SERVER,
            now(),
            "box_card_invalid",
        ),
        (
            vector()["card"].clone(),
            Some("lEmFko7NrRjTz_mlsUnue7OCOkaSyJBI5GZ1MsFqbkw".into()),
            SERVER,
            now(),
            "box_card_invalid",
        ),
        (
            vector()["card"].clone(),
            None,
            SERVER,
            now(),
            "operator_key_unset",
        ),
        (
            vector()["card"].clone(),
            Some(key()),
            SERVER,
            not_after,
            "box_card_expired",
        ),
        (
            vector()["card"].clone(),
            Some(key()),
            "01a26d15-0000-7a2f-9768-63da25dbf53c",
            now(),
            "box_card_wrong_box",
        ),
        (
            json!("not a card"),
            Some(key()),
            SERVER,
            now(),
            "box_card_invalid",
        ),
    ];
    for (n, (card, key, server, at, code)) in cases.into_iter().enumerate() {
        let refused = check_box_card(&card, key.as_deref(), server, at).expect_err("refused");

        assert_eq!(refused.code, code, "case {n}");
    }
}

/// The vector card with fields changed, signed again by the vector's test key (seed bytes 0..31).
fn resigned(changes: &[(&str, Value)]) -> Value {
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    let mut card = vector()["card"].clone();
    card.as_object_mut().expect("object").remove("sig");
    for (name, value) in changes {
        card[*name] = value.clone();
    }
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let sig = ed25519_dalek::SigningKey::from_bytes(&seed)
        .sign(&trishool_attest::canonical(&card).expect("canonical"));
    card["sig"] = json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes()));
    card
}

#[test]
fn a_signed_card_is_still_refused_when_it_is_not_a_one_hour_tee_card() {
    let issued = vector()["card"]["issued_at_ms"].as_u64().expect("issued");
    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "purpose",
            json!("trishool.operator_card.v1"),
            "box_card_invalid",
        ),
        ("tee", json!("none"), "box_card_invalid"),
        ("trust", json!("operator"), "box_card_invalid"),
        (
            "not_after_ms",
            json!(issued + 3_600_001),
            "box_card_invalid",
        ),
        ("issued_at_ms", json!(now() + 300_001), "box_card_invalid"),
        ("os_image_hash", json!(""), "box_card_invalid"),
    ];
    let unchanged = check_box_card(&resigned(&[]), Some(&key()), SERVER, now());
    assert!(unchanged.is_ok(), "the re-signed vector itself passes");
    for (n, (name, value, code)) in cases.into_iter().enumerate() {
        let card = resigned(&[(name, value)]);

        let refused = check_box_card(&card, Some(&key()), SERVER, now()).expect_err("refused");

        assert_eq!(refused.code, code, "case {n}");
    }
}
