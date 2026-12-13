//! The platform's box card (`trishool.box_card.v1`, shared vector `box_card_v1.json`): what it
//! admitted for one TEE box, signed by the operator key. A box whose keys come from a KMS other
//! than ours (any other key provider: Phala today, others later) is trusted only when a valid card names exactly what was measured and the
//! box's sealing key; the proxy keeps no copy of the platform's release lists.
//!
//! | code | when |
//! |---|---|
//! | `box_card_invalid` | shape, signature, purpose, `tee`/`trust`, life > 1 h or issued > 5 min ahead |
//! | `box_card_expired` | `not_after_ms` ≤ now |
//! | `box_card_wrong_box` | the card names another server |
//! | `box_card_mismatch` | its compose, OS image, KMS or sealing key differ from the box's |

use serde_json::{Map, Value};

use crate::Refused;
use crate::operator_attested::{
    OPERATOR_CARD_LIFETIME_MS, OPERATOR_CARD_SKEW_MS, canonical, pinned_key, signature_from_text,
};
use crate::rules::{plain_hex, refused, same_bytes, strip_0x};

pub const BOX_CARD_PURPOSE: &str = "trishool.box_card.v1";

/// What a verified box card vouches for (hex lowercased, no `0x`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxCard {
    pub server_id: String,
    pub profile: String,
    pub compose_hash: String,
    pub os_image_hash: String,
    pub key_provider_id: String,
    pub e2e_key_sha256: String,
    pub not_after_ms: u64,
}

/// The card: signed by the pinned operator key, this purpose, a TDX box, unexpired, this server.
pub fn check_box_card(
    card: &Value,
    operator_key: Option<&str>,
    server_id: &str,
    now_ms: u64,
) -> Result<BoxCard, Refused> {
    let pinned = pinned_key(operator_key)?;
    let invalid = || refused("box_card_invalid");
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
    if text("purpose") != Some(BOX_CARD_PURPOSE)
        || text("tee") != Some("tdx")
        || text("trust") != Some("tee")
    {
        return Err(invalid());
    }
    let number = |name: &str| fields.get(name).and_then(Value::as_u64);
    let (Some(issued_at_ms), Some(not_after_ms)) = (number("issued_at_ms"), number("not_after_ms"))
    else {
        return Err(invalid());
    };
    // Valid 1 h from issue: a longer-lived or future-dated card would outlast the platform's
    // own decision to stop trusting the box.
    if not_after_ms <= issued_at_ms
        || not_after_ms - issued_at_ms > OPERATOR_CARD_LIFETIME_MS
        || issued_at_ms > now_ms.saturating_add(OPERATOR_CARD_SKEW_MS)
    {
        return Err(invalid());
    }
    if not_after_ms <= now_ms {
        return Err(refused("box_card_expired"));
    }
    let card_server = text("server_id").ok_or_else(invalid)?;
    if server_id.is_empty() || !same_bytes(card_server.as_bytes(), server_id.as_bytes()) {
        return Err(refused("box_card_wrong_box"));
    }
    let measured = |name: &str| {
        let value = hex_of(fields, name);
        if value.is_empty() {
            Err(invalid())
        } else {
            Ok(value)
        }
    };
    Ok(BoxCard {
        server_id: card_server.to_string(),
        profile: text("profile").unwrap_or_default().to_string(),
        compose_hash: measured("compose_hash")?,
        os_image_hash: measured("os_image_hash")?,
        key_provider_id: measured("key_provider_id")?,
        e2e_key_sha256: measured("e2e_key_sha256")?,
        not_after_ms,
    })
}

fn hex_of(fields: &Map<String, Value>, name: &str) -> String {
    plain_hex(fields.get(name))
}

/// The card names the box's measured compose, OS image and KMS (dstack-verifier's `app_info`
/// and `key_provider`).
pub(crate) fn card_matches_measured(
    card: &BoxCard,
    app_info: &Map<String, Value>,
    key_provider_id: Option<&Value>,
) -> bool {
    let same = |value: Option<&Value>, expected: &str| {
        let measured = plain_hex(value);
        !measured.is_empty() && same_bytes(measured.as_bytes(), strip_0x(expected).as_bytes())
    };
    same(app_info.get("compose_hash"), &card.compose_hash)
        && same(app_info.get("os_image_hash"), &card.os_image_hash)
        && same(key_provider_id, &card.key_provider_id)
}
