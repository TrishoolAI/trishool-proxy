//! The ACI binding between a customer's nonce and the box's keys (box protocol v1, "Customer
//! attestation"). The statement `{keyset_digest, nonce, purpose}` is written as canonical JSON;
//! its SHA-256 is both the GPU nonce and the first half of the TDX report_data (the second
//! half is 32 zero bytes). Kept byte-identical to the platform's Python so the shared vectors
//! hold on both sides.

use sha2::{Digest, Sha256};

/// The `purpose` the statement names.
pub const PURPOSE: &str = "aci.report_data.v1";

/// A card's `not_after` below this is in seconds (Phala ACI's unit), at or above it in ms
/// (cards from box images before 7 Dec 2026). 10^11 s is the year 5138; 10^11 ms is 1973.
pub const SECONDS_BELOW: i64 = 100_000_000_000;

/// A card's `not_after` in unix ms, whichever unit the box wrote.
pub fn not_after_ms(value: i64) -> i64 {
    if value < SECONDS_BELOW {
        value.saturating_mul(1000)
    } else {
        value
    }
}

/// The statement's bytes, as Python's `json.dumps(sort_keys=True, separators=(",", ":"),
/// ensure_ascii=False)` writes them. The keys are already in sorted order.
pub fn statement(keyset_digest: &str, nonce: &str) -> Vec<u8> {
    let mut out = String::with_capacity(keyset_digest.len() + nonce.len() + 64);
    out.push_str("{\"keyset_digest\":");
    push_json_string(&mut out, keyset_digest);
    out.push_str(",\"nonce\":");
    push_json_string(&mut out, nonce);
    out.push_str(",\"purpose\":");
    push_json_string(&mut out, PURPOSE);
    out.push('}');
    out.into_bytes()
}

/// SHA-256 of the statement: the GPU nonce, and report_data before its 32 zero bytes.
pub fn binding(statement_bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(statement_bytes).into()
}

/// Python's `json.dumps` string escaping with `ensure_ascii=False`: `"` and `\`, the five
/// short control escapes, every other control character below 0x20 as `\u00xx`, the rest raw.
pub(crate) fn push_json_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_serde_json_for_every_control_character() {
        for code in 0u32..0x80 {
            let Some(c) = char::from_u32(code) else {
                continue;
            };
            let text = format!("a{c}b");
            let mut ours = String::new();
            push_json_string(&mut ours, &text);
            let theirs = serde_json::to_string(&text).expect("json");
            assert_eq!(ours, theirs, "code {code}");
        }
    }

    #[test]
    fn negative_or_huge_values_do_not_overflow() {
        assert_eq!(not_after_ms(i64::MIN), i64::MIN);
        assert_eq!(not_after_ms(i64::MAX), i64::MAX);
    }
}
