//! JSON written byte for byte as the platform's Python writes it.
//!
//! Sealed bodies and routing hints are hashed and signed, and the box and the platform recompute
//! those hashes from Python-written bytes. So the proxy must write the same bytes:
//! `json.dumps(value, sort_keys=?, separators=(",", ":"), ensure_ascii=?)`. Differences from
//! serde_json's own writer that matter: non-ASCII escaped as `\uXXXX` (surrogate pairs above
//! U+FFFF) when `ensure_ascii`, lowercase hex in escapes, and floats in Python's `repr` form
//! (`1e-05`, `1e+16`, `2.0`).

use serde_json::Value;

/// How to write: `sort_keys` sorts every object's keys (code-point order), `ensure_ascii`
/// escapes every non-ASCII character.
#[derive(Debug, Clone, Copy)]
pub struct Style {
    pub sort_keys: bool,
    pub ensure_ascii: bool,
}

/// `json.dumps(v, sort_keys=True, separators=(",", ":"))`: the sealed plaintext.
pub const SEALED: Style = Style {
    sort_keys: true,
    ensure_ascii: true,
};
/// `json.dumps(v, separators=(",", ":"), ensure_ascii=False)`: tools in the routing hint.
pub const COMPACT_UNICODE: Style = Style {
    sort_keys: false,
    ensure_ascii: false,
};
/// `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
pub const SORTED_UNICODE: Style = Style {
    sort_keys: true,
    ensure_ascii: false,
};

pub fn dumps(value: &Value, style: Style) -> String {
    let mut out = String::new();
    write_value(&mut out, value, style);
    out
}

fn write_value(out: &mut String, value: &Value, style: Style) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                out.push_str(&float_repr(f));
            }
        }
        Value::String(s) => write_str(out, s, style.ensure_ascii),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, item, style);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            if style.sort_keys {
                // Rust compares UTF-8 bytes, which orders as code points: Python's order.
                entries.sort_by(|a, b| a.0.cmp(b.0));
            }
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(out, key, style.ensure_ascii);
                out.push(':');
                write_value(out, item, style);
            }
            out.push('}');
        }
    }
}

fn write_str(out: &mut String, s: &str, ensure_ascii: bool) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if ensure_ascii && (c as u32) > 0x7e => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Python's `repr(float)`: the shortest digits that round-trip, fixed notation for exponents
/// -4..16, else `d.ddde±XX`.
pub fn float_repr(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 {
            "Infinity".into()
        } else {
            "-Infinity".into()
        };
    }
    if f == 0.0 {
        return if f.is_sign_negative() {
            "-0.0".into()
        } else {
            "0.0".into()
        };
    }
    // Rust's `{:e}` gives the shortest round-trip digits, e.g. "1.2345e-5".
    let sci = format!("{f:e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let negative = mantissa.starts_with('-');
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if (-4..16).contains(&exp) {
        if exp >= 0 {
            let point = (exp + 1) as usize;
            if digits.len() <= point {
                out.push_str(&digits);
                out.push_str(&"0".repeat(point - digits.len()));
                out.push_str(".0");
            } else {
                out.push_str(&digits[..point]);
                out.push('.');
                out.push_str(&digits[point..]);
            }
        } else {
            out.push_str("0.");
            out.push_str(&"0".repeat((-exp - 1) as usize));
            out.push_str(&digits);
        }
    } else {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if exp < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", exp.abs()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn floats_match_python_repr() {
        let cases = [
            (0.7, "0.7"),
            (1.0, "1.0"),
            (123.0, "123.0"),
            (1e-5, "1e-05"),
            (0.0001, "0.0001"),
            (1e16, "1e+16"),
            (1234567890123456.0, "1234567890123456.0"),
            (-2.5, "-2.5"),
            (1.5e300, "1.5e+300"),
            (0.1 + 0.2, "0.30000000000000004"),
        ];
        for (f, want) in cases {
            assert_eq!(float_repr(f), want, "{f}");
        }
    }

    #[test]
    fn sealed_style_sorts_and_escapes_like_python() {
        // python3 -c 'import json;print(json.dumps({"b":"é😀\n","a":[1,2.0,None,True]},
        //   sort_keys=True,separators=(",",":")))'
        let v = json!({"b": "é😀\n", "a": [1, 2.0, null, true]});
        assert_eq!(
            dumps(&v, SEALED),
            r#"{"a":[1,2.0,null,true],"b":"\u00e9\ud83d\ude00\n"}"#
        );
    }

    #[test]
    fn unicode_style_keeps_order_and_text() {
        let v: Value = serde_json::from_str(r#"{"z":"é","a":"\u0001"}"#).unwrap();
        assert_eq!(
            dumps(&v, COMPACT_UNICODE),
            "{\"z\":\"é\",\"a\":\"\\u0001\"}"
        );
    }
}

/// Replaces each lone UTF-16 surrogate escape (`\ud800` with no partner) in JSON text with
/// `�`, as Python and Go do when decoding. serde_json refuses lone surrogates; clients
/// (and the routing vectors) send them, and the gateway hashes U+FFFD in their place.
pub fn fix_lone_surrogates(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains("\\u") && !text.contains("\\U") {
        return std::borrow::Cow::Borrowed(text);
    }
    let bytes = text.as_bytes();
    let unit = |at: usize| -> Option<u16> {
        if at + 6 <= bytes.len() && bytes[at] == b'\\' && bytes[at + 1] == b'u' {
            u16::from_str_radix(std::str::from_utf8(&bytes[at + 2..at + 6]).ok()?, 16).ok()
        } else {
            None
        }
    };
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut changed = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            // Count the run of backslashes: an even run escapes itself.
            if let Some(u) = unit(i) {
                let high = (0xd800..0xdc00).contains(&u);
                let low = (0xdc00..0xe000).contains(&u);
                let paired = high && unit(i + 6).is_some_and(|n| (0xdc00..0xe000).contains(&n));
                if (high && !paired) || low {
                    out.push_str("\\ufffd");
                    changed = true;
                    i += 6;
                    continue;
                }
                if paired {
                    out.push_str(&text[i..i + 12]);
                    i += 12;
                    continue;
                }
                out.push_str(&text[i..i + 6]);
                i += 6;
                continue;
            }
            // Any other escape: copy it and the escaped character together.
            let end = (i + 2).min(bytes.len());
            out.push_str(&text[i..end]);
            i = end;
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        i += ch.len_utf8();
    }
    if changed {
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

#[cfg(test)]
mod surrogate_tests {
    use super::fix_lone_surrogates;

    #[test]
    fn lone_surrogates_become_replacement() {
        assert_eq!(
            fix_lone_surrogates(r#""a\ud800b""#),
            concat!(r#""a\"#, "ufffdb\"")
        );
        assert_eq!(fix_lone_surrogates(r#""😀""#), r#""😀""#);
        assert_eq!(fix_lone_surrogates(r#""\\ud800""#), r#""\\ud800""#);
        assert_eq!(
            fix_lone_surrogates(r#""\udc00""#),
            concat!(r#""\"#, "ufffd\"")
        );
    }
}
