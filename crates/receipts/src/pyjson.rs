//! JSON written byte for byte as the platform's Python writes it for signing and hashing:
//! `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
//!
//! In plain words: keys sorted, no spaces, non-English letters kept as they are (not `\u` escaped),
//! and decimal numbers written the way Python prints them (`1e-05`, `1e+16`, `2.0`). The box signs
//! these exact bytes, so one different byte means "the receipt was changed".
//!
//! Known limit: a whole number too large for 64 bits is read by serde_json as a decimal, so it is
//! written differently from Python (which keeps it exact). No receipt field can hold one.

use serde_json::Value;

/// The canonical text of `value`.
pub fn dumps(value: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, value);
    out
}

fn write_value(out: &mut String, value: &Value) {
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
            } else {
                out.push_str(&n.to_string());
            }
        }
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // Python sorts str keys by code point; UTF-8 byte order is the same order.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, key);
                out.push(':');
                if let Some(v) = map.get(key) {
                    write_value(out, v);
                }
            }
            out.push('}');
        }
    }
}

/// Python's `py_encode_basestring`: only `"`, `\` and control characters are escaped.
fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Python's `repr(float)`: the shortest digits that read back the same, in fixed form when the
/// decimal point sits between 10^-5 and 10^16, else `d.ddde±XX`.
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
    let sign = if f.is_sign_negative() { "-" } else { "" };
    if f == 0.0 {
        return format!("{sign}0.0");
    }
    // Rust's `{:e}` gives the same shortest round-trip digits as Python's repr.
    let sci = format!("{:e}", f.abs());
    let (mantissa, exp) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let decpt = exp + 1;
    let n = digits.len() as i32;
    let body = if decpt <= -4 || decpt > 16 {
        let mut s = digits[..1].to_string();
        if digits.len() > 1 {
            s.push('.');
            s.push_str(&digits[1..]);
        }
        let e = decpt - 1;
        s.push_str(&format!("e{}{:02}", if e < 0 { '-' } else { '+' }, e.abs()));
        s
    } else if decpt <= 0 {
        format!("0.{}{}", "0".repeat((-decpt) as usize), digits)
    } else if decpt >= n {
        format!("{}{}.0", digits, "0".repeat((decpt - n) as usize))
    } else {
        let (a, b) = digits.split_at(decpt as usize);
        format!("{a}.{b}")
    };
    format!("{sign}{body}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn floats_print_as_python_repr() {
        let cases = [
            (1.0, "1.0"),
            (0.1, "0.1"),
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (1.5e16, "1.5e+16"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.25e-7, "1.25e-07"),
            (123.456, "123.456"),
            (-2.5, "-2.5"),
            (-0.0, "-0.0"),
            (1e100, "1e+100"),
            (12345678.9, "12345678.9"),
            (0.3333333333333333, "0.3333333333333333"),
        ];
        for (f, want) in cases {
            assert_eq!(float_repr(f), want, "{f}");
        }
    }

    /// Expected text produced by CPython 3 `json.dumps(json.loads(SRC), sort_keys=True,
    /// separators=(",", ":"), ensure_ascii=False)`.
    #[test]
    fn matches_python_on_awkward_values() {
        let src = "{\"z\":[1e22,1.7976931348623157e308,5e-324,0.1,100.0,1e-7,123456789012345.6,-0.0,18446744073709551615,-9223372036854775808,1E5,2.50],\"\u{e9}\":\"\u{2028}\\u0000\\u007f\u{1f600}\\u001f\",\"aa\":{\"\":null,\"B\":false}}";
        let want = "{\"aa\":{\"\":null,\"B\":false},\"z\":[1e+22,1.7976931348623157e+308,5e-324,0.1,100.0,1e-07,123456789012345.6,-0.0,18446744073709551615,-9223372036854775808,100000.0,2.5],\"\u{e9}\":\"\u{2028}\\u0000\u{7f}\u{1f600}\\u001f\"}";
        let v: Value = serde_json::from_str(src).unwrap_or(Value::Null);
        assert_eq!(dumps(&v), want);
    }

    #[test]
    fn objects_sort_and_text_stays_unescaped() {
        let v =
            json!({"b": [1, 2.0, null, true], "a": "é\n\"\\\u{1}😀", "A": {"z": 1e-5, "y": -3}});
        assert_eq!(
            dumps(&v),
            "{\"A\":{\"y\":-3,\"z\":1e-05},\"a\":\"é\\n\\\"\\\\\\u0001😀\",\"b\":[1,2.0,null,true]}"
        );
    }
}
