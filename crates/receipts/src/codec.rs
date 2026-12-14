//! Small readers that behave exactly as the Python standard library calls the platform uses, so a
//! receipt the platform accepts is accepted here and one it refuses is refused here:
//! `base64.urlsafe_b64decode` (keys and signatures), `base64.b64decode(validate=True)` (the sealed
//! blob), `bytes.fromhex` (caller keys) and `datetime.fromisoformat(...).timestamp()` (proof times).
//! Matched to Python 3.12, the platform's runtime (3.13 made `b64decode(validate=True)` stricter).

/// `binascii.a2b_base64(data, strict_mode=False)`: characters outside the alphabet are skipped, a
/// pad sequence ends the input, and an unfinished group is an error.
fn a2b_base64(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() * 3 / 4);
    let mut quad_pos = 0u8;
    let mut left: u32 = 0;
    let mut pads = 0u8;
    for &c in data {
        if c == b'=' {
            if quad_pos >= 2 {
                pads += 1;
                if quad_pos + pads >= 4 {
                    return Some(out);
                }
            }
            continue;
        }
        let Some(v) = sextet(c) else { continue };
        pads = 0;
        match quad_pos {
            0 => {
                quad_pos = 1;
                left = v;
            }
            1 => {
                quad_pos = 2;
                out.push((((left << 2) | (v >> 4)) & 0xff) as u8);
                left = v & 0x0f;
            }
            2 => {
                quad_pos = 3;
                out.push((((left << 4) | (v >> 2)) & 0xff) as u8);
                left = v & 0x03;
            }
            _ => {
                quad_pos = 0;
                out.push((((left << 6) | v) & 0xff) as u8);
                left = 0;
            }
        }
    }
    if quad_pos != 0 { None } else { Some(out) }
}

fn sextet(c: u8) -> Option<u32> {
    let v = match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(v))
}

/// The platform's `_from_text` / `protocol.from_text`: URL-safe base64 with the padding added
/// back (`urlsafe_b64decode(text + "=" * (-len(text) % 4))`).
pub fn from_text(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() {
        return None;
    }
    let pad = (4 - text.len() % 4) % 4;
    let mut bytes: Vec<u8> = text
        .bytes()
        .map(|b| match b {
            b'-' => b'+',
            b'_' => b'/',
            b => b,
        })
        .collect();
    bytes.extend(std::iter::repeat_n(b'=', pad));
    a2b_base64(&bytes)
}

/// `base64.b64decode(text, validate=True)`: only the standard alphabet then at most two `=`.
pub fn b64decode_validate(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let body_end = bytes
        .iter()
        .position(|&b| sextet(b).is_none())
        .unwrap_or(bytes.len());
    let rest = &bytes[body_end..];
    if rest.len() > 2 || rest.iter().any(|&b| b != b'=') {
        return None;
    }
    a2b_base64(bytes)
}

/// `bytes.fromhex(text)`: pairs of hex digits, ASCII whitespace allowed between pairs.
pub fn fromhex(text: &str) -> Option<Vec<u8>> {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    loop {
        while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            i += 1;
        }
        if i >= b.len() {
            return Some(out);
        }
        let hi = hex_digit(b[i])?;
        let lo = hex_digit(*b.get(i + 1)?)?;
        out.push(hi << 4 | lo);
        i += 2;
    }
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// `int(datetime.fromisoformat(text).timestamp() * 1000)`, the platform's `_ms`, for the forms the
/// platform writes: `YYYY-MM-DD[T| ]HH:MM[:SS[.ffffff]][Z|±HH:MM[:SS]|±HHMM]`. A time with no zone
/// is read as UTC (Python would read it as the machine's local time; the platform always sends a
/// zone). Computed the way Python does it, in floating point, so rounding matches to the ms.
pub fn iso_to_ms(text: &str) -> Option<i64> {
    let t = text.as_bytes();
    if t.len() < 10 || !text.is_ascii() {
        return None;
    }
    let year = digits(t, 0, 4)?;
    if t[4] != b'-' || t[7] != b'-' {
        return None;
    }
    let month = digits(t, 5, 2)?;
    let day = digits(t, 8, 2)?;
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    let (mut hour, mut minute, mut second, mut micros) = (0, 0, 0, 0);
    let mut offset_s: i64 = 0;
    if t.len() > 10 {
        let rest = &t[11..];
        if rest.len() < 5 || rest[2] != b':' {
            return None;
        }
        hour = digits(rest, 0, 2)?;
        minute = digits(rest, 3, 2)?;
        let mut i = 5;
        if rest.get(i) == Some(&b':') {
            second = digits(rest, i + 1, 2)?;
            i += 3;
            if rest.get(i) == Some(&b'.') || rest.get(i) == Some(&b',') {
                i += 1;
                let start = i;
                while i < rest.len() && rest[i].is_ascii_digit() {
                    i += 1;
                }
                if i == start {
                    return None;
                }
                let mut frac: String =
                    String::from_utf8_lossy(&rest[start..i.min(start + 6)]).into();
                while frac.len() < 6 {
                    frac.push('0');
                }
                micros = frac.parse().ok()?;
            }
        }
        if hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        let zone = &rest[i..];
        offset_s = match zone {
            [] => 0,
            [b'Z'] => 0,
            [sign @ (b'+' | b'-'), z @ ..] => {
                let (h, m, s) = match z.len() {
                    4 => (digits(z, 0, 2)?, digits(z, 2, 2)?, 0),
                    5 if z[2] == b':' => (digits(z, 0, 2)?, digits(z, 3, 2)?, 0),
                    8 if z[2] == b':' && z[5] == b':' => {
                        (digits(z, 0, 2)?, digits(z, 3, 2)?, digits(z, 6, 2)?)
                    }
                    _ => return None,
                };
                if h > 23 || m > 59 || s > 59 {
                    return None;
                }
                let total = h * 3600 + m * 60 + s;
                if *sign == b'-' { -total } else { total }
            }
            _ => return None,
        };
    }
    let days = days_from_civil(year, month, day);
    let total_us: i64 =
        ((days * 86_400 + hour * 3600 + minute * 60 + second - offset_s) * 1_000_000) + micros;
    // timedelta.total_seconds() is a correctly rounded int division; then * 1000 and int().
    let seconds = total_us as f64 / 1e6;
    Some((seconds * 1000.0) as i64)
}

fn digits(t: &[u8], at: usize, n: usize) -> Option<i64> {
    let s = t.get(at..at + n)?;
    if !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(s.iter().fold(0, |acc, d| acc * 10 + i64::from(d - b'0')))
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_safe_text_decodes_like_python() {
        assert_eq!(from_text("AAEC").as_deref(), Some(&[0u8, 1, 2][..]));
        assert_eq!(from_text("_-8").as_deref(), Some(&[0xff, 0xef][..]));
        // Python skips characters outside the alphabet (padding is counted on the raw length).
        assert_eq!(from_text("AA.EC").as_deref(), Some(&[0u8, 1, 2][..]));
        assert_eq!(from_text("A"), None);
        assert_eq!(from_text("é"), None);
    }

    #[test]
    fn strict_base64_needs_the_standard_alphabet() {
        assert_eq!(
            b64decode_validate("AAEC").as_deref(),
            Some(&[0u8, 1, 2][..])
        );
        assert_eq!(b64decode_validate("AA=="), Some(vec![0]));
        assert_eq!(b64decode_validate("AA"), None);
        assert_eq!(b64decode_validate("A-EC"), None);
        assert_eq!(b64decode_validate("AA=A"), None);
    }

    #[test]
    fn hex_reads_like_bytes_fromhex() {
        assert_eq!(fromhex("0aFF"), Some(vec![10, 255]));
        assert_eq!(fromhex(" 0a ff "), Some(vec![10, 255]));
        assert_eq!(fromhex("0 a"), None);
        assert_eq!(fromhex("abc"), None);
    }

    #[test]
    fn iso_times_read_like_python() {
        // datetime(2026, 12, 6, 4, 0, tzinfo=UTC).timestamp() * 1000
        assert_eq!(
            iso_to_ms("2026-12-06T04:00:00+00:00"),
            Some(1_796_529_600_000)
        );
        assert_eq!(iso_to_ms("2026-12-06T04:00:00Z"), Some(1_796_529_600_000));
        assert_eq!(
            iso_to_ms("2026-12-06T09:30:00.123456+05:30"),
            Some(1_796_529_600_123)
        );
        assert_eq!(iso_to_ms("2026-12-06"), Some(1_796_515_200_000));
        assert_eq!(iso_to_ms("2026-13-06T04:00:00Z"), None);
        assert_eq!(iso_to_ms("yesterday"), None);
    }
}
