//! RFC 8785 JSON Canonicalization Scheme.

use serde_json::{Map, Value};

use sha2::{Digest, Sha256};

/// Serializes `value` as RFC 8785 canonical JSON.
pub fn canonicalize(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha256(bytes))
}

/// SHA-256 of the canonical form of `value`, as 64 lowercase hex characters.
pub fn digest(value: &Value) -> String {
    sha256_hex(canonicalize(value).as_bytes())
}

/// The prefixed form that fingerprints and running digests use (§2.3).
pub fn fingerprint(value: &Value) -> String {
    format!("sha256:{}", digest(value))
}

/// Orders keys by UTF-16 code unit, which differs from code-point order above U+FFFF.
pub fn utf16_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Returns the keys of `map` in RFC 8785 order.
pub fn sorted_keys(map: &Map<String, Value>) -> Vec<&String> {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_by(|a, b| utf16_cmp(a, b));
    keys
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            out.push_str(&format_number(
                n.as_f64().expect("JSON numbers are finite doubles"),
            ));
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, key) in sorted_keys(map).into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(&map[key], out);
            }
            out.push('}');
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// ECMAScript `Number::toString` (ECMA-262 §6.1.6.1.20), as RFC 8785 §3.2.2.3 requires.
pub fn format_number(n: f64) -> String {
    if n == 0.0 {
        return "0".into();
    }
    let sci = shortest_digits(n.abs());
    let (mantissa, exponent) = sci.split_once('e').expect("exponential form");
    let digits = mantissa.replace('.', "");
    let count = digits.len() as i32;
    let point = exponent.parse::<i32>().expect("exponent") + 1;

    let mut out = String::from(if n < 0.0 { "-" } else { "" });
    if count <= point && point <= 21 {
        out.push_str(&digits);
        out.push_str(&"0".repeat((point - count) as usize));
    } else if 0 < point && point <= 21 {
        let (whole, fraction) = digits.split_at(point as usize);
        out.push_str(whole);
        out.push('.');
        out.push_str(fraction);
    } else if -6 < point && point <= 0 {
        out.push_str("0.");
        out.push_str(&"0".repeat(-point as usize));
        out.push_str(&digits);
    } else {
        let (first, rest) = digits.split_at(1);
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        let power = point - 1;
        out.push_str(if power < 0 { "e-" } else { "e+" });
        out.push_str(&power.abs().to_string());
    }
    out
}

/// Shortest round-trip digits of `n` in exponential form, breaking exact ties to even.
///
/// `{:e}` finds the right digit count but rounds ties up, where ECMAScript and RFC 8785 round to even.
/// `1424953923781206.25` must serialize as `1424953923781206.2`.
fn shortest_digits(n: f64) -> String {
    let shortest = format!("{n:e}");
    let mantissa = shortest.split('e').next().expect("split yields one part");
    let fraction_digits = mantissa.len().saturating_sub(2);
    let nearest = format!("{n:.fraction_digits$e}");
    if nearest.parse() == Ok(n) {
        nearest
    } else {
        shortest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{MAX_DEPTH, parse_strict};

    fn parse(text: &str) -> crate::error::Result<Value> {
        parse_strict(text, MAX_DEPTH)
    }

    #[test]
    fn numbers_match_rfc8785_appendix_b() {
        for (bits, expected) in [
            (0x0000000000000000u64, "0"),
            (0x8000000000000000, "0"),
            (0x0000000000000001, "5e-324"),
            (0x8000000000000001, "-5e-324"),
            (0x7fefffffffffffff, "1.7976931348623157e+308"),
            (0xffefffffffffffff, "-1.7976931348623157e+308"),
            (0x4340000000000000, "9007199254740992"),
            (0xc340000000000000, "-9007199254740992"),
            (0x4430000000000000, "295147905179352830000"),
            (0x44b52d02c7e14af5, "9.999999999999997e+22"),
            (0x44b52d02c7e14af6, "1e+23"),
            (0x44b52d02c7e14af7, "1.0000000000000001e+23"),
            (0x444b1ae4d6e2ef4e, "999999999999999700000"),
            (0x444b1ae4d6e2ef4f, "999999999999999900000"),
            (0x444b1ae4d6e2ef50, "1e+21"),
            (0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"),
            (0x3eb0c6f7a0b5ed8d, "0.000001"),
            (0x41b3de4355555553, "333333333.3333332"),
            (0x41b3de4355555554, "333333333.33333325"),
            (0x41b3de4355555555, "333333333.3333333"),
            (0x41b3de4355555556, "333333333.3333334"),
            (0x41b3de4355555557, "333333333.33333343"),
            (0xbecbf647612f3696, "-0.0000033333333333333333"),
            (0x43143ff3c1cb0959, "1424953923781206.2"),
        ] {
            assert_eq!(format_number(f64::from_bits(bits)), expected, "{bits:016x}");
        }
    }

    #[test]
    fn rfc8785_section_3_2_2_sample() {
        let input = r#"{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","literals":[null,true,false]}"#;
        assert_eq!(
            canonicalize(&parse(input).unwrap()),
            r#"{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}"#
        );
    }

    #[test]
    fn keys_sort_by_utf16_code_unit_not_code_point() {
        let input =
            r#"{"\ufb33":1,"\ud83d\ude00":2,"\u20ac":3,"\r":4,"1":5,"\u0080":6,"\u00f6":7}"#;
        let parsed = parse(input).unwrap();
        let order: Vec<i64> = sorted_keys(parsed.as_object().unwrap())
            .iter()
            .map(|k| parsed[*k].as_i64().unwrap())
            .collect();
        assert_eq!(order, [4, 5, 6, 7, 3, 2, 1]);
    }
}
