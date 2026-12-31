//! Detects JSON text that parsing would silently alter.

use std::collections::HashSet;

use serde::de::IgnoredAny;

use crate::jcs::format_number;
use crate::manifest::MAX_SAFE_INTEGER;

#[derive(Debug, PartialEq, Eq)]
pub struct JsonInspection {
    /// Nesting depth of the deepest value, counting the root as 0.
    pub depth: usize,
    /// Whether parsing keeps everything the text says: no object repeats a key, no string holds an
    /// unpaired UTF-16 surrogate, and every number is within ±(2^53 - 1) and survives conversion
    /// to a double exactly.
    pub lossless: bool,
}

/// Inspects `text`, or returns `None` if it is not valid JSON.
pub fn inspect_json(text: &str) -> Option<JsonInspection> {
    // `IgnoredAny` checks syntax only: no number range, surrogate, or recursion limits.
    serde_json::from_str::<IgnoredAny>(text).ok()?;

    let bytes = text.as_bytes();
    // One entry per open container: the keys seen so far in an object, or `None` for an array.
    let mut open: Vec<Option<HashSet<String>>> = Vec::new();
    let mut expect_key = false;
    let mut depth = 0;
    let mut lossless = true;

    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        i += 1;
        match bytes[start] {
            opener @ (b'{' | b'[') => {
                depth = depth.max(open.len());
                expect_key = opener == b'{';
                open.push(expect_key.then(HashSet::new));
            }
            b'}' | b']' => {
                open.pop();
                expect_key = false;
            }
            b',' => expect_key = matches!(open.last(), Some(Some(_))),
            b'"' => {
                while bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                // Only an unpaired surrogate escape stops a valid JSON string from decoding.
                let value = serde_json::from_str::<String>(&text[start..i]).ok();
                lossless &= value.is_some();
                if expect_key {
                    if let (Some(Some(keys)), Some(key)) = (open.last_mut(), value) {
                        lossless &= keys.insert(key);
                    }
                    expect_key = false;
                } else {
                    depth = depth.max(open.len());
                }
            }
            first @ (b'-' | b'0'..=b'9' | b'a'..=b'z') => {
                while bytes
                    .get(i)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.'))
                {
                    i += 1;
                }
                depth = depth.max(open.len());
                lossless &= first.is_ascii_lowercase() || is_lossless_number(&text[start..i]);
            }
            _ => {}
        }
    }
    Some(JsonInspection { depth, lossless })
}

fn is_lossless_number(literal: &str) -> bool {
    let value: f64 = literal.parse().expect("JSON numbers parse as doubles");
    value.abs() <= MAX_SAFE_INTEGER as f64
        && unsigned_decimal(literal)
            .is_some_and(|d| Some(d) == unsigned_decimal(&format_number(value)))
}

/// Reduces a number literal to significant digits and a power of ten, which are equal exactly when
/// the unsigned decimal values are. Returns `None` for an exponent too large to represent.
fn unsigned_decimal(literal: &str) -> Option<(String, i64)> {
    let literal = literal.trim_start_matches('-');
    let (mantissa, exponent) = literal.split_once(['e', 'E']).unwrap_or((literal, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let significant = digits.trim_end_matches('0');
    let trailing_zeros = digits.len() - significant.len();
    let significant = significant.trim_start_matches('0');
    if significant.is_empty() {
        return Some((String::new(), 0));
    }
    let exponent: i64 = exponent.parse().ok()?;
    let shift = trailing_zeros as i64 - fraction.len() as i64;
    Some((significant.to_owned(), exponent.checked_add(shift)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lossless(text: &str) -> bool {
        inspect_json(text).expect("valid JSON").lossless
    }

    #[test]
    fn accepts_json_that_parsing_preserves() {
        for text in [
            "9007199254740991",
            "-9007199254740991",
            "1.0",
            "1.50e2",
            "0.1",
            "-0",
            "0e999999999999999999999",
            "5e-324",
            r#"{"a":{"a":1},"b":[{"a":1},{"a":2}]}"#,
            r#""\ud83d\ude00""#,
            r#"{"a":"a","b":"a"}"#,
        ] {
            assert!(lossless(text), "{text}");
        }
    }

    #[test]
    fn rejects_json_that_parsing_alters() {
        for text in [
            "1e999",
            "-1e999",
            "1e-999",
            "1e-99999999999999999999",
            "9007199254740992",
            "-9007199254740993",
            "9007199254740991.4",
            "1e300",
            "0.1000000000000000055",
            r#"{"a":1,"a":1}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"[{"x":{"a":1,"b":2,"a":3}}]"#,
            r#""\ud800""#,
            r#""\ude00\ud83d""#,
            r#"{"\ud800":1}"#,
        ] {
            assert!(!lossless(text), "{text}");
        }
    }

    #[test]
    fn measures_depth_and_rejects_invalid_syntax() {
        for (text, depth) in [("1", 0), ("[]", 0), ("[1]", 1), (r#"{"a":[{}]}"#, 2)] {
            assert_eq!(inspect_json(text).unwrap().depth, depth, "{text}");
        }
        let deep = format!("{}{}", "[".repeat(5_000), "]".repeat(5_000));
        assert_eq!(inspect_json(&deep).unwrap().depth, 4_999);
        for text in ["", "{", "[1,]", "01", "1e", "\"\u{1}\"", "nul", "1 2"] {
            assert_eq!(inspect_json(text), None, "{text}");
        }
    }
}
