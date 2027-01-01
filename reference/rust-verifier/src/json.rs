//! The strict JSON profile (§2.1).
//!
//! The reader is iterative, so hostile nesting cannot exhaust the stack, and it reports what a
//! platform parser would silently repair instead of repairing it.

use serde_json::{Map, Number, Value};

use crate::error::{Code, Result, err};
use crate::jcs::format_number;

pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
/// Deepest permitted value, with the top-level value at depth 0 (§2.2).
pub const MAX_DEPTH: usize = 128;

/// A syntactically valid RFC 8259 document and the defects the strict profile forbids.
#[derive(Debug)]
pub struct Document {
    /// The value. Anything nested deeper than the requested build depth is `null`.
    pub value: Value,
    /// Nesting depth of the deepest value, counting the root as 0.
    pub depth: usize,
    pub duplicate_name: bool,
    pub lone_surrogate: bool,
    /// A number whose nearest double is not finite.
    pub overflow: bool,
    /// A number above 2^53 - 1 in magnitude, or one that its nearest double does not print back as.
    pub inexact_number: bool,
}

impl Document {
    pub fn is_strict(&self) -> bool {
        !(self.duplicate_name || self.lone_surrogate || self.overflow)
    }
}

/// Parses `text` under the strict profile, with values nested at most `max_depth` deep.
pub fn parse_strict(text: &str, max_depth: usize) -> Result<Value> {
    match read(text, max_depth) {
        Some(document) if !document.is_strict() => err(
            Code::InvalidManifest,
            "JSON repeats a name, has an unpaired surrogate, or has a number out of range",
        ),
        Some(document) if document.depth > max_depth => {
            err(Code::InvalidManifest, "JSON is nested too deeply")
        }
        Some(document) => Ok(document.value),
        None => err(Code::InvalidManifest, "malformed JSON"),
    }
}

/// Nesting depth of `value`, counting `value` itself as 0.
pub fn depth(value: &Value) -> usize {
    let mut deepest = 0;
    let mut open = vec![(value, 0)];
    while let Some((value, depth)) = open.pop() {
        deepest = deepest.max(depth);
        match value {
            Value::Array(items) => open.extend(items.iter().map(|item| (item, depth + 1))),
            Value::Object(map) => open.extend(map.values().map(|item| (item, depth + 1))),
            _ => {}
        }
    }
    deepest
}

enum Frame {
    Array(Vec<Value>),
    Object(Map<String, Value>, String),
}

/// Reads one RFC 8259 document, or returns `None` when `text` is not one.
pub fn read(text: &str, build_depth: usize) -> Option<Document> {
    let mut reader = Reader {
        text,
        at: 0,
        document: Document {
            value: Value::Null,
            depth: 0,
            duplicate_name: false,
            lone_surrogate: false,
            overflow: false,
            inexact_number: false,
        },
    };
    let mut open: Vec<Frame> = Vec::new();
    loop {
        reader.skip_whitespace();
        reader.document.depth = reader.document.depth.max(open.len());
        let mut value = match reader.peek()? {
            b'{' => {
                reader.at += 1;
                reader.skip_whitespace();
                if reader.peek()? != b'}' {
                    let name = reader.name()?;
                    open.push(Frame::Object(Map::new(), name));
                    continue;
                }
                reader.at += 1;
                Value::Object(Map::new())
            }
            b'[' => {
                reader.at += 1;
                reader.skip_whitespace();
                if reader.peek()? != b']' {
                    open.push(Frame::Array(Vec::new()));
                    continue;
                }
                reader.at += 1;
                Value::Array(Vec::new())
            }
            b'"' => Value::String(reader.string()?),
            b't' => reader.literal("true", Value::Bool(true))?,
            b'f' => reader.literal("false", Value::Bool(false))?,
            b'n' => reader.literal("null", Value::Null)?,
            _ => reader.number()?,
        };
        // Attach the finished value, and every container it finishes.
        loop {
            reader.skip_whitespace();
            if open.len() > build_depth {
                value = Value::Null;
            }
            let Some(frame) = open.last_mut() else {
                reader.document.value = value;
                return (reader.at == text.len()).then_some(reader.document);
            };
            let closer = match frame {
                Frame::Array(items) => {
                    items.push(value);
                    b']'
                }
                Frame::Object(map, name) => {
                    reader.document.duplicate_name |=
                        map.insert(std::mem::take(name), value).is_some();
                    b'}'
                }
            };
            let next = reader.peek()?;
            reader.at += 1;
            if next == b',' {
                if let Frame::Object(_, name) = frame {
                    reader.skip_whitespace();
                    *name = reader.name()?;
                }
                break;
            }
            if next != closer {
                return None;
            }
            value = match open.pop()? {
                Frame::Array(items) => Value::Array(items),
                Frame::Object(map, _) => Value::Object(map),
            };
        }
    }
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
    document: Document,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn literal(&mut self, word: &str, value: Value) -> Option<Value> {
        self.text[self.at..].starts_with(word).then(|| {
            self.at += word.len();
            value
        })
    }

    /// A member name and the colon after it.
    fn name(&mut self) -> Option<String> {
        if self.peek()? != b'"' {
            return None;
        }
        let name = self.string()?;
        self.skip_whitespace();
        (self.peek()? == b':').then(|| self.at += 1)?;
        Some(name)
    }

    fn string(&mut self) -> Option<String> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let start = self.at;
            while !matches!(self.peek()?, b'"' | b'\\' | 0..=0x1f) {
                self.at += 1;
            }
            out.push_str(&self.text[start..self.at]);
            let stop = self.peek()?;
            self.at += 1;
            match stop {
                b'"' => return Some(out),
                b'\\' => {
                    let escape = self.peek()?;
                    self.at += 1;
                    out.push(match escape {
                        b'"' | b'\\' | b'/' => char::from(escape),
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode_escape()?,
                        _ => return None,
                    });
                }
                _ => return None,
            }
        }
    }

    /// The rest of a `\u` escape, joined with the following one when they form a surrogate pair.
    fn unicode_escape(&mut self) -> Option<char> {
        let first = self.hex4()?;
        if (0xd800..0xdc00).contains(&first) && self.text[self.at..].starts_with("\\u") {
            let resume = self.at;
            self.at += 2;
            let second = self.hex4()?;
            if (0xdc00..0xe000).contains(&second) {
                return char::from_u32(0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00));
            }
            self.at = resume;
        }
        Some(char::from_u32(first).unwrap_or_else(|| {
            self.document.lone_surrogate = true;
            char::REPLACEMENT_CHARACTER
        }))
    }

    fn hex4(&mut self) -> Option<u32> {
        let digits = self.text.as_bytes().get(self.at..self.at + 4)?;
        self.at += 4;
        digits.iter().try_fold(0, |value, &digit| {
            Some(value * 16 + char::from(digit).to_digit(16)?)
        })
    }

    fn digits(&mut self) -> Option<()> {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        (self.at > start).then_some(())
    }

    fn number(&mut self) -> Option<Value> {
        let start = self.at;
        if self.peek()? == b'-' {
            self.at += 1;
        }
        if self.peek()? == b'0' {
            self.at += 1;
        } else {
            self.digits()?;
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            self.digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            self.digits()?;
        }
        let literal = &self.text[start..self.at];
        let value: f64 = literal.parse().ok()?;
        self.document.overflow |= !value.is_finite();
        self.document.inexact_number |= !is_exact(literal, value);
        Some(number(value))
    }
}

/// The one representation of each double, so equal numbers compare equal however they were written.
fn number(value: f64) -> Value {
    const EXACT: f64 = (1u64 << 53) as f64;
    if value.fract() == 0.0 && value.abs() <= EXACT {
        return if value < 0.0 {
            Value::from(value as i64)
        } else {
            Value::from(value as u64)
        };
    }
    Number::from_f64(value).map_or(Value::Null, Value::Number)
}

fn is_exact(literal: &str, value: f64) -> bool {
    value.abs() <= MAX_SAFE_INTEGER as f64
        && unsigned_decimal(literal)
            .is_some_and(|decimal| Some(decimal) == unsigned_decimal(&format_number(value)))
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
    let shift = i64::try_from(trailing_zeros).ok()? - i64::try_from(fraction.len()).ok()?;
    Some((significant.to_owned(), exponent.checked_add(shift)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn strict(text: &str) -> Option<Value> {
        parse_strict(text, MAX_DEPTH).ok()
    }

    #[test]
    fn accepts_the_rfc8259_grammar() {
        for (text, value) in [
            (
                " {\"a\" : [1, 2.5, -3, true, null] }\r\n",
                json!({"a": [1, 2.5, -3, true, null]}),
            ),
            (r#""\u00e9\ud83d\ude00\/\b""#, json!("é😀/\u{8}")),
            ("{}", json!({})),
            ("[[],{}]", json!([[], {}])),
            ("1.0", json!(1)),
            ("-0", json!(0)),
            ("1e2", json!(100)),
            (r#"{"__proto__":1}"#, json!({"__proto__": 1})),
        ] {
            assert_eq!(strict(text), Some(value), "{text}");
        }
    }

    #[test]
    fn rejects_everything_else() {
        for text in [
            "",
            " ",
            "{",
            "[1,]",
            "{\"a\":1,}",
            "{,}",
            "01",
            "1.",
            ".5",
            "+1",
            "1e",
            "-",
            "nul",
            "1 2",
            "\"\u{1}\"",
            "\"a",
            "\"\\x\"",
            "\"\\u12g4\"",
            "{\"a\"}",
            "{1:2}",
            "[1}",
            "{\"a\":1]",
            "]",
            "\u{feff}{}",
            "NaN",
            "Infinity",
            "'a'",
            "[1]//",
            "\u{a0}1",
        ] {
            assert!(read(text, MAX_DEPTH).is_none(), "{text:?}");
        }
    }

    #[test]
    fn rejects_repeated_names_surrogates_and_overflow_at_every_depth() {
        for text in [
            r#"{"a":1,"a":1}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"[{"x":{"a":1,"b":2,"a":3}}]"#,
            r#""\ud800""#,
            r#""\ud800\u0041""#,
            r#""\ude00\ud83d""#,
            r#"{"\ud800":1}"#,
            "1e999",
            "[-1e999]",
        ] {
            assert!(read(text, MAX_DEPTH).is_some(), "{text}");
            assert!(strict(text).is_none(), "{text}");
        }
        assert!(strict(r#"{"a":{"a":1},"b":[{"a":1},{"a":2}]}"#).is_some());
    }

    #[test]
    fn limits_depth_without_recursion() {
        let nested = |n: usize| format!("{}1{}", "[".repeat(n), "]".repeat(n));
        assert!(strict(&nested(128)).is_some());
        assert!(strict(&nested(129)).is_none());
        let document = read(&nested(200_000), 32).unwrap();
        assert_eq!(document.depth, 200_000);
        assert_eq!(depth(&document.value), 33);
        for (text, expected) in [("1", 0), ("[]", 0), ("[1]", 1), (r#"{"a":[{}]}"#, 2)] {
            assert_eq!(read(text, 9).unwrap().depth, expected, "{text}");
        }
    }

    #[test]
    fn flags_numbers_that_parsing_alters() {
        for (text, exact) in [
            ("9007199254740991", true),
            ("-9007199254740991", true),
            ("1.50e2", true),
            ("0.1", true),
            ("0e999999999999999999999", true),
            ("5e-324", true),
            ("1e-999", false),
            ("9007199254740992", false),
            ("9007199254740991.4", false),
            ("1e300", false),
            ("0.1000000000000000055", false),
        ] {
            assert_eq!(!read(text, 1).unwrap().inexact_number, exact, "{text}");
        }
    }
}
