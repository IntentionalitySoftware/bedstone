//! Reading typed members out of closed JSON objects, and the identifier grammars (§2.5).

use serde_json::{Map, Value};

use crate::error::{Code, Result, err, valid};
use crate::jcs::utf16_cmp;
use crate::json::MAX_SAFE_INTEGER;

pub type Object = Map<String, Value>;

/// Length in UTF-16 code units.
pub fn units(text: &str) -> usize {
    text.encode_utf16().count()
}

fn matches(text: &str, max: usize, first: fn(u8) -> bool, rest: fn(u8) -> bool) -> bool {
    let mut bytes = text.bytes();
    text.len() <= max && bytes.next().is_some_and(first) && bytes.all(rest)
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_digest(text: &str) -> bool {
    is_hex(text, 64)
}

pub fn is_log_id(text: &str) -> bool {
    is_hex(text, 32)
}

pub fn is_fingerprint(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(is_digest)
}

pub fn is_repo_id(text: &str) -> bool {
    text.strip_prefix("bedstone:").is_some_and(is_digest)
}

pub fn is_key_id(text: &str) -> bool {
    matches(
        text,
        128,
        |b| b.is_ascii_alphanumeric(),
        |b| b.is_ascii_alphanumeric() || b"._:@+-".contains(&b),
    )
}

pub fn is_ref_name(text: &str) -> bool {
    text != "policy"
        && matches(
            text,
            128,
            |b| b.is_ascii_alphanumeric(),
            |b| b.is_ascii_alphanumeric() || b"._/-".contains(&b),
        )
}

pub fn is_symbol(text: &str) -> bool {
    matches(
        text,
        64,
        |b| b.is_ascii_lowercase() || b.is_ascii_digit(),
        |b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._:+-".contains(&b),
    )
}

pub fn is_opaque(text: &str) -> bool {
    (1..=256).contains(&units(text)) && !text.chars().any(|c| c < ' ' || c == '\u{7f}')
}

pub fn is_tree_path(text: &str) -> bool {
    !text.contains('\\')
        && !text.chars().any(|c| c < ' ')
        && text
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".." | "__proto__"))
}

pub fn is_path_prefix(text: &str) -> bool {
    is_tree_path(text) && units(text) <= 4096
}

/// Whether `prefix` covers `path`, by whole segments (§4.6).
pub fn covers(prefix: &str, path: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Whether each string is greater than the one before, in UTF-16 code unit order.
pub fn is_ascending(items: &[String]) -> bool {
    items.is_sorted_by(|a, b| utf16_cmp(a, b).is_lt())
}

/// One closed object. Every member read is remembered, and `finish` rejects any other.
pub struct Fields<'a> {
    map: &'a Object,
    known: Vec<&'static str>,
    what: &'static str,
}

impl<'a> Fields<'a> {
    pub fn new(value: &'a Value, what: &'static str) -> Result<Self> {
        match value {
            Value::Object(map) => Ok(Self {
                map,
                known: Vec::new(),
                what,
            }),
            _ => err(Code::InvalidManifest, format!("{what} is not an object")),
        }
    }

    fn fail<T>(&self, name: &str, problem: &str) -> Result<T> {
        err(
            Code::InvalidManifest,
            format!("{}.{name} {problem}", self.what),
        )
    }

    pub fn get(&mut self, name: &'static str) -> Option<&'a Value> {
        self.known.push(name);
        self.map.get(name)
    }

    pub fn need(&mut self, name: &'static str) -> Result<&'a Value> {
        match self.get(name) {
            Some(value) => Ok(value),
            None => self.fail(name, "is missing"),
        }
    }

    pub fn finish(self) -> Result<()> {
        match self.map.keys().find(|k| !self.known.contains(&k.as_str())) {
            Some(name) => self.fail(name, "is not a member of this object"),
            None => Ok(()),
        }
    }

    pub fn opt_text(
        &mut self,
        name: &'static str,
        check: impl Fn(&str) -> bool,
    ) -> Result<Option<String>> {
        match self.get(name) {
            None => Ok(None),
            Some(Value::String(text)) if check(text) => Ok(Some(text.clone())),
            Some(_) => self.fail(name, "is malformed"),
        }
    }

    pub fn text(&mut self, name: &'static str, check: impl Fn(&str) -> bool) -> Result<String> {
        match self.opt_text(name, check)? {
            Some(text) => Ok(text),
            None => self.fail(name, "is missing"),
        }
    }

    pub fn literal(&mut self, name: &'static str, expected: &str) -> Result<()> {
        self.text(name, |text| text == expected).map(drop)
    }

    pub fn opt_integer(&mut self, name: &'static str, min: u64, max: u64) -> Result<Option<u64>> {
        match self.get(name) {
            None => Ok(None),
            Some(value) => match value.as_u64() {
                Some(n) if (min..=max).contains(&n) => Ok(Some(n)),
                _ => self.fail(name, "is not an integer in range"),
            },
        }
    }

    pub fn integer(&mut self, name: &'static str, min: u64, max: u64) -> Result<u64> {
        match self.opt_integer(name, min, max)? {
            Some(n) => Ok(n),
            None => self.fail(name, "is missing"),
        }
    }

    pub fn timestamp(&mut self, name: &'static str) -> Result<u64> {
        self.integer(name, 0, MAX_SAFE_INTEGER)
    }

    pub fn opt_boolean(&mut self, name: &'static str) -> Result<Option<bool>> {
        match self.get(name) {
            None => Ok(None),
            Some(Value::Bool(value)) => Ok(Some(*value)),
            Some(_) => self.fail(name, "is not a boolean"),
        }
    }

    pub fn opt_array(
        &mut self,
        name: &'static str,
        min: usize,
        max: usize,
    ) -> Result<Option<&'a [Value]>> {
        match self.get(name) {
            None => Ok(None),
            Some(Value::Array(items)) if (min..=max).contains(&items.len()) => Ok(Some(items)),
            Some(_) => self.fail(name, "is not an array of a permitted length"),
        }
    }

    pub fn array(&mut self, name: &'static str, min: usize, max: usize) -> Result<&'a [Value]> {
        match self.opt_array(name, min, max)? {
            Some(items) => Ok(items),
            None => self.fail(name, "is missing"),
        }
    }

    /// An optional array of distinct strings that each satisfy `check`.
    pub fn opt_set(
        &mut self,
        name: &'static str,
        min: usize,
        max: usize,
        check: impl Fn(&str) -> bool,
    ) -> Result<Option<Vec<String>>> {
        let Some(items) = self.opt_array(name, min, max)? else {
            return Ok(None);
        };
        match distinct_strings(items, check) {
            Some(set) => Ok(Some(set)),
            None => self.fail(name, "is not a set of well-formed strings"),
        }
    }

    pub fn set(
        &mut self,
        name: &'static str,
        min: usize,
        max: usize,
        check: impl Fn(&str) -> bool,
    ) -> Result<Vec<String>> {
        match self.opt_set(name, min, max, check)? {
            Some(set) => Ok(set),
            None => self.fail(name, "is missing"),
        }
    }

    /// An optional object of at most `max` members whose names satisfy `check`.
    pub fn opt_map(
        &mut self,
        name: &'static str,
        max: usize,
        check: impl Fn(&str) -> bool,
    ) -> Result<Option<&'a Object>> {
        match self.get(name) {
            None => Ok(None),
            Some(Value::Object(map)) if map.len() <= max && map.keys().all(|k| check(k)) => {
                Ok(Some(map))
            }
            Some(_) => self.fail(name, "is not an object with permitted members"),
        }
    }

    /// `metadata`, `trailers`, and `claims` (§2.6).
    pub fn opt_string_map(&mut self, name: &'static str) -> Result<Option<Object>> {
        let map = self.opt_map(name, 64, is_key_id)?;
        let well_formed = map.is_none_or(|map| {
            map.values()
                .all(|v| v.as_str().is_some_and(|text| units(text) <= 1024))
        });
        valid(well_formed, "a string map has a malformed value")?;
        Ok(map.cloned())
    }
}

pub fn distinct_strings(items: &[Value], check: impl Fn(&str) -> bool) -> Option<Vec<String>> {
    let set: Vec<String> = items
        .iter()
        .map(|item| item.as_str().filter(|text| check(text)).map(str::to_owned))
        .collect::<Option<_>>()?;
    let distinct: std::collections::HashSet<&String> = set.iter().collect();
    (distinct.len() == set.len()).then_some(set)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_grammars() {
        assert!(is_key_id("agent-12@host") && is_key_id(&"a".repeat(128)));
        assert!(!is_key_id("") && !is_key_id("-a") && !is_key_id(&"a".repeat(129)));
        assert!(is_ref_name("feature/x") && is_ref_name(&"a".repeat(64)));
        assert!(!is_ref_name("__proto__"));
        assert!(!is_ref_name("policy") && !is_ref_name("/a") && !is_ref_name("a b"));
        assert!(is_symbol("a.b:c+d-e_f") && !is_symbol("A") && !is_symbol(&"a".repeat(65)));
        assert!(is_opaque("release/stable") && !is_opaque("") && !is_opaque("a\u{7f}"));
        assert!(is_opaque(&"😀".repeat(128)) && !is_opaque(&"😀".repeat(129)));
    }

    #[test]
    fn tree_paths_and_prefixes() {
        for path in ["a", "a/b.json", "...", "a\u{7f}", "é/😀"] {
            assert!(is_tree_path(path), "{path}");
        }
        for path in [
            "",
            "/a",
            "a/",
            "a//b",
            "a/../b",
            "./a",
            "a\\b",
            "a\nb",
            "x/__proto__",
        ] {
            assert!(!is_tree_path(path), "{path}");
        }
        assert!(
            covers("a", "a") && covers("a", "a/b") && !covers("a", "ab") && !covers("a/b", "a")
        );
    }
}
