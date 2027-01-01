//! Pure identifiers. No filesystem access, clock reads, locks or number allocation.
//! Plan callers must normalize changes and supply the decided POSIX path first.

use ioc_core::sha256::sha256_hex;
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AddrError {
    #[error("unsupported JSON domain: null or non-integer number")]
    UnsupportedJson,
    #[error("plan changes must be an array of objects")]
    InvalidChanges,
    #[error("source SHA must be 64 lowercase hex characters")]
    InvalidSourceSha,
    #[error("path must be a nonempty normalized POSIX string")]
    InvalidPath,
    #[error("version must be nonempty and contain neither whitespace nor NUL")]
    InvalidVersion,
    #[error("invalid UTC calendar date")]
    InvalidDate,
    #[error("journal sequence exceeds u64")]
    SequenceOverflow,
}

/// A checked expression-domain view, not a business normalizer.
/// The caller attests that changes and path have already been normalized.
pub struct NormalizedPlanInput<'a> {
    path: &'a str,
    source_sha256: &'a str,
    changes: &'a Value,
}

impl<'a> NormalizedPlanInput<'a> {
    pub fn from_normalized(
        path: &'a str,
        source_sha256: &'a str,
        changes: &'a Value,
    ) -> Result<Self, AddrError> {
        if path.is_empty() || path.contains('\\') || path.contains('\0') {
            return Err(AddrError::InvalidPath);
        }
        if source_sha256.len() != 64
            || !source_sha256
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(AddrError::InvalidSourceSha);
        }
        if !changes
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_object))
        {
            return Err(AddrError::InvalidChanges);
        }
        canonical_json(changes)?;
        Ok(Self {
            path,
            source_sha256,
            changes,
        })
    }
}

/// Compact UTF-8 JSON, recursive codepoint key order, arrays unchanged.
/// Integer domain is i64/u64; floats (including 3.0) and null are rejected.
/// This writer does not validate change variants or perform normalization.
pub fn canonical_json(value: &Value) -> Result<Vec<u8>, AddrError> {
    fn write(value: &Value, out: &mut Vec<u8>) -> Result<(), AddrError> {
        match value {
            Value::Null => return Err(AddrError::UnsupportedJson),
            Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
            Value::Number(n) => {
                if !n.is_i64() && !n.is_u64() {
                    return Err(AddrError::UnsupportedJson);
                }
                out.extend_from_slice(n.to_string().as_bytes());
            }
            Value::String(s) => out.extend_from_slice(
                serde_json::to_string(s)
                    .expect("string serialization is infallible")
                    .as_bytes(),
            ),
            Value::Array(items) => {
                out.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i != 0 {
                        out.push(b',');
                    }
                    write(item, out)?;
                }
                out.push(b']');
            }
            Value::Object(map) => {
                out.push(b'{');
                let mut keys: Vec<_> = map.keys().collect();
                keys.sort();
                for (i, key) in keys.into_iter().enumerate() {
                    if i != 0 {
                        out.push(b',');
                    }
                    write(&Value::String(key.clone()), out)?;
                    out.push(b':');
                    write(&map[key], out)?;
                }
                out.push(b'}');
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    write(value, &mut out)?;
    Ok(out)
}

pub fn plan_payload(input: &NormalizedPlanInput<'_>) -> Result<Vec<u8>, AddrError> {
    canonical_json(&serde_json::json!({
        "changes": input.changes,
        "path": input.path,
        "source_sha256": input.source_sha256,
    }))
}

pub fn plan_id(input: &NormalizedPlanInput<'_>) -> Result<String, AddrError> {
    Ok(sha256_hex(&plan_payload(input)?)[..12].to_owned())
}

/// Production version token. Validation never trims or rewrites hashed bytes.
#[derive(Debug, Clone, Copy)]
pub struct ControlledVersion<'a>(&'a str);

impl<'a> ControlledVersion<'a> {
    pub fn new(text: &'a str) -> Result<Self, AddrError> {
        if text.is_empty() || text.chars().any(|c| c == '\0' || c.is_whitespace()) {
            return Err(AddrError::InvalidVersion);
        }
        Ok(Self(text))
    }
}

fn cache_key_bytes(ioc: &[u8], cubemx: &str, ruleset: &str) -> String {
    let mut payload = Vec::new();
    payload.extend_from_slice(ioc);
    payload.push(0);
    payload.extend_from_slice(cubemx.as_bytes());
    payload.push(0);
    payload.extend_from_slice(ruleset.as_bytes());
    sha256_hex(&payload)
}

pub fn receipt_cache_key(
    ioc: &[u8],
    cubemx: ControlledVersion<'_>,
    ruleset: ControlledVersion<'_>,
) -> String {
    cache_key_bytes(ioc, cubemx.0, ruleset.0)
}

/// Explicit Gregorian UTC date, supported years 0001..9999. No local clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcJournalDate {
    year: u16,
    month: u8,
    day: u8,
}

impl UtcJournalDate {
    pub fn new(year: u16, month: u8, day: u8) -> Result<Self, AddrError> {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let max = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return Err(AddrError::InvalidDate),
        };
        if !(1..=9999).contains(&year) || day == 0 || day > max {
            return Err(AddrError::InvalidDate);
        }
        Ok(Self { year, month, day })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct JournalEntry<'a> {
    pub name: &'a str,
    pub is_file: bool,
}

/// A candidate only: a stable snapshot gives the same result on every call.
/// ASCII sequence domain with checked u64 arithmetic; no Unicode-digit parity claim.
pub fn journal_candidate(
    day: UtcJournalDate,
    entries: &[JournalEntry<'_>],
) -> Result<String, AddrError> {
    let prefix = format!("j-{:04}{:02}{:02}-", day.year, day.month, day.day);
    let mut max_seq = 0u64;
    for entry in entries.iter().filter(|entry| entry.is_file) {
        // Python Path.stem removes only the last extension; a final dot stays.
        let stem = match entry.name.rsplit_once('.') {
            Some((base, suffix)) if !base.is_empty() && !suffix.is_empty() => base,
            _ => entry.name,
        };
        if let Some(tail) = stem.strip_prefix(&prefix) {
            if tail.len() >= 4 && tail.bytes().all(|b| b.is_ascii_digit()) {
                let seq = tail
                    .parse::<u64>()
                    .map_err(|_| AddrError::SequenceOverflow)?;
                max_seq = max_seq.max(seq);
            }
        }
    }
    let mut seq = max_seq.checked_add(1).ok_or(AddrError::SequenceOverflow)?;
    loop {
        let candidate = format!("{prefix}{seq:04}");
        let collision_prefix = format!("{candidate}.");
        if !entries
            .iter()
            .any(|entry| entry.name.starts_with(&collision_prefix))
        {
            return Ok(candidate);
        }
        seq = seq.checked_add(1).ok_or(AddrError::SequenceOverflow)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_tokens_must_be_nonempty_without_separators_or_whitespace() {
        for valid in ["demo", "r2.1", "revision-a"] {
            assert!(ControlledVersion::new(valid).is_ok());
        }
        for invalid in ["", "a b", "line\nend", "tab\tend", "unit\0tail"] {
            assert!(matches!(ControlledVersion::new(invalid), Err(AddrError::InvalidVersion)));
        }
    }
}
