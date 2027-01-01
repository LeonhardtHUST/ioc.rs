//! Independent review operations on the bounded Properties profile.
//! The target describes a complete set of values, not an overlay or a template.
use super::{Document, MAX_BYTES, encode};
use std::{collections::BTreeSet, error::Error, fmt};

#[derive(Debug, PartialEq, Eq)]
pub enum ReviewError {
    Duplicate(&'static str),
    Stale,
    Size,
    InvalidRule,
    NoRules,
    Postcondition,
}
impl fmt::Display for ReviewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Duplicate(role) => write!(f, "ambiguous duplicate key in {role}"),
            Self::Stale => write!(f, "input bytes do not match the expected revision"),
            Self::Size => write!(f, "edited document exceeds the byte limit"),
            Self::InvalidRule => write!(
                f,
                "invalid rule; expected present, eq:VALUE, or uint:MIN:MAX"
            ),
            Self::Postcondition => write!(f, "edited bytes failed independent reparse; no output"),
            Self::NoRules => write!(f, "an empty rule document is not evidence of a pass"),
        }
    }
}
impl Error for ReviewError {}

fn unique(doc: &Document, role: &'static str) -> Result<(), ReviewError> {
    if doc.duplicate_keys().next().is_none() {
        Ok(())
    } else {
        Err(ReviewError::Duplicate(role))
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct Change<'a> {
    pub key: &'a str,
    pub before: Option<&'a str>,
    pub after: Option<&'a str>,
}
/// Stable raw Unicode key order; None is distinct from an empty string.
pub fn changes<'a>(base: &'a Document, goal: &'a Document) -> Result<Vec<Change<'a>>, ReviewError> {
    unique(base, "base")?;
    unique(goal, "target")?;
    Ok(base
        .keys()
        .chain(goal.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|key| {
            let before = base.get(key);
            let after = goal.get(key);
            (before != after).then_some(Change { key, before, after })
        })
        .collect())
}

fn extend(dst: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ReviewError> {
    if bytes.len() > MAX_BYTES - dst.len() {
        return Err(ReviewError::Size);
    }
    dst.extend_from_slice(bytes);
    Ok(())
}
fn property(dst: &mut Vec<u8>, key: &str, value: &str) -> Result<(), ReviewError> {
    extend(dst, encode(key, true).as_bytes())?;
    extend(dst, b"=")?;
    extend(dst, encode(value, false).as_bytes())
}
/// Preserve unrelated source bytes, remove only the physical lines owned by deleted
/// keys, and append new properties in stable key order with the base line ending.
pub fn render(base: &Document, goal: &Document) -> Result<Vec<u8>, ReviewError> {
    unique(base, "base")?;
    unique(goal, "target")?;
    let src = base.original();
    let mut out = Vec::with_capacity(src.len());
    let mut from = 0;
    for entry in &base.entries {
        let next = goal.get(&entry.key);
        if next == Some(entry.value.as_str()) {
            continue;
        }
        extend(&mut out, &src[from..entry.span.start])?;
        from = entry.span.end;
        if let Some(value) = next {
            property(&mut out, &entry.key, value)?;
        } else {
            if src.get(from) == Some(&b'\r') {
                from += 1;
            }
            if src.get(from) == Some(&b'\n') {
                from += 1;
            }
        }
    }
    extend(&mut out, &src[from..])?;
    for key in goal.keys().filter(|key| base.get(key).is_none()) {
        let body = &out[if base.has_bom() { 3 } else { 0 }..];
        if !body.is_empty() && !matches!(body.last(), Some(b'\n' | b'\r')) {
            extend(&mut out, base.eol)?;
        }
        property(&mut out, key, goal.get(key).expect("key supplied by goal"))?;
        extend(&mut out, base.eol)?;
    }
    // A literal U+FEFF in an interior key can move to byte zero after deletion.
    // Keep its identity as a key character rather than letting it become a BOM.
    if !base.has_bom() && out.starts_with(&[0xef, 0xbb, 0xbf]) {
        if out.len() == MAX_BYTES {
            return Err(ReviewError::Size);
        }
        out.insert(0, b'\n');
    }
    let checked = Document::parse(&out).map_err(|_| ReviewError::Postcondition)?;
    if checked.has_bom() != base.has_bom()
        || checked.records() != goal.records()
        || checked.pairs().any(|(k, v)| goal.get(k) != Some(v))
        || checked.duplicate_keys().next().is_some()
    {
        return Err(ReviewError::Postcondition);
    }
    Ok(out)
}
/// Snapshot guard is byte-exact, even for comment-only changes. This does not
/// lock a live file; output is always a separately reserved new path at the CLI.
pub fn guarded_copy(
    current: &Document,
    base: &Document,
    goal: &Document,
    reverse: bool,
) -> Result<Vec<u8>, ReviewError> {
    if !reverse && current.original() != base.original() {
        return Err(ReviewError::Stale);
    }
    let edited = render(base, goal)?;
    if !reverse {
        return Ok(edited);
    }
    if current.original() != edited {
        return Err(ReviewError::Stale);
    }
    Ok(base.original().to_vec())
}

#[derive(Debug, PartialEq, Eq)]
pub struct Finding<'a> {
    pub key: &'a str,
    pub code: &'static str,
}
fn uint(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}
/// Rules are supplied by the caller. Never infer device capabilities or certify hardware.
pub fn check<'a>(doc: &Document, rules: &'a Document) -> Result<Vec<Finding<'a>>, ReviewError> {
    unique(doc, "input")?;
    unique(rules, "rules")?;
    if rules.records() == 0 {
        return Err(ReviewError::NoRules);
    }
    let mut findings = Vec::new();
    for key in rules.keys() {
        let rule = rules.get(key).unwrap();
        let actual = doc.get(key);
        let mismatch = if rule == "present" {
            None
        } else if let Some(expected) = rule.strip_prefix("eq:") {
            actual.filter(|s| *s != expected).map(|_| "different_value")
        } else if let Some(range) = rule.strip_prefix("uint:") {
            let (lo, hi) = range
                .split_once(':')
                .and_then(|(l, h)| Some((uint(l)?, uint(h)?)))
                .filter(|(l, h)| l <= h)
                .ok_or(ReviewError::InvalidRule)?;
            actual.and_then(|s| match uint(s) {
                None => Some("not_unsigned_decimal"),
                Some(n) if !(lo..=hi).contains(&n) => Some("outside_range"),
                _ => None,
            })
        } else {
            return Err(ReviewError::InvalidRule);
        };
        if let Some(code) = if actual.is_none() {
            Some("missing_key")
        } else {
            mismatch
        } {
            findings.push(Finding { key, code });
        }
    }
    Ok(findings)
}
