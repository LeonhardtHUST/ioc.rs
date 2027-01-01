//! A UTF-8 properties document with separate byte-preserving and semantic views.
//! No device database, firmware, project templates or external services are used.
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error, fmt, ops::Range,
};

/// Bound both file and command-line edits. Size is measured in bytes.
pub const MAX_BYTES: usize = 8 * 1024 * 1024;
/// Bound per-record allocations even for a file containing millions of short lines.
pub const MAX_RECORDS: usize = 100_000;

#[derive(Debug, PartialEq, Eq)]
pub enum Problem {
    TooLarge, TooManyRecords, InvalidUtf8, Nul, BadEscape(usize),
    TruncatedContinuation(usize), DuplicateKey, EmptyEditKey,
}
impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "document exceeds the byte limit"),
            Self::TooManyRecords => write!(f, "document exceeds the record limit"),
            Self::InvalidUtf8 => write!(f, "expected UTF-8 (with optional UTF-8 BOM)"),
            Self::Nul => write!(f, "NUL is outside this text profile"),
            Self::BadEscape(line) => write!(f, "invalid Unicode escape in property starting on line {line}"),
            Self::TruncatedContinuation(line) => write!(f, "unfinished continuation starting on line {line}"),
            Self::DuplicateKey => write!(f, "edit refused: the key occurs more than once"),
            Self::EmptyEditKey => write!(f, "an edit requires a nonempty key"),
        }
    }
}
impl Error for Problem {}

#[derive(Debug)]
struct Entry {
    key: String,
    value: String,
    /// From the beginning of the first natural line up to, but not including,
    /// the final line ending. Adjacent comments and blank lines are not owned.
    span: Range<usize>,
}

/// Read-only document; edits return a fresh byte vector.
#[derive(Debug)]
pub struct Document {
    source: Vec<u8>,
    entries: Vec<Entry>,
    last: BTreeMap<String, usize>,
    duplicates: BTreeSet<String>,
    eol: &'static [u8],
    has_bom: bool,
}

fn ws(c: u8) -> bool { matches!(c, b' ' | b'\t' | 0x0c) }
fn trim_prefix(s: &str) -> &str {
    s.trim_start_matches(|c: char| c.is_ascii() && ws(c as u8))
}

#[derive(Clone, Copy)]
struct Line { from: usize, to: usize, next: usize }

fn take_line(data: &[u8], from: usize) -> Option<Line> {
    if from >= data.len() { return None; }
    let to = data[from..].iter().position(|&b| b == b'\r' || b == b'\n')
        .map_or(data.len(), |n| from + n);
    let next = if to == data.len() { to }
        else if data[to] == b'\r' && data.get(to + 1) == Some(&b'\n') { to + 2 }
        else { to + 1 };
    Some(Line { from, to, next })
}

fn split_pair(s: &str) -> (&str, &str) {
    let b = s.as_bytes();
    let mut quoted = false;
    for (i, &ch) in b.iter().enumerate() {
        if !quoted && (ws(ch) || matches!(ch, b'=' | b':')) {
            let mut p = i;
            while p < b.len() && ws(b[p]) { p += 1; }
            if p < b.len() && matches!(b[p], b'=' | b':') { p += 1; }
            while p < b.len() && ws(b[p]) { p += 1; }
            return (&s[..i], &s[p..]);
        }
        quoted = ch == b'\\' && !quoted;
    }
    (s, "")
}

fn decode(s: &str, line: usize) -> Result<String, Problem> {
    let mut units = Vec::<u16>::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        let c = if c != '\\' { c } else {
            match chars.next() {
                Some('u') => {
                    let mut n = 0u16;
                    for _ in 0..4 {
                        let digit = chars.next().and_then(|x| x.to_digit(16))
                            .ok_or(Problem::BadEscape(line))?;
                        n = (n << 4) | digit as u16;
                    }
                    units.push(n); continue;
                }
                Some('r') => '\r', Some('n') => '\n', Some('t') => '\t',
                Some('f') => '\u{c}', Some(other) => other,
                None => return Err(Problem::TruncatedContinuation(line)),
            }
        };
        let mut buf = [0u16; 2];
        units.extend_from_slice(c.encode_utf16(&mut buf));
    }
    let out = String::from_utf16(&units).map_err(|_| Problem::BadEscape(line))?;
    if out.contains('\0') { Err(Problem::Nul) } else { Ok(out) }
}

/// Emit ASCII property text for newly written fields only. Existing records are untouched.
fn encode(s: &str, key: bool) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        match c {
            '\\' => out.push_str("\\\\"), '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"), '\t' => out.push_str("\\t"),
            '\u{c}' => out.push_str("\\f"),
            ' ' if key || i == 0 => out.push_str("\\ "),
            '=' | ':' | '#' | '!' if key => { out.push('\\'); out.push(c); }
            ' '..='~' => out.push(c),
            _ => {
                let mut pair = [0u16; 2];
                for unit in c.encode_utf16(&mut pair) { write!(out, "\\u{unit:04x}").unwrap(); }
            }
        }
    }
    out
}

impl Document {
    pub fn parse(input: &[u8]) -> Result<Self, Problem> {
        if input.len() > MAX_BYTES { return Err(Problem::TooLarge); }
        let s = std::str::from_utf8(input).map_err(|_| Problem::InvalidUtf8)?;
        if input.contains(&0) { return Err(Problem::Nul); }
        let bom = s.starts_with('\u{feff}');
        let mut pos = if bom { 3 } else { 0 };
        let eol: &'static [u8] = match take_line(input, pos) {
            Some(l) if &input[l.to..l.next] == b"\r\n" => b"\r\n",
            Some(l) if &input[l.to..l.next] == b"\r" => b"\r",
            _ => b"\n",
        };
        let mut doc = Self { source: input.to_vec(), entries: vec![], last: BTreeMap::new(),
            duplicates: BTreeSet::new(), eol, has_bom: bom };
        let mut lineno = 0;
        while let Some(mut l) = take_line(input, pos) {
            lineno += 1;
            let first = lineno;
            let start = l.from;
            let mut piece = trim_prefix(&s[l.from..l.to]);
            if piece.is_empty() || piece.starts_with(['#', '!']) { pos = l.next; continue; }
            if doc.entries.len() >= MAX_RECORDS { return Err(Problem::TooManyRecords); }
            let mut logical = String::new();
            loop {
                let odd = piece.bytes().rev().take_while(|&c| c == b'\\').count() % 2 != 0;
                if !odd { logical.push_str(piece); break; }
                logical.push_str(&piece[..piece.len()-1]);
                l = take_line(input, l.next).ok_or(Problem::TruncatedContinuation(first))?;
                lineno += 1;
                piece = trim_prefix(&s[l.from..l.to]);
            }
            pos = l.next;
            let (k,v) = split_pair(&logical);
            let key = decode(k, first)?;
            let value = decode(v, first)?;
            if doc.last.insert(key.clone(),doc.entries.len()).is_some(){doc.duplicates.insert(key.clone());}
            doc.entries.push(Entry{key,value,span:start..l.to});
        }
        Ok(doc)
    }

    pub fn original(&self) -> &[u8] { &self.source }
    pub fn has_bom(&self) -> bool { self.has_bom }
    pub fn records(&self) -> usize { self.entries.len() }
    pub fn unique_keys(&self) -> usize { self.last.len() }
    pub fn duplicate_keys(&self) -> impl Iterator<Item=&str> {
        self.duplicates.iter().map(String::as_str)
    }
    /// Last occurrence wins for reads; a write to an ambiguous key is always refused.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.last.get(key).map(|i| self.entries[*i].value.as_str())
    }
    /// Physical record order, including repeated keys.
    pub fn pairs(&self) -> impl Iterator<Item=(&str,&str)> {
        self.entries.iter().map(|e|(e.key.as_str(),e.value.as_str()))
    }
    pub fn keys(&self) -> impl Iterator<Item=&str> { self.last.keys().map(String::as_str) }
    /// Replace one property or append it if absent. No on-disk operation is performed.
    pub fn with_value(&self, key: &str, value: &str) -> Result<Vec<u8>, Problem> {
        if key.is_empty() {return Err(Problem::EmptyEditKey);}
        if key.contains('\0') || value.contains('\0') {return Err(Problem::Nul);}
        if key.len().saturating_add(value.len())>MAX_BYTES {return Err(Problem::TooLarge);}
        if self.duplicates.contains(key){return Err(Problem::DuplicateKey);}
        if self.get(key)==Some(value){return Ok(self.source.clone());}
        let replacement=format!("{}={}",encode(key,true),encode(value,false));
        let mut out=Vec::new();
        if let Some(i)=self.last.get(key) {
            let span=&self.entries[*i].span;
            out.extend_from_slice(&self.source[..span.start]);
            out.extend_from_slice(replacement.as_bytes());
            out.extend_from_slice(&self.source[span.end..]);
        } else {
            if self.entries.len()>=MAX_RECORDS{return Err(Problem::TooManyRecords);}
            out.extend_from_slice(&self.source);
            let body=if self.has_bom{&self.source[3..]}else{&self.source};
            if !body.is_empty() && !matches!(body.last(),Some(b'\r'|b'\n')){out.extend_from_slice(self.eol);}
            out.extend_from_slice(replacement.as_bytes());out.extend_from_slice(self.eol);
        }
        if out.len()>MAX_BYTES {Err(Problem::TooLarge)} else {Ok(out)}
    }
}

pub mod review;
