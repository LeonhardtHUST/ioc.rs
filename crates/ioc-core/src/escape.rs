//! ASCII representation of UTF-8 Properties fields. This module deals in
//! strings, not physical-line continuations. Supplementary Unicode scalars
//! serialize as a pair of UTF-16 escapes; isolated surrogates cannot form a Rust String.
use crate::CoreError;
use std::fmt::Write;

fn escaped(input: &str, key: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for (at, c) in input.char_indices() {
        match c {
            ' ' if key || at == 0 => out.push_str("\\ "),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\u{c}' => out.push_str("\\f"),
            '\\' | '#' | '!' | ':' | '=' => {
                out.push('\\');
                out.push(c);
            }
            ' '..='~' => out.push(c),
            _ => {
                for u in c.encode_utf16(&mut [0; 2]) {
                    write!(&mut out, "\\u{u:04x}").unwrap();
                }
            }
        }
    }
    out
}
pub fn escape_key(key: &str) -> String {
    escaped(key, true)
}
pub fn escape_value(value: &str) -> String {
    escaped(value, false)
}
pub fn unescape(text: &str) -> Result<String, CoreError> {
    let mut input = text.chars();
    let mut units = Vec::with_capacity(text.len());
    while let Some(c) = input.next() {
        let c = if c == '\\' {
            match input.next() {
                Some('u') => {
                    let mut u = 0;
                    for _ in 0..4 {
                        let d = input.next().and_then(|x| x.to_digit(16)).ok_or_else(|| {
                            CoreError::InvalidUnicodeEscape(
                                "expected four hexadecimal digits".into(),
                            )
                        })?;
                        u = (u << 4) | d as u16;
                    }
                    units.push(u);
                    continue;
                }
                Some('n') => '\n',
                Some('r') => '\r',
                Some('t') => '\t',
                Some('f') => '\u{c}',
                Some(other) => other,
                None => '\\',
            }
        } else {
            c
        };
        units.extend_from_slice(c.encode_utf16(&mut [0; 2]));
    }
    char::decode_utf16(units)
        .map(|r| r.map_err(|e| CoreError::UnpairedSurrogate(e.unpaired_surrogate())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reservation_marks_are_quoted() {
        assert_eq!(escape_key("a : !#="), r"a\ \:\ \!\#\=");
        assert_eq!(escape_value("x:y=z"), r"x\:y\=z");
    }
    #[test]
    fn only_initial_plain_value_space_requires_quote() {
        assert_eq!(escape_value("  snow "), r"\  snow ");
        assert_eq!(escape_key(" a "), r"\ a\ ");
    }
    #[test]
    fn escaped_surrogate_pair_and_plain_scalar_interoperate() {
        assert_eq!(escape_value("🎛"), r"\ud83c\udf9b");
        assert_eq!(unescape(r"\uD83C\uDf9b").unwrap(), "🎛");
    }
    #[test]
    fn malformed_hex_is_not_silently_replaced() {
        for s in [r"\u0", r"\u12G4", r"\u+111"] {
            assert!(matches!(
                unescape(s),
                Err(CoreError::InvalidUnicodeEscape(_))
            ));
        }
    }
    #[test]
    fn malformed_utf16_is_not_lossily_replaced() {
        for s in [r"\uD800", r"\uDC01", r"\ud800X", r"\ud800\ud900"] {
            assert!(matches!(unescape(s), Err(CoreError::UnpairedSurrogate(_))));
        }
    }
    #[test]
    fn controls_have_documented_spelling() {
        assert_eq!(escape_value("\t\u{c}\n\r\u{1}"), r"\t\f\n\r\u0001");
        assert_eq!(unescape(r"\t\f\n\r\u0001").unwrap(), "\t\u{c}\n\r\u{1}");
    }
    #[test]
    fn ordinary_escapes_and_literal_backslash_are_distinct() {
        assert_eq!(unescape(r"x\?").unwrap(), "x?");
        assert_eq!(unescape(r"x\\?").unwrap(), "x\\?");
        assert_eq!(unescape("x\\").unwrap(), "x\\");
    }
    #[test]
    fn input_not_normalized() {
        let a = "a\u{301}";
        let b = "á";
        assert_ne!(escape_value(a), escape_value(b));
        assert_eq!(unescape(&escape_value(a)).unwrap(), a);
    }
    #[test]
    fn small_pair_matrix_roundtrips_both_fields() {
        let alphabet = ["", "!", " ", ":", "\t", "\\", "界", "🎚", "\0", "\n"];
        for a in alphabet {
            for b in alphabet {
                let s = format!("{a}{b}");
                assert_eq!(unescape(&escape_key(&s)).unwrap(), s);
                assert_eq!(unescape(&escape_value(&s)).unwrap(), s);
            }
        }
    }
}
