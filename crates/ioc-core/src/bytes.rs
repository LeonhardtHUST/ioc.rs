//! Byte-level primitives for a UTF-8 Properties profile. Input remains opaque
//! here: decoding and interpretation of property keys take place elsewhere.
use crate::Eol;

pub const BOM: &[u8] = b"\xef\xbb\xbf";
pub fn strip_bom(input: &[u8]) -> (&[u8], bool) {
    match input.strip_prefix(BOM) {
        Some(rest) => (rest, true),
        None => (input, false),
    }
}
/// Choose the first physical terminator for newly encoded records. A lone CR
/// is recognized on input but the legacy Eol API can only emit LF or CRLF.
pub fn detect_eol(input: &[u8]) -> Eol {
    match input.iter().position(|b| matches!(*b, b'\r' | b'\n')) {
        Some(i) if input[i..].starts_with(b"\r\n") => Eol::Crlf,
        Some(_) => Eol::Lf,
        None => Eol::default(),
    }
}
/// Natural lines exclude their terminator; a terminator at EOF does not invent
/// another physical line. CRLF is a single terminator, not an empty line.
pub fn split_lines(input: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let Some(i) = rest.iter().position(|b| matches!(*b, b'\r' | b'\n')) else {
            lines.push(rest);
            break;
        };
        lines.push(&rest[..i]);
        let n = if rest[i..].starts_with(b"\r\n") { 2 } else { 1 };
        rest = &rest[i + n..];
    }
    lines
}
pub fn is_prop_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | 0x0c)
}
pub fn lstrip_prop(line: &[u8]) -> &[u8] {
    &line[line
        .iter()
        .position(|&b| !is_prop_space(b))
        .unwrap_or(line.len())..]
}
pub fn trailing_backslashes(line: &[u8]) -> usize {
    line.iter().rev().take_while(|&&b| b == b'\\').count()
}
/// First physical lines keep their leading bytes; continuation lines lose only
/// Properties whitespace. Comment-only lines never take a following record.
pub fn logical_lines<'a>(lines: &[&'a [u8]]) -> Vec<Vec<u8>> {
    let mut iter = lines.iter().copied();
    let mut out = Vec::new();
    while let Some(first) = iter.next() {
        if matches!(lstrip_prop(first).first(), Some(b'!' | b'#')) {
            out.push(first.to_vec());
            continue;
        }
        let mut joined = Vec::new();
        let mut part = first;
        loop {
            if trailing_backslashes(part) % 2 == 0 {
                joined.extend_from_slice(part);
                break;
            }
            joined.extend_from_slice(&part[..part.len() - 1]);
            match iter.next() {
                Some(next) => part = lstrip_prop(next),
                None => break,
            }
        }
        out.push(joined);
    }
    out
}
pub fn append_eol(out: &mut Vec<u8>, eol: Eol) {
    out.extend_from_slice(eol.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_and_bom_are_distinct() {
        assert_eq!(strip_bom(b""), (&b""[..], false));
        assert_eq!(strip_bom(b"\xef\xbb\xbf\xef\xbb\xbf"), (BOM, true));
        assert!(!strip_bom(b" \xef\xbb\xbf").1);
    }
    #[test]
    fn split_three_terminators_and_keep_interior_blanks() {
        assert_eq!(split_lines(b"a\r\n\n\rb"), vec![&b"a"[..], b"", b"", b"b"]);
        assert_eq!(split_lines(b"\r"), vec![&b""[..]]);
        assert!(split_lines(b"").is_empty());
    }
    #[test]
    fn append_uses_only_representable_eol() {
        let mut out = Vec::new();
        for b in [&b"a\r\nb\n"[..], &b"a\nb\r\n"[..], &b"a\rb"[..]] {
            append_eol(&mut out, detect_eol(b));
        }
        assert_eq!(out, b"\r\n\n\n");
    }
    #[test]
    fn only_properties_whitespace_is_stripped() {
        assert_eq!(lstrip_prop(b"\t \x0c\x0bhi"), b"\x0bhi");
        assert!(!is_prop_space(b'\r'));
        assert_eq!(trailing_backslashes(b"xxx\\\\\\"), 3);
    }
    #[test]
    fn comments_do_not_consume_subsequent_content() {
        let rows = split_lines(b" !tail\\\r\nx=abc\\\r\n  def\\\n\tghi\ny=q\\\\\nz=0");
        assert_eq!(
            logical_lines(&rows),
            vec![
                b" !tail\\".to_vec(),
                b"x=abcdefghi".to_vec(),
                b"y=q\\\\".to_vec(),
                b"z=0".to_vec()
            ]
        );
    }
    #[test]
    fn continuation_hash_is_data_not_a_comment() {
        let rows = split_lines(b"k=v\\\n  #x\nq=end\\");
        assert_eq!(
            logical_lines(&rows),
            vec![b"k=v#x".to_vec(), b"q=end".to_vec()]
        );
    }
}
