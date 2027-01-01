//! **strict** 解析器：完整 `java.util.Properties.load` 语义（B1 / T-R1-01、T-R1-06）。
//!
//! 写出（`IocFile::to_bytes`）按读入序重建，行尾 CRLF、头部固定一行注释，
//! 绝不调用 `String::lines()`。fast 解析器在 `crate::fast`，**不共用**本模块的
//! 逻辑行与分隔符扫描（N2）。

use crate::{bytes, escape, CoreError, IocFile, COMMENT};
use indexmap::IndexMap;

/// Properties `load` 认定的水平空白字符（`str` 版）。
fn is_prop_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\u{000C}')
}

/// 把一个逻辑行切成（语义键，语义值）。
///
/// 扫描键时遇到 `\` 会连下一个字符一起收进键的字面子串，因此
/// `TIM2.Channel-PWM\ Generation1\ CH1=...` 的 `\ ` 不会被误判为分隔符。
fn split_property_line(line: &str) -> Result<(String, String), CoreError> {
    let chars: Vec<char> = line.chars().collect();
    let mut key_literal = String::with_capacity(chars.len());
    let mut i: usize = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && i + 1 < chars.len() {
            key_literal.push(ch);
            key_literal.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if ch == '=' || ch == ':' || is_prop_space(ch) {
            break;
        }
        key_literal.push(ch);
        i += 1;
    }
    while i < chars.len() && is_prop_space(chars[i]) {
        i += 1;
    }
    if i < chars.len() && (chars[i] == '=' || chars[i] == ':') {
        i += 1;
    }
    while i < chars.len() && is_prop_space(chars[i]) {
        i += 1;
    }

    let key = escape::unescape(&key_literal)?;
    let value_literal: String = chars[i..].iter().collect();
    let value = escape::unescape(&value_literal)?;
    Ok((key, value))
}

/// 解析 `.ioc` 字节为 [`IocFile`]（strict）。
pub fn parse_strict(input: &[u8]) -> Result<IocFile, CoreError> {
    let (body, bom) = bytes::strip_bom(input);
    let eol = bytes::detect_eol(body);
    let physical = bytes::split_lines(body);
    let logical = bytes::logical_lines(&physical);

    let mut header: Vec<String> = Vec::new();
    let mut entries: IndexMap<String, String> = IndexMap::new();
    let mut order: Vec<String> = Vec::new();

    for raw in logical {
        let line = std::str::from_utf8(&raw)
            .map_err(|e| CoreError::InvalidUtf8(e.to_string()))?;
        let stripped = line.trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('#') || stripped.starts_with('!') {
            header.push(line.to_string());
            continue;
        }
        let (key, value) = split_property_line(line)?;
        if key.is_empty() {
            continue;
        }
        if !entries.contains_key(&key) {
            order.push(key.clone());
        }
        entries.insert(key, value);
    }

    let comment = header
        .first()
        .map(|h| h.trim_start_matches('#').to_string())
        .unwrap_or_else(|| COMMENT.to_string());

    Ok(IocFile {
        entries,
        comment,
        eol,
        header,
        order,
        bom,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Parser;

    fn sample() -> Vec<u8> {
        b"#ioc.rs properties\r\n\
A=1\r\n\
Mcu.Pin10=PB8-BOOT0\r\n\
Mcu.Pin2=PA0\r\n"
            .to_vec()
    }

    #[test]
    fn parses_header_crlf_and_entries() {
        let f = IocFile::parse(&sample(), Parser::Strict).unwrap();
        assert_eq!(f.comment, COMMENT);
        assert_eq!(f.eol, crate::Eol::Crlf);
        assert_eq!(f.get("A"), Some("1"));
        assert_eq!(f.get("Mcu.Pin10"), Some("PB8-BOOT0"));
        assert_eq!(f.entries.len(), 3);
    }

    #[test]
    fn roundtrip_is_byte_identical() {
        let raw = sample();
        let f = IocFile::parse(&raw, Parser::Strict).unwrap();
        assert_eq!(f.to_bytes(), raw);
    }

    #[test]
    fn sorted_write_uses_utf16_order() {
        let raw = sample();
        let f = IocFile::parse(&raw, Parser::Strict).unwrap();
        let sorted = String::from_utf8(f.to_bytes_sorted()).unwrap();
        assert!(sorted.find("Mcu.Pin10").unwrap() < sorted.find("Mcu.Pin2").unwrap());
        // 收敛样本：读入序本身即规范序，两种写出完全等价。
        assert_eq!(f.to_bytes(), f.to_bytes_sorted());
    }

    #[test]
    fn continuation_line_is_joined() {
        let raw = b"#head\r\nkey=abc\\\r\n   def\r\n".to_vec();
        let f = IocFile::parse(&raw, Parser::Strict).unwrap();
        assert_eq!(f.get("key"), Some("abcdef"));
    }

    #[test]
    fn colon_and_whitespace_are_separators() {
        let raw = b"#head\r\nA:1\r\nB   2\r\nC = 3\r\n".to_vec();
        let f = IocFile::parse(&raw, Parser::Strict).unwrap();
        assert_eq!(f.get("A"), Some("1"));
        assert_eq!(f.get("B"), Some("2"));
        assert_eq!(f.get("C"), Some("3"));
    }

    #[test]
    fn duplicate_key_keeps_last_value_and_first_position() {
        let raw = b"#head\r\nA=1\r\nB=2\r\nA=9\r\n".to_vec();
        let f = IocFile::parse(&raw, Parser::Strict).unwrap();
        assert_eq!(f.get("A"), Some("9"));
        assert_eq!(f.sorted_keys(), vec!["A".to_string(), "B".to_string()]);
        assert_eq!(f.to_bytes(), b"#head\r\nA=9\r\nB=2\r\n".to_vec());
    }

    #[test]
    fn unicode_escape_roundtrips() {
        let raw = b"#head\r\nX=\\u4e2d\\u6587\r\n".to_vec();
        let f = IocFile::parse(&raw, Parser::Strict).unwrap();
        assert_eq!(f.get("X"), Some("中文"));
        assert_eq!(f.to_bytes(), raw);
    }

    #[test]
    fn anti_example_parameter_name_roundtrips() {
        let raw = b"#head\r\nTIM2.Channel-PWM\\ Generation1\\ CH1=TIM_CHANNEL_1\r\n".to_vec();
        let f = IocFile::parse(&raw, Parser::Strict).unwrap();
        assert_eq!(
            f.get("TIM2.Channel-PWM Generation1 CH1"),
            Some("TIM_CHANNEL_1")
        );
        assert_eq!(f.to_bytes(), raw);
        assert_eq!(f.to_bytes_sorted(), raw);
    }

    #[test]
    fn leading_space_in_value_is_escaped_on_write() {
        let mut f = IocFile::new();
        f.insert("K".to_string(), " v".to_string());
        assert_eq!(f.to_bytes(), b"#ioc.rs properties\r\nK=\\ v\r\n".to_vec());
        let again = IocFile::parse(&f.to_bytes(), Parser::Strict).unwrap();
        assert_eq!(again.get("K"), Some(" v"));
    }

    #[test]
    fn bom_is_preserved() {
        let raw = b"\xEF\xBB\xBF#head\r\nA=1\r\n".to_vec();
        let f = IocFile::parse(&raw, Parser::Strict).unwrap();
        assert!(f.bom);
        assert_eq!(f.to_bytes(), raw);
    }
}
