//! **fast** 解析器：`ipdb.read_ioc` 的 `split("=",1)` 语义（B1 / T-R1-04、N2）。
//!
//! **与 strict 严格分离**：本文件自己实现行遍历、`split("=",1)` 与
//! `unescape_prop`，不调用 `crate::props` 的逻辑行/分隔符扫描，也不共用它的
//! 反转义实现。二者行为不同，合并会改变生成路径的结果（基线 §1.3(5)）。

use crate::{bytes, CoreError, IocFile, COMMENT};
use indexmap::IndexMap;

/// 复刻 `ipdb.unescape_prop`：与 `props._unescape` 的差别是 `\uXXXX` 不校验
/// hex 字符而直接 `int(..., 16)`，且失败时把 `u` 当普通字符输出。
///
/// 已知限制：Python `chr()` 可容纳孤立 surrogate，Rust `char` 不行；fast 路径
/// 面向生成模型（不写回字节），遇到孤立 surrogate 时按 ipdb 的失败分支处理，
/// 把 `u` 输出。G1 的字节往返恒走 strict 路径，不受此限制影响。
pub fn unescape_prop(text: &str) -> String {
    if !text.contains('\\') {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(chars.len());
    let mut i: usize = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && i + 1 < chars.len() {
            let nxt = chars[i + 1];
            match nxt {
                't' => {
                    out.push('\t');
                    i += 2;
                    continue;
                }
                'n' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                'r' => {
                    out.push('\r');
                    i += 2;
                    continue;
                }
                'f' => {
                    out.push('\u{000C}');
                    i += 2;
                    continue;
                }
                'u' if i + 6 <= chars.len() => {
                    let hex: String = chars[i + 2..i + 6].iter().collect();
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(decoded) = char::from_u32(code) {
                            out.push(decoded);
                            i += 6;
                            continue;
                        }
                    }
                    out.push(nxt);
                    i += 2;
                    continue;
                }
                other => {
                    out.push(other);
                    i += 2;
                    continue;
                }
            }
        }
        out.push(ch);
        i += 1;
    }
    out
}

/// 按 `split("=",1)` 语义解析 `.ioc` 字节（生成路径专用）。
pub fn parse_fast(input: &[u8]) -> Result<IocFile, CoreError> {
    let (body, bom) = bytes::strip_bom(input);
    let eol = bytes::detect_eol(body);
    let mut header: Vec<String> = Vec::new();
    let mut entries: IndexMap<String, String> = IndexMap::new();
    let mut order: Vec<String> = Vec::new();

    for raw in bytes::split_lines(body) {
        let line =
            std::str::from_utf8(raw).map_err(|e| CoreError::InvalidUtf8(e.to_string()))?;
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            if !line.is_empty() {
                header.push(line.to_string());
            }
            continue;
        }
        let Some(eq) = line.find('=') else {
            continue;
        };
        let (key_literal, value_literal) = line.split_at(eq);
        let key = unescape_prop(key_literal.trim());
        // `value_literal` 以 `=` 开头（1 字节 ASCII），跳过分隔符本身。
        let value = unescape_prop(&value_literal[1..]);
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

    #[test]
    fn split_at_first_equals_only() {
        let raw = b"#head\r\nA=1=2\r\n".to_vec();
        let f = IocFile::parse(&raw, Parser::Fast).unwrap();
        assert_eq!(f.get("A"), Some("1=2"));
    }

    #[test]
    fn key_is_stripped_value_is_not() {
        let raw = b"#head\r\n  A  = 1 \r\n".to_vec();
        let f = IocFile::parse(&raw, Parser::Fast).unwrap();
        assert_eq!(f.get("A"), Some(" 1 "));
    }

    #[test]
    fn unicode_and_simple_escapes() {
        assert_eq!(unescape_prop(r"\u4e2d"), "中");
        assert_eq!(unescape_prop(r"A\#B"), "A#B");
        assert_eq!(unescape_prop(r"a\ b"), "a b");
        assert_eq!(unescape_prop("plain"), "plain");
    }

    #[test]
    fn strict_and_fast_differ_on_continuation() {
        let raw = b"#head\r\nkey=abc\\\r\n   def\r\n".to_vec();
        let strict = IocFile::parse(&raw, Parser::Strict).unwrap();
        let fast = IocFile::parse(&raw, Parser::Fast).unwrap();
        assert_eq!(strict.get("key"), Some("abcdef"));
        assert_eq!(fast.get("key"), Some("abc\\"));
        assert_ne!(strict.entries, fast.entries);
    }

    #[test]
    fn strict_and_fast_differ_on_colon_separator() {
        let raw = b"#head\r\nA:1\r\n".to_vec();
        let strict = IocFile::parse(&raw, Parser::Strict).unwrap();
        let fast = IocFile::parse(&raw, Parser::Fast).unwrap();
        assert_eq!(strict.get("A"), Some("1"));
        assert!(fast.entries.is_empty());
    }

    #[test]
    fn strict_and_fast_differ_on_value_leading_space() {
        let raw = b"#head\r\nA= 1\r\n".to_vec();
        let strict = IocFile::parse(&raw, Parser::Strict).unwrap();
        let fast = IocFile::parse(&raw, Parser::Fast).unwrap();
        assert_eq!(strict.get("A"), Some("1"));
        assert_eq!(fast.get("A"), Some(" 1"));
    }

    #[test]
    fn fast_roundtrip_on_canonical_input() {
        let raw = b"#head\r\nA=1\r\nMcu.Pin10=PB8-BOOT0\r\n".to_vec();
        let f = IocFile::parse(&raw, Parser::Fast).unwrap();
        assert_eq!(f.to_bytes(), raw);
    }
}
