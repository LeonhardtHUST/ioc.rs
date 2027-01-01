//! 轻量 XML 属性扫描器（B2 / T-R2-01，`std` only，字节保真）。
//!
//! ARCH §1.3 给 `ioc-db` 批准的外部依赖是 `quick-xml`，但本机网络不可达、
//! `vendor/` 只有 B0 的 16 个 crate（ARCH §1.4.1 阶段一 PARTIAL）。本批按
//! §1.4.1「失败处理」不新增未 vendor 的依赖，改用**单遍字节扫描**实现
//! 「标签名 / 属性名 / 属性值」的按需提取：只读文件头、不做完整 DOM 解析，
//! 但保留实体解码与引号边界，字节语义与 `quick-xml` 的 `unescape_value` 对齐。
//! B4 在联网机重做全量 vendor 后可换成 `quick-xml`（登记于 IMPL-R2.md 遗留项）。

use std::path::Path;

fn is_name_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'_' | b':')
}

fn is_name_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'-' | b'.')
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 若 `bytes[i..]` 以注释 / CDATA / 处理指令开头，返回该段**之后**的位置；
/// 否则原样返回 `i`。
///
/// D2（QA-B2 §1.3）：不复刻 `quick-xml` 的完整 DOM，但必须跳过这三类
/// 非内容段，否则注释里的 `Name="GHOST"` 会被当成属性、CDATA 里的 `<IP`
/// 会被当成元素，污染 `mcu::parse_mcu_ips` 的实例列表。
///
/// 未闭合的段保守地一路跳到文件尾，避免把其中内容当有效标记。
pub fn skip_non_content(bytes: &[u8], i: usize) -> usize {
    if bytes[i..].starts_with(b"<!--") {
        return match find_sub(&bytes[i + 4..], b"-->") {
            Some(rel) => i + 4 + rel + 3,
            None => bytes.len(),
        };
    }
    if bytes[i..].starts_with(b"<![CDATA[") {
        return match find_sub(&bytes[i + 9..], b"]]>") {
            Some(rel) => i + 9 + rel + 3,
            None => bytes.len(),
        };
    }
    if bytes[i..].starts_with(b"<?") {
        return match find_sub(&bytes[i + 2..], b"?>") {
            Some(rel) => i + 2 + rel + 2,
            None => bytes.len(),
        };
    }
    i
}

/// 在**跳过注释 / CDATA / 处理指令**之后查找 `needle` 的起点。
///
/// `mcu::parse_mcu_ips` 与 `modes::parse_mode_params` 用它定位元素起点，
/// 堵住「幽灵元素起点」这条路径（D2）。
pub fn find_tag_outside(bytes: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    let mut i: usize = 0;
    while i + needle.len() <= bytes.len() {
        let skipped = skip_non_content(bytes, i);
        if skipped > i {
            i = skipped;
            continue;
        }
        if bytes[i..].starts_with(needle) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// 找起始标签的 `>`，**引号内的 `>` 不算**（属性值可能含 `>`）。
pub fn find_tag_end(bytes: &[u8]) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate() {
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    return Some(i);
                }
            }
        }
    }
    None
}

/// XML 实体解码：`&amp;` `&lt;` `&gt;` `&quot;` `&apos;` 与 `&#NN;` / `&#xHH;`。
pub fn decode_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    // 按 `&...;` 分段处理，未匹配的部分整段原样搬运，保证 UTF-8 不被逐字节破坏。
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        let Some(end) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16).ok().and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => entity[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        match decoded {
            Some(ch) => {
                out.push(ch);
                rest = &after[end + 1..];
            }
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// 扫描 `name="value"` / `name='value'` 属性对（不去重，保出现序）。
///
/// 按字节边界工作，不要求文件是完整 DOM；标签名后没有 `=` 会被自然跳过。
pub fn parse_attrs(bytes: &[u8]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut i: usize = 0;
    while i < bytes.len() {
        // 逐字节推进并整段跳过注释 / CDATA / PI（D2）。
        let skipped = skip_non_content(bytes, i);
        if skipped > i {
            i = skipped;
            continue;
        }
        if !is_name_start(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_name_char(bytes[i]) {
            i += 1;
        }
        if i == start {
            i += 1;
            continue;
        }
        let name = String::from_utf8_lossy(&bytes[start..i]).into_owned();
        let mut j = i;
        while j < bytes.len() && is_space(bytes[j]) {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'=' {
            i = j;
            continue;
        }
        j += 1;
        while j < bytes.len() && is_space(bytes[j]) {
            j += 1;
        }
        if j >= bytes.len() || (bytes[j] != b'"' && bytes[j] != b'\'') {
            i = j;
            continue;
        }
        let quote = bytes[j];
        j += 1;
        let value_start = j;
        while j < bytes.len() && bytes[j] != quote {
            j += 1;
        }
        let raw = String::from_utf8_lossy(&bytes[value_start..j]);
        out.push((name, decode_entities(&raw)));
        i = j.saturating_add(1);
    }
    out
}

/// 在属性表里查（大小写不敏感）。
pub fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// 扫描全部起始标签名（`<Tag` 后的标识符），保出现序。
pub fn element_names(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i: usize = 0;
    while i < bytes.len() {
        let skipped = skip_non_content(bytes, i);
        if skipped > i {
            i = skipped;
            continue;
        }
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        i += 1;
        if i < bytes.len() && (bytes[i] == b'/' || bytes[i] == b'?' || bytes[i] == b'!') {
            continue;
        }
        let start = i;
        while i < bytes.len() && is_name_char(bytes[i]) {
            i += 1;
        }
        if i > start {
            out.push(String::from_utf8_lossy(&bytes[start..i]).into_owned());
        }
    }
    out
}

/// 统计某个起始标签出现的次数（精确匹配标签名，不把 `<IPConfigs` 算成 `<IP`）。
pub fn count_element(bytes: &[u8], name: &str) -> usize {
    element_names(bytes)
        .iter()
        .filter(|n| n.eq_ignore_ascii_case(name))
        .count()
}

/// 只读文件头（默认 8 KiB），避免为建索引把 6450 份 XML 全部装进内存。
pub fn read_head(path: &Path, limit: usize) -> Vec<u8> {
    read_head_checked(path, limit).unwrap_or_default()
}

pub(crate) fn read_head_checked(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut buf = vec![0u8; limit];
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_double_and_single_quoted_attributes() {
        let xml = br#"<IP Name="ADC" Version="v1" InstanceName='ADC1' ClockEnableMode="BUS" />"#;
        let attrs = parse_attrs(xml);
        assert_eq!(attr(&attrs, "Name"), Some("ADC"));
        assert_eq!(attr(&attrs, "InstanceName"), Some("ADC1"));
        assert_eq!(attr(&attrs, "clockenablemode"), Some("BUS"));
    }

    #[test]
    fn decodes_named_and_numeric_entities() {
        assert_eq!(decode_entities("a&amp;b&lt;c&gt;"), "a&b<c>");
        assert_eq!(decode_entities("&#65;&#x42;"), "AB");
        assert_eq!(decode_entities("plain"), "plain");
    }

    #[test]
    fn element_names_and_count_are_exact() {
        let xml = b"<Root><IP Name=\"A\"/><IPConfigs/><IP Name=\"B\"/></Root>";
        // 结束标签 `</Root>` 被跳过，不算元素名。
        assert_eq!(element_names(xml), vec!["Root", "IP", "IPConfigs", "IP"]);
        assert_eq!(count_element(xml, "IP"), 2);
    }

    // ---- D2（QA-B2 §1.3）：注释 / CDATA / PI 必须跳过，幽灵属性与幽灵元素归零 ----

    #[test]
    fn comment_is_skipped_no_ghost_attrs_or_elements() {
        let xml = br#"<Root><!-- <IP Name="GHOST"/> --><IP Name="REAL"/></Root>"#;
        let attrs = parse_attrs(xml);
        assert!(!attrs.iter().any(|(_, v)| v == "GHOST"), "{attrs:?}");
        assert_eq!(attr(&attrs, "Name"), Some("REAL"));
        assert_eq!(element_names(xml), vec!["Root", "IP"]);
    }

    #[test]
    fn cdata_is_skipped_no_ghost_attrs_or_elements() {
        let xml = br#"<Root><![CDATA[ <IP Name="GHOST"/> ]]><IP Name="REAL"/></Root>"#;
        let attrs = parse_attrs(xml);
        assert!(!attrs.iter().any(|(_, v)| v == "GHOST"), "{attrs:?}");
        assert_eq!(attr(&attrs, "Name"), Some("REAL"));
        assert_eq!(element_names(xml), vec!["Root", "IP"]);
    }

    #[test]
    fn processing_instruction_is_skipped() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?><Root><IP Name="ADC"/></Root>"#;
        let attrs = parse_attrs(xml);
        assert!(!attrs.iter().any(|(k, _)| k == "version"), "{attrs:?}");
        assert_eq!(attr(&attrs, "Name"), Some("ADC"));
        assert_eq!(element_names(xml), vec!["Root", "IP"]);
    }

    #[test]
    fn find_tag_outside_ignores_ghosts_in_comment_and_cdata() {
        let xml = br#"<R><!-- <IP Name="G1"/> --><![CDATA[<IP Name="G2"/>]]><IP Name="REAL"/></R>"#;
        let pos = find_tag_outside(xml, b"<IP").expect("real <IP>");
        assert_eq!(&xml[pos..pos + 3], b"<IP");
        assert!(xml[pos + 3..].starts_with(b" Name=\"REAL\""), "must find the real element");
    }

    #[test]
    fn find_tag_end_respects_quotes() {
        let tag = br#"IP Name="a>b" Version="v1">"#;
        let end = find_tag_end(tag).expect("tag end");
        assert_eq!(tag[end], b'>');
        assert_eq!(&tag[..end], br#"IP Name="a>b" Version="v1""#);
    }

    #[test]
    fn eleven_edge_xml_alignment() {
        // QA-B2 §1.3 的 11 份边缘样本（重点回归 xml_comment / cdata 两类分叉）。
        let cases: Vec<(&str, &[u8])> = vec![
            ("attr_order_ab", br#"<Root><IP Name="ADC" Version="v1"/></Root>"#),
            ("attr_order_ba", br#"<Root><IP Version="v1" Name="ADC"/></Root>"#),
            ("mixed_quotes", br#"<Root><IP Name='ADC' Version="v1"/></Root>"#),
            ("xml_comment", br#"<Root><!-- <IP Name="GHOST"/> --><IP Name="REAL"/></Root>"#),
            ("entities", br#"<Root><IP Name="A&amp;B&lt;C&gt;D&#x45;&#69;&quot;E&apos;"/></Root>"#),
            ("cdata", br#"<Root><![CDATA[ <IP Name="GHOST"/> ]]><IP Name="REAL"/></Root>"#),
            ("self_closing", br#"<Root><IP Name="ADC"/></Root>"#),
            ("nested_refmode", br#"<Root><RefMode Name="A"><RefMode Name="B"/></RefMode></Root>"#),
            ("spaces_around_eq", br#"<Root><IP Name = "ADC" Version= 'v1'/></Root>"#),
            ("numeric_unicode", br#"<Root><IP Name="&#x4E2D;&#25991;"/></Root>"#),
            ("bom", b"\xEF\xBB\xBF<Root><IP Name=\"ADC\"/></Root>"),
        ];
        for (label, xml) in cases {
            let attrs = parse_attrs(xml);
            assert!(
                !attrs.iter().any(|(_, v)| v == "GHOST"),
                "{label}: ghost attribute leaked"
            );
            let elems = element_names(xml);
            if label == "xml_comment" || label == "cdata" {
                assert_eq!(elems, vec!["Root", "IP"], "{label}: ghost element leaked");
            }
            if label == "entities" {
                assert_eq!(attr(&attrs, "Name"), Some("A&B<C>DEE\"E'"), "{label}");
            }
            if label == "numeric_unicode" {
                assert_eq!(attr(&attrs, "Name"), Some("中文"), "{label}");
            }
            if label == "mixed_quotes" || label == "spaces_around_eq" {
                assert_eq!(attr(&attrs, "Name"), Some("ADC"), "{label}");
                assert_eq!(attr(&attrs, "Version"), Some("v1"), "{label}");
            }
        }
    }
}
