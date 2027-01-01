//! IP modes index; file names identify mode entries, schemas are parsed locally.

use crate::xmlutil;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct Modes {
    pub key: String,
    pub path: PathBuf,
    /// `<RefParameter Name="...">` / `<Parameter Name="...">` 的参数名集合。
    pub params: Vec<String>,
}

/// Check the Modes document root, not comments or nested `<IP>` elements.
/// The database uses both `service` and `Service` (e.g. GTZC).
pub fn declares_service(document: &[u8]) -> Result<bool, String> {
    let text = std::str::from_utf8(document).map_err(|error| error.to_string())?;
    let xml = roxmltree::Document::parse(text).map_err(|error| error.to_string())?;
    let root = xml.root_element();
    Ok(root.tag_name().name() == "IP"
        && root.attribute("IPType").is_some_and(|tipo| tipo.eq_ignore_ascii_case("service")))
}

/// Bounds and default of an unconditional integer `RefParameter`.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct IntegerRefParameter {
    pub min: u32,
    pub max: u32,
    pub default: u32,
}

/// Read one visible, unconditional integer definition from a Modes document.
/// A nested or additional definition of the same key is not a usable fallback.
pub fn strict_integer_ref_parameter(
    document: &[u8],
    ip_name: &str,
    ip_version: &str,
    key: &str,
) -> Result<IntegerRefParameter, String> {
    let text = std::str::from_utf8(document).map_err(|error| error.to_string())?;
    let xml = roxmltree::Document::parse(text).map_err(|error| error.to_string())?;
    let root = xml.root_element();
    if root.tag_name().name() != "IP"
        || root.attribute("Name") != Some(ip_name)
        || root.attribute("Version") != Some(ip_version)
    {
        return Err(format!(
            "expected IP Name={ip_name:?} Version={ip_version:?}"
        ));
    }

    // Consider nested and differently qualified definitions when checking for
    // conflicts, but only accept a direct definition in the root namespace.
    let mut definitions = root.descendants().filter(|node| {
        node.is_element()
            && node.tag_name().name() == "RefParameter"
            && node
                .attributes()
                .any(|attr| attr.name() == "Name" && attr.value() == key)
    });
    let node = definitions
        .next()
        .ok_or_else(|| format!("missing RefParameter {key:?}"))?;
    if definitions.next().is_some()
        || node.parent() != Some(root)
        || node.tag_name().namespace() != root.tag_name().namespace()
        || node.attribute("Name") != Some(key)
    {
        return Err(format!("expected one direct RefParameter {key:?}"));
    }
    // Only known metadata is inert; scoping attributes such as IP would
    // otherwise make a seemingly unique definition an instance variant.
    if node.attributes().any(|attr| {
        attr.namespace().is_some()
            || !matches!(
                attr.name(),
                "Name" | "Type" | "Visible" | "Min" | "Max" | "DefaultValue" | "Comment" | "Group"
            )
    }) || node.attribute("Type") != Some("integer")
        || !matches!(node.attribute("Visible"), None | Some("true"))
        || node.children().any(|child| {
            child.is_element()
                || (child.is_text()
                    && child.text().is_some_and(|text| {
                        text.bytes()
                            .any(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
                    }))
        })
    {
        return Err(format!(
            "RefParameter {key:?} is not a plain visible integer"
        ));
    }

    let read_decimal = |name: &str| {
        node.attribute(name)
            .filter(|value| {
                !value.is_empty()
                    && (value.len() == 1 || !value.starts_with('0'))
                    && value.bytes().all(|byte| byte.is_ascii_digit())
            })
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or_else(|| format!("RefParameter {key:?} has invalid {name}"))
    };
    let min = read_decimal("Min")?;
    let max = read_decimal("Max")?;
    let default = read_decimal("DefaultValue")?;
    if !(min..=max).contains(&default) {
        return Err(format!("RefParameter {key:?} default is outside Min/Max"));
    }
    Ok(IntegerRefParameter { min, max, default })
}

/// 归一化 Modes 文件名 → 索引键。
pub fn file_key(file_name: &str) -> String {
    let stem = file_name.strip_suffix(".xml").unwrap_or(file_name);
    stem.strip_suffix("_Modes")
        .unwrap_or(stem)
        .to_string()
}

/// 收集 `db/mcu/IP` 下全部 XML（递归，确定性排序）。
pub fn xml_paths(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect(dir, &mut out);
    out.sort();
    out
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(reader) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = reader
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("xml") {
            out.push(path);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModesInfo {
    pub params: Vec<String>,
    pub ref_modes: Vec<String>,
}

fn collect_names(bytes: &[u8], tag: &[u8], out: &mut Vec<String>) {
    let mut cursor = 0usize;
    while let Some(rel) = xmlutil::find_tag_outside(&bytes[cursor..], tag) {
        let start = cursor + rel;
        let after = start + tag.len();
        match bytes.get(after) {
            Some(&c) if c.is_ascii_whitespace() || c == b'/' || c == b'>' => {}
            None => break,
            _ => {
                cursor = after;
                continue;
            }
        }
        let Some(end_rel) = xmlutil::find_tag_end(&bytes[after..]) else {
            break;
        };
        let end = after + end_rel;
        let attrs = xmlutil::parse_attrs(&bytes[after..end]);
        if let Some(name) = xmlutil::attr(&attrs, "Name") {
            if !name.is_empty() && !out.iter().any(|x| x == name) {
                out.push(name.to_string());
            }
        }
        cursor = end + 1;
    }
}

/// 解析 Modes XML 的 `RefParameter` / `RefMode` 名（D2：跳过注释与 CDATA）。
pub fn parse_modes_info(bytes: &[u8]) -> ModesInfo {
    let mut info = ModesInfo::default();
    collect_names(bytes, b"<RefParameter", &mut info.params);
    collect_names(bytes, b"<RefMode", &mut info.ref_modes);
    info
}

/// 从 XML 头抽取 `<RefParameter>` 参数名（保留出现序、去重）。
pub fn parse_mode_params(bytes: &[u8]) -> Vec<String> {
    parse_modes_info(bytes).params
}

/// 建 Modes 索引（只记路径与键，参数名按需由 [`parse_mode_params`] 解析）。
pub fn index(ip_dir: &Path) -> BTreeMap<String, Modes> {
    index_from_paths(&xml_paths(ip_dir))
}

/// 从已收集的 XML 路径建索引（配合 `mcu::scan_db_tree` 避免重复目录遍历）。
pub fn index_from_paths(paths: &[PathBuf]) -> BTreeMap<String, Modes> {
    let mut out = BTreeMap::new();
    for path in paths {
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let key = file_key(name);
        out.insert(
            key.clone(),
            Modes {
                key,
                path: path.clone(),
                params: Vec::new(),
            },
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_key_strips_modes_suffix() {
        assert_eq!(file_key("ADC-aditf2_v1_1_Cube_Modes.xml"), "ADC-aditf2_v1_1_Cube");
        assert_eq!(file_key("STM32C0.xml"), "STM32C0");
    }

    #[test]
    fn parse_modes_info_matches_oracle_params_and_refmodes() {
        let xml = br#"<Root><Parameter Name="Ignored"/><RefParameter Name="Resolution"/><RefParameter Name="Resolution"/><RefMode Name="ModeA"><RefMode Name="ModeB"/></RefMode></Root>"#;
        let info = parse_modes_info(xml);
        assert_eq!(info.params, vec!["Resolution"]);
        assert_eq!(info.ref_modes, vec!["ModeA", "ModeB"]);
        assert_eq!(parse_mode_params(xml), vec!["Resolution"]);
    }

    const PRESCALER: &str =
        r#"<RefParameter Name="Divider" Type="integer" Min="0" Max="12345" DefaultValue="0"/>"#;

    fn strict_prescaler(document: &str) -> Result<IntegerRefParameter, String> {
        strict_integer_ref_parameter(
            document.as_bytes(),
            "TestCounter",
            "revision-a",
            "Divider",
        )
    }

    fn timer_modes(body: &str) -> String {
        format!(r#"<IP Name="TestCounter" Version="revision-a">{body}</IP>"#)
    }

    #[test]
    fn strict_integer_accepts_vendor_namespace_and_inert_metadata() {
        let xml = r#"<?xml version="1.0"?>
            <IP xmlns="urn:example:counter" Name="TestCounter" Version="revision-a">
                <!-- <RefParameter Name="Divider"/> -->
                <RefParameter Name="Other"><Condition/></RefParameter>
                <RefMode Name="Mode"><Parameter Name="Divider"/></RefMode>
                <RefParameter Name="Divider" Type="integer" Min="0" Max="12345" DefaultValue="0"
                    Comment="Synthetic" Group="Demo">
                    <!-- Formatting and comments are inert. -->
                </RefParameter>
            </IP>"#;
        assert_eq!(
            strict_prescaler(xml),
            Ok(IntegerRefParameter {
                min: 0,
                max: 12345,
                default: 0
            })
        );
    }

    #[test]
    fn strict_integer_accepts_explicit_visibility_and_u32_upper_endpoint() {
        let body = r#"<RefParameter Name="Divider" Type="integer" Visible="true"
                        Min="4294967295" Max="4294967295" DefaultValue="4294967295"/>"#;
        assert_eq!(
            strict_prescaler(&timer_modes(body)),
            Ok(IntegerRefParameter {
                min: u32::MAX,
                max: u32::MAX,
                default: u32::MAX
            })
        );
    }

    #[test]
    fn strict_integer_rejects_bad_document_identity_or_xml() {
        let valid = timer_modes(PRESCALER);
        for xml in [
            valid.replace("TestCounter", "testcounter"),
            valid.replace("revision-a", "revision-a "),
            valid.replace(r#" Version="revision-a""#, ""),
            format!("<Wrapper>{valid}</Wrapper>"),
            format!("{valid}<broken"),
            valid.replace("</IP>", "</Wrong>"),
            format!(r#"<!DOCTYPE IP [<!ENTITY v "0">]>{valid}"#),
            timer_modes(&PRESCALER.replace("Type=", "Type='integer' Type=")),
        ] {
            assert!(strict_prescaler(&xml).is_err(), "accepted {xml}");
        }
        assert!(strict_integer_ref_parameter(
            b"\xff",
            "TestCounter",
            "revision-a",
            "Divider"
        )
        .is_err());
    }

    #[test]
    fn strict_integer_rejects_conflicts_conditions_and_variants() {
        let nested = format!("<RefMode>{PRESCALER}</RefMode>");
        for body in [
            String::new(),
            PRESCALER.replace("Divider", "prescaler"),
            PRESCALER.replace("RefParameter", "Parameter"),
            format!("{PRESCALER}{PRESCALER}"),
            format!("{PRESCALER}{nested}"),
            nested,
            PRESCALER.replace("/>", r#" xmlns="urn:other"/>"#),
            PRESCALER.replace("/>", r#" IP="TIM6"/>"#),
            PRESCALER.replace("/>", r#" Condition="True"/>"#),
            PRESCALER.replace("/>", r#" Visible="false"/>"#),
            PRESCALER.replace("/>", r#" Visible="TRUE"/>"#),
            PRESCALER.replace("integer", "Integer"),
            PRESCALER.replace("/>", "><Condition/></RefParameter>"),
            PRESCALER.replace("/>", "><PossibleValue/></RefParameter>"),
            PRESCALER.replace("/>", "> <!-- ignored -->text</RefParameter>"),
            PRESCALER.replace("/>", "><![CDATA[other]]></RefParameter>"),
        ] {
            assert!(
                strict_prescaler(&timer_modes(&body)).is_err(),
                "accepted {body}"
            );
        }
    }

    #[test]
    fn strict_integer_rejects_noncanonical_numbers_and_bad_bounds() {
        for attr in [r#"Min="0""#, r#"Max="12345""#, r#"DefaultValue="0""#] {
            for value in [
                "",
                "+0",
                "-0",
                "00",
                " 0",
                "0 ",
                "0x0",
                "=0",
                "０",
                "4294967296",
            ] {
                let name = attr.split_once('=').unwrap().0;
                let body = PRESCALER.replace(attr, &format!(r#"{name}="{value}""#));
                assert!(
                    strict_prescaler(&timer_modes(&body)).is_err(),
                    "accepted {body}"
                );
            }
            let body = PRESCALER.replace(attr, "");
            assert!(
                strict_prescaler(&timer_modes(&body)).is_err(),
                "accepted {body}"
            );
        }
        for (attr, replacement) in [
            (r#"Min="0""#, r#"Min="12346""#),
            (r#"Min="0""#, r#"Min="1""#),
            (r#"DefaultValue="0""#, r#"DefaultValue="12346""#),
        ] {
            let body = PRESCALER.replace(attr, replacement);
            assert!(
                strict_prescaler(&timer_modes(&body)).is_err(),
                "accepted {body}"
            );
        }
    }

    #[test]
    fn ghost_refmode_in_comment_is_skipped() {
        let xml = br#"<Root><!-- <RefMode Name="GHOST"/> --><RefMode Name="REAL"/></Root>"#;
        let info = parse_modes_info(xml);
        assert_eq!(info.ref_modes, vec!["REAL"]);
    }
}
