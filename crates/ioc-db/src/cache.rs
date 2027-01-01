//! Cache keys and paths, not external XML contents. Load only caches whose version
//! and directory fingerprint match; reindex on mismatch.

use crate::DbError;
use std::collections::BTreeMap;
use std::path::Path;

/// 当前缓存 schema。v1 → v2：新增 `fingerprint` 失效键。
pub const SCHEMA_V2: &str = "iocrs-mcuindex-v2";

/// Preserve the v2 escape rules. Only ASCII bytes trigger replacements, so
/// each slice boundary is valid UTF-8; runs of unchanged bytes are copied once.
fn escape_into(out: &mut String, text: &str, path: bool) {
    let mut start = 0;
    for (i, byte) in text.bytes().enumerate() {
        let replacement = match byte {
            b'"' => "\\\"",
            b'\\' if path => "/",
            b'\\' => "\\\\",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\t' => "\\t",
            _ => continue,
        };
        out.push_str(&text[start..i]);
        out.push_str(replacement);
        start = i + 1;
    }
    out.push_str(&text[start..]);
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    escape_into(&mut out, text, false);
    out
}

/// Sort ranges over a shared buffer, comparing each complete escaped and
/// quoted token (not the original text, nor just the body of the token).
fn json_string_array<T>(items: impl Iterator<Item = T>, encode: impl Fn(&mut String, T)) -> String {
    let mut arena = String::new();
    let mut ranges = Vec::with_capacity(items.size_hint().0);
    for item in items {
        let start = arena.len();
        arena.push('"');
        encode(&mut arena, item);
        arena.push('"');
        ranges.push(start..arena.len());
    }
    ranges.sort_unstable_by(|a, b| arena[a.clone()].cmp(&arena[b.clone()]));
    let mut out = String::with_capacity(arena.len() + ranges.len() + 2);
    out.push('[');
    for (i, range) in ranges.into_iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push_str(&arena[range]);
    }
    out.push(']');
    out
}

fn key_array<'a>(items: impl Iterator<Item = &'a String>) -> String {
    json_string_array(items, |out, item| escape_into(out, item, false))
}

/// Relative to the chosen DB root; backslash normalization precedes JSON
/// escaping, including for literal backslashes on Unix, as in the v2 writer.
fn path_into(out: &mut String, base: &Path, path: &Path) {
    let relative = path.strip_prefix(base).unwrap_or(path).to_string_lossy();
    escape_into(out, &relative, true);
}

fn path_array<'a>(base: &Path, items: impl Iterator<Item = &'a Path>) -> String {
    json_string_array(items, |out, path| path_into(out, base, path))
}

/// 把 `DbIndex` 渲染成 `mcuindex.json` 等价物（含可重建索引的路径清单）。
///
/// 路径清单始终相对 `db_root` 写入，**根本身不序列化**：缓存可配任意绝对根
/// 复用，重建时由调用方给出的根还原（P5/B1）。
pub fn to_json(index: &crate::DbIndex, db_root: &Path, fingerprint: &str) -> String {
    let s = &index.stats;
    let mcu_paths = path_array(db_root, index.mcus.values().map(|m| m.path.as_path()));
    let mode_paths = path_array(db_root, index.modes_map.values().map(|m| m.path.as_path()));
    let config_paths = path_array(db_root, index.configs_map.values().map(|c| c.path.as_path()));
    let clock_paths = path_array(db_root, index.clocks.values().map(|c| c.path.as_path()));
    let mut compatibility_path = String::new();
    if let Some(path) = &index.compatibility.path {
        path_into(&mut compatibility_path, db_root, path);
    }
    let mut lines: Vec<String> = vec![
        "{".to_string(),
        format!("  \"schema\": \"{SCHEMA_V2}\","),
        format!("  \"fingerprint\": \"{}\",", json_escape(fingerprint)),
        format!("  \"load_micros\": {},", index.load_micros),
        "  \"counts\": {".to_string(),
        format!("    \"mcu\": {{\"top_files\": {}, \"top_xml\": {}, \"recursive_files\": {}, \"recursive_xml\": {}}},", s.mcu_top_files, s.mcu_top_xml, s.mcu_recursive_files, s.mcu_recursive_xml),
        format!("    \"modes\": {{\"top_files\": {}, \"top_xml\": {}}},", s.modes_files, s.modes_xml),
        format!("    \"configs\": {{\"top_files\": {}, \"top_xml\": {}, \"recursive_files\": {}, \"recursive_xml\": {}}},", s.configs_top_files, s.configs_top_xml, s.configs_recursive_files, s.configs_recursive_xml),
        format!("    \"clock\": {{\"top_files\": {}, \"top_xml\": {}, \"recursive_files\": {}, \"recursive_xml\": {}}},", s.clocks_top_files, s.clocks_top_xml, s.clocks_recursive_files, s.clocks_recursive_xml),
        format!("    \"compatibility_found\": {}", s.compatibility_found),
        "  },".to_string(),
        "  \"index_sizes\": {".to_string(),
        format!("    \"mcu\": {}, \"modes\": {}, \"configs\": {}, \"clock\": {}", index.mcus.len(), index.modes_map.len(), index.configs_map.len(), index.clocks.len()),
        "  },".to_string(),
        format!("  \"mcu_keys\": {},", key_array(index.mcus.keys())),
        format!("  \"mode_keys\": {},", key_array(index.modes_map.keys())),
        format!("  \"config_keys\": {},", key_array(index.configs_map.keys())),
        format!("  \"clock_keys\": {},", key_array(index.clocks.keys())),
        format!("  \"mcu_paths\": {mcu_paths},"),
        format!("  \"mode_paths\": {mode_paths},"),
        format!("  \"config_paths\": {config_paths},"),
        format!("  \"clock_paths\": {clock_paths},"),
        format!("  \"compatibility_path\": \"{compatibility_path}\""),
        "}".to_string(),
    ];
    lines.push(String::new());
    lines.join("\n")
}

fn string_array(value: &serde_json::Value, key: &str) -> Option<Vec<String>> {
    let arr = value.get(key)?.as_array()?;
    Some(
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
    )
}

fn count(value: &serde_json::Value, group: &str, key: &str) -> usize {
    value
        .get("counts")
        .and_then(|c| c.get(group))
        .and_then(|g| g.get(key))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize
}

/// 从缓存 JSON 重建 `DbIndex`（不触碰文件系统，毫秒级）。
///
/// 重建出的索引把 `db_root` 记为 [`crate::DbIndex::root`]，供
/// [`crate::DbPaths::from_db`] 还原目录；缓存 JSON 里没有根字段，换根复用
/// 同一份缓存不会串库（路径在重建时按新根拼接）。
pub fn from_json(db_root: &Path, bytes: &[u8], elapsed_micros: u128) -> Option<crate::DbIndex> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    if value.get("schema")?.as_str()? != SCHEMA_V2 {
        return None;
    }
    let mcu_paths = string_array(&value, "mcu_paths")?;
    let mode_paths = string_array(&value, "mode_paths")?;
    let config_paths = string_array(&value, "config_paths")?;
    let clock_paths = string_array(&value, "clock_paths")?;

    let mut mcus = BTreeMap::new();
    for rel in mcu_paths {
        let path = db_root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        let name = path.file_stem()?.to_string_lossy().into_owned();
        mcus.insert(name.clone(), crate::mcu::Mcu { name, path, ips: Vec::new() });
    }
    let mut modes = BTreeMap::new();
    for rel in mode_paths {
        let path = db_root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        let file = path.file_name()?.to_string_lossy().into_owned();
        let key = crate::modes::file_key(&file);
        modes.insert(key.clone(), crate::modes::Modes { key, path, params: Vec::new() });
    }
    let mut configs = BTreeMap::new();
    for rel in config_paths {
        let path = db_root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        let file = path.file_name()?.to_string_lossy().into_owned();
        let key = crate::configs::file_key(&file);
        configs.insert(key.clone(), crate::configs::Configs { key, path, sections: Vec::new() });
    }
    let mut clocks = BTreeMap::new();
    for rel in clock_paths {
        let path = db_root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        let key = path.file_stem()?.to_string_lossy().into_owned();
        clocks.insert(key.clone(), crate::clock::ClockTree { key, path, node_types: Vec::new() });
    }
    let compat_rel = value
        .get("compatibility_path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let compatibility = crate::compat::Compatibility {
        path: if compat_rel.is_empty() {
            None
        } else {
            Some(db_root.join(compat_rel.replace('/', std::path::MAIN_SEPARATOR_STR)))
        },
        names: Vec::new(),
        element_count: 0,
    };

    Some(crate::DbIndex::from_parts(
        mcus,
        modes,
        configs,
        clocks,
        compatibility,
        crate::DbStats {
            mcu_top_files: count(&value, "mcu", "top_files"),
            mcu_top_xml: count(&value, "mcu", "top_xml"),
            mcu_recursive_files: count(&value, "mcu", "recursive_files"),
            mcu_recursive_xml: count(&value, "mcu", "recursive_xml"),
            modes_files: count(&value, "modes", "top_files"),
            modes_xml: count(&value, "modes", "top_xml"),
            configs_top_files: count(&value, "configs", "top_files"),
            configs_top_xml: count(&value, "configs", "top_xml"),
            configs_recursive_files: count(&value, "configs", "recursive_files"),
            configs_recursive_xml: count(&value, "configs", "recursive_xml"),
            clocks_top_files: count(&value, "clock", "top_files"),
            clocks_top_xml: count(&value, "clock", "top_xml"),
            clocks_recursive_files: count(&value, "clock", "recursive_files"),
            clocks_recursive_xml: count(&value, "clock", "recursive_xml"),
            compatibility_found: value
                .get("counts")
                .and_then(|c| c.get("compatibility_found"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        },
        elapsed_micros,
        Some(db_root.to_path_buf()),
    ))
}

/// 从 DB 根目录重建缓存并写到 `out`。
pub fn build_cache(db_root: &Path, out: &Path) -> Result<(), DbError> {
    let index = crate::load(db_root)?;
    let fingerprint = crate::fingerprint::fingerprint_of(db_root);
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| DbError::Io(format!("{}: {e}", parent.display())))?;
    }
    std::fs::write(out, to_json(&index, db_root, &fingerprint))
        .map_err(|e| DbError::Io(format!("{}: {e}", out.display())))
}

/// 读取缓存里的指纹；schema 不是 v2（旧 v1 或缺字段）一律视为无效 → 触发重建。
pub fn cached_fingerprint(bytes: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    if value.get("schema")?.as_str()? != SCHEMA_V2 {
        return None;
    }
    Some(value.get("fingerprint")?.as_str()?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn empty_index_renders_valid_shape_and_roundtrips() {
        let root = Path::new(r"C:\ST\STM32CubeMX\db");
        let json = to_json(&crate::DbIndex::default(), root, "deadbeef");
        assert!(json.contains(&format!("\"schema\": \"{SCHEMA_V2}\"")));
        assert!(json.contains("\"fingerprint\": \"deadbeef\""));
        assert!(json.contains("\"mcu_paths\""));
        assert_eq!(cached_fingerprint(json.as_bytes()).as_deref(), Some("deadbeef"));
        assert!(from_json(root, json.as_bytes(), 1).is_some());
    }

    #[test]
    fn v1_cache_is_rejected_and_forces_rebuild() {
        // 旧 v1 缓存（无 fingerprint）必须被判无效，让 load_with_cache 重建。
        let legacy = br#"{"schema":"iocrs-mcuindex-v1","mcu_paths":[],"mode_paths":[],"config_paths":[],"clock_paths":[]}"#;
        assert_eq!(cached_fingerprint(legacy), None);
        assert!(from_json(Path::new(r"C:\ST\STM32CubeMX\db"), legacy, 1).is_none());
    }

    /// Independent copy of the former allocating tokenizer and quoted sort.
    fn legacy_array(items: impl IntoIterator<Item = String>) -> String {
        fn quote(text: &str) -> String {
            let mut out = String::from("\"");
            for ch in text.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    other => out.push(other),
                }
            }
            out.push('"');
            out
        }
        let mut parts: Vec<_> = items.into_iter().map(|s| quote(&s)).collect();
        parts.sort();
        format!("[{}]", parts.join(","))
    }

    #[test]
    fn array_matches_old_bytes_including_complete_token_sort_order() {
        let mut keys = ["a", "a ", "az", "a\"", "a\t", "a\\", "µ字\n🚲", "a", "a\u{8}"]
            .map(String::from);
        for _ in 0..keys.len() {
            assert_eq!(key_array(keys.iter()), legacy_array(keys.iter().cloned()));
            keys.rotate_left(1);
        }
        // The terminating quote affects order; sorting unquoted bodies changes v2 bytes.
        let prefix = ["a".to_string(), "a ".to_string()];
        assert_eq!(key_array(prefix.iter()), r#"["a ","a"]"#);
        assert_eq!(key_array([].iter()), "[]");
    }

    #[test]
    fn path_arrays_keep_relative_fallback_and_normalization_before_escape() {
        let root = Path::new("qa-root");
        let paths = [
            root.join("dir").join("a\\b\"\tµ.xml"),
            root.join("dir").join("a").join("b\"\tµ.xml"),
            root.join("a\n"),
            PathBuf::from("outside").join("x\\y\r🚲.xml"),
        ];
        let expected = legacy_array(paths.iter().map(|p| {
            p.strip_prefix(root).unwrap_or(p).to_string_lossy().replace('\\', "/")
        }));
        assert_eq!(path_array(root, paths.iter().map(PathBuf::as_path)), expected);
        assert_eq!(path_array(root, paths.iter().rev().map(PathBuf::as_path)), expected);

        let mut index = crate::DbIndex::default();
        index.compatibility.path = Some(paths[3].clone());
        assert!(to_json(&index, root, "same").contains(r#""compatibility_path": "outside/x/y\r🚲.xml""#));
    }

    #[cfg(unix)]
    #[test]
    fn lossy_paths_keep_old_replacement_bytes_and_duplicates() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let root = Path::new("root");
        let paths = [b'\xff', b'\xfe'].map(|byte| root.join(OsString::from_vec(vec![byte])).join("A.xml"));
        assert_eq!(path_array(root, paths.iter().map(PathBuf::as_path)), r#"["�/A.xml","�/A.xml"]"#);
    }

    #[test]
    fn json_escape_handles_quotes_and_backslashes() {
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
    }
}
