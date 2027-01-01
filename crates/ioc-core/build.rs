//! 契约单一来源生成器（D5 / T-R3-01）。
//!
//! 读 `contract.toml`，生成 `contract_gen.rs`：
//! `enum Code` + `CODE_META`（4 状态码 + 28 业务码 + 2 never_emitted）
//! 与 `RuleMeta` 的 `ALL_RULES`(20) / `CORE_RULES`(13)。
//!
//! **依赖说明**：ARCH §1.3 批准 `build-dependencies: toml`，但本机网络不可达、
//! `vendor/` 只有 B0 的 16 个 crate，`toml` 未入库。为不破坏 `--offline --locked`，
//! 本生成器内置一个只覆盖 `contract.toml` 所用语法的极简解析器（`[section]`、
//! `[[array]]`、`key = "str" | true|false | ["a","b"]`），零外部依赖。
//! B4 全量 vendor 后可换回 `toml` crate（登记于 IMPL-R3A 遗留项）。

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
enum Value {
    Str(String),
    Bool(bool),
}

#[derive(Debug, Clone)]
struct Section {
    name: String,
    fields: BTreeMap<String, Value>,
}

fn parse_value(raw: &str) -> Value {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        Value::Str(s[1..s.len() - 1].to_string())
    } else if s == "true" {
        Value::Bool(true)
    } else if s == "false" {
        Value::Bool(false)
    } else {
        Value::Str(s.to_string())
    }
}

fn parse_toml(text: &str) -> Vec<Section> {
    let mut sections: Vec<Section> = Vec::new();
    let mut current: Option<Section> = None;
    for raw in text.split('\n') {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("[[") && line.ends_with("]]") {
            if let Some(s) = current.take() {
                sections.push(s);
            }
            current = Some(Section {
                name: line[2..line.len() - 2].trim().to_string(),
                fields: BTreeMap::new(),
            });
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(s) = current.take() {
                sections.push(s);
            }
            current = Some(Section {
                name: line[1..line.len() - 1].trim().to_string(),
                fields: BTreeMap::new(),
            });
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        if let Some(s) = current.as_mut() {
            s.fields
                .insert(key.trim().to_string(), parse_value(val));
        }
    }
    if let Some(s) = current {
        sections.push(s);
    }
    sections
}

fn get_str(section: &Section, key: &str) -> String {
    match section.fields.get(key) {
        Some(Value::Str(v)) => v.clone(),
        _ => String::new(),
    }
}

fn get_bool(section: &Section, key: &str) -> bool {
    matches!(section.fields.get(key), Some(Value::Bool(true)))
}

fn get_u32(section: &Section, key: &str) -> Option<u32> {
    match section.fields.get(key) {
        Some(Value::Str(v)) => v.parse().ok(),
        _ => None,
    }
}

/// `E_SEM_CROSS_REF_DANGLING` → `ESemCrossRefDangling`；`OK` → `Ok`。
fn variant_name(id: &str) -> String {
    id.split('_')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + &chars.as_str().to_lowercase(),
                None => String::new(),
            }
        })
        .collect()
}

fn rust_str(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// `about` 枚举 → Rust 变体。**未知值编译期硬失败**（D2，边界 §2.6）：
/// 静默降级到 `About::Internal` 会让「码表拼错」被 `[meta]` 数量断言漏掉，
/// 正是 D5 要消除的双读漂移。
fn about_variant(about: &str) -> &'static str {
    match about {
        "config" => "About::Config",
        "call" => "About::Call",
        "internal" => "About::Internal",
        other => panic!(
            "contract.toml [[code]].about 未知枚举值 {other:?}，合法集 [\"config\", \"call\", \"internal\"]"
        ),
    }
}

/// `level` 枚举 → Rust 变体。**未知值编译期硬失败**（D2）。
fn severity_variant(level: &str) -> &'static str {
    match level {
        "error" => "Severity::Error",
        "warn" => "Severity::Warn",
        "info" => "Severity::Info",
        other => panic!(
            "contract.toml [[rule]].level 未知枚举值 {other:?}，合法集 [\"error\", \"warn\", \"info\"]"
        ),
    }
}

/// `kind` 枚举 → 计数分类。**未知值编译期硬失败**（D2）。
fn kind_bucket(kind: &str) -> &'static str {
    match kind {
        "status" => "status",
        "business" => "business",
        "never_emitted" => "never_emitted",
        other => panic!(
            "contract.toml [[code]].kind 未知枚举值 {other:?}，合法集 [\"status\", \"business\", \"never_emitted\"]"
        ),
    }
}

fn main() {
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR");
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    println!("cargo:rerun-if-changed=contract.toml");
    let toml_path = Path::new(&manifest_dir).join("contract.toml");
    let text = fs::read_to_string(&toml_path).unwrap_or_else(|e| {
        panic!("cannot read {}: {e}", toml_path.display());
    });
    let sections = parse_toml(&text);

    let codes: Vec<&Section> = sections.iter().filter(|s| s.name == "code").collect();
    let rules: Vec<&Section> = sections.iter().filter(|s| s.name == "rule").collect();
    assert!(!codes.is_empty(), "contract.toml has no [[code]]");
    assert!(!rules.is_empty(), "contract.toml has no [[rule]]");

    // D2 硬前置：枚举值合法性**预检**——任一拼错立即 panic 使构建失败，
    // 不留给数量断言（数量断言对「拼错但条数不变」无能为力）。
    for code in &codes {
        let id = get_str(code, "id");
        about_variant(&get_str(code, "about"));
        kind_bucket(&get_str(code, "kind"));
        assert!(
            !id.is_empty(),
            "contract.toml [[code]] 缺少 id 字段（段序号见文件顺序）"
        );
    }
    for rule in &rules {
        let id = get_str(rule, "id");
        severity_variant(&get_str(rule, "level"));
        assert!(
            !id.is_empty(),
            "contract.toml [[rule]] 缺少 id 字段（段序号见文件顺序）"
        );
    }

    // 每个 code 的 detail_codes = 所有引用它的 rule id。
    let mut detail_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rule in &rules {
        let code = get_str(rule, "code");
        if !code.is_empty() {
            detail_map
                .entry(code)
                .or_default()
                .push(get_str(rule, "id"));
        }
    }

    let mut out = String::new();
    out.push_str("// @generated by build.rs from contract.toml — DO NOT EDIT.\n\n");
    out.push_str(&format!(
        "/// 契约码总数（4 状态 + 28 业务 + 2 never_emitted）。\npub const CODE_COUNT: usize = {};\n",
        codes.len()
    ));
    out.push_str(&format!(
        "pub const STATUS_CODE_COUNT: usize = {};\npub const BUSINESS_CODE_COUNT: usize = {};\npub const NEVER_EMITTED_CODE_COUNT: usize = {};\n\n",
        codes.iter().filter(|c| get_str(c, "kind") == "status").count(),
        codes.iter().filter(|c| get_str(c, "kind") == "business").count(),
        codes.iter().filter(|c| get_str(c, "kind") == "never_emitted").count(),
    ));

    // enum Code
    out.push_str("#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]\npub enum Code {\n");
    for code in &codes {
        out.push_str(&format!("    {},\n", variant_name(&get_str(code, "id"))));
    }
    out.push_str("}\n\n");

    // impl Code
    out.push_str("impl Code {\n");
    out.push_str(&format!(
        "    pub const ALL: [Code; {}] = [\n",
        codes.len()
    ));
    for code in &codes {
        out.push_str(&format!("        Code::{},\n", variant_name(&get_str(code, "id"))));
    }
    out.push_str("    ];\n\n");

    out.push_str("    /// 对外字面码（`OK` / `E_SEM_...`），用于 JSON 输出。\n");
    out.push_str("    pub fn id(self) -> &'static str {\n        match self {\n");
    for code in &codes {
        out.push_str(&format!(
            "            Code::{} => {},\n",
            variant_name(&get_str(code, "id")),
            rust_str(&get_str(code, "id"))
        ));
    }
    out.push_str("        }\n    }\n\n");

    out.push_str("    pub fn meta(self) -> &'static CodeMeta {\n        &CODE_META[self as usize]\n    }\n\n");

    out.push_str("    /// 是否为状态码（`OK*`）。\n    pub fn is_status(self) -> bool {\n        matches!(self, ");
    let status_variants: Vec<String> = codes
        .iter()
        .filter(|c| get_str(c, "kind") == "status")
        .map(|c| format!("Code::{}", variant_name(&get_str(c, "id"))))
        .collect();
    out.push_str(&status_variants.join(" | "));
    out.push_str(")\n    }\n\n");

    out.push_str("    /// `ok` 派生：状态码 ⇒ true，业务码 ⇒ false。\n    pub fn is_ok(self) -> bool {\n        self.is_status()\n    }\n\n");

    out.push_str("    pub fn is_never_emitted(self) -> bool {\n        matches!(self, ");
    let never_variants: Vec<String> = codes
        .iter()
        .filter(|c| get_bool(c, "never_emitted"))
        .map(|c| format!("Code::{}", variant_name(&get_str(c, "id"))))
        .collect();
    if never_variants.is_empty() {
        out.push_str("_if_never_emitted_is_impossible_to_match");
    } else {
        out.push_str(&never_variants.join(" | "));
    }
    out.push_str(")\n    }\n\n");

    out.push_str("    /// 从字面码反查（未知返回 None）。\n    pub fn from_id(id: &str) -> Option<Code> {\n        match id {\n");
    for code in &codes {
        out.push_str(&format!(
            "            {} => Some(Code::{}),\n",
            rust_str(&get_str(code, "id")),
            variant_name(&get_str(code, "id"))
        ));
    }
    out.push_str("            _ => None,\n        }\n    }\n}\n\n");

    // CODE_META（顺序与 enum 变体一致）
    out.push_str(&format!("pub static CODE_META: [CodeMeta; {}] = [\n", codes.len()));
    for code in &codes {
        let id = get_str(code, "id");
        let details = detail_map.get(&id).cloned().unwrap_or_default();
        let detail_lit = if details.is_empty() {
            "&[]".to_string()
        } else {
            format!(
                "&[{}]",
                details
                    .iter()
                    .map(|d| rust_str(d))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        out.push_str(&format!(
            "    CodeMeta {{ id: {}, about: {}, retryable: {}, needs_human: {}, never_emitted: {}, detail_codes: {}, desc_zh: {} }},\n",
            rust_str(&id),
            about_variant(&get_str(code, "about")),
            get_bool(code, "retryable"),
            get_bool(code, "needs_human"),
            get_bool(code, "never_emitted"),
            detail_lit,
            rust_str(&get_str(code, "desc")),
        ));
    }
    out.push_str("];\n\n");

    // RuleMeta：ALL_RULES 与 CORE_RULES
    let emit_rule = |rule: &Section, out: &mut String| {
        let code = get_str(rule, "code");
        let code_expr = if code.is_empty() {
            "None".to_string()
        } else {
            format!("Some(Code::{})", variant_name(&code))
        };
        out.push_str(&format!(
            "    RuleMeta {{ id: {}, name: {}, level: {}, code: {}, retryable: {}, needs_human: {}, core: {} }},\n",
            rust_str(&get_str(rule, "id")),
            rust_str(&get_str(rule, "name")),
            severity_variant(&get_str(rule, "level")),
            code_expr,
            get_bool(rule, "retryable"),
            get_bool(rule, "needs_human"),
            get_bool(rule, "core"),
        ));
    };

    out.push_str(&format!("pub static ALL_RULES: [RuleMeta; {}] = [\n", rules.len()));
    for rule in &rules {
        emit_rule(rule, &mut out);
    }
    out.push_str("];\n\n");

    let core_rules: Vec<&&Section> = rules.iter().filter(|r| get_bool(r, "core")).collect();
    out.push_str(&format!(
        "pub static CORE_RULES: [RuleMeta; {}] = [\n",
        core_rules.len()
    ));
    for rule in core_rules {
        emit_rule(rule, &mut out);
    }
    out.push_str("];\n");

    let dest = Path::new(&out_dir).join("contract_gen.rs");
    fs::write(&dest, out).unwrap_or_else(|e| panic!("cannot write {}: {e}", dest.display()));

    // 契约规模的编译期自检（数字来自 contract.toml 的 [meta]，任一不符即构建失败）。
    if let Some(meta) = sections.iter().find(|s| s.name == "meta") {
        let checks = [
            ("status_count", get_u32(meta, "status_count")),
            ("business_count", get_u32(meta, "business_count")),
            ("never_emitted_count", get_u32(meta, "never_emitted_count")),
            ("rule_count", get_u32(meta, "rule_count")),
            ("core_rule_count", get_u32(meta, "core_rule_count")),
        ];
        let actual = [
            ("status_count", codes.iter().filter(|c| get_str(c, "kind") == "status").count() as u32),
            ("business_count", codes.iter().filter(|c| get_str(c, "kind") == "business").count() as u32),
            ("never_emitted_count", codes.iter().filter(|c| get_str(c, "kind") == "never_emitted").count() as u32),
            ("rule_count", rules.len() as u32),
            ("core_rule_count", rules.iter().filter(|r| get_bool(r, "core")).count() as u32),
        ];
        for ((name, declared), (_, got)) in checks.iter().zip(actual.iter()) {
            if let Some(declared) = declared {
                assert_eq!(
                    declared, got,
                    "contract.toml [meta] {name} = {declared} but actual = {got}"
                );
            }
        }
    }
}
