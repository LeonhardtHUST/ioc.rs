//! 八工具 `inputSchema`（T-R3-04）。
//!
//! 六处定案在 schema 层的落点：
//! - **C1** `validate_ioc.tier` 默认 `static`；
//! - **C2** `rollback_ioc` 的 `backup_id` XOR `journal_id`（`oneOf` 表达）；
//! - **C3** `apply_changes.human_ack_id` **必填**（进 `required`）；
//! - **C4** `plan_changes` **不得出现** `target_sha256`；
//! - 修正③ `apply_changes.plan` 纳入 schema；
//! - C5/C6 属编排层（B5），schema 侧仅保留 `plan` / `force` 等入参。

use serde_json::{json, Value};

pub const TOOL_NAMES: [&str; 8] = [
    "inspect_ioc",
    "plan_changes",
    "apply_changes",
    "validate_ioc",
    "generate_project",
    "rollback_ioc",
    "generate_offline",
    "env_probe",
];

fn object(properties: Value, required: Vec<&str>) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

/// 工具一句话描述。
pub fn description(tool: &str) -> Option<&'static str> {
    Some(match tool {
        "inspect_ioc" => "默认静态读取投影；deep 仅在显式配置并通过安全检查后尝试本地装载",
        "plan_changes" => "建立基于当前内容的、有时限的计划；保留原变更意图，不提供通用展开（expanded_steps）",
        "apply_changes" => "默认登记 backup 和 receipt，返回 OK_NOOP；受支持的单标量写入另需显式开启、人工确认、内容校验和平台锁",
        "validate_ioc" => "默认静态校验；standard 显式请求装载验证，不包含完整值域和重复生成收敛验证",
        "generate_project" => "保留兼容入口；本发行版未包含许可已确认的生成后端（不可用，零启动、零写入）",
        "rollback_ioc" => "用 backup_id XOR journal_id 撤销一次写回，只回滚文件",
        "generate_offline" => "保留兼容入口；本发行版未包含许可已确认的生成资源与引擎（不可用，零启动、零写入）",
        "env_probe" => "只读环境体检：cubemx/db/cubeide/firmware_packages + mismatches[]",
        _ => return None,
    })
}

/// 某工具的 `inputSchema`；未知工具返回 `None`。
pub fn input_schema(tool: &str) -> Option<Value> {
    Some(match tool {
        "inspect_ioc" => object(
            json!({
                "ioc_path": { "type": "string", "description": ".ioc 绝对路径" },
                "deep": { "type": "boolean", "default": false, "description": "显式 opt-in：借本机 CubeMX 装载测试副本补深层信息（计入 artifacts）" },
                "projections": { "type": "array", "items": { "type": "string" }, "description": "投影裁剪白名单；裁剪必须披露" },
            }),
            vec!["ioc_path"],
        ),
        // C4：options 里**没有** target_sha256。
        "plan_changes" => object(
            json!({
                "ioc_path": { "type": "string" },
                "changes": { "type": "array", "items": { "type": "object" }, "description": "变更意图列表" },
                "options": {
                    "type": "object",
                    "description": "plan 选项（C4 定案：已删除目标哈希字段，禁止再出现任何形式的该字段）",
                    "additionalProperties": false,
                },
            }),
            vec!["ioc_path", "changes"],
        ),
        // C3：human_ack_id 必填；修正③：plan 入 schema。
        "apply_changes" => object(
            json!({
                "ioc_path": { "type": "string" },
                "plan": { "type": "object", "description": "plan_changes 返回的 plan 对象" },
                "human_ack_id": { "type": "string", "minLength": 1, "description": "人工确认凭证，每次必填（C3）" },
                "expected_sha256": { "type": "string", "description": "写盘前 .ioc 的期望 sha256" },
            }),
            vec!["ioc_path", "plan", "human_ack_id", "expected_sha256"],
        ),
        // C1：tier 默认 static。
        "validate_ioc" => object(
            json!({
                "ioc_path": { "type": "string" },
                "tier": {
                    "type": "string",
                    "enum": ["static", "standard"],
                    "default": "static",
                    "description": "默认 static（C1）；standard 显式 opt-in 才启动 CubeMX",
                },
                "no_ipdb": { "type": "boolean", "default": false },
            }),
            vec!["ioc_path"],
        ),
        "generate_project" => object(
            json!({
                "ioc_path": { "type": "string" },
                "output_dir": { "type": "string" },
                "force": { "type": "boolean", "default": false },
            }),
            vec!["ioc_path", "output_dir"],
        ),
        // C2：backup_id XOR journal_id（oneOf 表达「恰好其一」）。
        "rollback_ioc" => json!({
            "type": "object",
            "properties": {
                "ioc_path": { "type": "string" },
                "backup_id": { "type": "string", "description": "与 journal_id 恰好其一（C2）" },
                "journal_id": { "type": "string", "description": "与 backup_id 恰好其一（C2）" },
            },
            "required": ["ioc_path"],
            "oneOf": [
                { "required": ["backup_id"], "not": { "required": ["journal_id"] } },
                { "required": ["journal_id"], "not": { "required": ["backup_id"] } }
            ],
            "additionalProperties": false,
        }),
        "generate_offline" => object(
            json!({
                "ioc_path": { "type": "string" },
                "output_dir": { "type": "string" },
                "layout": { "type": "string", "enum": ["flat", "ide", "ewarm", "cmake", "pio", "trustzone", "trustzone-ram"] },
                "pio_board": { "type": "string", "description": "layout=pio 时的板卡 id" },
                "force": { "type": "boolean", "default": false },
                // Retained solely for compatibility. This profile does not copy firmware.
                "with_firmware": { "type": "boolean" },
            }),
            vec!["ioc_path", "output_dir", "layout"],
        ),
        "env_probe" => object(json!({}), vec![]),
        _ => return None,
    })
}

/// 八工具的完整注册项（`name` / `description` / `inputSchema`）。
pub fn all_tools() -> Vec<Value> {
    TOOL_NAMES
        .iter()
        .map(|name| {
            json!({
                "name": name,
                "description": description(name).unwrap_or(""),
                "inputSchema": input_schema(name).unwrap_or_else(|| json!({ "type": "object" })),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema_text(tool: &str) -> String {
        serde_json::to_string(&input_schema(tool).unwrap()).unwrap()
    }

    #[test]
    fn eight_tools_each_have_schema() {
        assert_eq!(TOOL_NAMES.len(), 8);
        for name in TOOL_NAMES {
            assert!(input_schema(name).is_some(), "{name} schema missing");
            assert!(!description(name).unwrap().is_empty(), "{name} description missing");
        }
        assert_eq!(all_tools().len(), 8);
    }

    #[test]
    fn c1_validate_defaults_to_static() {
        let s = input_schema("validate_ioc").unwrap();
        assert_eq!(s["properties"]["tier"]["default"], json!("static"));
        assert_eq!(s["properties"]["tier"]["enum"], json!(["static", "standard"]));
    }

    #[test]
    fn c2_rollback_uses_xor() {
        let s = input_schema("rollback_ioc").unwrap();
        let one_of = s["oneOf"].as_array().unwrap();
        assert_eq!(one_of.len(), 2);
        assert!(s["required"].as_array().unwrap().iter().all(|v| v != "backup_id"));
        assert!(s["required"].as_array().unwrap().iter().all(|v| v != "journal_id"));
    }

    #[test]
    fn c3_apply_requires_human_ack_and_plan() {
        let s = input_schema("apply_changes").unwrap();
        let required: Vec<&str> = s["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(required.contains(&"human_ack_id"));
        assert!(required.contains(&"plan"));
        assert!(required.contains(&"expected_sha256"));
    }

    #[test]
    fn c4_target_sha256_absent_everywhere() {
        for name in TOOL_NAMES {
            let text = schema_text(name);
            assert!(
                !text.contains("target_sha256"),
                "{name} schema must not contain C4 field target_sha256"
            );
        }
    }

    /// 诚实性：公开工具描述必须描述**本批**能力，不得宣称已实现 atomic replace/journal。
    ///
    #[test]
    fn apply_and_plan_descriptions_match_this_batch() {
        let apply = description("apply_changes").expect("apply description");
        assert!(apply.contains("OK_NOOP"), "{apply}");
        assert!(apply.contains("backup"), "{apply}");
        assert!(apply.contains("receipt"), "{apply}");
        assert!(apply.contains("单标量"), "{apply}");
        assert!(!apply.contains("原子替换"), "不得宣称已实现 atomic replace：{apply}");
        let plan = description("plan_changes").expect("plan description");
        assert!(plan.contains("expanded_steps"), "{plan}");
        assert!(plan.contains("不提供通用展开"), "{plan}");
    }

    #[test]
    fn generation_descriptions_disclose_unavailable_capability() {
        for tool in ["generate_project", "generate_offline"] {
            let desc = description(tool).unwrap();
            assert!(desc.contains("不可用"));
            assert!(desc.contains("零启动"));
            assert!(desc.contains("零写入"));
        }
    }

    #[test]
    fn generate_offline_layout_enum_includes_trustzone() {
        let s = input_schema("generate_offline").unwrap();
        assert_eq!(
            s["properties"]["layout"]["enum"],
            json!(["flat", "ide", "ewarm", "cmake", "pio", "trustzone", "trustzone-ram"])
        );
    }
}
