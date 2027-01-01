//! 八工具注册表（T-R3-04）——`tools/list` 的数据源。
//!
//! schema 由 [`ioc_service::schema`] 提供（本批手写 JSON Schema，schemars 不可用）。
//! `schema_of` 同时用于 `tools/call` 的「工具名必须已注册」校验。

use serde_json::Value;

pub use ioc_service::schema::{all_tools, description, input_schema, TOOL_NAMES};

/// `tools/list` 的 `tools` 数组（8 项，含 `name` / `description` / `inputSchema`）。
pub fn tools_list() -> Vec<Value> {
    all_tools()
}

/// 某工具的 inputSchema（未知工具 `None`）。
pub fn schema_of(tool: &str) -> Option<Value> {
    input_schema(tool)
}

/// 已注册工具名（保序）。
pub fn tool_names() -> &'static [&'static str] {
    &TOOL_NAMES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_lists_all_eight_named_tools() {
        let tools = tools_list();
        assert_eq!(tools.len(), 8);
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec![
                "inspect_ioc",
                "plan_changes",
                "apply_changes",
                "validate_ioc",
                "generate_project",
                "rollback_ioc",
                "generate_offline",
                "env_probe",
            ]
        );
    }

    #[test]
    fn every_tool_has_input_schema_object() {
        for name in tool_names() {
            let schema = schema_of(name).unwrap();
            assert_eq!(schema["type"], "object", "{name}");
            assert!(schema_of(name).is_some());
        }
        assert!(schema_of("nope").is_none());
    }

    #[test]
    fn c4_field_never_appears_in_any_registered_schema() {
        let text = serde_json::to_string(&tools_list()).unwrap();
        assert!(!text.contains("target_sha256"));
    }
}
