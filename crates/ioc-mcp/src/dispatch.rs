//! 工具路由 + D1 入参校验（T-R3-07 拆分自 `jsonrpc.rs`）。
//!
//! 职责边界：
//! 1. 解析 `tools/call` 的 `params`（`name` / `arguments`）；
//! 2. 未知工具 → JSON-RPC `INVALID_PARAMS`（协议层错误）；
//! 3. **dispatch 之前**按 `inputSchema` 校验（D1）：缺必填 / 类型不符 → 错误信封（不 dispatch）；
//!    未知字段 → 不阻断，写进 `details.ignored_fields`；
//! 4. 调 [`crate::Dispatcher`] 得到 16 键信封，交给 [`crate::response`] 折成 MCP result。

use crate::jsonrpc::{RpcError, INVALID_PARAMS};
use crate::response::{envelope_to_result, error_envelope};
use crate::{registry, Dispatcher};
use serde_json::{json, Value};

/// 入参校验结果（D1 / 边界 §2.6）。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ArgValidation {
    pub missing: Vec<String>,
    pub bad_types: Vec<(String, String)>,
    pub ignored: Vec<String>,
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn type_matches(expected: &str, value: &Value) -> bool {
    match expected {
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "number" => value.is_number(),
        "integer" => value.is_i64() || value.is_u64(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        _ => true,
    }
}

/// 按 `inputSchema` 校验 `arguments`：缺必填 / 类型不符 / 未知字段。
pub fn validate_args(schema: &Value, args: &Value) -> ArgValidation {
    let mut out = ArgValidation::default();
    let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
        return out;
    };
    let Some(arguments) = args.as_object() else {
        out.bad_types
            .push(("<arguments>".to_string(), json_type_name(args).to_string()));
        return out;
    };
    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for field in required {
            let Some(field) = field.as_str() else { continue };
            if !arguments.contains_key(field) {
                out.missing.push(field.to_string());
            }
        }
    }
    for (key, value) in arguments {
        match properties.get(key) {
            Some(prop) => {
                if let Some(expected) = prop.get("type").and_then(Value::as_str) {
                    if !value.is_null() && !type_matches(expected, value) {
                        out.bad_types
                            .push((key.clone(), json_type_name(value).to_string()));
                    }
                }
            }
            None => out.ignored.push(key.clone()),
        }
    }
    out.missing.sort();
    out.ignored.sort();
    out
}

/// 处理一次 `tools/call`，返回 MCP result（`content`/`structuredContent`/`isError`）。
///
/// `Err(RpcError)` 只用于**协议层**问题（缺 params / 缺工具名 / 未知工具）；
/// 入参校验失败与工具执行失败都走**信封**（`Ok` + `isError=true`），因为那是业务结论。
pub fn tools_call(
    params: Option<Value>,
    dispatcher: &dyn Dispatcher,
) -> Result<Value, RpcError> {
    let Some(params) = params else {
        return Err(RpcError::new(INVALID_PARAMS, "tools/call requires params"));
    };
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return Err(RpcError::new(INVALID_PARAMS, "missing tool name"));
    };
    let Some(schema) = registry::schema_of(name) else {
        return Err(RpcError::new(
            INVALID_PARAMS,
            format!("unknown tool: {name}"),
        ));
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    if matches!(name, "generate_project" | "generate_offline") {
        return Ok(envelope_to_result(&dispatcher.dispatch(name, Value::Null)));
    }

    // D1：dispatch **之前**按 inputSchema 校验
    let validation = validate_args(&schema, &args);
    if !validation.missing.is_empty() {
        let mut envelope = error_envelope(
            name,
            ioc_core::Code::EArgMissingArgument,
            format!("缺少必填字段：{:?}", validation.missing),
        );
        if let Some(details) = envelope.get_mut("details").and_then(Value::as_object_mut) {
            details.insert("missing_fields".to_string(), json!(validation.missing));
        }
        return Ok(envelope_to_result(&envelope));
    }
    if !validation.bad_types.is_empty() {
        let mut envelope = error_envelope(
            name,
            ioc_core::Code::EArgBadType,
            format!("字段类型不符：{:?}", validation.bad_types),
        );
        if let Some(details) = envelope.get_mut("details").and_then(Value::as_object_mut) {
            details.insert(
                "bad_type_fields".to_string(),
                json!(validation
                    .bad_types
                    .iter()
                    .map(|(field, actual)| json!({ "field": field, "actual": actual }))
                    .collect::<Vec<_>>()),
            );
        }
        return Ok(envelope_to_result(&envelope));
    }

    // 未知字段不阻断，但必须披露
    let mut envelope = dispatcher.dispatch(name, args);
    if !validation.ignored.is_empty() {
        if let Some(details) = envelope.get_mut("details").and_then(Value::as_object_mut) {
            details.insert("ignored_fields".to_string(), json!(validation.ignored));
        }
    }
    Ok(envelope_to_result(&envelope))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[derive(Default)]
    struct Counting {
        calls: AtomicU32,
    }

    impl Dispatcher for Counting {
        fn dispatch(&self, tool: &str, _args: Value) -> Value {
            self.calls.fetch_add(1, Ordering::SeqCst);
            ioc_core::Envelope::from_code_issues(
                ioc_core::Code::Ok,
                vec![],
                ioc_core::Tool::from_name(tool).unwrap_or(ioc_core::Tool::InspectIoc),
            )
            .to_json()
        }
    }

    fn call(arguments: Value) -> (Value, Counting) {
        let dispatcher = Counting::default();
        let result = tools_call(
            Some(json!({ "name": "inspect_ioc", "arguments": arguments })),
            &dispatcher,
        )
        .unwrap();
        (result, dispatcher)
    }

    fn envelope_of(result: &Value) -> Value {
        result["structuredContent"].clone()
    }

    #[test]
    fn d1_missing_required_rejected_before_dispatch() {
        let (result, d) = call(json!({}));
        assert_eq!(result["isError"], json!(true));
        let env = envelope_of(&result);
        assert_eq!(env["code"], json!("E_ARG_MISSING_ARGUMENT"));
        assert_eq!(env["details"]["missing_fields"], json!(["ioc_path"]));
        assert_eq!(d.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn d1_bad_type_rejected_before_dispatch() {
        let (result, d) = call(json!({ "ioc_path": 123 }));
        let env = envelope_of(&result);
        assert_eq!(env["code"], json!("E_ARG_BAD_TYPE"));
        assert_eq!(env["details"]["bad_type_fields"][0]["field"], json!("ioc_path"));
        assert_eq!(env["details"]["bad_type_fields"][0]["actual"], json!("number"));
        assert_eq!(d.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn d1_unknown_field_dispatches_and_is_disclosed() {
        let (result, d) = call(json!({ "ioc_path": "x.ioc", "bogus_field": 1 }));
        assert_eq!(d.calls.load(Ordering::SeqCst), 1);
        assert_eq!(result["isError"], json!(false));
        let env = envelope_of(&result);
        assert_eq!(env["details"]["ignored_fields"], json!(["bogus_field"]));
    }

    #[test]
    fn unknown_tool_is_protocol_error() {
        let d = Counting::default();
        let err = tools_call(Some(json!({ "name": "nope" })), &d).unwrap_err();
        assert_eq!(err.code, INVALID_PARAMS);
    }

    #[test]
    fn missing_params_is_protocol_error() {
        let d = Counting::default();
        assert!(tools_call(None, &d).is_err());
    }
}
