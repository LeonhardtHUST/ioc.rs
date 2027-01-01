//! 信封 → MCP `tools/call` 结果（T-R3-07 拆分）。
//!
//! 输出三键：`content`（文本块，内容是完整 16 键信封 JSON）、
//! `structuredContent`（同一信封的结构化对象，供支持结构化输出的客户端直接取字段）、
//! `isError`（由信封 `ok` 派生，**不另设判据**）。

use serde_json::{json, Value};

/// 把 16 键信封折成 MCP result。
pub fn envelope_to_result(envelope: &Value) -> Value {
    let is_error = envelope
        .get("ok")
        .and_then(Value::as_bool)
        .map(|ok| !ok)
        .unwrap_or(true);
    let text = serde_json::to_string(envelope).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [ { "type": "text", "text": text } ],
        "structuredContent": envelope,
        "isError": is_error,
    })
}

/// 构造一条明确的错误信封（16 键，`launches=0`）。
pub fn error_envelope(tool: &str, code: ioc_core::Code, message: String) -> Value {
    let detail = message.clone();
    ioc_core::Envelope::from_code_issues(
        code,
        vec![ioc_core::Issue::new(
            code,
            ioc_core::Severity::Error,
            Some(tool.to_string()),
            detail,
        )],
        ioc_core::Tool::from_name(tool).unwrap_or(ioc_core::Tool::InspectIoc),
    )
    .with_message(message)
    .with_launches(0)
    .to_json()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ok_envelope_maps_to_is_error_false_and_structured_content() {
        let envelope = ioc_core::Envelope::from_code_issues(
            ioc_core::Code::Ok,
            vec![],
            ioc_core::Tool::InspectIoc,
        )
        .to_json();
        let result = envelope_to_result(&envelope);
        assert_eq!(result["isError"], json!(false));
        assert_eq!(result["structuredContent"]["ok"], json!(true));
        assert_eq!(result["structuredContent"]["code"], json!("OK"));
        // content 文本就是完整信封 JSON
        let text = result["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed.as_object().unwrap().len(), 16);
        assert_eq!(parsed, envelope);
    }

    #[test]
    fn error_envelope_maps_to_is_error_true() {
        let envelope = error_envelope(
            "inspect_ioc",
            ioc_core::Code::EArgMissingArgument,
            "缺少必填字段".to_string(),
        );
        let result = envelope_to_result(&envelope);
        assert_eq!(result["isError"], json!(true));
        assert_eq!(result["structuredContent"]["code"], json!("E_ARG_MISSING_ARGUMENT"));
        assert_eq!(result["structuredContent"]["launches"], json!(0));
        assert_eq!(result["structuredContent"]["tool"], json!("inspect_ioc"));
    }

    #[test]
    fn malformed_envelope_defaults_to_is_error_true() {
        // 没有 ok 字段 ⇒ 保守判错误（不假装成功）
        let result = envelope_to_result(&json!({}));
        assert_eq!(result["isError"], json!(true));
    }
}
