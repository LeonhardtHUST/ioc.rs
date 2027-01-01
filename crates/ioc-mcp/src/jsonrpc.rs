//! 手写 JSON-RPC 2.0 方法族（D6 / T-R3-03）。
//!
//! 方法：`initialize` / `tools/list` / `tools/call` / `ping` / `notifications/*`。
//! 不引任何 MCP SDK；错误码用 JSON-RPC 标准值。
//!
//! `tools/call` 通过 [`Dispatcher`] trait 解耦工具实现；入参校验（D1）与响应折装
//! 已拆到 [`crate::dispatch`] 与 [`crate::response`]，本模块只保留帧与协议方法。

use crate::registry;
use crate::McpError;
use serde_json::{json, Value};

pub const JSONRPC_VERSION: &str = "2.0";
/// MCP 协议版本（`initialize` 响应里回填）。
pub const PROTOCOL_VERSION: &str = "2024-11-05";

// JSON-RPC 2.0 标准错误码
pub const PARSE_ERROR: i32 = -32700;
pub const INVALID_REQUEST: i32 = -32600;
pub const METHOD_NOT_FOUND: i32 = -32601;
pub const INVALID_PARAMS: i32 = -32602;
pub const INTERNAL_ERROR: i32 = -32603;

#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Option<Value>,
    pub method: String,
    pub params: Option<Value>,
}

impl JsonRpcRequest {
    pub fn parse(bytes: &[u8]) -> Result<JsonRpcRequest, McpError> {
        let value: Value =
            serde_json::from_slice(bytes).map_err(|e| McpError::Json(e.to_string()))?;
        JsonRpcRequest::from_value(&value)
    }

    pub fn from_value(value: &Value) -> Result<JsonRpcRequest, McpError> {
        let obj = value
            .as_object()
            .ok_or_else(|| McpError::Protocol("request must be a JSON object".to_string()))?;
        let jsonrpc = obj
            .get("jsonrpc")
            .and_then(Value::as_str)
            .ok_or_else(|| McpError::Protocol("missing jsonrpc".to_string()))?;
        if jsonrpc != JSONRPC_VERSION {
            return Err(McpError::Protocol(format!(
                "unsupported jsonrpc version: {jsonrpc}"
            )));
        }
        let method = obj
            .get("method")
            .and_then(Value::as_str)
            .ok_or_else(|| McpError::Protocol("missing method".to_string()))?;
        Ok(JsonRpcRequest {
            jsonrpc: jsonrpc.to_string(),
            id: obj.get("id").cloned(),
            method: method.to_string(),
            params: obj.get("params").cloned(),
        })
    }

    /// 是否是通知（`notifications/*` 或无 id）。
    pub fn is_notification(&self) -> bool {
        self.method.starts_with("notifications/") || self.id.is_none()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: i32, message: impl Into<String>) -> RpcError {
        RpcError {
            code,
            message: message.into(),
            data: None,
        }
    }

    fn to_value(&self) -> Value {
        json!({
            "code": self.code,
            "message": self.message,
            "data": self.data,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcResponse {
    pub id: Option<Value>,
    pub payload: Result<Value, RpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: Option<Value>, result: Value) -> JsonRpcResponse {
        JsonRpcResponse {
            id,
            payload: Ok(result),
        }
    }

    pub fn err(id: Option<Value>, error: RpcError) -> JsonRpcResponse {
        JsonRpcResponse {
            id,
            payload: Err(error),
        }
    }

    pub fn to_value(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("jsonrpc".to_string(), json!(JSONRPC_VERSION));
        map.insert("id".to_string(), self.id.clone().unwrap_or(Value::Null));
        match &self.payload {
            Ok(result) => {
                map.insert("result".to_string(), result.clone());
            }
            Err(error) => {
                map.insert("error".to_string(), error.to_value());
            }
        }
        Value::Object(map)
    }
}

/// 工具分发端口（B3 第二批由 `ioc-service::Services` 实现）。
///
/// 返回 16 键信封的 JSON（`ioc_core::Envelope::to_json()`）。
pub trait Dispatcher {
    fn dispatch(&self, tool: &str, args: Value) -> Value;
}

/// 处理一条请求。`notifications/*` 与无 id 的请求返回 `None`（无响应）。
pub fn handle(req: &JsonRpcRequest, dispatcher: &dyn Dispatcher) -> Option<JsonRpcResponse> {
    if req.is_notification() {
        return None;
    }
    let id = req.id.clone();
    match req.method.as_str() {
        "initialize" => Some(JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "iocrs", "version": env!("CARGO_PKG_VERSION") },
            }),
        )),
        "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
        "tools/list" => Some(JsonRpcResponse::ok(
            id,
            json!({ "tools": registry::tools_list() }),
        )),
        "tools/call" => Some(
            match crate::dispatch::tools_call(req.params.clone(), dispatcher) {
                Ok(result) => JsonRpcResponse::ok(id, result),
                Err(error) => JsonRpcResponse::err(id, error),
            },
        ),
        other => Some(JsonRpcResponse::err(
            id,
            RpcError::new(METHOD_NOT_FOUND, format!("method not found: {other}")),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubDispatcher;
    impl Dispatcher for StubDispatcher {
        fn dispatch(&self, tool: &str, _args: Value) -> Value {
            json!({
                "ok": false,
                "code": "E_ENV_MISSING",
                "tool": tool,
                "message": "B3 第二批实现",
            })
        }
    }

    fn req(method: &str, id: Option<Value>, params: Option<Value>) -> JsonRpcRequest {
        JsonRpcRequest {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            method: method.to_string(),
            params,
        }
    }

    #[test]
    fn initialize_returns_protocol_and_server_info() {
        let r = handle(&req("initialize", Some(json!(1)), None), &StubDispatcher).unwrap();
        let v = r.to_value();
        assert_eq!(v["result"]["protocolVersion"], json!(PROTOCOL_VERSION));
        assert_eq!(v["result"]["serverInfo"]["name"], json!("iocrs"));
        assert_eq!(v["id"], json!(1));
    }

    #[test]
    fn tools_list_returns_eight_tools() {
        let r = handle(&req("tools/list", Some(json!(2)), None), &StubDispatcher).unwrap();
        let tools = r.to_value()["result"]["tools"].as_array().unwrap().clone();
        assert_eq!(tools.len(), 8);
        let names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"inspect_ioc"));
        assert!(names.contains(&"env_probe"));
    }

    #[test]
    fn tools_call_returns_envelope_text_and_is_error() {
        let params = json!({ "name": "inspect_ioc", "arguments": { "ioc_path": "x.ioc" } });
        let r = handle(&req("tools/call", Some(json!(3)), Some(params)), &StubDispatcher).unwrap();
        let v = r.to_value();
        assert_eq!(v["result"]["isError"], json!(true));
        let text = v["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("B3 第二批实现"));
    }

    #[test]
    fn unknown_tool_is_invalid_params() {
        let params = json!({ "name": "not_a_tool" });
        let r = handle(&req("tools/call", Some(json!(4)), Some(params)), &StubDispatcher).unwrap();
        let v = r.to_value();
        assert_eq!(v["error"]["code"], json!(INVALID_PARAMS));
    }

    #[test]
    fn unknown_method_is_method_not_found() {
        let r = handle(&req("nope", Some(json!(5)), None), &StubDispatcher).unwrap();
        assert_eq!(r.to_value()["error"]["code"], json!(METHOD_NOT_FOUND));
    }

    #[test]
    fn ping_returns_empty_object() {
        let r = handle(&req("ping", Some(json!(6)), None), &StubDispatcher).unwrap();
        assert_eq!(r.to_value()["result"], json!({}));
    }

    #[test]
    fn notifications_get_no_response() {
        assert!(handle(&req("notifications/initialized", None, None), &StubDispatcher).is_none());
        assert!(handle(&req("tools/list", None, None), &StubDispatcher).is_none());
    }

    #[test]
    fn parse_rejects_bad_requests() {
        assert!(JsonRpcRequest::parse(b"{}").is_err());
        assert!(JsonRpcRequest::parse(br#"{"jsonrpc":"1.0","method":"ping"}"#).is_err());
        assert!(JsonRpcRequest::parse(br#"{"jsonrpc":"2.0"}"#).is_err());
        let ok = JsonRpcRequest::parse(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).unwrap();
        assert_eq!(ok.method, "ping");
    }

    // ---- D1（边界 §2.6）：tools/call 在 dispatch 前按 inputSchema 校验 ----

    /// 记录 dispatch 次数、返回成功信封的 dispatcher。
    #[derive(Default)]
    struct RecordingDispatcher {
        calls: std::sync::atomic::AtomicU32,
    }

    impl RecordingDispatcher {
        fn count(&self) -> u32 {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Dispatcher for RecordingDispatcher {
        fn dispatch(&self, tool: &str, _args: Value) -> Value {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ioc_core::Envelope::from_code_issues(
                ioc_core::Code::Ok,
                vec![],
                ioc_core::Tool::from_name(tool).unwrap_or(ioc_core::Tool::InspectIoc),
            )
            .to_json()
        }
    }

    fn call_inspect(arguments: Value) -> (Value, RecordingDispatcher) {
        let dispatcher = RecordingDispatcher::default();
        let resp = handle(
            &req(
                "tools/call",
                Some(json!(1)),
                Some(json!({ "name": "inspect_ioc", "arguments": arguments })),
            ),
            &dispatcher,
        )
        .unwrap();
        let v = resp.to_value();
        let text = v["result"]["content"][0]["text"].as_str().unwrap();
        let envelope: Value = serde_json::from_str(text).unwrap();
        (envelope, dispatcher)
    }

    #[test]
    fn d1_missing_required_field_rejected_before_dispatch() {
        let (envelope, dispatcher) = call_inspect(json!({}));
        assert_eq!(envelope["code"], json!("E_ARG_MISSING_ARGUMENT"));
        assert_eq!(envelope["ok"], json!(false));
        assert_eq!(envelope["details"]["missing_fields"], json!(["ioc_path"]));
        assert_eq!(dispatcher.count(), 0, "must not dispatch when required missing");
    }

    #[test]
    fn d1_bad_type_rejected_before_dispatch() {
        let (envelope, dispatcher) = call_inspect(json!({ "ioc_path": 123 }));
        assert_eq!(envelope["code"], json!("E_ARG_BAD_TYPE"));
        assert_eq!(envelope["ok"], json!(false));
        assert_eq!(
            envelope["details"]["bad_type_fields"][0]["field"],
            json!("ioc_path")
        );
        assert_eq!(
            envelope["details"]["bad_type_fields"][0]["actual"],
            json!("number")
        );
        assert_eq!(dispatcher.count(), 0, "must not dispatch on type mismatch");
    }

    #[test]
    fn d1_unknown_field_does_not_block_but_is_disclosed() {
        let (envelope, dispatcher) =
            call_inspect(json!({ "ioc_path": "x.ioc", "bogus_field": 1 }));
        // 未阻断：dispatch 发生且返回成功信封
        assert_eq!(dispatcher.count(), 1, "unknown field must still dispatch");
        assert_eq!(envelope["ok"], json!(true));
        // 但必须披露
        assert_eq!(envelope["details"]["ignored_fields"], json!(["bogus_field"]));
    }
}
