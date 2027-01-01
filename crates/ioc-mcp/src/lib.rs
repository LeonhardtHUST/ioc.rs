//! `ioc-mcp` —— 手写 stdio JSON-RPC 传输层（B3 / R3，D6 / G5）。
//!
//! 帧格式 `Content-Length: N\r\n\r\n{json}`（[`frame`]）；方法
//! `initialize` / `tools/list` / `tools/call` / `ping` / `notifications/*`（[`jsonrpc`]）；
//! 八工具注册表与 `inputSchema`（[`registry`]）。**不引 MCP SDK**；信封 16 键顺序
//! 复用 `ioc_core::Envelope`，不重复定义。
//!
//! 本批（B3 第一批）只提供**传输骨架**与占位 dispatcher：[`NotImplementedDispatcher`]
//! 对全部工具返回明确的「B3 第二批实现」错误信封（不假装成功）。B3 第二批由
//! `ioc-service::Services` 实现 [`Dispatcher`] 接入真实工具。
//!
//! 按边界 §2.2 U2：`iocrs` 无参默认进 stdio serve（正式 bin 属 B7；
//! 本 crate 提供 [`serve_stdio`] 供测试与后续 bin 复用）。

pub mod boot;
pub mod dispatch;
pub mod frame;
pub mod g5b_shim;
pub mod jsonrpc;
pub mod registry;
pub mod response;

pub use frame::{read_frame, write_frame, MAX_FRAME_BYTES};
pub use jsonrpc::{
    handle, Dispatcher, JsonRpcRequest, JsonRpcResponse, RpcError, INTERNAL_ERROR,
    INVALID_PARAMS, INVALID_REQUEST, JSONRPC_VERSION, METHOD_NOT_FOUND, PARSE_ERROR,
    PROTOCOL_VERSION,
};
pub use boot::{boot, boot_default, BootConfig, BootOutcome, BootStep};
pub use dispatch::{tools_call, validate_args, ArgValidation};
pub use registry::{schema_of, tool_names, tools_list};
pub use response::{envelope_to_result, error_envelope};
pub use g5b_shim::{projection_keys_json, run_inspect_json, SHIM_VERSION};

use serde_json::{json, Value};
use std::io::{BufRead, Write};
use thiserror::Error;

/// `ioc-mcp` 统一错误类型。
#[derive(Debug, Error)]
pub enum McpError {
    /// 对端正常关闭（serve 循环据此退出）。
    #[error("stream closed")]
    Eof,
    #[error("io error: {0}")]
    Io(String),
    #[error("frame error: {0}")]
    Frame(String),
    #[error("json error: {0}")]
    Json(String),
    #[error("protocol error: {0}")]
    Protocol(String),
}

/// B3 第一批的占位 dispatcher：**不实现任何工具**，返回明确的未实现错误信封。
///
/// 语义选择：`code = E_ENV_MISSING`（`about = call` ⇒ `judgement = not_applicable`），
/// `message` 明确写「B3 第二批实现」。**不假装成功**（`ok=false`、`exit_code=1`）。
pub struct NotImplementedDispatcher;

impl Dispatcher for NotImplementedDispatcher {
    fn dispatch(&self, tool: &str, _args: Value) -> Value {
        let envelope = ioc_core::Envelope::from_code_issues(
            ioc_core::Code::EEnvMissing,
            vec![ioc_core::Issue::new(
                ioc_core::Code::EEnvMissing,
                ioc_core::Severity::Error,
                Some(tool.to_string()),
                format!("{tool}: B3 第二批实现，本批仅提供传输骨架与 inputSchema"),
            )],
            ioc_core::Tool::from_name(tool).unwrap_or(ioc_core::Tool::InspectIoc),
        )
        .with_message(format!(
            "{tool}: B3 第二批实现，本批仅提供传输骨架与 inputSchema（不假装成功）"
        ));
        envelope.to_json()
    }
}

/// 在给定 reader/writer 上跑 stdio serve 循环（可注入，便于单测）。
pub fn serve(
    dispatcher: &dyn Dispatcher,
    reader: &mut impl BufRead,
    writer: &mut impl Write,
) -> Result<(), McpError> {
    loop {
        let body = match frame::read_frame(reader) {
            Ok(body) => body,
            Err(McpError::Eof) => return Ok(()),
            Err(e) => return Err(e),
        };
        let response = match JsonRpcRequest::parse(&body) {
            Ok(req) => jsonrpc::handle(&req, dispatcher),
            Err(_) => Some(JsonRpcResponse::err(
                None,
                RpcError::new(PARSE_ERROR, "parse error"),
            )),
        };
        if let Some(resp) = response {
            let bytes = serde_json::to_vec(&resp.to_value())
                .map_err(|e| McpError::Json(e.to_string()))?;
            frame::write_frame(writer, &bytes)?;
        }
    }
}

/// 在真实 stdin/stdout 上跑 serve（U2：无参默认进 stdio serve）。
pub fn serve_stdio(dispatcher: &dyn Dispatcher) -> Result<(), McpError> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = std::io::BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    serve(dispatcher, &mut reader, &mut writer)
}

/// 构造一个最小的「未实现」信封（供 B3 第二批之前的占位 handler 复用）。
pub fn not_implemented_envelope(tool: &str) -> Value {
    NotImplementedDispatcher.dispatch(tool, json!({}))
}

/// 把 `ioc_service::Services` 适配成 MCP 的 [`Dispatcher`]（B3 第二批 A）。
///
/// `tools/call` 已经在 [`jsonrpc`] 里做过 inputSchema 校验（D1），故到这里时
/// 必填/类型已合规，只需按工具名分发；未知工具不可达（registry 已拦）。
pub struct ServiceDispatcher<'a>(pub &'a ioc_service::Services);

impl Dispatcher for ServiceDispatcher<'_> {
    fn dispatch(&self, tool: &str, args: Value) -> Value {
        match ioc_core::Tool::from_name(tool) {
            Some(t) => self.0.dispatch(t, args).to_json(),
            None => json!({
                "ok": false,
                "code": "E_ARG_BAD_VALUE",
                "tool": tool,
                "message": format!("未知工具：{tool}"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// 把请求帧写进 buffer，跑 serve，返回解析出的响应 JSON 列表。
    fn run_session(requests: &[Value]) -> Vec<Value> {
        let mut input: Vec<u8> = Vec::new();
        for req in requests {
            let bytes = serde_json::to_vec(req).unwrap();
            write_frame(&mut input, &bytes).unwrap();
        }
        let mut reader = Cursor::new(input);
        let mut output: Vec<u8> = Vec::new();
        serve(&NotImplementedDispatcher, &mut reader, &mut output).unwrap();

        // 逐个解出响应帧
        let mut cursor = Cursor::new(output);
        let mut out = Vec::new();
        while let Ok(body) = read_frame(&mut cursor) {
            out.push(serde_json::from_slice::<Value>(&body).unwrap());
        }
        out
    }

    #[test]
    fn handshake_initialize_tools_list_tools_call() {
        let responses = run_session(&[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"inspect_ioc","arguments":{"ioc_path":"x.ioc"}}}),
        ]);
        assert_eq!(responses.len(), 3);

        // 1) initialize
        assert_eq!(responses[0]["result"]["protocolVersion"], json!(PROTOCOL_VERSION));
        assert_eq!(responses[0]["result"]["serverInfo"]["name"], json!("iocrs"));

        // 2) tools/list 返回 8 个工具名
        let tools = responses[1]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 8);

        // 3) tools/call inspect_ioc 返回「B3 第二批实现」的明确错误（不是成功、不 panic）
        let result = &responses[2]["result"];
        assert_eq!(result["isError"], json!(true));
        let text = result["content"][0]["text"].as_str().unwrap();
        let envelope: Value = serde_json::from_str(text).unwrap();
        assert_eq!(envelope["ok"], json!(false));
        assert!(envelope["message"]
            .as_str()
            .unwrap()
            .contains("B3 第二批实现"));
        assert_eq!(envelope["tool"], json!("inspect_ioc"));
        // 16 键齐全
        assert_eq!(envelope.as_object().unwrap().len(), 16);
    }

    #[test]
    fn notifications_produce_no_response() {
        let responses = run_session(&[
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":9,"method":"ping"}),
        ]);
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0]["id"], json!(9));
    }

    #[test]
    fn malformed_json_yields_parse_error() {
        let mut input: Vec<u8> = Vec::new();
        write_frame(&mut input, b"{not json").unwrap();
        let mut reader = Cursor::new(input);
        let mut output: Vec<u8> = Vec::new();
        serve(&NotImplementedDispatcher, &mut reader, &mut output).unwrap();
        let mut cursor = Cursor::new(output);
        let body = read_frame(&mut cursor).unwrap();
        let resp: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(resp["error"]["code"], json!(PARSE_ERROR));
        assert_eq!(resp["id"], json!(null));
    }

    /// 按 `inputSchema.required` 构造最小合法参数（避免被 D1 的必填校验提前拦下）。
    fn minimal_args(name: &str) -> Value {
        let schema = registry::schema_of(name).unwrap();
        let mut map = serde_json::Map::new();
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for field in required {
                let Some(field) = field.as_str() else { continue };
                let ty = schema
                    .get("properties")
                    .and_then(|p| p.get(field))
                    .and_then(|p| p.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("string");
                let value = match ty {
                    "boolean" => json!(false),
                    "object" => json!({}),
                    "array" => json!([]),
                    "number" | "integer" => json!(0),
                    _ => json!("x"),
                };
                map.insert(field.to_string(), value);
            }
        }
        Value::Object(map)
    }

    #[test]
    fn all_eight_tools_never_pretend_success() {
        for name in tool_names() {
            let args = minimal_args(name);
            let responses = run_session(&[json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":name,"arguments":args}
            })]);
            let text = responses[0]["result"]["content"][0]["text"]
                .as_str()
                .unwrap();
            let envelope: Value = serde_json::from_str(text).unwrap();
            assert_eq!(
                envelope["ok"],
                json!(false),
                "{name} must not pretend success"
            );
        }
    }

    #[test]
    fn eight_tools_with_minimal_args_reach_dispatch() {
        for name in tool_names() {
            let args = minimal_args(name);
            let responses = run_session(&[json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":name,"arguments":args}
            })]);
            let text = responses[0]["result"]["content"][0]["text"]
                .as_str()
                .unwrap();
            let envelope: Value = serde_json::from_str(text).unwrap();
            assert_eq!(envelope["code"], json!("E_ENV_MISSING"), "{name}");
            assert!(envelope["message"].as_str().unwrap().contains("B3 第二批实现"));
        }
    }

    // ---- B3 第二批 A：经 MCP 端到端调 inspect_ioc / validate_ioc ----

    fn call_with_services(svc: &ioc_service::Services, name: &str, arguments: Value) -> Value {
        let dispatcher = ServiceDispatcher(svc);
        let mut input: Vec<u8> = Vec::new();
        let req = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        });
        write_frame(&mut input, &serde_json::to_vec(&req).unwrap()).unwrap();
        let mut reader = std::io::Cursor::new(input);
        let mut output: Vec<u8> = Vec::new();
        serve(&dispatcher, &mut reader, &mut output).unwrap();
        let mut cursor = std::io::Cursor::new(output);
        let body = read_frame(&mut cursor).unwrap();
        let resp: Value = serde_json::from_slice(&body).unwrap();
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn inspect_ioc_end_to_end_is_ok_with_zero_launches() {
        use std::fs;
        let root = std::env::temp_dir().join("iocrs_mcp_e2e_inspect");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let ioc = root.join("a.ioc");
        fs::write(&ioc, b"#head\r\nMcu.Name=STM32G474VETx\r\nMcu.IPNb=0\r\nMcu.PinsNb=0\r\n")
            .unwrap();
        let svc = ioc_service::Services::offline(vec![root.clone()]);
        let envelope = call_with_services(
            &svc,
            "inspect_ioc",
            json!({ "ioc_path": ioc.to_string_lossy() }),
        );
        assert_eq!(envelope["ok"], json!(true));
        assert_eq!(envelope["code"], json!("OK"));
        assert_eq!(envelope["launches"], json!(0));
        assert_eq!(envelope.as_object().unwrap().len(), 16);
        assert_eq!(envelope["data"]["mcu"]["name"], json!("STM32G474VETx"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_ioc_default_static_runs_and_standard_needs_a_runner() {
        use std::fs;
        let root = std::env::temp_dir().join("iocrs_mcp_e2e_validate");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let ioc = root.join("a.ioc");
        fs::write(
            &ioc,
            b"#head\r\nMcu.Name=STM32G474VETx\r\nMcu.IPNb=1\r\nMcu.IP0=ADC1\r\nADC1.ExternalTrigConv=ADC_EXTERNALTRIG_T1_TRGO\r\n",
        )
        .unwrap();
        let svc = ioc_service::Services::offline(vec![root.clone()]);

        // 默认 static：抓到悬空触发，launches=0
        let envelope = call_with_services(
            &svc,
            "validate_ioc",
            json!({ "ioc_path": ioc.to_string_lossy() }),
        );
        assert_eq!(envelope["ok"], json!(false));
        assert_eq!(envelope["code"], json!("E_SEM_CROSS_REF_DANGLING"));
        assert_eq!(envelope["launches"], json!(0));
        assert_eq!(envelope["details"]["tier"], json!("static"));

        // standard：真实入口需要 runner/环境；没有 runner 时明确 E_ENV_MISSING，不假装成功
        let envelope = call_with_services(
            &svc,
            "validate_ioc",
            json!({ "ioc_path": ioc.to_string_lossy(), "tier": "standard" }),
        );
        assert_eq!(envelope["code"], json!("E_ENV_MISSING"));
        assert_eq!(envelope["launches"], json!(0));
        assert_eq!(envelope["ok"], json!(false));
        let _ = fs::remove_dir_all(&root);
    }
}
