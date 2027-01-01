//! G5b 最小 `inspect` 直通适配入口（ARCH §10.10.7 的"可调用入口"，**不是**生产 shim）。
//!

use ioc_core::Tool;
use ioc_service::g5b;
use ioc_service::{inspect_ioc, inspect_ioc_with_modes_probe, InspectArgs, Services};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

/// 直通面版本（出现在 `xtask g5b-inspect -v` / 证据报告，不写进 16 键信封）。
pub const SHIM_VERSION: &str = "g5b-inspect-shim/1";

/// Modes 桥的开关环境变量。只有验收入口 `xtask g5b-inspect` 会读它；
/// 生产装配（`ioc-cli::build_services`）与 stdio serve 都不设置。
pub const MODES_BRIDGE_ENV: &str = "IOCMCP_G5B_MODES_BRIDGE";

/// 桥协议版本，查询帧与结果帧都会回显，便于 harness 断言两边协议一致。
pub const MODES_BRIDGE_PROTOCOL: &str = "modes-bridge/1";

/// 桥是否启用（只认 `IOCMCP_G5B_MODES_BRIDGE=stdio`）。
pub fn modes_bridge_enabled() -> bool {
    matches!(std::env::var(MODES_BRIDGE_ENV).as_deref(), Ok("stdio"))
}

/// `xtask` 的无 serde_json 依赖入参形态：由本 crate 统一折成 `run_inspect_json` 的
/// `Value`（`xtask` 只依赖 `ioc-mcp`，不新增 `serde_json` 依赖）。
#[derive(Debug, Clone, Default)]
pub struct InspectCliArgs {
    pub ioc_path: String,
    pub key_lists: bool,
    pub sections: Option<Vec<String>>,
    pub deep: bool,
    pub db_root: Option<String>,
}

impl InspectCliArgs {
    /// 折成 shim 的 arguments JSON（唯一转换点，避免两处参数名漂移）。
    pub fn to_arguments(&self) -> Value {
        let mut arguments = json!({
            "ioc_path": self.ioc_path,
            "key_lists": self.key_lists,
            "deep": self.deep,
        });
        let object = arguments.as_object_mut().expect("object literal");
        if let Some(sections) = &self.sections {
            object.insert("sections".to_string(), json!(sections));
        }
        if let Some(root) = &self.db_root {
            object.insert("db_root".to_string(), json!(root));
        }
        arguments
    }
}

///
/// `IOCMCP_G5B_MODES_BRIDGE=stdio` 时改走 [`run_inspect_bridge`]：查询帧直接写
/// stdout，最终结果帧作为返回值由调用方打印。
pub fn run_inspect_stdout(args: &InspectCliArgs) -> Result<String, String> {
    if modes_bridge_enabled() {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut reader = stdin.lock();
        let mut writer = stdout.lock();
        return run_inspect_bridge(args, &mut reader, &mut writer);
    }
    let value = run_inspect_json(&args.to_arguments())?;
    serde_json::to_string(&value).map_err(|error| format!("序列化信封失败：{error}"))
}

/// `xtask g5b-keys` 的 stdout 面：常量发布 JSON。
pub fn projection_keys_stdout() -> Result<String, String> {
    serde_json::to_string(&projection_keys_json())
        .map_err(|error| format!("序列化常量失败：{error}"))
}

/// `#28` 的常量发布面：实现持有的 G5b 判据表（**被验物**，不是期望值来源）。
///
pub fn projection_keys_json() -> Value {
    json!({
        "impl": "rust",
        "version": SHIM_VERSION,
        "clock_inputs": g5b::CLOCK_INPUT_KEYS,
        "non_writable_reasons": g5b::NON_WRITABLE_REASONS,
        "reasons_must_have_evidence": g5b::REASONS_MUST_HAVE_EVIDENCE
            .iter()
            .map(|reason| reason.as_str())
            .collect::<Vec<_>>(),
        "hard_reject_exact": g5b::HARD_REJECT_EXACT,
        "hard_reject_suffixes": g5b::HARD_REJECT_SUFFIXES,
        "rejected_exact": g5b::REJECTED_EXACT,
        "rejected_suffixes": g5b::REJECTED_SUFFIXES,
        "verified_flag_keys": g5b::VERIFIED_FLAG_KEYS,
        "bookkeeping_params": g5b::BOOKKEEPING_PARAMS,
        "notable_limit": g5b::NOTABLE_LIMIT,
    })
}

fn bad_type(message: impl Into<String>) -> String {
    format!("E_ARG_BAD_TYPE: {}", message.into())
}

fn opt_string(obj: &serde_json::Map<String, Value>, field: &str) -> Result<Option<String>, String> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(other) => Err(bad_type(format!(
            "{field} 必须是字符串，实际 {}",
            value_type_name(other)
        ))),
    }
}

fn opt_bool(obj: &serde_json::Map<String, Value>, field: &str) -> Result<Option<bool>, String> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(other) => Err(bad_type(format!(
            "{field} 必须是布尔，实际 {}",
            value_type_name(other)
        ))),
    }
}

fn opt_string_list(
    obj: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<Option<Vec<String>>, String> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item.as_str() {
                    Some(text) => out.push(text.to_string()),
                    None => {
                        return Err(bad_type(format!(
                            "{field} 的成员必须是字符串，实际 {}",
                            value_type_name(item)
                        )));
                    }
                }
            }
            Ok(Some(out))
        }
        Some(other) => Err(bad_type(format!(
            "{field} 必须是数组，实际 {}",
            value_type_name(other)
        ))),
    }
}

fn value_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// 一次 inspect 调用的已解析参数（`run_inspect_json` 与 Modes 桥共用）。
struct ParsedInspect {
    ioc_path: String,
    key_lists: bool,
    deep: bool,
    sections: Option<Vec<String>>,
    db_root: Option<String>,
}

impl ParsedInspect {
    fn from_cli(args: &InspectCliArgs) -> ParsedInspect {
        ParsedInspect {
            ioc_path: args.ioc_path.clone(),
            key_lists: args.key_lists,
            deep: args.deep,
            sections: args.sections.clone(),
            db_root: args.db_root.clone(),
        }
    }

    fn from_arguments(arguments: &Value) -> Result<ParsedInspect, String> {
        let obj = arguments
            .as_object()
            .ok_or_else(|| bad_type("arguments 必须是对象"))?;
        let ioc_path = obj
            .get("ioc_path")
            .and_then(Value::as_str)
            .ok_or_else(|| "E_ARG_MISSING_ARGUMENT: 缺少必填字段 ioc_path".to_string())?
            .to_string();
        let key_lists = opt_bool(obj, "key_lists")?.unwrap_or(false);
        let deep = opt_bool(obj, "deep")?.unwrap_or(false);
        let sections = match opt_string_list(obj, "sections")? {
            Some(sections) => Some(sections),
            None => opt_string_list(obj, "projections")?,
        };
        let db_root = opt_string(obj, "db_root")?;
        Ok(ParsedInspect {
            ioc_path,
            key_lists,
            deep,
            sections,
            db_root,
        })
    }
}

/// 允许根与只读 DB 装配（唯一装配点；桥与直通面共用）。
fn prepare_services(parsed: &ParsedInspect) -> Result<(Services, InspectArgs), String> {
    let ioc = Path::new(&parsed.ioc_path);
    let parent = ioc
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let mut allowed_roots = vec![parent];
    if let Some(root) = &parsed.db_root {
        allowed_roots.push(PathBuf::from(root));
    }
    let mut services = Services::offline(allowed_roots);
    if let Some(root) = &parsed.db_root {
        let db = ioc_service::load_db(Path::new(root))
            .map_err(|error| format!("E_ENV_BACKEND_UNAVAILABLE: DB 装载失败（{root}）：{error}"))?;
        services = Services {
            db,
            ..services
        };
    }
    let inspect_args = InspectArgs {
        ioc_path: parsed.ioc_path.clone(),
        deep: parsed.deep,
        projections: parsed.sections.clone(),
    };
    Ok((services, inspect_args))
}

/// `key_lists=false`：只裁字段，不重算（明细仍由 service 恒算并驱动结论）。
///
fn finalize_payload(mut value: Value, key_lists: bool) -> Value {
    if !key_lists {
        ioc_service::inspect::trim_key_lists(&mut value);
    }
    value
}

/// 走统一 service 执行一次 inspect，返回 16 键信封 JSON（生产默认探针）。
fn run_envelope_value(services: &Services, inspect_args: &InspectArgs) -> Value {
    match inspect_ioc(services, inspect_args) {
        Ok(envelope) => envelope.to_json(),
        Err(error) => error.to_envelope(Tool::InspectIoc).to_json(),
    }
}

/// 直通执行一次 `inspect_ioc`，返回 **16 键信封 JSON**（stdout 对拍面）。
///
pub fn run_inspect_json(arguments: &Value) -> Result<Value, String> {
    let parsed = ParsedInspect::from_arguments(arguments)?;
    let (services, inspect_args) = prepare_services(&parsed)?;
    let value = run_envelope_value(&services, &inspect_args);
    Ok(finalize_payload(value, parsed.key_lists))
}

/// Modes 桥核心：查询帧写 `writer`，答案从 `reader` 逐行读，返回最终结果帧字符串。
///
/// 语义见模块文档。要点：
/// - 需要已装载 DB（`--db-root`），否则返回 `Err`，不拿空索引冒充 0 条缺失；
/// - 每条查询必须收到一条 `modes-answer`；EOF、seq 不匹配、缺 `available`、
///   答案里带 `error` 都会让整次调用失败，**不落回 DB 解析**；
/// - 结果帧带 `resolver.calls`，记录每个 `(name, version)` 的真实答案，
///   供 harness 核对“答案确实驱动了 issue 集合”。
pub fn run_inspect_bridge<R: BufRead, W: Write>(
    args: &InspectCliArgs,
    reader: &mut R,
    writer: &mut W,
) -> Result<String, String> {
    let parsed = ParsedInspect::from_cli(args);
    if parsed.deep {
        return Err(
            "E_ARG_BAD_VALUE: modes bridge 不支持 deep=true（deep 需要 CubeMxRunner）".to_string(),
        );
    }
    let (services, inspect_args) = prepare_services(&parsed)?;
    if services.db.mcu_count() == 0 {
        return Err(
            "E_ENV_BACKEND_UNAVAILABLE: modes bridge 需要 --db-root 且索引非空；\
             空 DB 时 #27 的判定是 NOT RUN，不得伪造"
                .to_string(),
        );
    }

    let mut queries: Vec<Value> = Vec::new();
    let mut sequence: u64 = 0;
    let mut failure: Option<String> = None;

    let envelope = {
        let mut probe = |name: &str, version: &str| -> bool {
            if failure.is_some() {
                return false;
            }
            sequence += 1;
            let seq = sequence;
            let frame = json!({
                "bridge": "modes-query",
                "protocol": MODES_BRIDGE_PROTOCOL,
                "seq": seq,
                "name": name,
                "version": version,
            });
            if let Err(error) = writeln!(writer, "{frame}").and_then(|()| writer.flush()) {
                failure = Some(format!(
                    "E_ENV_BACKEND_UNAVAILABLE: 写查询帧失败（seq={seq}）：{error}"
                ));
                return false;
            }
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    failure = Some(format!(
                        "E_ARG_BAD_VALUE: 第 {seq} 条查询没有答案（stdin EOF）；\
                         不落回 DB 解析，避免把桩返回 None 的差分伪装成对照"
                    ));
                    false
                }
                Ok(_) => {
                    let trimmed = line.trim();
                    let answer: Value = match serde_json::from_str(trimmed) {
                        Ok(value) => value,
                        Err(error) => {
                            failure = Some(format!(
                                "E_ARG_BAD_TYPE: 第 {seq} 条答案不是 JSON（{error}）：{trimmed}"
                            ));
                            return false;
                        }
                    };
                    if answer.get("seq").and_then(Value::as_u64) != Some(seq) {
                        failure = Some(format!(
                            "E_ARG_BAD_VALUE: 答案 seq 与查询不匹配（期望 {seq}）：{trimmed}"
                        ));
                        return false;
                    }
                    if let Some(message) = answer.get("error").and_then(Value::as_str) {
                        failure = Some(format!(
                            "E_ENV_BACKEND_UNAVAILABLE: resolver 回答错误（seq={seq}）：{message}"
                        ));
                        return false;
                    }
                    match answer.get("available").and_then(Value::as_bool) {
                        Some(available) => {
                            queries.push(json!({
                                "seq": seq,
                                "name": name,
                                "version": version,
                                "available": available,
                            }));
                            available
                        }
                        None => {
                            failure = Some(format!(
                                "E_ARG_BAD_TYPE: 第 {seq} 条答案缺 available 布尔：{trimmed}"
                            ));
                            false
                        }
                    }
                }
                Err(error) => {
                    failure = Some(format!(
                        "E_ENV_BACKEND_UNAVAILABLE: 读答案失败（seq={seq}）：{error}"
                    ));
                    false
                }
            }
        };
        inspect_ioc_with_modes_probe(&services, &inspect_args, &mut probe)
    };
    if let Some(message) = failure {
        return Err(message);
    }

    let value = match envelope {
        Ok(envelope) => envelope.to_json(),
        Err(error) => error.to_envelope(Tool::InspectIoc).to_json(),
    };
    let value = finalize_payload(value, parsed.key_lists);
    let result = json!({
        "bridge": "result",
        "protocol": MODES_BRIDGE_PROTOCOL,
        "payload": value,
        "resolver": {
            "calls": queries,
            "count": queries.len(),
        },
    });
    serde_json::to_string(&result).map_err(|error| format!("序列化桥结果失败：{error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// 每次唯一的临时目录（并发测试不共用固定路径）。
    fn unique_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "iocrs_g5b_bridge_{tag}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    /// 迷你 DB：MCU 定义两个在用 IP，Modes 文件齐全。
    fn write_db(root: &Path) -> PathBuf {
        let db = root.join("db");
        std::fs::create_dir_all(db.join("mcu/IP")).unwrap();
        std::fs::write(
            db.join("mcu/STM32G474VETx.xml"),
            br#"<Mcu>
  <IP Name="ADC" Version="v1" InstanceName="ADC1"/>
  <IP Name="RCC" Version="v1" InstanceName="RCC"/>
</Mcu>"#,
        )
        .unwrap();
        std::fs::write(db.join("mcu/IP/ADC-v1_Modes.xml"), b"<Modes/>").unwrap();
        std::fs::write(db.join("mcu/IP/RCC-v1_Modes.xml"), b"<Modes/>").unwrap();
        db
    }

    fn write_ioc(root: &Path) -> PathBuf {
        let path = root.join("sample.ioc");
        std::fs::write(
            &path,
            "#head\r\nMcu.Name=STM32G474VETx\r\nMcu.IPNb=2\r\nMcu.IP0=ADC1\r\nMcu.IP1=RCC\r\n\
             ADC1.Rank=1\r\nRCC.HSE_VALUE=8000000\r\nMcu.PinsNb=0\r\n",
        )
        .unwrap();
        path
    }

    fn bridge_args(root: &Path) -> InspectCliArgs {
        let db = write_db(root);
        InspectCliArgs {
            ioc_path: write_ioc(root).to_string_lossy().to_string(),
            key_lists: false,
            sections: Some(vec!["issues".to_string()]),
            deep: false,
            db_root: Some(db.to_string_lossy().to_string()),
        }
    }

    fn frames(text: &str) -> Vec<Value> {
        text.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("bridge frame"))
            .collect()
    }

    #[test]
    fn bridge_queries_each_used_instance_and_consumes_answers() {
        let root = unique_dir("consume");
        let args = bridge_args(&root);
        // 两个在用实例：ADC1 → (ADC, v1)，RCC → (RCC, v1)；两条答案都不可用。
        let mut input = Cursor::new(
            "{\"bridge\":\"modes-answer\",\"seq\":1,\"available\":false}\n\
             {\"bridge\":\"modes-answer\",\"seq\":2,\"available\":false}\n"
                .to_string(),
        );
        let mut output: Vec<u8> = Vec::new();
        let result = run_inspect_bridge(&args, &mut input, &mut output).expect("bridge run");

        let transcript = String::from_utf8(output).unwrap();
        let frames = frames(&transcript);
        // 查询帧由本函数直接写 stdout；结果帧是返回值，由调用方（xtask）打印。
        assert_eq!(frames.len(), 2, "{transcript}");
        assert_eq!(frames[0]["bridge"], json!("modes-query"));
        assert_eq!(frames[0]["name"], json!("ADC"));
        assert_eq!(frames[0]["version"], json!("v1"));
        assert_eq!(frames[0]["seq"], json!(1));
        assert_eq!(frames[1]["name"], json!("RCC"));

        let result: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(result["bridge"], json!("result"));
        assert_eq!(result["protocol"], json!(MODES_BRIDGE_PROTOCOL));
        assert_eq!(result["resolver"]["count"], json!(2));
        let payload = &result["payload"];
        let targets: Vec<&str> = payload["issues"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|issue| issue["detail_code"] == json!("modes_xml_missing"))
            .map(|issue| issue["target"].as_str().unwrap())
            .collect();
        assert_eq!(targets, vec!["ADC1", "RCC"]);
        assert_eq!(payload["ok"], json!(true), "warn 不阻断");
        assert_eq!(payload["judgement"], json!("pass_with_warnings"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bridge_reports_only_the_instances_whose_answer_is_unavailable() {
        let root = unique_dir("selective");
        let args = bridge_args(&root);
        let mut input = Cursor::new(
            "{\"bridge\":\"modes-answer\",\"seq\":1,\"available\":false}\n\
             {\"bridge\":\"modes-answer\",\"seq\":2,\"available\":true}\n"
                .to_string(),
        );
        let mut output: Vec<u8> = Vec::new();
        let result = run_inspect_bridge(&args, &mut input, &mut output).expect("bridge run");
        let result: Value = serde_json::from_str(&result).unwrap();
        let targets: Vec<&str> = result["payload"]["issues"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|issue| issue["detail_code"] == json!("modes_xml_missing"))
            .map(|issue| issue["target"].as_str().unwrap())
            .collect();
        assert_eq!(targets, vec!["ADC1"], "{result}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bridge_fails_on_missing_answer_instead_of_falling_back_to_db() {
        let root = unique_dir("eof");
        let args = bridge_args(&root);
        // 第一条查询就没有答案：必须显式失败，不能拿 DB 的“可用”顶替。
        let mut input = Cursor::new(String::new());
        let mut output: Vec<u8> = Vec::new();
        let error = run_inspect_bridge(&args, &mut input, &mut output).unwrap_err();
        assert!(error.contains("EOF"), "{error}");
        assert!(error.contains("不落回 DB"), "{error}");
        let transcript = String::from_utf8(output).unwrap();
        assert!(transcript.contains("modes-query"), "{transcript}");
        assert!(frames(&transcript).iter().all(|f| f["bridge"] == json!("modes-query")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bridge_requires_loaded_db() {
        let root = unique_dir("nodb");
        let mut args = bridge_args(&root);
        args.db_root = None;
        let mut input = Cursor::new(String::new());
        let mut output: Vec<u8> = Vec::new();
        let error = run_inspect_bridge(&args, &mut input, &mut output).unwrap_err();
        assert!(error.contains("E_ENV_BACKEND_UNAVAILABLE"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn projection_keys_publishes_eleven_clock_inputs() {
        let keys = projection_keys_json();
        assert_eq!(
            keys["clock_inputs"].as_array().unwrap().len(),
            11,
            "{keys}"
        );
        assert_eq!(keys["non_writable_reasons"].as_array().unwrap().len(), 3);
        assert_eq!(keys["rejected_exact"].as_array().unwrap().len(), 10);
        assert_eq!(keys["rejected_suffixes"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn key_lists_switch_trims_only_details_in_the_shim() {
        let root = unique_dir("key-lists");
        let ioc = write_ioc(&root);
        let mut body = std::fs::read(&ioc).unwrap();
        body.extend_from_slice(b"RCC.SYSCLKFreq_VALUE=170000000\r\n");
        std::fs::write(&ioc, body).unwrap();
        let compact = run_inspect_json(&json!({"ioc_path": ioc})).unwrap();
        let detailed = run_inspect_json(&json!({"ioc_path": ioc, "key_lists": true})).unwrap();
        assert_eq!(compact["data"]["clocks"]["derived"], json!({}));
        assert_eq!(compact["data"]["clocks"]["derived_count"], json!(1));
        assert_eq!(
            detailed["data"]["clocks"]["derived"]["RCC.SYSCLKFreq_VALUE"],
            json!(170000000)
        );
        assert!(compact["data"]["peripherals"][0].get("keys").is_none());
        assert!(detailed["data"]["peripherals"][0].get("keys").is_some());
        for field in ["ok", "code", "judgement", "issues"] {
            assert_eq!(compact[field], detailed[field], "{field}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_ioc_path_is_argument_error() {
        let error = run_inspect_json(&json!({})).unwrap_err();
        assert!(error.contains("E_ARG_MISSING_ARGUMENT"), "{error}");
    }

    #[test]
    fn bad_key_lists_type_is_argument_error() {
        let error = run_inspect_json(&json!({ "ioc_path": "x.ioc", "key_lists": "yes" }))
            .unwrap_err();
        assert!(error.contains("E_ARG_BAD_TYPE"), "{error}");
    }
}
