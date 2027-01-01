//! `ioc cli inspect`：D8 兼容 shim 的**真实** inspect 直通（ARCH §10.10.7 的
//! 最小可调用入口；不是完整 B7 shim）。
//!
//! 与验收专用的 `ioc-mcp::g5b_shim` 的**关键差别**：本入口**不扩大允许根**。
//! `g5b_shim` 为了让外部 harness 免配置，会把 `ioc_path` 的父目录与 `db_root`
//! 参数都塞进 `allowed_roots`；生产 CLI 不允许这样，`ioc_path` 任意漂移就会
//! 绕过 S1。这里只接受与 stdio serve **完全相同**的允许根
//! （`IOCRS_ALLOWED_ROOTS`，缺省为当前目录），路径准入仍由 service 的
//! `guard_with_reason` 判定。
//!
//! stdout 只输出一份紧凑 JSON 信封（十六键），诊断一律 stderr；退出码取
//! `Envelope::exit_code()`（`ok=true ⇒ 0`，否则 `1`），参数错误为 `2`。

use ioc_core::Tool;
use ioc_service::Services;
use serde_json::{Value, json};

/// `ioc cli inspect` 的用法（`--help` / 参数错误时写 stderr）。
pub const INSPECT_USAGE: &str = "\
Usage:
  ioc cli inspect <ioc_path> [options]

Options:
  --sections <a,b,...>  只有这些小节（默认全段；合法值 mcu/project/peripherals/
                        pins/clocks/dma/nvic/issues）
  --with-issues         把 issues 小节也带上
  --key-lists           返回逐键明细（默认只给计数）
  --deep                透传 deep=true（需要显式配置本地 runner 并通过环境和锁检查）
  -h, --help            显示本帮助

允许根与 stdio serve 相同：IOCRS_ALLOWED_ROOTS（缺省当前目录）。
DB 根：IOCRS_DB_ROOT（缺省不装载 DB），不会因为 ioc_path 所在目录而扩大。
";

/// 一次 inspect 请求（CLI 面，不含服务层细节）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectRequest {
    pub ioc_path: String,
    pub sections: Option<Vec<String>>,
    pub with_issues: bool,
    pub key_lists: bool,
    pub deep: bool,
}

/// 解析 `ioc cli inspect` 之后的参数（不含 `inspect` 本身）。
///
/// 未知参数一律 `Err`：`--focus` 之类没有 service 支撑的开关不允许被静默吞掉。
pub fn parse_inspect(argv: &[String]) -> Result<InspectRequest, String> {
    let mut ioc_path: Option<String> = None;
    let mut sections: Option<Vec<String>> = None;
    let mut with_issues = false;
    let mut key_lists = false;
    let mut deep = false;
    let mut index = 0usize;
    while index < argv.len() {
        let arg = argv[index].as_str();
        match arg {
            "--key-lists" => key_lists = true,
            "--with-issues" => with_issues = true,
            "--deep" => deep = true,
            "--sections" => {
                index += 1;
                let value = argv
                    .get(index)
                    .ok_or_else(|| "--sections 需要一个逗号分隔的值".to_string())?;
                sections = Some(split_sections(value));
            }
            _ if arg.starts_with("--sections=") => {
                sections = Some(split_sections(&arg["--sections=".len()..]));
            }
            "--focus" => {
                return Err("--focus 未实现：service 无 focus 投影能力，不静默忽略".to_string());
            }
            _ if arg.starts_with("--focus=") => {
                return Err("--focus 未实现：service 无 focus 投影能力，不静默忽略".to_string());
            }
            "-h" | "--help" => {
                return Err("__HELP__".to_string());
            }
            _ if arg.starts_with('-') => {
                return Err(format!("未知参数 {arg}（见 ioc cli inspect --help）"));
            }
            _ => {
                if ioc_path.is_some() {
                    return Err(format!("只接受一个 ioc_path 位置参数，多余：{arg}"));
                }
                ioc_path = Some(arg.to_string());
            }
        }
        index += 1;
    }
    let ioc_path = ioc_path.ok_or_else(|| "缺少必填的 <ioc_path>".to_string())?;
    Ok(InspectRequest {
        ioc_path,
        sections,
        with_issues,
        key_lists,
        deep,
    })
}

fn split_sections(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

/// 执行一次 inspect，返回 `(stdout JSON, 退出码)`。
///
/// 参数已由 [`parse_inspect`] 保证合法；service 层失败（含路径越界）折成 16 键
/// **错误信封**输出，而不是 panic / 走 stderr。
pub fn run_inspect(services: &Services, request: &InspectRequest) -> Result<(String, i32), String> {
    let mut projections = request.sections.clone();
    if request.with_issues {
        let list = projections
            .get_or_insert_with(|| ioc_service::DEFAULT_SECTIONS.iter().map(|s| s.to_string()).collect());
        if !list.iter().any(|section| section == "issues") {
            list.push("issues".to_string());
        }
    }
    let args = ioc_service::InspectArgs {
        ioc_path: request.ioc_path.clone(),
        deep: request.deep,
        projections,
    };
    let envelope = match ioc_service::inspect_ioc(services, &args) {
        Ok(envelope) => envelope,
        Err(error) => error.to_envelope(Tool::InspectIoc),
    };
    let exit_code = envelope.exit_code();
    let mut value = envelope.to_json();
    if !request.key_lists {
        // `include_key_lists=false` 只裁字段；投影与结论仍由 service 恒算 ——
        // 裁剪实现只有一份（`ioc_service::inspect::trim_key_lists`，含 `clocks.derived`
        // 的清空口径），适配层不再自己重写一遍。
        ioc_service::inspect::trim_key_lists(&mut value);
    }
    let json = serde_json::to_string(&value).map_err(|error| format!("序列化信封失败：{error}"))?;
    Ok((json, exit_code))
}

/// `ioc cli plan_changes` 的用法。
pub const PLAN_CHANGES_USAGE: &str = "\
Usage:
  ioc cli plan_changes <ioc_path> (--changes <json> | --changes-file <path>) [options]

Options:
  --changes <json>        changes 数组（内联 JSON，1..=200 个对象）
  --changes-file <path>   从文件读 changes JSON 数组（与 --changes 二选一）
  --options <json>        plan 选项（C4：当前没有任何合法字段，只接受 `{}`）
  -h, --help              显示本帮助

stdout 只有一份 16 键信封；退出码取 Envelope::exit_code()（ok=true ⇒ 0，否则 1）；
argv 形态错误（缺位置参数 / 缺 changes / JSON 非法 / 未知开关）⇒ 2，用法写 stderr。
本工具不写 .ioc，只写 <ioc 父目录>/.iocmcp/plans/（30 min TTL）。
";

/// `ioc cli apply_changes` 的用法。
pub const APPLY_CHANGES_USAGE: &str = "\
Usage:
  ioc cli apply_changes <ioc_path> (--plan <json> | --plan-file <path>) \\
      --human-ack-id <id> --expected-sha256 <sha>

Options:
  --plan <json>            plan_changes 返回的 data.plan 对象（内联 JSON）
  --plan-file <path>       从文件读 plan 对象（与 --plan 二选一）
  --human-ack-id <id>      人类确认票据（C3，每次必填、不可为空）
  --expected-sha256 <sha>  写盘前 .ioc 的期望 sha256（64 位小写 hex）
  -h, --help               显示本帮助

默认只登记事务；实际单标量写入另需显式开启和通过核验。退出码同上；argv 形态错误 ⇒ 2。
";

fn read_json_file(path: &str, option: &str) -> Result<Value, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("{option} 读不到 {path}: {error}"))?;
    serde_json::from_str(&text).map_err(|error| format!("{option} 不是合法 JSON（{path}）：{error}"))
}

fn json_text(value: &str, option: &str) -> Result<Value, String> {
    serde_json::from_str(value).map_err(|error| format!("{option} 不是合法 JSON：{error}"))
}

fn next_value(argv: &[String], index: usize, option: &str) -> Result<(String, usize), String> {
    let value = argv
        .get(index + 1)
        .ok_or_else(|| format!("{option} 缺少取值"))?
        .clone();
    Ok((value, index + 1))
}

/// 解析 `ioc cli plan_changes` 之后的 argv，产出与服务层 `inputSchema` 同形的入参。
pub fn parse_plan_changes(argv: &[String]) -> Result<Value, String> {
    let mut ioc_path: Option<String> = None;
    let mut changes: Option<Value> = None;
    let mut options: Option<Value> = None;
    let mut index = 0;
    while index < argv.len() {
        let item = argv[index].as_str();
        match item {
            "-h" | "--help" => return Err("__HELP__".to_string()),
            "--changes" => {
                let (value, next) = next_value(argv, index, "--changes")?;
                index = next;
                changes = Some(json_text(&value, "--changes")?);
            }
            "--changes-file" => {
                let (value, next) = next_value(argv, index, "--changes-file")?;
                index = next;
                changes = Some(read_json_file(&value, "--changes-file")?);
            }
            "--options" => {
                let (value, next) = next_value(argv, index, "--options")?;
                index = next;
                options = Some(json_text(&value, "--options")?);
            }
            other if other.starts_with("--changes=") => {
                changes = Some(json_text(&other["--changes=".len()..], "--changes")?);
            }
            other if other.starts_with("--changes-file=") => {
                changes = Some(read_json_file(&other["--changes-file=".len()..], "--changes-file")?);
            }
            other if other.starts_with("--options=") => {
                options = Some(json_text(&other["--options=".len()..], "--options")?);
            }
            other if other.starts_with('-') => return Err(format!("未知选项 {other}")),
            other => {
                if ioc_path.is_none() {
                    ioc_path = Some(other.to_string());
                } else {
                    return Err(format!("多余的参数 {other}"));
                }
            }
        }
        index += 1;
    }
    let ioc_path = ioc_path.ok_or_else(|| "缺少必填的 <ioc_path>".to_string())?;
    let changes = changes.ok_or_else(|| "缺少必填的 --changes/--changes-file".to_string())?;
    let mut args = serde_json::Map::new();
    args.insert("ioc_path".to_string(), json!(ioc_path));
    args.insert("changes".to_string(), changes);
    if let Some(options) = options {
        args.insert("options".to_string(), options);
    }
    Ok(Value::Object(args))
}

/// 解析 `ioc cli apply_changes` 之后的 argv。
pub fn parse_apply_changes(argv: &[String]) -> Result<Value, String> {
    let mut ioc_path: Option<String> = None;
    let mut plan: Option<Value> = None;
    let mut human_ack_id: Option<String> = None;
    let mut expected_sha256: Option<String> = None;
    let mut index = 0;
    while index < argv.len() {
        let item = argv[index].as_str();
        match item {
            "-h" | "--help" => return Err("__HELP__".to_string()),
            "--plan" => {
                let (value, next) = next_value(argv, index, "--plan")?;
                index = next;
                plan = Some(json_text(&value, "--plan")?);
            }
            "--plan-file" => {
                let (value, next) = next_value(argv, index, "--plan-file")?;
                index = next;
                plan = Some(read_json_file(&value, "--plan-file")?);
            }
            "--human-ack-id" => {
                let (value, next) = next_value(argv, index, "--human-ack-id")?;
                index = next;
                human_ack_id = Some(value);
            }
            "--expected-sha256" => {
                let (value, next) = next_value(argv, index, "--expected-sha256")?;
                index = next;
                expected_sha256 = Some(value);
            }
            other if other.starts_with("--plan=") => {
                plan = Some(json_text(&other["--plan=".len()..], "--plan")?);
            }
            other if other.starts_with("--plan-file=") => {
                plan = Some(read_json_file(&other["--plan-file=".len()..], "--plan-file")?);
            }
            other if other.starts_with("--human-ack-id=") => {
                human_ack_id = Some(other["--human-ack-id=".len()..].to_string());
            }
            other if other.starts_with("--expected-sha256=") => {
                expected_sha256 = Some(other["--expected-sha256=".len()..].to_string());
            }
            other if other.starts_with('-') => return Err(format!("未知选项 {other}")),
            other => {
                if ioc_path.is_none() {
                    ioc_path = Some(other.to_string());
                } else {
                    return Err(format!("多余的参数 {other}"));
                }
            }
        }
        index += 1;
    }
    let ioc_path = ioc_path.ok_or_else(|| "缺少必填的 <ioc_path>".to_string())?;
    let plan = plan.ok_or_else(|| "缺少必填的 --plan/--plan-file".to_string())?;
    if !plan.is_object() {
        return Err("--plan/--plan-file 必须是 JSON 对象".to_string());
    }
    let human_ack_id =
        human_ack_id.ok_or_else(|| "缺少必填的 --human-ack-id".to_string())?;
    if human_ack_id.trim().is_empty() {
        return Err("--human-ack-id 不能为空（C3）".to_string());
    }
    let expected_sha256 =
        expected_sha256.ok_or_else(|| "缺少必填的 --expected-sha256".to_string())?;
    let mut args = serde_json::Map::new();
    args.insert("ioc_path".to_string(), json!(ioc_path));
    args.insert("plan".to_string(), plan);
    args.insert("human_ack_id".to_string(), json!(human_ack_id));
    args.insert("expected_sha256".to_string(), json!(expected_sha256));
    Ok(Value::Object(args))
}

/// `ioc cli rollback_ioc` 的用法。
pub const ROLLBACK_IOC_USAGE: &str = "\
Usage:
  ioc cli rollback_ioc <ioc_path> (--backup-id <id> | --journal-id <id>)

Options:
  --backup-id <id>    sha256(备份字节)[:12]（与 --journal-id 恰好其一，C2）
  --journal-id <id>   apply journal id，形如 j-20261105-0001（与 --backup-id 恰好其一）
  -h, --help          显示本帮助

从 <ioc 父目录>/.iocmcp/.iocbak/ 取备份，原子替换 <ioc_path>；只回滚文件本身
（生成代码/副产物/CubeMX 内存态不在范围）。stdout 只有一份 16 键信封；退出码取
Envelope::exit_code()（ok=true ⇒ 0，否则 1）；argv 形态错误（缺位置参数 / 两个 id
都给或都不给 / 未知开关）⇒ 2，用法写 stderr。
";

/// 解析 `ioc cli rollback_ioc` 之后的 argv，产出与服务层 `inputSchema` 同形的入参。
///
/// 只做形态映射：`backup_id`/`journal_id` 的**取值**仍由服务层判定（12 hex /
/// journal id 形态）；argv 层只强制 C2 的「恰好其一」。
pub fn parse_rollback_ioc(argv: &[String]) -> Result<Value, String> {
    let mut ioc_path: Option<String> = None;
    let mut backup_id: Option<String> = None;
    let mut journal_id: Option<String> = None;
    let mut index = 0;
    while index < argv.len() {
        let item = argv[index].as_str();
        match item {
            "-h" | "--help" => return Err("__HELP__".to_string()),
            "--backup-id" | "--journal-id" => {
                let value = argv
                    .get(index + 1)
                    .ok_or_else(|| format!("{item} 缺少取值"))?
                    .clone();
                index += 1;
                if item == "--backup-id" {
                    backup_id = Some(value);
                } else {
                    journal_id = Some(value);
                }
            }
            other if other.starts_with("--backup-id=") => {
                backup_id = Some(other["--backup-id=".len()..].to_string());
            }
            other if other.starts_with("--journal-id=") => {
                journal_id = Some(other["--journal-id=".len()..].to_string());
            }
            other if other.starts_with('-') => return Err(format!("未知选项 {other}")),
            other => {
                if ioc_path.is_none() {
                    ioc_path = Some(other.to_string());
                } else {
                    return Err(format!("多余的参数 {other}"));
                }
            }
        }
        index += 1;
    }
    let ioc_path = ioc_path.ok_or_else(|| "缺少必填的 <ioc_path>".to_string())?;
    if backup_id.is_some() == journal_id.is_some() {
        return Err("backup_id 与 journal_id 必须恰好给一个（C2：二者互斥）".to_string());
    }
    let mut args = serde_json::Map::new();
    args.insert("ioc_path".to_string(), json!(ioc_path));
    if let Some(backup_id) = backup_id {
        args.insert("backup_id".to_string(), json!(backup_id));
    }
    if let Some(journal_id) = journal_id {
        args.insert("journal_id".to_string(), json!(journal_id));
    }
    Ok(Value::Object(args))
}

/// `ioc cli validate_ioc` 的用法。
pub const VALIDATE_IOC_USAGE: &str = "\
Usage:
  ioc cli validate|validate_ioc <ioc_path> [options]

Options:
  --tier <static|standard>  校验档位（默认 static 零 JVM；standard 需注入 CubeMxRunner）
  --no-ipdb                 跳过 IP 库相关的检查（透传）
  -h, --help                显示本帮助

stdout 只有一份 16 键信封；退出码取 Envelope::exit_code()（ok=true ⇒ 0，否则 1）；
argv 形态错误（缺位置参数 / 未知开关）⇒ 2。`--tier` 的**取值**由服务层判定。
";

/// 解析 `ioc cli validate_ioc` 之后的 argv。
pub fn parse_validate_ioc(argv: &[String]) -> Result<Value, String> {
    let mut ioc_path: Option<String> = None;
    let mut tier: Option<String> = None;
    let mut no_ipdb = false;
    let mut index = 0;
    while index < argv.len() {
        let item = argv[index].as_str();
        match item {
            "-h" | "--help" => return Err("__HELP__".to_string()),
            "--no-ipdb" => no_ipdb = true,
            "--tier" => {
                let value = argv
                    .get(index + 1)
                    .ok_or_else(|| "--tier 缺少取值".to_string())?
                    .clone();
                index += 1;
                tier = Some(value);
            }
            other if other.starts_with("--tier=") => {
                tier = Some(other["--tier=".len()..].to_string());
            }
            other if other.starts_with('-') => return Err(format!("未知选项 {other}")),
            other => {
                if ioc_path.is_none() {
                    ioc_path = Some(other.to_string());
                } else {
                    return Err(format!("多余的参数 {other}"));
                }
            }
        }
        index += 1;
    }
    let ioc_path = ioc_path.ok_or_else(|| "缺少必填的 <ioc_path>".to_string())?;
    let mut args = serde_json::Map::new();
    args.insert("ioc_path".to_string(), json!(ioc_path));
    if let Some(tier) = tier {
        args.insert("tier".to_string(), json!(tier));
    }
    if no_ipdb {
        args.insert("no_ipdb".to_string(), json!(true));
    }
    Ok(Value::Object(args))
}

/// 通用真分派：`Services::dispatch` → `(stdout JSON, Envelope::exit_code())`。
pub fn run_dispatch(services: &Services, tool: Tool, args: &Value) -> Result<(String, i32), String> {
    let envelope = services.dispatch(tool, args.clone());
    let exit_code = envelope.exit_code();
    let json = serde_json::to_string(&envelope.to_json())
        .map_err(|error| format!("序列化信封失败：{error}"))?;
    Ok((json, exit_code))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    #[test]
    fn parses_oracle_style_flags() {
        let request = parse_inspect(&argv(&[
            "a.ioc",
            "--sections",
            "mcu, peripherals,,clocks",
            "--key-lists",
            "--with-issues",
            "--deep",
        ]))
        .unwrap();
        assert_eq!(request.ioc_path, "a.ioc");
        assert_eq!(
            request.sections,
            Some(vec!["mcu".to_string(), "peripherals".to_string(), "clocks".to_string()])
        );
        assert!(request.key_lists);
        assert!(request.with_issues);
        assert!(request.deep);
    }

    #[test]
    fn supports_equals_form_for_sections() {
        let request = parse_inspect(&argv(&["a.ioc", "--sections=clocks"])).unwrap();
        assert_eq!(request.sections, Some(vec!["clocks".to_string()]));
    }

    #[test]
    fn missing_ioc_path_is_an_error() {
        let error = parse_inspect(&argv(&["--key-lists"])).unwrap_err();
        assert!(error.contains("ioc_path"), "{error}");
    }

    #[test]
    fn unknown_or_unsupported_flags_are_rejected() {
        assert!(parse_inspect(&argv(&["a.ioc", "--focus", "ADC1"])).unwrap_err().contains("focus"));
        assert!(parse_inspect(&argv(&["a.ioc", "--nope"])).unwrap_err().contains("未知参数"));
        assert!(parse_inspect(&argv(&["a.ioc", "b.ioc"])).unwrap_err().contains("只接受一个"));
        assert!(parse_inspect(&argv(&["a.ioc", "--sections"])).unwrap_err().contains("--sections"));
    }

    #[test]
    fn help_is_signalled_distinctly() {
        assert_eq!(parse_inspect(&argv(&["--help"])).unwrap_err(), "__HELP__");
    }

    #[test]
    fn validate_ioc_maps_positionals_and_flags() {
        assert_eq!(
            parse_validate_ioc(&argv(&["a.ioc"])).unwrap(),
            json!({"ioc_path": "a.ioc"})
        );
        assert_eq!(
            parse_validate_ioc(&argv(&["a.ioc", "--tier", "standard", "--no-ipdb"])).unwrap(),
            json!({"ioc_path": "a.ioc", "tier": "standard", "no_ipdb": true})
        );
        assert_eq!(
            parse_validate_ioc(&argv(&["a.ioc", "--tier=static"])).unwrap(),
            json!({"ioc_path": "a.ioc", "tier": "static"})
        );
        for bad in [
            vec![],
            vec!["a.ioc", "--tier"],
            vec!["a.ioc", "--nope"],
            vec!["a.ioc", "b.ioc"],
        ] {
            assert!(parse_validate_ioc(&argv(&bad)).is_err(), "{bad:?}");
        }
        assert_eq!(parse_validate_ioc(&argv(&["--help"])).unwrap_err(), "__HELP__");
    }

}
