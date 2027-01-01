//! `inspect_ioc`（T-R3-05）：零启动读取 `.ioc` 投影。
//!
//! `deep=true`（本批 T-R5-06 接入）：先过**环境闸**、取工程锁，把 `.ioc` 复制到
//! `.iocmcp/in/` 后起 **一次** CubeMX 装载（`launches=1`），失败路径零落盘（闸/锁/
//! runner 缺失时 `launches=0`）。`deep=false`（默认）恒 `launches=0`、零 JVM。
//!

use crate::{g5b, ServiceError, Services};
use ioc_core::{Code, Envelope, IocFile, Issue, Parser, Severity, Tool};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

/// 契约 §2.1 `sections` 闭集（顺序即输出顺序）。
pub const SECTION_NAMES: [&str; 8] = [
    "mcu",
    "project",
    "peripherals",
    "pins",
    "clocks",
    "dma",
    "nvic",
    "issues",
];

/// 默认投影（全给，**不含 `issues`**）。
pub const DEFAULT_SECTIONS: [&str; 7] = [
    "mcu",
    "project",
    "peripherals",
    "pins",
    "clocks",
    "dma",
    "nvic",
];

/// `notable` 每条外设最多展示的键数（与 [`g5b::NOTABLE_LIMIT`] 同值）。
pub const NOTABLE_LIMIT: usize = g5b::NOTABLE_LIMIT;

/// `clocks.derived` 的固定 note（**不得删改措辞**）。
pub const DERIVED_NOTE: &str = "clocks.derived 为求解器输出，不要写回";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectArgs {
    pub ioc_path: String,
    pub deep: bool,
    pub projections: Option<Vec<String>>,
}

impl InspectArgs {
    /// 从已通过 `inputSchema` 校验的 `arguments` 解析（D1 已保证必填与类型）。
    pub fn from_json(value: &Value) -> Result<InspectArgs, ServiceError> {
        let obj = value
            .as_object()
            .ok_or_else(|| ServiceError::BadType("arguments 必须是对象".to_string()))?;
        let ioc_path = obj
            .get("ioc_path")
            .and_then(Value::as_str)
            .ok_or_else(|| ServiceError::BadType("ioc_path 必须是字符串".to_string()))?
            .to_string();
        let deep = obj.get("deep").and_then(Value::as_bool).unwrap_or(false);
        let projections = obj.get("projections").and_then(Value::as_array).map(|list| {
            list.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        });
        Ok(InspectArgs {
            ioc_path,
            deep,
            projections,
        })
    }
}

fn indexed(file: &IocFile, prefix: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = file
        .entries
        .iter()
        .filter_map(|(k, v)| {
            let rest = k.strip_prefix(prefix)?;
            rest.parse::<usize>().ok().map(|i| (i, v.clone()))
        })
        .collect();
    out.sort();
    out
}

/// `data.mcu`：型号身份 + **数据库落点**。
///
fn mcu_block(file: &IocFile, resolved: Option<&ioc_db::ResolvedMcu<'_>>) -> Value {
    let name = file.get("Mcu.Name").unwrap_or("");
    let db_file = resolved
        .map(|resolved| resolved.path())
        .and_then(Path::file_name)
        .and_then(|file_name| file_name.to_str());
    json!({
        "name": name,
        "user_name": file.get("Mcu.UserName").unwrap_or(""),
        "unknown": name.trim().is_empty(),
        "db_file": db_file,
        "db_resolved": resolved.is_some(),
    })
}

fn project_block(file: &IocFile) -> Value {
    let functionlist = file
        .get("ProjectManager.functionlistsort")
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|item| {
                    let parts: Vec<&str> = item.split('-').collect();
                    json!({
                        "order": parts.first().and_then(|s| s.parse::<u32>().ok()),
                        "function": parts.get(1).copied(),
                        "ip": parts.get(2).copied(),
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    json!({
        "functionlist": functionlist,
        "toolchain": file.get("ProjectManager.ToolChain").unwrap_or(""),
        "target_toolchain": file.get("ProjectManager.TargetToolchain").unwrap_or(""),
    })
}

fn peripherals_block(file: &IocFile) -> Value {
    let items: Vec<Value> = indexed(file, "Mcu.IP")
        .into_iter()
        .map(|(_, instance)| {
            let projected = g5b::project_peripheral(file, &instance);
            // 旧字段（G5a 不回退）：`notable` 仍是声明序投影的数组，`key_count` 与
            // `live_keys` 同值；新字段（G5b）由 `projected.to_json()` 追加。
            let legacy_notable: Vec<String> = projected.notable_shown().keys().cloned().collect();
            let mut entry = Map::new();
            entry.insert("instance".to_string(), json!(projected.instance));
            entry.insert("notable".to_string(), json!(legacy_notable));
            entry.insert("notable_omitted".to_string(), json!(projected.notable_omitted));
            entry.insert("declared_tokens".to_string(), json!(projected.declared_tokens));
            entry.insert("key_count".to_string(), json!(projected.live_keys));
            if let Value::Object(new_fields) = projected.to_json() {
                for (key, value) in new_fields {
                    entry.insert(key, value);
                }
            }
            Value::Object(entry)
        })
        .collect();
    Value::Array(items)
}

fn pins_block(file: &IocFile) -> Value {
    let items: Vec<Value> = indexed(file, "Mcu.Pin")
        .into_iter()
        .map(|(_, pin)| {
            json!({
                "pin": pin,
                "signal": file.get(&format!("{pin}.Signal")).unwrap_or(""),
                // VP_* 是虚拟引脚：用结构判据（前缀），不靠命名暗示
                "virtual": pin.starts_with("VP_"),
            })
        })
        .collect();
    Value::Array(items)
}

fn clocks_block(file: &IocFile) -> Value {
    let projected = g5b::project_clocks(file);
    let mut block = Map::new();
    if let Value::Object(new_fields) = projected.to_json() {
        for (key, value) in new_fields {
            block.insert(key, value);
        }
    }
    block.insert("note".to_string(), json!(DERIVED_NOTE));
    Value::Object(block)
}

/// `include_key_lists=false`（CLI 无 `--key-lists` / MCP `key_lists=false`）时**唯一**的
/// 逐键明细裁剪实现；适配器（`ioc-cli::cli::run_inspect`、`ioc-mcp::g5b_shim`）只调用它，
/// 不再各自重写一份。
///
pub fn trim_key_lists(value: &mut Value) {
    let Some(data) = value.get_mut("data").and_then(Value::as_object_mut) else {
        return;
    };
    if let Some(peripherals) = data.get_mut("peripherals").and_then(Value::as_array_mut) {
        for peripheral in peripherals {
            if let Some(object) = peripheral.as_object_mut() {
                object.remove("keys");
            }
        }
    }
    if let Some(clocks) = data.get_mut("clocks").and_then(Value::as_object_mut) {
        if clocks.contains_key("derived") {
            clocks.insert("derived".to_string(), Value::Object(Map::new()));
        }
    }
}

///
/// 直接复用 [`ioc_db::ResolvedMcu`] 的按需读取，不按名字二次解析：同一设备
/// 的准入与后继 `<IP>` 读取绑定在同一条已解析路径上。
type DbInstances = BTreeMap<String, (String, String)>;

fn db_by_instance(resolved: &ioc_db::ResolvedMcu<'_>) -> std::io::Result<DbInstances> {
    let mut out = BTreeMap::new();
    for ip in resolved.try_ips()? {
        if !ip.instance.is_empty() {
            out.insert(ip.instance, (ip.name, ip.version));
        }
    }
    Ok(out)
}

fn prefix_block(file: &IocFile, prefix: &str, limit: usize) -> Value {
    let mut entries: Vec<(&String, &String)> = file
        .entries
        .iter()
        .filter(|(k, _)| k.starts_with(prefix))
        .collect();
    entries.sort();
    let total = entries.len();
    let shown: Vec<Value> = entries
        .iter()
        .take(limit)
        .map(|(k, v)| json!({ "key": k, "value": v }))
        .collect();
    json!({
        "total": total,
        "shown": shown,
        "omitted": total.saturating_sub(limit),
    })
}

fn select_sections(projections: &Option<Vec<String>>) -> Vec<&'static str> {
    match projections {
        None => DEFAULT_SECTIONS.to_vec(),
        Some(requested) => SECTION_NAMES
            .iter()
            .filter(|name| requested.iter().any(|r| r == *name))
            .copied()
            .collect(),
    }
}

/// 执行 `inspect_ioc`。耗时目标 `< 100 ms`（纯离线读 + 投影）。
///
/// 生产路径：`modes_xml_missing` 的 Modes 可用性走已装载 DB
/// （[`inspect_ioc_with_modes_probe`] 的默认探针）。
pub fn inspect_ioc(svc: &Services, args: &InspectArgs) -> Result<Envelope, ServiceError> {
    inspect_ioc_with_modes_probe(svc, args, &mut |name: &str, version: &str| {
        svc.db
            .modes(&format!("{name}-{version}"))
            .is_some_and(|modes| modes_file_readable(&modes.path))
    })
}

fn modes_file_readable(path: &std::path::Path) -> bool {
    use std::io::Read;

    // The index stores filenames, not proof that the installed asset is
    // still readable. This is not XML validation or a value-domain parse.
    if !path.is_file() {
        return false;
    }
    std::fs::File::open(path).is_ok_and(|mut file| {
        file.metadata().is_ok_and(|meta| meta.is_file()) && file.read(&mut [0]).is_ok()
    })
}

/// 与 [`inspect_ioc`] 同一执行体，只把 `modes_xml_missing` 的 Modes 可用性判定
/// 换成调用方提供的探针（G5b 验收桥 / 审计用）。
///
pub fn inspect_ioc_with_modes_probe(
    svc: &Services,
    args: &InspectArgs,
    modes_probe: &mut dyn FnMut(&str, &str) -> bool,
) -> Result<Envelope, ServiceError> {
    inspect_with_db_reader(svc, args, modes_probe, db_by_instance)
}

fn inspect_with_db_reader(
    svc: &Services,
    args: &InspectArgs,
    modes_probe: &mut dyn FnMut(&str, &str) -> bool,
    read_instances: impl FnOnce(&ioc_db::ResolvedMcu<'_>) -> std::io::Result<DbInstances>,
) -> Result<Envelope, ServiceError> {
    let started = Instant::now();
    // 1. 路径准入（S1/S2，读）
    let path = ioc_core::guard::guard_with_reason(
        Path::new(&args.ioc_path),
        &svc.allowed_roots,
        false,
    )
    .map_err(ServiceError::PathForbidden)?;

    // 2. 读 + 解析（deep 的副本也复用这份字节）
    let bytes = std::fs::read(&path)
        .map_err(|e| ServiceError::Io(format!("{}: {e}", path.display())))?;
    let file = IocFile::parse(&bytes, Parser::Fast)
        .map_err(|e| ServiceError::Parse(e.to_string()))?;

    // 2b. deep=true：环境闸 → 工程锁 → 一次 CubeMX 装载（launches=1）。
    //     闸/锁/runner 缺失都返回已成型信封且 launches=0；装载失败是 launches=1。
    let load_run = if args.deep {
        match crate::runner::load_only_run(svc, "inspect_ioc", &path, &bytes) {
            Ok(run) => Some(run),
            Err(failure) => return Ok(failure.into_envelope(Tool::InspectIoc)),
        }
    } else {
        None
    };

    //
    //
    // 生产判据走 `DbIndex::resolve_mcu`（精确大小写；括号族名实名；唯一尾 x），
    // **不是**旧的 `DbIndex::mcu`（大小写不敏感兼容入口）。解析一次后，3.6 的
    // `<IP>` 读取复用同一个 `ResolvedMcu`，不回落到按名字二次解析。
    // 未知与歧义都沿用既有错误码与消息，不新增错误码。
    let mcu_name = file.get("Mcu.Name").unwrap_or("").trim().to_string();
    let db_loaded = svc.db.mcu_count() > 0;
    let resolved_mcu = if db_loaded {
        svc.db.resolve_mcu(&mcu_name)
    } else {
        None
    };
    let mut mcu_drift = (db_loaded && resolved_mcu.is_none()).then(|| {
        format!(
            "MCU {mcu_name:?} 在本地 DB 中未找到（DB 已装载 {} 个 MCU）",
            svc.db.mcu_count()
        )
    });

    // 3.6 G5b 结论源（**恒算**，与 `projections` 裁剪无关）：warn 级诊断按全集推导。
    //
    // - `clock_key_unclassified`：不需要 DB，只依赖 `RCC.*` 真实分类；
    // - `modes_xml_missing`：需要已装载 DB 的 MCU `<IP>` 定义与 `*_Modes.xml` 存在性。
    //   **空 DB 不得静默通过**：显式 NOT RUN 披露（issue + details + note），
    //   且保持 `Services::offline` 的“纯离线空索引”语义不变（不在此隐式装载 DB）。
    //   MCU 未解析同样 NOT RUN —— 没有 `<IP>` 定义就无从比对，不能报成"0 条缺失"。
    let used_ips: Vec<String> = indexed(&file, "Mcu.IP")
        .into_iter()
        .map(|(_, instance)| instance)
        .collect();
    let clocks_projected = g5b::project_clocks(&file);
    let mut issues = g5b::clock_key_unclassified_issues(&clocks_projected);
    let db_state = if db_loaded { "loaded" } else { "not_loaded" };
    let mut db_io_failed = false;
    // A miss in the index and an unreadable indexed record are distinct; neither
    // can be reported as a successfully performed Modes check.
    let modes_xml_missing = match resolved_mcu.as_ref().map(|mcu| (mcu, read_instances(mcu))) {
        Some((_, Ok(by_instance))) => {
            issues.extend(g5b::modes_xml_missing_issues(
                &used_ips,
                &by_instance,
                |name, version| modes_probe(name, version),
            ));
            "RUN"
        }
        None => {
            if !db_loaded {
                issues.push(g5b::db_not_loaded_issue());
            }
            "NOT RUN"
        }
        Some((mcu, Err(error))) => {
            db_io_failed = true;
            mcu_drift = Some(format!(
                "无法读取 MCU {mcu_name:?} 的 DB 文件 {}：{error}",
                mcu.path().display(),
            ));
            "NOT RUN"
        }
    };
    if let Some(drift) = &mcu_drift {
        let mut issue = Issue::new(
            Code::EDbVersionDrift,
            Severity::Error,
            None::<String>,
            drift.clone(),
        );
        issue.target = Some("Mcu.Name".to_string());
        issues.push(issue);
    }

    // 4. 投影（裁剪不改结论，被裁掉的必须披露）
    let selected = select_sections(&args.projections);
    let mut data = Map::new();
    for section in &selected {
        let block = match *section {
            "mcu" => mcu_block(&file, resolved_mcu.as_ref().filter(|_| !db_io_failed)),
            "project" => project_block(&file),
            "peripherals" => peripherals_block(&file),
            "pins" => pins_block(&file),
            "clocks" => clocks_block(&file),
            "dma" => prefix_block(&file, "Dma.", 20),
            "nvic" => prefix_block(&file, "NVIC.", 20),
            "issues" => json!({
                "note": "issues 恒算并放在信封 issues 字段（不受 projections 裁剪影响）",
            }),
            _ => continue,
        };
        data.insert((*section).to_string(), block);
    }
    let omitted: Vec<&str> = DEFAULT_SECTIONS
        .iter()
        .filter(|s| !selected.contains(*s))
        .copied()
        .collect();

    let launches = load_run.as_ref().map(|run| run.launches).unwrap_or(0);
    // 4b. 结论码：认不出型号 ⇒ `E_DB_VERSION_DRIFT`（data 照常返回，见 3.5）。
    let code = if mcu_drift.is_some() {
        Code::EDbVersionDrift
    } else {
        Code::Ok
    };
    let message = match (&mcu_drift, &load_run) {
        (Some(drift), _) => format!(
            "{drift}；data 只是键的投影（peripherals 仍按 Mcu.IP<k> 出条目），未经参数库校验"
        ),
        (None, Some(run)) => format!(
            "inspect_ioc 完成：{} 个小节（deep=true，launches={}，CubeMX 装载 exit_code={:?}；                 深度投影增强未接入）",
            selected.len(),
            run.launches,
            run.run.exit_code
        ),
        (None, None) => format!(
            "inspect_ioc 完成：{} 个小节（deep=false，未启动 CubeMX）",
            selected.len()
        ),
    };
    let mut envelope = Envelope::from_code_issues(code, issues, Tool::InspectIoc)
        .with_message(message)
        .with_elapsed_s(started.elapsed().as_secs_f64())
        .with_launches(launches)
        .with_detail("sections", json!(selected))
        .with_detail("deep", json!(args.deep))
        .with_detail("launches", json!(launches))
        .with_detail("db_state", json!(db_state))
        .with_detail("g5b_modes_xml_missing", json!(modes_xml_missing))
        .with_detail("ioc_path", json!(path.to_string_lossy().replace('\\', "/")));
    if db_io_failed {
        envelope = envelope
            .with_detail("reason", json!("db_unavailable"))
            .with_detail("stage", json!("parse"))
            .with_detail(
                "error",
                json!({"detail_code": "db_unavailable", "stage": "parse"}),
            );
    }
    if let Some(run) = &load_run {
        envelope = envelope
            .with_detail("deep_projection", json!("not_implemented"))
            .with_detail(
                "launch",
                json!({
                    "exit_code": run.run.exit_code,
                    "elapsed_s": run.run.elapsed.as_secs_f64(),
                    "input_copy": crate::project_store::posix(&run.input_copy),
                    "script": crate::project_store::posix(&run.script_path),
                    "lock_path": crate::project_store::posix(&run.lock_path),
                    "lock_release": run.release_note,
                    "cubemx_version": run.cubemx_version,
                    "output_tail": crate::runner::output_tail(&run.run.output, 2000),
                }),
            )
            .with_data(
                "deep",
                json!({
                    "launches": run.launches,
                    "exit_code": run.run.exit_code,
                    "elapsed_s": run.run.elapsed.as_secs_f64(),
                    "projection": "not_implemented",
                    "output_tail": crate::runner::output_tail(&run.run.output, 2000),
                }),
            )
            .with_artifacts(vec![run.input_copy.clone()])
            .with_note(
                "deep=true 只做了环境闸 + 一次 CubeMX 装载；深度投影增强未接入，投影与 deep=false 相同（见 details.deep_projection）",
            );
    }
    for (key, value) in data {
        envelope = envelope.with_data(key, value);
    }
    if !db_loaded {
        envelope = envelope.with_note(
            "DB 未装载：G5b 的 modes_xml_missing 值域降级检测 NOT RUN（空 DB 不等于通过）"
                .to_string(),
        );
    }
    if let Some(drift) = &mcu_drift {
        envelope = envelope.with_note(format!(
            "{drift}：peripherals/pins 是 `.ioc` 键的投影，未经参数库校验；\
             G5b 的 modes_xml_missing 检测 NOT RUN（没有该 MCU 的 <IP> 定义）"
        ));
    }
    if !omitted.is_empty() {
        envelope = envelope.with_note(format!(
            "投影裁剪：省略 sections {omitted:?}；ok/code 结论不受裁剪影响（被裁字段不是判断依据）"
        ));
    }
    if args
        .projections
        .as_ref()
        .is_some_and(|p| p.iter().any(|s| !SECTION_NAMES.contains(&s.as_str())))
    {
        envelope = envelope.with_note("projections 含未识别的 section 名，已忽略".to_string());
    }
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// 每次调用**唯一**的临时目录（D-B4B-2）：原子 `create_dir` + RAII 清理。
    ///
    /// 固定目录在 `--test-threads=8` 下会让并发测试互相删文件（os error 5 / 3），
    /// 改文件名或加重试只是换症状。这里用 `AtomicU64 + pid + nanos` 生成唯一名，
    /// `create_dir` 原子创建（已存在即报错，不静默复用），`Drop` 负责清理。
    /// `tempfile` 未 vendor，故用零依赖实现，不引新 crate。
    struct TestDir(PathBuf);

    impl TestDir {
        fn new(prefix: &str) -> TestDir {
            use std::sync::atomic::{AtomicU64, Ordering};
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, Ordering::SeqCst);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "{prefix}_{}_{seq}_{nanos}",
                std::process::id()
            ));
            std::fs::create_dir(&path)
                .unwrap_or_else(|e| panic!("create unique test dir {}: {e}", path.display()));
            TestDir(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    use std::fs;

    fn write_ioc(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        path
    }

    fn sample() -> String {
        let mut s = String::from("#ioc.rs properties\r\n");
        s.push_str("Mcu.Name=STM32G474VETx\r\nMcu.UserName=STM32G474VETx\r\n");
        s.push_str("Mcu.IPNb=2\r\nMcu.IP0=ADC1\r\nMcu.IP1=RCC\r\n");
        s.push_str("ADC1.IPParameters=Rank,Channel,SamplingTime\r\n");
        s.push_str("ADC1.Rank=1\r\nADC1.Channel=ADC_CHANNEL_1\r\n");
        s.push_str("RCC.IPParameters=HSE_VALUE,AHBFreq_Value\r\n");
        s.push_str("RCC.HSE_VALUE=8000000\r\nRCC.AHBFreq_Value=170000000\r\n");
        s.push_str("Mcu.PinsNb=2\r\nMcu.Pin0=PA0-WKUP\r\nMcu.Pin1=VP_ADC1_VS_0\r\n");
        s.push_str("PA0-WKUP.Signal=GPIO_Input\r\nVP_ADC1_VS_0.Signal=ADC1_VS_0\r\n");
        s
    }

    fn svc(root: &Path) -> Services {
        Services::offline(vec![root.to_path_buf()])
    }

    /// Clean environment + a fake CubeMX runner (deep=true path).
    fn deep_services(
        root: &Path,
        fake: &std::sync::Arc<crate::runner::test_support::FakeRunner>,
    ) -> Services {
        let env = ioc_env::Environment {
            cubemx_root: "C:/ST/STM32CubeMX".to_string(),
            cubemx_version: Some("6.18.1".to_string()),
            db_version: Some("DB.6.0.181".to_string()),
            firmware_packages: Vec::new(),
            cubeide_version: Some("2.2.0".to_string()),
            cubeide_root: Some("C:/ST/STM32CubeIDE_2.2.0".to_string()),
            firmware_root: "C:/Fixture/STM32Cube/Repository".to_string(),
        };
        let mut services = Services::offline(vec![root.to_path_buf()]);
        services.manifest = Some(ioc_env::Manifest::from_environment(&env));
        services.environment = env;
        services.runner = Some(fake.clone() as std::sync::Arc<dyn crate::runner::CubeMxRunner>);
        services
    }

    fn snapshot(root: &Path) -> Vec<(String, String)> {
        crate::r5_test_support::snapshot(root)
    }

    #[test]
    fn inspect_projects_expected_sections() {
        let _dir = TestDir::new("iocrs_inspect_ok");
        let root = _dir.path().to_path_buf();
        let path = write_ioc(&root, "a.ioc", &sample());
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: false,
            projections: None,
        };
        let env = inspect_ioc(&svc(&root), &args).unwrap();
        assert!(env.ok());
        assert_eq!(env.tool(), Tool::InspectIoc);
        let json = env.to_json();
        assert_eq!(json["launches"], json!(0));
        let data = &json["data"];
        assert_eq!(data["mcu"]["name"], json!("STM32G474VETx"));
        assert_eq!(data["peripherals"].as_array().unwrap().len(), 2);
        assert_eq!(data["pins"].as_array().unwrap().len(), 2);
        // VP_ 虚拟引脚用结构判据标记
        let pins = data["pins"].as_array().unwrap();
        let vp = pins.iter().find(|p| p["virtual"] == json!(true)).unwrap();
        assert_eq!(vp["pin"], json!("VP_ADC1_VS_0"));
        assert_eq!(data["clocks"]["note"], json!(DERIVED_NOTE));
        let derived = data["clocks"]["derived"].as_object().unwrap();
        assert!(derived.contains_key("RCC.AHBFreq_Value"));
        // 无 error issue；空 DB（`Services::offline`）必须显式 NOT RUN 披露（warn，非静默通过）
        let issues = json["issues"].as_array().unwrap();
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert_eq!(issues[0]["severity"], json!("warn"));
        assert_eq!(issues[0]["code"], Value::Null);
        assert_eq!(issues[0]["detail_code"], Value::Null);
        assert!(issues[0]["message"].as_str().unwrap().contains("NOT RUN"));
        assert_eq!(json["details"]["db_state"], json!("not_loaded"));
        assert_eq!(json["details"]["g5b_modes_xml_missing"], json!("NOT RUN"));
        assert_eq!(json["judgement"], json!("pass_with_warnings"));
        // G5b 新字段与旧字段并存（G5a 不回退）
        let adc = &data["peripherals"][0];
        assert_eq!(adc["live_keys"], json!(2));
        assert_eq!(adc["key_count"], json!(2));
        assert!(adc["keys"]["writable"].is_object());
        assert!(adc["notable_map"].is_object());
        assert!(data["clocks"]["inputs"].is_object());
    }

    #[test]
    fn projection_trimming_is_disclosed_and_does_not_change_verdict() {
        let _dir = TestDir::new("iocrs_inspect_trim");
        let root = _dir.path().to_path_buf();
        let path = write_ioc(&root, "a.ioc", &sample());
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: false,
            projections: Some(vec!["mcu".to_string()]),
        };
        let env = inspect_ioc(&svc(&root), &args).unwrap();
        let json = env.to_json();
        // 结论不变
        assert_eq!(json["ok"], json!(true));
        assert_eq!(json["code"], json!("OK"));
        // 只输出 mcu
        assert!(json["data"].get("mcu").is_some());
        assert!(json["data"].get("peripherals").is_none());
        // 裁剪必须披露
        let notes = json["notes"].as_array().unwrap();
        assert!(
            notes.iter().any(|n| n.as_str().unwrap().contains("投影裁剪")),
            "{notes:?}"
        );
    }

    #[test]
    fn notable_omitted_is_always_present() {
        let _dir = TestDir::new("iocrs_inspect_notable");
        let root = _dir.path().to_path_buf();
        let mut body = String::from("#head\r\nMcu.IPNb=1\r\nMcu.IP0=ADC1\r\n");
        let tokens: Vec<String> = (0..20).map(|i| format!("P{i}")).collect();
        body.push_str(&format!("ADC1.IPParameters={}\r\n", tokens.join(",")));
        for t in &tokens {
            body.push_str(&format!("ADC1.{t}=1\r\n"));
        }
        let path = write_ioc(&root, "a.ioc", &body);
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: false,
            projections: None,
        };
        let env = inspect_ioc(&svc(&root), &args).unwrap();
        let json = env.to_json();
        let adc = &json["data"]["peripherals"][0];
        assert_eq!(adc["key_count"], json!(20));
        assert_eq!(adc["notable"].as_array().unwrap().len(), NOTABLE_LIMIT);
        assert_eq!(adc["notable_omitted"], json!(20 - NOTABLE_LIMIT));
    }

    #[test]
    fn deep_true_without_a_runner_fails_closed_with_zero_launches() {
        let _dir = TestDir::new("iocrs_inspect_deep");
        let root = _dir.path().to_path_buf();
        let path = write_ioc(&root, "a.ioc", &sample());
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: true,
            projections: None,
        };
        // No manifest/runner injected: fail closed before any write.
        let before = snapshot(&root);
        let env = inspect_ioc(&svc(&root), &args).expect("finished failure envelope");
        let json = env.to_json();
        assert_eq!(json["code"], json!("E_ENV_MISSING"), "{json}");
        assert_eq!(json["details"]["reason"], json!("manifest_missing"));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(snapshot(&root), before);

        // Manifest present but runner missing: still fail closed, still zero write.
        let fake = crate::runner::test_support::FakeRunner::new();
        let mut services = deep_services(&root, &fake);
        services.runner = None;
        let env = inspect_ioc(&services, &args).expect("finished failure envelope");
        let json = env.to_json();
        assert_eq!(json["code"], json!("E_ENV_MISSING"), "{json}");
        assert_eq!(json["details"]["reason"], json!("cubemx_runner_missing"));
        assert_eq!(json["launches"], json!(0));
        assert!(!root.join(".iocmcp").exists());
        assert_eq!(snapshot(&root), before);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn deep_true_gate_drift_is_zero_write_and_zero_launches() {
        let _dir = TestDir::new("iocrs_inspect_deep_drift");
        let root = _dir.path().to_path_buf();
        let path = write_ioc(&root, "a.ioc", &sample());
        let fake = crate::runner::test_support::FakeRunner::new();
        let mut services = deep_services(&root, &fake);
        services.environment.db_version = Some("DB.6.0.182".to_string());
        let before = snapshot(&root);
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: true,
            projections: None,
        };
        let env = inspect_ioc(&services, &args).expect("finished failure envelope");
        let json = env.to_json();
        assert_eq!(json["code"], json!("E_ENV_VERSION_UNSUPPORTED"), "{json}");
        assert_eq!(json["details"]["reason"], json!("cubemx_env_drift"));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(fake.calls(), 0);
        assert!(!root.join(".iocmcp").exists(), "gate failure must be zero-write");
        assert_eq!(snapshot(&root), before);
        let _ = fs::remove_dir_all(&root);
    }

    /// 启动自检闸：deep=true 会写 `.iocmcp/in` 并启动 CubeMX，必须与写工具同一道闸。
    #[test]
    fn deep_true_is_behind_the_boot_write_gate_and_zero_write() {
        let _dir = TestDir::new("iocrs_inspect_deep_gate");
        let root = _dir.path().to_path_buf();
        let path = write_ioc(&root, "a.ioc", &sample());
        let fake = crate::runner::test_support::FakeRunner::new();
        let mut services = deep_services(&root, &fake);
        services.write_tools_enabled = false;
        let before = snapshot(&root);
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: true,
            projections: None,
        };
        let env = inspect_ioc(&services, &args).expect("finished failure envelope");
        let json = env.to_json();
        assert_eq!(json.as_object().unwrap().len(), 16, "{json}");
        assert_eq!(json["code"], json!("E_ENV_MISSING"), "{json}");
        assert_eq!(json["details"]["reason"], json!("write_gate_blocked"));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(fake.calls(), 0);
        assert!(!root.join(".iocmcp").exists());
        assert_eq!(snapshot(&root), before);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn deep_busy_lock_is_sideeffect_busy_and_zero_launch() {
        let _dir = TestDir::new("iocrs_inspect_deep_busy");
        let root = _dir.path().to_path_buf();
        let path = write_ioc(&root, "a.ioc", &sample());
        let lock_dir = root.join(".iocmcp");
        fs::create_dir_all(&lock_dir).unwrap();
        fs::write(lock_dir.join("cubemx.lock"), b"{}").unwrap();
        let fake = crate::runner::test_support::FakeRunner::new();
        let services = deep_services(&root, &fake);
        let before = snapshot(&root);
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: true,
            projections: None,
        };
        let env = inspect_ioc(&services, &args).expect("finished failure envelope");
        let json = env.to_json();
        assert_eq!(json["code"], json!("E_IO_SIDEEFFECT_BUSY"), "{json}");
        assert_eq!(json["details"]["reason"], json!("cubemx_busy"));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(fake.calls(), 0);
        assert_eq!(snapshot(&root), before);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn deep_holds_the_project_lock_across_the_run() {
        let _dir = TestDir::new("iocrs_inspect_deep_hold");
        let root = _dir.path().to_path_buf();
        let path = write_ioc(&root, "a.ioc", &sample());
        let fake = crate::runner::test_support::FakeRunner::new();
        fake.probe_lock(root.clone());
        let services = deep_services(&root, &fake);
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: true,
            projections: None,
        };
        let env = inspect_ioc(&services, &args).expect("deep inspect");
        let json = env.to_json();
        assert_eq!(json["code"], json!("OK"), "{json}");
        assert_eq!(json["launches"], json!(1));
        assert_eq!(fake.calls(), 1);
        assert!(
            fake.lock_held(),
            "the project lock must still be held while CubeMX runs"
        );
        assert!(!root.join(".iocmcp").join("cubemx.lock").exists());
        assert_eq!(json["details"]["launch"]["lock_release"], json!("Removed"));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn deep_true_runs_cube_load_once_and_discloses_the_missing_projection() {
        let _dir = TestDir::new("iocrs_inspect_deep_ok");
        let root = _dir.path().to_path_buf();
        let path = write_ioc(&root, "a.ioc", &sample());
        let fake = crate::runner::test_support::FakeRunner::new();
        let services = deep_services(&root, &fake);
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: true,
            projections: None,
        };
        let env = inspect_ioc(&services, &args).expect("deep inspect");
        let json = env.to_json();
        assert_eq!(json.as_object().unwrap().len(), 16, "{json}");
        assert_eq!(json["ok"], json!(true), "{json}");
        assert_eq!(json["launches"], json!(1));
        assert_eq!(fake.calls(), 1);
        assert_eq!(json["details"]["deep"], json!(true));
        assert_eq!(
            json["details"]["deep_projection"],
            json!("not_implemented")
        );
        assert!(json["details"]["launch"]["exit_code"].is_number());
        assert_eq!(json["artifacts"]["files"].as_array().unwrap().len(), 1);
        assert!(json["artifacts"]["files"][0]
            .as_str()
            .unwrap()
            .ends_with(".iocmcp/in/a.ioc"));
        // The source stays untouched and the copy carries its bytes.
        assert_eq!(fs::read(&path).unwrap(), sample().into_bytes());
        let notes: Vec<&str> = json["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|note| note.as_str().unwrap())
            .collect();
        assert!(
            notes.iter().any(|note| note.contains("深度投影增强未接入")),
            "{notes:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn path_outside_allowed_roots_is_forbidden() {
        let _dir = TestDir::new("iocrs_inspect_guard");
        let root = _dir.path().to_path_buf();
        let path = write_ioc(&root.join("work"), "a.ioc", &sample());
        // allowed_roots 指向别处
        let _other = TestDir::new("iocrs_inspect_guard_other");
        let other = _other.path().to_path_buf();
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: false,
            projections: None,
        };
        let err = inspect_ioc(&Services::offline(vec![other]), &args).unwrap_err();
        let json = err.to_envelope(Tool::InspectIoc).to_json();
        assert_eq!(json["code"], json!("E_PATH_FORBIDDEN"));
        // 拒绝时给出解析后的物理路径
        assert!(json["details"]["path"].as_str().unwrap().contains("a.ioc"));
    }

    // ---- D-B2：三条真实错误路径（ok=false、launches=0、不 panic）----

    #[test]
    fn three_error_paths_are_explicit_with_zero_launches() {
        let _dir = TestDir::new("iocrs_inspect_errors");
        let root = _dir.path().to_path_buf();
        fs::create_dir_all(&root).unwrap();
        let offline = Services::offline(vec![root.clone()]);

        // (1) 文件不存在 → E_PATH_NOT_FOUND（about=call ⇒ not_applicable）
        let args = InspectArgs {
            ioc_path: root.join("nope.ioc").to_string_lossy().to_string(),
            deep: false,
            projections: None,
        };
        let json = inspect_ioc(&offline, &args)
            .unwrap_err()
            .to_envelope(Tool::InspectIoc)
            .to_json();
        assert_eq!(json["code"], json!("E_PATH_NOT_FOUND"));
        assert_eq!(json["ok"], json!(false));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(json["judgement"], json!("not_applicable"));

        // (2) 解析失败（非法 UTF-8）→ E_CFG_CORRUPT（about=config ⇒ fail）
        // 手工写非 BOM 形态的非法 UTF-8（`0xC3 0x28` 不是合法两字节序列）。
        // 不用 `fs::copy(current_exe())`：源是正在运行的 exe，Windows 上并发跑测试
        // 会触发 sharing violation（os error 32），测试会偶发失败。
        let bad = root.join("corrupt.ioc");
        let _ = fs::remove_file(&bad);
        {
            use std::io::Write as _;
            let mut file = fs::File::create(&bad).expect("create corrupt.ioc");
            file.write_all(b"#head\r\nMcu.Name=\xC3\x28\r\n")
                .expect("write corrupt bytes");
        }
        assert!(std::str::from_utf8(&fs::read(&bad).unwrap()).is_err(), "样本必须非法 UTF-8");
        let args = InspectArgs {
            ioc_path: bad.to_string_lossy().to_string(),
            deep: false,
            projections: None,
        };
        let json = inspect_ioc(&offline, &args)
            .unwrap_err()
            .to_envelope(Tool::InspectIoc)
            .to_json();
        assert_eq!(json["code"], json!("E_CFG_CORRUPT"));
        assert_eq!(json["ok"], json!(false));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(json["judgement"], json!("fail"));

        // (3) MCU 无法识别（DB 已装载但不含该芯片）→ E_DB_VERSION_DRIFT（about=call ⇒ not_applicable）
        let db_dir = root.join("db");
        fs::create_dir_all(db_dir.join("mcu")).unwrap();
        fs::write(db_dir.join("mcu/AAA.xml"), b"<Mcu/>").unwrap();
        let db = ioc_db::load(&db_dir).unwrap();
        assert!(db.mcu_count() > 0);
        let with_db = Services {
            db,
            ..Services::offline(vec![root.clone()])
        };
        let unknown = root.join("unknown.ioc");
        fs::write(
            &unknown,
            b"#head\r\nMcu.Name=NOT_A_REAL_CHIP\r\nMcu.IPNb=0\r\nMcu.PinsNb=0\r\n",
        )
        .unwrap();
        let args = InspectArgs {
            ioc_path: unknown.to_string_lossy().to_string(),
            deep: false,
            projections: None,
        };
        let json = inspect_ioc(&with_db, &args)
            .expect("drift 也是成型信封")
            .to_json();
        assert_eq!(json["code"], json!("E_DB_VERSION_DRIFT"));
        assert_eq!(json["ok"], json!(false));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(json["judgement"], json!("not_applicable"));
    }

    #[test]
    fn empty_db_does_not_trigger_mcu_check() {
        // 无 DB 装载（CI runner）时不得因「认不出 MCU」误报
        let _dir = TestDir::new("iocrs_inspect_nodb");
        let root = _dir.path().to_path_buf();
        let path = write_ioc(&root, "a.ioc", &sample());
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: false,
            projections: None,
        };
        let env = inspect_ioc(&Services::offline(vec![root.clone()]), &args).unwrap();
        assert!(env.ok());
    }

    #[test]
    fn inspect_accepts_bracket_expanded_and_unique_tail_mcu_names() {
        let _dir = TestDir::new("iocrs_inspect_mcu_alias");
        let root = _dir.path().to_path_buf();
        let db_dir = root.join("db");
        fs::create_dir_all(db_dir.join("mcu")).unwrap();
        fs::write(
            db_dir.join("mcu/STM32G474V(B-C-E)Tx.xml"),
            br#"<Mcu><IP Name="ADC" Version="v1" InstanceName="ADC1"/></Mcu>"#,
        )
        .unwrap();
        let db = ioc_db::load(&db_dir).unwrap();
        let svc = Services {
            db,
            ..Services::offline(vec![root.clone()])
        };
        // 精确括号名、具体展开名、唯一尾 x 都走同一条已解析设备路径。
        for name in ["STM32G474V(B-C-E)Tx", "STM32G474VETx", "STM32G474VET"] {
            let body = format!(
                "#ioc.rs properties\r\nMcu.Name={name}\r\nMcu.IPNb=1\r\nMcu.IP0=ADC1\r\nMcu.PinsNb=0\r\n"
            );
            let json = run_inspect(&svc, &root, &body, None);
            assert_eq!(json["ok"], json!(true), "{name}: {json}");
            assert_eq!(json["data"]["mcu"]["name"], json!(name));
            assert_eq!(json["data"]["mcu"]["db_resolved"], json!(true));
            assert_eq!(json["data"]["mcu"]["db_file"], json!("STM32G474V(B-C-E)Tx.xml"));
            assert_eq!(json["details"]["db_state"], json!("loaded"));
        }
    }

    #[test]
    fn inspect_keeps_drift_envelope_for_ambiguous_and_non_device_names() {
        let _dir = TestDir::new("iocrs_inspect_mcu_ambiguous");
        let root = _dir.path().to_path_buf();
        let db_dir = root.join("db");
        fs::create_dir_all(db_dir.join("mcu")).unwrap();
        let xml = br#"<Mcu><IP Name="ADC" Version="v1" InstanceName="ADC1"/></Mcu>"#;
        fs::write(db_dir.join("mcu/STM32L151VDTx.xml"), xml).unwrap();
        fs::write(db_dir.join("mcu/STM32L151VDTxX.xml"), xml).unwrap();
        fs::write(db_dir.join("mcu/STM32H743VITx.xml"), xml).unwrap();
        for stem in ioc_db::mcu::NON_DEVICE_STEMS {
            fs::write(db_dir.join(format!("mcu/{stem}.xml")), b"<Root/>").unwrap();
        }
        let db = ioc_db::load(&db_dir).unwrap();
        let svc = Services {
            db,
            ..Services::offline(vec![root.clone()])
        };
        for name in ["STM32L151VDT", "rules", "families", "stm32h743vitx"] {
            let body = format!("#head\r\nMcu.Name={name}\r\nMcu.IPNb=0\r\nMcu.PinsNb=0\r\n");
            let json = inspect_ioc(&svc, &InspectArgs {
                ioc_path: write_ioc(&root, "drift.ioc", &body)
                    .to_string_lossy()
                    .to_string(),
                deep: false,
                projections: None,
            })
            .expect("drift 也是成型信封")
            .to_json();
            // 未知/歧义/非设备/大小写不符都沿用既有漂移信封，不新增错误码或措辞。
            assert_eq!(json["code"], json!("E_DB_VERSION_DRIFT"), "{name}");
            assert_eq!(json["ok"], json!(false), "{name}");
            assert_eq!(json["judgement"], json!("not_applicable"), "{name}");
            assert_eq!(json["launches"], json!(0), "{name}");
            assert!(
                json["message"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("MCU \"{name}\" 在本地 DB 中未找到")),
                "{name}: {}",
                json["message"]
            );
            // 「能读到 ≠ 能验收」：认不出也必须给结构，且 db_* 明确为"没解析到"。
            assert_eq!(json["data"]["mcu"]["db_resolved"], json!(false), "{name}");
            assert_eq!(json["data"]["mcu"]["db_file"], Value::Null, "{name}");
        }
    }

    #[test]
    fn inspect_is_fast_under_100ms() {
        let _dir = TestDir::new("iocrs_inspect_perf");
        let root = _dir.path().to_path_buf();
        let path = write_ioc(&root, "a.ioc", &sample());
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: false,
            projections: None,
        };
        let svc = svc(&root);
        let started = std::time::Instant::now();
        let env = inspect_ioc(&svc, &args).unwrap();
        let elapsed = started.elapsed();
        eprintln!("inspect_ioc elapsed = {:?}", elapsed);
        assert!(env.ok());
        assert!(
            elapsed.as_millis() < 100,
            "inspect_ioc took {elapsed:?} (target < 100 ms)"
        );
    }

    /// 构造一个只含 `<IP>` 定义的临时 DB；`modes` 里列出的键视为 Modes XML 可用。
    fn services_with_db(root: &Path, modes: &[&str]) -> Services {
        let db_dir = root.join("db");
        fs::create_dir_all(db_dir.join("mcu/IP")).unwrap();
        fs::write(
            db_dir.join("mcu/STM32G474VETx.xml"),
            br#"<Mcu>
  <IP Name="ADC" Version="v1" InstanceName="ADC1"/>
  <IP Name="RCC" Version="v1" InstanceName="RCC"/>
</Mcu>"#,
        )
        .unwrap();
        for key in modes {
            fs::write(db_dir.join(format!("mcu/IP/{key}_Modes.xml")), b"<Modes/>").unwrap();
        }
        let db = ioc_db::load(&db_dir).unwrap();
        assert!(db.mcu_count() > 0, "临时 DB 必须已装载");
        Services {
            db,
            ..Services::offline(vec![root.to_path_buf()])
        }
    }

    fn run_inspect(
        svc: &Services,
        root: &Path,
        body: &str,
        projections: Option<Vec<String>>,
    ) -> Value {
        let path = write_ioc(root, "g5b.ioc", body);
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: false,
            projections,
        };
        inspect_ioc(svc, &args).unwrap().to_json()
    }

    #[test]
    fn inspect_loaded_db_xml_missing_is_drift_not_a_clean_projection() {
        let dir = TestDir::new("iocrs_inspect_db_io");
        let root = dir.path();
        let services = services_with_db(root, &["ADC-v1", "RCC-v1"]);
        let path = write_ioc(root, "a.ioc", &sample());
        let args = json!({"ioc_path": path});
        let control = services.dispatch(Tool::InspectIoc, args.clone()).to_json();
        assert_eq!(control["ok"], json!(true), "{control}");
        assert_eq!(control["details"]["g5b_modes_xml_missing"], json!("RUN"));
        assert_eq!(control["data"]["mcu"]["db_resolved"], json!(true));

        // Keep the already-assembled index and remove its exact record from the private fixture.
        let xml = root.join("db/mcu/STM32G474VETx.xml");
        assert!(xml.is_file());
        fs::remove_file(xml).unwrap();
        let before = snapshot(root);
        let got = services.dispatch(Tool::InspectIoc, args).to_json();
        assert_eq!(got["code"], json!("E_DB_VERSION_DRIFT"), "{got}");
        assert_eq!(got.as_object().unwrap().len(), 16);
        assert_eq!(got["ok"], json!(false));
        assert_eq!(got["judgement"], json!("not_applicable"));
        assert_eq!(got["retryable"], json!(false));
        assert_eq!(got["needs_human"], json!(true));
        assert_eq!(got["launches"], json!(0));
        assert_eq!(got["details"]["g5b_modes_xml_missing"], json!("NOT RUN"));
        assert_eq!(got["details"]["reason"], json!("db_unavailable"));
        assert_eq!(got["details"]["stage"], json!("parse"));
        assert_eq!(got["details"]["error"]["detail_code"], json!("db_unavailable"));
        assert_eq!(got["details"]["error"]["stage"], json!("parse"));
        assert_eq!(got["data"]["mcu"]["db_resolved"], json!(false));
        assert_eq!(got["data"]["mcu"].get("db_file"), Some(&Value::Null));
        assert_eq!(got["data"]["peripherals"], control["data"]["peripherals"]);
        assert!(got["issues"].as_array().unwrap().iter().any(|issue| {
            issue["severity"] == "error" && issue["code"] == "E_DB_VERSION_DRIFT"
        }));
        assert_eq!(before, snapshot(root));
    }

    #[test]
    fn inspect_db_reader_does_not_turn_internal_panic_into_environment_error() {
        #[derive(Debug, PartialEq)]
        struct BrokenInvariant;

        let dir = TestDir::new("iocrs_inspect_db_panic");
        let root = dir.path();
        let services = services_with_db(root, &["ADC-v1", "RCC-v1"]);
        let path = write_ioc(root, "a.ioc", &sample());
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().into_owned(),
            deep: false,
            projections: Some(vec!["project".into()]),
        };
        let before = snapshot(root);
        let mut calls = 0;
        // Catch only outside the shared production inspect body to verify that the
        // very same typed payload crosses the I/O error boundary unmodified.
        let observed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            inspect_with_db_reader(&services, &args, &mut |_, _| unreachable!(), |mcu| {
                calls += 1;
                assert_eq!(mcu.path(), root.join("db/mcu/STM32G474VETx.xml"));
                std::panic::panic_any(BrokenInvariant)
            })
        }));
        assert_eq!(calls, 1, "test hook must run at the resolved DB reader");
        let payload = observed.expect_err("an internal bug must not return a tool envelope");
        assert_eq!(payload.downcast_ref::<BrokenInvariant>(), Some(&BrokenInvariant));
        assert_eq!(before, snapshot(root));
    }

    #[test]
    fn g5b_empty_db_is_explicit_not_run() {
        let _dir = TestDir::new("iocrs_g5b_nodb");
        let root = _dir.path().to_path_buf();
        let svc = Services::offline(vec![root.clone()]);
        let json = run_inspect(&svc, &root, &sample(), None);
        assert_eq!(json["ok"], json!(true), "warn 不阻断");
        assert_eq!(json["judgement"], json!("pass_with_warnings"));
        assert_eq!(json["details"]["db_state"], json!("not_loaded"));
        assert_eq!(json["details"]["g5b_modes_xml_missing"], json!("NOT RUN"));
        assert!(json["details"].get("reason").is_none());
        assert!(json["details"].get("stage").is_none());
        let notes = json["notes"].as_array().unwrap();
        assert!(
            notes.iter().any(|n| n.as_str().unwrap().contains("NOT RUN")),
            "空 DB 必须在 notes 里显式 NOT RUN：{notes:?}"
        );
        // 空 DB ⇒ 不产出 modes_xml_missing（而是 NOT RUN 披露），二者不可混淆
        assert!(
            !json["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["detail_code"] == json!("modes_xml_missing"))
        );
    }

    #[test]
    fn g5b_clock_unclassified_is_warn_issue_and_separate_bucket() {
        let _dir = TestDir::new("iocrs_g5b_clock");
        let root = _dir.path().to_path_buf();
        let svc = Services::offline(vec![root.clone()]);
        let body = "#head\r\nMcu.Name=STM32G474VETx\r\nMcu.IPNb=1\r\nMcu.IP0=RCC\r\n\
                    RCC.IPParameters=HSE_VALUE,PLL1_VCO\r\nRCC.HSE_VALUE=8000000\r\n\
                    RCC.PLL1_VCO=4000000\r\nMcu.PinsNb=0\r\n";
        let json = run_inspect(&svc, &root, body, None);
        let clocks = &json["data"]["clocks"];
        assert_eq!(clocks["inputs"]["RCC.HSE_VALUE"], json!("8000000"));
        assert_eq!(clocks["unclassified"]["RCC.PLL1_VCO"], json!("4000000"));
        assert_eq!(clocks["unclassified_count"], json!(1));
        assert!(clocks["inputs"].get("RCC.PLL1_VCO").is_none());
        // warn issue：level/code/detail_code/target
        let issue = json["issues"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["detail_code"] == json!("clock_key_unclassified"))
            .expect("unclassified key 必须出 warn issue");
        assert_eq!(issue["level"], json!("warn"));
        assert_eq!(issue["severity"], json!("warn"));
        assert_eq!(issue["code"], Value::Null);
        assert_eq!(issue["target"], json!("RCC.PLL1_VCO"));
        assert_eq!(json["judgement"], json!("pass_with_warnings"));
    }

    #[test]
    fn g5b_modes_xml_missing_uses_loaded_db_differential() {
        // 对照：ADC1/RCC 的 Modes 都在 ⇒ 0 条 modes_xml_missing
        let _control_dir = TestDir::new("iocrs_g5b_modes_control");
        let control_root = _control_dir.path().to_path_buf();
        let control = services_with_db(&control_root, &["ADC-v1", "RCC-v1"]);
        let control_json = run_inspect(&control, &control_root, &sample(), None);
        assert!(
            !control_json["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["detail_code"] == json!("modes_xml_missing")),
            "对照跑不得有 modes_xml_missing：{}",
            control_json["issues"]
        );
        assert_eq!(
            control_json["details"]["g5b_modes_xml_missing"],
            json!("RUN")
        );

        // 差分：只有 ADC 的 Modes 缺失 ⇒ 只有 ADC1 出 warn
        let _dir = TestDir::new("iocrs_g5b_modes_missing");
        let root = _dir.path().to_path_buf();
        let svc = services_with_db(&root, &["RCC-v1"]);
        let json = run_inspect(&svc, &root, &sample(), None);
        let hits: Vec<&Value> = json["issues"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["detail_code"] == json!("modes_xml_missing"))
            .collect();
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0]["level"], json!("warn"));
        assert_eq!(hits[0]["code"], Value::Null);
        assert_eq!(hits[0]["target"], json!("ADC1"));
        assert!(
            hits[0]["message"]
                .as_str()
                .unwrap()
                .contains("ADC-v1_Modes.xml")
        );
        assert_eq!(json["ok"], json!(true), "warn 不阻断");
        assert_eq!(json["judgement"], json!("pass_with_warnings"));
    }

    #[test]
    fn modes_readability_is_checked_against_the_same_loaded_index() {
        let dir = TestDir::new("iocrs_g5b_modes_readability");
        let root = dir.path();
        let svc = services_with_db(root, &["ADC-v1", "RCC-v1"]);
        let ioc = write_ioc(root, "modes.ioc", &sample());
        let modes = root.join("db/mcu/IP/ADC-v1_Modes.xml");
        let original = fs::read(&modes).unwrap();
        let check = |missing: bool| {
            assert!(svc.db.modes("ADC-v1").is_some(), "keep the original index");
            let before = snapshot(root);
            let json = svc.dispatch(Tool::InspectIoc, json!({"ioc_path": ioc})).to_json();
            let hits: Vec<_> = json["issues"].as_array().unwrap().iter()
                .filter(|issue| issue["detail_code"] == "modes_xml_missing").collect();
            assert_eq!(hits.len(), usize::from(missing), "{json}");
            if missing {
                assert_eq!(hits[0]["target"], "ADC1");
                assert_eq!(hits[0]["severity"], "warn");
                assert_eq!(hits[0]["level"], "warn");
                assert_eq!(hits[0]["code"], Value::Null);
                assert_eq!(json["judgement"], "pass_with_warnings");
            }
            assert_eq!(json.as_object().unwrap().len(), 16);
            assert_eq!(json["code"], "OK");
            assert_eq!(json["ok"], true);
            assert_eq!(json["launches"], 0);
            assert_eq!(json["data"]["mcu"]["db_resolved"], true);
            assert_eq!(json["details"]["g5b_modes_xml_missing"], "RUN");
            assert_eq!(snapshot(root), before);
        };
        check(false);
        fs::remove_file(&modes).unwrap();
        check(true);
        fs::create_dir(&modes).unwrap();
        check(true);
        fs::remove_dir(&modes).unwrap();
        fs::write(&modes, original).unwrap();
        check(false);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            // This case keeps the asset present with the same pathname and
            // contents but denies a separate read handle.
            let held = fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&modes)
                .unwrap();
            assert_eq!(fs::File::open(&modes).unwrap_err().raw_os_error(), Some(32));
            // The common snapshot reads file bytes and cannot enter this case
            // while the handle is held; inspect must still classify the fault.
            let json = svc.dispatch(Tool::InspectIoc, json!({"ioc_path": ioc})).to_json();
            let hits: Vec<_> = json["issues"].as_array().unwrap().iter()
                .filter(|issue| issue["detail_code"] == "modes_xml_missing").collect();
            assert_eq!(hits.len(), 1, "{json}");
            assert_eq!(hits[0]["target"], "ADC1");
            assert_eq!(json["launches"], 0);
            drop(held);
            check(false);
        }
    }

    #[test]
    fn modes_probe_runs_once_per_used_instance_and_its_answers_decide_hits() {
        let _dir = TestDir::new("iocrs_g5b_probe");
        let root = _dir.path().to_path_buf();
        let svc = services_with_db(&root, &["ADC-v1", "RCC-v1"]);
        let path = write_ioc(&root, "probe.ioc", &sample());
        let args = InspectArgs {
            ioc_path: path.to_string_lossy().to_string(),
            deep: false,
            projections: None,
        };

        fn missing_targets(json: &Value) -> Vec<String> {
            json["issues"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|issue| issue["detail_code"] == json!("modes_xml_missing"))
                .map(|issue| issue["target"].as_str().unwrap().to_string())
                .collect()
        }

        // 真实 DB 探针：两个在用实例各调用一次，答案全部可用 ⇒ 0 条。
        let mut calls: Vec<(String, String)> = Vec::new();
        let control = inspect_ioc_with_modes_probe(&svc, &args, &mut |name, version| {
            calls.push((name.to_string(), version.to_string()));
            svc.db.modes(&format!("{name}-{version}")).is_some()
        })
        .unwrap()
        .to_json();
        assert_eq!(
            calls,
            vec![
                ("ADC".to_string(), "v1".to_string()),
                ("RCC".to_string(), "v1".to_string())
            ],
            "探针每个在用实例调用一次：{control}"
        );
        assert!(missing_targets(&control).is_empty(), "{control}");

        // 同一份 DB、同一份样本，只把 ADC 的答案改成不可用 ⇒ 只有 ADC1 出声。
        let selective = inspect_ioc_with_modes_probe(&svc, &args, &mut |name: &str, _version| {
            name != "ADC"
        })
        .unwrap()
        .to_json();
        assert_eq!(
            missing_targets(&selective),
            vec!["ADC1".to_string()],
            "{selective}"
        );
        assert_eq!(selective["ok"], json!(true), "warn 不阻断");
        assert_eq!(selective["judgement"], json!("pass_with_warnings"));
    }

    #[test]
    fn g5b_issues_are_computed_regardless_of_projection_trimming() {
        let _dir = TestDir::new("iocrs_g5b_invariance");
        let root = _dir.path().to_path_buf();
        let svc = Services::offline(vec![root.clone()]);
        let body = "#head\r\nMcu.Name=STM32G474VETx\r\nMcu.IPNb=1\r\nMcu.IP0=RCC\r\n\
                    RCC.IPParameters=HSE_VALUE,PLL1_VCO\r\nRCC.HSE_VALUE=8000000\r\n\
                    RCC.PLL1_VCO=4000000\r\nMcu.PinsNb=0\r\n";
        let full = run_inspect(&svc, &root, body, None);
        let clipped = run_inspect(&svc, &root, body, Some(vec!["mcu".to_string()]));
        let codes = |json: &Value| -> Vec<String> {
            json["issues"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| {
                    i["detail_code"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_default()
                })
                .collect()
        };
        assert_eq!(
            codes(&full),
            codes(&clipped),
            "issues 恒算，不受 projections 裁剪影响"
        );
        assert_eq!(full["ok"], clipped["ok"]);
        assert_eq!(full["code"], clipped["code"]);
        assert_eq!(full["judgement"], clipped["judgement"]);
        // 裁剪了 clocks 也必须保留 unclassified 的 warn（结论源恒算）
        assert!(
            codes(&clipped)
                .iter()
                .any(|c| c == "clock_key_unclassified")
        );
        assert!(clipped["data"].get("clocks").is_none());
    }

    #[test]
    fn g5b_new_fields_expose_oracle_shape_while_legacy_fields_stay() {
        let _dir = TestDir::new("iocrs_g5b_shape");
        let root = _dir.path().to_path_buf();
        let svc = Services::offline(vec![root.clone()]);
        let body = "#head\r\nMcu.Name=STM32G474VETx\r\nMcu.IPNb=2\r\nMcu.IP0=ADC1\r\nMcu.IP1=RCC\r\n\
                    ADC1.IPParameters=Rank,AHBFreq_Value,Dangling\r\nADC1.Rank=1\r\n\
                    ADC1.AHBFreq_Value=170000000\r\nADC1.CommonPathInternal=x\r\n\
                    RCC.IPParameters=HSE_VALUE,AHBFreq_Value\r\nRCC.HSE_VALUE=8000000\r\n\
                    RCC.AHBFreq_Value=170000000\r\nMcu.PinsNb=0\r\n";
        let json = run_inspect(&svc, &root, body, None);
        let adc = json["data"]["peripherals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["instance"] == json!("ADC1"))
            .unwrap();
        // 旧字段：G5a inv24 依赖的 declared_tokens / key_count / notable 数组都还在
        assert_eq!(adc["declared_tokens"], json!(3));
        assert_eq!(adc["key_count"], json!(2));
        assert!(adc["notable"].is_array());
        assert_eq!(adc["live_keys"], json!(2));
        assert_eq!(adc["dead_keys"], json!(1));
        assert_eq!(adc["keys"]["dead"], json!(["ADC1.CommonPathInternal"]));
        assert_eq!(adc["keys"]["writable"]["Rank"], json!("1"));
        assert_eq!(
            adc["keys"]["non_writable"]["AHBFreq_Value"],
            json!("derived")
        );
        assert_eq!(
            adc["keys"]["writable"].as_object().unwrap().len()
                + adc["keys"]["non_writable"].as_object().unwrap().len(),
            2,
            "三栏必须恰好覆盖 live_keys"
        );
        assert!(adc["notable_map"].is_object());
        assert!(adc["notable_map"].get("AHBFreq_Value").is_none());
        // 同一事实两处一致：RCC.keys.non_writable(derived) ↔ clocks.derived
        let rcc = json["data"]["peripherals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["instance"] == json!("RCC"))
            .unwrap();
        let derived_keys: Vec<&String> = rcc["keys"]["non_writable"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(_, reason)| reason.as_str() == Some("derived"))
            .map(|(name, _)| name)
            .collect();
        assert_eq!(derived_keys.len(), 1, "{derived_keys:?}");
        assert_eq!(derived_keys[0].as_str(), "AHBFreq_Value");
        assert_eq!(
            json["data"]["clocks"]["derived"]["RCC.AHBFreq_Value"],
            json!(170000000)
        );
    }


    ///
    #[test]
    fn trim_key_lists_empties_derived_but_keeps_the_count() {
        let _dir = TestDir::new("iocrs_inspect_key_lists");
        let root = _dir.path().to_path_buf();
        let mut body = String::from("#head\r\nMcu.Name=STM32G474VETx\r\nMcu.IPNb=2\r\n");
        body.push_str("Mcu.IP0=ADC1\r\nMcu.IP1=RCC\r\nMcu.PinsNb=0\r\n");
        body.push_str("RCC.IPParameters=HSE_VALUE,UnknownKey,Derived0Freq_Value\r\n");
        body.push_str("RCC.HSE_VALUE=8000000\r\nRCC.UnknownKey=x\r\n");
        for index in 0..38 {
            body.push_str(&format!("RCC.Derived{index}Freq_Value={}\r\n", 1000 + index));
        }
        body.push_str("ADC1.IPParameters=Rank\r\nADC1.Rank=1\r\n");
        let svc = Services::offline(vec![root.clone()]);
        let full = run_inspect(&svc, &root, &body, None);

        // 1) 开启明细（service 恒算的那份）：38 个派生键，一个不少
        assert_eq!(
            full["data"]["clocks"]["derived"].as_object().unwrap().len(),
            38,
            "{}",
            full["data"]["clocks"]["derived"]
        );
        assert_eq!(full["data"]["clocks"]["derived_count"], json!(38));
        assert_eq!(
            full["data"]["clocks"]["derived"]["RCC.Derived0Freq_Value"],
            json!(1000)
        );
        assert!(
            full["data"]["peripherals"][1].get("keys").is_some(),
            "未裁剪时 peripherals[].keys 必须在：{}",
            full["data"]["peripherals"]
        );
        let inputs = full["data"]["clocks"]["inputs"].clone();
        let unclassified = full["data"]["clocks"]["unclassified"].clone();

        // 2) 关闭明细：derived 清空，计数与其它栏**一个不动**
        let mut compact = full.clone();
        trim_key_lists(&mut compact);
        assert_eq!(
            compact["data"]["clocks"]["derived"],
            json!({}),
            "逐键明细关闭时 derived 必须是 {{}}"
        );
        assert_eq!(
            compact["data"]["clocks"]["derived_count"],
            json!(38),
            "derived_count 必须保留：紧凑形态的划分靠它复算"
        );
        assert_eq!(compact["data"]["clocks"]["inputs"], inputs);
        assert_eq!(compact["data"]["clocks"]["unclassified"], unclassified);
        assert_eq!(compact["data"]["clocks"]["note"], json!(DERIVED_NOTE));
        for peripheral in compact["data"]["peripherals"].as_array().unwrap() {
            assert!(peripheral.get("keys").is_none(), "{peripheral}");
            assert!(peripheral["notable_omitted"].is_number());
        }
        // 3) 裁剪只改返回量，不改结论
        assert_eq!(compact["ok"], full["ok"]);
        assert_eq!(compact["code"], full["code"]);
        assert_eq!(compact["judgement"], full["judgement"]);
        assert_eq!(compact["issues"], full["issues"]);
        // 4) 幂等，且在缺段/缺 keys 时不 panic
        let twice = {
            let mut once = compact.clone();
            trim_key_lists(&mut once);
            once
        };
        assert_eq!(twice, compact);
        let mut no_data = json!({ "ok": true });
        trim_key_lists(&mut no_data);
        assert_eq!(no_data, json!({ "ok": true }));
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn unknown_mcu_in_deep_inspect_preserves_runner_failure_and_counts() {
        use crate::runner::test_support::{FakeBehavior, FakeRunner};

        let dir = TestDir::new("iocrs_inspect_deep_mcu_unknown");
        let root = dir.path();
        let body = "#head\r\nMcu.Name=STM32ZZZ999Tx\r\nMcu.IPNb=1\r\nMcu.IP0=RCC\r\n";
        let ioc = write_ioc(root, "a.ioc", body);
        let db_dir = root.join("db");
        fs::create_dir_all(db_dir.join("mcu")).unwrap();
        fs::write(db_dir.join("mcu/STM32G474VETx.xml"), b"<Mcu/>").unwrap();
        let fake = FakeRunner::new();
        let mut services = deep_services(root, &fake);
        services.db = ioc_db::load(&db_dir).unwrap();
        let args = InspectArgs {
            ioc_path: ioc.to_string_lossy().into_owned(),
            deep: true,
            projections: None,
        };

        let db_version = services.environment.db_version.replace("DB.6.0.182".to_string());
        let before = snapshot(root);
        let blocked = inspect_ioc(&services, &args).unwrap().to_json();
        assert_eq!(blocked["code"], json!("E_ENV_VERSION_UNSUPPORTED"));
        assert_eq!(blocked["launches"], json!(0));
        assert_eq!(fake.calls(), 0);
        assert_eq!(snapshot(root), before);

        services.environment.db_version = db_version;
        fake.set_behavior(FakeBehavior::Timeout);
        let timeout = inspect_ioc(&services, &args).unwrap().to_json();
        assert_eq!(timeout["code"], json!("E_IO_TIMEOUT_CLI"));
        assert_eq!(timeout["launches"], json!(1));
        assert_eq!(fake.calls(), 1);
        assert!(timeout["data"].as_object().unwrap().is_empty());

        fake.set_behavior(FakeBehavior::Success);
        let loaded = inspect_ioc(&services, &args).unwrap().to_json();
        assert_eq!(loaded["code"], json!("E_DB_VERSION_DRIFT"));
        assert_eq!(loaded["launches"], json!(1));
        assert_eq!(fake.calls(), 2);
        assert_eq!(loaded["data"]["mcu"]["db_resolved"], json!(false));
        assert_eq!(loaded["data"]["peripherals"][0]["instance"], json!("RCC"));
        let files = loaded["artifacts"]["files"].as_array().unwrap();
        assert_eq!(files.len(), 1);
        assert!(files[0].as_str().unwrap().ends_with(".iocmcp/in/a.ioc"));
        assert_eq!(fs::read(root.join(".iocmcp/in/a.ioc")).unwrap(), body.as_bytes());
        assert_eq!(fs::read(ioc).unwrap(), body.as_bytes());
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn unreadable_db_after_deep_load_preserves_attempt_and_artifact() {
        let dir = TestDir::new("iocrs_inspect_deep_db_io");
        let root = dir.path();
        let fake = crate::runner::test_support::FakeRunner::new();
        let mut services = deep_services(root, &fake);
        services.db = services_with_db(root, &["ADC-v1", "RCC-v1"]).db;
        let body = sample();
        let ioc = write_ioc(root, "a.ioc", &body);
        fs::remove_file(root.join("db/mcu/STM32G474VETx.xml")).unwrap();
        let result = services
            .dispatch(Tool::InspectIoc, json!({"ioc_path": ioc, "deep": true}))
            .to_json();
        assert_eq!(result["code"], json!("E_DB_VERSION_DRIFT"), "{result}");
        assert_eq!(result["details"]["reason"], json!("db_unavailable"));
        assert_eq!(result["details"]["stage"], json!("parse"));
        assert_eq!(result["details"]["error"]["detail_code"], json!("db_unavailable"));
        assert_eq!(result["details"]["error"]["stage"], json!("parse"));
        assert_eq!(result["launches"], json!(1));
        assert_eq!(result["data"]["deep"]["launches"], json!(1));
        assert_eq!(fake.calls(), 1);
        let files = result["artifacts"]["files"].as_array().unwrap();
        assert_eq!(files.len(), 1);
        assert!(files[0].as_str().unwrap().ends_with(".iocmcp/in/a.ioc"));
        assert_eq!(fs::read(root.join(".iocmcp/in/a.ioc")).unwrap(), body.as_bytes());
        assert_eq!(fs::read(ioc).unwrap(), body.as_bytes());
    }

    #[test]
    fn unknown_mcu_keeps_data_shape_and_db_resolved_false() {
        let _dir = TestDir::new("iocrs_inspect_mcu_unknown");
        let root = _dir.path().to_path_buf();
        // DB 已装载，但不含样本的型号（AAA.xml 只是让 mcu_count>0）
        let db_dir = root.join("db");
        fs::create_dir_all(db_dir.join("mcu")).unwrap();
        fs::write(db_dir.join("mcu/AAA.xml"), b"<Mcu/>").unwrap();
        let svc = Services {
            db: ioc_db::load(&db_dir).unwrap(),
            ..Services::offline(vec![root.clone()])
        };
        let body = "#head\r\nMcu.Name=STM32ZZZ999Tx\r\nMcu.IPNb=2\r\n\
                    Mcu.IP0=ADC1\r\nMcu.IP1=RCC\r\nMcu.PinsNb=1\r\nMcu.Pin0=PA0-WKUP\r\n\
                    PA0-WKUP.Signal=GPIO_Input\r\n\
                    ADC1.IPParameters=Rank\r\nADC1.Rank=1\r\n\
                    RCC.IPParameters=HSE_VALUE\r\nRCC.HSE_VALUE=8000000\r\n";
        let json = run_inspect(&svc, &root, body, None);

        // 五元组（错误码/message 沿用既有漂移口径，不新增码）
        assert_eq!(json["ok"], json!(false), "{json}");
        assert_eq!(json["code"], json!("E_DB_VERSION_DRIFT"));
        assert_eq!(json["needs_human"], json!(true));
        assert_eq!(json["judgement"], json!("not_applicable"));
        assert_eq!(json["launches"], json!(0));
        assert!(json["details"].get("reason").is_none());
        assert!(json["details"].get("stage").is_none());
        assert!(json["message"]
            .as_str()
            .unwrap()
            .contains("MCU \"STM32ZZZ999Tx\" 在本地 DB 中未找到"));

        // data 照常：peripherals 按 Mcu.IP<k> 出条目（顺序即声明序）
        let instances: Vec<&str> = json["data"]["peripherals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["instance"].as_str().unwrap())
            .collect();
        assert_eq!(instances, vec!["ADC1", "RCC"], "{}", json["data"]["peripherals"]);
        for peripheral in json["data"]["peripherals"].as_array().unwrap() {
            assert!(peripheral["ip"].is_null(), "{peripheral}");
            assert!(peripheral["modes_file"].is_null(), "{peripheral}");
        }
        // mcu 子对象：db_resolved=false 是机器可读的"没解析到"
        assert_eq!(json["data"]["mcu"]["db_resolved"], json!(false));
        assert_eq!(json["data"]["mcu"].get("db_file"), Some(&Value::Null));
        assert_eq!(json["data"]["mcu"]["name"], json!("STM32ZZZ999Tx"));
        assert_eq!(json["data"]["mcu"]["unknown"], json!(false), "有名字只是认不出，不是空名");
        // pins/clocks 也是键投影
        assert_eq!(json["data"]["pins"].as_array().unwrap().len(), 1);
        assert_eq!(
            json["data"]["clocks"]["derived"].as_object().unwrap().len(),
            0
        );
        // modes_xml_missing 无 <IP> 定义 ⇒ NOT RUN，不能报成"0 条缺失"
        assert_eq!(json["details"]["db_state"], json!("loaded"));
        assert_eq!(json["details"]["g5b_modes_xml_missing"], json!("NOT RUN"));
        assert!(
            !json["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|issue| issue["detail_code"] == json!("modes_xml_missing")),
            "{}",
            json["issues"]
        );
        // issues 里必须有那条 error（结论由它抬起），且 note 披露"未经参数库校验"
        let mcu_issue = json["issues"]
            .as_array()
            .unwrap()
            .iter()
            .find(|issue| issue["code"] == json!("E_DB_VERSION_DRIFT"))
            .expect("mcu_unknown 必须是 error issue");
        assert_eq!(mcu_issue["level"], json!("error"));
        assert_eq!(mcu_issue["severity"], json!("error"));
        let notes: Vec<&str> = json["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|note| note.as_str().unwrap())
            .collect();
        assert!(
            notes.iter().any(|note| note.contains("未经参数库校验")),
            "{notes:?}"
        );
    }

    #[test]
    fn g4b_patch_landing_mapping_is_unique_and_has_teeth() {
        const SRC: &str = include_str!("inspect.rs");
        // 只看生产部分，避免测试代码里的字面量污染计数。
        let prod = SRC.split("mod tests").next().unwrap_or(SRC);
        fn defs(src: &str, name: &str) -> usize {
            src.match_indices(&format!("fn {name}(")).count()
        }
        fn calls(src: &str, name: &str) -> usize {
            src.match_indices(&format!("{name}(")).count()
        }
        let mapped = [
            ("peripherals_block", 1usize, 2usize),
            ("pins_block", 1, 2),
            ("clocks_block", 1, 2),
            ("prefix_block", 1, 3),
        ];
        for (name, want_defs, min_calls) in mapped {
            assert_eq!(defs(prod, name), want_defs, "{name} definition count");
            assert!(calls(prod, name) >= min_calls, "{name} call sites");
        }
        assert!(prod.contains("resolve_mcu("), "inspect must resolve MCU through the DB seam");
        // 负控：扫描器对重复定义必须报错，否则这条检查是恒真的。
        let forged = "fn peripherals_block() {}\nfn peripherals_block() {}\n";
        assert_eq!(defs(forged, "peripherals_block"), 2, "scanner must see the forged twin");
    }

}
