//! R5 测试夹具（仅 `cfg(test)`）：规范 `.ioc`、唯一临时工程、整树快照。
//!
//! 「零落盘」判据用整树快照（路径 + 内容 sha256）比较，而不是只看目标文件：
//! 目录被创建、临时文件残留、备份/回执多写都会被抓到。

use ioc_core::{IocFile, Parser};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SERIAL: AtomicU64 = AtomicU64::new(0);

/// 系统 temp 下的一级独有工程根（绝对、无 `..`）。
pub(crate) fn temp_project(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "iocrs-r5-{tag}-{}-{serial}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("create temp project");
    root
}

/// 写一份 CubeMX 规范字节的 `.ioc`（固定注释头 + CRLF + 读入序）。
pub(crate) fn write_canonical_ioc(path: &Path) -> Vec<u8> {
    let mut file = IocFile::new();
    file.insert("Mcu.IPNb".to_string(), "0".to_string());
    file.insert("Mcu.Name".to_string(), "STM32G474VETx".to_string());
    file.insert("Mcu.PinsNb".to_string(), "0".to_string());
    let bytes = file.to_bytes();
    // 自证：这份夹具必须是规范字节，否则 apply 的论域断言无法作为正例。
    let parsed = IocFile::parse(&bytes, Parser::Strict).expect("strict parse fixture");
    assert_eq!(parsed.to_bytes(), bytes, "fixture must round-trip");
    std::fs::write(path, &bytes).expect("write fixture ioc");
    bytes
}

/// 整树快照：`(相对路径, 内容 sha256)`，按路径排序。目录本身也记录（`""`）。
pub(crate) fn snapshot(root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

fn walk(root: &Path, directory: &Path, out: &mut Vec<(String, String)>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .expect("read snapshot directory")
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    entries.sort();
    for path in entries {
        let relative = path
            .strip_prefix(root)
            .expect("entry under root")
            .to_string_lossy()
            .replace('\\', "/");
        if path.is_dir() {
            out.push((format!("{relative}/"), String::new()));
            walk(root, &path, out);
        } else {
            let bytes = std::fs::read(&path).expect("read snapshot file");
            out.push((relative, ioc_core::sha256::sha256_hex(&bytes)));
        }
    }
}

/// 一条最小合法变更（原样回显；本批不归一化、不展开）。
pub(crate) fn sample_changes() -> serde_json::Value {
    serde_json::json!([{"kind": "ip_param", "ip": "ADC1", "param": "Resolution", "value": "3"}])
}

/// 与生产同一算法的 `plan_id`（唯一实现是 `ioc_txn::addr`）。
pub(crate) fn plan_id_for(ioc_path: &Path, source_sha256: &str, changes: &serde_json::Value) -> String {
    let posix = ioc_path.to_string_lossy().replace('\\', "/");
    let input = ioc_txn::addr::NormalizedPlanInput::from_normalized(&posix, source_sha256, changes)
        .expect("normalize plan input");
    ioc_txn::addr::plan_id(&input).expect("plan id")
}

/// 一份满足 `CheckedPlanPayload` 记录域的最小 plan payload（测试用；绑到给定字节）。
pub(crate) fn plan_payload(
    ioc_path: &Path,
    source_sha256: &str,
    changes: &serde_json::Value,
) -> serde_json::Value {
    let posix = ioc_path.to_string_lossy().replace('\\', "/");
    let plan_id = plan_id_for(ioc_path, source_sha256, changes);
    serde_json::json!({
        "plan_id": plan_id,
        "ioc_path": posix,
        "source_sha256": source_sha256,
        "changes_echo": changes,
        "target_sha256": serde_json::Value::Null,
        "expanded_steps": [],
        "notes": ["测试夹具"],
        "predicted_changes": {"added": {}, "removed": {}, "changed": {}, "token_changed": {}},
    })
}
