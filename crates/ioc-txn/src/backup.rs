//! 最小可用的事务产物（R5 服务层第一批）：sha256 去重备份 + 回执落盘。
//!
//! 目录安全：`ensure_directory` 逐段检查祖先（普通目录、无 symlink/reparse）后
//! `create_dir_all`，再复检一次；只接受绝对路径。它**不是** S1/S2 授权——
//! 授权仍由服务层 `ioc_core::guard` 判定。

use serde_json::Value;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

/// 工程工作目录名（S7 既有布局）：`<源文件父目录>/.iocmcp/`。
pub const WORKDIR_NAME: &str = ".iocmcp";
/// 备份与（后续批次的）journal 共用目录（S7 既有子目录）。
pub const BACKUP_DIR_NAME: &str = ".iocbak";
/// 回执目录（S7 既有子目录）。
pub const RECEIPT_DIR_NAME: &str = "receipts";
pub const PLANS_DIR_NAME: &str = "plans";

/// 单个 `.ioc` 备份的读取上限：与 plan 记录一致的 8 MiB 工程界，不是业务承诺。
pub(crate) const MAX_BACKUP_SCAN_BYTES: u64 = 8 * 1024 * 1024;
static TEMP_SERIAL: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum ArtifactError {
    #[error("path must be an absolute path without `..`: {path}")]
    InvalidPath { path: PathBuf },
    #[error("ancestor is not a plain directory (link/reparse rejected): {path}")]
    NotPlainDirectory { path: PathBuf },
    #[error("source is not a regular file: {path}")]
    NotRegularFile { path: PathBuf },
    #[error("sha256 must be 64 lowercase hex characters: {0}")]
    InvalidSha256(String),
    #[error("{operation} failed at {path}: {source}")]
    Io {
        operation: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

fn io_error(operation: &'static str, path: &Path, source: io::Error) -> ArtifactError {
    ArtifactError::Io {
        operation,
        path: path.to_path_buf(),
        source,
    }
}

/// 显式 UTC 秒；调用方（服务层）不用它做授权，只用于命名与 TTL。
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub fn utc_stamp(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Howard Hinnant `civil_from_days`：1970-01-01 起的日数 → (YYYY, MM, DD)。
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// `<源文件父目录>/.iocmcp`；不创建目录。
pub fn workdir_for(ioc_path: &Path) -> Result<PathBuf, ArtifactError> {
    if !ioc_path.is_absolute()
        || ioc_path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(ArtifactError::InvalidPath {
            path: ioc_path.to_path_buf(),
        });
    }
    let parent = ioc_path
        .parent()
        .ok_or_else(|| ArtifactError::InvalidPath {
            path: ioc_path.to_path_buf(),
        })?;
    Ok(parent.join(WORKDIR_NAME))
}

/// 逐段核对祖先为普通目录（无 symlink/reparse），再 `create_dir_all`，再复检。
pub fn ensure_directory(path: &Path) -> Result<(), ArtifactError> {
    check_plain_chain(path)?;
    fs::create_dir_all(path).map_err(|error| io_error("create directory", path, error))?;
    check_plain_chain(path)
}

fn check_plain_chain(path: &Path) -> Result<(), ArtifactError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(ArtifactError::InvalidPath {
            path: path.to_path_buf(),
        });
    }
    let mut current = PathBuf::new();
    for part in path.components() {
        current.push(part.as_os_str());
        if matches!(part, Component::Prefix(_)) {
            continue;
        }
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // 还不存在：等到 create_dir_all 之后由第二次复检覆盖。
                return Ok(());
            }
            Err(error) => return Err(io_error("ancestor metadata", &current, error)),
        };
        if metadata.file_type().is_symlink() || is_reparse(&metadata) || !metadata.is_dir() {
            return Err(ArtifactError::NotPlainDirectory { path: current });
        }
    }
    Ok(())
}

fn is_reparse(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        let _ = metadata;
        false
    }
}

///
/// 12 位小写 hex 前缀既可作 `rollback_ioc` 入参，也用于 journal 记录的反查。
pub fn backup_id_of(bytes: &[u8]) -> String {
    ioc_core::sha256::sha256_hex(bytes)[..12].to_string()
}

/// 按 `backup_id` 在 `.iocbak/*.ioc` 中反查真实备份（内容寻址，不读 mtime）。
///
/// 逐个文件重算 sha256 取前缀比较；单个坏/超限备份不影响其他候选（与
/// [`backup_source`] 的去重扫描同口径）。目录不存在返回 `Ok(None)`。
pub fn find_backup_by_id(
    storage: &Path,
    backup_id: &str,
) -> Result<Option<PathBuf>, ArtifactError> {
    if !is_lower_hex_12(backup_id) {
        return Err(ArtifactError::InvalidSha256(backup_id.to_string()));
    }
    if !storage.is_dir() {
        return Ok(None);
    }
    let mut names: Vec<PathBuf> = fs::read_dir(storage)
        .map_err(|error| io_error("list backups", storage, error))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("ioc"))
        .collect();
    names.sort();
    for path in names {
        let Some(candidate) = read_backup_candidate(&path) else {
            continue;
        };
        if ioc_core::sha256::sha256_hex(&candidate)[..12] == *backup_id {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

fn is_lower_hex_12(text: &str) -> bool {
    text.len() == 12
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// 一次备份的结果。`created=false` 表示命中了同内容（sha 相同）的既有备份。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    pub path: PathBuf,
    pub created: bool,
}

/// 把 `bytes`（`sha` 为其 sha256）备份到 `<workdir>/.iocbak/`，按内容去重。
///
/// 调用方必须持有该工程的事务锁（本批 `apply_changes` 如此）；本函数不做锁。
pub fn backup_source(
    source: &Path,
    bytes: &[u8],
    sha: &str,
    workdir: &Path,
    now: u64,
) -> Result<Backup, ArtifactError> {
    if !is_lower_hex_64(sha) {
        return Err(ArtifactError::InvalidSha256(sha.to_string()));
    }
    let metadata =
        fs::symlink_metadata(source).map_err(|error| io_error("source metadata", source, error))?;
    if !metadata.is_file() {
        return Err(ArtifactError::NotRegularFile {
            path: source.to_path_buf(),
        });
    }
    let storage = workdir.join(BACKUP_DIR_NAME);
    ensure_directory(&storage)?;
    if let Some(existing) = find_by_sha(&storage, sha)? {
        return Ok(Backup {
            path: existing,
            created: false,
        });
    }
    let stem = source
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or("ioc");
    let stamp = utc_stamp(now);
    let mut seq = next_sequence(&storage, &stamp, stem)?;
    loop {
        let leaf = storage.join(format!("{stamp}-{seq:03}-{stem}.ioc"));
        if leaf.symlink_metadata().is_ok() {
            seq = next_backup_sequence(&storage, seq)?;
            continue;
        }
        match write_atomic(&leaf, bytes) {
            Ok(()) => {
                return Ok(Backup {
                    path: leaf,
                    created: true,
                })
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                // 并发写者在同一个名字上抢先：内容相同则复用，不同则换下一个序号。
                if let Some(existing) = find_by_sha(&storage, sha)? {
                    return Ok(Backup {
                        path: existing,
                        created: false,
                    });
                }
                seq = next_backup_sequence(&storage, seq)?;
            }
            Err(error) => return Err(io_error("write backup", &leaf, error)),
        }
    }
}

fn find_by_sha(storage: &Path, sha: &str) -> Result<Option<PathBuf>, ArtifactError> {
    let mut names: Vec<PathBuf> = fs::read_dir(storage)
        .map_err(|error| io_error("list backups", storage, error))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("ioc"))
        .collect();
    names.sort();
    for path in names {
        let Some(candidate) = read_backup_candidate(&path) else { continue };
        if ioc_core::sha256::sha256_hex(&candidate) == sha {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

fn read_backup_candidate(path: &Path) -> Option<Vec<u8>> {
    let ordinary = |m: &fs::Metadata| m.is_file() && !is_reparse(m) && m.len() <= MAX_BACKUP_SCAN_BYTES;
    if !ordinary(&fs::symlink_metadata(path).ok()?) { return None; }
    let file = File::open(path).ok()?;
    if !ordinary(&file.metadata().ok()?) { return None; }
    let mut bytes = Vec::new();
    file.take(MAX_BACKUP_SCAN_BYTES + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= MAX_BACKUP_SCAN_BYTES).then_some(bytes)
}

fn next_backup_sequence(storage: &Path, value: u32) -> Result<u32, ArtifactError> {
    value.checked_add(1).ok_or_else(|| io_error("allocate backup", storage,
        io::Error::other("daily backup sequence exhausted")))
}

fn next_sequence(storage: &Path, stamp: &str, stem: &str) -> Result<u32, ArtifactError> {
    let suffix = format!("-{stem}.ioc");
    let mut max_seq = 0u32;
    for entry in fs::read_dir(storage).map_err(|error| io_error("list backups", storage, error))? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(&format!("{stamp}-")) || !name.ends_with(&suffix) {
            continue;
        }
        let middle = &name[stamp.len() + 1..name.len() - suffix.len()];
        if let Ok(seq) = middle.parse::<u32>() {
            max_seq = max_seq.max(seq);
        }
    }
    next_backup_sequence(storage, max_seq)
}

/// 一次回执落盘的结果。`created=false` 表示同名回执已存在（零写）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptWrite {
    pub path: PathBuf,
    pub created: bool,
}

/// 原子写 `<receipts_dir>/<cache_key>.json`；已存在则零写复用。
pub fn write_receipt(
    receipts_dir: &Path,
    cache_key: &str,
    record: &Value,
) -> Result<ReceiptWrite, ArtifactError> {
    if !is_lower_hex_64(cache_key) {
        return Err(ArtifactError::InvalidSha256(cache_key.to_string()));
    }
    ensure_directory(receipts_dir)?;
    let leaf = receipts_dir.join(format!("{cache_key}.json"));
    if leaf.symlink_metadata().is_ok() {
        return Ok(ReceiptWrite {
            path: leaf,
            created: false,
        });
    }
    let bytes = serde_json::to_vec_pretty(record).map_err(|error| ArtifactError::Io {
        operation: "encode receipt",
        path: leaf.clone(),
        source: io::Error::other(error),
    })?;
    match write_atomic(&leaf, &bytes) {
        Ok(()) => Ok(ReceiptWrite {
            path: leaf,
            created: true,
        }),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(ReceiptWrite {
            path: leaf,
            created: false,
        }),
        Err(error) => Err(io_error("write receipt", &leaf, error)),
    }
}

/// 同目录临时文件 + `rename` 原子替换；目标已是**同名目录**时返回 `AlreadyExists`。
///
/// 这不是 no-clobber：调用方已先做去重判断，且写备份/回执都在工程锁内。
fn write_atomic(leaf: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = leaf.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "leaf has no parent directory")
    })?;
    let file_name = leaf
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "leaf is not UTF-8"))?;
    let serial = TEMP_SERIAL.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let temp = parent.join(format!(".{file_name}.{}.{serial}.{nanos}.tmp", std::process::id()));
    let write = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()
    })();
    if let Err(error) = write {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    if let Ok(metadata) = fs::symlink_metadata(leaf) {
        if metadata.is_dir() {
            let _ = fs::remove_file(&temp);
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
    }
    match fs::rename(&temp, leaf) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&temp);
            Err(error)
        }
    }
}

fn is_lower_hex_64(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let nanos = now_secs();
        let serial = TEMP_SERIAL.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "iocrs-txn-backup-{tag}-{}-{serial}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create temp root");
        root
    }

    #[test]
    fn utc_stamp_matches_civil_calendar() {
        assert_eq!(utc_stamp(0), "19700101T000000Z");
        assert_eq!(utc_stamp(1_767_225_600), "20260101T000000Z"); // 2026-01-01T00:00:00Z
        assert_eq!(utc_stamp(1_767_225_601), "20260101T000001Z");
        assert_eq!(utc_stamp(951_782_400), "20000229T000000Z"); // 闰日
    }

    #[test]
    fn backup_is_content_addressed_and_deduplicated() {
        let root = temp_root("dedupe");
        let source = root.join("a.ioc");
        let bytes = b"#h\r\nMcu.Name=X\r\n";
        fs::write(&source, bytes).unwrap();
        let sha = ioc_core::sha256::sha256_hex(bytes);
        let workdir = root.join(WORKDIR_NAME);
        let first = backup_source(&source, bytes, &sha, &workdir, 1_767_225_600).unwrap();
        assert!(first.created);
        assert!(first.path.file_name().unwrap().to_string_lossy().starts_with("20260101T000000Z-001-a.ioc"));
        assert_eq!(fs::read(&first.path).unwrap(), bytes);
        let second = backup_source(&source, bytes, &sha, &workdir, 1_767_225_700).unwrap();
        assert!(!second.created, "同 sha 必须复用");
        assert_eq!(second.path, first.path);
        assert_eq!(fs::read_dir(workdir.join(BACKUP_DIR_NAME)).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn backup_rejects_bad_sha_and_missing_source() {
        let root = temp_root("reject");
        let workdir = root.join(WORKDIR_NAME);
        let missing = root.join("missing.ioc");
        assert!(matches!(
            backup_source(&missing, b"x", &"a".repeat(64), &workdir, 0),
            Err(ArtifactError::Io { .. })
        ));
        let source = root.join("a.ioc");
        fs::write(&source, b"x").unwrap();
        assert!(matches!(
            backup_source(&source, b"x", "not-a-sha", &workdir, 0),
            Err(ArtifactError::InvalidSha256(_))
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn receipt_write_is_idempotent() {
        let root = temp_root("receipt");
        let receipts = root.join(WORKDIR_NAME).join(RECEIPT_DIR_NAME);
        let key = "b".repeat(64);
        let record = serde_json::json!({"schema": "iocrs-receipt-v1", "receipt_sha256": key});
        let first = write_receipt(&receipts, &key, &record).unwrap();
        assert!(first.created);
        assert_eq!(serde_json::from_slice::<Value>(&fs::read(&first.path).unwrap()).unwrap(), record);
        let second = write_receipt(&receipts, &key, &record).unwrap();
        assert!(!second.created);
        assert_eq!(second.path, first.path);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ensure_directory_rejects_relative_and_parent_segments() {
        assert!(matches!(
            ensure_directory(Path::new("relative/dir")),
            Err(ArtifactError::InvalidPath { .. })
        ));
        let root = temp_root("chain");
        assert!(matches!(
            ensure_directory(&root.join("a").join("..").join("b")),
            Err(ArtifactError::InvalidPath { .. })
        ));
        let _ = fs::remove_dir_all(&root);
    }
}
