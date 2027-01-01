//! DB 目录指纹 —— 缓存新鲜度的唯一依据（B2 修复批次 D1）。
//!
//! QA-B2 §1.2 实测：`load_with_cache` 原先只校验缓存 `schema` 字符串，**DB 内容
//! 改动 / 增删 XML / touch 都不会触发重建**，索引会一直持有陈旧路径与计数。
//!
//! 本模块从数据库的**实际文件系统状态**计算指纹，而不是从缓存自身内容：
//! 对 `mcu`、`mcu/IP`、`mcu/config`、`plugins/clock` 四个目录递归收集
//! `相对路径 | 文件大小 | mtime_ns`，**排序后拼接**取 SHA-256。只 `stat`、
//! 不打开/解析任何 XML，因此能捕捉四类变化：
//!
//! 1. 改文件内容（size 或 mtime 变）；
//! 2. 新增文件（清单多一条）；
//! 3. 删除文件（清单少一条）；
//! 4. touch 但内容不变（mtime 变）。
//!
//! 指纹计算本身的耗时单独返回，供 `xtask bench` 披露（D4）。

use crate::sha256::sha256_hex;
use std::fmt::Write;
use std::fs::Metadata;
use std::ops::Range;
use std::path::Path;
use std::time::{Instant, UNIX_EPOCH};

/// 参与指纹的两个 DB 根：`mcu` 全树（含 `IP` / `config` 及任何其他子目录）
/// 与 `plugins/clock` 全树。
///
/// 注意：**不是**分别列 `mcu`、`mcu/IP`、`mcu/config`——那会让 `mcu/IP` 与
/// `mcu/config` 下的每个文件被 stat 两次（一次经 `mcu` 递归、一次经自身），
/// 实测把指纹从 ~0.15 s 推到 ~0.33 s，叠加到冷装载后擦破 1 s 门禁。
/// 这里一次遍历 `mcu` 全树即可覆盖全部子目录（含未来新增的子目录）。
///
/// # 已知盲区（D1-R，边界 §2.5 主理人裁定：接受为已知限制）
///
/// 指纹 = `相对路径 | 文件大小 | mtime_ns`，**不含内容哈希**。因此
/// 「文件大小与 mtime 都不变、只有内容变了」的场景（手动编辑后还原时间戳、
/// `rsync -a` 一类保留时间戳的复制）**不会被检测到**，缓存仍判有效（`is_cached=true`）。
///
/// **零实害的前提（硬约束）**：缓存 JSON 只存 `schema/fingerprint/counts/keys/paths`，
/// **不承载 XML 内容语义**——`from_json` 重建的 `Mcu.ips` / `Modes.params` 为空，
/// `DbIndex::mcu_ips()` / `modes_info()` 每次都按需 `read_head` 重读文件，读到的是最新内容。
/// 漏检只让 `is_cached` 偏乐观，不产出陈旧数据。
///
/// ⚠️ **一旦 `cache::from_json` 开始填充 `ips` / `modes` 等内容字段，必须立刻把
/// 指纹升级为内容哈希**（否则该限制瞬间变成实害：缓存会返回陈旧语义）。
/// 该前提由 `DbIndex::mcu_ips` 的懒加载实现 + `tests::cache_rebuild_leaves_ips_empty_and_mcu_ips_rereads_file`
/// 单测共同锁住。
pub const FINGERPRINT_ROOTS: [&str; 2] = ["mcu", "plugins/clock"];

/// 完整 v2 条目存入同一个 arena；范围始终包含 `路径|size|mtime` 的全部字节。
/// 不能分别比较路径/数值字段：路径本身可能含 `|`，lossy 路径也可能相同。
#[derive(Debug, Clone, Default)]
pub(crate) struct FingerprintEntries {
    bytes: String,
    ranges: Vec<Range<usize>>,
}

impl FingerprintEntries {
    fn push(&mut self, path: &Path, size: u64, modified: u128) {
        let start = self.bytes.len();
        let relative = path.to_string_lossy();
        // Match whole-path to_string_lossy().replace('\\', "/"), including a literal
        // backslash in a Unix filename. Do not rebuild from lossy components.
        let mut parts = relative.split('\\');
        self.bytes.push_str(parts.next().unwrap_or_default());
        for part in parts {
            self.bytes.push('/');
            self.bytes.push_str(part);
        }
        write!(&mut self.bytes, "|{size}|{modified}").expect("writing to String");
        self.ranges.push(start..self.bytes.len());
    }

    fn digest(mut self) -> String {
        self.ranges.sort_unstable_by(|a, b| self.bytes[a.clone()].cmp(&self.bytes[b.clone()]));
        // sha256_hex accepts one slice. Keep that API and the exact join semantics,
        // rather than adding a second SHA implementation or a trailing newline.
        let mut joined = String::with_capacity(self.bytes.len() + self.ranges.len().saturating_sub(1));
        for (index, range) in self.ranges.into_iter().enumerate() {
            if index != 0 {
                joined.push('\n');
            }
            joined.push_str(&self.bytes[range]);
        }
        sha256_hex(joined.as_bytes())
    }
}

fn mtime_ns(meta: &std::fs::Metadata) -> u128 {
    // 少数文件系统无 mtime 时退化为 0（确定性哨兵），保证同一状态两次计算一致。
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// 枚举属性同时供索引与 v2 指纹使用；不重新按完整路径 stat。
///
/// `DirEntry::file_type` 不跟随符号链接；只递归真实目录，目录链接（含环）视为
/// 一个叶子。`metadata` 同样不跟随链接，指纹记录链接自身而非目标，保持 v2
/// 的行为。Windows 两者使用目录枚举自带的属性；其他平台仅叶子需要 metadata。
/// 枚举失败仍按旧行为跳过；叶子 metadata 失败由调用方记为 v2 哨兵。
/// `walk_files` 本身不排序以便索引与指纹共享一次枚举；所有对外路径清单与
/// 指纹条目在最终消费前各自排序。
pub(crate) fn walk_files(
    dir: &Path,
    depth: usize,
    visit: &mut impl FnMut(&Path, usize, Option<&Metadata>),
) {
    let Ok(reader) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in reader.flatten() {
        let path = entry.path();
        match entry.file_type() {
            Ok(kind) if kind.is_dir() && !kind.is_symlink() => {
                walk_files(&path, depth + 1, visit);
            }
            Ok(_) => {
                let metadata = entry.metadata().ok();
                visit(&path, depth, metadata.as_ref());
            }
            Err(_) => {
                // file_type 不可用时仍只信任不跟随链接的 DirEntry metadata。
                let metadata = entry.metadata().ok();
                if metadata.as_ref().is_some_and(|m| m.is_dir() && !m.is_symlink()) {
                    walk_files(&path, depth + 1, visit);
                } else {
                    visit(&path, depth, metadata.as_ref());
                }
            }
        }
    }
}

/// `path` is already relative to the DB root (or the original path when the
/// prefix could not be stripped). The index can borrow that same native slice.
pub(crate) fn push_entry(
    entries: &mut FingerprintEntries,
    path: &Path,
    metadata: Option<&Metadata>,
) {
    let (size, modified) = metadata
        .map(|m| (m.len(), mtime_ns(m)))
        .unwrap_or((u64::MAX, 0));
    entries.push(path, size, modified);
}

pub(crate) fn digest_entries(entries: FingerprintEntries) -> String {
    entries.digest()
}

/// 计算 DB 内容指纹。返回 `(sha256_hex, 耗时微秒)`。
///
/// `db_root` 不存在时返回全零输入对应的摘要（确定性，不 panic）——调用方
/// 会在 `load` 阶段单独返回 `MissingRoot`。
pub fn db_fingerprint(db_root: &Path) -> (String, u128) {
    let started = Instant::now();
    let mut entries = FingerprintEntries::default();
    for root in FINGERPRINT_ROOTS {
        let base = db_root.join(root);
        walk_files(&base, 0, &mut |path, _depth, metadata| {
            push_entry(&mut entries, path.strip_prefix(db_root).unwrap_or(path), metadata);
        });
    }
    let digest = digest_entries(entries);
    (digest, started.elapsed().as_micros())
}

/// 只返回指纹字符串（不关心耗时）。
pub fn fingerprint_of(db_root: &Path) -> String {
    db_fingerprint(db_root).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::thread::sleep;
    use std::time::Duration;

    #[test]
    fn arena_matches_complete_v2_string_bytes_and_join_boundaries() {
        let rows = [
            ("plugins/clock/z.xml", 2, 7),
            ("mcu/a", 9, 10),
            ("mcu/a|!", 1, 2),
            ("mcu/a", 10, 3),
            ("mcu/a", 2, 3),
            ("mcu/back\\slash\n非ASCII.xml", u64::MAX, 0),
        ];
        let mut arena = FingerprintEntries::default();
        let mut expected = Vec::new();
        for (name, size, modified) in rows {
            let path = Path::new(name);
            let relative = path.to_string_lossy().replace('\\', "/");
            expected.push(format!("{relative}|{size}|{modified}"));
            arena.push(path, size, modified);
            assert_eq!(&arena.bytes[arena.ranges.last().unwrap().clone()], expected.last().unwrap());
        }
        expected.sort();
        assert_eq!(arena.digest(), sha256_hex(expected.join("\n").as_bytes()));
        assert_eq!(FingerprintEntries::default().digest(), sha256_hex(b""));
        let mut single = FingerprintEntries::default();
        single.push(Path::new("mcu/a"), 1, 2);
        assert_eq!(single.digest(), sha256_hex(b"mcu/a|1|2"));
        assert!(expected.iter().position(|s| s.starts_with("mcu/a|!|")).unwrap()
            < expected.iter().position(|s| s == "mcu/a|9|10").unwrap(),
            "a path-first comparator would reverse this pair");
    }

    #[cfg(unix)]
    #[test]
    fn invalid_unicode_uses_whole_path_lossy_bytes_before_full_entry_sort() {
        use std::os::unix::ffi::OsStringExt;
        let mut arena = FingerprintEntries::default();
        let mut expected = Vec::new();
        for (bytes, size) in [(b"mcu/\xff.xml".to_vec(), 2), (b"mcu/\xfe.xml".to_vec(), 10)] {
            let path = std::path::PathBuf::from(std::ffi::OsString::from_vec(bytes));
            let relative = path.to_string_lossy().replace('\\', "/");
            expected.push(format!("{relative}|{size}|0"));
            arena.push(&path, size, 0);
        }
        expected.sort();
        assert_eq!(arena.digest(), sha256_hex(expected.join("\n").as_bytes()));
    }

    fn make_tree(root: &Path) {
        fs::create_dir_all(root.join("mcu/IP")).unwrap();
        fs::create_dir_all(root.join("mcu/config")).unwrap();
        fs::create_dir_all(root.join("plugins/clock")).unwrap();
        fs::write(root.join("mcu/AAA.xml"), b"<Mcu/>").unwrap();
        fs::write(root.join("mcu/BBB.xml"), b"<Mcu/>").unwrap();
    }

    #[test]
    fn same_state_same_fingerprint() {
        let root = std::env::temp_dir().join("iocrs_fp_stable");
        let _ = fs::remove_dir_all(&root);
        make_tree(&root);
        let a = fingerprint_of(&root);
        let b = fingerprint_of(&root);
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn content_change_invalidates() {
        let root = std::env::temp_dir().join("iocrs_fp_content");
        let _ = fs::remove_dir_all(&root);
        make_tree(&root);
        let before = fingerprint_of(&root);
        fs::write(root.join("mcu/AAA.xml"), b"<Mcu><IP/></Mcu>").unwrap();
        let after = fingerprint_of(&root);
        assert_ne!(before, after, "content change must invalidate");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn add_and_delete_invalidate() {
        let root = std::env::temp_dir().join("iocrs_fp_addel");
        let _ = fs::remove_dir_all(&root);
        make_tree(&root);
        let before = fingerprint_of(&root);
        fs::write(root.join("mcu/NEW.xml"), b"<Mcu/>").unwrap();
        let added = fingerprint_of(&root);
        assert_ne!(before, added, "new file must invalidate");
        fs::remove_file(root.join("mcu/BBB.xml")).unwrap();
        let deleted = fingerprint_of(&root);
        assert_ne!(added, deleted, "deleted file must invalidate");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn touch_without_content_change_invalidates() {
        let root = std::env::temp_dir().join("iocrs_fp_touch");
        let _ = fs::remove_dir_all(&root);
        make_tree(&root);
        let before = fingerprint_of(&root);
        // 重写同样内容但在 mtime 粒度之后，确保 mtime 变化。
        sleep(Duration::from_millis(20));
        fs::write(root.join("mcu/AAA.xml"), b"<Mcu/>").unwrap();
        let after = fingerprint_of(&root);
        assert_ne!(before, after, "mtime touch must invalidate");
        let _ = fs::remove_dir_all(&root);
    }
}
