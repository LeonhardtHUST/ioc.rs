//! MCU XML index for a caller-supplied local database.

use crate::xmlutil;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `db/mcu/` 顶层 XML 里**不是设备**的三个已核定索引行。
///
pub const NON_DEVICE_STEMS: [&str; 3] = ["families", "compatibility", "rules"];

/// 该 stem 是否属于 [`NON_DEVICE_STEMS`]（精确大小写）。
pub(crate) fn is_non_device_name(name: &str) -> bool {
    NON_DEVICE_STEMS.contains(&name)
}

/// 括号族名 stem 不是具体设备名，不进入尾 x 候选集。
///
pub(crate) fn is_family_stem(stem: &str) -> bool {
    stem.contains('(') || stem.contains(')')
}

/// 按需解析 `<IP>` 的读取上限（与历史 [`crate::DbIndex::mcu_ips`] 完全一致）。
pub(crate) const LAZY_IPS_HEAD: usize = 65_536;

/// `<IP Name=... Version=... InstanceName=... ClockEnableMode=... />` 的一条。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McuIp {
    pub name: String,
    pub version: String,
    pub instance: String,
    pub clock_mode: String,
}

/// Direct declaration used to select a device's Modes and Configs documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McuIpConfig {
    pub instance: String,
    pub name: String,
    pub version: String,
    pub config_file: Option<String>,
}

/// Validate the full MCU XML and list only direct `<IP>` declarations of its root.
/// Unlike the lazy header index, this can be used as positive proof before skipping Configs.
pub fn parse_ip_configs(document: &[u8]) -> Result<Vec<McuIpConfig>, String> {
    let text = std::str::from_utf8(document).map_err(|error| error.to_string())?;
    let xml = roxmltree::Document::parse(text).map_err(|error| error.to_string())?;
    let root = xml.root_element();
    if root.tag_name().name() != "Mcu" {
        return Err("MCU XML root must be Mcu".into());
    }
    Ok(root
        .children()
        .filter(|node| node.has_tag_name("IP"))
        .filter_map(|node| {
            Some(McuIpConfig {
                instance: node.attribute("InstanceName")?.into(),
                name: node.attribute("Name").unwrap_or_default().into(),
                version: node.attribute("Version").unwrap_or_default().into(),
                config_file: node
                    .attribute("ConfigFile")
                    .filter(|value| !value.is_empty())
                    .map(String::from),
            })
        })
        .collect())
}

/// 一个 MCU 定义文件。
#[derive(Debug, Clone, Default)]
pub struct Mcu {
    /// 文件名 stem，也是 `Mcu.Name` 的取值形态（如 `STM32G474VETx`）。
    pub name: String,
    pub path: PathBuf,
    /// 从文件头抽取的 `<IP>` 定义（首次装载时抽样解析；完整解析走 [`parse_mcu_ips`]）。
    pub ips: Vec<McuIp>,
}

/// 目录计数的「顶层 / 递归」两列。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirCounts {
    pub top_files: usize,
    pub top_xml: usize,
    pub recursive_files: usize,
    pub recursive_xml: usize,
}

/// 确定性递归统计一个目录（排序后遍历，跨平台顺序稳定）。
pub fn count_dir(dir: &Path) -> DirCounts {
    let mut counts = DirCounts::default();
    walk_counts(dir, 0, &mut counts);
    counts
}

fn walk_counts(dir: &Path, depth: usize, counts: &mut DirCounts) {
    let Ok(reader) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = reader
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    entries.sort();
    for path in entries {
        let is_xml = path.extension().and_then(|s| s.to_str()) == Some("xml");
        if path.is_dir() {
            walk_counts(&path, depth + 1, counts);
        } else {
            counts.recursive_files += 1;
            if is_xml {
                counts.recursive_xml += 1;
            }
            if depth == 0 {
                counts.top_files += 1;
                if is_xml {
                    counts.top_xml += 1;
                }
            }
        }
    }
}

/// 顶层 XML 路径（按文件名排序）。
pub fn top_xml_paths(dir: &Path) -> Vec<PathBuf> {
    let Ok(reader) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = reader
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| {
            p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("xml")
        })
        .collect();
    out.sort();
    out
}

/// 从 XML（通常是文件头）抽取 `<IP ...>` 定义。
///
/// **D2**：元素起点由 [`xmlutil::find_tag_outside`] 定位（跳过注释 / CDATA / PI），
/// 标签终点由 [`xmlutil::find_tag_end`] 取（引号内的 `>` 不算），因此注释或 CDATA
/// 里的 `<IP Name="GHOST"/>` 不会被当作真实实例，属性值含 `>` 也不会截断标签。
pub fn parse_mcu_ips(bytes: &[u8]) -> Vec<McuIp> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = xmlutil::find_tag_outside(&bytes[cursor..], b"<IP") {
        let start = cursor + rel;
        let after = start + 3;
        match bytes.get(after) {
            Some(&c) if c.is_ascii_whitespace() || c == b'/' || c == b'>' => {}
            None => break,
            _ => {
                // `<IPConfigs>` 之类，跳过这个片段继续找。
                cursor = after;
                continue;
            }
        }
        let Some(end_rel) = xmlutil::find_tag_end(&bytes[after..]) else {
            break;
        };
        let end = after + end_rel;
        let attrs = xmlutil::parse_attrs(&bytes[after..end]);
        out.push(McuIp {
            name: xmlutil::attr(&attrs, "Name").unwrap_or("").to_string(),
            version: xmlutil::attr(&attrs, "Version").unwrap_or("").to_string(),
            instance: xmlutil::attr(&attrs, "InstanceName").unwrap_or("").to_string(),
            clock_mode: xmlutil::attr(&attrs, "ClockEnableMode").unwrap_or("").to_string(),
        });
        cursor = end + 1;
    }
    out
}

/// 展开括号族名：`STM32G474V(B-C-E)Tx` → `STM32G474VBTx` / `…VCTx` / `…VETx`。
///
/// 括号组可有多组，按出现顺序递归展开为笛卡尔积；组内用 `-` 分隔候选。
/// 不读 XML、不看目录：具体名全集只由已装载 stem 推导。无括号、括号不成对或
/// 空组时返回空集合（该 stem 仍可被精确命中，但不贡献具体别名）。
pub(crate) fn expand_stem(stem: &str) -> Vec<String> {
    let mut out = Vec::new();
    expand_recursive(stem.to_string(), &mut out);
    out.sort();
    out.dedup();
    out
}

fn expand_recursive(current: String, out: &mut Vec<String>) {
    let Some(open) = current.find('(') else {
        out.push(current);
        return;
    };
    let Some(close_rel) = current[open..].find(')') else {
        out.push(current);
        return;
    };
    let close = open + close_rel;
    let tokens: Vec<String> = current[open + 1..close]
        .split('-')
        .filter(|token| !token.is_empty())
        .map(str::to_string)
        .collect();
    if tokens.is_empty() {
        return;
    }
    let prefix = current[..open].to_string();
    let suffix = current[close + 1..].to_string();
    for token in tokens {
        expand_recursive(format!("{prefix}{token}{suffix}"), out);
    }
}

/// 具体展开名 → 物理 stem（多个 stem ⇒ 同一具体名对应多条路径，歧义）。
///
/// 只收录带括号的 stem 展开出的具体名；实体 stem 由精确查找覆盖。惰性构建，
/// 不参与缓存序列化，因此 v2 缓存字节与计数不变。
#[derive(Debug, Clone, Default)]
pub(crate) struct McuAliases {
    expanded: BTreeMap<String, Vec<String>>,
}

impl McuAliases {
    pub(crate) fn targets(&self, name: &str) -> Option<&[String]> {
        self.expanded.get(name).map(Vec::as_slice)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&String, &Vec<String>)> {
        self.expanded.iter()
    }
}

/// 从已装载 stem 构建具体名索引。三个非设备行不参与展开。
pub(crate) fn alias_index(mcus: &BTreeMap<String, Mcu>) -> McuAliases {
    let mut expanded: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for stem in mcus.keys() {
        if is_non_device_name(stem) || !stem.contains('(') {
            continue;
        }
        for concrete in expand_stem(stem) {
            if concrete == *stem || is_non_device_name(&concrete) {
                continue;
            }
            expanded.entry(concrete).or_default().push(stem.clone());
        }
    }
    for stems in expanded.values_mut() {
        stems.sort();
        stems.dedup();
    }
    McuAliases { expanded }
}

/// 按需解析已定位 MCU 的 `<IP>`：索引里已装载的直接克隆，否则读文件头。
///
/// 与 [`crate::DbIndex::mcu_ips`] 同一口径，但不再按名字二次解析，
/// 因此不会把已解析路径交给兼容入口的大小写不敏感查找。
pub(crate) fn lazy_ips(mcu: &Mcu) -> Vec<McuIp> {
    if !mcu.ips.is_empty() {
        mcu.ips.clone()
    } else {
        parse_mcu_ips(&xmlutil::read_head(&mcu.path, LAZY_IPS_HEAD))
    }
}

/// 建 MCU 索引：`文件名 stem -> Mcu`。
///
/// `head_limit` 是每份 XML 的读取上限（字节）。只取文件头而非完整 DOM，
/// 是「首次装载 < 1 s」（FR-P0-04）的关键；完整解析由 [`parse_mcu_ips`] 按需提供。
pub fn index_mcus(mcu_dir: &Path, head_limit: usize) -> BTreeMap<String, Mcu> {
    index_from_paths(&top_xml_paths(mcu_dir), head_limit)
}

/// 从已收集好的路径建索引（不再 stat 目录，配合 [`scan_db_tree`] 一次遍历）。
pub fn index_from_paths(paths: &[PathBuf], head_limit: usize) -> BTreeMap<String, Mcu> {
    let mut out = BTreeMap::new();
    for path in paths {
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        // head_limit == 0 ⇒ 首次装载只读目录、不打开任何 XML。
        let ips = if head_limit == 0 {
            Vec::new()
        } else {
            let head = xmlutil::read_head(path, head_limit);
            parse_mcu_ips(&head)
        };
        out.insert(
            stem.to_string(),
            Mcu {
                name: stem.to_string(),
                path: path.clone(),
                ips,
            },
        );
    }
    out
}

/// 一次遍历 DB 得到的全部「顶层 / 递归」计数与四类索引路径。
///
/// `mcu/` 与 `plugins/clock/` 各枚举一次，使用 DirEntry 属性而不逐项
/// `path.is_dir()`。最终路径排序不依赖枚举顺序，重复索引键仍由排序靠后的路径覆盖。
#[derive(Debug, Clone, Default)]
pub struct DbTree {
    pub mcu_top: DirCounts,
    pub mcu_rec: DirCounts,
    pub ip: DirCounts,
    pub config: DirCounts,
    pub clock: DirCounts,
    pub mcu_top_xml: Vec<PathBuf>,
    pub modes_xml: Vec<PathBuf>,
    pub configs_xml: Vec<PathBuf>,
    pub clock_xml: Vec<PathBuf>,
    /// v2 fingerprint entries collected during the same DirEntry traversal.
    pub(crate) fingerprint_entries: crate::fingerprint::FingerprintEntries,
    /// Compact relative paths, expanded only for an index build or strict guard.
    pending_paths: PendingPaths,
    /// 本次遍历遇到链接/重解析点，或叶子元数据读取失败。
    ///
    /// v2 指纹只记录链接自身，而旧索引 walker 会跟随目录链接；这类 DB 的旧缓存
    /// 可能含有本次遍历看不到的后代路径，命中时必须再做严格路径/计数校验。
    /// 无链接的普通树语义与旧 walker 一致，命中走指纹快速路径即可。
    pub(crate) guard_required: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Bucket {
    Mcu,
    Ip,
    Config,
}

#[derive(Debug, Clone, Copy)]
enum IndexKind {
    Mcu,
    Modes,
    Configs,
    Clock,
}

#[derive(Debug, Clone, Default)]
struct PendingPaths {
    bytes: String,
    ranges: Vec<(IndexKind, std::ops::Range<usize>)>,
    // Lossy names cannot reconstruct an actual filesystem path. Keep the original
    // only for those exceptional entries; fingerprint lossy rules remain separate.
    non_unicode: Vec<(IndexKind, PathBuf)>,
}

impl PendingPaths {
    fn push(&mut self, kind: IndexKind, path: &Path, relative: Option<&Path>) {
        if let Some(relative) = relative.and_then(Path::to_str) {
            let start = self.bytes.len();
            self.bytes.push_str(relative);
            self.ranges.push((kind, start..self.bytes.len()));
        } else {
            self.non_unicode.push((kind, path.to_path_buf()));
        }
    }
}

impl DbTree {
    fn push_index_path(&mut self, kind: IndexKind, path: PathBuf) {
        match kind {
            IndexKind::Mcu => &mut self.mcu_top_xml,
            IndexKind::Modes => &mut self.modes_xml,
            IndexKind::Configs => &mut self.configs_xml,
            IndexKind::Clock => &mut self.clock_xml,
        }.push(path);
    }

    /// Expand only this scan's saved paths, with the original global Path ordering.
    /// No filesystem calls: a cache miss never performs a second directory walk.
    pub(crate) fn materialize_paths(&mut self, db_root: &Path) {
        self.materialize_unsorted_paths(db_root);
        self.mcu_top_xml.sort();
        self.modes_xml.sort();
        self.configs_xml.sort();
        self.clock_xml.sort();
    }

    /// Preserve native paths but defer duplicate-key selection to the index builder.
    pub(crate) fn materialize_unsorted_paths(&mut self, db_root: &Path) {
        let pending = std::mem::take(&mut self.pending_paths);
        for (kind, range) in pending.ranges {
            let relative = &pending.bytes[range];
            let mut path = PathBuf::with_capacity(db_root.as_os_str().len() + 1 + relative.len());
            path.push(db_root);
            path.push(relative);
            self.push_index_path(kind, path);
        }
        for (kind, path) in pending.non_unicode {
            self.push_index_path(kind, path);
        }
    }
}

fn add_recursive(counts: &mut DirCounts, is_xml: bool) {
    counts.recursive_files += 1;
    if is_xml {
        counts.recursive_xml += 1;
    }
}

/// 该条目是否需要缓存命中时的严格校验。
///
/// 链接（含 Windows 目录 reparse point）会让旧 walker 的索引包含链接后代，
/// 而新 walker 按叶子处理并只把链接自身写进 v2 指纹；元数据读取失败时新旧
/// walker 都可能留下 `u64::MAX|0` 哨兵，同样无法只凭指纹证明索引一致。
fn entry_requires_guard(metadata: Option<&std::fs::Metadata>) -> bool {
    let Some(metadata) = metadata else {
        return true;
    };
    if metadata.is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn walk_mcu(db_root: &Path, dir: &Path, tree: &mut DbTree) {
    crate::fingerprint::walk_files(dir, 0, &mut |path, depth, metadata| {
        tree.guard_required |= entry_requires_guard(metadata);
        let is_xml = path.extension().and_then(|s| s.to_str()) == Some("xml");
        let relative = path.strip_prefix(db_root).ok();
        crate::fingerprint::push_entry(&mut tree.fingerprint_entries, relative.unwrap_or(path), metadata);
        add_recursive(&mut tree.mcu_rec, is_xml);
        if depth == 0 {
            tree.mcu_top.top_files += 1;
            if is_xml {
                tree.mcu_top.top_xml += 1;
                tree.pending_paths.push(IndexKind::Mcu, path, relative);
            }
        }
        let first_child = match relative {
            Some(relative) => relative.components().nth(1), // past `mcu`
            None => path.strip_prefix(dir).unwrap_or(path).components().next(),
        };
        let bucket = match first_child {
            Some(std::path::Component::Normal(name)) if depth > 0 && name == "IP" => Bucket::Ip,
            Some(std::path::Component::Normal(name)) if depth > 0 && name == "config" => Bucket::Config,
            _ => Bucket::Mcu,
        };
        match bucket {
            Bucket::Ip => {
                add_recursive(&mut tree.ip, is_xml);
                if depth == 1 {
                    tree.ip.top_files += 1;
                    if is_xml {
                        tree.ip.top_xml += 1;
                    }
                }
                if is_xml {
                    tree.pending_paths.push(IndexKind::Modes, path, relative);
                }
            }
            Bucket::Config => {
                add_recursive(&mut tree.config, is_xml);
                if depth == 1 {
                    tree.config.top_files += 1;
                    if is_xml {
                        tree.config.top_xml += 1;
                    }
                }
                if is_xml {
                    tree.pending_paths.push(IndexKind::Configs, path, relative);
                }
            }
            Bucket::Mcu => {}
        }
    });
}

fn walk_clock(db_root: &Path, dir: &Path, tree: &mut DbTree) {
    crate::fingerprint::walk_files(dir, 0, &mut |path, depth, metadata| {
        tree.guard_required |= entry_requires_guard(metadata);
        let is_xml = path.extension().and_then(|s| s.to_str()) == Some("xml");
        let relative = path.strip_prefix(db_root).ok();
        crate::fingerprint::push_entry(&mut tree.fingerprint_entries, relative.unwrap_or(path), metadata);
        add_recursive(&mut tree.clock, is_xml);
        if depth == 0 {
            tree.clock.top_files += 1;
            if is_xml {
                tree.clock.top_xml += 1;
            }
        }
        if is_xml {
            tree.pending_paths.push(IndexKind::Clock, path, relative);
        }
    });
}

/// 单次扫描整个 DB：`mcu/` 树 + `plugins/clock/` 树，产出全部计数与索引路径。
pub fn scan_db_tree(db_root: &Path) -> DbTree {
    let mut tree = scan_db_tree_compact(db_root);
    tree.materialize_paths(db_root);
    tree
}

/// Cache scan retains exact relative index paths without per-file PathBuf clones
/// or index sorting. Counts, guard and v2 entries still cover the same two trees.
pub(crate) fn scan_db_tree_compact(db_root: &Path) -> DbTree {
    let mut tree = DbTree::default();
    walk_mcu(db_root, &db_root.join("mcu"), &mut tree);
    walk_clock(db_root, &db_root.join("plugins").join("clock"), &mut tree);
    tree
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_scan_defers_paths_and_materializes_without_another_walk() {
        let root = std::env::temp_dir().join(format!("iocrs_compact_scan_{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        for name in ["mcu/IP/z", "mcu/config/z", "plugins/clock/z"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }
        for name in ["mcu/B.xml", "mcu/A.xml", "mcu/IP/z/ADC-v1_Modes.xml",
            "mcu/config/z/ADC_Configs.xml", "plugins/clock/z/STM32.xml", "plugins/clock/STM32.xml"] {
            std::fs::write(root.join(name), b"<Root/>").unwrap();
        }
        let eager = scan_db_tree(&root);
        let mut compact = scan_db_tree_compact(&root);
        assert!(compact.mcu_top_xml.is_empty());
        assert!(compact.modes_xml.is_empty());
        assert!(compact.configs_xml.is_empty());
        assert!(compact.clock_xml.is_empty());
        assert_eq!(compact.pending_paths.ranges.len(), 6);
        assert_eq!(compact.mcu_rec, eager.mcu_rec);
        assert_eq!(compact.clock, eager.clock);
        assert!(!compact.guard_required);
        let baseline_digest = crate::fingerprint::fingerprint_of(&root);
        for spelling in [root.join("."), root.join("mcu").join("..")] {
            let alias = scan_db_tree(&spelling);
            assert_eq!(alias.ip, eager.ip);
            assert_eq!(alias.config, eager.config);
            assert_eq!(alias.modes_xml.len(), eager.modes_xml.len());
            assert_eq!(alias.configs_xml.len(), eager.configs_xml.len());
            assert_eq!(crate::fingerprint::digest_entries(alias.fingerprint_entries), baseline_digest);
        }
        std::fs::remove_dir_all(&root).unwrap();
        // The scan owns all paths. Even a removed DB cannot make materialization
        // re-enumerate, restat, or silently omit an entry on a cache miss.
        compact.materialize_paths(&root);
        assert_eq!(compact.mcu_top_xml, eager.mcu_top_xml);
        assert_eq!(compact.modes_xml, eager.modes_xml);
        assert_eq!(compact.configs_xml, eager.configs_xml);
        assert_eq!(compact.clock_xml, eager.clock_xml);
        compact.materialize_paths(&root);
        assert_eq!(compact.clock_xml, eager.clock_xml, "materialization is idempotent");
    }

    #[cfg(unix)]
    #[test]
    fn compact_paths_keep_invalid_unicode_and_literal_backslashes_losslessly() {
        use std::os::unix::ffi::OsStringExt;
        let root = Path::new("db");
        let paths = [
            root.join(PathBuf::from(std::ffi::OsString::from_vec(b"mcu/IP/\xff/ADC-v1_Modes.xml".to_vec()))),
            root.join("mcu/IP/back\\slash/ADC-v1_Modes.xml"),
        ];
        let mut tree = DbTree::default();
        for path in &paths {
            tree.pending_paths.push(IndexKind::Modes, path, path.strip_prefix(root).ok());
        }
        assert_eq!(tree.pending_paths.non_unicode.len(), 1);
        assert_eq!(tree.pending_paths.ranges.len(), 1);
        tree.materialize_paths(root);
        let mut expected = paths.to_vec();
        expected.sort();
        assert_eq!(tree.modes_xml, expected);
    }

    #[test]
    fn parse_mcu_ips_extracts_attributes() {
        let xml = br#"<Root><IP Name="ADC" Version="aditf2_v1_1_Cube" InstanceName="ADC1" ClockEnableMode="BUS"/><IPConfigs/><IP Name="TIM" Version="v1" InstanceName="TIM6"/></Root>"#;
        let ips = parse_mcu_ips(xml);
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[0].instance, "ADC1");
        assert_eq!(ips[0].clock_mode, "BUS");
        assert_eq!(ips[1].instance, "TIM6");
    }

    #[test]
    fn dir_counts_keep_top_and_recursive_separate() {
        let tmp = std::env::temp_dir().join("iocrs_db_count_test");
        let _ = std::fs::create_dir_all(tmp.join("sub"));
        std::fs::write(tmp.join("a.xml"), b"<A/>").unwrap();
        std::fs::write(tmp.join("defines"), b"x").unwrap();
        std::fs::write(tmp.join("sub/b.xml"), b"<B/>").unwrap();
        let c = count_dir(&tmp);
        assert_eq!(c.top_files, 2);
        assert_eq!(c.top_xml, 1);
        assert_eq!(c.recursive_files, 3);
        assert_eq!(c.recursive_xml, 2);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
