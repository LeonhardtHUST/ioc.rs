//! Local XML index for explicitly supplied MCU, modes, configuration, clock and compatibility data.
//! Top-level XML, top-level file and recursive file counts are distinct.

pub mod cache;
pub mod clock;
pub mod compat;
pub mod configs;
pub mod fingerprint;
pub mod mcu;
pub mod modes;
pub mod paths;
mod release;
pub mod sha256;
pub mod xmlutil;

pub use clock::ClockTree;
pub use compat::Compatibility;
pub use configs::Configs;
pub use mcu::Mcu;
pub use modes::Modes;
pub use paths::{DEFAULT_DB_ROOT, DbPaths};
pub use release::{DbRelease, ReleaseError};

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;
use thiserror::Error;

/// 首次装载**不打开任何 XML**：只读目录建文件名索引（FR-P0-04「< 1 s」）。
/// XML 内容由 [`DbIndex::mcu_ips`] 按需解析。
const HEAD_LIMIT: usize = 0;

/// DB 规模的「顶层 / 递归」两列统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DbStats {
    pub mcu_top_files: usize,
    pub mcu_top_xml: usize,
    pub mcu_recursive_files: usize,
    pub mcu_recursive_xml: usize,
    pub modes_files: usize,
    pub modes_xml: usize,
    pub configs_top_files: usize,
    pub configs_top_xml: usize,
    pub configs_recursive_files: usize,
    pub configs_recursive_xml: usize,
    pub clocks_top_files: usize,
    pub clocks_top_xml: usize,
    pub clocks_recursive_files: usize,
    pub clocks_recursive_xml: usize,
    pub compatibility_found: bool,
}

/// MCU 引用的命中方式（顺序固定：精确 → 展开实名 → 唯一尾 `x`/`X`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McuResolveKind {
    /// 精确 stem（大小写敏感）。
    Exact,
    /// 括号族名展开出的具体名（如 `STM32G474VETx` → `STM32G474V(B-C-E)Tx`）。
    Expanded,
    /// 去尾 `x`/`X` 后唯一物理路径（如 `STM32G474VET`）。
    TailX,
}

/// 已解析的 MCU。生命周期绑定到 [`DbIndex`]；[`ResolvedMcu::ips`] 按需读
/// 该设备自己的 XML，不再按名字二次解析。
#[derive(Debug, Clone, Copy)]
pub struct ResolvedMcu<'a> {
    kind: McuResolveKind,
    mcu: &'a Mcu,
}

impl<'a> ResolvedMcu<'a> {
    pub fn kind(&self) -> McuResolveKind {
        self.kind
    }

    pub fn mcu(&self) -> &'a Mcu {
        self.mcu
    }

    /// 物理 stem（`Mcu.Name` 的精确形态）。
    pub fn name(&self) -> &'a str {
        &self.mcu.name
    }

    pub fn path(&self) -> &'a Path {
        &self.mcu.path
    }

    /// 与 [`DbIndex::mcu_ips`] 同一懒读取口径。
    pub fn ips(&self) -> Vec<mcu::McuIp> {
        mcu::lazy_ips(self.mcu)
    }

    /// Read the resolved XML now, distinguishing I/O failure from no `<IP>` entries.
    /// This is still a bounded, permissive header scan, not full XML validation.
    pub fn try_ips(&self) -> std::io::Result<Vec<mcu::McuIp>> {
        let head = xmlutil::read_head_checked(self.path(), mcu::LAZY_IPS_HEAD)?;
        Ok(mcu::parse_mcu_ips(&head))
    }
}

/// DB 索引门面。
#[derive(Debug, Clone, Default)]
pub struct DbIndex {
    mcus: BTreeMap<String, Mcu>,
    modes_map: BTreeMap<String, Modes>,
    configs_map: BTreeMap<String, Configs>,
    clocks: BTreeMap<String, ClockTree>,
    compatibility: Compatibility,
    stats: DbStats,
    load_micros: u128,
    /// 是否由 `mcuindex.json` 等价缓存重建（决定 FR-P0-04 的计时口径）。
    from_cache: bool,
    /// 指纹计算耗时（微秒）—— D1 的失效检测成本，由 `xtask bench` 披露（D4）。
    fingerprint_micros: u128,
    /// 构造期 DB 根（P5/B1）。`load` / `load_with_cache` / `cache::from_json`
    /// 都设置；[`DbIndex::default`] 为 `None`，由 [`DbPaths::from_db`] 区分。
    root: Option<PathBuf>,
    /// 具体展开名索引：首次非精确解析时从 `mcus` 惰性构建，**不进缓存**。
    aliases: OnceLock<mcu::McuAliases>,
}

impl DbIndex {
    /// 从缓存重建（供 `cache::from_json` 使用，不扩大公开面）。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        mcus: BTreeMap<String, Mcu>,
        modes_map: BTreeMap<String, Modes>,
        configs_map: BTreeMap<String, Configs>,
        clocks: BTreeMap<String, ClockTree>,
        compatibility: Compatibility,
        stats: DbStats,
        load_micros: u128,
        root: Option<PathBuf>,
    ) -> DbIndex {
        DbIndex {
            mcus,
            modes_map,
            configs_map,
            clocks,
            compatibility,
            stats,
            load_micros,
            from_cache: true,
            fingerprint_micros: 0,
            root,
            aliases: OnceLock::new(),
        }
    }
}

/// `ioc-db` 统一错误类型。
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DbError {
    #[error("db root not found: {0}")]
    MissingRoot(String),
    #[error("db directory not found: {0}")]
    MissingDir(String),
    #[error("io error: {0}")]
    Io(String),
}

/// 装载 DB 索引。DB 根目录不存在时返回 [`DbError::MissingRoot`]；
/// 单个子目录缺失只留空索引，不整体失败（CI 上可能只有部分 DB 资产）。
/// 成功时把 `db_root` 记入 [`DbIndex::root`]（P5/B1）；该行为不改变旧签名与
/// 旧错误语义，子目录容忍规则也不变（完整性校验由装配点用 [`DbPaths`] 显式做）。
pub fn load(db_root: &Path) -> Result<DbIndex, DbError> {
    let started = Instant::now();
    if !db_root.is_dir() {
        return Err(DbError::MissingRoot(db_root.display().to_string()));
    }
    let tree = mcu::scan_db_tree(db_root);
    Ok(index_from_tree(db_root, tree, started, IndexOrder::Sorted))
}

#[derive(Clone, Copy)]
enum IndexOrder {
    Sorted,
    Unsorted,
}

fn stem_key(path: &Path) -> Option<String> {
    path.file_stem()?.to_str().map(str::to_owned)
}

/// The sorted builder inserts in Path order and overwrites repeated keys. In
/// the ordinary cache miss, compare only colliding native paths and move the
/// winning PathBuf, independent of directory enumeration or lossy JSON paths.
/// Equal paths take the last input, like the stable sort followed by overwrite.
fn index_unsorted<T>(
    paths: Vec<PathBuf>,
    key_of: impl Fn(&Path) -> Option<String>,
    path_of: impl Fn(&T) -> &Path,
    item: impl Fn(String, PathBuf) -> T,
) -> BTreeMap<String, T> {
    use std::collections::btree_map::Entry;
    let mut index = BTreeMap::new();
    for path in paths {
        let Some(key) = key_of(&path) else { continue };
        match index.entry(key) {
            Entry::Vacant(entry) => {
                let value = item(entry.key().clone(), path);
                entry.insert(value);
            }
            Entry::Occupied(mut entry) if path.as_path() >= path_of(entry.get()) => {
                let value = item(entry.key().clone(), path);
                entry.insert(value);
            }
            Entry::Occupied(_) => {}
        }
    }
    index
}

/// 路径、计数与指纹来自同一次扫描；缓存 miss 不再重新遍历 DB。
fn index_from_tree(
    db_root: &Path,
    tree: mcu::DbTree,
    started: Instant,
    order: IndexOrder,
) -> DbIndex {
    let mcu_dir = db_root.join("mcu");
    let (mcus, modes_map, configs_map, clocks) = match order {
        IndexOrder::Sorted => (
            mcu::index_from_paths(&tree.mcu_top_xml, HEAD_LIMIT),
            modes::index_from_paths(&tree.modes_xml),
            configs::index_from_paths(&tree.configs_xml),
            clock::index_from_paths(&tree.clock_xml),
        ),
        IndexOrder::Unsorted => {
            const { assert!(HEAD_LIMIT == 0) };
            (
                index_unsorted(tree.mcu_top_xml, stem_key, |m: &Mcu| &m.path, |name, path| {
                    Mcu { name, path, ips: Vec::new() }
                }),
                index_unsorted(
                    tree.modes_xml,
                    |path| Some(modes::file_key(path.file_name()?.to_str()?)),
                    |m: &Modes| &m.path,
                    |key, path| Modes { key, path, params: Vec::new() },
                ),
                index_unsorted(
                    tree.configs_xml,
                    |path| Some(configs::file_key(path.file_name()?.to_str()?)),
                    |c: &Configs| &c.path,
                    |key, path| Configs { key, path, sections: Vec::new() },
                ),
                index_unsorted(tree.clock_xml, stem_key, |c: &ClockTree| &c.path, |key, path| {
                    ClockTree { key, path, node_types: Vec::new() }
                }),
            )
        }
    };
    let compatibility = compat::load(&mcu_dir.join("compatibility.xml"));

    let stats = DbStats {
        mcu_top_files: tree.mcu_top.top_files,
        mcu_top_xml: tree.mcu_top.top_xml,
        mcu_recursive_files: tree.mcu_rec.recursive_files,
        mcu_recursive_xml: tree.mcu_rec.recursive_xml,
        modes_files: tree.ip.top_files,
        modes_xml: tree.ip.top_xml,
        configs_top_files: tree.config.top_files,
        configs_top_xml: tree.config.top_xml,
        configs_recursive_files: tree.config.recursive_files,
        configs_recursive_xml: tree.config.recursive_xml,
        clocks_top_files: tree.clock.top_files,
        clocks_top_xml: tree.clock.top_xml,
        clocks_recursive_files: tree.clock.recursive_files,
        clocks_recursive_xml: tree.clock.recursive_xml,
        compatibility_found: compatibility.path.is_some(),
    };

    DbIndex {
        mcus,
        modes_map,
        configs_map,
        clocks,
        compatibility,
        stats,
        load_micros: started.elapsed().as_micros(),
        from_cache: false,
        fingerprint_micros: 0,
        root: Some(db_root.to_path_buf()),
        aliases: OnceLock::new(),
    }
}

/// **生产路径**：优先从 `mcuindex.json` 等价缓存重建索引（毫秒级，FR-P0-04）。
///
/// **D1 缓存失效（QA-B2 §1.2）**：先按 DB 目录的**实际文件系统状态**算指纹
/// （[`fingerprint::db_fingerprint`]：四目录递归 `rel|size|mtime_ns` 排序后 SHA-256），
/// 与缓存里的 `fingerprint` 比对；**不等即重建并重写缓存**。四类变化都会失效：
/// 改内容（size/mtime 变）、新增文件、删除文件、touch 但内容不变（mtime 变）。
/// 旧 v1 缓存无 `fingerprint` 字段，同样判为不匹配而重建。
///
/// 缓存缺失/损坏时退化为全量 `load`，并顺手写一份缓存（写失败不影响读取，
/// 例如只读 runner）。缓存只存路径清单与计数，不复制 DB 产物。
///
/// 命中快速路径只信 v2 指纹：无链接的普通树与旧 walker 的遍历语义一致，
/// 不会出现「指纹相同但旧缓存多出链接后代」的情形。只有本次扫描遇到链接/
/// 重解析点或元数据失败（[`mcu::DbTree::guard_required`]）时，才额外执行
/// [`cache_matches_tree`] 做严格路径/键/计数校验。
///
/// 严格校验旧缓存：v2 指纹只含文件元数据，旧 walker 会跟随目录链接，因此
/// 旧缓存可能带着本次遍历看不到的链接后代路径。比较排序后的路径清单、
/// 派生键、索引大小与全部计数后再接受命中。
fn cache_matches_tree(db_root: &Path, bytes: &[u8], tree: &mcu::DbTree) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return false;
    };
    let mcus = mcu::index_from_paths(&tree.mcu_top_xml, HEAD_LIMIT);
    let modes = modes::index_from_paths(&tree.modes_xml);
    let configs = configs::index_from_paths(&tree.configs_xml);
    let clocks = clock::index_from_paths(&tree.clock_xml);
    let paths = [
        ("mcu_paths", mcus.values().map(|item| &item.path).collect::<Vec<_>>()),
        ("mode_paths", modes.values().map(|item| &item.path).collect::<Vec<_>>()),
        ("config_paths", configs.values().map(|item| &item.path).collect::<Vec<_>>()),
        ("clock_paths", clocks.values().map(|item| &item.path).collect::<Vec<_>>()),
    ];
    for (key, expected_paths) in paths {
        let mut expected: Vec<String> = expected_paths
            .iter()
            .map(|path| {
                path.strip_prefix(db_root)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        expected.sort();
        let Some(actual) = value.get(key).and_then(|v| v.as_array()) else {
            return false;
        };
        let actual: Option<Vec<String>> = actual
            .iter()
            .map(|item| item.as_str().map(str::to_string))
            .collect();
        if actual.as_deref() != Some(expected.as_slice()) {
            return false;
        }
    }
    for (key, expected) in [
        ("mcu_keys", mcus.keys().cloned().collect::<Vec<_>>()),
        ("mode_keys", modes.keys().cloned().collect::<Vec<_>>()),
        ("config_keys", configs.keys().cloned().collect::<Vec<_>>()),
        ("clock_keys", clocks.keys().cloned().collect::<Vec<_>>()),
    ] {
        let Some(actual) = value.get(key).and_then(|v| v.as_array()) else {
            return false;
        };
        let actual: Option<Vec<String>> = actual
            .iter()
            .map(|item| item.as_str().map(str::to_string))
            .collect();
        if actual.as_deref() != Some(expected.as_slice()) {
            return false;
        }
    }
    let sizes = value.get("index_sizes");
    if [
        ("mcu", mcus.len()),
        ("modes", modes.len()),
        ("configs", configs.len()),
        ("clock", clocks.len()),
    ]
    .into_iter()
    .any(|(key, expected)| sizes.and_then(|v| v.get(key)).and_then(|v| v.as_u64()) != Some(expected as u64))
    {
        return false;
    }
    let expected_counts = [
        ("mcu", tree.mcu_top.top_files, tree.mcu_top.top_xml, tree.mcu_rec.recursive_files, tree.mcu_rec.recursive_xml),
        ("modes", tree.ip.top_files, tree.ip.top_xml, tree.ip.recursive_files, tree.ip.recursive_xml),
        ("configs", tree.config.top_files, tree.config.top_xml, tree.config.recursive_files, tree.config.recursive_xml),
        ("clock", tree.clock.top_files, tree.clock.top_xml, tree.clock.recursive_files, tree.clock.recursive_xml),
    ];
    for (group, top_files, top_xml, recursive_files, recursive_xml) in expected_counts {
        let Some(group_value) = value.get("counts").and_then(|v| v.get(group)) else {
            return false;
        };
        for (key, expected) in [
            ("top_files", top_files),
            ("top_xml", top_xml),
            ("recursive_files", recursive_files),
            ("recursive_xml", recursive_xml),
        ] {
            // v2 cache historically omits recursive fields for modes; only compare fields
            // represented by this schema, while requiring every represented field to match.
            if group == "modes" && key.starts_with("recursive_") {
                continue;
            }
            let Some(actual) = group_value.get(key) else {
                return false;
            };
            if actual.as_u64() != Some(expected as u64) {
                return false;
            }
        }
    }
    let compatibility_found = db_root.join("mcu").join("compatibility.xml").is_file();
    value
        .get("counts")
        .and_then(|v| v.get("compatibility_found"))
        .and_then(|v| v.as_bool())
        == Some(compatibility_found)
}

/// 一次 DirEntry 遍历同时收集指纹、计数与索引路径。缓存缺失/损坏/失效时
/// 直接用本次路径重建，并写缓存（写失败不影响读取，例如只读 runner）。
/// `fingerprint_micros` 包括共享遍历与摘要；`load_micros` 为此后的路径展开、
/// guard 与索引构建成本，两项不重叠。普通命中不展开或排序索引路径。
/// 缓存只存路径清单与计数，不复制 DB 产物。
pub fn load_with_cache(db_root: &Path, cache_path: &Path) -> Result<DbIndex, DbError> {
    if !db_root.is_dir() {
        return Err(DbError::MissingRoot(db_root.display().to_string()));
    }
    let scanning = Instant::now();
    let mut tree = mcu::scan_db_tree_compact(db_root);
    let fingerprint = fingerprint::digest_entries(std::mem::take(&mut tree.fingerprint_entries));
    let fingerprint_micros = scanning.elapsed().as_micros();
    let started = Instant::now();
    if tree.guard_required {
        tree.materialize_paths(db_root);
    }
    if let Ok(bytes) = std::fs::read(cache_path) {
        if cache::cached_fingerprint(&bytes).as_deref() == Some(fingerprint.as_str())
            && (!tree.guard_required || cache_matches_tree(db_root, &bytes, &tree))
        {
            if let Some(mut index) = cache::from_json(db_root, &bytes, started.elapsed().as_micros())
            {
                index.fingerprint_micros = fingerprint_micros;
                return Ok(index);
            }
        }
    }
    let order = if tree.guard_required {
        IndexOrder::Sorted
    } else {
        tree.materialize_unsorted_paths(db_root);
        IndexOrder::Unsorted
    };
    let mut index = index_from_tree(db_root, tree, started, order);
    index.fingerprint_micros = fingerprint_micros;
    if let Some(parent) = cache_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(cache_path, cache::to_json(&index, db_root, &fingerprint));
    Ok(index)
}

/// 重建 `mcuindex.json` 等价缓存。
pub fn build_cache(db_root: &Path, out: &Path) -> Result<(), DbError> {
    cache::build_cache(db_root, out)
}

/// 查询与候选都去掉末尾全部 `x`/`X` 后是否相等（其余字符精确大小写）。
///
fn tail_x_matches(candidate: &str, input: &str) -> bool {
    let query = input.trim_end_matches(|ch| ch == 'x' || ch == 'X');
    let candidate = candidate.trim_end_matches(|ch| ch == 'x' || ch == 'X');
    !query.is_empty() && query == candidate
}

impl DbIndex {
    pub fn mcu(&self, ref_: &str) -> Option<&Mcu> {
        self.mcus
            .get(ref_)
            .or_else(|| self.mcus.iter().find(|(k, _)| k.eq_ignore_ascii_case(ref_)).map(|(_, v)| v))
    }

    pub fn modes(&self, ip: &str) -> Option<&Modes> {
        self.modes_map
            .get(ip)
            .or_else(|| self.modes_map.iter().find(|(k, _)| k.eq_ignore_ascii_case(ip)).map(|(_, v)| v))
    }

    pub fn configs(&self, ip: &str) -> Option<&Configs> {
        self.configs_map
            .get(ip)
            .or_else(|| self.configs_map.iter().find(|(k, _)| k.eq_ignore_ascii_case(ip)).map(|(_, v)| v))
    }

    pub fn clock(&self, mcu: &str) -> Option<&ClockTree> {
        self.clocks
            .get(mcu)
            .or_else(|| self.clocks.iter().find(|(k, _)| k.eq_ignore_ascii_case(mcu)).map(|(_, v)| v))
    }

    pub fn compatibility(&self) -> &Compatibility {
        &self.compatibility
    }

    pub fn stats(&self) -> &DbStats {
        &self.stats
    }

    /// 首次装载耗时（微秒）；FR-P0-04 要求 < 1 s = 1_000_000 µs。
    pub fn load_micros(&self) -> u128 {
        self.load_micros
    }

    /// 是否命中 `mcuindex.json` 等价缓存。
    pub fn is_cached(&self) -> bool {
        self.from_cache
    }

    /// 构造期 DB 根（P5/B1）；[`DbIndex::default`] 为 `None`。
    pub fn root(&self) -> Option<&Path> {
        self.root.as_deref()
    }

    /// D1 指纹计算耗时（微秒）。
    pub fn fingerprint_micros(&self) -> u128 {
        self.fingerprint_micros
    }

    /// 按需解析某个 `<name>-<version>` 键对应的 Modes XML（D6 `missing_index` 判据）。
    pub fn modes_info(&self, key: &str) -> modes::ModesInfo {
        match self.modes(key) {
            Some(m) => modes::parse_modes_info(&xmlutil::read_head(&m.path, 1 << 20)),
            None => modes::ModesInfo::default(),
        }
    }

    /// 按需解析某个 MCU XML 的 `<IP>` 定义（读取文件头，不进首次装载计时）。
    ///
    /// 兼容入口：经大小写不敏感的 [`DbIndex::mcu`] 定位。生产判据请用
    /// [`DbIndex::resolve_mcu`]（精确大小写）并复用同一个 [`ResolvedMcu`]。
    pub fn mcu_ips(&self, ref_: &str) -> Vec<mcu::McuIp> {
        match self.mcu(ref_) {
            Some(mcu) => mcu::lazy_ips(mcu),
            None => Vec::new(),
        }
    }

    fn aliases(&self) -> &mcu::McuAliases {
        self.aliases.get_or_init(|| mcu::alias_index(&self.mcus))
    }

    ///
    /// 顺序固定且大小写敏感：
    /// 1. 精确 stem（`Mcu.Name` 与文件名同形，含括号族名本身）；
    /// 2. 括号族名展开出的具体名（O(log n)，不读 XML）；
    /// 3. 去尾 `x`/`X` 后**唯一物理路径**（如 `STM32G474VET`）。
    ///
    /// 三个已核定非设备行（[`mcu::NON_DEVICE_STEMS`]）不参与任何一级；
    /// 具体名对应多条路径、或尾 `x` 退化命中多条路径时返回 `None`，
    /// 不按“最近型号”任选。未知与歧义交给调用方沿用既有漂移信封。
    pub fn resolve_mcu(&self, ref_: &str) -> Option<ResolvedMcu<'_>> {
        if ref_.is_empty() || mcu::is_non_device_name(ref_) {
            return None;
        }
        if let Some(mcu) = self.mcus.get(ref_) {
            return Some(ResolvedMcu {
                kind: McuResolveKind::Exact,
                mcu,
            });
        }
        if let Some(stems) = self.aliases().targets(ref_) {
            // 同一具体名对应多条物理路径 ⇒ 歧义，不得任选。
            return match stems {
                [stem] => self.mcus.get(stem).map(|mcu| ResolvedMcu {
                    kind: McuResolveKind::Expanded,
                    mcu,
                }),
                _ => None,
            };
        }
        self.resolve_tail_x(ref_)
    }

    fn resolve_tail_x(&self, ref_: &str) -> Option<ResolvedMcu<'_>> {
        let mut paths: BTreeSet<&Path> = BTreeSet::new();
        let mut hit: Option<&Mcu> = None;
        for (stem, mcu) in &self.mcus {
            // 尾 x 只遍历具体名：普通 stem 可作候选，括号族名本身不可。
            if mcu::is_non_device_name(stem)
                || mcu::is_family_stem(stem)
                || !tail_x_matches(stem, ref_)
            {
                continue;
            }
            paths.insert(mcu.path.as_path());
            hit = Some(mcu);
        }
        for (concrete, stems) in self.aliases().iter() {
            if mcu::is_non_device_name(concrete) || !tail_x_matches(concrete, ref_) {
                continue;
            }
            for stem in stems {
                if let Some(mcu) = self.mcus.get(stem) {
                    paths.insert(mcu.path.as_path());
                    hit = Some(mcu);
                }
            }
        }
        if paths.len() == 1 {
            hit.map(|mcu| ResolvedMcu {
                kind: McuResolveKind::TailX,
                mcu,
            })
        } else {
            None
        }
    }

    /// [`DbIndex::resolve_mcu`] 后按需读该设备的 `<IP>`；未知/歧义返回空。
    pub fn resolve_mcu_ips(&self, ref_: &str) -> Vec<mcu::McuIp> {
        self.resolve_mcu(ref_)
            .map(|resolved| resolved.ips())
            .unwrap_or_default()
    }

    pub fn mcu_count(&self) -> usize {
        self.mcus.len()
    }

    pub fn modes_count(&self) -> usize {
        self.modes_map.len()
    }

    pub fn configs_count(&self) -> usize {
        self.configs_map.len()
    }

    pub fn clock_count(&self) -> usize {
        self.clocks.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsorted_cold_index_matches_sorted_bytes_for_opposite_orders() {
        // No filesystem dependency: these are the materialized native paths from a
        // scan, with intentional collisions in every index and unsorted key order.
        let root = Path::new("qa-db");
        let paths = |names: &[&str]| names.iter().map(|name| root.join(name)).collect();
        let mut sorted = mcu::DbTree::default();
        sorted.mcu_top_xml = paths(&["mcu/Z.xml", "mcu/A.xml", "mcu/nested/A.xml"]);
        sorted.modes_xml = paths(&[
            "mcu/IP/a!/ADC-v1.xml",
            "mcu/IP/a/ADC-v1_Modes.xml",
            "mcu/IP/S-v2_Modes.xml",
        ]);
        sorted.configs_xml = paths(&["mcu/config/nested/ADC.xml", "mcu/config/ADC_Configs.xml"]);
        sorted.clock_xml = paths(&["plugins/clock/z/C.xml", "plugins/clock/C.xml"]);
        let groups = [
            &mut sorted.mcu_top_xml,
            &mut sorted.modes_xml,
            &mut sorted.configs_xml,
            &mut sorted.clock_xml,
        ];
        for group in groups {
            group.sort();
        }
        let mut expected = index_from_tree(root, sorted.clone(), Instant::now(), IndexOrder::Sorted);
        expected.load_micros = 0;
        let expected_json = cache::to_json(&expected, root, "same-fingerprint");
        for reverse in [false, true] {
            let mut input = sorted.clone();
            if reverse {
                input.mcu_top_xml.reverse();
                input.modes_xml.reverse();
                input.configs_xml.reverse();
                input.clock_xml.reverse();
            }
            let mut index = index_from_tree(root, input, Instant::now(), IndexOrder::Unsorted);
            index.load_micros = 0;
            assert_eq!(index.mcu("A").unwrap().path, root.join("mcu/nested/A.xml"));
            let native_max = root.join("mcu/IP/a!/ADC-v1.xml");
            let raw_max = root.join("mcu/IP/a/ADC-v1_Modes.xml");
            assert!(native_max > raw_max && native_max.as_os_str() < raw_max.as_os_str());
            assert_eq!(index.modes("ADC-v1").unwrap().path, native_max);
            assert_eq!(index.configs("ADC").unwrap().path, root.join("mcu/config/nested/ADC.xml"));
            assert_eq!(index.clock("C").unwrap().path, root.join("plugins/clock/z/C.xml"));
            assert_eq!(cache::to_json(&index, root, "same-fingerprint"), expected_json);
        }
    }

    #[test]
    fn missing_root_is_an_error() {
        let err = load(Path::new("definitely-not-a-db-root")).unwrap_err();
        assert!(matches!(err, DbError::MissingRoot(_)));
    }

    #[test]
    fn empty_index_is_queryable() {
        let db = DbIndex::default();
        assert!(db.mcu("STM32G474VETx").is_none());
        assert!(db.modes("ADC").is_none());
        assert!(db.configs("ADC").is_none());
        assert!(db.clock("STM32C0").is_none());
        assert_eq!(db.load_micros(), 0);
    }

    #[test]
    fn cache_invalidates_on_all_four_change_classes() {
        // D1（QA-B2 §1.2）端到端守门：改内容 / 新增 / 删除 / touch 四类都必须失效重建。
        let root = std::env::temp_dir().join("iocrs_db_cache_invalidation");
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["mcu/IP", "mcu/config", "plugins/clock"] {
            std::fs::create_dir_all(root.join(sub)).unwrap();
        }
        std::fs::write(root.join("mcu/AAA.xml"), b"<Mcu/>").unwrap();
        std::fs::write(root.join("mcu/BBB.xml"), b"<Mcu/>").unwrap();
        let cache = root.join("cache.json");

        // 1. 首次冷扫描 → 2 个 MCU
        let db = load_with_cache(&root, &cache).unwrap();
        assert!(!db.is_cached(), "first load is a cold scan");
        assert_eq!(db.mcu_count(), 2);

        // 2. 无变化第二次 → 命中
        let db = load_with_cache(&root, &cache).unwrap();
        assert!(db.is_cached(), "unchanged state must hit cache");

        // 3. 改内容（size 变）→ 失效
        std::fs::write(root.join("mcu/AAA.xml"), b"<Mcu><IP/></Mcu>").unwrap();
        let db = load_with_cache(&root, &cache).unwrap();
        assert!(!db.is_cached(), "content change must invalidate");

        // 4. 新增文件 → 失效且新索引包含 NEW
        std::fs::write(root.join("mcu/NEW.xml"), b"<Mcu/>").unwrap();
        let db = load_with_cache(&root, &cache).unwrap();
        assert!(!db.is_cached(), "added file must invalidate");
        assert_eq!(db.mcu_count(), 3);
        assert!(db.mcu("NEW").is_some(), "rebuilt index must contain NEW");

        // 5. 删除文件 → 失效且 BBB 消失
        std::fs::remove_file(root.join("mcu/BBB.xml")).unwrap();
        let db = load_with_cache(&root, &cache).unwrap();
        assert!(!db.is_cached(), "deleted file must invalidate");
        assert_eq!(db.mcu_count(), 2);
        assert!(db.mcu("BBB").is_none(), "deleted file must be gone");

        // 6. touch 但内容不变（mtime 变）→ 失效
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(root.join("mcu/AAA.xml"), b"<Mcu><IP/></Mcu>").unwrap();
        let db = load_with_cache(&root, &cache).unwrap();
        assert!(!db.is_cached(), "mtime-only touch must invalidate");

        // 7. 再次稳定 → 命中（证明失效后重建的缓存可用）
        let db = load_with_cache(&root, &cache).unwrap();
        assert!(db.is_cached());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_v1_cache_is_rebuilt() {
        // 旧 v1 缓存（无 fingerprint）必须自动失效重建为 v2。
        let root = std::env::temp_dir().join("iocrs_db_cache_v1");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("mcu")).unwrap();
        std::fs::write(root.join("mcu/AAA.xml"), b"<Mcu/>").unwrap();
        let cache = root.join("cache.json");
        std::fs::write(
            &cache,
            br#"{"schema":"iocrs-mcuindex-v1","mcu_paths":["mcu/GHOST.xml"],"mode_paths":[],"config_paths":[],"clock_paths":[]}"#,
        )
        .unwrap();
        let db = load_with_cache(&root, &cache).unwrap();
        assert!(!db.is_cached(), "v1 cache must be rejected");
        assert_eq!(db.mcu_count(), 1);
        assert!(db.mcu("AAA").is_some());
        assert!(db.mcu("GHOST").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cache_rebuild_leaves_ips_empty_and_mcu_ips_rereads_file() {
        // 边界 §2.5 前提绑定：指纹不含内容哈希之所以零实害，是因为缓存**不承载
        // XML 语义**。本测试把这条前提锁死——若未来 from_json 开始填充 ips，
        // 第二个断言会失败，逼迫同时把指纹升级为内容哈希。
        let root = std::env::temp_dir().join("iocrs_db_lazy_ips");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("mcu")).unwrap();
        std::fs::write(
            root.join("mcu/AAA.xml"),
            br#"<Mcu><IP Name="ADC" Version="v1" InstanceName="ADC1"/></Mcu>"#,
        )
        .unwrap();
        let cache = root.join("cache.json");

        // 1. 冷扫描：只建路径索引，不解析 XML 内容
        let db = load_with_cache(&root, &cache).unwrap();
        assert!(!db.is_cached());
        assert!(
            db.mcu("AAA").unwrap().ips.is_empty(),
            "cold scan must not parse XML content"
        );

        // 2. 命中缓存：ips 仍为空（缓存不承载 XML 语义）
        let db = load_with_cache(&root, &cache).unwrap();
        assert!(db.is_cached());
        assert!(
            db.mcu("AAA").unwrap().ips.is_empty(),
            "cached index must not carry XML semantics (else fingerprint must become content hash)"
        );

        // 3. mcu_ips() 必须重新读文件，读到最新内容
        let ips = db.mcu_ips("AAA");
        assert_eq!(ips.len(), 1);
        assert_eq!(ips[0].instance, "ADC1");

        let _ = std::fs::remove_dir_all(&root);
    }

}
