//! 回执存储 + 自检（T-R3-07，补 Python 欠项）。
//!
//! **Python 欠项（主理人指定）**：`receipt.selfcheck()` 在 Python 里实现了但**从未被调用**；
//! `lookup()` 恒返回 `None`，导致 `generate_project` 恒失败。Rust 侧必须：
//! 1. 真的在 boot 链里调用 [`ReceiptStore::selfcheck()`]（见 `ioc-service::selfcheck`）；
//! 2. [`ReceiptStore::lookup`] 能返回**已注册**的 receipt。
//!
//! 本批只放 selfcheck 所需的最小部分；写盘事务（lock / journal / backup / atomic）
//! 仍归 B5（T-R5-03）。

use std::collections::BTreeMap;
use thiserror::Error;

/// 一条回执。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// 64 位小写 hex（内容寻址）。
    pub receipt_sha256: String,
    /// 与 `receipt_sha256` 同算法的缓存键（非空）。
    pub cache_key: String,
    /// 产出该回执的工具名。
    pub tool: String,
}

/// 回执登记错误。
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ReceiptError {
    #[error("invalid receipt_sha256: {0}（须 64 位小写 hex）")]
    InvalidSha256(String),
    #[error("duplicate receipt: {0}")]
    Duplicate(String),
}

/// 一条自检项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfcheckItem {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// 自检报告。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelfcheckReport {
    pub items: Vec<SelfcheckItem>,
}

impl SelfcheckReport {
    pub fn ok(&self) -> bool {
        self.items.iter().all(|item| item.ok)
    }

    pub fn problems(&self) -> Vec<&SelfcheckItem> {
        self.items.iter().filter(|item| !item.ok).collect()
    }
}

fn is_lower_hex_64(text: &str) -> bool {
    text.len() == 64
        && text
            .chars()
            .all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

/// 回执存储（内容寻址索引）。
#[derive(Debug, Clone, Default)]
pub struct ReceiptStore {
    by_sha256: BTreeMap<String, Receipt>,
}

impl ReceiptStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一条回执。
    pub fn register(&mut self, receipt: Receipt) -> Result<(), ReceiptError> {
        if !is_lower_hex_64(&receipt.receipt_sha256) {
            return Err(ReceiptError::InvalidSha256(receipt.receipt_sha256));
        }
        if self.by_sha256.contains_key(&receipt.receipt_sha256) {
            return Err(ReceiptError::Duplicate(receipt.receipt_sha256));
        }
        self.by_sha256
            .insert(receipt.receipt_sha256.clone(), receipt);
        Ok(())
    }

    /// **补 Python 欠项**：查已注册回执（Python 里恒 `None`）。
    pub fn lookup(&self, receipt_sha256: &str) -> Option<&Receipt> {
        self.by_sha256.get(receipt_sha256)
    }

    pub fn len(&self) -> usize {
        self.by_sha256.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_sha256.is_empty()
    }

    /// 自检四项：存储可读 / sha256 格式 / cache_key 非空 / lookup 一致。
    pub fn selfcheck(&self) -> SelfcheckReport {
        let mut items: Vec<SelfcheckItem> = Vec::new();

        items.push(SelfcheckItem {
            name: "store_readable",
            ok: true,
            detail: format!("{} receipt(s) indexed", self.by_sha256.len()),
        });

        let bad_sha: Vec<&str> = self
            .by_sha256
            .keys()
            .filter(|k| !is_lower_hex_64(k))
            .map(String::as_str)
            .collect();
        items.push(SelfcheckItem {
            name: "sha256_format",
            ok: bad_sha.is_empty(),
            detail: if bad_sha.is_empty() {
                "all keys are 64-lowercase-hex".to_string()
            } else {
                format!("invalid keys: {bad_sha:?}")
            },
        });

        let bad_cache: Vec<&str> = self
            .by_sha256
            .values()
            .filter(|r| r.cache_key.trim().is_empty())
            .map(|r| r.receipt_sha256.as_str())
            .collect();
        items.push(SelfcheckItem {
            name: "cache_key_present",
            ok: bad_cache.is_empty(),
            detail: if bad_cache.is_empty() {
                "all cache_key non-empty".to_string()
            } else {
                format!("empty cache_key for: {bad_cache:?}")
            },
        });

        let lookup_consistent = self
            .by_sha256
            .iter()
            .all(|(key, value)| self.lookup(key) == Some(value));
        items.push(SelfcheckItem {
            name: "lookup_consistent",
            ok: lookup_consistent,
            detail: if lookup_consistent {
                "lookup() returns every registered receipt".to_string()
            } else {
                "lookup() missed a registered receipt".to_string()
            },
        });

        SelfcheckReport { items }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receipt(sha: &str, cache: &str) -> Receipt {
        Receipt {
            receipt_sha256: sha.to_string(),
            cache_key: cache.to_string(),
            tool: "generate_project".to_string(),
        }
    }

    const SHA_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const SHA_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    #[test]
    fn lookup_returns_registered_receipt() {
        // Python 欠项：lookup 恒 None —— 这里必须能返回已注册的
        let mut store = ReceiptStore::new();
        assert!(store.lookup(SHA_A).is_none());
        store.register(receipt(SHA_A, "cache-a")).unwrap();
        let got = store.lookup(SHA_A).expect("must find registered receipt");
        assert_eq!(got.cache_key, "cache-a");
        assert_eq!(store.lookup(SHA_B), None);
    }

    #[test]
    fn register_rejects_bad_sha_and_duplicates() {
        let mut store = ReceiptStore::new();
        assert!(matches!(
            store.register(receipt("short", "c")),
            Err(ReceiptError::InvalidSha256(_))
        ));
        store.register(receipt(SHA_A, "c1")).unwrap();
        assert!(matches!(
            store.register(receipt(SHA_A, "c2")),
            Err(ReceiptError::Duplicate(_))
        ));
    }

    #[test]
    fn selfcheck_passes_on_healthy_store() {
        let mut store = ReceiptStore::new();
        store.register(receipt(SHA_A, "c1")).unwrap();
        let report = store.selfcheck();
        assert!(report.ok(), "{report:?}");
        assert_eq!(report.items.len(), 4);
        let names: Vec<&str> = report.items.iter().map(|i| i.name).collect();
        assert_eq!(
            names,
            vec!["store_readable", "sha256_format", "cache_key_present", "lookup_consistent"]
        );
    }

    #[test]
    fn selfcheck_fails_on_empty_cache_key() {
        let mut store = ReceiptStore::new();
        store.register(receipt(SHA_A, "  ")).unwrap();
        let report = store.selfcheck();
        assert!(!report.ok());
        assert_eq!(report.problems().len(), 1);
        assert_eq!(report.problems()[0].name, "cache_key_present");
    }
}
