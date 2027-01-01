//! 启动自检挂载（T-R3-07 / FR-P1-02）。
//!
//! **补 Python 欠项**：Python 侧 `receipt.selfcheck()` 实现了但从未被调用。
//! 本模块是 boot 链第二步（`env_probe` → **`receipt.selfcheck()`** → 注册工具）
//! 在 service 层的挂载点，保证它真的被调用，并把结论折成可判定的结构。

use ioc_txn::{ReceiptStore, SelfcheckReport};

/// boot 自检结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootSelfcheck {
    pub receipt: SelfcheckReport,
}

impl BootSelfcheck {
    /// 全部自检项通过。
    pub fn ok(&self) -> bool {
        self.receipt.ok()
    }

    /// 失败项的人类可读描述（空 = 全绿）。
    pub fn problems(&self) -> Vec<String> {
        self.receipt
            .problems()
            .into_iter()
            .map(|item| format!("{}: {}", item.name, item.detail))
            .collect()
    }

    /// 自检项数（G5 的 28 投影不变量会引用这些项名）。
    pub fn item_names(&self) -> Vec<&'static str> {
        self.receipt.items.iter().map(|item| item.name).collect()
    }
}

/// **真的调用** `receipt.selfcheck()`（Python 欠项的核心修复点）。
pub fn run(store: &ReceiptStore) -> BootSelfcheck {
    BootSelfcheck {
        receipt: store.selfcheck(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ioc_txn::Receipt;

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn selfcheck_is_actually_invoked_and_reports_four_items() {
        let mut store = ReceiptStore::new();
        store
            .register(Receipt {
                receipt_sha256: SHA.to_string(),
                cache_key: "cache".to_string(),
                tool: "generate_project".to_string(),
            })
            .unwrap();
        let outcome = run(&store);
        assert!(outcome.ok());
        assert_eq!(
            outcome.item_names(),
            vec!["store_readable", "sha256_format", "cache_key_present", "lookup_consistent"]
        );
        assert!(outcome.problems().is_empty());
    }

    #[test]
    fn empty_store_is_still_healthy_but_reports_zero() {
        let outcome = run(&ReceiptStore::new());
        assert!(outcome.ok());
        assert_eq!(outcome.receipt.items[0].detail, "0 receipt(s) indexed");
    }

    #[test]
    fn broken_receipt_makes_selfcheck_fail_with_detail() {
        let mut store = ReceiptStore::new();
        store
            .register(Receipt {
                receipt_sha256: SHA.to_string(),
                cache_key: String::new(),
                tool: "generate_project".to_string(),
            })
            .unwrap();
        let outcome = run(&store);
        assert!(!outcome.ok());
        let problems = outcome.problems();
        assert_eq!(problems.len(), 1);
        assert!(problems[0].starts_with("cache_key_present:"));
    }
}
