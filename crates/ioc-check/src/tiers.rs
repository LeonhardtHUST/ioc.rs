//! 校验层名与顺序（B2 / T-R2-06）：固定 `L0/L1/L3/L3'/L2/L4`，不可交换。
//!
//! 默认 `tier = static`（C1 定案）；`standard` 显式 opt-in 才启动 CubeMX 并取锁过闸
//! （B5 接入）。本批只固定层序常量与静态层，B3/B5 负责编排。

pub const LAYER_ORDER: [&str; 6] = ["L0", "L1", "L3", "L3'", "L2", "L4"];

/// 返回固定 6 层且顺序正确。
pub fn layer_order() -> &'static [&'static str] {
    &LAYER_ORDER
}

/// 层名 → 序号（未知返回 `None`）。
pub fn layer_index(name: &str) -> Option<usize> {
    LAYER_ORDER.iter().position(|l| *l == name)
}

/// 是否按固定顺序（供 B3 编排断言）。
pub fn is_canonical_order(layers: &[&str]) -> bool {
    layers.len() <= LAYER_ORDER.len()
        && layers
            .iter()
            .zip(LAYER_ORDER.iter())
            .all(|(a, b)| *a == *b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn six_layers_in_fixed_order() {
        assert_eq!(
            layer_order(),
            &["L0", "L1", "L3", "L3'", "L2", "L4"]
        );
        assert_eq!(layer_order().len(), 6);
    }

    #[test]
    fn index_and_canonical_check() {
        assert_eq!(layer_index("L3'"), Some(3));
        assert_eq!(layer_index("L2"), Some(4));
        assert_eq!(layer_index("L9"), None);
        assert!(is_canonical_order(&["L0", "L1", "L3"]));
        assert!(!is_canonical_order(&["L0", "L3", "L1"]));
    }
}
