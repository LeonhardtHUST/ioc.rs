//! Compatibility exports for the shared pure SHA-256 kernel.
pub use ioc_core::sha256::{sha256, sha256_hex};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_exports_match_core() {
        assert_eq!(sha256(b"abc"), ioc_core::sha256::sha256(b"abc"));
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
