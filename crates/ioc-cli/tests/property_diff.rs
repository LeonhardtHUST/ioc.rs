//! Exercise the installed command shape, not the comparison helper.
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn diff_reports_semantic_changes_and_distinguishes_refusal_from_difference() {
    let id = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = Scratch(std::env::temp_dir().join(format!("ioc-cli-prop-{}-{id}", std::process::id())));
    fs::create_dir(&dir.0).unwrap();
    let allowed = dir.0.join("allowed");
    fs::create_dir(&allowed).unwrap();
    fs::write(allowed.join("left"), b"! old\r\nA=\r\nZ: old\r\n").unwrap();
    fs::write(allowed.join("same"), b"Z=old\nA:\n").unwrap();
    fs::write(allowed.join("right"), b"B=\nZ=new\n").unwrap();
    fs::write(allowed.join("duplicates"), b"z=1\nz=2\n").unwrap();
    fs::write(dir.0.join("outside"), b"Z=old\n").unwrap();

    let run = |right: &str| {
        Command::new(env!("CARGO_BIN_EXE_ioc"))
            .args(["diff", "left", right])
            .current_dir(&allowed)
            .env("IOCRS_ALLOWED_ROOTS", &allowed)
            .env("IOCRS_DB_ROOT", dir.0.join("no-db"))
            .output()
            .unwrap()
    };
    let same = run("same");
    assert_eq!(same.status.code(), Some(0));
    assert!(same.stderr.is_empty());
    let result: serde_json::Value = serde_json::from_slice(&same.stdout).unwrap();
    assert_eq!(result["changes"], serde_json::json!([]));

    let different = run("right");
    assert_eq!(different.status.code(), Some(1));
    assert!(different.stderr.is_empty());
    let result: serde_json::Value = serde_json::from_slice(&different.stdout).unwrap();
    assert_eq!(result, serde_json::json!({
        "tool":"diff_ioc", "scope":"property_values", "equal":false,
        "changes":[{"key":"A","before":"","after":null},{"key":"B","before":null,"after":""},
                   {"key":"Z","before":"old","after":"new"}]
    }));
    for bad in ["duplicates", "missing", "../outside"] {
        let rejected = run(bad);
        assert_eq!(rejected.status.code(), Some(2));
        assert!(rejected.stdout.is_empty());
        assert!(rejected.stderr.starts_with(b"ioc diff:"));
    }
    assert_eq!(fs::read(allowed.join("left")).unwrap(), b"! old\r\nA=\r\nZ: old\r\n");
}
