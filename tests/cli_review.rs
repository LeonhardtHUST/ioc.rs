use std::{
    fs,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
#[test]
fn compiled_cli_plan_check_copy_revert_and_no_output_on_refusal() {
    let dir = std::env::temp_dir().join(format!(
        "properties-review-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let run = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_ioc-text"))
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        (
            o.status.code().unwrap(),
            String::from_utf8(o.stdout).unwrap(),
        )
    };
    for (f, b) in [
        ("base", "!a\r\nA:1\nB=x"),
        ("target", "A=2\nC=3"),
        ("rules", "C=uint:2:3"),
        ("stale", "A=1\nB=x"),
        ("duplicate", "A=9\nA=0"),
    ] {
        fs::write(dir.join(f), b).unwrap();
    }
    assert_eq!(
        run(&["diff", "base", "target"]),
        (
            1,
            String::from(
                "{\"key\":\"A\",\"before\":\"1\",\"after\":\"2\"}\n{\"key\":\"B\",\"before\":\"x\",\"after\":null}\n{\"key\":\"C\",\"before\":null,\"after\":\"3\"}\n"
            )
        )
    );
    assert_eq!(
        run(&["check", "base", "rules"]),
        (
            1,
            String::from("{\"key\":\"C\",\"code\":\"missing_key\"}\n")
        )
    );
    assert_eq!(
        run(&["apply-copy", "base", "base", "target", "edited"]).0,
        0
    );
    assert_eq!(run(&["check", "edited", "rules"]).0, 0);
    assert_eq!(run(&["diff", "edited", "target"]).0, 0);
    assert_eq!(
        run(&["revert-copy", "edited", "base", "target", "restored"]).0,
        0
    );
    assert_eq!(fs::read(dir.join("restored")).unwrap(), b"!a\r\nA:1\nB=x");
    for args in [
        ["apply-copy", "stale", "base", "target", "bad"],
        ["revert-copy", "stale", "base", "target", "bad"],
        ["apply-copy", "base", "base", "duplicate", "bad"],
        ["apply-copy", "base", "base", "target", "base"],
    ] {
        assert_eq!(run(&args).0, 2);
        assert!(!dir.join("bad").exists());
    }
    assert_eq!(fs::read(dir.join("base")).unwrap(), b"!a\r\nA:1\nB=x");
    fs::remove_dir_all(dir).unwrap();
}
