//! Optional, synthetic interop check. Takes exactly one output directory selected by its caller.
use ioc_core::{bytes, escape, keyorder};
use std::{collections::BTreeMap, fs::OpenOptions, io::Write, path::Path};

fn fresh(dir: &Path, name: &str, data: &[u8]) -> std::io::Result<()> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(dir.join(name))?
        .write_all(data)
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arg = std::env::args_os()
        .nth(1)
        .ok_or("output directory required")?;
    let root = Path::new(&arg);
    let keys = [
        "",
        "alpha",
        "0=",
        " x ",
        "火",
        "🎛",
        "\u{e001}",
        "x\\#",
        "trail",
        "continued",
        "lineMarker",
    ];
    let vals = [
        "",
        "b\t",
        "#c!",
        " \r\n ",
        "🎚",
        "\u{0001}",
        "é",
        "a\u{301}",
        "end",
        "sensorzero",
        "\u{0000}",
    ];
    let entries: BTreeMap<_, _> = keys.iter().copied().zip(vals.iter().copied()).collect();
    let mut prop = b"  !ignore trailing slash\\\r\n".to_vec();
    for (i, (key, val)) in entries.iter().enumerate() {
        if *key == "continued" {
            prop.extend_from_slice(b"continued=sensor\\\r\n  zero\r");
            continue;
        }
        prop.extend_from_slice(escape::escape_key(key).as_bytes());
        prop.push(b'=');
        prop.extend_from_slice(escape::escape_value(val).as_bytes());
        let ending: &[u8] = [&b"\n"[..], &b"\r\n"[..], &b"\r"[..]][i % 3];
        prop.extend_from_slice(ending);
    }
    let natural = bytes::split_lines(&prop);
    let logical = bytes::logical_lines(&natural);
    if logical.len() != keys.len() + 1 || !logical.iter().any(|l| l == b"continued=sensorzero") {
        return Err("natural/logical line mismatch".into());
    }
    let mut expected = Vec::new();
    for key in keyorder::sorted(&keys.map(String::from)) {
        let val = entries[key.as_str()];
        if escape::unescape(&escape::escape_value(val))? != val {
            return Err("field roundtrip failed".into());
        }
        for s in [&key[..], val] {
            expected.extend_from_slice(&(s.len() as u32).to_be_bytes());
            expected.extend_from_slice(s.as_bytes());
        }
    }
    fresh(root, "fixture.properties", &prop)?;
    fresh(root, "expected.bin", &expected)?;
    Ok(())
}
