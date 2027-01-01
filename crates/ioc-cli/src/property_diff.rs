//! Local CLI bridge to the independently implemented Properties comparison.
use ioc_text::{Document, MAX_BYTES, review};
use std::{
    ffi::OsString,
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};

fn read(path: &Path, roots: &[PathBuf]) -> Result<Document, &'static str> {
    let path = path
        .canonicalize()
        .map_err(|_| "input cannot be resolved")?;
    if !roots.iter().any(|root| path.starts_with(root)) {
        return Err("input outside allowed roots");
    }
    if !path
        .metadata()
        .map_err(|_| "input metadata unavailable")?
        .is_file()
    {
        return Err("regular input file required");
    }
    let f = File::open(path).map_err(|_| "input cannot be opened")?;
    if !f
        .metadata()
        .map_err(|_| "input metadata unavailable")?
        .is_file()
    {
        return Err("regular input file required");
    }
    let mut data = Vec::new();
    f.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| "read failed")?;
    Document::parse(&data).map_err(|_| "invalid or oversized Properties input")
}
fn execute(args: &[OsString]) -> Result<i32, &'static str> {
    let [left, right] = args else {
        return Err("expected exactly two input paths");
    };
    let supplied: Vec<_> = match std::env::var_os("IOCRS_ALLOWED_ROOTS") {
        Some(v) => std::env::split_paths(&v).collect(),
        None => vec![std::env::current_dir().map_err(|_| "current directory unavailable")?],
    };
    let mut roots = Vec::new();
    for r in supplied {
        if r.as_os_str().is_empty() || !r.is_dir() {
            return Err("invalid allowed root");
        }
        roots.push(r.canonicalize().map_err(|_| "invalid allowed root")?);
    }
    let l = read(Path::new(left), &roots)?;
    let r = read(Path::new(right), &roots)?;
    let diffs = review::changes(&l, &r).map_err(|_| "ambiguous duplicate property keys")?;
    let equal = diffs.is_empty();
    let changes: Vec<_> = diffs
        .iter()
        .map(|d| serde_json::json!({"key":d.key,"before":d.before,"after":d.after}))
        .collect();
    let payload = serde_json::json!({"tool":"diff_ioc","scope":"property_values","equal":equal,"changes":changes});
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, &payload).map_err(|_| "write failed")?;
    out.write_all(b"\n")
        .and_then(|()| out.flush())
        .map_err(|_| "write failed")?;
    Ok(i32::from(!equal))
}
pub(super) fn run(args: &[OsString]) -> i32 {
    match execute(args) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("ioc diff: {msg}");
            2
        }
    }
}
