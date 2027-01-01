//! Independently constructed examples; no tool installation, generated output,
//! external repository, or historical fixture is needed.
use ioc_core::{IocFile, Tool};
use ioc_service::{Services, g5b};
use serde_json::json;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct Scratch(PathBuf);
impl Scratch {
    fn new(tag: &str) -> Self {
        let id = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::temp_dir().join(format!("ioc-public-{}-{tag}-{id}", std::process::id()));
        std::fs::create_dir(&p).expect("create unique test directory");
        Self(p)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

#[test]
fn basic_static_services_do_not_require_an_installation() {
    let dir = Scratch::new("static");
    let p = dir.0.join("sample.ioc");
    // Empty declared IP/pin set is sufficient to test the public parser and
    // dispatch without depending on a particular device database.
    let mut ioc = IocFile::new();
    ioc.insert("Mcu.IPNb".into(), "0".into());
    ioc.insert("Mcu.PinsNb".into(), "0".into());
    let data = ioc.to_bytes();
    std::fs::write(&p, &data).unwrap();
    let services = Services::offline(vec![dir.0.clone()]);
    for tool in [Tool::InspectIoc, Tool::ValidateIoc] {
        let res = services.dispatch(tool, json!({"ioc_path": p.to_string_lossy()})).to_json();
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(res["launches"], 0);
        assert_eq!(res["artifacts"]["files"], json!([]));
    }
    assert_eq!(std::fs::read(&p).unwrap(), data);
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
}

#[test]
fn synthetic_clock_values_remain_separated() {
    let mut ioc = IocFile::new();
    ioc.insert("RCC.DemoFreq".into(), "12345".into());
    ioc.insert("RCC.DemoUnknown".into(), "test-value".into());
    ioc.insert("RCC.IPParameters".into(), "DemoFreq,DemoUnknown".into());
    let projection = g5b::project_clocks(&ioc).to_json();
    assert_eq!(projection["derived"], json!({"RCC.DemoFreq": 12345}));
    assert_eq!(projection["unclassified"], json!({"RCC.DemoUnknown": "test-value"}));
    assert_eq!(projection["inputs"], json!({}));
    assert_eq!(projection["derived_count"], 1);
    assert_eq!(projection["unclassified_count"], 1);
}
