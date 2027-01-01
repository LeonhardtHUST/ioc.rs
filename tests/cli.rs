use std::{fs, process::Command, time::{SystemTime,UNIX_EPOCH}};
#[test]
fn input_and_existing_outputs_are_never_overwritten(){
    let dir=std::env::temp_dir().join(format!("ioc-text-{}-{}",std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
    fs::create_dir(&dir).unwrap();
    let a=dir.join("a"); let b=dir.join("b");
    fs::write(&a,b" !x\r\nfoo=old\r").unwrap();
    let run=|args:&[&str]| Command::new(env!("CARGO_BIN_EXE_ioc-text"))
        .current_dir(&dir).args(args).output().unwrap().status.code().unwrap();
    assert_eq!(run(&["roundtrip","a","b"]),0);
    assert_eq!(fs::read(&a).unwrap(),fs::read(&b).unwrap());
    assert_ne!(run(&["set-copy","a","foo","NEW","b"]),0);
    assert_ne!(run(&["roundtrip","a","a"]),0);
    assert_ne!(run(&["generate","a","other"]),0);
    assert_eq!(fs::read_dir(&dir).unwrap().count(),2);
    assert_eq!(fs::read(&a).unwrap(),b" !x\r\nfoo=old\r");
    fs::remove_dir_all(&dir).unwrap();
}
