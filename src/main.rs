use ioc_text::{Document, MAX_BYTES};
use std::{
    env, ffi::OsString, fs::{File, OpenOptions},
    io::{self, Read, Write}, path::Path, process::ExitCode,
};

const HELP: &str = "ioc-text — offline properties document utility\n\n  ioc-text inspect FILE\n  ioc-text get FILE KEY\n  ioc-text keys FILE\n  ioc-text roundtrip FILE NEW_COPY\n  ioc-text set-copy FILE KEY VALUE NEW_COPY\n\n  ioc-text diff BASE TARGET\n  ioc-text check FILE RULES\n  ioc-text apply-copy CURRENT BASE TARGET NEW_COPY\n  ioc-text revert-copy CURRENT BASE TARGET NEW_COPY\n\nNo overwrite, network access or project/code generation. Keys and get output use JSON string escaping.";
fn quoted(s: &str) -> String {
    use std::fmt::Write as _;
    let mut r=String::from("\"");
    for c in s.chars() {match c{
        '"' =>r.push_str("\\\""),'\\'=>r.push_str("\\\\"),'\n'=>r.push_str("\\n"),'\r'=>r.push_str("\\r"),'\t'=>r.push_str("\\t"),
        c if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')=>{for u in c.encode_utf16(&mut [0;2]){write!(r,"\\u{u:04x}").unwrap();}},
        c=>r.push(c)}}
    r.push('"');r
}
fn load(path: &Path)->Result<Document,String>{
    let f=File::open(path).map_err(|e|format!("cannot open input: {}",e.kind()))?;
    if !f.metadata().map_err(|e|e.kind().to_string())?.is_file(){return Err("expected a regular input file".into());}
    let mut b=Vec::new();f.take(MAX_BYTES as u64+1).read_to_end(&mut b).map_err(|e|e.kind().to_string())?;
    Document::parse(&b).map_err(|e|e.to_string())
}
fn store(path:&Path,b:&[u8])->Result<(),String>{
    let mut f=OpenOptions::new().write(true).create_new(true).open(path).map_err(|e|format!("cannot create a new output file: {}",e.kind()))?;
    f.write_all(b).and_then(|()|f.sync_all()).map_err(|e|format!("incomplete new output; inspect it before use: {}",e.kind()))
}
fn token(s:&OsString)->Result<&str,String>{s.to_str().ok_or_else(||"keys and values must be valid Unicode".into())}
fn execute(a:&[OsString],out:&mut dyn Write)->Result<u8,String>{
    let op=a.first().and_then(|s|s.to_str()).unwrap_or("");
    if (op=="--help"||op=="-h")&&a.len()==1 {writeln!(out,"{HELP}").map_err(|e|e.kind().to_string())?;return Ok(0);}
    let n=match op {"inspect"|"keys"=>2,"get"|"roundtrip"|"diff"|"check"=>3,"set-copy"|"apply-copy"|"revert-copy"=>5,
        "generate"|"generate_project"|"generate_offline"=>return Err("code generation is not supported by ioc-text; no output created".into()),
        _=>return Err("unknown command (try --help); no output created".into())};
    if a.len()!=n{return Err("wrong number of arguments (try --help)".into());}
    let doc=load(Path::new(&a[1]))?;
    match op{
        "diff"=>{
            let other=load(Path::new(&a[2]))?;
            let diffs=ioc_text::review::changes(&doc,&other).map_err(|e|e.to_string())?;
            for d in &diffs {writeln!(out,"{{\"key\":{},\"before\":{},\"after\":{}}}",quoted(d.key),
                d.before.map_or_else(||String::from("null"),quoted),d.after.map_or_else(||String::from("null"),quoted)).map_err(|e|e.kind().to_string())?;}
            return Ok(u8::from(!diffs.is_empty()));
        },
        "check"=>{
            let rules=load(Path::new(&a[2]))?;
            let findings=ioc_text::review::check(&doc,&rules).map_err(|e|e.to_string())?;
            for f in &findings {writeln!(out,"{{\"key\":{},\"code\":{}}}",quoted(f.key),quoted(f.code)).map_err(|e|e.kind().to_string())?;}
            return Ok(u8::from(!findings.is_empty()));
        },
        "apply-copy"|"revert-copy"=>{
            let base=load(Path::new(&a[2]))?;
            let goal=load(Path::new(&a[3]))?;
            let bytes=ioc_text::review::guarded_copy(&doc,&base,&goal,op=="revert-copy").map_err(|e|e.to_string())?;
            store(Path::new(&a[4]),&bytes)?;
        },
        "inspect"=>writeln!(out,"{{\"records\":{},\"unique_keys\":{},\"duplicate_keys\":{},\"utf8_bom\":{}}}",doc.records(),doc.unique_keys(),doc.duplicate_keys().count(),doc.has_bom()).map_err(|e|e.kind().to_string())?,
        "keys"=>for key in doc.keys(){writeln!(out,"{}",quoted(key)).map_err(|e|e.kind().to_string())?},
        "get"=>if let Some(s)=doc.get(token(&a[2])?){writeln!(out,"{}",quoted(s)).map_err(|e|e.kind().to_string())?}else{return Ok(1)},
        "roundtrip"=>store(Path::new(&a[2]),doc.original())?,
        "set-copy"=>{let b=doc.with_value(token(&a[2])?,token(&a[3])?).map_err(|e|e.to_string())?;store(Path::new(&a[4]),&b)?},
        _=>unreachable!(),
    }; Ok(0)
}
fn main()->ExitCode{
    let a:Vec<_>=env::args_os().skip(1).collect();
    match execute(&a,&mut io::stdout().lock()){Ok(n)=>ExitCode::from(n),Err(s)=>{eprintln!("ioc-text: {s}");ExitCode::from(2)}}
}
