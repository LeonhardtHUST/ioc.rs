"""Offline source-distribution inventory guard, not a general SPDX interpreter or legal opinion."""
import argparse, csv, hashlib, json, pathlib, subprocess, tarfile, tomllib

class Invalid(Exception): pass
def need(condition, message):
    if not condition: raise Invalid(message)
def sha(b): return hashlib.sha256(b).hexdigest()
def table(p): return tomllib.loads(p.read_text(encoding="utf-8"))
FOLD = "foldhash-0.2.0"
ARCHIVE = "77ce24cb58228fbb8aa041425bb1050850ac19177686ea6e0f41a70416f56fdb"
LICENSE = "b1181a40b2a7b25cf66fd01481713bc1005df082c53ef73e851e55071b102744"
def verify(root, registry_archive=None):
    policy = json.loads((root/"checks/registry-policy.json").read_bytes())
    need(policy["version"] == 1, "unknown policy version")
    rows = {(r["name"],r["version"]):r for r in policy["packages"]}
    need(len(rows) == len(policy["packages"]), "duplicate policy key")
    locked = {(r["name"],r["version"]):r for r in table(root/"Cargo.lock")["package"] if "source" in r}
    need(rows.keys() == locked.keys(),"locked/policy inventory mismatch")
    paths = {f"{name}-{ver}" for name,ver in rows}
    need(paths == {d.name for d in (root/"vendor").iterdir()}, "vendor inventory mismatch")
    with (root/"THIRD-PARTY.tsv").open(encoding="utf-8",newline="") as f:
        notices = list(csv.DictReader(f,delimiter="\t"))
    catalog = {(r["crate"],r["version"]):r for r in notices}
    need(catalog.keys() == rows.keys() and len(notices)==len(rows),"notice inventory mismatch")
    verified_files = 0
    for k,r in rows.items():
        name,ver = k
        folder=root/"vendor"/f"{name}-{ver}"
        need(locked[k]["source"]=="registry+https://github.com/rust-lang/crates.io-index","unexpected registry")
        receipt=(folder/".cargo-checksum.json").read_bytes()
        need(sha(receipt)==r["manifestSha256"],"vendor manifest digest mismatch")
        listed=json.loads(receipt)
        need(listed["package"] == locked[k]["checksum"] == r["packageSha256"], "locked archive checksum mismatch")
        files=listed["files"]
        entries=list(folder.rglob("*"))
        need(not folder.is_symlink() and all(not f.is_symlink() and (f.is_file() or f.is_dir()) for f in entries),"special vendor entry")
        actual={p.relative_to(folder).as_posix() for p in entries if p.is_file()}
        need(actual == set(files)|{".cargo-checksum.json"}, "upstream file inventory mismatch")
        for f,h in files.items():
            need(sha((folder/f).read_bytes())==h,"upstream member mismatch")
        verified_files += len(files)
        pkg=table(folder/"Cargo.toml")["package"]
        need((pkg["name"],pkg["version"])==k and pkg["license"]==r["declared"]==catalog[k]["declared_license"],"upstream declaration mismatch")
        need(set(r["licenseFiles"])<=files.keys() and catalog[k]["license_files_at_crate_root"].split(";")==r["licenseFiles"],"notice file mismatch")
        if k == ("foldhash","0.2.0"):
            need(r["declared"]==r["selected"]=="Zlib" and r["licenseFiles"]==["LICENSE"]
                 and r["packageSha256"]==ARCHIVE and files["LICENSE"]==LICENSE, "scoped Zlib exception mismatch")
        elif k == ("unicode-ident","1.0.24"):
            need(r["selected"]=="MIT AND Unicode-3.0" and r["declared"]=="(MIT OR Apache-2.0) AND Unicode-3.0"
                 and {"LICENSE-MIT","LICENSE-UNICODE"}<=files.keys(),"Unicode conjunct missing")
        else:
            need(r["selected"]=="MIT" and r["declared"] in {"MIT","MIT OR Apache-2.0","Apache-2.0 OR MIT","Unlicense OR MIT"}
                 and "LICENSE-MIT" in files, "unreviewed license expression")
    need(("foldhash","0.2.0") in rows,"expected foldhash pin missing")
    if registry_archive is not None:
        need(sha(registry_archive.read_bytes())==ARCHIVE,"reference archive does not match Cargo.lock")
        expected=json.loads((root/"vendor"/FOLD/".cargo-checksum.json").read_bytes())["files"]
        verified={}
        omitted=[]
        with tarfile.open(registry_archive,"r:gz") as src:
            for item in src:
                names=item.name.split("/",1)
                need(names[0]==FOLD and len(names)==2, "unexpected archive path")
                if item.isdir(): continue
                if names[1]==".gitignore" and item.isfile():
                    omitted.append(names[1])
                    continue
                need(item.isfile() and names[1] in expected and names[1] not in verified,"unexpected reference member")
                verified[names[1]]=sha(src.extractfile(item).read())
        need(omitted==[".gitignore"] and verified==expected,"reference archive and vendor differ")
    return len(rows),verified_files

def live_edge(root):
    out=subprocess.run(["cargo","metadata","--locked","--offline","--format-version=1"],cwd=root,check=True,capture_output=True)
    m=json.loads(out.stdout)
    ids={(p["name"],p["version"]):p["id"] for p in m["packages"]}
    nodes={p["id"]:p for p in m["resolve"]["nodes"]}
    sj=nodes[ids[("serde_json","1.0.157")]]
    need("preserve_order" in sj["features"] and any(d["pkg"]==ids[("foldhash","0.2.0")] and any(
        k["kind"] is None and k["target"] is None for k in d["dep_kinds"]) for d in sj["deps"]), "expected normal dependency edge not found")
if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--foldhash-crate",type=pathlib.Path,help="optional original locked .crate for byte comparison")
    args=p.parse_args()
    root=pathlib.Path(__file__).resolve().parents[1]
    counts=verify(root,args.foldhash_crate)
    live_edge(root)
    print(f"PASS: {counts[0]} locked third-party packages, {counts[1]} upstream members; normal serde_json/preserve_order -> foldhash edge")
    print("locked foldhash archive: 11 retained files match, sole omitted file .gitignore" if args.foldhash_crate else "archive comparison not requested; pinned vendor files verified")
