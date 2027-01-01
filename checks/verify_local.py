"""Run the ordinary locked build/tests against a clean temporary Cargo home and scratch.
Use from an extracted candidate, with the required Rust toolchain already on PATH.
Pass --java for optional semantic comparison using a local JDK with source-file launch."""
import argparse, os, pathlib, subprocess, sys, tempfile
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--java",action="store_true")
    args=p.parse_args()
    repo=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="properties-audit-") as d:
        # A Windows TEMP can use an 8.3 alias. Resolve only our own, already
        # created scratch directory; do not widen the service's load grammar.
        tmp=pathlib.Path(os.path.realpath(d, strict=True))
        if os.name=="nt" and not (tmp.is_absolute() and len(tmp.drive)==2 and tmp.drive[1]==":"):
            raise ValueError("verification needs a local drive-letter temporary directory")
        for sub in ["tmp","cargo-home","probe","home","cache"]: (tmp/sub).mkdir()
        base={k:v for k,v in os.environ.items() if not k.startswith(("IOCRS_", "IOCMCP_", "STM32CUBEMX_", "CUBEIDE_", "STM32CUBE_"))}
        # Keep the caller's installed Rust toolchain available while isolating Cargo
        # caches and the application's HOME. rustup otherwise looks in the new
        # temporary home and cannot find the already selected default toolchain.
        base.setdefault("RUSTUP_HOME", str(pathlib.Path.home() / ".rustup"))
        env=dict(base,HOME=str(tmp/"home"),USERPROFILE=str(tmp/"home"),XDG_CACHE_HOME=str(tmp/"cache"),
                 LOCALAPPDATA=str(tmp/"cache"),CARGO_INCREMENTAL="0",CARGO_HOME=str(tmp/"cargo-home"),CARGO_TARGET_DIR=str(tmp/"target"),
                 CARGO_NET_OFFLINE="true",TMPDIR=str(tmp/"tmp"),TEMP=str(tmp/"tmp"),
                 TMP=str(tmp/"tmp"),PYTHONDONTWRITEBYTECODE="1")
        def run(*arguments): subprocess.run(arguments,env=env,cwd=repo,check=True)
        run("cargo","build","--workspace","--locked","--offline")
        run("cargo","test","--workspace","--locked","--offline")
        ext=".exe" if os.name=="nt" else ""
        ioc=tmp/"target/debug"/("ioc"+ext)
        text=tmp/"target/debug"/("ioc-text"+ext)
        run(sys.executable,"checks/profile_smoke.py",ioc,text)
        run(sys.executable,"checks/property_diff_smoke.py",ioc)
        run(sys.executable,"checks/third_party.py")
        run(sys.executable,"checks/test_third_party.py")
        if args.java:
            run("cargo","run","--locked","--offline","-p","ioc-core","--example","properties_probe","--",tmp/"probe")
            run("java","checks/CheckProperties.java",tmp/"probe/fixture.properties",tmp/"probe/expected.bin")
if __name__=="__main__":main()
