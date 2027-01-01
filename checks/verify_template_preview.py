"""Verify the optional template preview in a temporary independent Cargo workspace."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

FILES = (
    ".gitignore", "Cargo.lock", "Cargo.toml", "LICENSE.md", "README.md",
    "examples/preview.rs", "src/lib.rs", "src/preview.rs", "tests/preview.rs",
    "third-party/freemarker/Apache-FreeMarker-NOTICE",
    "third-party/freemarker/LICENSE", "third-party/freemarker/PROVENANCE.md",
)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", help="Explicitly fetch locked public registry dependencies before offline tests")
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[1] / "extras" / "memory-template-preview"
    with tempfile.TemporaryDirectory(prefix="ioc-template-preview-") as scratch:
        root = Path(scratch)
        package = root / "source"
        for name in FILES:
            original = source / name
            if original.is_symlink() or not original.is_file():
                raise RuntimeError(f"Missing or nonregular source: {name}")
            dest = package / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original, dest)
        env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(root / "target"))
        if args.fetch:
            subprocess.run(["cargo", "fetch", "--locked"], check=True, env=dict(env, CARGO_NET_OFFLINE="false"), cwd=package)
        env["CARGO_NET_OFFLINE"] = "true"
        for opt in (["--no-default-features"], ["--features", "render"]):
            subprocess.run(["cargo", "test", "--locked", "--offline", *opt], check=True, env=env, cwd=package)
        subprocess.run(["cargo", "run", "--locked", "--offline", "--features", "render", "--example", "preview"], check=True, env=env, cwd=package)

if __name__ == "__main__":
    main()
