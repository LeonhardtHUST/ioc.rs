"""Real CLI subprocess checks, with independently written temporary documents."""
import json, os, pathlib, subprocess, sys, tempfile
binary = str(pathlib.Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory() as d:
    p = pathlib.Path(d)
    root = p / "root"
    root.mkdir()
    env = dict(os.environ, IOCRS_ALLOWED_ROOTS=str(root), IOCRS_DB_ROOT=str(p/"absent-db"))
    a, b, dup, outside = (root/"a", root/"b", root/"dup", p/"outside")
    a.write_bytes(b"z: old\r\ndrop=\r\n")
    b.write_bytes(b"z: new\nextra=9\n")
    dup.write_bytes(b"k=0\nk=2\n")
    outside.write_bytes(b"private=fixture")
    def run(args, code, use=env):
        r = subprocess.run([binary, "diff", *args], env=use, cwd=root,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        if r.returncode != code: raise ValueError((r.returncode, code))
        if code == 2:
            assert r.stdout == b"" and r.stderr.startswith(b"ioc diff:")
        else: assert r.stderr == b""
        return r.stdout
    r = json.loads(run([a,b],1))
    assert r == {"tool":"diff_ioc","scope":"property_values","equal":False,"changes":[
        {"key":"drop","before":"","after":None},{"key":"extra","before":None,"after":"9"},
        {"key":"z","before":"old","after":"new"}]}
    assert json.loads(run([a,a],0))["equal"]
    run([a],2); run([a,dup],2); run([a,outside],2); run([a,root/"missing"],2)
    run([a,a],2,dict(env,IOCRS_ALLOWED_ROOTS=""))
    run([a,a],2,dict(env,IOCRS_ALLOWED_ROOTS=str(p/"unavailable")))
    if os.name == "posix":
        (root/"link").symlink_to(outside)
        run([a,root/"link"],2)
    assert a.read_bytes()==b"z: old\r\ndrop=\r\n"
print("PASS: actual semantic diff, stable JSON, return codes, invalid inputs and root boundary")
