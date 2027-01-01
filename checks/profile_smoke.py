"""Black-box checks on built executables, using only a temporary synthetic project."""
import json, os, pathlib, subprocess, sys, tempfile
ioc, text = [str(pathlib.Path(x).resolve()) for x in sys.argv[1:]]
def frame(value):
    data = json.dumps(value).encode("utf-8")
    return b"Content-Length: " + str(len(data)).encode() + b"\r\n\r\n" + data
def unpack(data):
    while data:
        head, data = data.split(b"\r\n\r\n", 1)
        key, size = head.split(b": ")
        assert key.lower() == b"content-length"
        size = int(size)
        yield json.loads(data[:size])
        data = data[size:]
def denied(v):
    assert v["ok"] is False and len(v) == 16 and v["launches"] == 0
    assert v["code"] == "E_ENV_BACKEND_UNAVAILABLE"
    assert v["details"]["reason"] == "license_clearance_required"
    assert v["data"]["available"] is False and v["artifacts"]["files"] == []
    assert v["receipt"] is None
def run(argv, expect, inp=None):
    r = subprocess.run(argv, cwd=root, env=env, input=inp, capture_output=True, timeout=15)
    assert r.returncode == expect, (argv[1:3],r.returncode,r.stderr.decode()[:250])
    return r
with tempfile.TemporaryDirectory() as t:
    root = pathlib.Path(t)
    model = root / "sample.ioc"
    original = b"# independent sample\r\nMcu.IPNb=0\r\nMcu.PinsNb=0\r\n"
    model.write_bytes(original)
    env = {k:v for k,v in os.environ.items() if not k.startswith(("IOCRS_","IOCMCP_"))}
    env.update(IOCRS_ALLOWED_ROOTS=str(root), XDG_CACHE_HOME=str(root/"cache"))
    for name in ("inspect","inspect_ioc","validate","validate_ioc"):
        result=json.loads(run([ioc,"cli",name,str(model)],0).stdout)
        assert result["ok"] and result["launches"] == 0 and not result["artifacts"]["files"]
    for name in ("generate","generate_project","generate_offline"):
        env["IOCRS_DB_ROOT"] = str(root/"missing-db")
        env["IOCRS_ENV_MANIFEST"] = str(root/"missing-manifest")
        env["IOCRS_OFFLINE_SCRATCH_ROOT"] = str(root/"scratch")
        for args in ([],[str(model),str(root/"after"),"--force"]):
            r=run([ioc,"cli",name,*args],1)
            denied(json.loads(r.stdout))
            assert r.stderr == b""  # refusal preceded even boot/database diagnostics
    del env["IOCRS_ENV_MANIFEST"], env["IOCRS_DB_ROOT"]
    r=run([ioc,"cli","plan",str(model),"--changes","[]"],1)
    assert not json.loads(r.stdout)["ok"] and json.loads(r.stdout)["launches"] == 0
    reqs=[("initialize",{}),("ping",{}),("tools/list",{})]
    for name in ("generate_project","generate_offline"):
        for args in ({},{"ioc_path":str(model),"output_dir":str(root/"after"),"layout":"flat"}):
            reqs.append(("tools/call",{"name":name,"arguments":args}))
    reqs.append(("tools/call",{"name":"inspect_ioc","arguments":{"ioc_path":str(model)}}))
    transport=b"".join(frame({"jsonrpc":"2.0","id":i,"method":m,"params":p})
                       for i,(m,p) in enumerate(reqs))
    replies=list(unpack(run([ioc,"serve"],0,transport).stdout))
    assert [v["id"] for v in replies] == list(range(len(reqs)))
    assert replies[0]["result"]["protocolVersion"] and replies[1]["result"] == {}
    assert len(replies[2]["result"]["tools"]) == 8
    for v in replies[3:-1]:
        assert v["result"]["isError"]; denied(v["result"]["structuredContent"])
    assert replies[-1]["result"]["structuredContent"]["ok"] is True
    assert set(root.iterdir()) == {model} and model.read_bytes() == original
    out=root/"copy.ioc"
    run([text,"roundtrip",str(model),str(out)],0)
    assert out.read_bytes()==original
    run([text,"set-copy",str(model),"Example.Choice","1",str(out)],2)
    run([text,"roundtrip",str(model),str(model)],2)
    run([text,"generate",str(model),str(root/"after")],2)
    assert set(root.iterdir())=={model,out} and model.read_bytes()==out.read_bytes()==original
print("PASS: 4 static CLI aliases, gated plan, 6 generation refusals before boot, 8 framed MCP exchanges, exact/no-clobber text I/O.")
