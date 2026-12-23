"""Portable validation of a pre-tag YBF checkout. Never resolves private paths publicly."""
import argparse
import hashlib
import http.server
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.request
import zipfile
import release_gate

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts/ci"
BASE = "e1af1502fdbc28d09c761ccbe587fc3b93483a16"
BASE_TREE = "ce1e08fbbd9baafc6a7e19fa551ad636ac1440cc"
PREFIX = "github.com/yuyaiq/yuyaiq-backend-framework/"
PRIVATE = "github.com/yuyaiq,github.com/jdvillanuevavillalobos,github.com/*/yuyaiq-backend-framework"
VERSION = "v0.1.1-preview.1"
GO = "go1.27.5"
FORMAT_EXCEPTION = {"adapters/valkeybff/backend.go": "14496e8e0db68287adc7d14c5dc7d4947b9850d9"}
SECRET = re.compile(rb"(?:(?:github_pat_|gh[pousr]_)[A-Za-z0-9_]{30,}|(?:AKIA|ASIA)[A-Z0-9]{16}|npm_[A-Za-z0-9]{30,}|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)")
PATH = re.compile(r"/[A-Za-z0-9!._~+/-]+/(?:@latest|@v/(?:list|[A-Za-z0-9!._~+\-]+\.(?:info|mod|zip)))")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)

def git_paths(ref):
    out = {}
    for entry in git("ls-tree", "-rz", ref).split(b"\0"):
        if entry:
            meta, name = entry.split(b"\t", 1)
            mode, kind, blob = meta.decode().split()
            assert kind == "blob" and mode == "100644"
            out[name.decode()] = blob
    return out

def validate_source():
    assert git("rev-parse", BASE + "^{tree}").decode().strip() == BASE_TREE
    paths = git_paths(BASE)
    assert len(paths) == 442
    for name, expected in paths.items():
        p = ROOT / name
        assert p.is_file() and not p.is_symlink(), "source path missing or invalid"
        data = p.read_bytes()
        actual = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
        assert actual == expected, "approved source bytes changed"
        assert not SECRET.search(data), "bounded credential pattern detected"
    additions = 0
    for name in set(git("ls-files", "--cached", "--others", "--exclude-standard", "-z").decode().split("\0")):
        if name and name not in paths:
            assert name.startswith((".github/workflows/", "scripts/ci/")), "unexpected candidate path"
            p = ROOT/name
            assert p.is_file() and not p.is_symlink(), "unexpected candidate file type"
            assert not SECRET.search(p.read_bytes()), "bounded credential pattern detected"
            additions += 1
    print(f"Approved source: 442/442 blobs; {additions} CI additions; bounded credential scan PASS", flush=True)
    return paths

def route(path, proxy):
    # No URL decoding, dot segments, query, fragment, escaping or fallback.
    if not PATH.fullmatch(path) or any(x in ("", ".", "..") for x in path[1:].split("/")):
        return (404, None)
    module = path.split("/@")[0].lower().replace("!", "")
    # Reject every path in either private owner, including unapproved modules.
    if (any(module == "/" + p or module.startswith("/" + p + "/") for p in PRIVATE.split(",")[:2])
            or re.match(r"/github\.com/[^/]+/yuyaiq-backend-framework(?:/|$)", module)):
        f = proxy / path.lstrip("/")
        if f.is_file() and f.resolve().is_relative_to(proxy.resolve()):
            return (200, f)
        return (404, None)
    return (307, "https://proxy.golang.org" + path)

class Proxy:
    def __init__(self, root):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                status, target = route(self.path, root)
                self.send_response(status)
                if status == 307:
                    self.send_header("Location", target)
                if status == 200:
                    self.send_header("Content-Length", str(target.stat().st_size))
                self.end_headers()
                if status == 200:
                    self.wfile.write(target.read_bytes())
            def log_message(self, *_):
                pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
    def __enter__(self):
        self.thread.start()
        return f"http://127.0.0.1:{self.server.server_port}"
    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


def module_test_failure(stdout, module):
    """Report only source-derived test names/locations and fixed error phrases."""
    files = {}
    sources = []
    for p in module.rglob("*.go"):
        if p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(module.resolve()):
            lines = p.read_text(encoding="utf-8").splitlines()
            sources.append(lines)
            files[p.name] = max(files.get(p.name, 0), len(lines))
    tests = {m.group(1) for lines in sources for line in lines
             if (m := re.match(r"func (Test[A-Za-z0-9_]+)\(", line))}
    phrases = (
        "Access is denied", "Permission denied", "file name too long",
        "The directory name is invalid", "not supported on this platform",
        "The parameter is incorrect", "invalid argument", "no space left on device",
        "not enough space on the disk", "resource temporarily unavailable",
        "The system cannot execute the specified program",
        "exec format error", "signal: killed", "exit status",
        "The system cannot find the path specified",
        "The system cannot find the file specified",
        "The filename or extension is too long",
        "The process cannot access the file because it is being used by another process",
        "The requested address is not valid in its context",
        "Only one usage of each socket address",
        "An attempt was made to access a socket in a way forbidden by its access permissions",
        "context deadline exceeded", "context canceled",
        "certificate signed by unknown authority", "certificate has expired",
        "connection refused", "connection reset", "i/o timeout",
        "undefined:", "cannot use", "build constraints exclude all Go files",
        "panic: test timed out", "fatal error: all goroutines are asleep",
    )
    results = set()
    def add(value):
        if len(results) < 40:
            results.add(value)
    for line in stdout.decode("utf-8", errors="replace").splitlines():
        failed = re.match(r"\s*--- FAIL: (Test[A-Za-z0-9_]+)(?:/[^ ]*)? \(", line)
        if failed and failed.group(1) in tests:
            add("failed test=" + failed.group(1))
        location = re.search(r"(?:^|[\\/\s])([A-Za-z0-9_]+\.go):([0-9]{1,6})(?::[0-9]{1,6})?:", line)
        if location and location.group(1) in files:
            name, number = location.group(1), int(location.group(2))
            if 1 <= number <= files[name]:
                add(f"source={name}:{number}")
        for phrase in phrases:
            if phrase.casefold() in line.casefold():
                add("error=" + phrase)
    return sorted(results) or ["detail unavailable (raw output withheld)"]

def checked(label, args, cwd, env, logs, stdin=None):
    try:
        proc = subprocess.run([str(a) for a in args], cwd=cwd, env=env, input=stdin,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1800)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{label}: FAIL timeout") from None
    (logs / (label + ".log")).write_bytes(proc.stdout)
    # No private module coordinates, source, env, or raw error logs in Actions output.
    if proc.returncode:
        if re.fullmatch(r"test-[0-9]{2}", label) and cwd.resolve().is_relative_to(ROOT.resolve()):
            try:
                details = module_test_failure(proc.stdout, cwd)
            except (OSError, UnicodeError):
                details = ["source diagnostic unavailable (raw output withheld)"]
            for detail in details:
                print(label + " diagnostic:", detail, flush=True)
        raise RuntimeError(f"{label}: FAIL exit={proc.returncode}")
    print(label + ": PASS", flush=True)
    return proc.stdout


# Temporary, focused diagnostic: preserve original assertions and restore bytes.
FOCAL_CORE = "TestOriginRedirectAndForwardedIdentityAreFenced"
CORE_MARKER = re.compile(
    r"YBF_FOCAL_CORE local=([0-9]{1,3}) outside=([0-9]{1,3}) events=([0-9]{1,3}) "
    r"redirect=(true|false) response=(true|false) secret=(true|false) duration_ns=(-?[0-9]{1,19})$")
CORE_ANCHOR = b'\tif localHits.Load() != 2 || outsideHits.Load() != 0 || len(events) != 2 ||\n'
CORE_INSTRUMENT = b'''	diagnosticDuration := int64(-1)
	if len(events) > 1 {
		diagnosticDuration = events[1].Duration.Nanoseconds()
	}
	t.Logf("YBF_FOCAL_CORE local=%d outside=%d events=%d redirect=%t response=%t secret=%t duration_ns=%d",
		localHits.Load(), outsideHits.Load(), len(events),
		len(events) > 0 && events[0].Outcome == "redirect_blocked",
		len(events) > 1 && events[1].Outcome == "response",
		strings.Contains(fmt.Sprint(events), secret), diagnosticDuration)
'''

def core_instrument(data):
    assert data.count(CORE_ANCHOR) == 1
    return data.replace(CORE_ANCHOR, CORE_INSTRUMENT + CORE_ANCHOR)

def focal_summary(raw, core):
    # Emit only narrowly scoped, validated numeric/boolean fields and
    # static test locations/error categories. Never emit arbitrary test output.
    out = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if core:
            m = CORE_MARKER.search(line)
            if m and len(out) < 10:
                out.append("core " + m.group(0))
        else:
            m = re.search(r"unexpected reuse: ([0-9]{1,4}) calls ([0-9]{1,4}) connections$", line)
            if m and len(out) < 10:
                out.append("httpsecurity reuse calls=" + m.group(1) + " connections=" + m.group(2))
    return out

def focused_windows(output, env, logs):
    core_file = ROOT/"core/svchttp/client_test.go"
    original = core_file.read_bytes()
    failures = 0
    core_file.write_bytes(core_instrument(original))
    try:
        # Ten independent process invocations per module; same Go toolchain,
        # guarded local proxy and -short/-count=1/-mod=readonly as hosted CI.
        for label, module, extra, rounds in (
            ("core", ROOT/"core", ["-run", "^"+FOCAL_CORE+"$", "./svchttp"], 10),
            ("httpsecurity", ROOT/"adapters/httpsecurity", ["./..."], 10),
        ):
            if label == "httpsecurity":
                core_file.write_bytes(original)
            for i in range(1, rounds + 1):
                proc = subprocess.run(["go","test","-v","-short","-count=1","-mod=readonly",*extra],
                    cwd=module,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=300)
                (logs/f"focal-{label}-{i:02}.log").write_bytes(proc.stdout)
                diagnostics = focal_summary(proc.stdout, label == "core")
                for detail in diagnostics:
                    print(f"{label} attempt={i:02} {detail}", flush=True)
                if proc.returncode:
                    for detail in module_test_failure(proc.stdout, module):
                        print(f"{label} attempt={i:02} diagnostic: {detail}", flush=True)
                    failures += 1
                print(f"{label} attempt={i:02} exit={proc.returncode}", flush=True)
                if label == "core" and len(diagnostics) != 1:
                    print(f"{label} attempt={i:02} diagnostic marker missing/ambiguous", flush=True)
                    failures += 1
    finally:
        core_file.write_bytes(original)
        validate_source()
    # Diagnostic run is not final full CI: never treat observed failures as pass.
    if failures:
        raise RuntimeError(f"focused Windows reproduction: FAIL observations={failures}")
    print("focused Windows reproduction PASS (not full CI)", flush=True)

def run(output, reuse_cache=None, reuse_buildcache=None, focused=False):
    logs = output / "logs"
    logs.mkdir()
    proxy = output / "proxy"
    proxy.mkdir()
    paths = validate_source()
    bom = json.loads((ROOT/"docs/distribution/public-module-bom.simulation.json").read_text())
    records = bom["modules"] + [bom["cli"]]
    assert bom["simulation_only"] and not bom["official"]
    assert [r["path"].removeprefix(PREFIX) for r in bom["modules"]] == list(release_gate.ORDER)
    assert len(records) == 18 and all(r["version"] == VERSION for r in records)
    env = {k:v for k,v in os.environ.items() if k.upper() not in {
        "GOFLAGS","GOPATH","GOMODCACHE","GOCACHE","GOPROXY","GOENV","GOWORK","GOTOOLCHAIN",
        "GOSUMDB","GOPRIVATE","GONOPROXY","GONOSUMDB","GOVCS","GOINSECURE",
        "GOTOOLDIR","GOROOT","GOOS","GOARCH","GOEXPERIMENT","GH_TOKEN","GITHUB_TOKEN",
        "UAG_TOOLS_DIR","UAG_OFFLINE"} and not k.startswith(("YBF_","UAG_"))}
    env.update(GOENV="off", GOWORK="off", GOTOOLCHAIN="local", GOTELEMETRY="off",
               GOPRIVATE=PRIVATE, GONOPROXY="none", GONOSUMDB=PRIVATE,
               GOSUMDB="sum.golang.org", GOVCS="*:off", GOFLAGS="-buildvcs=false",
               GOPATH=str(output/"gopath"), GOMODCACHE=str(reuse_cache or output/"modcache"),
               GOCACHE=str(reuse_buildcache or output/"gocache"), GIT_TERMINAL_PROMPT="0",
               NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
    ver = checked("go-version", ["go","version"], ROOT, env, logs).decode()
    assert ver.startswith("go version "+GO+" ")
    gofmt = shutil.which("gofmt", path=env["PATH"])
    # Exact historical exception, no source mutation and no new formatting drift.
    files = [name for name in paths if name.endswith(".go")]
    for name in files + ["scripts/ci/ziptool.go"]:
        result = subprocess.run([gofmt,"-l",str(ROOT/name)], capture_output=True, check=True)
        if result.stdout:
            assert FORMAT_EXCEPTION.get(name) == paths.get(name) and name in FORMAT_EXCEPTION
    print("gofmt: PASS (one exact pre-existing source exception)", flush=True)
    suffix = ".exe" if os.name == "nt" else ""
    with Proxy(proxy) as url:
        env["GOPROXY"] = url
        binpath = output/("ziptool"+suffix)
        helper = output/"helper"
        helper.mkdir()
        for src,dst in [("ziptool.mod","go.mod"),("ziptool.sum","go.sum"),("ziptool.go","main.go")]:
            shutil.copyfile(SCRIPTS/src,helper/dst)
        checked("zip-helper", ["go","build","-mod=readonly","-o",binpath,"."],helper,env,logs)
        for index,r in enumerate(records):
            src = ROOT/r["path"].removeprefix(PREFIX)
            out = checked(f"module-artifact-{index+1:02}", [binpath,r["path"],VERSION,src,proxy,r["info_time"]], ROOT, env, logs)
            actual = json.loads(out)
            assert all(actual[k] == r[k] for k in ("go_sum","go_mod_sum","zip_sha256","mod_sha256","info_sha256"))
        if focused:
            assert os.name == "nt", "Windows reproduction requires native Windows"
            focused_windows(output, env, logs)
            return
        # Fresh reconstruction and validated raw bytes, no public private-module lookup.
        consumer = output/"consumer"
        consumer.mkdir()
        (consumer/"go.mod").write_bytes(("module example.invalid/ybf-ci\n\ngo 1.27.5\nrequire (\n" +
                 "".join(f'{r["path"]} {VERSION}\n' for r in records)+")\n").encode())
        (consumer/"go.sum").write_bytes("".join(f'{r["path"]} {VERSION} {r["go_sum"]}\n{r["path"]} {VERSION}/go.mod {r["go_mod_sum"]}\n' for r in records).encode())
        for i,r in enumerate(records):
            out = checked(f"consumer-download-{i+1:02}", ["go","mod","download","-json",r["path"]+"@"+VERSION], consumer, env, logs)
            got = json.loads(out)
            assert got["Sum"] == r["go_sum"] and got["GoModSum"] == r["go_mod_sum"]
        # Fetch entire public advisory snapshot, never send private module identities.
        dbzip = output/"vulndb.zip"
        with urllib.request.urlopen("https://vuln.go.dev/vulndb.zip", timeout=90) as response:
            dbzip.write_bytes(response.read())
        db = output/"vulndb"
        db.mkdir()
        with zipfile.ZipFile(dbzip) as z:
            assert z.testzip() is None
            for member in z.infolist():
                p = PurePosixPath(member.filename)
                assert not p.is_absolute() and ".." not in p.parts and "\\" not in member.filename
            z.extractall(db)
        meta = json.loads((db/"index/db.json").read_text())
        print("Fresh advisory snapshot:",meta["modified"],"sha256="+sha(dbzip.read_bytes()),flush=True)
        env["GOBIN"] = str(output/"bin")
        (output/"bin").mkdir()
        checked("govulncheck-install", ["go","install","golang.org/x/vuln/cmd/govulncheck@v1.11.0"], consumer, env, logs)
        scanner = output/"bin"/("govulncheck"+suffix)
        def scan(label, cwd, *args):
            checked(label,[scanner,"-db",db.as_uri(),*args],cwd,env,logs)
        scan("zip-helper-vulnerability",helper,"-mode=binary",binpath)
        build_output=output/"module-builds"
        build_output.mkdir()
        for i,d in enumerate([r["path"].removeprefix(PREFIX) for r in records]+bom["source_only_modules"]):
            module = ROOT/d
            checked(f"test-{i+1:02}",["go","test","-short","-count=1","-mod=readonly","./..."],module,env,logs)
            package_names=checked(f"package-names-{i+1:02}",["go","list","-mod=readonly","-f","{{.Name}}","./..."],module,env,logs)
            build_args=["go","build","-mod=readonly"]
            if b"main" in package_names.splitlines():
                destination=build_output/str(i+1)
                destination.mkdir()
                build_args.extend(["-o",str(destination)+os.sep])
            checked(f"build-{i+1:02}",build_args+["./..."],module,env,logs)
            scan(f"vulnerability-{i+1:02}",module,"./...")
        # Verify declared exact external license bytes from approved inventory.
        licenses=json.loads((ROOT/"docs/distribution/third-party-licenses.json").read_text())["components"]
        for i,c in enumerate(licenses):
            out=checked(f"license-{i+1:03}",["go","mod","download","-json",c["module"]+"@"+c["version"]],consumer,env,logs)
            moddir=Path(json.loads(out)["Dir"])
            for item in c["license_files"]:
                assert sha((moddir/item["name"]).read_bytes())==item["sha256"], "license evidence drift"
        cli=output/"bin"/("ybfctl"+suffix)
        checked("cli-install",["go","install",bom["cli"]["path"]+"@"+VERSION],consumer,env,logs)
        checked("cli-audit",[cli,"audit",ROOT],consumer,env,logs)
        bad=output/"disabled"
        bad.mkdir()
        result=subprocess.run([cli,"backend","generate-release",bad,proxy],env=env,cwd=consumer,
            input=(ROOT/"tools/ybfctl/backend-fixtures/supplier.json").read_bytes(),capture_output=True,timeout=60)
        assert result.returncode!=0 and not any(bad.iterdir())
        print("CLI release disabled: PASS",flush=True)
        for name,mode,fixture in [("base","backend","backend-fixtures/supplier.json"),
             ("otel","backend","backend-fixtures/supplier-otel.json"),("worker","worker","worker-fixtures/inventory.json")]:
            destination=output/name
            destination.mkdir()
            checked("generate-"+name,[cli,mode,"generate-public",destination,proxy],consumer,env,logs,
                    (ROOT/"tools/ybfctl"/fixture).read_bytes())
            items=list(destination.iterdir())
            assert len(items)==1 and items[0].is_dir()
            app=items[0]
            target="./cmd/worker" if name=="worker" else "./cmd/server"
            checked("external-test-"+name,["go","test","-short","-count=1","-mod=readonly","./..."],app,env,logs)
            exe=output/"bin"/(name+suffix)
            checked("external-build-"+name,["go","build","-mod=readonly","-o",exe,target],app,env,logs)
            scan("external-vulnerability-"+name,app,"./...")
            scan("external-binary-"+name,app,"-mode=binary",exe)
        scan("cli-binary",consumer,"-mode=binary",cli)
    validate_source()
    print("CI validation PASS; synthetic local distribution only.",flush=True)

def main():
    if not __debug__:
        raise RuntimeError("CI assertions must remain enabled")
    p=argparse.ArgumentParser()
    p.add_argument("--local-output",type=Path)
    p.add_argument("--reuse-local-module-cache",type=Path)
    p.add_argument("--reuse-local-build-cache",type=Path)
    p.add_argument("--focused-windows",action="store_true")
    a=p.parse_args()
    if a.local_output:
        a.local_output.mkdir(parents=True,exist_ok=False)
        run(a.local_output.resolve(),a.reuse_local_module_cache,a.reuse_local_build_cache,a.focused_windows)
    else:
        assert not (a.reuse_local_module_cache or a.reuse_local_build_cache)
        with tempfile.TemporaryDirectory(prefix="ybf-ci-") as temp:
            run(Path(temp),focused=a.focused_windows)
if __name__=="__main__":
    main()
