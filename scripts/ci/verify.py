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

# Exact PO-authorized tests, CLI native output policy, and preview metadata delta.
# All unchanged original source blobs remain exact; 17 library artifacts are preserved.
TEST_METADATA_MODIFIED = {
    "adapters/httpsecurity/adapter_test.go": "d74b45c911586846d0f4dd6444f8553fec5a6c7b",
    "adapters/httpsecurity/go.sum": "6c93beab9e8019b04d932fcd374482a361981b4d",
    "adapters/introspectionsecurity/adapter_test.go": "7986ae1f5cddc4e0f6dbb1f283b168c4f2a9b37b",
    "adapters/introspectionsecurity/go.sum": "6c93beab9e8019b04d932fcd374482a361981b4d",
    "adapters/introspectionsecurity/integration_test.go": "fc6441c169e629dc0ccf49168f4c92025c1d1f5a",
    "adapters/oidcsecurity/go.sum": "64a51a2a1352ad6eb49e8dc3e5cebe62c66c7b1a",
    "adapters/postgresaudit/go.sum": "ecd18e7c63e927076977733076d77c6f243e13d7",
    "adapters/postgresbff/go.sum": "e734b8d6c17d6019561d0f603fb2ef727712b7c7",
    "adapters/postgresgrants/go.sum": "2bdc933176cfb80ba71939d3fe6e905666ae33a2",
    "adapters/valkeybff/go.sum": "90f7e0433a4e90e7483b20227a462063ae7c66ce",
    "bff/go.sum": "b03d12cc5d011340d7975eda2a4274d2059ded0f",
    "core/postgres/config_test.go": "dabfdcba807d6495b54a42bca3d2e34e013d06eb",
    "core/postgres/go.sum": "c0c1f9df981375875923413575c5c0bd5fc2f3f2",
    "core/postgresevents/go.sum": "ecd18e7c63e927076977733076d77c6f243e13d7",
    "core/postgresjobs/go.sum": "ecd18e7c63e927076977733076d77c6f243e13d7",
    "core/svchttp/client_test.go": "033ab5c6635eed15bddc5f4a3f2665fbe7027aa3",
    "docs/distribution/public-module-bom.simulation.json": "9a7c46dabd8eb769d8a450e224330f8abd2ff9ec",
    "docs/distribution/third-party-licenses.json": "ab325e59bc7f0650f2813a972c00e224d5ea4f36",
    "examples/products-api/go.sum": "fe2e4efd999a261b9253ce061437262a9f3afcd7",
    "oauthclient/go.sum": "6c93beab9e8019b04d932fcd374482a361981b4d",
    "oauthclient/operations_test.go": "fea37e9c6f2957c2e82bf11a25e925876ab3247b",
    "tools/ybfctl/backend_generate.go": "443f7e31c0db411bca552f7333f6174c3e61d485",
    "tools/ybfctl/backend_test.go": "2ec348b407344e166653b09d455d5ffc75a81e1c",
    "tools/ybfctl/go.mod": "d4cbb999d69ecd9ca293c4c8d8519bc86b2247fd",
    "tools/ybfctl/public_mode.go": "275d4107532aeb2c5b7594918517a4fa18757ad0",
    "tools/ybfctl/worker.go": "3fc3518b6d40cb9e0aca9e24df9da470264b83cd",
}
TEST_ADDED = {
    "adapters/httpsecurity/credential_linux_test.go": "50fca6383d0e6fd2c543cbfb5beacbfb4cd07c23",
    "adapters/httpsecurity/credential_unsupported_test.go": "cf6b9fc47a5b265c49e74f5fa7650d5bd940f99f",
    "adapters/introspectionsecurity/adapter_linux_test.go": "4982734e36d1c08d2b292d8f5b3b942b0eda6137",
    "adapters/introspectionsecurity/adapter_unsupported_test.go": "54f991cf63000bede23ff4269e40657dce1061ef",
    "core/examples/secure-configuration/main_unsupported_test.go": "a722ac78da7908bad90beecc2f1bebc75a3ba132",
    "core/postgres/file_password_linux_test.go": "5cc67c4dd4456e49f65c5660471ab3c1ddeadbad",
    "core/postgres/file_password_unsupported_test.go": "113ace2d9125dceb8b61fd43427bdc5852ed7296",
    "core/secureconfig/secret_unsupported_test.go": "6d019dfd94879884ad46b03c02c47bd2d67c511b",
    "tools/ybfctl/go.sum": "bd039cc54062f7f3d758a93c4f1e12d279b6277a",
    "tools/ybfctl/output_root.go": "e3a00aabc3b56d73195b3eb847cbe5a57f29423f",
    "tools/ybfctl/output_root_linux.go": "3ff7c63cee6f300a8fc3113ad020ef1dfa525259",
    "tools/ybfctl/output_root_linux_test.go": "ce717411df7a7b62efe85923bd52cabb79a1ae4e",
    "tools/ybfctl/output_root_test.go": "60a7941391f496b83b621023d998f787f859801a",
    "tools/ybfctl/output_root_unsupported.go": "dce9cb33341e0cccbc2e9cebb5e4f9b6f7ceaca4",
    "tools/ybfctl/output_root_windows.go": "400ad6d18f76d853f816ed495a1459c3a82d96c1",
    "tools/ybfctl/output_root_windows_test.go": "59164a554fbb5c1299150a1a476fbd678e5395a3",
}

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
    assert TEST_METADATA_MODIFIED.keys() <= paths.keys()
    assert not (TEST_ADDED.keys() & paths.keys())
    paths.update(TEST_METADATA_MODIFIED)
    paths.update(TEST_ADDED)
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
    print(f"Approved source: {442-len(TEST_METADATA_MODIFIED)} unchanged baseline blobs; {len(TEST_METADATA_MODIFIED)} exact modified and {len(TEST_ADDED)} exact added authorized source blobs; {additions} CI additions; bounded credential scan PASS", flush=True)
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
        "use a private, non-symlink output root", "secure output root unsupported on this platform or filesystem",
        "unsafe output directory", "output root replaced", "destination was replaced", "valid private native directory rejected",
        "private Linux root rejected", "read-only ACL rejected", "drive spelling alias rejected", "exclusive output creation failed",
        "The parameter is incorrect", "destination is not empty", "destination already exists", "junction fixture failed",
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

def run(output, reuse_cache=None, reuse_buildcache=None, cli_native=False, native_fixtures=False):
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
        if cli_native:
            # Only resolve the exact public SQLC build lock and report failing
            # public module identities. No private module names or URL/token values.
            folder=output/"sqlc-download-probe"
            folder.mkdir()
            for ext in (".mod",".sum"):
                shutil.copyfile(ROOT/"tools/ybfctl/public-tools"/("sqlc"+ext),folder/("go"+ext))
            lock=(folder/"go.mod").read_text()
            approved=set()
            for line in lock.splitlines():
                fields=line.strip().split()
                if fields and fields[0]=="require": fields=fields[1:]
                if len(fields)>=2 and "/" in fields[0] and re.fullmatch(r"v[0-9][a-zA-Z0-9.+-]*",fields[1]):
                    approved.add((fields[0],fields[1]))
            for line in (folder/"go.sum").read_text().splitlines():
                fields=line.split()
                if len(fields)==3:
                    approved.add((fields[0],fields[1].removesuffix("/go.mod")))
            assert approved and not any("yuyaiq" in path.lower() for path,_ in approved)
            p=subprocess.run(["go","mod","download","-json","all"],cwd=folder,env={**env,"GOFLAGS":"-mod=readonly"},
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=900)
            raw=p.stdout.decode("utf-8",errors="replace")
            decoder=json.JSONDecoder()
            pos=0
            successes=failures=0
            while pos<len(raw):
                while pos<len(raw) and raw[pos].isspace(): pos+=1
                if pos==len(raw): break
                obj,pos=decoder.raw_decode(raw,pos)
                path,ver=obj.get("Path",""),obj.get("Version","")
                if obj.get("Error"):
                    failures+=1
                    err=obj["Error"].lower()
                    category=next((k for k in ("404 not found","403 forbidden","502 bad gateway","503 service unavailable",
                        "checksum mismatch","missing go.sum entry","unexpected eof","connection reset","i/o timeout",
                        "tls handshake timeout","not enough space","access is denied") if k in err),"other")
                    artifact=next((k for k in (".zip",".mod",".info") if k in err),"unknown")
                    endpoint="guarded_proxy" if "127.0.0.1" in err else "public_proxy" if "proxy.golang.org" in err else "sumdb" if "sum.golang.org" in err else "unknown"
                    for match in re.finditer(r"(?:https://proxy[.]golang[.]org|http://127[.]0[.]0[.]1:[0-9]+)/([A-Za-z0-9._!/-]{1,200})/@v/(v[0-9][A-Za-z0-9.+-]{0,100})[.](zip|mod|info)",obj["Error"]):
                        mpath,mver,mext=match.groups()
                        if not re.search(r"yuyaiq|jdvillanuevavillalobos",mpath,re.I):
                            print("SQLC_FAILED_REQUEST "+mpath+"@"+mver+" "+mext,flush=True)
                    if re.fullmatch(r"[A-Za-z0-9._!/-]{1,200}",path) and re.fullmatch(r"v[0-9][A-Za-z0-9.+-]{0,100}",ver) and not re.search(r"yuyaiq|jdvillanuevavillalobos",path,re.I):
                        classification="locked" if (path,ver) in approved else "transitive"
                        print("SQLC_DOWNLOAD_FAIL "+path+"@"+ver+" "+category+" "+artifact+" "+endpoint+" "+classification,flush=True)
                    else:
                        print("SQLC_DOWNLOAD_FAIL redacted_or_unknown "+category+" "+artifact+" "+endpoint+" path_present="+str(bool(path))+" version_present="+str(bool(ver)),flush=True)
                else: successes+=1
            if p.stderr:
                err=p.stderr.decode("utf-8",errors="replace").lower()
                for k in ("404 not found","403 forbidden","checksum mismatch","missing go.sum entry","updates to go.mod needed","connection reset","i/o timeout"):
                    if k in err: print("SQLC_DOWNLOAD_STDERR "+k,flush=True)
            print("SQLC_DOWNLOAD_RESULT pass="+str(successes)+" fail="+str(failures)+" exit="+str(p.returncode),flush=True)
            validate_source()
            if p.returncode or failures: raise RuntimeError("SQLC locked public download FAIL")
            return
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
        warm_native_backend_tools(output,consumer,env,logs)
        checked("cli-audit",[cli,"audit",ROOT],consumer,env,logs)
        bad=generation_fixture(output,"disabled",native_fixtures)
        result=subprocess.run([cli,"backend","generate-release",bad,proxy],env=env,cwd=consumer,
            input=(ROOT/"tools/ybfctl/backend-fixtures/supplier.json").read_bytes(),capture_output=True,timeout=60)
        assert result.returncode!=0 and not any(bad.iterdir())
        print("CLI release disabled: PASS",flush=True)
        for name,mode,fixture in [("base","backend","backend-fixtures/supplier.json"),
             ("otel","backend","backend-fixtures/supplier-otel.json"),("worker","worker","worker-fixtures/inventory.json")]:
            destination=generation_fixture(output,name,native_fixtures)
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

def warm_native_backend_tools(output,consumer,env,logs):
    if os.name != "nt":
        return
    # Keep the CLI's five-minute generation deadline and exact build-tool
    # locks. Populate the same isolated Go caches, not alternative tools.
    warm=output/"tool-warm"
    warm.mkdir()
    for name,pkg in [("ogen","github.com/ogen-go/ogen/cmd/ogen"),
                     ("sqlc","github.com/sqlc-dev/sqlc/cmd/sqlc")]:
        folder=warm/name
        folder.mkdir()
        for ext in (".mod",".sum"):
            shutil.copyfile(ROOT/"tools/ybfctl/public-tools"/(name+ext),folder/("go"+ext))
        checked("warm-"+name,["go","build","-buildvcs=false","-mod=readonly",
                    "-modfile="+str(folder/"go.mod"),"-o",folder/(name+".exe"),pkg],
                    consumer,{**env,"GOFLAGS":""},logs)

def remove_native_ci_workspace(root):
    # Go owns the read-only module cache. Clean that exact private cache
    # before removing the disposable runner workspace.
    if (root/"modcache").exists():
        env={k:v for k,v in os.environ.items() if not k.upper().startswith("GO")
             and k.upper() not in {"GH_TOKEN","GITHUB_TOKEN"}}
        env.update(GOENV="off",GOWORK="off",GO111MODULE="on",GOTOOLCHAIN="local",
                   GOTELEMETRY="off",GOPROXY="off",GOSUMDB="off",GOMODCACHE=str(root/"modcache"))
        p=subprocess.run(["go","clean","-modcache"],cwd=root,env=env,
                         stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
        if p.returncode:
            raise RuntimeError("isolated Go module-cache cleanup failed")
    shutil.rmtree(root)

def native_ci_workspace():
    # Go TempDir passed the CLI's native Windows root policy; Python's
    # temporary ancestor DACL did not. Create only disposable fixtures with
    # Go's platform implementation, not by changing the caller's ACL.
    with tempfile.TemporaryDirectory(prefix="ybf-ci-bootstrap-") as bootstrap:
        helper=Path(bootstrap)/"main.go"
        helper.write_text("package main\nimport (\"fmt\";\"os\";\"path/filepath\")\nfunc main() {\n root,e:=os.MkdirTemp(\"\",\"ybf-ci-\");if e!=nil{os.Exit(1)}\n for _,n:=range []string{\"base\",\"otel\",\"worker\",\"disabled\"} {\n if e=os.Mkdir(filepath.Join(root,n),0700);e!=nil{_ = os.RemoveAll(root);os.Exit(1)}\n }\n fmt.Print(root)\n}\n",encoding="utf-8")
        env={k:v for k,v in os.environ.items() if not k.upper().startswith("GO")
             and k.upper() not in {"GH_TOKEN","GITHUB_TOKEN"}}
        env.update(GOENV="off",GOWORK="off",GO111MODULE="off",GOTOOLCHAIN="local",
                   GOTELEMETRY="off",GOPROXY="off",GOSUMDB="off",GOFLAGS="-buildvcs=false")
        p=subprocess.run(["go","run",str(helper)],cwd=bootstrap,env=env,
                         stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
        if p.returncode:
            raise RuntimeError("native CI workspace creation failed (raw output withheld)")
        root=Path(os.fsdecode(p.stdout))
        assert root.is_absolute() and root.name.startswith("ybf-ci-")
        assert root.parent.resolve()==Path(tempfile.gettempdir()).resolve()
        assert root.is_dir() and not root.is_symlink()
        assert {p.name for p in root.iterdir()}=={"base","otel","worker","disabled"}
        return root

def generation_fixture(output,name,native_fixtures):
    destination=output/name
    if native_fixtures:
        assert destination.is_dir() and not destination.is_symlink() and not any(destination.iterdir())
    else:
        destination.mkdir(mode=0o700)
    return destination

def main():
    if not __debug__:
        raise RuntimeError("CI assertions must remain enabled")
    p=argparse.ArgumentParser()
    p.add_argument("--cli-native",action="store_true")
    p.add_argument("--local-output",type=Path)
    p.add_argument("--reuse-local-module-cache",type=Path)
    p.add_argument("--reuse-local-build-cache",type=Path)
    a=p.parse_args()
    if a.local_output:
        a.local_output.mkdir(parents=True,exist_ok=False)
        run(a.local_output.resolve(),a.reuse_local_module_cache,a.reuse_local_build_cache,a.cli_native)
    else:
        assert not (a.reuse_local_module_cache or a.reuse_local_build_cache)
        if os.name == "nt":
            root=native_ci_workspace()
            try:
                run(root,cli_native=a.cli_native,native_fixtures=True)
            finally:
                failed=sys.exc_info()[0] is not None
                try:
                    remove_native_ci_workspace(root)
                except (OSError,RuntimeError,subprocess.TimeoutExpired):
                    print("native CI workspace cleanup failed",flush=True)
                    if not failed: raise
        else:
            with tempfile.TemporaryDirectory(prefix="ybf-ci-") as temp:
                run(Path(temp),cli_native=a.cli_native)
if __name__=="__main__":
    main()
