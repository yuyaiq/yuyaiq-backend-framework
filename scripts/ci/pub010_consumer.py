"""Anonymous Go consumer. Only the offline fixture supplies commands in this candidate."""
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from pub010 import (ORDER, PREFIX, REFS, REPO, TARGET, TIME, VERSION, Stop,
                    evidence, manifest, require)


# Exact internal require edges from the 17 historical go.mod files, in ORDER.
EDGES = {
    "adapters/httpsecurity": ("core",),
    "adapters/oidcsecurity": ("core",),
    "adapters/introspectionsecurity": ("core",),
    "core/postgres": ("core",),
    "oauthclient": ("core",),
    "bff": ("adapters/oidcsecurity", "core", "oauthclient"),
    "adapters/valkeybff": ("bff", "core", "oauthclient"),
    "adapters/postgresbff": ("bff", "core", "oauthclient"),
    "adapters/postgresaudit": ("core", "core/postgres"),
    "adapters/postgresgrants": ("core", "core/postgres", "oauthclient"),
    "core/postgresjobs": ("core", "core/postgres"),
    "core/postgresevents": ("core", "core/postgres"),
}


def requirements(module, mod):
    require(mod["Module"]["Path"] == module)
    require(not mod.get("Replace") and not mod.get("Exclude"))
    actual = sorted((r["Path"], r["Version"]) for r in mod.get("Require") or []
                    if r["Path"] == PREFIX[:-1] or r["Path"].startswith(PREFIX))
    expected = sorted((PREFIX + d, VERSION) for d in EDGES.get(module.removeprefix(PREFIX), ()))
    require(actual == expected)


def closure(name):
    result = {name}
    for child in EDGES.get(name.removeprefix(PREFIX), ()):
        result.update(closure(PREFIX + child))
    return result


def command(directory, env, *args):
    result = subprocess.run(["go", *args], cwd=directory, env=env, timeout=300,
                            stdin=subprocess.DEVNULL, capture_output=True, text=True)
    require(result.returncode == 0, "go command failed")
    return result.stdout


def session(root, mode, path, run):
    work = root / mode
    work.mkdir()
    (work / "home").mkdir()
    env = dict(PATH=path, HOME=str(work / "home"), GOPATH=str(work / "path"),
               GOMODCACHE=str(work / "modules"), GOCACHE=str(work / "cache"),
               GOENV="off", GOWORK="off", GOTELEMETRY="off", GOAUTH="off",
               GOTOOLCHAIN="local", GOPRIVATE="", GONOPROXY="", GONOSUMDB="",
               GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               GOSUMDB="sum.golang.org",
               GOPROXY="direct" if mode == "direct" else "https://proxy.golang.org")
    go = lambda *args: run(work, env.copy(), *args)
    require(go("env", "GOVERSION").strip() == "go1.27.5")
    return work, go


def download(i, row, work, go):
    name = row["path"]
    key = name + "@" + VERSION
    data = json.loads(go("mod", "download", "-json", key))
    info = json.loads(Path(data["Info"]).read_bytes())
    require(data["Path"] == name and data["Version"] == info["Version"] == VERSION)
    require(info["Time"] == TIME and not data.get("Error"))
    origin = dict(VCS="git", URL="https://github.com/" + REPO, Hash=TARGET, Ref=REFS[i], Subdir=ORDER[i])
    require(all(data["Origin"].get(k) == v for k, v in origin.items()))
    require(data["Sum"] == row["go_sum"] and data["GoModSum"] == row["go_mod_sum"])
    for key_name, digest in (("GoMod", "mod_sha256"), ("Zip", "zip_sha256")):
        require(hashlib.sha256(Path(data[key_name]).read_bytes()).hexdigest() == row[digest])
    # Go authenticates the signed tree and inclusion proof in an empty cache.
    record = work / "modules/cache/download/sumdb/sum.golang.org/lookup" / key
    lines = record.read_text().splitlines()
    require(lines[0].isdigit() and lines[-1].startswith("— sum.golang.org "))
    require(lines[1:3] == [name + " " + VERSION + " " + row["go_sum"],
                           name + " " + VERSION + "/go.mod " + row["go_mod_sum"]])
    mod = json.loads(go("mod", "edit", "-json", data["GoMod"]))
    requirements(name, mod)


def graph(raw, allowed, name, go=None):
    observed = set()
    raw = raw.strip()
    while raw:
        row, end = json.JSONDecoder().raw_decode(raw)
        raw = raw[end:].strip()
        require(not row.get("Replace") and not row.get("Error"))
        module = row["Path"]
        require(module != PREFIX.rstrip("/"))
        if module.startswith(PREFIX):
            require(module in allowed and module not in observed)
            observed.add(module)
            require(row["Version"] == VERSION)
            for field, key in (("Sum", "go_sum"), ("GoModSum", "go_mod_sum")):
                if field in row or module == name:
                    require(row[field] == allowed[module][key])
            if go is not None:
                source = row["GoMod"]
                require(hashlib.sha256(Path(source).read_bytes()).hexdigest() == allowed[module]["mod_sha256"])
                requirements(module, json.loads(go("mod", "edit", "-json", source)))
    require(observed == closure(name))


def verify(i, path, run=command):
    """path is a reviewed tool-only PATH. Never inherit a publisher environment."""
    try:
        require(type(i) is int and 2 <= i < len(REFS))
        rows = manifest()
        name = rows[i]["path"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for mode in ("proxy", "direct"):
                download(i, rows[i], *session(root, mode, path, run))
            work, go = session(root, "consumer", path, run)
            go("mod", "init", "example.com/pub010")
            go("mod", "edit", "-go=1.27.5", "-require=" + name + "@" + VERSION)
            (work / "import_test.go").write_text(
                f'package pub010\nimport ("testing"; _ "{name}")\nfunc TestImport(t *testing.T) {{}}\n')
            go("mod", "tidy")
            mod = json.loads(go("mod", "edit", "-json"))
            require(not mod.get("Replace") and not mod.get("Exclude"))
            graph(go("list", "-m", "-json", "all"), {r["path"]: r for r in rows[:i+1]}, name, go)
            require(go("mod", "verify").strip() == "all modules verified")
            require("--- PASS: TestImport " in go("test", "-v", "-count=1", "./..."))
            return evidence(i)
    except Exception:
        raise Stop("anonymous verification failed") from None
