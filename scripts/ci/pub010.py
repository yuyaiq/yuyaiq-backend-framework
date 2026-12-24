"""PUB-010 model. No live transport, dispatch inputs or live activation path."""
import hashlib
import json
import re
import sys
from copy import deepcopy
from pathlib import Path

from release_gate import ORDER, VERSION, eligible

ROOT = Path(__file__).resolve().parents[2]
REPO = "yuyaiq/yuyaiq-backend-framework"
PREFIX = "github.com/" + REPO + "/"
TARGET = "92b7a6c29bf892d98f5da3b9259436a8e51ddd98"
TREE = "edcc691f5689958ae568febf68cf6a48e90aa1af"
BOM = "8cab7e2230d3009d358f148028a180587ee2bc06"
TIME = "2026-12-23T22:25:16Z"
GATE = "30401016"
RULES = json.loads(Path(__file__).with_name("pub010_rules.json").read_bytes())
REFS = tuple(f"refs/tags/{name}/{VERSION}" for name in ORDER)


class Stop(Exception):
    pass


def require(ok, reason="precondition"):
    if not ok:
        raise Stop(reason)


def manifest():
    data = (ROOT / "docs/distribution/public-module-bom.simulation.json").read_bytes()
    require(hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest() == BOM)
    rows = json.loads(data)["modules"]
    require(len(rows) == len(set(REFS)) == 17 and VERSION == "v0.1.1-preview.1")
    for name, row in zip(ORDER, rows):
        require(row["path"] == PREFIX + name and row["version"] == VERSION)
    return rows


def evidence(i):
    row = manifest()[i]
    return dict(ref=REFS[i], commit=TARGET, time=TIME, status="PASS",
                **{k: row[k] for k in ("go_sum", "go_mod_sum", "mod_sha256", "zip_sha256")})


def rule(ref=None):
    value = deepcopy(RULES[GATE])
    if ref is not None:
        require(ref in REFS[2:])
        value["conditions"]["ref_name"]["exclude"] = [ref]
    return value


def writable(value):
    return {k: deepcopy(v) for k, v in value.items() if k != "current_user_can_bypass"}


def expected(workflow, branches, count):
    return dict(repository=REPO, id=1508241262, historical=(TARGET, TREE, BOM),
                main=workflow, branches=deepcopy(branches), exclusive=True,
                tags={ref: ("commit", TARGET) for ref in REFS[:count]},
                rules=deepcopy(RULES))


def transaction(reader, admin, contents, ref, before):
    """Ports must perform one request without retries. No writes during recovery reads."""
    original, own = rule(), rule(ref)
    require(admin.get(GATE) == original)
    try:
        admin.put(GATE, writable(own))
        require(admin.get(GATE) == own, "open readback")
        before["rules"][GATE] = own
        require(reader.snapshot() == before, "drift after opening")
        try:
            contents.post("git/refs", {"ref": ref, "sha": TARGET})
        except BaseException:
            # An absent ref after a timeout does not prove the write failed.
            observed = reader.ref(ref)
            require(observed in (None, ("commit", TARGET)), "conflicting ref")
            raise
        require(reader.ref(ref) == ("commit", TARGET), "ref readback")
    finally:
        failing = sys.exc_info()[0] is not None
        try:
            current = admin.get(GATE)
            if current == own:
                try:
                    admin.put(GATE, writable(original))
                finally:
                    require(admin.get(GATE) == original)
            else:
                require(current == original)
        except BaseException:
            raise Stop("URGENT reconcile creation gate") from None
        require(current == own or failing, "unexpected closure")


def serial(env, workflow, branches, reader, admin, contents, ledger, consume):
    """Trusted reviewed workflow and branch inventory are independent of dispatch data."""
    try:
        require(re.fullmatch("[0-9a-f]{40}", workflow))
        require(eligible(env) and env["GITHUB_SHA"] == workflow and workflow != TARGET)
        require(env.get("GITHUB_ACTOR_ID") == "186415100" and branches["main"] == workflow)
        require(all(re.fullmatch("[0-9a-f]{40}", sha) for sha in branches.values()))
        require(reader.admin_identity() == (186415100, 1508241262, True))
        manifest()
        prior = ledger.load()
        require(2 <= len(prior) <= len(REFS))
        require(prior == [evidence(j) for j in range(len(prior))], "receipt mismatch")
        # A single published but unverified next ref may be consumed without a POST.
        n = len(prior)
        state = reader.snapshot()
        pending = n < len(REFS) and state == expected(workflow, branches, n + 1)
        require(ledger.pending() == (REFS[n] if pending else None), "unreconciled intent")
        require(pending or state == expected(workflow, branches, n), "inventory drift")
        for i in range(n, len(REFS)):
            require(reader.snapshot() == expected(workflow, branches, i + int(pending)))
            if not pending:
                ledger.intent(REFS[i])
                transaction(reader, admin, contents, REFS[i], expected(workflow, branches, i))
            pending = False
            after = expected(workflow, branches, i + 1)
            require(reader.snapshot() == after, "postcondition")
            receipt = consume(i)
            require(receipt == evidence(i), "consumer")
            require(reader.snapshot() == after, "drift during verification")
            ledger.append(receipt)
            require(ledger.load() == [evidence(j) for j in range(i + 1)])
    except BaseException as exc:
        # Never forward raw HTTP bodies, command output or authorization headers.
        if isinstance(exc, Stop) and exc.args == ("URGENT reconcile creation gate",):
            raise Stop("URGENT reconcile creation gate") from None
        status = getattr(exc, "status", None)
        label = str(status) if type(status) is int and 400 <= status <= 599 else "unknown"
        raise Stop("halt and reconcile; HTTP " + label) from None


if __name__ == "__main__":
    raise SystemExit("PUB-010 disabled")
