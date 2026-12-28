"""PUB-010 model. No live transport, dispatch inputs or live activation path."""
import hashlib
import json
import re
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


def validate_receipt(i, receipt):
    require(isinstance(receipt, dict))
    record = receipt.get("record")
    require(isinstance(record, str) and record.isascii() and record.isdigit())
    require(receipt == dict(evidence(i), record=record))


def monitor(reader, ledger, alert):
    """Independent read-only poll. The supervisor must keep polling until resolution."""
    try:
        phase = ledger.phase()
        state = reader.snapshot()
        if state["rules"] == RULES and state["exclusive"] is True:
            consumed = len(ledger.load())
            count = consumed + int(phase == "closed")
            tags = {ref: ("commit", TARGET) for ref in REFS[:count]}
            if phase in ("idle", "closed") and state["tags"] == tags:
                return True
    except Exception:
        phase = "unreadable"
    alert("URGENT freeze writers: " + phase)
    return False


def restore(admin, ledger):
    try:
        ledger.mark("closing")
        admin.put(GATE, writable(rule()))
        require(admin.get(GATE) == rule())
        ledger.mark("closed")
    except BaseException:
        if ledger.phase() == "closing":
            ledger.mark("close-uncertain")
        raise Stop("URGENT reconcile creation gate") from None


def transaction(reader, admin, contents, ref, before, ledger, owner):
    own = rule(ref)
    require(admin.get(GATE) == rule())
    ledger.mark("opening")
    try:
        admin.put(GATE, writable(own))
    except BaseException:
        ledger.mark("open-uncertain")
        # Even a closed read cannot exclude delayed application. Recovery owns
        # this case, including an exclusion that becomes visible immediately.
        raise
    try:
        ledger.mark("opened")
        require(admin.get(GATE) == own)
        before["rules"][GATE] = own
        require(reader.snapshot() == before)
        approval_for(reader, owner)
        ledger.mark("posting")
        try:
            contents.post("git/refs", {"ref": ref, "sha": TARGET})
        except BaseException:
            ledger.mark("post-uncertain")
            require(reader.ref(ref) in (None, ("commit", TARGET)))
            raise
        require(reader.ref(ref) == ("commit", TARGET))
        ledger.mark("posted")
    finally:
        require(admin.get(GATE) == own, "foreign or unreadable gate")
        restore(admin, ledger)


def recover(reader, admin, ledger, branches, decision):
    """Under a fresh exclusive recovery lease, after external settlement proof."""
    ref = ledger.pending()
    require(ref and ledger.owner and ledger.owner["purpose"] == "recovery")
    require(reader.admin_identity() == (186415100, 1508241262, True))
    approval_for(reader, ledger.owner)
    workflow = ledger.owner["workflow"]
    require(branches["main"] == workflow)
    state = reader.snapshot()
    actual = state["tags"].get(ref)
    require(actual in (None, ("commit", TARGET)))
    wanted = expected(workflow, branches, REFS.index(ref) + int(actual is not None))
    if state != wanted:
        wanted["rules"][GATE] = rule(ref)
        require(state == wanted and ledger.phase() not in ("intent", "closed", "recovery-closing"))
        # A second explicit decision is needed after a recovery PUT. Never
        # reissue an in-flight close on the basis of a stale open read.
        require(ledger.phase() not in ("closing", "close-uncertain"))
        ledger.resolve("recovery-closing", decision)
        require(reader.snapshot() == wanted and admin.get(GATE) == rule(ref))
        admin.put(GATE, writable(rule()))
        require(admin.get(GATE) == rule())
        return "await settlement"
    require(admin.get(GATE) == rule() and reader.snapshot() == wanted)
    ledger.resolve("resolved-present" if actual else "resolved-absent", decision)
    return "consume only" if actual else "absent resolved"


def authorize(env, workflow, branches, reader):
    require(re.fullmatch("[0-9a-f]{40}", workflow))
    require(eligible(env) and env["GITHUB_SHA"] == workflow and workflow != TARGET)
    require(env.get("GITHUB_ACTOR_ID") == "186415100" and branches["main"] == workflow)
    require(all(re.fullmatch("[0-9a-f]{40}", sha) for sha in branches.values()))
    require(reader.admin_identity() == (186415100, 1508241262, True))
    run = env["GITHUB_RUN_ID"]
    require(re.fullmatch("[1-9][0-9]*", run))
    owner = dict(run=run, attempt=1, workflow=workflow, target=TARGET, actor=186415100,
                 repository=1508241262, purpose="serial")
    approval_for(reader, owner)
    return owner


def approval_for(reader, owner):
    approval = reader.approved(owner.copy())
    require(approval["bound"] == owner and approval["active"] is True)
    require(approval["authorized"] is True and type(approval["prevent_self_review"]) is bool)
    require(type(approval["approver"]) is int and approval["approver"] > 0)
    require(not approval["prevent_self_review"] or approval["approver"] != owner["actor"])


def serial(env, workflow, branches, reader, admin, contents, ledger, consume):
    try:
        owner = authorize(env, workflow, branches, reader)
        with ledger.lease(owner):
            manifest()
            prior = list(ledger.load())
            require(2 <= len(prior) <= len(REFS))
            require(prior[:2] == [evidence(0), evidence(1)])
            for i in range(2, len(prior)):
                validate_receipt(i, prior[i])
            n = len(prior)
            require(ledger.phase() in ("idle", "closed"))
            pending = ledger.phase() == "closed"
            require(ledger.pending() == (REFS[n] if pending else None))
            require(reader.snapshot() == expected(workflow, branches, n + int(pending)))
            for i in range(n, len(REFS)):
                require(authorize(env, workflow, branches, reader) == owner)
                require(reader.snapshot() == expected(workflow, branches, i + int(pending)))
                if not pending:
                    ledger.intent(REFS[i])
                    require(ledger.pending() == REFS[i] and ledger.phase() == "intent")
                    transaction(reader, admin, contents, REFS[i], expected(workflow, branches, i), ledger, owner)
                pending = False
                after = expected(workflow, branches, i + 1)
                require(ledger.phase() == "closed" and reader.snapshot() == after)
                receipt = consume(i)
                validate_receipt(i, receipt)
                require(reader.snapshot() == after)
                ledger.append(receipt)
                prior = prior + [receipt]
                require(ledger.load() == prior and ledger.phase() == "idle")
    except BaseException as exc:
        status = getattr(exc, "status", None)
        label = str(status) if type(status) is int and 400 <= status <= 599 else "unknown"
        raise Stop("URGENT freeze and reconcile; HTTP " + label) from None


if __name__ == "__main__":
    raise SystemExit("PUB-010 disabled")
