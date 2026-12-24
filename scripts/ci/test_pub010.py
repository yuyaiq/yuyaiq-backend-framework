"""Offline contract tests. All ports are local fakes."""
import hashlib
import json
import subprocess
import sys
import unittest
from copy import deepcopy
from contextlib import nullcontext
from unittest.mock import patch

import pub010 as p
import pub010_consumer as c

WORKFLOW = "a" * 40
BRANCHES = {"main": WORKFLOW}
ENV = dict(GITHUB_RUN_ID="123", GITHUB_REPOSITORY=p.REPO, GITHUB_REPOSITORY_ID="1508241262",
           GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main",
           GITHUB_RUN_ATTEMPT="1", APPROVED_SHA=WORKFLOW, GITHUB_SHA=WORKFLOW,
           APPROVED_VERSION=p.VERSION, GITHUB_ACTOR_ID="186415100")


class Forbidden(Exception):
    status = 403


class Model:
    def __init__(self, fault="", count=2):
        self.state = p.expected(WORKFLOW, BRANCHES, count)
        self.rows = [p.evidence(i) if i < 2 else dict(p.evidence(i), record="1") for i in range(count)]
        self.stage = "idle"
        self.fault = fault
        self.events = []
        self.next = None

    def run(self, env=ENV):
        p.serial(env, WORKFLOW, BRANCHES, self, self, self, self, self.consume)

    def admin_identity(self):
        return 186415100, 1508241262, True

    def snapshot(self):
        return deepcopy(self.state)

    def lease(self, owner):
        return nullcontext()

    def approved(self, owner):
        return dict(bound=owner, active=owner["run"] == "123" and owner["workflow"] == WORKFLOW,
                    authorized=True, prevent_self_review=False, approver=186415100)

    def mark(self, phase):
        self.stage = phase

    def phase(self):
        return self.stage

    def load(self):
        return deepcopy(self.rows)

    def pending(self):
        return self.next

    def intent(self, ref):
        self.mark("intent")
        self.next = ref

    def append(self, row):
        self.next = None
        self.mark("idle")
        self.rows.append(row)

    def get(self, key):
        return deepcopy(self.state["rules"][key])

    def put(self, key, body):
        self.events.append(("PUT", key, deepcopy(body)))
        opening = bool(body["conditions"]["ref_name"]["exclude"])
        if opening and self.fault == "403":
            raise Forbidden("private diagnostic")
        if not opening and self.fault == "restore":
            raise TimeoutError()
        self.state["rules"][key] = dict(body, current_user_can_bypass="never")
        if opening and self.fault == "prepost":
            self.state["main"] = "drift"
        if opening and self.fault == "open":
            raise TimeoutError()

    def post(self, endpoint, body):
        self.events.append(("POST", endpoint, body))
        if self.fault == "cancel":
            raise KeyboardInterrupt()
        self.state["tags"][body["ref"]] = ("commit", body["sha"])
        if self.fault == "foreign":
            self.state["rules"][p.GATE]["name"] = "changed"
        if self.fault == "timeout":
            raise TimeoutError()
        if self.fault == "race":
            self.state["tags"]["extra"] = ("commit", p.TARGET)

    def ref(self, ref):
        self.events.append(("GET", ref))
        return self.state["tags"].get(ref)

    def consume(self, i):
        self.events.append(("consume", i, self.get(p.GATE)))
        return None if self.fault == "consumer" else dict(p.evidence(i), record="1")


class Controls(unittest.TestCase):
    def test_serial(self):
        model = Model()
        model.run()
        events = []
        closed = dict(name="YBF tag creation gate", target="tag", enforcement="active",
                      bypass_actors=[], conditions={"ref_name": {"include": ["~ALL"], "exclude": []}},
                      rules=[{"type": "creation"}])
        for i, ref in enumerate(p.REFS[2:], 2):
            own = deepcopy(closed)
            own["conditions"]["ref_name"]["exclude"] = [ref]
            events.extend([("PUT", "30401016", own),
                           ("POST", "git/refs", dict(ref=ref, sha=p.TARGET)),
                           ("GET", ref), ("PUT", "30401016", closed),
                           ("consume", i, dict(closed, current_user_can_bypass="never"))])
        self.assertEqual(model.events, events)
        self.assertEqual(len(model.rows), 17)
        self.assertEqual(p.REFS[2], "refs/tags/adapters/httpsecurity/v0.1.1-preview.1")
        self.assertFalse(any("tools/" in ref for ref in p.REFS))

    def test_identity(self):
        for key in ENV:
            model = Model()
            with self.subTest(key=key), self.assertRaises(p.Stop):
                model.run(dict(ENV, **{key: "wrong"}))
            self.assertFalse(model.events)

    def test_drift(self):
        for key in ("historical", "id", "main", "branches", "exclusive", *p.RULES, "wrong", "extra"):
            model = Model()
            if key in p.RULES:
                model.state["rules"][key]["bypass_actors"] = [1]
            elif key in ("wrong", "extra"):
                model.state["tags"][p.REFS[0] if key == "wrong" else key] = ("commit", WORKFLOW)
            else:
                model.state[key] = None
            with self.subTest(key=key), self.assertRaises(p.Stop):
                model.run()
            self.assertFalse(model.events)

    def test_failures(self):
        for fault in ("403", "open", "cancel", "foreign", "restore", "consumer", "race"):
            m = Model(fault)
            with self.subTest(fault=fault), self.assertRaises(p.Stop) as caught:
                m.run()
            self.assertNotIn("private diagnostic", str(caught.exception))
            self.assertEqual(len(m.rows), 2)
            self.assertEqual(sum(e[0] == "POST" for e in m.events), int(fault not in ("403", "open")))
            if fault == "open":
                self.assertEqual(m.phase(), "open-uncertain")
                self.assertEqual(m.get(p.GATE), p.rule(p.REFS[2]))
            elif fault in ("foreign", "restore"):
                self.assertIn("URGENT", str(caught.exception))
                self.assertEqual(sum(e[0] == "PUT" for e in m.events), 1 if fault == "foreign" else 2)
            else:
                self.assertEqual(m.get(p.GATE), p.rule())
            if fault == "403":
                self.assertIn("403", str(caught.exception))

    def test_timeout_and_resume(self):
        m = Model("timeout", 16)
        with self.assertRaises(p.Stop):
            m.run()
        self.assertEqual(m.events[-2], ("GET", p.REFS[-1]))
        self.assertEqual(m.get(p.GATE), p.rule())
        m.events.clear()
        m.run()
        m.run()
        self.assertEqual(m.events, [("consume", 16, p.rule())])

    def test_untrusted_resume(self):
        m = Model()
        m.state["tags"][p.REFS[2]] = ("commit", p.TARGET)
        with self.assertRaises(p.Stop):
            m.run()
        m.next = p.REFS[2]
        m.rows[0]["go_sum"] = "wrong"
        with self.assertRaises(p.Stop):
            m.run()
        self.assertFalse(m.events)

    def test_disabled(self):
        result = subprocess.run([sys.executable, "-B", p.__file__], env=ENV, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"PUB-010 disabled", result.stderr)
        wf = (p.ROOT / ".github/workflows/ybf-pub010-libraries.yml").read_text()
        self.assertIn("if: ${{ false }}", wf)
        self.assertNotIn("write", wf)
        self.assertNotIn("secrets.", wf)


class Anonymous(unittest.TestCase):
    def test_graph(self):
        rows = p.manifest()
        name = rows[2]["path"]
        entry = dict(Path=name, Version=p.VERSION, Sum=rows[2]["go_sum"], GoModSum=rows[2]["go_mod_sum"])
        for change in (dict(Version="wrong"), dict(Replace={1: 2}), dict(Path=p.PREFIX+"tools/ybfctl")):
            with self.assertRaises(p.Stop):
                c.graph(json.dumps(dict(entry, **change)), {name: rows[2]}, name)

    def test_isolated_commands(self):
        rows = p.manifest()
        row = rows[2]
        row["zip_sha256"] = row["mod_sha256"] = hashlib.sha256(b"fixture").hexdigest()
        paths = set()
        name = row["path"]
        entry = dict(Path=name, Version=p.VERSION, Sum=row["go_sum"], GoModSum=row["go_mod_sum"])

        url = "https://github.com/yuyaiq/yuyaiq-backend-framework"
        rows[0]["mod_sha256"] = row["mod_sha256"]
        core = dict(Path=rows[0]["path"], Version=p.VERSION)

        corrupt = {}

        def fake(work, env, *args):
            paths.add(env["GOMODCACHE"])
            self.assertEqual(env["GOWORK"], "off")
            self.assertEqual(env["GOSUMDB"], "sum.golang.org")
            self.assertFalse(any("TOKEN" in key or "SECRET" in key for key in env))
            if args[0] == "env":
                return "go1.27.5"
            if args[:2] == ("mod", "download"):
                data = work / "data"
                data.write_bytes(b"fixture")
                info = work / "info"
                info.write_text(json.dumps(dict(Time=p.TIME, Version=p.VERSION)))
                lookup = work / "modules/cache/download/sumdb/sum.golang.org/lookup" / args[-1]
                lookup.parent.mkdir(parents=True)
                lookup.write_text(f"1\n{name} {p.VERSION} {entry['Sum']}\n"
                                  f"{name} {p.VERSION}/go.mod {entry['GoModSum']}\n— sum.golang.org fake\n")
                origin = dict(VCS="git", URL=url, Hash=p.TARGET,
                              Ref=p.REFS[2], Subdir=p.ORDER[2])
                return json.dumps({**entry, **corrupt, "Origin": origin, "Zip": str(data),
                                   "GoMod": str(data), "Info": str(info)})
            if args[0] == "list":
                for item in (entry, core):
                    source = work / item["Path"].split("/")[-1]
                    source.write_bytes(b"fixture")
                    item["GoMod"] = str(source)
                return json.dumps(entry) + json.dumps(core)
            if args[:3] == ("mod", "edit", "-json") and len(args) == 4:
                if args[3].endswith("/core"):
                    return json.dumps(dict(Module=dict(Path=core["Path"])))
                return json.dumps(dict(Module=dict(Path=name), Require=[
                    dict(Path=core["Path"], Version=p.VERSION)]))
            if args[0] == "test":
                self.assertIn(name, (work / "import_test.go").read_text())
                return "--- PASS: TestImport (0.00s)"
            return "all modules verified" if args == ("mod", "verify") else "{}"

        with patch.object(c, "manifest", return_value=rows):
            self.assertEqual(c.verify(2, fake), dict(p.evidence(2), record="1",
                                                       zip_sha256=row["zip_sha256"], mod_sha256=row["mod_sha256"]))
            self.assertEqual(len(paths), 3)
            url = "https://yuyaiq/yuyaiq-backend-framework"
            with self.assertRaises(p.Stop):
                c.verify(2, fake)
            url = "https://github.com/yuyaiq/yuyaiq-backend-framework"
            for key in ("Sum", "GoModSum"):
                corrupt[key] = "wrong"
                with self.assertRaises(p.Stop):
                    c.verify(2, fake)
                corrupt.clear()
            row["zip_sha256"] = "bad"
            with self.assertRaises(p.Stop):
                c.verify(2, fake)


if __name__ == "__main__":
    unittest.main()
