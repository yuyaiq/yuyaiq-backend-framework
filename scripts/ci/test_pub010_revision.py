"""Regression tests using local files and injected responses only."""
import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import pub010 as p
import pub010_api as api
import pub010_consumer as c
from pub010_ledger import Ledger
from test_pub010 import BRANCHES, ENV, Model, WORKFLOW


class Dependencies(unittest.TestCase):
    def test_historical_inventory(self):
        count = 0
        for i, name in enumerate(p.ORDER):
            source = (p.ROOT / name / "go.mod").read_bytes()
            self.assertEqual(hashlib.sha256(source).hexdigest(), p.manifest()[i]["mod_sha256"])
            matches = re.findall(r"(?m)^\s*(?:require\s+)?(github.com/yuyaiq/\S+)\s+(\S+)", source.decode())
            expected = [(p.PREFIX + dep, p.VERSION) for dep in c.EDGES.get(name, ())]
            self.assertEqual(sorted(matches), sorted(expected))
            count += len(matches)
        self.assertEqual(count, 23)

    def test_direct(self):
        name = p.PREFIX + "adapters/httpsecurity"
        core = dict(Path=p.PREFIX + "core", Version=p.VERSION)
        for requirements in ([], [core, core], [dict(core, Version="v0.1.0")],
                             [core, dict(core, Path=p.PREFIX + "adapters/valkeycache")]):
            with self.assertRaises(p.Stop):
                c.requirements(name, dict(Module=dict(Path=name), Require=requirements))

    def test_transitive(self):
        rows = {r["path"]: r for r in p.manifest()}
        name = p.PREFIX + "adapters/postgresbff"

        def graph(names):
            data = []
            for suffix in names:
                row = rows[p.PREFIX + suffix]
                data.append(json.dumps(dict(Path=row["path"], Version=p.VERSION,
                                            Sum=row["go_sum"], GoModSum=row["go_mod_sum"])))
            c.graph(" ".join(data), rows, name)

        expected = ["adapters/postgresbff", "bff", "oauthclient", "core", "adapters/oidcsecurity"]
        graph(expected)
        for wrong in (expected[:-1], expected + ["adapters/valkeycache"]):
            with self.assertRaises(p.Stop):
                graph(wrong)


class Contracts(unittest.TestCase):
    def test_after_open(self):
        model = Model("prepost")
        with self.assertRaises(p.Stop):
            model.run()
        self.assertEqual([e[0] for e in model.events], ["PUT", "PUT"])
        self.assertEqual(model.get(p.GATE), p.rule())

    def test_recovery(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "journal"
            prior = [p.evidence(0), p.evidence(1)]
            store = Ledger(path, prior, lambda *_: True)
            owner = p.authorize(ENV, WORKFLOW, BRANCHES, Model())
            with store.lease(owner):
                store.intent(p.REFS[2])
                self.assertEqual(Ledger(path, prior, lambda *_: True).pending(), p.REFS[2])
                for phase in ("opening", "opened", "posting", "posted", "closing", "closed"):
                    store.mark(phase)
                receipt = dict(p.evidence(2), record="1")
                store.append(receipt)
            self.assertEqual(Ledger(path, prior, lambda *_: True).load(), prior + [receipt])
            with path.open("ab") as stream:
                stream.write(b"{")
            with self.assertRaises(p.Stop):
                Ledger(path, prior, lambda *_: True)

    def test_separation(self):
        send = Mock()
        admin, contents = api.Admin(send), api.Contents(send)
        with self.assertRaises(p.Stop):
            admin.put("30401005", p.writable(p.rule()))
        with self.assertRaises(p.Stop):
            admin.put(p.GATE, dict(p.writable(p.rule()), enforcement="disabled"))
        with self.assertRaises(p.Stop):
            contents.post("git/refs", dict(ref=p.REFS[2], sha=WORKFLOW))
        with self.assertRaises(p.Stop):
            contents.post("releases", dict(ref=p.REFS[2], sha=p.TARGET))
        send.assert_not_called()

    def test_http(self):
        for response in (301, 403, 500, TimeoutError("private")):
            send = Mock(side_effect=response if isinstance(response, Exception) else None,
                        return_value=(response, "private", False))
            with self.assertRaises(api.Failure) as error:
                api.Admin(send).put(p.GATE, p.writable(p.rule(p.REFS[2])))
            self.assertNotIn("private", str(error.exception))
            self.assertEqual(send.call_count, 1)
            self.assertEqual(send.call_args.kwargs["retries"], 0)
            self.assertFalse(send.call_args.kwargs["redirects"])

    def test_injected_serial(self):
        for ambiguous in (False, True):
            m = Model(count=16)
            ref = p.REFS[-1]
            base = "https://api.github.com/repos/yuyaiq/yuyaiq-backend-framework"
            requests = []

            def send(channel, method, url, *, json, timeout, redirects, retries):
                self.assertEqual((timeout, redirects, retries), (10, False, 0))
                if url == "https://api.github.com/user":
                    self.assertEqual((channel, method), ("read", "GET"))
                    return 200, dict(id=186415100), False
                self.assertTrue(url.startswith(base))
                suffix = url[len(base):]
                requests.append((channel, method, suffix))
                if channel == "contents":
                    self.assertEqual((method, suffix), ("POST", "/git/refs"))
                    m.post("git/refs", json)
                    if ambiguous:
                        raise TimeoutError("private")
                    return 201, dict(ref=ref, object=dict(type="commit", sha=p.TARGET)), False
                if channel == "admin":
                    self.assertEqual(suffix, "/rulesets/30401016")
                    if method == "PUT":
                        m.put(p.GATE, json)
                        return 200, dict(id=30401016), False
                self.assertEqual(method, "GET")
                if suffix == api.LIST:
                    data = [dict(id=int(k)) for k in p.RULES]
                elif suffix.startswith("/rulesets/"):
                    key = suffix.split("/")[-1]
                    data = dict(m.get(key), id=int(key), source=p.REPO, source_type="Repository")
                elif suffix == "/git/matching-refs/heads/":
                    data = [dict(ref="refs/heads/main", object=dict(type="commit", sha=WORKFLOW))]
                elif suffix == "/git/matching-refs/tags/":
                    data = [dict(ref=r, object=dict(type=k, sha=s)) for r, (k, s) in m.state["tags"].items()]
                elif suffix == "/git/ref/" + ref[5:]:
                    data = dict(ref=ref, object=dict(type="commit", sha=p.TARGET))
                elif suffix == "/git/commits/" + p.TARGET:
                    data = dict(sha=p.TARGET, tree=dict(sha=p.TREE))
                elif suffix == "/contents/docs/distribution/public-module-bom.simulation.json?ref=" + p.TARGET:
                    data = dict(sha=p.BOM)
                else:
                    self.assertEqual(suffix, "")
                    data = dict(permissions=dict(admin=True), full_name=p.REPO, id=1508241262, private=False,
                                archived=False, default_branch="main")
                return 200, data, False

            def port(channel):
                return lambda *a, **kw: send(channel, *a, **kw)

            reader = api.Reader(port("read"), lambda: True, m.approved)
            args = (ENV, WORKFLOW, BRANCHES, reader, api.Admin(port("admin")),
                    api.Contents(port("contents")), m, m.consume)
            if ambiguous:
                with self.assertRaises(p.Stop):
                    p.serial(*args)
                self.assertEqual(len(m.rows), 16)
            else:
                p.serial(*args)
                self.assertEqual(len(m.rows), 17)
            self.assertEqual(m.get(p.GATE), p.rule())
            self.assertEqual(requests.count(("contents", "POST", "/git/refs")), 1)
            self.assertIn(("read", "GET", "/git/ref/" + ref[5:]), requests)


if __name__ == "__main__":
    unittest.main()
