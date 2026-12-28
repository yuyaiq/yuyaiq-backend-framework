"""SIMULATED only. No network, credentials, repository writes or hosted runner."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import pub010 as p
import pub010_api as api
import pub010_consumer as c
from pub010_ledger import Ledger, digest
from test_pub010 import ENV, WORKFLOW, BRANCHES, Model

REF = p.REFS[2]
PRIOR = [p.evidence(0), p.evidence(1)]


def owner(run, purpose="serial"):
    return dict(run=str(run), attempt=1, workflow=WORKFLOW, target=p.TARGET,
                actor=186415100, repository=1508241262, purpose=purpose)


class Recovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "events"
        self.allowed = set()
        self.m = Model()
        self.store = Ledger(self.path, PRIOR, self.attest)
        self.m.approved = lambda binding: dict(bound=binding, active=True, authorized=True,
                                               prevent_self_review=False, approver=186415100)

    def attest(self, kind, proof):
        if kind == "settled":
            return digest(proof) in self.allowed
        return True

    def start(self):
        m = self.m
        p.serial(ENV, WORKFLOW, BRANCHES, m, m, m, self.store, m.consume)

    def resolve(self, run, action):
        with self.store.lease(owner(run, "recovery")):
            proof = (self.store.owner, self.store.tip(), REF, action, digest("fixture"))
            self.allowed.add(digest(proof))
            return p.recover(self.m, self.m, self.store, BRANCHES, "fixture")

    def test_consume_after_restart(self):
        self.m.fault = "timeout"
        with self.assertRaises(p.Stop):
            self.start()
        self.assertEqual(self.store.phase(), "closed")
        other = Ledger(self.path, PRIOR, self.attest)
        m = self.m
        m.events.clear()
        m.fault = "consumer"
        with self.assertRaises(p.Stop):
            p.serial(dict(ENV, GITHUB_RUN_ID="124"), WORKFLOW, BRANCHES,
                     m, m, m, other, m.consume)
        self.assertEqual(m.events, [("consume", 2, p.rule())])
        self.assertEqual(other.pending(), REF)

    def test_late_open(self):
        m = self.m
        put = m.put
        m.put = Mock(side_effect=TimeoutError())
        with self.assertRaisesRegex(p.Stop, "URGENT"):
            self.start()
        self.assertEqual(m.get(p.GATE), p.rule())
        self.assertEqual(self.store.phase(), "open-uncertain")
        alarm = Mock()
        self.assertFalse(p.monitor(m, self.store, alarm))
        alarm.assert_called_once()
        with self.store.lease(owner(124, "recovery")), self.assertRaises(p.Stop):
            p.recover(m, m, self.store, BRANCHES, "untrusted")
        m.put.assert_called_once()
        m.put = put
        m.state["rules"][p.GATE] = p.rule(REF)
        self.assertFalse(p.monitor(m, self.store, alarm))
        self.assertEqual(self.resolve(125, "recovery-closing"), "await settlement")
        self.assertFalse(p.monitor(m, self.store, alarm))
        self.assertEqual(self.resolve(126, "resolved-absent"), "absent resolved")
        self.assertTrue(p.monitor(m, self.store, alarm))
        self.assertEqual(m.events, [("PUT", p.GATE, p.writable(p.rule()))])

    def test_late_close(self):
        m = self.m
        m.fault = "restore"
        with self.assertRaisesRegex(p.Stop, "URGENT"):
            self.start()
        self.assertEqual(self.store.phase(), "close-uncertain")
        with self.assertRaises(p.Stop):
            self.resolve(124, "recovery-closing")
        m.state["rules"][p.GATE] = p.rule()
        self.assertFalse(p.monitor(m, self.store, Mock()))
        self.assertEqual(self.resolve(125, "resolved-present"), "consume only")
        self.assertEqual(sum(e[0] == "PUT" for e in m.events), 2)
        self.assertFalse(any(e[0] == "consume" for e in m.events))

    def test_ambiguous_close_applied(self):
        put = self.m.put

        def timeout(key, body):
            put(key, body)
            if not body["conditions"]["ref_name"]["exclude"]:
                raise TimeoutError()

        self.m.put = timeout
        with self.assertRaises(p.Stop):
            self.start()
        self.assertEqual(self.m.get(p.GATE), p.rule())
        self.assertFalse(p.monitor(self.m, self.store, Mock()))
        self.assertEqual(self.store.phase(), "close-uncertain")

    def test_absent_denied_and_conflicts(self):
        self.m.fault = "403"
        with self.assertRaisesRegex(p.Stop, "403"):
            self.start()
        self.m.state["rules"][p.GATE] = p.rule(p.REFS[3])
        with self.assertRaises(p.Stop):
            self.resolve(124, "recovery-closing")
        self.m.state["rules"][p.GATE] = p.rule()
        self.m.state["tags"][REF] = ("commit", WORKFLOW)
        with self.assertRaises(p.Stop):
            self.resolve(125, "resolved-present")
        del self.m.state["tags"][REF]
        self.assertEqual(self.resolve(126, "resolved-absent"), "absent resolved")
        self.assertEqual(len(self.m.events), 1)

    def test_unconfirmed_intent(self):
        self.store.intent = Mock()
        with self.assertRaises(p.Stop):
            self.start()
        self.assertFalse(self.m.events)

    def test_monitor_unreadable(self):
        self.m.snapshot = Mock(side_effect=OSError())
        alarm = Mock()
        self.assertFalse(p.monitor(self.m, self.store, alarm))
        alarm.assert_called_once()

    def test_replay_and_lease(self):
        other = Ledger(self.path, PRIOR, self.attest)
        with self.store.lease(owner(1)):
            with self.assertRaises(BlockingIOError), other.lease(owner(2)):
                self.fail()
        with self.assertRaises(p.Stop), other.lease(owner(1)):
            self.fail()
        self.path.write_bytes(self.path.read_bytes().replace(b'"run": "1"', b'"run": "9"'))
        with self.assertRaises(p.Stop):
            other.load()

    def test_process_loss(self):
        # Crash after fsync at every side-effect boundary. Parent reopens the
        # same simulated volume. No assertion of persistence on hosted runners.
        phases = ["idle", "intent", "opening", "opened", "posting", "posted",
                  "closing", "closed", "receipt"]
        code = """
import os, sys
from test_pub010_r1 import Ledger, PRIOR, owner, REF, p
journal = Ledger(sys.argv[1], PRIOR, lambda *_: True)
with journal.lease(owner(1)):
    for phase in sys.argv[2:]:
        if phase == 'intent':
            journal.intent(REF)
        elif phase == 'receipt':
            journal.append(dict(p.evidence(2), record='1'))
        else:
            journal.mark(phase)
    os._exit(42)
"""
        for n, phase in enumerate(phases):
            path = self.path.with_name(phase)
            result = subprocess.run([sys.executable, "-B", "-c", code, str(path), *phases[1:n+1]],
                                    cwd=Path(__file__).parent, env={}, timeout=10)
            self.assertEqual(result.returncode, 42)
            journal = Ledger(path, PRIOR, self.attest)
            self.assertEqual(journal.phase(), "idle" if phase == "receipt" else phase)
            self.assertEqual(len(journal.load()), 3 if phase == "receipt" else 2)
            with journal.lease(owner(2, "recovery")):
                self.assertEqual(journal.pending(), REF if 0 < n < 8 else None)

    def test_receipt_attestation(self):
        with self.store.lease(owner(1)):
            self.store.intent(REF)
            for phase in ("opening", "opened", "posting", "posted", "closing", "closed"):
                self.store.mark(phase)
            with self.assertRaises(p.Stop):
                self.store.append(p.evidence(2))
            self.store.attest = lambda key, _: key != "receipt"
            with self.assertRaises(p.Stop):
                self.store.append(dict(p.evidence(2), record="1"))
            self.assertEqual(self.store.phase(), "closed")


class Provenance(unittest.TestCase):
    def test_proxy(self):
        c.provenance(2, "proxy", {}, {"Version": p.VERSION})
        c.provenance(2, "proxy", {"Origin": {"Hash": p.TARGET}}, {"Time": p.TIME})
        for bad in ({"Time": "wrong"}, {"Origin": {"Hash": WORKFLOW}},
                    {"Origin": None}, {"Origin": {"URL": "wrong"}}):
            for args in [(bad, {}), ({}, bad)]:
                with self.assertRaises(p.Stop):
                    c.provenance(2, "proxy", *args)

    def test_direct(self):
        origin = dict(VCS="git", URL="https://github.com/yuyaiq/yuyaiq-backend-framework",
                      Hash=p.TARGET, Ref=REF, Subdir="adapters/httpsecurity")
        c.provenance(2, "direct", dict(Origin=origin), dict(Time=p.TIME))
        with self.assertRaises(p.Stop):
            c.provenance(2, "direct", dict(Origin=origin), {})
        for key in origin:
            partial = origin.copy()
            partial.pop(key)
            with self.assertRaises(p.Stop):
                c.provenance(2, "direct", dict(Origin=partial), dict(Time=p.TIME))


class Transport(unittest.TestCase):
    def test_pages(self):
        url = api.BASE + api.LIST + "&page=2"
        exchange = Mock(side_effect=[(200, {"Link": '<' + url + '>; rel="next"'}, b'[1]'),
                                     (200, {}, b'[2,3]')])
        self.assertEqual(api._call(api.HTTP("read", exchange), "GET", api.LIST), [1, 2, 3])
        self.assertEqual(exchange.call_count, 2)
        for target in ("https://example.org/", url + "0", api.BASE + api.LIST):
            send = Mock(return_value=(200, {"Link": '<' + target + '>; rel="next"'}, b'[1]'))
            with self.assertRaises(p.Stop):
                api._call(api.HTTP("read", send), "GET", api.LIST)
            send.assert_called_once()

    def test_identity_readback(self):
        def exchange(host, port, method, path, headers, body, timeout):
            self.assertEqual((host, port, method, body, timeout), ("api.github.com", 443, "GET", b"", 10))
            if path == "/user":
                return 200, {}, b'{"id":186415100}'
            self.assertEqual(path, "/repos/" + p.REPO)
            return 200, {}, json.dumps(dict(full_name=p.REPO, id=1508241262,
                                            permissions=dict(admin=admin))).encode()
        reader = api.Reader(api.HTTP("read", exchange), lambda: True, Mock())
        admin = True
        self.assertEqual(reader.admin_identity(), (186415100, 1508241262, True))
        admin = False
        with self.assertRaises(p.Stop):
            reader.admin_identity()

    def test_boundaries(self):
        send = Mock()
        for method, url in (("GET", api.BASE + "/other"), ("PUT", api.BASE + api.POLICY),
                            ("GET", "https://example.org/"), ("GET", api.BASE + "/../")):
            with self.assertRaises(p.Stop):
                api.HTTP("read", send)(method, url, json=None, timeout=10, redirects=False, retries=0)
        send.assert_not_called()
        for result in ((302, {"Location": "https://example.org/"}, b""), (403, {}, b"private"),
                       (200, {}, b"invalid"), TimeoutError()):
            send = Mock(side_effect=[result])
            with self.assertRaises(p.Stop) as caught:
                api.Admin(api.HTTP("admin", send)).get(p.GATE)
            self.assertNotIn("private", str(caught.exception))
            send.assert_called_once()

    def test_approval_expires_after_open(self):
        m = Model()
        approved = m.approved(owner(123))
        m.approved = Mock(side_effect=[approved, approved, dict(approved, active=False)])
        with self.assertRaises(p.Stop):
            m.run()
        self.assertEqual([e[0] for e in m.events], ["PUT", "PUT"])
        self.assertEqual(m.get(p.GATE), p.rule())

    def test_approval(self):
        for change in (dict(bound=owner(99)), dict(active=False), dict(prevent_self_review=True),
                       dict(authorized=False)):
            m = Model()
            m.approved = Mock(return_value={**m.approved(owner(123)), **change})
            with self.assertRaises(p.Stop):
                m.run()
            self.assertFalse(m.events)
        for identity in ((0, 1508241262, True), (186415100, 1, True), (186415100, 1508241262, False)):
            m = Model()
            m.admin_identity = Mock(return_value=identity)
            with self.assertRaises(p.Stop):
                m.run()
            self.assertFalse(m.events)


if __name__ == "__main__":
    unittest.main()
