"""Network-free negative and identity controls."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import release_gate
import verify

class Controls(unittest.TestCase):
    def test_proxy_private(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for path in [
                "/github.com/yuyaiq/missing/@v/v0.0.0.mod",
                "/github.com/!yuyaiq/missing/@v/list",
                "/github.com/jdvillanuevavillalobos/other/@latest",
                "/github.com/legacy-owner/yuyaiq-backend-framework/core/@v/list",
                "/github.com/yuyaiq/core/@v/../list",
                "/github.com/yuyaiq/core/@v/list?x=1",
                "/github.com/%79uyaiq/core/@v/list",
                "/github.com//yuyaiq/core/@v/list",
                "/sumdb/sum.golang.org/lookup/github.com/yuyaiq/core@v0.0.0",
            ]:
                with self.subTest(path=path):
                    self.assertEqual(verify.route(path,root),(404,None))
            path="/github.com/yuyaiq/core/@v/list"
            f=root/path[1:]
            f.parent.mkdir(parents=True)
            f.write_text("local")
            self.assertEqual(verify.route(path,root),(200,f))
            self.assertEqual(verify.route("/golang.org/x/mod/@v/v0.32.0.mod",root),
                (307,"https://proxy.golang.org/golang.org/x/mod/@v/v0.32.0.mod"))
    def test_release_inputs_and_disabled(self):
        env=dict(GITHUB_REPOSITORY="yuyaiq/yuyaiq-backend-framework",
            GITHUB_REPOSITORY_ID="1508241262",GITHUB_EVENT_NAME="workflow_dispatch",
            GITHUB_REF="refs/heads/main",GITHUB_RUN_ATTEMPT="1",
            APPROVED_SHA="a"*40,GITHUB_SHA="a"*40,APPROVED_VERSION=release_gate.VERSION)
        self.assertTrue(release_gate.eligible(env))
        self.assertEqual(len(release_gate.plan(env)),17)
        self.assertFalse(any(x.startswith("tools/ybfctl") for x in release_gate.plan(env)))
        for key in env:
            bad=env.copy(); bad[key]="invalid"
            self.assertFalse(release_gate.eligible(bad))
            with self.assertRaises(ValueError): release_gate.plan(bad)
        run=subprocess.run([sys.executable,str(verify.SCRIPTS/"release_gate.py")],env=env,capture_output=True)
        self.assertEqual(run.returncode,1)
        self.assertIn(b"Release disabled",run.stderr)
    def test_workflow_guards(self):
        release=(verify.ROOT/".github/workflows/ybf-release.yml").read_text()
        self.assertEqual(release.count("if: ${{ false }}"),3)
        self.assertNotIn("contents: write",release)
        self.assertNotIn("id-token: write",release)
        self.assertNotIn("pull_request_target",release)
        self.assertNotIn("git push",release)
        self.assertNotIn("git tag",release)
        ci=(verify.ROOT/".github/workflows/ybf-ci.yml").read_text()
        self.assertIn("contents: read",ci)
        self.assertIn("persist-credentials: false",ci)
        self.assertIn("windows-2025",ci)
        self.assertIn("temporary Windows diagnosis",ci)
        self.assertIn("--focused-windows",ci)
        self.assertNotIn("pull_request_target",ci)
    def test_timeout_is_sanitized(self):
        with tempfile.TemporaryDirectory() as d, patch("verify.subprocess.run",
                side_effect=subprocess.TimeoutExpired(["synthetic-private-argument"], 1)):
            with self.assertRaisesRegex(RuntimeError, "^check: FAIL timeout$"):
                verify.checked("check",["synthetic-private-argument"],Path(d),{},Path(d))
    def test_module_diagnostic_is_bounded(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            nested = root/"nested"
            nested.mkdir()
            (nested/"adapter_test.go").write_text("func TestFixture(t *testing.T) {\n}\n")
            raw = (b"--- FAIL: TestFixture/secret-value (0.01s)\n"
                   b"    adapter_test.go:2: C:\\private\\token Access is denied.\n"
                   b"--- FAIL: TestUnknownSecret (0.01s)\n"
                   b"    other.go:1: github.com/private/secret\n"
                   b"::error::arbitrary-secret\n")
            self.assertEqual(verify.module_test_failure(raw, root), [
                "error=Access is denied", "failed test=TestFixture", "source=adapter_test.go:2"])
            self.assertEqual(verify.module_test_failure(b"unknown secret", root),
                             ["detail unavailable (raw output withheld)"])
    def test_module_failure_still_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for label, dirname in (("test-01", "core"), ("test-03", "adapters/httpsecurity")):
                with self.subTest(label=label):
                    module = root/dirname
                    module.mkdir(parents=True)
                    (module/"adapter_test.go").write_text("func TestFixture(t *testing.T) {\n}\n")
                    with patch("verify.ROOT", root), patch("verify.subprocess.run",
                            return_value=subprocess.CompletedProcess([], 17, b"--- FAIL: TestFixture (0.01s)\n")), \
                            patch("builtins.print") as printed:
                        with self.assertRaisesRegex(RuntimeError, f"^{label}: FAIL exit=17$"):
                            verify.checked(label, ["go"], module, {}, root)
                        printed.assert_called_once_with(label + " diagnostic:", "failed test=TestFixture", flush=True)
                        self.assertEqual((root/(label+".log")).read_bytes(), b"--- FAIL: TestFixture (0.01s)\n")
    def test_diagnostic_read_failure_preserves_exit(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with patch("verify.ROOT", root), patch("verify.subprocess.run",
                    return_value=subprocess.CompletedProcess([], 9, b"private-value")), \
                    patch("verify.module_test_failure", side_effect=OSError("private path")), \
                    patch("builtins.print") as printed:
                with self.assertRaisesRegex(RuntimeError, "^test-01: FAIL exit=9$"):
                    verify.checked("test-01", ["go"], root, {}, root)
                printed.assert_called_once_with("test-01 diagnostic:",
                    "source diagnostic unavailable (raw output withheld)", flush=True)
    def test_focus_marker_bounded(self):
        good = b"client_test.go:132: YBF_FOCAL_CORE local=2 outside=0 events=2 redirect=true response=true secret=false duration_ns=0\n"
        self.assertEqual(verify.focal_summary(good, True),
            ["core YBF_FOCAL_CORE local=2 outside=0 events=2 redirect=true response=true secret=false duration_ns=0"])
        self.assertEqual(verify.focal_summary(good.rstrip()+b" private-value", True), [])
        self.assertEqual(verify.focal_summary(b"unexpected reuse: 9 calls 2 connections\n", False),
            ["httpsecurity reuse calls=9 connections=2"])
    def test_focus_preserves_assertion(self):
        original = (verify.ROOT/"core/svchttp/client_test.go").read_bytes()
        updated = verify.core_instrument(original)
        self.assertEqual(updated.replace(verify.CORE_INSTRUMENT,b""), original)
        self.assertEqual(updated.count(verify.CORE_ANCHOR),1)
    def test_bom_order(self):
        bom=json.loads((verify.ROOT/"docs/distribution/public-module-bom.simulation.json").read_text())
        self.assertEqual([m["path"].removeprefix(verify.PREFIX) for m in bom["modules"]],list(release_gate.ORDER))
        self.assertFalse(bom["official"])
if __name__=="__main__":
    unittest.main(verbosity=2)
