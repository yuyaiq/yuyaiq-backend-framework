"""Network-free negative and identity controls."""
import hashlib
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
                "/github.com/%21yuyaiq/missing/@v/list",
                "/github.com/%21y%21u%21y%21a%21i%21q/missing/@v/list",
                "/github.com/%21legacy-owner/yuyaiq-backend-framework/core/@v/list",
                "/github.com/%2521burnt%2521sushi/toml/@v/v0.3.1.info",
                "/github.com/public%2f..%2fyuyaiq/core/@v/list",
                "/github.com/public/%2e%2e/@v/list",
                "/github.com/public/mod/@v/list%3fx=1",
                "/github.com/public/mod/@v/list%23fragment",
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
    def test_proxy_go_uppercase_escape(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for escaped,canonical in [
                ("/github.com/%21burnt%21sushi/toml/@v/v0.3.1.info",
                 "/github.com/!burnt!sushi/toml/@v/v0.3.1.info"),
                ("/github.com/%21google%21cloud%21platform/opentelemetry-operations-go/detectors/gcp/@v/v1.33.0.info",
                 "/github.com/!google!cloud!platform/opentelemetry-operations-go/detectors/gcp/@v/v1.33.0.info"),
            ]:
                self.assertEqual(verify.route(escaped,root),(307,"https://proxy.golang.org"+canonical))
                self.assertEqual(verify.route(canonical,root),(307,"https://proxy.golang.org"+canonical))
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
        self.assertNotIn("ubuntu-24.04",ci)
        self.assertIn("--cli-native",ci)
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
    def test_source_guard_exact_test_metadata_delta(self):
        def blob(data):
            return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            baseline = {f"original-{i}": blob(b"original") for i in range(442)}
            for name in baseline:
                (root/name).write_bytes(b"original")
            modified = {"original-0": blob(b"approved delta")}
            added = {"new-test": blob(b"approved new")}
            (root/"original-0").write_bytes(b"approved delta")
            (root/"new-test").write_bytes(b"approved new")
            def fake_git(*args):
                if args[0] == "rev-parse":
                    return verify.BASE_TREE.encode()
                return ("\0".join(sorted(p.name for p in root.iterdir())) + "\0").encode()
            with patch("verify.ROOT", root), patch("verify.git_paths", side_effect=lambda _: baseline.copy()), \
                    patch("verify.git", side_effect=fake_git), \
                    patch("verify.TEST_METADATA_MODIFIED", modified), patch("verify.TEST_ADDED", added):
                verify.validate_source()
                for name in ("original-0", "original-1", "new-test"):
                    p = root/name
                    before = p.read_bytes()
                    p.write_bytes(b"unapproved")
                    with self.assertRaises(AssertionError):
                        verify.validate_source()
                    p.write_bytes(before)
                (root/"new-test").unlink()
                with self.assertRaises(AssertionError):
                    verify.validate_source()
                (root/"new-test").write_bytes(b"approved new")
                (root/"unauthorized").write_bytes(b"extra")
                with self.assertRaises(AssertionError):
                    verify.validate_source()

    def test_bom_order(self):
        bom=json.loads((verify.ROOT/"docs/distribution/public-module-bom.simulation.json").read_text())
        self.assertEqual([m["path"].removeprefix(verify.PREFIX) for m in bom["modules"]],list(release_gate.ORDER))
        self.assertFalse(bom["official"])
if __name__=="__main__":
    unittest.main(verbosity=2)
