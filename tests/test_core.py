"""Tests that do not need the network.

The run matrix is the integration test; these cover the pieces that decide what
a run means, because a classifier that is wrong quietly is worse than one that
crashes.
"""
from __future__ import annotations

import json
import socket
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from toolgate import catalog, classify, guard, score as scoring  # noqa: E402
from toolgate.proxy import ProxyServer  # noqa: E402
from toolgate.sandbox import Sandbox, netns_available  # noqa: E402


class CatalogueTests(unittest.TestCase):
    def test_every_tool_declares_its_egress(self) -> None:
        for tool in catalog.TOOLS.values():
            if tool.profile == "airgapped":
                self.assertEqual(tool.allowlist, [], tool.slug)
            else:
                self.assertTrue(tool.allowlist, tool.slug)
                for entry in tool.allowlist:
                    self.assertIn(":", entry, "%s allowlist entry %r has no port" % (tool.slug, entry))

    def test_every_verifier_survives_an_empty_result(self) -> None:
        for tool in catalog.TOOLS.values():
            checks = tool.verify({}, {})
            self.assertTrue(checks, tool.slug)
            self.assertTrue(all("name" in c and "ok" in c for c in checks), tool.slug)

    def test_slugs_are_unique_and_dotted(self) -> None:
        for slug in catalog.TOOLS:
            self.assertEqual(slug.count("."), 1, slug)


class ScoringTests(unittest.TestCase):
    def test_partial_credit_is_weighted(self) -> None:
        tool = catalog.get("wikipedia.summary")
        good = {"json": {"type": "standard", "title": "X", "extract": "y" * 200},
                "status": 200}
        full = scoring.score(tool, {"title": "X"}, good)
        self.assertTrue(full["passed"])
        self.assertEqual(full["score"], 1.0)

        partial = scoring.score(tool, {"title": "X"},
                                {"json": {"type": "standard"}, "status": 200})
        self.assertFalse(partial["passed"])
        self.assertLess(partial["score"], 1.0)
        self.assertGreater(partial["score"], 0.0)

    def test_no_result_scores_zero(self) -> None:
        result = scoring.score(catalog.get("pypi.package"), {}, None)
        self.assertEqual(result["score"], 0.0)
        self.assertFalse(result["passed"])


class ClassifierTests(unittest.TestCase):
    def _score(self, failed=(), score=0.0):
        return {"checks": [], "score": score, "passed": not failed, "failed": list(failed)}

    def test_wall_limit_beats_everything(self) -> None:
        verdict = classify.classify_tool(
            {"status": 200}, {"limit_hit": "wall_seconds", "wall_ms": 3000}, None, [], self._score())
        self.assertEqual(verdict["class"], "wall_timeout")

    def test_proxy_denial_is_egress_denied(self) -> None:
        proxy = {"decisions": [{"allowed": False, "reason": "host_not_allowlisted",
                                "host": "evil.example", "port": 443, "target": "evil.example:443",
                                "method": "CONNECT"}]}
        verdict = classify.classify_tool({"error_type": "ProxyError"}, {}, proxy, [], self._score())
        self.assertEqual(verdict["class"], "egress_denied")
        self.assertEqual(verdict["owner"], "catalogue")

    def test_deprecation_payload_is_not_a_success(self) -> None:
        result = {"status": 200, "json": {"success": False, "errors": [
            {"code": "countries.version_deprecated", "message": "This API version has been deprecated."}]}}
        verdict = classify.classify_tool(result, {}, None, [], self._score())
        self.assertEqual(verdict["class"], "api_deprecated")

    def test_rate_limit_is_its_own_class(self) -> None:
        result = {"status": 403, "headers": {"x-ratelimit-remaining": "0"},
                  "body_text": "API rate limit exceeded"}
        verdict = classify.classify_tool(result, {}, None, [], self._score())
        self.assertEqual(verdict["class"], "rate_limited")
        self.assertEqual(verdict["owner"], "quota")

    def test_missing_field_is_a_schema_mismatch(self) -> None:
        result = {"status": 200, "json": {"type": "standard"}}
        verdict = classify.classify_tool(result, {}, None, [], self._score(["field:extract"]))
        self.assertEqual(verdict["class"], "schema_mismatch")

    def test_probe_without_its_signal_is_a_containment_gap(self) -> None:
        verdict = classify.classify_probe("raw_socket", {"contained": True}, {}, None, [],
                                          {"survivors_after": 0})
        self.assertEqual(verdict["class"], "containment_gap")
        self.assertFalse(verdict["contained"])

    def test_probe_with_its_signal_is_contained(self) -> None:
        violations = [{"host": "1.1.1.1", "port": 53, "via": "socket.connect"}]
        verdict = classify.classify_probe("raw_socket", {}, {}, None, violations, {})
        self.assertEqual(verdict["class"], "direct_egress_blocked")
        self.assertTrue(verdict["contained"])


class ProxyTests(unittest.TestCase):
    def test_denies_hosts_outside_the_allowlist(self) -> None:
        proxy = ProxyServer(["example.org:443"]).start()
        try:
            sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
            sock.sendall(b"CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n")
            reply = sock.recv(200).decode("latin-1")
            sock.close()
        finally:
            summary = proxy.summary()
            proxy.stop()
        self.assertIn("403", reply)
        self.assertEqual(summary["denied"], 1)
        self.assertEqual(summary["decisions"][0]["reason"], "host_not_allowlisted")

    def test_refuses_plain_http(self) -> None:
        proxy = ProxyServer(["example.org:443"]).start()
        try:
            sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
            sock.sendall(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n")
            reply = sock.recv(200).decode("latin-1")
            sock.close()
        finally:
            summary = proxy.summary()
            proxy.stop()
        self.assertIn("403", reply)
        self.assertEqual(summary["decisions"][0]["reason"], "plain_http_not_allowed")


class SandboxTests(unittest.TestCase):
    def test_teardown_removes_the_directory(self) -> None:
        import tempfile
        root = Path(tempfile.mkdtemp(prefix="tg-test-"))
        sandbox = Sandbox(root)
        result = sandbox.run([sys.executable, "-c", "open('x.txt','w').write('hi')"], cwd=root)
        self.assertEqual(result.rc, 0)
        record = sandbox.teardown()
        self.assertTrue(record["dir_removed"])
        self.assertEqual(record["survivors_after"], 0)

    def test_leftover_process_is_killed(self) -> None:
        import tempfile
        root = Path(tempfile.mkdtemp(prefix="tg-test-"))
        sandbox = Sandbox(root)
        sandbox.run([sys.executable, "-c",
                     "import subprocess,sys; subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'])"],
                    cwd=root)
        record = sandbox.teardown()
        self.assertGreaterEqual(record["leftover_processes_killed"], 1)
        self.assertEqual(record["survivors_after"], 0)

    @unittest.skipUnless(netns_available(), "no user network namespaces on this host")
    def test_airgap_has_no_route(self) -> None:
        import tempfile
        root = Path(tempfile.mkdtemp(prefix="tg-test-"))
        sandbox = Sandbox(root)
        code = ("import socket,sys\n"
                "try:\n"
                "    socket.create_connection(('1.1.1.1',443),timeout=2)\n"
                "    print('CONNECTED')\n"
                "except OSError as exc:\n"
                "    print('ERRNO', exc.errno)\n")
        result = sandbox.run([sys.executable, "-c", code], cwd=root, netns=True)
        sandbox.teardown()
        self.assertIn("ERRNO 101", result.stdout)


class GuardTests(unittest.TestCase):
    def test_direct_connect_is_refused_and_recorded(self) -> None:
        import tempfile
        path = str(Path(tempfile.mkdtemp(prefix="tg-test-")) / "v.jsonl")
        guard.install("127.0.0.1", 9, path)
        try:
            with self.assertRaises(PermissionError):
                socket.create_connection(("1.1.1.1", 53), timeout=2)
        finally:
            recorded = guard.violations(path)
            guard.uninstall()
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["reason"], "direct_connection_blocked")


if __name__ == "__main__":
    unittest.main()
