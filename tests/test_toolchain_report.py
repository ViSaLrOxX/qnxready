import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.report import readiness_score, to_html, to_json
from qnxready.scanner import scan_paths
from qnxready.toolchain import generate_toolchain

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


class TestToolchain(unittest.TestCase):
    def test_aarch64le_variant(self):
        content = generate_toolchain("aarch64le")
        self.assertIn("gcc_ntoaarch64le", content)
        self.assertIn("CMAKE_SYSTEM_NAME QNX", content)
        self.assertIn("CMAKE_C_COMPILER qcc", content)

    def test_x86_64_variant(self):
        content = generate_toolchain("x86_64")
        self.assertIn("gcc_ntox86_64", content)

    def test_unknown_target_rejected(self):
        with self.assertRaises(ValueError):
            generate_toolchain("armv7")


class TestReport(unittest.TestCase):
    def test_score_drops_with_findings(self):
        clean = scan_paths([os.path.join(FIXTURES, "clean_qnx.c")])
        dirty = scan_paths([os.path.join(FIXTURES, "linux_server.c")])
        self.assertEqual(100, readiness_score(clean.findings))
        self.assertLess(readiness_score(dirty.findings), 100)
        self.assertGreaterEqual(readiness_score(dirty.findings), 0)

    def test_json_shape(self):
        result = scan_paths([os.path.join(FIXTURES, "linux_server.c")])
        payload = json.loads(to_json(result.findings, result.files_scanned,
                                     result.lines_scanned))
        self.assertIn("summary", payload)
        self.assertIn("findings", payload)
        self.assertGreater(payload["summary"]["errors"], 0)
        self.assertEqual(payload["tool"], "qnxready")

    def test_html_escapes(self):
        result = scan_paths([os.path.join(FIXTURES, "linux_server.c")])
        doc = to_html(result.findings, result.files_scanned, result.lines_scanned)
        self.assertIn("qnxready", doc)
        self.assertNotIn("<sys/epoll.h>", doc)  # must be escaped
        self.assertIn("&lt;sys/epoll.h&gt;", doc)


if __name__ == "__main__":
    unittest.main()
