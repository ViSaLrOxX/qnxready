"""Tests for feature batch 2: filters, suppressions, formats, baselines, rules."""

import json
import os
import sys
import tempfile
import unittest
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.cli import main
from qnxready.filtering import (apply_filters, finding_key, load_baseline,
                                parse_suppressions, save_baseline, to_csv,
                                to_sarif)
from qnxready.scanner import scan_paths

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
LINUX_C = os.path.join(FIXTURES, "linux_server.c")


def run_cli(argv):
    buf, err = StringIO(), StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = buf, err
    try:
        rc = main(argv)
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return rc, buf.getvalue(), err.getvalue()


class TestFilters(unittest.TestCase):
    def test_severity_filter(self):
        rc, out, _ = run_cli(["scan", LINUX_C, "--severity", "error",
                              "--format", "json"])
        payload = json.loads(out)
        self.assertTrue(all(f["severity"] == "error" for f in payload["findings"]))

    def test_rule_include(self):
        rc, out, _ = run_cli(["scan", LINUX_C, "--rule", "QNX-HDR-001",
                              "--format", "json"])
        payload = json.loads(out)
        self.assertTrue(payload["findings"])
        self.assertTrue(all(f["rule_id"] == "QNX-HDR-001"
                            for f in payload["findings"]))

    def test_rule_exclude(self):
        rc, out, _ = run_cli(["scan", LINUX_C, "--exclude-rule", "QNX-HDR-001",
                              "--format", "json"])
        payload = json.loads(out)
        self.assertFalse(any(f["rule_id"] == "QNX-HDR-001"
                             for f in payload["findings"]))

    def test_strict_makes_warnings_fail(self):
        rc, _, _ = run_cli(["scan", os.path.join(FIXTURES, "clean_qnx.c"),
                            "--strict"])
        self.assertEqual(0, rc)

        with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as fh:
            fh.write("void f(void) { MAP_ANONYMOUS; }\nint mmap_x;\n"
                     "#define MAP_ANONYMOUS 0\n")
            path = fh.name
        try:
            rc, _, _ = run_cli(["scan", path, "--strict"])
            self.assertEqual(1, rc)
            rc, _, _ = run_cli(["scan", path])
            self.assertEqual(0, rc)
        finally:
            os.unlink(path)


class TestSuppressions(unittest.TestCase):
    def test_disable_line(self):
        with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as fh:
            fh.write("#include <sys/epoll.h> // qnxready: disable-line=QNX-HDR-001\n"
                     "#include <sys/inotify.h>\n")
            path = fh.name
        try:
            result = scan_paths([path])
            ids = {f.rule.rule_id for f in result.findings}
            self.assertNotIn("QNX-HDR-001", ids)
            self.assertIn("QNX-HDR-002", ids)
        finally:
            os.unlink(path)

    def test_disable_next_line(self):
        lines = ["// qnxready: disable-next-line=QNX-HDR-001",
                 "#include <sys/epoll.h>", "#include <sys/inotify.h>"]
        self.assertEqual({2}, parse_suppressions(lines))

    def test_no_suppress_flag(self):
        with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as fh:
            fh.write("#include <sys/epoll.h> // qnxready: disable-line=QNX-HDR-001\n")
            path = fh.name
        try:
            result = scan_paths([path], honor_suppressions=False)
            self.assertIn("QNX-HDR-001", {f.rule.rule_id for f in result.findings})
        finally:
            os.unlink(path)


class TestFormats(unittest.TestCase):
    def test_csv(self):
        result = scan_paths([LINUX_C])
        doc = to_csv(result.findings)
        self.assertTrue(doc.startswith("rule_id,severity,path,line"))
        self.assertIn("QNX-HDR-001", doc)

    def test_sarif_shape(self):
        result = scan_paths([LINUX_C])
        payload = json.loads(to_sarif(result.findings, None))
        self.assertEqual("2.1.0", payload["version"])
        run = payload["runs"][0]
        self.assertEqual("qnxready", run["tool"]["driver"]["name"])
        self.assertTrue(run["results"])
        loc = run["results"][0]["locations"][0]["physicalLocation"]
        self.assertIn("uri", loc["artifactLocation"])
        self.assertTrue(run["tool"]["driver"]["rules"])

    def test_scan_json_format(self):
        rc, out, _ = run_cli(["scan", LINUX_C, "--format", "json"])
        self.assertEqual(1, rc)
        self.assertEqual("qnxready", json.loads(out)["tool"])

    def test_stats_to_stderr(self):
        rc, out, err = run_cli(["scan", LINUX_C, "--stats"])
        self.assertIn("QNX-HDR-001", err)


class TestBaseline(unittest.TestCase):
    def test_save_and_diff(self):
        result = scan_paths([LINUX_C])
        with tempfile.TemporaryDirectory() as td:
            bp = os.path.join(td, "base.json")
            save_baseline(bp, result.findings[:5])
            known = load_baseline(bp)
            remaining = [f for f in result.findings if finding_key(f) not in known]
            self.assertEqual(len(result.findings) - 5, len(remaining))

    def test_cli_baseline_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            bp = os.path.join(td, "b.json")
            run_cli(["report", FIXTURES, "--save-baseline", bp,
                     "--format", "json"])
            rc, out, _ = run_cli(["report", FIXTURES, "--baseline", bp,
                                  "--format", "json"])
            payload = json.loads(out)
            self.assertEqual([], payload["findings"])


class TestListRules(unittest.TestCase):
    def test_catalog(self):
        rc, out, err = run_cli(["list-rules"])
        self.assertEqual(0, rc)
        self.assertIn("QNX-HDR-001", out)
        self.assertIn("QNX-IFS-001", out)
        self.assertIn("QNX-BLD-001", out)
        self.assertIn("QNX-API-013", out)  # batch-1 rules are catalogued
        n = int(err.strip().split()[0])
        self.assertGreaterEqual(n, 40)


if __name__ == "__main__":
    unittest.main()
