"""Tests for batch 4: init scaffold, check-env, fix suggestions, per-file scores."""

import json
import os
import sys
import tempfile
import unittest
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.cli import main
from qnxready.scaffold import (check_environment, per_file_scores,
                               scaffold_project, suggest_fixes)
from qnxready.scanner import scan_paths

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def run_cli(argv):
    buf, err = StringIO(), StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = buf, err
    try:
        rc = main(argv)
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return rc, buf.getvalue(), err.getvalue()


class TestScaffold(unittest.TestCase):
    def test_scaffold_layout(self):
        with tempfile.TemporaryDirectory() as td:
            written = scaffold_project(td, "demo", "aarch64le")
            self.assertEqual({"src/main.c", "CMakeLists.txt",
                              "qnx8-aarch64le.cmake", "README.md"},
                             set(written))
            with open(os.path.join(td, "qnx8-aarch64le.cmake")) as fh:
                self.assertIn("gcc_ntoaarch64le", fh.read())

    def test_scaffold_scans_clean(self):
        with tempfile.TemporaryDirectory() as td:
            scaffold_project(td, "demo", "x86_64")
            result = scan_paths([os.path.join(td, "src")])
            self.assertEqual([], result.findings)

    def test_cli_init(self):
        with tempfile.TemporaryDirectory() as td:
            rc, out, _ = run_cli(["init", "demo", "--dir", td,
                                  "--target", "x86_64"])
            self.assertEqual(0, rc)
            self.assertTrue(os.path.isfile(os.path.join(td, "src", "main.c")))


class TestCheckEnv(unittest.TestCase):
    def test_checks_shape(self):
        checks = check_environment()
        self.assertEqual(3, len(checks))
        for c in checks:
            self.assertIn("ok", c)
            self.assertIn("fix", c)


class TestFixSuggest(unittest.TestCase):
    def test_preview_guards(self):
        result = scan_paths([os.path.join(FIXTURES, "linux_server.c")])
        preview = suggest_fixes(result.findings)
        self.assertIn("#ifndef __QNX__", preview)
        self.assertIn("#include <sys/epoll.h>", preview)
        self.assertIn("preview only", preview)

    def test_no_fixes_for_clean(self):
        result = scan_paths([os.path.join(FIXTURES, "clean_qnx.c")])
        preview = suggest_fixes(result.findings)
        self.assertIn("no mechanically safe fixes", preview)

    def test_cli_fix_suggest(self):
        rc, out, _ = run_cli(["scan", os.path.join(FIXTURES, "linux_server.c"),
                              "--fix-suggest"])
        self.assertEqual(1, rc)
        self.assertIn("#ifndef __QNX__", out)


class TestPerFileScores(unittest.TestCase):
    def test_scores(self):
        result = scan_paths([FIXTURES])
        scores = per_file_scores(result.findings)
        by_path = {s["path"]: s for s in scores}
        dirty = os.path.join(FIXTURES, "linux_server.c")
        self.assertIn(dirty, by_path)
        self.assertLess(by_path[dirty]["score"], 100)
        self.assertNotIn(os.path.join(FIXTURES, "clean_qnx.c"), by_path)

    def test_report_json_includes_scores(self):
        rc, out, _ = run_cli(["report", FIXTURES, "--format", "json"])
        payload = json.loads(out)
        self.assertIn("per_file_scores", payload)


if __name__ == "__main__":
    unittest.main()
