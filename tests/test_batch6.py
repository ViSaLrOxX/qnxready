"""Tests for batch 6: unsafe functions, target-aware asm, html scan, explain,
md catalog, IFS procnto hint."""

import json
import os
import sys
import tempfile
import unittest
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.cli import main
from qnxready.ifs_lint import lint_buildfile
from qnxready.scanner import scan_paths

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def scan_text(text, target=None):
    with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as fh:
        fh.write(text)
        path = fh.name
    try:
        return scan_paths([path], target=target).findings
    finally:
        os.unlink(path)


def run_cli(argv):
    buf, err = StringIO(), StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = buf, err
    try:
        rc = main(argv)
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return rc, buf.getvalue(), err.getvalue()


class TestUnsafeFns(unittest.TestCase):
    def test_strcpy(self):
        self.assertIn("QNX-API-035", {f.rule.rule_id for f in scan_text("strcpy(a, b);\n")})

    def test_safe_code_clean(self):
        self.assertNotIn("QNX-API-035",
                         {f.rule.rule_id for f in scan_text("snprintf(a, n, \"%d\", 1);\n")})


class TestTargetAwareAsm(unittest.TestCase):
    def test_target_message(self):
        findings = scan_text('__asm__ volatile ("nop");\n', target="aarch64le")
        self.assertIn("aarch64le", findings[0].rule.title)


class TestExplain(unittest.TestCase):
    def test_explain_known(self):
        rc, out, _ = run_cli(["explain", "QNX-API-002"])
        self.assertEqual(0, rc)
        self.assertIn("epoll", out)
        self.assertIn("Source:", out)

    def test_explain_unknown(self):
        rc, _, err = run_cli(["explain", "QNX-XXX-999"])
        self.assertEqual(2, rc)


class TestMdCatalog(unittest.TestCase):
    def test_md_table(self):
        rc, out, _ = run_cli(["list-rules", "--format", "md"])
        self.assertEqual(0, rc)
        self.assertIn("| Rule | Severity | Finding |", out)
        self.assertIn("QNX-API-035", out)


class TestHtmlScan(unittest.TestCase):
    def test_scan_html(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "s.html")
            rc, stdout, _ = run_cli(["scan", os.path.join(FIXTURES, "linux_server.c"),
                                     "--format", "html", "-o", out])
            self.assertTrue(os.path.isfile(out))
            with open(out) as fh:
                self.assertIn("qnxready", fh.read())


class TestIfsProcnto(unittest.TestCase):
    def test_startup_without_procnto(self):
        with tempfile.NamedTemporaryFile("w", suffix=".build", delete=False) as fh:
            fh.write("[virtual=aarch64le,elf] .boot = {\n    startup-raspberrypi4\n}\n")
            path = fh.name
        try:
            self.assertIn("QNX-IFS-009",
                          {f.rule.rule_id for f in lint_buildfile(path)})
        finally:
            os.unlink(path)

    def test_with_procnto_clean(self):
        with tempfile.NamedTemporaryFile("w", suffix=".build", delete=False) as fh:
            fh.write("[virtual=aarch64le,elf] .boot = {\n    startup-raspberrypi4\n    procnto-smp-instr -v\n}\n")
            path = fh.name
        try:
            self.assertNotIn("QNX-IFS-009",
                             {f.rule.rule_id for f in lint_buildfile(path)})
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
