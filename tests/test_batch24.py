import os
import sys
import tempfile
import unittest
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.cli import main
from qnxready.report import badge_svg
from qnxready.scanner import scan_paths

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def scan_src(src):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "t.c")
        with open(p, "w") as fh:
            fh.write(src)
        return list(scan_paths([p]).findings)


def run_cli(argv):
    buf = StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        rc = main(argv)
    finally:
        sys.stdout = old
    return rc, buf.getvalue()


class TestBatch24(unittest.TestCase):
    def test_legacy_syscalls(self):
        for sym in ("swapon", "bdflush", "_llseek", "mq_getsetattr",
                    "tkill", "remap_file_pages"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-054",
                          {f.rule.rule_id for f in findings}, sym)

    def test_badge_svg(self):
        svg = badge_svg(2, 1, 0)
        self.assertIn("<svg", svg)
        self.assertIn("2 errors", svg)
        self.assertIn("#e05d44", svg)
        self.assertIn("clean", badge_svg(0, 0, 0))
        self.assertIn("warnings", badge_svg(0, 3, 0))

    def test_badge_cli(self):
        with tempfile.TemporaryDirectory() as d:
            badge = os.path.join(d, "b.svg")
            run_cli(["scan", os.path.join(FIXTURES, "linux_server.c"),
                     "--badge", badge])
            with open(badge) as fh:
                svg = fh.read()
            self.assertIn("<svg", svg)
            self.assertIn("errors", svg)


if __name__ == "__main__":
    unittest.main()
