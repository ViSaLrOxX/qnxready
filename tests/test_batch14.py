import os
import sys
import tempfile
import unittest
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.cli import main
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


class TestBatch14(unittest.TestCase):
    def test_fs_tuning_api(self):
        for sym in ("fallocate", "readahead", "sync_file_range",
                    "copy_file_range", "statx"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-044",
                          {f.rule.rule_id for f in findings}, sym)

    def test_rules_count(self):
        rc, out = run_cli(["scan", FIXTURES, "--rules-count"])
        self.assertEqual(0, rc)
        self.assertGreater(int(out.strip()), 90)


if __name__ == "__main__":
    unittest.main()
