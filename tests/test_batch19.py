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


class TestBatch19(unittest.TestCase):
    def test_thread_reboot_api(self):
        for sym in ("set_robust_list", "set_tid_address", "reboot",
                    "vhangup"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-049",
                          {f.rule.rule_id for f in findings}, sym)

    def test_ifs_count_only(self):
        import glob
        bfs = glob.glob(os.path.join(FIXTURES, "*.build"))
        if not bfs:
            self.skipTest("no buildfile fixture")
        rc, out = run_cli(["ifs"] + bfs + ["--count-only"])
        self.assertTrue(out.startswith("errors="))


if __name__ == "__main__":
    unittest.main()
