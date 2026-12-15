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


class TestBatch21(unittest.TestCase):
    def test_kernel_mgmt_api(self):
        for sym in ("_sysctl", "syslog", "get_kernel_syms", "vm86"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-051",
                          {f.rule.rule_id for f in findings}, sym)

    def test_compact(self):
        rc, out = run_cli(["scan", FIXTURES, "--compact"])
        lines = [l for l in out.splitlines() if l.startswith(("E ", "W ", "H "))]
        self.assertTrue(lines)
        self.assertTrue(all(l[2:6] == "QNX-" for l in lines))


if __name__ == "__main__":
    unittest.main()
