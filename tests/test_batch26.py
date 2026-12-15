import os
import sys
import tempfile
import unittest
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.cli import main
from qnxready.scanner import scan_paths


def scan_src(src):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "t.c")
        with open(p, "w") as fh:
            fh.write(src)
        return list(scan_paths([p]).findings)


def run_cli(argv):
    buf, err = StringIO(), StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = buf, err
    try:
        rc = main(argv)
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return rc, buf.getvalue()


class TestBatch26(unittest.TestCase):
    def test_linux_flags(self):
        for flag in ("O_DIRECT", "O_TMPFILE", "MAP_HUGETLB"):
            findings = scan_src(f'int fd = open("x", {flag});\n')
            self.assertIn("QNX-API-056",
                          {f.rule.rule_id for f in findings}, flag)

        f = [f for f in scan_src("int fd = open(\"x\", O_DIRECT);\n")
             if f.rule.rule_id == "QNX-API-056"][0]
        self.assertEqual("warning", f.rule.severity)

    def test_list_rules_search(self):
        _, out = run_cli(["list-rules", "--search", "epoll"])
        self.assertIn("QNX-HDR-001", out)
        self.assertNotIn("QNX-API-054", out)
        _, out2 = run_cli(["list-rules", "--search", "QNX-API-054"])
        self.assertIn("QNX-API-054", out2)
        self.assertNotIn("QNX-HDR-001", out2)


if __name__ == "__main__":
    unittest.main()
