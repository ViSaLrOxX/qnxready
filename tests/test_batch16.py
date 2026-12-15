import json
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
    buf = StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        rc = main(argv)
    finally:
        sys.stdout = old
    return rc, buf.getvalue()


class TestBatch16(unittest.TestCase):
    def test_exec_root_module_api(self):
        for sym in ("execveat", "fexecve", "pivot_root", "chroot",
                    "init_module"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-046",
                          {f.rule.rule_id for f in findings}, sym)

    def test_explain_all(self):
        rc, out = run_cli(["explain", "--all"])
        self.assertEqual(0, rc)
        rows = json.loads(out)
        self.assertGreater(len(rows), 90)
        self.assertTrue(all("suggestion" in r for r in rows))

    def test_explain_no_args(self):
        rc, _ = run_cli(["explain"])
        self.assertEqual(2, rc)


if __name__ == "__main__":
    unittest.main()
