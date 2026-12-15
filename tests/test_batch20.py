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


class TestBatch20(unittest.TestCase):
    def test_fs_introspection_api(self):
        for sym in ("process_madvise", "cachestat", "fstatfs", "statfs"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-050",
                          {f.rule.rule_id for f in findings}, sym)

    def test_list_rules_severity(self):
        rc, out = run_cli(["list-rules", "--format", "json",
                           "--severity", "error"])
        self.assertEqual(0, rc)
        rules = json.loads(out)["rules"]
        self.assertTrue(rules)
        self.assertTrue(all(r["severity"] == "error" for r in rules))


if __name__ == "__main__":
    unittest.main()
