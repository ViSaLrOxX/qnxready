import json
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
    buf, err = StringIO(), StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = buf, err
    try:
        rc = main(argv)
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return rc, buf.getvalue(), err.getvalue()


class TestBatch8(unittest.TestCase):
    def test_tuning_api_rule(self):
        for sym in ("sched_getcpu", "mallopt", "mallinfo", "personality"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-038",
                          {f.rule.rule_id for f in findings}, sym)

    def test_scan_baseline_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "b.json")
            run_cli(["scan", FIXTURES, "--save-baseline", base])
            rc, out, _ = run_cli(["scan", FIXTURES, "--baseline", base,
                                  "--format", "json"])
            payload = json.loads(out)
        self.assertEqual([], payload["findings"])

    def test_report_min_score_gate(self):
        rc, _, err = run_cli(["report", FIXTURES, "--min-score", "99"])
        self.assertEqual(1, rc)
        self.assertIn("below --min-score", err)


if __name__ == "__main__":
    unittest.main()
