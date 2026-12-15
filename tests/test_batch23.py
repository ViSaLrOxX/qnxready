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


class TestBatch23(unittest.TestCase):
    def test_entropy_auxv_perf_api(self):
        for sym in ("getrandom", "getauxval", "perf_event_open",
                    "userfaultfd"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-053",
                          {f.rule.rule_id for f in findings}, sym)

    def test_head(self):
        big = os.path.join(FIXTURES, "linux_server.c")
        rc_full, out_full, _ = run_cli(["scan", big, "--compact"])
        rc_cap, out_cap, err_cap = run_cli(["scan", big, "--compact",
                                            "--head", "1"])
        full_lines = [l for l in out_full.splitlines() if l.strip()]
        cap_lines = [l for l in out_cap.splitlines() if l.strip()]

        self.assertGreater(len(full_lines), 2)
        self.assertEqual(2, len(cap_lines))
        self.assertTrue(cap_lines[0].startswith("Scanned"))
        self.assertIn("showing 1 of", err_cap)
        self.assertEqual(rc_full, rc_cap)  # exit code from full set


if __name__ == "__main__":
    unittest.main()
