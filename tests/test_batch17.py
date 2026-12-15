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


class TestBatch17(unittest.TestCase):
    def test_numa_keyring_api(self):
        for sym in ("sched_setattr", "mbind", "migrate_pages",
                    "keyctl", "add_key"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-047",
                          {f.rule.rule_id for f in findings}, sym)

    def test_build_count_only(self):
        rc, out = run_cli(["build", FIXTURES, "--count-only"])
        self.assertTrue(out.startswith("errors="))


if __name__ == "__main__":
    unittest.main()
