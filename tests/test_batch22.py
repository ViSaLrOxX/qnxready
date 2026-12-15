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


class TestBatch22(unittest.TestCase):
    def test_clone3_streams_api(self):
        for sym in ("clone3", "getpmsg", "putpmsg", "vserver"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-052",
                          {f.rule.rule_id for f in findings}, sym)

    def test_min_lines(self):
        with tempfile.TemporaryDirectory() as d:
            small = os.path.join(d, "small.c")
            big = os.path.join(d, "big.c")
            with open(small, "w") as fh:
                fh.write("#include <sys/epoll.h>" + chr(10))
            with open(big, "w") as fh:
                fh.write(chr(10) * 25 + "#include <sys/inotify.h>"
                         + chr(10))
            _, out = run_cli(["scan", small, big, "--min-lines", "20",
                              "--count-only"])
            _, out_big = run_cli(["scan", big, "--count-only"])
            _, out_both = run_cli(["scan", small, big, "--count-only"])
        self.assertEqual(out_big, out)
        self.assertNotEqual(out_both, out)


if __name__ == "__main__":
    unittest.main()
