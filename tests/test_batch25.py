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


class TestBatch25(unittest.TestCase):
    def test_gnu_extensions(self):
        for sym in ("dlvsym", "mallinfo2", "qsort_r"):
            findings = scan_src(f'int r = {sym}(0);\n')
            hits = {f.rule.rule_id for f in findings}
            self.assertIn("QNX-API-055", hits, sym)

        f = [f for f in scan_src("int r = qsort_r(0);\n")
             if f.rule.rule_id == "QNX-API-055"][0]
        self.assertEqual("warning", f.rule.severity)

    def test_ext_filter(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.c"), "w") as fh:
                fh.write("#include <sys/epoll.h>\n")
            with open(os.path.join(d, "b.md"), "w") as fh:
                fh.write("#include <sys/epoll.h>\n")  # never scanned
            with open(os.path.join(d, "c.cpp"), "w") as fh:
                fh.write("#include <sys/inotify.h>\n")
            all_f = list(scan_paths([d]).findings)
            c_only = list(scan_paths([d], extensions=[".c"]).findings)
            self.assertEqual(len(all_f), 2)
            self.assertEqual(len(c_only), 1)
            self.assertTrue(c_only[0].path.endswith("a.c"))

    def test_ext_cli(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.c"), "w") as fh:
                fh.write("#include <sys/epoll.h>\n")
            with open(os.path.join(d, "c.cpp"), "w") as fh:
                fh.write("#include <sys/inotify.h>\n")
            _, out = run_cli(["scan", d, "--ext", "cpp", "--count-only"])
            _, out_all = run_cli(["scan", d, "--count-only"])
            self.assertIn("errors=1", out)
            self.assertIn("errors=2", out_all)


if __name__ == "__main__":
    unittest.main()
