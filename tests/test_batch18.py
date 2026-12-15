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


class TestBatch18(unittest.TestCase):
    def test_mount_api(self):
        for sym in ("fsopen", "move_mount", "mount_setattr",
                    "memfd_secret", "fchmodat2", "prlimit64"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-048",
                          {f.rule.rule_id for f in findings}, sym)

    def test_files_from(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt",
                                         delete=False) as fh:
            fh.write(os.path.join(FIXTURES, "linux_server.c") + "\n")
            path = fh.name
        rc, out = run_cli(["scan", "--files-from", path, "--count-only"])
        os.unlink(path)
        self.assertEqual(1, rc)
        self.assertTrue(out.startswith("errors="))


if __name__ == "__main__":
    unittest.main()
