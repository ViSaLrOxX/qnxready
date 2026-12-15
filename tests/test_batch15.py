import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.ifs_lint import lint_buildfile
from qnxready.scanner import scan_paths


def scan_src(src):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "t.c")
        with open(p, "w") as fh:
            fh.write(src)
        return list(scan_paths([p]).findings)


def lint(text, make_files=()):
    with tempfile.TemporaryDirectory() as d:
        for f in make_files:
            open(os.path.join(d, f), "w").write("x")
        bf = os.path.join(d, "x.build")
        with open(bf, "w") as fh:
            fh.write(text)
        return lint_buildfile(bf)


class TestBatch15(unittest.TestCase):
    def test_modern_linux_api(self):
        for sym in ("io_uring_setup", "openat2", "pidfd_open",
                    "landlock_create_ruleset"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-045",
                          {f.rule.rule_id for f in findings}, sym)

    def test_missing_host_file(self):
        findings = lint("/bin/app=app_binary\n")
        self.assertIn("QNX-IFS-012", {f.rule.rule_id for f in findings})
        findings = lint("/bin/app=app_binary\n", make_files=["app_binary"])
        self.assertNotIn("QNX-IFS-012", {f.rule.rule_id for f in findings})


if __name__ == "__main__":
    unittest.main()
