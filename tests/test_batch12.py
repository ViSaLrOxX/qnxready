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


def lint(text):
    with tempfile.TemporaryDirectory() as d:
        bf = os.path.join(d, "x.build")
        with open(bf, "w") as fh:
            fh.write(text)
        return lint_buildfile(bf)


class TestBatch12(unittest.TestCase):
    def test_tuning_api_042(self):
        for sym in ("ioprio_set", "membarrier", "rseq", "sethostname"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-042",
                          {f.rule.rule_id for f in findings}, sym)

    def test_sysinfo_header(self):
        findings = scan_src('#include <sys/sysinfo.h>\n')
        self.assertIn("QNX-HDR-038", {f.rule.rule_id for f in findings})

    def test_script_shebang(self):
        findings = lint("[+script] .script = {\n/etc/rc\n}\n")
        self.assertIn("QNX-IFS-011", {f.rule.rule_id for f in findings})
        findings = lint("[+script] .script = {\n#!/proc/boot/sh\n/etc/rc\n}\n")
        self.assertNotIn("QNX-IFS-011", {f.rule.rule_id for f in findings})


if __name__ == "__main__":
    unittest.main()
