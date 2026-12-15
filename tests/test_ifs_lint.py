import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.ifs_lint import lint_buildfile

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


class TestIfsLint(unittest.TestCase):
    def test_split_attributes_flagged(self):
        findings = lint_buildfile(os.path.join(FIXTURES, "bad.build"))
        self.assertTrue(any(f.rule.rule_id == "QNX-IFS-001" for f in findings))

    def test_brace_same_line_flagged(self):
        findings = lint_buildfile(os.path.join(FIXTURES, "bad.build"))
        self.assertTrue(any(f.rule.rule_id == "QNX-IFS-002" for f in findings))

    def test_unknown_attribute_hinted(self):
        findings = lint_buildfile(os.path.join(FIXTURES, "bad.build"))
        self.assertTrue(any(f.rule.rule_id == "QNX-IFS-005" for f in findings))

    def test_good_buildfile_passes(self):
        findings = lint_buildfile(os.path.join(FIXTURES, "good.build"))
        errors = [f for f in findings if f.rule.severity == "error"]
        self.assertEqual([], [f.as_dict() for f in errors])

    def test_unbalanced_braces_flagged(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".build", delete=False) as fh:
            fh.write("[virtual=aarch64le,elf] .boot = {\n    startup-x86\n")
            path = fh.name
        try:
            findings = lint_buildfile(path)
            self.assertTrue(any(f.rule.rule_id == "QNX-IFS-003" for f in findings))
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
