import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.scanner import scan_paths

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def rule_ids(result):
    return {f.rule.rule_id for f in result.findings}


class TestScanner(unittest.TestCase):
    def test_linux_server_flags_linux_headers(self):
        result = scan_paths([os.path.join(FIXTURES, "linux_server.c")])
        ids = rule_ids(result)
        for expected in ["QNX-HDR-001", "QNX-HDR-002", "QNX-HDR-005",
                         "QNX-HDR-004", "QNX-HDR-008", "QNX-HDR-009",
                         "QNX-HDR-011", "QNX-HDR-012", "QNX-HDR-020",
                         "QNX-HDR-021"]:
            self.assertIn(expected, ids, expected)

    def test_linux_server_flags_linux_apis(self):
        result = scan_paths([os.path.join(FIXTURES, "linux_server.c")])
        ids = rule_ids(result)
        for expected in ["QNX-API-001", "QNX-API-002", "QNX-API-003",
                         "QNX-API-004", "QNX-API-005", "QNX-API-006",
                         "QNX-API-007", "QNX-API-008", "QNX-API-009",
                         "QNX-API-010"]:
            self.assertIn(expected, ids, expected)

    def test_bitness_flagged(self):
        result = scan_paths([os.path.join(FIXTURES, "linux_server.c")])
        self.assertIn("QNX-64-001", rule_ids(result))

    def test_platform_chain_without_qnx_flagged(self):
        result = scan_paths([os.path.join(FIXTURES, "platform_guard.c")])
        self.assertIn("QNX-PLT-001", rule_ids(result))

    def test_clean_qnx_code_scans_clean(self):
        result = scan_paths([os.path.join(FIXTURES, "clean_qnx.c")])
        self.assertEqual([], [f.as_dict() for f in result.findings])

    def test_directory_scan_counts_files(self):
        result = scan_paths([FIXTURES])
        self.assertGreaterEqual(result.files_scanned, 3)

    def test_findings_carry_source_citations(self):
        result = scan_paths([os.path.join(FIXTURES, "linux_server.c")])
        for f in result.findings:
            self.assertTrue(f.rule.source, f.rule.rule_id)
            self.assertTrue(f.rule.suggestion, f.rule.rule_id)


if __name__ == "__main__":
    unittest.main()
