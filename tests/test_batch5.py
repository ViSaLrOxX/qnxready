"""Tests for batch 5: SysV IPC rules, clone, compat command, CI formats."""

import json
import os
import sys
import tempfile
import unittest
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.cli import main
from qnxready.filtering import to_github_annotations, to_gitlab_codequality
from qnxready.scanner import scan_paths

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def scan_text(text):
    with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as fh:
        fh.write(text)
        path = fh.name
    try:
        return {f.rule.rule_id for f in scan_paths([path]).findings}
    finally:
        os.unlink(path)


def run_cli(argv):
    buf, err = StringIO(), StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = buf, err
    try:
        rc = main(argv)
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return rc, buf.getvalue(), err.getvalue()


class TestSysV(unittest.TestCase):
    def test_sysv_headers(self):
        for hdr, rid in [("sys/ipc.h", "QNX-HDR-025"), ("sys/shm.h", "QNX-HDR-026"),
                         ("sys/msg.h", "QNX-HDR-027"), ("sys/sem.h", "QNX-HDR-028")]:
            self.assertIn(rid, scan_text(f"#include <{hdr}>\n"))

    def test_sysv_apis(self):
        self.assertIn("QNX-API-033", scan_text("int id = shmget(IPC_PRIVATE, 4096, 0600);\n"))
        self.assertIn("QNX-API-033", scan_text("semget(key, 1, 0600);\n"))

    def test_clone(self):
        self.assertIn("QNX-API-034", scan_text("clone(fn, stack, SIGCHLD, 0);\n"))


class TestCompat(unittest.TestCase):
    def test_known_symbol(self):
        rc, out, _ = run_cli(["compat", "MsgSend"])
        self.assertEqual(0, rc)
        self.assertIn("documented on QNX 8.0", out)

    def test_known_bad_symbol(self):
        rc, out, _ = run_cli(["compat", "epoll_create"])
        self.assertEqual(1, rc)
        self.assertIn("NOT on QNX 8.0", out)

    def test_unknown_symbol(self):
        rc, out, _ = run_cli(["compat", "frobnicator"])
        self.assertEqual(0, rc)
        self.assertIn("unknown to qnxready", out)


class TestCiFormats(unittest.TestCase):
    def test_github_annotations(self):
        result = scan_paths([os.path.join(FIXTURES, "linux_server.c")])
        doc = to_github_annotations(result.findings)
        self.assertIn("::error file=", doc)
        self.assertIn("title=QNX-HDR-001", doc)

    def test_gitlab_codequality(self):
        result = scan_paths([os.path.join(FIXTURES, "linux_server.c")])
        payload = json.loads(to_gitlab_codequality(result.findings))
        self.assertTrue(payload)
        self.assertIn("fingerprint", payload[0])
        self.assertEqual("Bug Risk", payload[0]["categories"][0])

    def test_cli_github_format(self):
        rc, out, _ = run_cli(["scan", os.path.join(FIXTURES, "linux_server.c"),
                              "--format", "github"])
        self.assertEqual(1, rc)
        self.assertIn("::error file=", out)


if __name__ == "__main__":
    unittest.main()
