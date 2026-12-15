"""Tests for feature batch 3: more rules, asm check, config file, json rules."""

import json
import os
import sys
import tempfile
import unittest
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.cli import main
from qnxready.ifs_lint import lint_buildfile
from qnxready.scanner import scan_paths


def scan_text(text, suffix=".c"):
    with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False) as fh:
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


class TestBatch3Apis(unittest.TestCase):
    def test_affinity(self):
        self.assertIn("QNX-API-023", scan_text(
            "pthread_setaffinity_np(t, sizeof(s), &s);\n"))

    def test_getopt_long(self):
        self.assertIn("QNX-API-024", scan_text(
            "getopt_long(argc, argv, \"o:\", opts, 0);\n"))

    def test_ppoll(self):
        self.assertIn("QNX-API-025", scan_text("ppoll(fds, n, &ts, &mask);\n"))

    def test_prlimit(self):
        self.assertIn("QNX-API-026", scan_text("prlimit(0, RLIMIT_NOFILE, 0, 0);\n"))

    def test_capabilities(self):
        self.assertIn("QNX-API-027", scan_text("capget(&hdr, data);\n"))

    def test_namespaces(self):
        self.assertIn("QNX-API-028", scan_text("unshare(CLONE_NEWNET);\n"))

    def test_kqueue(self):
        self.assertIn("QNX-API-029", scan_text("int kq = kqueue();\n"))

    def test_proc_read(self):
        self.assertIn("QNX-API-030", scan_text(
            'FILE *f = fopen("/proc/self/status", "r");\n'))

    def test_daemon(self):
        self.assertIn("QNX-API-031", scan_text("daemon(0, 0);\n"))

    def test_asprintf(self):
        self.assertIn("QNX-API-032", scan_text('asprintf(&p, "x=%d", 1);\n'))

    def test_inline_asm(self):
        self.assertIn("QNX-64-002", scan_text(
            '__asm__ volatile ("mov %0, %%eax" : : "r"(x));\n'))

    def test_normal_code_no_asm_flag(self):
        self.assertNotIn("QNX-64-002", scan_text("int x = 0;\n"))


class TestConfigFile(unittest.TestCase):
    def test_config_excludes_rules(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "x.c"), "w") as fh:
                fh.write("#include <sys/epoll.h>\n#include <sys/inotify.h>\n")
            with open(os.path.join(td, ".qnxready.json"), "w") as fh:
                json.dump({"exclude_rules": ["QNX-HDR-002"]}, fh)
            rc, out, _ = run_cli(["scan", td, "--format", "json"])
            payload = json.loads(out)
            ids = {f["rule_id"] for f in payload["findings"]}
            self.assertIn("QNX-HDR-001", ids)
            self.assertNotIn("QNX-HDR-002", ids)

    def test_cli_flag_beats_config(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "x.c"), "w") as fh:
                fh.write("#include <sys/epoll.h>\n")
            with open(os.path.join(td, ".qnxready.json"), "w") as fh:
                json.dump({"exclude_rules": ["QNX-HDR-001"]}, fh)
            rc, out, _ = run_cli(["scan", td, "--format", "json",
                                  "--rule", "QNX-HDR-001"])
            payload = json.loads(out)

            self.assertEqual([], payload["findings"])


class TestListRulesJson(unittest.TestCase):
    def test_json_catalog(self):
        rc, out, _ = run_cli(["list-rules", "--format", "json"])
        self.assertEqual(0, rc)
        payload = json.loads(out)
        self.assertGreaterEqual(payload["count"], 55)
        ids = {r["rule_id"] for r in payload["rules"]}
        self.assertIn("QNX-API-032", ids)


if __name__ == "__main__":
    unittest.main()
