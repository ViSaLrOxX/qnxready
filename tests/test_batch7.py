import json
import os
import sys
import tempfile
import unittest
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.cli import main
from qnxready.scanner import scan_paths


def run_cli(argv):
    buf, err = StringIO(), StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = buf, err
    try:
        rc = main(argv)
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return rc, buf.getvalue(), err.getvalue()


def scan_src(src):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "t.c")
        with open(p, "w") as fh:
            fh.write(src)
        return list(scan_paths([p]).findings)


class TestBatch7Rules(unittest.TestCase):
    def test_linux_memory_socket_api(self):
        findings = scan_src('int main(){ void*p = mremap(0,0,0,0); }\n')
        self.assertIn("QNX-API-036", {f.rule.rule_id for f in findings})
        findings = scan_src('int fd = memfd_create("x", 0);\n')
        self.assertIn("QNX-API-036", {f.rule.rule_id for f in findings})

    def test_sysfs_path(self):
        findings = scan_src('FILE *f = fopen("/sys/class/net/eth0/mtu","r");\n')
        self.assertIn("QNX-FS-001", {f.rule.rule_id for f in findings})

    def test_syscall_header(self):
        findings = scan_src('#include <sys/syscall.h>\n')
        self.assertIn("QNX-HDR-034", {f.rule.rule_id for f in findings})


FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


class TestBatch7Cli(unittest.TestCase):
    def test_top_files(self):
        rc, out, _ = run_cli(["scan", FIXTURES, "--top-files", "2"])
        self.assertEqual(1, rc)  # fixtures contain errors; ranking prints
        ranked = [l for l in out.splitlines() if l.strip() and
                  l.strip()[0].isdigit()]
        self.assertEqual(2, len(ranked))

    def test_max_findings_gate(self):
        rc, _, err = run_cli(["scan", FIXTURES, "--max-findings", "0"])
        self.assertEqual(1, rc)
        self.assertIn("budget exceeded", err)

    def test_compat_json(self):
        rc, out, _ = run_cli(["compat", "MsgSend", "epoll_wait", "xyzzy",
                              "--format", "json"])
        self.assertEqual(1, rc)
        rows = {r["symbol"]: r["status"]
                for r in json.loads(out)["compat"]}
        self.assertEqual("documented", rows["MsgSend"])
        self.assertEqual("not-on-qnx", rows["epoll_wait"])
        self.assertEqual("unknown", rows["xyzzy"])

    def test_init_with_ci(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out, _ = run_cli(["init", "demo", "--dir", d,
                                  "--target", "aarch64le", "--with-ci"])
            self.assertEqual(0, rc)
            ci = os.path.join(d, "demo", ".github", "workflows",
                              "qnxready.yml")
            self.assertTrue(os.path.exists(ci))
            self.assertIn("qnxready scan", open(ci).read())


if __name__ == "__main__":
    unittest.main()
