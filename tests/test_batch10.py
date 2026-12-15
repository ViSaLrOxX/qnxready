import json
import os
import sys
import tempfile
import unittest
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.buildcheck import check_build_files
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


class TestBatch10(unittest.TestCase):
    def test_kernel_introspection_api(self):
        for sym in ("name_to_handle_at", "process_vm_readv", "kcmp", "bpf"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-040",
                          {f.rule.rule_id for f in findings}, sym)

    def test_native_flag(self):
        with tempfile.TemporaryDirectory() as d:
            mk = os.path.join(d, "Makefile")
            with open(mk, "w") as fh:
                fh.write("CFLAGS = -O2 -march=native\nCC = qcc\n")
            findings = check_build_files([d])
        self.assertIn("QNX-BLD-011", {f.rule.rule_id for f in findings})

    def test_compat_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt",
                                         delete=False) as fh:
            fh.write("MsgSend\nepoll_wait\n")
            path = fh.name
        rc, out = run_cli(["compat", "--file", path, "--format", "json"])
        payload = json.loads(out)
        os.unlink(path)
        rows = {r["symbol"]: r["status"] for r in payload["compat"]}
        self.assertEqual("documented", rows["MsgSend"])
        self.assertEqual("not-on-qnx", rows["epoll_wait"])
        self.assertEqual(1, rc)


if __name__ == "__main__":
    unittest.main()
