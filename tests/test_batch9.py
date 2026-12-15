import json
import os
import subprocess
import sys
import tempfile
import unittest
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.cli import main
from qnxready.ifs_lint import lint_buildfile
from qnxready.scanner import scan_paths

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def scan_src(src):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "t.c")
        with open(p, "w") as fh:
            fh.write(src)
        return list(scan_paths([p]).findings)


def run_cli(argv):
    buf, err = StringIO(), StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = buf, err
    try:
        rc = main(argv)
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return rc, buf.getvalue(), err.getvalue()


class TestBatch9Rules(unittest.TestCase):
    def test_kernel_control_api(self):
        for sym in ("mount", "ptrace", "getdents64", "fanotify_init"):
            findings = scan_src(f'int r = {sym}(0);\n')
            self.assertIn("QNX-API-039",
                          {f.rule.rule_id for f in findings}, sym)

    def test_kernel_headers(self):
        for hdr in ("sys/mount.h", "sys/ptrace.h", "sys/fanotify.h"):
            findings = scan_src(f'#include <{hdr}>\n')
            ids = {f.rule.rule_id for f in findings}
            self.assertTrue(
                ids & {"QNX-HDR-035", "QNX-HDR-036", "QNX-HDR-037"}, hdr)

    def test_dup_target(self):
        with tempfile.TemporaryDirectory() as d:
            bf = os.path.join(d, "x.build")
            with open(bf, "w") as fh:
                fh.write("/bin/a=/host/a\n/bin/a=/host/b\n")
            findings = lint_buildfile(bf)
        self.assertIn("QNX-IFS-010", {f.rule.rule_id for f in findings})


class TestBatch9Cli(unittest.TestCase):
    def test_explain_json(self):
        rc, out, _ = run_cli(["explain", "QNX-API-039", "--format", "json"])
        self.assertEqual(0, rc)
        payload = json.loads(out)
        self.assertEqual("QNX-API-039", payload["rule_id"])
        self.assertIn("suggestion", payload)

    def test_changed_since(self):
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ, GIT_AUTHOR_NAME="T",
                       GIT_AUTHOR_EMAIL="t@x", GIT_COMMITTER_NAME="T",
                       GIT_COMMITTER_EMAIL="t@x")
            subprocess.run(["git", "init", "-q", d], check=True)
            open(os.path.join(d, "ok.c"), "w").write("int main(){return 0;}\n")
            subprocess.run(["git", "-C", d, "add", "."], check=True)
            subprocess.run(["git", "-C", d, "commit", "-qm", "one"],
                           check=True, env=env)
            open(os.path.join(d, "bad.c"), "w").write(
                "#include <sys/epoll.h>\n")
            rc, out, _ = run_cli(["scan", d, "--changed-since", "HEAD",
                                  "--format", "json"])

            self.assertEqual(0, rc)
            self.assertIn("No files changed", out)

            subprocess.run(["git", "-C", d, "add", "."], check=True)
            subprocess.run(["git", "-C", d, "commit", "-qm", "two"],
                           check=True, env=env)
            open(os.path.join(d, "bad.c"), "a").write(
                "#include <sys/mount.h>\n")
            rc, out, _ = run_cli(["scan", d, "--changed-since", "HEAD",
                                  "--format", "json"])
            payload = json.loads(out)
            self.assertTrue(payload["findings"])


if __name__ == "__main__":
    unittest.main()
