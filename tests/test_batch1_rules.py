"""Tests for feature batch 1: extra scan rules, build checks, IFS checks."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.buildcheck import check_build_files
from qnxready.ifs_lint import lint_buildfile
from qnxready.scanner import scan_paths


def scan_text(text, suffix=".c"):
    with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False) as fh:
        fh.write(text)
        path = fh.name
    try:
        return scan_paths([path])
    finally:
        os.unlink(path)


def ids(result):
    return {f.rule.rule_id for f in result.findings}


class TestExtraHeaders(unittest.TestCase):
    def test_error_h(self):
        self.assertIn("QNX-HDR-022", ids(scan_text("#include <error.h>\n")))

    def test_argp_h(self):
        self.assertIn("QNX-HDR-023", ids(scan_text("#include <argp.h>\n")))

    def test_sysmacros(self):
        self.assertIn("QNX-HDR-024", ids(scan_text("#include <sys/sysmacros.h>\n")))


class TestExtraApis(unittest.TestCase):
    def test_signalfd(self):
        self.assertIn("QNX-API-013", ids(scan_text("int f = signalfd(-1, &mask, 0);\n")))

    def test_syscall(self):
        self.assertIn("QNX-API-014", ids(scan_text("syscall(SYS_getpid);\n")))

    def test_accept4(self):
        self.assertIn("QNX-API-015", ids(scan_text("int c = accept4(s, 0, 0, SOCK_CLOEXEC);\n")))

    def test_pipe2_dup3(self):
        self.assertIn("QNX-API-016", ids(scan_text("pipe2(fds, O_CLOEXEC); dup3(a, b, 0);\n")))

    def test_strdupa(self):
        self.assertIn("QNX-API-017", ids(scan_text("char *p = strdupa(s);\n")))

    def test_secure_getenv(self):
        self.assertIn("QNX-API-018", ids(scan_text("char *v = secure_getenv(\"PATH\");\n")))

    def test_program_invocation_name(self):
        self.assertIn("QNX-API-019", ids(scan_text("puts(program_invocation_name);\n")))

    def test_gettid(self):
        self.assertIn("QNX-API-020", ids(scan_text("pid_t t = gettid();\n")))

    def test_reallocarray_hint(self):
        self.assertIn("QNX-API-022", ids(scan_text("p = reallocarray(p, n, sz);\n")))

    def test_macos_setname_one_arg(self):
        self.assertIn("QNX-API-021", ids(scan_text('pthread_setname_np("worker");\n')))

    def test_qnx_setname_two_arg_clean(self):
        self.assertNotIn("QNX-API-021", ids(scan_text(
            'pthread_setname_np(pthread_self(), "worker");\n')))


class TestBuildChecks(unittest.TestCase):
    def _mk(self, text):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "Makefile"), "w") as fh:
            fh.write(text)
        return d

    def test_static_flag(self):
        d = self._mk("CC = qcc\nCFLAGS = -Vgcc_ntoaarch64le\nLDFLAGS = -static\n")
        self.assertIn("QNX-BLD-007", {f.rule.rule_id for f in check_build_files([d])})

    def test_m32_flag(self):
        d = self._mk("CC = qcc\nCFLAGS = -Vgcc_ntox86_64 -m32\n")
        self.assertIn("QNX-BLD-008", {f.rule.rule_id for f in check_build_files([d])})

    def test_cmake_linux_system_name(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "toolchain.cmake"), "w") as fh:
            fh.write("set(CMAKE_SYSTEM_NAME Linux)\nset(CMAKE_C_COMPILER gcc)\n")
        self.assertIn("QNX-BLD-010", {f.rule.rule_id for f in check_build_files([d])})


class TestIfsChecks(unittest.TestCase):
    def _lint(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".build", delete=False) as fh:
            fh.write(text)
            path = fh.name
        try:
            return {f.rule.rule_id for f in lint_buildfile(path)}
        finally:
            os.unlink(path)

    def test_duplicate_attribute(self):
        self.assertIn("QNX-IFS-007", self._lint("[uid=0 uid=0] file\n"))

    def test_perms_non_octal_shape(self):
        self.assertIn("QNX-IFS-008", self._lint("[uid=0 perms=755] file\n"))

    def test_perms_octal_clean(self):
        self.assertNotIn("QNX-IFS-008", self._lint("[uid=0 perms=0755] file\n"))


if __name__ == "__main__":
    unittest.main()
