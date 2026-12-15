import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.buildcheck import check_build_files

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def ids(findings):
    return {f.rule.rule_id for f in findings}


class TestBuildCheck(unittest.TestCase):
    def test_host_compiler_flagged(self):
        findings = check_build_files([os.path.join(FIXTURES, "Makefile.linux")])
        self.assertIn("QNX-BLD-001", ids(findings))

    def test_libc_libs_flagged(self):
        findings = check_build_files([os.path.join(FIXTURES, "Makefile.linux")])
        self.assertIn("QNX-BLD-003", ids(findings))

    def test_socket_without_libsocket_flagged(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(FIXTURES, "net.c")
            mk = os.path.join(td, "Makefile")
            with open(src) as fh:
                code = fh.read()
            with open(os.path.join(td, "net.c"), "w") as fh:
                fh.write(code)
            with open(mk, "w") as fh:
                fh.write("CC = qcc\nCFLAGS = -Vgcc_ntoaarch64le\n"
                         "all:\n\t$(CC) $(CFLAGS) net.c -o net\n")
            findings = check_build_files([td])
            self.assertIn("QNX-BLD-004", ids(findings))

    def test_qcc_without_variant_flagged(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "Makefile"), "w") as fh:
                fh.write("CC = qcc\nall:\n\t$(CC) main.c -o main\n")
            findings = check_build_files([td])
            self.assertIn("QNX-BLD-002", ids(findings))

    def test_cmake_without_qnx_flagged(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "CMakeLists.txt"), "w") as fh:
                fh.write("cmake_minimum_required(VERSION 3.16)\n"
                         "project(demo C)\nadd_executable(demo main.c)\n")
            findings = check_build_files([td])
            self.assertIn("QNX-BLD-006", ids(findings))

    def test_qnx_cmake_passes(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "CMakeLists.txt"), "w") as fh:
                fh.write("cmake_minimum_required(VERSION 3.16)\n"
                         "# toolchain file sets CMAKE_SYSTEM_NAME QNX and qcc\n"
                         "project(demo C)\nadd_executable(demo main.c)\n")
            findings = check_build_files([td])
            self.assertNotIn("QNX-BLD-006", ids(findings))


if __name__ == "__main__":
    unittest.main()
