import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qnxready.scanner import scan_paths


def scan_src(src):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "t.c")
        with open(p, "w") as fh:
            fh.write(src)
        return list(scan_paths([p]).findings)


def ids(src):
    return {f.rule.rule_id for f in scan_src(src)}


class TestBatch27(unittest.TestCase):
    """Batch 27: proposed in review, deduplicated against the
    existing catalog and verified against QNX 8.0 docs before merging."""

    def test_futex(self):
        self.assertIn("QNX-API-057", ids("int r = futex(0, FUTEX_WAIT, 0, 0);\n"))

        self.assertTrue({"QNX-API-057", "QNX-API-014"}
                        & ids("syscall(SYS_futex, 0);\n"))

    def test_sealing(self):
        self.assertIn("QNX-API-058", ids("fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE);\n"))

    def test_peer_credentials(self):
        self.assertIn("QNX-API-059", ids("setsockopt(s, SOL_SOCKET, SO_PEERCRED, &u, n);\n"))
        self.assertIn("QNX-API-059", ids("msghdr msg; msg_control = SCM_CREDENTIALS;\n"))

    def test_thread_join_np(self):
        for sym in ("pthread_tryjoin_np", "pthread_timedjoin_np",
                    "pthread_clockjoin_np"):
            self.assertIn("QNX-API-060", ids(f"int r = {sym}(t, 0);\n"), sym)

    def test_affinity_extensions(self):
        for sym in ("sched_getaffinity", "pthread_getaffinity_np",
                    "pthread_attr_setaffinity_np"):
            self.assertIn("QNX-API-023", ids(f"int r = {sym}(0, 0, 0);\n"), sym)

    def test_ptrace_splice_macros(self):
        self.assertIn("QNX-API-039", ids("ptrace(PTRACE_ATTACH, pid, 0, 0);\n"))
        self.assertIn("QNX-API-043", ids("splice(a, b, c, SPLICE_F_MOVE);\n"))
        self.assertIn("QNX-API-040", ids("process_vm_readv(pid, 0, 0, 0, 0, 0);\n"))

    def test_severities(self):
        f = [f for f in scan_src("int r = futex(0,0,0,0);\n")
             if f.rule.rule_id == "QNX-API-057"][0]
        self.assertEqual("error", f.rule.severity)


if __name__ == "__main__":
    unittest.main()
