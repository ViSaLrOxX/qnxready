"""qnxready v0.4: project scaffolding, environment check, fix suggestions."""

from __future__ import annotations

import os
import shutil
from typing import List

from .rules import Rule
from .scanner import Finding
from .toolchain import generate_toolchain

HELLO_C = """#include <stdio.h>

int main(void)
{
    printf("Hello from QNX 8.0!\\n");
    return 0;
}
"""

CMAKELISTS = """cmake_minimum_required(VERSION 3.16)
project({name} C)

# configure with:
#   cmake -B build -DCMAKE_TOOLCHAIN_FILE=qnx8-{target}.cmake
add_executable({name} src/main.c)
"""

SCAFFOLD_README = """# {name}

QNX 8.0 project scaffolded by qnxready.

Build (needs QNX SDP 8.0 installed and qnxsdp-env sourced):

    cmake -B build -DCMAKE_TOOLCHAIN_FILE=qnx8-{target}.cmake
    cmake --build build

Check portability of added code at any time without the SDP:

    qnxready scan src/
"""


def scaffold_project(root: str, name: str, target: str) -> List[str]:
    """Create a minimal QNX-ready CMake project. Returns files written."""
    written = []
    def w(rel: str, content: str) -> None:
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        written.append(rel)
    w("src/main.c", HELLO_C)
    w("CMakeLists.txt", CMAKELISTS.format(name=name, target=target))
    w(f"qnx8-{target}.cmake", generate_toolchain(target))
    w("README.md", SCAFFOLD_README.format(name=name, target=target))
    return written


def check_environment() -> List[dict]:
    """Is this host ready to build for QNX 8.0?"""
    checks = []
    qnx_host = os.environ.get("QNX_HOST")
    qnx_target = os.environ.get("QNX_TARGET")
    qcc = shutil.which("qcc")
    checks.append({"name": "QNX_HOST set", "ok": bool(qnx_host),
                   "fix": "source qnxsdp-env.sh from your QNX SDP install"})
    checks.append({"name": "QNX_TARGET set", "ok": bool(qnx_target),
                   "fix": "source qnxsdp-env.sh from your QNX SDP install"})
    checks.append({"name": "qcc on PATH", "ok": bool(qcc),
                   "fix": "install QNX SDP 8.0 (free for non-commercial use "
                          "via QNX Everywhere) and source qnxsdp-env.sh"})
    return checks


GUARDED_RULES = {"QNX-HDR-001", "QNX-HDR-002", "QNX-HDR-003", "QNX-HDR-004",
                 "QNX-HDR-005", "QNX-HDR-006", "QNX-HDR-007", "QNX-HDR-008",
                 "QNX-HDR-009", "QNX-HDR-010", "QNX-HDR-011", "QNX-HDR-012"}


def suggest_fixes(findings: List[Finding]) -> str:
    """Patch-style PREVIEW for the mechanically safe class: guard Linux-only
    includes with #ifndef __QNX__. Never applied automatically."""
    lines = ["# qnxready fix suggestions (preview only - review before use)"]
    seen = set()
    for f in findings:
        if f.rule.rule_id not in GUARDED_RULES:
            continue
        key = (f.path, f.line)
        if key in seen:
            continue
        seen.add(key)
        orig = f.excerpt.strip()
        lines.append(f"{f.path}:{f.line}")
        lines.append(f"-{orig}")
        lines.append(f"+#ifndef __QNX__")
        lines.append(f"+{orig}")
        lines.append(f"+#endif")
    if not seen:
        lines.append("# no mechanically safe fixes; every finding needs a human")
    return "\n".join(lines) + "\n"


def per_file_scores(findings: List[Finding]) -> List[dict]:
    from .report import WEIGHTS, PER_RULE_CAP
    by_file = {}
    for f in findings:
        by_file.setdefault(f.path, []).append(f)
    out = []
    from .report import readiness_score
    for path, fs in sorted(by_file.items()):
        out.append({"path": path, "score": readiness_score(fs),
                    "findings": len(fs)})
    return out
