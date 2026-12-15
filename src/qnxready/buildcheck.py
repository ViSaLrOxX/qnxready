"""Build configuration checks for projects targeting QNX 8.0.

Checks Makefiles and CMake files for host-compiler usage, missing qcc -V
variants, and link flags that are wrong on QNX 8.0 (where dlopen,
clock_gettime, timer_create, shm_open, mq_open and pthread_* live in libc,
and the socket API lives in libsocket).
"""

from __future__ import annotations

import os
import re
from typing import List

from .rules import Rule
from .scanner import Finding

R_HOST_CC = Rule(
    "QNX-BLD-001", "error", "host compiler instead of qcc/QCC",
    "This build file selects a host compiler. QNX 8.0 code is built with the "
    "qcc/QCC driver and a -V variant such as -Vgcc_ntoaarch64le or "
    "-Vgcc_ntox86_64.",
    "Set CC=qcc / CXX=QCC and pass the target with -V.",
    "QNX SDP 8.0 Programmer's Guide: Cross-development",
)
R_NO_VARIANT = Rule(
    "QNX-BLD-002", "warning", "qcc used without a -V target variant",
    "qcc without -V uses the host default; cross builds must name the target, "
    "e.g. qcc -Vgcc_ntoaarch64le.",
    "Add -Vgcc_ntoaarch64le (Raspberry Pi 5 / ARM64) or -Vgcc_ntox86_64 "
    "(x86-64, QEMU).",
    "QNX SDP 8.0 Programmer's Guide: Cross-development",
)
R_LIBC_LIBS = Rule(
    "QNX-BLD-003", "warning", "-ldl/-lrt/-lpthread on the link line",
    "On QNX 8.0, dlopen, clock_gettime, timer_create, shm_open, mq_open and "
    "pthread_* are all in libc; libdl, librt and libpthread are not needed.",
    "Drop these libraries from the QNX link line (keep them for Linux behind "
    "a platform conditional).",
    "QNX OS C Library Reference (\"Library: libc\" entries)",
)
R_LIBSOCKET = Rule(
    "QNX-BLD-004", "warning", "socket API used but libsocket is not linked",
    "On QNX 8.0 the socket API (socket, bind, connect, inet_pton as "
    "__inet_pton, ...) lives in libsocket, not libc.",
    "Add -lsocket to the QNX link line.",
    "QNX OS C Library Reference; Migrating to QNX OS 8.0",
)
R_LIBM = Rule(
    "QNX-BLD-005", "warning", "math API used but libm is not linked",
    "On QNX 8.0, math functions and the classification macros (isinf, "
    "isfinite, ...) live in libm.",
    "Add -lm to the QNX link line.",
    "QNX OS C Library Reference",
)
R_STATIC = Rule(
    "QNX-BLD-007", "warning", "-static link flag",
    "QNX systems are built around shared libraries; static linking libc is "
    "unusual and loses symbol resolution against the target's libraries.",
    "Drop -static for QNX targets unless you know you need it.",
    "QNX SDP 8.0 documentation",
)
R_M32 = Rule(
    "QNX-BLD-008", "error", "-m32 build for a 64-bit-only OS",
    "QNX SDP 8.0 targets are 64-bit only (aarch64le, x86_64); -m32 cannot "
    "produce a QNX 8.0 binary.",
    "Remove -m32; use the qcc -V variant for the 64-bit target.",
    "Migrating to QNX OS 8.0",
)
R_CMAKE_LINUX = Rule(
    "QNX-BLD-010", "error", "CMake hardcodes CMAKE_SYSTEM_NAME Linux",
    "A toolchain that hardcodes Linux will never configure for QNX.",
    "Set CMAKE_SYSTEM_NAME QNX in a separate QNX toolchain file.",
    "QNX SDP 8.0 Programmer's Guide: Cross-development",
)
R_CMAKE_QNX = Rule(
    "QNX-BLD-006", "warning", "CMake project without a QNX system/toolchain setting",
    "A CMake build for QNX 8.0 needs CMAKE_SYSTEM_NAME=QNX and qcc/QCC as the "
    "compilers, normally via a toolchain file.",
    "Generate one with: qnxready toolchain --target aarch64le -o qnx8.cmake "
    "and configure with -DCMAKE_TOOLCHAIN_FILE=qnx8.cmake.",
    "QNX SDP 8.0 Programmer's Guide: Cross-development",
)

R_NATIVE = Rule(
    "QNX-BLD-011", "error", "-march=native / -mtune=native in flags",
    "Native CPU tuning compiles for the build host, not the QNX target; "
    "cross-compiling with it produces wrong or crashing code.",
    "Drop the flag or set the target explicitly (qcc -V already selects "
    "the QNX target CPU).",
    "QNX SDP 8.0 Programmer's Guide: Cross-development",
)

_SOCKET_API = re.compile(r"\b(socket|bind|connect|accept|listen|getaddrinfo|inet_pton|inet_ntop|getpeername|setsockopt)\s*\(")
_MATH_API = re.compile(r"\b(sqrt|pow|sin|cos|tan|exp|log|floor|ceil|fabs|isinf|isfinite|isnan|fmod)\s*\(")
_HOST_CC_RE = re.compile(r"^\s*(?:export\s+)?(CC|CXX|LD)\s*[:?+]?=\s*(gcc|g\+\+|clang|clang\+\+|cc|c\+\+)\b")
_QCC_RE = re.compile(r"\b(qcc|QCC|ntoaarch64le-gcc|ntox86_64-gcc)\b")
_VARIANT_RE = re.compile(r"-V\s*gcc_nto|gcc_nto(?:aarch64le|x86_64)")


def _check_makefile(path: str, text: str, sibling_code: str = "") -> List[Finding]:
    findings: List[Finding] = []
    lines = text.splitlines()
    has_qcc = any(_QCC_RE.search(l) for l in lines)
    has_variant = any(_VARIANT_RE.search(l) for l in lines)
    whole = "\n".join(lines)


    usage_text = whole + "\n" + sibling_code
    uses_socket = bool(_SOCKET_API.search(usage_text))
    uses_math = bool(_MATH_API.search(usage_text))

    for lineno, line in enumerate(lines, start=1):
        m = _HOST_CC_RE.match(line)
        if m and not has_qcc:
            findings.append(Finding(R_HOST_CC, path, lineno, line))
        if re.search(r"-l(dl|rt|pthread)\b", line):
            findings.append(Finding(R_LIBC_LIBS, path, lineno, line))
        if re.search(r"(^|\s)-static(\s|$)", line):
            findings.append(Finding(R_STATIC, path, lineno, line))
        if re.search(r"(^|\s)-m32(\s|$)", line):
            findings.append(Finding(R_M32, path, lineno, line))
        if re.search(r"-m(?:arch|tune)=native\b", line):
            findings.append(Finding(R_NATIVE, path, lineno, line))
        if uses_socket and re.search(r"(^|\s)-l socket\b", line):
            pass
    if has_qcc and not has_variant:
        findings.append(Finding(R_NO_VARIANT, path, 1, lines[0] if lines else ""))
    if uses_socket and "-lsocket" not in whole.replace(" ", ""):
        findings.append(Finding(R_LIBSOCKET, path, 1, lines[0] if lines else ""))
    if uses_math and "-lm" not in whole.replace(" ", ""):
        findings.append(Finding(R_LIBM, path, 1, lines[0] if lines else ""))
    return findings


def _check_cmake(path: str, text: str) -> List[Finding]:
    findings: List[Finding] = []
    lines = text.splitlines()
    whole = "\n".join(lines)
    mentions_qnx = ("QNX" in whole) or ("qcc" in whole) or ("__QNX__" in whole)
    for lineno, line in enumerate(lines, start=1):
        if re.search(r"\b(dl|rt|pthread)\b", line) and re.search(r"target_link_libraries|link_libraries", line):
            findings.append(Finding(R_LIBC_LIBS, path, lineno, line))
        if re.search(r"CMAKE_SYSTEM_NAME\s+Linux", line):
            findings.append(Finding(R_CMAKE_LINUX, path, lineno, line))
        if re.search(r"(^|\s)-m32(\s|$)", line):
            findings.append(Finding(R_M32, path, lineno, line))
    if not mentions_qnx:
        findings.append(Finding(R_CMAKE_QNX, path, 1, lines[0] if lines else ""))
    return findings


def check_build_files(paths: List[str]) -> List[Finding]:
    findings: List[Finding] = []
    targets: List[str] = []
    for root in paths:
        if os.path.isfile(root):
            targets.append(root)
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "build", ".cache"}]
            for name in sorted(filenames):
                if name in {"Makefile", "makefile", "GNUmakefile", "CMakeLists.txt"} or name.endswith((".mk", ".cmake")):
                    targets.append(os.path.join(dirpath, name))
    sibling_cache: dict = {}

    def sibling_code_for(path: str) -> str:
        directory = os.path.dirname(os.path.abspath(path))
        if directory in sibling_cache:
            return sibling_cache[directory]
        chunks: List[str] = []
        budget = 300_000
        for dirpath, dirnames, filenames in os.walk(directory):
            dirnames[:] = [d for d in dirnames if d not in {".git", "build", "node_modules"}]
            for name in sorted(filenames):
                if os.path.splitext(name)[1] in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}:
                    full = os.path.join(dirpath, name)
                    try:
                        with open(full, "r", encoding="utf-8", errors="replace") as fh:
                            chunks.append(fh.read(budget))
                    except OSError:
                        continue
                    budget -= len(chunks[-1])
                    if budget <= 0:
                        break
        sibling_cache[directory] = "\n".join(chunks)
        return sibling_cache[directory]

    for path in targets:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        base = os.path.basename(path)
        if base in {"CMakeLists.txt"} or path.endswith(".cmake"):
            findings.extend(_check_cmake(path, text))
        else:
            findings.extend(_check_makefile(path, text, sibling_code_for(path)))
    return findings
