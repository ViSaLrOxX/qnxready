"""Static scanner for C/C++ sources targeting QNX 8.0.

Triage scanner: line-oriented pattern matching, not a compiler front end.
Findings carry a rule id, severity, location and a QNX-documented suggestion.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Tuple

from .rules import (
    API_NEEDLES,
    API_RULES_BY_ID,
    BITNESS_ASM_RULE,
    BITNESS_RULE,
    EXTRA_GLIBC_HEADERS,
    LINUX_KERNEL_HEADER_PREFIXES,
    LINUX_ONLY_HEADERS,
    PLATFORM_GUARD_RULE,
    Rule,
    UNSUPPORTED_SYS_HEADERS,
)

ALL_HEADERS = dict(LINUX_ONLY_HEADERS)
ALL_HEADERS.update(EXTRA_GLIBC_HEADERS)


_MACOS_SETNAME_RE = re.compile(r"pthread_setname_np\(\s*[^,()]+\)")

C_EXTENSIONS = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".s", ".S"}

INCLUDE_RE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]')
PLATFORM_CHAIN_START_RE = re.compile(
    r"^\s*#\s*if\s+(?:defined\s*\()?\s*(__linux__|_WIN32|__APPLE__|__FreeBSD__|__OpenBSD__|__NetBSD__)")
PLATFORM_ELIF_RE = re.compile(r"^\s*#\s*elif\b")
PLATFORM_ENDIF_RE = re.compile(r"^\s*#\s*endif\b")
ERROR_DIRECTIVE_RE = re.compile(r'^\s*#\s*error\b.*(unsupported|not supported|unknown platform|no platform)', re.I)
BITNESS_RE = re.compile(
    r"\(\s*(?:unsigned\s+)?(?:int|long)\s*\)\s*\(?\s*[A-Za-z_][A-Za-z0-9_]*\s*\)?\s*;"
)
POINTER_DECL_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)")


@dataclass
class Finding:
    rule: Rule
    path: str
    line: int
    excerpt: str

    def as_dict(self) -> dict:
        return {
            "rule_id": self.rule.rule_id,
            "severity": self.rule.severity,
            "title": self.rule.title,
            "path": self.path,
            "line": self.line,
            "excerpt": self.excerpt.strip(),
            "message": self.rule.message,
            "suggestion": self.rule.suggestion,
            "source": self.rule.source,
        }


@dataclass
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    lines_scanned: int = 0
    input_errors: List[Tuple[str, str]] = field(default_factory=list)

    def by_severity(self, severity: str) -> List[Finding]:
        return [f for f in self.findings if f.rule.severity == severity]


def _iter_source_files(paths: Iterable[str], input_errors: List[Tuple[str, str]],
                       extensions: Iterable[str] = None) -> Iterable[Tuple[str, bool]]:
    exts = set(extensions) if extensions else C_EXTENSIONS

    def walked_error(exc):
        input_errors.append((str(exc.filename or "directory"), exc.strerror or str(exc)))

    for root in paths:
        try:
            mode = os.stat(root).st_mode
        except (OSError, ValueError) as exc:
            input_errors.append((str(root), getattr(exc, "strerror", None) or str(exc)))
            continue
        if stat.S_ISREG(mode):
            yield root, True
            continue
        if not stat.S_ISDIR(mode):
            input_errors.append((str(root), "not a regular file or directory"))
            continue
        for dirpath, dirnames, filenames in os.walk(root, onerror=walked_error):
            dirnames[:] = sorted(d for d in dirnames if d not in {".git", "node_modules", "build", ".cache"})
            for name in sorted(filenames):
                if os.path.splitext(name)[1] not in exts:
                    continue
                path = os.path.join(dirpath, name)
                try:
                    source_mode = os.stat(path).st_mode
                except OSError as exc:
                    input_errors.append((path, exc.strerror or str(exc)))
                    continue
                if stat.S_ISREG(source_mode):
                    yield path, False
                else:
                    input_errors.append((path, "not a regular source file"))


def _check_include(header: str, path: str, lineno: int, line: str) -> Optional[Finding]:
    if header in ALL_HEADERS:
        return Finding(ALL_HEADERS[header], path, lineno, line)
    if any(header.startswith(p) for p in LINUX_KERNEL_HEADER_PREFIXES):
        rule = Rule(
            "QNX-HDR-020", "error", f"Linux kernel header <{header}>",
            "Linux kernel headers do not exist in the QNX SDP; QNX drivers are "
            "user-space resource managers built with the QNX Driver Development Kit.",
            "Remove the kernel header and redesign around a QNX resource manager "
            "(resmgr_*(), <sys/resmgr.h>, <sys/dispatch.h>).",
            "QNX Driver Development Kit documentation",
        )
        return Finding(rule, path, lineno, line)
    if header in UNSUPPORTED_SYS_HEADERS:
        posix = UNSUPPORTED_SYS_HEADERS[header]
        rule = Rule(
            "QNX-HDR-021", "warning", f"header alias <{header}> not shipped by QNX 8.0",
            f"QNX 8.0 does not ship <{header}>; the POSIX header is {posix.split(';')[0]}.",
            f"Include {posix} instead.",
            "QNX SDP 8.0 target headers",
        )
        return Finding(rule, path, lineno, line)
    return None


def _scan_platform_chain(lines: List[str], path: str) -> List[Finding]:
    """Detect #if __linux__ / __APPLE__ / __FreeBSD__ ... #else #error chains
    that leave QNX with no branch."""
    findings: List[Finding] = []
    depth = 0
    chain_start = -1
    chain_has_qnx = False
    chain_is_platform = False
    for i, line in enumerate(lines, start=1):
        m = PLATFORM_CHAIN_START_RE.match(line)
        if m and depth == 0:
            chain_start = i
            chain_is_platform = True
            chain_has_qnx = "__QNX__" in line or "__QNXNTO__" in line
            depth = 1
            continue
        if depth == 0:
            if re.match(r"^\s*#\s*if", line):
                depth = 1
            continue

        if re.match(r"^\s*#\s*if", line) and not m:
            depth += 1
            continue
        if PLATFORM_ENDIF_RE.match(line):
            depth -= 1
            if depth == 0:
                chain_start = -1
                chain_is_platform = False
            continue
        if depth == 1 and chain_is_platform:
            if "__QNX__" in line or "__QNXNTO__" in line:
                chain_has_qnx = True
            if ERROR_DIRECTIVE_RE.match(line) and not chain_has_qnx and chain_start > 0:
                findings.append(Finding(PLATFORM_GUARD_RULE, path, i, line))
    return findings


def _check_bitness(line: str, path: str, lineno: int) -> Optional[Finding]:

    m = BITNESS_RE.search(line)
    if not m:
        return None
    return Finding(BITNESS_RULE, path, lineno, line)


def scan_paths(paths: Iterable[str], honor_suppressions: bool = True,
               target: str = None,
               extensions: Iterable[str] = None, min_lines: int = 0) -> ScanResult:
    result = ScanResult()
    for path, direct in _iter_source_files(paths, result.input_errors, extensions):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
        except OSError as exc:
            result.input_errors.append((str(path), exc.strerror or str(exc)))
            continue
        if direct and min_lines > 0 and len(lines) < min_lines:
            continue
        result.files_scanned += 1
        result.lines_scanned += len(lines)
        suppressed = set()
        if honor_suppressions:
            from .filtering import parse_suppressions
            suppressed = parse_suppressions(lines)
        for lineno, line in enumerate(lines, start=1):
            if lineno in suppressed:
                continue
            inc = INCLUDE_RE.match(line)
            if inc:
                finding = _check_include(inc.group(1), path, lineno, line)
                if finding:
                    result.findings.append(finding)
            for needle, rule_id in API_NEEDLES:
                if needle in line:
                    result.findings.append(
                        Finding(API_RULES_BY_ID[rule_id], path, lineno, line))
                    break  # one API finding per line keeps triage readable
            bit = _check_bitness(line, path, lineno)
            if bit:
                result.findings.append(bit)
            if "pthread_setname_np(" in line and "pthread_set_name_np" not in line:
                if _MACOS_SETNAME_RE.search(line):
                    result.findings.append(Finding(
                        API_RULES_BY_ID["QNX-API-021"], path, lineno, line))
            if re.search(r"\b(__asm__|asm\s+volatile|__asm\s+volatile)\b", line):
                from .rules import Rule as _R
                rule = BITNESS_ASM_RULE
                if target:
                    other = "x86" if target == "aarch64le" else "aarch64"
                    rule = _R(BITNESS_ASM_RULE.rule_id, BITNESS_ASM_RULE.severity,
                              f"inline assembly vs target {target}",
                              f"Building for {target}: {other} asm cannot build "
                              f"for it.",
                              BITNESS_ASM_RULE.suggestion, BITNESS_ASM_RULE.source)
                result.findings.append(Finding(rule, path, lineno, line))
        result.findings.extend(_scan_platform_chain(lines, path))
    result.findings.sort(key=lambda f: (f.path, f.line))
    return result
