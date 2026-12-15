"""Linter for QNX OS image buildfiles (mkifs .build files).

Grounded in "Building Embedded Systems: OS Image Buildfiles / Buildfile syntax"
(QNX SDP 8.0 documentation).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List

from .rules import Rule
from .scanner import Finding



KNOWN_BOOLEAN_ATTRS = {
    "script", "compress", "keeplinked", "optional", "raw", "big_pages",
    "autolink", "installheader", "ksh", "page_align", "spare",
}
KNOWN_VALUE_ATTRS = {
    "virtual", "physical", "uid", "gid", "perms", "dperms", "mount", "type",
    "image", "linker", "module", "search", "prefix", "code", "data",
    "keepoffs", "filter", "cd", "chain", "boot", "cpu", "psm", "startup",
}

R_SPLIT_ATTRS = Rule(
    "QNX-IFS-001", "error", "separate attribute brackets on one line",
    "Buildfile attributes must be combined inside a single pair of square "
    "brackets: [uid=0 gid=0 perms=0666], not [uid=0] [gid=0] [perms=0666].",
    "Merge the attribute groups into one bracket.",
    "Building Embedded Systems: Buildfile syntax",
)
R_BRACE_SAME_LINE = Rule(
    "QNX-IFS-002", "error", "inline file content on a brace line",
    "The contents of an inline file can't be on the same line as an opening "
    "or closing brace.",
    "Move the content to its own line between the braces.",
    "Building Embedded Systems: Buildfile syntax (inline files)",
)
R_UNBALANCED = Rule(
    "QNX-IFS-003", "error", "unbalanced braces in inline file",
    "An inline file's braces do not balance; mkifs will reject the buildfile.",
    "Close the inline file with } on its own line; escape literal braces as \\{ \\}.",
    "Building Embedded Systems: Buildfile syntax (inline files)",
)
R_COMMENT_SPACE = Rule(
    "QNX-IFS-004", "warning", "no space before # comment",
    "In a buildfile, make sure there is a space between a buildfile command "
    "and the # that starts a comment; otherwise the comment text may be parsed "
    "as part of the command.",
    "Add a space before the #.",
    "Building Embedded Systems: Buildfile syntax (notes)",
)
R_UNKNOWN_ATTR = Rule(
    "QNX-IFS-005", "hint", "unrecognized buildfile attribute",
    "Attribute not in mkifs' documented attribute set; check for typos.",
    "Verify the attribute name against the mkifs documentation.",
    "mkifs (Utilities Reference)",
)
R_QUOTED_NAME = Rule(
    "QNX-IFS-006", "warning", "filename with special characters is unquoted",
    "Filenames that use special (non-alphanumeric) characters must be enclosed "
    "in double quotation marks.",
    "Quote the filename, e.g. \"my file.txt\".",
    "Building Embedded Systems: Buildfile syntax (inline files)",
)

R_DUP_ATTR = Rule(
    "QNX-IFS-007", "error", "duplicate attribute in one bracket",
    "The same attribute appears twice in a single bracket group; mkifs will "
    "apply only one of them.",
    "Remove the duplicate.",
    "mkifs (Utilities Reference)",
)
R_PERMS_OCTAL = Rule(
    "QNX-IFS-008", "warning", "perms value does not look octal",
    "perms/dperms values are octal; writing 755 without the leading zero is "
    "a common slip.",
    "Write the mode with a leading zero, e.g. perms=0755.",
    "mkifs (Utilities Reference)",
)

R_MISSING_HOST = Rule(
    "QNX-IFS-012", "error", "buildfile source file not found on host",
    "A file line points at a host path that does not exist; mkifs will "
    "fail at image build time.",
    "Fix the path or add the file.",
    "QNX Building Embedded Systems (buildfile syntax)",
)

R_SCRIPT_SHEBANG = Rule(
    "QNX-IFS-011", "warning", "[+script] inline file has no #! interpreter",
    "A [+script] inline file without a #! line will not run under the "
    "image's script handling.",
    "Start the inline file with #!/proc/boot/sh (or the intended "
    "interpreter).",
    "QNX Building Embedded Systems (buildfile scripts)",
)

R_DUP_TARGET = Rule(
    "QNX-IFS-010", "warning", "same target path defined twice",
    "Two buildfile entries write to the same target path; the later one "
    "wins silently in the image.",
    "Rename one target or remove the duplicate entry.",
    "QNX Building Embedded Systems (buildfile syntax)",
)

R_NO_PROCNTOP = Rule(
    "QNX-IFS-009", "hint", "startup line without a procnto line",
    "A .boot inline file normally pairs a startup-* module with a procnto* "
    "line; a startup without procnto will not boot.",
    "Add the matching procnto line (e.g. procnto-smp-instr).",
    "Building Embedded Systems: bootstrap files",
)

_ATTR_LINE_RE = re.compile(r"^(\[[^\]]*\](?:\s*\[[^\]]*\])+)")
_ATTR_TOKEN_RE = re.compile(r"\[([^\]]*)\]")


def _parse_attrs(text: str) -> List[str]:
    """Return attribute tokens from a bracket group like
    'virtual=aarch64le,elf +compress'."""
    attrs = []
    for token in text.split():
        token = token.strip()
        if not token:
            continue
        name = token.lstrip("+-").split("=", 1)[0]
        attrs.append(name)
    return attrs


def lint_buildfile(path: str) -> List[Finding]:
    findings: List[Finding] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()

    depth = 0
    inline_open_line = 0
    for lineno, raw in enumerate(lines, start=1):
        line = raw.rstrip("\n")
        stripped = line.strip()


        if depth == 0 and re.search(r"\S#", stripped):
            findings.append(Finding(R_COMMENT_SPACE, path, lineno, line))

        if depth == 0 and stripped and not stripped.startswith("#"):

            if _ATTR_LINE_RE.match(stripped):
                findings.append(Finding(R_SPLIT_ATTRS, path, lineno, line))
            else:
                first = _ATTR_TOKEN_RE.match(stripped)
                if first:
                    names = _parse_attrs(first.group(1))
                    for name in names:
                        if name not in KNOWN_BOOLEAN_ATTRS and name not in KNOWN_VALUE_ATTRS:
                            findings.append(Finding(R_UNKNOWN_ATTR, path, lineno, line))
                            break
                    if len(names) != len(set(names)):
                        findings.append(Finding(R_DUP_ATTR, path, lineno, line))
                    for token in first.group(1).split():
                        if token.startswith(("perms=", "dperms=")):
                            val = token.split("=", 1)[1]
                            if re.fullmatch(r"[0-7]{3}", val):
                                findings.append(Finding(R_PERMS_OCTAL, path, lineno, line))

                rest = stripped[first.end():].strip() if first else stripped
                if "=" in rest:
                    left = rest.split("=", 1)[0].strip()
                    if left and not left.startswith('"') and re.search(r"\s", left):
                        findings.append(Finding(R_QUOTED_NAME, path, lineno, line))

        opens = line.count("{")
        closes = line.count("}")
        if opens and depth == 0:
            after = line.split("{", 1)[1].strip()
            if after and after != "}":
                findings.append(Finding(R_BRACE_SAME_LINE, path, lineno, line))
            inline_open_line = lineno
        if closes and depth > 0 and (line.split("}", 1)[0].strip() or line.split("}", 1)[1].strip()):
            findings.append(Finding(R_BRACE_SAME_LINE, path, lineno, line))
        depth += opens - closes
        if depth == 0 and opens:
            inline_open_line = 0

    if depth != 0:
        findings.append(Finding(R_UNBALANCED, path, inline_open_line or len(lines),
                                f"buildfile ends with brace depth {depth}"))

    in_script = False
    script_open_line = 0
    script_first = ""
    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not in_script and stripped.startswith("[+script]") and \
                stripped.endswith("{"):
            in_script = True
            script_open_line = lineno
            script_first = ""
            continue
        if in_script:
            if stripped.startswith("}"):
                if script_first and not script_first.startswith("#!"):
                    findings.append(Finding(
                        R_SCRIPT_SHEBANG, path, script_open_line,
                        lines[script_open_line - 1].rstrip()))
                in_script = False
            elif not script_first and stripped:
                script_first = stripped


    import os
    base = os.path.dirname(os.path.abspath(path))
    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or "{" in stripped:
            continue
        if "=" in stripped:
            target, _, source = stripped.partition("=")
            target = target.strip()
            source = source.strip().strip('"')
            if target.startswith("/") and source and \
                    not source.startswith("/") and \
                    not os.path.exists(os.path.join(base, source)):
                findings.append(Finding(
                    R_MISSING_HOST, path, lineno,
                    f"{source} not found next to the buildfile"))


    targets = {}
    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or "{" in stripped:
            continue
        if "=" in stripped:
            target = stripped.split("=", 1)[0].strip().strip('"')
            if target.startswith("/"):
                if target in targets:
                    findings.append(Finding(
                        R_DUP_TARGET, path, lineno,
                        f"{target} (first defined line "
                        f"{targets[target]})"))
                else:
                    targets[target] = lineno
    whole = "\n".join(lines)
    if "startup-" in whole and "procnto" not in whole:
        findings.append(Finding(R_NO_PROCNTOP, path, 1, "startup-* present, procnto absent"))
    return findings
