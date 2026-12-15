"""qnxready - host-side QNX 8.0 port-readiness toolkit.

Commands:
  scan       scan C/C++ sources for Linux-isms and QNX 8.0 portability issues
  ifs        lint an mkifs OS image buildfile (.build)
  build      check Makefiles/CMake files for QNX build correctness
  toolchain  generate a CMake toolchain file for QNX SDP 8.0
  report     scan + build checks with a readiness score (text/JSON/CSV/SARIF/HTML)
  list-rules print the full rule catalog

Common filters: --severity, --rule, --exclude-rule, --no-suppress.
Inline suppression: a comment `qnxready: disable-line=QNX-API-002` (same line)
or `qnxready: disable-next-line=QNX-API-002`.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .buildcheck import check_build_files
from .filtering import (apply_filters, finding_key, load_baseline,
                        parse_suppressions, save_baseline, stats_by_rule,
                        to_csv, to_sarif)
from .ifs_lint import lint_buildfile
from .report import badge_svg, readiness_score, to_html, to_json
from .scanner import Finding, scan_paths
from .rules import (API_RULES, API_RULES_BY_ID, EXTRA_GLIBC_HEADERS,
                    KNOWN_QNX_SYMBOLS, LINUX_ONLY_HEADERS, Rule)
from .scaffold import (check_environment, per_file_scores, scaffold_project,
                       suggest_fixes)
from .toolchain import TARGETS, env_findings, generate_toolchain
from . import ifs_lint as _ifs_mod
from . import buildcheck as _bld_mod


def _print_findings(findings, stream=sys.stdout) -> None:
    for f in sorted(findings, key=lambda x: (x.path, x.line, x.rule.rule_id)):
        loc = f"{f.path}:{f.line}" if f.line else f.path
        print(f"[{f.rule.severity.upper():7}] {f.rule.rule_id} {loc}")
        print(f"          {f.rule.title}: {f.rule.message}")
        print(f"          -> {f.rule.suggestion}")
    if not findings:
        print("No findings.")


def _common_filter_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--severity", choices=["error", "warning", "hint"],
                   help="minimum severity to show (default: all)")
    p.add_argument("--rule", action="append",
                   help="only these rule IDs (repeatable)")
    p.add_argument("--exclude-rule", action="append",
                   help="drop these rule IDs (repeatable)")
    p.add_argument("--no-suppress", action="store_true",
                   help="ignore qnxready: disable comments")
    p.add_argument("--strict", action="store_true",
                   help="exit 1 when warnings (not just errors) are present")
    p.add_argument("--max-findings", type=int, default=None,
                   help="exit 1 when more than N findings remain")
    p.add_argument("--top-files", type=int, default=0, metavar="N",
                   help="list the N files with the most findings")


def _filtered(args, findings, honor_suppress=True):
    from .filtering import load_config
    severity = args.severity
    rules = set(args.rule) if args.rule else None
    exclude = set(args.exclude_rule) if args.exclude_rule else None
    if getattr(args, "paths", None):
        cfg = load_config(args.paths[0])
        severity = severity or cfg.get("severity")
        if rules is None and cfg.get("rules"):
            rules = set(cfg["rules"])
        if cfg.get("exclude_rules"):
            exclude = (exclude or set()) | set(cfg["exclude_rules"])
    return apply_filters(findings, severity=severity, rules=rules,
                         exclude_rules=exclude)


def _exit_code(args, findings):
    if any(f.rule.severity == "error" for f in findings):
        return 1
    if args.strict and any(f.rule.severity == "warning" for f in findings):
        return 1
    return 0


def _emit(args, findings, result=None):
    fmt = getattr(args, "format", "text")
    if fmt == "json":
        files = result.files_scanned if result else 0
        lines = result.lines_scanned if result else 0
        payload = json.loads(to_json(findings, files, lines))
        payload["per_file_scores"] = per_file_scores(findings)
        print(json.dumps(payload, indent=2))
    elif fmt == "csv":
        print(to_csv(findings), end="")
    elif fmt == "sarif":
        print(to_sarif(findings, None))
    elif fmt == "github":
        from .filtering import to_github_annotations
        print(to_github_annotations(findings), end="")
    elif fmt == "gitlab":
        from .filtering import to_gitlab_codequality
        print(to_gitlab_codequality(findings))
    elif fmt == "html":
        out = getattr(args, "out", None) or "qnxready-scan.html"
        files = result.files_scanned if result else 0
        lines = result.lines_scanned if result else 0
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(to_html(findings, files, lines))
        print(f"Wrote {out}")
    else:
        if getattr(args, "compact", False):
            for f in sorted(findings,
                            key=lambda x: (x.path, x.line,
                                           x.rule.rule_id)):
                loc = f"{f.path}:{f.line}" if f.line else f.path
                print(f"{f.rule.severity[0].upper()} {f.rule.rule_id} "
                      f"{loc} {f.rule.title}")
            if not findings:
                print("No findings.")
        else:
            _print_findings(findings)
    if getattr(args, "stats", False):
        for rule_id, n in stats_by_rule(findings):
            print(f"{rule_id:12} {n}", file=sys.stderr)


def _report_input_errors(result):
    for path, message in result.input_errors:
        print(f"error: cannot scan {path!r}: {message}", file=sys.stderr)
    return bool(result.input_errors)


def cmd_scan(args) -> int:
    paths = args.paths
    if args.files_from:
        import sys as _sys
        if args.files_from == "-":
            extra = _sys.stdin.read().split()
        else:
            try:
                with open(args.files_from, encoding="utf-8") as fh:
                    extra = fh.read().split()
            except (OSError, UnicodeError) as exc:
                print(f"error: cannot read --files-from list: {exc}", file=sys.stderr)
                return 2
        paths = list(paths) + extra
    if not paths:
        print("error: give paths, --files-from or --changed-since",
              file=sys.stderr)
        return 2
    if args.changed_since:
        import subprocess
        if args.changed_since.startswith("-"):
            print("error: --changed-since requires a Git revision", file=sys.stderr)
            return 2
        changed = []
        for top in paths:
            try:
                proc = subprocess.run(
                    ["git", "-C", top, "diff", "--name-only", "-z",
                     "--diff-filter=ACMRTUXB", args.changed_since, "--"],
                    capture_output=True)
                if proc.returncode != 0:
                    detail = proc.stderr.decode(errors="replace").strip()
                    print(f"error: git diff in {top!r} failed: {detail}", file=sys.stderr)
                    return 2
                root_proc = subprocess.run(
                    ["git", "-C", top, "rev-parse", "--show-toplevel"],
                    capture_output=True, check=True)
            except (OSError, subprocess.CalledProcessError) as exc:
                print(f"error: cannot read Git changes in {top!r}: {exc}", file=sys.stderr)
                return 2
            root = os.fsdecode(root_proc.stdout.rstrip(b"\n"))
            changed.extend(os.path.join(root, os.fsdecode(f))
                           for f in proc.stdout.split(b"\0") if f)
        paths = changed
        if not paths:
            if args.require_source:
                print("error: no matching source files scanned", file=sys.stderr)
                return 2
            print(f"No files changed since {args.changed_since}.")
            return 0
    exts = None
    if getattr(args, "ext", None):
        exts = [e if e.startswith(".") else "." + e
                for e in args.ext.split(",") if e.strip()]
    result = scan_paths(paths, honor_suppressions=not args.no_suppress,
                        target=getattr(args, "target", None),
                        extensions=exts, min_lines=args.min_lines)
    if _report_input_errors(result):
        return 2
    if not result.files_scanned and args.require_source:
        print("error: no matching source files scanned", file=sys.stderr)
        return 2
    if not result.files_scanned and args.min_lines:
        print(f"All files smaller than {args.min_lines} lines; nothing to scan.")
        return 0
    findings = _filtered(args, result.findings)
    if getattr(args, "badge", None):
        errs = sum(1 for f in findings if f.rule.severity == "error")
        warns = sum(1 for f in findings if f.rule.severity == "warning")
        hints = sum(1 for f in findings if f.rule.severity == "hint")
        with open(args.badge, "w", encoding="utf-8") as fh:
            fh.write(badge_svg(errs, warns, hints))
        print(f"Wrote badge {args.badge}")
    if getattr(args, "head", 0) and len(findings) > args.head:
        print(f"showing {args.head} of {len(findings)} findings",
              file=sys.stderr)
        findings = findings[:args.head]
    if args.fix_suggest:
        print(suggest_fixes(findings), end="")
        return _exit_code(args, findings)
    if args.rules_count:
        print(len(_rule_catalog()))
        return 0
    if args.json_compact:
        import json as _json
        print(_json.dumps({"files": result.files_scanned,
                           "findings": len(findings),
                           "errors": sum(1 for f in findings
                                         if f.rule.severity == "error")}))
        return 1 if any(f.rule.severity == "error" for f in findings) else 0
    if args.count_only:
        errs = sum(1 for f in findings if f.rule.severity == "error")
        warns = sum(1 for f in findings if f.rule.severity == "warning")
        hints = sum(1 for f in findings if f.rule.severity == "hint")
        print(f"errors={errs} warnings={warns} hints={hints}")
        return 1 if errs else 0
    if args.save_baseline:
        save_baseline(args.save_baseline, findings)
        print(f"Saved baseline ({len(findings)} keys) to {args.save_baseline}",
              file=sys.stderr)
    if args.baseline:
        known = load_baseline(args.baseline)
        findings = [f for f in findings if finding_key(f) not in known]
    print(f"Scanned {result.files_scanned} files ({result.lines_scanned} lines).",
          file=sys.stderr if args.format != "text" else sys.stdout)
    _emit(args, findings, result)
    if args.top_files:
        for path, n in _top_files(findings, args.top_files):
            print(f"  {n:4d}  {path}")
    if _budget_exceeded(args, findings):
        return 1
    return _exit_code(args, findings)


def cmd_ifs(args) -> int:
    findings = []
    for path in args.files:
        findings.extend(lint_buildfile(path))
    findings = _filtered(args, findings)
    if args.count_only:
        errs = sum(1 for f in findings if f.rule.severity == "error")
        warns = sum(1 for f in findings if f.rule.severity == "warning")
        print(f"errors={errs} warnings={warns}")
        return 1 if errs else 0
    _emit(args, findings)
    return _exit_code(args, findings)


def cmd_build(args) -> int:
    findings = _filtered(args, check_build_files(args.paths))
    if args.count_only:
        errs = sum(1 for f in findings if f.rule.severity == "error")
        warns = sum(1 for f in findings if f.rule.severity == "warning")
        print(f"errors={errs} warnings={warns}")
        return 1 if errs else 0
    _emit(args, findings)
    return _exit_code(args, findings)


def cmd_toolchain(args) -> int:
    try:
        content = generate_toolchain(args.target)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(content)
        print(f"Wrote {args.out} (target {args.target}).")
    else:
        print(content)
    for f in env_findings():
        print(f"[note] {f.rule.rule_id}: {f.rule.message}", file=sys.stderr)
    return 0


def cmd_report(args) -> int:
    result = scan_paths(args.paths, honor_suppressions=not args.no_suppress)
    if _report_input_errors(result):
        return 2
    findings = list(result.findings)
    findings.extend(check_build_files(args.paths))
    findings = _filtered(args, findings)

    if args.save_baseline:
        save_baseline(args.save_baseline, findings)
        print(f"Saved baseline ({len(findings)} keys) to {args.save_baseline}",
              file=sys.stderr)
    if args.baseline:
        known = load_baseline(args.baseline)
        findings = [f for f in findings if finding_key(f) not in known]

    score = readiness_score(findings)
    below_gate = args.min_score is not None and score < args.min_score
    if below_gate:
        print(f"error: readiness score {score}/100 below --min-score "
              f"{args.min_score}", file=sys.stderr)
    if args.format == "html":
        out = args.out or "qnxready-report.html"
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(to_html(findings, result.files_scanned, result.lines_scanned))
        print(f"Wrote {out} (score {score}/100).")
    else:
        if args.format == "text":
            print(f"QNX 8.0 readiness score: {score}/100 "
                  f"({result.files_scanned} files, {result.lines_scanned} lines)")
        _emit(args, findings, result)
    if args.top_files:
        for path, n in _top_files(findings, args.top_files):
            print(f"  {n:4d}  {path}")
    if _budget_exceeded(args, findings):
        return 1
    return 1 if below_gate else 0



def _top_files(findings, n):
    from collections import Counter
    counts = Counter(f.path for f in findings)
    return counts.most_common(n)


def _budget_exceeded(args, findings) -> bool:
    if getattr(args, "max_findings", None) is not None and \
            len(findings) > args.max_findings:
        print(f"finding budget exceeded: {len(findings)} findings > "
              f"--max-findings {args.max_findings}", file=sys.stderr)
        return True
    return False


def _rule_catalog():
    catalog = []
    for r in API_RULES:
        catalog.append((r.rule_id, r.severity, r.title))
    for r in list(LINUX_ONLY_HEADERS.values()) + list(EXTRA_GLIBC_HEADERS.values()):
        catalog.append((r.rule_id, r.severity, r.title))
    from .rules import BITNESS_ASM_RULE, BITNESS_RULE, PLATFORM_GUARD_RULE
    for r in (BITNESS_RULE, BITNESS_ASM_RULE, PLATFORM_GUARD_RULE):
        catalog.append((r.rule_id, r.severity, r.title))
    for mod in (_ifs_mod, _bld_mod):
        for name in dir(mod):
            obj = getattr(mod, name)
            if isinstance(obj, Rule):
                catalog.append((obj.rule_id, obj.severity, obj.title))
    seen, unique = set(), []
    for rule_id, sev, title in sorted(set(catalog)):
        if rule_id in seen:
            continue
        seen.add(rule_id)
        unique.append((rule_id, sev, title))
    return unique


def _all_rule_objects():
    seen = {}
    for r in API_RULES:
        seen[r.rule_id] = r
    for r in list(LINUX_ONLY_HEADERS.values()) + \
            list(EXTRA_GLIBC_HEADERS.values()):
        seen[r.rule_id] = r
    from .rules import BITNESS_ASM_RULE, BITNESS_RULE, PLATFORM_GUARD_RULE
    for r in (BITNESS_RULE, BITNESS_ASM_RULE, PLATFORM_GUARD_RULE):
        seen[r.rule_id] = r
    for mod in (_ifs_mod, _bld_mod):
        for name in dir(mod):
            obj = getattr(mod, name)
            if isinstance(obj, Rule):
                seen[obj.rule_id] = obj
    return [seen[k] for k in sorted(seen)]


def _rule_full(rule_id):
    for r in API_RULES:
        if r.rule_id == rule_id:
            return r
    for r in list(LINUX_ONLY_HEADERS.values()) + list(EXTRA_GLIBC_HEADERS.values()):
        if r.rule_id == rule_id:
            return r
    from .rules import BITNESS_ASM_RULE, BITNESS_RULE, PLATFORM_GUARD_RULE
    for r in (BITNESS_RULE, BITNESS_ASM_RULE, PLATFORM_GUARD_RULE):
        if r.rule_id == rule_id:
            return r
    for mod in (_ifs_mod, _bld_mod):
        for name in dir(mod):
            obj = getattr(mod, name)
            if isinstance(obj, Rule) and obj.rule_id == rule_id:
                return obj
    return None


def cmd_explain(args) -> int:
    import json
    if args.all:
        rows = [{"rule_id": r.rule_id, "severity": r.severity,
                 "title": r.title, "message": r.message,
                 "suggestion": r.suggestion, "source": r.source}
                for r in _all_rule_objects()]
        print(json.dumps(rows, indent=2))
        return 0
    if not args.rule_id:
        print("error: give a rule ID or --all", file=sys.stderr)
        return 2
    r = _rule_full(args.rule_id)
    if r is None:
        print(f"error: no rule {args.rule_id!r}; try list-rules", file=sys.stderr)
        return 2
    if getattr(args, "format", "text") == "json":
        print(json.dumps({"rule_id": r.rule_id, "severity": r.severity,
                          "title": r.title, "message": r.message,
                          "suggestion": r.suggestion, "source": r.source},
                         indent=2))
        return 0
    print(f"{r.rule_id} ({r.severity}) {r.title}")
    print(f"\n{r.message}\n")
    print(f"Fix: {r.suggestion}")
    print(f"Source: {r.source}")
    return 0


def cmd_list_rules(args) -> int:
    catalog = []
    if getattr(args, "format", "text") == "json":
        pass  # handled below after catalog is built
    for r in API_RULES:
        catalog.append((r.rule_id, r.severity, r.title))
    for r in list(LINUX_ONLY_HEADERS.values()) + list(EXTRA_GLIBC_HEADERS.values()):
        catalog.append((r.rule_id, r.severity, r.title))
    from .rules import BITNESS_RULE, PLATFORM_GUARD_RULE
    catalog.append((BITNESS_RULE.rule_id, BITNESS_RULE.severity, BITNESS_RULE.title))
    catalog.append((PLATFORM_GUARD_RULE.rule_id, PLATFORM_GUARD_RULE.severity,
                    PLATFORM_GUARD_RULE.title))
    for mod in (_ifs_mod, _bld_mod):
        for name in dir(mod):
            obj = getattr(mod, name)
            if isinstance(obj, Rule):
                catalog.append((obj.rule_id, obj.severity, obj.title))
    unique = [{"rule_id": r, "severity": sev, "title": t}
              for r, sev, t in _rule_catalog()]
    if getattr(args, "severity", None):
        unique = [r for r in unique if r["severity"] == args.severity]
    if getattr(args, "search", None):
        term = args.search.lower()
        unique = [r for r in unique
                  if term in r["rule_id"].lower()
                  or term in r["title"].lower()]
    if getattr(args, "format", "text") == "md":
        print("| Rule | Severity | Finding |")
        print("|---|---|---|")
        for r in unique:
            print(f"| {r['rule_id']} | {r['severity']} | {r['title']} |")
    elif getattr(args, "format", "text") == "json":
        print(json.dumps({"tool": "qnxready", "count": len(unique),
                          "rules": unique}, indent=2))
    else:
        for r in unique:
            print(f"{r['rule_id']:12} {r['severity']:8} {r['title']}")
    print(f"{len(unique)} rules", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qnxready",
        description="Host-side QNX 8.0 port-readiness scanner, buildfile linter "
                    "and toolchain generator. Runs on Linux, macOS or Windows "
                    "without the QNX SDP installed.")
    parser.add_argument("--version", action="version", version=f"qnxready {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scan", help="scan C/C++ sources")
    p.add_argument("paths", nargs="*", help="files or directories")
    p.add_argument("--require-source", action="store_true",
                   help="exit 2 if there are no matching source files to scan")
    p.add_argument("--min-lines", type=int, default=0, metavar="N",
                   help="skip directly-named files smaller than N lines")
    p.add_argument("--ext", metavar="LIST",
                   help="comma-separated extensions for directory walks, "
                   "e.g. --ext .c,.h (directly-named files are always "
                   "scanned)")
    p.add_argument("--badge", metavar="FILE",
                   help="write a shields-style SVG badge with the "
                   "finding counts")
    p.add_argument("--head", type=int, default=0, metavar="N",
                   help="print at most N findings (exit code is still "
                   "based on the full set)")
    p.add_argument("--format", choices=["text", "json", "csv", "sarif", "github", "gitlab", "html"],
                   default="text")
    p.add_argument("-o", "--out", help="output file for --format html")
    p.add_argument("--stats", action="store_true",
                   help="print per-rule counts to stderr")
    p.add_argument("--target", choices=["aarch64le", "x86_64"], default=None,
                   help="make asm findings target-aware")
    p.add_argument("--fix-suggest", action="store_true",
                   help="print a patch-style preview of the mechanically safe "
                   "fixes (header guards) without changing any file")
    p.add_argument("--baseline", help="suppress findings in this baseline JSON")
    p.add_argument("--save-baseline", help="save current findings as a "
                   "baseline JSON")
    p.add_argument("--compact", action="store_true",
                   help="one line per finding: severity rule path:line "
                   "title")
    p.add_argument("--files-from", metavar="FILE",
                   help="read the list of files to scan from this file "
                   "(''-' for stdin)")
    p.add_argument("--rules-count", action="store_true",
                   help="print the number of rules and exit")
    p.add_argument("--json-compact", action="store_true",
                   help="one-line JSON summary for CI logs")
    p.add_argument("--count-only", action="store_true",
                   help="print just the finding counts by severity")
    p.add_argument("--changed-since", metavar="REF",
                   help="scan only files changed since this git ref")
    _common_filter_args(p)
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("ifs", help="lint mkifs buildfiles")
    p.add_argument("files", nargs="+", help=".build files")
    p.add_argument("--count-only", action="store_true",
                   help="print just the finding counts by severity")
    p.add_argument("--format", choices=["text", "json", "csv"], default="text")
    _common_filter_args(p)
    p.set_defaults(func=cmd_ifs)

    p = sub.add_parser("build", help="check Makefiles/CMake files")
    p.add_argument("paths", nargs="+", help="files or directories")
    p.add_argument("--count-only", action="store_true",
                   help="print just the finding counts by severity")
    p.add_argument("--format", choices=["text", "json", "csv"], default="text")
    _common_filter_args(p)
    p.set_defaults(func=cmd_build)

    p = sub.add_parser("toolchain", help="generate a QNX 8.0 CMake toolchain file")
    p.add_argument("--target", required=True, choices=sorted(TARGETS))
    p.add_argument("-o", "--out", help="output file (default: stdout)")
    p.set_defaults(func=cmd_toolchain)

    p = sub.add_parser("report", help="full readiness report")
    p.add_argument("paths", nargs="+", help="files or directories")
    p.add_argument("--format", choices=["text", "json", "csv", "sarif", "github", "gitlab", "html"],
                   default="text")
    p.add_argument("-o", "--out", help="output file for --format html")
    p.add_argument("--stats", action="store_true")
    p.add_argument("--min-score", type=int, default=None,
                   help="exit 1 when the readiness score is below this")
    p.add_argument("--baseline", help="only show findings not in this baseline JSON")
    p.add_argument("--save-baseline", help="save current findings as a baseline JSON")
    _common_filter_args(p)
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("list-rules", help="print the rule catalog")
    p.add_argument("--format", choices=["text", "json", "md"], default="text")
    p.add_argument("--search", metavar="TERM",
                   help="only rules whose id or title mentions TERM "
                   "(case-insensitive)")
    p.add_argument("--severity", choices=["error", "warning", "hint"],
                   help="only rules at this severity")
    p.set_defaults(func=cmd_list_rules)

    p = sub.add_parser("init", help="scaffold a QNX-ready CMake project")
    p.add_argument("name", help="project name")
    p.add_argument("--dir", default=".", help="where to create it")
    p.add_argument("--with-ci", action="store_true",
                   help="also write a GitHub Actions workflow that runs "
                   "qnxready scan")
    p.add_argument("--target", required=True, choices=sorted(TARGETS))
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("check-env",
                       help="verify QNX SDP environment variables and qcc")
    p.set_defaults(func=cmd_check_env)

    p = sub.add_parser("explain", help="explain one rule in full")
    p.add_argument("rule_id", nargs="?", default=None,
                   help="rule ID, or omit with --all for everything")
    p.add_argument("--all", action="store_true",
                   help="dump every rule (JSON)")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_explain)

    p = sub.add_parser("compat", help="check one symbol against QNX 8.0")
    p.add_argument("symbols", nargs="*", help="function names to check")
    p.add_argument("--file", help="read one symbol per line from this file")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_compat)
    return parser


def cmd_compat(args) -> int:
    import json
    from .rules import API_NEEDLES
    bad_needles = {n.rstrip("("): rid for n, rid in API_NEEDLES}
    symbols = list(args.symbols)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            symbols.extend(l.strip() for l in fh if l.strip())
    if not symbols:
        print("error: give symbols or --file", file=sys.stderr)
        return 2
    rows = []
    rc = 0
    for sym in symbols:
        if sym in KNOWN_QNX_SYMBOLS:
            rows.append({"symbol": sym, "status": "documented"})
        elif sym in bad_needles:
            r = API_RULES_BY_ID[bad_needles[sym]]
            rows.append({"symbol": sym, "status": "not-on-qnx",
                         "rule": bad_needles[sym], "suggestion": r.suggestion})
            rc = 1
        else:
            rows.append({"symbol": sym, "status": "unknown"})
    if args.format == "json":
        print(json.dumps({"compat": rows}, indent=2))
    else:
        for row in rows:
            if row["status"] == "documented":
                print(f"{row['symbol']}: documented on QNX 8.0")
            elif row["status"] == "not-on-qnx":
                print(f"{row['symbol']}: NOT on QNX 8.0 - {row['suggestion']}")
            else:
                print(f"{row['symbol']}: unknown to qnxready - check the QNX "
                      f"OS C Library Reference before relying on it")
    return rc


CI_WORKFLOW = """name: qnxready
on: [push, pull_request]
jobs:
  port-readiness:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
      - run: pip install qnxready
      - run: qnxready scan src --max-findings 0
"""


def cmd_init(args) -> int:
    written = scaffold_project(args.dir, args.name, args.target)
    if args.with_ci:
        import os
        ci_dir = os.path.join(args.dir, args.name, ".github", "workflows")
        os.makedirs(ci_dir, exist_ok=True)
        ci_path = os.path.join(ci_dir, "qnxready.yml")
        with open(ci_path, "w", encoding="utf-8") as fh:
            fh.write(CI_WORKFLOW)
        written.append(".github/workflows/qnxready.yml")
    for rel in written:
        print(f"wrote {rel}")
    print(f"Next: source qnxsdp-env.sh, then "
          f"cmake -B build -DCMAKE_TOOLCHAIN_FILE=qnx8-{args.target}.cmake")
    return 0


def cmd_check_env(args) -> int:
    checks = check_environment()
    ok = True
    for c in checks:
        mark = "ok " if c["ok"] else "NO "
        print(f"[{mark}] {c['name']}" + ("" if c["ok"] else f" -> {c['fix']}"))
        ok = ok and c["ok"]
    return 0 if ok else 1


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
