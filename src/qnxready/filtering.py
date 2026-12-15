"""Finding filtering: severity/rule filters, inline suppressions, baselines."""

from __future__ import annotations

import json
import re
from typing import List, Optional, Set

from .scanner import Finding

SUPPRESS_RE = re.compile(r"qnxready:\s*disable-(line|next-line)\s*=\s*([A-Z0-9-]+)")


def load_config(start_dir: str) -> dict:
    """Optional .qnxready.json: {\"severity\": ..., \"exclude_rules\": [...],
    \"rules\": [...]}. Found in the scanned directory or its parents."""
    import os
    current = os.path.abspath(start_dir)
    for _ in range(10):
        cand = os.path.join(current, ".qnxready.json")
        if os.path.isfile(cand):
            with open(cand, encoding="utf-8") as fh:
                return json.load(fh)
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return {}


def parse_suppressions(lines: List[str]) -> Set[int]:
    """1-based line numbers suppressed by qnxready disable comments.
    `disable-line` applies to its own line, `disable-next-line` to the next."""
    out: Set[int] = set()
    for i, line in enumerate(lines, start=1):
        m = SUPPRESS_RE.search(line)
        if m:
            out.add(i if m.group(1) == "line" else i + 1)
    return out


def apply_filters(findings: List[Finding],
                  severity: Optional[str] = None,
                  rules: Optional[Set[str]] = None,
                  exclude_rules: Optional[Set[str]] = None) -> List[Finding]:
    order = {"error": 0, "warning": 1, "hint": 2}
    out = []
    for f in findings:
        if severity and order[f.rule.severity] > order[severity]:
            continue
        if rules and f.rule.rule_id not in rules:
            continue
        if exclude_rules and f.rule.rule_id in exclude_rules:
            continue
        out.append(f)
    return out


def finding_key(f: Finding) -> str:
    return f"{f.rule.rule_id}|{f.path}|{f.line}"


def load_baseline(path: str) -> Set[str]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return set(data.get("keys", []))


def save_baseline(path: str, findings: List[Finding]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"format": "qnxready-baseline-v1",
                   "keys": sorted(finding_key(f) for f in findings)}, fh, indent=1)


def stats_by_rule(findings: List[Finding]) -> List[tuple]:
    counts = {}
    for f in findings:
        counts[f.rule.rule_id] = counts.get(f.rule.rule_id, 0) + 1
    return sorted(counts.items(), key=lambda kv: -kv[1])


def to_csv(findings: List[Finding]) -> str:
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["rule_id", "severity", "path", "line", "title", "suggestion"])
    for f in sorted(findings, key=lambda x: (x.path, x.line)):
        w.writerow([f.rule.rule_id, f.rule.severity, f.path, f.line,
                    f.rule.title, f.rule.suggestion])
    return buf.getvalue()


def to_github_annotations(findings: List[Finding]) -> str:
    """GitHub Actions workflow annotations."""
    out = []
    for f in sorted(findings, key=lambda x: (x.path, x.line)):
        level = "error" if f.rule.severity == "error" else \
            ("warning" if f.rule.severity == "warning" else "notice")
        msg = f"{f.rule.rule_id} {f.rule.title}: {f.rule.suggestion}".replace("\n", " ")
        out.append(f"::{level} file={f.path},line={max(f.line, 1)},"
                   f"title={f.rule.rule_id}::{msg}")
    return "\n".join(out) + ("\n" if out else "")


def to_gitlab_codequality(findings: List[Finding]) -> str:
    """GitLab Code Quality report format."""
    import hashlib
    sev_map = {"error": "blocker", "warning": "major", "hint": "info"}
    items = []
    for f in findings:
        items.append({
            "type": "issue",
            "check_name": f"{f.rule.rule_id}: {f.rule.title}",
            "description": f"{f.rule.message} Suggestion: {f.rule.suggestion}",
            "categories": ["Bug Risk"],
            "severity": sev_map[f.rule.severity],
            "fingerprint": hashlib.md5(
                f"{f.rule.rule_id}{f.path}{f.line}".encode()).hexdigest(),
            "location": {"path": f.path, "lines": {"begin": max(f.line, 1)}},
        })
    return json.dumps(items, indent=2)


def to_sarif(findings: List[Finding], rules_index) -> str:
    level = {"error": "error", "warning": "warning", "hint": "note"}
    rules_meta = {}
    for f in findings:
        rules_meta[f.rule.rule_id] = {
            "id": f.rule.rule_id,
            "name": f.rule.title,
            "shortDescription": {"text": f.rule.title},
            "fullDescription": {"text": f.rule.message},
            "help": {"text": f.rule.suggestion + " Source: " + f.rule.source},
        }
    results = []
    for f in findings:
        results.append({
            "ruleId": f.rule.rule_id,
            "level": level[f.rule.severity],
            "message": {"text": f"{f.rule.message} Suggestion: {f.rule.suggestion}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.path},
                    "region": {"startLine": max(f.line, 1)},
                }
            }],
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "qnxready",
                                "version": "0.3.0",
                                "rules": list(rules_meta.values())}},
            "results": results,
        }],
    }, indent=2)
