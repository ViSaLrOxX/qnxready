"""Aggregate findings into a readiness score and JSON/HTML reports."""

from __future__ import annotations

import html
import json
from typing import List

from .scanner import Finding, ScanResult

WEIGHTS = {"error": 8, "warning": 3, "hint": 1}


PER_RULE_CAP = 24


def readiness_score(findings: List[Finding]) -> int:
    per_rule: dict = {}
    for f in findings:
        per_rule[f.rule.rule_id] = per_rule.get(f.rule.rule_id, 0) + WEIGHTS[f.rule.severity]
    deduction = sum(min(v, PER_RULE_CAP) for v in per_rule.values())
    return max(0, 100 - deduction)


def to_json(findings: List[Finding], files_scanned: int, lines_scanned: int) -> str:
    payload = {
        "tool": "qnxready",
        "summary": {
            "files_scanned": files_scanned,
            "lines_scanned": lines_scanned,
            "errors": sum(1 for f in findings if f.rule.severity == "error"),
            "warnings": sum(1 for f in findings if f.rule.severity == "warning"),
            "hints": sum(1 for f in findings if f.rule.severity == "hint"),
            "readiness_score": readiness_score(findings),
        },
        "findings": [f.as_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


def to_html(findings: List[Finding], files_scanned: int, lines_scanned: int) -> str:
    score = readiness_score(findings)
    rows = []
    for f in findings:
        d = f.as_dict()
        rows.append(
            "<tr class='{sev}'><td>{rid}</td><td>{sev}</td>"
            "<td>{loc}</td><td>{title}<br><small>{msg}</small>"
            "<br><em>{sugg}</em></td></tr>".format(
                sev=html.escape(d["severity"]),
                rid=html.escape(d["rule_id"]),
                loc=html.escape(f"{d['path']}:{d['line']}"),
                title=html.escape(d["title"]),
                msg=html.escape(d["message"]),
                sugg=html.escape(d["suggestion"]),
            ))
    return """<!doctype html>
<html><head><meta charset="utf-8"><title>qnxready report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2em;max-width:1100px}}
table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ccc;padding:6px 8px;vertical-align:top;text-align:left}}
tr.error td{{background:#fde8e8}} tr.warning td{{background:#fdf6e3}} tr.hint td{{background:#eef4fd}}
.score{{font-size:2em;font-weight:700}}
</style></head><body>
<h1>qnxready - QNX 8.0 port-readiness report</h1>
<p class="score">Score: {score}/100</p>
<p>{files} files, {lines} lines scanned. {errs} errors, {warns} warnings, {hints} hints.</p>
<table><tr><th>Rule</th><th>Severity</th><th>Location</th><th>Finding</th></tr>
{rows}
</table>
</body></html>""".format(
        score=score, files=files_scanned, lines=lines_scanned,
        errs=sum(1 for f in findings if f.rule.severity == "error"),
        warns=sum(1 for f in findings if f.rule.severity == "warning"),
        hints=sum(1 for f in findings if f.rule.severity == "hint"),
        rows="\n".join(rows) or "<tr><td colspan='4'>No findings.</td></tr>",
    )


def badge_svg(errors: int, warnings: int, hints: int) -> str:
    """Shields-style SVG badge with the finding counts."""
    label = "qnxready"
    if errors:
        value, color = f"{errors} errors", "#e05d44"
    elif warnings:
        value, color = f"{warnings} warnings", "#dfb317"
    else:
        value, color = "clean", "#4c1"
    lw = 8 * len(label) + 20
    vw = 8 * len(value) + 20
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{lw + vw}" '
        f'height="20" role="img" aria-label="{label}: {value}">'
        f'<rect width="{lw}" height="20" fill="#555"/>'
        f'<rect x="{lw}" width="{vw}" height="20" fill="{color}"/>'
        f'<text x="{lw // 2}" y="14" fill="#fff" font-family="Verdana" '
        f'font-size="11" text-anchor="middle">{label}</text>'
        f'<text x="{lw + vw // 2}" y="14" fill="#fff" '
        f'font-family="Verdana" font-size="11" text-anchor="middle">'
        f'{value}</text></svg>')
