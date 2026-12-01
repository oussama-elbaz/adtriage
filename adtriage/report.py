from __future__ import annotations

import html
import json
from collections import Counter
from typing import List

from .rules import Finding


def as_text(findings: List[Finding], total_users: int) -> str:
    counts = Counter(f.severity for f in findings)
    out = [f"{total_users} accounts checked, {len(findings)} findings "
           f"(high {counts['high']}, medium {counts['medium']}, low {counts['low']}, info {counts['info']})", ""]
    for f in findings:
        out.append(f"[{f.severity.upper():6}] {f.rule:18} {f.user}: {f.message}")
    return "\n".join(out) + "\n"


def as_json(findings: List[Finding], total_users: int) -> str:
    return json.dumps({"accounts": total_users, "findings": [f.to_dict() for f in findings]}, indent=2) + "\n"


def as_markdown(findings: List[Finding], total_users: int) -> str:
    out = ["# Active Directory audit", "", f"{total_users} accounts checked, {len(findings)} findings.", "",
           "| Severity | Rule | Account | Detail |", "|---|---|---|---|"]
    for f in findings:
        msg = f.message.replace("|", "\\|")
        out.append(f"| {f.severity} | {f.rule} | {f.user} | {msg} |")
    return "\n".join(out) + "\n"


_COLORS = {"high": "#b42318", "medium": "#b54708", "low": "#175cd3", "info": "#475467"}


def as_html(findings: List[Finding], total_users: int) -> str:
    counts = Counter(f.severity for f in findings)
    rows = "\n".join(
        f'<tr><td style="color:{_COLORS[f.severity]};font-weight:600">{html.escape(f.severity)}</td>'
        f"<td>{html.escape(f.rule)}</td><td>{html.escape(f.user)}</td><td>{html.escape(f.message)}</td></tr>"
        for f in findings)
    summary = ", ".join(f"{k} {counts[k]}" for k in ("high", "medium", "low", "info"))
    return (
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Active Directory audit</title>\n"
        "<style>body{font:14px system-ui,sans-serif;margin:2rem}table{border-collapse:collapse;width:100%}"
        "th,td{border-bottom:1px solid #ddd;padding:6px 10px;text-align:left}th{background:#f2f4f7}</style></head><body>\n"
        f"<h1>Active Directory audit</h1>\n<p>{total_users} accounts checked, {len(findings)} findings ({summary}).</p>\n"
        "<table><thead><tr><th>Severity</th><th>Rule</th><th>Account</th><th>Detail</th></tr></thead><tbody>\n"
        f"{rows}\n</tbody></table></body></html>\n")
