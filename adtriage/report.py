from __future__ import annotations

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
