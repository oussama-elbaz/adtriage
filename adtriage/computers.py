"""Computer account checks from a Get-ADComputer CSV export."""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from datetime import timedelta
from typing import Iterable, List, Optional

from .model import parse_bool, parse_time, UAC_ACCOUNTDISABLE
from .rules import Finding, Settings, SEVERITY_ORDER

# Windows versions past end of support (client and server). Matched on OperatingSystem text.
_EOL = re.compile(
    r"windows (2000|xp|vista|7\b|8(\.1)?\b)|server 2003|server 2008|server 2012",
    re.I)


@dataclass
class Computer:
    name: str
    enabled: bool
    last_logon: Optional[object]
    password_last_set: Optional[object]
    os: str


def load_computer_rows(rows: Iterable[dict]) -> List[Computer]:
    out = []
    for n, r in enumerate(rows, start=2):
        name = (r.get("Name") or r.get("SamAccountName") or "").strip()
        if not name:
            raise ValueError(f"computers row {n}: missing Name")
        if (r.get("Enabled") or "").strip():
            enabled = parse_bool(r["Enabled"])
        else:
            enabled = not (int(r.get("userAccountControl") or 0) & UAC_ACCOUNTDISABLE)
        out.append(Computer(name, enabled, parse_time(r.get("LastLogonDate") or ""),
                            parse_time(r.get("PasswordLastSet") or ""),
                            (r.get("OperatingSystem") or "").strip()))
    return out


def load_computers_csv(path: str) -> List[Computer]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return load_computer_rows(csv.DictReader(fh))


def run_computer_rules(computers: List[Computer], s: Settings) -> List[Finding]:
    stale = s.now - timedelta(days=s.stale_days)
    pwd = s.now - timedelta(days=180)
    skip = {x.lower() for x in s.exclude}
    found = []
    for c in computers:
        if c.name.lower() in skip or not c.enabled:
            continue
        if c.last_logon and c.last_logon < stale:
            found.append(Finding("AD-COMP-STALE", "medium", c.name,
                                 f"enabled computer, no logon for {(s.now - c.last_logon).days} days"))
        if c.os and _EOL.search(c.os):
            found.append(Finding("AD-COMP-EOL-OS", "high", c.name, f"unsupported operating system: {c.os}"))
        if c.password_last_set and c.password_last_set < pwd:
            found.append(Finding("AD-COMP-PWD-OLD", "low", c.name,
                                 f"machine password last set {(s.now - c.password_last_set).days} days ago (default rotation is 30)"))
    found.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.user, f.rule))
    return found
