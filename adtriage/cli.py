from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone

from . import __version__, report
from .computers import load_computers_csv, run_computer_rules
from .groups import load_groups_csv
from .model import load_csv
from .plan import build_script
from .rules import SEVERITY_ORDER, Settings, run_rules

FORMATS = {"text": report.as_text, "json": report.as_json, "markdown": report.as_markdown, "html": report.as_html}
SEV = ["info", "low", "medium", "high"]


def parse_args(argv):
    p = argparse.ArgumentParser(prog="adtriage", description="Audit an Active Directory user CSV export.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("csv", help="CSV from scripts/Export-AdUsers.ps1 (or any Get-ADUser | Export-Csv)")
    p.add_argument("--format", choices=FORMATS, default="text")
    p.add_argument("--stale-days", type=int, default=90)
    p.add_argument("--password-max-age-days", type=int, default=365)
    p.add_argument("--exclude", action="append", default=[], metavar="SAM", help="skip this account (repeatable), e.g. service or break-glass accounts")
    p.add_argument("--groups", metavar="CSV", help="group export (scripts/Export-AdGroups.ps1) to resolve nested membership")
    p.add_argument("--computers", metavar="CSV", help="Get-ADComputer export (scripts/Export-AdComputers.ps1)")
    p.add_argument("--min-severity", choices=SEV, default="info")
    p.add_argument("--now", help="ISO date to treat as today (for reproducible runs)")
    p.add_argument("--plan", metavar="FILE", help="write a PowerShell clean-up script (all commands use -WhatIf)")
    p.add_argument("--fail-on", choices=SEV[1:], help="exit 1 if any finding is at or above this severity")
    return p.parse_args(argv)


def main(argv=None) -> int:
    a = parse_args(argv)
    now = datetime.fromisoformat(a.now).replace(tzinfo=timezone.utc) if a.now else datetime.now(timezone.utc)
    try:
        users = load_csv(a.csv)
        group_parents = load_groups_csv(a.groups) if a.groups else None
        computers = load_computers_csv(a.computers) if a.computers else []
    except (OSError, ValueError) as exc:
        print(f"adtriage: {exc}", file=sys.stderr)
        return 2
    settings = Settings(now=now, stale_days=a.stale_days, password_max_age_days=a.password_max_age_days,
                        exclude=tuple(a.exclude), group_parents=group_parents)
    allf = run_rules(users, settings) + run_computer_rules(computers, settings)
    allf.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.user, f.rule))
    findings = [f for f in allf if SEV.index(f.severity) >= SEV.index(a.min_severity)]
    sys.stdout.write(FORMATS[a.format](findings, len(users) + len(computers)))
    if a.plan:
        with open(a.plan, "w", encoding="utf-8") as fh:
            fh.write(build_script(findings))
    if a.fail_on and any(SEV.index(f.severity) >= SEV.index(a.fail_on) for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
