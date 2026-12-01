"""Audit rules. Each rule is a pure function: (users, settings) -> findings."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from typing import Callable, Dict, List, Optional

from .groups import expand
from .model import User, UAC_PASSWD_NOTREQD, UAC_TRUSTED_FOR_DELEGATION, UAC_DONT_REQUIRE_PREAUTH

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

DEFAULT_PRIVILEGED = (
    "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
    "Account Operators", "Backup Operators", "Server Operators", "Print Operators",
)


@dataclass(frozen=True)
class Settings:
    now: datetime
    stale_days: int = 90
    password_max_age_days: int = 365
    never_logged_in_grace_days: int = 14
    privileged_groups: tuple = DEFAULT_PRIVILEGED
    group_parents: Optional[dict] = None  # from groups.load_groups_csv; enables nested resolution
    exclude: tuple = ()  # account names to skip (service accounts, break-glass)


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    user: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


# Well-known primary group RIDs. The primary group is NOT listed in MemberOf.
PRIMARY_GROUPS = {512: "Domain Admins", 518: "Schema Admins", 519: "Enterprise Admins",
                  544: "Administrators", 548: "Account Operators", 549: "Server Operators",
                  550: "Print Operators", 551: "Backup Operators"}


def _direct(user: User) -> List[str]:
    extra = PRIMARY_GROUPS.get(user.primary_group_id)
    return user.groups + ([extra] if extra and extra.lower() not in {g.lower() for g in user.groups} else [])


def _paths(user: User, s: Settings) -> Dict[str, tuple]:
    """Groups the user belongs to, direct and (when group data is given) nested."""
    if s.group_parents is None:
        return {g.lower(): (g,) for g in _direct(user)}
    return expand(_direct(user), s.group_parents)


def _is_privileged(user: User, s: Settings) -> List[str]:
    wanted = {g.lower() for g in s.privileged_groups}
    return [" -> ".join(path) if len(path) > 1 else path[0]
            for name, path in _paths(user, s).items() if name in wanted]


def stale_enabled(users, s):
    cutoff = s.now - timedelta(days=s.stale_days)
    for u in users:
        if u.enabled and u.last_logon and u.last_logon < cutoff:
            days = (s.now - u.last_logon).days
            sev = "high" if _is_privileged(u, s) else "medium"
            yield Finding("AD-STALE", sev, u.sam, f"enabled, no logon for {days} days")


def never_logged_in(users, s):
    for u in users:
        if u.enabled and u.last_logon is None and u.created:
            age = (s.now - u.created).days
            if age > s.never_logged_in_grace_days:
                yield Finding("AD-NEVER-LOGON", "low", u.sam, f"created {age} days ago, never logged on")


def password_never_expires(users, s):
    for u in users:
        if u.enabled and u.password_never_expires:
            sev = "high" if _is_privileged(u, s) else "medium"
            yield Finding("AD-PWD-NOEXPIRE", sev, u.sam, "password never expires")


def old_password(users, s):
    cutoff = s.now - timedelta(days=s.password_max_age_days)
    for u in users:
        if u.enabled and not u.password_never_expires and u.password_last_set and u.password_last_set < cutoff:
            days = (s.now - u.password_last_set).days
            yield Finding("AD-PWD-OLD", "low", u.sam, f"password last set {days} days ago")


def password_not_required(users, s):
    for u in users:
        if u.enabled and u.uac & UAC_PASSWD_NOTREQD:
            yield Finding("AD-PWD-NOTREQ", "high", u.sam, "PASSWD_NOTREQD flag set: account may have an empty password")


def expired_but_enabled(users, s):
    for u in users:
        if u.enabled and u.account_expires and u.account_expires < s.now:
            yield Finding("AD-EXPIRED-ENABLED", "medium", u.sam, f"account expired {u.account_expires.date()} but is still enabled")


def disabled_with_groups(users, s):
    for u in users:
        if not u.enabled:
            priv = _is_privileged(u, s)
            if priv:
                yield Finding("AD-DISABLED-PRIV", "high", u.sam, "disabled but still in " + ", ".join(priv))
            elif len(u.groups) > 1:
                yield Finding("AD-DISABLED-GROUPS", "low", u.sam, f"disabled but still member of {len(u.groups)} groups")


def privileged_via_nesting(users, s):
    if s.group_parents is None:
        return
    for u in users:
        if not u.enabled:
            continue
        direct = {g.lower() for g in _direct(u)}
        wanted = {g.lower() for g in s.privileged_groups}
        if direct & wanted:
            continue
        hits = [" -> ".join(p) for n, p in _paths(u, s).items() if n in wanted]
        if hits:
            yield Finding("AD-PRIV-NESTED", "high", u.sam, "privileged only through nesting: " + "; ".join(sorted(hits)))


def unconstrained_delegation(users, s):
    for u in users:
        if u.enabled and u.uac & UAC_TRUSTED_FOR_DELEGATION:
            yield Finding("AD-DELEG-UNCONSTRAINED", "high", u.sam, "trusted for unconstrained delegation")


def asrep_roastable(users, s):
    for u in users:
        if u.enabled and u.uac & UAC_DONT_REQUIRE_PREAUTH:
            yield Finding("AD-NO-PREAUTH", "high", u.sam, "Kerberos pre-authentication not required (AS-REP roasting)")


def privileged_with_spn(users, s):
    for u in users:
        if u.enabled and u.spns and _is_privileged(u, s):
            yield Finding("AD-PRIV-SPN", "high", u.sam, "privileged account has a service principal name (Kerberoasting)")


def orphaned_admincount(users, s):
    for u in users:
        if u.admin_count and not _is_privileged(u, s):
            yield Finding("AD-ADMINCOUNT-ORPHAN", "low", u.sam, "adminCount=1 but not in a listed privileged group (may be nested or a leftover)")


def sid_history(users, s):
    for u in users:
        if u.enabled and u.sid_history:
            yield Finding("AD-SIDHISTORY", "medium", u.sam, "has SIDHistory, review migration leftovers")


RULES: List[Callable] = [
    stale_enabled, never_logged_in, password_never_expires, old_password,
    password_not_required, expired_but_enabled, disabled_with_groups,
    privileged_via_nesting, unconstrained_delegation, asrep_roastable, privileged_with_spn, orphaned_admincount, sid_history,
]


def run_rules(users: List[User], settings: Settings) -> List[Finding]:
    skip = {x.lower() for x in settings.exclude}
    users = [u for u in users if u.sam.lower() not in skip]
    findings = [f for rule in RULES for f in rule(users, settings)]
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.user, f.rule))
    return findings
