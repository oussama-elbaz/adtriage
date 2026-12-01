"""Load user accounts from a Get-ADUser CSV export."""
from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Optional

# Windows FILETIME epoch: 100ns ticks since 1601-01-01 UTC.
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
# AD stores "never" as 0 or this max value.
_NEVER = {0, 9223372036854775807}

UAC_ACCOUNTDISABLE = 0x0002
UAC_PASSWD_NOTREQD = 0x0020
UAC_DONT_EXPIRE_PASSWORD = 0x10000
UAC_TRUSTED_FOR_DELEGATION = 0x80000
UAC_DONT_REQUIRE_PREAUTH = 0x400000


def parse_time(value: str) -> Optional[datetime]:
    """Parse an AD timestamp: ISO 8601, FILETIME integer, or empty. Returns aware UTC or None."""
    value = (value or "").strip()
    if not value:
        return None
    if value.isdigit():
        ticks = int(value)
        if ticks in _NEVER:
            return None
        return _FILETIME_EPOCH + timedelta(microseconds=ticks // 10)
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"unrecognised timestamp: {value!r}") from exc
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def parse_bool(value: str) -> bool:
    return (value or "").strip().lower() in {"true", "1", "yes"}


def split_groups(value: str) -> List[str]:
    """Groups are separated by ';' or '|'. Accepts plain names or DNs (CN=Name,OU=...)."""
    out = []
    for part in (value or "").replace("|", ";").split(";"):
        part = part.strip()
        if not part:
            continue
        if part.upper().startswith("CN="):
            part = part[3:].split(",")[0]
        out.append(part)
    return out


@dataclass
class User:
    sam: str
    enabled: bool
    last_logon: Optional[datetime]
    password_last_set: Optional[datetime]
    created: Optional[datetime]
    password_never_expires: bool
    account_expires: Optional[datetime]
    groups: List[str] = field(default_factory=list)
    uac: int = 0
    description: str = ""
    spns: List[str] = field(default_factory=list)
    admin_count: bool = False
    sid_history: bool = False
    primary_group_id: int = 0


def _enabled(row: dict) -> bool:
    if (row.get("Enabled") or "").strip():
        return parse_bool(row["Enabled"])
    uac = int(row.get("userAccountControl") or 0)
    return not (uac & UAC_ACCOUNTDISABLE)


def load_users(rows: Iterable[dict]) -> List[User]:
    users = []
    for n, row in enumerate(rows, start=2):
        sam = (row.get("SamAccountName") or "").strip()
        if not sam:
            raise ValueError(f"row {n}: missing SamAccountName")
        uac = int(row.get("userAccountControl") or 0)
        pne = parse_bool(row.get("PasswordNeverExpires", "")) or bool(uac & UAC_DONT_EXPIRE_PASSWORD)
        users.append(User(
            sam=sam,
            enabled=_enabled(row),
            last_logon=parse_time(row.get("LastLogonDate") or row.get("lastLogonTimestamp") or ""),
            password_last_set=parse_time(row.get("PasswordLastSet") or ""),
            created=parse_time(row.get("Created") or row.get("whenCreated") or ""),
            password_never_expires=pne,
            account_expires=parse_time(row.get("AccountExpirationDate") or ""),
            groups=split_groups(row.get("MemberOf") or row.get("Groups") or ""),
            uac=uac,
            description=(row.get("Description") or "").strip(),
            spns=[x for x in (row.get("ServicePrincipalNames") or "").replace("|", ";").split(";") if x.strip()],
            admin_count=(row.get("adminCount") or "").strip() == "1",
            primary_group_id=int((row.get("primaryGroupID") or 0)),
            sid_history=bool((row.get("SIDHistory") or "").strip()),
        ))
    return users


def load_csv(path: str) -> List[User]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return load_users(csv.DictReader(fh))
