"""Nested group resolution from a Get-ADGroup CSV export (columns: Name, MemberOf)."""
from __future__ import annotations

import csv
from collections import deque
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .model import split_groups

GroupMap = Dict[str, List[str]]  # lower-case group name -> parent group names


def load_group_rows(rows: Iterable[dict]) -> GroupMap:
    out: GroupMap = {}
    for n, row in enumerate(rows, start=2):
        name = (row.get("Name") or row.get("SamAccountName") or "").strip()
        if not name:
            raise ValueError(f"groups row {n}: missing Name")
        out[name.lower()] = split_groups(row.get("MemberOf") or "")
    return out


def load_groups_csv(path: str) -> GroupMap:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return load_group_rows(csv.DictReader(fh))


def expand(direct: Iterable[str], parents: GroupMap) -> Dict[str, Tuple[str, ...]]:
    """Return every group reachable from the direct groups.

    Maps lower-case group name -> shortest membership path (display names), e.g.
    ('Helpdesk', 'IT Admins', 'Domain Admins'). Safe against membership cycles.
    """
    paths: Dict[str, Tuple[str, ...]] = {}
    queue = deque()
    for g in direct:
        if g.lower() not in paths:
            paths[g.lower()] = (g,)
            queue.append(g)
    while queue:
        g = queue.popleft()
        for p in parents.get(g.lower(), []):
            if p.lower() not in paths:
                paths[p.lower()] = paths[g.lower()] + (p,)
                queue.append(p)
    return paths
