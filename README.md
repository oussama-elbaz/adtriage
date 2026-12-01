# adtriage

Audit an Active Directory user export and get a prioritised list of account problems, plus an optional PowerShell clean-up script that only runs in `-WhatIf` mode until you decide otherwise.

Built for helpdesk and sysadmin teams who need a quick, repeatable answer to "which accounts should I worry about?" without installing anything on a domain controller. The analyser is plain Python 3.10+ with no dependencies and reads a CSV, so you can run it on any machine.

## How it works

1. On a machine with the RSAT ActiveDirectory module, export users (read-only):

   ```powershell
   .\scripts\Export-AdUsers.ps1 -Path users.csv
   ```

   For nested group detection also run `.\scripts\Export-AdGroups.ps1 -Path groups.csv`.

   For computer checks run `.\scripts\Export-AdComputers.ps1 -Path computers.csv`.

2. Analyse the CSV anywhere:

   ```bash
   python -m adtriage users.csv
   python -m adtriage users.csv --format markdown > audit.md
   python -m adtriage users.csv --stale-days 60 --min-severity medium
   python -m adtriage users.csv --plan cleanup.ps1
   python -m adtriage users.csv --groups groups.csv   # resolve nested groups
   python -m adtriage users.csv --computers computers.csv --format html > audit.html
   ```

   Any `Get-ADUser | Export-Csv` file works if it has `SamAccountName` and some of the columns below. Timestamps can be ISO 8601 or raw FILETIME numbers.

## Rules

| Rule | Severity | What it flags |
|---|---|---|
| `AD-STALE` | medium, high if privileged | Enabled account with no logon for N days (default 90) |
| `AD-NEVER-LOGON` | low | Enabled account older than 14 days that never logged on |
| `AD-PWD-NOEXPIRE` | medium, high if privileged | Password never expires |
| `AD-PWD-OLD` | low | Password older than 365 days |
| `AD-PWD-NOTREQ` | high | `PASSWD_NOTREQD` flag set (empty password possible) |
| `AD-EXPIRED-ENABLED` | medium | Account expiry date passed but account still enabled |
| `AD-DISABLED-PRIV` | high | Disabled account still in a privileged group |
| `AD-DISABLED-GROUPS` | low | Disabled account still in several groups (offboarding leftovers) |
| `AD-DELEG-UNCONSTRAINED` | high | Trusted for unconstrained delegation |
| `AD-NO-PREAUTH` | high | Kerberos pre-auth not required (AS-REP roasting) |
| `AD-PRIV-SPN` | high | Privileged account with a service principal name (Kerberoasting). SPNs on ordinary accounts are not flagged |
| `AD-ADMINCOUNT-ORPHAN` | low | `adminCount=1` but not in a listed privileged group. Often a leftover, or nested membership |
| `AD-PRIV-NESTED` | high | Privileged only through nested groups (needs `--groups`) |
| `AD-COMP-STALE` | medium | Enabled computer account with no logon for N days (needs `--computers`) |
| `AD-COMP-EOL-OS` | high | Computer running an unsupported Windows version (XP, Vista, 7, 8/8.1, Server 2003/2008/2012) |
| `AD-COMP-PWD-OLD` | low | Machine password not rotated for 180 days (default rotation is 30) |
| `AD-SIDHISTORY` | medium | Populated `SIDHistory`, review migration leftovers |

Use `--exclude NAME` (repeatable) to skip documented service or break-glass accounts.

Privileged groups: Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account/Backup/Server/Print Operators.

## Safe clean-up plans

`--plan cleanup.ps1` writes a script that disables stale accounts, removes group memberships from disabled accounts and clears `PASSWD_NOTREQD`. Every command carries `-WhatIf`. Account names are validated before being written into the script. Read it, then remove `-WhatIf` yourself.

## Use in CI or scheduled jobs

`--fail-on high` exits with code 1 when any finding is at or above that severity. `--format json` gives machine-readable output. Exit code 2 means the input could not be read.

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests cover parsing (ISO and FILETIME), each rule and its edge cases, plan generation and the CLI.

## Limits

- The three `scripts/Export-Ad*.ps1` exporters have not been run against a live domain by the author. Check the CSVs they produce before relying on results.
- Uses `LastLogonDate` (replicated roughly every 14 days), so "stale" is approximate by up to two weeks.
- Service account detection is only through `--exclude` and the SPN rule. The unsupported-OS list matches the OperatingSystem text only (no build numbers), so old Windows 10 builds are not caught.

## Roadmap

- Service account tagging
- Fine-grained password policy (PSO) and `PASSWD_CANT_CHANGE` checks

## License

MIT
