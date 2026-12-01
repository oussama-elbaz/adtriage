import io, os, tempfile, unittest, contextlib
from datetime import datetime, timezone

from adtriage import cli
from adtriage.model import parse_time, split_groups, load_users, load_csv
from adtriage.groups import expand, load_group_rows, load_groups_csv
from adtriage.computers import load_computer_rows, run_computer_rules
from adtriage.plan import build_script
from adtriage.rules import Settings, run_rules, Finding

NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)
EXAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples", "users.csv")


def row(**kw):
    base = {"SamAccountName": "u", "Enabled": "True", "LastLogonDate": "2026-11-20T00:00:00Z",
            "PasswordLastSet": "2026-10-01T00:00:00Z", "PasswordNeverExpires": "False",
            "Created": "2024-01-01T00:00:00Z", "userAccountControl": "512", "MemberOf": ""}
    base.update(kw)
    return base


def rules_for(*rows, **settings):
    return {(f.rule, f.user, f.severity) for f in run_rules(load_users(rows), Settings(now=NOW, **settings))}


class ParseTests(unittest.TestCase):
    def test_iso_and_filetime(self):
        self.assertEqual(parse_time("2026-01-02T03:04:05Z"), datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc))
        # 2020-01-01 00:00:00 UTC as FILETIME
        self.assertEqual(parse_time("132223104000000000"), datetime(2020, 1, 1, tzinfo=timezone.utc))

    def test_never_and_empty(self):
        self.assertIsNone(parse_time(""))
        self.assertIsNone(parse_time("0"))
        self.assertIsNone(parse_time("9223372036854775807"))

    def test_bad_timestamp(self):
        with self.assertRaises(ValueError):
            parse_time("yesterday")

    def test_groups_from_dn(self):
        self.assertEqual(split_groups("CN=Helpdesk,OU=G,DC=x;Domain Admins"), ["Helpdesk", "Domain Admins"])

    def test_missing_sam(self):
        with self.assertRaises(ValueError):
            load_users([row(SamAccountName="")])

    def test_uac_flags_used_when_enabled_missing(self):
        u = load_users([row(Enabled="", userAccountControl="66050")])[0]
        self.assertFalse(u.enabled)
        self.assertTrue(u.password_never_expires)


class RuleTests(unittest.TestCase):
    def test_healthy_account_has_no_findings(self):
        self.assertEqual(rules_for(row()), set())

    def test_stale_severity_depends_on_privilege(self):
        r = rules_for(row(SamAccountName="a", LastLogonDate="2026-01-01T00:00:00Z"),
                      row(SamAccountName="b", LastLogonDate="2026-01-01T00:00:00Z", MemberOf="Domain Admins"))
        self.assertIn(("AD-STALE", "a", "medium"), r)
        self.assertIn(("AD-STALE", "b", "high"), r)

    def test_stale_threshold_is_configurable(self):
        r = rules_for(row(LastLogonDate="2026-10-01T00:00:00Z"), stale_days=30)
        self.assertIn(("AD-STALE", "u", "medium"), r)
        self.assertEqual(rules_for(row(LastLogonDate="2026-10-01T00:00:00Z")), set())

    def test_disabled_accounts_are_not_stale(self):
        self.assertEqual(rules_for(row(Enabled="False", LastLogonDate="2020-01-01T00:00:00Z")), set())

    def test_never_logged_in_grace(self):
        self.assertIn(("AD-NEVER-LOGON", "u", "low"), rules_for(row(LastLogonDate="", Created="2026-10-01T00:00:00Z")))
        self.assertEqual(rules_for(row(LastLogonDate="", Created="2026-11-25T00:00:00Z")), set())

    def test_password_rules(self):
        r = rules_for(row(PasswordNeverExpires="True", MemberOf="Administrators"))
        self.assertIn(("AD-PWD-NOEXPIRE", "u", "high"), r)
        self.assertIn(("AD-PWD-OLD", "u", "low"), rules_for(row(PasswordLastSet="2024-01-01T00:00:00Z")))
        self.assertIn(("AD-PWD-NOTREQ", "u", "high"), rules_for(row(userAccountControl="544")))

    def test_expired_but_enabled(self):
        self.assertIn(("AD-EXPIRED-ENABLED", "u", "medium"), rules_for(row(AccountExpirationDate="2026-10-31T00:00:00Z")))

    def test_disabled_in_groups(self):
        self.assertIn(("AD-DISABLED-PRIV", "u", "high"), rules_for(row(Enabled="False", MemberOf="Domain Admins;X")))
        self.assertIn(("AD-DISABLED-GROUPS", "u", "low"), rules_for(row(Enabled="False", MemberOf="A;B")))

    def test_sorted_high_first(self):
        fs = run_rules(load_users([row(SamAccountName="a", userAccountControl="544"),
                                   row(SamAccountName="b", PasswordLastSet="2020-01-01T00:00:00Z")]), Settings(now=NOW))
        self.assertEqual(fs[0].severity, "high")


class ExtraRuleTests(unittest.TestCase):
    def test_delegation_and_preauth(self):
        r = rules_for(row(SamAccountName="a", userAccountControl=str(512 | 0x80000)),
                      row(SamAccountName="b", userAccountControl=str(512 | 0x400000)))
        self.assertIn(("AD-DELEG-UNCONSTRAINED", "a", "high"), r)
        self.assertIn(("AD-NO-PREAUTH", "b", "high"), r)

    def test_spn_only_flagged_when_privileged(self):
        r = rules_for(row(SamAccountName="svc", ServicePrincipalNames="HTTP/web"),
                      row(SamAccountName="adm", ServicePrincipalNames="MSSQL/db", MemberOf="Domain Admins"))
        self.assertNotIn(("AD-PRIV-SPN", "svc", "high"), r)
        self.assertIn(("AD-PRIV-SPN", "adm", "high"), r)

    def test_admincount_orphan_and_sidhistory(self):
        r = rules_for(row(adminCount="1", SIDHistory="S-1-5-21-1-2-3-1000"))
        self.assertIn(("AD-ADMINCOUNT-ORPHAN", "u", "low"), r)
        self.assertIn(("AD-SIDHISTORY", "u", "medium"), r)
        self.assertEqual(rules_for(row(adminCount="1", MemberOf="Domain Admins")) & {("AD-ADMINCOUNT-ORPHAN", "u", "low")}, set())

    def test_exclude(self):
        self.assertEqual(rules_for(row(userAccountControl="544"), exclude=("U",)), set())


GROUPS = os.path.join(os.path.dirname(__file__), "..", "examples", "groups.csv")


class NestedGroupTests(unittest.TestCase):
    def test_expand_paths_and_cycles(self):
        parents = load_group_rows([{"Name": "A", "MemberOf": "B"}, {"Name": "B", "MemberOf": "C"},
                                   {"Name": "C", "MemberOf": "A"}])
        got = expand(["A"], parents)
        self.assertEqual(got["c"], ("A", "B", "C"))
        self.assertEqual(set(got), {"a", "b", "c"})

    def test_nested_admin_found_only_with_group_data(self):
        r = row(SamAccountName="n", MemberOf="Helpdesk")
        self.assertEqual(rules_for(r), set())
        users = load_users([r])
        fs = run_rules(users, Settings(now=NOW, group_parents=load_groups_csv(GROUPS)))
        nested = [f for f in fs if f.rule == "AD-PRIV-NESTED"]
        self.assertEqual(len(nested), 1)
        self.assertIn("Helpdesk -> IT Admins -> Domain Admins", nested[0].message)

    def test_nested_privilege_raises_other_severities(self):
        r = row(SamAccountName="n", MemberOf="Helpdesk", PasswordNeverExpires="True")
        fs = run_rules(load_users([r]), Settings(now=NOW, group_parents=load_groups_csv(GROUPS)))
        self.assertIn(("AD-PWD-NOEXPIRE", "high"), {(f.rule, f.severity) for f in fs})

    def test_direct_admin_is_not_reported_as_nested(self):
        fs = run_rules(load_users([row(MemberOf="Domain Admins")]),
                       Settings(now=NOW, group_parents=load_groups_csv(GROUPS)))
        self.assertFalse([f for f in fs if f.rule == "AD-PRIV-NESTED"])

    def test_groups_csv_missing_name(self):
        with self.assertRaises(ValueError):
            load_group_rows([{"Name": "", "MemberOf": "x"}])

    def test_cli_groups_option(self):
        with tempfile.TemporaryDirectory() as d:
            u = os.path.join(d, "u.csv")
            with open(u, "w") as fh:
                fh.write("SamAccountName,Enabled,LastLogonDate,Created,MemberOf\n"
                         "zed,True,2026-11-20T00:00:00Z,2024-01-01T00:00:00Z,Helpdesk\n")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cli.main([u, "--now", "2026-11-30", "--groups", GROUPS])
            self.assertIn("AD-PRIV-NESTED", buf.getvalue())


COMPUTERS = os.path.join(os.path.dirname(__file__), "..", "examples", "computers.csv")


class PrimaryGroupTests(unittest.TestCase):
    def test_primary_group_counts_as_privileged(self):
        r = rules_for(row(primaryGroupID="512", PasswordNeverExpires="True"))
        self.assertIn(("AD-PWD-NOEXPIRE", "u", "high"), r)

    def test_ordinary_primary_group_ignored(self):
        self.assertEqual(rules_for(row(primaryGroupID="513")), set())

    def test_primary_group_not_reported_as_nested(self):
        fs = run_rules(load_users([row(primaryGroupID="512")]),
                       Settings(now=NOW, group_parents=load_groups_csv(GROUPS)))
        self.assertFalse([f for f in fs if f.rule == "AD-PRIV-NESTED"])


class ComputerTests(unittest.TestCase):
    def findings(self, *rows):
        return {(f.rule, f.user) for f in run_computer_rules(load_computer_rows(rows), Settings(now=NOW))}

    def test_stale_and_eol(self):
        r = self.findings({"Name": "A", "Enabled": "True", "LastLogonDate": "2026-01-01T00:00:00Z",
                           "OperatingSystem": "Windows 7 Professional"})
        self.assertEqual(r, {("AD-COMP-STALE", "A"), ("AD-COMP-EOL-OS", "A")})

    def test_supported_os_and_disabled_are_quiet(self):
        self.assertEqual(self.findings({"Name": "B", "Enabled": "True", "LastLogonDate": "2026-11-20T00:00:00Z",
                                        "OperatingSystem": "Windows 11 Pro"}), set())
        self.assertEqual(self.findings({"Name": "C", "Enabled": "False", "OperatingSystem": "Windows XP"}), set())

    def test_server_versions(self):
        for os_name, bad in [("Windows Server 2012 R2 Standard", True), ("Windows Server 2016 Standard", False),
                             ("Windows Server 2019 Datacenter", False), ("Windows 8.1 Pro", True), ("Windows 10 Pro", False)]:
            got = self.findings({"Name": "S", "Enabled": "True", "OperatingSystem": os_name})
            self.assertEqual(("AD-COMP-EOL-OS", "S") in got, bad, os_name)

    def test_old_machine_password_and_missing_name(self):
        self.assertIn(("AD-COMP-PWD-OLD", "D"), self.findings({"Name": "D", "Enabled": "True", "PasswordLastSet": "2026-01-01T00:00:00Z"}))
        with self.assertRaises(ValueError):
            load_computer_rows([{"Name": ""}])

    def test_cli_computers_and_html(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cli.main([EXAMPLE, "--now", "2026-11-30", "--computers", COMPUTERS, "--format", "html"])
        out = buf.getvalue()
        self.assertIn("AD-COMP-EOL-OS", out)
        self.assertTrue(out.startswith("<!doctype html>"))


class HtmlTests(unittest.TestCase):
    def test_html_escapes(self):
        from adtriage.report import as_html
        out = as_html([Finding("R", "high", "<script>x</script>", "a & b")], 1)
        self.assertNotIn("<script>x", out)
        self.assertIn("&lt;script&gt;", out)
        self.assertIn("a &amp; b", out)


class PlanTests(unittest.TestCase):
    def test_every_command_is_whatif(self):
        fs = run_rules(load_csv(EXAMPLE), Settings(now=NOW))
        script = build_script(fs)
        cmds = [l for l in script.splitlines() if l and not l.startswith("#")]
        self.assertTrue(cmds)
        self.assertTrue(all("-WhatIf" in c for c in cmds))
        self.assertIn("Disable-ADAccount -Identity 'bob.admin'", script)

    def test_refuses_unsafe_names(self):
        with self.assertRaises(ValueError):
            build_script([Finding("AD-STALE", "high", "x'; calc; '", "m")])

    def test_empty_plan(self):
        self.assertIn("Nothing to do", build_script([]))


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main(list(args))
        return code, buf.getvalue()

    def test_text_report_and_fail_on(self):
        code, out = self.run_cli(EXAMPLE, "--now", "2026-11-30", "--fail-on", "high")
        self.assertEqual(code, 1)
        self.assertIn("AD-PWD-NOEXPIRE", out)

    def test_json_and_min_severity(self):
        import json
        code, out = self.run_cli(EXAMPLE, "--now", "2026-11-30", "--format", "json", "--min-severity", "high")
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertTrue(all(f["severity"] == "high" for f in data["findings"]))

    def test_markdown(self):
        _, out = self.run_cli(EXAMPLE, "--now", "2026-11-30", "--format", "markdown")
        self.assertIn("| Severity |", out)

    def test_missing_file(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["/nonexistent.csv"]), 2)

    def test_plan_file_written(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "fix.ps1")
            self.run_cli(EXAMPLE, "--now", "2026-11-30", "--plan", p)
            with open(p) as fh:
                self.assertIn("-WhatIf", fh.read())


if __name__ == "__main__":
    unittest.main()
