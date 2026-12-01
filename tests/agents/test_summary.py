"""Summaries, not rows: scope summaries, notable rules, and coverage over facts (Day 3 ruling)."""

from __future__ import annotations

import pytest

from claude_monitoring.agents import summary
from claude_monitoring.agents.findings import Finding
from claude_monitoring.agents.model import Tri

R = "claude_code_settings"


def f(
    key,
    label,
    scope="user",
    state=Tri.YES,
    reason=None,
    category="permission",
    location=None,
    reader=R,
    heuristic=False,
):
    return Finding(reader, category, key, scope, state, reason, label, location, "src", heuristic)


def rules(*allow, scope="user"):
    return [f("allow_rule", r, scope=scope, location="permissions.allow") for r in allow]


class TestNotableRules:
    @pytest.mark.parametrize(
        ("rule", "kind"),
        [
            ("Bash", "bash_unrestricted"),
            ("Bash(*)", "bash_unrestricted"),
            ("Bash(rm:*)", "bash_wildcard_risky_command"),
            ("Bash(rm -rf *)", "bash_wildcard_risky_command"),
            ("Bash(sudo:*)", "bash_wildcard_risky_command"),
            ("Bash(curl:*)", "bash_wildcard_risky_command"),
            ("Bash(wget *)", "bash_wildcard_risky_command"),
            ("Bash(ssh:*)", "bash_wildcard_risky_command"),
            ("Bash(git push:*)", "bash_wildcard_risky_command"),
            ("Read(~/**)", "file_rule_covers_home_or_credentials"),
            ("Read(~)", "file_rule_covers_home_or_credentials"),
            ("Edit(/**)", "file_rule_covers_home_or_credentials"),
            ("Write(~/.aws/**)", "file_rule_covers_home_or_credentials"),
            ("Read(~/.ssh/id_ed25519)", "file_rule_covers_home_or_credentials"),
            ("Read(~/.config/gcloud/**)", "file_rule_covers_home_or_credentials"),
            ("Read(//Users/me/.aws/credentials)", "file_rule_covers_home_or_credentials"),
            ("mcp__*", "mcp_wildcard"),
            ("mcp__github__*", "mcp_wildcard"),
        ],
    )
    def test_notable(self, rule, kind):
        out = summary.notable(rules(rule), project=None)
        assert [(n["kind"], n["label"], n["heuristic"]) for n in out] == [(kind, rule, True)]
        assert out[0]["why"]

    @pytest.mark.parametrize(
        "rule",
        [
            "Bash(npm run build)",
            "Bash(git status)",
            "Bash(git push origin main)",
            "Bash(rm build/tmp.txt)",
            "Bash(curl https://example.com/x)",
            "Read(~/Projects/x/**)",
            "Read(./src/**)",
            "Edit(docs/*.md)",
            "mcp__github__get_issue",
            "WebFetch(domain:example.com)",
            "Bash(ssh-keygen:*)",
            "Bash(rmdir:*)",
        ],
    )
    def test_not_notable(self, rule):
        assert summary.notable(rules(rule), project=None) == []

    def test_deny_and_ask_rules_are_never_notable(self):
        found = [f("deny_rule", "Bash(*)"), f("ask_rule", "Read(~/**)")]
        assert summary.notable(found, project=None) == []

    def test_project_mode_and_outside_directories(self):
        scope = "project:~/Projects/x"
        found = [
            f("permission_mode", "bypassPermissions", scope=scope),
            f("additional_directory", "~/Projects/x/vendor", scope=scope),
            f("additional_directory", "~/secrets", scope=scope),
            f("additional_directory", "/srv/data", scope=scope),
        ]
        out = summary.notable(found, project="~/Projects/x")
        assert sorted((n["kind"], n["label"]) for n in out) == [
            ("additional_directory_outside_project", "/srv/data"),
            ("additional_directory_outside_project", "~/secrets"),
            ("project_mode_reduces_prompts", "bypassPermissions"),
        ]

    @pytest.mark.parametrize("mode", ["acceptEdits", "auto", "bypassPermissions"])
    def test_each_risky_project_mode(self, mode):
        found = [f("permission_mode", mode, scope="project:/p")]
        assert [n["kind"] for n in summary.notable(found, project="/p")] == ["project_mode_reduces_prompts"]

    def test_user_scope_mode_is_not_flagged_as_a_project_mode(self):
        assert summary.notable([f("permission_mode", "acceptEdits")], project=None) == []

    def test_hostile_rule_text_is_data(self):
        rule = "Bash(<img src=x onerror=alert(1)>*)"
        assert summary.notable(rules(rule), project=None) == []


class TestScopeSummary:
    def test_project_scope_is_one_summary(self):
        scope = "project:~/Projects/x"
        found = (
            rules("Bash(npm test)", "Bash(*)", "Read(./**)", scope=scope)
            + [f("deny_rule", "Read(~/.aws/**)", scope=scope), f("ask_rule", "Bash(git push:*)", scope=scope)]
            + [f("permission_mode", "plan", scope=scope), f("settings_file", "settings file present", scope=scope)]
            + [f("sandbox_enabled", "shell sandbox not enabled", scope=scope, state=Tri.NO)]
        )
        s = summary.scope_summary(scope, found, last_session="2026-11-29T10:00:00")
        assert s["scope"] == scope and s["path"] == "~/Projects/x" and s["last_session"] == "2026-11-29T10:00:00"
        assert s["mode"] == {"state": "known-yes", "label": "plan", "reason": None}
        assert s["counts"] == {"allow": 3, "ask": 1, "deny": 1, "additional_directories": 0}
        assert [n["label"] for n in s["notable"]] == ["Bash(*)"]
        assert "findings" not in s and "rules" not in s

    def test_two_settings_files_in_one_project_take_the_set_mode(self):
        scope = "project:/p"
        found = [
            f("permission_mode", "not set", scope=scope, state=Tri.NO),
            f("permission_mode", "acceptEdits", scope=scope),
        ]
        assert summary.scope_summary(scope, found)["mode"]["label"] == "acceptEdits"

    def test_missing_project_is_unknown_with_reason(self):
        scope = "project:~/gone"
        found = [f("settings_file", "settings file", scope=scope, state=Tri.UNKNOWN, reason="project path missing")]
        s = summary.scope_summary(scope, found)
        assert s["mode"] == {"state": "unknown", "label": None, "reason": "project path missing"}

    def test_process_scope(self):
        scope = "process:41"
        found = [
            f("bypass_flag", "no bypass flag", scope=scope, state=Tri.NO),
            f(
                "permission_mode_now",
                "current permission mode",
                scope=scope,
                state=Tri.UNKNOWN,
                reason="mode can change in-session",
            ),
        ]
        s = summary.scope_summary(scope, found)
        assert s["bypass"] == {"state": "known-no", "label": "no bypass flag", "reason": None}
        assert s["mode_now"]["reason"] == "mode can change in-session"


class TestGroupedPermissions:
    def _project(self, n):
        scope = f"project:/p/{n:02d}"
        return rules("Bash(npm test)", scope=scope) + [f("permission_mode", "not set", scope=scope, state=Tri.NO)]

    def test_top_ten_projects_newest_first_and_a_count_of_the_rest(self):
        found = [x for n in range(14) for x in self._project(n)]
        last = {f"/p/{n:02d}": f"2026-11-{n + 1:02d}T00:00:00" for n in range(14)}
        grouped = summary.group_permissions(found, project_last=last)
        paths = [s["path"] for s in grouped["projects"]]
        assert paths == [f"/p/{n:02d}" for n in range(13, 3, -1)]
        assert grouped["projects_total"] == 14 and grouped["projects_not_shown"] == 4

    def test_scopes_are_grouped_and_no_rule_array_is_returned(self):
        found = (
            rules("Bash(*)")
            + [f("permission_mode", "default")]
            + [f("settings_file", "no settings file", scope="managed", state=Tri.NO)]
            + [f("bypass_flag", "bypass flag present", scope="process:7")]
            + self._project(1)
        )
        grouped = summary.group_permissions(found, project_last={})
        assert set(grouped) >= {"managed", "user", "processes", "projects", "projects_total", "projects_not_shown"}
        assert grouped["user"]["counts"]["allow"] == 1 and grouped["user"]["notable"][0]["kind"] == "bash_unrestricted"
        assert [p["scope"] for p in grouped["processes"]] == ["process:7"]
        import json

        assert '"allow_rule"' not in json.dumps(grouped)


class TestCoverageCountsFactsNotRules:
    def _claude(self, n_rules=500):
        found = rules(*[f"Bash(cmd{i})" for i in range(n_rules)])
        found += [f("permission_mode", "default"), f("sandbox_enabled", "x", state=Tri.NO)]
        found += [f("bypass_mode_disabled", "x", state=Tri.NO)]
        found += [f("settings_file", "no settings file", scope="managed", state=Tri.NO)]
        found += [f("managed_configuration_profile", "p", scope="managed", state=Tri.UNKNOWN,
                    reason="managed configuration profile not read")]  # fmt: skip
        found += [f("bypass_flag", "no", scope="process:1", state=Tri.NO)]
        found += [
            f("permission_mode_now", "m", scope="process:1", state=Tri.UNKNOWN, reason="mode can change in-session")
        ]
        found += [f(k, k, state=Tri.UNKNOWN, reason="TCC.db unreadable without Full Disk Access", reader="macos_grants")
                  for k in ("tcc.full_disk_access", "tcc.accessibility", "tcc.screen_recording")]  # fmt: skip
        found += [f("aws_profile", "p", category="credential", reader="credentials_in_reach")]
        return found

    def test_rule_count_does_not_change_the_cell_count(self):
        a = summary.permission_coverage(self._claude(5))
        b = summary.permission_coverage(self._claude(5000))
        assert a["cells"] == b["cells"] and a["cells"] < 20

    def test_grants_are_one_cell_and_reasons_come_in_fixed_priority(self):
        cov = summary.permission_coverage(self._claude())
        assert cov["level"] == "partial"
        assert cov["reasons"][0] == "TCC.db unreadable without Full Disk Access"
        assert cov["reasons"] == [
            "TCC.db unreadable without Full Disk Access",
            "managed configuration profile not read",
            "mode can change in-session",
        ]
        assert cov["unknown"] == 3

    def test_full_when_no_fact_is_unknown_and_none_when_all_are(self):
        full = summary.permission_coverage(
            [f("permission_mode", "default"), f("aws_profile", "p", category="credential")]
        )
        assert full["level"] == "full" and full["reasons"] == []
        none = summary.permission_coverage([f("tcc.x", "x", state=Tri.UNKNOWN, reason="r", reader="macos_grants")])
        assert none["level"] == "none"
        assert summary.permission_coverage([])["level"] == "none"

    def test_reader_error_is_an_unknown_cell(self):
        cov = summary.permission_coverage(
            [f("reader", "reader", state=Tri.UNKNOWN, reason="reader_error: RuntimeError")]
        )
        assert cov["level"] == "none" and "reader_error: RuntimeError" in cov["reasons"]


class TestReviewFindingsUnknownIsNotZero:
    """Independent review of T2+T3 (2026-12-02), INV-C: a scope that could not be read has no counts."""

    def test_unreadable_scope_has_no_counts_and_says_why(self):
        scope = "project:~/gone"
        found = [f("settings_file", "settings file", scope=scope, state=Tri.UNKNOWN, reason="project path missing")]
        s = summary.scope_summary(scope, found)
        assert s["counts"] is None and s["rules_unknown_reason"] == "project path missing"
        assert s["notable"] == []

    def test_readable_scope_has_counts_and_no_unknown_reason(self):
        found = rules("Bash(a)") + [f("settings_file", "settings file present")]
        s = summary.scope_summary("user", found)
        assert s["counts"]["allow"] == 1 and s["rules_unknown_reason"] is None

    def test_one_unreadable_file_beside_a_readable_one_keeps_counts_and_flags_them(self):
        scope = "project:/p"
        found = rules("Bash(a)", scope=scope) + [
            f("settings_file", "settings file present", scope=scope),
            f(
                "settings_file",
                "settings file",
                scope=scope,
                state=Tri.UNKNOWN,
                reason="settings file could not be parsed as JSON",
            ),
            f("permission_mode", "not set", scope=scope, state=Tri.NO),
        ]
        s = summary.scope_summary(scope, found)
        assert s["counts"]["allow"] == 1
        assert s["rules_unknown_reason"] == "settings file could not be parsed as JSON"
        assert s["mode"] == {"state": "unknown", "label": None, "reason": "settings file could not be parsed as JSON"}

    def test_a_set_mode_is_known_even_beside_an_unreadable_file(self):
        scope = "project:/p"
        found = [
            f("permission_mode", "plan", scope=scope),
            f(
                "settings_file",
                "settings file",
                scope=scope,
                state=Tri.UNKNOWN,
                reason="settings file could not be read",
            ),
        ]
        assert summary.scope_summary(scope, found)["mode"]["label"] == "plan"

    def test_managed_mode_is_unknown_while_the_profile_is_not_read(self):
        found = [
            f("settings_file", "no settings file", scope="managed", state=Tri.NO),
            f(
                "managed_configuration_profile",
                "p",
                scope="managed",
                state=Tri.UNKNOWN,
                reason="managed configuration profile not read",
            ),
        ]
        s = summary.scope_summary("managed", found)
        assert s["mode"] == {"state": "unknown", "label": None, "reason": "managed configuration profile not read"}
        assert s["sources"]["state"] == "unknown"

    def test_user_scope_with_no_file_is_known_not_set(self):
        s = summary.scope_summary("user", [f("settings_file", "no settings file", state=Tri.NO)])
        assert s["mode"] == {"state": "known-no", "label": "not set", "reason": None}
        assert s["counts"] == {"allow": 0, "ask": 0, "deny": 0, "additional_directories": 0}
