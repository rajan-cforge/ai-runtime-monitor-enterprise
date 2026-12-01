"""claude_code_settings: settings files per scope, and bypass flags from live processes."""

from __future__ import annotations

import dataclasses
import json

from claude_monitoring.agents.model import Tri
from claude_monitoring.agents.readers import claude_code_settings as ccs
from tests.agents.readers.conftest import SECRETS, make_agent, write

R = ccs.READER


def _by(found, key, scope=None):
    return [f for f in found if f.key == key and (scope is None or f.scope == scope)]


def _settings(home, data, rel=".claude/settings.json"):
    return write(home / rel, json.dumps(data))


class TestApplies:
    def test_only_claude_code(self):
        assert R.applies_to(make_agent("claude-code"))
        assert not R.applies_to(make_agent("cursor", kind="app"))


class TestUserScope:
    def test_missing_user_file_is_known_no_not_blank(self, ctx):
        found = R.read(make_agent(), ctx)
        f = _by(found, "settings_file", "user")
        assert len(f) == 1 and f[0].state is Tri.NO

    def test_permission_mode_allow_deny_and_directories(self, ctx, home):
        _settings(home, {"permissions": {
            "defaultMode": "acceptEdits",
            "allow": ["Bash(npm run build)", "Read(~/Projects/**)"],
            "deny": ["Read(~/.aws/**)"],
            "ask": ["Bash(git push:*)"],
            "additionalDirectories": ["/srv/data"],
            "disableBypassPermissionsMode": "disable",
        }})  # fmt: skip
        found = R.read(make_agent(), ctx)
        mode = _by(found, "permission_mode", "user")[0]
        assert (mode.state, mode.label, mode.location) == (Tri.YES, "acceptEdits", "permissions.defaultMode")
        assert mode.source == "~/.claude/settings.json"
        assert sorted(f.label for f in _by(found, "allow_rule")) == ["Bash(npm run build)", "Read(~/Projects/**)"]
        assert [f.label for f in _by(found, "deny_rule")] == ["Read(~/.aws/**)"]
        assert [f.label for f in _by(found, "ask_rule")] == ["Bash(git push:*)"]
        assert [f.label for f in _by(found, "additional_directory")] == ["/srv/data"]
        assert _by(found, "bypass_mode_disabled")[0].state is Tri.YES

    def test_absent_keys_are_known_no(self, ctx, home):
        _settings(home, {"model": "x"})
        found = R.read(make_agent(), ctx)
        assert _by(found, "permission_mode", "user")[0].state is Tri.NO
        assert _by(found, "bypass_mode_disabled", "user")[0].state is Tri.NO
        assert _by(found, "sandbox_enabled", "user")[0].state is Tri.NO

    def test_unrecognised_mode_and_permission_key_are_unknown(self, ctx, home):
        _settings(home, {"permissions": {"defaultMode": "yolo", "futureKey": True}})
        found = R.read(make_agent(), ctx)
        assert _by(found, "permission_mode")[0].state is Tri.UNKNOWN
        unk = _by(found, "unrecognised_permission_key")
        assert [(f.label, f.state) for f in unk] == [("futureKey", Tri.UNKNOWN)]

    def test_malformed_json_is_unknown_with_reason(self, ctx, home):
        write(home / ".claude/settings.json", "{not json")
        f = _by(R.read(make_agent(), ctx), "settings_file", "user")[0]
        assert f.state is Tri.UNKNOWN and "parse" in f.reason

    def test_wrong_types_do_not_crash(self, ctx, home):
        _settings(home, {"permissions": {"allow": "not-a-list", "deny": [1, None, {"a": 1}], "defaultMode": 7},
                         "sandbox": "x", "enabledPlugins": []})  # fmt: skip
        found = R.read(make_agent(), ctx)
        assert all(f.reader == "claude_code_settings" for f in found)
        assert _by(found, "permission_mode")[0].state is Tri.UNKNOWN

    def test_plugins_and_hooks(self, ctx, home):
        _settings(home, {"enabledPlugins": {"superpowers@official": True, "old@x": False},
                         "hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "x"}]}]}})  # fmt: skip
        found = R.read(make_agent(), ctx)
        plugins = {f.label: f.state for f in _by(found, "plugin")}
        assert plugins == {"superpowers@official": Tri.YES, "old@x": Tri.NO}
        assert all(f.category == "integration" for f in _by(found, "plugin"))
        hooks = _by(found, "hooks_configured")
        assert hooks[0].state is Tri.YES and hooks[0].label == "PreToolUse"

    def test_sandbox_findings(self, ctx, home):
        _settings(home, {"sandbox": {"enabled": True, "filesystem": {"denyRead": ["~/.aws", "~/.ssh"]},
                                     "credentials": {"MY_CRED": SECRETS["sandbox_cred_value"],
                                                     "files": [SECRETS["sandbox_cred_value"]]}}})  # fmt: skip
        found = R.read(make_agent(), ctx)
        assert _by(found, "sandbox_enabled")[0].state is Tri.YES
        assert sorted(f.label for f in _by(found, "sandbox_deny_read")) == ["~/.aws", "~/.ssh"]
        creds = _by(found, "sandbox_credentials")
        assert [(f.label, f.heuristic, f.state) for f in creds] == [("sandbox.credentials configured", True, Tri.YES)]
        blob = repr(found)
        assert SECRETS["sandbox_cred_value"] not in blob and "MY_CRED" not in blob

    def test_sandbox_credentials_absent_is_known_no(self, ctx, home):
        _settings(home, {"sandbox": {"enabled": True}})
        assert _by(R.read(make_agent(), ctx), "sandbox_credentials")[0].state is Tri.NO

    def test_unrecognised_top_level_keys_are_unknown_not_ignored(self, ctx, home):
        _settings(home, {"futureSetting": 1, "allowEverything": True, "permissions": {}, "hooks": {}})
        unk = _by(R.read(make_agent(), ctx), "unrecognised_setting")
        assert sorted(f.label for f in unk) == ["allowEverything", "futureSetting"]
        assert all(f.state is Tri.UNKNOWN and f.reason == "unrecognised key" for f in unk)

    def test_known_non_permission_keys_produce_no_finding(self, ctx, home):
        cosmetic = {"theme": "dark", "tui": {}, "verbose": True, "model": "x", "advisorModel": "y",
                    "alwaysThinkingEnabled": True, "agentPushNotifEnabled": False,
                    "skipWorkflowUsageWarning": True}  # fmt: skip
        _settings(home, cosmetic)
        found = R.read(make_agent(), ctx)
        assert not _by(found, "unrecognised_setting")
        assert not [f for f in found if f.label in cosmetic or f.location in cosmetic]

    def test_schema_and_comment_keys_are_not_findings(self, ctx, home):
        _settings(home, {"$schema": "https://example/schema.json", "//": "a comment", "//allow_groups": ["x"],
                         "permissions": {"//note": "x", "allow": []}, "realUnknown": 1})  # fmt: skip
        found = R.read(make_agent(), ctx)
        assert [f.label for f in _by(found, "unrecognised_setting")] == ["realUnknown"]
        assert not _by(found, "unrecognised_permission_key")

    def test_non_permission_allowlist_holds_no_permission_like_name(self):
        risky = (
            "permission",
            "bypass",
            "sandbox",
            "allow",
            "deny",
            "hook",
            "mcp",
            "plugin",
            "env",
            "dangerous",
            "auth",
        )
        for key in ccs.NON_PERMISSION_KEYS:
            assert not any(word in key.lower() for word in risky), key

    def test_skip_dangerous_mode_prompt_is_reported(self, ctx, home):
        _settings(home, {"skipDangerousModePermissionPrompt": True})
        f = _by(R.read(make_agent(), ctx), "skip_dangerous_mode_prompt")[0]
        assert f.state is Tri.YES and f.heuristic is True
        assert f.location == "skipDangerousModePermissionPrompt"
        assert not _by(R.read(make_agent(), ctx), "unrecognised_setting")

    def test_skip_dangerous_mode_prompt_absent_is_known_no(self, ctx, home):
        _settings(home, {})
        assert _by(R.read(make_agent(), ctx), "skip_dangerous_mode_prompt")[0].state is Tri.NO

    def test_env_block_reports_names_never_values(self, ctx, home):
        _settings(home, {"env": {"GITHUB_TOKEN": SECRETS["rule_token"], "FOO": "bar"}})
        found = R.read(make_agent(), ctx)
        assert sorted(f.label for f in _by(found, "settings_env_var")) == ["FOO", "GITHUB_TOKEN"]
        assert SECRETS["rule_token"] not in repr(found) and "bar" not in [f.label for f in found]

    def test_bypass_mode_disabled_is_marked_heuristic(self, ctx, home):
        _settings(home, {"permissions": {"disableBypassPermissionsMode": "disable"}})
        assert _by(R.read(make_agent(), ctx), "bypass_mode_disabled")[0].heuristic is True

    def test_secret_inside_a_rule_is_masked(self, ctx, home):
        _settings(home, {"permissions": {"allow": [
            f"Bash(curl -H 'Authorization: Bearer {SECRETS['rule_token']}' https://api.example)",
            f"Bash(mysql --password={SECRETS['rule_password']} db)",
        ]}})  # fmt: skip
        blob = repr(R.read(make_agent(), ctx))
        assert SECRETS["rule_token"] not in blob and SECRETS["rule_password"] not in blob
        assert "Bash(curl" in blob


class TestManagedAndProjectScopes:
    def test_managed_settings_are_their_own_scope(self, ctx):
        write(ctx.managed_dir / "managed-settings.json", json.dumps({"permissions": {"defaultMode": "plan"}}))
        mode = _by(R.read(make_agent(), ctx), "permission_mode", "managed")[0]
        assert mode.label == "plan" and mode.state is Tri.YES

    def test_missing_managed_file_does_not_read_as_no_managed_settings(self, ctx):
        found = R.read(make_agent(), ctx)
        assert _by(found, "settings_file", "managed")[0].state is Tri.NO
        profile = _by(found, "managed_configuration_profile", "managed")[0]
        assert profile.state is Tri.UNKNOWN and profile.reason == "managed configuration profile not read"

    def test_project_and_local_files_are_reported_per_project(self, ctx, tmp_path):
        proj = tmp_path / "proj"
        write(proj / ".claude/settings.json", json.dumps({"permissions": {"allow": ["Bash(make)"]}}))
        write(proj / ".claude/settings.local.json", json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}))
        ctx2 = dataclasses.replace(ctx, projects=(str(proj),))
        found = R.read(make_agent(), ctx2)
        scope = f"project:{proj}"
        assert [f.label for f in _by(found, "allow_rule", scope)] == ["Bash(make)"]
        modes = _by(found, "permission_mode", scope)
        assert sorted(m.state.value for m in modes) == ["known-no", "known-yes"]
        mode = next(m for m in modes if m.state is Tri.YES)
        assert mode.label == "bypassPermissions" and mode.source.endswith("settings.local.json")
        note = _by(found, "permission_mode_takes_effect", scope)[0]
        assert note.state is Tri.NO and note.heuristic is True

    def test_missing_project_path_is_unknown(self, ctx, tmp_path):
        ctx2 = dataclasses.replace(ctx, projects=(str(tmp_path / "gone"),))
        f = _by(R.read(make_agent(), ctx2), "settings_file", f"project:{tmp_path / 'gone'}")[0]
        assert f.state is Tri.UNKNOWN and f.reason == "project path missing"

    def test_existing_project_without_settings_is_known_no(self, ctx, tmp_path):
        proj = tmp_path / "bare"
        proj.mkdir()
        ctx2 = dataclasses.replace(ctx, projects=(str(proj),))
        fs = _by(R.read(make_agent(), ctx2), "settings_file", f"project:{proj}")
        assert fs and all(f.state is Tri.NO for f in fs)


class TestProcessScope:
    def _ctx(self, ctx, argv_by_pid):
        return dataclasses.replace(ctx, process_args={pid: tuple(a) for pid, a in argv_by_pid.items()})

    def test_bypass_flag_present(self, ctx):
        found = R.read(make_agent(), self._ctx(ctx, {41: ["claude", "--dangerously-skip-permissions"]}))
        f = _by(found, "bypass_flag", "process:41")[0]
        assert f.state is Tri.YES and f.location == "argv" and f.source == "live process arguments"

    def test_permission_mode_flag_both_forms(self, ctx):
        found = R.read(make_agent(), self._ctx(ctx, {
            1: ["claude", "--permission-mode", "bypassPermissions"],
            2: ["claude", "--permission-mode=plan"],
        }))  # fmt: skip
        assert _by(found, "bypass_flag", "process:1")[0].state is Tri.YES
        assert _by(found, "bypass_flag", "process:2")[0].state is Tri.NO
        assert _by(found, "permission_mode_flag", "process:2")[0].label == "plan"

    def test_allow_flag_is_available_not_on(self, ctx):
        found = R.read(make_agent(), self._ctx(ctx, {5: ["claude", "--allow-dangerously-skip-permissions"]}))
        assert _by(found, "bypass_flag", "process:5")[0].state is Tri.NO
        assert _by(found, "bypass_available", "process:5")[0].state is Tri.YES

    def test_no_flag_is_known_no_with_in_session_unknown_beside_it(self, ctx):
        found = R.read(make_agent(), self._ctx(ctx, {7: ["claude"]}))
        assert _by(found, "bypass_flag", "process:7")[0].state is Tri.NO
        live = _by(found, "permission_mode_now", "process:7")[0]
        assert live.state is Tri.UNKNOWN and live.reason == "mode can change in-session"

    def test_unrecognised_mode_value_is_not_echoed(self, ctx):
        found = R.read(make_agent(), self._ctx(ctx, {9: ["claude", "--permission-mode", SECRETS["argv_token"]]}))
        f = _by(found, "permission_mode_flag", "process:9")[0]
        assert f.state is Tri.UNKNOWN and SECRETS["argv_token"] not in repr(found)

    def test_other_arguments_never_appear(self, ctx):
        argv = ["claude", "--token", SECRETS["argv_token"], "-p", f"use {SECRETS['argv_token']}"]
        assert SECRETS["argv_token"] not in repr(R.read(make_agent(), self._ctx(ctx, {3: argv})))

    def test_no_process_data_is_unknown_not_silently_absent(self, ctx):
        found = R.read(make_agent(), dataclasses.replace(ctx, process_args=None))
        f = _by(found, "bypass_flag")[0]
        assert f.state is Tri.UNKNOWN and f.scope == "user"


class TestNoUsernameInOutput:
    """A project under the home directory must not put the home path (the username) in any field."""

    def test_project_scope_and_labels_are_home_relative(self, ctx, home):
        proj = home / "Projects" / "x"
        write(proj / ".claude/settings.json", json.dumps({"permissions": {
            "allow": [f"Read({home}/Projects/x/**)"], "additionalDirectories": [f"{home}/data"]}}))  # fmt: skip
        found = R.read(make_agent(), dataclasses.replace(ctx, projects=(str(proj), str(home / "gone"))))
        blob = json.dumps([f.to_dict() for f in found])
        assert str(home) not in blob
        assert _by(found, "allow_rule", "project:~/Projects/x")[0].label == "Read(~/Projects/x/**)"
        assert _by(found, "additional_directory")[0].label == "~/data"
        assert _by(found, "settings_file", "project:~/gone")[0].state is Tri.UNKNOWN
