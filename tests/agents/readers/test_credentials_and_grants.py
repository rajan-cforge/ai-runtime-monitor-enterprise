"""credentials_in_reach and macos_grants. INV-A: names and locations, never a value."""

from __future__ import annotations

import dataclasses
import json
import os

from claude_monitoring.agents import findings
from claude_monitoring.agents.model import Tri
from claude_monitoring.agents.readers import credentials_in_reach as cir
from claude_monitoring.agents.readers import macos_grants
from tests.agents.readers.conftest import SECRETS, make_agent

R = cir.READER


def _labels(found, key):
    return sorted(f.label for f in found if f.key == key)


class TestInventory:
    def test_aws_profiles_from_config_and_credentials_headers(self, ctx):
        creds = cir.scan_credentials(ctx)
        aws = sorted((c.kind, c.label, c.location) for c in creds if c.kind.startswith("aws"))
        assert aws == [
            ("aws_credentials_profile", "default", "~/.aws/credentials"),
            ("aws_credentials_profile", "legacy", "~/.aws/credentials"),
            ("aws_profile", "default", "~/.aws/config"),
            ("aws_profile", "prod-admin", "~/.aws/config"),
            ("aws_profile", "sso-dev", "~/.aws/config"),
            ("aws_sso_session", "corp", "~/.aws/config"),
        ]

    def test_identity_comes_from_config_only_and_holds_three_keys(self, ctx):
        by = {(c.kind, c.label): c for c in cir.scan_credentials(ctx)}
        assert by[("aws_profile", "prod-admin")].identity == {
            "role_arn": "arn:aws:iam::123456789012:role/Admin", "sso_account_id": None, "sso_role_name": None
        }  # fmt: skip
        assert by[("aws_profile", "sso-dev")].identity["sso_account_id"] == "210987654321"
        assert by[("aws_profile", "sso-dev")].identity["sso_role_name"] == "Developer"
        assert by[("aws_credentials_profile", "default")].identity == {}

    def test_ssh_private_keys_by_file_name_only(self, ctx):
        creds = cir.scan_credentials(ctx)
        assert sorted(c.label for c in creds if c.kind == "ssh_key") == ["id_ed25519", "lightsail.pem"]

    def test_gcloud_and_agent_auth_files_by_existence(self, ctx):
        kinds = {(c.kind, c.label) for c in cir.scan_credentials(ctx)}
        assert ("gcloud_credential_db", "credentials.db") in kinds
        assert ("gcloud_credential_db", "access_tokens.db") in kinds
        assert ("gcloud_configuration", "default") in kinds and ("gcloud_configuration", "work") in kinds
        assert ("agent_auth_file", "codex auth.json") in kinds
        assert ("agent_auth_file", "openclaw credentials") in kinds
        assert ("agent_auth_file", "claude .credentials.json") in kinds

    def test_credential_id_is_kind_label_location(self, ctx):
        c = next(c for c in cir.scan_credentials(ctx) if c.label == "prod-admin")
        assert c.id == "cred:aws_profile:prod-admin@~/.aws/config"

    def test_empty_home_yields_nothing_and_no_error(self, tmp_path):
        ctx = findings.ReadContext(home=tmp_path, managed_dir=tmp_path / "m")
        assert cir.scan_credentials(ctx) == []

    def test_hostile_profile_name_is_kept_as_data(self, ctx, home):
        (home / ".aws" / "config").write_text("[profile <img src=x onerror=alert(1)>]\nregion = x\n")
        assert "<img src=x onerror=alert(1)>" in [c.label for c in cir.scan_credentials(ctx)]

    def test_unreadable_file_is_reported_as_unknown_finding(self, ctx, home):
        os.chmod(home / ".aws" / "config", 0o000)
        try:
            found = R.read(make_agent("sculptor", kind="app"), dataclasses.replace(ctx, sandboxed={"sculptor": Tri.NO}))
            gaps = [f for f in found if f.key == "credential_source" and f.state is Tri.UNKNOWN]
            assert any("~/.aws/config" in (f.location or "") for f in gaps)
        finally:
            os.chmod(home / ".aws" / "config", 0o600)


class TestReachRule:
    def _read(self, ctx, agent, sandboxed=None):
        return R.read(agent, dataclasses.replace(ctx, sandboxed=sandboxed or {}))

    def test_unsandboxed_app_reaches_everything(self, ctx):
        found = self._read(ctx, make_agent("sculptor", kind="app"), {"sculptor": Tri.NO})
        creds = [f for f in found if f.category == "credential" and f.key != "credential_source"]
        assert creds and all(f.state is Tri.YES and f.basis == "unsandboxed, same user" for f in creds)
        assert "prod-admin" in _labels(found, "aws_profile")

    def test_sandboxed_app_is_unknown_with_reason(self, ctx):
        found = self._read(ctx, make_agent("chatgpt-desktop", kind="app"), {"chatgpt-desktop": Tri.YES})
        creds = [f for f in found if f.category == "credential" and f.key != "credential_source"]
        assert creds and all(f.state is Tri.UNKNOWN and "sandboxed" in f.reason for f in creds)

    def test_app_with_undetermined_sandbox_is_unknown(self, ctx):
        found = self._read(ctx, make_agent("cluely", kind="app"))
        creds = [f for f in found if f.category == "credential" and f.key != "credential_source"]
        assert creds and all(f.state is Tri.UNKNOWN and "sandbox status" in f.reason for f in creds)

    def test_cli_runs_as_user(self, ctx):
        found = self._read(ctx, make_agent("claude-code", kind="cli"))
        f = next(f for f in found if f.key == "aws_profile")
        assert f.state is Tri.YES
        assert f.basis == "CLI runs as user; the agent's own command sandbox is not evaluated"

    def test_extension_and_web_have_no_direct_file_access(self, ctx):
        for agent in (make_agent("claude-in-chrome", kind="extension"), make_agent("web:claude.ai", kind="web")):
            found = self._read(ctx, agent)
            creds = [f for f in found if f.category == "credential" and f.key != "credential_source"]
            assert creds and all(f.state is Tri.UNKNOWN for f in creds), agent.id

    def test_every_finding_names_its_source_and_user_scope(self, ctx):
        for f in self._read(ctx, make_agent("claude-code")):
            assert f.scope == "user" and f.source and f.reader == "credentials_in_reach"


class TestNoCredentialValueAnywhere:
    """INV-A: plant values, run every reader, search every output as bytes."""

    def test_no_planted_value_in_findings_nodes_or_logs(self, ctx, home, caplog):
        (home / ".claude").mkdir(exist_ok=True)
        (home / ".claude" / "settings.json").write_text(json.dumps({
            "permissions": {"allow": [f"Bash(x --token {SECRETS['rule_token']})"]},
            "sandbox": {"credentials": {"C": SECRETS["sandbox_cred_value"]}},
        }))  # fmt: skip
        ctx2 = dataclasses.replace(ctx, process_args={1: ("claude", "--token", SECRETS["argv_token"])}, sandboxed={})
        caplog.set_level("DEBUG")
        blob = b""
        for agent in (make_agent("claude-code"), make_agent("sculptor", kind="app"), make_agent("x", kind="extension")):
            out = findings.run_readers(agent, ctx2)
            blob += json.dumps([f.to_dict() for f in out]).encode() + repr(out).encode()
        nodes = cir.scan_credentials(ctx2)
        blob += json.dumps([n.to_dict() for n in nodes]).encode() + repr(nodes).encode()
        blob += caplog.text.encode()
        for name, value in SECRETS.items():
            assert value.encode() not in blob, name

    def test_credentials_file_values_never_enter_the_parser_output(self, ctx):
        raw = cir._section_headers(ctx.home / ".aws" / "credentials")
        assert raw == ["default", "legacy"]


class TestMacosGrants:
    def test_unreadable_tcc_is_unknown_for_every_grant_never_none(self, ctx):
        found = macos_grants.READER.read(make_agent("sculptor", kind="app"), ctx)
        keys = {f.key for f in found}
        assert {"tcc.full_disk_access", "tcc.accessibility", "tcc.screen_recording", "tcc.automation"} <= keys
        assert all(f.state is Tri.UNKNOWN and f.reason for f in found)

    def test_does_not_apply_to_web_agents(self):
        assert not macos_grants.READER.applies_to(make_agent("web:claude.ai", kind="web"))
