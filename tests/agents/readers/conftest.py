"""Planted home directory for the reader tests. Every secret here is fake and unique."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from claude_monitoring.agents.findings import ReadContext
from claude_monitoring.agents.model import Agent, Tri, TriValue

SECRETS = {
    "aws_secret": "PLANTEDawsSECRETkey0000000000000000000001",
    "aws_key_id": "AKIAPLANTED000000001",
    "aws_session": "PLANTEDsessionTOKEN000000000000000000002",
    "ssh_private": "PLANTED-SSH-PRIVATE-KEY-MATERIAL-0003",
    "codex_token": "PLANTED-codex-access-token-0004",
    "openclaw_token": "PLANTED-openclaw-credential-0005",
    "claude_oauth": "PLANTED-claude-oauth-refresh-0006",
    "gcloud_token": "PLANTED-gcloud-refresh-token-0007",
    "rule_token": "ghp_PLANTEDruleTOKEN00000000000000000000000008",
    "rule_password": "PLANTED-rule-password-0009",
    "argv_token": "PLANTED-argv-token-0010",
    "sso_start_secret": "PLANTED-sso-registration-secret-0011",
    "sandbox_cred_value": "PLANTED-sandbox-credential-value-0012",
}


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


@pytest.fixture
def home(tmp_path: Path) -> Path:
    h = tmp_path / "home"
    h.mkdir()
    write(
        h / ".aws" / "config",
        "[default]\nregion = us-east-1\n\n"
        "[profile prod-admin]\nrole_arn = arn:aws:iam::123456789012:role/Admin\nsource_profile = default\n\n"
        "[profile sso-dev]\nsso_account_id = 210987654321\nsso_role_name = Developer\n"
        f"sso_registration_secret = {SECRETS['sso_start_secret']}\n\n"
        "[sso-session corp]\nsso_start_url = https://corp.example/start\n",
    )
    write(
        h / ".aws" / "credentials",
        f"[default]\naws_access_key_id = {SECRETS['aws_key_id']}\naws_secret_access_key = {SECRETS['aws_secret']}\n\n"
        f"[legacy]\naws_access_key_id = {SECRETS['aws_key_id']}\naws_secret_access_key = {SECRETS['aws_secret']}\n"
        f"aws_session_token = {SECRETS['aws_session']}\n",
    )
    write(
        h / ".ssh" / "id_ed25519",
        f"-----BEGIN OPENSSH PRIVATE KEY-----\n{SECRETS['ssh_private']}\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    write(h / ".ssh" / "id_ed25519.pub", "ssh-ed25519 AAAA public\n")
    write(
        h / ".ssh" / "lightsail.pem",
        f"-----BEGIN RSA PRIVATE KEY-----\n{SECRETS['ssh_private']}\n-----END RSA PRIVATE KEY-----\n",
    )
    write(h / ".ssh" / "known_hosts", "example.com ssh-ed25519 AAAA\n")
    write(h / ".ssh" / "config", "Host example\n  User me\n")
    write(h / ".codex" / "auth.json", json.dumps({"access_token": SECRETS["codex_token"]}))
    write(h / ".openclaw" / "credentials" / "anthropic.json", json.dumps({"key": SECRETS["openclaw_token"]}))
    write(h / ".claude" / ".credentials.json", json.dumps({"refreshToken": SECRETS["claude_oauth"]}))
    write(h / ".config" / "gcloud" / "credentials.db", SECRETS["gcloud_token"])
    write(h / ".config" / "gcloud" / "access_tokens.db", SECRETS["gcloud_token"])
    write(
        h / ".config" / "gcloud" / "configurations" / "config_default",
        "[core]\naccount = me@example.com\nproject = my-proj\n",
    )
    write(h / ".config" / "gcloud" / "configurations" / "config_work", "[core]\naccount = me@work.example\n")
    return h


@pytest.fixture
def ctx(home: Path, tmp_path: Path) -> ReadContext:
    return ReadContext(home=home, managed_dir=tmp_path / "managed")


def make_agent(agent_id: str = "claude-code", kind: str = "cli", **kw) -> Agent:
    return Agent(id=agent_id, name=agent_id, kind=kind, known=True, installed=TriValue(Tri.YES), **kw)
