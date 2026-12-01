"""T4 skeleton — the two endpoints, the page, and the CLI."""

from __future__ import annotations

import io
import json
import re
from importlib import resources

import pytest

from claude_monitoring.agents import api, registry, runstate
from claude_monitoring.agents import cli as agents_cli
from claude_monitoring.agents.runstate import ProcessInfo

HOSTILE = "ai.openai.<img src=x onerror=alert(1)>\"'`${7*7}"
ARGV_SECRET = "PLANTED-ARGV-SECRET-41c7"


class FakeHandler:
    """Records what a BaseHTTPRequestHandler would send."""

    def __init__(self, authed: bool = True) -> None:
        self.authed = authed
        self.status: int | None = None
        self.sent_headers: dict[str, str] = {}
        self.wfile = io.BytesIO()

    OPEN = frozenset({"/agents", "/agents.js", "/agents.css"})

    def _check_auth(self, path, params) -> bool:
        return self.authed or path in self.OPEN

    def send_response(self, status: int) -> None:
        self.status = status

    def send_header(self, key: str, value) -> None:
        self.sent_headers[key] = str(value)

    def end_headers(self) -> None:
        pass

    @property
    def body(self) -> bytes:
        return self.wfile.getvalue()

    @property
    def json(self) -> dict:
        return json.loads(self.body)


@pytest.fixture
def collected(populated):
    """Planted machine + one running Claude Code with a secret in its argv + one hostile label."""
    from tests.agents.conftest import make_launch_agent

    make_launch_agent(populated.home / "Library" / "LaunchAgents", HOSTILE, ["/bin/true"])
    agents = registry.discover_agents(populated)
    exe = str(populated.home / ".local/share/claude/versions/2.1.333")
    procs = [ProcessInfo(10, 1, "2.1.333", exe, (exe, "--token", ARGV_SECRET))]
    states = runstate.compute_run_states(agents, procs, populated, self_pid=999_999, launchd_pids={}, vigil_pids=[])
    return api.Collected(agents, states, populated)


@pytest.fixture
def patched(collected, monkeypatch):
    monkeypatch.setattr(api, "collect", lambda: collected)
    return collected


class TestListPayload:
    def test_shape_and_schema_version(self, collected):
        payload = api.build_list(collected)
        assert payload["schema_version"] == 1
        assert payload["window"] == "7d"
        assert {"generated_at", "agents", "credentials", "mcp_servers", "unattributed", "status"} <= set(payload)
        row = next(a for a in payload["agents"] if a["id"] == "claude-code")
        assert row["run_state"]["state"] == "running" and row["run_state"]["join"] == "exact"
        assert row["run_state"]["process_count"] == 1
        assert row["version"] == {"state": "known-yes", "value": "2.1.333", "reason": None}

    def test_every_agent_has_all_four_coverage_cells(self, collected):
        for row in api.build_list(collected)["agents"]:
            assert set(row["coverage"]) == {"inventory", "permissions", "integrations", "actions"}
            for cell in row["coverage"].values():
                assert cell["level"] in ("full", "partial", "none")
                if cell["level"] != "full":
                    assert cell["reason"], row["id"]

    def test_unbuilt_sections_say_unknown_with_reason_not_empty(self, collected):
        """INV-C: an empty list must not read as 'no credentials'."""
        payload = api.build_list(collected)
        for section in ("permissions", "credentials", "mcp_servers", "actions", "touched"):
            assert payload["status"][section]["state"] == "unknown"
            assert payload["status"][section]["reason"]

    def test_unknown_version_is_tri_state_not_null(self, populated):
        import sqlite3

        c = sqlite3.connect(":memory:")
        c.execute("CREATE TABLE browser_sessions (id INTEGER PRIMARY KEY, service TEXT NOT NULL, visit_time TEXT)")
        c.execute("INSERT INTO browser_sessions (service, visit_time) VALUES ('Claude Web', 'x')")
        agents = registry.discover_agents(populated, c)
        procs = [ProcessInfo(1, 0, "launchd", "/sbin/launchd", ("/sbin/launchd",), same_user=False)]
        states = runstate.compute_run_states(agents, procs, populated, self_pid=999_999, launchd_pids={}, vigil_pids=[])
        row = next(
            a for a in api.build_list(api.Collected(agents, states, populated))["agents"] if a["id"] == "web:claude.ai"
        )
        assert row["version"]["state"] == "unknown" and row["version"]["reason"]
        assert row["run_state"]["state"] == "unknown" and row["run_state"]["reason"]

    def test_argv_secret_and_home_path_never_serialised(self, collected):
        blob = json.dumps(api.build_list(collected)) + json.dumps(api.build_detail("claude-code", collected))
        assert ARGV_SECRET not in blob
        assert str(collected.ctx.home) not in blob

    def test_hostile_name_round_trips_as_plain_data(self, collected):
        payload = json.loads(json.dumps(api.build_list(collected)))
        assert f"launchd:{HOSTILE}" in {a["id"] for a in payload["agents"]}


class TestDetailPayload:
    def test_detail_carries_components_and_processes(self, collected):
        detail = api.build_detail("claude-code", collected)
        assert detail["schema_version"] == 1 and detail["id"] == "claude-code"
        assert detail["run_state"]["processes"] == [
            {"pid": 10, "exe": "~/.local/share/claude/versions/2.1.333", "via": "exe"}
        ]
        assert any(c["kind"] == "cli" for c in detail["components"])
        for key in ("permissions", "credentials", "mcp_servers", "actions"):
            assert detail["status"][key]["state"] == "unknown" and detail["status"][key]["reason"]

    def test_alias_resolves_and_reports_canonical_id(self, collected):
        assert api.build_detail("app:com.cluely.app", collected)["id"] == "cluely"

    def test_unknown_id_is_none(self, collected):
        assert api.build_detail("../../etc/passwd", collected) is None


class TestDispatch:
    PAGE_HEADERS = {
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
    }

    def test_page_is_served_without_a_token_with_strict_headers(self, patched):
        h = FakeHandler(authed=False)
        api.dispatch(h, "/agents", {})
        assert h.status == 200 and h.sent_headers["Content-Type"].startswith("text/html")
        csp = h.sent_headers["Content-Security-Policy"]
        for directive in (
            "default-src 'none'",
            "script-src 'self'",
            "style-src 'self'",
            "connect-src 'self'",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
        ):
            assert directive in csp
        assert "unsafe" not in csp
        for key, value in self.PAGE_HEADERS.items():
            assert h.sent_headers[key] == value

    @pytest.mark.parametrize(("path", "ctype"), [("/agents.js", "text/javascript"), ("/agents.css", "text/css")])
    def test_static_assets(self, patched, path, ctype):
        h = FakeHandler(authed=False)
        api.dispatch(h, path, {})
        assert h.status == 200 and h.sent_headers["Content-Type"].startswith(ctype)
        assert h.sent_headers["Cache-Control"] == "no-store"

    def test_unknown_static_path_is_404(self, patched):
        h = FakeHandler()
        api.dispatch(h, "/agents.html.bak", {})
        assert h.status == 404

    def test_static_page_is_refused_if_the_handler_does_not_allow_it(self, patched):
        """The page is open only because the handler's allowlist says so, not by assumption."""
        h = FakeHandler(authed=False)
        h.OPEN = frozenset()
        api.dispatch(h, "/agents", {})
        assert h.status == 401 and b"token-form" not in h.body

    @pytest.mark.parametrize("path", ["/api/agents", "/api/agents/claude-code"])
    def test_api_requires_auth(self, patched, path):
        h = FakeHandler(authed=False)
        api.dispatch(h, path, {})
        assert h.status == 401
        assert "agents" not in h.json

    def test_api_list_ok_and_not_cors_open(self, patched):
        h = FakeHandler()
        api.dispatch(h, "/api/agents", {})
        assert h.status == 200 and h.json["schema_version"] == 1
        assert h.sent_headers["Cache-Control"] == "no-store"
        assert "Access-Control-Allow-Origin" not in h.sent_headers

    def test_api_detail_alias_url_encoded(self, patched):
        h = FakeHandler()
        api.dispatch(h, "/api/agents/app%3Acom.cluely.app", {})
        assert h.status == 200 and h.json["id"] == "cluely"

    def test_api_detail_unknown_is_404_without_echoing_input(self, patched):
        h = FakeHandler()
        api.dispatch(h, "/api/agents/%3Cscript%3E", {})
        assert h.status == 404 and b"script" not in h.body

    def test_internal_error_is_generic_500(self, monkeypatch):
        def boom():
            raise RuntimeError("secret-internal-detail /Users/someone")

        monkeypatch.setattr(api, "collect", boom)
        h = FakeHandler()
        api.dispatch(h, "/api/agents", {})
        assert h.status == 500 and b"secret-internal-detail" not in h.body


class TestPageCannotExecuteData:
    """INV-B, static half: the shipped page has no HTML-injection sink."""

    @staticmethod
    def _asset(name: str) -> str:
        return resources.files("claude_monitoring").joinpath("web", name).read_text()

    def test_script_has_no_injection_sinks(self):
        js = self._asset("agents.js")
        for sink in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "setAttribute('on",
            'setAttribute("on',
            "srcdoc",
            "javascript:",
        ):
            assert sink not in js, sink

    def test_token_is_never_persisted_or_put_in_a_url(self):
        js = self._asset("agents.js")
        assert "localStorage" not in js and "document.cookie" not in js
        assert "token=" not in js and "?token" not in js
        assert "Authorization" in js and "sessionStorage" in js

    def test_html_has_no_inline_script_style_or_handlers(self):
        html = self._asset("agents.html")
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html)
        assert "<style" not in html and " style=" not in html
        assert not re.search(r"\son[a-z]+\s*=", html)

    def test_page_shows_token_field_and_three_views(self):
        html = self._asset("agents.html")
        for needle in ('id="token-form"', 'id="view-list"', 'id="view-agent"', 'id="view-coverage"', 'href="/legacy"'):
            assert needle in html


class TestCli:
    def test_json_list(self, patched, capsys):
        assert agents_cli.main(["--json"]) == 0
        out = json.loads(capsys.readouterr().out)
        assert out["schema_version"] == 1 and any(a["id"] == "claude-code" for a in out["agents"])

    def test_text_list_has_one_row_per_agent_and_no_blank_state(self, patched, capsys):
        assert agents_cli.main([]) == 0
        out = capsys.readouterr().out
        assert "claude-code" in out and "running" in out
        assert "unknown (" in out  # an unknown state prints its reason

    def test_detail_json_and_unknown_id_exit_code(self, patched, capsys):
        assert agents_cli.main(["cluely", "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["id"] == "cluely"
        assert agents_cli.main(["no-such-agent"]) == 2

    def test_secret_not_printed(self, patched, capsys):
        agents_cli.main([])
        agents_cli.main(["claude-code"])
        assert ARGV_SECRET not in capsys.readouterr().out


class TestThroughRealHandler:
    """The route is wired into DashboardHandler and auth is enforced there."""

    @pytest.fixture
    def server(self, tmp_path, monkeypatch, patched):
        import threading
        from http.server import HTTPServer
        from unittest.mock import patch

        from claude_monitoring.db import init_db

        db_path = tmp_path / "t.db"
        init_db(db_path).close()
        monkeypatch.delenv("DISABLE_DASHBOARD_AUTH", raising=False)
        with (
            patch("claude_monitoring.config.get_db_path", return_value=db_path),
            patch("claude_monitoring.db.get_db_path", return_value=db_path),
            patch("claude_monitoring.security.verify_token", side_effect=lambda t, expected=None: t == "good-token"),
        ):
            from claude_monitoring.monitor import DashboardHandler

            httpd = HTTPServer(("127.0.0.1", 0), DashboardHandler)
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            yield f"http://127.0.0.1:{httpd.server_address[1]}"
            httpd.shutdown()

    @staticmethod
    def _get(url, token=None):
        from urllib.error import HTTPError
        from urllib.request import Request, urlopen

        req = Request(url, headers={"Authorization": f"Bearer {token}"} if token else {})
        try:
            with urlopen(req, timeout=10) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except HTTPError as err:
            return err.code, dict(err.headers), err.read()

    def test_page_open_api_closed_then_open_with_token(self, server):
        status, headers, body = self._get(server + "/agents")
        assert status == 200 and b'id="token-form"' in body
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]

        for path in ("/api/agents", "/api/agents/claude-code"):
            assert self._get(server + path)[0] == 401
            assert self._get(server + path, "wrong")[0] == 401

        status, headers, body = self._get(server + "/api/agents", "good-token")
        assert status == 200 and headers["Cache-Control"] == "no-store"
        assert json.loads(body)["schema_version"] == 1
        status, _, body = self._get(server + "/api/agents/claude-code", "good-token")
        assert status == 200 and json.loads(body)["id"] == "claude-code"

    def test_html_suffix_cannot_bypass_auth(self, server):
        """The handler exempts any path ending in .html; an API path must never inherit that."""
        for path in ("/api/agents/claude-code.html", "/api/agents/x.html", "/api/agents/.html"):
            status, _, body = self._get(server + path)
            assert status == 401, path
            assert b"schema_version" not in body

    def test_old_dashboard_and_other_routes_are_untouched(self, server):
        status, _, body = self._get(server + "/")
        assert status == 200 and b"<html" in body.lower()
        assert self._get(server + "/api/stats")[0] == 401


# ---------------------------------------------------------------------------
# Readers wired into the API (track T2 through T4)
# ---------------------------------------------------------------------------

WIRED_SECRETS = {
    "aws_secret": "PLANTEDwiredAWSsecret00000000000000000001",
    "aws_key_id": "AKIAPLANTEDWIRED0002",
    "codex": "PLANTED-wired-codex-token-0003",
    "rule": "ghp_PLANTEDwiredRULE000000000000000000000004",
    "env_value": "PLANTED-wired-env-value-0005",
    "argv": "PLANTED-wired-argv-0006",
    "ssh": "PLANTED-wired-ssh-material-0007",
}


@pytest.fixture
def wired(populated, tmp_path):
    """The planted machine with planted credentials and settings, run through the real readers."""
    from claude_monitoring.agents.findings import ReadContext
    from claude_monitoring.agents.model import Tri

    home = populated.home
    (home / ".aws").mkdir()
    (home / ".aws" / "config").write_text(
        "[default]\nregion = x\n[profile prod-admin]\nrole_arn = arn:aws:iam::123456789012:role/Admin\n"
    )
    (home / ".aws" / "credentials").write_text(
        f"[default]\naws_access_key_id = {WIRED_SECRETS['aws_key_id']}\naws_secret_access_key = {WIRED_SECRETS['aws_secret']}\n"
    )
    (home / ".ssh").mkdir()
    (home / ".ssh" / "id_ed25519").write_text(f"-----BEGIN OPENSSH PRIVATE KEY-----\n{WIRED_SECRETS['ssh']}\n")
    (home / ".codex" / "auth.json").write_text(json.dumps({"access_token": WIRED_SECRETS["codex"]}))
    (home / ".claude").mkdir(exist_ok=True)
    (home / ".claude" / "settings.json").write_text(json.dumps({
        "permissions": {"defaultMode": "acceptEdits", "deny": ["Read(~/.aws/**)"],
                        "allow": [f"Bash(gh api -H 'Authorization: Bearer {WIRED_SECRETS['rule']}')"]},
        "enabledPlugins": {"superpowers@official": True},
        "env": {"GITHUB_TOKEN": WIRED_SECRETS["env_value"]},
        "theme": "dark",
    }))  # fmt: skip
    project = home / "Projects" / "x"
    (project / ".claude").mkdir(parents=True)
    (project / ".claude" / "settings.local.json").write_text(json.dumps({"permissions": {"defaultMode": "plan"}}))

    agents = registry.discover_agents(populated)
    exe = str(home / ".local/share/claude/versions/2.1.333")
    procs = [
        ProcessInfo(1, 0, "launchd", "/sbin/launchd", ("/sbin/launchd",), same_user=False),
        ProcessInfo(10, 1, "2.1.333", exe, (exe, "--dangerously-skip-permissions", "--token", WIRED_SECRETS["argv"])),
        ProcessInfo(11, 1, "2.1.333", exe, (exe,)),
    ]
    states = runstate.compute_run_states(agents, procs, populated, self_pid=999_999, launchd_pids={}, vigil_pids=[])
    read_ctx = ReadContext(
        home=home, managed_dir=tmp_path / "managed", sandboxed={"sculptor": Tri.NO, "chatgpt-desktop": Tri.YES}
    )
    return api.assemble(
        agents, states, populated, read_ctx,
        projects={"claude-code": (str(project), str(home / "gone"))},
        process_args={"claude-code": {10: procs[1].cmdline, 11: procs[2].cmdline}},
    )  # fmt: skip


class TestP2ThroughTheApi:
    def _perm(self, detail, key, scope=None):
        return [p for p in detail["permissions"] if p["key"] == key and (scope is None or p["scope"] == scope)]

    def test_claude_code_permissions_by_scope(self, wired):
        d = api.build_detail("claude-code", wired)
        assert self._perm(d, "permission_mode", "user")[0]["label"] == "acceptEdits"
        assert self._perm(d, "deny_rule", "user")[0]["label"] == "Read(~/.aws/**)"
        project_modes = [
            p for p in self._perm(d, "permission_mode", "project:~/Projects/x") if p["state"] == "known-yes"
        ]
        assert [p["label"] for p in project_modes] == ["plan"]
        assert self._perm(d, "settings_file", "project:~/gone")[0]["reason"] == "project path missing"
        assert self._perm(d, "bypass_flag", "process:10")[0]["state"] == "known-yes"
        assert self._perm(d, "bypass_flag", "process:11")[0]["state"] == "known-no"
        assert self._perm(d, "permission_mode_now", "process:11")[0]["reason"] == "mode can change in-session"
        assert self._perm(d, "managed_configuration_profile", "managed")[0]["state"] == "unknown"
        assert [p["label"] for p in d["plugins"]] == ["superpowers@official"]
        assert not self._perm(d, "unrecognised_setting")

    def test_coverage_is_partial_with_the_reason_beside_it(self, wired):
        cov = api.build_detail("claude-code", wired)["coverage"]["permissions"]
        assert cov["level"] == "partial" and cov["unknown"] > 0 and cov["cells"] > cov["unknown"]
        assert "TCC.db unreadable without Full Disk Access" in cov["reason"]

    def test_credentials_are_shared_nodes_with_edges(self, wired):
        payload = api.build_list(wired)
        node = next(c for c in payload["credentials"] if c["label"] == "prod-admin")
        assert node["id"] == "cred:aws_profile:prod-admin@~/.aws/config"
        assert node["identity"]["role_arn"] == "arn:aws:iam::123456789012:role/Admin"
        edges = {e["agent_id"]: e for e in node["edges"]}
        assert edges["claude-code"]["reach"]["state"] == "known-yes"
        assert edges["claude-code"]["reach"]["basis"].startswith("CLI runs as user")
        assert edges["sculptor"]["reach"] == {"state": "known-yes", "basis": "unsandboxed, same user", "reason": None}
        assert edges["chatgpt-desktop"]["reach"]["state"] == "unknown"
        assert edges["cluely"]["reach"]["reason"] == "sandbox status of this app was not determined"
        assert all(e["touched"]["state"] == "unknown" and e["touched"]["reason"] for e in node["edges"])
        assert "credentials" not in payload["status"] and "permissions" not in payload["status"]

    def test_detail_references_nodes_by_id_and_lists_who_else_reaches_them(self, wired):
        d = api.build_detail("claude-code", wired)
        cid = "cred:aws_profile:prod-admin@~/.aws/config"
        assert cid in {e["credential_id"] for e in d["credentials"]}
        shared = d["entities"]["credentials"][cid]["shared_with"]
        assert "sculptor" in shared and "claude-code" not in shared and "chatgpt-desktop" not in shared
        assert set(d["entities"]["credentials"]) == {e["credential_id"] for e in d["credentials"]}

    def test_every_other_agent_shows_credentials_and_unknown_grants(self, wired):
        d = api.build_detail("sculptor", wired)
        assert d["credentials"] and d["coverage"]["permissions"]["level"] == "partial"
        assert {p["key"] for p in d["permissions"]} >= {"tcc.full_disk_access", "tcc.screen_recording"}
        assert all(p["state"] == "unknown" and p["reason"] for p in d["permissions"])

    def test_list_counts(self, wired):
        rows = {a["id"]: a for a in api.build_list(wired)["agents"]}
        assert rows["claude-code"]["counts"]["credentials_in_reach"] == len(wired.credentials)
        assert rows["chatgpt-desktop"]["counts"]["credentials_in_reach"] == 0

    def test_no_planted_value_in_either_response_or_logs(self, wired, caplog):
        """INV-A through the API: search both responses, for every agent, as bytes."""
        caplog.set_level("DEBUG")
        blob = json.dumps(api.build_list(wired)).encode()
        for agent in wired.agents:
            blob += json.dumps(api.build_detail(agent.id, wired)).encode()
        blob += caplog.text.encode()
        for name, value in WIRED_SECRETS.items():
            assert value.encode() not in blob, name
        assert str(wired.ctx.home).encode() not in blob

    def test_reader_failure_reaches_the_api_as_unknown_not_missing(self, wired, monkeypatch):
        from claude_monitoring.agents import findings as findings_mod
        from claude_monitoring.agents.findings import ReadContext
        from claude_monitoring.agents.readers import claude_code_settings

        def boom(agent, ctx):
            raise RuntimeError("PLANTED-exception-text")

        monkeypatch.setattr(claude_code_settings.READER, "read", boom)
        again = api.assemble(wired.agents, wired.states, wired.ctx, ReadContext(home=wired.ctx.home))
        d = api.build_detail("claude-code", again)
        errors = [p for p in d["permissions"] if p["reader"] == "claude_code_settings"]
        assert [(p["state"], p["reason"]) for p in errors] == [("unknown", "reader_error: RuntimeError")]
        assert "PLANTED-exception-text" not in json.dumps(d)
        assert findings_mod.load_readers()

    def test_disabled_reader_reads_unknown_in_the_api(self, wired):
        from claude_monitoring.agents.findings import ReadContext

        ctx = ReadContext(home=wired.ctx.home, disabled=frozenset({"credentials_in_reach"}))
        d = api.build_detail("sculptor", api.assemble(wired.agents, wired.states, wired.ctx, ctx))
        assert d["credentials"] == []
        disabled = [p for p in d["permissions"] if p["reader"] == "credentials_in_reach"]
        assert [(p["state"], p["reason"]) for p in disabled] == [("unknown", "reader_disabled")]
