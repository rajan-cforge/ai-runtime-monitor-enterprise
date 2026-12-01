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

    def test_malformed_hash_is_caught_and_reported_as_no_such_agent(self):
        """decodeURIComponent throws on a hash like #/agent/%E0%A4%A; route() must not die on it."""
        js = self._asset("agents.js")
        assert js.count("decodeURIComponent(") == 1
        guarded = re.search(r"try\s*\{[^}]*decodeURIComponent\([^}]*\}\s*catch\s*\([^)]*\)\s*\{([^}]*)\}", js)
        assert guarded, "decodeURIComponent is not inside try/catch"
        assert "No such agent." in guarded.group(1)

    def test_html_has_no_inline_script_style_or_handlers(self):
        html = self._asset("agents.html")
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html, re.IGNORECASE)
        lowered = html.lower()
        assert "<style" not in lowered and " style=" not in lowered
        assert not re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE)

    def test_page_shows_token_field_and_three_views(self):
        html = self._asset("agents.html")
        for needle in ('id="token-form"', 'id="view-list"', 'id="view-agent"', 'id="view-coverage"'):
            assert needle in html

    def test_page_links_to_the_old_dashboard_at_root_not_legacy(self):
        """The switch of / to the new page was cut from this build; the old dashboard stays at /."""
        html = self._asset("agents.html")
        assert 'href="/"' in html and "/legacy" not in html

    def test_page_carries_the_registry_only_notice_in_the_ruled_words(self):
        html = self._asset("agents.html")
        assert "Vigil lists only agents in its registry. An AI app that is not in the registry is not shown." in html

    def test_script_renders_the_day_3_fields(self):
        js = self._asset("agents.js")
        for field in ("summary", "credentials_touched", "permissions", "projects_not_shown", "notable", "masked_parts",
                      "name_collision", "seen_at_runtime", "recent", "unattributed", "?scope="):  # fmt: skip
            assert field in js, field
        assert "servers differing only there share this node" in js
        assert "same name, different command" in js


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
    "mcp_arg": "PLANTED-wired-mcp-arg-0008",
    "mcp_env": "PLANTED-wired-mcp-env-0009",
    "mcp_query": "PLANTEDwiredMCPquery0010",
    "mcp_header": "PLANTED-wired-mcp-header-0011",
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
                        "allow": [f"Bash(gh api -H 'Authorization: Bearer {WIRED_SECRETS['rule']}')", "Bash(*)"]},
        "enabledPlugins": {"superpowers@official": True},
        "env": {"GITHUB_TOKEN": WIRED_SECRETS["env_value"]},
        "theme": "dark",
    }))  # fmt: skip
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {
        "fs": {"command": "fs-server", "args": [str(home), "--token", WIRED_SECRETS["mcp_arg"]],
               "env": {"FS_KEY": WIRED_SECRETS["mcp_env"]}},
        "remote": {"type": "http", "url": f"https://mcp.example.com/v1?api_key={WIRED_SECRETS['mcp_query']}",
                   "headers": {"Authorization": f"Bearer {WIRED_SECRETS['mcp_header']}"}},
    }}))  # fmt: skip
    (home / ".cursor").mkdir()
    (home / ".cursor" / "mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fs": {"command": "other-fs-server"},
                    "remote": {"type": "http", "url": "https://mcp.example.com/v1?api_key=x"},
                }
            }
        )
    )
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
    """Day 3 shape: counts and summaries in the list, scopes grouped in the detail, rules on request."""

    def test_list_carries_counts_and_summary_cells_only(self, wired):
        payload = api.build_list(wired)
        blob = json.dumps(payload)
        assert len(blob) < 20_000
        assert '"edges"' not in blob and '"findings"' not in blob and "allow_rule" not in blob
        row = next(a for a in payload["agents"] if a["id"] == "claude-code")
        assert row["summary"]["permission_mode"] == {"state": "known-yes", "label": "acceptEdits", "reason": None}
        assert row["summary"]["bypass_flag"]["state"] == "known-yes"
        assert row["summary"]["bypass_flag"]["label"] == "1 of 2 processes"
        assert row["counts"]["credentials_in_reach"] == len(wired.credentials)
        assert row["counts"]["projects"] == 2 and row["counts"]["notable"] >= 1
        assert row["coverage"]["permissions"]["cells"] < 30

    def test_bypass_flag_cell_when_no_process_has_one(self, wired):
        import dataclasses

        from claude_monitoring.agents.findings import Finding
        from claude_monitoring.agents.model import Tri

        kept = [f for f in wired.findings["claude-code"] if not (f.key == "bypass_flag" and f.state is Tri.YES)]
        kept.append(Finding("claude_code_settings", "permission", "bypass_flag", "process:10", Tri.NO, None,
                            "no bypass flag", "argv", "live process arguments"))  # fmt: skip
        c = dataclasses.replace(wired, findings={**wired.findings, "claude-code": kept})
        cell = next(a for a in api.build_list(c)["agents"] if a["id"] == "claude-code")["summary"]["bypass_flag"]
        assert cell["state"] == "known-no" and cell["beside"] == "unknown: mode can change in-session"

    def test_list_credentials_are_nodes_with_counts_not_edges(self, wired):
        node = next(c for c in api.build_list(wired)["credentials"] if c["label"] == "prod-admin")
        assert node["id"] == "cred:aws_profile:prod-admin@~/.aws/config"
        assert node["identity"]["role_arn"] == "arn:aws:iam::123456789012:role/Admin"
        assert node["agents_in_reach"] >= 2 and node["agents_reach_unknown"] >= 1
        assert node["touched"]["state"] == "unknown" and node["touched"]["reason"]

    def test_detail_groups_permissions_by_scope(self, wired):
        d = api.build_detail("claude-code", wired)
        perms = d["permissions"]
        assert perms["user"]["mode"]["label"] == "acceptEdits"
        assert perms["user"]["counts"] == {"allow": 2, "ask": 0, "deny": 1, "additional_directories": 0}
        assert [n["kind"] for n in perms["user"]["notable"]] == ["bash_unrestricted"]
        assert perms["managed"]["sources"]["state"] == "unknown"
        assert [p["pid"] for p in perms["processes"]] == [10, 11]
        assert perms["processes"][0]["bypass"]["state"] == "known-yes"
        assert perms["processes"][1]["mode_now"]["reason"] == "mode can change in-session"
        paths = {p["path"]: p for p in perms["projects"]}
        assert set(paths) == {"~/Projects/x", "~/gone"}
        assert paths["~/Projects/x"]["mode"]["label"] == "plan"
        assert paths["~/gone"]["mode"]["reason"] == "project path missing"
        assert perms["projects_total"] == 2 and perms["projects_not_shown"] == 0
        assert {g["key"] for g in perms["grants"]} >= {"tcc.full_disk_access"}
        assert "allow_rule" not in json.dumps(d)
        assert [p["label"] for p in d["plugins"]] == ["superpowers@official"]

    def test_projects_are_sorted_by_last_session(self, wired):
        import dataclasses

        c = dataclasses.replace(
            wired,
            project_last={"claude-code": {"~/gone": "2026-11-30T00:00:00", "~/Projects/x": "2026-11-01T00:00:00"}},
        )
        projects = api.build_detail("claude-code", c)["permissions"]["projects"]
        assert [p["path"] for p in projects] == ["~/gone", "~/Projects/x"]
        assert projects[0]["last_session"] == "2026-11-30T00:00:00"

    def test_full_rules_for_one_scope_on_request(self, wired):
        d = api.build_scope("claude-code", "user", wired)
        assert d["scope"] == "user" and d["id"] == "claude-code" and d["schema_version"] == 1
        labels = {f["label"] for f in d["findings"] if f["key"] == "deny_rule"}
        assert labels == {"Read(~/.aws/**)"}
        assert all(f["scope"] == "user" for f in d["findings"])
        project = api.build_scope("claude-code", "project:~/Projects/x", wired)
        assert {f["scope"] for f in project["findings"]} == {"project:~/Projects/x"}

    def test_unknown_scope_or_agent_is_none(self, wired):
        assert api.build_scope("claude-code", "project:~/nope", wired) is None
        assert api.build_scope("claude-code", "../../etc", wired) is None
        assert api.build_scope("no-such-agent", "user", wired) is None

    def test_coverage_counts_facts_and_puts_grants_first(self, wired):
        cov = api.build_detail("claude-code", wired)["coverage"]["permissions"]
        assert cov["level"] == "partial" and cov["cells"] < 30
        assert cov["reasons"][0] == "TCC.db unreadable without Full Disk Access"

    def test_detail_credentials_are_edges_by_id_with_who_else(self, wired):
        d = api.build_detail("claude-code", wired)
        cid = "cred:aws_profile:prod-admin@~/.aws/config"
        edge = next(e for e in d["credentials"] if e["credential_id"] == cid)
        assert edge["reach"]["state"] == "known-yes" and edge["reach"]["basis"].startswith("CLI runs as user")
        assert edge["touched"]["state"] == "unknown"
        shared = d["entities"]["credentials"][cid]["shared_with"]
        assert "sculptor" in shared and "claude-code" not in shared and "chatgpt-desktop" not in shared
        other = api.build_detail("cluely", wired)
        assert other["credentials"][0]["reach"]["reason"] == "sandbox status of this app was not determined"

    def test_every_other_agent_shows_credentials_and_unknown_grants(self, wired):
        d = api.build_detail("sculptor", wired)
        assert d["credentials"] and d["coverage"]["permissions"]["level"] == "partial"
        assert all(g["state"] == "unknown" and g["reason"] for g in d["permissions"]["grants"])

    def test_no_planted_value_in_either_response_or_logs(self, wired, caplog):
        """INV-A through the API: search both responses, for every agent, as bytes."""
        caplog.set_level("DEBUG")
        blob = json.dumps(api.build_list(wired)).encode()
        for agent in wired.agents:
            blob += json.dumps(api.build_detail(agent.id, wired)).encode()
            for scope in sorted({f.scope for f in wired.findings[agent.id]}):
                blob += json.dumps(api.build_scope(agent.id, scope, wired)).encode()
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
        errors = [u for u in d["permissions"]["unrecognised"] if u["key"] == "reader"]
        assert [(u["state"], u["reason"]) for u in errors] == [("unknown", "reader_error: RuntimeError")]
        assert "reader_error: RuntimeError" in d["coverage"]["permissions"]["reasons"]
        assert "PLANTED-exception-text" not in json.dumps(d)
        assert findings_mod.load_readers()

    def test_disabled_reader_reads_unknown_in_the_api(self, wired):
        from claude_monitoring.agents.findings import ReadContext

        ctx = ReadContext(home=wired.ctx.home, disabled=frozenset({"credentials_in_reach"}))
        d = api.build_detail("sculptor", api.assemble(wired.agents, wired.states, wired.ctx, ctx))
        assert d["credentials"] == []
        disabled = [u for u in d["permissions"]["unrecognised"] if u["key"] == "reader"]
        assert [(u["state"], u["reason"]) for u in disabled] == [("unknown", "reader_disabled")]
        assert d["coverage"]["permissions"]["level"] != "full"


class TestScopeRouteAndWording:
    def test_scope_query_through_dispatch(self, wired, monkeypatch):
        monkeypatch.setattr(api, "collect", lambda: wired)
        h = FakeHandler()
        api.dispatch(h, "/api/agents/claude-code", {"scope": ["user"]})
        assert h.status == 200 and h.json["scope"] == "user" and h.json["findings"]
        h = FakeHandler()
        api.dispatch(h, "/api/agents/claude-code", {"scope": ["project:~/nope"]})
        assert h.status == 404
        h = FakeHandler(authed=False)
        api.dispatch(h, "/api/agents/claude-code", {"scope": ["user"]})
        assert h.status == 401

    def test_unreadable_process_wording_names_a_common_cause(self, populated):
        agents = registry.discover_agents(populated)
        procs = [
            ProcessInfo(1, 0, "launchd", "/sbin/launchd", ("/sbin/launchd",), same_user=False),
            ProcessInfo(5, 1, "cagent", "", ("cagent",)),
        ]
        states = runstate.compute_run_states(agents, procs, populated, self_pid=999_999, launchd_pids={}, vigil_pids=[])
        row = next(
            a for a in api.build_list(api.Collected(agents, states, populated))["agents"] if a["id"] == "sculptor"
        )
        assert row["run_state"]["state"] == "unknown"
        assert row["run_state"]["reason"] == "1 process could not be read (Docker Desktop is a common cause)"


class TestMcpThroughTheApi:
    def test_list_has_mcp_nodes_with_agents_and_collision_flag(self, wired):
        nodes = api.build_list(wired)["mcp_servers"]
        fs = [n for n in nodes if n["name"] == "fs"]
        assert len(fs) == 2 and all(n["name_collision"] for n in fs)
        assert {tuple(n["agents"]) for n in fs} == {("claude-code",), ("cursor",)}
        remote = [n for n in nodes if n["name"] == "remote"]
        assert len(remote) == 1 and remote[0]["agents"] == ["claude-code", "cursor"] and not remote[0]["name_collision"]
        assert remote[0]["url"] == "https://mcp.example.com/v1?api_key=[masked]"
        assert remote[0]["header_names"] == ["Authorization"]
        cc_fs = next(n for n in fs if n["agents"] == ["claude-code"])
        assert cc_fs["args"] == ["~", "--token", "[masked]"] and cc_fs["env_var_names"] == ["FS_KEY"]

    def test_detail_edges_reference_nodes_and_runtime_is_unknown(self, wired):
        d = api.build_detail("claude-code", wired)
        edges = {e["mcp_server_id"]: e for e in d["mcp_servers"]}
        assert len(edges) == 2
        for edge in edges.values():
            assert edge["configured"] == {"state": "known-yes", "scope": "user", "source": "~/.claude.json"}
            assert edge["seen_at_runtime"]["state"] == "unknown" and edge["seen_at_runtime"]["reason"]
        assert set(d["entities"]["mcp_servers"]) == set(edges)
        remote_id = next(i for i in edges if i.startswith("mcp:remote#"))
        assert d["entities"]["mcp_servers"][remote_id]["shared_with"] == ["cursor"]

    def test_agent_without_mcp_config_location_says_unknown_not_none(self, wired):
        d = api.build_detail("sculptor", wired)
        assert d["mcp_servers"] == [] and d["status"]["mcp_servers"]["state"] == "unknown"
        assert "location is not known" in d["status"]["mcp_servers"]["reason"]
        cc = api.build_detail("claude-code", wired)
        assert "mcp_servers" not in cc["status"] and cc["status"]["mcp_runtime"]["state"] == "unknown"

    def test_list_row_counts_mcp_servers(self, wired):
        rows = {a["id"]: a for a in api.build_list(wired)["agents"]}
        assert rows["claude-code"]["counts"]["mcp_servers"] == 2 and rows["cursor"]["counts"]["mcp_servers"] == 2
        assert rows["sculptor"]["counts"]["mcp_servers"] is None


# ---------------------------------------------------------------------------
# Actions and touched through the API (Day 3 item 3)
# ---------------------------------------------------------------------------

ACTION_SECRET = "ghp_PLANTEDapiACTIONS000000000000000000000001"


@pytest.fixture
def acted(wired):
    """The wired machine plus a week of planted Claude Code activity."""
    import dataclasses
    import datetime
    import sqlite3

    from claude_monitoring.agents import actions

    conn = sqlite3.connect(":memory:")
    conn.executescript(
        """
        CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, session_id TEXT,
                             event_type TEXT NOT NULL, source_layer TEXT NOT NULL, data_json TEXT NOT NULL);
        CREATE TABLE sessions (session_id TEXT PRIMARY KEY, cwd TEXT, agent_type TEXT, last_activity TEXT);
        CREATE TABLE api_calls (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, session_id TEXT, destination_host TEXT);
        CREATE TABLE agent_dependencies (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, session_id TEXT,
                                         agent_type TEXT, action TEXT NOT NULL, package_manager TEXT NOT NULL, package_name TEXT NOT NULL);
        CREATE TABLE file_events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, path TEXT NOT NULL,
                                  operation TEXT NOT NULL, session_id TEXT);
        """
    )
    home = wired.ctx.home
    conn.execute("INSERT INTO sessions VALUES ('s1', ?, 'claude_code', 'x')", (str(home / "Projects" / "x"),))
    ts = "2026-11-30T09:00:00.000Z"

    def event(kind, data):
        conn.execute(
            "INSERT INTO events (timestamp, session_id, event_type, source_layer, data_json) VALUES (?,?,?,?,?)",
            (ts, "s1", kind, "jsonl", json.dumps(data)),
        )

    event("tool_use", {"name": "Bash", "input": {"command": "aws s3 ls --profile prod-admin"}})
    event(
        "tool_use", {"name": "Bash", "input": {"command": f"curl -H 'Authorization: Bearer {ACTION_SECRET}' https://x"}}
    )
    event("tool_use", {"name": "Read", "input": {"file_path": str(home / ".ssh" / "id_ed25519")}})
    event("tool_use", {"name": "Edit", "input": {"file_path": "/tmp/a"}})
    event("mcp_call", {"server": "fs", "tool_name": "read"})
    event("mcp_call", {"server": "plugin_playwright", "tool_name": "click"})
    conn.execute(
        "INSERT INTO file_events (timestamp, path, operation) VALUES ('2026-11-30T09:00:00+00:00', '/x', 'modified')"
    )
    now = datetime.datetime(2026, 12, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)
    acts = {a.id: actions.collect_actions(conn, a, wired.credentials, home, now=now) for a in wired.agents}
    return dataclasses.replace(
        wired, actions=acts, unattributed_file_events=actions.unattributed_file_events(conn, now=now)
    )


class TestActionsThroughTheApi:
    def test_detail_actions_for_an_agent_with_telemetry(self, acted):
        a = api.build_detail("claude-code", acted)["actions"]
        assert a["window"] == "7d" and a["join"] == "exact"
        assert a["commands"]["total"] == 2 and len(a["commands"]["recent"]) == 2
        assert a["files"] == {"state": "known-yes", "read": 1, "edited": 1, "written": 0, "join": "exact",
                              "source": "Read, Edit and Write tool events"}  # fmt: skip
        assert a["installs"]["total"] == 0
        assert a["hosts"]["state"] == "unknown" and a["hosts"]["reason"]
        assert ACTION_SECRET not in json.dumps(a)

    def test_agent_without_sessions_reads_unknown_not_zero(self, acted):
        a = api.build_detail("sculptor", acted)["actions"]
        assert a == {"state": "unknown", "reason": "no session telemetry for this agent"}

    def test_touched_on_edges_and_sorted_first(self, acted):
        d = api.build_detail("claude-code", acted)
        states = [e["touched"]["state"] for e in d["credentials"]]
        assert states == sorted(states, key=lambda s: s != "known-yes") and states[0] == "known-yes"
        by_id = {e["credential_id"]: e["touched"] for e in d["credentials"]}
        profile = by_id["cred:aws_profile:prod-admin@~/.aws/config"]
        assert profile["count"] == 1 and profile["evidence"][0]["type"] == "command_reference"
        key = by_id["cred:ssh_key:id_ed25519@~/.ssh"]
        assert key["evidence"][0]["type"] == "tool_event"
        other = by_id["cred:agent_auth_file:codex auth.json@~/.codex/auth.json"]
        assert other == {"state": "unknown",
                         "reason": "no reference recorded in 7d; indirect and default-credential use not observable"}  # fmt: skip
        assert "known-no" not in json.dumps([e["touched"] for e in d["credentials"]])

    def test_agents_without_tool_telemetry_have_the_other_reason(self, acted):
        d = api.build_detail("sculptor", acted)
        assert {e["touched"]["reason"] for e in d["credentials"]} == {"no tool telemetry for this agent"}

    def test_list_counts_touched_and_nodes_say_who(self, acted):
        payload = api.build_list(acted)
        rows = {a["id"]: a for a in payload["agents"]}
        assert rows["claude-code"]["counts"]["credentials_touched"] == 2
        assert rows["sculptor"]["counts"]["credentials_touched"] is None  # no tool telemetry: unknown, not zero
        assert rows["claude-desktop"]["counts"]["credentials_touched"] is None
        node = next(c for c in payload["credentials"] if c["label"] == "prod-admin")
        assert node["touched"] == {"state": "known-yes", "agents": ["claude-code"], "count": 1}
        untouched = next(c for c in payload["credentials"] if c["kind"] == "agent_auth_file")
        assert untouched["touched"]["state"] == "unknown" and untouched["touched"]["reason"]
        assert payload["unattributed"] == {"file_events": 1, "reason": "filesystem-watcher rows carry no session id"}
        assert "touched" not in payload["status"] and "actions" not in payload["status"]
        assert len(json.dumps(payload)) < 24_000

    def test_integrations_coverage_reason_reflects_what_was_read(self, acted, wired):
        read = api.build_detail("claude-code", acted)["coverage"]["integrations"]
        assert "was not read" not in (read["reason"] or "")
        not_read = api.build_detail("claude-code", wired)["coverage"]["integrations"]
        assert "was not read" in not_read["reason"]
        cursor = api.build_detail("cursor", acted)["coverage"]["integrations"]
        assert "no MCP telemetry for this agent" in cursor["reason"]

    def test_actions_coverage_counts_facts(self, acted):
        cov = api.build_detail("claude-code", acted)["coverage"]["actions"]
        assert cov["level"] == "partial" and cov["cells"] == 4 and cov["unknown"] == 1
        assert api.build_detail("sculptor", acted)["coverage"]["actions"]["level"] == "none"

    def test_mcp_runtime_attaches_to_the_configured_node_or_unknown(self, acted):
        d = api.build_detail("claude-code", acted)
        edges = {e["mcp_server_id"]: e for e in d["mcp_servers"]}
        fs = next(e for i, e in edges.items() if i.startswith("mcp:fs#"))
        assert fs["seen_at_runtime"] == {"state": "known-yes", "calls": 1, "join": "exact"}
        runtime_only = edges["mcp:plugin_playwright#unknown"]
        assert runtime_only["configured"]["state"] == "unknown" and runtime_only["configured"]["reason"]
        assert runtime_only["seen_at_runtime"]["calls"] == 1
        remote = next(e for i, e in edges.items() if i.startswith("mcp:remote#"))
        assert remote["seen_at_runtime"] == {"state": "unknown", "reason": "no call recorded in 7d"}
        nodes = {n["id"]: n for n in api.build_list(acted)["mcp_servers"]}
        assert nodes["mcp:plugin_playwright#unknown"]["agents"] == ["claude-code"]
        assert nodes["mcp:plugin_playwright#unknown"]["fingerprint"] == "unknown"

    def test_no_planted_value_with_actions(self, acted):
        blob = json.dumps(api.build_list(acted))
        for agent in acted.agents:
            blob += json.dumps(api.build_detail(agent.id, acted))
        for value in [*WIRED_SECRETS.values(), ACTION_SECRET, str(acted.ctx.home)]:
            assert value not in blob


class TestReviewFindingsThroughTheApi:
    """Independent review of T2+T3 (2026-12-02), INV-C findings 4 to 10."""

    def test_agent_without_a_settings_reader_has_unknown_summary_cells_not_blank(self, acted):
        row = next(a for a in api.build_list(acted)["agents"] if a["id"] == "sculptor")
        for cell in ("permission_mode", "bypass_flag"):
            assert row["summary"][cell]["state"] == "unknown"
            assert row["summary"][cell]["reason"] == "this agent's own permission model is not read"
        assert row["counts"]["notable"] is None and row["counts"]["projects"] is None

    def test_unparseable_user_settings_make_plugins_and_hooks_unknown_in_coverage(self, acted):
        import dataclasses

        from claude_monitoring.agents.findings import ReadContext

        (acted.ctx.home / ".claude" / "settings.json").write_text("{not json")
        again = api.assemble(acted.agents, acted.states, acted.ctx, ReadContext(home=acted.ctx.home))
        again = dataclasses.replace(again, actions=acted.actions)
        d = api.build_detail("claude-code", again)
        cov = d["coverage"]["integrations"]
        assert cov["level"] != "full" and "settings file could not be parsed as JSON" in cov["reason"]
        assert d["permissions"]["user"]["counts"] is None
        assert d["status"]["plugins"] == {"state": "unknown", "reason": "settings file could not be parsed as JSON"}

    def test_failed_activity_read_is_unknown_with_its_own_reason_everywhere(self, acted):
        import dataclasses

        from claude_monitoring.agents.actions import AgentActions

        broken = AgentActions(has_sessions=True, has_tool_telemetry=True, error="the activity tables could not be read")
        broken.touched["cred:aws_profile:prod-admin@~/.aws/config"] = {"count": 1, "last_seen": "x", "evidence": []}
        c = dataclasses.replace(acted, actions={**acted.actions, "claude-code": broken})
        d = api.build_detail("claude-code", c)
        assert {e["touched"]["state"] for e in d["credentials"]} == {"unknown"}
        assert {e["touched"]["reason"] for e in d["credentials"]} == {"the activity tables could not be read"}
        row = next(a for a in api.build_list(c)["agents"] if a["id"] == "claude-code")
        assert row["counts"]["credentials_touched"] is None
        node = next(n for n in api.build_list(c)["credentials"] if n["label"] == "prod-admin")
        assert node["touched"]["state"] == "unknown"
        assert d["actions"] == {"state": "unknown", "reason": "the activity tables could not be read"}

    def test_unreadable_credential_source_is_in_status_not_silently_missing(self, wired):
        import os

        from claude_monitoring.agents.findings import ReadContext

        path = wired.ctx.home / ".aws" / "config"
        os.chmod(path, 0o000)
        try:
            again = api.assemble(wired.agents, wired.states, wired.ctx, ReadContext(home=wired.ctx.home))
            status = api.build_list(again)["status"]["credentials"]
        finally:
            os.chmod(path, 0o600)
        assert status["state"] == "unknown" and "~/.aws/config" in status["reason"]

    def test_failed_credential_scan_is_in_status(self, wired, monkeypatch):
        from claude_monitoring.agents.findings import ReadContext

        def boom(ctx):
            raise RuntimeError("PLANTED-scan-error")

        monkeypatch.setattr(api, "scan_credentials_with_gaps", boom)
        again = api.assemble(wired.agents, wired.states, wired.ctx, ReadContext(home=wired.ctx.home))
        payload = api.build_list(again)
        assert payload["credentials"] == [] and payload["status"]["credentials"]["state"] == "unknown"
        assert "PLANTED" not in json.dumps(payload)

    def test_failed_mcp_scan_says_so_instead_of_location_not_known(self, wired, monkeypatch):
        from claude_monitoring.agents import mcp as mcp_mod
        from claude_monitoring.agents.findings import ReadContext

        def boom(agent, ctx):
            raise RuntimeError("PLANTED-mcp-error")

        monkeypatch.setattr(mcp_mod, "scan_definitions", boom)
        again = api.assemble(wired.agents, wired.states, wired.ctx, ReadContext(home=wired.ctx.home))
        d = api.build_detail("claude-code", again)
        assert d["status"]["mcp_servers"] == {"state": "unknown", "reason": "the MCP configuration scan failed"}
        assert d["counts"]["mcp_servers"] is None and "PLANTED" not in json.dumps(d)

    def test_cli_prints_the_reason_for_an_unknown_version(self, populated, capsys, monkeypatch):
        import sqlite3

        c = sqlite3.connect(":memory:")
        c.execute("CREATE TABLE browser_sessions (id INTEGER PRIMARY KEY, service TEXT NOT NULL, visit_time TEXT)")
        c.execute("INSERT INTO browser_sessions (service, visit_time) VALUES ('Claude Web', 'x')")
        agents = registry.discover_agents(populated, c)
        procs = [ProcessInfo(1, 0, "launchd", "/sbin/launchd", ("/sbin/launchd",), same_user=False)]
        states = runstate.compute_run_states(agents, procs, populated, self_pid=999_999, launchd_pids={}, vigil_pids=[])
        monkeypatch.setattr(api, "collect", lambda: api.Collected(agents, states, populated))
        agents_cli.main([])
        out = capsys.readouterr().out
        assert "unknown (no version found for this agent)" in out

    def test_page_never_renders_a_dash_for_an_unread_fact(self):
        js = resources.files("claude_monitoring").joinpath("web", "agents.js").read_text()
        assert '"—", "state-known-no"' not in js
        assert "rules_unknown_reason" in js and "mcp_servers" in js
