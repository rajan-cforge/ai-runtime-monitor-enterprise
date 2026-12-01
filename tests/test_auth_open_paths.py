"""The dashboard's token check has an exact allowlist of open paths.

Regression for the ``.html`` suffix exemption: ``_check_auth`` used to let
any path ending in ``.html`` through without a token. No route on main
returned data that way, but only by accident of ordering in ``do_GET``.
Every request here goes through the real HTTP handler with real auth on.
"""

from __future__ import annotations

import threading
from http.server import HTTPServer
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from claude_monitoring.db import init_db

GOOD = "good-token"

API_PATHS_THAT_MUST_401 = [
    "/api/stats.html",
    "/api/session/x.html",
    "/api/session/x.html/turns",
    "/api/session/x/turns.html",
    "/api/asset/x.html",
    "/api/asset/x/activity.html",
    "/api/asset/x/history.html",
    "/api/process/1.html",
    "/api/browser/session/x.html",
    "/api/agents/x.html",
    "/api/stats?x=.html",
    "/api/stats%2Ehtml",
    "/api/stats%2ehtml",
    "/api/.html",
    "/api/x/../stats.html",
    "/api//stats",
    "/api/stats",
    "/api/agents",
    "/api/agents/claude-code",
    "/api/agentsx",
    "/api/agents.html",
    "/api/agents/claude-code.html",
]


@pytest.fixture
def server(tmp_path, monkeypatch):
    db_path = tmp_path / "t.db"
    init_db(db_path).close()
    monkeypatch.delenv("DISABLE_DASHBOARD_AUTH", raising=False)
    with (
        patch("claude_monitoring.config.get_db_path", return_value=db_path),
        patch("claude_monitoring.db.get_db_path", return_value=db_path),
        patch("claude_monitoring.security.verify_token", side_effect=lambda t, expected=None: t == GOOD),
    ):
        from claude_monitoring.monitor import DashboardHandler

        httpd = HTTPServer(("127.0.0.1", 0), DashboardHandler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
        httpd.shutdown()


def _request(url: str, method: str = "GET", token: str | None = None) -> int:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    req = Request(url, method=method, headers=headers, data=b"{}" if method == "POST" else None)
    try:
        with urlopen(req, timeout=10) as resp:
            return resp.status
    except HTTPError as err:
        return err.code


class TestApiAlwaysNeedsAToken:
    @pytest.mark.parametrize("path", API_PATHS_THAT_MUST_401)
    def test_get_without_token_is_401(self, server, path):
        assert _request(server + path) == 401

    @pytest.mark.parametrize(
        "path", ["/api/alerts/dismiss.html", "/api/settings.html", "/api/attack-surface/clear.html"]
    )
    def test_post_without_token_is_401(self, server, path):
        assert _request(server + path, method="POST") == 401

    def test_wrong_token_is_401_and_right_token_is_not(self, server):
        assert _request(server + "/api/stats", token="wrong") == 401
        assert _request(server + "/api/stats", token=GOOD) == 200
        assert _request(server + "/api/stats.html", token=GOOD) == 404


class TestOnlyTheAllowlistIsOpen:
    @pytest.mark.parametrize("path", ["/", "/favicon.ico", "/agents", "/agents.js", "/agents.css"])
    def test_open_paths_do_not_need_a_token(self, server, path):
        assert _request(server + path) != 401

    @pytest.mark.parametrize(
        "path",
        [
            "/x.html",
            "/dashboard.html",
            "/index.html",
            "/anything",
            "/.html",
            "//x.html",
            "//api/stats",
            "///api/stats",
            "/agents.html",
            "/agents.js.map",
            "/agents/",
            "/agents.css.bak",
            "/agentsx",
        ],
    )
    def test_other_non_api_paths_need_a_token(self, server, path):
        assert _request(server + path) == 401

    def test_allowlist_is_exact_and_has_no_pattern(self):
        from claude_monitoring.dashboard_handler import OPEN_PATHS

        assert frozenset({"/", "/favicon.ico", "/agents", "/agents.js", "/agents.css"}) == OPEN_PATHS
        assert not any(p.startswith("/api/") for p in OPEN_PATHS)

    def test_check_auth_source_has_no_suffix_or_prefix_exemption(self):
        import inspect

        from claude_monitoring.dashboard_handler import DashboardHandler

        source = inspect.getsource(DashboardHandler._check_auth)
        assert "endswith" not in source
        assert source.count("startswith") == 2  # the /api/ rule and the Bearer header

    def test_double_slash_is_parsed_as_the_root_path_and_serves_only_the_page(self, server):
        """``//`` parses to path ``/`` (an empty authority). It is the dashboard page, not a new exemption."""
        with urlopen(server + "//", timeout=10) as resp:
            assert resp.headers["Content-Type"].startswith("text/html")


class TestDocumentedExceptionsAreUnchanged:
    """The extension's two POST endpoints are exempt in do_POST, by design, as before."""

    @pytest.mark.parametrize("path", ["/api/browser/ingest", "/api/browser/heartbeat"])
    def test_extension_endpoints_still_accept_tokenless_posts(self, server, path):
        assert _request(server + path, method="POST") != 401

    @pytest.mark.parametrize("path", ["/api/browser/ingest.html", "/api/browser/heartbeat.html"])
    def test_their_html_variants_are_not_exempt(self, server, path):
        assert _request(server + path, method="POST") == 401
