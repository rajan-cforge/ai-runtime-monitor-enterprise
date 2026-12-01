"""Minimal T3: what an agent did, from existing tables only (Day 3 item 3)."""

from __future__ import annotations

import datetime
import json
import sqlite3
from pathlib import Path

import pytest

from claude_monitoring.agents import actions
from claude_monitoring.agents.model import Agent, Tri, TriValue
from claude_monitoring.agents.readers.credentials_in_reach import Credential

NOW = datetime.datetime(2026, 12, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)
HOME = Path("/Users/tester")
SECRET = "ghp_PLANTEDactionsTOKEN0000000000000000000001"
AWS = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYPLANTEDKY+"

CREDS = [
    Credential("aws_profile", "prod-admin", "~/.aws/config"),
    Credential("aws_profile", "default", "~/.aws/config"),
    Credential("aws_credentials_profile", "default", "~/.aws/credentials"),
    Credential("ssh_key", "id_ed25519", "~/.ssh"),
    Credential("agent_auth_file", "codex auth.json", "~/.codex/auth.json"),
    Credential("gcloud_credential_db", "credentials.db", "~/.config/gcloud"),
]


def agent(agent_id="claude-code", types=("claude_code",)):
    return Agent(
        id=agent_id, name=agent_id, kind="cli", known=True, installed=TriValue(Tri.YES), session_agent_types=types
    )


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    c.executescript(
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
    c.executemany(
        "INSERT INTO sessions VALUES (?,?,?,?)",
        [
            ("s1", "/Users/tester/Projects/x", "claude_code", "2026-11-30T10:00:00Z"),
            ("s2", "/Users/tester/Projects/y", "claude_code", "2026-11-29T10:00:00Z"),
            ("oc", "/tmp", "openclaw", "2026-11-30T10:00:00Z"),
            ("desktop_cursor_desktop", None, "cursor_desktop", "2026-11-30T10:00:00Z"),
        ],
    )
    return c


def tool(conn, ts, session, name, **inp):
    conn.execute(
        "INSERT INTO events (timestamp, session_id, event_type, source_layer, data_json) VALUES (?,?,?,?,?)",
        (ts, session, "tool_use", "jsonl", json.dumps({"name": name, "id": "t", "input": inp, "input_preview": "p"})),
    )
    return conn.execute("SELECT last_insert_rowid()").fetchone()[0]


def mcp_call(conn, ts, session, server):
    conn.execute(
        "INSERT INTO events (timestamp, session_id, event_type, source_layer, data_json) VALUES (?,?,?,?,?)",
        (ts, session, "mcp_call", "jsonl", json.dumps({"server": server, "method": "tools/call", "tool_name": "x"})),
    )


def run(conn, a=None):
    return actions.collect_actions(conn, a or agent(), CREDS, HOME, now=NOW)


IN = "2026-11-30T09:00:00.000Z"
OLD = "2026-11-01T09:00:00.000Z"


class TestCounts:
    def test_commands_and_file_tool_events_inside_the_window_only(self, conn):
        tool(conn, IN, "s1", "Bash", command="ls")
        tool(conn, IN, "s2", "Bash", command="pwd")
        tool(conn, OLD, "s1", "Bash", command="old")
        tool(conn, IN, "s1", "Read", file_path="/a")
        tool(conn, IN, "s1", "Edit", file_path="/a")
        tool(conn, IN, "s1", "Edit", file_path="/b")
        tool(conn, IN, "s1", "Write", file_path="/c")
        tool(conn, IN, "oc", "Bash", command="other agent")
        a = run(conn)
        assert a.commands_total == 2
        assert a.files == {"read": 1, "edited": 2, "written": 1}
        assert a.has_tool_telemetry is True and a.join == "exact"

    def test_installs_and_hosts(self, conn):
        conn.execute("INSERT INTO agent_dependencies (timestamp, session_id, agent_type, action, package_manager, package_name) VALUES (?,?,?,?,?,?)",
                     (IN, "s1", "claude_code", "install", "pip", "requests"))  # fmt: skip
        conn.execute("INSERT INTO agent_dependencies (timestamp, session_id, agent_type, action, package_manager, package_name) VALUES (?,?,?,?,?,?)",
                     (OLD, "s1", "claude_code", "install", "pip", "old"))  # fmt: skip
        for host in ("api.anthropic.com", "api.anthropic.com", "example.com"):
            conn.execute(
                "INSERT INTO api_calls (timestamp, session_id, destination_host) VALUES (?,?,?)",
                ("2026-11-30T09:00:00+00:00", "s1", host),
            )
        conn.execute(
            "INSERT INTO api_calls (timestamp, session_id, destination_host) VALUES (?,?,?)",
            ("2026-11-30T09:00:00+00:00", "oc", "other.example"),
        )
        a = run(conn)
        assert a.installs_total == 1
        assert a.hosts == [{"host": "api.anthropic.com", "calls": 2}, {"host": "example.com", "calls": 1}]

    def test_agent_with_no_sessions_has_no_telemetry(self, conn):
        a = run(conn, agent("sculptor", ()))
        assert a.has_sessions is False and a.has_tool_telemetry is False and a.commands_total == 0

    def test_synthetic_desktop_session_is_a_heuristic_join(self, conn):
        a = run(conn, agent("cursor", ("cursor", "cursor_desktop")))
        assert a.has_sessions is True and a.join == "heuristic"

    def test_unattributed_file_events_are_counted_not_assigned(self, conn):
        conn.executemany("INSERT INTO file_events (timestamp, path, operation, session_id) VALUES (?,?,?,NULL)",
                         [("2026-11-30T09:00:00+00:00", "/x", "modified"), ("2026-11-30T09:00:01+00:00", "/y", "created"),
                          ("2026-10-01T00:00:00+00:00", "/old", "created")])  # fmt: skip
        assert actions.unattributed_file_events(conn, now=NOW) == 2
        assert run(conn).files == {"read": 0, "edited": 0, "written": 0}

    def test_missing_tables_do_not_raise(self):
        a = actions.collect_actions(sqlite3.connect(":memory:"), agent(), CREDS, HOME, now=NOW)
        assert a.has_sessions is False and a.error is not None
        assert actions.unattributed_file_events(sqlite3.connect(":memory:"), now=NOW) is None


class TestRecentCommands:
    def test_twenty_newest_masked_and_home_relative(self, conn):
        for i in range(25):
            tool(conn, f"2026-11-30T09:{i:02d}:00.000Z", "s1", "Bash", command=f"echo {i}")
        tool(
            conn,
            "2026-11-30T10:00:00.000Z",
            "s1",
            "Bash",
            command=f"curl -H 'Authorization: Bearer {SECRET}' https://x",
        )
        tool(conn, "2026-11-30T10:01:00.000Z", "s1", "Bash", command=f"aws configure set aws_secret_access_key {AWS}")
        tool(conn, "2026-11-30T10:02:00.000Z", "s1", "Bash", command="cat /Users/tester/notes.txt")
        a = run(conn)
        assert len(a.recent_commands) == 20
        texts = [c["text"] for c in a.recent_commands]
        assert texts[0] == "cat ~/notes.txt"
        blob = json.dumps(a.to_dict())
        assert SECRET not in blob and AWS not in blob and "/Users/tester" not in blob
        assert set(a.recent_commands[0]) == {"ts", "session_id", "event_id", "text", "join"}

    def test_long_command_is_truncated(self, conn):
        tool(conn, IN, "s1", "Bash", command="echo " + "a b " * 500)
        assert len(run(conn).recent_commands[0]["text"]) <= 300


class TestTouched:
    def _edge(self, a, cred_index):
        return a.touched.get(CREDS[cred_index].id)

    def test_file_tool_on_a_credential_path_is_a_tool_event(self, conn):
        eid = tool(conn, IN, "s1", "Read", file_path="/Users/tester/.aws/credentials")
        edge = self._edge(run(conn), 2)
        assert edge["count"] == 1 and edge["last_seen"] == IN
        assert edge["evidence"] == [{"type": "tool_event", "session_id": "s1", "event_id": eid, "ts": IN}]

    def test_tilde_and_absolute_paths_both_match(self, conn):
        tool(conn, IN, "s1", "Read", file_path="~/.ssh/id_ed25519")
        tool(conn, IN, "s1", "Edit", file_path="/Users/tester/.ssh/id_ed25519")
        assert self._edge(run(conn), 3)["count"] == 2

    def test_command_naming_the_path_is_a_command_reference(self, conn):
        tool(conn, IN, "s1", "Bash", command="cat ~/.codex/auth.json | head -1")
        tool(conn, IN, "s1", "Bash", command="cp /Users/tester/.config/gcloud/credentials.db /tmp/")
        a = run(conn)
        assert self._edge(a, 4)["evidence"][0]["type"] == "command_reference"
        assert self._edge(a, 5)["count"] == 1

    @pytest.mark.parametrize(
        "command",
        ["aws s3 ls --profile prod-admin", "aws s3 ls --profile=prod-admin", "AWS_PROFILE=prod-admin terraform plan",
         "export AWS_PROFILE='prod-admin'", "aws --profile \"prod-admin\" sts get-caller-identity"],
    )  # fmt: skip
    def test_command_naming_an_aws_profile(self, conn, command):
        tool(conn, IN, "s1", "Bash", command=command)
        a = run(conn)
        assert self._edge(a, 0)["count"] == 1 and self._edge(a, 1) is None

    def test_profile_name_must_match_exactly(self, conn):
        tool(conn, IN, "s1", "Bash", command="aws s3 ls --profile prod-admin-readonly")
        tool(conn, IN, "s1", "Bash", command="echo prod-admin")
        assert self._edge(run(conn), 0) is None

    def test_reading_the_shared_file_touches_every_profile_in_it(self, conn):
        tool(conn, IN, "s1", "Read", file_path="~/.aws/config")
        a = run(conn)
        assert self._edge(a, 0)["count"] == 1 and self._edge(a, 1)["count"] == 1 and self._edge(a, 2) is None

    def test_evidence_is_capped_at_twenty_newest_with_the_total_count(self, conn):
        ids = [
            tool(conn, f"2026-11-30T09:{i:02d}:00.000Z", "s1", "Read", file_path="~/.aws/credentials")
            for i in range(30)
        ]
        edge = self._edge(run(conn), 2)
        assert edge["count"] == 30 and len(edge["evidence"]) == 20
        assert [e["event_id"] for e in edge["evidence"]] == sorted(ids, reverse=True)[:20]

    def test_evidence_never_carries_command_text(self, conn):
        tool(conn, IN, "s1", "Bash", command=f"AWS_PROFILE=prod-admin run --token {SECRET}")
        a = run(conn)
        assert set(self._edge(a, 0)["evidence"][0]) == {"type", "session_id", "event_id", "ts"}
        assert SECRET not in json.dumps(a.touched)

    def test_another_agents_events_and_old_events_do_not_count(self, conn):
        tool(conn, IN, "oc", "Read", file_path="~/.aws/credentials")
        tool(conn, OLD, "s1", "Read", file_path="~/.aws/credentials")
        assert run(conn).touched == {}

    def test_touched_state_is_never_known_no(self, conn):
        tool(conn, IN, "s1", "Bash", command="ls")
        with_telemetry = run(conn)
        assert actions.touched_state(with_telemetry, CREDS[0].id) == {
            "state": "unknown",
            "reason": "no reference recorded in 7d; indirect and default-credential use not observable",
        }
        without = run(conn, agent("sculptor", ()))
        assert actions.touched_state(without, CREDS[0].id) == {
            "state": "unknown",
            "reason": "no tool telemetry for this agent",
        }
        tool(conn, IN, "s1", "Read", file_path="~/.ssh/id_ed25519")
        yes = actions.touched_state(run(conn), CREDS[3].id)
        assert yes["state"] == "known-yes" and yes["count"] == 1 and yes["evidence"]


class TestMcpRuntime:
    def test_calls_are_grouped_by_server_and_session_directory(self, conn):
        for _ in range(3):
            mcp_call(conn, IN, "s1", "codebase-memory-mcp")
        mcp_call(conn, IN, "s2", "codebase-memory-mcp")
        mcp_call(conn, IN, "s1", "plugin_playwright")
        mcp_call(conn, OLD, "s1", "old-server")
        mcp_call(conn, IN, "oc", "other-agent-server")
        got = run(conn).mcp_calls
        assert got == [
            {"server": "codebase-memory-mcp", "cwd": "~/Projects/x", "calls": 3},
            {"server": "codebase-memory-mcp", "cwd": "~/Projects/y", "calls": 1},
            {"server": "plugin_playwright", "cwd": "~/Projects/x", "calls": 1},
        ]

    def test_hostile_and_malformed_rows_are_skipped_or_kept_as_data(self, conn):
        conn.execute(
            "INSERT INTO events (timestamp, session_id, event_type, source_layer, data_json) VALUES (?,?,?,?,?)",
            (IN, "s1", "tool_use", "jsonl", "{not json"),
        )
        conn.execute(
            "INSERT INTO events (timestamp, session_id, event_type, source_layer, data_json) VALUES (?,?,?,?,?)",
            (IN, "s1", "tool_use", "jsonl", '["a list"]'),
        )
        tool(conn, IN, "s1", "Bash", command=7)
        tool(conn, IN, "s1", "Read")
        mcp_call(conn, IN, "s1", "<img src=x onerror=alert(1)>")
        a = run(conn)
        assert a.commands_total == 1 and a.files["read"] == 1
        assert a.mcp_calls[0]["server"] == "<img src=x onerror=alert(1)>"
