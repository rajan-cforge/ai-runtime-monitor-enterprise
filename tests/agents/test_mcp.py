"""MCP servers as shared nodes: identity, fingerprint, and what is never shown (revision 5 ruling)."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from claude_monitoring.agents import findings, mcp
from claude_monitoring.agents.findings import ReadContext
from claude_monitoring.agents.model import Agent, Tri, TriValue
from claude_monitoring.agents.readers import mcp_server

S = {
    "positional": "ghp_PLANTEDmcpPOSITIONAL0000000000000000000001",
    "positional_b": "ghp_PLANTEDmcpPOSITIONALb000000000000000000002",
    "flag_eq": "PLANTED-mcp-flag-eq-0003",
    "flag_sp": "PLANTED-mcp-flag-space-0004",
    "env": "PLANTED-mcp-env-value-0005",
    "header": "PLANTED-mcp-header-value-0006",
    "query": "PLANTEDmcpQUERYvalue0007",
    "query_b": "PLANTEDmcpQUERYvalueB0008",
    "userinfo": "PLANTEDmcpUSERINFO0009",
    "project_positional": "sk-ant-PLANTEDmcpPROJECT00000000000000000000010",
    "project_env": "PLANTED-mcp-project-env-0011",
    "mixed_token": "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fPLANTED12",
}


def agent(agent_id="claude-code", kind="cli"):
    return Agent(id=agent_id, name=agent_id, kind=kind, known=True, installed=TriValue(Tri.YES))


def write_json(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    return path


@pytest.fixture
def ctx(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    return ReadContext(home=home, managed_dir=tmp_path / "managed")


def defs(ctx, servers, agent_id="claude-code"):
    write_json(ctx.home / ".claude.json", {"mcpServers": servers})
    return {d.name: d for d in mcp.scan_definitions(agent(agent_id), ctx).definitions}


class TestFingerprint:
    def test_same_name_and_command_two_root_paths_are_two_ids(self, ctx):
        a = defs(ctx, {"filesystem": {"command": "npx", "args": ["-y", "@mcp/server-filesystem", str(ctx.home)]}})
        b = defs(
            ctx,
            {"filesystem": {"command": "npx", "args": ["-y", "@mcp/server-filesystem", str(ctx.home / "Projects/x")]}},
        )
        assert a["filesystem"].id != b["filesystem"].id
        assert a["filesystem"].args[-1] == "~" and b["filesystem"].args[-1] == "~/Projects/x"

    def test_same_server_two_token_values_is_one_id_and_no_token_in_output(self, ctx):
        a = defs(ctx, {"gh": {"command": "gh-mcp", "args": ["--token", S["flag_sp"], "serve"]}})
        b = defs(ctx, {"gh": {"command": "gh-mcp", "args": ["--token", "PLANTED-other-token-value", "serve"]}})
        assert a["gh"].id == b["gh"].id
        blob = json.dumps(a["gh"].to_dict()) + json.dumps(b["gh"].to_dict()) + repr(a) + repr(b)
        assert S["flag_sp"] not in blob and "PLANTED-other-token-value" not in blob

    def test_flag_equals_form(self, ctx):
        a = defs(ctx, {"s": {"command": "srv", "args": [f"--api-key={S['flag_eq']}", "--root=/data"]}})
        b = defs(ctx, {"s": {"command": "srv", "args": ["--api-key=another-PLANTED", "--root=/data"]}})
        c = defs(ctx, {"s": {"command": "srv", "args": [f"--api-key={S['flag_eq']}", "--root=/other"]}})
        assert a["s"].id == b["s"].id != c["s"].id
        assert a["s"].args == ["--api-key=[masked]", "--root=/data"]

    def test_positional_secret_is_masked_before_hash_and_display(self, ctx):
        a = defs(ctx, {"s": {"command": "srv", "args": ["run", S["positional"]]}})
        b = defs(ctx, {"s": {"command": "srv", "args": ["run", S["positional_b"]]}})
        m = defs(ctx, {"s": {"command": "srv", "args": ["run", S["mixed_token"]]}})
        assert a["s"].id == b["s"].id == m["s"].id
        assert a["s"].args == ["run", "[masked]"]

    @pytest.mark.parametrize(
        "arg",
        ["@modelcontextprotocol/server-filesystem", "codebase-memory-mcp-server-with-a-long-name", "server-v2-filesystem-tools",
         "/usr/local/lib/node_modules/some-long-package/dist/index.js", "--verbose", "8080", "localhost", "my.host.example"],
    )  # fmt: skip
    def test_ordinary_arguments_are_kept_and_change_the_id(self, ctx, arg):
        with_arg = defs(ctx, {"s": {"command": "srv", "args": [arg]}})["s"]
        without = defs(ctx, {"s": {"command": "srv", "args": []}})["s"]
        assert with_arg.args == [arg] and with_arg.id != without.id

    def test_command_change_changes_the_id(self, ctx):
        a = defs(ctx, {"s": {"command": "/opt/a/srv"}})["s"]
        b = defs(ctx, {"s": {"command": "/opt/b/srv"}})["s"]
        assert a.id != b.id and a.name == b.name

    def test_env_values_are_never_read_and_env_does_not_change_the_id(self, ctx):
        a = defs(ctx, {"s": {"command": "srv", "env": {"API_TOKEN": S["env"], "MODE": "x"}}})["s"]
        b = defs(ctx, {"s": {"command": "srv", "env": {"OTHER": "y"}}})["s"]
        assert a.id == b.id and a.env_var_names == ["API_TOKEN", "MODE"]
        assert S["env"] not in json.dumps(a.to_dict()) + repr(a)

    def test_id_format(self, ctx):
        d = defs(ctx, {"codebase-memory-mcp": {"command": "cbm"}})["codebase-memory-mcp"]
        assert d.id == f"mcp:codebase-memory-mcp#{d.fingerprint}" and len(d.fingerprint) == 8
        assert mcp.runtime_only_id("plugin_playwright") == "mcp:plugin_playwright#unknown"


class TestRemoteServers:
    def _url(self, ctx, url, headers=None, transport="http"):
        entry = {"type": transport, "url": url}
        if headers is not None:
            entry["headers"] = headers
        return defs(ctx, {"remote": entry})["remote"]

    def test_same_url_two_api_key_values_is_one_id_and_neither_appears(self, ctx):
        a = self._url(ctx, f"https://mcp.example.com:8443/v1/sse?api_key={S['query']}&mode=x")
        b = self._url(ctx, f"https://mcp.example.com:8443/v1/sse?api_key={S['query_b']}&mode=x")
        assert a.id == b.id
        blob = json.dumps(a.to_dict()) + json.dumps(b.to_dict()) + repr(a) + repr(b)
        assert S["query"] not in blob and S["query_b"] not in blob
        assert a.url == "https://mcp.example.com:8443/v1/sse?api_key=[masked]&mode=[masked]"

    def test_host_port_path_scheme_and_transport_each_change_the_id(self, ctx):
        base = self._url(ctx, "https://mcp.example.com/v1").id
        assert self._url(ctx, "https://other.example.com/v1").id != base
        assert self._url(ctx, "https://mcp.example.com:9000/v1").id != base
        assert self._url(ctx, "https://mcp.example.com/v2").id != base
        assert self._url(ctx, "http://mcp.example.com/v1").id != base
        assert self._url(ctx, "https://mcp.example.com/v1", transport="sse").id != base

    def test_userinfo_is_redacted_and_does_not_change_the_id(self, ctx):
        a = self._url(ctx, f"https://user:{S['userinfo']}@mcp.example.com/v1")
        b = self._url(ctx, "https://mcp.example.com/v1")
        assert a.id == b.id and S["userinfo"] not in json.dumps(a.to_dict()) and "user" not in a.url

    def test_headers_contribute_names_only(self, ctx):
        a = self._url(ctx, "https://mcp.example.com/v1", {"Authorization": f"Bearer {S['header']}", "X-Org": "acme"})
        b = self._url(ctx, "https://mcp.example.com/v1", {"Authorization": "Bearer other"})
        assert a.header_names == ["Authorization", "X-Org"]
        assert S["header"] not in json.dumps(a.to_dict()) + repr(a) and "acme" not in json.dumps(a.to_dict())
        assert a.id == b.id

    def test_unparseable_url_is_kept_out_of_the_output(self, ctx):
        d = self._url(ctx, f"not a url {S['query']}")
        assert S["query"] not in json.dumps(d.to_dict()) and d.url == "[unparseable url]"


class TestSourcesPerAgent:
    def test_claude_code_user_local_and_project_scopes(self, ctx, tmp_path):
        proj = ctx.home / "Projects" / "x"
        write_json(ctx.home / ".claude.json", {
            "mcpServers": {"user-srv": {"command": "u"}},
            "projects": {str(proj): {"mcpServers": {"local-srv": {"command": "l"}}}, "/elsewhere": {"mcpServers": {"x": {"command": "x"}}}},
        })  # fmt: skip
        write_json(proj / ".mcp.json", {"mcpServers": {"proj-srv": {"command": "p", "args": [S["project_positional"]],
                                                                 "env": {"K": S["project_env"]}}}})  # fmt: skip
        result = mcp.scan_definitions(agent(), dataclasses.replace(ctx, projects=(str(proj),)))
        got = {(d.name, d.scope, d.source) for d in result.definitions}
        assert got == {
            ("user-srv", "user", "~/.claude.json"),
            ("local-srv", "project:~/Projects/x", "~/.claude.json"),
            ("proj-srv", "project:~/Projects/x", "~/Projects/x/.mcp.json"),
        }
        blob = json.dumps([d.to_dict() for d in result.definitions])
        assert S["project_positional"] not in blob and S["project_env"] not in blob

    def test_only_the_ten_newest_projects_are_read(self, ctx):
        projects = []
        for n in range(12):
            p = ctx.home / f"p{n:02d}"
            write_json(p / ".mcp.json", {"mcpServers": {f"s{n:02d}": {"command": "c"}}})
            projects.append(str(p))
        result = mcp.scan_definitions(agent(), dataclasses.replace(ctx, projects=tuple(projects)))
        assert sorted(d.name for d in result.definitions) == [f"s{n:02d}" for n in range(10)]
        assert result.projects_not_read == 2

    def test_claude_desktop_and_cursor_read_their_own_files(self, ctx):
        write_json(
            ctx.home / "Library/Application Support/Claude/claude_desktop_config.json",
            {"mcpServers": {"notes-server": {"command": "t"}}},
        )
        write_json(ctx.home / ".cursor/mcp.json", {"mcpServers": {"cbm": {"command": "c"}}})
        write_json(ctx.home / ".claude.json", {"mcpServers": {"cc": {"command": "c"}}})
        assert [d.name for d in mcp.scan_definitions(agent("claude-desktop", "app"), ctx).definitions] == [
            "notes-server"
        ]
        assert [d.name for d in mcp.scan_definitions(agent("cursor", "app"), ctx).definitions] == ["cbm"]
        assert mcp.scan_definitions(agent("sculptor", "app"), ctx).applies is False

    def test_missing_file_is_no_servers_and_malformed_file_is_a_gap(self, ctx):
        assert mcp.scan_definitions(agent(), ctx).unreadable == []
        (ctx.home / ".claude.json").write_text("{not json")
        result = mcp.scan_definitions(agent(), ctx)
        assert result.definitions == [] and result.unreadable == ["~/.claude.json"]

    def test_malformed_entries_do_not_hide_good_ones(self, ctx):
        got = defs(
            ctx, {"bad1": "string", "bad2": {"args": 7}, "bad3": None, "good": {"command": "g", "args": ["a", 3, None]}}
        )
        assert "good" in got and got["good"].args == ["a"]

    def test_hostile_server_name_is_data(self, ctx):
        name = "<img src=x onerror=alert(1)>"
        assert name in defs(ctx, {name: {"command": "c"}})


class TestRuntimeAttribution:
    """Runtime calls carry a name only. Never pick silently between two candidates."""

    def _two(self, ctx):
        proj = ctx.home / "Projects" / "x"
        write_json(ctx.home / ".claude.json", {"mcpServers": {"fs": {"command": "fs", "args": ["~"]}}})
        write_json(proj / ".mcp.json", {"mcpServers": {"fs": {"command": "fs", "args": ["."]}}})
        return mcp.scan_definitions(agent(), dataclasses.replace(ctx, projects=(str(proj),))).definitions, proj

    def test_one_candidate_is_exact(self, ctx):
        d = list(defs(ctx, {"only": {"command": "c"}}).values())
        assert mcp.attach_runtime("only", d, session_cwd=None) == (d[0].id, "exact", None)

    def test_no_candidate_goes_to_unknown_with_reason(self, ctx):
        node, join, reason = mcp.attach_runtime("plugin_playwright", [], session_cwd=None)
        assert node == "mcp:plugin_playwright#unknown" and join == "exact" and reason

    def test_two_candidates_with_a_session_directory_resolve_by_project_as_heuristic(self, ctx):
        d, proj = self._two(ctx)
        node, join, reason = mcp.attach_runtime("fs", d, session_cwd="~/Projects/x")
        project_def = next(x for x in d if x.scope.startswith("project:"))
        assert (node, join, reason) == (project_def.id, "heuristic", None)

    def test_two_candidates_without_a_session_directory_go_to_unknown(self, ctx):
        d, _ = self._two(ctx)
        node, join, reason = mcp.attach_runtime("fs", d, session_cwd=None)
        assert node == "mcp:fs#unknown" and "2" in reason

    def test_two_candidates_and_a_directory_matching_neither_go_to_unknown(self, ctx):
        d, _ = self._two(ctx)
        assert mcp.attach_runtime("fs", d, session_cwd="~/elsewhere")[0] == "mcp:fs#unknown"

    def test_identical_definitions_in_two_places_are_one_node(self, ctx):
        proj = ctx.home / "p"
        write_json(ctx.home / ".claude.json", {"mcpServers": {"same": {"command": "c"}}})
        write_json(proj / ".mcp.json", {"mcpServers": {"same": {"command": "c"}}})
        d = mcp.scan_definitions(agent(), dataclasses.replace(ctx, projects=(str(proj),))).definitions
        assert len({x.id for x in d}) == 1
        assert mcp.attach_runtime("same", d, session_cwd=None)[:2] == (d[0].id, "exact")


class TestReader:
    R = mcp_server.READER

    def test_findings_per_definition_with_node_id_and_scope(self, ctx):
        write_json(
            ctx.home / ".claude.json", {"mcpServers": {"gh": {"command": "gh-mcp", "env": {"GH_TOKEN": S["env"]}}}}
        )
        found = self.R.read(agent(), ctx)
        server = next(f for f in found if f.key == "mcp_server")
        assert (server.category, server.state, server.scope, server.source) == (
            "integration",
            Tri.YES,
            "user",
            "~/.claude.json",
        )
        assert server.label == "gh" and server.location.startswith("mcp:gh#")
        assert [f.label for f in found if f.key == "mcp_env_var"] == ["GH_TOKEN"]
        assert S["env"] not in repr(found)

    def test_no_config_is_known_no_and_malformed_is_unknown(self, ctx):
        none = self.R.read(agent(), ctx)
        assert [(f.key, f.state) for f in none] == [("mcp_configured", Tri.NO)]
        (ctx.home / ".claude.json").write_text("{bad")
        bad = self.R.read(agent(), ctx)
        assert any(f.state is Tri.UNKNOWN and "could not be read" in f.reason for f in bad)

    def test_applies_only_to_agents_with_a_known_config(self):
        assert self.R.applies_to(agent()) and self.R.applies_to(agent("cursor", "app"))
        assert not self.R.applies_to(agent("sculptor", "app"))

    def test_reader_is_discovered(self):
        assert "mcp_server" in {r.name for r in findings.load_readers()}


class TestNoSecretAnywhere:
    def test_planted_values_in_every_position_and_both_config_levels(self, ctx, caplog):
        proj = ctx.home / "Projects" / "x"
        entry = {
            "command": "srv",
            "args": ["--token", S["flag_sp"], f"--api-key={S['flag_eq']}", S["positional"], S["mixed_token"]],
            "env": {"SECRET": S["env"]},
        }
        remote = {"type": "http", "url": f"https://u:{S['userinfo']}@h.example/p?key={S['query']}",
                  "headers": {"Authorization": f"Bearer {S['header']}"}}  # fmt: skip
        write_json(ctx.home / ".claude.json", {"mcpServers": {"a": entry, "r": remote}})
        write_json(proj / ".mcp.json", {"mcpServers": {"b": {**entry, "args": [S["project_positional"]],
                                                              "env": {"K": S["project_env"]}}, "r2": remote}})  # fmt: skip
        caplog.set_level("DEBUG")
        c = dataclasses.replace(ctx, projects=(str(proj),))
        result = mcp.scan_definitions(agent(), c)
        blob = json.dumps([d.to_dict() for d in result.definitions]) + repr(result)
        blob += repr(mcp_server.READER.read(agent(), c)) + caplog.text
        assert len(result.definitions) == 4
        for name, value in S.items():
            if name in ("positional_b", "query_b"):
                continue
            assert value not in blob, name


class TestSecurityReviewFindings:
    """Commit security review of 6102b10: secrets in header arguments, NAME=value arguments,
    URL path segments and the command string itself."""

    @pytest.mark.parametrize(
        "args",
        [
            ["-H", "Authorization: Bearer PLANTED-hdr-arg-01"],
            ["--header", "X-Api-Key: PLANTED-hdr-arg-02"],
            ["--header=Authorization: Bearer PLANTED-hdr-arg-03"],
            ["-HAuthorization:PLANTED-hdr-arg-04"],
            ["API_KEY=PLANTED-env-arg-05"],
            ["-e", "GITHUB_TOKEN=PLANTED-env-arg-06"],
            ["--env", "DB_PASSWORD=PLANTED-env-arg-07"],
            ["run", "--config", '{"token": "PLANTED-json-arg-08"}'],
            ["-u", "user:PLANTED-userpass-09"],
            ["https://u:PLANTED-url-arg-10@h.example/x"],
        ],
    )
    def test_secret_bearing_arguments_are_masked(self, ctx, args):
        a = defs(ctx, {"s": {"command": "srv", "args": args}})["s"]
        blob = json.dumps(a.to_dict()) + repr(a)
        assert "PLANTED" not in blob, a.args
        other = [x.replace("PLANTED", "OTHERVAL") for x in args]
        assert defs(ctx, {"s": {"command": "srv", "args": other}})["s"].id == a.id

    def test_header_argument_keeps_the_header_name(self, ctx):
        a = defs(ctx, {"s": {"command": "srv", "args": ["--header", "X-Api-Key: PLANTED-x"]}})["s"]
        assert a.args == ["--header", "X-Api-Key: [masked]"]

    def test_token_shaped_url_path_segment_is_masked_and_not_part_of_the_id(self, ctx):
        tok_a = "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fPLANTED12"
        tok_b = "zY9xW7vU5tS3rQ1pO9nM7lK5jI3hG1fOTHERVAL0"
        a = defs(ctx, {"r": {"type": "sse", "url": f"https://mcp.example.com/sse/{tok_a}/events"}})["r"]
        b = defs(ctx, {"r": {"type": "sse", "url": f"https://mcp.example.com/sse/{tok_b}/events"}})["r"]
        assert a.id == b.id and a.url == "https://mcp.example.com/sse/[masked]/events"
        c = defs(
            ctx,
            {"r": {"type": "sse", "url": "https://mcp.example.com/sse/ghp_PLANTEDpath000000000000000000000000000001"}},
        )["r"]
        assert "PLANTED" not in json.dumps(c.to_dict())

    def test_ordinary_url_path_is_kept(self, ctx):
        a = defs(ctx, {"r": {"type": "http", "url": "https://mcp.example.com/v1/organizations/acme-corp/servers"}})["r"]
        assert a.url == "https://mcp.example.com/v1/organizations/acme-corp/servers"

    @pytest.mark.parametrize(
        "command",
        [
            "env API_TOKEN=PLANTED-cmd-01 npx server",
            "srv --token PLANTED-cmd-02",
            "srv --api-key=PLANTED-cmd-03",
            "/opt/bin/srv ghp_PLANTEDcmd00000000000000000000000000000004",
        ],
    )
    def test_secret_inside_the_command_string_is_masked(self, ctx, command):
        a = defs(ctx, {"s": {"command": command}})["s"]
        assert "PLANTED" not in json.dumps(a.to_dict()) + repr(a)
        assert defs(ctx, {"s": {"command": command.replace("PLANTED", "OTHERVAL")}})["s"].id == a.id


class TestCommandStringIsParsedNotSplitOnSpaces:
    """Ruling on PR #173: a quoted header in a command string is a secret in a known position."""

    def test_quoted_header_is_one_argument_and_keeps_only_its_name(self, ctx):
        d = defs(ctx, {"s": {"command": 'srv -H "Authorization: Bearer PLANTED-quoted-header-01"'}})["s"]
        assert "PLANTED" not in json.dumps(d.to_dict()) + repr(d)
        assert d.command == f"srv -H Authorization: {mcp.MARK}"
        other = defs(ctx, {"s": {"command": 'srv -H "Authorization: Bearer OTHERVAL-quoted-header-01"'}})["s"]
        assert other.id == d.id and d.masked_parts == 1

    def test_quoted_name_value_is_masked(self, ctx):
        d = defs(ctx, {"s": {"command": 'env "API_TOKEN=PLANTED quoted value 02" npx server'}})["s"]
        assert "PLANTED" not in json.dumps(d.to_dict()) + repr(d)
        assert "quoted value" not in json.dumps(d.to_dict())
        assert d.command.startswith("env API_TOKEN=") and d.command.endswith("npx server")

    @pytest.mark.parametrize(
        "command",
        [
            'srv -H "Authorization: Bearer PLANTED-unbalanced-03',
            "srv --note 'PLANTED-unbalanced-04 and more",
            'srv "PLANTED-unbalanced-05',
        ],
    )
    def test_unbalanced_quotes_show_and_hash_the_executable_only(self, ctx, command):
        d = defs(ctx, {"s": {"command": command}})["s"]
        assert "PLANTED" not in json.dumps(d.to_dict()) + repr(d)
        assert d.command == f"srv {mcp.MARK}" and d.masked_parts == 1
        assert defs(ctx, {"s": {"command": 'srv "anything else'}})["s"].id == d.id

    def test_unbalanced_quote_in_the_executable_itself_shows_nothing_of_it(self, ctx):
        d = defs(ctx, {"s": {"command": '"PLANTED-exe-06 --token x'}})["s"]
        assert "PLANTED" not in json.dumps(d.to_dict()) + repr(d)
        assert d.command == mcp.MARK and d.masked_parts == 1

    def test_plain_command_strings_are_unchanged(self, ctx):
        assert defs(ctx, {"s": {"command": "npx -y @scope/server /srv/data"}})["s"].command == (
            "npx -y @scope/server /srv/data"
        )


class TestGeneratedSecretsInMcpDefinitions:
    """200 seeded secrets in every argument, URL and command form the redaction claims to cover.

    No run of 8 characters of a secret may survive in the definition, and the
    node id must not depend on the secret. Hand-picked examples kept missing
    forms; this is the same guard the command masker has.
    """

    CHARSET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789,}{:/+=_-.@%~"
    ARG_FORMS = (
        ["--token", "{s}"],
        ["--api-key={s}"],
        ["--client-secret", "{s}", "serve"],
        ["-H", "Authorization: Bearer {s}"],
        ["--header", "X-Api-Key: {s}"],
        ["--header=X-Api-Key: {s}"],
        ["-HX-Api-Key:{s}"],
        ["-e", "SERVICE_TOKEN={s}"],
        ["--env", "DB_PASSWORD={s}"],
        ["-eSERVICE_TOKEN={s}"],
        ["API_KEY={s}"],
        ["-u", "admin:{s}"],
        ["--user", "admin:{s}"],
        ["-uadmin:{s}"],
        ["--password={s}"],
        ["-p{s}"],
    )
    URL_FORMS = (
        "https://user:{u}@mcp.example.com/v1",
        "https://mcp.example.com/v1?api_key={q}",
        "https://mcp.example.com/v1?x=1&access_token={q}",
        "https://mcp.example.com/v1?session={q}",
    )
    COMMAND_FORMS = (
        "env API_TOKEN={c} npx server",
        "srv --token {c}",
        "srv --api-key={c}",
        "srv -H Authorization:{c}",
        'srv -H "Authorization: Bearer {c}"',
        "srv --header 'X-Api-Key: {c}' serve",
        'env "API_TOKEN={c}" npx server',
        'srv -H "Authorization: Bearer {c}',
    )

    @staticmethod
    def _secrets(charset):
        import random

        rng = random.Random(20261202)
        return ["".join(rng.choice(charset) for _ in range(rng.randint(12, 48))) for _ in range(200)]

    @staticmethod
    def _leak(secret, blob):
        return next((secret[i : i + 8] for i in range(len(secret) - 7) if secret[i : i + 8] in blob), None)

    def test_argument_forms(self, ctx):
        failures = []
        for secret in self._secrets(self.CHARSET):
            for form in self.ARG_FORMS:
                args = [a.format(s=secret) for a in form]
                d = defs(ctx, {"s": {"command": "srv", "args": args}})["s"]
                if self._leak(secret, json.dumps(d.to_dict()) + repr(d)):
                    failures.append(" ".join(form))
        assert not failures, f"{len(failures)} leaks; forms: {sorted(set(failures))}"

    def test_argument_forms_do_not_change_the_id(self, ctx):
        a, b = self._secrets(self.CHARSET)[:2]
        changed = []
        for form in self.ARG_FORMS:
            one = defs(ctx, {"s": {"command": "srv", "args": [x.format(s=a) for x in form]}})["s"].id
            two = defs(ctx, {"s": {"command": "srv", "args": [x.format(s=b) for x in form]}})["s"].id
            if one != two:
                changed.append(" ".join(form))
        assert not changed, changed

    def test_url_forms(self, ctx):
        failures = []
        for secret in self._secrets(self.CHARSET):
            userinfo = "".join(c for c in secret if c not in "/@:%")
            query = "".join(c for c in secret if c not in "&#%+")
            for form in self.URL_FORMS:
                planted = userinfo if "{u}" in form else query
                d = defs(ctx, {"r": {"type": "http", "url": form.format(u=userinfo, q=query)}})["r"]
                if len(planted) >= 8 and self._leak(planted, json.dumps(d.to_dict()) + repr(d)):
                    failures.append(form)
        assert not failures, f"{len(failures)} leaks; forms: {sorted(set(failures))}"

    def test_token_shaped_url_path_segments(self, ctx):
        import random
        import uuid

        rng = random.Random(7)
        jwt = ".".join(
            "".join(rng.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") for _ in range(n))
            for n in (20, 40, 30)
        )
        lower = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(32))
        for segment in (jwt, lower, str(uuid.UUID(int=rng.getrandbits(128))), "key=" + lower, "s;token=" + lower):
            d = defs(ctx, {"r": {"type": "sse", "url": f"https://mcp.example.com/sse/{segment}/events"}})["r"]
            assert not self._leak(segment.split("=")[-1], json.dumps(d.to_dict())), segment

    def test_command_string_forms(self, ctx):
        failures = []
        for secret in self._secrets(self.CHARSET.replace(" ", "")):
            for form in self.COMMAND_FORMS:
                d = defs(ctx, {"s": {"command": form.format(c=secret)}})["s"]
                if self._leak(secret, json.dumps(d.to_dict()) + repr(d)):
                    failures.append(form)
        assert not failures, f"{len(failures)} leaks; forms: {sorted(set(failures))}"


class TestMaskedPartsCount:
    def test_counts_every_masked_argument_and_url_part(self, ctx):
        d = defs(ctx, {
            "plain": {"command": "srv", "args": ["--root", "/data"]},
            "two": {"command": "srv", "args": ["--token", "x", "-H", "A: b", "--root", "/data"]},
            "cmd": {"command": "srv --token x", "args": ["-u", "me:pw"]},
            "url": {"type": "http", "url": "https://u:p@h.example/v1?a=1&b=2"},
        })  # fmt: skip
        assert d["plain"].masked_parts == 0 and d["plain"].to_dict()["masked_parts"] == 0
        assert d["two"].masked_parts == 2
        assert d["cmd"].masked_parts == 2
        assert d["url"].masked_parts == 2


class TestReviewFindingUrlQueryWithoutEquals:
    """A URL query with no '=' is a bare value. It must not be shown as a parameter name."""

    @pytest.mark.parametrize(
        "query",
        ["ghp_PLANTEDquery0000000000000000000000000001", "PLANTEDbareQueryValue9", "a=1&ghp_PLANTEDquery0000000000000000000000000002",
         "sk-PLANTEDquery000000000000000000000=x", "PLANTED%20value"],
    )  # fmt: skip
    def test_bare_or_token_named_query_parts_are_masked(self, ctx, query):
        d = defs(ctx, {"r": {"type": "sse", "url": f"https://h.example/sse?{query}"}})["r"]
        assert "PLANTED" not in json.dumps(d.to_dict()) + repr(d), d.url

    def test_ordinary_query_names_are_kept(self, ctx):
        d = defs(ctx, {"r": {"type": "http", "url": "https://h.example/v1?mode=fast&region=eu"}})["r"]
        assert d.url == "https://h.example/v1?mode=[masked]&region=[masked]"
