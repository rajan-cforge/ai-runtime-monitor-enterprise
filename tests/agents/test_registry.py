"""T1 — canonical agent list: identity keys, discovery, components."""

from __future__ import annotations

import json
import sqlite3

import pytest

from claude_monitoring.agents import registry
from claude_monitoring.agents.model import Tri
from tests.agents.conftest import CLAUDE_EXT_ID, make_app, make_launch_agent


def _by_id(agents):
    return {a.id: a for a in agents}


class TestIdentityKey:
    def test_slugs_are_unique_lowercase_and_not_paths(self):
        slugs = [e.slug for e in registry.KNOWN_AGENTS]
        assert len(slugs) == len(set(slugs))
        for slug in slugs:
            assert slug == slug.lower()
            assert "/" not in slug and " " not in slug

    def test_aliases_do_not_collide_with_slugs_or_each_other(self):
        slugs = {e.slug for e in registry.KNOWN_AGENTS}
        aliases = [a for e in registry.KNOWN_AGENTS for a in e.aliases]
        assert len(aliases) == len(set(aliases))
        assert not slugs & set(aliases)

    def test_alias_resolves_to_canonical_id(self, populated):
        agents = registry.discover_agents(populated)
        resolved = registry.resolve_agent_id("app:com.cluely.app", agents)
        assert resolved == "cluely"

    def test_unknown_id_resolves_to_none(self, populated):
        agents = registry.discover_agents(populated)
        assert registry.resolve_agent_id("../../etc/passwd", agents) is None
        assert registry.resolve_agent_id("", agents) is None


class TestDiscoveryOfGroundTruth:
    EXPECTED = {
        "claude-code",
        "claude-desktop",
        "chatgpt-desktop",
        "cursor",
        "ollama",
        "openclaw",
        "codex-cli",
        "gemini-cli",
        "claude-in-chrome",
        "sculptor",
        "cluely",
        "codexbar",
    }

    def test_every_ground_truth_agent_is_listed(self, populated):
        assert set(_by_id(registry.discover_agents(populated))) >= self.EXPECTED

    def test_five_previously_invisible_items_appear(self, populated):
        agents = _by_id(registry.discover_agents(populated))
        assert {"sculptor", "cluely", "codexbar"} <= set(agents)
        openclaw_kinds = {(c.kind, c.name) for c in agents["openclaw"].components}
        assert ("launch_agent", "ai.openclaw.gateway") in openclaw_kinds
        chatgpt_names = {c.name for c in agents["chatgpt-desktop"].components if c.kind == "helper"}
        assert "SkyComputerUseService" in chatgpt_names

    def test_non_agent_app_is_not_listed(self, populated):
        agents = registry.discover_agents(populated)
        assert not [a for a in agents if "safari" in a.id.lower()]

    def test_empty_machine_lists_nothing(self, machine):
        assert registry.discover_agents(machine) == []

    def test_claude_code_version_is_highest_installed_not_lexical(self, populated):
        agent = _by_id(registry.discover_agents(populated))["claude-code"]
        assert agent.version == "2.1.333"

    def test_app_version_comes_from_info_plist(self, populated):
        assert _by_id(registry.discover_agents(populated))["sculptor"].version == "0.1.0"

    def test_extension_profiles_collapse_to_one_agent_with_instances(self, populated):
        agent = _by_id(registry.discover_agents(populated))["claude-in-chrome"]
        instances = [c for c in agent.components if c.kind == "extension"]
        assert len(instances) == 3
        assert agent.version == "1.0.109"

    def test_all_installed_components_are_exact_joins(self, populated):
        for agent in registry.discover_agents(populated):
            for comp in agent.components:
                assert comp.join == "exact", (agent.id, comp)

    def test_corrupt_info_plist_does_not_hide_other_agents(self, populated):
        (populated.applications / "Cluely.app" / "Contents" / "Info.plist").write_bytes(b"\x00not a plist")
        agents = _by_id(registry.discover_agents(populated))
        assert "sculptor" in agents and "claude-desktop" in agents


class TestUnknownAgents:
    def test_unclaimed_ai_launch_agent_gets_derived_id_and_is_heuristic(self, machine):
        make_launch_agent(
            machine.home / "Library" / "LaunchAgents", "com.example.chatgpt-relay", ["/usr/local/bin/relay"]
        )
        agents = _by_id(registry.discover_agents(machine))
        agent = agents["launchd:com.example.chatgpt-relay"]
        assert agent.known is False
        assert agent.components[0].join == "heuristic"

    def test_ordinary_launch_agent_is_ignored(self, populated):
        ids = set(_by_id(registry.discover_agents(populated)))
        assert not [i for i in ids if "keystone" in i]

    def test_hostile_label_is_carried_as_data_not_interpreted(self, machine):
        label = "ai.openai.<img src=x onerror=alert(1)>"
        make_launch_agent(machine.home / "Library" / "LaunchAgents", label, ["/bin/true"])
        agents = _by_id(registry.discover_agents(machine))
        assert f"launchd:{label}" in agents


class TestNoCredentialValue:
    """INV-A, T1 share: LaunchAgent env values must never leave the reader."""

    def test_launchd_env_value_absent_from_every_field(self, populated):
        blob = json.dumps([a.to_dict() for a in registry.discover_agents(populated)])
        assert "PLANTED-LAUNCHD-SECRET-9f3a" not in blob


class TestDatabaseBackedParts:
    @pytest.fixture
    def conn(self):
        c = sqlite3.connect(":memory:")
        c.row_factory = sqlite3.Row
        c.execute(
            "CREATE TABLE assets (id TEXT, type TEXT, name TEXT, version TEXT, install_path TEXT,"
            " source TEXT, is_vigil_component INTEGER DEFAULT 0)"
        )
        c.execute("CREATE TABLE browser_sessions (id INTEGER PRIMARY KEY, service TEXT NOT NULL, visit_time TEXT)")
        rows = [
            ("a1", "ai_tool", "slack", None, "/x/openclaw/skills/slack", "openclaw-skills"),
            ("a2", "ai_tool", "llama3:latest", None, None, "ollama-models"),
            ("a3", "ai_tool", "codebase-memory-tracing", None, "/h/.claude/skills/t", "claude-code-skills"),
            ("a4", "ai_tool", "gh", "2.0", None, "ai-tool-versions"),
            ("a5", "python_package", "requests", "2.0", "/site", "python-packages"),
        ]
        c.executemany("INSERT INTO assets (id,type,name,version,install_path,source) VALUES (?,?,?,?,?,?)", rows)
        c.executemany(
            "INSERT INTO browser_sessions (service, visit_time) VALUES (?, ?)",
            [
                ("Claude Web", "2026-11-29T00:00:00"),
                ("Claude Web", "2026-11-30T00:00:00"),
                ("ChatGPT", "2026-11-30T00:00:00"),
            ],
        )
        return c

    def test_ai_tool_bucket_is_split_into_skills_and_models(self, populated, conn):
        agents = _by_id(registry.discover_agents(populated, conn))
        assert ("skill", "slack") in {(c.kind, c.name) for c in agents["openclaw"].components}
        assert ("model", "llama3:latest") in {(c.kind, c.name) for c in agents["ollama"].components}
        assert ("skill", "codebase-memory-tracing") in {(c.kind, c.name) for c in agents["claude-code"].components}

    def test_gh_and_plain_packages_are_not_agents_or_components(self, populated, conn):
        agents = registry.discover_agents(populated, conn)
        names = {c.name for a in agents for c in a.components} | {a.id for a in agents}
        assert "gh" not in names and "requests" not in names

    def test_browser_tabs_become_web_agents_with_unknown_inventory(self, populated, conn):
        agents = _by_id(registry.discover_agents(populated, conn))
        web = agents["web:claude.ai"]
        assert web.kind == "web"
        assert web.installed.state is Tri.UNKNOWN and web.installed.reason

    def test_missing_tables_degrade_to_filesystem_only(self, populated):
        empty = sqlite3.connect(":memory:")
        empty.row_factory = sqlite3.Row
        agents = _by_id(registry.discover_agents(populated, empty))
        assert "claude-code" in agents


class TestWebAgentIds:
    """Ruling 2026-12-01: a web agent id is its host, from the registry's host map, never the display name."""

    def _conn(self, services):
        c = sqlite3.connect(":memory:")
        c.execute("CREATE TABLE browser_sessions (id INTEGER PRIMARY KEY, service TEXT NOT NULL, visit_time TEXT)")
        c.executemany("INSERT INTO browser_sessions (service, visit_time) VALUES (?, 'x')", [(s,) for s in services])
        return c

    def test_id_is_the_canonical_host(self, machine):
        agents = _by_id(registry.discover_agents(machine, self._conn(["Claude Web", "ChatGPT", "Gemini"])))
        assert set(agents) == {"web:claude.ai", "web:chatgpt.com", "web:gemini.google.com"}
        assert agents["web:claude.ai"].name == "Claude Web"

    def test_old_display_name_id_is_an_alias(self, machine):
        agents = registry.discover_agents(machine, self._conn(["Claude Web"]))
        assert registry.resolve_agent_id("web:claude-web", agents) == "web:claude.ai"

    def test_service_not_in_the_host_map_is_grouped_as_unmapped_not_named(self, machine):
        agents = _by_id(registry.discover_agents(machine, self._conn(["<img src=x>", "Mystery AI", "Claude Web"])))
        assert set(agents) == {"web:claude.ai", "web:unmapped"}
        assert agents["web:unmapped"].known is False
        assert "2" in agents["web:unmapped"].installed.reason


class TestReviewerFindingsRegistry:
    """Regressions for the independent review of T1 (BLOCK, 2026-11-30)."""

    def test_package_json_that_is_not_an_object_does_not_abort_discovery(self, populated):
        (populated.brew / "lib/node_modules/openclaw/package.json").write_text('["not", "an", "object"]')
        agents = _by_id(registry.discover_agents(populated))
        assert "openclaw" in agents and "claude-code" in agents and "sculptor" in agents

    def test_malformed_program_arguments_do_not_abort_discovery(self, populated):
        import plistlib

        bad = populated.home / "Library" / "LaunchAgents" / "com.example.bad.plist"
        with open(bad, "wb") as fh:
            plistlib.dump({"Label": "com.example.bad", "ProgramArguments": 7}, fh)
        assert "claude-code" in _by_id(registry.discover_agents(populated))

    def test_launch_agent_with_agent_path_as_data_argument_is_not_attached(self, populated):
        data = str(populated.applications / "Cursor.app" / "Contents" / "Resources")
        make_launch_agent(populated.home / "Library" / "LaunchAgents", "com.example.backup", ["/usr/bin/rsync", data])
        cursor = _by_id(registry.discover_agents(populated))["cursor"]
        assert not [c for c in cursor.components if c.kind == "launch_agent"]

    def test_launch_agent_whose_program_is_inside_an_agent_is_attached_as_heuristic(self, populated):
        program = str(populated.applications / "Sculptor.app" / "Contents" / "MacOS" / "sculptor-helper")
        make_launch_agent(populated.home / "Library" / "LaunchAgents", "com.example.sculptor-helper", [program])
        comps = [
            c for c in _by_id(registry.discover_agents(populated))["sculptor"].components if c.kind == "launch_agent"
        ]
        assert [(c.name, c.join) for c in comps] == [("com.example.sculptor-helper", "heuristic")]

    def test_claimed_label_without_any_install_is_not_reported_as_installed(self, machine):
        make_launch_agent(machine.home / "Library" / "LaunchAgents", "com.ollama.ollama", ["/gone/ollama"])
        ollama = _by_id(registry.discover_agents(machine))["ollama"]
        assert ollama.installed.state is Tri.UNKNOWN and ollama.installed.reason

    def test_id_is_stable_when_the_app_is_renamed_and_upgraded(self, machine):
        import shutil

        make_app(machine.applications, "Claude", "com.anthropic.claudefordesktop", "1.0.0")
        before = [a.id for a in registry.discover_agents(machine)]
        shutil.rmtree(machine.applications / "Claude.app")
        make_app(machine.applications, "Claude Renamed", "com.anthropic.claudefordesktop", "9.9.9")
        after = registry.discover_agents(machine)
        assert before == [a.id for a in after] == ["claude-desktop"]
        assert after[0].version == "9.9.9"

    def test_unreadable_scan_root_is_reported_not_silently_empty(self, machine):
        import shutil

        shutil.rmtree(machine.applications)
        gaps = registry.discovery_gaps(machine)
        assert any("Applications" in g for g in gaps)

    def test_launchd_program_is_recorded_for_exact_labels_only(self, populated):
        openclaw = _by_id(registry.discover_agents(populated))["openclaw"]
        assert set(openclaw.launchd_programs) == {"ai.openclaw.gateway"}


class TestSecondReviewFindingsRegistry:
    def test_unregistered_launch_agent_with_missing_program_is_not_installed(self, machine):
        make_launch_agent(machine.home / "Library" / "LaunchAgents", "com.foo.claude-helper", ["/gone/helper"])
        agent = _by_id(registry.discover_agents(machine))["launchd:com.foo.claude-helper"]
        assert agent.installed.state is Tri.UNKNOWN and agent.installed.reason

    def test_unregistered_launch_agent_with_existing_program_is_installed(self, machine):
        program = machine.home / "bin" / "helper"
        program.parent.mkdir()
        program.write_text("")
        make_launch_agent(machine.home / "Library" / "LaunchAgents", "com.foo.claude-helper", [str(program)])
        agent = _by_id(registry.discover_agents(machine))["launchd:com.foo.claude-helper"]
        assert agent.installed.state is Tri.YES

    def test_interpreter_hosted_flag(self, populated):
        agents = _by_id(registry.discover_agents(populated))
        assert agents["openclaw"].interpreter_hosted and agents["codex-cli"].interpreter_hosted
        assert not agents["claude-code"].interpreter_hosted and not agents["sculptor"].interpreter_hosted


class TestFourthReviewFindingsRegistry:
    def test_unreadable_bundle_is_listed_as_unknown_not_dropped(self, populated):
        (populated.applications / "Cluely.app" / "Contents" / "Info.plist").write_bytes(b"\x00not a plist")
        agents = _by_id(registry.discover_agents(populated))
        entry = agents["app:unreadable"]
        assert entry.known is False and entry.installed.state is Tri.UNKNOWN
        assert entry.installed.reason == "1 app bundle could not be read"
        assert [c.name for c in entry.components] == ["Cluely.app"]
        assert "cluely" not in agents and "sculptor" in agents

    def test_no_unreadable_entry_when_every_bundle_reads(self, populated):
        assert "app:unreadable" not in _by_id(registry.discover_agents(populated))

    def test_helper_alone_does_not_establish_an_install(self, machine):
        helper = machine.home / ".codex/computer-use/Codex Computer Use.app/Contents/MacOS"
        helper.mkdir(parents=True)
        (helper / "SkyComputerUseService").write_text("")
        agent = _by_id(registry.discover_agents(machine))["chatgpt-desktop"]
        assert agent.installed.state is Tri.UNKNOWN and "helper" in agent.installed.reason

    def test_empty_extension_directory_does_not_establish_an_install(self, machine):
        ext = machine.home / "Library/Application Support/Google/Chrome/Default/Extensions" / CLAUDE_EXT_ID
        ext.mkdir(parents=True)
        agent = _by_id(registry.discover_agents(machine))["claude-in-chrome"]
        assert agent.installed.state is Tri.UNKNOWN and agent.installed.reason

    def test_extension_with_a_manifest_is_installed(self, populated):
        agent = _by_id(registry.discover_agents(populated))["claude-in-chrome"]
        assert agent.installed.state is Tri.YES and agent.version == "1.0.109"
