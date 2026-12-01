"""T1 — running / not-running / unknown from the process table."""

from __future__ import annotations

from claude_monitoring.agents import registry, runstate
from claude_monitoring.agents.model import Tri
from claude_monitoring.agents.runstate import ProcessInfo


def _p(pid, exe, name="", ppid=1, cmdline=()):
    return ProcessInfo(pid=pid, ppid=ppid, name=name or exe.rsplit("/", 1)[-1], exe=exe, cmdline=tuple(cmdline))


def _states(populated, procs, self_pid=999_999):
    agents = registry.discover_agents(populated)
    return runstate.compute_run_states(agents, procs, populated, self_pid=self_pid)


class TestExactJoin:
    def test_claude_code_matched_by_exe_path_although_name_is_a_version(self, populated):
        exe = str(populated.home / ".local/share/claude/versions/2.1.333")
        states = _states(populated, [_p(10, exe, name="2.1.333"), _p(11, exe, name="2.1.333")])
        rs = states["claude-code"]
        assert rs.state == "running" and rs.join == "exact"
        assert sorted(p.pid for p in rs.processes) == [10, 11]

    def test_app_helper_inside_bundle_is_matched(self, populated):
        exe = str(
            populated.applications / "Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"
        )
        assert _states(populated, [_p(20, exe)])["claude-desktop"].state == "running"

    def test_helper_outside_bundle_is_matched_by_its_own_anchor(self, populated):
        exe = str(populated.home / ".codex/computer-use/Codex Computer Use.app/Contents/MacOS/SkyComputerUseService")
        assert _states(populated, [_p(30, exe)])["chatgpt-desktop"].state == "running"

    def test_interpreter_running_agent_script_is_matched_by_script_path(self, populated):
        node = str(populated.brew / "bin/node")
        script = str(populated.brew / "lib/node_modules/openclaw/dist/index.js")
        rs = _states(populated, [_p(40, node, name="node", cmdline=(node, script))])["openclaw"]
        assert rs.state == "running" and rs.join == "exact"

    def test_plain_node_process_is_not_attributed(self, populated):
        node = str(populated.brew / "bin/node")
        states = _states(populated, [_p(41, node, name="node", cmdline=(node, "/tmp/other.js"))])
        assert all(s.state != "running" for s in states.values())

    def test_child_of_agent_process_is_labelled_via_parent(self, populated):
        exe = str(populated.home / ".local/share/claude/versions/2.1.333")
        procs = [_p(50, exe, name="2.1.333"), _p(51, "/bin/zsh", ppid=50), _p(52, "/usr/bin/git", ppid=51)]
        rs = _states(populated, procs)["claude-code"]
        via = {p.pid: p.via for p in rs.processes}
        assert via == {50: "exe", 51: "parent", 52: "parent"}


class TestNoNameGuessing:
    """INV-D: a name substring never produces a running state."""

    def test_apple_cursor_ui_service_is_not_cursor(self, populated):
        exe = "/System/Library/PrivateFrameworks/TextInputUIMacHelper.framework/XPCServices/CursorUIViewService"
        assert _states(populated, [_p(60, exe, name="CursorUIViewService")])["cursor"].state == "not-running"

    def test_process_named_claude_elsewhere_is_not_claude_code(self, populated):
        assert _states(populated, [_p(61, "/tmp/claude", name="claude")])["claude-code"].state == "not-running"

    def test_sibling_directory_with_same_prefix_is_not_matched(self, populated):
        exe = str(populated.applications / "Claude.app.backup/Contents/MacOS/Claude")
        assert _states(populated, [_p(62, exe)])["claude-desktop"].state == "not-running"


class TestTriState:
    def test_installed_and_no_process_is_not_running(self, populated):
        rs = _states(populated, [])["sculptor"]
        assert rs.state == "not-running" and rs.reason is None

    def test_failed_sweep_is_unknown_with_reason_for_every_agent(self, populated):
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(agents, None, populated, self_pid=1)
        assert states and all(s.state == "unknown" and s.reason for s in states.values())

    def test_agent_without_process_anchor_is_unknown_not_blank(self, populated):
        rs = _states(populated, [])["claude-in-chrome"]
        assert rs.state == "unknown" and rs.reason

    def test_every_agent_gets_a_state(self, populated):
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(agents, [], populated, self_pid=1)
        assert set(states) == {a.id for a in agents}
        assert all(s.tri in (Tri.YES, Tri.NO, Tri.UNKNOWN) for s in states.values())


class TestSelfExclusion:
    """INV-E: Vigil's own process tree never counts as agent activity."""

    def test_own_process_and_descendants_are_dropped(self, populated):
        exe = str(populated.home / ".local/share/claude/versions/2.1.333")
        procs = [_p(70, "/usr/bin/python3", name="Python"), _p(71, exe, name="2.1.333", ppid=70)]
        assert _states(populated, procs, self_pid=70)["claude-code"].state == "not-running"

    def test_agent_that_launched_vigil_still_counts(self, populated):
        exe = str(populated.home / ".local/share/claude/versions/2.1.333")
        procs = [_p(80, exe, name="2.1.333"), _p(81, "/usr/bin/python3", name="Python", ppid=80)]
        rs = _states(populated, procs, self_pid=81)["claude-code"]
        assert [p.pid for p in rs.processes] == [80]


class TestSnapshot:
    def test_live_snapshot_returns_process_infos_or_none(self):
        procs = runstate.snapshot_processes()
        assert procs is None or all(isinstance(p, ProcessInfo) for p in procs)

    def test_argument_list_is_not_serialised(self, populated):
        exe = str(populated.home / ".local/share/claude/versions/2.1.333")
        procs = [_p(90, exe, name="2.1.333", cmdline=(exe, "--token", "PLANTED-ARGV-SECRET-77"))]
        rs = _states(populated, procs)["claude-code"]
        assert "PLANTED-ARGV-SECRET-77" not in repr(rs.to_dict())


class TestLaunchdJoin:
    """A service whose process hides its script path (node rewrites its
    title) is still matched exactly: launchd reports the pid for the label."""

    def _gateway(self, populated):
        node = str(populated.brew / "bin/node")
        return [_p(38434, node, name="node", cmdline=("openclaw-gateway",))]

    def test_pid_reported_by_launchd_for_a_claimed_label_is_exact(self, populated):
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(
            agents, self._gateway(populated), populated, self_pid=999_999, launchd_pids={"ai.openclaw.gateway": 38434}
        )
        rs = states["openclaw"]
        assert rs.state == "running" and rs.join == "exact"
        assert [(p.pid, p.via) for p in rs.processes] == [(38434, "launchd")]

    def test_without_launchd_data_the_hidden_process_is_not_guessed(self, populated):
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(agents, self._gateway(populated), populated, self_pid=999_999)
        assert states["openclaw"].state == "not-running"

    def test_launchd_pid_for_an_unclaimed_label_is_ignored(self, populated):
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(
            agents,
            self._gateway(populated),
            populated,
            self_pid=999_999,
            launchd_pids={"com.google.keystone.agent": 38434},
        )
        assert all(s.state != "running" for s in states.values())

    def test_stale_launchd_pid_not_in_process_table_is_ignored(self, populated):
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(
            agents, [], populated, self_pid=999_999, launchd_pids={"ai.openclaw.gateway": 5}
        )
        assert states["openclaw"].state == "not-running"

    def test_parse_launchctl_list_output(self):
        text = "PID\tStatus\tLabel\n38434\t1\tai.openclaw.gateway\n-\t0\tcom.ollama.ollama\nbad line\n"
        assert runstate.parse_launchctl_list(text) == {"ai.openclaw.gateway": 38434}
