"""T1 — running / not-running / unknown from the process table."""

from __future__ import annotations

from claude_monitoring.agents import registry, runstate
from claude_monitoring.agents.runstate import ProcessInfo


def _p(pid, exe, name="", ppid=1, cmdline=()):
    return ProcessInfo(pid=pid, ppid=ppid, name=name or exe.rsplit("/", 1)[-1], exe=exe, cmdline=tuple(cmdline))


LAUNCHD = ProcessInfo(1, 0, "launchd", "/sbin/launchd", ("/sbin/launchd",), same_user=False)
"""A sweep is never empty on a real machine. Tests that mean "nothing relevant is running" pass this."""


def _states(populated, procs, self_pid=999_999):
    agents = registry.discover_agents(populated)
    return runstate.compute_run_states(agents, procs or [LAUNCHD], populated, self_pid=self_pid, launchd_pids={})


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
        assert set(states) == {a.id for a in agents}
        assert all(s.state == "unknown" and s.reason for s in states.values())

    def test_agent_without_process_anchor_is_unknown_not_blank(self, populated):
        rs = _states(populated, [])["claude-in-chrome"]
        assert rs.state == "unknown" and rs.reason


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
    def test_argument_list_is_not_serialised(self, populated):
        exe = str(populated.home / ".local/share/claude/versions/2.1.333")
        procs = [_p(90, exe, name="2.1.333", cmdline=(exe, "--token", "PLANTED-ARGV-SECRET-77"))]
        rs = _states(populated, procs)["claude-code"]
        assert "PLANTED-ARGV-SECRET-77" not in repr(rs.to_dict(populated.home)) + repr(procs)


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

    def test_without_launchd_data_the_hidden_process_is_unknown_not_guessed(self, populated):
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(agents, self._gateway(populated), populated, self_pid=999_999)
        assert states["openclaw"].state == "unknown"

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

    def test_parse_launchctl_list_output(self):
        text = "PID\tStatus\tLabel\n38434\t1\tai.openclaw.gateway\n-\t0\tcom.ollama.ollama\nbad line\n"
        assert runstate.parse_launchctl_list(text) == {"ai.openclaw.gateway": 38434}


class TestReviewerFindingsRunState:
    """Regressions for the independent review of T1 (BLOCK, 2026-11-30)."""

    def _claude(self, populated):
        return str(populated.home / ".local/share/claude/versions/2.1.333")

    def test_unreadable_same_user_process_makes_unmatched_agents_unknown(self, populated):
        procs = [_p(10, self._claude(populated), name="2.1.333"), ProcessInfo(11, 0, "mystery", "", ())]
        states = _states(populated, procs)
        assert states["claude-code"].state == "running"
        assert states["sculptor"].state == "unknown" and "could not be read" in states["sculptor"].reason

    def test_unreadable_other_user_process_does_not_force_unknown(self, populated):
        procs = [ProcessInfo(0, 0, "kernel_task", "", (), same_user=False)]
        assert _states(populated, procs)["sculptor"].state == "not-running"

    def test_empty_exe_falls_back_to_absolute_argv0_as_heuristic(self, populated):
        argv0 = str(populated.applications / "Sculptor.app/Contents/MacOS/Sculptor")
        rs = _states(populated, [ProcessInfo(12, 1, "Sculptor", "", (argv0,))])["sculptor"]
        assert rs.state == "running" and rs.join == "heuristic"
        assert [(p.pid, p.via) for p in rs.processes] == [(12, "argv0")]

    def test_interpreter_with_agent_path_as_data_argument_is_not_attributed(self, populated):
        py = "/usr/bin/python3"
        data = str(populated.applications / "Cursor.app/Contents/Resources/app.asar")
        states = _states(populated, [_p(14, py, cmdline=(py, "/tmp/x.py", data))])
        assert states["cursor"].state == "not-running"

    def test_versioned_interpreter_name_is_recognised(self, populated):
        py = "/opt/x/bin/python3.11"
        script = str(populated.brew / "lib/node_modules/openclaw/tool.py")
        assert _states(populated, [_p(16, py, cmdline=(py, script))])["openclaw"].state == "running"

    def test_symlinked_launcher_resolves_to_the_install(self, populated):
        node = str(populated.brew / "bin/node")
        target = populated.brew / "lib/node_modules/@openai/codex/bin/codex.js"
        target.parent.mkdir(parents=True)
        target.write_text("")
        link = populated.brew / "bin" / "codex"
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(target)
        rs = _states(populated, [_p(17, node, name="node", cmdline=(node, str(link)))])["codex-cli"]
        assert rs.state == "running" and rs.processes[0].via == "script"

    def test_missing_launchd_data_is_unknown_for_a_service_agent(self, populated):
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(agents, [LAUNCHD], populated, self_pid=999_999, launchd_pids=None)
        assert states["openclaw"].state == "unknown" and "launchd" in states["openclaw"].reason
        assert states["sculptor"].state == "not-running"

    def test_launchd_pid_missing_from_snapshot_is_unknown(self, populated):
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(
            agents, [LAUNCHD], populated, self_pid=999_999, launchd_pids={"ai.openclaw.gateway": 5}
        )
        assert states["openclaw"].state == "unknown" and states["openclaw"].reason

    def test_recycled_launchd_pid_running_another_program_is_unknown(self, populated):
        agents = registry.discover_agents(populated)
        procs = [_p(38434, "/usr/bin/rsync")]
        states = runstate.compute_run_states(
            agents, procs, populated, self_pid=999_999, launchd_pids={"ai.openclaw.gateway": 38434}
        )
        assert states["openclaw"].state == "unknown" and "program" in states["openclaw"].reason

    def test_launchd_says_no_pid_is_not_running(self, populated):
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(agents, [LAUNCHD], populated, self_pid=999_999, launchd_pids={})
        assert states["openclaw"].state == "not-running"

    def test_argument_list_is_not_in_process_repr(self):
        proc = ProcessInfo(1, 0, "x", "/bin/x", ("/bin/x", "--token", "PLANTED-REPR-SECRET"))
        assert "PLANTED-REPR-SECRET" not in repr(proc)

    def test_live_snapshot_on_this_machine_contains_this_process(self):
        import os

        procs = runstate.snapshot_processes()
        assert procs is not None and os.getpid() in {p.pid for p in procs}


class TestSecondReviewFindings:
    """Regressions for the second independent review of T1 (BLOCK, 2026-11-30)."""

    def test_opaque_interpreter_makes_interpreter_hosted_agents_unknown(self, populated):
        """A node process whose script cannot be seen might be OpenClaw started by hand."""
        node = str(populated.brew / "bin/node")
        states = _states(populated, [_p(1, node, name="node", cmdline=("openclaw-gateway",))])
        for agent_id in ("openclaw", "codex-cli", "gemini-cli"):
            assert states[agent_id].state == "unknown", agent_id
            assert states[agent_id].reason == "1 node process could not be classified"

    def test_relative_script_is_opaque_too(self, populated):
        node = str(populated.brew / "bin/node")
        states = _states(populated, [_p(2, node, name="node", cmdline=(node, "dist/index.js"))])
        assert states["openclaw"].state == "unknown"

    def test_opaque_interpreter_does_not_cloud_native_agents(self, populated):
        node = str(populated.brew / "bin/node")
        states = _states(populated, [_p(3, node, name="node", cmdline=("some-title",))])
        assert states["sculptor"].state == "not-running" and states["claude-code"].state == "not-running"

    def test_resolvable_unrelated_script_is_not_opaque(self, populated):
        node = str(populated.brew / "bin/node")
        states = _states(populated, [_p(4, node, name="node", cmdline=(node, "/tmp/other.js"))])
        assert states["openclaw"].state == "not-running"

    def test_script_directly_after_the_interpreter_is_exact(self, populated):
        node = str(populated.brew / "bin/node")
        script = str(populated.brew / "lib/node_modules/openclaw/dist/index.js")
        rs = _states(populated, [_p(6, node, name="node", cmdline=(node, script))])["openclaw"]
        assert rs.join == "exact" and rs.processes[0].via == "script"

    def test_capitalised_framework_python_is_an_interpreter(self):
        assert runstate.is_interpreter("/x/Python.app/Contents/MacOS/Python")
        assert not runstate.is_interpreter("/Applications/Pythonista.app/Contents/MacOS/Pythonista")

    def test_python_module_or_stdin_process_does_not_cloud_node_hosted_agents(self, populated):
        """Every interpreter-hosted agent in the registry is a node package."""
        py = "/x/Python.app/Contents/MacOS/Python"
        procs = [_p(9, py, cmdline=(py, "-m", "http.server")), _p(10, py, cmdline=(py, "-"))]
        assert _states(populated, procs)["codex-cli"].state == "not-running"


class TestApprovedReworkRunState:
    """Rajan ruling 2026-12-01: no argument-list parsing. INV-C first."""

    def _node(self, populated):
        return str(populated.brew / "bin/node")

    def test_node_with_flags_before_the_script_is_unclassified_not_guessed(self, populated):
        node = self._node(populated)
        codex = str(populated.brew / "lib/node_modules/@openai/codex/bin/codex.js")
        states = _states(populated, [_p(1, node, name="node", cmdline=(node, "--require", "/tmp/p.js", codex))])
        assert states["codex-cli"].state == "unknown"
        assert states["codex-cli"].reason == "1 node process could not be classified"

    def test_reason_carries_the_count(self, populated):
        node = self._node(populated)
        procs = [_p(i, node, name="node", cmdline=(f"title-{i}",)) for i in (1, 2, 3)]
        assert _states(populated, procs)["gemini-cli"].reason == "3 node processes could not be classified"

    def test_zero_unclassified_node_processes_allows_not_running(self, populated):
        node = self._node(populated)
        procs = [_p(1, node, name="node", cmdline=(node, "/tmp/server.js")), _p(2, "/bin/zsh")]
        for agent_id in ("codex-cli", "gemini-cli", "openclaw"):
            assert _states(populated, procs)[agent_id].state == "not-running", agent_id

    def test_only_the_argument_directly_after_the_interpreter_is_a_script(self, populated):
        node = self._node(populated)
        script = str(populated.brew / "lib/node_modules/openclaw/dist/index.js")
        rs = _states(populated, [_p(1, node, name="node", cmdline=(node, script, "--flag", "/tmp/x"))])["openclaw"]
        assert rs.state == "running" and rs.join == "exact" and rs.processes[0].via == "script"

    def test_launchd_matched_node_process_is_classified(self, populated):
        node = self._node(populated)
        agents = registry.discover_agents(populated)
        procs = [_p(38434, node, name="node", cmdline=("openclaw-gateway",))]
        states = runstate.compute_run_states(
            agents, procs, populated, self_pid=999_999, launchd_pids={"ai.openclaw.gateway": 38434}
        )
        assert states["openclaw"].state == "running"
        assert states["codex-cli"].state == "not-running"

    def test_agent_with_no_install_found_is_never_not_running(self, machine):
        from tests.agents.conftest import make_launch_agent

        make_launch_agent(
            machine.home / "Library" / "LaunchAgents", "ai.openclaw.gateway", ["/gone/node", "/gone/x.js"]
        )
        agents = registry.discover_agents(machine)
        states = runstate.compute_run_states(agents, [LAUNCHD], machine, self_pid=999_999, launchd_pids={})
        assert states["openclaw"].state == "unknown"
        assert "no install" in states["openclaw"].reason


class TestVigilIdentityFromPidFiles:
    """INV-E without argument parsing: this process, its descendants, and pids Vigil wrote down."""

    def _claude(self, populated):
        return str(populated.home / ".local/share/claude/versions/2.1.333")

    def test_pid_file_process_and_its_children_are_excluded(self, populated):
        procs = [
            _p(20, self._claude(populated), name="2.1.333"),
            ProcessInfo(21, 1, "Python", "/py", ("/py", "anything"), started=100.0),
            ProcessInfo(999_999, 1, "Python", "/py", ("/py",), started=50.0),
            _p(22, "/usr/bin/mitmdump", ppid=21),
            _p(23, "/bin/sh", ppid=22),
        ]
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(
            agents, procs, populated, self_pid=999_999, launchd_pids={}, vigil_pids=[runstate.RecordedPid(21, 101.0)]
        )
        assert [p.pid for p in states["claude-code"].processes] == [20]

    def test_reused_pid_started_after_the_pid_file_was_written_is_not_excluded(self, populated):
        procs = [
            _p(20, self._claude(populated), name="2.1.333"),
            ProcessInfo(21, 20, "zsh", "/bin/zsh", ("/bin/zsh",), started=500.0),
        ]
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(
            agents, procs, populated, self_pid=999_999, launchd_pids={}, vigil_pids=[runstate.RecordedPid(21, 101.0)]
        )
        assert [p.pid for p in states["claude-code"].processes] == [20, 21]

    def test_pid_file_cannot_exclude_an_agent_executable(self, populated):
        procs = [ProcessInfo(20, 1, "2.1.333", self._claude(populated), (), started=100.0)]
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(
            agents, procs, populated, self_pid=999_999, launchd_pids={}, vigil_pids=[runstate.RecordedPid(20, 101.0)]
        )
        assert states["claude-code"].state == "running"

    def test_vigil_looking_arguments_exclude_nothing(self, populated):
        py = "/usr/bin/python3"
        procs = [
            _p(40, self._claude(populated), name="2.1.333"),
            _p(41, py, ppid=40, cmdline=(py, "-m", "claude_monitoring.monitor")),
            _p(42, py, ppid=40, cmdline=(py, "/tmp/ai-monitor")),
        ]
        assert [p.pid for p in _states(populated, procs)["claude-code"].processes] == [40, 41, 42]

    def test_recorded_pids_reads_pid_files_with_their_mtime(self, tmp_path):
        good = tmp_path / "monitor.pid"
        good.write_text("4242")
        (tmp_path / "bad.pid").write_text("not a pid")
        recorded = runstate.read_recorded_pids([good, tmp_path / "bad.pid", tmp_path / "missing.pid"])
        assert [r.pid for r in recorded] == [4242] and recorded[0].written_at == good.stat().st_mtime

    def test_live_snapshot_carries_start_times(self):
        import os

        me = next(p for p in runstate.snapshot_processes() if p.pid == os.getpid())
        assert me.started > 0

    def _run(self, populated, procs, recorded):
        agents = registry.discover_agents(populated)
        return runstate.compute_run_states(
            agents, procs, populated, self_pid=999_999, launchd_pids={}, vigil_pids=recorded
        )

    def test_recorded_pid_running_another_executable_is_not_excluded(self, populated):
        """An agent's child cannot hide by writing its own pid into Vigil's pid file."""
        procs = [
            ProcessInfo(999_999, 1, "Python", "/py", ("/py",), started=50.0),
            _p(20, self._claude(populated), name="2.1.333"),
            ProcessInfo(21, 20, "sh", "/bin/sh", ("/bin/sh",), started=100.0),
        ]
        states = self._run(populated, procs, [runstate.RecordedPid(21, 101.0)])
        assert [p.pid for p in states["claude-code"].processes] == [20, 21]

    def test_recorded_pid_that_descends_from_an_agent_is_not_excluded(self, populated):
        procs = [
            ProcessInfo(999_999, 1, "Python", "/py", ("/py",), started=50.0),
            _p(20, self._claude(populated), name="2.1.333"),
            ProcessInfo(21, 20, "Python", "/py", ("/py", "x"), started=100.0),
        ]
        states = self._run(populated, procs, [runstate.RecordedPid(21, 101.0)])
        assert [p.pid for p in states["claude-code"].processes] == [20, 21]

    def test_other_users_process_is_not_excluded_by_a_pid_file(self, populated):
        procs = [
            ProcessInfo(999_999, 1, "Python", "/py", ("/py",), started=50.0),
            ProcessInfo(21, 1, "Python", "/py", ("/py",), same_user=False, started=100.0),
            _p(22, self._claude(populated), name="2.1.333", ppid=21),
        ]
        states = self._run(populated, procs, [runstate.RecordedPid(21, 101.0)])
        assert states["claude-code"].state == "running"

    def test_symlinked_pid_file_is_ignored(self, tmp_path):
        real = tmp_path / "elsewhere.pid"
        real.write_text("4242")
        link = tmp_path / "monitor.pid"
        link.symlink_to(real)
        assert runstate.read_recorded_pids([link]) == []


class TestEmptyExecutableRuling:
    """Ruling 2026-12-01 on review finding 1: three cases for a process with no readable executable."""

    def test_a_argv0_naming_an_interpreter_is_an_unclassified_interpreter(self, populated):
        codex = str(populated.brew / "lib/node_modules/@openai/codex/bin/codex.js")
        procs = [LAUNCHD, ProcessInfo(50, 1, "node", "", ("/opt/homebrew/bin/node", codex))]
        states = _states(populated, procs)
        assert states["codex-cli"].state == "unknown"
        assert states["codex-cli"].reason == "1 node process could not be classified"
        assert states["sculptor"].state == "not-running"

    def test_a_applies_to_a_bare_interpreter_name_too(self, populated):
        procs = [LAUNCHD, ProcessInfo(51, 1, "node", "", ("node", "server.js"))]
        assert _states(populated, procs)["gemini-cli"].state == "unknown"

    def test_b_parent_inside_an_app_bundle_classifies_it_as_not_an_agent(self, populated):
        """Docker's cagent: no executable path, but its direct parent is inside Docker.app."""
        docker = _p(60, "/Applications/Docker.app/Contents/MacOS/com.docker.backend", ppid=1)
        cagent = ProcessInfo(61, 60, "cagent", "", ("/Applications/Docker.app/Contents/Resources/bin/cagent",))
        states = _states(populated, [LAUNCHD, docker, cagent])
        assert all(s.state != "unknown" or "could not be read" not in s.reason for s in states.values())
        assert states["sculptor"].state == "not-running" and states["codex-cli"].state == "not-running"

    def test_c_shell_parent_proves_nothing(self, populated):
        """Shells are how agents get launched: a shell parent does not classify its child."""
        shell = _p(90, "/bin/zsh", ppid=1)
        hidden = ProcessInfo(91, 90, "x", "", ("./tool", "run"))
        states = _states(populated, [LAUNCHD, shell, hidden])
        assert states["sculptor"].state == "unknown"
        assert states["sculptor"].reason == "1 process could not be read (Docker Desktop is a common cause)"

    def test_c_launchd_parent_proves_nothing(self, populated):
        states = _states(populated, [LAUNCHD, ProcessInfo(92, 1, "x", "", ("tool",))])
        assert states["sculptor"].state == "unknown"

    def test_c_terminal_app_shell_chain_proves_nothing(self, populated):
        """The direct parent is what counts: a shell under Terminal.app is still a shell."""
        term = _p(93, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", ppid=1)
        shell = _p(94, "/bin/bash", ppid=93)
        states = _states(populated, [LAUNCHD, term, shell, ProcessInfo(95, 94, "x", "", ("x",))])
        assert states["sculptor"].state == "unknown"

    def test_c_interpreter_parent_inside_a_bundle_proves_nothing(self, populated):
        py = _p(96, "/Applications/Some.app/Contents/Resources/python3", ppid=1)
        states = _states(populated, [LAUNCHD, py, ProcessInfo(97, 96, "x", "", ("x",))])
        assert states["sculptor"].state == "unknown"

    def test_c_parent_outside_any_bundle_proves_nothing(self, populated):
        daemon = _p(98, "/usr/local/bin/somed", ppid=1)
        states = _states(populated, [LAUNCHD, daemon, ProcessInfo(99, 98, "x", "", ("x",))])
        assert states["sculptor"].state == "unknown"

    def test_b_readable_agent_ancestor_attributes_it_via_parent(self, populated):
        claude = str(populated.home / ".local/share/claude/versions/2.1.333")
        procs = [LAUNCHD, _p(70, claude, name="2.1.333"), ProcessInfo(71, 70, "helper", "", ("helper",))]
        rs = _states(populated, procs)["claude-code"]
        assert {p.pid: p.via for p in rs.processes} == {70: "exe", 71: "parent"}

    def test_b_does_not_walk_past_the_direct_parent(self, populated):
        docker = _p(60, "/Applications/Docker.app/Contents/MacOS/com.docker.backend", ppid=1)
        procs = [LAUNCHD, docker, ProcessInfo(61, 60, "a", "", ()), ProcessInfo(62, 61, "b", "", ("b",))]
        states = _states(populated, procs)
        assert states["sculptor"].reason == "1 process could not be read (Docker Desktop is a common cause)"

    def test_c_no_readable_ancestor_is_unreadable_and_carries_the_count(self, populated):
        procs = [
            LAUNCHD,
            ProcessInfo(80, 0, "x", "", ("x",)),
            ProcessInfo(81, 80, "y", "", ()),
            ProcessInfo(82, 4040, "z", "", ()),
        ]
        states = _states(populated, procs)
        assert states["sculptor"].state == "unknown"
        assert states["sculptor"].reason == "3 processes could not be read (Docker Desktop is a common cause)"

    def test_empty_sweep_reads_unknown_for_every_agent(self, populated):
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(agents, [], populated, self_pid=999_999, launchd_pids={})
        assert states and all(s.state == "unknown" and "no processes" in s.reason for s in states.values())

    def test_process_with_unreadable_owner_counts_as_this_users(self):
        """Finding 2: an owner that cannot be read is not evidence of another user."""
        assert runstate.same_user_or_unknown(None, "me") is True
        assert runstate.same_user_or_unknown("me", "me") is True
        assert runstate.same_user_or_unknown("root", "me") is False


class TestRunStateReasonIsEnforced:
    """An unknown run-state must say why; a known one must not carry a reason."""

    def test_unknown_without_reason_is_rejected(self):
        import pytest

        with pytest.raises(ValueError, match="reason"):
            runstate.RunState("unknown")
        with pytest.raises(ValueError, match="reason"):
            runstate.RunState("unknown", reason="")

    def test_known_state_with_reason_is_rejected(self):
        import pytest

        with pytest.raises(ValueError, match="reason"):
            runstate.RunState("not-running", reason="x")
        with pytest.raises(ValueError, match="reason"):
            runstate.RunState("running", reason="x")

    def test_state_is_a_closed_set(self):
        import pytest

        with pytest.raises(ValueError, match="state"):
            runstate.RunState("maybe")
        assert runstate.RunState("unknown", reason="why").tri.value == "unknown"
