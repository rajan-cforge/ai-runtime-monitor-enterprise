"""T1 — running / not-running / unknown from the process table."""

from __future__ import annotations

from claude_monitoring.agents import registry, runstate
from claude_monitoring.agents.runstate import ProcessInfo


def _p(pid, exe, name="", ppid=1, cmdline=()):
    return ProcessInfo(pid=pid, ppid=ppid, name=name or exe.rsplit("/", 1)[-1], exe=exe, cmdline=tuple(cmdline))


VIGIL = runstate.VigilIdentity(
    interpreter="/v/bin/python3.12", scripts=frozenset({"/v/bin/ai-monitor", "/v/bin/claude-watch"})
)


def _states(populated, procs, self_pid=999_999):
    agents = registry.discover_agents(populated)
    return runstate.compute_run_states(agents, procs, populated, self_pid=self_pid, launchd_pids={}, vigil=VIGIL)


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
        procs = [_p(10, self._claude(populated), name="2.1.333"), ProcessInfo(11, 1, "mystery", "", ())]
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

    def test_empty_exe_with_unrelated_argv0_is_readable_enough(self, populated):
        procs = [ProcessInfo(13, 1, "cagent", "", ("/Applications/Docker.app/Contents/Resources/bin/cagent",))]
        assert _states(populated, procs)["sculptor"].state == "not-running"

    def test_interpreter_with_agent_path_as_data_argument_is_not_attributed(self, populated):
        py = "/usr/bin/python3"
        data = str(populated.applications / "Cursor.app/Contents/Resources/app.asar")
        states = _states(populated, [_p(14, py, cmdline=(py, "/tmp/x.py", data))])
        assert states["cursor"].state == "not-running"

    def test_flags_before_the_script_are_skipped(self, populated):
        node = str(populated.brew / "bin/node")
        script = str(populated.brew / "lib/node_modules/openclaw/dist/index.js")
        procs = [_p(15, node, name="node", cmdline=(node, "--no-warnings", script, "/tmp/data"))]
        rs = _states(populated, procs)["openclaw"]
        assert rs.state == "running" and rs.join == "heuristic"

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

    def test_vigil_process_spawned_by_an_agent_is_not_agent_activity(self, populated):
        py = VIGIL.interpreter
        procs = [
            _p(20, self._claude(populated), name="2.1.333"),
            _p(21, py, ppid=20, cmdline=(py, "-m", "claude_monitoring.monitor", "--status")),
            _p(22, "/usr/bin/sqlite3", ppid=21),
            _p(23, py, ppid=20, cmdline=(py, "/v/bin/ai-monitor", "agents")),
        ]
        rs = _states(populated, procs)["claude-code"]
        assert [p.pid for p in rs.processes] == [20]

    def test_standalone_vigil_daemon_is_never_attributed(self, populated):
        py = VIGIL.interpreter
        states = _states(populated, [_p(30, py, cmdline=(py, "-m", "claude_monitoring.monitor", "--start"))])
        assert all(s.state != "running" for s in states.values())

    def test_process_cannot_hide_by_naming_itself_after_vigil(self, populated):
        """Evasion: Vigil-looking arguments under another interpreter or path do not exclude."""
        claude = self._claude(populated)
        other = "/usr/bin/python3"
        procs = [
            _p(40, claude, name="2.1.333"),
            _p(41, other, ppid=40, cmdline=(other, "-m", "claude_monitoring.monitor")),
            _p(42, other, ppid=40, cmdline=(other, "/tmp/ai-monitor")),
            _p(43, VIGIL.interpreter, ppid=40, cmdline=(VIGIL.interpreter, "/tmp/x.py", "ai-monitor")),
            _p(44, VIGIL.interpreter, ppid=40, cmdline=(VIGIL.interpreter, "/tmp/x.py", "-m", "claude_monitoring")),
            _p(45, "/bin/sh", ppid=41),
        ]
        rs = _states(populated, procs)["claude-code"]
        assert [p.pid for p in rs.processes] == [40, 41, 42, 43, 44, 45]

    def test_agent_executable_is_matched_even_with_vigil_looking_arguments(self, populated):
        claude = self._claude(populated)
        rs = _states(populated, [_p(50, claude, name="2.1.333", cmdline=(claude, "-m", "claude_monitoring.monitor"))])
        assert rs["claude-code"].state == "running"

    def test_other_users_process_is_not_treated_as_vigil(self, populated):
        py = VIGIL.interpreter
        procs = [
            _p(60, self._claude(populated), name="2.1.333"),
            ProcessInfo(61, 60, "python", py, (py, "-m", "claude_monitoring.monitor"), same_user=False),
        ]
        assert [p.pid for p in _states(populated, procs)["claude-code"].processes] == [60, 61]

    def test_default_identity_matches_how_the_process_table_sees_this_process(self):
        import os

        identity = runstate.default_vigil_identity()
        me = next(p for p in runstate.snapshot_processes() if p.pid == os.getpid())
        assert identity.interpreter == me.exe
        assert all(s.rsplit("/", 1)[-1] in ("ai-monitor", "claude-watch") for s in identity.scripts)

    def test_real_vigil_subprocess_is_recognised_on_this_machine(self):
        """Empirical: a real child running ``-m claude_monitoring`` is identified as Vigil."""
        import subprocess
        import sys
        import time

        child = subprocess.Popen([sys.executable, "-m", "claude_monitoring.agents", "--sleep-for-test"])
        try:
            time.sleep(0.3)
            procs = runstate.snapshot_processes()
            mine = next(p for p in procs if p.pid == child.pid)
            assert runstate._is_vigil(mine, runstate.default_vigil_identity())
        finally:
            child.kill()
            child.wait()

    def test_missing_launchd_data_is_unknown_for_a_service_agent(self, populated):
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(agents, [], populated, self_pid=999_999, launchd_pids=None)
        assert states["openclaw"].state == "unknown" and "launchd" in states["openclaw"].reason
        assert states["sculptor"].state == "not-running"

    def test_launchd_pid_missing_from_snapshot_is_unknown(self, populated):
        agents = registry.discover_agents(populated)
        states = runstate.compute_run_states(
            agents, [], populated, self_pid=999_999, launchd_pids={"ai.openclaw.gateway": 5}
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
        states = runstate.compute_run_states(agents, [], populated, self_pid=999_999, launchd_pids={})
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
            assert "node processes" in states[agent_id].reason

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

    def test_flag_value_before_the_script_is_not_an_exact_join(self, populated):
        node = str(populated.brew / "bin/node")
        preload = str(populated.brew / "lib/node_modules/openclaw/preload.js")
        rs = _states(populated, [_p(5, node, name="node", cmdline=(node, "--require", preload, "/tmp/unrelated.js"))])
        assert rs["openclaw"].join != "exact"
        assert rs["openclaw"].state in ("running", "unknown")
        if rs["openclaw"].state == "running":
            assert rs["openclaw"].join == "heuristic"

    def test_script_directly_after_the_interpreter_is_exact(self, populated):
        node = str(populated.brew / "bin/node")
        script = str(populated.brew / "lib/node_modules/openclaw/dist/index.js")
        rs = _states(populated, [_p(6, node, name="node", cmdline=(node, script))])["openclaw"]
        assert rs.join == "exact" and rs.processes[0].via == "script"

    def test_capitalised_framework_python_is_an_interpreter(self):
        assert runstate.is_interpreter("/x/Python.app/Contents/MacOS/Python")
        assert not runstate.is_interpreter("/Applications/Pythonista.app/Contents/MacOS/Pythonista")

    def test_vigil_started_with_interpreter_options_is_still_recognised(self, populated):
        py = VIGIL.interpreter
        claude = str(populated.home / ".local/share/claude/versions/2.1.333")
        procs = [
            _p(7, claude, name="2.1.333"),
            _p(8, py, ppid=7, cmdline=(py, "-X", "utf8", "-W", "error", "-B", "-m", "claude_monitoring.monitor")),
        ]
        assert [p.pid for p in _states(populated, procs)["claude-code"].processes] == [7]

    def test_python_module_or_stdin_process_does_not_cloud_node_hosted_agents(self, populated):
        """Every interpreter-hosted agent in the registry is a node package."""
        py = "/x/Python.app/Contents/MacOS/Python"
        procs = [_p(9, py, cmdline=(py, "-m", "http.server")), _p(10, py, cmdline=(py, "-"))]
        assert _states(populated, procs)["codex-cli"].state == "not-running"
