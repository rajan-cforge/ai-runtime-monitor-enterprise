"""Turn reader findings into something readable in ten seconds (Day 3 ruling, 2026-12-01).

A reader can return thousands of findings: one per allow rule, per
project. That is not an answer. This module reduces them to:

- one summary per scope (mode, rule counts, and the rules worth a look),
- the top projects by last session and a count of the rest,
- coverage counted over facts (mode, sandbox, bypass, grants, managed
  sources, credentials), one cell per fact kind per scope, never per rule.

The notable-rule list is fixed and every entry is labelled heuristic: it is
a reading aid, not a verdict.
"""

from __future__ import annotations

import re
from typing import Any

from claude_monitoring.agents.findings import Finding
from claude_monitoring.agents.model import Tri

MAX_PROJECTS = 10
_RISKY_PROJECT_MODES = frozenset({"acceptEdits", "auto", "bypassPermissions"})
_BASH_UNRESTRICTED = frozenset({"Bash", "Bash(*)", "Bash(**)", "Bash(:*)"})
_BASH_RE = re.compile(r"^Bash\((.*)\)$", re.DOTALL)
_RISKY_COMMAND_RE = re.compile(r"^(rm|sudo|curl|wget|ssh|git\s+push)(?=[\s:*]|$)")
_FILE_RULE_RE = re.compile(r"^(Read|Edit|Write)\((.*)\)$", re.DOTALL)
_WHOLE_TREE = frozenset({"~", "~/", "~/*", "~/**", "/", "/*", "/**", "*", "**"})
_CREDENTIAL_DIR_RE = re.compile(r"(^|/)(\.(aws|ssh|codex|openclaw)|\.config/gcloud|\.claude/\.credentials\.json)(/|$)")

_WHY = {
    "bash_unrestricted": "allows any shell command without a prompt",
    "bash_wildcard_risky_command": "allows a destructive, privileged or network command with any arguments",
    "file_rule_covers_home_or_credentials": "covers the home directory or a credential location",
    "mcp_wildcard": "allows every tool of an MCP server, or of all of them",
    "additional_directory_outside_project": "extends file access beyond the project directory",
    "project_mode_reduces_prompts": "a project setting that reduces or removes permission prompts",
}
_SETTINGS_FACTS = {
    "mode": ("permission_mode",),
    "sandbox": ("sandbox_enabled", "sandbox_credentials"),
    "bypass": ("bypass_mode_disabled", "skip_dangerous_mode_prompt"),
}
_GRANTS_REASON_FIRST = ("macos_grants",)
_REASON_PRIORITY = ("managed configuration profile not read", "mode can change in-session", "project path missing")


def _note(kind: str, label: str) -> dict[str, Any]:
    return {"kind": kind, "label": label, "why": _WHY[kind], "heuristic": True}


def _rule_kind(rule: str) -> str | None:
    """Which notable kind an allow rule falls under, if any."""
    if rule in _BASH_UNRESTRICTED:
        return "bash_unrestricted"
    bash = _BASH_RE.match(rule)
    if bash:
        inner = bash.group(1).strip()
        return "bash_wildcard_risky_command" if "*" in inner and _RISKY_COMMAND_RE.match(inner) else None
    file_rule = _FILE_RULE_RE.match(rule)
    if file_rule:
        path = file_rule.group(2).strip()
        if path.startswith("//"):
            path = path[1:]
        covered = path in _WHOLE_TREE or bool(_CREDENTIAL_DIR_RE.search(path))
        return "file_rule_covers_home_or_credentials" if covered else None
    if rule.startswith("mcp__") and "*" in rule:
        return "mcp_wildcard"
    return None


def notable(findings: list[Finding], project: str | None) -> list[dict[str, Any]]:
    """The rules and settings of one scope that are worth a look. Heuristic, fixed list."""
    out: list[dict[str, Any]] = []
    for f in findings:
        if f.key == "allow_rule":
            kind = _rule_kind(f.label)
            if kind:
                out.append(_note(kind, f.label))
        elif project is not None and f.key == "additional_directory":
            if f.label != project and not f.label.startswith(project.rstrip("/") + "/"):
                out.append(_note("additional_directory_outside_project", f.label))
        elif project is not None and f.key == "permission_mode" and f.state is Tri.YES:
            if f.label in _RISKY_PROJECT_MODES:
                out.append(_note("project_mode_reduces_prompts", f.label))
    return out


def _cell(findings: list[Finding], keys: tuple[str, ...]) -> dict[str, Any] | None:
    """Collapse the findings for one fact into one tri-state: yes wins, then unknown, then no."""
    relevant = [f for f in findings if f.key in keys]
    if not relevant:
        return None
    yes = next((f for f in relevant if f.state is Tri.YES), None)
    if yes is not None:
        return {"state": Tri.YES.value, "label": yes.label, "reason": None}
    unknown = next((f for f in relevant if f.state is Tri.UNKNOWN), None)
    if unknown is not None:
        return {"state": Tri.UNKNOWN.value, "label": None, "reason": unknown.reason}
    return {"state": Tri.NO.value, "label": relevant[0].label, "reason": None}


def _unread_reason(findings: list[Finding]) -> str | None:
    """Why part of a settings scope could not be read, if any part could not."""
    for f in findings:
        if f.key in ("settings_file", "managed_configuration_profile") and f.state is Tri.UNKNOWN:
            return f.reason
    return None


def _mode(findings: list[Finding]) -> dict[str, Any]:
    """The scope's permission mode. A set mode is known. "Not set" is known only when
    every source of the scope was read; otherwise the mode is unknown, with the reason."""
    modes = [f for f in findings if f.key == "permission_mode"]
    yes = next((f for f in modes if f.state is Tri.YES), None)
    if yes is not None:
        return {"state": Tri.YES.value, "label": yes.label, "reason": None}
    unknown = next((f for f in modes if f.state is Tri.UNKNOWN), None)
    reason = unknown.reason if unknown is not None else _unread_reason(findings)
    if reason:
        return {"state": Tri.UNKNOWN.value, "label": None, "reason": reason}
    return {"state": Tri.NO.value, "label": "not set", "reason": None}


def scope_summary(scope: str, findings: list[Finding], last_session: str | None = None) -> dict[str, Any]:
    """One scope as one object: facts, rule counts and notable entries. Never the rules themselves."""
    if scope.startswith("process:"):
        return {
            "scope": scope,
            "pid": int(scope.split(":", 1)[1]),
            "bypass": _cell(findings, ("bypass_flag",)),
            "bypass_available": _cell(findings, ("bypass_available",)),
            "mode_flag": _cell(findings, ("permission_mode_flag",)),
            "mode_now": _cell(findings, ("permission_mode_now",)),
        }
    project = scope.split(":", 1)[1] if scope.startswith("project:") else None
    counts: dict[str, int] | None = {
        "allow": sum(1 for f in findings if f.key == "allow_rule"),
        "ask": sum(1 for f in findings if f.key == "ask_rule"),
        "deny": sum(1 for f in findings if f.key == "deny_rule"),
        "additional_directories": sum(1 for f in findings if f.key == "additional_directory"),
    }
    # Zero rules is a fact only if a settings source was read. If none was, there are no counts.
    files = [f for f in findings if f.key == "settings_file"]
    if files and all(f.state is Tri.UNKNOWN for f in files):
        counts = None
    out: dict[str, Any] = {
        "scope": scope,
        "mode": _mode(findings),
        "sandbox": _cell(findings, ("sandbox_enabled",)),
        "counts": counts,
        "rules_unknown_reason": _unread_reason([f for f in findings if f.key == "settings_file"]),
        "notable": notable(findings, project),
    }
    if project is not None:
        out["path"] = project
        out["last_session"] = last_session
    else:
        out["bypass_mode_disabled"] = _cell(findings, ("bypass_mode_disabled",))
        out["skip_dangerous_mode_prompt"] = _cell(findings, ("skip_dangerous_mode_prompt",))
    if scope == "managed":
        out["sources"] = _cell(findings, ("managed_configuration_profile", "settings_file"))
    return out


def _by_scope(findings: list[Finding]) -> dict[str, list[Finding]]:
    grouped: dict[str, list[Finding]] = {}
    for f in findings:
        if f.category == "permission" and f.reader != "macos_grants" and f.key != "reader":
            grouped.setdefault(f.scope, []).append(f)
    return grouped


def group_permissions(findings: list[Finding], project_last: dict[str, str]) -> dict[str, Any]:
    """Permissions grouped by scope, with the newest ten projects and a count of the rest."""
    grouped = _by_scope(findings)
    project_scopes = [s for s in grouped if s.startswith("project:")]
    project_scopes.sort(key=lambda s: (project_last.get(s.split(":", 1)[1], ""), s), reverse=True)
    shown = project_scopes[:MAX_PROJECTS]
    process_scopes = sorted((s for s in grouped if s.startswith("process:")), key=lambda s: int(s.split(":", 1)[1]))
    return {
        "managed": scope_summary("managed", grouped["managed"]) if "managed" in grouped else None,
        "user": scope_summary("user", grouped["user"]) if "user" in grouped else None,
        "processes": [scope_summary(s, grouped[s]) for s in process_scopes],
        "projects": [scope_summary(s, grouped[s], project_last.get(s.split(":", 1)[1])) for s in shown],
        "projects_total": len(project_scopes),
        "projects_not_shown": len(project_scopes) - len(shown),
        "grants": [
            {"key": f.key, "label": f.label, "state": f.state.value, "reason": f.reason}
            for f in findings
            if f.reader == "macos_grants"
        ],
        "unrecognised": [
            {"key": f.key, "label": f.label, "scope": f.scope, "state": f.state.value, "reason": f.reason}
            for f in findings
            if f.key in ("unrecognised_setting", "unrecognised_permission_key", "reader")
        ],
    }


def _facts(findings: list[Finding]) -> list[tuple[str, Tri, str | None]]:
    """One (name, state, reason) per fact kind per scope. Rules are not facts."""
    facts: list[tuple[str, Tri, str | None]] = []

    def add(name: str, relevant: list[Finding]) -> None:
        """Collapse findings into one fact: unknown if any is unknown."""
        if relevant:
            unknown = next((f for f in relevant if f.state is Tri.UNKNOWN), None)
            facts.append((name, Tri.UNKNOWN if unknown else Tri.YES, unknown.reason if unknown else None))

    add("grants", [f for f in findings if f.reader == "macos_grants"])
    for scope, scoped in _by_scope(findings).items():
        if scope.startswith("process:"):
            add(f"{scope}:bypass", [f for f in scoped if f.key in ("bypass_flag", "bypass_available")])
            add(f"{scope}:mode", [f for f in scoped if f.key in ("permission_mode_now", "permission_mode_flag")])
            continue
        if scope == "managed":
            add("managed:sources", [f for f in scoped if f.key in ("settings_file", "managed_configuration_profile")])
        mode = [f for f in scoped if f.key == "permission_mode"] or [f for f in scoped if f.key == "settings_file"]
        if scope != "managed" or any(f.key == "permission_mode" for f in scoped):
            add(f"{scope}:mode", mode)
        for name, keys in _SETTINGS_FACTS.items():
            if name != "mode":
                add(f"{scope}:{name}", [f for f in scoped if f.key in keys])
        add(f"{scope}:unrecognised", [f for f in scoped if f.key.startswith("unrecognised_")])
        add(f"{scope}:bypass_flag", [f for f in scoped if f.key == "bypass_flag"])
    add("credentials", [f for f in findings if f.category == "credential"])
    for f in findings:
        if f.key == "reader":
            facts.append((f"reader:{f.reader}", f.state, f.reason))
    return facts


def _ordered_reasons(facts: list[tuple[str, Tri, str | None]]) -> list[str]:
    """Distinct unknown reasons: macOS grants first, then a fixed order, then the rest as met."""
    reasons = [reason for _, state, reason in facts if state is Tri.UNKNOWN and reason]
    grants = [reason for name, state, reason in facts if name == "grants" and state is Tri.UNKNOWN and reason]
    ordered = list(dict.fromkeys(grants))
    for wanted in _REASON_PRIORITY:
        if wanted in reasons and wanted not in ordered:
            ordered.append(wanted)
    for reason in reasons:
        if reason not in ordered:
            ordered.append(reason)
    return ordered


def permission_coverage(findings: list[Finding]) -> dict[str, Any]:
    """Coverage over facts: full = zero unknown facts, partial = some, none = all (or no facts)."""
    facts = _facts(findings)
    unknown = sum(1 for _, state, _ in facts if state is Tri.UNKNOWN)
    reasons = _ordered_reasons(facts)
    if not facts:
        return {
            "level": "none",
            "reason": "no reader produced a fact for this agent",
            "reasons": [],
            "cells": 0,
            "unknown": 0,
        }
    level = "full" if unknown == 0 else "none" if unknown == len(facts) else "partial"
    return {
        "level": level,
        "reason": "; ".join(reasons) if reasons else None,
        "reasons": reasons,
        "cells": len(facts),
        "unknown": unknown,
    }
