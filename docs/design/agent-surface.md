# Agent surface — Gate 0 design note

Status: **revision 5 — Gate 0 approved (2026-11-30); the six final edits are applied.** Date: 2026-11-30.
Scope, non-goals and invariants INV-A..F are in the build brief and are not repeated here.
Claims marked ✔ were observed on this machine today; claims marked ✗ are not verified.

## Decision summary (one page)

**What you are approving.** The agent model, the identity keys, and the two API responses.
Everything below this section is the detail behind these lines.

| # | Decision | Where |
|---|---|---|
| 1 | An agent is identified by a registry slug (`claude-code`), or `app:<bundle-id>` / `launchd:<label>` if unknown. Never by name, version or path. Registry entries carry `aliases` so a derived id keeps resolving | §1 |
| 2 | Components (app, CLI, helper, LaunchAgent, extension, plugin, skill, model) belong to one agent. **Credentials and MCP servers are shared nodes** with their own ids and many-to-many edges to agents | §1 |
| 3 | `credential_id = cred:<kind>:<label>@<location>`. Never a value | §1 |
| 4 | `mcp_server_id = mcp:<name>#<fingerprint of command + arguments>`. Only secret-like values (by flag name, secret detector, or token shape for positionals) are replaced before hashing; for url-type servers the hash covers transport, scheme, host, port and path, with query values, userinfo and header values excluded; paths and hostnames stay, so two root paths are two nodes. Runtime-only servers are `#unknown`. A runtime call with more than one candidate resolves by the session's project or goes to `#unknown`; it is never guessed | §1 |
| 5 | Every join is labelled `exact` or `heuristic`. Executable path is the only exact process join. File actions come from Read/Edit/Write tool events (exact). Filesystem-watcher rows stay Unattributed | §2 |
| 6 | Each credential–agent edge has `reach` and `touched`. `touched` is `known-yes` with evidence pointers (capped at 20 per edge, with a total count) or `unknown` with one of two reasons. It is never `known-no` | §4, §6 |
| 7 | A finding has a `scope`: `user`, `project:<path>`, `process:<pid>`, `session:<id>`, `managed`. Bypass flags are read from live process arguments | §3 |
| 8 | Coverage: `full` = zero unknown cells, `partial` = some, `none` = all. Claude Code permissions read `partial` while TCC is unreadable | §4 |
| 9 | Both responses carry `schema_version`. Nothing is persisted; no new tables | §1, §4 |
| 10 | New UI at `/agents` until day 3; `/` flips only after `/legacy` is proven. CSP with `frame-ancestors 'none'`, `no-store`, `no-referrer`. Token entered in a field, held in memory or `sessionStorage`, never in a link, cookie or `localStorage` | §5 |
| 11 | Command text gets a generic masking pass on top of the existing one | §4 |

**Changed in revision 5:** `touched` has no `known-no`; remote MCP servers and positional
secrets are covered by the fingerprint rule; token handling on first visit; credential
`identity`; evidence cap of 20; latency budget of 2 s cold; `sandbox.credentials`;
`frame-ancestors`; the bypass-flag row wording.

**What this build cannot know, and will say so on screen:** macOS privacy grants (TCC),
keychain items, credentials in process environments, whether a credential was read by a
script that never named it, and anything about a sandboxed app's file exceptions.

**Deferred to day 3:** whether the registry moves to a data file.

**Not verified:** the §7 facts against the pages themselves (relayed) or against the
installed Claude Code; that `/legacy` works from its new path; the cause of the
`/api/feed` 500; keychain enumeration without a prompt.

## 1. The agent model

An **agent** is a product that can act on the user's behalf with a model in the loop. It is
the unit of every screen. There are two other kinds of thing:

- **Components** belong to exactly one agent: its app, CLI, helpers, LaunchAgent,
  extension instances, plugins, skills, models.
- **Shared entities** have their own stable id and link to agents many-to-many:
  **MCP servers** and **credentials**. A credential that eleven agents can reach is one
  node with eleven edges. Nothing about a shared entity is stored under an agent.

| Kind | Example on this machine | Today's bucket |
|---|---|---|
| component `app` | `/Applications/Claude.app` | `ai_tool` |
| component `cli` | `~/.local/share/claude/versions/2.1.333` | `ai_tool` / `node_package` |
| component `helper` | `SkyComputerUseService`, `bare-modifier-monitor` | invisible |
| component `launch_agent` | `ai.openclaw.gateway` | invisible |
| component `extension` | Claude-in-Chrome ×3 profiles | `extension` |
| component `plugin`, `skill` | 9 Claude Code plugins; 54 OpenClaw skills | invisible / `ai_tool` |
| component `model` | 4 Ollama models | `ai_tool` |
| shared `mcp_server` | `codebase-memory-mcp#…` (2 configs), `plugin_playwright#unknown` (runtime) | `mcp_server` / invisible |
| shared `credential` | AWS profile, SSH key, `~/.codex/auth.json` | invisible |

**Agent identity key.** `agent_id` is a lowercase slug, stable across versions, paths and
profiles:

- **Known agents** come from a registry table in `agents/registry.py`. Each entry has a
  fixed slug (`claude-code`, `claude-desktop`, `chatgpt-desktop`, `codex-cli`, `cursor`,
  `openclaw`, `ollama`, `gemini-cli`, `claude-in-chrome`, `sculptor`, `cluely`, `codexbar`),
  the **anchors** it claims (bundle IDs, executable path globs, launchd labels, extension
  IDs, config paths, `sessions.agent_type` values), and an **`aliases`** list.
- **Unknown agents** found by the generic sweep get a derived slug from their strongest
  anchor: `app:<bundle-id>` or `launchd:<label>`. They are listed with `known: false`.
- When an unknown agent is later added to the registry, its derived id goes into
  `aliases`. `GET /api/agents/<alias>` resolves to the same agent and the response's `id`
  is the canonical slug.

The slug is never derived from a display name, a version, or an install path.
Three profiles of one extension are one agent with three `instances`.

**Shared-entity ids.**

- `credential_id = cred:<kind>:<label>@<location>`, e.g.
  `cred:aws_profile:prod-admin@~/.aws/config`. Kind, label and location only; the home
  directory is written `~`. Never a value, and never a hash of a value.
- `mcp_server_id = mcp:<server-name>#<fingerprint>`, e.g.
  `mcp:codebase-memory-mcp#3fa9c1d2`. A name is not an identity: two servers called
  `filesystem` with different commands are different programs, and reusing a trusted
  name with a different command is a known way to impersonate a server.
  - The fingerprint is the first 8 hex characters of SHA-256 over the configured
    command and **all** its arguments, including paths and hostnames, because those
    define the server's reach: `filesystem ~` and `filesystem ~/Projects/x` are two
    nodes. The home directory is normalised to `~` first. Environment variables are not
    part of it.
  - A value is replaced by a fixed marker before hashing **only when it is secret-like**:
    its flag or env name matches `token|key|secret|password|auth|credential`
    (case-insensitive), or the value matches the existing secret detectors. The rule is
    applied to both forms, `--flag=value` and `--flag value`.
  - The node shows its `command` and redacted `args`, so the reason two ids differ is
    readable on screen.
  - **Positional secrets.** Before hashing and display, any argument of 20 or more
    characters with no path separator that matches a token shape (base64, hex, or a
    known prefix such as `sk-`, `ghp_`, `xox`, `AKIA`) is replaced by the marker.
  - **Remote (url-type) servers.** The fingerprint is over transport + scheme + host +
    port + path. Query-string values and userinfo are redacted before hashing and
    before display. Headers contribute their names only, never values.
  - A server seen only at runtime is `mcp:<server-name>#unknown`.
  - Runtime calls carry a name only. The call's agent comes from its session. Then:
    1. The agent configures **one** node under that name → attach to it, `exact`.
    2. The agent configures **more than one** and the session has a working directory
       → attach to the node defined for that project (project or local scope), if
       there is exactly one. This join is labelled `heuristic` until Claude Code's
       precedence between scopes for a same-named server is confirmed from its
       documentation ✗.
    3. Anything else (no working directory, no project-scoped candidate, several
       project-scoped candidates, or the agent configures none) → attach to
       `#unknown` with the reason. A candidate is never picked silently.
  - Tests, written before the code:
    1. Same name and command, two root paths → two ids.
    2. Same server, two token values → one id; the token appears nowhere in output.
    3. Same URL, two `api_key` query values → one id; neither value appears in output.
    4. The two-candidate runtime case, with and without a session working directory.
    5. INV-A byte search, extended: distinct secrets planted in a positional argument,
       an env value, a header value and a URL query, in user config and in a project
       `.mcp.json`. None may appear in either API response, the page, or the logs.
  - Nodes that share a name carry `name_collision: true`. The UI groups them under the
    name and shows the warning "same name, different command".

**The `ai_tool` fix.** No schema change and no rewrite of `assets`. The registry reclassifies
at read time by `assets.source`: `openclaw-skills` → `skill` of `openclaw`; `ollama-models` →
`model` of `ollama`; `claude-code-skills` → `skill` of `claude-code`; `ai-apps-info-plist` →
`app`; `ai-tool-versions` → `cli` (`gh` is not an agent and is dropped). Packages
(`python_package`, `node_package`, deps, homebrew) are not agent components, except a
package that is itself an agent's install (`@openai/codex`, `openclaw`).

**Not installed, but shown.** Browser AI tabs appear as one agent per site, kind `web`
(`web:claude.ai`), built from `browser_sessions`; inventory and permissions are
`unknown(no installed artefact)`.

**Nothing is persisted.** The agent view is computed per request from existing tables plus
live readers, with a 30 s in-process cache. No new tables. Consequence: no agent history.

## 2. The joins

| From → agent | Rule | Class |
|---|---|---|
| Asset | `install_path` under an agent anchor path, or `source` rule above | exact |
| MCP config → edge | `config_path`: `~/.claude.json` → claude-code; `claude_desktop_config.json` → claude-desktop; `~/.cursor/mcp.json` → cursor | exact |
| MCP runtime → edge | `mcp_call` event → `session_id` → agent; one candidate node for the name | exact |
| MCP runtime → edge | several candidates, resolved by the session's working directory | **heuristic** |
| MCP runtime → edge | unresolved | `#unknown` with reason |
| Live process | executable path matches an anchor glob or lies inside the bundle ✔ | exact |
| Live process | descendant of an exact-matched process (ppid chain at observation time) | exact, labelled `via parent` |
| LaunchAgent | plist `Label` or `ProgramArguments[0]` matches an anchor ✔ | exact |
| Session | `sessions.agent_type`, set from the JSONL path (`.claude`, `.openclaw`, `.cursor`, `.codex`) | exact |
| Session `desktop_*` | synthetic row created from a process-name substring | **heuristic** |
| Command, install, API host | through `session_id` | exact (inherits the session's class) |
| **File action** | `tool_use` event named `Read`, `Edit` or `Write`: `input.file_path` + `session_id` ✔ (all rows have a session id) | exact |
| Credential **touched** | file-tool event whose path equals a credential location | exact |
| Credential **touched** | `Bash` command text that names the credential's location or label (`--profile <label>`, `AWS_PROFILE=<label>`, the file path) | exact session, **reference only** |
| Stored `processes` / `connections` row | table has name and cmdline only, no executable path; pids are reused | **heuristic** |
| `file_events` row (filesystem watcher) | `session_id` is NULL on all rows | **none → Unattributed** |

Every joined item carries `"join": "exact" | "heuristic"` and the UI prints the word.
Name-substring matching is always heuristic: ✔ "Cursor" matches Apple's
`CursorUIViewService`; ✔ Claude Code's process *name* is its version string (`2.1.333`),
so only the executable path identifies it. `expected_hosts` is not used anywhere (INV-D).
Self-noise (INV-E): drop rows whose pid is Vigil's own process tree, and stored
`connections` rows where the remote is loopback on Vigil's ports (9080, 9081).

**Run-state** is read live from `psutil` at request time, not from the `processes` table:
`running` (≥1 exact process; count and pids given), `not-running` (installed, sweep
succeeded, zero matches), `unknown(reason)` (sweep failed or agent has no process anchor).

## 3. The reader interface

```python
class Tri(str, Enum):  YES = "known-yes"; NO = "known-no"; UNKNOWN = "unknown"

@dataclass(frozen=True)
class Finding:
    reader: str          # "credentials_in_reach"
    category: str        # "permission" | "integration" | "credential"
    key: str             # "aws_profile", "permission_mode", "tcc.screen_recording"
    scope: str           # "user" | "project:<path>" | "process:<pid>" | "session:<id>" | "managed"
    state: Tri
    reason: str | None   # required when state is UNKNOWN; rejected otherwise
    label: str           # name only: "prod-admin", "id_ed25519"
    location: str | None # path, env-var name, or config key. Never a value
    source: str          # the file or command the finding came from
    heuristic: bool = False

class PermissionReader(Protocol):
    name: str
    def applies_to(self, agent: Agent) -> bool: ...
    def read(self, agent: Agent, ctx: ReadContext) -> list[Finding]: ...
```

Each module in `agents/readers/` exports `READER`; the runner finds them with
`pkgutil.iter_modules`. Adding a reader is adding one file. The runner wraps every call:
an exception becomes one `unknown(reader_error: <type>)` finding and a disabled reader
becomes `unknown(reader_disabled)`, so a cell is never blank (INV-C). `Finding` has no
free-form field, which is the structural half of INV-A; the byte-search test is the other.
`ctx.home` is injectable so tests run against a planted temp home.

**Scope.** Permissions are not one fact per agent. `claude_code_settings` emits:

- `scope: user` — from the user settings file.
- `scope: project:<path>` — from the project settings files of every distinct
  `sessions.cwd` recorded for the agent (✔ 29 on this machine). A project directory that
  no longer exists yields `unknown(project path missing)`.
- `scope: process:<pid>` — bypass and permission-mode flags read from the **live
  process's argument list**. Only the presence of specific flags is tested; the argument
  list itself is never returned, logged or stored, because it can contain secrets.
- `scope: session:<id>` — reserved for per-session facts found in session data.
- `scope: managed` — from managed settings, which outrank every other file (§7).

The agent page groups findings by scope. The widest scope wins the summary cell: one
running process with a bypass flag makes the list row read `bypass flag: known-yes (1 of
3 processes)`. When no process carries a flag, the row reads `bypass flag: known-no` with
`unknown(mode can change in-session)` beside it, because the argument list cannot show a
mode switched inside a running session.

## 4. The API shape

Values in the examples (counts, pids, rule totals, env-var names) are illustrative, not
measured. Both routes go through `_check_auth` → `verify_token`. Handlers are one-line
delegations from `dashboard_handler.py` into `agents/api.py`. Both responses carry
`schema_version` (integer, starts at 1; any removal or rename increments it).

`GET /api/agents` — agents, shared entities, and the edges between them.
```json
{"schema_version": 1, "generated_at": "2026-11-30T14:02:11Z", "window": "7d",
 "agents": [{
   "id": "claude-code", "aliases": [], "name": "Claude Code", "kind": "cli", "known": true,
   "version": {"state": "known-yes", "value": "2.1.333", "source": "exe path"},
   "run_state": {"state": "running", "process_count": 3, "join": "exact"},
   "coverage": {"inventory": "full", "permissions": "partial",
                "integrations": "full", "actions": "full"},
   "counts": {"components": 17, "credentials_in_reach": 11,
              "credentials_touched": 2, "mcp_servers": 4}}],
 "credentials": [{
   "id": "cred:aws_profile:prod-admin@~/.aws/config",
   "kind": "aws_profile", "label": "prod-admin", "location": "~/.aws/config",
   "identity": {"role_arn": "arn:aws:iam::123456789012:role/Admin",
                "sso_account_id": null, "sso_role_name": null},
   "edges": [
     {"agent_id": "claude-code",
      "reach": {"state": "known-yes", "basis": "unsandboxed, same user", "reason": null},
      "touched": {"state": "known-yes", "count": 14, "last_seen": "2026-11-29T18:40:02Z",
                  "evidence": [{"type": "command_reference", "session_id": "9f2c…",
                                "event_id": 4410231, "ts": "2026-11-29T18:40:02Z"}]}},
     {"agent_id": "sculptor",
      "reach": {"state": "known-yes", "basis": "unsandboxed, same user", "reason": null},
      "touched": {"state": "unknown", "reason": "no tool telemetry for this agent"}}]}],
 "mcp_servers": [{
   "id": "mcp:codebase-memory-mcp#3fa9c1d2", "name": "codebase-memory-mcp",
   "fingerprint": "3fa9c1d2", "name_collision": false,
   "command": "codebase-memory-mcp", "args": [],
   "edges": [
     {"agent_id": "claude-code", "configured": {"state": "known-yes", "scope": "user",
        "source": "~/.claude.json"}, "seen_at_runtime": {"state": "known-yes", "calls": 812},
      "env_var_names": ["CBM_HOME"], "join": "exact"},
     {"agent_id": "cursor", "configured": {"state": "known-yes", "scope": "user",
        "source": "~/.cursor/mcp.json"},
      "seen_at_runtime": {"state": "unknown", "reason": "no MCP telemetry for this agent"},
      "env_var_names": [], "join": "exact"}]}],
 "unattributed": {"file_events": 67429,
                  "reason": "filesystem-watcher rows carry no session id"}}
```

`GET /api/agents/<id>` — unknown id returns 404; `<id>` is matched against the computed set
of ids and aliases, never used in a path or query. Shared entities are referenced by id
and repeated in `entities`, limited to the ones this agent has an edge to.
```json
{"schema_version": 1, "generated_at": "…", "window": "7d",
 "id": "claude-code", "aliases": [], "name": "Claude Code", "kind": "cli", "known": true,
 "run_state": {"state": "running", "join": "exact",
               "processes": [{"pid": 4411, "exe": "~/.local/share/claude/versions/2.1.333"}]},
 "components": [{"kind": "plugin", "name": "playwright", "join": "exact",
                 "source": "~/.claude/settings.json"}],
 "permissions": [
   {"reader": "claude_code_settings", "key": "permission_mode", "scope": "user",
    "state": "known-yes", "label": "default", "reason": null,
    "location": "permissions.defaultMode", "source": "~/.claude/settings.json",
    "heuristic": false},
   {"reader": "claude_code_settings", "key": "bypass_flag", "scope": "process:4411",
    "state": "known-no", "label": "no bypass flag", "reason": null,
    "location": "argv", "source": "live process arguments", "heuristic": false},
   {"reader": "macos_grants", "key": "tcc.full_disk_access", "scope": "user",
    "state": "unknown", "reason": "TCC.db unreadable without Full Disk Access",
    "label": "Full Disk Access", "location": null, "source": "TCC.db", "heuristic": false}],
 "credentials": [{"credential_id": "cred:aws_profile:prod-admin@~/.aws/config",
                  "reach": {"state": "known-yes", "basis": "unsandboxed, same user"},
                  "touched": {"state": "known-yes", "count": 14, "last_seen": "…",
                              "evidence": [{"type": "command_reference",
                                            "session_id": "9f2c…", "event_id": 4410231}]}}],
 "mcp_servers": [{"mcp_server_id": "mcp:codebase-memory-mcp#3fa9c1d2",
                  "configured": {"state": "known-yes", "scope": "user", "source": "~/.claude.json"},
                  "seen_at_runtime": {"state": "known-yes", "calls": 812}, "join": "exact"}],
 "plugins": [{"name": "superpowers", "state": "known-yes"}],
 "entities": {"credentials": {"cred:aws_profile:prod-admin@~/.aws/config":
                 {"kind": "aws_profile", "label": "prod-admin", "location": "~/.aws/config",
                  "shared_with": ["cursor", "sculptor", "codex-cli"]}},
              "mcp_servers": {"mcp:codebase-memory-mcp#3fa9c1d2":
                 {"name": "codebase-memory-mcp", "fingerprint": "3fa9c1d2",
                  "name_collision": false, "shared_with": ["cursor"]}}},
 "actions": {
   "commands": {"total": 52917, "recent": [{"ts": "…", "text": "…", "join": "exact"}]},
   "installs": {"total": 685, "recent": []},
   "hosts": [{"host": "api.anthropic.com", "calls": 9120, "join": "exact"}],
   "files": {"state": "known-yes", "join": "exact", "source": "Read/Edit/Write tool events",
             "read": 14407, "edited": 9782, "written": 2741,
             "recent": [{"ts": "…", "op": "Edit", "path": "…", "session_id": "…"}]}},
 "coverage": {"inventory": "full", "permissions": "partial",
              "integrations": "full", "actions": "full"}}
```

**Coverage rule.** For one agent and one column, count that column's tri-state cells:
`full` = zero `unknown` cells, `partial` = some, `none` = all (or no cells at all).
Claude Code's permissions therefore read **`partial`** while the TCC cells are unreadable,
with that single reason shown beside the cell. The oracle target is updated to match:
"Claude Code permissions: partial (TCC unreadable); every settings-derived cell known".
If Vigil is later granted Full Disk Access, those cells fill and the status becomes `full`.

**Identity.** Every credential has an optional `identity` dict for non-secret identifiers:
`role_arn`, `sso_account_id`, `sso_role_name`. It is read from `~/.aws/config` only;
`~/.aws/credentials` is never read for values. It is `{}` for other kinds and may be `{}`
for all in this build, but the field ships in `schema_version` 1. `Finding` is unchanged:
identity is attached to the credential node by the registry of credential kinds, through
a fixed set of three keys, not a free-form field.

**Touched.** Each credential–agent edge has `touched`:

- `known-yes` — at least one piece of evidence inside the window. At most **20**
  evidence pointers are returned per edge, newest first, beside the total `count`.
  Evidence is a pointer
  (`type`, `session_id`, `event_id`, `ts`), never command text. `tool_event` means a
  `Read`/`Edit`/`Write` on the credential's path. `command_reference` means a command
  named the path or the label; it proves the agent referred to the credential, not that
  a read succeeded.
- `unknown` — everything else. There is no `known-no` for `touched`: absence of a
  recorded reference is not evidence of no access. Two reasons are used:
  - `no reference recorded in 7d; indirect and default-credential use not observable`
    (the agent has tool telemetry). UI text: "no reference in 7d".
  - `no tool telemetry for this agent`.
- Optional, day 2 only if time allows: evidence type `implicit_default`, `heuristic`,
  for a bare `aws` or `gcloud` command against the default profile.

**Latency budget.** `GET /api/agents` must answer in under 2 seconds against the 711 MB
snapshot. p50 and worst case are measured and reported in the Day 1 report, cold and
warm. If it misses, that is reported; no table or cache beyond the 30 s in-process one
already described is added without asking.

Existing data only. ✔ On the snapshot: 0 file-tool events on credential paths; 932 `Bash`
commands across 7 sessions name a credential path or AWS profile.

**Command text masking.** Before any command text is returned it passes through the
existing `scan_sensitive` masking and then a new generic pass that replaces the value
after `--password`, `--token`, `--secret`, `--api-key` (space or `=` form), after
`Authorization:` and `Bearer`, and in `NAME=value` where `NAME` contains `KEY`, `TOKEN`,
`SECRET`, `PASSWORD`, `PASSWD` or `CREDENTIAL`. Fail-closed: a masking error returns `""`.
Tested with planted values. Known limit: a secret passed positionally, or under a name
that does not look like a secret, is not masked.

## 5. The three screens

One page, `web/agents.html` + `web/agents.js`, served at **`/agents`**. `/` keeps serving
the old dashboard through day 2. On day 3 the old dashboard is first served at `/legacy`
and checked there (token entry, every tab loads, API calls succeed); only then does `/`
switch to the new page. If `/legacy` cannot be proven, `/` stays as it is.

Response headers on the new page and its script: `Content-Security-Policy: default-src
'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none';
form-action 'none'; frame-ancestors 'none'`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`. The two
API responses also send `Cache-Control: no-store`. DOM is built with `createElement` and
`textContent` only. The token is sent in the `Authorization` header and is never placed
in a link, a URL the page generates, or the address bar.

**Token on first visit.** With no token, `/agents` shows a token field. The token is
held in memory, or `sessionStorage` at most. Never `localStorage`, never a cookie, never
a URL. A 401 clears it and shows the field again.

```
AGENTS                                                Coverage ›   Legacy ›
Agent              State         Reach  Touched  MCP  Perms    Integr.  Actions
Claude Code        ● running ×3   11     2        4   partial  full     full
ChatGPT Desktop    ● running      ?      ?        –   partial  unknown  partial
Sculptor           ○ installed    11     ?        –   partial  unknown  none
Unattributed       67,429 filesystem-watcher events — no session id recorded
```
```
‹ Agents   CLAUDE CODE   cli · 2.1.333 · ● running ×3 (exact)
WHAT IT IS     components: 3 processes, 9 plugins, 4 skills
CAN REACH      user          permission mode: default   allow 14 · deny 3
               project ~/Projects/x   permission mode: acceptEdits   allow 22 · deny 0
               process 4411  bypass flag: known-no · mode now: unknown (can change in-session)
               Full Disk Access: unknown — TCC.db unreadable without Full Disk Access
CREDENTIALS    aws prod-admin  ~/.aws/config   in reach · TOUCHED 14× (last 29 Nov) · shared with 3
               ssh id_ed25519  ~/.ssh          in reach · no reference in 7d (unknown) · shared with 3
CONNECTED TO   codebase-memory-mcp   configured yes · runtime yes · 812 calls · also: Cursor
               plugin_playwright     configured unknown · runtime yes  (#unknown)
               filesystem  ⚠ same name, different command: #a1b2c3d4 here · #9e8f7a6b in Cursor
DID            commands 52,917 · installs 685 · hosts 12
               files (tool events, exact): read 14,407 · edited 9,782 · written 2,741
```
```
COVERAGE          Inventory  Permissions  Integrations  Actions   (the Part 1 §B table, live)
Claude Code       full       partial      full          full
…                 every non-full cell shows its reason on the row below
Credentials       11 nodes · 4 touched · most shared: aws prod-admin (9 agents)
MCP servers       5 nodes · 3 configured · 2 runtime-only · 0 name collisions
Readers           claude_code_settings ok · macos_grants unknown(TCC) · …
```

### Manual check: hostile names (INV-B)

```
.venv/bin/python scripts/dev/agents_hostile_demo.py 9098
```

Serves `/agents` on a spare port against a temporary home with no real data. An AWS
profile, an MCP server, a plugin, a project path and a settings rule are each named with
an `<img onerror>` tag, a `<script>` tag, a `javascript:` URL and a 300-character string.
It prints the URL and the path of the file holding the token. Every name must appear as
plain text; a payload that ran would change the tab title to `XSS-RAN`. A directory name
cannot contain `/`, so the project-path forms drop the closing-tag slash and split the
long string over two directories.

## 6. What "credentials in reach" means

A credential is **in reach** of an agent when a process of that agent could open it using
only the access the OS already gives it. It says nothing about whether the agent did;
that is what `touched` is for. Reach barely separates one unsandboxed agent from another,
so the list is sorted and counted by `touched` first.

1. **Unsandboxed, runs as the user** (no `com.apple.security.app-sandbox` entitlement —
   ✔ Claude, Cursor, Ollama, Sculptor, Cluely, CodexBar): every credential location
   readable by the user is `known-yes`, basis `unsandboxed, same user`.
2. **Sandboxed** (✔ ChatGPT.app carries the entitlement): `unknown(sandboxed; file
   exceptions and user-granted access not evaluated)`. Evaluated per component: a helper
   outside the bundle (✔ `~/.codex/computer-use/…/SkyComputerUseService`) is checked on
   its own, and the agent reports the widest result.
3. **CLI that runs as the user** (Claude Code, Codex CLI, Gemini CLI, OpenClaw):
   `known-yes`, basis `CLI runs as user; the agent's own command sandbox is not
   evaluated`. For Claude Code, deny rules and sandbox settings are reported as findings
   and as annotations on the credential (§7). They never change `reach`.
4. **Extensions**: `known-no` for direct file access; `unknown(native messaging host)` if
   the manifest has `nativeMessaging`.

Locations scanned (names and paths only): `~/.aws/config` and `credentials` (section
headers only; other lines are discarded inside the parser), gcloud configuration and
credential-DB file names, `~/.ssh` private-key file names, and known agent auth files
(`~/.codex/auth.json`, `~/.openclaw/credentials/`) by existence only. Optional, only if
day 2 ends early: `gh` CLI hosts, kubeconfig contexts, ssh-agent identities.

`~/.claude/.credentials.json` is added by existence only: per §7 it is the fallback when
the Keychain rejects the write, so it may be absent.

**Cannot know, and will say so:** TCC grants (✔ user `TCC.db` returns `authorization
denied` without Full Disk Access; Vigil will not request it); whether access to
Desktop/Documents/Downloads was granted; keychain items and their per-item ACLs (not
enumerated in this build ✗); credentials in a running process's environment; whether
anything in reach was read by a path the tool events do not name.

## 7. Claude Code facts, from its documentation

Date read: **2026-11-30**. Each row links the page it came from. The pages were read by a
delegated session and its report was relayed here; I did not open them myself, and the
installed version's behaviour has not been tested against them ✗. Not found in the pages
read: the Keychain service and account names for Claude Code's own login.

| Fact | What the docs say | Page | Effect on this design |
|---|---|---|---|
| Settings files | User `~/.claude/settings.json`; shared project `.claude/settings.json`; project local `.claude/settings.local.json`; managed `/Library/Application Support/ClaudeCode/managed-settings.json` (also a configuration profile in `com.anthropic.claudecode`) | [settings](https://code.claude.com/docs/en/settings.md) · [managed-settings](https://code.claude.com/docs/en/managed-settings.md) · read 2026-11-30 | The reader reads all four. Managed is the fifth scope |
| Precedence | Managed, then command line (`--settings`), then project local, then shared project, then user. Lists merge across non-managed scopes | [settings](https://code.claude.com/docs/en/settings.md) · read 2026-11-30 | Findings are reported per scope, not merged. An effective value is not computed in this build |
| Permission keys | `permissions.allow`, `ask`, `deny`, `defaultMode`, `additionalDirectories`, `disableBypassPermissionsMode`, `disableAutoMode`, `blockReadsOutsideWorkingDirectories`, `blockWritesOutsideWorkingDirectories`, `denyInsteadOfPrompting`. "Rules are evaluated in order: deny, then ask, then allow." | [settings-reference](https://code.claude.com/docs/en/settings-reference.md) · [permissions](https://code.claude.com/docs/en/permissions.md) · read 2026-11-30 | Each key is one finding. A key the reader does not recognise is reported as `unknown(unrecognised key)`, not dropped |
| Modes | `default` (alias `manual`), `acceptEdits`, `plan`, `auto`, `dontAsk`, `bypassPermissions`. `auto` and `bypassPermissions` "do not take effect from project or local settings" | [permissions](https://code.claude.com/docs/en/permissions.md) · [settings](https://code.claude.com/docs/en/settings.md) · read 2026-11-30 | A project file that sets `bypassPermissions` is shown as set **and** marked not effective from that scope |
| Bypass flags | `--dangerously-skip-permissions` ("Equivalent to `--permission-mode bypassPermissions`"); `--permission-mode <mode>`; `--allow-dangerously-skip-permissions` adds bypass to the mode cycle "without starting in it" | [cli-reference](https://code.claude.com/docs/en/cli-reference.md) · read 2026-11-30 | Three distinct `process:<pid>` findings. The third is "bypass available", not "bypass on". A mode changed inside a running session is not visible in the argument list: `unknown(mode can change in-session)` |
| Sandbox | "The sandbox is off by default." Enabled by `/sandbox` or `sandbox.enabled`. macOS uses Seatbelt. It "covers shell commands only"; file tools, MCP servers and hooks run outside it. Reads allowed by default: "Most of the machine, including credential files such as `~/.ssh` and `~/.aws/credentials`" | [sandboxing](https://code.claude.com/docs/en/sandboxing.md) · read 2026-11-30 | Claude Code is treated as unsandboxed for reach. `sandbox.enabled`, `sandbox.filesystem.denyRead` and `sandbox.credentials` are each reported as findings. An enabled sandbox does **not** turn reach to `known-no`; a `denyRead` or `credentials` entry covering the path annotates it "denied to sandboxed shell commands only". `sandbox.credentials` was not in the pages read ✗ |
| Deny rules and Bash | Read and Edit deny rules apply to the file tools and, in Bash, to "redirection targets and to file commands it recognizes, such as `cat`, `head`, `tail`, `sed`, and `tee`". They do not apply to "arbitrary subprocesses that read or write files indirectly, like a Python or Node script" | [permissions](https://code.claude.com/docs/en/permissions.md) · read 2026-11-30 | A credential under a deny rule is annotated `denied by agent settings (file tools and recognised shell commands; not scripts)`. Reach stays `known-yes` |
| Plugins | `enabledPlugins` in settings, `"<name>@<marketplace>": true|false`; `installed_plugins.json` under `~/.claude/plugins`. Plugin MCP servers: `.mcp.json` at the plugin root, or `mcpServers` in `plugin.json` | [settings-reference](https://code.claude.com/docs/en/settings-reference.md) · [plugins/loading](https://code.claude.com/docs/en/plugins/loading.md) · [plugins-reference](https://code.claude.com/docs/en/plugins-reference.md) · read 2026-11-30 | Source for plugin components and for the config-side edge of plugin MCP servers (today runtime-only) |
| MCP config | User and local scope in `~/.claude.json` (local "under that project's path"); project scope in `.mcp.json` at the project root; managed `managed-mcp.json`. Approval keys: `enableAllProjectMcpServers`, `enabledMcpjsonServers`, `disabledMcpjsonServers` | [mcp](https://code.claude.com/docs/en/mcp.md) · [settings-reference](https://code.claude.com/docs/en/settings-reference.md) · read 2026-11-30 | The existing discovery reads `~/.claude.json` only. Project `.mcp.json` for projects seen in sessions is added, edge scope `project:<path>` |
| Own login | "On macOS, credentials are stored in the encrypted macOS Keychain"; fallback `~/.claude/.credentials.json`, mode `0600` | [authentication](https://code.claude.com/docs/en/authentication.md) · read 2026-11-30 | The file is checked by existence. The Keychain item is `unknown(keychain not enumerated)` |

## Known limits

- **Vigil lists only agents in its registry. An AI app that is not in the registry is
  not shown.** There is no sweep for unregistered apps in this build. An unregistered
  LaunchAgent is shown only when its label contains an AI vendor word.
- **Installed** is `known-yes` only when an app bundle, a CLI install, or an extension
  version with a manifest was found. A helper, an empty extension directory or a
  LaunchAgent plist alone reads `unknown`. App bundles whose `Info.plist` cannot be read
  are listed together as one `app:unreadable` entry, because without the bundle
  identifier they cannot be matched to an agent.
- **Docker Desktop makes "not running" unknowable.** ✔ Docker Desktop's `cagent` process
  has no readable executable, its direct parent is launchd, and launchd does not list
  its pid under any label (checked 2026-12-01). Nothing but its own `argv[0]` says what
  it is, and that is not trusted. While Docker Desktop runs, every agent that is not
  running reads `unknown (1 of this user's processes could not be read)`.
- **A terminal app that launches an agent with no shell in between counts as an
  application parent.** A child of it with no readable executable is then treated as part
  of the terminal app, not as unreadable.
- **Not in this build:** the extension-manifest reader (extension permissions stay in the
  legacy dashboard), and the switch of `/` to the new page. `/agents` ships beside the old
  dashboard, which stays at `/`.
- **MCP argument redaction over-masks.** A value after `-H`, `-u`, `-e` or `-p`, a long
  URL path segment containing a digit, and anything after `=` or `;` in a URL path are
  masked and left out of the fingerprint. Two servers that differ only in such a value
  share one node. A bare positional secret with no token shape is not recognised.
- **MCP project configuration** (`.mcp.json`) is read for the ten most recent projects
  only; older projects are reported as not read. Which servers were called at runtime
  is not mapped yet.
- **Run-state for agents that run under node** (Codex CLI, Gemini CLI, OpenClaw): a node
  process is classified only when the argument directly after `node` is an absolute
  script path, or launchd reports its pid. If any other node process is running, these
  agents read `unknown (N node processes could not be classified)`, not `not-running`.
- **Vigil's own processes** are this process and its descendants, plus the pids in
  Vigil's pid files. A short-lived Vigil command started by an agent (for example
  `ai-monitor --status`) is not in a pid file, so it can appear as that agent's child.
- **Children of an agent** are listed `via parent`. A child that detaches from its parent
  is no longer attributed.

- **Implicit default-credential use is not detected.** Bare `aws`, `gcloud`, `ssh` and
  `git` commands use default credentials without naming them, so they produce no
  `touched` evidence.
- **§7 is documentation, not observation.** The facts were read on 2026-11-30 from the
  unversioned online documentation and were not tested against a running Claude Code.
  Versions running on this machine that day: 2.1.212, 2.1.235, 2.1.332, 2.1.333.
- **Deny rules and shell commands.** Documentation and reported behaviour disagree on
  how far a deny rule covers shell commands. A deny rule is shown as an annotation and
  never changes `reach`.
- **Outside both controls.** MCP servers and hooks started by Claude Code run outside
  its deny rules and its sandbox. Their reach is the unsandboxed rule of §6.
- **Command masking** misses a secret passed positionally with no recognisable shape, or
  under a name that does not look like a secret. An unquoted value ends at `;`, `&`, `|`
  or `)`, which end it for the shell too. Masking is applied only to text about to be
  returned, never to the whole table.
- **Masking is frozen** (ruling 2026-12-02). It recognises GitHub, OpenAI/Anthropic and
  Slack token prefixes, AWS key ids, a 40-character AWS secret (including after `=` and with
  a leading `/`), PEM private-key blocks, and values in a secret position (flag, `NAME=value`,
  header, user:password, URL userinfo and query). A new gap is fixed only if it leaks one of
  those shapes or fails a generated test; otherwise it is recorded here or as an issue.
  Not masked: an MCP server's name.
  One override (ruling on PR #173): an MCP command string is parsed with a shell-aware
  splitter, so a quoted header is one argument and keeps only its name; a string that
  cannot be parsed shows its executable only.
- **Stored commands contain unmasked secrets.** Masking happens when text is returned,
  not when it is stored: the database holds commands as observed, including 56 on this
  machine that contain a token or key id. Tracked for v0.3.0 (mask at write time).

## Derived during implementation (needs ratification)

These were not in the approved note. Each came from running T1 against this machine.

1. **Script-path join.** When a process's executable is a generic interpreter (`node`,
   `python`, `bun`, `deno`, `ruby`), it is matched to an agent if a script argument lies
   under the agent's anchor. Labelled `exact`, `via: script`. Needed because Codex CLI,
   Gemini CLI and OpenClaw all run under `node`.
2. **launchd join.** ✔ The OpenClaw gateway rewrites its process title, so neither its
   executable (`node`) nor its arguments show the script path. launchd itself reports the
   pid for a label (`launchctl list`). A pid reported for a label that an agent claims
   through an exact LaunchAgent component is matched, `exact`, `via: launchd`.
3. **Web agent ids** are the site's host from the existing host map
   (`BROWSER_AI_PATTERNS`): `web:claude.ai`. `browser_sessions.service` holds a display
   name, which is never used as an id; the old `web:claude-web` form resolves as an
   alias. A service with no host in the map is counted under one `web:unmapped` entry.
4. **Unknown apps are not swept.** An unregistered `.app` is not listed: there is no
   honest way to decide an arbitrary app is an AI agent. Unregistered LaunchAgents are
   listed only when the label contains an AI vendor word, as `heuristic`.
5. **Honest "not running"** (ruling 2026-12-01). `not-running` is reported only when
   nothing contradicts it. It becomes `unknown` with the reason when one of this user's
   processes has no readable executable; when launchd could not be asked about a
   service agent, or names a pid that is missing or runs another program; when no
   install was found for the agent; and, for agents that run under node, when at least
   one node process could not be classified. ✔ On this machine `npm run dev` and three
   `npx` MCP servers are unclassified, so Codex CLI and Gemini CLI read `unknown`.
   A process with no readable executable is handled in three cases: if `argv[0]` names
   a node-family interpreter it is an unclassified node process; else if it descends
   from an agent, or its direct parent is a real application (executable inside an app
   bundle, not a shell or interpreter), it is accounted for; else it is unreadable and
   agents read `unknown` with the count. A shell, launchd or a plain daemon as parent
   proves nothing. ✔ On this machine Docker's `cagent` has no readable executable and
   its direct parent is launchd, so while Docker runs every agent that is not running
   reads `unknown (1 of this user's processes could not be read)`. An empty process
   sweep reads `unknown` for every agent. A process whose owner cannot be read counts
   as this user's.
6. **No argument parsing** (ruling 2026-12-01). The only argument ever read is the one
   directly after an interpreter, and only as an absolute path. `argv0` (executable
   unreadable, absolute `argv[0]` under an anchor) is labelled `heuristic`. A LaunchAgent
   attached because its program lies inside an agent's install, and not by registered
   label, is `heuristic`.
7. **What counts as Vigil (INV-E).** This process and its descendants, plus the pids in
   Vigil's own pid files. A recorded pid is accepted only if its process belongs to this
   user, runs the same executable as the reader, started before the file was written,
   and is not a descendant of an agent. Limit: the pid files are writable by anything
   running as this user, so a process that runs the same Python binary and rewrites a
   pid file after starting could still exclude itself.
