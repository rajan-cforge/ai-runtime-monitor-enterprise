# Vigil

[![CI](https://github.com/rajan-cforge/ai-runtime-monitor-enterprise/actions/workflows/ci.yml/badge.svg)](https://github.com/rajan-cforge/ai-runtime-monitor-enterprise/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/ai-runtime-monitor.svg)](https://pypi.org/project/ai-runtime-monitor/)
[![Python](https://img.shields.io/pypi/pyversions/ai-runtime-monitor.svg)](https://pypi.org/project/ai-runtime-monitor/)

**Honest runtime security for AI coding workflows — open source, runs locally, no telemetry.**

Vigil monitors AI coding agents on your machine — Claude Code, Cursor, ChatGPT, Copilot, and any agent that runs locally or talks to an AI API. It captures conversations from Claude Code (JSONL), browser AI (Chrome extension), and local models (Ollama) comprehensively; routes desktop AI app traffic through a selective HTTPS proxy with documented per-surface limits (see Honest capture matrix below); watches process and filesystem activity; scans agent-issued install commands for supply chain risk; and detects credentials leaking into AI sessions. Behavioral monitoring at runtime, not static inventory after the fact.

## Install

> macOS today (Sequoia 15 / 26 supported). Linux is best-effort; Windows planned for v0.3.

For v0.2, Vigil installs from source. Same flow for end users, security engineers, and contributors — clone the repo, create a venv, install editable, run setup.

```bash
git clone https://github.com/rajan-cforge/ai-runtime-monitor-enterprise.git vigil
cd vigil
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e .
ai-monitor --setup                       # follow prompts; paste sudo command when shown
ai-monitor --start --with-proxy          # daemon + proxy + dashboard at http://localhost:9081

# Then enable API-traffic capture for desktop apps and CLI tools:
export HTTPS_PROXY=http://127.0.0.1:9080
ai-monitor --enable-system-proxy
```

`ai-monitor --status` reprints these two commands as a footer whenever capture isn't fully configured, so you don't need to memorize them.

**Restart any AI app that was already running** before you enabled the proxy — environment variables are read at process start, so a running app can't pick up `HTTPS_PROXY` retroactively. (For desktop AI apps a restart is necessary but not sufficient: see "Honest capture matrix" for what's actually captured per surface.)

| App / tool                              | Restart needed? | Why |
| --------------------------------------- | --------------- | --- |
| Claude Code (`claude` CLI)              | **Yes**         | Node process; env vars sticky at fork |
| Claude Desktop                          | **Yes**         | Electron app; same reason. Note partial coverage — see capture matrix below. |
| ChatGPT Desktop                         | **Yes**         | Electron app; same reason. Note envelope-only coverage — see capture matrix. |
| Cursor                                  | **Yes**         | Electron app; same reason. Plugin helpers bypass the proxy at the vendor level. |
| Chrome (claude.ai, chatgpt.com, gemini) | **No**          | Extension captures the DOM directly, independent of any proxy. The content script runs whenever you visit the page and reads the rendered conversation — no network interception involved, no env vars to inherit. |
| Ollama (local model)                    | **No**          | Captured by the process + network scanner; doesn't route through the HTTPS proxy at all |
| `curl` / shell scripts                  | Conditional     | Yes if relying on system proxy alone; no if `HTTPS_PROXY` is already in your shell rc |

### First-run capture verification — the right order of operations

After `ai-monitor --start --with-proxy`, the canonical sequence to actually capture desktop apps and CLI agents end-to-end is:

```bash
# 1. Quit anything that was already running with stale environment.
#    Cmd-Q in macOS (not just close the window — the dock icon must disappear):
#      - Claude Desktop
#      - ChatGPT Desktop
#      - Cursor
#    For active `claude` CLI sessions: type /exit, close the shell tab.

# 2. Enable the macOS system proxy (one-shot setting that GUI apps inherit at launch):
ai-monitor --enable-system-proxy

# 3. Persist HTTPS_PROXY in your shell rc so EVERY new terminal exports it:
echo 'export HTTPS_PROXY=http://127.0.0.1:9080' >> ~/.zshrc
echo 'export HTTP_PROXY=http://127.0.0.1:9080'  >> ~/.zshrc
#    Bash users: use ~/.bashrc instead.

# 4. Open a FRESH terminal (the env is per-process; existing shells won't auto-reload).
#    Verify: echo $HTTPS_PROXY    # should print the URL

# 5. Re-launch the apps (Spotlight, Finder, or dock are fine — they read the
#    system proxy at process startup). For CLI tools, start them from the
#    fresh terminal so they inherit HTTPS_PROXY.

# 6. Verify capture is live:
ai-monitor --status
#    Expect (verdicts reflect live evidence — see "Honest capture matrix" below):
#      System proxy:    ✅ Enabled
#      Claude Code:     ✅ JSONL + ✅ Proxy
#      Claude Desktop:  ❌ System proxy on but app routing direct (IPv6 / plugin-helper bypass)
#      ChatGPT Desktop: ⚠ Reaches proxy, no decrypted content (host may not be in allow_hosts)
#      Cursor:          ❌ System proxy on but app routing direct (IPv6 / plugin-helper bypass)
#      Chrome <hosts>:  ✅ Extension content    (independent of proxy state)
#      Ollama:          ✅ Process + Network
```

**Why this order matters.** Electron apps and Node CLIs snapshot the environment and read the macOS proxy configuration exactly once — at process start — and keep that view for their entire lifetime. Reconfiguring while they're running has no effect; only the next launch picks up the change. Chrome is the deliberate exception in the matrix above because its extension reads the rendered page DOM rather than the network, so it never depended on proxy state in the first place.

On macOS Sequoia (15) and later, `--setup` will prompt you to paste a single `sudo security add-trusted-cert` command in a **separate terminal tab or window** while the wizard waits. The wizard is holding stdin on the "Waiting for trust..." prompt, so it can't accept the sudo command in the same shell — open a new tab (Cmd-T) or window, paste the command there, and the wizard's 2-second poll will pick up the trust automatically. The sudo step is the OS-imposed path for adding a cert to the admin trust store, the same one mitmproxy and Charles ask for.

> Every new terminal where you want to run `ai-monitor` needs `cd vigil && source .venv/bin/activate` first. A published-package install path (PyPI / pipx) is planned for v0.3 alongside the privileged macOS helper.

The companion install guide with prerequisites, the full 5-step wizard walkthrough, and an 8-check verification protocol lives at `docs/INSTALL.md` (and in `~/Documents/vigil-notes/new-laptop-setup-guide.md` for ongoing iteration before it lands in the repo).

### What `ai-monitor --setup` prints on first run

On macOS Sequoia (15) and later, expect output like this:

```
══════════════════════════════════════════════════════════════
  AI Runtime Monitor — First-Time Setup
══════════════════════════════════════════════════════════════

  This tool monitors AI coding agents on YOUR machine.
  All data stays local. Nothing leaves your computer.
  You control what's monitored and can purge anytime.

[1/5] Ensuring unique monitoring certificate...
  ✅ Certificate: AI Runtime Monitor - <your-hostname>
  ✅ Valid for: 1 year
  ✅ Restricted to: AI domains only (Name Constraints)

[2/5] Trust the monitoring certificate
  ...
  Trust the certificate? [Y/n]: y

  macOS requires trust changes to be authorized from your
  terminal. Run this one command:

    sudo security add-trusted-cert -d -r trustRoot \
      -k /Library/Keychains/System.keychain \
      /Users/<you>/claude_watch_output/ca-cert.pem

  Waiting for trust... (press Enter to check now, Ctrl-C to skip; up to 120s)
```

**Open a new terminal tab** (Cmd-T) or window, paste the sudo command shown by the wizard, and enter your macOS password there. The wizard tab is blocked at the "Waiting for trust..." prompt and cannot accept the sudo command in its own shell — this is expected. The wizard polls every 2 seconds and continues automatically once trust applies (within 2-4 seconds of you pasting):

> **Why the popup that appeared first wasn't enough.** On macOS Sequoia 15+, the wizard tries an osascript "with administrator privileges" prompt first (the GUI password dialog you saw). That prompt's root subprocess lacks GUI session ownership, so `SecTrustSettingsSetTrustSettings` returns `errSecInteractionNotAllowed` and trust isn't applied even though `security add-trusted-cert` exits 0. The wizard detects this and falls back to the sudo-in-your-own-terminal path, which your shell's sudo has the GUI session ownership to complete. Apple-DTS-confirmed; tracked in the v0.3 roadmap (notarized privileged helper). On macOS 14 and earlier, the osascript prompt usually works on its own and the sudo fallback isn't needed.

```
  ✅ Certificate trusted. Continuing setup.

[3/5] System proxy
  ...
[4/5] Browser extension
  ...
[5/5] Dashboard token + permissions
  ...

  ✅ Setup complete — Vigil is ready
```

Re-running `ai-monitor --setup` after this is idempotent — Step 1 reports "Reusing existing certificate," Step 2 reports "Certificate already trusted," and the wizard exits 0 quickly without touching state.

### Troubleshooting

**`externally-managed-environment` from `pip install -e .`** — you didn't activate the venv. Run `source .venv/bin/activate` (from inside the cloned `vigil/` directory) and re-run `pip install -e .`. Your shell prompt should show `(.venv)` after activation. Do not use `--break-system-packages`.

**`python3` itself not found** — install Python 3.10+ from [python.org](https://www.python.org/downloads/) or `brew install python@3.12`.

**Setup says "Certificate trust step failed" but you ran the sudo command** — the wizard polls for 120s. If you finished the paste after the window closed, just re-run `ai-monitor --setup` — Step 1 will reuse the existing cert (no rotation), Step 2 will recognize the trust you applied, and Step 3 onward proceeds. (This is the [Bug 8](https://github.com/rajan-cforge/ai-runtime-monitor-enterprise/pull/58) idempotency fix.)

**Setup converges but `ai-monitor --start` still hits `Proxy mode requires the CA to be trusted`** — the sudo command needs all three flags: `-d` (admin domain), `-r trustRoot` (root cert), `-k /Library/Keychains/System.keychain` (target). Without any one, the cert is in the keychain but trust isn't applied. Re-run the command verbatim as the wizard printed it.

**Cert in keychain but trust-settings-export doesn't show it** — usually means the second-stage authorization (`SecTrustSettingsSetTrustSettings`) was denied. This is the [Bug 2](https://github.com/rajan-cforge/ai-runtime-monitor-enterprise/pull/59) failure mode the terminal-sudo fallback works around. The wizard's poll loop is the right path; don't try to apply trust via the macOS Keychain Access GUI (also subject to the same restriction on Sequoia+).

**"Address already in use" on port 9081 or 9080** — another process is using the port. Run `lsof -iTCP:9081 -sTCP:LISTEN` to find it, or start Vigil on a different port: `ai-monitor --start --port 9082`.

**Chrome extension card shows errors** — open the extension's "Errors" panel in `chrome://extensions/`. Most common cause: pointing "Load unpacked" at the parent directory instead of the `browser_extension/` folder itself. The wizard prints the exact path during Step 4.

A full step-by-step verification plan with `What to do` / `What should happen` / `How to verify` for each gate lives in the project notes: `~/Documents/vigil-notes/v02-new-laptop-test-plan.md`.

## What Vigil monitors

**Four layers of visibility — set up once, captures continuously. Per-surface coverage varies; see the [Honest capture matrix](#honest-capture-matrix) below for the actual coverage state by AI app.**

| Layer | What it captures | How |
|-------|------------------|-----|
| **AI API traffic** \* | Prompts, responses, token counts, and tool calls from agents that route through the HTTPS proxy | mitmproxy addon with selective SSL inspection — only AI API hostnames (X.509 NameConstraints) |
| **CLI agent sessions** | Full Claude Code conversation transcripts including system prompts, file reads, bash commands, and tool use | JSONL transcript tailing under `~/.claude/projects/` |
| **Browser AI** | Claude Web (claude.ai), ChatGPT (chatgpt.com), Gemini (gemini.google.com) conversations — verified end-to-end in v0.2. Perplexity, Copilot, and DeepSeek have coded support; verification in progress. | Chrome extension (content script, isolated world) + Chrome history fallback |
| **Process / filesystem / network** | Agent process lifecycle, files read or written, outbound connections, CPU and memory | `psutil` + `watchdog` / FSEvents |

\* AI API traffic coverage varies by app on macOS — Claude Code captures comprehensively, desktop AI apps (Claude Desktop, ChatGPT Desktop, Cursor) have documented per-surface limits. See [Honest capture matrix](#honest-capture-matrix) immediately below.

The capture is selective: the proxy's `--allow-hosts` regex only intercepts AI API endpoints. Banking, email, and unrelated traffic flow through untouched.

### Honest capture matrix

v0.2.1 captures **comprehensively** for Claude Code CLI, browser-based AI (Chrome extension), and local models (Ollama). For desktop AI apps (Claude Desktop, ChatGPT Desktop, Cursor), v0.2.1 captures **partial** traffic due to per-app proxy honoring on macOS. The architectural fix is v0.3 (Network Extension framework) which captures all desktop AI traffic at the OS network stack level. `ai-monitor --status` reports the honest live capture state per surface.

| Surface | Coverage | Mechanism | What's missing in v0.2.1 |
|---|---|---|---|
| Claude Code (`claude` CLI) | ✅ Full | JSONL session log + HTTPS proxy | nothing |
| `claude.ai`, `chatgpt.com`, `gemini.google.com` in Chrome | ✅ Full | Chrome extension DOM scrape | other browsers (Firefox/Safari/Arc) not yet supported |
| Ollama / local models | ✅ Full | process scanner + network monitor | n/a (local; no HTTPS to intercept) |
| Claude Desktop | ⚠ Partial | HTTPS proxy via Electron's network-service helper | Main process maintains a persistent IPv6 channel to `api.anthropic.com` that bypasses the macOS IPv4 system proxy. Auxiliary connections (polling, telemetry, OAuth) reach the proxy; the main chat-completion stream does not. Workaround: open the same conversation on `claude.ai` in Chrome — the extension captures it. Closed architecturally in v0.3. Live `--status` verdict for this surface is typically `❌ System proxy on but app routing direct (IPv6 / plugin-helper bypass)` because the heuristic requires recent decrypted chat-completion rows to verify capture, and the bypassed stream produces none. |
| ChatGPT Desktop | ⚠ Envelope only | HTTPS proxy (host + timing + byte counts) | `chatgpt.com` is intentionally excluded from selective TLS inspection (the v0.2 API-only `allow_hosts` invariant). Connection envelope captured; content not decrypted. Workaround: use `chatgpt.com` in Chrome. Closed in v0.3. Live `--status` verdict for this surface is typically `⚠ Reaches proxy, no decrypted content (host may not be in allow_hosts)`. |
| Cursor | ⚠ Partial | HTTPS proxy (IDE-level traffic) | Plugin / extension-host subprocesses bypass system proxy at the Cursor vendor level. IDE-level API calls captured when present; helper traffic not. Closed in v0.3. Live `--status` verdict is typically `❌ System proxy on but app routing direct (IPv6 / plugin-helper bypass)` when the recent-rows heuristic doesn't see IDE traffic in the last hour. |

Always-on observation runs on every surface regardless of capture state: process scanner, filesystem watcher, network connection monitoring, Chrome history scan, sensitive-data / DLP across all captured content. Run `ai-monitor --status` at any time for live per-surface verdicts (the matrix above maps the expected verdict shape; real verdicts reflect what's currently in the database).

> **Why HTTPS proxy hits a ceiling on macOS desktop AI apps.** macOS's HTTPSProxy configuration is single-host IPv4-only. Electron-based AI apps maintain persistent IPv6 channels for chat completion that bypass this proxy and cannot be redirected by PAC after the connection is established. Vigil v0.3 uses Apple's Network Extension framework to capture at the OS network stack level, where routing-layer bypasses don't apply.

## Detecting AI coding agent supply chain risk

Modern AI coding agents will happily run `npm install` or `pip install` on a typosquat or a hijacked package if a prompt convinces them to. Vigil watches every install command the agent issues and scores it before the package is installed:

- **Install command parsing** — npm, yarn, pnpm, pip, cargo, go get, gem, brew, apt, npx
- **Typosquat detection** — dozens of known patterns covering Python, npm, and other ecosystems (e.g. `requets` → `requests`, `colurs` → `colors`, `axois` → `axios`)
- **High-risk package flags** — network MITM tools, financial APIs, browser automation
- **Threat intel feeds** — abuse.ch URLhaus + ThreatFox correlation for outbound network targets

This is runtime behavioral monitoring: Vigil sees what the agent actually tries to do, not what's listed in a `package.json` after the fact.

## Credential leak detection

Every captured prompt, response, and tool output is scanned for leaked secrets before it's stored:

- AWS keys (AKIA / ASIA), GitHub tokens (`ghp_*`, `gho_*`, `ghu_*`, `ghs_*`, `ghr_*`), private keys, JWT bearers, Anthropic / OpenAI API keys, Slack webhooks
- Credit cards (Luhn-validated), SSNs (with area/group filtering), phone numbers (context-suppressed), database connection strings
- Severity-ranked alerts (Critical / High / Medium / Low) with drill-down to the exact session turn

Plaintext credentials are masked on display (first 4 + asterisks + last 4) and auto-purged from the local store after 30 days.

## How runtime monitoring differs from static scanners

Static supply chain scanners (Bumblebee, Socket, Snyk, the OSV database) inventory what's in your `package.json` or `requirements.txt` and check it against known-bad lists. They're great at "this version of this package is malicious." Vigil sits in the runtime layer instead: it watches what the agent tries to do as it does it — the install command, the network call, the file write — and flags the behavior, whether or not the specific IOC is on a list yet.

Both approaches are complementary. Static scanners catch known-bad versions before they reach your tree. Vigil catches the agent reaching for something off-list, the credential ending up in a prompt, or the proxy being asked to connect to a host it shouldn't. If you already run a static scanner, treat Vigil as the runtime EDR layer underneath it.

## Who Vigil is for

- **Security engineers** monitoring AI tool usage across an engineering org — what agents are being used, what they're capturing, what credentials might be exposed
- **Developers** running Claude Code, Cursor, or similar agents on their own machine who want a local audit log of what the agent actually did, including which files it read and which APIs it called
- **Incident responders** investigating a suspected supply chain attack via AI coding agents — the local SQLite store has the full conversation, the API traffic, and the install commands the agent issued
- **Claude Code users** who want to see what their session actually cost — Vigil surfaces the per-message cost that Claude Code writes into its own JSONL session logs (the cost field is computed and recorded client-side by Claude Code; Vigil reads and aggregates). Token counts captured for every intercepted call across all providers; per-call dollar cost for non-Claude-Code traffic (OpenAI, Anthropic API direct, Cohere, etc.) is on the v0.3 roadmap.

## Dashboard

The dashboard at `http://localhost:9081` is bearer-token authenticated and bound to localhost by default.

- **Session Explorer** — full conversation timeline replay with Deep Dive cockpit (turn rail, API inspector, context gauge)
- **Live Feed** — real-time stream of all agent events
- **Analytics** — token usage charts across all providers; Claude Code spend (from the cost field Claude Code writes into its JSONL session logs); tool frequency, model distribution
- **System** — process table, network connections, file activity
- **Alerts** — sensitive data alerts with pattern filtering and session-level triage
- **Activity Timeline** — unified chronological feed across all AI sources

## Agent view

Vigil answers five questions for each AI agent on this Mac that is in its registry
(macOS only):

- **What it is** — its components (app, CLI, extension, helper, LaunchAgent), version, and
  whether it is installed.
- **Is it running** — `running`, `not-running` or `unknown` with the reason.
- **What it can reach** — for Claude Code, the permission mode and the allow / ask / deny
  rule counts per settings scope (managed, user, and the ten most recent projects);
  macOS privacy grants read `unknown` because Vigil does not read TCC.db. Credentials in
  reach are listed by name and location only (AWS profiles, SSH keys, gcloud configurations,
  agent auth files). Vigil never reads, stores or shows a credential value.
- **What it is connected to** — MCP servers configured for Claude Code, Claude Desktop and
  Cursor, with arguments redacted; plugins and hooks from Claude Code settings.
- **What it did** — counts from the last 7 days of activity Vigil already records, and for
  each credential whether a recorded command or tool event referenced it. A credential is
  `known-yes` (with evidence) or `unknown`; it is never reported as "not used".

Every cell is `known-yes`, `known-no` or `unknown` with a reason. The Coverage view shows,
per agent, how much of each answer is known.

### Known limits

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

### How to run it

```bash
ai-monitor --start                 # the page is served by the dashboard
open http://localhost:9081/agents  # paste the dashboard token when asked
ai-monitor agents                  # the same list in the terminal
ai-monitor agents claude-code      # one agent
ai-monitor agents --json           # machine-readable
```

The page asks for the dashboard bearer token on first visit and keeps it for the browser
tab only. The existing dashboard stays at `/`.

## Routing CLI agents through the proxy

```bash
export HTTPS_PROXY=http://127.0.0.1:9080
claude                 # API calls now appear in the API Traffic tab
```

**Per-agent helper** (uses the lower-level `claude-watch` CLI — see [docs/CLAUDE-WATCH.md](docs/CLAUDE-WATCH.md) for the full flag reference; most users only need the `--configure` form below):

```bash
claude-watch --configure claude_code   # Adds HTTPS_PROXY to your shell profile
claude-watch --configure list          # Show supported agents and status
claude-watch --unconfigure             # Remove proxy config from shell
```

## Roadmap (NOT in v0.2.1)

To be straight with you about what isn't shipped yet:

- **Comprehensive desktop AI app capture** — Claude Desktop's main-process IPv6 channel, ChatGPT Desktop's `chatgpt.com` traffic (currently envelope-only by design), and Cursor's plugin-helper subprocesses are not fully captured by the HTTPS-proxy architecture. v0.3 ships on Apple's Network Extension framework, which intercepts at the OS network stack regardless of subprocess or address family. Apple Developer Program enrollment and Network Extension entitlement application are in progress; once approved (Apple's typical clock 2-4 weeks), implementation begins. Distribution model shifts to signed `.pkg` + system-extension approval. The entitlement application fits Apple's published acceptable-use space (local security monitoring, open source, no remote data transmission).
- **v0.2.2 dashboard polish** — fill-rate metric surfaced in the dashboard, recency indicators on session views, honest-matrix integration into the UI (graphical version of `--status`), source-labeling badges per row, and the browser-extension selector-drift diagnostic. Forward-compatible with v0.3's comprehensive capture.
- **MCP server config scanning** — auditing Model Context Protocol server configurations is on the roadmap, not shipped.
- **Prompt injection detection** — heuristics and ML for prompt-injection patterns. v0.3.
- **Privileged macOS helper** — eliminates the one-time `sudo` paste during setup by shipping a notarized helper that uses `SecTrustSettingsSetTrustSettings` directly. v0.3.
- **Linux + Windows support** — process and filesystem monitoring is partially portable today; the macOS-specific paths (system proxy, keychain) need replacements. Linux NE-equivalent is eBPF or netfilter; Windows is WFP.

If you need any of these for an enterprise pilot, [file an issue](https://github.com/rajan-cforge/ai-runtime-monitor-enterprise/issues) — it helps us prioritize.

## Configuration

Generate a config file:
```bash
ai-monitor --init-config    # Creates ~/.config/ai-runtime-monitor/config.toml
```

**ai-monitor flags:**

| Option | Default | Description |
|--------|---------|-------------|
| `--start` | — | Start monitoring + dashboard. HTTPS proxy on by default since v0.2. |
| `--no-proxy` | — | Start without the HTTPS proxy (JSONL + extension capture only) |
| `--port` | 9081 | Dashboard HTTP port |
| `--setup` | — | First-time wizard (idempotent — reuses an existing valid CA) |
| `--regenerate-ca` | — | Modifier for `--setup`: force CA regeneration |
| `--status` | — | Show runtime status (monitor, proxy, cert, security) |
| `--scan` | — | One-shot process/network scan |
| `--install-service` | — | Install as macOS LaunchAgent (auto-start on login) |
| `--init-config` | — | Generate default config.toml |
| `--version` | — | Print installed version |

**`claude-watch` is a lower-level CLI** for advanced use (proxy-only mode without the dashboard daemon, per-agent shell profile configuration, ad-hoc debugging). Most users never need it directly — `ai-monitor --setup` and `ai-monitor --start --with-proxy` handle the full install + capture flow. Full flag reference: [docs/CLAUDE-WATCH.md](docs/CLAUDE-WATCH.md).

Output directory: `~/claude_watch_output/`

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full API reference, database schema, and security model. See [docs/spec/THREAT-MODEL.md](docs/spec/THREAT-MODEL.md) for the STRIDE threat model and trust-boundary analysis.

## Development

```bash
git clone https://github.com/rajan-cforge/ai-runtime-monitor-enterprise
cd ai-runtime-monitor-enterprise
make dev       # Install with dev deps
make test      # Run the test suite
make lint      # Lint check
```

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md). Email: `security@gocloudforge.com`. 48-hour acknowledgement target.

## License

Apache License 2.0. See [LICENSE](LICENSE) for the full text.

Copyright 2026 GoCloudForge, Inc.
