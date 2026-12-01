// Agent surface page. Every value from the API enters the DOM through
// textContent. There is no HTML-string sink anywhere in this file.
(function () {
  "use strict";

  var TOKEN_KEY = "vigil_agents_token";
  var token = null;
  var COLUMNS = ["inventory", "permissions", "integrations", "actions"];
  var VIEWS = ["view-list", "view-agent", "view-coverage", "token-form"];

  function $(id) { return document.getElementById(id); }

  function el(tag, text, className) {
    var node = document.createElement(tag);
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    if (className) { node.className = className; }
    return node;
  }

  function add(parent) {
    for (var i = 1; i < arguments.length; i += 1) {
      if (arguments[i]) { parent.appendChild(arguments[i]); }
    }
    return parent;
  }

  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }

  function show(id, visible) { $(id).hidden = !visible; }

  // ---- token: memory, or sessionStorage at most. Never a URL, cookie or durable storage.

  function loadToken() {
    if (token) { return token; }
    try { token = window.sessionStorage.getItem(TOKEN_KEY); } catch (e) { token = null; }
    return token;
  }

  function saveToken(value) {
    token = value;
    try { window.sessionStorage.setItem(TOKEN_KEY, value); } catch (e) { /* memory only */ }
  }

  function dropToken() {
    token = null;
    try { window.sessionStorage.removeItem(TOKEN_KEY); } catch (e) { /* nothing stored */ }
  }

  function askForToken(message) {
    VIEWS.forEach(function (id) { show(id, false); });
    show("token-form", true);
    $("token-error").textContent = message || "";
    show("token-error", Boolean(message));
    $("token-input").value = "";
    $("token-input").focus();
  }

  function api(path) {
    return fetch(path, {
      headers: { Authorization: "Bearer " + loadToken() },
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer"
    }).then(function (response) {
      if (response.status === 401) {
        dropToken();
        askForToken("That token was not accepted.");
        throw new Error("unauthorized");
      }
      if (response.status === 404) { throw new Error("not-found"); }
      if (!response.ok) { throw new Error("server"); }
      return response.json();
    });
  }

  // ---- small renderers

  // A tri-state: its label, and the reason on a second line when it is unknown.
  function tri(cell, fallback) {
    var span = el("span");
    if (!cell) { return add(span, el("span", fallback || "unknown", "state-unknown")); }
    var text = cell.state === "unknown" ? "unknown" : (cell.label || cell.state);
    add(span, el("span", text, "state-" + cell.state));
    if (cell.reason) { add(span, el("span", cell.reason, "reason")); }
    if (cell.beside) { add(span, el("span", cell.beside, "reason")); }
    return span;
  }

  function cellOf(node) { return add(el("td"), node); }

  function runState(run) {
    var span = el("span");
    var label = run.state;
    if (run.state === "running" && run.process_count) { label = "running ×" + run.process_count; }
    add(span, el("span", label, "state-" + run.state));
    if (run.join) { add(span, el("span", run.join, "tag")); }
    if (run.reason) { add(span, el("span", "unknown: " + run.reason, "reason")); }
    return span;
  }

  function coverage(cell) {
    var span = el("span");
    add(span, el("span", cell.level, "level-" + cell.level));
    if (cell.reason) { add(span, el("span", cell.reason, "reason")); }
    return span;
  }

  function agentLink(agent) {
    var a = el("a", agent.name);
    a.setAttribute("href", "#/agent/" + encodeURIComponent(agent.id));
    return a;
  }

  function count(value) { return value === null || value === undefined ? "?" : String(value); }

  function facts(pairs) {
    var box = el("div", null, "facts");
    pairs.forEach(function (pair) {
      if (!pair[1]) { return; }
      add(box, el("span", pair[0], "k"), add(el("span"), pair[1]));
    });
    return box;
  }

  function table(headers, rows) {
    var t = el("table");
    var head = el("tr");
    headers.forEach(function (h) { add(head, el("th", h)); });
    add(t, add(el("thead"), head));
    var body = el("tbody");
    rows.forEach(function (cells) {
      var tr = el("tr");
      cells.forEach(function (c) {
        add(tr, c && c.nodeType ? cellOf(c) : el("td", c === null || c === undefined ? "—" : c));
      });
      add(body, tr);
    });
    return add(t, body);
  }

  function statusList(target, status) {
    clear(target);
    Object.keys(status).forEach(function (name) {
      add(target, el("li", name + ": " + status[name].state + " — " + status[name].reason));
    });
  }

  function stamp(data) {
    $("generated").textContent = "Generated " + data.generated_at + " · schema " + data.schema_version;
  }

  // ---- list

  function credentialsCell(agent) {
    var c = agent.counts;
    var span = el("span");
    add(span, el("span", count(c.credentials_in_reach) + " in reach"));
    if (c.credentials_reach_unknown) { add(span, el("span", c.credentials_reach_unknown + " reach unknown", "reason")); }
    if (c.credentials_touched) {
      add(span, el("span", c.credentials_touched + " touched", "reason touched-yes"));
    } else {
      add(span, el("span", c.credentials_touched === 0 ? "no reference in 7d" : "touched: unknown (no tool telemetry)", "reason"));
    }
    return span;
  }

  function renderList(data) {
    var body = $("list-body");
    clear(body);
    data.agents.forEach(function (agent) {
      var s = agent.summary;
      var name = el("td");
      add(name, agentLink(agent), agent.known ? null : el("span", "unregistered", "tag"), el("span", agent.id, "reason"));
      var cov = el("td");
      COLUMNS.forEach(function (c) {
        add(cov, el("span", c.slice(0, 3) + " " + agent.coverage[c].level, "tag level-" + agent.coverage[c].level));
      });
      var mcp = agent.counts.mcp_servers;
      add(body, add(el("tr"),
        name,
        cellOf(runState(agent.run_state)),
        cellOf(tri(s.permission_mode)),
        cellOf(tri(s.bypass_flag)),
        cellOf(credentialsCell(agent)),
        cellOf(mcp === null || mcp === undefined
          ? tri({ state: "unknown", reason: "configuration location not known, or not read" })
          : el("span", mcp)),
        cellOf(agent.counts.notable === null || agent.counts.notable === undefined
          ? tri({ state: "unknown", reason: "rules not read" })
          : el("span", agent.counts.notable, agent.counts.notable ? "notable" : null)),
        cov));
    });
    var un = data.unattributed;
    $("list-unattributed").textContent = un.file_events !== undefined
      ? "Unattributed: " + un.file_events + " file events in 7 days — " + un.reason + "."
      : "Unattributed file events: unknown — " + un.reason;
    statusList($("list-status"), data.status);
    stamp(data);
    show("view-list", true);
  }

  // ---- coverage

  function renderCoverage(data) {
    var body = $("coverage-body");
    clear(body);
    data.agents.forEach(function (agent) {
      var tr = add(el("tr"), add(el("td"), agentLink(agent)));
      COLUMNS.forEach(function (c) { add(tr, cellOf(coverage(agent.coverage[c]))); });
      add(body, tr);
    });
    var creds = $("coverage-credentials");
    clear(creds);
    add(creds, table(["Credential", "Where", "In reach of", "Touched"], data.credentials.map(function (c) {
      var touched = c.touched.state === "known-yes"
        ? el("span", c.touched.count + "× by " + c.touched.agents.join(", "), "touched-yes")
        : tri(c.touched);
      return [c.kind + " " + c.label, c.location,
        c.agents_in_reach + " agents" + (c.agents_reach_unknown ? " (+" + c.agents_reach_unknown + " unknown)" : ""), touched];
    })));
    var mcp = $("coverage-mcp");
    clear(mcp);
    add(mcp, table(["Server", "Id", "Used by", "Notes"], data.mcp_servers.map(mcpRow)));
    statusList($("coverage-status"), data.status);
    stamp(data);
    show("view-coverage", true);
  }

  function mcpNotes(node) {
    var span = el("span");
    if (node.name_collision) { add(span, el("span", "same name, different command", "warn")); }
    if (node.masked_parts) {
      add(span, el("span", node.masked_parts + " parts masked; servers differing only there share this node", "reason"));
    }
    if (node.fingerprint === "unknown") { add(span, el("span", "seen at runtime only; no configuration accounts for it", "reason")); }
    return span;
  }

  function mcpRow(node) {
    return [node.name, node.id, (node.agents || []).join(", "), mcpNotes(node)];
  }

  // ---- detail

  function scopeBlock(agentId, s, title) {
    var d = el("details");
    var head = el("summary");
    add(head, el("span", title, s.path ? "path" : null));
    add(head, el("span", " · mode: "), tri(s.mode));
    if (s.counts) {
      add(head, el("span", " · allow " + s.counts.allow + " · ask " + s.counts.ask + " · deny " + s.counts.deny));
    } else {
      add(head, el("span", " · rules: unknown", "state-unknown"));
    }
    if (s.rules_unknown_reason) { add(head, el("span", s.rules_unknown_reason, "reason")); }
    if (s.notable.length) { add(head, el("span", " · " + s.notable.length + " notable", "notable")); }
    add(d, head);
    add(d, facts([
      ["Last session", s.last_session ? el("span", s.last_session) : null],
      ["Shell sandbox", s.sandbox ? tri(s.sandbox) : null],
      ["Bypass mode disabled", s.bypass_mode_disabled ? tri(s.bypass_mode_disabled) : null],
      ["Dangerous-mode prompt", s.skip_dangerous_mode_prompt ? tri(s.skip_dangerous_mode_prompt) : null],
      ["Managed sources", s.sources ? tri(s.sources) : null],
      ["Additional directories", s.counts ? el("span", s.counts.additional_directories)
        : tri({ state: "unknown", reason: s.rules_unknown_reason })]
    ]));
    s.notable.forEach(function (n) {
      add(d, add(el("p", null, "notable"), el("span", n.label, "cmd"), el("span", n.why + " (heuristic)", "reason")));
    });
    var holder = el("div");
    var button = el("button", "Show all rules for this scope", "linkish");
    button.setAttribute("type", "button");
    button.addEventListener("click", function () {
      button.disabled = true;
      api("/api/agents/" + encodeURIComponent(agentId) + "?scope=" + encodeURIComponent(s.scope)).then(function (data) {
        clear(holder);
        add(holder, table(["Kind", "Rule or setting", "State", "From"], data.findings.map(function (f) {
          return [f.key, el("span", f.label, "cmd"), tri({ state: f.state, label: f.state, reason: f.reason }), f.source];
        })));
      }).catch(function () { button.disabled = false; });
    });
    add(d, button, holder);
    return d;
  }

  function renderPermissions(agent) {
    var box = $("agent-permissions");
    clear(box);
    var p = agent.permissions;
    if (!p.user && !p.managed && !p.processes.length && !p.projects.length) {
      add(box, el("p", "No settings reader applies to this agent. Its own permission model is not read.", "hint"));
    }
    if (p.user) { add(box, scopeBlock(agent.id, p.user, "User settings")); }
    if (p.managed) { add(box, scopeBlock(agent.id, p.managed, "Managed settings")); }
    if (p.processes.length) {
      add(box, table(["Process", "Bypass flag", "Mode flag", "Mode now"], p.processes.map(function (proc) {
        return ["pid " + proc.pid, tri(proc.bypass), proc.mode_flag ? tri(proc.mode_flag) : "no flag", tri(proc.mode_now)];
      })));
    }
    if (p.projects.length) {
      add(box, el("p", "Projects, newest session first (" + p.projects.length + " of " + p.projects_total + ")", "hint"));
      p.projects.forEach(function (s) { add(box, scopeBlock(agent.id, s, s.path)); });
      if (p.projects_not_shown) { add(box, el("p", p.projects_not_shown + " older projects are not shown.", "hint")); }
    }
    if (p.grants.length) {
      add(box, table(["macOS grant", "State"], p.grants.map(function (g) { return [g.label, tri(g)]; })));
    }
    p.unrecognised.forEach(function (u) {
      add(box, el("p", u.scope + ": " + u.label + " — unknown: " + u.reason, "reason"));
    });
  }

  function renderCredentials(agent) {
    var box = $("agent-credentials");
    clear(box);
    var nodes = agent.entities.credentials;
    if (!agent.credentials.length) {
      add(box, el("p", "No credential edges for this agent.", "hint"));
      return;
    }
    add(box, table(["Credential", "Where", "In reach", "Touched (7 days)", "Also in reach of"], agent.credentials.map(function (e) {
      var node = nodes[e.credential_id] || {};
      var reach = el("span");
      add(reach, el("span", e.reach.state, "state-" + e.reach.state));
      if (e.reach.basis) { add(reach, el("span", e.reach.basis, "reason")); }
      if (e.reach.reason) { add(reach, el("span", e.reach.reason, "reason")); }
      var touched = el("span");
      if (e.touched.state === "known-yes") {
        add(touched, el("span", "touched " + e.touched.count + "×", "touched-yes"));
        add(touched, el("span", "last " + e.touched.last_seen + " · " + e.touched.evidence[0].type, "reason"));
      } else {
        add(touched, el("span", "unknown", "state-unknown"), el("span", e.touched.reason, "reason"));
      }
      var shared = node.shared_with || [];
      return [(node.kind || "") + " " + (node.label || e.credential_id), node.location, reach, touched,
        shared.length ? shared.length + " others" : "no other agent"];
    })));
  }

  function renderIntegrations(agent) {
    var box = $("agent-integrations");
    clear(box);
    var nodes = agent.entities.mcp_servers;
    if (agent.status.mcp_servers) {
      add(box, el("p", "MCP servers: unknown — " + agent.status.mcp_servers.reason, "reason"));
    } else if (!agent.mcp_servers.length) {
      add(box, el("p", "No MCP server configured.", "hint"));
    } else {
      add(box, table(["MCP server", "Configured", "Seen at runtime", "Also used by", "Notes"], agent.mcp_servers.map(function (e) {
        var node = nodes[e.mcp_server_id] || { name: e.mcp_server_id };
        var configured = e.configured.state === "known-yes"
          ? el("span", e.configured.scope + " · " + e.configured.source)
          : tri(e.configured);
        var seen = e.seen_at_runtime.state === "known-yes"
          ? el("span", e.seen_at_runtime.calls + " calls (" + e.seen_at_runtime.join + ")")
          : tri(e.seen_at_runtime);
        return [node.name || e.mcp_server_id, configured, seen, (node.shared_with || []).join(", ") || "—", mcpNotes(node)];
      })));
    }
    if (agent.plugins.length) {
      add(box, el("p", "Plugins: " + agent.plugins.filter(function (p) { return p.state === "known-yes"; })
        .map(function (p) { return p.label; }).join(", ")));
    }
    if (agent.hooks.length) { add(box, el("p", "Hooks configured on " + agent.hooks.length + " events (hooks run outside permission rules).")); }
  }

  function renderActions(agent) {
    var box = $("agent-actions");
    clear(box);
    var a = agent.actions;
    if (a.state === "unknown") { add(box, el("p", "unknown — " + a.reason, "reason")); return; }
    add(box, facts([
      ["Attribution", el("span", "through session id (" + a.join + ")")],
      ["Commands", a.commands.state === "unknown" ? tri(a.commands) : el("span", a.commands.total)],
      ["Installs", a.installs.state === "unknown" ? tri(a.installs) : el("span", a.installs.total)],
      ["Files (tool events)", a.files.state === "unknown" ? tri(a.files)
        : el("span", "read " + a.files.read + " · edited " + a.files.edited + " · written " + a.files.written)],
      ["Hosts", a.hosts.state === "unknown" ? tri(a.hosts)
        : el("span", a.hosts.items.map(function (h) { return h.host + " (" + h.calls + ")"; }).join(", "))]
    ]));
    if (a.commands.recent && a.commands.recent.length) {
      var d = add(el("details"), el("summary", "Most recent " + a.commands.recent.length + " commands (secret-like values masked)"));
      a.commands.recent.forEach(function (c) { add(d, add(el("p"), el("span", c.ts + "  ", "reason"), el("span", c.text, "cmd"))); });
      add(box, d);
    }
  }

  function renderAgent(agent) {
    $("agent-title").textContent = agent.name;
    var head = $("agent-facts");
    clear(head);
    [["Id", el("code", agent.id)], ["Kind", el("span", agent.kind + (agent.known ? "" : " (unregistered)"))],
      ["Version", agent.version.state === "known-yes" ? el("span", agent.version.value) : tri(agent.version)],
      ["Installed", tri(agent.installed)], ["State", runState(agent.run_state)]].forEach(function (pair) {
      add(head, el("dt", pair[0]), add(el("dd"), pair[1]));
    });
    var comps = $("agent-components");
    clear(comps);
    add(comps, table(["Kind", "Name", "Location", "Join"], agent.components.map(function (c) {
      return [c.kind, c.name, el("span", c.path === null ? "—" : c.path, "cmd"), c.join];
    })));
    if (agent.run_state.processes.length) {
      var d = add(el("details"), el("summary", agent.run_state.processes.length + " running processes"));
      add(d, table(["PID", "Matched by", "Executable"], agent.run_state.processes.map(function (p) {
        return [p.pid, p.via, el("span", p.exe, "cmd")];
      })));
      add(comps, d);
    }
    renderPermissions(agent);
    renderCredentials(agent);
    renderIntegrations(agent);
    renderActions(agent);
    var cov = $("agent-coverage");
    clear(cov);
    COLUMNS.forEach(function (c) {
      var cell = agent.coverage[c];
      var reasons = cell.reasons && cell.reasons.length ? cell.reasons.join("; ") : cell.reason;
      add(cov, el("li", c + ": " + cell.level + (reasons ? " — " + reasons : "")));
    });
    stamp(agent);
    show("view-agent", true);
  }

  // ---- routing

  function notice(message) {
    $("notice").textContent = message || "";
    show("notice", Boolean(message));
  }

  function route() {
    VIEWS.forEach(function (id) { show(id, false); });
    notice("");
    if (!loadToken()) { askForToken(""); return; }
    var hash = window.location.hash || "#/";
    var request;
    if (hash.indexOf("#/agent/") === 0) {
      var agentId;
      try { agentId = decodeURIComponent(hash.slice(8)); } catch (malformed) { notice("No such agent."); return; }
      request = api("/api/agents/" + encodeURIComponent(agentId)).then(renderAgent);
    } else if (hash === "#/coverage") {
      request = api("/api/agents").then(renderCoverage);
    } else {
      request = api("/api/agents").then(renderList);
    }
    request.catch(function (error) {
      if (error.message === "unauthorized") { return; }
      notice(error.message === "not-found" ? "No such agent." : "The agent view could not be loaded.");
    });
  }

  $("token-form").addEventListener("submit", function (event) {
    event.preventDefault();
    var value = $("token-input").value.trim();
    if (value) { saveToken(value); route(); }
  });
  window.addEventListener("hashchange", route);
  route();
}());
