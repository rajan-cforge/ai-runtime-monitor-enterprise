// Agent surface page. Every value from the API enters the DOM through
// textContent. There is no HTML-string sink anywhere in this file.
(function () {
  "use strict";

  var TOKEN_KEY = "vigil_agents_token";
  var token = null;

  function $(id) { return document.getElementById(id); }

  function el(tag, text, className) {
    var node = document.createElement(tag);
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    if (className) { node.className = className; }
    return node;
  }

  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }

  function show(id, visible) { $(id).hidden = !visible; }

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
    ["view-list", "view-agent", "view-coverage"].forEach(function (id) { show(id, false); });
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

  // A tri-state cell: the state, and its reason on a second line when unknown.
  function stateCell(cell) {
    var td = el("td");
    var label = cell.state;
    if (cell.state === "running" && cell.process_count) { label = "running ×" + cell.process_count; }
    td.appendChild(el("span", label, "state-" + cell.state));
    if (cell.join) { td.appendChild(el("span", cell.join, "tag")); }
    if (cell.reason) { td.appendChild(el("span", cell.reason, "reason")); }
    return td;
  }

  function coverageCell(cell) {
    var td = el("td");
    td.appendChild(el("span", cell.level, "level-" + cell.level));
    if (cell.reason) { td.appendChild(el("span", cell.reason, "reason")); }
    return td;
  }

  function versionCell(version) {
    var td = el("td");
    if (version.state === "known-yes") { td.textContent = version.value; return td; }
    td.appendChild(el("span", "unknown", "state-unknown"));
    td.appendChild(el("span", version.reason, "reason"));
    return td;
  }

  function agentLink(agent) {
    var a = el("a", agent.name);
    a.setAttribute("href", "#/agent/" + encodeURIComponent(agent.id));
    return a;
  }

  function statusList(target, status) {
    clear(target);
    Object.keys(status).forEach(function (name) {
      target.appendChild(el("li", name + ": " + status[name].state + " — " + status[name].reason));
    });
  }

  var COLUMNS = ["inventory", "permissions", "integrations", "actions"];

  function renderList(data) {
    var body = $("list-body");
    clear(body);
    data.agents.forEach(function (agent) {
      var tr = el("tr");
      var name = el("td");
      name.appendChild(agentLink(agent));
      if (!agent.known) { name.appendChild(el("span", "unregistered", "tag")); }
      name.appendChild(el("span", agent.id, "reason"));
      tr.appendChild(name);
      tr.appendChild(el("td", agent.kind));
      tr.appendChild(versionCell(agent.version));
      tr.appendChild(stateCell(agent.run_state));
      COLUMNS.forEach(function (c) { tr.appendChild(coverageCell(agent.coverage[c])); });
      body.appendChild(tr);
    });
    statusList($("list-status"), data.status);
    $("generated").textContent = "Generated " + data.generated_at + " · schema " + data.schema_version;
    show("view-list", true);
  }

  function renderCoverage(data) {
    var body = $("coverage-body");
    clear(body);
    data.agents.forEach(function (agent) {
      var tr = el("tr");
      var name = el("td");
      name.appendChild(agentLink(agent));
      tr.appendChild(name);
      COLUMNS.forEach(function (c) { tr.appendChild(coverageCell(agent.coverage[c])); });
      body.appendChild(tr);
    });
    statusList($("coverage-status"), data.status);
    $("generated").textContent = "Generated " + data.generated_at + " · schema " + data.schema_version;
    show("view-coverage", true);
  }

  function fact(list, term, node) {
    list.appendChild(el("dt", term));
    var dd = el("dd");
    dd.appendChild(node);
    list.appendChild(dd);
  }

  function renderAgent(agent) {
    $("agent-title").textContent = agent.name;
    var facts = $("agent-facts");
    clear(facts);
    fact(facts, "Id", el("code", agent.id));
    fact(facts, "Kind", el("span", agent.kind + (agent.known ? "" : " (unregistered)")));
    fact(facts, "Version", versionCell(agent.version));
    fact(facts, "Installed", stateCell(agent.installed));
    fact(facts, "State", stateCell(agent.run_state));

    var comps = $("agent-components");
    clear(comps);
    agent.components.forEach(function (c) {
      var tr = el("tr");
      tr.appendChild(el("td", c.kind));
      tr.appendChild(el("td", c.name));
      tr.appendChild(el("td", c.path === null ? "—" : c.path, "mono"));
      tr.appendChild(el("td", c.join));
      tr.appendChild(el("td", c.source));
      comps.appendChild(tr);
    });

    var procs = $("agent-processes");
    clear(procs);
    agent.run_state.processes.forEach(function (p) {
      var tr = el("tr");
      tr.appendChild(el("td", p.pid));
      tr.appendChild(el("td", p.via));
      tr.appendChild(el("td", p.exe, "mono"));
      procs.appendChild(tr);
    });

    var cov = $("agent-coverage");
    clear(cov);
    COLUMNS.forEach(function (c) {
      var cell = agent.coverage[c];
      cov.appendChild(el("li", c + ": " + cell.level + (cell.reason ? " — " + cell.reason : "")));
    });
    $("generated").textContent = "Generated " + agent.generated_at + " · schema " + agent.schema_version;
    show("view-agent", true);
  }

  function notice(message) {
    $("notice").textContent = message || "";
    show("notice", Boolean(message));
  }

  function route() {
    ["view-list", "view-agent", "view-coverage", "token-form"].forEach(function (id) { show(id, false); });
    notice("");
    if (!loadToken()) { askForToken(""); return; }
    var hash = window.location.hash || "#/";
    var request;
    if (hash.indexOf("#/agent/") === 0) {
      request = api("/api/agents/" + encodeURIComponent(decodeURIComponent(hash.slice(8)))).then(renderAgent);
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
