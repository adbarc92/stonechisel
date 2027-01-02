"""Static shell. Only the escaped JSON data block varies between exports."""

DATA_TAG = '<script id="stonechisel-data" type="application/json">'

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';
  script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Stone Chisel · Workbench</title>
<style>
:root {
  color-scheme: dark;
  --bg:#111415; --surface:#191d1e; --well:#131718; --line:#32393a; --ink:#f1f0ea;
  --muted:#a0acac; --accent:#90e1c2; --wash:#203d34; --warn:#f4be83; --bad:#ffaaa2;
  --mono: ui-monospace, "Cascadia Code", Consolas, monospace;
}
:root.light {
  color-scheme:light;
  --bg:#f4f4ef; --surface:#fff; --well:#f7f8f5; --line:#d9ddd7; --ink:#202722;
  --muted:#586661; --accent:#10664e; --wash:#dff4e9; --warn:#90510f; --bad:#a3372b;
}
* {box-sizing:border-box}
body {margin:0; background:var(--bg); color:var(--ink); font:14px/1.5 system-ui,sans-serif}
main,header {width:min(94%,1380px); margin:auto}
main {padding:28px 0}
header {padding-top:22px}
.row,nav,button {display:flex; align-items:center; gap:10px}
.row {flex-wrap:wrap}
.end {margin-left:auto}
.brand {font-size:20px; font-weight:700; letter-spacing:-.6px}
.brand span {font-weight:400; color:var(--muted)}
svg,.accent,.validated,.approved {color:var(--accent)}
.quarantined {color:var(--warn)}
.rejected,.alert {color:var(--bad)}
.muted,small,label,p {color:var(--muted)}
small {font-size:12px}
input,button,textarea,select {font:inherit; color:inherit; accent-color:var(--accent)}
button,input:not([type=checkbox]),textarea,select {
  border-radius:7px; background:var(--well); border:1px solid var(--line); padding:9px 12px
}
button {cursor:pointer; font-weight:550; justify-content:center; background:var(--surface)}
button:disabled {cursor:default; opacity:.45}
button:hover:enabled {border-color:var(--accent)}
button[aria-pressed=true] {background:var(--wash); color:var(--accent); border-color:var(--accent)}
button.primary {background:var(--accent); color:var(--bg); border-color:transparent}
:focus-visible {outline:2px solid var(--accent); outline-offset:2px}
nav {gap:24px; border-bottom:1px solid var(--line); margin-top:18px; overflow:auto}
nav button {white-space:nowrap; border:0; padding:14px 2px; border-radius:0; color:var(--muted);
  background:none; border-bottom:2px solid transparent}
nav [aria-current=true] {color:var(--accent); border-color:currentColor}
h1,h2,h3,p,pre {margin:0; overflow-wrap:anywhere}
h1 {font:normal 32px/1.25 Georgia,serif; letter-spacing:-.7px}
h2 {font-size:18px; letter-spacing:-.3px}
h3,th,.label {font-size:11px; font-weight:650; text-transform:uppercase;
  letter-spacing:1.2px; color:var(--muted)}
h3 {margin-bottom:8px}
code,pre {font:13px/1.65 var(--mono); overflow-wrap:anywhere; white-space:pre-wrap}
.badge {font:12px/1.5 var(--mono); padding:3px 8px; border:1px solid var(--line);
  border-radius:6px; overflow-wrap:anywhere}
.grid,.split,.queue {display:grid; gap:16px}
.split {grid-template-columns:repeat(2,minmax(0,1fr))}
.queue {grid-template-columns:minmax(240px,26%) minmax(0,1fr); align-items:start}
.grid>* {min-width:0}
.panel,.bar {padding:20px; background:var(--surface); border:1px solid var(--line);
  border-radius:12px; min-width:0; overflow-wrap:anywhere}
#filters {gap:7px}
#filters button {border-radius:18px; font-size:13px; padding:6px 13px}
#list {max-height:65vh; overflow:auto; padding:5px; gap:6px}
#list button,#presets button {flex-direction:column; align-items:stretch; text-align:left;
  overflow-wrap:anywhere; gap:6px; padding:14px; min-width:0}
#list button {border-left:3px solid transparent}
#list button[aria-pressed=true] {border-left-color:var(--accent)}
#list code {color:var(--muted); font-size:12px}
#detail {gap:18px}
.diff {border:1px solid var(--line); border-radius:8px; background:var(--well); min-width:0}
.diff h3 {padding:10px 14px; border-bottom:1px solid var(--line); margin:0}
.diff pre {min-height:190px; max-height:45vh; overflow:auto; padding:14px}
.alert {border-left:3px solid currentColor; padding:8px 12px; background:var(--well)}
.bar {position:sticky; bottom:10px; padding:12px 16px; box-shadow:0 6px 28px #0002}
.empty {text-align:center; padding:50px 16px; justify-items:center}
#presets {grid-template-columns:repeat(5,minmax(0,1fr)); gap:10px}
label {display:block; font-size:13px; font-weight:550}
input:not([type=checkbox]),textarea {display:block; width:100%; margin-top:6px; color:var(--ink)}
textarea {resize:vertical}
input[type=checkbox] {vertical-align:middle; margin-right:8px; width:16px; height:16px}
.commands pre {padding:14px; background:var(--well); border-radius:6px}
.scroll {overflow:auto}
table {border-collapse:collapse; text-align:left; width:100%}
td,th {padding:12px; border-bottom:1px solid var(--line)}
td {max-width:440px; overflow-wrap:anywhere; vertical-align:top}
th {white-space:nowrap}
.stats {grid-template-columns:repeat(4,minmax(0,1fr))}
.stat {font-size:26px; font-weight:600}
meter,progress {width:100%; height:12px; accent-color:var(--accent)}
[hidden] {display:none!important}
@media(max-width:850px) {
  .queue,.split {grid-template-columns:minmax(0,1fr)}
  #list {max-height:230px}
  .stats,#presets {grid-template-columns:repeat(2,minmax(0,1fr))}
  .brand span {display:none}
  .panel {padding:14px}
  .bar {bottom:0; font-size:12px}
  nav {gap:16px}
  .bar .end {margin-left:0}
}
</style>
</head>
<body>
<header>
  <div class="row">
    <div class="brand row">
      <svg width="34" height="34" viewBox="0 0 34 34" fill="currentColor" aria-hidden="true">
        <path d="M2 22 12 8l9 5-7 12zM2 24l13 3 8-13 9 10-6 6H6z"/>
        <path d="m17 17 5-10 7-6 3 2-6 7-7 9z"/>
      </svg>
      Stone Chisel <span>/ Workbench</span>
    </div>
    <small class="end accent">● Offline snapshot</small>
    <button id="theme" aria-label="Toggle theme">☼ Light</button>
  </div>
  <nav aria-label="Workbench">
    <button data-panel="review" aria-current="true">Review Queue</button>
    <button data-panel="setup">Curator Setup</button>
    <button data-panel="radar">Context Radar</button>
    <button data-panel="health">Store Health</button>
  </nav>
</header>
<main>
  <section id="review" class="grid">
    <div class="row">
      <h1>Review Queue</h1><span id="pending" class="badge"></span>
      <code id="root" class="end muted"></code>
    </div>
    <div class="row" id="filters"></div>
    <div class="queue">
      <aside class="grid panel" id="list" aria-label="Proposals"></aside>
      <article class="panel grid" id="detail"></article>
    </div>
    <div class="row bar">
      <strong id="count" aria-live="polite"></strong>
      <small>In memory until downloaded</small>
      <button id="apply" class="end">Copy apply command</button>
      <button class="primary" id="download">↓ Download decisions.json</button>
    </div>
  </section>
  <section id="setup" class="grid" hidden>
    <h1>Curator Setup <span class="muted">(BYO Agent)</span></h1>
    <div class="grid" id="presets"></div>
    <div class="split">
      <div class="panel grid" id="settings">
        <label>Model<input id="model" autocomplete="off"></label>
        <label>Custom command override
          <input id="cmd" placeholder="Use the preset command" autocomplete="off">
        </label>
        <label>Read-only sources · one path per line
          <textarea id="sources" rows="3"></textarea></label>
        <div class="split">
          <label>Domain<input id="domain" required></label>
          <label>Max items<input id="max" type="number" min="1" max="100" required></label>
        </div>
        <h3>Job scope</h3>
        <label><input type="checkbox" id="external">External Sources &amp; Synthesis</label>
        <label><input type="checkbox" id="hygiene">Hygiene / Drift</label>
        <label><input type="checkbox" id="evidence">Unreferenced Evidence</label>
        <label><input type="checkbox" id="gaps">Query Gaps</label>
        <label><input type="checkbox" id="budget">Enforce specialist budgets</label>
      </div>
      <div class="panel grid commands">
        <h2 id="shell"></h2>
        <p>Check the command and provider before sharing context. Save the configuration first,
          then run it from your terminal.</p>
        <div class="row"><strong>1 · Save configuration</strong><button id="saveCopy"
          class="end">Copy</button></div>
        <pre id="save"></pre>
        <div class="row"><strong>2 · Run curator</strong><button id="runCopy"
          class="end">Copy</button></div>
        <pre id="run"></pre>
        <div class="row"><strong>Read-only worker MCP</strong><button id="mcpCopy"
          class="end">Copy</button></div>
        <pre id="mcp"></pre>
      </div>
    </div>
  </section>
  <section id="radar" class="grid" hidden>
    <h1>Context Radar</h1>
    <div class="panel grid">
      <div class="row"><h2>Seek candidates</h2><span id="shown" class="badge"></span>
        <select id="kind" class="end" aria-label="Candidate kind">
          <option value="">All kinds</option>
        </select>
      </div>
      <input type="search" id="search" aria-label="Filter candidates"
        placeholder="Filter by title, source, specialist or target">
      <div id="candidates" class="scroll"></div>
    </div>
    <div class="panel grid"><h2>Unanswered Query Gaps</h2>
      <div id="queries" class="scroll"></div></div>
  </section>
  <section id="health" class="grid" hidden>
    <h1>Store Health</h1>
    <div class="grid stats" id="stats"></div>
    <div class="split">
      <div class="panel grid"><h2>Compartments</h2><div id="compartments"></div></div>
      <div class="panel grid" id="risk"><h2>QID risk</h2></div>
    </div>
    <div class="panel grid"><h2>Specialist Utility Budgets</h2>
      <div id="utility" class="scroll"></div>
    </div>
  </section>
  <dialog id="manual" class="panel">
    <p>Copy this text manually.</p>
    <textarea readonly rows="6" cols="65"></textarea><button id="close">Done</button>
  </dialog>
</main>
<!--DATA-->
<script>
"use strict";
const $ = id => document.getElementById(id);
const data = JSON.parse($("stonechisel-data").textContent);
const {store, proposals, config, presets} = data;
function el(tag, text, style) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (style) node.className = style;
  return node;
}
function button(text, handler, active) {
  const b = el("button", text);
  b.onclick = handler;
  if (active != null) b.setAttribute("aria-pressed", String(active));
  return b;
}
function show(id) {
  document.querySelectorAll("main > section").forEach(s => s.hidden = s.id !== id);
  for (const tab of document.querySelectorAll("nav button"))
    tab.setAttribute("aria-current", String(tab.dataset.panel === id));
}
for (const tab of document.querySelectorAll("nav button"))
  tab.onclick = () => show(tab.dataset.panel);
$("theme").onclick = () => {
  const light = document.documentElement.classList.toggle("light");
  $("theme").textContent = light ? "☾ Dark" : "☼ Light";
};
async function copy(b, text) {
  try {
    await navigator.clipboard.writeText(text);
    const old = b.textContent;
    b.textContent = "Copied";
    b.disabled = true;
    setTimeout(() => { b.textContent = old; b.disabled = false; }, 1300);
  } catch {
    const field = $("manual").querySelector("textarea");
    field.value = text;
    $("manual").showModal();
    field.select();
  }
}
$("close").onclick = () => $("manual").close();
// Quote each argument for the shell on the machine that built the snapshot.
function quote(value) {
  return "'" + value.replaceAll("'", data.windows ? "''" : "'\\''") + "'";
}
const storeArg = " --store " + quote(store.root);

// Review queue
const decisions = new Map();
const reasons = new Map();
const filters = ["all", "quarantined", "validated", "approved", "rejected"];
for (const p of proposals) if (!filters.includes(p.state)) filters.push(p.state);
let filter = "all";
let selected = proposals.find(p => ["validated", "quarantined"].includes(p.state));
$("pending").textContent = store.pending_proposals + " pending";
$("root").textContent = store.root + " · " + data.domain;
function matching(state) {
  return state === "all" ? proposals : proposals.filter(p => p.state === state);
}
function queue() {
  $("filters").replaceChildren(...filters.map(state =>
    button(state[0].toUpperCase() + state.slice(1) + "  " + matching(state).length,
      () => { filter = state; queue(); }, state === filter)));
  const items = matching(filter);
  if (!items.includes(selected)) selected = items[0];
  const rows = items.map(p => {
    const row = button("", () => { selected = p; queue(); }, p === selected);
    const line = el("div", null, "row");
    line.append(el("small", p.state, p.state),
      el("small", decisions.get(p.proposal_id)?.decision, "end accent"));
    row.append(line, el("strong", p.title || "Untitled"), el("code", p.target_relpath));
    return row;
  });
  $("list").replaceChildren(...rows);
  $("list").hidden = !rows.length;
  $("list").parentElement.classList.toggle("queue", !!rows.length);
  $("download").disabled = decisions.size === 0;
  $("count").textContent = decisions.size + (decisions.size === 1 ? " decision" : " decisions");
  inspect(selected);
}
function pane(label, content, accent) {
  const box = el("div", null, "diff");
  box.append(el("h3", label, accent), el("pre", content));
  return box;
}
function inspect(p) {
  const panel = $("detail");
  panel.replaceChildren();
  panel.classList.toggle("empty", !p);
  if (!p) {
    panel.append(el("h2", proposals.length ? "No matching proposals" : "Your queue is empty"),
      el("p", "Preview context or set up a curator to find work for review."),
      button("Open Context Radar", () => show("radar")));
    return;
  }
  const id = p.proposal_id;
  const head = el("div", null, "row");
  head.append(el("h2", p.title || "Untitled"), el("span", p.state, "badge end " + p.state));
  const meta = el("div", null, "row");
  meta.append(el("code", p.target_relpath), el("span", p.specialist, "badge"),
    el("span", p.action, "badge"),
    el("span", (p.prior_trust || "new") + " → " + p.resulting_trust, "badge accent"));
  const evidence = el("div");
  evidence.append(el("h3", "Evidence roots"), el("code", p.evidence_roots.join("\n") || "None"));
  panel.append(head, meta, evidence);
  if (p.rejection_reason) panel.append(el("p", "Rejected · " + p.rejection_reason, "alert"));
  if (p.asi06_signals.length)
    panel.append(el("p", "ASI06 · " + p.asi06_signals.join(", "), "alert"));
  const panes = el("div", null, "split");
  const truncated = p.current_content?.length === 12000 ? " · first 12,000 chars" : "";
  panes.append(pane("Current" + truncated, p.current_content ?? "No preview in this domain."),
    pane("Proposed", p.content, "accent"));
  panel.append(panes, el("small", id + " · " + p.created_at));
  if (!["validated", "quarantined"].includes(p.state)) return;
  const actions = el("div", null, "row");
  const choice = decisions.get(id);
  for (const action of ["approve", "reject", "validate"]) {
    const active = choice?.decision === action;
    const b = button(action[0].toUpperCase() + action.slice(1), () => {
      if (active) decisions.delete(id);
      else decisions.set(id, {proposal_id:id, decision:action,
        reason:action === "reject" ? reasons.get(id) : undefined});
      queue();
    }, active);
    b.disabled = (action === "approve" && p.state !== "validated") ||
      (action === "validate" && p.state !== "quarantined");
    actions.append(b);
  }
  if (p.state === "quarantined") actions.append(el("small", "Validate before approval."));
  panel.append(actions);
  if (choice?.decision === "reject") {
    const label = el("label", "Rejection reason (optional)");
    const reason = el("input");
    reason.value = reasons.get(id) || "";
    reason.oninput = () => { choice.reason = reason.value; reasons.set(id, reason.value); };
    label.append(reason);
    panel.append(label);
    reason.focus({preventScroll:true});
  }
}
$("apply").onclick = () => copy($("apply"),
  "stonechisel proposals apply-decisions decisions.json" + storeArg + " --json");
$("download").onclick = () => {
  const json = JSON.stringify({decisions:[...decisions.values()]}, null, 2);
  const a = el("a");
  a.href = URL.createObjectURL(new Blob([json], {type:"application/json"}));
  a.download = "decisions.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
queue();

// Curator setup
let provider = config.provider;
$("model").value = config.model;
// The saved command is an argv array. Quote each token for the CLI's argument parser.
$("cmd").value = config.command.map(arg => {
  const token = data.windows ? arg : arg.replaceAll("\\", "\\\\");
  return '"' + token.replaceAll('"', "\"'\"'\"") + '"';
}).join(" ");
$("sources").value = data.sources.join("\n");
$("domain").value = data.domain;
$("max").value = config.max_items;
$("external").checked = data.sources.length > 0;
$("budget").checked = config.enforce_budget;
const jobs = ["hygiene", "evidence", "gaps"];
for (const job of jobs) $(job).checked = config["include_" + job];
$("shell").textContent = data.windows ? "PowerShell commands" : "Shell commands";
function cards() {
  $("presets").replaceChildren(...Object.entries(presets).map(([key, preset]) => {
    const card = button("", () => {
      if (provider === key) return;
      provider = key;
      $("model").value = preset.default_model;
      $("cmd").value = "";
      cards();
      commands();
    }, provider === key);
    card.append(el("strong", preset.label), el("small", preset.default_model || "Bring your own"));
    return card;
  }));
}
function flag(id, flag = id) {
  return " --" + ($(id).checked ? "" : "no-") + flag;
}
function commands() {
  const model = $("model").value;
  const cmd = $("cmd").value.trim();
  const domain = $("domain").value.trim();
  const external = $("external").checked;
  const sources = $("sources").value.split("\n").map(s => s.trim()).filter(Boolean);
  $("sources").disabled = !external;
  const invalid = !domain || !$("max").checkValidity() || (external && !sources.length) ||
    (provider === "custom" && !cmd);
  const settings = " --provider " + provider + " --model " + quote(model) +
    (cmd || config.command.length ? " --cmd " + quote(cmd) : "") +
    " --domain " + quote(domain) + " --max-items " + $("max").value +
    (external ? sources.map(s => " --source " + quote(s)).join("") : " --no-sources") +
    jobs.map(job => flag(job)).join("") + flag("budget", "enforce-budget");
  $("save").textContent = invalid ? "Complete the selected settings to generate commands." :
    "stonechisel curate config" + storeArg + settings;
  $("run").textContent = invalid ? "—" : "stonechisel curate run" + storeArg + " --json";
  $("saveCopy").disabled = $("runCopy").disabled = invalid;
  $("mcp").textContent = JSON.stringify({mcpServers:{stonechisel:{command:"stonechisel",
    args:["mcp","--store",store.root,"--role","worker","--domain",domain]}}}, null, 2);
}
for (const id of ["save", "run", "mcp"]) {
  const b = $(id + "Copy");
  b.onclick = () => copy(b, $(id).textContent);
}
$("settings").oninput = commands;
cards();
commands();

// Discovery and health tables
function table(id, columns, rows) {
  const t = el("table");
  const header = t.createTHead().insertRow();
  columns.forEach(c => header.append(el("th", c)));
  const body = t.createTBody();
  for (const cells of rows) {
    const row = body.insertRow();
    for (const value of cells) row.insertCell().append(value ?? "—");
  }
  $(id).replaceChildren(rows.length ? t : el("p", "No matching records."));
}
function radar() {
  const term = $("search").value.toLowerCase();
  const kind = $("kind").value;
  const results = data.candidates.filter(c => (!kind || c.kind === kind) &&
    [c.title,c.source_ref,c.target_relpath,c.summary,c.specialist].join(" ")
      .toLowerCase().includes(term));
  $("shown").textContent = results.length + " of " + data.candidate_count +
    (data.candidate_count > data.candidates.length ? " · first 200 loaded" : "");
  table("candidates", ["Kind", "Finding", "Source", "Target", "Specialist"], results.map(c => {
    const finding = el("div", c.title);
    finding.append(el("p", c.summary));
    if (c.asi06_signals.length)
      finding.append(el("small", "ASI06 · " + c.asi06_signals.join(", "), "alert"));
    return [c.kind, finding, c.source_ref, c.target_relpath, c.specialist];
  }));
}
for (const kind of new Set(data.candidates.map(c => c.kind)))
  $("kind").append(el("option", kind));
$("kind").onchange = $("search").oninput = radar;
radar();
table("queries", ["Rank","Query","Domain","Misses","Last seen"],
  data.gaps.map((g, i) => [i+1, g.query, g.domain, g.miss_count, g.last_seen]));
for (const [label,value] of [["Documents",store.total_docs],["Pending",store.pending_proposals],
    ["Mounted packs",store.mounted_packs.length],
    ["Lean 4",store.lean_pcc_available ? "Ready" : "Off"]]) {
  const card = el("div", null, "panel");
  card.append(el("h3", label), el("div", value, "stat"));
  $("stats").append(card);
}
table("compartments", ["Compartment","Documents"], Object.entries(store.compartment_counts));
const risk = $("risk");
if (store.qid_ledger_ok) {
  const meter = el("meter");
  meter.setAttribute("aria-label", "Cumulative QID risk");
  meter.max = store.qid_threshold;
  meter.high = meter.max * .8;
  meter.optimum = 0;
  meter.value = store.qid_ledger_score;
  risk.append(el("strong", store.qid_ledger_score.toFixed(2) + " / " + store.qid_threshold +
    " · " + store.qid_ledger_entries + " ledger entries"), meter);
} else risk.append(el("p", "Ledger unreadable · risk unknown", "alert"));
risk.append(el("p", (store.in_place ? "In-place" : "Sovereign") +
  " · Turn 0 broadcast · " + store.turn0_broadcast));
if (store.mounted_packs.length) risk.append(el("code", store.mounted_packs.join(", ")));
const scale = Math.max(1, ...data.utility.map(u => Math.abs(u.net_utility)));
table("utility", ["Specialist", "Events", "Net utility", "Magnitude", "Budget"],
  data.utility.map(u => {
    const bar = el("progress");
    bar.max = scale;
    bar.value = Math.abs(u.net_utility);
    bar.setAttribute("aria-label", u.specialist + " absolute utility");
    return [u.specialist, u.events, u.net_utility.toFixed(2), bar,
      u.has_budget ? "Available" : "Exceeded"];
  }));
</script>
</body>
</html>
"""
