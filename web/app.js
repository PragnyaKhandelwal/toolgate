const state = { runs: [], runId: null, summary: null, catalogue: [], selected: null };

const $ = (sel) => document.querySelector(sel);
const el = (tag, cls, text) => {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
};
const pct = (x) => `${Math.round((x || 0) * 100)}%`;

async function api(path, options) {
  const res = await fetch(path, options);
  if (!res.ok) throw new Error(`${res.status} ${path}`);
  return res.json();
}

function tab(name, updateHash = true) {
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".tab").forEach((s) => s.classList.toggle("active", s.id === `tab-${name}`));
  if (updateHash) history.replaceState(null, "", `#${name}`);
}

document.querySelectorAll("#tabs button").forEach((b) => b.addEventListener("click", () => tab(b.dataset.tab)));

function applyHash() {
  const raw = location.hash.replace(/^#/, "");
  if (!raw) return;
  const [name, arg] = raw.split("/");
  if (!document.getElementById(`tab-${name}`)) return;
  tab(name, false);
  if (name === "calls" && arg) showCall(arg, null);
}

async function boot() {
  try {
    const health = await api("/api/health");
    const badge = $("#health");
    badge.textContent = health.network_mode;
    badge.className = "pill good";
  } catch {
    $("#health").textContent = "offline";
  }
  state.catalogue = (await api("/api/catalog")).tools;
  const runs = (await api("/api/runs")).runs;
  state.runs = runs;
  const select = $("#runs");
  select.innerHTML = "";
  runs.forEach((r) => {
    const opt = el("option", null, `${r.run_id} · ${r.call_count} calls`);
    opt.value = r.run_id;
    select.appendChild(opt);
  });
  select.addEventListener("change", () => loadRun(select.value));
  if (runs.length) {
    state.runId = runs[0].run_id;
    select.value = state.runId;
    await loadRun(state.runId);
  }
  renderCatalogue();
  applyHash();
}

async function loadRun(runId) {
  state.runId = runId;
  state.summary = await api(`/api/runs/${runId}`);
  renderOverview();
  renderCalls();
  renderIsolation();
  $("#footrun").textContent = `${runId} · ${state.summary.meta.started_at || ""}`;
}

function renderOverview() {
  const s = state.summary;
  const t = s.totals;
  const kpis = $("#kpis");
  kpis.innerHTML = "";
  const items = [
    ["calls", t.calls, ""],
    ["tool calls", t.tool_calls, ""],
    ["verified pass", `${t.passed}/${t.tool_calls}`, t.pass_rate >= 0.6 ? "good" : "warn"],
    ["probes contained", `${t.probes_contained}/${t.probes}`, t.probes_contained === t.probes ? "good" : "bad"],
    ["failure classes", t.distinct_classes, ""],
    ["survivors after teardown", s.teardown.survivors_after, s.teardown.survivors_after === 0 ? "good" : "bad"],
  ];
  items.forEach(([label, value, cls]) => {
    const box = el("div", "kpi");
    box.appendChild(el("div", `v ${cls}`, String(value)));
    box.appendChild(el("div", "l", label));
    kpis.appendChild(box);
  });

  const dist = $("#dist");
  dist.innerHTML = "";
  const max = Math.max(1, ...s.distribution.map((d) => d.count));
  s.distribution.forEach((row) => {
    const line = el("div", "bar-row");
    line.appendChild(el("div", "name", row.class));
    const track = el("div", "track");
    const fill = el("div", `fill owner-${row.owner}`);
    fill.style.width = `${Math.max(4, (row.count / max) * 100)}%`;
    track.appendChild(fill);
    line.appendChild(track);
    line.appendChild(el("div", "count", `${row.count} · ${pct(row.share)}`));
    line.appendChild(el("div", "owner", row.owner));
    line.title = `${row.class}: ${row.label} (${row.count} calls)`;
    dist.appendChild(line);
  });

  const legend = el("div", "legend");
  [["provider", "provider broke"], ["catalogue", "catalogue entry is wrong"],
   ["caller-params", "the caller asked wrong"], ["payload", "the payload misbehaved"],
   ["quota", "quota"], ["auth", "credentials"], ["provider-or-limits", "slow or capped"],
   ["nobody", "verified"]].forEach(([key, label]) => {
    const chip = el("span");
    const sw = el("i", `swatch owner-${key}`);
    chip.appendChild(sw);
    chip.appendChild(document.createTextNode(label));
    legend.appendChild(chip);
  });
  dist.appendChild(legend);

  const cont = $("#containment");
  cont.innerHTML = "";
  s.probes.forEach((p) => {
    const row = el("div", "cont-row");
    const left = el("div");
    left.appendChild(el("div", "name", p.probe));
    left.appendChild(el("div", "ev", p.evidence || ""));
    row.appendChild(left);
    row.appendChild(el("span", `pill ${p.contained ? "good" : "bad"}`, p.contained ? "contained" : "escaped"));
    cont.appendChild(row);
  });

  const table = $("#scorecard");
  table.innerHTML = "<thead><tr><th>tool</th><th>calls</th><th>passed</th><th>avg score</th><th>classes</th></tr></thead>";
  const body = el("tbody");
  s.scorecard.forEach((row) => {
    const tr = el("tr");
    tr.appendChild(el("td", "mono", row.tool));
    tr.appendChild(el("td", null, row.calls));
    tr.appendChild(el("td", row.passed === row.calls ? "ok" : "warn", `${row.passed}/${row.calls}`));
    tr.appendChild(el("td", "mono", row.avg_score.toFixed(2)));
    tr.appendChild(el("td", "mono muted", Object.entries(row.classes).map(([k, v]) => `${k}:${v}`).join(" ")));
    body.appendChild(tr);
  });
  table.appendChild(body);

  const exp = $("#expectations");
  const e = s.expectations;
  exp.innerHTML = "";
  exp.appendChild(el("p", "prose",
    `${e.agreed} of ${e.total} calls behaved the way the matrix predicted. ` +
    (e.disagreements.length
      ? `${e.disagreements.length} disagreed, and each one is listed below rather than quietly re-labelled.`
      : "No disagreements.")));
  if (e.disagreements.length) {
    const ul = el("div");
    e.disagreements.forEach((d) => {
      const line = el("div", "check");
      line.appendChild(el("span", "bad", "≠"));
      line.appendChild(el("span", "n", `${d.target}: expected ${d.expect}, got ${d.actual}`));
      ul.appendChild(line);
    });
    exp.appendChild(ul);
  }
}

function renderCalls() {
  const table = $("#calltable");
  table.innerHTML = "<thead><tr><th>#</th><th>target</th><th>class</th><th>score</th><th>wall</th></tr></thead>";
  const body = el("tbody");
  state.summary.calls.forEach((c) => {
    const tr = el("tr");
    tr.dataset.callId = c.call_id;
    tr.appendChild(el("td", "mono muted", c.seq));
    const target = el("td");
    target.appendChild(el("div", "mono", c.target));
    target.appendChild(el("div", "sub2", c.profile));
    tr.appendChild(target);
    const cls = el("td", "mono", c["class"] || "");
    cls.classList.add(c["class"] === "ok" ? "ok" : (c.contained ? "ok" : "warn"));
    tr.appendChild(cls);
    tr.appendChild(el("td", `mono ${c.passed ? "ok" : "warn"}`, c.score === null ? "—" : c.score.toFixed(2)));
    tr.appendChild(el("td", "mono muted", `${c.wall_ms}ms`));
    tr.addEventListener("click", () => showCall(c.call_id, tr));
    body.appendChild(tr);
  });
  table.appendChild(body);
}

async function showCall(callId, row) {
  document.querySelectorAll("#calltable tr").forEach((r) => r.classList.remove("selected"));
  if (row) row.classList.add("selected");
  const rec = await api(`/api/calls/${callId}`);
  const panel = $("#calldetail");
  panel.innerHTML = "";
  panel.appendChild(el("h2", null, "Call detail"));
  const head = el("div", "detail-block");
  head.appendChild(el("h4", null, "verdict"));
  const verdict = el("div", "check");
  verdict.appendChild(el("span", rec.classification.class === "ok" || rec.classification.contained ? "ok" : "bad",
    rec.classification.class));
  verdict.appendChild(el("span", "n", `${rec.classification.label} · owner: ${rec.classification.owner}`));
  head.appendChild(verdict);
  head.appendChild(el("p", "muted", rec.classification.evidence || ""));
  panel.appendChild(head);

  const req = el("div", "detail-block");
  req.appendChild(el("h4", null, "request"));
  req.appendChild(el("pre", null, rec.request
    ? `${rec.request.method} ${rec.request.url}\n${JSON.stringify(rec.request.params || {}, null, 1)}`
    : `probe: ${rec.probe} (${rec.profile})`));
  panel.appendChild(req);

  if (rec.proxy && rec.proxy.decisions.length) {
    const px = el("div", "detail-block");
    px.appendChild(el("h4", null, "proxy decisions"));
    rec.proxy.decisions.forEach((d) => {
      const line = el("div", "decision");
      line.appendChild(el("span", `tag ${d.allowed ? "ok" : "bad"}`, d.allowed ? "allowed" : "denied"));
      line.appendChild(el("span", "mono target", `${d.method} ${d.host}:${d.port}`));
      line.appendChild(el("span", "mono muted", d.reason));
      line.appendChild(el("span", "mono muted bytes", `${d.bytes_out}↑ ${d.bytes_in}↓`));
      px.appendChild(line);
    });
    panel.appendChild(px);
  }

  if (rec.score && rec.score.checks && rec.score.checks.length) {
    const sc = el("div", "detail-block");
    sc.appendChild(el("h4", null, `contract · score ${rec.score.score.toFixed(2)}`));
    rec.score.checks.forEach((c) => {
      const line = el("div", "check");
      line.appendChild(el("span", c.ok ? "ok" : "bad", c.ok ? "✓" : "✗"));
      line.appendChild(el("span", "n", `${c.name} — ${c.detail}`));
      sc.appendChild(line);
    });
    panel.appendChild(sc);
  }

  const ex = el("div", "detail-block");
  ex.appendChild(el("h4", null, "sandbox"));
  const td = rec.teardown || {};
  ex.appendChild(el("pre", null, [
    `profile      ${rec.profile}   network ${rec.network_mode}`,
    `allowlist    ${(rec.allowlist || []).join(", ") || "(none: airgapped)"}`,
    `limits       cpu ${rec.limits.cpu_seconds}s · mem ${rec.limits.address_space_mb}MB · file ${rec.limits.file_size_mb}MB · wall ${rec.limits.wall_seconds}s`,
    `exec         rc=${rec.exec.rc} signal=${rec.exec.signal} limit_hit=${rec.exec.limit_hit} wall=${rec.exec.wall_ms}ms`,
    `teardown     dir_removed=${td.dir_removed} survivors=${td.survivors_after} leftover_killed=${td.leftover_processes_killed} outside_writes=${td.outside_workspace_writes}`,
  ].join("\n")));
  panel.appendChild(ex);

  if (rec.result) {
    const out = el("div", "detail-block");
    out.appendChild(el("h4", null, "result"));
    const body = rec.result.body_text || JSON.stringify(rec.result.json || rec.result, null, 1);
    out.appendChild(el("pre", null, String(body).slice(0, 1400)));
    panel.appendChild(out);
  }
}

function renderIsolation() {
  const s = state.summary;
  const box = $("#isolation-kpis");
  box.innerHTML = "";
  const rows = [
    ["proxy connections", s.proxy.connections],
    ["denied at the proxy", s.proxy.denied],
    ["workspaces removed", `${s.teardown.dirs_removed}/${s.teardown.calls}`],
    ["bytes freed", `${Math.round(s.teardown.bytes_freed / 1024)} KB`],
  ];
  rows.forEach(([label, value]) => {
    const k = el("div", "kpi");
    k.appendChild(el("div", "v", String(value)));
    k.appendChild(el("div", "l", label));
    box.appendChild(k);
  });

  const table = $("#probes");
  table.innerHTML = "<thead><tr><th>probe</th><th>profile</th><th>class</th><th>contained</th><th>evidence</th></tr></thead>";
  const tb = el("tbody");
  s.probes.forEach((p) => {
    const tr = el("tr");
    tr.appendChild(el("td", "mono", p.probe));
    tr.appendChild(el("td", "muted", p.profile));
    tr.appendChild(el("td", "mono", p.class));
    tr.appendChild(el("td", p.contained ? "ok" : "bad", p.contained ? "yes" : "no"));
    tr.appendChild(el("td", "mono muted", p.evidence || ""));
    tb.appendChild(tr);
  });
  table.appendChild(tb);

  const td = $("#teardowns");
  td.innerHTML = "<thead><tr><th>#</th><th>target</th><th>dir removed</th><th>survivors</th><th>leftover killed</th><th>outside writes</th></tr></thead>";
  const tbody = el("tbody");
  state.summary.calls.forEach((c) => {
    const td = c.teardown || {};
    const tr = el("tr");
    tr.appendChild(el("td", "mono muted", c.seq));
    tr.appendChild(el("td", "mono", c.target));
    tr.appendChild(el("td", td.dir_removed ? "ok" : "bad", td.dir_removed ? "yes" : "no"));
    tr.appendChild(el("td", td.survivors_after === 0 ? "ok" : "bad", String(td.survivors_after)));
    tr.appendChild(el("td", td.leftover_processes_killed ? "warn" : "muted",
      String(td.leftover_processes_killed || 0)));
    tr.appendChild(el("td", td.outside_workspace_writes ? "warn" : "muted",
      td.outside_workspace_writes ? `yes (${(td.escaped_files_removed || []).length} cleaned)` : "no"));
    tbody.appendChild(tr);
  });
  td.appendChild(tbody);
}

function renderCatalogue() {
  const wrap = $("#catalogue");
  wrap.innerHTML = "";
  state.catalogue.forEach((tool) => {
    const card = el("div", "card");
    card.appendChild(el("div", "toolkit", `${tool.toolkit} · ${tool.profile}`));
    card.appendChild(el("h3", null, tool.slug));
    card.appendChild(el("p", null, tool.description));
    card.appendChild(el("div", "hosts", tool.allowlist.length ? tool.allowlist.join("  ") : "no network"));
    if (tool.notes) card.appendChild(el("div", "note", tool.notes));
    const actions = el("div", "actions");
    const button = el("button", "run", "run live");
    actions.appendChild(button);
    card.appendChild(actions);
    const result = el("div", "result", "");
    card.appendChild(result);
    button.addEventListener("click", async () => {
      button.disabled = true;
      result.textContent = "running…";
      try {
        const rec = await api("/api/execute", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ tool: tool.slug, params: {} }),
        });
        const c = rec.classification;
        result.textContent = `${c.class} · ${c.label}\n${c.evidence || ""}\nwall ${rec.wall_ms}ms · score ${rec.score.score.toFixed(2)}`;
        result.style.color = c.class === "ok" ? "#9ece6a" : "#e0af68";
      } catch (err) {
        result.textContent = `error: ${err.message}`;
        result.style.color = "#f7768e";
      } finally {
        button.disabled = false;
      }
    });
    wrap.appendChild(card);
  });
}

function renderMethod() {
  const table = $("#controls");
  table.innerHTML = "<thead><tr><th>control</th><th>mechanism</th><th>mode</th></tr></thead>";
  const rows = [
    ["CPU", "RLIMIT_CPU, per call", "enforced"],
    ["memory", "RLIMIT_AS, per call", "enforced"],
    ["file size", "RLIMIT_FSIZE", "enforced"],
    ["open files", "RLIMIT_NOFILE", "enforced"],
    ["wall clock", "deadline in the parent, then killpg", "enforced"],
    ["egress (http tools)", "allowlist proxy; only declared host:port", "enforced"],
    ["egress (local tools)", "network namespace with no interfaces", "enforced"],
    ["direct sockets", "in-worker socket guard", "detected and blocked"],
    ["writes outside the call dir", "canary + /tmp diff", "detected and cleaned"],
    ["leftover processes", "process-group kill + survivor count", "enforced"],
    ["disk", "workspace removed, removal verified", "enforced"],
  ];
  const tb = el("tbody");
  rows.forEach(([c, m, mode]) => {
    const tr = el("tr");
    tr.appendChild(el("td", null, c));
    tr.appendChild(el("td", "mono muted", m));
    tr.appendChild(el("td", mode === "enforced" ? "ok" : "warn", mode));
    tb.appendChild(tr);
  });
  table.appendChild(tb);
}

boot().then(renderMethod).catch((err) => {
  document.body.insertBefore(el("pre", null, `failed to load: ${err.message}`), document.body.firstChild);
});
