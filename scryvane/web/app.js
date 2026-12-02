/* SCRYVANE frontend — no frameworks, strict textContent rendering (XSS-safe) */
"use strict";

const TOKEN = document.querySelector('meta[name="scryvane-token"]').content;

const $ = (sel) => document.querySelector(sel);

/* ---------------- theme engine ----------------
   Themes re-skin EVERYTHING: CSS vars drive colors/glows/grid/art-tint,
   and JS reads the active accent for canvas work. Persistence uses
   localStorage when available (may be blocked in sandboxed previews —
   falls back to per-session memory so switching still works). */
const THEMES = ["neon-hud", "amber-rack", "viridian", "crimson-core"];
const THEME_LABELS = {
  "neon-hud": "NEON HUD",
  "amber-rack": "AMBER RACK",
  "viridian": "VIRIDIAN",
  "crimson-core": "CRIMSON CORE",
};
let currentTheme = "neon-hud";
let memoryTheme = null;   // fallback when storage is unavailable

function safeGet(key) {
  try { return window.localStorage.getItem(key); } catch (_) { return memoryTheme; }
}
function safeSet(key, val) {
  memoryTheme = val;
  try { window.localStorage.setItem(key, val); } catch (_) { /* opaque origin */ }
}

function applyTheme(name, persist = true) {
  if (!THEMES.includes(name)) name = "neon-hud";
  currentTheme = name;
  document.documentElement.setAttribute("data-theme", name);
  const label = document.getElementById("theme-name");
  if (label) label.textContent = THEME_LABELS[name];
  if (persist) safeSet("scryvane-theme", name);
}

function cycleTheme() {
  const idx = THEMES.indexOf(currentTheme);
  applyTheme(THEMES[(idx + 1) % THEMES.length]);
}

function accentColor() {
  return getComputedStyle(document.documentElement)
    .getPropertyValue("--cyan").trim() || "#37f2ff";
}

/* ---------------- console ---------------- */
const consoleEl = $("#console");
const cmdInput = $("#cmd");
const history = [];
let histIdx = -1;

function ts() {
  const d = new Date();
  return d.toTimeString().slice(0, 8);
}

function log(text, cls = "") {
  const line = document.createElement("div");
  line.className = "line " + cls;
  const stamp = document.createElement("span");
  stamp.className = "ts";
  stamp.textContent = ts();
  line.appendChild(stamp);
  line.appendChild(document.createTextNode(text));
  consoleEl.appendChild(line);
  while (consoleEl.childElementCount > 400) consoleEl.firstElementChild.remove();
  consoleEl.scrollTop = consoleEl.scrollHeight;
}

function logCmd(raw) {
  const line = document.createElement("div");
  line.className = "line cmd";
  line.textContent = raw;
  consoleEl.appendChild(line);
  consoleEl.scrollTop = consoleEl.scrollHeight;
}

/* ---------------- api ---------------- */
async function api(path, opts = {}) {
  const headers = { "X-Scryvane-Token": TOKEN, ...(opts.headers || {}) };
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { ...opts, headers });
  let data = null;
  try { data = await res.json(); } catch (_) { /* non-json */ }
  if (!res.ok) {
    const msg = (data && data.error) ? data.error : `http ${res.status}`;
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return data;
}

/* ---------------- telemetry ---------------- */
const spark = $("#spark");
const sctx = spark.getContext("2d");

function drawSpark(history) {
  const w = spark.width, h = spark.height;
  sctx.clearRect(0, 0, w, h);
  if (!history || history.length < 2) return;
  const cpu = history.map((p) => p.cpu);
  const max = Math.max(10, ...cpu);
  sctx.beginPath();
  cpu.forEach((v, i) => {
    const x = (i / (cpu.length - 1)) * w;
    const y = h - (v / max) * (h - 6) - 3;
    i ? sctx.lineTo(x, y) : sctx.moveTo(x, y);
  });
  const accent = accentColor();
  sctx.strokeStyle = accent;
  sctx.lineWidth = 1.6;
  sctx.shadowColor = accent;
  sctx.shadowBlur = 6;
  sctx.stroke();
  sctx.shadowBlur = 0;
}

async function pollStatus() {
  try {
    const s = await api("/api/status");
    $("#cpu-val").textContent = s.cpu_pct + "%";
    $("#ram-val").textContent = s.mem_pct + "%";
    $("#load-val").textContent = String(s.load1);
    $("#tasks-val").textContent = String(s.running_tasks);
    $("#hub-val").textContent = "online";
    renderUpdater(s.updater);
    drawSpark(s.history);
  } catch (e) {
    $("#hub-val").textContent = "degraded";
    $("#hub-val").classList.remove("ok");
  }
}

/* ---------------- update engine ---------------- */
function renderUpdater(u) {
  const el = $("#upd-val");
  if (!el) return;
  if (!u || !u.enabled) {
    el.textContent = "off";
    el.classList.remove("ok", "warn");
    return;
  }
  if (u.behind && u.behind.length) {
    el.textContent = `↓${u.behind.length}`;
    el.classList.add("warn");
    el.classList.remove("ok");
    el.title = "behind: " + u.behind.join(", ");
    return;
  }
  el.classList.remove("warn");
  el.classList.add("ok");
  el.textContent = u.restart_pending ? "restart" : (u.running ? "auto" : "idle");
  el.title = u.last_result || "up to date";
}

function wireUpdateTile() {
  const tile = $("#upd-tile");
  if (!tile) return;
  tile.addEventListener("click", () => runAction("system.update-check", {}));
}

/* ---------------- modules & actions ---------------- */
const modulesEl = $("#modules");

function clearNode(n) { while (n.firstChild) n.removeChild(n.firstChild); }

function actionButton(act) {
  const btn = document.createElement("button");
  btn.className = "act " + act.risk;
  btn.textContent = act.label;
  btn.title = act.description;
  btn.dataset.action = act.id;

  // argument inputs (declared args)
  const wrap = document.createElement("div");
  wrap.style.display = "contents";
  const row = document.createElement("div");
  row.className = "argrow";
  const inputs = {};
  for (const a of act.args || []) {
    const inp = document.createElement("input");
    inp.type = "text";
    inp.maxLength = 96;
    inp.placeholder = a.doc || a.name;
    inp.setAttribute("aria-label", a.name);
    inputs[a.name] = inp;
    row.appendChild(inp);
  }

  if (act.risk === "blocked") {
    btn.disabled = false; // keep clickable to explain why
    btn.addEventListener("click", () => {
      log(`blocked: ${act.id} — ${act.description}`, "err");
    });
    return btn;
  }

  btn.addEventListener("click", async () => {
    const args = {};
    for (const [k, inp] of Object.entries(inputs)) {
      const v = inp.value.trim();
      if (v) args[k] = v;
    }
    if ((act.args || []).some((a) => !args[a.name])) {
      log(`error: ${act.id} needs argument "${act.args.find((a) => !args[a.name]).name}"`, "err");
      return;
    }
    await runAction(act, args, btn);
  });

  if (act.args && act.args.length) {
    const frag = document.createDocumentFragment();
    frag.appendChild(btn);
    frag.appendChild(row);
    return frag;
  }
  return btn;
}

async function runAction(act, args, btn) {
  btn.classList.add("busy");
  try {
    let res = await api("/api/execute", {
      method: "POST",
      body: JSON.stringify({ action_id: act.id, args }),
    });
    if (res.needs_confirm) {
      const ok = await askConfirm(act, res);
      if (!ok) { log(`cancelled: ${act.id}`, "sys"); return; }
      res = await api("/api/execute", {
        method: "POST",
        body: JSON.stringify({ action_id: act.id, args, confirm_token: res.confirm_token }),
      });
    }
    log(`queued ${act.id} → task ${res.task.id}`, "sys");
    pollTasks();
  } catch (e) {
    log(`error: ${e.message}`, "err");
  } finally {
    btn.classList.remove("busy");
  }
}

/* ---------------- confirm modal ---------------- */
const modal = $("#modal");
let confirmResolve = null;

function askConfirm(act, res) {
  $("#modal-label").textContent = act.label;
  $("#modal-desc").textContent = act.description;
  const flags = $("#modal-flags");
  clearNode(flags);
  if (res.network) flags.appendChild(mkFlag("NETWORK TRAFFIC"));
  if (res.mutating) flags.appendChild(mkFlag("CHANGES SYSTEM STATE"));
  if (act.risk === "confirm") flags.appendChild(mkFlag("TWO-STEP CONFIRM"));
  modal.classList.remove("hidden");
  return new Promise((resolve) => { confirmResolve = resolve; });
}
function mkFlag(t) {
  const s = document.createElement("span");
  s.className = "flag";
  s.textContent = t;
  return s;
}
$("#modal-run").addEventListener("click", () => { modal.classList.add("hidden"); confirmResolve && confirmResolve(true); });
$("#modal-cancel").addEventListener("click", () => { modal.classList.add("hidden"); confirmResolve && confirmResolve(false); });

/* ---------------- render modules ---------------- */
function renderModules(mods, actions) {
  clearNode(modulesEl);
  for (const m of mods) {
    const card = document.createElement("div");
    card.className = "mod" + (m.enabled ? "" : " pending-slot");

    const head = document.createElement("div");
    head.className = "mod-head";
    const name = document.createElement("span");
    name.className = "mod-name";
    name.textContent = m.name.toUpperCase();
    const badge = document.createElement("span");
    const offline = m.available === false;
    badge.className = "mod-badge" +
      (!m.enabled ? (m.status === "awaiting-repo" ? " pending" : " off")
                  : (offline ? " offline" : ""));
    badge.textContent = !m.enabled ? m.status.toUpperCase()
                       : (offline ? "OFFLINE" : "ONLINE");
    head.append(name, badge);
    if (offline) card.classList.add("offline");

    const desc = document.createElement("p");
    desc.className = "mod-desc";
    desc.textContent = m.description;

    card.append(head, desc);

    const list = actions.filter((a) => a.module === m.id);
    if (m.enabled && list.length) {
      const grid = document.createElement("div");
      grid.className = "mod-actions";
      for (const act of list) grid.appendChild(actionButton(act));
      card.appendChild(grid);
    } else if (!m.enabled) {
      const slot = document.createElement("p");
      slot.className = "dim";
      slot.textContent = "integration slot reserved — repo lands here";
      card.appendChild(slot);
    }
    modulesEl.appendChild(card);
  }
}

/* ---------------- tasks ---------------- */
const tasksEl = $("#tasks");
let lastTaskCount = 0;

async function pollTasks() {
  try {
    const { tasks } = await api("/api/tasks");
    if (!tasks.length) {
      if (!tasksEl.querySelector(".dim")) {
        clearNode(tasksEl);
        const p = document.createElement("p");
        p.className = "dim";
        p.textContent = "no tasks yet";
        tasksEl.appendChild(p);
      }
      lastTaskCount = 0;
      return;
    }
    clearNode(tasksEl);
    let anyRunning = false;
    // feed polls run behind the scenes — keep them out of the operator rail
    const visible = tasks.filter((t) => !t.meta || t.meta.source !== "feed");
    if (!visible.length) {
      const p = document.createElement("p");
      p.className = "dim";
      p.textContent = "no tasks yet";
      tasksEl.appendChild(p);
      lastTaskCount = 0;
      return;
    }
    for (const t of visible.slice(0, 12)) {
      const row = document.createElement("div");
      row.className = "task";
      const dot = document.createElement("span");
      dot.className = "dot " + t.status;
      const nm = document.createElement("span");
      nm.className = "task-name";
      nm.textContent = t.action_id;
      const id = document.createElement("span");
      id.className = "task-id";
      id.textContent = t.id;
      row.append(dot, nm, id);
      if (t.status === "running") {
        anyRunning = true;
        const x = document.createElement("button");
        x.textContent = "kill";
        x.addEventListener("click", async () => {
          try { await api("/api/cancel", { method: "POST", body: JSON.stringify({ task_id: t.id }) }); log(`cancel requested ${t.id}`, "sys"); }
          catch (e) { log(`error: ${e.message}`, "err"); }
        });
        row.appendChild(x);
      }
      tasksEl.appendChild(row);

      if (t.status !== "running" && t.status !== "pending") {
        try {
          const { task } = await api("/api/tasks/" + t.id);
          const out = (task.stdout || "") + (task.stderr || "");
          if (out.trim()) {
            const pre = document.createElement("div");
            pre.className = "task-out";
            pre.textContent = out.length > 6000 ? out.slice(0, 6000) + "\n… [clipped]" : out;
            tasksEl.appendChild(pre);
          }
        } catch (_) { /* task vanished */ }
      }
    }
    if (visible.length !== lastTaskCount || anyRunning) {
      // announce completions once — operator tasks only, never feed polls
      const finished = visible.filter((t) => t.status !== "running" && t.status !== "pending");
      if (finished.length && lastTaskCount && visible.length > lastTaskCount) {
        const newest = finished[0];
        log(`${newest.action_id}: ${newest.status}${newest.error ? " — " + newest.error : ""}`,
            newest.status === "done" ? "ok" : "err");
      }
      lastTaskCount = visible.length;
    }
  } catch (e) { /* transient */ }
}

/* ---------------- live feeds ---------------- */
const feedsEl = $("#feeds");

function relTime(ts) {
  if (!ts) return "never";
  const s = Math.floor(Date.now() / 1000 - ts);
  if (s < 5) return "just now";
  if (s < 60) return s + "s ago";
  if (s < 3600) return Math.floor(s / 60) + "m ago";
  return Math.floor(s / 3600) + "h ago";
}

function renderFeeds(feeds) {
  clearNode(feedsEl);
  if (!feeds || !feeds.length) {
    const p = document.createElement("p");
    p.className = "dim";
    p.textContent = "no feeds registered";
    feedsEl.appendChild(p);
    return;
  }
  for (const f of feeds) {
    const card = document.createElement("div");
    card.className = "feed";

    const head = document.createElement("div");
    head.className = "feed-head";
    const name = document.createElement("span");
    name.className = "feed-name";
    name.textContent = f.label.toUpperCase();
    const state = document.createElement("span");
    const st = (f.state || "waiting").toLowerCase();
    state.className = "feed-state " + st;
    state.textContent = st === "ok" ? "LIVE" : st.toUpperCase();
    head.append(name, state);

    const data = f.data || {};
    card.appendChild(head);

    if (f.state === "ok" && typeof data.health === "number") {
      const bar = document.createElement("div");
      bar.className = "feed-bar";
      const fill = document.createElement("i");
      fill.style.width = Math.max(0, Math.min(100, data.health)) + "%";
      bar.appendChild(fill);
      card.appendChild(bar);
      const meta = document.createElement("div");
      meta.className = "feed-meta";
      const left = document.createElement("span");
      left.textContent = "health " + data.health + "%";
      const right = document.createElement("span");
      right.textContent = relTime(f.ts);
      meta.append(left, right);
      card.appendChild(meta);
    }

    const headline = document.createElement("div");
    headline.className = "feed-headline";
    headline.textContent =
      f.state === "ok" ? (data.headline || "stream active")
      : f.state === "unavailable" ? "module offline — hub running standalone"
      : f.state === "error" ? "feed error: " + (f.last_error || "unknown")
      : "waiting for first sample…";
    card.appendChild(headline);

    if (f.state === "ok" && data.detail) {
      const detail = document.createElement("div");
      detail.className = "feed-detail";
      detail.textContent = String(data.detail).slice(0, 300);
      card.appendChild(detail);
    }
    feedsEl.appendChild(card);
  }
}

async function pollFeeds() {
  try {
    const { feeds } = await api("/api/feeds");
    renderFeeds(feeds);
  } catch (_) { /* transient */ }
}

/* ---------------- audit ---------------- */
$("#audit-refresh").addEventListener("click", async () => {
  try {
    const { events } = await api("/api/audit");
    const el = $("#audit");
    clearNode(el);
    if (!events.length) {
      const p = document.createElement("p");
      p.className = "dim";
      p.textContent = "audit log empty";
      el.appendChild(p);
      return;
    }
    for (const e of events.slice(-30).reverse()) {
      const row = document.createElement("div");
      row.className = "ev";
      const k = document.createElement("b");
      k.textContent = e.kind + " ";
      const d = document.createElement("span");
      d.textContent = e.detail;
      row.append(k, d);
      el.appendChild(row);
    }
  } catch (err) {
    log(`audit error: ${err.message}`, "err");
  }
});

/* ---------------- command bar ---------------- */
async function sendCommand(raw) {
  logCmd(raw);
  try {
    const res = await api("/api/command", {
      method: "POST",
      body: JSON.stringify({ command: raw }),
    });
    if (res.ok && raw.trim() === "clear") { clearNode(consoleEl); return; }
    for (const line of res.lines || []) log(line, res.ok ? "" : "err");
    if (!res.ok) return;
    if (res.kind === "tasks") pollTasks();
    if (res.kind === "modules") refreshModules();
  } catch (e) {
    log(`error: ${e.message}`, "err");
  }
}

$("#cmdform").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const raw = cmdInput.value;
  if (!raw.trim()) return;
  history.push(raw);
  histIdx = history.length;
  cmdInput.value = "";
  sendCommand(raw);
});

cmdInput.addEventListener("keydown", (ev) => {
  if (ev.key === "ArrowUp") {
    if (histIdx > 0) { histIdx--; cmdInput.value = history[histIdx]; }
    ev.preventDefault();
  } else if (ev.key === "ArrowDown") {
    if (histIdx < history.length - 1) { histIdx++; cmdInput.value = history[histIdx]; }
    else { histIdx = history.length; cmdInput.value = ""; }
    ev.preventDefault();
  }
});

/* quick buttons */
document.querySelectorAll(".qbtn").forEach((b) => {
  b.addEventListener("click", () => sendCommand(b.dataset.quick));
});

/* ---------------- boot ---------------- */
async function refreshModules() {
  try {
    const [{ modules }, { actions }] = await Promise.all([
      api("/api/modules"),
      api("/api/actions"),
    ]);
    renderModules(modules, actions);
    const idm = $("#identity-mods");
    if (idm) {
      const online = modules.filter((m) => m.enabled && m.available !== false).length;
      idm.textContent = `modules: ${online}/${modules.length} online · feeds live`;
    }
  } catch (e) {
    log(`module load failed: ${e.message}`, "err");
  }
}

async function boot() {
  applyTheme(safeGet("scryvane-theme") || "neon-hud", false);
  const themeBtn = $("#theme-btn");
  if (themeBtn) themeBtn.addEventListener("click", cycleTheme);

  clearNode(consoleEl);
  log("SCRYVANE online — session token accepted", "ok");
  log("standalone hub · modules feed information in while minimized", "sys");
wireUpdateTile();
  log("type 'help' for commands · buttons map to AstraCradle's CLI", "sys");
  await refreshModules();
  await pollStatus();
  await pollTasks();
  await pollFeeds();
  setInterval(pollStatus, 2000);
  setInterval(pollTasks, 2500);
  setInterval(pollFeeds, 5000);
}

boot();
