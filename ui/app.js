/* RAMForge Interactive Controller (21-Feature Edition) — by dbarya */

const state = {
  ready: false,
  activeTab: "overview",
  activeSubtab: "treemap",
  procMode: "grouped", // "grouped" | "flat"
  compact: true, // true = Wide (default), false = Portrait
  snapshot: null,
  history: [],
  cleanPins: [],
  peakActiveBytes: 0,
  processes: [],
  groups: [],
  tree: [],
  ghostCount: 0,
  startupApps: [],
  startupFilter: "all",
  startupSubtab: "apps",
  services: [],
  serviceFilter: "all",
  serviceLimit: 60,
  ghostReport: null,
  leakSuspects: [],
  resourceLeaks: [],
  collapsedTreePids: new Set(),
  tcpConnections: [],
  telemetryBundle: null,
  processRuleStats: [],
  hudMode: false,
  selectedPids: new Set(),
  selectedStartup: new Map(),
  cleanLogs: [],
  logFilter: "all",
  expandedLogs: new Set(["live"]),
  liveRun: null,
  config: null,
  hardware: null,
  compression: null,
  drawerMode: null,
  pendingConfirm: null,
  trimmedBadges: new Map(),
  initialProcRender: true,
};

async function rpc(path, body = null) {
  const opts = body === null
    ? { method: "GET" }
    : {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      };
  const res = await fetch(path, opts);
  const data = await res.json();
  if (!res.ok && !data.record) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

const api = () => ({
  get_dashboard_state: () => rpc("/api/dashboard"),
  get_processes: () => rpc("/api/processes"),
  diagnose: () => rpc("/api/diagnose"),
  get_diff: () => rpc("/api/diff"),
  capture_diff: () => rpc("/api/diff_capture", {}),
  get_mapped_files: (pid) => rpc("/api/mapped_files", { pid }),
  empty_memory: (action, respect_whitelist) => rpc("/api/empty", { action, respect_whitelist }),
  purge_standby_level: (max_priority) => rpc("/api/purge_standby_level", { max_priority }),
  trim_process: (pid) => rpc("/api/trim_process", { pid }),
  freeze_process: (pid, freeze) => rpc("/api/freeze_process", { pid, freeze }),
  pin_ecores: (pid, efficiency_only) => rpc("/api/pin_ecores", { pid, efficiency_only }),
  group_action: (name, mode) => rpc("/api/group_action", { name, mode }),
  terminate_process: (pid) => rpc("/api/terminate", { pid }),
  toggle_whitelist: (process_name) => rpc("/api/whitelist", { process_name }),
  apply_profile: (profile) => rpc("/api/profile", { profile }),
  update_autopilot: (settings) => rpc("/api/autopilot", settings),
  set_timer_boost: (enable) => rpc("/api/timer_boost", { enable }),
  set_power_plan: (plan) => rpc("/api/power_plan", { plan }),
  reset_gpu: () => rpc("/api/gpu_reset", {}),
  flush_dns: () => rpc("/api/dns_flush", {}),
  set_startup_task: (enable) => rpc("/api/startup_task", { enable }),
  get_browser_tabs: () => rpc("/api/browser_tabs"),
  run_benchmark: () => rpc("/api/benchmark", {}),
  upsert_quota: (rule) => rpc("/api/quota_upsert", rule),
  remove_quota: (process_name) => rpc("/api/quota_remove", { process_name }),
  kill_not_responding: () => rpc("/api/kill_not_responding", {}),
  get_pool_tags: () => rpc("/api/pool_tags"),
  get_cached_files: () => rpc("/api/cached_files"),
  get_network_peek: () => rpc("/api/network_peek"),
  reclaim_wsl: () => rpc("/api/wsl_reclaim", {}),
  clean_shaders: () => rpc("/api/shader_clean", {}),
  toggle_eco_mode: (pid, enable) => rpc("/api/eco_mode", { pid, enable }),
  kill_tree: (pid) => rpc("/api/kill_tree", { pid }),
  browser_boss: (mode) => rpc("/api/browser_boss", { mode }),
  add_game: (name, exe_path) => rpc("/api/game_add", { name, exe_path }),
  remove_game: (name) => rpc("/api/game_remove", { name }),
  launch_game: (name) => rpc("/api/game_launch", { name }),
  get_startup_apps: () => rpc("/api/startup_apps"),
  toggle_startup_app: (source_kind, name, enable) => rpc("/api/startup_toggle", { source_kind, name, enable }),
  delete_startup_app: (source_kind, name, exe_path) => rpc("/api/startup_delete", { source_kind, name, exe_path }),
  kill_startup_app: (exe_name) => rpc("/api/startup_kill", { exe_name }),
  open_file_location: (path) => rpc("/api/open_location", { path }),
  get_services: () => rpc("/api/services"),
  control_service: (name, action) => rpc("/api/service_action", { name, action }),
  set_service_start_type: (name, start_type) => rpc("/api/service_start_type", { name, start_type }),
  scan_ghosts: () => rpc("/api/ghost_scan"),
  get_telemetry_bundle: () => rpc("/api/telemetry_bundle"),
  get_tcp_connections: () => rpc("/api/tcp_connections"),
  kill_tcp: (payload) => rpc("/api/kill_tcp", payload),
  find_file_lockers: (path) => rpc("/api/file_lockers", { path }),
  clean_win_temp: (include_winsxs) => rpc("/api/clean_win_temp", { include_winsxs }),
  get_process_rules: () => rpc("/api/process_rules"),
  add_process_rule: (rule) => rpc("/api/process_rules/add", rule),
  remove_process_rule: (name) => rpc("/api/process_rules/remove", { name }),
  verify_birth_kill: (pid, create_time_ms) => rpc("/api/verify_birth_kill", { pid, create_time_ms }),
  set_hud_mode: (enabled) => rpc("/api/hud_mode", { enabled }),
  hud_drag: () => rpc("/api/hud_drag", {}),
  get_prefetch: () => rpc("/api/prefetch"),
  purge_prefetch: () => rpc("/api/prefetch_purge", {}),
  get_hosts_guard: () => rpc("/api/hosts_guard"),
  get_persistence_scan: () => rpc("/api/persistence_scan"),
  get_multi_ping: () => rpc("/api/multi_ping"),
  net_quick_reset: () => rpc("/api/net_quick_reset", {}),
  get_crash_log: () => rpc("/api/crash_log"),
  get_battery_wear: () => rpc("/api/battery_wear"),
  restart_explorer: () => rpc("/api/restart_explorer", {}),
  backup_startup: () => rpc("/api/startup_backup", {}),
  restore_startup: () => rpc("/api/startup_restore", {}),
  save_macro: (macro) => rpc("/api/macro_save", macro),
  remove_macro: (name) => rpc("/api/macro_remove", { name }),
  run_macro: (name) => rpc("/api/macro_run", { name }),
  export_health_report: (format) => rpc("/api/health_report", { format }),
  export_portable_config: () => rpc("/api/config_export"),
  import_portable_config: (json) => rpc("/api/config_import", { json }),
  export_report: () => rpc("/api/export", {}),
  toggle_compact_mode: (compact) => rpc("/api/compact", { compact }),
  relaunch_admin: () => rpc("/api/elevate", {}),
});

function fmtBytes(bytes) {
  const b = Math.abs(Number(bytes || 0));
  const sign = Number(bytes || 0) < 0 ? "-" : "";
  if (b < 1024) return `${sign}${b} B`;
  const kb = b / 1024;
  if (kb < 1024) return `${sign}${kb.toFixed(0)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${sign}${mb.toFixed(1)} MB`;
  return `${sign}${(mb / 1024).toFixed(2)} GB`;
}

function fmtNum(n) {
  return Number(n || 0).toLocaleString("en-US");
}

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showToast(msg) {
  const stack = document.getElementById("toastStack");
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = msg;
  stack.appendChild(el);
  setTimeout(() => el.remove(), 3400);
}

function openConfirm(title, message, onOk) {
  const dlg = document.getElementById("confirmDialog");
  document.getElementById("confirmTitle").textContent = title;
  document.getElementById("confirmMessage").textContent = message;
  state.pendingConfirm = onOk;
  dlg.showModal();
}

const ARC_TIP_MAP = {
  arcActive: "tipActive",
  arcStandby: "tipStandby",
  arcFree: "tipFree",
};
function placeArcTip(arcId, pct) {
  const tipId = ARC_TIP_MAP[arcId];
  if (!tipId) return;
  const tip = document.getElementById(tipId);
  if (!tip) return;
  const rad = Math.PI * (1 - pct / 100);
  const cx = 60 + 44 * Math.cos(rad);
  const cy = 60 - 44 * Math.sin(rad);
  tip.setAttribute("cx", cx.toFixed(2));
  tip.setAttribute("cy", cy.toFixed(2));
}

const arcValues = new Map();
const arcRafs = new Map();
function setArc(id, pct) {
  const el = document.getElementById(id);
  if (!el) return;
  const target = Math.max(0, Math.min(100, Number(pct || 0)));
  const from = arcValues.has(id) ? arcValues.get(id) : target;
  arcValues.set(id, target);
  if (arcRafs.has(id)) {
    cancelAnimationFrame(arcRafs.get(id));
    arcRafs.delete(id);
  }
  if (Math.abs(target - from) < 0.05) {
    el.style.strokeDashoffset = (100 - target).toFixed(2);
    placeArcTip(id, target);
    return;
  }
  const start = performance.now();
  const duration = 520;
  function step(now) {
    const t = Math.min(1, (now - start) / duration);
    const eased = 1 - Math.pow(1 - t, 4);
    const cur = from + (target - from) * eased;
    el.style.strokeDashoffset = (100 - cur).toFixed(2);
    placeArcTip(id, cur);
    if (t < 1) {
      arcRafs.set(id, requestAnimationFrame(step));
    } else {
      arcRafs.delete(id);
    }
  }
  arcRafs.set(id, requestAnimationFrame(step));
}

const odometerValues = new Map();
const odometerRafs = new Map();
function animateOdometer(id, target, formatter) {
  const el = document.getElementById(id);
  if (!el) return;
  const from = odometerValues.has(id) ? odometerValues.get(id) : target;
  odometerValues.set(id, target);
  if (odometerRafs.has(id)) {
    cancelAnimationFrame(odometerRafs.get(id));
    odometerRafs.delete(id);
  }
  if (Math.abs(target - from) < 0.01) {
    el.textContent = formatter(target);
    return;
  }
  const start = performance.now();
  const duration = 420;
  function step(now) {
    const t = Math.min(1, (now - start) / duration);
    const eased = 1 - Math.pow(1 - t, 4);
    const cur = from + (target - from) * eased;
    el.textContent = formatter(cur);
    if (t < 1) {
      odometerRafs.set(id, requestAnimationFrame(step));
    } else {
      odometerRafs.delete(id);
    }
  }
  odometerRafs.set(id, requestAnimationFrame(step));
}

function skeletonHtml(count = 4) {
  return `<div class="skel-stack">${Array.from({ length: count }, () => `<div class="skel-card"></div>`).join("")}</div>`;
}

function initRamMatrix() {
  const host = document.getElementById("ramMatrix");
  if (!host || host.children.length) return;
  host.innerHTML = Array.from({ length: 120 }, () => `<i class="mx-dot"></i>`).join("");
}

function updateRamMatrix(activePct, standbyPct, modPct) {
  const host = document.getElementById("ramMatrix");
  if (!host) return;
  if (!host.children.length) initRamMatrix();
  const nAct = Math.round((activePct / 100) * 120);
  const nSb = Math.round((standbyPct / 100) * 120);
  const nMod = Math.round((modPct / 100) * 120);
  for (let i = 0; i < 120; i++) {
    const dot = host.children[i];
    const nextCls =
      i < nAct
        ? "mx-dot d-active"
        : i < nAct + nSb
          ? "mx-dot d-standby"
          : i < nAct + nSb + nMod
            ? "mx-dot d-mod"
            : "mx-dot d-free";
    if (dot.className !== nextCls) {
      dot.className = nextCls;
    }
  }
}

let matrixWaveRaf = 0;
let matrixMode = "flat";
let radarRaf = 0;

function setMatrixMode(mode) {
  matrixMode = mode;
  const host = document.getElementById("ramMatrix");
  document.querySelectorAll("[data-mx-mode]").forEach((b) => {
    b.classList.toggle("active", b.dataset.mxMode === mode);
  });
  if (radarRaf) {
    cancelAnimationFrame(radarRaf);
    radarRaf = 0;
  }
  if (!host) return;
  host.classList.toggle("mode-pulse", mode === "pulse");
  if (mode !== "radar") {
    for (let i = 0; i < host.children.length; i++) {
      host.children[i].classList.remove("d-wave");
    }
    return;
  }
  const start = performance.now();
  function tickRadar(now) {
    if (matrixMode !== "radar") return;
    if (!document.hidden && state.activeTab === "overview") {
      const col = Math.floor(((now - start) / 110) % 15);
      const dots = host.children;
      for (let i = 0; i < dots.length; i++) {
        dots[i].classList.toggle("d-wave", i % 15 === col);
      }
    }
    radarRaf = requestAnimationFrame(tickRadar);
  }
  radarRaf = requestAnimationFrame(tickRadar);
}

let particlesOn = localStorage.getItem("ramforge_fx") === "1";
let particleRaf = 0;
function startHeroParticles() {
  const canvas = document.getElementById("heroParticles");
  const btn = document.getElementById("btnParticleToggle");
  if (btn) btn.classList.toggle("pill-action-dark", particlesOn);
  if (!canvas) return;
  canvas.classList.toggle("active", particlesOn);
  if (particleRaf) {
    cancelAnimationFrame(particleRaf);
    particleRaf = 0;
  }
  if (!particlesOn) {
    const ctx = canvas.getContext("2d");
    if (ctx) ctx.clearRect(0, 0, canvas.width, canvas.height);
    return;
  }
  const ctx = canvas.getContext("2d");
  const pts = Array.from({ length: 24 }, (_, i) => ({
    x: (i * 47) % 420,
    y: (i * 31) % 240,
    r: 1.2 + (i % 3) * 0.7,
    vx: 0.25 + (i % 4) * 0.14,
    vy: -0.15 + (i % 3) * 0.12,
  }));
  function frame() {
    if (!particlesOn) return;
    if (!document.hidden && state.activeTab === "overview") {
      const w = canvas.clientWidth || 420;
      const h = canvas.clientHeight || 240;
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
      }
      ctx.clearRect(0, 0, w, h);
      const load = state.snapshot?.memory_load_pct || 40;
      const speedMult = 0.6 + (load / 100) * 1.8;
      const isDark = document.documentElement.dataset.theme === "dark";
      const color = load >= 80
        ? "rgba(225, 29, 72, 0.35)"
        : isDark
          ? "rgba(56, 189, 248, 0.32)"
          : "rgba(255, 77, 26, 0.24)";
      ctx.fillStyle = color;
      for (const p of pts) {
        p.x = (p.x + p.vx * speedMult + w) % w;
        p.y = (p.y + p.vy * speedMult + h) % h;
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fill();
      }
    }
    particleRaf = requestAnimationFrame(frame);
  }
  particleRaf = requestAnimationFrame(frame);
}

function waveRamMatrix() {
  const host = document.getElementById("ramMatrix");
  if (!host) return;
  if (matrixWaveRaf) cancelAnimationFrame(matrixWaveRaf);
  const dots = host.children;
  const start = performance.now();
  const colDelay = 24;
  const pulseMs = 240;
  const totalMs = 15 * colDelay + pulseMs + 30;
  function tick(now) {
    const elapsed = now - start;
    for (let i = 0; i < dots.length; i++) {
      const col = i % 15;
      const local = elapsed - col * colDelay;
      const active = local >= 0 && local <= pulseMs;
      dots[i].classList.toggle("d-wave", active);
    }
    if (elapsed < totalMs) {
      matrixWaveRaf = requestAnimationFrame(tick);
    } else {
      matrixWaveRaf = 0;
    }
  }
  matrixWaveRaf = requestAnimationFrame(tick);
}

function moveDockIndicator() {
  const dock = document.getElementById("floatingDock");
  const ind = document.getElementById("dockIndicator");
  const active = dock?.querySelector(".dock-item.active");
  if (!dock || !ind || !active) return;
  ind.style.width = `${active.offsetWidth}px`;
  ind.style.transform = `translate3d(${active.offsetLeft}px, 0, 0)`;
}

function triggerCleanWave(reverse = false) {
  const wave = document.getElementById("cleanWaveOverlay");
  if (wave) {
    wave.classList.remove("active", "suction");
    void wave.offsetWidth;
    wave.classList.add(reverse ? "suction" : "active");
  }
  waveRamMatrix();
}

function triggerShockwave() {
  const ring = document.getElementById("shockwaveRing");
  if (!ring) return;
  ring.classList.remove("active");
  void ring.offsetWidth;
  ring.classList.add("active");
}

let lastFlipText = "";
function renderFlipCounter(id, text) {
  const el = document.getElementById(id);
  if (!el || text === lastFlipText) return;
  lastFlipText = text;
  el.innerHTML = Array.from(text)
    .map((ch, idx) =>
      ch === " "
        ? `<span style="width:4px;display:inline-block"></span>`
        : `<span class="flip-char" style="animation-delay:${idx * 18}ms">${esc(ch)}</span>`
    )
    .join("");
}

function applyAccent(accent) {
  const clean = ["orange", "cyan", "emerald", "mono", "amber"].includes(accent) ? accent : "orange";
  document.documentElement.dataset.accent = clean;
  document.querySelectorAll("[data-accent]").forEach((b) => {
    b.classList.toggle("active", b.dataset.accent === clean);
  });
}

function syncSegSlider(container) {
  if (!container) return;
  const active = container.querySelector(".seg-btn.active, .subtab-btn.active");
  if (!active || active.offsetWidth === 0) return;
  let slider = container.querySelector(":scope > .seg-slider");
  if (!slider) {
    slider = document.createElement("span");
    slider.className = "seg-slider";
    slider.setAttribute("aria-hidden", "true");
    container.prepend(slider);
    container.classList.add("has-slider");
  }
  slider.style.width = `${active.offsetWidth}px`;
  slider.style.transform = `translate3d(${active.offsetLeft}px, 0, 0)`;
}

function syncAllSegSliders() {
  document.querySelectorAll(".seg-toggle, .subtab-bar").forEach(syncSegSlider);
}

function updateProcScrollMasks() {
  const host = document.getElementById("procList");
  if (!host) return;
  const top = host.scrollTop > 6;
  const bottom = host.scrollTop + host.clientHeight < host.scrollHeight - 6;
  host.classList.toggle("fade-top", top);
  host.classList.toggle("fade-bottom", bottom);
}

function renderRamStickViz(activePct, standbyPct, slotsUsed, slotsTotal) {
  const host = document.getElementById("ramStickViz");
  if (!host) return;
  const count = Math.max(1, Math.min(4, slotsUsed || 2));
  const chipsPerStick = 8;
  const activeChips = Math.round((activePct / 100) * chipsPerStick);
  const standbyChips = Math.round((standbyPct / 100) * chipsPerStick);
  const sticks = Array.from({ length: count }, (_, sIdx) => {
    const yOff = sIdx * 28;
    const xOff = sIdx * 10;
    const chips = Array.from({ length: chipsPerStick }, (_, cIdx) => {
      const fill =
        cIdx < activeChips
          ? "var(--red)"
          : cIdx < activeChips + standbyChips
            ? "var(--amber)"
            : "var(--surface-hover)";
      return `<rect x="${22 + xOff + cIdx * 24}" y="${14 + yOff}" width="18" height="12" rx="2" fill="${fill}" opacity="${cIdx < activeChips ? "0.95" : "0.75"}" />`;
    }).join("");
    return `
      <g>
        <rect x="${12 + xOff}" y="${8 + yOff}" width="212" height="24" rx="4" fill="var(--surface-soft)" stroke="var(--border-strong)" stroke-width="1" />
        ${chips}
        <line x1="${24 + xOff}" y1="${32 + yOff}" x2="${210 + xOff}" y2="${32 + yOff}" stroke="#d97706" stroke-width="2" stroke-dasharray="4 3" opacity="0.7" />
      </g>`;
  }).join("");
  const h = count * 28 + 16;
  host.innerHTML = `<svg width="260" height="${h}" viewBox="0 0 260 ${h}" aria-hidden="true">${sticks}</svg>`;
}

function applyTheme(theme) {
  const isDark = theme === "dark";
  document.documentElement.dataset.theme = isDark ? "dark" : "light";
  document.getElementById("themeIconSun").hidden = isDark;
  document.getElementById("themeIconMoon").hidden = !isDark;
}

// ---------------------------------------------------------------------------
// Slide-Over Drawer (Kernel Details, Mapped Files, Smart Diagnosis)
// ---------------------------------------------------------------------------

function showDrawer(mode, title, sub, html) {
  state.drawerMode = mode;
  document.getElementById("drawerTitle").textContent = title;
  document.getElementById("drawerSub").textContent = sub;
  document.getElementById("drawerBody").innerHTML = html;
  const backdrop = document.getElementById("drawerBackdrop");
  backdrop.hidden = false;
  requestAnimationFrame(() => backdrop.classList.add("open"));
  const drawer = document.getElementById("detailDrawer");
  drawer.classList.add("open");
  drawer.setAttribute("aria-hidden", "false");
}

function closeDrawer() {
  state.drawerMode = null;
  const backdrop = document.getElementById("drawerBackdrop");
  backdrop.classList.remove("open");
  setTimeout(() => {
    if (!state.drawerMode) backdrop.hidden = true;
  }, 260);
  const drawer = document.getElementById("detailDrawer");
  drawer.classList.remove("open");
  drawer.setAttribute("aria-hidden", "true");
}

function openKernelDrawer() {
  const s = state.snapshot;
  if (!s) return;
  const total = Math.max(1, s.physical_total);
  const ps = s.page_size || 4096;
  const prios = s.standby_by_priority || [];
  const maxPrio = Math.max(1, ...prios);

  const prioHtml = prios
    .map((bytes, idx) => {
      const w = (bytes / maxPrio) * 100;
      return `
        <div class="prio-row">
          <span class="mono" style="color:var(--text-muted)">Priority ${idx}</span>
          <div class="prio-track"><div class="prio-fill" style="width:${w.toFixed(1)}%"></div></div>
          <span class="mono" style="text-align:right">${fmtBytes(bytes)}</span>
        </div>`;
    })
    .join("");

  const rows = [
    ["Active (In Use)", s.active],
    ["Standby (Total P0-P7)", s.standby_total],
    ["Standby Priority 0", prios[0] || 0],
    ["Modified", s.modified],
    ["Modified No-Write", s.modified_no_write],
    ["Zeroed", s.zeroed],
    ["Free", s.free],
    ["System File Cache", s.system_cache],
    ["Kernel Paged Pool", s.kernel_paged],
    ["Kernel Nonpaged Pool", s.kernel_nonpaged],
    ["Commit Charge", s.commit_total],
    ["Commit Limit", s.commit_limit],
  ];

  const rowsHtml = rows
    .map(([name, bytes]) => {
      const pages = Math.round(bytes / ps);
      const pct = ((bytes / total) * 100).toFixed(1);
      return `
        <tr>
          <td>${esc(name)}</td>
          <td class="num mono">${fmtBytes(bytes)}</td>
          <td class="num mono">${fmtNum(pages)}</td>
          <td class="num mono">${pct}%</td>
        </tr>`;
    })
    .join("");

  showDrawer(
    "kernel",
    "Kernel Memory Map",
    `${fmtNum(s.processes)} Procs • ${fmtNum(s.threads)} Threads • ${fmtNum(s.handles)} Handles`,
    `
      <div>
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
          <strong>Standby Priority (0-7)</strong>
          <div class="row-actions">
            <button class="pill-action btn-xs" data-standby-lvl="0" type="button">Purge P0</button>
            <button class="pill-action pill-action-dark btn-xs" data-standby-lvl="7" type="button">Purge All</button>
          </div>
        </div>
        <div class="prio-list">${prioHtml}</div>
      </div>
      <div>
        <div style="font-weight:600;margin-bottom:8px">RAMMap Use Counts (${ps} B pages)</div>
        <table class="clean-table">
          <thead><tr><th>Category</th><th class="num">Size</th><th class="num">Pages</th><th class="num">Share</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    `
  );
}

async function openDiagnosisDrawer() {
  showDrawer("diagnose", "Smart RAM Diagnosis", "Analyzing processes, pools & cache...", skeletonHtml(3));
  try {
    const diag = await api().diagnose();
    const cards = (diag.findings || [])
      .map(
        (f) => `
        <div class="diag-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
            <strong>${esc(f.title)}</strong>
            <span class="status-pill ${f.severity === "high" ? "pill-rose" : f.severity === "medium" ? "pill-amber" : "pill-mint"}">${esc(f.severity)}</span>
          </div>
          <span>${esc(f.detail)}</span>
        </div>`
      )
      .join("");

    showDrawer(
      "diagnose",
      "Smart RAM Diagnosis",
      diag.headline,
      `
        ${cards}
        <button class="pill-action pill-action-dark" data-diag-fix="${esc(diag.recommended_action)}" type="button">
          Apply Recommended Fix: ${esc(diag.recommended_label)}
        </button>
      `
    );
  } catch (err) {
    document.getElementById("drawerBody").innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  }
}

async function openFileDrawer(pid, name) {
  showDrawer(
    "files",
    `Mapped Files — ${name || `PID ${pid}`}`,
    `Scanning virtual address space (PID ${pid})...`,
    skeletonHtml(5)
  );
  try {
    const res = await api().get_mapped_files(Number(pid));
    if (!res.ok) {
      document.getElementById("drawerSub").textContent = `PID ${pid}`;
      document.getElementById("drawerBody").innerHTML = `<div class="empty-cell">${esc(res.error)}</div>`;
      return;
    }
    const reg = res.regions || {};
    document.getElementById("drawerSub").textContent =
      `Handles: ${fmtNum(res.handle_count)} • GDI: ${fmtNum(res.gdi_objects)} • USER: ${fmtNum(res.user_objects)} | Image: ${fmtBytes(reg.image)} • Mapped: ${fmtBytes(reg.mapped)}`;

    const sigOk = (res.signature_status || "").startsWith("Signed (Verified)");
    const inspectorHtml = `
      <div class="inspector-meta">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
          <strong style="font-size:12.5px">Process Security &amp; Command Line</strong>
          <span class="status-pill ${sigOk ? "pill-mint" : "pill-amber"}"><span class="pill-dot"></span>${esc(res.signature_status || "Unknown")}</span>
        </div>
        <div class="kv-grid">
          <span class="kv-k">Parent Process</span><span class="kv-v mono">${res.parent_pid ? `${esc(res.parent_name || "PID")} (PID ${res.parent_pid})` : "--"}</span>
          <span class="kv-k">Handles / GUI</span><span class="kv-v mono">${fmtNum(res.handle_count)} Handles • ${fmtNum(res.gdi_objects)} GDI • ${fmtNum(res.user_objects)} USER</span>
        </div>
        ${res.command_line ? `<div class="cmdline-box mono">${esc(res.command_line)}</div>` : ""}
      </div>`;

    if (!res.files.length) {
      document.getElementById("drawerBody").innerHTML =
        `${inspectorHtml}<div class="empty-cell">No user-space mapped files visible for PID ${pid}.</div>`;
      return;
    }

    const rowsHtml = res.files
      .map(
        (f, i) => `
        <tr style="animation: rowSlideIn 260ms var(--ease) both; animation-delay:${Math.min(i, 12) * 18}ms">
          <td>
            <div style="font-weight:600">${esc(f.name)}</div>
            <div class="mono" style="font-size:11px;color:var(--text-muted);word-break:break-all">${esc(f.path)}</div>
          </td>
          <td><span class="status-pill ${f.kind.startsWith("Image") ? "pill-lavender" : "pill-amber"}">${f.kind.startsWith("Image") ? "Image" : "Mapped"}</span></td>
          <td class="num mono">${fmtBytes(f.size)}</td>
        </tr>`
      )
      .join("");

    document.getElementById("drawerBody").innerHTML = `
      <div style="font-size:11px;font-weight:600;color:var(--text-muted);margin-bottom:4px">Interactive Process Dependency Graph</div>
      <canvas id="procDepGraph" class="dep-graph-canvas" height="175"></canvas>
      ${inspectorHtml}
      <div class="search-field" style="margin:2px 0">
        <input id="drawerFileSearch" type="search" placeholder="Search loaded DLL / module path (${res.total_files} total)..." />
      </div>
      <table class="clean-table">
        <thead><tr><th>File</th><th>Type</th><th class="num">Size</th></tr></thead>
        <tbody id="drawerFilesTbody">${rowsHtml}</tbody>
      </table>`;
    renderProcessDepGraph(res, name);
    const searchInp = document.getElementById("drawerFileSearch");
    if (searchInp) {
      searchInp.addEventListener("input", () => {
        const q = searchInp.value.trim().toLowerCase();
        document.querySelectorAll("#drawerFilesTbody tr").forEach((tr) => {
          tr.style.display = !q || tr.textContent.toLowerCase().includes(q) ? "" : "none";
        });
      });
    }
  } catch (err) {
    document.getElementById("drawerBody").innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  }
}

// ---------------------------------------------------------------------------
// Dashboard, Hardware & Live Activity Rendering
// ---------------------------------------------------------------------------

function renderDashboard(data) {
  const s = data.snapshot;
  state.snapshot = s;
  state.history = data.history || [];
  state.cleanPins = data.clean_pins || [];
  state.peakActiveBytes = data.peak_active_bytes || 0;
  state.cleanLogs = data.clean_logs || [];
  state.config = data.config;
  state.hardware = data.hardware;
  state.compression = data.compression;

  if (data.config?.theme) applyTheme(data.config.theme);
  if (data.config?.accent) applyAccent(data.config.accent);

  // Topbar Live CPU / RAM / Disk / GPU / PING Mini Sparkbar (Smooth Number Roll)
  if (data.telemetry) {
    const t = data.telemetry;
    animateOdometer("tbCpu", t.cpu_pct || 0, (v) => `${Math.round(v)}%`);
    animateOdometer("tbRam", t.ram_pct || 0, (v) => `${Math.round(v)}%`);
    animateOdometer("tbDisk", Number(t.disk_io_mb_s || 0), (v) => `${v.toFixed(1)} MB/s`);
    animateOdometer("tbGpu", t.gpu_vram_pct || 0, (v) => `${Math.round(v)}%`);
    const elPing = document.getElementById("tbPing");
    if (elPing) {
      elPing.classList.remove("ping-good", "ping-warn", "ping-high");
      if (typeof t.ping_ms === "number") {
        animateOdometer("tbPing", t.ping_ms, (v) => `${Math.round(v)} ms`);
        elPing.classList.add(t.ping_status === "good" ? "ping-good" : t.ping_status === "warn" ? "ping-warn" : "ping-high");
      } else {
        elPing.textContent = "-- ms";
      }
    }
    // Floating Mini HUD live readout sync
    const hCpu = document.getElementById("hudCpu");
    const hRam = document.getElementById("hudRam");
    const hTemp = document.getElementById("hudTemp");
    const hPing = document.getElementById("hudPing");
    if (hCpu) hCpu.textContent = `${Math.round(t.cpu_pct || 0)}%`;
    if (hRam) hRam.textContent = `${Math.round(t.ram_pct || 0)}%`;
    if (hTemp) {
      const ct = data.hardware?.thermals?.cpu_temp_c;
      hTemp.textContent = typeof ct === "number" ? `${Math.round(ct)}°` : "--°";
    }
    if (hPing) hPing.textContent = typeof t.ping_ms === "number" ? `${t.ping_ms}ms` : "--ms";
  }

  // Live Memory Pressure Heartbeat on Floating Dock
  const dock = document.getElementById("floatingDock");
  if (dock) {
    dock.classList.remove("pressure-warn", "pressure-crit");
    if (s.memory_load_pct >= 86) dock.classList.add("pressure-crit");
    else if (s.memory_load_pct >= 72) dock.classList.add("pressure-warn");
  }

  // System Integrity & Memory Pressure Score (0-100)
  const hs = data.health_score;
  const hsPill = document.getElementById("healthScorePill");
  if (hs && hsPill) {
    hsPill.className = `status-pill mono ${hs.score >= 80 ? "pill-mint" : hs.score >= 60 ? "pill-amber" : "pill-rose"}`;
    hsPill.textContent = `${hs.score} • ${hs.grade}`;
    hsPill.title = hs.summary || "System Memory Integrity Score";
  }

  // Admin status
  const adminBtn = document.getElementById("btnAdminStatus");
  const adminLabel = document.getElementById("adminStatusLabel");
  if (data.privileges?.is_admin) {
    adminBtn.className = "status-pill pill-mint";
    adminLabel.textContent = "Admin";
  } else {
    adminBtn.className = "status-pill pill-amber";
    adminLabel.textContent = "Elevate";
  }

  // Predictive Spike Shield pill
  const pred = data.prediction;
  const spikePill = document.getElementById("spikePill");
  const spikeText = document.getElementById("spikeText");
  if (pred?.warning) {
    spikePill.className = "status-pill pill-rose";
    spikeText.textContent = `Spike ${pred.predicted_15s_pct}%`;
  } else if (s.memory_load_pct >= 80) {
    spikePill.className = "status-pill pill-amber";
    spikeText.textContent = "High Load";
  } else {
    spikePill.className = "status-pill pill-mint";
    spikeText.textContent = "Stable";
  }

  const total = Math.max(1, s.physical_total);
  const activePct = (s.active / total) * 100;
  const standbyPct = (s.standby_total / total) * 100;
  const modPct = ((s.modified + s.modified_no_write) / total) * 100;
  const availPct = (s.physical_available / total) * 100;

  document.getElementById("nodeSpecs").textContent =
    `${fmtBytes(s.physical_total)} Physical • ${fmtNum(s.processes)} Processes`;
  renderFlipCounter("sessionReclaimed", fmtBytes(data.total_reclaimed_bytes));

  setArc("arcActive", activePct);
  setArc("arcStandby", standbyPct);
  setArc("arcFree", availPct);

  animateOdometer("valActivePct", activePct, (v) => `${Math.round(v)}%`);
  document.getElementById("valActiveSub").textContent = fmtBytes(s.active);
  animateOdometer("valStandbyPct", standbyPct, (v) => `${Math.round(v)}%`);
  document.getElementById("valStandbySub").textContent = fmtBytes(s.standby_total);
  animateOdometer("valFreeGb", s.free_and_zeroed, fmtBytes);
  document.getElementById("valModifiedSub").textContent = `Mod: ${fmtBytes(s.modified + s.modified_no_write)}`;

  updateRamMatrix(activePct, standbyPct, modPct);
  renderStandbyWaterfall(s.standby_by_priority || [0, 0, 0, 0, 0, 0, 0, 0]);

  document.getElementById("barActive").style.width = `${activePct.toFixed(2)}%`;
  document.getElementById("barStandby").style.width = `${standbyPct.toFixed(2)}%`;
  document.getElementById("barModified").style.width = `${modPct.toFixed(2)}%`;
  document.getElementById("barFree").style.width = `${Math.max(0, 100 - activePct - standbyPct - modPct).toFixed(2)}%`;

  // Compact telemetry tiles (GPU / Pagefile / Compression)
  const gpu = data.hardware?.gpu;
  document.getElementById("miniGpu").textContent = gpu?.available
    ? `${fmtBytes(gpu.usage_bytes)} / ${fmtBytes(gpu.dedicated_total)}`
    : "N/A";
  document.getElementById("miniPagefile").textContent = `${s.pagefile?.pressure_pct ?? 0}%`;
  document.getElementById("miniCompress").textContent = data.compression?.detected
    ? fmtBytes(data.compression.compressed_bytes)
    : "Idle";

  renderSparkChart(state.history, total);
  renderLiveActivity();
  renderHardwareSuite(data);
  renderAutopilot(data);

  if (state.drawerMode === "kernel") {
    openKernelDrawer();
  }

  if (data.autopilot_event) {
    triggerCleanWave();
    showToast(`Auto-Pilot (${data.autopilot_event.trigger}) reclaimed ${fmtBytes(data.autopilot_event.reclaimed_bytes)}`);
  }
}

function renderThermalTile(valId, barId, srcId, tempC, source) {
  const valEl = document.getElementById(valId);
  const barEl = document.getElementById(barId);
  const srcEl = document.getElementById(srcId);
  if (srcEl) srcEl.textContent = source || "--";
  if (!valEl || !barEl) return;
  if (typeof tempC === "number" && Number.isFinite(tempC)) {
    animateOdometer(valId, tempC, (v) => `${Math.round(v)}°C`);
    const color = tempC >= 80 ? "var(--rose)" : tempC >= 62 ? "var(--amber)" : "var(--green)";
    valEl.style.color = color;
    barEl.style.background = color;
    barEl.style.width = `${Math.min(100, Math.max(8, tempC)).toFixed(0)}%`;
  } else {
    valEl.textContent = "N/A";
    valEl.style.color = "var(--text-muted)";
    barEl.style.width = "0%";
  }
}

function fmtUptime(secs) {
  const s = Math.max(0, Math.floor(Number(secs || 0)));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  return d > 0 ? `${d}d ${h}h ${m}m` : `${h}h ${m}m`;
}

function renderHardwareSuite(data) {
  const s = data.snapshot;
  const hw = data.hardware;
  if (!hw) return;

  // PC Specs & Live Thermal Sensors
  const pc = hw.pc_specs;
  if (pc) {
    const mEl = document.getElementById("hwPcModel");
    if (mEl) mEl.textContent = pc.system_model || "PC Specs & Live Thermals";
    const cEl = document.getElementById("hwCpuName");
    if (cEl) cEl.textContent = pc.cpu_name || "Unknown CPU";
    const bEl = document.getElementById("hwBoard");
    if (bEl) bEl.textContent = pc.motherboard || "--";
    const osEl = document.getElementById("hwOsBuild");
    if (osEl) osEl.textContent = `${pc.os_name || "Windows"} • ${pc.os_build || ""}`;
    const stEl = document.getElementById("hwStorage");
    if (stEl) stEl.textContent = pc.storage_summary || "--";
    const biosEl = document.getElementById("hwBios");
    if (biosEl) biosEl.textContent = pc.bios_version || "--";
    const upEl = document.getElementById("hwUptimePill");
    if (upEl) upEl.textContent = `Up ${fmtUptime(pc.uptime_secs)}`;
  }
  const th = hw.thermals;
  if (th) {
    renderThermalTile("tempCpuVal", "tempCpuBar", "tempCpuSrc", th.cpu_temp_c, th.cpu_source);
    renderThermalTile("tempGpuVal", "tempGpuBar", "tempGpuSrc", th.gpu_temp_c, th.gpu_source);
    renderThermalTile("tempRamVal", "tempRamBar", "tempRamSrc", th.ram_temp_c, th.ram_source);
    // Live Thermal Heat-Map Aura on PC Specs Card
    const pcCard = document.getElementById("pcSpecsCard");
    if (pcCard) {
      pcCard.classList.remove("thermal-aura-cool", "thermal-aura-warm", "thermal-aura-hot");
      const maxT = Math.max(th.cpu_temp_c || 0, th.gpu_temp_c || 0);
      if (maxT >= 75) pcCard.classList.add("thermal-aura-hot");
      else if (maxT >= 56) pcCard.classList.add("thermal-aura-warm");
      else if (maxT > 0) pcCard.classList.add("thermal-aura-cool");
    }
  }

  // SMBIOS Physical RAM Specs (Extended XMP/EXPO, Voltage, Width/ECC, Rank)
  const specs = hw.ram_specs;
  if (specs) {
    const typeLabel = specs.memory_type || "DDR";
    const speedLabel = specs.speed_mts ? `${specs.speed_mts} MT/s` : "Auto";
    const usedSlots = specs.used_slots || specs.slots_used || 0;
    const totalSlots = specs.total_slots || specs.slots_total || 0;
    document.getElementById("hwRamTitle").textContent =
      specs.total_mb > 0 ? `${Math.round(specs.total_mb / 1024)} GB ${typeLabel}` : "Physical RAM Specs";
    document.getElementById("hwRamSub").textContent =
      specs.available
        ? `${specs.channel_mode} • ${specs.form_factor}${specs.xmp_active ? " • XMP/EXPO Active" : ""}`
        : "SMBIOS table restricted (using OS fallback)";
    document.getElementById("hwRamTypeSpeed").textContent = `${typeLabel} @ ${speedLabel}`;
    const xmpEl = document.getElementById("hwRamXmpVolt");
    if (xmpEl) {
      const vStr = specs.voltage_mv ? `${(specs.voltage_mv / 1000).toFixed(2)}V` : "Auto V";
      xmpEl.textContent = `${specs.xmp_active ? "XMP/OC" : "JEDEC Std"} • ${vStr}`;
    }
    const wrEl = document.getElementById("hwRamWidthRank");
    if (wrEl) {
      const wStr = specs.data_width_bits ? `${specs.data_width_bits}-bit` : "--";
      const rStr = specs.rank ? `${specs.rank}R` : "--";
      wrEl.textContent = `${wStr} • ${rStr}${specs.ecc_supported ? " • ECC" : " • Non-ECC"}`;
    }
    document.getElementById("hwRamSlots").textContent =
      totalSlots > 0
        ? `${usedSlots}/${totalSlots} DIMMs (${specs.channel_mode})`
        : specs.channel_mode || "--";
    document.getElementById("hwRamMfg").textContent =
      specs.part_number && specs.part_number !== "Unknown"
        ? `${specs.manufacturer} • ${specs.part_number}`
        : specs.manufacturer || "Unknown";
    const total = Math.max(1, s.physical_total);
    renderRamStickViz(
      (s.active / total) * 100,
      (s.standby_total / total) * 100,
      usedSlots || 2,
      totalSlots || 2
    );
  }

  // Battery-Aware Laptop Pill + Battery Charge Flow Animation
  const bat = hw.battery;
  const batPill = document.getElementById("hwBatteryPill");
  if (batPill && bat) {
    if (bat.has_battery && !bat.on_ac) {
      batPill.className = "status-pill pill-amber";
      batPill.innerHTML = `<span class="pill-dot"></span>Battery ${bat.percent}%`;
    } else if (bat.has_battery) {
      batPill.className = `status-pill pill-mint${bat.charging ? " bat-charging" : ""}`;
      batPill.innerHTML = `<span class="pill-dot"></span>${bat.charging ? "Charging" : "AC"} ${bat.percent}%`;
    } else {
      batPill.className = "status-pill pill-mint";
      batPill.innerHTML = `<span class="pill-dot"></span>AC Power`;
    }
  }

  // GPU
  const gpu = hw.gpu;
  document.getElementById("hwGpuName").textContent = gpu?.available ? gpu.name : "GPU VRAM Monitor";
  if (gpu?.available) {
    const denom = Math.max(1, gpu.dedicated_total || gpu.budget_bytes);
    const pct = Math.min(100, (gpu.usage_bytes / denom) * 100);
    document.getElementById("hwGpuStats").textContent =
      `Used ${fmtBytes(gpu.usage_bytes)} / ${fmtBytes(gpu.dedicated_total)} (Budget ${fmtBytes(gpu.budget_bytes)})`;
    document.getElementById("hwGpuBar").style.width = `${pct.toFixed(1)}%`;
  } else {
    document.getElementById("hwGpuStats").textContent = "No dedicated DXGI adapter reported";
  }

  // Pagefile, Compression & Commit Headroom Predictor
  const pf = s.pagefile;
  const ch = data.commit_headroom;
  document.getElementById("hwPagefileSub").textContent =
    `Commit ${fmtBytes(pf.commit_total)} / ${fmtBytes(pf.commit_limit)} (${pf.pressure_pct}%)`;
  const pfPill = document.getElementById("hwPagefilePill");
  const riskHigh = ch?.risk_level === "critical" || pf.high_pressure;
  const riskMed = ch?.risk_level === "elevated";
  pfPill.className = `status-pill ${riskHigh ? "pill-rose" : riskMed ? "pill-amber" : "pill-mint"}`;
  pfPill.innerHTML = `<span class="pill-dot"></span>${riskHigh ? "Critical" : riskMed ? "Elevated" : "Healthy"}`;
  const hrEl = document.getElementById("hwCommitHeadroom");
  if (hrEl && ch) hrEl.textContent = `${fmtBytes(ch.headroom_bytes)} free (${ch.physical_ratio_pct}% of RAM)`;
  const pfRecEl = document.getElementById("hwPfRecommend");
  if (pfRecEl && ch) pfRecEl.textContent = `${ch.recommended_pf_min_mb} – ${ch.recommended_pf_max_mb} MB`;
  document.getElementById("hwPfUsed").textContent = `${fmtBytes(pf.pagefile_used)} / ${fmtBytes(pf.pagefile_total)}`;
  document.getElementById("hwCommitPeak").textContent = fmtBytes(pf.commit_peak);
  document.getElementById("hwCompBytes").textContent = data.compression?.detected
    ? `${fmtBytes(data.compression.compressed_bytes)} (PID ${data.compression.pid})`
    : "Inactive / 0 MB";

  // NUMA Topology & WSL2 Vmmem
  const numa = hw.numa;
  if (numa) {
    const numaSub = document.getElementById("hwNumaSub");
    if (numaSub) {
      numaSub.textContent =
        `${numa.node_count} NUMA Node(s) • Installed ${fmtBytes(numa.installed_ram_bytes || s.physical_total)}`;
    }
    const lpEl = document.getElementById("hwLargePage");
    if (lpEl) lpEl.textContent = numa.large_page_min_bytes ? `${fmtBytes(numa.large_page_min_bytes)} (4 KB base)` : "4 KB";
    const nodesEl = document.getElementById("hwNumaNodes");
    if (nodesEl) {
      nodesEl.textContent = (numa.nodes || [])
        .map((n) => `N${n.node_id}: ${fmtBytes(n.available_bytes)} (${n.cpu_count}T)`)
        .join(" • ") || "Node 0";
    }
  }
  const wslEl = document.getElementById("hwWslStatus");
  if (wslEl) {
    wslEl.textContent = hw.wsl_bytes > 0 ? `Active (${fmtBytes(hw.wsl_bytes)})` : "Idle (0 MB)";
  }

  // Timer & Power Plan
  const t = hw.timer;
  document.getElementById("hwTimerSub").textContent =
    `Timer: ${t?.current_ms ?? "--"} ms • ${hw.cpu_cores} Logical CPUs • Idle ${hw.idle_secs}s`;
  const tBtn = document.getElementById("btnTimerToggle");
  tBtn.textContent = t?.boosted ? "Restore Timer" : "0.5ms Boost";
  tBtn.classList.toggle("pill-action-dark", Boolean(t?.boosted));

  document.querySelectorAll("[data-power]").forEach((btn) => {
    btn.classList.toggle("pill-action-dark", btn.dataset.power === hw.power_plan);
  });
}

function renderSparkChart(history, totalPhys) {
  const svg = document.getElementById("telemetryChart");
  if (!history.length || !totalPhys) return;
  const W = 480;
  const H = 62;
  const pad = 4;
  const plotW = W - pad * 2;
  const plotH = H - pad * 2;

  const peakLabel = document.getElementById("sparkPeakLabel");
  const peakBytes = Math.max(state.peakActiveBytes || 0, ...history.map((h) => h.active || 0));
  if (peakLabel) {
    peakLabel.textContent = `Peak: ${fmtBytes(peakBytes)} (${((peakBytes / totalPhys) * 100).toFixed(0)}%)`;
  }

  const pts = history.length === 1
    ? [
        [pad, pad + plotH - (history[0].active / totalPhys) * plotH],
        [W - pad, pad + plotH - (history[0].active / totalPhys) * plotH],
      ]
    : history.map((pt, i) => [
        pad + (i / (history.length - 1)) * plotW,
        pad + plotH - Math.min(1, pt.active / totalPhys) * plotH,
      ]);

  const linePts = pts.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const areaPts = `${pad},${H} ${linePts} ${(W - pad).toFixed(1)},${H}`;
  const peakY = pad + plotH - Math.min(1, peakBytes / totalPhys) * plotH;

  // Session Reclaim Timeline Pin Markers
  const tMin = history[0].t;
  const tMax = history[history.length - 1].t;
  const span = Math.max(1, tMax - tMin);
  const pinsSvg = (state.cleanPins || [])
    .filter((pin) => pin.t >= tMin && pin.t <= tMax + 2)
    .map((pin) => {
      const px = pad + Math.min(1, Math.max(0, (pin.t - tMin) / span)) * plotW;
      return `<g>
        <line x1="${px.toFixed(1)}" y1="${pad}" x2="${px.toFixed(1)}" y2="${H - pad}" stroke="#16a34a" stroke-width="1" stroke-dasharray="2 2" opacity="0.55" />
        <circle cx="${px.toFixed(1)}" cy="${pad + 4}" r="3.5" fill="#16a34a"><title>${esc(pin.label)}: -${fmtBytes(pin.reclaimed_bytes)}</title></circle>
      </g>`;
    })
    .join("");

  const isDark = document.documentElement.dataset.theme === "dark";
  const stroke = isDark ? "#38bdf8" : "#ff4d1a";
  svg.innerHTML = `
    <defs>
      <linearGradient id="lightArea" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="${stroke}" stop-opacity="0.20" />
        <stop offset="100%" stop-color="${stroke}" stop-opacity="0.0" />
      </linearGradient>
    </defs>
    <line x1="${pad}" y1="${peakY.toFixed(1)}" x2="${W - pad}" y2="${peakY.toFixed(1)}" stroke="${stroke}" stroke-width="1" stroke-dasharray="4 3" opacity="0.35" />
    <polygon fill="url(#lightArea)" points="${areaPts}" />
    <polyline fill="none" stroke="${stroke}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" points="${linePts}" />
    ${pinsSvg}
  `;
}

const CHECK_SVG = `<svg class="step-check" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true"><polyline points="20 6 9 17 4 12"></polyline></svg>`;

function renderLiveActivity() {
  const host = document.getElementById("liveActivityList");
  const items = [];

  if (state.liveRun) items.push({ id: "live", isLive: true, ...state.liveRun });

  state.cleanLogs.forEach((rec, idx) => {
    if (state.logFilter !== "all" && rec.status !== state.logFilter) return;
    items.push({ id: `log-${rec.timestamp}-${idx}`, isLive: false, rec });
  });

  if (!items.length) {
    host.innerHTML = `
      <div class="activity-card expanded">
        <div class="activity-top">
          <div class="activity-left">
            <div class="act-icon">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline></svg>
            </div>
            <div>
              <div class="act-name">Kernel Optimizer Ready</div>
              <div class="act-meta">Safety Guard + Predictive Shield active</div>
            </div>
          </div>
          <span class="status-pill pill-mint"><span class="pill-dot"></span>Idle</span>
        </div>
        <div class="activity-body-wrap">
          <div class="activity-body-inner">
            <div class="activity-details">
              <div class="step-checklist">
                <div class="step-item done">${CHECK_SVG}<span>NtQuerySystemInformation</span></div>
                <div class="step-item done">${CHECK_SVG}<span>Safety Guard Active</span></div>
                <div class="step-item done">${CHECK_SVG}<span>DXGI GPU &amp; Timer Ready</span></div>
                <div class="step-item done">${CHECK_SVG}<span>System Tray Armed</span></div>
              </div>
            </div>
          </div>
        </div>
      </div>`;
    return;
  }

  host.innerHTML = items
    .slice(0, 6)
    .map((item, idx) => {
      const expanded = item.isLive || state.expandedLogs.has(item.id) || (idx === 0 && !state.liveRun && state.expandedLogs.size === 1);
      if (item.isLive) {
        const stepsHtml = item.steps
          .map((st, sIdx) => {
            const cls = sIdx < item.stepIndex ? "done" : sIdx === item.stepIndex ? "running" : "";
            const icon = sIdx < item.stepIndex ? CHECK_SVG : sIdx === item.stepIndex ? `<span class="step-spinner"></span>` : `<span class="pill-dot" style="opacity:.35"></span>`;
            return `<div class="step-item ${cls}">${icon}<span>${esc(st)}</span></div>`;
          })
          .join("");
        return `
          <div class="activity-card expanded" data-act-id="${esc(item.id)}">
            <div class="activity-top">
              <div class="activity-left">
                <div class="act-icon"><span class="step-spinner"></span></div>
                <div>
                  <div class="act-name">${esc(item.label)}</div>
                  <div class="act-meta">${item.steps.length} steps • Executing...</div>
                </div>
              </div>
              <span class="status-pill pill-amber"><span class="pill-dot"></span>Running</span>
            </div>
            <div class="activity-body-wrap">
              <div class="activity-body-inner">
                <div class="activity-details"><div class="step-checklist">${stepsHtml}</div></div>
              </div>
            </div>
          </div>`;
      }

      const r = item.rec;
      const ok = r.status === "success";
      const totalPhys = Math.max(1, state.snapshot?.physical_total || r.before_used_bytes || 1);
      const beforePct = Math.min(100, Math.max(4, ((r.before_used_bytes || 0) / totalPhys) * 100));
      const afterPct = Math.min(100, Math.max(2, ((r.after_used_bytes || 0) / totalPhys) * 100));
      return `
        <div class="activity-card ${expanded ? "expanded" : ""}" data-act-id="${esc(item.id)}">
          <div class="activity-top" data-toggle-card="${esc(item.id)}">
            <div class="activity-left">
              <div class="act-icon">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83"></path></svg>
              </div>
              <div>
                <div class="act-name">${esc(r.label)}</div>
                <div class="act-meta">${esc(r.time_str)} • ${r.trimmed_processes} procs</div>
              </div>
            </div>
            <div class="activity-right">
              <span class="status-pill ${ok ? "pill-mint" : "pill-rose"}"><span class="pill-dot"></span>${ok ? "Success" : "Admin"}</span>
              <svg class="chev-icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="6 9 12 15 18 9"></polyline></svg>
            </div>
          </div>
          <div class="activity-body-wrap">
            <div class="activity-body-inner">
              <div class="activity-details">
                <div class="wipe-wrap">
                  <div style="display:flex;justify-content:space-between;font-size:11px;color:var(--text-muted)">
                    <span>Before/After RAM Wipe</span>
                    <span class="mono">${fmtBytes(r.before_used_bytes)} &rarr; ${fmtBytes(r.after_used_bytes)}</span>
                  </div>
                  <div class="wipe-track">
                    <div class="wipe-before" style="width:${beforePct.toFixed(1)}%"></div>
                    <div class="wipe-after" style="width:${afterPct.toFixed(1)}%"></div>
                  </div>
                </div>
                <div class="kv-grid">
                  <span class="kv-k">Reclaimed</span><span class="kv-v mono">${fmtBytes(r.reclaimed_bytes)}</span>
                  <span class="kv-k">Standby</span><span class="kv-v mono">${fmtBytes(r.before_standby_bytes)} &rarr; ${fmtBytes(r.after_standby_bytes)}</span>
                </div>
                <div class="preview-box ${ok ? "" : "warn"}">${esc(r.detail)}</div>
              </div>
            </div>
          </div>
        </div>`;
    })
    .join("");
}

// ---------------------------------------------------------------------------
// Processes (Grouped / Flat), 2D Treemap, Leaks & Snapshot Diff
// ---------------------------------------------------------------------------

const SNOWFLAKE_SVG = `<svg class="frost-spin" width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><line x1="12" y1="2" x2="12" y2="22"></line><line x1="2" y1="12" x2="22" y2="12"></line><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"></line><line x1="19.07" y1="4.93" x2="4.93" y2="19.07"></line></svg>`;
const LEAF_SVG = `<svg class="eco-leaf" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" aria-hidden="true"><path d="M11 20A7 7 0 0 1 9.8 6.1C15.5 5 17 4.48 19 2c1 2 2 4.18 2 8 0 5.5-4.78 10-10 10z"></path></svg>`;
const BOLT_SVG = `<svg class="ecore-bolt" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polygon></svg>`;

function patchProcessRowsInPlace(host, items, getKey, getWs, getPriv, getMaxWs) {
  const existing = Array.from(host.children);
  if (existing.length !== items.length) return false;
  for (let i = 0; i < items.length; i++) {
    if (existing[i].dataset.rowKey !== getKey(items[i])) return false;
  }
  const maxWs = Math.max(1, getMaxWs);
  for (let i = 0; i < items.length; i++) {
    const row = existing[i];
    const ws = getWs(items[i]);
    const priv = getPriv(items[i]);
    const wsEl = row.querySelector("[data-ws-val]");
    const barEl = row.querySelector(".mem-fill");
    const privEl = row.querySelector(".proc-priv");
    if (wsEl) wsEl.textContent = fmtBytes(ws);
    if (barEl) barEl.style.width = `${Math.min(100, (ws / maxWs) * 100).toFixed(1)}%`;
    if (privEl) privEl.textContent = fmtBytes(priv);
  }
  return true;
}

function deltaChipHtml(deltaBytes) {
  const threshold = 10 * 1024 * 1024;
  if (deltaBytes >= threshold) {
    return `<span class="delta-up">+${fmtBytes(deltaBytes)}</span>`;
  }
  if (deltaBytes <= -threshold) {
    return `<span class="delta-down">-${fmtBytes(Math.abs(deltaBytes))}</span>`;
  }
  return "";
}

function renderProcesses() {
  const query = document.getElementById("procSearch").value.trim().toLowerCase();
  const onlyWl = document.getElementById("chkOnlyWhitelisted").checked;
  const onlyGhosts = Boolean(document.getElementById("chkOnlyGhosts")?.checked);
  const now = Date.now();
  document.getElementById("badgeProcCount").textContent = state.processes.length;
  const ghostEl = document.getElementById("ghostCount");
  if (ghostEl) ghostEl.textContent = state.ghostCount || 0;

  const animateDelay = state.initialProcRender;
  state.initialProcRender = false;
  const host = document.getElementById("procList");

  if (state.procMode === "grouped" && !onlyGhosts) {
    const list = state.groups.filter((g) => {
      if (onlyWl && !g.whitelisted) return false;
      if (!query) return true;
      return g.name.toLowerCase().includes(query) || (g.window_title || "").toLowerCase().includes(query);
    });
    const maxWs = Math.max(1, ...state.groups.map((g) => g.working_set || 0));
    const sliced = list.slice(0, 100);
    if (
      !animateDelay &&
      patchProcessRowsInPlace(
        host,
        sliced,
        (g) => `g:${g.name}:${g.any_frozen}:${g.any_eco}:${g.any_hung}:${g.whitelisted}`,
        (g) => g.working_set,
        (g) => g.private_bytes,
        maxWs
      )
    ) {
      return;
    }

    host.innerHTML = sliced
      .map((g, idx) => {
        const wsPct = Math.min(100, (g.working_set / maxWs) * 100);
        const delayStyle = animateDelay ? `--row-delay:${Math.min(idx, 12) * 18}ms` : "--row-delay:0ms";
        const isHighRam = g.working_set >= 350 * 1024 * 1024 && !g.whitelisted && !g.critical;
        const iconHtml = g.icon_data_uri
          ? `<img class="app-icon" src="${g.icon_data_uri}" alt="" loading="lazy">`
          : `<span class="proc-dot ${g.whitelisted || g.critical ? "protected" : isHighRam ? "heartbeat-dot" : ""}" ${isHighRam ? 'style="background:var(--rose)"' : ""}></span>`;
        const netTotal = (g.tcp_count || 0) + (g.udp_count || 0);
        const rKey = `g:${g.name}:${g.any_frozen}:${g.any_eco}:${g.any_hung}:${g.whitelisted}`;
        return `
          <div class="proc-row ${g.any_frozen ? "is-frozen-card" : ""}" data-row-key="${esc(rKey)}" style="${delayStyle}">
            <div class="proc-identity">
              ${iconHtml}
              <div class="proc-text">
                <div class="proc-name" style="display:flex;align-items:center;gap:5px">
                  <span>${esc(g.name)}</span>
                  ${g.count > 1 ? `<span class="mono" style="color:var(--text-muted);font-size:11.5px">(${g.count})</span>` : ""}
                  ${isHighRam && g.icon_data_uri ? `<span class="proc-dot heartbeat-dot" style="background:var(--rose)" title="High RAM usage"></span>` : ""}
                </div>
                ${g.window_title ? `<div class="proc-win-title" title="${esc(g.window_title)}">${esc(g.window_title)}</div>` : ""}
                <div class="proc-pid" style="display:flex;gap:5px;flex-wrap:wrap;margin-top:2px">
                  ${g.critical ? `<span class="tag-guard">OS Guard</span>` : ""}
                  ${g.any_hung ? `<span class="tag-hung">Not Responding</span>` : ""}
                  ${g.any_frozen ? `<span class="tag-frozen" style="display:inline-flex;align-items:center;gap:3px">${SNOWFLAKE_SVG}Frozen</span>` : ""}
                  ${g.any_eco ? `<span class="tag-eco" style="display:inline-flex;align-items:center;gap:3px">${LEAF_SVG}EcoQoS</span>` : ""}
                  ${g.any_ecore ? `<span class="tag-ecore" style="display:inline-flex;align-items:center;gap:3px">${BOLT_SVG}E-Core</span>` : ""}
                  ${g.io_bytes_per_sec >= 128 * 1024 ? `<span class="tag-net mono">IO ${fmtBytes(g.io_bytes_per_sec)}/s</span>` : ""}
                  ${g.page_faults_per_sec >= 25 ? `<span class="tag-net mono">${g.page_faults_per_sec} PF/s</span>` : ""}
                  ${netTotal > 0 ? `<span class="tag-net mono">NET ${netTotal}</span>` : ""}
                </div>
              </div>
            </div>

            <div class="proc-mem-col">
              <div class="proc-mem-top mono">
                <span data-ws-val>${fmtBytes(g.working_set)}</span>
                ${deltaChipHtml(g.ws_delta_bytes || 0)}
              </div>
              <div class="mem-track"><div class="mem-fill" style="width:${wsPct.toFixed(1)}%"></div></div>
            </div>

            <div class="proc-priv mono">${fmtBytes(g.private_bytes)}</div>

            <div class="row-actions">
              <button class="pill-action btn-xs" data-grp="trim" data-name="${esc(g.name)}" type="button">Trim</button>
              <button class="pill-action btn-xs" data-grp="${g.any_eco ? "uneco" : "eco"}" data-name="${esc(g.name)}" ${g.critical ? "disabled" : ""} type="button">${g.any_eco ? "Normal" : "Eco"}</button>
              <button class="pill-action btn-xs" data-grp="${g.any_frozen ? "resume" : "freeze"}" data-name="${esc(g.name)}" ${g.critical ? "disabled" : ""} type="button">${g.any_frozen ? "Resume" : "Freeze"}</button>
              <button class="pill-action btn-xs" data-act="wl" data-name="${esc(g.name)}" type="button">${g.whitelisted ? "Unshield" : "Shield"}</button>
            </div>
          </div>`;
      })
      .join("");
    return;
  }

  // Flat or Parent-Child Tree mode (or Ghosts filter)
  const isTreeMode = state.procMode === "tree" && !onlyGhosts;
  const source = isTreeMode ? state.tree : state.processes;
  const hasChildrenSet = new Set();
  if (isTreeMode) {
    for (let i = 0; i < source.length - 1; i++) {
      if ((source[i + 1].tree_depth || 0) > (source[i].tree_depth || 0)) {
        hasChildrenSet.add(source[i].pid);
      }
    }
  }
  let skipDepth = -1;
  const list = source.filter((p) => {
    if (isTreeMode && !query) {
      const d = p.tree_depth || 0;
      if (skipDepth >= 0) {
        if (d > skipDepth) return false;
        skipDepth = -1;
      }
      if (state.collapsedTreePids.has(p.pid)) {
        skipDepth = d;
      }
    }
    if (onlyWl && !p.whitelisted) return false;
    if (onlyGhosts && !p.frozen && !p.not_responding) return false;
    if (!query) return true;
    return (
      p.name.toLowerCase().includes(query) ||
      String(p.pid).includes(query) ||
      (p.window_title || "").toLowerCase().includes(query)
    );
  });
  const maxWs = Math.max(1, ...state.processes.map((p) => p.working_set || 0));

  if (!list.length) {
    host.innerHTML = `<div class="empty-cell">${onlyGhosts ? "No Suspended or Not Responding ghost processes detected." : "No matching processes."}</div>`;
    return;
  }

  const sliced = list.slice(0, 140);
  if (
    !animateDelay &&
    patchProcessRowsInPlace(
      host,
      sliced,
      (p) => `p:${p.pid}:${p.frozen}:${p.eco_mode}:${p.not_responding}:${state.procMode}`,
      (p) => p.working_set,
      (p) => p.private_bytes,
      maxWs
    )
  ) {
    return;
  }

  host.innerHTML = sliced
    .map((p, idx) => {
      const wsPct = Math.min(100, (p.working_set / maxWs) * 100);
      const badgeInfo = state.trimmedBadges.get(p.pid);
      const hasSaved = badgeInfo && badgeInfo.expiresAt > now;
      const delayStyle = animateDelay ? `--row-delay:${Math.min(idx, 12) * 18}ms` : "--row-delay:0ms";
      const isTree = state.procMode === "tree" && !onlyGhosts;
      const indentPx = isTree ? Math.min(5, p.tree_depth || 0) * 16 : 0;
      const hasKids = isTree && hasChildrenSet.has(p.pid);
      const isCollapsed = hasKids && state.collapsedTreePids.has(p.pid);
      const isHighRam = p.working_set >= 350 * 1024 * 1024 && !p.whitelisted && !p.critical;
      const iconHtml = p.icon_data_uri
        ? `<img class="app-icon" src="${p.icon_data_uri}" alt="" loading="lazy">`
        : `<span class="proc-dot ${p.whitelisted || p.critical ? "protected" : isHighRam ? "heartbeat-dot" : ""}" ${isHighRam ? 'style="background:var(--rose)"' : ""}></span>`;
      const netTotal = (p.tcp_count || 0) + (p.udp_count || 0);
      const rKey = `p:${p.pid}:${p.frozen}:${p.eco_mode}:${p.not_responding}:${state.procMode}:${isCollapsed}`;
      return `
        <div class="proc-row ${hasSaved ? "is-trimmed" : ""} ${p.frozen ? "is-frozen-card" : ""}" data-row-key="${esc(rKey)}" data-row-pid="${p.pid}" data-tree-depth="${isTree ? Math.min(5, p.tree_depth || 0) : 0}" style="${delayStyle};--tree-d:${isTree ? Math.min(5, p.tree_depth || 0) : 0};${indentPx ? `padding-left:${14 + indentPx}px` : ""}">
          <div class="proc-identity">
            ${!p.critical ? `<input type="checkbox" class="batch-chk" data-batch-pid="${p.pid}" ${state.selectedPids.has(p.pid) ? "checked" : ""} aria-label="Select PID ${p.pid}" />` : ""}
            ${indentPx ? `<span class="tree-branch">└</span>` : ""}
            ${hasKids ? `<button class="tree-toggle ${isCollapsed ? "collapsed" : ""}" data-tree-toggle="${p.pid}" type="button" title="Collapse/Expand Branch">▾</button>` : ""}
            ${iconHtml}
            <div class="proc-text">
              <div class="proc-name" style="display:flex;align-items:center;gap:5px">
                <span>${esc(p.name)}</span>
                ${isHighRam && p.icon_data_uri ? `<span class="proc-dot heartbeat-dot" style="background:var(--rose)" title="High RAM usage"></span>` : ""}
              </div>
              ${p.window_title ? `<div class="proc-win-title" title="${esc(p.window_title)}">${esc(p.window_title)}</div>` : ""}
              <div class="proc-pid mono" style="display:flex;gap:5px;align-items:center;flex-wrap:wrap">
                <span>PID ${p.pid}</span>
                ${p.cpu_pct >= 0.2 ? `<span class="tag-ecore">CPU ${p.cpu_pct.toFixed(1)}%</span>` : ""}
                ${p.gpu_pct >= 0.2 ? `<span class="tag-eco">GPU ${p.gpu_pct.toFixed(1)}%</span>` : ""}
                ${p.handle_count ? `<span>• ${p.handle_count}h</span>` : ""}
                ${p.critical ? `<span class="tag-guard">OS Guard</span>` : ""}
                ${p.not_responding ? `<span class="tag-hung">Not Responding</span>` : ""}
                ${p.frozen ? `<span class="tag-frozen" style="display:inline-flex;align-items:center;gap:3px">${SNOWFLAKE_SVG}Frozen</span>` : ""}
                ${p.eco_mode ? `<span class="tag-eco" style="display:inline-flex;align-items:center;gap:3px">${LEAF_SVG}EcoQoS</span>` : ""}
                ${p.ecore_pinned ? `<span class="tag-ecore" style="display:inline-flex;align-items:center;gap:3px">${BOLT_SVG}E-Core</span>` : ""}
                ${p.io_bytes_per_sec >= 128 * 1024 ? `<span class="tag-net">IO ${fmtBytes(p.io_bytes_per_sec)}/s</span>` : ""}
                ${p.page_faults_per_sec >= 25 ? `<span class="tag-net">${p.page_faults_per_sec} PF/s</span>` : ""}
                ${netTotal > 0 ? `<span class="tag-net">NET ${netTotal}</span>` : ""}
              </div>
            </div>
          </div>

          <div class="proc-mem-col">
            <div class="proc-mem-top mono">
              <span data-ws-val>${fmtBytes(p.working_set)}</span>
              ${hasSaved ? `<span class="saved-pop">-${fmtBytes(badgeInfo.bytes)}</span>` : deltaChipHtml(p.ws_delta_bytes || 0)}
            </div>
            <div class="mem-track"><div class="mem-fill" style="width:${wsPct.toFixed(1)}%"></div></div>
          </div>

          <div class="proc-priv mono">${fmtBytes(p.private_bytes)}</div>

          <div class="row-actions">
            <button class="pill-action btn-xs" data-act="trim" data-pid="${p.pid}" type="button">Trim</button>
            <button class="pill-action btn-xs" data-act="${p.eco_mode ? "uneco" : "eco"}" data-pid="${p.pid}" data-name="${esc(p.name)}" ${p.critical ? "disabled" : ""} type="button">${p.eco_mode ? "Norm" : "Eco"}</button>
            <button class="pill-action btn-xs" data-act="files" data-pid="${p.pid}" data-name="${esc(p.name)}" type="button">Files</button>
            <button class="pill-action pill-action-danger btn-xs" data-act="${isTree ? "killtree" : "kill"}" data-pid="${p.pid}" data-name="${esc(p.name)}" ${p.critical ? "disabled" : ""} type="button">${isTree ? "Kill Tree" : "Kill"}</button>
          </div>
        </div>`;
    })
    .join("");
}

function renderTreemap() {
  const palette = ["#ff4d1a", "#2563eb", "#0d9488", "#18181b", "#d97706", "#0891b2", "#059669", "#475569"];
  const renderInto = (hostId, limit) => {
    const host = document.getElementById(hostId);
    if (!host) return;
    const top = state.groups.slice(0, limit);
    if (!top.length) {
      host.innerHTML = skeletonHtml(3);
      return;
    }
    const total = Math.max(1, top.reduce((acc, g) => acc + g.working_set, 0));
    const existing = Array.from(host.querySelectorAll(".tm-tile"));
    const sameOrder =
      existing.length === top.length &&
      existing.every((el, idx) => el.dataset.name === top[idx].name);

    if (sameOrder) {
      top.forEach((g, i) => {
        const share = (g.working_set / total) * 100;
        const basis = Math.max(26, Math.min(100, share * 2.0));
        const tile = existing[i];
        tile.style.flexBasis = `${basis.toFixed(0)}%`;
        const nameEl = tile.querySelector(".tm-name");
        const valEl = tile.querySelector(".tm-val");
        if (nameEl) nameEl.textContent = `${g.name}${g.count > 1 ? ` (${g.count})` : ""}`;
        if (valEl) valEl.textContent = `${fmtBytes(g.working_set)} • ${share.toFixed(0)}%`;
      });
      return;
    }

    host.innerHTML = top
      .map((g, i) => {
        const share = (g.working_set / total) * 100;
        const basis = Math.max(26, Math.min(100, share * 2.0));
        const color = palette[i % palette.length];
        return `
          <button class="tm-tile" data-grp="trim" data-name="${esc(g.name)}" style="flex:1 1 ${basis.toFixed(0)}%;background:${color};animation-delay:${i * 22}ms" title="Click to Trim ${esc(g.name)}">
            <span class="tm-name">${esc(g.name)}${g.count > 1 ? ` (${g.count})` : ""}</span>
            <span class="tm-val mono">${fmtBytes(g.working_set)} • ${share.toFixed(0)}%</span>
          </button>`;
      })
      .join("");
  };
  renderInto("treemapCanvas", 14);
  renderInto("homeTreemap", 6);
}

async function refreshBrowserTabs() {
  const host = document.getElementById("browserTabsList");
  if (!host) return;
  host.innerHTML = skeletonHtml(4);
  try {
    const res = await api().get_browser_tabs();
    renderBrowserTabs(res.tabs || []);
  } catch (err) {
    host.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  } finally {
    if (radar) setTimeout(() => radar.classList.remove("scanning"), 320);
  }
}

function renderBrowserTabs(tabs) {
  const host = document.getElementById("browserTabsList");
  if (!host) return;
  if (!tabs.length) {
    host.innerHTML = `<div class="empty-cell">No active Chrome / Edge / Brave tab renderers detected.</div>`;
    return;
  }
  const maxWs = Math.max(1, ...tabs.map((t) => t.working_set || 0));
  host.innerHTML = tabs
    .slice(0, 60)
    .map((t, idx) => {
      const wsPct = Math.min(100, (t.working_set / maxWs) * 100);
      const isHeavy = t.working_set >= 250 * 1024 * 1024;
      return `
        <div class="proc-row" data-row-pid="${t.pid}" style="--row-delay:${Math.min(idx, 10) * 18}ms">
          <div class="proc-identity">
            <span class="proc-dot ${isHeavy ? "heartbeat-dot" : ""}" style="background:${isHeavy ? "var(--rose)" : "var(--amber)"}"></span>
            <div class="proc-text">
              <div class="proc-name">${esc(t.browser)} <span class="mono" style="color:var(--text-muted);font-size:11px">• ${esc(t.role)}</span></div>
              <div class="proc-win-title" title="${esc(t.title_hint)}">${esc(t.title_hint || `PID ${t.pid}`)}</div>
            </div>
          </div>
          <div class="proc-mem-col">
            <div class="proc-mem-top mono"><span>${fmtBytes(t.working_set)}</span></div>
            <div class="mem-track"><div class="mem-fill" style="width:${wsPct.toFixed(1)}%"></div></div>
          </div>
          <div class="proc-priv mono">PID ${t.pid}</div>
          <div class="row-actions">
            <button class="pill-action btn-xs" data-act="trim" data-pid="${t.pid}" type="button">Trim</button>
            <button class="pill-action pill-action-danger btn-xs" data-act="kill" data-pid="${t.pid}" data-name="${esc(t.browser)} Tab" type="button">Snipe</button>
          </div>
        </div>`;
    })
    .join("");
}

async function runMemoryBenchmark() {
  const body = document.getElementById("benchBody");
  const btn = document.getElementById("btnRunBench");
  const sub = document.getElementById("benchSub");
  if (!body || !btn) return;
  btn.disabled = true;
  btn.textContent = "Testing...";
  body.innerHTML = skeletonHtml(3);
  try {
    const r = await api().run_benchmark();
    sub.textContent = `Buffer ${r.buffer_mb} MB • Completed in ${r.elapsed_ms} ms`;
    const maxBw = Math.max(10, r.read_gb_s, r.write_gb_s, r.copy_gb_s);
    const latPct = Math.max(12, Math.min(100, 100 - (r.latency_ns / 140) * 100));
    const gaugeCap = Math.max(60, Math.ceil(maxBw / 10) * 10);
    const targetDeg = -90 + Math.min(1, r.read_gb_s / gaugeCap) * 180;
    body.innerHTML = `
      <div class="bench-gauge-wrap">
        <svg width="180" height="96" viewBox="0 0 180 96" aria-hidden="true">
          <path d="M 22 84 A 68 68 0 0 1 158 84" fill="none" stroke="var(--surface-hover)" stroke-width="10" stroke-linecap="round" />
          <path d="M 22 84 A 68 68 0 0 1 158 84" fill="none" stroke="var(--red)" stroke-width="10" stroke-linecap="round" pathLength="100" stroke-dasharray="100" stroke-dashoffset="${(100 - Math.min(100, (r.read_gb_s / gaugeCap) * 100)).toFixed(1)}" />
          <g id="benchNeedle" class="bench-needle" style="transform:rotate(-90deg)">
            <line x1="90" y1="84" x2="90" y2="26" stroke="var(--text)" stroke-width="2.6" stroke-linecap="round" />
            <circle cx="90" cy="84" r="5" fill="var(--red)" />
          </g>
          <text x="90" y="70" text-anchor="middle" fill="var(--text-muted)" font-size="10.5" class="mono">READ ${r.read_gb_s} GB/s</text>
        </svg>
      </div>
      <div class="bench-row">
        <span class="kv-k">Read</span>
        <div class="mem-track"><div class="bench-fill" style="width:${((r.read_gb_s / maxBw) * 100).toFixed(1)}%;background:var(--green)"></div></div>
        <strong class="mono" style="text-align:right">${r.read_gb_s} GB/s</strong>
      </div>
      <div class="bench-row">
        <span class="kv-k">Write</span>
        <div class="mem-track"><div class="bench-fill" style="width:${((r.write_gb_s / maxBw) * 100).toFixed(1)}%;background:var(--amber)"></div></div>
        <strong class="mono" style="text-align:right">${r.write_gb_s} GB/s</strong>
      </div>
      <div class="bench-row">
        <span class="kv-k">Copy</span>
        <div class="mem-track"><div class="bench-fill" style="width:${((r.copy_gb_s / maxBw) * 100).toFixed(1)}%;background:var(--violet)"></div></div>
        <strong class="mono" style="text-align:right">${r.copy_gb_s} GB/s</strong>
      </div>
      <div class="bench-row">
        <span class="kv-k">Latency</span>
        <div class="mem-track"><div class="bench-fill" style="width:${latPct.toFixed(1)}%;background:var(--red)"></div></div>
        <strong class="mono" style="text-align:right">${r.latency_ns} ns</strong>
      </div>`;
    const needle = document.getElementById("benchNeedle");
    if (needle) {
      const t0 = performance.now();
      const dur = 680;
      const animNeedle = (now) => {
        const p = Math.min(1, (now - t0) / dur);
        const eased = 1 - Math.pow(1 - p, 4);
        const deg = -90 + (targetDeg + 90) * eased;
        needle.style.transform = `rotate(${deg.toFixed(2)}deg)`;
        if (p < 1) requestAnimationFrame(animNeedle);
      };
      requestAnimationFrame(animNeedle);
    }
    showToast(`Benchmark: ${r.read_gb_s} GB/s Read • ${r.latency_ns} ns`);
  } catch (err) {
    body.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  } finally {
    btn.disabled = false;
    btn.textContent = "Run Test";
  }
}

function renderLeakHunter(suspects, resourceLeaks = []) {
  state.leakSuspects = suspects || [];
  state.resourceLeaks = resourceLeaks || [];
  const totalCount = state.leakSuspects.length + state.resourceLeaks.length;
  document.getElementById("badgeLeakCount").textContent = totalCount;
  document.getElementById("subLeakCount").textContent = totalCount;

  const resHost = document.getElementById("resourceLeakList");
  if (resHost) {
    if (!state.resourceLeaks.length) {
      resHost.innerHTML = "";
    } else {
      resHost.innerHTML = state.resourceLeaks
        .map((rl) => {
          const badgeCls = rl.severity === "High" ? "tag-hung" : "tag-ecore";
          return `
            <div class="proc-row leak-row">
              <div class="proc-identity">
                <span class="proc-dot heartbeat-dot" style="background:${rl.severity === "High" ? "var(--rose)" : "var(--amber)"}"></span>
                <div class="proc-text">
                  <div class="proc-name" style="display:flex;gap:6px;align-items:center">
                    <span>${esc(rl.name)}</span>
                    <span class="${badgeCls}">${esc(rl.kind)}</span>
                  </div>
                  <div class="proc-pid mono">PID ${rl.pid} • ${esc(rl.detail)}</div>
                </div>
              </div>
              <div class="mono" style="font-weight:700;color:var(--amber);text-align:right">${rl.count}</div>
              <div></div>
              <div class="row-actions">
                <button class="pill-action btn-xs" data-act="files" data-pid="${rl.pid}" data-name="${esc(rl.name)}" type="button">Inspect</button>
                <button class="pill-action pill-action-danger btn-xs" data-birth-kill="${rl.pid}" data-birth-ms="${rl.create_time_ms || 0}" data-name="${esc(rl.name)}" type="button">Kill</button>
              </div>
            </div>`;
        })
        .join("");
    }
  }

  const host = document.getElementById("leakList");
  if (!state.leakSuspects.length && !state.resourceLeaks.length) {
    host.innerHTML = `<div class="empty-cell">No memory, handle, zombie-child, or orphan leaks detected. Monitoring live.</div>`;
    return;
  }
  if (!state.leakSuspects.length) {
    host.innerHTML = "";
    return;
  }

  host.innerHTML = state.leakSuspects
    .map((p, idx) => {
      const spark = p.spark || [];
      const minV = Math.min(...spark);
      const maxV = Math.max(minV + 1, ...spark);
      const pts = spark
        .map((v, i) => {
          const x = spark.length > 1 ? (i / (spark.length - 1)) * 90 : 45;
          const y = 20 - ((v - minV) / (maxV - minV)) * 16;
          return `${x.toFixed(1)},${y.toFixed(1)}`;
        })
        .join(" ");
      return `
        <div class="proc-row leak-row" style="--row-delay:${Math.min(idx, 10) * 24}ms">
          <div class="proc-identity">
            <span class="proc-dot heartbeat-dot" style="background:var(--rose)"></span>
            <div class="proc-text">
              <div class="proc-name">${esc(p.name)}</div>
              <div class="proc-pid mono">PID ${p.pid} • ${fmtBytes(p.private_bytes)}</div>
            </div>
          </div>
          <div class="mono" style="color:var(--rose);font-weight:600;text-align:right">+${fmtBytes(p.delta_bytes)} (${p.rate_mb_min} MB/m)</div>
          <div>
            <svg width="96" height="24" viewBox="0 0 96 24" aria-hidden="true">
              <polyline fill="none" stroke="#e11d48" stroke-width="2" stroke-linecap="round" points="${pts}" />
            </svg>
          </div>
          <div class="row-actions">
            <button class="pill-action btn-xs" data-act="trim" data-pid="${p.pid}" type="button">Trim</button>
            <button class="pill-action btn-xs" data-act="files" data-pid="${p.pid}" data-name="${esc(p.name)}" type="button">Files</button>
          </div>
        </div>`;
    })
    .join("");
}

function renderDiff(diff) {
  const host = document.getElementById("diffContent");
  const sub = document.getElementById("diffSub");
  if (!diff.has_baseline) {
    sub.textContent = "Capture a baseline to track RAM changes";
    host.innerHTML = `<div class="empty-cell">Click <strong>Capture</strong> to record a RAMMap baseline snapshot.</div>`;
    return;
  }
  sub.textContent = `Baseline ${diff.baseline_time} (${diff.elapsed_secs}s ago)`;

  const mkRows = (arr, color) =>
    arr.length
      ? arr
          .map(
            (x) => `<tr><td>${esc(x.name)}</td><td class="num mono" style="color:${color}">${x.delta_bytes > 0 ? "+" : ""}${fmtBytes(x.delta_bytes)}</td></tr>`
          )
          .join("")
      : `<tr><td colspan="2" class="empty-cell">No significant delta (&ge; 0.5 MB)</td></tr>`;

  host.innerHTML = `
    <div class="diff-summary-row">
      <div class="mini-tile">
        <span class="mini-tile-lbl">Total RAM Delta</span>
        <strong class="mono" style="color:${diff.ram_delta_bytes > 0 ? "var(--rose)" : "var(--green)"}">${diff.ram_delta_bytes > 0 ? "+" : ""}${fmtBytes(diff.ram_delta_bytes)}</strong>
      </div>
      <div class="mini-tile">
        <span class="mini-tile-lbl">Standby Delta</span>
        <strong class="mono">${diff.standby_delta_bytes > 0 ? "+" : ""}${fmtBytes(diff.standby_delta_bytes)}</strong>
      </div>
    </div>
    <div>
      <strong style="font-size:12px">Top Gainers</strong>
      <table class="clean-table"><tbody>${mkRows(diff.top_gainers || [], "var(--rose)")}</tbody></table>
    </div>
    <div>
      <strong style="font-size:12px">Top Reducers</strong>
      <table class="clean-table"><tbody>${mkRows(diff.top_reducers || [], "var(--green)")}</tbody></table>
    </div>
  `;
}

function renderAutopilot(data) {
  const cfg = data.config;
  const ap = cfg?.autopilot;
  if (
    ap &&
    document.activeElement?.id !== "apRamPct" &&
    document.activeElement?.id !== "apStandbyGb" &&
    document.activeElement?.id !== "apIdleMin"
  ) {
    document.getElementById("apEnabled").checked = Boolean(ap.enabled);
    document.getElementById("apMode").value = ap.mode || "smart";
    document.getElementById("apRamPct").value = ap.ram_threshold_pct || 82;
    document.getElementById("apRamPctVal").textContent = `${ap.ram_threshold_pct || 82}%`;
    document.getElementById("apStandbyGb").value = ap.standby_threshold_gb || 4.0;
    const capEl = document.getElementById("apStandbyCapGb");
    if (capEl && document.activeElement !== capEl) capEl.value = ap.standby_cap_gb || 0;
    document.getElementById("apIdleMin").value = ap.idle_minutes || 5;
    document.getElementById("apPredictive").checked = Boolean(ap.predictive_shield);
    document.getElementById("apIdleEnabled").checked = Boolean(ap.idle_enabled);
    document.getElementById("apPauseFullscreen").checked = Boolean(ap.pause_on_fullscreen);
    document.getElementById("apDnsBoost").checked = Boolean(ap.dns_flush_on_boost);
    document.getElementById("apBatteryEco").checked = Boolean(ap.battery_auto_eco);
    const fgEl = document.getElementById("apFgBooster");
    if (fgEl) fgEl.checked = Boolean(ap.foreground_booster);
    const wakeEl = document.getElementById("apCleanOnWake");
    if (wakeEl) wakeEl.checked = Boolean(ap.clean_on_wake);
    const tzEl = document.getElementById("apThermalZone");
    if (tzEl) tzEl.checked = ap.thermal_zone_enabled !== false;
    const trayEl = document.getElementById("apLiveTrayIcon");
    if (trayEl) trayEl.checked = ap.live_tray_icon !== false;
    const ldEl = document.getElementById("apLowDiskGb");
    if (ldEl && document.activeElement !== ldEl) ldEl.value = ap.auto_clean_low_disk_gb || 0;
    const htEl = document.getElementById("apHighTempC");
    if (htEl && document.activeElement !== htEl) htEl.value = ap.auto_clean_high_temp_c || 0;
    const mhEl = document.getElementById("apMaintHours");
    if (mhEl && document.activeElement !== mhEl) mhEl.value = ap.maintenance_interval_hours || 0;
    const naEl = document.getElementById("apNetAlertThresh");
    if (naEl && document.activeElement !== naEl) naEl.value = ap.net_alert_socket_threshold || 25;
    renderProcessRules(cfg.process_rules || []);
    renderMacros(cfg.macros || []);
    const preEl = document.getElementById("hookPreGame");
    if (preEl && document.activeElement !== preEl) preEl.value = cfg.pre_game_hook || "";
    const postEl = document.getElementById("hookPostGame");
    if (postEl && document.activeElement !== postEl) postEl.value = cfg.post_game_hook || "";
    document.getElementById("cfgMinTray").checked = Boolean(cfg.minimize_to_tray);
    document.getElementById("cfgStartup").checked = Boolean(data.hardware?.startup_enabled);
  }

  document.querySelectorAll("[data-profile]").forEach((btn) => {
    btn.classList.toggle("pill-action-dark", btn.dataset.profile === cfg?.active_profile);
  });

  const fsBadge = document.getElementById("fullscreenBadge");
  fsBadge.className = `status-pill ${data.fullscreen?.active ? "pill-amber" : "pill-mint"}`;
  fsBadge.textContent = data.fullscreen?.active ? "Paused" : "Monitoring";

  const quotas = cfg?.quotas || [];
  const qHost = document.getElementById("quotaList");
  if (qHost) {
    qHost.innerHTML = quotas.length
      ? quotas
          .map(
            (q) => `
          <span class="chip-item mono">
            ${esc(q.process_name)} &gt; ${q.max_mb}MB (${esc(q.action)})
            <button class="chip-remove" data-rm-quota="${esc(q.process_name)}" type="button" aria-label="Remove quota">&times;</button>
          </span>`
          )
          .join("")
      : `<span class="node-sub" style="margin:0">No active app quotas</span>`;
  }

  const games = cfg?.game_shortcuts || [];
  const gHost = document.getElementById("gameList");
  if (gHost) {
    gHost.innerHTML = games.length
      ? games
          .map(
            (g) => `
          <span class="chip-item">
            <strong>${esc(g.name)}</strong>
            <button class="pill-action pill-action-dark btn-xs" style="min-height:22px;padding:0 8px;font-size:10.5px" data-play-game="${esc(g.name)}" type="button">Play</button>
            <button class="chip-remove" data-rm-game="${esc(g.name)}" type="button" aria-label="Remove game">&times;</button>
          </span>`
          )
          .join("")
      : `<span class="node-sub" style="margin:0">No game shortcuts added yet</span>`;
  }

  const wl = cfg?.whitelist || [];
  document.getElementById("whitelistChips").innerHTML = wl
    .map(
      (name) => `
      <span class="chip-item mono">
        ${esc(name)}
        <button class="chip-remove" data-rm-wl="${esc(name)}" type="button" aria-label="Remove ${esc(name)}">&times;</button>
      </span>`
    )
    .join("");
}

// ---------------------------------------------------------------------------
// Actions & Wiring
// ---------------------------------------------------------------------------

async function refreshDashboard() {
  try {
    const data = await api().get_dashboard_state();
    renderDashboard(data);
  } catch (err) {
    console.error("Dashboard error:", err);
  }
}

async function refreshProcesses() {
  try {
    const res = await api().get_processes();
    state.processes = res.processes || [];
    state.groups = res.groups || [];
    state.tree = res.tree || [];
    state.ghostCount = res.ghost_count || 0;
    renderProcesses();
    renderTreemap();
    renderLeakHunter(res.leak_suspects || [], res.resource_leaks || []);
  } catch (err) {
    console.error("Process error:", err);
  }
}

async function refreshStartupApps() {
  const host = document.getElementById("startupAppsList");
  const sub = document.getElementById("startupSub");
  if (!host) return;
  host.innerHTML = skeletonHtml(5);
  try {
    const list = await api().get_startup_apps();
    state.startupApps = Array.isArray(list) ? list : [];
    const runningCount = state.startupApps.filter((x) => x.running).length;
    const totalRam = state.startupApps.reduce((acc, x) => acc + (x.working_set || 0), 0);
    if (sub) {
      sub.textContent = `${state.startupApps.length} Startup Apps • ${runningCount} Running • ${fmtBytes(totalRam)} RAM`;
    }
    renderStartupApps();
  } catch (err) {
    host.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  } finally {
    if (radar) setTimeout(() => radar.classList.remove("scanning"), 320);
  }
}

function renderStartupApps() {
  const host = document.getElementById("startupAppsList");
  if (!host) return;
  const q = (document.getElementById("startupSearch")?.value || "").trim().toLowerCase();
  const filt = state.startupFilter || "all";
  const list = state.startupApps.filter((a) => {
    if (filt === "running" && !a.running) return false;
    if (filt === "enabled" && !a.enabled) return false;
    if (!q) return true;
    return (
      a.name.toLowerCase().includes(q) ||
      a.exe_name.toLowerCase().includes(q) ||
      a.command.toLowerCase().includes(q) ||
      a.location.toLowerCase().includes(q)
    );
  });

  if (!list.length) {
    host.innerHTML = `<div class="empty-cell">No matching startup applications found.</div>`;
    return;
  }

  host.innerHTML = list
    .map((a, idx) => {
      const sigOk = (a.signature_status || "").startsWith("Signed (Verified)");
      const iconHtml = a.icon_data_uri
        ? `<img class="app-icon" src="${a.icon_data_uri}" alt="" loading="lazy">`
        : `<span class="proc-dot ${a.running ? "heartbeat-dot" : ""}" style="background:${a.running ? "var(--green)" : "var(--text-dim)"}"></span>`;
      const impactCls = a.impact === "High" ? "tag-hung" : a.impact === "Medium" ? "tag-ecore" : "tag-net";
      const rowStateCls = !a.enabled
        ? "row-state-disabled"
        : a.running
          ? "row-state-running"
          : "row-state-stopped";
      return `
        <div class="proc-row startup-row ${rowStateCls}" style="--row-delay:${Math.min(idx, 12) * 16}ms">
          <div class="proc-identity">
            <input type="checkbox" class="batch-chk" data-st-batch="${esc(a.source_kind)}||${esc(a.name)}" ${state.selectedStartup.has(`${a.source_kind}||${a.name}`) ? "checked" : ""} aria-label="Select ${esc(a.name)}" />
            ${iconHtml}
            <div class="proc-text">
              <div class="proc-name" style="display:flex;align-items:center;gap:6px">
                <span>${esc(a.name)}</span>
                <span class="mono" style="font-size:10.5px;color:var(--text-muted)">${esc(a.location)}</span>
              </div>
              <div class="startup-cmd mono" title="${esc(a.command)}">${esc(a.command)}</div>
              <div class="proc-pid" style="display:flex;gap:5px;flex-wrap:wrap;margin-top:3px">
                <span class="${a.enabled ? "tag-guard" : "tag-frozen"}">${a.enabled ? "Enabled" : "Disabled"}</span>
                ${a.running ? `<span class="tag-eco mono">Running (${a.pids.length})</span>` : `<span class="tag-net">Stopped</span>`}
                ${!a.file_exists && a.exe_path ? `<span class="tag-hung">Missing File</span>` : ""}
                <span class="${impactCls}">${esc(a.impact)} Impact</span>
                <span class="${sigOk ? "tag-guard" : "tag-net"}">${sigOk ? "Signed" : esc(a.signature_status || "Unverified")}</span>
                ${a.tcp_count > 0 ? `<span class="tag-net mono">TCP ${a.tcp_count}</span>` : ""}
              </div>
              <div class="startup-meta-grid mono">
                <span>Hive: <strong>${esc(a.registry_key || a.location)}</strong></span>
                <span>File: <strong>${a.file_size_bytes ? fmtBytes(a.file_size_bytes) : "--"}</strong> ${a.modified_str ? `(${esc(a.modified_str)})` : ""}</span>
                <span>Live: <strong>${a.running ? `${fmtBytes(a.private_bytes)} Priv • ${a.handle_count}h` : "Not running"}</strong></span>
              </div>
            </div>
          </div>

          <div class="proc-mem-col">
            <div class="proc-mem-top mono">
              <span>${a.running ? fmtBytes(a.working_set) : "--"}</span>
            </div>
            <div class="proc-pid mono">${a.running && a.pids.length ? `PID ${a.pids[0]}${a.pids.length > 1 ? ` +${a.pids.length - 1}` : ""}` : esc(a.exe_name || "Shortcut")}</div>
          </div>

          <div class="row-actions" style="flex-wrap:wrap;justify-content:flex-end">
            <button class="pill-action btn-xs" data-st-toggle="${a.enabled ? "0" : "1"}" data-st-src="${esc(a.source_kind)}" data-st-name="${esc(a.name)}" type="button">${a.enabled ? "Disable" : "Enable"}</button>
            ${a.running ? `<button class="pill-action btn-xs" data-grp="trim" data-name="${esc(a.exe_name)}" type="button">Trim</button>` : ""}
            ${a.running ? `<button class="pill-action pill-action-danger btn-xs" data-st-kill="${esc(a.exe_name)}" type="button">Kill</button>` : ""}
            ${a.running && a.pids.length ? `<button class="pill-action btn-xs" data-act="files" data-pid="${a.pids[0]}" data-name="${esc(a.name)}" type="button">Inspect</button>` : ""}
            ${a.exe_path ? `<button class="pill-action btn-xs" data-open-loc="${esc(a.exe_path)}" type="button" title="Open file location in Explorer">Folder</button>` : ""}
            <button class="pill-action pill-action-danger btn-xs" data-st-del="1" data-st-src="${esc(a.source_kind)}" data-st-name="${esc(a.name)}" data-st-path="${esc(a.exe_path)}" type="button" title="Remove from Windows Startup">Del</button>
          </div>
        </div>`;
    })
    .join("");
  renderStartupBootTimeline(state.startupApps || []);
}

async function scanGhostAnomalies() {
  const host = document.getElementById("ghostAnomalyList");
  const sub = document.getElementById("ghostSub");
  const badge = document.getElementById("ghostBadgeCount");
  const radar = document.getElementById("ghostRadarOverlay");
  if (!host) return;
  if (radar) radar.classList.add("scanning");
  host.innerHTML = skeletonHtml(5);
  try {
    const r = await api().scan_ghosts();
    state.ghostReport = r;
    const entries = r.entries || [];
    if (badge) badge.textContent = entries.length;
    if (sub) {
      sub.textContent = `Scanned ${r.scanned_processes} Procs • ${r.scanned_startup} Startup • ${r.scanned_services} Services | ${r.high_count} High • ${r.medium_count} Med`;
    }
    if (!entries.length) {
      host.innerHTML = `<div class="empty-cell">All clear! Zero suspicious, unsigned Temp/AppData, or ghost anomalies detected.</div>`;
      return;
    }
    host.innerHTML = entries
      .map((e, idx) => {
        const riskCls = e.risk === "High" ? "tag-hung" : e.risk === "Medium" ? "tag-ecore" : "tag-net";
        const reasonsHtml = (e.reasons || []).map((rs) => `<li>${esc(rs)}</li>`).join("");
        return `
          <div class="proc-row startup-row ${e.risk === "High" ? "ghost-row-high" : ""}" style="--row-delay:${Math.min(idx, 12) * 16}ms">
            <div class="proc-identity">
              <span class="proc-dot ${e.risk === "High" ? "heartbeat-dot" : ""}" style="background:${e.risk === "High" ? "var(--rose)" : "var(--amber)"}"></span>
              <div class="proc-text">
                <div class="proc-name" style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                  <span>${esc(e.name)}</span>
                  <span class="${riskCls}">${esc(e.risk)} Risk</span>
                  <span class="tag-net">${esc(e.kind)}</span>
                  <span class="mono" style="font-size:10.5px;color:var(--text-muted)">${esc(e.subtitle)}</span>
                </div>
                ${e.exe_path ? `<div class="startup-cmd mono" title="${esc(e.exe_path)}">${esc(e.exe_path)}</div>` : ""}
                <ul class="ghost-reasons">${reasonsHtml}</ul>
              </div>
            </div>

            <div class="proc-mem-col">
              <div class="proc-mem-top mono"><span>${e.working_set ? fmtBytes(e.working_set) : "--"}</span></div>
              <div class="proc-pid mono">${e.pid ? `PID ${e.pid}` : esc(e.signature_status || "")}${e.net_sockets ? ` • ${e.net_sockets} sock` : ""}</div>
            </div>

            <div class="row-actions" style="flex-wrap:wrap;justify-content:flex-end">
              ${e.pid ? `<button class="pill-action btn-xs" data-act="files" data-pid="${e.pid}" data-name="${esc(e.name)}" type="button">Inspect</button>` : ""}
              ${e.pid ? `<button class="pill-action pill-action-danger btn-xs" data-act="kill" data-pid="${e.pid}" data-name="${esc(e.name)}" type="button">Kill</button>` : ""}
              ${e.kind === "Service" && e.service_name ? `<button class="pill-action pill-action-danger btn-xs" data-svc-act="stop" data-svc-name="${esc(e.service_name)}" type="button">Stop Svc</button>` : ""}
              ${e.kind === "Startup" && e.source_kind ? `<button class="pill-action btn-xs" data-st-toggle="0" data-st-src="${esc(e.source_kind)}" data-st-name="${esc(e.name)}" type="button">Disable</button>` : ""}
              ${e.exe_path ? `<button class="pill-action btn-xs" data-open-loc="${esc(e.exe_path)}" type="button">Folder</button>` : ""}
            </div>
          </div>`;
      })
      .join("");
  } catch (err) {
    host.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  } finally {
    if (radar) setTimeout(() => radar.classList.remove("scanning"), 320);
  }
}

async function refreshServices() {
  const host = document.getElementById("servicesList");
  const sub = document.getElementById("servicesSub");
  const badge = document.getElementById("svcBadgeCount");
  if (!host) return;
  host.innerHTML = skeletonHtml(6);
  try {
    const list = await api().get_services();
    state.services = Array.isArray(list) ? list : [];
    const runN = state.services.filter((s) => s.state === "Running").length;
    const stopN = state.services.filter((s) => s.state === "Stopped").length;
    const disN = state.services.filter((s) => s.start_type === "Disabled").length;
    if (badge) badge.textContent = state.services.length;
    if (sub) {
      sub.textContent = `${state.services.length} Services • ${runN} Running • ${stopN} Stopped • ${disN} Disabled`;
    }
    renderServices();
  } catch (err) {
    host.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  } finally {
    if (radar) setTimeout(() => radar.classList.remove("scanning"), 320);
  }
}

function renderServices() {
  const host = document.getElementById("servicesList");
  if (!host) return;
  const q = (document.getElementById("serviceSearch")?.value || "").trim().toLowerCase();
  const f = state.serviceFilter || "all";
  const list = state.services.filter((s) => {
    if (f === "running" && s.state !== "Running") return false;
    if (f === "stopped" && s.state !== "Stopped") return false;
    if (f === "auto" && s.start_type !== "Auto") return false;
    if (f === "disabled" && s.start_type !== "Disabled") return false;
    if (!q) return true;
    return (
      s.name.toLowerCase().includes(q) ||
      s.display_name.toLowerCase().includes(q) ||
      s.binary_path.toLowerCase().includes(q) ||
      String(s.pid).includes(q)
    );
  });

  if (!list.length) {
    host.innerHTML = `<div class="empty-cell">No matching Windows services.</div>`;
    return;
  }

  const visible = list.slice(0, state.serviceLimit || 60);
  const remaining = list.length - visible.length;

  host.innerHTML =
    visible
      .map((s) => {
        const running = s.state === "Running";
        const disabled = s.start_type === "Disabled";
        const rowStateCls = disabled
          ? "row-state-disabled"
          : running
            ? "row-state-running"
            : "row-state-stopped";
        const stCls = running ? "tag-eco" : disabled ? "tag-hung" : "tag-net";
        return `
          <div class="proc-row svc-row ${rowStateCls}">
            <div class="proc-identity">
              <span class="proc-dot ${running ? "protected" : ""}" style="${running ? "" : disabled ? "background:var(--rose)" : "background:var(--amber)"}"></span>
              <div class="proc-text">
                <div class="proc-name" style="display:flex;align-items:center;gap:6px">
                  <span>${esc(s.display_name || s.name)}</span>
                  <span class="mono" style="font-size:10.5px;color:var(--text-muted)">(${esc(s.name)})</span>
                </div>
                <div class="startup-cmd mono" title="${esc(s.binary_path)}">${esc(s.binary_path || s.account || "--")}</div>
                <div class="proc-pid" style="display:flex;gap:5px;flex-wrap:wrap;margin-top:2px">
                  <span class="${stCls}">${esc(s.state)}</span>
                  <span class="tag-net">${esc(s.start_type)}</span>
                  ${s.account ? `<span class="mono" style="font-size:10px;color:var(--text-muted)">${esc(s.account)}</span>` : ""}
                  ${s.critical ? `<span class="tag-guard">OS Protected</span>` : ""}
                </div>
              </div>
            </div>

            <div class="proc-mem-col">
              <div class="proc-mem-top mono"><span>${s.working_set ? fmtBytes(s.working_set) : "--"}</span></div>
              <div class="proc-pid mono">${s.pid ? `PID ${s.pid}` : "No PID"}</div>
            </div>

            <div class="row-actions" style="flex-wrap:wrap;justify-content:flex-end">
              ${
                running
                  ? `<button class="pill-action btn-xs" data-svc-act="stop" data-svc-name="${esc(s.name)}" ${s.critical ? "disabled" : ""} type="button">Stop</button>
                     <button class="pill-action btn-xs" data-svc-act="restart" data-svc-name="${esc(s.name)}" ${s.critical ? "disabled" : ""} type="button">Restart</button>`
                  : `<button class="pill-action pill-action-dark btn-xs" data-svc-act="start" data-svc-name="${esc(s.name)}" ${disabled ? "disabled" : ""} type="button">Start</button>`
              }
              <button class="pill-action btn-xs" data-svc-start="${disabled ? "manual" : "disabled"}" data-svc-name="${esc(s.name)}" ${s.critical ? "disabled" : ""} type="button">${disabled ? "Enable" : "Disable"}</button>
              ${s.pid && !s.critical ? `<button class="pill-action pill-action-danger btn-xs" data-act="kill" data-pid="${s.pid}" data-name="${esc(s.name)}" type="button">Kill</button>` : ""}
              ${s.exe_path ? `<button class="pill-action btn-xs" data-open-loc="${esc(s.exe_path)}" type="button">Folder</button>` : ""}
            </div>
          </div>`;
      })
      .join("") +
    (remaining > 0
      ? `<button id="btnLoadMoreSvcs" class="pill-action" style="margin:6px auto;width:220px" type="button">Load More (${remaining} remaining)</button>`
      : "");
}

function switchStartupSubtab(subId) {
  state.startupSubtab = subId;
  document.querySelectorAll("[data-st-tab]").forEach((b) => {
    b.classList.toggle("active", b.dataset.stTab === subId);
  });
  document.querySelectorAll(".st-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `st-panel-${subId}`);
  });
  requestAnimationFrame(syncAllSegSliders);
  if (subId === "apps") refreshStartupApps();
  else if (subId === "ghosts") scanGhostAnomalies();
  else if (subId === "services") refreshServices();
}

async function scanPoolTags() {
  const host = document.getElementById("poolTagList");
  const sub = document.getElementById("poolTagSub");
  if (!host) return;
  host.innerHTML = skeletonHtml(4);
  try {
    const r = await api().get_pool_tags();
    if (!r.available) {
      host.innerHTML = `<div class="empty-cell">${esc(r.error || "PoolTag query unavailable")}</div>`;
      return;
    }
    sub.textContent = `Paged ${fmtBytes(r.total_paged_bytes)} • Nonpaged ${fmtBytes(r.total_nonpaged_bytes)}`;
    const rows = (r.entries || [])
      .map(
        (e) => `
        <tr>
          <td><strong class="mono">${esc(e.tag)}</strong><div style="font-size:10.5px;color:var(--text-muted)">${esc(e.subsystem)}</div></td>
          <td class="num mono">${fmtBytes(e.paged_bytes)}</td>
          <td class="num mono">${fmtBytes(e.nonpaged_bytes)}</td>
          <td class="num mono"><strong>${fmtBytes(e.total_bytes)}</strong></td>
        </tr>`
      )
      .join("");
    host.innerHTML = `<table class="clean-table"><thead><tr><th>Tag</th><th class="num">Paged</th><th class="num">Nonpaged</th><th class="num">Total</th></tr></thead><tbody>${rows}</tbody></table>`;
  } catch (err) {
    host.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  } finally {
    if (radar) setTimeout(() => radar.classList.remove("scanning"), 320);
  }
}

async function scanCachedFiles() {
  const host = document.getElementById("cachedFilesList");
  const sub = document.getElementById("cachedFilesSub");
  if (!host) return;
  host.innerHTML = skeletonHtml(4);
  try {
    const r = await api().get_cached_files();
    sub.textContent = `Scanned ${r.scanned_processes} procs • ${fmtBytes(r.total_mapped_bytes)} mapped`;
    if (!r.entries?.length) {
      host.innerHTML = `<div class="empty-cell">No mapped files reported.</div>`;
      return;
    }
    const rows = r.entries
      .map(
        (f) => `
        <tr>
          <td><div style="font-weight:600">${esc(f.name)}</div><div class="mono" style="font-size:10px;color:var(--text-muted);word-break:break-all">${esc(f.path)}</div></td>
          <td class="num mono">${f.process_count}x</td>
          <td class="num mono"><strong>${fmtBytes(f.total_bytes)}</strong></td>
        </tr>`
      )
      .join("");
    host.innerHTML = `<table class="clean-table"><thead><tr><th>File</th><th class="num">Procs</th><th class="num">Mapped</th></tr></thead><tbody>${rows}</tbody></table>`;
  } catch (err) {
    host.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  } finally {
    if (radar) setTimeout(() => radar.classList.remove("scanning"), 320);
  }
}

async function scanNetPeek() {
  const host = document.getElementById("netPeekList");
  if (!host) return;
  host.innerHTML = skeletonHtml(3);
  try {
    const list = await api().get_network_peek();
    if (!list?.length) {
      host.innerHTML = `<div class="empty-cell">No active TCP/UDP sockets reported.</div>`;
      return;
    }
    const rows = list
      .map(
        (n) => `
        <tr>
          <td><strong>${esc(n.name)}</strong> <span class="mono" style="font-size:10.5px;color:var(--text-muted)">PID ${n.pid}</span></td>
          <td class="num mono">${n.tcp_established} est / ${n.tcp_listen} lst</td>
          <td class="num mono">${n.udp_count}</td>
          <td class="num mono" style="color:var(--text-muted)">${esc(n.top_remote || "--")}</td>
        </tr>`
      )
      .join("");
    host.innerHTML = `<table class="clean-table"><thead><tr><th>Process</th><th class="num">TCP</th><th class="num">UDP</th><th class="num">Top Remote</th></tr></thead><tbody>${rows}</tbody></table>`;
  } catch (err) {
    host.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  } finally {
    if (radar) setTimeout(() => radar.classList.remove("scanning"), 320);
  }
}

const ACTION_LABELS = {
  smart_clean: "Smart Deep Clean",
  gaming_boost: "Gaming / Focus Boost",
  empty_working_sets: "Empty Working Sets",
  empty_system_working_set: "Empty System Working Set",
  empty_modified: "Empty Modified Page List",
  empty_standby: "Empty Standby List",
  empty_priority0_standby: "Empty Priority 0 Standby",
};

async function runEmptyAction(action) {
  const respectWl = document.getElementById("chkRespectWhitelist").checked;
  state.liveRun = {
    label: ACTION_LABELS[action] || action,
    stepIndex: 0,
    steps: [
      "Capturing kernel memory snapshot",
      "Dispatching NT memory command",
      "Trimming background working sets",
      "Verifying reclaimed physical RAM",
    ],
  };
  renderLiveActivity();

  const timer = setInterval(() => {
    if (state.liveRun && state.liveRun.stepIndex < 3) {
      state.liveRun.stepIndex += 1;
      renderLiveActivity();
    }
  }, 105);

  try {
    const res = await api().empty_memory(action, respectWl);
    clearInterval(timer);
    state.liveRun = null;
    triggerCleanWave(action === "gaming_boost");
    if (res.snapshot) {
      await refreshDashboard();
      await refreshProcesses();
    }
    const rec = res.record;
    if (rec) {
      showToast(res.ok ? `${rec.label}: Reclaimed ${fmtBytes(rec.reclaimed_bytes)}` : `${rec.label}: ${rec.detail}`);
    }
  } catch (err) {
    clearInterval(timer);
    state.liveRun = null;
    renderLiveActivity();
    showToast(err.message);
  }
}

function switchTab(tabId) {
  state.activeTab = tabId;
  const titles = {
    overview: "Overview",
    processes: "Processes",
    startup: "Startup Apps",
    tools: "Tools",
    autopilot: "Auto-Pilot",
  };
  document.getElementById("headerTitle").textContent = titles[tabId] || "Overview";
  document.querySelectorAll(".dock-item").forEach((b) => {
    const active = b.dataset.tab === tabId;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tabId}`);
  });
  if (tabId === "processes") {
    state.initialProcRender = true;
    renderProcesses();
    requestAnimationFrame(updateProcScrollMasks);
  } else if (tabId === "startup") {
    switchStartupSubtab(state.startupSubtab || "apps");
  } else if (tabId === "tools") {
    switchSubtab(state.activeSubtab || "treemap");
    if (!state.groups.length) {
      refreshProcesses();
    } else {
      renderTreemap();
    }
  }
  requestAnimationFrame(() => {
    moveDockIndicator();
    syncAllSegSliders();
  });
}

function switchSubtab(subId) {
  const valid = ["treemap", "sniper", "forensics", "leaks", "diff", "hardware"];
  const target = valid.includes(subId) ? subId : "treemap";
  state.activeSubtab = target;
  document.querySelectorAll("#tab-tools [data-subtab]").forEach((b) => {
    b.classList.toggle("active", b.dataset.subtab === target);
  });
  document.querySelectorAll("#tab-tools .subtab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `subtab-${target}`);
  });
  requestAnimationFrame(syncAllSegSliders);
  if (target === "treemap") {
    if (!state.groups.length) refreshProcesses();
    else renderTreemap();
  } else if (target === "diff") {
    api().get_diff().then(renderDiff).catch(() => {});
  } else if (target === "sniper") {
    refreshBrowserTabs();
  } else if (target === "forensics") {
    scanPoolTags();
    scanNetPeek();
  }
}

async function syncAutopilotSettings() {
  const payload = {
    enabled: document.getElementById("apEnabled").checked,
    mode: document.getElementById("apMode").value,
    ram_threshold_pct: Number(document.getElementById("apRamPct").value),
    standby_threshold_gb: Number(document.getElementById("apStandbyGb").value),
    standby_cap_gb: Number(document.getElementById("apStandbyCapGb")?.value || 0),
    idle_minutes: Number(document.getElementById("apIdleMin").value),
    predictive_shield: document.getElementById("apPredictive").checked,
    idle_enabled: document.getElementById("apIdleEnabled").checked,
    pause_on_fullscreen: document.getElementById("apPauseFullscreen").checked,
    dns_flush_on_boost: document.getElementById("apDnsBoost").checked,
    timer_boost_on_game: document.getElementById("apDnsBoost").checked,
    battery_auto_eco: document.getElementById("apBatteryEco").checked,
    foreground_booster: Boolean(document.getElementById("apFgBooster")?.checked),
    clean_on_wake: Boolean(document.getElementById("apCleanOnWake")?.checked),
    thermal_zone_enabled: Boolean(document.getElementById("apThermalZone")?.checked),
    live_tray_icon: Boolean(document.getElementById("apLiveTrayIcon")?.checked),
    auto_clean_low_disk_gb: Number(document.getElementById("apLowDiskGb")?.value || 0),
    auto_clean_high_temp_c: Number(document.getElementById("apHighTempC")?.value || 0),
    maintenance_interval_hours: Number(document.getElementById("apMaintHours")?.value || 0),
    net_alert_socket_threshold: Number(document.getElementById("apNetAlertThresh")?.value || 25),
    pre_game_hook: document.getElementById("hookPreGame")?.value ?? "",
    post_game_hook: document.getElementById("hookPostGame")?.value ?? "",
    minimize_to_tray: document.getElementById("cfgMinTray").checked,
  };
  await api().update_autopilot(payload);
  showToast("Settings saved");
}

function wireEvents() {
  document.querySelectorAll(".dock-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  document.querySelectorAll("#tab-tools [data-subtab]").forEach((btn) => {
    btn.addEventListener("click", () => switchSubtab(btn.dataset.subtab));
  });

  document.getElementById("btnSmartClean").addEventListener("click", () => runEmptyAction("smart_clean"));
  document.getElementById("btnGamingBoost").addEventListener("click", () => runEmptyAction("gaming_boost"));
  document.getElementById("btnKillHang").addEventListener("click", async () => {
    const btn = document.getElementById("btnKillHang");
    const label = btn.querySelector("span");
    btn.disabled = true;
    if (label) label.textContent = "Killing...";
    try {
      const res = await api().kill_not_responding();
      triggerShockwave();
      triggerCleanWave();
      showToast(res.detail || `Terminated ${res.killed_count || 0} Not Responding app(s)`);
      await refreshDashboard();
      await refreshProcesses();
    } catch (err) {
      showToast(err.message || "Kill Not Responding failed");
    } finally {
      btn.disabled = false;
      if (label) label.textContent = "Kill Hang";
    }
  });
  document.getElementById("btnOpenKernelDrawer").addEventListener("click", openKernelDrawer);
  document.getElementById("btnDiagnose").addEventListener("click", openDiagnosisDrawer);
  document.getElementById("btnOpenFullMap").addEventListener("click", () => {
    switchTab("tools");
    switchSubtab("treemap");
  });
  document.getElementById("btnCloseDrawer").addEventListener("click", closeDrawer);
  document.getElementById("drawerBackdrop").addEventListener("click", closeDrawer);

  // Smooth Theme Cross-Fade (Sun/Moon Circular Ripple via View Transitions API)
  document.getElementById("btnThemeToggle").addEventListener("click", async (e) => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!reduced && typeof document.startViewTransition === "function") {
      const rect = e.currentTarget.getBoundingClientRect();
      const x = rect.left + rect.width / 2;
      const y = rect.top + rect.height / 2;
      const endRadius = Math.hypot(
        Math.max(x, window.innerWidth - x),
        Math.max(y, window.innerHeight - y)
      );
      const vt = document.startViewTransition(() => applyTheme(next));
      vt.ready.then(() => {
        document.documentElement.animate(
          {
            clipPath: [
              `circle(0px at ${x}px ${y}px)`,
              `circle(${endRadius}px at ${x}px ${y}px)`,
            ],
          },
          {
            duration: 460,
            easing: "cubic-bezier(0.22, 1, 0.36, 1)",
            pseudoElement: "::view-transition-new(root)",
          }
        );
      }).catch(() => {});
    } else {
      applyTheme(next);
    }
    await api().update_autopilot({ theme: next });
  });

  document.getElementById("btnAdminStatus").addEventListener("click", () => {
    if (document.getElementById("btnAdminStatus").classList.contains("pill-mint")) {
      showToast("Administrator Kernel Mode is active.");
      return;
    }
    openConfirm(
      "Elevate to Administrator",
      "Restart RAMForge as Administrator to unlock full Standby List, Modified Page List, and Silent Startup Task.",
      async () => {
        await api().relaunch_admin();
      }
    );
  });

  document.getElementById("btnCompact").addEventListener("click", async () => {
    state.compact = !state.compact;
    document.getElementById("compactLabel").textContent = state.compact ? "Portrait" : "Wide";
    await api().toggle_compact_mode(state.compact);
  });

  // Grouped vs Flat vs Tree toggle
  const setProcViewMode = (mode) => {
    state.procMode = mode;
    document.getElementById("btnViewGrouped").classList.toggle("active", mode === "grouped");
    document.getElementById("btnViewFlat").classList.toggle("active", mode === "flat");
    document.getElementById("btnViewTree")?.classList.toggle("active", mode === "tree");
    state.initialProcRender = true;
    renderProcesses();
    requestAnimationFrame(() => {
      syncAllSegSliders();
      updateProcScrollMasks();
    });
  };
  document.getElementById("btnViewGrouped").addEventListener("click", () => setProcViewMode("grouped"));
  document.getElementById("btnViewFlat").addEventListener("click", () => setProcViewMode("flat"));
  document.getElementById("btnViewTree")?.addEventListener("click", () => setProcViewMode("tree"));
  document.getElementById("chkOnlyGhosts")?.addEventListener("change", renderProcesses);

  // Forensics & Hardware Extra Buttons
  document.querySelectorAll("[data-st-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchStartupSubtab(btn.dataset.stTab));
  });
  document.getElementById("btnRefreshStartup")?.addEventListener("click", refreshStartupApps);
  document.getElementById("startupSearch")?.addEventListener("input", renderStartupApps);
  document.getElementById("btnScanGhosts")?.addEventListener("click", scanGhostAnomalies);
  document.getElementById("btnRefreshServices")?.addEventListener("click", () => {
    state.serviceLimit = 60;
    refreshServices();
  });
  document.getElementById("serviceSearch")?.addEventListener("input", () => {
    state.serviceLimit = 60;
    renderServices();
  });
  document.querySelectorAll("[data-svc-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.serviceFilter = btn.dataset.svcFilter;
      state.serviceLimit = 60;
      document.querySelectorAll("[data-svc-filter]").forEach((b) => {
        b.classList.toggle("active", b === btn);
      });
      renderServices();
      requestAnimationFrame(syncAllSegSliders);
    });
  });
  document.querySelectorAll("[data-st-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.startupFilter = btn.dataset.stFilter;
      document.querySelectorAll("[data-st-filter]").forEach((b) => {
        b.classList.toggle("active", b === btn);
      });
      renderStartupApps();
      requestAnimationFrame(syncAllSegSliders);
    });
  });
  document.getElementById("btnScanPoolTags")?.addEventListener("click", scanPoolTags);
  document.getElementById("btnScanCachedFiles")?.addEventListener("click", scanCachedFiles);
  document.getElementById("btnScanNetPeek")?.addEventListener("click", scanNetPeek);
  document.getElementById("btnCleanShader")?.addEventListener("click", async () => {
    const res = await api().clean_shaders();
    triggerCleanWave();
    showToast(res.detail || `Freed ${fmtBytes(res.freed_bytes)}`);
  });
  document.getElementById("btnWslReclaim")?.addEventListener("click", async () => {
    const res = await api().reclaim_wsl();
    triggerCleanWave();
    showToast(res.detail || "WSL2 memory reclaimed");
    await refreshDashboard();
    await refreshProcesses();
  });
  document.getElementById("btnSaveHooks")?.addEventListener("click", syncAutopilotSettings);

  // Hero 60fps Particle Stream Toggle & RAM Matrix Wave Modes
  document.getElementById("btnParticleToggle")?.addEventListener("click", () => {
    particlesOn = !particlesOn;
    localStorage.setItem("ramforge_fx", particlesOn ? "1" : "0");
    startHeroParticles();
    showToast(particlesOn ? "60fps Particle Stream ON" : "Particle Stream OFF");
  });
  document.querySelectorAll("[data-mx-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setMatrixMode(btn.dataset.mxMode);
      requestAnimationFrame(syncAllSegSliders);
    });
  });

  // Adaptive Accent Theme Swatches
  document.querySelectorAll("[data-accent]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const acc = btn.dataset.accent;
      applyAccent(acc);
      await api().update_autopilot({ accent: acc });
      showToast(`Accent switched to ${btn.textContent}`);
    });
  });

  // Game Launch Optimizer
  document.getElementById("btnAddGame")?.addEventListener("click", async () => {
    const n = document.getElementById("gameNameInp").value.trim();
    const p = document.getElementById("gameExeInp").value.trim();
    if (!n || !p) {
      showToast("Enter both game name and .exe path");
      return;
    }
    await api().add_game(n, p);
    document.getElementById("gameNameInp").value = "";
    document.getElementById("gameExeInp").value = "";
    showToast(`Added ${n} to Game Launch Optimizer`);
    await refreshDashboard();
  });

  // Magnetic Snap Scroll Mask on Process List
  document.getElementById("procList")?.addEventListener("scroll", updateProcScrollMasks, { passive: true });

  // Browser Boss Mode (Trim All Tabs / Snipe Heavy Background Tabs)
  document.getElementById("btnBossTrimAll")?.addEventListener("click", async () => {
    const res = await api().browser_boss("trim_all");
    triggerCleanWave();
    showToast(res.saved_bytes > 0 ? `${res.detail} (-${fmtBytes(res.saved_bytes)})` : res.detail);
    refreshBrowserTabs();
    refreshDashboard();
  });
  document.getElementById("btnBossSnipe")?.addEventListener("click", () => {
    openConfirm(
      "Browser Boss Mode",
      "Terminate heavy (> 120 MB) background Chrome/Edge/Brave tab renderers while keeping your active window?",
      async () => {
        const res = await api().browser_boss("snipe_inactive");
        triggerCleanWave();
        showToast(res.detail);
        refreshBrowserTabs();
        refreshDashboard();
      }
    );
  });

  // Kinetic 60fps Button Press Ripple
  document.addEventListener("pointerdown", (e) => {
    const target = e.target.closest(".pill-action, .dock-item, .subtab-btn, .circle-btn");
    if (!target || target.disabled) return;
    const rect = target.getBoundingClientRect();
    const size = Math.max(rect.width, rect.height);
    const rip = document.createElement("span");
    rip.className = "k-ripple";
    rip.style.width = `${size}px`;
    rip.style.height = `${size}px`;
    rip.style.left = `${e.clientX - rect.left}px`;
    rip.style.top = `${e.clientY - rect.top}px`;
    target.appendChild(rip);
    rip.addEventListener("animationend", () => rip.remove(), { once: true });
  });

  // Snapshot Diff
  document.getElementById("btnCaptureDiff").addEventListener("click", async () => {
    const diff = await api().capture_diff();
    renderDiff(diff);
    showToast("Baseline snapshot captured");
  });
  document.getElementById("btnRefreshDiff").addEventListener("click", async () => {
    const diff = await api().get_diff();
    renderDiff(diff);
  });
  document.getElementById("btnRefreshMap").addEventListener("click", refreshProcesses);
  document.getElementById("btnRefreshTabs").addEventListener("click", refreshBrowserTabs);
  document.getElementById("btnRunBench").addEventListener("click", runMemoryBenchmark);

  // Hardware controls
  document.getElementById("btnGpuReset").addEventListener("click", async () => {
    const res = await api().reset_gpu();
    showToast(res.ok ? "GPU driver reset signal sent (Win+Ctrl+Shift+B)" : res.error);
  });
  document.getElementById("btnTimerToggle").addEventListener("click", async () => {
    const currentlyBoosted = Boolean(state.hardware?.timer?.boosted);
    const res = await api().set_timer_boost(!currentlyBoosted);
    showToast(res.available ? `Timer resolution: ${res.current_ms} ms` : res.error || "Timer updated");
    refreshDashboard();
  });
  document.getElementById("btnDnsFlush").addEventListener("click", async () => {
    const res = await api().flush_dns();
    showToast(res.ok ? "Windows DNS resolver cache flushed" : res.error);
  });
  document.querySelectorAll("[data-power]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const res = await api().set_power_plan(btn.dataset.power);
      showToast(res.ok ? `Power plan switched to ${btn.textContent}` : res.error);
      refreshDashboard();
    });
  });

  // Smart Profiles
  document.querySelectorAll("[data-profile]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await api().apply_profile(btn.dataset.profile);
      showToast(`Applied ${btn.textContent} profile`);
      await refreshDashboard();
      await refreshProcesses();
    });
  });

  // Startup Silent Admin Task
  document.getElementById("cfgStartup").addEventListener("change", async (e) => {
    const enable = e.target.checked;
    const res = await api().set_startup_task(enable);
    if (!res.ok) {
      e.target.checked = !enable;
      showToast(res.error || "Needs Administrator to configure Silent Startup Task");
    } else {
      showToast(enable ? "Silent Admin auto-start enabled" : "Auto-start task removed");
    }
  });

  document.getElementById("btnExport").addEventListener("click", async () => {
    const res = await api().export_report();
    if (res.ok) showToast(`Saved ${res.filename}`);
  });

  document.querySelectorAll("[data-empty]").forEach((btn) => {
    btn.addEventListener("click", () => runEmptyAction(btn.dataset.empty));
  });

  document.querySelectorAll("[data-log-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.logFilter = btn.dataset.logFilter;
      document.querySelectorAll("[data-log-filter]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderLiveActivity();
    });
  });

  document.getElementById("procSearch").addEventListener("input", renderProcesses);
  document.getElementById("chkOnlyWhitelisted").addEventListener("change", renderProcesses);
  document.getElementById("btnRefreshProcs").addEventListener("click", () => {
    state.initialProcRender = true;
    refreshProcesses();
  });

  // Delegated click handlers
  document.addEventListener("click", async (e) => {
    const diagFix = e.target.closest("[data-diag-fix]");
    if (diagFix) {
      closeDrawer();
      runEmptyAction(diagFix.dataset.diagFix);
      return;
    }

    const sbLvl = e.target.closest("[data-standby-lvl]");
    if (sbLvl) {
      const res = await api().purge_standby_level(Number(sbLvl.dataset.standbyLvl));
      triggerCleanWave();
      showToast(res.ok ? `Reclaimed ${fmtBytes(res.record.reclaimed_bytes)}` : res.record?.detail || "Needs Admin");
      await refreshDashboard();
      return;
    }

    const toggleCard = e.target.closest("[data-toggle-card]");
    if (toggleCard) {
      const id = toggleCard.dataset.toggleCard;
      if (state.expandedLogs.has(id)) state.expandedLogs.delete(id);
      else state.expandedLogs.add(id);
      renderLiveActivity();
      return;
    }

    const grpBtn = e.target.closest("[data-grp]");
    if (grpBtn) {
      const mode = grpBtn.dataset.grp;
      const name = grpBtn.dataset.name;
      const row = grpBtn.closest(".proc-row");
      if (row) row.classList.add("is-trimming");
      const res = await api().group_action(name, mode);
      if (row) row.classList.remove("is-trimming");
      if (res.ok) {
        triggerCleanWave();
        showToast(res.saved_bytes > 0 ? `${name}: saved ${fmtBytes(res.saved_bytes)}` : res.detail);
      } else {
        showToast(res.error || res.detail || "Action blocked");
      }
      await refreshProcesses();
      await refreshDashboard();
      return;
    }

    const btn = e.target.closest("[data-act]");
    if (btn) {
      const act = btn.dataset.act;
      const pid = Number(btn.dataset.pid);
      const name = btn.dataset.name;
      const row = btn.closest(".proc-row");

      if (act === "trim") {
        if (row) row.classList.add("is-trimming");
        const res = await api().trim_process(pid);
        if (row) row.classList.remove("is-trimming");
        if (res.ok) {
          state.trimmedBadges.set(pid, { bytes: res.saved_bytes, expiresAt: Date.now() + 3600 });
          showToast(`Trimmed ${res.name} (-${fmtBytes(res.saved_bytes)})`);
        } else {
          showToast(res.error || "Trim failed");
        }
        await refreshProcesses();
        await refreshDashboard();
      } else if (act === "freeze" || act === "resume") {
        const res = await api().freeze_process(pid, act === "freeze");
        showToast(res.ok ? `${name} ${res.frozen ? "frozen (0% CPU)" : "resumed"}` : res.error);
        await refreshProcesses();
      } else if (act === "eco" || act === "uneco") {
        const res = await api().toggle_eco_mode(pid, act === "eco");
        showToast(res.ok ? `${name} ${act === "eco" ? "EcoQoS enabled" : "restored to Normal"}` : res.error);
        await refreshProcesses();
      } else if (act === "files") {
        openFileDrawer(pid, name);
      } else if (act === "wl") {
        const res = await api().toggle_whitelist(name);
        showToast(`${name} ${res.added ? "protected" : "unshielded"}`);
        await refreshDashboard();
        await refreshProcesses();
      } else if (act === "killtree") {
        openConfirm("Kill Process Tree", `Terminate "${name}" (PID ${pid}) and ALL its child processes?`, async () => {
          if (row) row.classList.add("is-removing");
          const res = await api().kill_tree(pid);
          setTimeout(refreshProcesses, 220);
          showToast(res.ok ? `Terminated ${res.killed} process(es) in tree` : res.error);
        });
      } else if (act === "kill") {
        openConfirm("Terminate Process", `End "${name}" (PID ${pid})?`, async () => {
          if (row) row.classList.add("is-removing");
          const res = await api().terminate_process(pid);
          setTimeout(refreshProcesses, 220);
          showToast(res.ok ? `Terminated ${name}` : res.error);
        });
      }
    }

    const rmWl = e.target.closest("[data-rm-wl]");
    if (rmWl) {
      await api().toggle_whitelist(rmWl.dataset.rmWl);
      await refreshDashboard();
      await refreshProcesses();
      return;
    }

    const rmQuota = e.target.closest("[data-rm-quota]");
    if (rmQuota) {
      await api().remove_quota(rmQuota.dataset.rmQuota);
      showToast(`Removed quota for ${rmQuota.dataset.rmQuota}`);
      await refreshDashboard();
      return;
    }

    const playGame = e.target.closest("[data-play-game]");
    if (playGame) {
      const gName = playGame.dataset.playGame;
      showToast(`Boosting & launching ${gName}...`);
      const res = await api().launch_game(gName);
      if (res.ok === false) {
        showToast(res.error || `Failed to launch ${gName}`);
      } else {
        triggerCleanWave(true);
        showToast(`Boosted & launched ${gName}!`);
        await refreshDashboard();
      }
      return;
    }

    const rmGame = e.target.closest("[data-rm-game]");
    if (rmGame) {
      await api().remove_game(rmGame.dataset.rmGame);
      showToast(`Removed ${rmGame.dataset.rmGame}`);
      await refreshDashboard();
      return;
    }

    const stToggle = e.target.closest("[data-st-toggle]");
    if (stToggle) {
      const enable = stToggle.dataset.stToggle === "1";
      const res = await api().toggle_startup_app(stToggle.dataset.stSrc, stToggle.dataset.stName, enable);
      showToast(res.ok ? res.detail : res.error || "Failed to update startup state");
      await refreshStartupApps();
      return;
    }

    const stKill = e.target.closest("[data-st-kill]");
    if (stKill) {
      const exeName = stKill.dataset.stKill;
      openConfirm("Kill Startup App", `Terminate all running processes of "${exeName}"?`, async () => {
        const res = await api().kill_startup_app(exeName);
        triggerShockwave();
        showToast(res.ok ? res.detail : res.error || "Kill failed");
        await refreshStartupApps();
        await refreshProcesses();
      });
      return;
    }

    const openLoc = e.target.closest("[data-open-loc]");
    if (openLoc) {
      const res = await api().open_file_location(openLoc.dataset.openLoc);
      if (res.ok === false) showToast(res.error || "Could not open folder");
      return;
    }

    const stDel = e.target.closest("[data-st-del]");
    if (stDel) {
      const src = stDel.dataset.stSrc;
      const name = stDel.dataset.stName;
      const exePath = stDel.dataset.stPath || "";
      openConfirm("Delete Startup Entry", `Permanently remove "${name}" from Windows Startup?`, async () => {
        const res = await api().delete_startup_app(src, name, exePath);
        showToast(res.ok ? res.detail : res.error || "Delete failed");
        await refreshStartupApps();
      });
      return;
    }

    if (e.target.closest("#btnLoadMoreSvcs")) {
      state.serviceLimit = (state.serviceLimit || 60) + 80;
      renderServices();
      return;
    }

    const svcAct = e.target.closest("[data-svc-act]");
    if (svcAct) {
      const act = svcAct.dataset.svcAct;
      const name = svcAct.dataset.svcName;
      const runSvc = async () => {
        const res = await api().control_service(name, act);
        showToast(res.ok ? res.detail : res.error || `Service ${act} failed`);
        await refreshServices();
        if (state.startupSubtab === "ghosts") await scanGhostAnomalies();
      };
      if (act === "stop") {
        openConfirm("Stop Windows Service", `Stop service "${name}"?`, runSvc);
      } else {
        await runSvc();
      }
      return;
    }

    const svcStart = e.target.closest("[data-svc-start]");
    if (svcStart) {
      const startType = svcStart.dataset.svcStart;
      const name = svcStart.dataset.svcName;
      const res = await api().set_service_start_type(name, startType);
      showToast(res.ok ? res.detail : res.error || "Failed to update service start type");
      await refreshServices();
    }
  });

  document.getElementById("apRamPct").addEventListener("input", (e) => {
    document.getElementById("apRamPctVal").textContent = `${e.target.value}%`;
  });
  [
    "apEnabled",
    "apMode",
    "apRamPct",
    "apStandbyGb",
    "apStandbyCapGb",
    "apIdleMin",
    "apPredictive",
    "apIdleEnabled",
    "apPauseFullscreen",
    "apDnsBoost",
    "apBatteryEco",
    "apFgBooster",
    "apCleanOnWake",
    "apThermalZone",
    "apLiveTrayIcon",
    "apLowDiskGb",
    "apHighTempC",
    "apMaintHours",
    "apNetAlertThresh",
    "cfgMinTray",
  ].forEach((id) => {
    document.getElementById(id)?.addEventListener("change", syncAutopilotSettings);
  });

  document.getElementById("btnAddQuota").addEventListener("click", async () => {
    const appInp = document.getElementById("quotaApp");
    const mbInp = document.getElementById("quotaMb");
    const actSel = document.getElementById("quotaAct");
    const process_name = appInp.value.trim();
    const max_mb = Number(mbInp.value);
    if (!process_name || !Number.isFinite(max_mb) || max_mb < 64) {
      showToast("Enter a valid process name and MB cap (>= 64)");
      return;
    }
    await api().upsert_quota({
      process_name,
      max_mb: Math.round(max_mb),
      action: actSel.value,
      enabled: true,
    });
    appInp.value = "";
    showToast(`Quota set: ${process_name} > ${Math.round(max_mb)} MB`);
    await refreshDashboard();
  });

  window.addEventListener("resize", () =>
    requestAnimationFrame(() => {
      moveDockIndicator();
      syncAllSegSliders();
      updateProcScrollMasks();
    })
  );

  document.getElementById("btnAddWhitelist").addEventListener("click", async () => {
    const inp = document.getElementById("whitelistInput");
    const name = inp.value.trim();
    if (!name) return;
    await api().toggle_whitelist(name);
    inp.value = "";
    await refreshDashboard();
    await refreshProcesses();
  });

  const dlg = document.getElementById("confirmDialog");
  document.getElementById("confirmCancel").addEventListener("click", () => {
    state.pendingConfirm = null;
    dlg.close();
  });
  document.getElementById("confirmOk").addEventListener("click", async () => {
    const fn = state.pendingConfirm;
    state.pendingConfirm = null;
    dlg.close();
    if (fn) await fn();
  });
  dlg.addEventListener("click", (e) => {
    if (e.target === dlg) dlg.close();
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && state.drawerMode) closeDrawer();
    else if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === "c") {
      e.preventDefault();
      runEmptyAction("smart_clean");
    } else if (e.ctrlKey && e.key.toLowerCase() === "r") {
      e.preventDefault();
      refreshDashboard();
      refreshProcesses();
    }
  });
}

async function initApp() {
  if (state.ready) return;
  state.ready = true;
  initRamMatrix();
  wireEvents();
  wireUpgradeSuiteEvents();
  wirePowerToolsEvents();
  startHeroParticles();
  startNetTrafficParticles();
  requestAnimationFrame(() => {
    moveDockIndicator();
    syncAllSegSliders();
  });
  await refreshDashboard();
  await refreshProcesses();
  refreshTelemetryBundle();
  requestAnimationFrame(() => {
    moveDockIndicator();
    syncAllSegSliders();
    updateProcScrollMasks();
  });
  setInterval(refreshDashboard, 1800);
  setInterval(() => {
    if (state.activeTab === "processes" || state.activeTab === "tools") {
      refreshProcesses();
    }
    if (state.activeTab === "tools" && state.activeSubtab === "hardware") {
      refreshTelemetryBundle();
    }
  }, 3000);
}

// ---------------------------------------------------------------------------
// 27-Feature Upgrade Suite Controllers
// ---------------------------------------------------------------------------

function renderStandbyWaterfall(byPrio) {
  const host = document.getElementById("standbyWaterfall");
  const totEl = document.getElementById("waterfallTotal");
  if (!host || !Array.isArray(byPrio)) return;
  const arr = byPrio.slice(0, 8);
  const sum = arr.reduce((a, b) => a + Number(b || 0), 0);
  const maxVal = Math.max(1, ...arr.map((v) => Number(v || 0)));
  if (totEl) totEl.textContent = fmtBytes(sum);

  const cols = host.querySelectorAll(".wf-col");
  if (cols.length === 8) {
    arr.forEach((bytes, i) => {
      const h = Math.max(5, Math.round((Number(bytes || 0) / maxVal) * 100));
      const fill = cols[i].querySelector(".wf-bar-fill");
      if (fill) fill.style.height = `${h}%`;
      cols[i].title = `Priority ${i}: ${fmtBytes(bytes)} — Click to purge P0..P${i}`;
    });
    return;
  }

  host.innerHTML = arr
    .map((bytes, i) => {
      const h = Math.max(5, Math.round((Number(bytes || 0) / maxVal) * 100));
      return `
        <div class="wf-col" data-prio="${i}" title="Priority ${i}: ${fmtBytes(bytes)} — Click to purge P0..P${i}">
          <div class="wf-track"><div class="wf-bar-fill" style="height:${h}%"></div></div>
          <span class="wf-lbl">P${i}</span>
        </div>`;
    })
    .join("");
}

async function refreshTelemetryBundle() {
  try {
    const tb = await api().get_telemetry_bundle();
    state.telemetryBundle = tb;
    renderTelemetryBundle(tb);
  } catch {
    // non-fatal
  }
}

function renderTelemetryBundle(tb) {
  if (!tb) return;

  // 1. Per-Core CPU Equalizer
  const eqHost = document.getElementById("cpuCoreEqualizer");
  const eqSum = document.getElementById("cpuEqSummary");
  if (tb.cpu_cores && eqHost) {
    const cores = tb.cpu_cores.cores || [];
    if (eqSum) {
      eqSum.textContent = `${tb.cpu_cores.logical_cores} Threads • ${tb.cpu_cores.avg_load_pct.toFixed(0)}% • ${tb.cpu_cores.avg_mhz || "--"} MHz`;
    }
    const existing = eqHost.querySelectorAll(".cpu-eq-col");
    if (existing.length === cores.length && cores.length > 0) {
      cores.forEach((c, i) => {
        const fill = existing[i].querySelector(".cpu-eq-fill");
        const pctEl = existing[i].querySelector(".cpu-eq-pct");
        if (fill) {
          fill.style.height = `${Math.max(4, Math.round(c.load_pct))}%`;
          fill.className = `cpu-eq-fill ${c.load_pct >= 80 ? "eq-hot" : c.load_pct >= 45 ? "eq-mid" : ""}`;
        }
        if (pctEl) pctEl.textContent = `${Math.round(c.load_pct)}`;
        existing[i].title = `Core #${c.core_id}: ${c.load_pct}% @ ${c.current_mhz}/${c.max_mhz} MHz`;
      });
    } else if (cores.length > 0) {
      eqHost.innerHTML = cores
        .map(
          (c) => `
          <div class="cpu-eq-col" title="Core #${c.core_id}: ${c.load_pct}% @ ${c.current_mhz}/${c.max_mhz} MHz">
            <span class="cpu-eq-pct">${Math.round(c.load_pct)}</span>
            <div class="cpu-eq-track">
              <div class="cpu-eq-fill ${c.load_pct >= 80 ? "eq-hot" : c.load_pct >= 45 ? "eq-mid" : ""}" style="height:${Math.max(4, Math.round(c.load_pct))}%"></div>
            </div>
            <span class="cpu-eq-lbl">C${c.core_id}</span>
          </div>`
        )
        .join("");
    }
  }

  // 2. CPU Package Power (RAPL / EMI) & ACPI Safety Note
  const pwr = tb.cpu_power;
  const pwrPill = document.getElementById("hwPowerPill");
  const pwrDetail = document.getElementById("hwRaplDetail");
  if (pwr) {
    if (pwrPill) {
      pwrPill.textContent = pwr.package_w != null ? `${pwr.package_w.toFixed(1)} W` : "RAPL N/A";
    }
    if (pwrDetail) {
      const parts = [];
      if (pwr.package_w != null) parts.push(`Pkg ${pwr.package_w.toFixed(1)}W`);
      if (pwr.cores_w != null) parts.push(`Core ${pwr.cores_w.toFixed(1)}W`);
      if (pwr.graphics_w != null) parts.push(`iGPU ${pwr.graphics_w.toFixed(1)}W`);
      if (pwr.dram_w != null) parts.push(`DRAM ${pwr.dram_w.toFixed(1)}W`);
      pwrDetail.textContent = parts.length ? parts.join(" • ") : pwr.source || "Unavailable";
    }
  }
  const noteEl = document.getElementById("thermalZoneNote");
  if (noteEl && tb.thermal_zone_note) noteEl.textContent = tb.thermal_zone_note;

  // 3. Animated Disk Space Rings (C:, D:, E:)
  const ringsHost = document.getElementById("driveRingsGrid");
  if (ringsHost && Array.isArray(tb.drives)) {
    const circ = 2 * Math.PI * 18;
    ringsHost.innerHTML = tb.drives
      .map((d) => {
        const dashOff = circ * (1 - Math.min(100, d.used_pct) / 100);
        const stroke = d.low_space ? "#ef4444" : d.used_pct >= 75 ? "#f59e0b" : "#10b981";
        return `
          <div class="drive-ring-card ${d.low_space ? "drive-low-pulse" : ""}">
            <svg class="drive-ring-svg" viewBox="0 0 44 44" aria-hidden="true">
              <circle class="drive-ring-bg" cx="22" cy="22" r="18"></circle>
              <circle class="drive-ring-fill" cx="22" cy="22" r="18" stroke="${stroke}" stroke-dasharray="${circ.toFixed(1)}" stroke-dashoffset="${dashOff.toFixed(1)}"></circle>
            </svg>
            <div class="drive-ring-meta">
              <strong>${esc(d.letter)} ${esc(d.label)}</strong>
              <span>${d.used_pct.toFixed(0)}% used • ${fmtBytes(d.free_bytes)} free</span>
              <span>${fmtBytes(d.used_bytes)} / ${fmtBytes(d.total_bytes)}</span>
            </div>
          </div>`;
      })
      .join("");
  }

  // 4. SSD / NVMe SMART Health & Temperature
  const smartHost = document.getElementById("smartDiskList");
  if (smartHost && Array.isArray(tb.smart_disks)) {
    smartHost.innerHTML = tb.smart_disks.length
      ? tb.smart_disks
          .map((dk) => {
            const tempStr = dk.temp_c != null ? `${dk.temp_c}°C` : "Temp N/A";
            const wearStr = dk.wear_pct != null ? ` • Wear ${dk.wear_pct}%` : "";
            const trimStr = dk.trim_enabled === true ? " • TRIM On" : dk.trim_enabled === false ? " • TRIM Off" : "";
            const pillCls = dk.health_status === "Healthy" ? "pill-mint" : "pill-rose";
            return `
              <div class="smart-disk-item">
                <div style="min-width:0">
                  <div style="font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(dk.model)}</div>
                  <div class="mono" style="font-size:10.5px;color:var(--text-muted)">${esc(dk.bus_type)} ${dk.solid_state ? "SSD" : "HDD"}${trimStr}${wearStr}</div>
                </div>
                <div style="display:flex;align-items:center;gap:6px;flex-shrink:0">
                  <span class="mono" style="font-weight:700">${tempStr}</span>
                  <span class="status-pill ${pillCls}" style="padding:2px 7px;font-size:10px">${esc(dk.health_status)}</span>
                </div>
              </div>`;
          })
          .join("")
      : `<div class="empty-cell">No SMART physical drives accessible (run as Admin for NVMe/ATA sensors).</div>`;
  }
}

async function scanTcpConnections() {
  const host = document.getElementById("netPeekList");
  const sub = document.getElementById("netPeekSub");
  if (!host) return;
  host.innerHTML = skeletonHtml(4);
  try {
    const list = await api().get_tcp_connections();
    state.tcpConnections = list || [];
    if (sub) sub.textContent = `${state.tcpConnections.length} IPv4 TCP sockets • Click Drop to close with SetTcpEntry`;
    renderTcpConnections();
  } catch (err) {
    host.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  }
}

function renderTcpConnections() {
  const host = document.getElementById("netPeekList");
  if (!host) return;
  const q = (document.getElementById("tcpSearchInput")?.value || "").trim().toLowerCase();
  const filtered = (state.tcpConnections || []).filter((c) => {
    if (!q) return true;
    return (
      c.process_name.toLowerCase().includes(q) ||
      String(c.pid).includes(q) ||
      String(c.local_port).includes(q) ||
      String(c.remote_port).includes(q) ||
      c.remote_ip.includes(q)
    );
  });
  if (!filtered.length) {
    host.innerHTML = `<div class="empty-cell">No matching TCP sockets found.</div>`;
    return;
  }
  // Count sockets per PID for Per-Process Network Socket Alert Guard
  const pidCounts = new Map();
  for (const c of state.tcpConnections || []) {
    pidCounts.set(c.pid, (pidCounts.get(c.pid) || 0) + 1);
  }
  const alertThresh = state.config?.autopilot?.net_alert_socket_threshold || 25;

  host.innerHTML = filtered
    .slice(0, 80)
    .map((c) => {
      const pcnt = pidCounts.get(c.pid) || 1;
      const isAlert = pcnt >= alertThresh;
      return `
      <div class="proc-row ${isAlert ? "ghost-row-high" : ""}" style="grid-template-columns:minmax(0,1fr) auto auto;padding:7px 10px">
        <div style="min-width:0">
          <div style="font-weight:600;font-size:12px;display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            <span>${esc(c.process_name)}</span>
            <span class="mono" style="color:var(--text-muted)">PID ${c.pid}</span>
            ${isAlert ? `<span class="tag-hung">High Net (${pcnt} sock)</span>` : ""}
          </div>
          <div class="mono" style="font-size:10.5px;color:var(--text-muted)">${esc(c.local_ip)}:${c.local_port} &rarr; ${esc(c.remote_ip)}:${c.remote_port}</div>
        </div>
        <span class="status-pill ${c.state === "ESTABLISHED" ? "pill-mint" : "pill-lavender"}" style="font-size:10px;padding:2px 7px">${esc(c.state)}</span>
        <div class="row-actions">
          ${isAlert ? `<button class="pill-action btn-xs" data-act="eco" data-pid="${c.pid}" data-name="${esc(c.process_name)}" type="button" title="Throttle with EcoQoS">Throttle</button>` : ""}
          ${c.state === "ESTABLISHED" ? `<button class="pill-action pill-action-danger btn-xs" data-kill-tcp="1" data-lip="${esc(c.local_ip)}" data-lport="${c.local_port}" data-rip="${esc(c.remote_ip)}" data-rport="${c.remote_port}" type="button">Drop</button>` : ""}
        </div>
      </div>`;
    })
    .join("");
}

async function scanFileLockers() {
  const inp = document.getElementById("fileLockInput");
  const host = document.getElementById("fileLockList");
  const sub = document.getElementById("fileLockSub");
  if (!inp || !host) return;
  const target = inp.value.trim();
  if (!target) {
    showToast("Masukkan path file atau folder terlebih dahulu.");
    return;
  }
  host.innerHTML = skeletonHtml(3);
  try {
    const rep = await api().find_file_lockers(target);
    if (sub) sub.textContent = rep.detail || "";
    if (!rep.lockers || !rep.lockers.length) {
      host.innerHTML = `<div class="empty-cell">${esc(rep.detail || "No processes locking this target.")}</div>`;
      return;
    }
    host.innerHTML = rep.lockers
      .map(
        (l) => `
        <div class="proc-row" style="grid-template-columns:minmax(0,1fr) auto;padding:8px 10px">
          <div>
            <div style="font-weight:600;font-size:12px">${esc(l.app_name || `PID ${l.pid}`)} <span class="tag-net">${esc(l.kind)}</span></div>
            <div class="mono" style="font-size:10.5px;color:var(--text-muted)">PID ${l.pid}${l.service_name ? ` • Service: ${esc(l.service_name)}` : ""}</div>
          </div>
          <div class="row-actions">
            <button class="pill-action pill-action-danger btn-xs" data-birth-kill="${l.pid}" data-birth-ms="${l.create_time_ms || 0}" data-name="${esc(l.app_name)}" type="button">Kill Locker</button>
          </div>
        </div>`
      )
      .join("");
  } catch (err) {
    host.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  }
}

function renderProcessRules(rules) {
  const host = document.getElementById("processRuleList");
  if (!host) return;
  if (!rules || !rules.length) {
    host.innerHTML = `<span class="node-sub">No persistent spawn rules yet.</span>`;
    return;
  }
  host.innerHTML = rules
    .map((r) => {
      const parts = [];
      if (r.priority) parts.push(r.priority);
      if (r.eco_qos === true) parts.push("EcoQoS");
      if (r.eco_qos === false) parts.push("No-Eco");
      return `
        <span class="chip mono">
          ${esc(r.name)} (${esc(parts.join(" + ") || "Active")})
          <button data-remove-rule="${esc(r.name)}" type="button" title="Remove rule">&times;</button>
        </span>`;
    })
    .join("");
}

function wireUpgradeSuiteEvents() {
  // Standby Priority Waterfall click-to-purge
  document.getElementById("standbyWaterfall")?.addEventListener("click", async (e) => {
    const col = e.target.closest(".wf-col");
    if (!col) return;
    const prio = Number(col.dataset.prio || 0);
    try {
      await api().purge_standby_level(prio);
      triggerCleanWave();
      showToast(`Purged Standby Priority 0..${prio}`);
      await refreshDashboard();
    } catch (err) {
      showToast(err.message);
    }
  });

  // Interactive Hover Preview Card on 2D Memory Map
  const hoverCard = document.getElementById("treemapHoverCard");
  if (hoverCard) {
    document.addEventListener("mousemove", (e) => {
      const tile = e.target.closest(".tm-tile");
      if (!tile) {
        hoverCard.classList.remove("visible");
        return;
      }
      const name = tile.dataset.name;
      const grp = state.groups.find((g) => g.name === name);
      if (!grp) {
        hoverCard.classList.remove("visible");
        return;
      }
      const total = Math.max(1, state.snapshot?.physical_total || 1);
      const pct = ((grp.working_set / total) * 100).toFixed(1);
      hoverCard.innerHTML = `
        <div class="tm-hover-title">${esc(grp.name)} (${grp.count} proc)</div>
        <div class="tm-hover-grid">
          <span>Working Set</span><strong>${fmtBytes(grp.working_set)}</strong>
          <span>Private RAM</span><strong>${fmtBytes(grp.private_bytes)}</strong>
          <span>Physical Share</span><strong>${pct}%</strong>
          <span>Net Sockets</span><strong>${(grp.tcp_count || 0) + (grp.udp_count || 0)}</strong>
        </div>
        <div style="margin-top:6px;font-size:10px;color:var(--accent,#ff4d1a);font-weight:600">Click tile to Trim Working Set</div>`;
      const x = Math.min(window.innerWidth - 250, e.clientX + 16);
      const y = Math.min(window.innerHeight - 135, e.clientY + 14);
      hoverCard.style.left = `${x}px`;
      hoverCard.style.top = `${y}px`;
      hoverCard.classList.add("visible");
    });
  }

  // Process Tree Collapsible Branch Toggle
  document.getElementById("procList")?.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-tree-toggle]");
    if (!btn) return;
    e.stopPropagation();
    const pid = Number(btn.dataset.treeToggle);
    if (state.collapsedTreePids.has(pid)) state.collapsedTreePids.delete(pid);
    else state.collapsedTreePids.add(pid);
    renderProcesses();
  });

  // Service Status Morph Transition visual feedback
  document.getElementById("servicesList")?.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-svc-act], [data-svc-start]");
    const row = btn?.closest(".proc-row");
    if (row) row.classList.add("svc-morphing");
  });

  // TCP Killer & Port Search
  const btnNet = document.getElementById("btnScanNetPeek");
  if (btnNet) {
    btnNet.onclick = scanTcpConnections;
  }
  document.getElementById("tcpSearchInput")?.addEventListener("input", renderTcpConnections);
  document.getElementById("netPeekList")?.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-kill-tcp]");
    if (!btn) return;
    btn.disabled = true;
    try {
      const res = await api().kill_tcp({
        local_ip: btn.dataset.lip,
        local_port: Number(btn.dataset.lport),
        remote_ip: btn.dataset.rip,
        remote_port: Number(btn.dataset.rport),
      });
      showToast(res.detail || "Socket disconnected");
      await scanTcpConnections();
    } catch (err) {
      showToast(err.message);
      btn.disabled = false;
    }
  });

  // File Locker Hunter
  document.getElementById("btnScanFileLock")?.addEventListener("click", scanFileLockers);
  document.getElementById("fileLockInput")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") scanFileLockers();
  });

  // ProcessBirthMs Verified Kill (File Lockers + Resource Leaks)
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-birth-kill]");
    if (!btn) return;
    const pid = Number(btn.dataset.birthKill);
    const birthMs = Number(btn.dataset.birthMs || 0);
    btn.disabled = true;
    try {
      await api().verify_birth_kill(pid, birthMs || null);
      showToast(`Terminated PID ${pid} (ProcessBirthMs verified)`);
      await refreshProcesses();
      if (document.getElementById("fileLockInput")?.value.trim()) {
        await scanFileLockers();
      }
    } catch (err) {
      showToast(err.message);
      btn.disabled = false;
    }
  });

  // Windows Update, Delivery Optimization & WinSxS Temp Cleaner
  const runWinTemp = async (includeWinsxs, btn) => {
    if (!btn) return;
    btn.disabled = true;
    try {
      const res = await api().clean_win_temp(includeWinsxs);
      triggerCleanWave();
      showToast(res.detail || "Windows Temp cleaned");
      await refreshTelemetryBundle();
    } catch (err) {
      showToast(err.message);
    } finally {
      btn.disabled = false;
    }
  };
  document.getElementById("btnCleanWinTemp")?.addEventListener("click", (e) => runWinTemp(false, e.currentTarget));
  document.getElementById("btnCleanWinSxS")?.addEventListener("click", (e) => runWinTemp(true, e.currentTarget));

  // Persistent Process Rules Engine
  document.getElementById("btnAddRule")?.addEventListener("click", async () => {
    const name = (document.getElementById("ruleAppInp")?.value || "").trim();
    const prio = document.getElementById("rulePrioInp")?.value || "";
    const ecoVal = document.getElementById("ruleEcoInp")?.value || "";
    if (!name) {
      showToast("Enter process name (e.g. ffmpeg.exe)");
      return;
    }
    const rule = {
      name,
      enabled: true,
      priority: prio || null,
      eco_qos: ecoVal === "on" ? true : ecoVal === "off" ? false : null,
    };
    try {
      const res = await api().add_process_rule(rule);
      document.getElementById("ruleAppInp").value = "";
      renderProcessRules(res.rules || []);
      showToast(`Rule saved for ${name}`);
    } catch (err) {
      showToast(err.message);
    }
  });
  document.getElementById("processRuleList")?.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-remove-rule]");
    if (!btn) return;
    try {
      const res = await api().remove_process_rule(btn.dataset.removeRule);
      renderProcessRules(res.rules || []);
      showToast(`Removed rule ${btn.dataset.removeRule}`);
    } catch (err) {
      showToast(err.message);
    }
  });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initApp);
} else {
  initApp();
}


// ---------------------------------------------------------------------------
// 18-Feature Power Tools & 60FPS Interactive Canvas Controllers
// ---------------------------------------------------------------------------

function renderStartupBootTimeline(apps) {
  const host = document.getElementById("startupBootTimeline");
  if (!host) return;
  const enabled = (apps || []).filter((a) => a.enabled);
  if (!enabled.length) {
    host.innerHTML = `<div class="waterfall-head"><span>Startup Boot Impact Timeline</span><span class="mono">0 enabled</span></div>`;
    return;
  }
  const scoreOf = (a) => {
    const base = a.impact === "High" ? 10 : a.impact === "Medium" ? 5 : 2;
    const ramW = Math.min(12, Math.round((a.working_set || 0) / (60 * 1024 * 1024)));
    return base + ramW;
  };
  const scored = enabled
    .map((a) => ({ name: a.name, score: scoreOf(a), impact: a.impact }))
    .sort((a, b) => b.score - a.score)
    .slice(0, 10);
  const total = Math.max(1, scored.reduce((s, x) => s + x.score, 0));
  const estSecs = (total * 0.14).toFixed(1);
  const colors = ["#ef4444", "#f97316", "#f59e0b", "#10b981", "#0ea5e9", "#6366f1", "#8b5cf6", "#ec4899"];
  const segs = scored
    .map((x, i) => {
      const pct = ((x.score / total) * 100).toFixed(1);
      return `<div class="boot-bar-seg" style="width:${pct}%;background:${colors[i % colors.length]}" title="${esc(x.name)} (${x.impact} • ~${pct}% boot share)"></div>`;
    })
    .join("");
  host.innerHTML = `
    <div class="waterfall-head">
      <span>Startup Boot Impact Timeline (${enabled.length} enabled)</span>
      <span class="mono">Est. ~${estSecs}s boot load</span>
    </div>
    <div class="boot-bar-track">${segs}</div>`;
}

function renderProcessDepGraph(res, procName) {
  const canvas = document.getElementById("procDepGraph");
  if (!canvas) return;
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  const w = canvas.clientWidth || 380;
  const h = 175;
  canvas.width = w * dpr;
  canvas.height = h * dpr;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  ctx.scale(dpr, dpr);

  const isDark = document.documentElement.getAttribute("data-theme") === "dark";
  const txtCol = isDark ? "#e2e8f0" : "#18181b";
  const lineCol = isDark ? "rgba(148,163,184,0.35)" : "rgba(71,85,105,0.28)";

  const cx = w * 0.45;
  const cy = h * 0.5;
  const nodes = [];
  // Parent node
  if (res.parent_pid > 0) {
    nodes.push({ x: 64, y: cy, label: res.parent_name || `PID ${res.parent_pid}`, color: "#6366f1", kind: "parent" });
  }
  // Top 4 loaded DLLs / modules
  const topFiles = (res.files || []).slice(0, 4);
  topFiles.forEach((f, i) => {
    const angle = -0.8 + i * 0.52;
    nodes.push({
      x: Math.min(w - 66, cx + Math.cos(angle) * 128),
      y: Math.max(24, Math.min(h - 24, cy + Math.sin(angle) * 68)),
      label: f.name.length > 16 ? f.name.slice(0, 15) + "…" : f.name,
      color: "#10b981",
      kind: "dll",
    });
  });

  // Draw links
  ctx.lineWidth = 1.5;
  ctx.strokeStyle = lineCol;
  nodes.forEach((n) => {
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.lineTo(n.x, n.y);
    ctx.stroke();
  });

  // Draw satellite nodes
  ctx.font = "600 10px ui-monospace, Consolas, monospace";
  ctx.textAlign = "center";
  nodes.forEach((n) => {
    ctx.fillStyle = n.color;
    ctx.beginPath();
    ctx.arc(n.x, n.y, 7, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = txtCol;
    ctx.fillText(n.label, n.x, n.y + 18);
  });

  // Center Target Process node
  ctx.fillStyle = "#ff4d1a";
  ctx.beginPath();
  ctx.arc(cx, cy, 13, 0, Math.PI * 2);
  ctx.fill();
  ctx.fillStyle = "#fff";
  ctx.font = "700 9px ui-monospace, Consolas, monospace";
  ctx.fillText(String(res.pid), cx, cy + 3);
  ctx.fillStyle = txtCol;
  ctx.font = "700 11px system-ui, sans-serif";
  ctx.fillText(procName || `PID ${res.pid}`, cx, cy + 26);
}

function startNetTrafficParticles() {
  const canvas = document.getElementById("netParticleCanvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const particles = Array.from({ length: 28 }, (_, i) => ({
    x: (i / 28) * 600,
    y: 8 + (i * 17) % 28,
    dir: i % 2 === 0 ? 1 : -1,
    speed: 0.7 + (i % 5) * 0.35,
    r: 1.6 + (i % 3) * 0.5,
  }));

  const tick = () => {
    if (state.activeTab === "tools" && state.activeSubtab === "forensics" && !state.hudMode) {
      const w = canvas.clientWidth || 500;
      const h = 44;
      if (canvas.width !== w) canvas.width = w;
      ctx.clearRect(0, 0, w, h);

      const activeSockets = (state.tcpConnections || []).filter((c) => c.state === "ESTABLISHED").length;
      const speedMul = Math.min(3.2, 0.7 + activeSockets * 0.06);

      for (const p of particles) {
        p.x += p.dir * p.speed * speedMul;
        if (p.x > w + 6) p.x = -6;
        if (p.x < -6) p.x = w + 6;
        ctx.fillStyle = p.dir > 0 ? "rgba(14, 165, 233, 0.85)" : "rgba(16, 185, 129, 0.85)";
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.fillStyle = "rgba(148,163,184,0.75)";
      ctx.font = "600 9.5px ui-monospace, Consolas, monospace";
      ctx.fillText(`TX (Cyan) / RX (Emerald) • ${activeSockets} Established Sockets`, 8, 13);
    }
    requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
}

function renderMacros(macros) {
  const host = document.getElementById("macroList");
  if (!host) return;
  if (!macros || !macros.length) {
    host.innerHTML = `<span class="node-sub">No custom macros saved yet.</span>`;
    return;
  }
  host.innerHTML = macros
    .map(
      (m) => `
      <span class="chip mono" style="gap:6px">
        <button data-run-macro="${esc(m.name)}" type="button" style="font-weight:700;color:var(--accent,#ff4d1a)" title="Run Macro">&#9654; ${esc(m.name)}</button>
        <span style="opacity:0.7">(${m.steps.length})</span>
        <button data-del-macro="${esc(m.name)}" type="button" title="Delete">&times;</button>
      </span>`
    )
    .join("");
}

function updateProcBatchBar() {
  const bar = document.getElementById("procBatchBar");
  const cnt = document.getElementById("procBatchCount");
  if (!bar || !cnt) return;
  const n = state.selectedPids.size;
  cnt.textContent = n;
  bar.hidden = n === 0;
}

function updateStartupBatchBar() {
  const bar = document.getElementById("startupBatchBar");
  const cnt = document.getElementById("stBatchCount");
  if (!bar || !cnt) return;
  const n = state.selectedStartup.size;
  cnt.textContent = n;
  bar.hidden = n === 0;
}

function wirePowerToolsEvents() {
  // 1. Floating Mini HUD Overlay toggle & drag
  const setHud = async (on) => {
    state.hudMode = on;
    document.body.classList.toggle("hud-mode", on);
    await api().set_hud_mode(on);
  };
  document.getElementById("btnHudToggle")?.addEventListener("click", () => setHud(true));
  document.getElementById("btnHudExpand")?.addEventListener("click", () => setHud(false));
  document.getElementById("btnHudClean")?.addEventListener("click", () => runEmptyAction("smart_clean"));
  document.getElementById("hudDragHandle")?.addEventListener("mousedown", (e) => {
    if (e.button === 0) api().hud_drag();
  });

  // 2. Multi-Select Batch Actions (Processes)
  document.getElementById("procList")?.addEventListener("change", (e) => {
    const chk = e.target.closest("[data-batch-pid]");
    if (!chk) return;
    const pid = Number(chk.dataset.batchPid);
    if (chk.checked) state.selectedPids.add(pid);
    else state.selectedPids.delete(pid);
    updateProcBatchBar();
  });
  const runProcBatch = async (fn, label) => {
    const pids = Array.from(state.selectedPids);
    if (!pids.length) return;
    let ok = 0;
    for (const pid of pids) {
      try {
        await fn(pid);
        ok++;
      } catch {}
    }
    state.selectedPids.clear();
    updateProcBatchBar();
    showToast(`${label}: ${ok}/${pids.length} processes`);
    await refreshProcesses();
  };
  document.getElementById("btnBatchTrim")?.addEventListener("click", () => runProcBatch((p) => api().trim_process(p), "Batch Trim"));
  document.getElementById("btnBatchEco")?.addEventListener("click", () => runProcBatch((p) => api().toggle_eco_mode(p, true), "Batch EcoQoS"));
  document.getElementById("btnBatchFreeze")?.addEventListener("click", () => runProcBatch((p) => api().freeze_process(p, true), "Batch Freeze"));
  document.getElementById("btnBatchKill")?.addEventListener("click", () => runProcBatch((p) => api().terminate_process(p), "Batch Kill"));
  document.getElementById("btnBatchClear")?.addEventListener("click", () => {
    state.selectedPids.clear();
    updateProcBatchBar();
    renderProcesses();
  });

  // 3. Multi-Select Batch Actions (Startup) + Backup & Restore
  document.getElementById("startupAppsList")?.addEventListener("change", (e) => {
    const chk = e.target.closest("[data-st-batch]");
    if (!chk) return;
    const key = chk.dataset.stBatch;
    if (chk.checked) state.selectedStartup.set(key, true);
    else state.selectedStartup.delete(key);
    updateStartupBatchBar();
  });
  const runStBatch = async (enable) => {
    const keys = Array.from(state.selectedStartup.keys());
    let ok = 0;
    for (const k of keys) {
      const [src, ...rest] = k.split("||");
      const name = rest.join("||");
      try {
        await api().toggle_startup_app(src, name, enable);
        ok++;
      } catch {}
    }
    state.selectedStartup.clear();
    updateStartupBatchBar();
    showToast(`Batch ${enable ? "Enable" : "Disable"}: ${ok}/${keys.length} items`);
    await refreshStartupApps();
  };
  document.getElementById("btnStBatchDisable")?.addEventListener("click", () => runStBatch(false));
  document.getElementById("btnStBatchEnable")?.addEventListener("click", () => runStBatch(true));
  document.getElementById("btnStBatchClear")?.addEventListener("click", () => {
    state.selectedStartup.clear();
    updateStartupBatchBar();
    renderStartupApps();
  });
  document.getElementById("btnStartupBackup")?.addEventListener("click", async () => {
    try {
      const res = await api().backup_startup();
      showToast(`Backed up ${res.snapshot?.count || 0} startup states.`);
    } catch (err) {
      showToast(err.message);
    }
  });
  document.getElementById("btnStartupRestore")?.addEventListener("click", async () => {
    try {
      const res = await api().restore_startup();
      showToast(res.detail || "Startup snapshot restored.");
      await refreshStartupApps();
    } catch (err) {
      showToast(err.message);
    }
  });

  // 4. Multi-Server Ping & Quick Network Reset
  document.getElementById("btnMultiPing")?.addEventListener("click", async () => {
    const host = document.getElementById("multiPingStrip");
    if (host) host.innerHTML = `<div class="empty-cell">Pinging 4 servers...</div>`;
    try {
      const list = await api().get_multi_ping();
      if (host) {
        host.innerHTML = (list || [])
          .map(
            (p) => `
            <div class="ping-card mono">
              <span>${esc(p.label)}</span>
              <strong class="${p.status === "good" ? "ping-good" : p.status === "warn" ? "ping-warn" : "ping-high"}">${p.rtt_ms != null ? `${p.rtt_ms} ms` : "Timeout"}</strong>
            </div>`
          )
          .join("");
      }
    } catch (err) {
      showToast(err.message);
    }
  });
  document.getElementById("btnNetQuickReset")?.addEventListener("click", async () => {
    try {
      const res = await api().net_quick_reset();
      showToast(res.detail || "Network stack refreshed.");
    } catch (err) {
      showToast(err.message);
    }
  });

  // 5. Prefetch & SysMain Analyzer + Purge
  document.getElementById("btnScanPrefetch")?.addEventListener("click", async () => {
    const host = document.getElementById("prefetchList");
    const sub = document.getElementById("prefetchSub");
    if (host) host.innerHTML = skeletonHtml(3);
    try {
      const r = await api().get_prefetch();
      if (sub) sub.textContent = `${r.file_count} .pf files (${fmtBytes(r.total_bytes)}) • SysMain: ${r.sysmain_state} (${r.sysmain_start_type})`;
      if (host) {
        host.innerHTML = (r.top_files || []).length
          ? r.top_files
              .map(
                (f) => `<div class="proc-row" style="grid-template-columns:1fr auto;padding:6px 10px"><span class="mono" style="font-size:11px">${esc(f.name)}</span><strong class="mono">${fmtBytes(f.size_bytes)}</strong></div>`
              )
              .join("")
          : `<div class="empty-cell">Prefetch folder empty or Admin required.</div>`;
      }
    } catch (err) {
      if (host) host.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
    }
  });
  document.getElementById("btnPurgePrefetch")?.addEventListener("click", async () => {
    try {
      const res = await api().purge_prefetch();
      showToast(res.detail || "Prefetch purged.");
      document.getElementById("btnScanPrefetch")?.click();
    } catch (err) {
      showToast(err.message);
    }
  });

  // 6. Hosts File & DNS Hijack Guard + RunOnce/Winlogon/IFEO Persistence
  document.getElementById("btnScanHostsGuard")?.addEventListener("click", async () => {
    const host = document.getElementById("hostsGuardList");
    const sub = document.getElementById("hostsGuardSub");
    if (host) host.innerHTML = skeletonHtml(3);
    try {
      const [hg, pers] = await Promise.all([api().get_hosts_guard(), api().get_persistence_scan()]);
      if (sub) sub.textContent = `Hosts: ${hg.total_entries} (${hg.suspicious_count} flagged) • Persistence hooks: ${(pers || []).length}`;
      const rows = [];
      (pers || []).forEach((p) => {
        rows.push(`<div class="proc-row" style="grid-template-columns:1fr auto;padding:7px 10px"><div><div style="font-weight:600;font-size:11.5px">${esc(p.key)}</div><div class="mono" style="font-size:10.5px;color:var(--text-muted)">${esc(p.value)} — ${esc(p.reason)}</div></div><span class="${p.risk === "High" ? "tag-hung" : "tag-ecore"}">${esc(p.source)}</span></div>`);
      });
      (hg.entries || []).slice(0, 20).forEach((h) => {
        rows.push(`<div class="proc-row" style="grid-template-columns:1fr auto;padding:7px 10px"><div><div class="mono" style="font-size:11.5px;font-weight:600">${esc(h.ip)} &rarr; ${esc(h.host)}</div>${h.reason ? `<div style="font-size:10.5px;color:var(--rose)">${esc(h.reason)}</div>` : ""}</div><span class="${h.suspicious ? "tag-hung" : "tag-guard"}">${h.suspicious ? "Hijack?" : "Hosts"}</span></div>`);
      });
      if (host) host.innerHTML = rows.length ? rows.join("") : `<div class="empty-cell">All clean — zero suspicious Hosts redirects or RunOnce/Winlogon/IFEO hijacks!</div>`;
    } catch (err) {
      if (host) host.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
    }
  });

  // 7. App Crash & Hang History Log
  document.getElementById("btnScanCrashLog")?.addEventListener("click", async () => {
    const host = document.getElementById("crashLogList");
    if (host) host.innerHTML = skeletonHtml(3);
    try {
      const items = await api().get_crash_log();
      if (host) {
        host.innerHTML = (items || []).length
          ? items
              .map(
                (c) => `
                <div class="proc-row" style="grid-template-columns:1fr auto;padding:7px 10px">
                  <div>
                    <div style="font-weight:600;font-size:12px">${esc(c.app_name)} <span class="${c.kind === "Crash" ? "tag-hung" : "tag-ecore"}">${esc(c.kind)} (${c.event_id})</span></div>
                    <div class="mono" style="font-size:10.5px;color:var(--text-muted)">${esc(c.detail)}</div>
                  </div>
                  <span class="mono" style="font-size:10.5px;color:var(--text-muted)">${esc(c.time)}</span>
                </div>`
              )
              .join("")
          : `<div class="empty-cell">No recent App Crash (1000) or Hang (1002) events found!</div>`;
      }
    } catch (err) {
      if (host) host.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
    }
  });

  // 8. Hardware Health Report Exporter (HTML / Markdown)
  document.getElementById("btnExportHtmlReport")?.addEventListener("click", async () => {
    try {
      const res = await api().export_health_report("html");
      showToast(`HTML Health Report saved: ${res.path}`);
    } catch (err) {
      showToast(err.message);
    }
  });
  document.getElementById("btnExportMdReport")?.addEventListener("click", async () => {
    try {
      const res = await api().export_health_report("md");
      showToast(`Markdown Report saved: ${res.path}`);
    } catch (err) {
      showToast(err.message);
    }
  });

  // 9. Battery Wear Health Inspector & Instant Explorer Restart
  document.getElementById("btnBatteryWear")?.addEventListener("click", async () => {
    const txt = document.getElementById("batteryWearText");
    if (txt) txt.textContent = "Reading ACPI battery report...";
    try {
      const r = await api().get_battery_wear();
      if (txt) txt.textContent = r.detail || "No battery detected";
      showToast(r.detail || "Battery wear checked.");
    } catch (err) {
      showToast(err.message);
    }
  });
  document.getElementById("btnRestartExplorer")?.addEventListener("click", async () => {
    try {
      const res = await api().restart_explorer();
      showToast(res.detail || "Explorer.exe restarted.");
    } catch (err) {
      showToast(err.message);
    }
  });

  // 10. Custom Clean Macro Builder
  document.getElementById("btnSaveMacro")?.addEventListener("click", async () => {
    const name = (document.getElementById("macroNameInp")?.value || "").trim();
    const steps = Array.from(document.querySelectorAll("[data-macro-step]:checked")).map((c) => c.dataset.macroStep);
    if (!name || !steps.length) {
      showToast("Enter macro name and select at least 1 step.");
      return;
    }
    try {
      const res = await api().save_macro({ name, steps });
      document.getElementById("macroNameInp").value = "";
      renderMacros(res.macros || []);
      showToast(`Macro '${name}' saved (${steps.length} steps).`);
    } catch (err) {
      showToast(err.message);
    }
  });
  document.getElementById("macroList")?.addEventListener("click", async (e) => {
    const runBtn = e.target.closest("[data-run-macro]");
    if (runBtn) {
      try {
        const res = await api().run_macro(runBtn.dataset.runMacro);
        triggerCleanWave();
        showToast(res.detail || "Macro executed.");
        await refreshDashboard();
      } catch (err) {
        showToast(err.message);
      }
      return;
    }
    const delBtn = e.target.closest("[data-del-macro]");
    if (delBtn) {
      try {
        const res = await api().remove_macro(delBtn.dataset.delMacro);
        renderMacros(res.macros || []);
        showToast(`Deleted macro '${delBtn.dataset.delMacro}'.`);
      } catch (err) {
        showToast(err.message);
      }
    }
  });

  // 11. Portable Profile Sync & Theme Preset Importer
  document.getElementById("btnExportPreset")?.addEventListener("click", async () => {
    try {
      const res = await api().export_portable_config();
      const blob = new Blob([res.json], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "ramforge_preset.ramforge.json";
      a.click();
      URL.revokeObjectURL(url);
      showToast("Portable preset exported (.ramforge.json).");
    } catch (err) {
      showToast(err.message);
    }
  });
  const fileInp = document.getElementById("presetFileInput");
  document.getElementById("btnImportPreset")?.addEventListener("click", () => fileInp?.click());
  fileInp?.addEventListener("change", async () => {
    const f = fileInp.files?.[0];
    if (!f) return;
    try {
      const text = await f.text();
      await api().import_portable_config(text);
      showToast("Portable preset & theme imported!");
      await refreshDashboard();
    } catch (err) {
      showToast(err.message);
    } finally {
      fileInp.value = "";
    }
  });
}
