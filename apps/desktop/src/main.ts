// Strayport popover. Rendering only: every string shown here (project labels,
// paths, uptime, memory) is formatted by strayport-core, so it matches the CLI.

import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

interface Protection {
  level: "os" | "system" | "stale-only";
  reason: string;
  always_show: boolean;
}

interface ListenerView {
  port: number;
  address: string;
  process: string;
  pids: number[];
  command: string;
  project: string | null;
  framework: string | null;
  path: string | null;
  uptime: string | null;
  memory: string | null;
  system: boolean;
  accessible: boolean;
  owned: boolean;
  protection: Protection | null;
  locked: boolean;
  needs_typed_confirmation: boolean;
  started_from: string | null;
  stale: string[];
  summary: string;
}

interface Snapshot {
  listeners: ListenerView[];
  forgotten: number;
  forgotten_memory: string;
  forgotten_ports: number[];
  scan_ms: number;
}

interface PlannedKill {
  pid: number;
  name: string;
  role: "listener" | "child" | "launcher";
  ports: number[];
  project: string | null;
}

interface KillPlan {
  targets: PlannedKill[];
}

interface KillSummary {
  freed: number[];
  still_listening: number[];
  refused: string[];
}

interface Config {
  protect: unknown;
  kill: unknown;
  stale: { older_than: string };
  update: { check: boolean };
  notify: { forgotten: boolean; new_servers: boolean };
}

interface UpdateAvailable {
  version: string;
  notes: string | null;
}

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const listEl = $<HTMLElement>("list");
const summaryEl = $<HTMLElement>("summary");
const searchEl = $<HTMLInputElement>("search");
const forgottenEl = $<HTMLElement>("forgotten");
const settingsEl = $<HTMLElement>("settings");
const showSystemEl = $<HTMLInputElement>("show-system");
const toastEl = $<HTMLElement>("toast");
const updateEl = $<HTMLElement>("update");
const versionEl = $<HTMLElement>("version");

const state = {
  snapshot: null as Snapshot | null,
  armed: null as number | null, // port whose stop button awaits a second click
  armedTimer: 0,
  typing: null as number | null, // protected port awaiting typed confirmation
  open: new Set<number>(), // rows showing details
  busy: new Set<number>(),
  cleanup: null as KillPlan | null,
  cleaningUp: false,
  version: "",
  update: null as UpdateAvailable | null,
  updatePhase: "available" as "available" | "downloading" | "ready",
  updateProgress: "",
};

const DISMISSED_KEY = "strayport.dismissedUpdate";

const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

function toast(text: string, kind: "ok" | "error" | "" = "") {
  toastEl.textContent = text;
  toastEl.className = `toast ${kind}`;
  toastEl.hidden = false;
  window.clearTimeout(Number(toastEl.dataset.timer));
  toastEl.dataset.timer = String(window.setTimeout(() => (toastEl.hidden = true), 3200));
}

function visible(s: Snapshot): ListenerView[] {
  const q = searchEl.value.trim().toLowerCase();
  return s.listeners
    .filter((l) => showSystemEl.checked || !l.system || l.protection?.always_show)
    .filter((l) => {
      if (!q) return true;
      return [String(l.port), l.process, l.project ?? "", l.framework ?? "", l.path ?? "", l.command]
        .join(" ")
        .toLowerCase()
        .includes(q);
    });
}

function renderSummary(s: Snapshot) {
  const listening = s.listeners.filter((l) => !l.system).length;
  const parts = [`${listening} listening`];
  if (s.forgotten) parts.push(`<span class="warn">${s.forgotten} forgotten</span>`);
  parts.push(`scan ${s.scan_ms.toFixed(1)} ms`);
  summaryEl.innerHTML = parts.join(" · ");
}

function renderForgotten(s: Snapshot) {
  if (!s.forgotten) {
    forgottenEl.hidden = true;
    state.cleanup = null;
    return;
  }
  forgottenEl.hidden = false;
  const label = `Forgotten servers (${s.forgotten}) · ${esc(s.forgotten_memory)}`;
  if (!state.cleanup) {
    forgottenEl.innerHTML = `
      <div class="head">
        <div class="label">${label}<small>Orphaned, or idle with no clients for a while</small></div>
        <button class="btn primary" data-action="cleanup">Clean up</button>
      </div>`;
    return;
  }
  const items = state.cleanup.targets
    .map((t) => {
      if (t.role === "listener") {
        const project = t.project ? ` · ${esc(t.project)}` : "";
        return `<li>:${t.ports.join(" :")}  ${esc(t.name)} (pid ${t.pid})${project}</li>`;
      }
      const why = t.role === "child" ? "child process" : "started it";
      return `<li class="extra">${esc(t.name)} (pid ${t.pid}) · ${why}</li>`;
    })
    .join("");
  forgottenEl.innerHTML = `
    <div class="head"><div class="label">${label}</div></div>
    <ul class="plan">${items}</ul>
    <div class="actions">
      <button class="btn" data-action="cleanup-cancel">Cancel</button>
      <button class="btn danger" data-action="cleanup-confirm" ${state.cleaningUp ? "disabled" : ""}>
        ${state.cleaningUp ? "Stopping…" : `Stop ${state.cleanup.targets.length}`}
      </button>
    </div>`;
}

const LOCK_ICON = `<svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="7" width="10" height="7" rx="1.6"/><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2"/></svg>`;

function rowHtml(l: ListenerView): string {
  const classes = ["row"];
  if (l.needs_typed_confirmation || l.locked) classes.push("protected");
  if (state.open.has(l.port)) classes.push("open");

  const title = l.project
    ? `<span class="project">${esc(l.project)}</span>${l.framework ? `<span class="chip">${esc(l.framework)}</span>` : ""}`
    : `<span class="process">${esc(l.accessible ? l.process : `${l.process} (system)`)}</span>`;
  const tags = l.stale.map((t) => `<span class="tag">${esc(t)}</span>`).join("");

  const meta: string[] = [];
  if (l.protection?.always_show) meta.push(esc(l.protection.reason));
  else if (l.project) meta.push(l.path ? esc(l.path) : esc(l.process));
  else meta.push(`pid ${l.pids.join(", ")}`);
  if (l.uptime) meta.push(`up ${esc(l.uptime)}`);
  if (l.memory) meta.push(esc(l.memory));
  if (l.stale.length && l.started_from) meta.push(`from ${esc(l.started_from)}`);

  let stop: string;
  if (l.locked)
    stop = `<span class="lock" title="System service: Strayport never stops it" aria-label="Locked system service">${LOCK_ICON}</span>`;
  else if (state.busy.has(l.port)) stop = `<button class="stop busy" disabled>…</button>`;
  else if (state.armed === l.port) stop = `<button class="stop armed" data-action="stop" data-port="${l.port}">Stop</button>`;
  else
    stop = `<button class="stop" data-action="stop" data-port="${l.port}" title="${
      l.needs_typed_confirmation ? "Protected: type the port to stop" : "Stop"
    }" aria-label="Stop port ${l.port}">✕</button>`;

  let extra = "";
  if (state.typing === l.port) {
    extra += `<div class="confirm-port">Protected. Type ${l.port} to stop:
      <input data-confirm-port="${l.port}" inputmode="numeric" autocomplete="off" />
      <button class="btn" data-action="type-cancel">Cancel</button></div>`;
  }
  if (state.open.has(l.port)) {
    const rows = [
      `<div><b>${esc(l.summary)}</b></div>`,
      ...(l.started_from ? [`<div>Started from <b>${esc(l.started_from)}</b></div>`] : []),
      `<div>${esc(l.command)}</div>`,
      `<div>pid ${l.pids.join(", ")} · bound on ${esc(l.address)}${l.owned ? "" : " · another user"}</div>`,
    ];
    if (l.locked)
      rows.push(`<div class="reason">System service: Strayport never stops it. ${esc(l.protection?.reason ?? "")}</div>`);
    else if (l.protection) rows.push(`<div class="reason">${esc(l.protection.reason)}</div>`);
    if (l.stale.length)
      rows.push(`<div class="reason">Forgotten: ${l.stale.map(esc).join(", ")}. Clean up stops it with whatever started it.</div>`);
    extra += `<div class="details">${rows.join("")}</div>`;
  }

  return `<div class="${classes.join(" ")}" data-port="${l.port}">
    <div class="port">${l.port}</div>
    <div class="main"><div class="line1">${title}${tags}</div><div class="line2">${meta.join(" · ")}</div></div>
    ${stop}${extra}
  </div>`;
}

function renderList(s: Snapshot) {
  // Keep focus and caret in the typed-confirmation box across re-renders.
  const focused = document.activeElement as HTMLInputElement | null;
  const typingValue = focused?.dataset.confirmPort ? focused.value : null;

  const rows = visible(s);
  if (!rows.length) {
    listEl.innerHTML = searchEl.value
      ? `<div class="empty"><b>No matches</b>Nothing listening matches “${esc(searchEl.value)}”.</div>`
      : `<div class="empty"><b>All quiet</b>No dev servers are listening.</div>`;
    return;
  }
  listEl.innerHTML = rows.map(rowHtml).join("");

  if (typingValue !== null && state.typing !== null) {
    const input = listEl.querySelector<HTMLInputElement>(`[data-confirm-port="${state.typing}"]`);
    if (input) {
      input.value = typingValue;
      input.focus();
    }
  }
}

function render() {
  const s = state.snapshot;
  if (!s) return;
  renderSummary(s);
  renderForgotten(s);
  renderList(s);
}

async function stop(port: number, confirmedPorts: number[] = []) {
  state.busy.add(port);
  state.armed = null;
  state.typing = null;
  render();
  try {
    const result = await invoke<KillSummary>("kill", { ports: [port], tree: false, confirmedPorts });
    if (result.freed.includes(port)) toast(`Freed :${port}`, "ok");
    else if (result.refused.length) toast(result.refused[0], "error");
    else toast(`:${port} is still in use`, "error");
  } catch (e) {
    toast(String(e), "error");
  } finally {
    state.busy.delete(port);
    render();
  }
}

async function startCleanup() {
  const s = state.snapshot;
  if (!s?.forgotten_ports.length) return;
  try {
    state.cleanup = await invoke<KillPlan>("preview_kill", { ports: s.forgotten_ports, tree: true });
    render();
  } catch (e) {
    toast(String(e), "error");
  }
}

async function confirmCleanup() {
  const s = state.snapshot;
  if (!s) return;
  state.cleaningUp = true;
  render();
  try {
    const r = await invoke<KillSummary>("kill", { ports: s.forgotten_ports, tree: true, confirmedPorts: [] });
    toast(
      r.still_listening.length
        ? `Freed ${r.freed.length}, ${r.still_listening.length} still in use`
        : `Freed ${r.freed.map((p) => ":" + p).join(" ")}`,
      r.still_listening.length ? "error" : "ok",
    );
  } catch (e) {
    toast(String(e), "error");
  } finally {
    state.cleaningUp = false;
    state.cleanup = null;
    render();
  }
}

// ---- Updates ----------------------------------------------------------------

function renderUpdate() {
  const u = state.update;
  if (!u || (state.updatePhase === "available" && localStorage.getItem(DISMISSED_KEY) === u.version)) {
    updateEl.hidden = true;
    return;
  }
  updateEl.hidden = false;
  const v = esc(u.version);
  if (state.updatePhase === "downloading") {
    updateEl.innerHTML = `<div class="label">Downloading Strayport ${v}…<small>${esc(state.updateProgress)}</small></div>`;
  } else if (state.updatePhase === "ready") {
    updateEl.innerHTML = `
      <div class="label">Strayport ${v} is ready<small>Restart to finish updating.</small></div>
      <button class="btn primary" data-action="update-restart">Restart to update</button>`;
  } else {
    updateEl.innerHTML = `
      <div class="label">Strayport ${v} is available<small>You have ${esc(state.version)}.</small></div>
      <button class="btn" data-action="update-later">Later</button>
      <button class="btn primary" data-action="update-install">Update</button>`;
  }
}

function showUpdate(u: UpdateAvailable) {
  if (state.updatePhase !== "available" && state.update) return; // already in progress
  state.update = u;
  state.updatePhase = "available";
  renderUpdate();
}

async function checkForUpdates(manual: boolean) {
  try {
    const u = await invoke<UpdateAvailable | null>("check_update");
    if (u) {
      if (manual) localStorage.removeItem(DISMISSED_KEY);
      showUpdate(u);
    } else if (manual) {
      toast(`You're on the latest version (${state.version})`, "ok");
    }
  } catch (e) {
    if (manual) toast(`Couldn't check for updates: ${e}`, "error");
  }
}

async function installUpdate() {
  state.updatePhase = "downloading";
  state.updateProgress = "";
  renderUpdate();
  try {
    await invoke<string>("install_update");
    state.updatePhase = "ready";
  } catch (e) {
    state.updatePhase = "available";
    toast(`Update failed: ${e}`, "error");
  }
  renderUpdate();
}

const mb = (n: number) => `${(n / 1048576).toFixed(1)} MB`;

async function toggleSettings() {
  const btn = $<HTMLButtonElement>("settings-btn");
  if (!settingsEl.hidden) {
    settingsEl.hidden = true;
    btn.classList.remove("active");
    return;
  }
  try {
    const config = await invoke<Config>("get_config");
    const autostart = await invoke<boolean>("get_autostart").catch(() => false);
    const box = (id: string, on: boolean, text: string) =>
      `<label class="check"><input id="${id}" type="checkbox" ${on ? "checked" : ""} /> ${text}</label>`;
    settingsEl.innerHTML = `
      <label for="older-than">Forgotten after idle for</label>
      <div class="field">
        <input id="older-than" value="${esc(config.stale.older_than)}" placeholder="2h" />
        <button class="btn primary" data-action="save-settings">Save</button>
      </div>
      <div class="hint">Like 30m, 2h or 1d. Saved to the same config file the strayport CLI reads.</div>
      <div class="group">Notify me when</div>
      ${box("notify-forgotten", config.notify.forgotten, "A server looks forgotten")}
      ${box("notify-new", config.notify.new_servers, "A dev server starts")}
      <div class="group">General</div>
      ${box("autostart", autostart, "Open at login")}
      ${box("auto-update", config.update.check, "Check for updates automatically")}
      <div class="about">
        <span>Strayport ${esc(state.version)}</span>
        <button class="btn" data-action="update-check">Check for updates</button>
      </div>
      <div class="error" id="settings-error" hidden></div>`;
    settingsEl.hidden = false;
    btn.classList.add("active");
    settingsEl.dataset.config = JSON.stringify(config);
  } catch (e) {
    toast(String(e), "error");
  }
}

async function saveSettings() {
  const config = JSON.parse(settingsEl.dataset.config ?? "{}") as Config;
  const input = $<HTMLInputElement>("older-than");
  config.stale.older_than = input.value.trim();
  config.update = { check: $<HTMLInputElement>("auto-update").checked };
  config.notify = {
    forgotten: $<HTMLInputElement>("notify-forgotten").checked,
    new_servers: $<HTMLInputElement>("notify-new").checked,
  };
  const err = $<HTMLElement>("settings-error");
  try {
    await invoke("set_config", { config });
    settingsEl.hidden = true;
    $<HTMLButtonElement>("settings-btn").classList.remove("active");
    toast("Settings saved", "ok");
  } catch (e) {
    err.textContent = String(e);
    err.hidden = false;
  }
}

// ---- Events ---------------------------------------------------------------

document.addEventListener("click", (ev) => {
  const target = ev.target as HTMLElement;
  const actionEl = target.closest<HTMLElement>("[data-action]");
  const action = actionEl?.dataset.action;

  if (action === "stop") {
    const port = Number(actionEl!.dataset.port);
    const view = state.snapshot?.listeners.find((l) => l.port === port);
    if (!view) return;
    if (view.needs_typed_confirmation) {
      state.typing = port;
      render();
      listEl.querySelector<HTMLInputElement>(`[data-confirm-port="${port}"]`)?.focus();
    } else if (state.armed === port) {
      void stop(port);
    } else {
      // First click arms the button; a second click within 3 s stops.
      state.armed = port;
      window.clearTimeout(state.armedTimer);
      state.armedTimer = window.setTimeout(() => {
        state.armed = null;
        render();
      }, 3000);
      render();
    }
    return;
  }
  if (action === "type-cancel") {
    state.typing = null;
    render();
    return;
  }
  if (action === "cleanup") return void startCleanup();
  if (action === "cleanup-cancel") {
    state.cleanup = null;
    render();
    return;
  }
  if (action === "cleanup-confirm") return void confirmCleanup();
  if (action === "save-settings") return void saveSettings();
  if (action === "update-check") return void checkForUpdates(true);
  if (action === "update-install") return void installUpdate();
  if (action === "update-restart") return void invoke("restart_app");
  if (action === "update-later") {
    if (state.update) localStorage.setItem(DISMISSED_KEY, state.update.version);
    renderUpdate();
    return;
  }

  // Clicking a row toggles its details.
  const row = target.closest<HTMLElement>(".row");
  if (row && !target.closest("input")) {
    const port = Number(row.dataset.port);
    if (state.open.has(port)) state.open.delete(port);
    else state.open.add(port);
    render();
  }
});

document.addEventListener("keydown", (ev) => {
  const input = ev.target as HTMLInputElement;
  if (input?.dataset?.confirmPort && ev.key === "Enter") {
    const port = Number(input.dataset.confirmPort);
    if (input.value.trim() === String(port)) void stop(port, [port]);
    else toast("Confirmation did not match; nothing was stopped", "error");
    return;
  }
  if (ev.key === "Escape") {
    if (state.typing !== null || state.armed !== null || state.cleanup) {
      state.typing = null;
      state.armed = null;
      state.cleanup = null;
      render();
    } else if (searchEl.value) {
      searchEl.value = "";
      render();
    } else {
      void invoke("hide");
    }
  }
});

// Checkboxes save straight away (unlike the idle field, which has its own
// Save button).
const CONFIG_BOXES: Record<string, [(c: Config, on: boolean) => void, string, string]> = {
  "auto-update": [(c, on) => (c.update = { check: on }), "Strayport will check for updates", "Automatic update checks are off"],
  "notify-forgotten": [(c, on) => (c.notify = { ...c.notify, forgotten: on }), "You'll be told about forgotten servers", "Forgotten-server notifications are off"],
  "notify-new": [(c, on) => (c.notify = { ...c.notify, new_servers: on }), "You'll be told when a dev server starts", "New-server notifications are off"],
};

document.addEventListener("change", async (ev) => {
  const box = ev.target as HTMLInputElement;
  try {
    if (box.id === "autostart") {
      const on = await invoke<boolean>("set_autostart", { enabled: box.checked });
      box.checked = on;
      toast(on ? "Strayport will open at login" : "Strayport won't open at login", "ok");
      return;
    }
    const entry = CONFIG_BOXES[box.id];
    if (!entry) return;
    const [apply, onText, offText] = entry;
    const config = JSON.parse(settingsEl.dataset.config ?? "{}") as Config;
    apply(config, box.checked);
    await invoke("set_config", { config });
    settingsEl.dataset.config = JSON.stringify(config);
    toast(box.checked ? onText : offText, "ok");
  } catch (e) {
    box.checked = !box.checked;
    toast(String(e), "error");
  }
});

searchEl.addEventListener("input", render);
showSystemEl.addEventListener("change", render);
$<HTMLButtonElement>("settings-btn").addEventListener("click", () => void toggleSettings());
$<HTMLButtonElement>("quit").addEventListener("click", () => void invoke("quit"));

// ---- Data -----------------------------------------------------------------

async function main() {
  await listen<Snapshot>("snapshot", (ev) => {
    state.snapshot = ev.payload;
    render();
  });
  await listen<string>("scan-error", (ev) => toast(ev.payload, "error"));
  await listen<UpdateAvailable>("update-available", (ev) => showUpdate(ev.payload));
  await listen<{ downloaded: number; total: number | null }>("update-progress", (ev) => {
    const { downloaded, total } = ev.payload;
    state.updateProgress = total
      ? `${Math.round((downloaded / total) * 100)}% of ${mb(total)}`
      : mb(downloaded);
    renderUpdate();
  });
  try {
    state.version = await invoke<string>("app_version");
    versionEl.textContent = `v${state.version}`;
  } catch {
    /* version is cosmetic */
  }
  try {
    state.snapshot = await invoke<Snapshot>("snapshot");
    render();
  } catch (e) {
    summaryEl.textContent = String(e);
  }
  window.addEventListener("focus", () => searchEl.focus());
}

void main();
