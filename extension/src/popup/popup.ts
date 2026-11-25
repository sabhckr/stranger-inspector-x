import { inScope, originPattern, type ScopeEntry } from "../shared/scope";
import type { Status } from "../shared/types";

interface HelloRes { ok: boolean; hello?: { project: { name: string } | null; token_label: string; scope: ScopeEntry[]; controller_version: string }; error?: string; hint?: string }

const app = document.getElementById("app")!;
const chip = document.getElementById("chip")!;
document.getElementById("options")!.addEventListener("click", (e) => {
  e.preventDefault();
  void chrome.runtime.openOptionsPage();
});

const send = <T,>(msg: unknown) => chrome.runtime.sendMessage(msg) as Promise<T>;
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

let tab: chrome.tabs.Tab | undefined;
let helloRes: HelloRes | null = null;
let error: { message: string; hint?: string } | null = null;
let busy = false;

async function currentTab() {
  const forced = new URLSearchParams(location.search).get("tab"); // used by the e2e test only
  if (forced) return chrome.tabs.get(Number(forced));
  const [t] = await chrome.tabs.query({ active: true, currentWindow: true });
  return t;
}

function elapsed(ms: number) {
  const s = Math.floor(ms / 1000);
  return `${String(Math.floor(s / 3600)).padStart(2, "0")}:${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
}

function errorHtml() {
  return error ? `<div class="err" role="alert">${esc(error.message)}${error.hint ? `<div class="hint">${esc(error.hint)}</div>` : ""}</div>` : "";
}

async function render() {
  try {
    await renderInner();
  } catch (e) {
    app.innerHTML = `<div class="err" role="alert">Extension error: ${esc(String((e as Error)?.message ?? e))}</div>`;
  }
}

async function renderInner() {
  const { status } = await send<{ status: Status }>({ type: "status" });
  const rec = status.recording;
  chip.className = `chip${rec ? (rec.paused ? " paused" : " rec") : ""}`;
  chip.textContent = rec ? (rec.paused ? "PAUSED" : "REC") : "idle";

  if (!status.configured) {
    app.innerHTML = `<div class="card"><div class="label">Not paired</div>
      <div>Create a pairing token in the dashboard under <b>Devices → Browser extension</b>, then paste it in the options.</div>
      <div class="actions"><button class="primary" id="go-options">Open options</button></div></div>`;
    document.getElementById("go-options")!.onclick = () => chrome.runtime.openOptionsPage();
    return;
  }

  const controller = helloRes?.ok && helloRes.hello
    ? `<div class="row"><span class="label">Controller</span><span class="ok">connected · v${esc(helloRes.hello.controller_version)}</span></div>
       <div class="row"><span class="label">Project</span><span>${esc(helloRes.hello.project?.name ?? "—")}</span></div>`
    : `<div class="row"><span class="label">Controller</span><span class="bad">${esc(helloRes?.error ?? "checking…")}</span></div>
       ${helloRes?.hint ? `<div class="hint">${esc(helloRes.hint)}</div>` : ""}`;

  const scope = helloRes?.hello?.scope ?? [];
  const url = tab?.url ?? "";
  let origin = "";
  try { origin = new URL(url).origin; } catch { /* no url (no access) */ }
  const httpPage = /^https?:/.test(url);
  const covered = httpPage && inScope(scope, url);

  let body: string;
  if (rec) {
    const sameTab = tab?.id === rec.tabId;
    body = `<div class="card ${rec.paused ? "paused" : ""}">
      <div class="row"><span><span class="dot"></span><b>${rec.paused ? "Paused" : "Recording"}</b></span><span class="mono">${elapsed(Date.now() - rec.startedAt)}</span></div>
      <div class="mono">${esc(rec.origin)}</div>
      ${sameTab ? "" : `<div class="hint warn">Recording a different tab than this one.</div>`}
      <div class="stats">
        <div class="stat"><b id="s-captured">${rec.counts.captured}</b><span>captured</span></div>
        <div class="stat"><b>${rec.counts.sent}</b><span>sent</span></div>
        <div class="stat"><b>${status.queued}</b><span>queued</span></div>
        <div class="stat"><b class="${rec.counts.dropped ? "warn" : ""}">${rec.counts.dropped}</b><span>dropped</span></div>
      </div>
      ${rec.counts.rejected ? `<div class="hint">${rec.counts.rejected} event(s) rejected by the controller (out of scope or invalid).</div>` : ""}
      ${rec.lastError ? `<div class="err">Upload problem: ${esc(rec.lastError)} — events stay queued.</div>` : ""}
      <div class="actions">
        <button id="pause">${rec.paused ? "Resume" : "Pause"}</button>
        <button class="danger" id="stop">Stop</button>
      </div></div>`;
  } else {
    const why = !httpPage
      ? "This page is not an http(s) page."
      : !covered
        ? `${esc(new URL(url).hostname)} is not covered by an active scope authorization in this project.`
        : "";
    body = `<div class="card">
      <div class="label">This tab</div>
      <div class="mono">${esc(origin || "(no access to this tab's address)")}</div>
      <div class="${covered ? "ok" : "warn"}">${covered ? "In scope" : esc(why || "Not in scope")}</div>
      <div class="hint">Starting reloads the tab, then records HTTP response headers, WebSocket and WebRTC metadata and page diagnostics for <b>${esc(origin || "this origin")}</b> only. Cookie values, tokens, message contents and your location are never collected.</div>
      <div class="actions"><button class="primary" id="start" ${covered && !busy && helloRes?.ok ? "" : "disabled"}>${busy ? "Starting…" : "Start recording"}</button></div>
    </div>`;
  }

  const scopeHtml = scope.length
    ? `<div class="card"><div class="label">Authorized scope</div><ul class="mono">${scope
        .flatMap((s) => s.host_patterns.map((p) => `<li>${esc(p)} <span class="muted">(${esc(s.environment)})</span></li>`))
        .join("")}</ul></div>`
    : "";
  const pendingHtml = status.pending
    ? `<div class="card"><div class="label">Unsent events</div>
        <div>${status.pending.events} event(s) from an earlier recording were not delivered.</div>
        <div class="actions"><button id="retry">Retry upload</button><button class="danger" id="discard">Discard</button></div></div>`
    : "";

  app.innerHTML = `<div class="card">${controller}</div>${errorHtml()}${body}${pendingHtml}${scopeHtml}`;

  document.getElementById("start")?.addEventListener("click", onStart);
  document.getElementById("stop")?.addEventListener("click", async () => {
    await send({ type: "stop" });
    void render();
  });
  document.getElementById("pause")?.addEventListener("click", async () => {
    await send({ type: "pause", paused: !rec?.paused });
    void render();
  });
  document.getElementById("retry")?.addEventListener("click", async () => {
    const r = await send<{ ok: boolean; error?: string }>({ type: "retry_pending" });
    error = r.ok ? null : { message: `Retry failed: ${r.error}` };
    void render();
  });
  document.getElementById("discard")?.addEventListener("click", async () => {
    if (!confirm("Discard the unsent events? They cannot be recovered.")) return;
    await send({ type: "discard_pending" });
    void render();
  });
}

async function onStart() {
  if (!tab?.id || !tab.url) return;
  busy = true;
  error = null;
  void render();
  const pattern = originPattern(tab.url);
  // The permission prompt can close the popup; the service worker finishes the start if so.
  await chrome.storage.session.set({ pendingStart: { tabId: tab.id, url: tab.url, at: Date.now() } });
  const granted = await chrome.permissions.request({ origins: [pattern] }).catch(() => false);
  if (!granted) {
    await chrome.storage.session.set({ pendingStart: null });
    busy = false;
    error = { message: `Site access for ${new URL(tab.url).host} was not granted.` };
    return render();
  }
  await chrome.storage.session.set({ pendingStart: null });
  const r = await send<{ ok: boolean; error?: string; hint?: string }>({ type: "start", tabId: tab.id, url: tab.url });
  busy = false;
  if (!r.ok) error = { message: r.error ?? "Could not start", hint: r.hint };
  void render();
}

(async () => {
  tab = await currentTab().catch(() => undefined);
  const { lastStartError } = await chrome.storage.session.get("lastStartError");
  if (lastStartError) {
    error = { message: String(lastStartError) };
    await chrome.storage.session.set({ lastStartError: null });
  }
  await render();
  helloRes = await send<HelloRes>({ type: "hello" });
  await render();
  setInterval(render, 1000);
})();
