// Service worker: owns the recording state, the upload queue and the controller connection.
//
// Recording is always for ONE tab and ONE origin that the user explicitly started from the popup,
// and only if the controller says that origin is covered by an active scope authorization.
// Nothing is collected from any other tab or site.

import { loadConfig, validControllerUrl } from "./shared/config";
import { redactHeader, redactUrl } from "./shared/redact";
import { inScope, originPattern, type ScopeEntry } from "./shared/scope";
import { categoryOf, type CaptureEvent, type Config, type Pending, type Recording, type Status } from "./shared/types";

const SCRIPT_IDS = ["six-relay", "six-instrument"];
const BATCH_MAX = 500;
const FLUSH_MS = 2000;
const HEADER_TYPES = new Set(["main_frame", "sub_frame"]);

interface Hello {
  controller_version: string;
  token_label: string;
  project: { id: string; name: string } | null;
  endpoint_id: string | null;
  scope: ScopeEntry[];
}

class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public hint?: string,
  ) {
    super(message);
  }
}

// ---------------------------------------------------------------- state
let rec: Recording | null = null;
let queue: CaptureEvent[] = [];
let scope: ScopeEntry[] = [];
let config: Config | null = null;
let loaded: Promise<void> | null = null;
let flushing = false;
let starting: Promise<Recording> | null = null;
let stopping = false;

function ensureLoaded() {
  loaded ??= (async () => {
    const s = await chrome.storage.session.get(["rec", "queue", "scope"]);
    rec = (s.rec as Recording) ?? null;
    queue = (s.queue as CaptureEvent[]) ?? [];
    scope = (s.scope as ScopeEntry[]) ?? [];
    config = await loadConfig();
    await renderBadge();
  })();
  return loaded;
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.config) void loadConfig().then((c) => (config = c));
});

let persistTimer: ReturnType<typeof setTimeout> | undefined;
function persist() {
  clearTimeout(persistTimer);
  persistTimer = setTimeout(() => void chrome.storage.session.set({ rec, queue, scope }), 250);
}

async function renderBadge() {
  if (rec) {
    await chrome.action.setBadgeText({ text: rec.paused ? "II" : "REC" });
    await chrome.action.setBadgeBackgroundColor({ color: rec.paused ? "#b45309" : "#e11d48" });
    await chrome.action.setTitle({
      title: `Stranger Inspector X — ${rec.paused ? "paused" : "recording"} ${new URL(rec.origin).host}`,
    });
  } else {
    await chrome.action.setBadgeText({ text: "" });
    await chrome.action.setTitle({ title: "Stranger Inspector X — not recording" });
  }
}

async function notifyTab() {
  if (!rec) return;
  await chrome.tabs
    .sendMessage(rec.tabId, { type: "state", state: tabState() })
    .catch(() => {});
}

function tabState() {
  return rec
    ? { recording: true, paused: rec.paused, host: new URL(rec.origin).host }
    : { recording: false, paused: false, host: "" };
}

// ---------------------------------------------------------------- controller API
async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const c = await loadConfig(); // always fresh: the token may have just been changed in options
  config = c;
  const base = validControllerUrl(c.controllerUrl);
  if (!base) throw new ApiError(0, "Controller URL must be a loopback address", "Fix it in the extension options.");
  if (!c.token) throw new ApiError(0, "Not paired", "Create a pairing token under Devices → Browser extension in the dashboard and paste it in the options.");
  let res: Response;
  try {
    res = await fetch(base + path, {
      method,
      headers: {
        authorization: `Bearer ${c.token}`,
        "x-six-client": "1", // the controller's CSRF guard; harmless for a bearer-token client
        ...(body ? { "content-type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(0, `Controller not reachable at ${base}`, "Start it with `strangerx serve`.");
  }
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = json as { message?: string; hint?: string; detail?: unknown };
    const msg = err.message ?? (typeof err.detail === "string" ? err.detail : `HTTP ${res.status}`);
    throw new ApiError(res.status, msg, err.hint ?? undefined);
  }
  return json as T;
}

async function hello(): Promise<Hello> {
  const h = await api<Hello>("GET", "/api/ext/v1/hello");
  scope = h.scope;
  await chrome.storage.session.set({ hello: h, scope });
  return h;
}

// ---------------------------------------------------------------- queue
function enqueue(events: CaptureEvent[]) {
  if (!rec || rec.paused || !config) return;
  for (const e of events) {
    if (!config.collect[categoryOf(e.kind)]) continue;
    queue.push(e);
    rec.counts.captured++;
  }
  const over = queue.length - config.maxQueue;
  if (over > 0) {
    queue.splice(0, over);
    rec.counts.dropped += over;
  }
  persist();
  if (queue.length >= BATCH_MAX) void flush();
}

interface BatchResult {
  accepted: number;
  rejected_out_of_scope: number;
  rejected_invalid: number;
  duplicate: boolean;
  new_findings: number;
}

async function uploadOnce(sessionId: string, seq: number, events: CaptureEvent[]) {
  return api<BatchResult>("POST", `/api/ext/v1/sessions/${sessionId}/batches`, { seq, events });
}

async function flush(): Promise<void> {
  if (flushing || !rec || !queue.length) return;
  flushing = true;
  try {
    while (rec && queue.length) {
      const events = queue.slice(0, BATCH_MAX);
      const r = await uploadOnce(rec.sessionId, rec.seq, events);
      queue.splice(0, events.length);
      rec.seq++;
      rec.counts.sent += r.accepted;
      rec.counts.rejected += r.rejected_out_of_scope + r.rejected_invalid;
      rec.lastError = null;
      persist();
    }
  } catch (e) {
    if (rec) {
      rec.lastError = e instanceof ApiError ? e.message : String(e);
      persist();
      if (e instanceof ApiError && (e.status === 404 || e.status === 422 || e.status === 401) && !stopping) {
        // Session ended, token revoked or session unknown on the controller: stop collecting.
        setTimeout(() => void stop("error"), 0);
      }
    }
  } finally {
    flushing = false;
  }
}

setInterval(() => {
  void ensureLoaded().then(flush);
}, FLUSH_MS);

// ---------------------------------------------------------------- start / stop
async function start(tabId: number, url: string): Promise<Recording> {
  await ensureLoaded();
  if (rec && rec.tabId === tabId && rec.origin === new URL(url).origin) return rec;
  if (starting) return starting;
  starting = (async () => {
    if (rec) throw new ApiError(0, "Already recording another tab", "Stop that recording first.");
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") throw new ApiError(0, "Only http(s) pages can be recorded");
    const h = await hello();
    if (!inScope(h.scope, url))
      throw new ApiError(403, `${u.hostname} is not covered by an active scope authorization in project ${h.project?.name ?? "?"}`, "Add an authorization in the dashboard first.");
    const pattern = originPattern(url);
    if (!(await chrome.permissions.contains({ origins: [pattern] })))
      throw new ApiError(0, `Site access for ${u.host} was not granted`, "Click Start again and allow access.");
    const bs = await api<{ id: string }>("POST", "/api/ext/v1/sessions", {
      origin: u.origin,
      browser: navigator.userAgent.includes("Edg/") ? "Edge" : "Chromium",
      browser_version: /Chrom(?:e|ium)\/([\d.]+)/.exec(navigator.userAgent)?.[1] ?? null,
      user_agent: navigator.userAgent,
    });
    await chrome.scripting.unregisterContentScripts({ ids: SCRIPT_IDS }).catch(() => {});
    await chrome.scripting.registerContentScripts([
      { id: "six-relay", js: ["relay.js"], matches: [pattern], runAt: "document_start", world: "ISOLATED", allFrames: false, persistAcrossSessions: false },
      { id: "six-instrument", js: ["instrument.js"], matches: [pattern], runAt: "document_start", world: "MAIN", allFrames: false, persistAcrossSessions: false },
    ]);
    rec = {
      tabId,
      origin: u.origin,
      sessionId: bs.id,
      projectName: h.project?.name ?? "",
      paused: false,
      startedAt: Date.now(),
      seq: 0,
      counts: { captured: 0, sent: 0, dropped: 0, rejected: 0 },
      lastError: null,
    };
    queue = [];
    await chrome.storage.session.set({ rec, queue, scope, pendingStart: null });
    await renderBadge();
    // Reload so the instrumentation is in place before the page creates connections.
    await chrome.tabs.reload(tabId);
    return rec;
  })();
  try {
    return await starting;
  } finally {
    starting = null;
  }
}

async function stop(reason: "stopped" | "tab_closed" | "out_of_scope" | "error" = "stopped"): Promise<void> {
  await ensureLoaded();
  if (!rec || stopping) return;
  stopping = true;
  try {
    await stopInner(reason);
  } finally {
    stopping = false;
  }
}

async function stopInner(reason: "stopped" | "tab_closed" | "out_of_scope" | "error"): Promise<void> {
  if (!rec) return;
  const r = rec;
  await flush();
  let ended = false;
  if (!queue.length) {
    ended = await api("POST", `/api/ext/v1/sessions/${r.sessionId}/end`, { reason })
      .then(() => true)
      .catch(() => false);
  }
  if (queue.length || !ended) {
    const pending: Pending = { sessionId: r.sessionId, seq: r.seq, events: queue.slice() };
    await chrome.storage.local.set({ pending, pendingReason: reason });
  }
  await chrome.scripting.unregisterContentScripts({ ids: SCRIPT_IDS }).catch(() => {});
  const tabId = r.tabId;
  rec = null;
  queue = [];
  await chrome.storage.session.set({ rec: null, queue: [] });
  await renderBadge();
  await chrome.tabs.sendMessage(tabId, { type: "state", state: tabState() }).catch(() => {});
}

async function setPaused(paused: boolean) {
  await ensureLoaded();
  if (!rec || rec.paused === paused) return;
  // The pause marker itself is recorded so the timeline shows the gap honestly.
  if (paused) {
    queue.push({ t: new Date().toISOString(), kind: "session.paused", tab_url: rec.origin + "/", data: {} });
    rec.paused = true;
  } else {
    rec.paused = false;
    queue.push({ t: new Date().toISOString(), kind: "session.resumed", tab_url: rec.origin + "/", data: {} });
  }
  persist();
  await renderBadge();
  await notifyTab();
}

/** Upload events left over from an earlier recording (controller was unreachable at stop). */
async function retryPending(): Promise<{ ok: boolean; error?: string }> {
  const { pending, pendingReason } = await chrome.storage.local.get(["pending", "pendingReason"]);
  const p = pending as Pending | undefined;
  if (!p) return { ok: true };
  try {
    let seq = p.seq;
    for (let i = 0; i < p.events.length; i += BATCH_MAX) {
      await uploadOnce(p.sessionId, seq++, p.events.slice(i, i + BATCH_MAX));
    }
    await api("POST", `/api/ext/v1/sessions/${p.sessionId}/end`, { reason: pendingReason ?? "stopped" });
    await chrome.storage.local.remove(["pending", "pendingReason"]);
    return { ok: true };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }
}

async function status(): Promise<Status> {
  await ensureLoaded();
  const c = config ?? (await loadConfig());
  const { pending } = await chrome.storage.local.get("pending");
  const p = pending as Pending | undefined;
  return {
    configured: Boolean(c.token && validControllerUrl(c.controllerUrl)),
    recording: rec,
    queued: queue.length,
    pending: p ? { sessionId: p.sessionId, events: p.events.length } : null,
  };
}

// ---------------------------------------------------------------- webRequest (this tab, this origin)
function onTab(tabId: number) {
  return rec !== null && !rec.paused && tabId === rec.tabId;
}
function pageUrl(d: { type: string; url: string; documentUrl?: string; initiator?: string }) {
  if (d.type === "main_frame") return d.url;
  return d.documentUrl ?? (d.initiator ? d.initiator + "/" : rec?.origin + "/");
}

chrome.webRequest.onCompleted.addListener(
  (d) => {
    if (!onTab(d.tabId)) return;
    const headers = (d.responseHeaders ?? []).map((h) => [h.name, h.value ?? ""] as [string, string]);
    const interesting =
      HEADER_TYPES.has(d.type) ||
      d.statusCode >= 400 ||
      headers.some(([n]) => /^(set-cookie|access-control-)/i.test(n));
    if (!interesting) return;
    enqueue([
      {
        t: new Date(d.timeStamp).toISOString(),
        kind: "http.response",
        tab_url: redactUrl(pageUrl(d)),
        data: {
          url: redactUrl(d.url),
          method: d.method,
          status: d.statusCode,
          type: d.type,
          from_cache: d.fromCache,
          ip: d.ip ?? null,
          headers: headers.map(([n, v]) => [n, redactHeader(n, v)]),
        },
      },
    ]);
  },
  { urls: ["http://*/*", "https://*/*"] },
  ["responseHeaders", "extraHeaders"],
);

chrome.webRequest.onBeforeRedirect.addListener(
  (d) => {
    if (!onTab(d.tabId)) return;
    enqueue([
      {
        t: new Date(d.timeStamp).toISOString(),
        kind: "http.redirect",
        tab_url: redactUrl(pageUrl(d)),
        data: { url: redactUrl(d.url), status: d.statusCode, redirect_url: redactUrl(d.redirectUrl), type: d.type },
      },
    ]);
  },
  { urls: ["http://*/*", "https://*/*"] },
);

chrome.webRequest.onErrorOccurred.addListener(
  (d) => {
    if (!onTab(d.tabId) || d.error === "net::ERR_ABORTED") return;
    enqueue([
      {
        t: new Date(d.timeStamp).toISOString(),
        kind: "http.error",
        tab_url: redactUrl(pageUrl(d)),
        data: { url: redactUrl(d.url), error: d.error, type: d.type },
      },
    ]);
  },
  { urls: ["http://*/*", "https://*/*"] },
);

chrome.tabs.onRemoved.addListener((tabId) => {
  void ensureLoaded().then(() => (rec?.tabId === tabId ? stop("tab_closed") : undefined));
});

// If the permission prompt closed the popup before it could send "start", finish the start here.
chrome.permissions.onAdded.addListener(async () => {
  const { pendingStart } = await chrome.storage.session.get("pendingStart");
  const ps = pendingStart as { tabId: number; url: string; at: number } | null;
  if (ps && Date.now() - ps.at < 60_000) {
    await chrome.storage.session.set({ pendingStart: null });
    await start(ps.tabId, ps.url).catch(async (e) => {
      await chrome.storage.session.set({ lastStartError: String(e?.message ?? e) });
    });
  }
});

// ---------------------------------------------------------------- messages
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  const own = sender.id === chrome.runtime.id;
  if (!own) return false;
  // Extension pages (popup, options — even when opened in a tab) vs. content scripts in web pages.
  const fromContent = !(sender.url ?? "").startsWith(chrome.runtime.getURL(""));
  void (async () => {
    await ensureLoaded();
    if (fromContent) {
      // Only the recorded tab, only frames on the recorded origin.
      const tabId = sender.tab?.id;
      let origin = "";
      try {
        origin = new URL(sender.url ?? "").origin;
      } catch {
        /* ignore */
      }
      const mine = rec !== null && tabId === rec.tabId && origin === rec.origin && sender.frameId === 0;
      if (msg.type === "relay_hello") return reply(mine ? tabState() : { recording: false, paused: false, host: "" });
      if (msg.type === "capture" && mine && Array.isArray(msg.events)) {
        const tabUrl = redactUrl(sender.url ?? "");
        enqueue((msg.events as CaptureEvent[]).map((e) => ({ ...e, tab_url: tabUrl })));
        if (msg.oversized && rec) rec.counts.dropped += Number(msg.oversized) || 0;
      }
      return reply(null);
    }
    try {
      switch (msg.type) {
        case "status":
          return reply({ ok: true, status: await status() });
        case "hello":
          return reply({ ok: true, hello: await hello() });
        case "start":
          return reply({ ok: true, rec: await start(msg.tabId, msg.url) });
        case "stop":
          await stop("stopped");
          return reply({ ok: true });
        case "pause":
          await setPaused(Boolean(msg.paused));
          return reply({ ok: true });
        case "retry_pending":
          return reply(await retryPending());
        case "discard_pending":
          await chrome.storage.local.remove(["pending", "pendingReason"]);
          return reply({ ok: true });
        default:
          return reply({ ok: false, error: "unknown message" });
      }
    } catch (e) {
      const err = e as ApiError;
      return reply({ ok: false, error: err.message, hint: err.hint });
    }
  })();
  return true;
});

void ensureLoaded();

// Test hook (used by e2e/run.mjs through the service worker; not reachable from web pages).
Object.assign(globalThis, { six: { start, stop, status, flush, setPaused, hello } });
