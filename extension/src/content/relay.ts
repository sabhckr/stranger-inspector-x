// Isolated-world relay: receives events from the MAIN-world instrumentation, validates and batches
// them to the service worker, and shows an always-visible on-page recording indicator.

import { ALLOWED_PAGE_KINDS, CAPTURE_EVENT, type CaptureEvent } from "../shared/types";

const MAX_EVENT_BYTES = 300_000;
let state: { recording: boolean; paused: boolean; host: string } = { recording: false, paused: false, host: "" };
let known = false; // until the service worker answers, events are held (not sent, not dropped)
let batch: CaptureEvent[] = [];
let oversized = 0;

function onCapture(e: Event) {
  if (known && (!state.recording || state.paused)) return;
  if (!known && batch.length > 2000) return;
  const raw = (e as CustomEvent).detail;
  if (typeof raw !== "string") return;
  if (raw.length > MAX_EVENT_BYTES) {
    oversized++;
    return;
  }
  try {
    const ev = JSON.parse(raw) as CaptureEvent;
    if (typeof ev.kind !== "string" || !ALLOWED_PAGE_KINDS.has(ev.kind) || typeof ev.data !== "object" || !ev.data) return;
    batch.push({ t: String(ev.t).slice(0, 40), kind: ev.kind, data: ev.data });
  } catch {
    /* malformed */
  }
}

function flush() {
  if (!known || !state.recording) return;
  if (!batch.length && !oversized) return;
  const events = batch;
  batch = [];
  const dropped = oversized;
  oversized = 0;
  chrome.runtime.sendMessage({ type: "capture", events, oversized: dropped }).catch(() => {});
}

// ---------------------------------------------------------------- indicator
let host: HTMLElement | null = null;
let label: HTMLElement | null = null;

function renderPill() {
  if (!state.recording) {
    host?.remove();
    host = null;
    return;
  }
  if (!host) {
    host = document.createElement("six-recording-indicator");
    const root = host.attachShadow({ mode: "closed" });
    root.innerHTML = `<style>
      :host { all: initial; position: fixed; z-index: 2147483647; right: 12px; bottom: 12px; pointer-events: none; }
      div { font: 600 12px/1 system-ui, sans-serif; color: #e6edf6; background: rgba(13,17,25,.92);
            border: 1px solid #2a3446; border-radius: 999px; padding: 7px 11px; display: flex; gap: 7px;
            align-items: center; box-shadow: 0 4px 16px rgba(0,0,0,.35); }
      i { width: 8px; height: 8px; border-radius: 50%; background: #f43f5e; animation: p 1.6s ease-in-out infinite; }
      div.paused i { background: #f59e0b; animation: none; }
      @keyframes p { 50% { opacity: .35 } }
      @media (prefers-reduced-motion: reduce) { i { animation: none } }
    </style><div title="Stranger Inspector X is recording this tab. Use the extension popup to pause or stop."><i></i><span></span></div>`;
    label = root.querySelector("span");
    (document.body ?? document.documentElement).appendChild(host);
  }
  const box = label?.parentElement;
  box?.classList.toggle("paused", state.paused);
  if (label) label.textContent = `SIX ${state.paused ? "paused" : "recording"} · ${state.host}`;
}

function applyState(next: typeof state) {
  state = next;
  known = true;
  if (!state.recording || state.paused) batch = [];
  if (document.body) renderPill();
  else document.addEventListener("DOMContentLoaded", renderPill, { once: true });
}

chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.type === "state") applyState(msg.state);
});

document.addEventListener(CAPTURE_EVENT, onCapture);
const ready = () => document.dispatchEvent(new CustomEvent(`${CAPTURE_EVENT}ready`));
document.addEventListener(`${CAPTURE_EVENT}hello`, ready);
ready();
setInterval(flush, 500);
addEventListener("pagehide", flush);

chrome.runtime
  .sendMessage({ type: "relay_hello" })
  .then((s) => s && applyState(s))
  .catch(() => {});
