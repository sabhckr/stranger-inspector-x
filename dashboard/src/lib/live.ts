// Live event stream: one WebSocket per tab, batched into React once per animation frame.
// Findings are routed to the notification center; telemetry fills a bounded ring buffer.

import { useSyncExternalStore } from "react";
import { api, type SixEvent } from "./api";

export type ConnState = "connecting" | "open" | "closed";

export type NoticeKind = "info" | "privacy" | "security" | "critical" | "completion";
export interface Notice {
  id: string;
  kind: NoticeKind;
  title: string;
  severity: string;
  status: string | null; // finding status, so the UI never calls an unverified issue "confirmed"
  confidence: string | null;
  component: string | null;
  endpoint: string | null;
  ts: string;
  findingId: string | null;
  hasEvidence: boolean;
  acknowledged: boolean;
}

interface State {
  conn: ConnState;
  events: SixEvent[]; // newest first, capped
  notices: Notice[];
  dropped: number;
  paused: boolean;
  version: number; // bumps on every flush; pages use it to refetch summaries
  // Latest non-persisted status per subject (e.g. a running capture's real packet counter).
  pulses: Record<string, SixEvent>;
}

const MAX_EVENTS = 5000;
let state: State = { conn: "connecting", events: [], notices: [], dropped: 0, paused: false, version: 0, pulses: {} };
const listeners = new Set<() => void>();
let pending: SixEvent[] = [];
let pausedBuffer: SixEvent[] = [];
let flushScheduled = false;
let ws: WebSocket | null = null;
let retry = 0;
let started = false;

function emit(next: Partial<State>) {
  state = { ...state, ...next };
  listeners.forEach((l) => l());
}

export function noticeFromEvent(e: SixEvent): Notice | null {
  const d = e.data as Record<string, any>;
  if (e.kind === "finding.created" || e.kind === "finding.verified") {
    const status = (d.status as string) ?? null;
    const high = e.severity === "high" || e.severity === "critical";
    let kind: NoticeKind = d.category === "privacy" ? "privacy" : "security";
    if (status === "confirmed" && high) kind = "critical";
    const prefix =
      e.kind === "finding.verified"
        ? "Verification recorded"
        : status === "confirmed"
          ? "Confirmed"
          : status === "needs_verification"
            ? "Needs verification"
            : "Potential";
    return {
      id: e.id,
      kind,
      title: `${prefix}: ${d.title ?? e.summary}`,
      severity: e.severity,
      status,
      confidence: (d.confidence as string) ?? null,
      component: (d.affected_asset as string) ?? null,
      endpoint: e.endpoint_id,
      ts: e.ts,
      findingId: (d.finding_id as string) ?? null,
      hasEvidence: e.evidence_ids.length > 0,
      acknowledged: false,
    };
  }
  if (e.kind === "assessment.finished") {
    return {
      id: e.id, kind: "completion", title: e.summary, severity: "info", status: (d.status as string) ?? null,
      confidence: null, component: null, endpoint: null, ts: e.ts, findingId: null, hasEvidence: false,
      acknowledged: false,
    };
  }
  return null;
}

/** Pulses update a live value in place; they never enter the timeline or trigger refetches. */
export function splitPulses(batch: SixEvent[], pulses: Record<string, SixEvent>) {
  const events: SixEvent[] = [];
  let next = pulses;
  for (const e of batch) {
    if (e.channel === "pulse") {
      const key = String((e.data as Record<string, unknown>).capture_id ?? e.kind);
      next = { ...next, [key]: e };
    } else events.push(e);
  }
  return { events, pulses: next };
}

function flush() {
  flushScheduled = false;
  if (!pending.length) return;
  const split = splitPulses(pending, state.pulses);
  pending = [];
  if (split.pulses !== state.pulses) emit({ pulses: split.pulses });
  const batch = split.events;
  if (!batch.length) return;
  const notices = batch.map(noticeFromEvent).filter((n): n is Notice => n !== null);
  if (state.paused) {
    // Timeline paused: keep the events (nothing is discarded) and show them on resume.
    pausedBuffer = [...batch.reverse(), ...pausedBuffer].slice(0, MAX_EVENTS);
    emit({ notices: notices.length ? [...notices.reverse(), ...state.notices] : state.notices, version: state.version + 1 });
    return;
  }
  emit({
    events: [...batch.reverse(), ...state.events].slice(0, MAX_EVENTS),
    notices: notices.length ? [...notices.reverse(), ...state.notices].slice(0, 500) : state.notices,
    version: state.version + 1,
  });
}

function scheduleFlush() {
  if (flushScheduled) return;
  flushScheduled = true;
  // rAF pauses in background tabs; fall back to a timer so data is never stuck.
  if (document.visibilityState === "visible") requestAnimationFrame(flush);
  else setTimeout(flush, 250);
}

function connect() {
  emit({ conn: "connecting" });
  ws = new WebSocket(api.wsUrl());
  ws.onopen = () => {
    retry = 0;
    emit({ conn: "open" });
  };
  ws.onmessage = (m) => {
    let msg: { type: string; event?: SixEvent; dropped?: number; resync?: boolean };
    try {
      msg = JSON.parse(m.data);
    } catch {
      return;
    }
    if (msg.dropped) emit({ dropped: state.dropped + msg.dropped });
    if (msg.resync) void backfill();
    if (msg.type === "event" && msg.event) {
      pending.push(msg.event);
      scheduleFlush();
    }
  };
  ws.onclose = () => {
    emit({ conn: "closed" });
    const delay = Math.min(30_000, 1000 * 2 ** retry++);
    setTimeout(connect, delay);
  };
}

async function backfill() {
  try {
    const recent = await api.get<SixEvent[]>("/api/events?limit=500");
    const known = new Set(state.events.map((e) => e.id));
    const merged = [...state.events, ...recent.filter((e) => !known.has(e.id))]
      .sort((a, b) => (a.ts < b.ts ? 1 : -1))
      .slice(0, MAX_EVENTS);
    emit({ events: merged, version: state.version + 1 });
  } catch {
    /* surfaced via connection state */
  }
}

export function startLive() {
  if (started) return;
  started = true;
  void backfill();
  connect();
}

export const live = {
  setPaused(paused: boolean) {
    if (!paused && pausedBuffer.length) {
      emit({ paused, events: [...pausedBuffer, ...state.events].slice(0, MAX_EVENTS) });
      pausedBuffer = [];
    } else emit({ paused });
  },
  acknowledge(id: string) {
    emit({ notices: state.notices.map((n) => (n.id === id ? { ...n, acknowledged: true } : n)) });
  },
  acknowledgeAll() {
    emit({ notices: state.notices.map((n) => ({ ...n, acknowledged: true })) });
  },
  pausedCount: () => pausedBuffer.length,
};

export function useLive(): State {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => state,
  );
}
