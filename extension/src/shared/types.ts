export type Category = "http" | "websocket" | "webrtc" | "page";

export interface Config {
  controllerUrl: string;
  token: string;
  collect: Record<Category, boolean>;
  maxQueue: number; // unsent events kept locally before the oldest are dropped (and counted)
}

export const DEFAULT_CONFIG: Config = {
  controllerUrl: "http://127.0.0.1:8765",
  token: "",
  collect: { http: true, websocket: true, webrtc: true, page: true },
  maxQueue: 5000,
};

export interface CaptureEvent {
  t: string;
  kind: string;
  tab_url?: string;
  data: Record<string, unknown>;
}

export interface Recording {
  tabId: number;
  origin: string;
  sessionId: string;
  projectName: string;
  paused: boolean;
  startedAt: number;
  seq: number;
  counts: { captured: number; sent: number; dropped: number; rejected: number };
  lastError: string | null;
}

export interface Pending {
  sessionId: string;
  seq: number;
  events: CaptureEvent[];
}

export interface Status {
  configured: boolean;
  recording: Recording | null;
  queued: number;
  pending: { sessionId: string; events: number } | null;
}

export const ALLOWED_PAGE_KINDS = new Set([
  "nav.committed", "ws.open", "ws.close", "ws.error", "ws.stats", "rtc.created", "rtc.state", "rtc.sdp",
  "rtc.candidate", "rtc.stats", "rtc.closed", "page.resources", "page.csp_violation", "page.error",
  "page.console_error", "page.media_request", "page.geolocation_request", "page.storage",
]);

export function categoryOf(kind: string): Category {
  if (kind.startsWith("http.") || kind === "nav.committed") return "http";
  if (kind.startsWith("ws.")) return "websocket";
  if (kind.startsWith("rtc.")) return "webrtc";
  return "page";
}

export const CAPTURE_EVENT = "__six_capture__";
