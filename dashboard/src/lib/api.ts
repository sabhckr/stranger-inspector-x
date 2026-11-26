// Typed client for the SIX controller API. Every number the UI shows comes through here.

export interface ApiError {
  code: string;
  message: string;
  hint?: string | null;
  details?: Record<string, unknown>;
  status: number;
}

const BASE = (import.meta.env.VITE_SIX_API as string | undefined) ?? "";

async function request<T>(method: string, path: string, body?: unknown, form?: FormData): Promise<T> {
  const headers: Record<string, string> = {};
  if (method !== "GET") headers["x-six-client"] = "1";
  if (body !== undefined) headers["content-type"] = "application/json";
  let res: Response;
  try {
    res = await fetch(BASE + path, {
      method,
      headers,
      body: form ?? (body !== undefined ? JSON.stringify(body) : undefined),
    });
  } catch (e) {
    throw {
      code: "controller_unreachable",
      message: "The controller API is not reachable.",
      hint: "Start it with `strangerx serve` (backend/) and reload.",
      status: 0,
    } satisfies ApiError;
  }
  if (!res.ok) {
    let payload: Partial<ApiError> = {};
    try {
      payload = await res.json();
    } catch {
      /* non-JSON error body */
    }
    if (Array.isArray((payload as { detail?: unknown }).detail)) {
      const detail = (payload as { detail: { loc: string[]; msg: string }[] }).detail;
      payload = {
        code: "validation_failed",
        message: detail.map((d) => `${d.loc.slice(1).join(".")}: ${d.msg}`).join("; "),
      };
    }
    throw {
      code: payload.code ?? `http_${res.status}`,
      message: payload.message ?? res.statusText,
      hint: payload.hint,
      details: payload.details,
      status: res.status,
    } satisfies ApiError;
  }
  const ct = res.headers.get("content-type") ?? "";
  return (ct.includes("application/json") ? res.json() : res.text()) as Promise<T>;
}

export const api = {
  get: <T>(p: string) => request<T>("GET", p),
  post: <T>(p: string, body?: unknown) => request<T>("POST", p, body ?? {}),
  upload: <T>(p: string, form: FormData) => request<T>("POST", p, undefined, form),
  async evidenceText(id: string, maxBytes = 200_000): Promise<{ text: string; truncated: boolean; mediaType: string }> {
    const res = await fetch(`${BASE}/api/evidence/${id}/content`);
    if (!res.ok) throw { code: `http_${res.status}`, message: res.statusText, status: res.status } as ApiError;
    const buf = await res.arrayBuffer();
    const slice = buf.slice(0, maxBytes);
    // Decoded as text and rendered in <pre>: target-controlled bytes are never interpreted as HTML.
    return {
      text: new TextDecoder("utf-8", { fatal: false }).decode(slice),
      truncated: buf.byteLength > maxBytes,
      mediaType: res.headers.get("x-evidence-media-type") ?? "application/octet-stream",
    };
  },
  wsUrl(): string {
    const origin = BASE || window.location.origin;
    return origin.replace(/^http/, "ws") + "/api/events/ws";
  },
};

// ------------------------------------------------------------------ types (mirror api/schemas.py)

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type FindingStatus = "potential" | "needs_verification" | "confirmed" | "false_positive" | "accepted_risk";

export interface Project { id: string; name: string; description: string; created_at: string; archived: boolean }
export interface Target { id: string; project_id: string; name: string; base_url: string; kind: string; created_at: string }
export interface Authorization {
  id: string; project_id: string; host_patterns: string[]; schemes: string[]; ports: number[];
  environment: string; max_intrusiveness: string; authorized_by: string; statement: string;
  valid_from: string | null; valid_until: string | null; revoked_at: string | null; created_at: string;
}
export interface Task {
  id: string; module: string; target_id: string | null; status: string;
  error: { code: string; message: string; hint?: string | null } | null;
  summary: Record<string, unknown> | null; started_at: string | null; finished_at: string | null;
}
export interface Assessment {
  id: string; project_id: string; name: string; status: string; modules: string[]; target_ids: string[];
  created_at: string; started_at: string | null; finished_at: string | null; tasks: Task[];
}
export interface ModuleInfo { name: string; title: string; description: string; intrusiveness: string; target_kinds: string[] }
export interface Evidence {
  id: string; sha256: string; size: number; media_type: string; kind: string; source: string;
  description: string; encrypted: boolean; project_id: string | null; assessment_id: string | null;
  endpoint_id: string | null; captured_at: string;
}
export interface Observation {
  id: string; assessment_id: string | null; analyzer: string; category: string; key: string; status: string;
  asset: string; detail: string; data: Record<string, unknown>; observed_by: string | null;
  visibility: string[]; evidence_ids: string[]; created_at: string;
}
export interface Verification { id: string; method: string; result: string; actor: string; notes: string; evidence_ids: string[]; created_at: string }
export interface Finding {
  id: string; project_id: string; assessment_id: string | null; rule_id: string; title: string; description: string;
  category: string; severity: Severity; confidence: "low" | "medium" | "high"; status: FindingStatus;
  affected_asset: string; discovery_method: string; expected: string; observed: string; reproduction: string;
  impact: string; remediation: string; false_positive_notes: string; references: string[];
  observation_ids: string[]; endpoint_id: string | null; created_at: string; updated_at: string; evidence_ids: string[];
}
export interface FindingDetail extends Finding { evidence: Evidence[]; observations: Observation[]; verifications: Verification[] }
export interface SixEvent {
  id: string; ts: string; assessment_id: string | null; endpoint_id: string | null; channel: "telemetry" | "finding" | "pulse";
  kind: string; severity: string; summary: string; data: Record<string, unknown>; evidence_ids: string[];
}
export interface Overview {
  projects: number; active_assessments: { id: string; name: string; started_at: string; project_id: string }[];
  assessments_total: number; endpoints: number; connected_agents: number;
  capture_status: { available: boolean; live_available: boolean; running: number; captures: number };
  findings_by_status: Record<string, number>; open_findings_by_severity: Record<string, number>;
  confirmed_findings: number; potential_findings: number; privacy_observations: number; evidence_count: number;
  webrtc_sessions: number; browser_sessions_active: number; task_health: Record<string, number>; live_subscribers: number;
}
export interface Diagnostics { version: string; python: string; platform: string; ok: boolean; checks: { name: string; ok: boolean; detail: unknown }[] }
export interface Endpoint { id: string; project_id: string | null; label: string; os: string | null; consent_recorded_at: string | null; created_at: string }
export interface IceCandidate {
  id: string; stats_id: string | null; side: "local" | "remote"; candidate_type: string; protocol: string | null;
  address: string | null; address_class: string; port: number | null; relay_protocol: string | null;
  network_type: string | null; visible_to: string[];
}
export interface CandidatePair {
  id: string; stats_id: string; local_candidate_stats_id: string | null; remote_candidate_stats_id: string | null;
  state: string | null; nominated: boolean | null; selected: boolean; current_rtt: number | null;
  bytes_sent: number | null; bytes_received: number | null;
}
export interface WebRTCSession {
  id: string; assessment_id: string | null; endpoint_id: string | null; source: string; label: string | null;
  selected_pair_id: string | null; summary: Record<string, any>; evidence_id: string | null; created_at: string;
}
export interface WebRTCSessionDetail extends WebRTCSession { candidates: IceCandidate[]; pairs: CandidatePair[] }
export interface ExtensionToken { id: string; project_id: string; endpoint_id: string | null; label: string; created_at: string; last_used_at: string | null; revoked_at: string | null }
export interface ExtensionTokenCreated extends ExtensionToken { token: string }
export interface BrowserSession {
  id: string; project_id: string | null; endpoint_id: string | null; token_id: string | null; source: string; origin: string | null;
  browser: string | null; browser_version: string | null; user_agent: string | null; status: string;
  counters: { accepted?: number; rejected_out_of_scope?: number; rejected_invalid?: number; batches?: number; end_reason?: string };
  started_at: string; ended_at: string | null;
}
export interface AgentGateway { running: boolean; urls: string[]; fingerprint: string | null; connected_agents: number }
export interface AgentOp { name: string; title: string; description: string; collects: string; visibility: string[]; params: Record<string, string>; network: string }
export interface Agent {
  id: string; endpoint_id: string; project_id: string | null; status: "paired" | "revoked" | "replaced"; fingerprint: string;
  hostname: string | null; platform: string | null; os_version: string | null; agent_version: string | null; capabilities: string[];
  consent: { statement?: string; accepted_at?: string }; last_ip: string | null; last_seen_at: string | null; paired_at: string;
  revoked_at: string | null; connected: boolean; endpoint_label: string | null;
}
export interface Enrollment { id: string; project_id: string | null; endpoint_id: string | null; endpoint_label: string; expires_at: string; used_at: string | null; cancelled_at: string | null; created_at: string }
export interface EnrollmentCreated extends Enrollment { code: string; enrollment_string: string; gateway_url: string; gateway_urls: string[]; fingerprint: string; command: string }
export interface AgentJob {
  id: string; agent_id: string; endpoint_id: string; op: string; params: Record<string, unknown>;
  status: "queued" | "sent" | "done" | "failed" | "expired" | "cancelled"; requested_by: string; created_at: string;
  sent_at: string | null; finished_at: string | null; expires_at: string; result: Record<string, unknown> | null;
  error: { code: string; message: string } | null; evidence_id: string | null;
}
type Section<T> = { data: T; observed_at: string | null; visible_to?: string[] };
export interface DeviceAddress { interface: string; family: string; address: string; netmask: string | null; class: string }
export interface Diagnostics {
  endpoint_id: string;
  device_local: {
    system: Section<Record<string, string>>; addresses: Section<DeviceAddress[]>;
    interfaces: Section<{ name: string; is_up: boolean; mtu: number; mac_oui: string | null }[]>;
    default_routes: Section<{ family: string; gateway: string; interface: string }[]>;
    dns_resolvers: Section<{ address: string; class: string; note: string | null }[]>;
    interface_stats: Section<{ name: string; bytes_sent: number; bytes_recv: number; errin: number; errout: number; dropin: number; dropout: number }[]>;
    note: string;
  };
  observable_by_others: {
    public_addresses: Section<{ source: string; ip: string; asn?: string | null; org?: string | null; country?: string | null; note?: string }[]>;
    nat_mappings: Section<{ server: string; mapped_address: string; mapped_port: number; ms: number }[]> & { verdict: { nat: string; mapping: string; cgnat: boolean; notes: string[] } | null };
    dns_lookups: Section<{ host: string; addresses: string[]; ms: number; error: string | null }[]>;
    latency: Section<{ target?: string; avg_ms?: number; min_ms?: number; max_ms?: number; loss_pct?: number; failed?: number; samples?: (number | null)[] }>;
    note: string;
  };
}

export interface CaptureTools { tshark: string | null; tshark_version: string | null; dumpcap: string | null; dumpcap_version: string | null; can_analyze: boolean; can_capture: boolean; problems: string[] }
export interface CaptureInterface { name: string; friendly_name: string | null; addresses: string[]; loopback: boolean }
export interface InterfaceAccess { ok: boolean; interface: string; code?: string; message?: string; hint?: string; tool_output?: string }
export interface CapturePlan {
  available_hosts: string[]; hosts: Record<string, string[]>; unresolved: string[]; wildcards: string[];
  peer_addresses: string[]; include_dns: boolean; include_stun: boolean; filter: string;
  ports: Record<string, number[]>; warnings: string[];
}
export interface Capture {
  id: string; project_id: string | null; endpoint_id: string | null; source: "live" | "import" | "agent"; label: string | null;
  interface: string | null; capture_filter: string | null; request: Record<string, any>;
  status: "starting" | "running" | "stopping" | "stopped" | "imported" | "interrupted" | "failed";
  analysis_status: "pending" | "running" | "done" | "failed" | "unavailable";
  evidence_id: string | null; file_info: Record<string, any>; packet_count: number | null; byte_count: number | null;
  summary: Record<string, any>; error: { code: string; message: string; hint?: string | null } | null;
  requested_by: string; started_at: string; stopped_at: string | null;
}
export interface CaptureFlow {
  id: string; transport: string; client: string; client_port: number | null; server: string; server_port: number | null;
  app_protocol: string; attribution: "in_scope" | "webrtc_session" | "webrtc_unattributed"; scope_host: string | null;
  packets: number; bytes: number; first_ts: string; last_ts: string; meta: Record<string, any>;
}
export interface CapturePacket {
  id: string; flow_id: string | null; frame_no: number; ts: string; protocol: string; src: string | null; dst: string | null;
  length: number; info: Record<string, any> | null;
}
export interface Page<T> { total: number; offset: number; items: T[] }
