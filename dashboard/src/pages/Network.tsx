import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  api, type ApiError, type Capture, type CaptureFlow, type CaptureInterface, type CapturePacket, type CapturePlan,
  type CaptureTools, type Endpoint, type InterfaceAccess, type Page, type WebRTCSession,
} from "../lib/api";
import { fmtBytes, fmtTime, useQuery } from "../lib/hooks";
import { useLive } from "../lib/live";
import { useProject } from "../lib/project";
import { Async, Empty, ErrorState, Loading, Panel, Stat } from "../components/ui";

const ATTR_LABEL: Record<string, string> = {
  in_scope: "in scope", webrtc_session: "WebRTC (recorded session)", webrtc_unattributed: "WebRTC (unattributed)",
};
const STATUS_TONE: Record<string, string> = {
  running: "ok", starting: "info", stopping: "info", stopped: "muted", imported: "muted", interrupted: "warn", failed: "crit",
};

export function NetworkPage() {
  const { projectId } = useProject();
  const tools = useQuery<CaptureTools>("/api/captures/tools");
  const captures = useQuery<Capture[]>(projectId ? `/api/captures?project_id=${projectId}` : "/api/captures", { live: true });
  const [params] = useSearchParams();
  const [sel, setSel] = useState<string | null>(params.get("capture"));
  const active = sel ?? captures.data?.[0]?.id ?? null;
  return (
    <>
      <div className="page-head"><div><h1>Network Intelligence</h1>
        <p>Packet captures limited to the project's scope, and PCAP/PCAPNG imports. Only metadata is extracted (DNS, TLS/QUIC handshakes, TCP health, STUN/TURN, media paths); encrypted payloads are never presented as content. Traffic that is neither in scope nor part of a recorded WebRTC session is only counted.</p></div></div>
      <ToolsBar q={tools} />
      {!projectId ? <Empty>Select a project first.</Empty> : (
        <>
          <div className="grid g2" style={{ marginTop: 12 }}>
            <LiveForm projectId={projectId} tools={tools.data} onStarted={(id) => { captures.refetch(); setSel(id); }} />
            <ImportPanel projectId={projectId} canAnalyze={tools.data?.can_analyze ?? false} onDone={(id) => { captures.refetch(); setSel(id); }} />
          </div>
          <div style={{ marginTop: 12 }}>
            <Panel title="Captures" bodyClass="">
              <Async q={captures} empty={(d) => d.length === 0} emptyText="No captures yet." emptyHint="Start a live capture or import a PCAP/PCAPNG file.">
                {(cs) => <CaptureTable captures={cs} active={active} onSelect={setSel} onChanged={captures.refetch} />}
              </Async>
            </Panel>
          </div>
          {active && <div style={{ marginTop: 12 }}><CaptureDetail id={active} /></div>}
        </>
      )}
    </>
  );
}

function ToolsBar({ q }: { q: ReturnType<typeof useQuery<CaptureTools>> }) {
  return (
    <Async q={q}>
      {(t) => (
        <div className={`notice ${t.can_analyze && t.can_capture ? "" : "warn"} small`} role="status">
          {t.can_analyze ? <>TShark {t.tshark_version}</> : <strong>TShark not available — captures cannot be analysed.</strong>}
          {" · "}
          {t.can_capture ? <>dumpcap {t.dumpcap_version}</> : <strong>dumpcap not available — live capture disabled (import still works with TShark).</strong>}
          {t.problems.length > 0 && <span className="muted"> · {t.problems.join("; ")}</span>}
        </div>
      )}
    </Async>
  );
}

function LiveForm({ projectId, tools, onStarted }: { projectId: string; tools: CaptureTools | undefined; onStarted: (id: string) => void }) {
  const ifaces = useQuery<CaptureInterface[]>(tools?.can_capture ? "/api/captures/interfaces" : null);
  const sessions = useQuery<WebRTCSession[]>("/api/webrtc/sessions");
  const [iface, setIface] = useState("");
  const [access, setAccess] = useState<InterfaceAccess | null>(null);
  const [dns, setDns] = useState(false);
  const [stun, setStun] = useState(false);
  const [session, setSession] = useState("");
  const [excluded, setExcluded] = useState<Set<string>>(new Set());
  const [duration, setDuration] = useState(300);
  const [maxMb, setMaxMb] = useState(100);
  const [snaplen, setSnaplen] = useState(0);
  const [label, setLabel] = useState("");
  const [err, setErr] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const qs = new URLSearchParams({ include_dns: String(dns), include_stun: String(stun) });
  if (session) qs.set("webrtc_session_id", session);
  const plan = useQuery<CapturePlan>(`/api/projects/${projectId}/capture-plan?${qs}`);
  const hosts = (plan.data?.available_hosts ?? []).filter((h) => !excluded.has(h));

  useEffect(() => {
    setAccess(null);
    if (!iface) return;
    let live = true;
    api.get<InterfaceAccess>(`/api/captures/interfaces/${encodeURIComponent(iface)}/access`)
      .then((a) => live && setAccess(a)).catch((e: ApiError) => live && setAccess({ ok: false, interface: iface, code: e.code, message: e.message, hint: e.hint ?? undefined }));
    return () => { live = false; };
  }, [iface]);

  if (tools && !tools.can_capture) return <Panel title="Live capture"><Empty hint="Install Wireshark's command-line tools (dumpcap).">Live capture is unavailable on this controller.</Empty></Panel>;
  return (
    <Panel title="Live capture">
      <form className="form" onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
          const c = await api.post<Capture>("/api/captures", {
            project_id: projectId, interface: iface, duration_s: duration, max_mb: maxMb, snaplen,
            hosts, include_dns: dns, include_stun: stun, webrtc_session_id: session || null, label: label || null,
          });
          setErr(null); onStarted(c.id);
        } catch (x) { setErr(x as ApiError); } finally { setBusy(false); }
      }}>
        <label className="field">Interface
          <Async q={ifaces}>
            {(list) => (
              <select value={iface} onChange={(e) => setIface(e.target.value)} required>
                <option value="">Choose…</option>
                {list.filter((i) => i.addresses.length || i.loopback).map((i) => (
                  <option key={i.name} value={i.name}>{i.name}{i.friendly_name ? ` — ${i.friendly_name}` : ""}{i.addresses.length ? ` (${i.addresses.length} addr)` : ""}</option>))}
              </select>)}
          </Async>
        </label>
        {access && !access.ok && (
          <div className="notice warn small" role="alert"><strong>{access.message}</strong>{access.hint && <div style={{ marginTop: 4 }}>{access.hint}</div>}</div>)}
        {access?.ok && <div className="small ok">This user can capture on {iface}.</div>}
        <div>
          <div className="sub-h" style={{ marginTop: 4 }}>Scope — what will be recorded</div>
          <Async q={plan} empty={(p) => p.available_hosts.length === 0} emptyText="No exact in-scope host to capture." emptyHint="Add a target or an exact host authorization; wildcard patterns cannot be resolved in advance.">
            {(p) => (
              <div className="grid" style={{ gap: 4 }}>
                {p.available_hosts.map((h) => (
                  <label key={h} className="check small">
                    <input type="checkbox" checked={!excluded.has(h)} onChange={(e) => {
                      const n = new Set(excluded); if (e.target.checked) n.delete(h); else n.add(h); setExcluded(n);
                    }} />
                    <span className="mono">{h}</span>
                    <span className="muted">{p.hosts[h]?.join(", ") ?? (p.unresolved.includes(h) ? "does not resolve" : "")}</span>
                    {p.hosts[h] && <span className="small">{p.ports?.[h]?.length ? `ports ${p.ports[h].join(", ")} only` : "any port"}</span>}
                  </label>))}
                {p.wildcards.length > 0 && <div className="small muted">Wildcards ({p.wildcards.join(", ")}) cannot be resolved in advance; their traffic is attributed during analysis only if it reaches a listed address.</div>}
                {p.peer_addresses.length > 0 && <div className="small">+ {p.peer_addresses.length} candidate address(es) from the selected WebRTC session</div>}
                {(p.warnings ?? []).map((w, i) => <div key={i} className="notice warn small" role="alert">{w}</div>)}
                {p.filter ? <code className="small" style={{ overflowWrap: "anywhere" }}>{p.filter}</code>
                  : <div className="notice warn small">None of the selected hosts resolves from this controller, so there is nothing to capture.</div>}
              </div>)}
          </Async>
        </div>
        <label className="field">Add a recorded WebRTC session's peer/relay addresses
          <select value={session} onChange={(e) => setSession(e.target.value)}>
            <option value="">none</option>
            {sessions.data?.map((s) => <option key={s.id} value={s.id}>{s.label ?? s.id}</option>)}
          </select></label>
        <label className="check small"><input type="checkbox" checked={dns} onChange={(e) => setDns(e.target.checked)} />Also capture plaintext DNS (port 53). <span className="muted">Includes lookups by every application on this interface; only in-scope names are analysed.</span></label>
        <label className="check small"><input type="checkbox" checked={stun} onChange={(e) => setStun(e.target.checked)} />Also capture STUN/TURN messages. <span className="muted">Includes other WebRTC applications on this interface.</span></label>
        <div className="grid g3">
          <label className="field">Stop after (s)<input type="number" min={1} max={3600} value={duration} onChange={(e) => setDuration(Number(e.target.value))} /></label>
          <label className="field">Max size (MB)<input type="number" min={1} max={200} value={maxMb} onChange={(e) => setMaxMb(Number(e.target.value))} /></label>
          <label className="field">Snap length<select value={snaplen} onChange={(e) => setSnaplen(Number(e.target.value))}><option value={0}>whole packets</option><option value={256}>256 B (headers)</option><option value={1500}>1500 B</option></select></label>
        </div>
        <label className="field">Label<input value={label} maxLength={200} onChange={(e) => setLabel(e.target.value)} placeholder="Device A — call with Device B" /></label>
        {err && <ErrorState error={err} />}
        <div><button className="btn primary" disabled={busy || !iface || !access?.ok || hosts.length === 0 || !plan.data?.filter}>{busy ? "Starting…" : "Start capture"}</button></div>
      </form>
    </Panel>
  );
}

function ImportPanel({ projectId, canAnalyze, onDone }: { projectId: string; canAnalyze: boolean; onDone: (id: string) => void }) {
  const endpoints = useQuery<Endpoint[]>("/api/endpoints");
  const [endpoint, setEndpoint] = useState("");
  const [over, setOver] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<ApiError | null>(null);
  const upload = async (file: File) => {
    const fd = new FormData();
    fd.set("file", file); fd.set("project_id", projectId);
    if (endpoint) fd.set("endpoint_id", endpoint);
    setBusy(file.name);
    try { const c = await api.upload<Capture>("/api/captures/import", fd); setErr(null); onDone(c.id); }
    catch (x) { setErr(x as ApiError); } finally { setBusy(null); }
  };
  return (
    <Panel title="Import PCAP / PCAPNG">
      <div className="form">
        <label className="field">Captured on device
          <select value={endpoint} onChange={(e) => setEndpoint(e.target.value)}>
            <option value="">unspecified / controller</option>
            {endpoints.data?.map((d) => <option key={d.id} value={d.id}>{d.label}</option>)}
          </select></label>
        <label
          className={`dropzone ${over ? "over" : ""}`}
          onDragOver={(e) => { e.preventDefault(); setOver(true); }}
          onDragLeave={() => setOver(false)}
          onDrop={(e) => { e.preventDefault(); setOver(false); const f = e.dataTransfer.files[0]; if (f) void upload(f); }}
        >
          <input type="file" accept=".pcap,.pcapng,.cap" onChange={(e) => { const f = e.target.files?.[0]; if (f) void upload(f); e.target.value = ""; }} />
          {busy ? <span>Importing {busy}…</span> : <span>Drop a .pcap/.pcapng here, or click to choose</span>}
        </label>
        <div className="small muted">The original file is stored once, encrypted and hashed (SHA-256), as immutable evidence. Gzip/zstd files must be decompressed first.{!canAnalyze && " TShark is not installed, so imports are stored but not analysed."}</div>
        {err && <ErrorState error={err} />}
      </div>
    </Panel>
  );
}

function CaptureTable({ captures, active, onSelect, onChanged }: { captures: Capture[]; active: string | null; onSelect: (id: string) => void; onChanged: () => void }) {
  const { pulses } = useLive();
  return (
    <table className="data clickable">
      <thead><tr><th>Capture</th><th>Status</th><th className="num">Packets</th><th>Analysis</th><th>Started</th><th /></tr></thead>
      <tbody>{captures.map((c) => {
        const running = c.status === "running" || c.status === "starting" || c.status === "stopping";
        const p = pulses[c.id]?.data as { packets?: number; bytes?: number; elapsed_s?: number } | undefined;
        return (
          <tr key={c.id} className={c.id === active ? "selected" : ""} onClick={() => onSelect(c.id)} tabIndex={0} onKeyDown={(e) => e.key === "Enter" && onSelect(c.id)}>
            <td><div className="trunc" style={{ maxWidth: 320 }}><strong>{c.label}</strong></div>
              <div className="small muted">{c.source}{c.interface ? ` · ${c.interface}` : ""}{c.endpoint_id ? " · device capture" : ""}</div></td>
            <td><span className={`badge ${STATUS_TONE[c.status] ?? "muted"}`}>{running && <span className="dot on" aria-hidden />}{c.status}</span>
              {c.error && <div className="small muted trunc" style={{ maxWidth: 220 }} title={c.error.message}>{c.error.code}</div>}</td>
            <td className="num tabular">{running ? (p ? <>{p.packets?.toLocaleString()}<div className="small muted">{fmtBytes(p.bytes ?? 0)} · {Math.round(p.elapsed_s ?? 0)} s</div></> : "…") : (c.packet_count ?? 0).toLocaleString()}</td>
            <td><span className="badge muted">{c.analysis_status}</span></td>
            <td className="small">{fmtTime(c.started_at)}</td>
            <td style={{ textAlign: "right" }}>{running && c.status !== "stopping" && (
              <button className="btn sm danger" onClick={async (e) => { e.stopPropagation(); await api.post(`/api/captures/${c.id}/stop`).catch(() => undefined); onChanged(); }}>Stop</button>)}</td>
          </tr>);
      })}</tbody>
    </table>
  );
}

function CaptureDetail({ id }: { id: string }) {
  const cap = useQuery<Capture>(`/api/captures/${id}`, { live: true });
  return (
    <Async q={cap}>
      {(c) => {
        const s = c.summary ?? {};
        const done = c.analysis_status === "done";
        return (
          <Panel title={<h2>{c.label}</h2>} actions={done || c.analysis_status === "failed" ? (
            <button className="btn sm" onClick={async () => { await api.post(`/api/captures/${c.id}/analyze`); cap.refetch(); }}>Re-analyse</button>) : undefined}>
            {c.error && <div className={`notice ${c.error.code === "incomplete_capture" || c.error.code === "interrupted" ? "warn" : "warn"} small`} style={{ marginBottom: 10 }}><strong>{c.error.code}</strong>: {c.error.message}{c.error.hint && <div>{c.error.hint}</div>}</div>}
            {s.analysis_error && <div className="notice warn small" style={{ marginBottom: 10 }}><strong>Analysis {c.analysis_status}</strong>: {s.analysis_error.message}{s.analysis_error.hint && <div>{s.analysis_error.hint}</div>}</div>}
            <div className="grid g4">
              <Stat label="Packets" value={(c.packet_count ?? 0).toLocaleString()} sub={c.byte_count ? fmtBytes(c.byte_count) : undefined} />
              <Stat label="Attributable flows" value={done ? s.flows?.kept ?? 0 : "—"} sub={done ? Object.entries(s.flows?.by_attribution ?? {}).map(([k, v]) => `${v} ${ATTR_LABEL[k] ?? k}`).join(" · ") : c.analysis_status} />
              <Stat label="Out of scope (counted only)" value={done ? s.out_of_scope?.flows ?? 0 : "—"} sub={done ? `${s.out_of_scope?.packets ?? 0} packets · ${s.out_of_scope?.dns_queries ?? 0} DNS names` : undefined} tone="muted" />
              <Stat label="Duration" value={s.duration_s != null ? `${s.duration_s} s` : "—"} sub={c.file_info?.format ? `${c.file_info.format} · ${(c.file_info.link_types ?? []).join(", ")}` : undefined} />
            </div>
            {done && s.timeline?.series?.length > 0 && <Timeline series={s.timeline.series} bucket={s.timeline.bucket_s} />}
            <dl className="kv" style={{ marginTop: 12 }}>
              <dt>Source</dt><dd>{c.source}{c.interface ? ` on ${c.interface}` : ""} · requested by {c.requested_by} · {fmtTime(c.started_at)}{c.stopped_at ? ` → ${fmtTime(c.stopped_at)}` : ""}</dd>
              {c.capture_filter && <><dt>Capture filter</dt><dd className="mono">{c.capture_filter}</dd></>}
              {c.request?.scope_enforcement?.applied && <><dt>Scope enforcement</dt><dd>{c.request.scope_enforcement.packets_kept} of {c.request.scope_enforcement.packets_captured} captured packets kept{c.request.scope_enforcement.packets_removed ? ` — ${c.request.scope_enforcement.packets_removed} outside the scope were removed before storage` : ""}</dd></>}
              {c.request?.limits && <><dt>Limits</dt><dd>{c.request.limits.duration_s} s · {c.request.limits.max_mb} MB · snaplen {c.request.limits.snaplen || "full"}</dd></>}
              {c.evidence_id && <><dt>Evidence</dt><dd className="mono">{c.evidence_id} · sha256 {String(c.file_info?.sha256 ?? "").slice(0, 16)}… (encrypted, immutable)</dd></>}
              {s.dissector && <><dt>Dissector</dt><dd>TShark {s.dissector.tshark}{s.dissector.warnings?.length ? ` · ${s.dissector.warnings.join("; ")}` : ""}</dd></>}
              {done && <><dt>Findings</dt><dd>{s.new_findings?.length ?? 0} new, {s.reobserved_findings?.length ?? 0} re-observed · {s.observations ?? 0} observations</dd></>}
            </dl>
            {done ? <Flows id={c.id} /> : c.analysis_status === "pending" || c.analysis_status === "running" ? <Loading rows={4} /> : null}
          </Panel>
        );
      }}
    </Async>
  );
}

/** Aggregated packets per time bucket from the stored analysis (real data; nothing animated). */
function Timeline({ series, bucket }: { series: number[]; bucket: number }) {
  const max = Math.max(...series, 1);
  return (
    <figure style={{ margin: "12px 0 0" }} aria-label="Attributable packets over time">
      <svg viewBox={`0 0 ${series.length} 40`} preserveAspectRatio="none" style={{ width: "100%", height: 48, display: "block" }} role="img">
        {series.map((v, i) => <rect key={i} x={i + 0.1} width={0.8} y={40 - (v / max) * 40} height={(v / max) * 40} fill="var(--accent)" opacity={0.75} />)}
      </svg>
      <figcaption className="small muted">Attributable packets per {bucket.toFixed(bucket < 10 ? 1 : 0)} s (each flow spread evenly over its lifetime) · peak {Math.round(max)}</figcaption>
    </figure>
  );
}

function flowDetail(f: CaptureFlow): string {
  const m = f.meta;
  const parts: string[] = [];
  if (m.tls) parts.push([m.tls.negotiated, m.tls.alpn_selected ?? (m.tls.alpn_offered?.length ? `ALPN ${m.tls.alpn_offered.join("/")}` : null), m.tls.sni?.length ? `SNI ${m.tls.sni.join(",")}` : null].filter(Boolean).join(" · "));
  if (m.quic) parts.push(`QUIC ${m.quic.versions.join(",")}`);
  if (m.http) parts.push(`HTTP ${Object.entries(m.http.methods).map(([k, v]) => `${k}×${v}`).join(" ")} → ${Object.keys(m.http.status_codes).join(",") || "no response"}`);
  if (m.dns) parts.push(`DNS ${m.dns.names.join(", ")}`);
  if (m.tcp) {
    const t = m.tcp;
    parts.push([t.handshake_rtt_ms != null ? `RTT ${t.handshake_rtt_ms} ms` : null, t.retransmissions ? `${t.retransmissions} retrans` : null, t.resets ? `${t.resets} RST` : null, t.syn && !t.syn_ack ? "no SYN-ACK" : null].filter(Boolean).join(" · "));
  }
  if (m.stun) parts.push(m.stun.methods.join(", "));
  if (m.webrtc) parts.push(`${m.webrtc.path} path · ${m.webrtc.rtp_packets} SRTP`);
  return parts.filter(Boolean).join(" | ");
}

function Flows({ id }: { id: string }) {
  const flows = useQuery<CaptureFlow[]>(`/api/captures/${id}/flows`);
  const [attr, setAttr] = useState<string>("all");
  const [flow, setFlow] = useState<string | null>(null);
  const shown = useMemo(() => (flows.data ?? []).filter((f) => attr === "all" || f.attribution === attr), [flows.data, attr]);
  return (
    <>
      <div className="row-flex" style={{ marginTop: 16 }}>
        <h3 className="sub-h" style={{ margin: 0 }}>Flows</h3>
        <span className="spacer" style={{ flex: 1 }} />
        {["all", "in_scope", "webrtc_session", "webrtc_unattributed"].map((a) => (
          <button key={a} className={`btn sm ${attr === a ? "primary" : "ghost"}`} onClick={() => setAttr(a)}>{a === "all" ? "all" : ATTR_LABEL[a]}</button>))}
      </div>
      <Async q={flows} empty={(d) => d.length === 0} emptyText="No attributable flows in this capture.">
        {() => (
          <div style={{ maxHeight: 420, overflow: "auto" }}>
            <table className="data clickable">
              <thead><tr><th>Protocol</th><th>Client → server</th><th>Attribution</th><th className="num">Packets</th><th className="num">Bytes</th><th>Metadata</th></tr></thead>
              <tbody>{shown.map((f) => (
                <tr key={f.id} className={f.id === flow ? "selected" : ""} onClick={() => setFlow(f.id === flow ? null : f.id)}>
                  <td><span className="badge muted">{f.app_protocol}</span> <span className="small muted">{f.transport}</span></td>
                  <td className="mono small">{f.client}:{f.client_port} → {f.server}:{f.server_port}</td>
                  <td className="small">{f.scope_host ?? ATTR_LABEL[f.attribution]}{f.meta.webrtc?.sessions?.length ? <div className="muted">{f.meta.webrtc.sessions.map((x: any) => x.session_label).join(", ")}</div> : null}</td>
                  <td className="num tabular">{f.packets}</td>
                  <td className="num tabular">{fmtBytes(f.bytes)}</td>
                  <td className="small">{flowDetail(f)}</td>
                </tr>))}</tbody>
            </table>
          </div>)}
      </Async>
      <Packets captureId={id} flowId={flow} />
    </>
  );
}

function Packets({ captureId, flowId }: { captureId: string; flowId: string | null }) {
  const [offset, setOffset] = useState(0);
  useEffect(() => setOffset(0), [flowId]);
  const qs = new URLSearchParams({ offset: String(offset), limit: "200" });
  if (flowId) qs.set("flow_id", flowId);
  const page = useQuery<Page<CapturePacket>>(`/api/captures/${captureId}/packets?${qs}`);
  return (
    <>
      <div className="row-flex" style={{ marginTop: 16 }}>
        <h3 className="sub-h" style={{ margin: 0 }}>Notable packets{flowId ? " (selected flow)" : ""}</h3>
        <span style={{ flex: 1 }} />
        {page.data && page.data.total > 200 && <>
          <button className="btn sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 200))}>Previous</button>
          <span className="small muted">{offset + 1}–{Math.min(offset + 200, page.data.total)} of {page.data.total}</span>
          <button className="btn sm" disabled={offset + 200 >= page.data.total} onClick={() => setOffset(offset + 200)}>Next</button></>}
      </div>
      <Async q={page} empty={(d) => d.total === 0} emptyText="No packet rows.">
        {(p) => (
          <div style={{ maxHeight: 360, overflow: "auto" }}>
            <table className="data">
              <thead><tr><th className="num">#</th><th>Time</th><th>Protocol</th><th>Source → destination</th><th className="num">Len</th><th>Metadata</th></tr></thead>
              <tbody>{p.items.map((r) => (
                <tr key={r.id}>
                  <td className="num tabular">{r.frame_no}</td>
                  <td className="small tabular">{new Date(r.ts).toISOString().slice(11, 23)}</td>
                  <td><span className="badge muted">{r.protocol}</span></td>
                  <td className="mono small">{r.src} → {r.dst}</td>
                  <td className="num tabular">{r.length}</td>
                  <td className="small mono" style={{ overflowWrap: "anywhere" }}>{Object.entries(r.info ?? {}).map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(",") : typeof v === "object" ? JSON.stringify(v) : String(v)}`).join("  ")}</td>
                </tr>))}</tbody>
            </table>
          </div>)}
      </Async>
    </>
  );
}
