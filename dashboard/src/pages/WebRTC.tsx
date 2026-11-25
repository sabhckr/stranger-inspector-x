import { Background, Controls, MarkerType, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMemo, useState } from "react";
import { api, type ApiError, type Endpoint, type WebRTCSession, type WebRTCSessionDetail } from "../lib/api";
import { fmtTime, useQuery } from "../lib/hooks";
import { useProject } from "../lib/project";
import { Async, Empty, ErrorState, Panel } from "../components/ui";

const PARTIES = ["local_device", "remote_peer", "application_server", "stun_turn", "network_path"] as const;
const PARTY_LABEL: Record<string, string> = {
  local_device: "This device", remote_peer: "Remote participant", application_server: "App / signaling",
  stun_turn: "STUN/TURN", network_path: "Network path",
};

export function WebRTCAnalyzer() {
  const { projectId } = useProject();
  const sessions = useQuery<WebRTCSession[]>("/api/webrtc/sessions", { live: true });
  const [sel, setSel] = useState<string | null>(null);
  const active = sel ?? sessions.data?.[0]?.id ?? null;
  return (
    <>
      <div className="page-head"><div><h1>WebRTC Analyzer</h1>
        <p>Import RTCPeerConnection.getStats() exports (or chrome://webrtc-internals dumps) and SDP from each test device. Gathered candidates are never assumed to carry media — only the selected pair does.</p></div></div>
      <div className="grid wrtc" style={{ gridTemplateColumns: "340px 1fr" }}>
        <div className="grid" style={{ alignContent: "start" }}>
          {projectId ? <ImportForm projectId={projectId} onDone={(id) => { sessions.refetch(); if (id) setSel(id); }} /> : <Empty>Create a project first.</Empty>}
          <Panel title="Sessions" bodyClass="">
            <Async q={sessions} empty={(d) => d.length === 0} emptyText="No WebRTC sessions imported.">
              {(ss) => <table className="data"><tbody>{ss.map((s) => (
                <tr key={s.id} className={`clickable ${s.id === active ? "selected" : ""}`} onClick={() => setSel(s.id)}>
                  <td><div className="trunc" style={{ maxWidth: 260 }}>{s.label}</div>
                    <div className="small muted">{s.summary?.selected_pair?.path ?? "path unknown"} · {fmtTime(s.created_at)}</div></td>
                </tr>))}</tbody></table>}
            </Async>
          </Panel>
        </div>
        {active ? <SessionView id={active} /> : <Panel title="Session"><Empty>Select or import a session.</Empty></Panel>}
      </div>
    </>
  );
}

function ImportForm({ projectId, onDone }: { projectId: string; onDone: (sessionId: string | null) => void }) {
  const endpoints = useQuery<Endpoint[]>("/api/endpoints");
  const [kind, setKind] = useState("getstats");
  const [side, setSide] = useState("local");
  const [endpoint, setEndpoint] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [err, setErr] = useState<ApiError | null>(null);
  const [res, setRes] = useState<{ new_findings: string[]; observations: number } | null>(null);
  const [busy, setBusy] = useState(false);
  return (
    <Panel title="Import">
      <form className="form" onSubmit={async (e) => {
        e.preventDefault();
        if (!file) return;
        const fd = new FormData();
        fd.set("file", file); fd.set("kind", kind); fd.set("sdp_side", side);
        if (endpoint) fd.set("endpoint_id", endpoint);
        setBusy(true);
        try {
          const r = await api.upload<{ new_findings: string[]; observations: number; session_ids?: string[] }>(`/api/projects/${projectId}/webrtc/import`, fd);
          setRes(r); setErr(null); onDone(r.session_ids?.[0] ?? null);
        } catch (x) { setErr(x as ApiError); } finally { setBusy(false); }
      }}>
        <div className="grid g2">
          <label className="field">Type<select value={kind} onChange={(e) => setKind(e.target.value)}><option value="getstats">getStats / webrtc-internals</option><option value="sdp">SDP</option></select></label>
          {kind === "sdp" && <label className="field">SDP side<select value={side} onChange={(e) => setSide(e.target.value)}><option value="local">local (this device)</option><option value="remote">remote (peer)</option></select></label>}
        </div>
        <label className="field">Observed on device
          <select value={endpoint} onChange={(e) => setEndpoint(e.target.value)}>
            <option value="">unspecified</option>
            {endpoints.data?.map((d) => <option key={d.id} value={d.id}>{d.label}</option>)}
          </select></label>
        <label className="field">File<input type="file" accept=".json,.sdp,.txt" onChange={(e) => setFile(e.target.files?.[0] ?? null)} /></label>
        <div className="small muted">Stored encrypted; ICE passwords and SDES keys are redacted before storage.</div>
        {err && <ErrorState error={err} />}
        {res && <div className="small ok" role="status">{res.observations} observations, {res.new_findings.length} new findings.</div>}
        <div><button className="btn primary" disabled={!file || busy}>{busy ? "Importing…" : "Import"}</button></div>
      </form>
    </Panel>
  );
}

function SessionView({ id }: { id: string }) {
  const q = useQuery<WebRTCSessionDetail>(`/api/webrtc/sessions/${id}`);
  return (
    <Async q={q}>
      {(s) => (
        <div className="grid" style={{ alignContent: "start" }}>
          <Panel title={`Topology — ${s.label ?? s.id}`} bodyClass="">
            <div style={{ height: 320 }}><Topology s={s} /></div>
            <div className="small muted" style={{ padding: "6px 12px" }}>
              Solid animated edge = selected candidate pair (observed). Dashed = inferred relationship (e.g. candidates reach the signaling server because they were delivered to the peer).
            </div>
          </Panel>
          <div className="grid g2">
            <Panel title="Selected path & transport">
              <dl className="kv">
                <dt>Path</dt><dd>{s.summary.selected_pair?.path ?? "unknown"}</dd>
                <dt>Selection basis</dt><dd>{s.summary.selected_pair?.basis ?? "no selected pair"}</dd>
                <dt>Local / remote type</dt><dd>{s.summary.selected_pair ? `${s.summary.selected_pair.local_type} / ${s.summary.selected_pair.remote_type}` : "—"}</dd>
                <dt>RTT</dt><dd>{s.summary.selected_pair?.current_rtt_ms != null ? `${s.summary.selected_pair.current_rtt_ms} ms` : "—"}</dd>
                {Object.entries(s.summary.transport ?? {}).map(([k, v]) => <FragmentKV key={k} k={k} v={String(v)} />)}
              </dl>
            </Panel>
            <Panel title="Media quality">
              {Object.keys(s.summary.quality ?? {}).length === 0 ? <Empty>No RTP statistics in this export.</Empty> : (
                <dl className="kv">{Object.entries(s.summary.quality).map(([k, v]) => <FragmentKV key={k} k={k} v={Object.entries(v as object).map(([a, b]) => `${a}=${b}`).join("  ")} />)}</dl>
              )}
            </Panel>
          </div>
          <Panel title="ICE candidates & who can see them" bodyClass="">
            {s.candidates.length === 0 ? <Empty>No candidates.</Empty> : (
              <div style={{ overflow: "auto" }}>
                <table className="data">
                  <thead><tr><th>Side</th><th>Type</th><th>Proto</th><th>Address</th><th>Class</th>{PARTIES.map((p) => <th key={p} title={p}>{PARTY_LABEL[p]}</th>)}</tr></thead>
                  <tbody>{s.candidates.map((c) => {
                    const inPair = s.pairs.find((p) => p.selected && (p.local_candidate_stats_id === c.stats_id || p.remote_candidate_stats_id === c.stats_id));
                    return (
                      <tr key={c.id} className={inPair ? "selected" : ""}>
                        <td>{c.side}{inPair && <span className="badge ok" style={{ marginLeft: 4 }}>selected</span>}</td>
                        <td>{c.candidate_type}</td><td>{c.protocol ?? "—"}</td>
                        <td className="mono">{c.address ?? "—"}{c.port ? `:${c.port}` : ""}</td>
                        <td><span className={`badge ${["public", "private", "cgnat", "ula", "link_local"].includes(c.address_class) && c.candidate_type !== "relay" ? "privacy" : "muted"}`}>{c.address_class}</span></td>
                        {PARTIES.map((p) => <td key={p} style={{ textAlign: "center" }}>{c.visible_to.includes(p) ? "●" : <span className="muted">·</span>}</td>)}
                      </tr>
                    );
                  })}</tbody>
                </table>
              </div>
            )}
            <div className="small muted" style={{ padding: "6px 12px" }}>
              Visibility is derived from protocol roles: remote candidates were delivered to this device, so the signaling server relayed them. Local candidates' delivery is confirmed only by the other device's export (cross-device correlation, phase 9).
            </div>
          </Panel>
          <Panel title="Candidate pairs" bodyClass="">
            <table className="data"><thead><tr><th>Pair</th><th>State</th><th>Nominated</th><th>Selected</th><th>RTT</th><th>Sent / Recv</th></tr></thead>
              <tbody>{s.pairs.map((p) => (
                <tr key={p.id} className={p.selected ? "selected" : ""}>
                  <td className="mono small">{p.local_candidate_stats_id} ↔ {p.remote_candidate_stats_id}</td><td>{p.state ?? "—"}</td>
                  <td>{p.nominated == null ? "—" : String(p.nominated)}</td><td>{p.selected ? "yes" : ""}</td>
                  <td>{p.current_rtt != null ? `${(p.current_rtt * 1000).toFixed(1)} ms` : "—"}</td>
                  <td className="mono small">{p.bytes_sent ?? "—"} / {p.bytes_received ?? "—"}</td>
                </tr>))}</tbody></table>
          </Panel>
        </div>
      )}
    </Async>
  );
}

function FragmentKV({ k, v }: { k: string; v: string }) {
  return <><dt>{k}</dt><dd className="mono small">{v}</dd></>;
}

function Topology({ s }: { s: WebRTCSessionDetail }) {
  const { nodes, edges } = useMemo(() => buildTopology(s), [s]);
  return (
    <ReactFlow nodes={nodes} edges={edges} fitView nodesConnectable={false} proOptions={{ hideAttribution: true }}>
      <Background gap={20} color="#1c2635" />
      <Controls showInteractive={false} />
    </ReactFlow>
  );
}

const nodeStyle = (tone: string) => ({
  background: "#141b25", color: "#e6edf5", border: `1px solid ${tone}`, borderRadius: 6, fontSize: 12, padding: 8, width: 170,
});

export function buildTopology(s: WebRTCSessionDetail): { nodes: Node[]; edges: Edge[] } {
  const byId = new Map(s.candidates.map((c) => [c.stats_id, c]));
  const pair = s.pairs.find((p) => p.selected);
  const lc = pair ? byId.get(pair.local_candidate_stats_id) : undefined;
  const rc = pair ? byId.get(pair.remote_candidate_stats_id) : undefined;
  const hasRelay = s.candidates.some((c) => c.candidate_type === "relay");
  const hasSrflx = s.candidates.some((c) => c.candidate_type === "srflx" && c.side === "local");
  const hasRemote = s.candidates.some((c) => c.side === "remote");
  const nodes: Node[] = [
    { id: "local", position: { x: 0, y: 120 }, data: { label: `This device${s.endpoint_id ? ` (${s.endpoint_id})` : ""}` }, style: nodeStyle("#3ec5ff") },
    { id: "remote", position: { x: 520, y: 120 }, data: { label: "Remote participant" }, style: nodeStyle("#b48cff") },
  ];
  const edges: Edge[] = [];
  if (hasRemote) {
    nodes.push({ id: "signal", position: { x: 260, y: 0 }, data: { label: "Application / signaling server (inferred)" }, style: nodeStyle("#2f4057") });
    edges.push({ id: "s1", source: "local", target: "signal", style: { strokeDasharray: "5 4", stroke: "#5a6b82" }, label: "SDP / candidates" });
    edges.push({ id: "s2", source: "signal", target: "remote", style: { strokeDasharray: "5 4", stroke: "#5a6b82" } });
  }
  if (hasSrflx) {
    nodes.push({ id: "stun", position: { x: -40, y: 270 }, data: { label: "STUN server" }, style: nodeStyle("#2f4057") });
    edges.push({ id: "st", source: "local", target: "stun", style: { strokeDasharray: "5 4", stroke: "#5a6b82" }, label: "binding" });
  }
  const relayed = lc?.candidate_type === "relay" || rc?.candidate_type === "relay";
  if (hasRelay) nodes.push({ id: "turn", position: { x: 260, y: 260 }, data: { label: "TURN relay" }, style: nodeStyle(relayed ? "#34d399" : "#2f4057") });
  const media = { stroke: "#34d399", strokeWidth: 2 };
  if (pair && relayed) {
    edges.push({ id: "m1", source: "local", target: "turn", animated: true, style: media, label: "media (selected)", markerEnd: { type: MarkerType.ArrowClosed } });
    edges.push({ id: "m2", source: "turn", target: "remote", animated: true, style: media });
  } else if (pair && lc && rc) {
    edges.push({ id: "m", source: "local", target: "remote", animated: true, style: { ...media, stroke: "#f5b041" },
      label: `direct media: ${lc.candidate_type} ↔ ${rc.candidate_type}`, markerEnd: { type: MarkerType.ArrowClosed } });
  } else {
    edges.push({ id: "u", source: "local", target: "remote", style: { strokeDasharray: "2 6", stroke: "#7d8ba0" }, label: "media path unknown" });
  }
  return { nodes, edges };
}
