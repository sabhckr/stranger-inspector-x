import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api, type Agent, type AgentJob, type AgentOp, type ApiError, type Diagnostics, type Endpoint, type Target } from "../lib/api";
import { fmtBytes, fmtTime, useQuery } from "../lib/hooks";
import { Async, Drawer, ErrorState } from "./ui";

const JOB_TONE: Record<string, string> = { done: "ok", failed: "crit", expired: "muted", cancelled: "muted", queued: "warn", sent: "info" };
const WHO: Record<string, string> = {
  application_server: "servers it connects to", remote_peer: "WebRTC peers", stun_turn: "STUN/TURN", network_path: "network path / resolver operator", local_device: "this device",
};

function hostOf(u: string) {
  try { return new URL(u).hostname; } catch { return null; }
}

export function AgentStatus({ agent }: { agent: Agent | undefined }) {
  if (!agent) return <span className="badge muted">no agent</span>;
  if (agent.status !== "paired") return <span className="badge muted">{agent.status}</span>;
  return agent.connected
    ? <span className="row-flex small"><span className="dot on" aria-hidden />connected</span>
    : <span className="row-flex small muted"><span className="dot" aria-hidden />offline{agent.last_seen_at ? ` · seen ${fmtTime(agent.last_seen_at)}` : ""}</span>;
}

function Seen({ at }: { at: string | null }) {
  return <span className="small muted">{at ? `observed ${fmtTime(at)}` : "not collected yet"}</span>;
}

export function DeviceDrawer({ endpoint, agent, projectId, onClose, onChanged }: {
  endpoint: Endpoint | null; agent: Agent | undefined; projectId: string; onClose: () => void; onChanged: () => void;
}) {
  const open = endpoint !== null;
  const ops = useQuery<AgentOp[]>(open ? "/api/agents/ops" : null);
  const targets = useQuery<Target[]>(open ? `/api/projects/${projectId}/targets` : null);
  const jobs = useQuery<AgentJob[]>(open && agent ? `/api/agents/${agent.id}/jobs?limit=30` : null, { live: true });
  const diag = useQuery<Diagnostics>(open ? `/api/endpoints/${endpoint!.id}/diagnostics` : null, { live: true });
  const [sel, setSel] = useState<Set<string>>(new Set(["system.info", "net.interfaces", "net.routes", "net.dns", "net.public_ip", "net.nat", "net.stats"]));
  const [latencyUrl, setLatencyUrl] = useState("");
  const [capHosts, setCapHosts] = useState<Set<string> | null>(null);
  const [capSecs, setCapSecs] = useState(30);
  const [capStun, setCapStun] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const targetHosts = useMemo(() => [...new Set((targets.data ?? []).map((t) => hostOf(t.base_url)).filter(Boolean) as string[])], [targets.data]);
  const chosenHosts = [...(capHosts ?? new Set(targetHosts))].filter((h) => targetHosts.includes(h)).slice(0, 16);
  const caps = new Set(agent?.capabilities ?? []);
  const usable = agent?.status === "paired";

  const run = async () => {
    if (!agent) return;
    if (sel.has("capture.packets") && caps.has("capture.packets") && chosenHosts.length === 0) {
      setErr({ status: 0, code: "validation_failed", message: "Packet capture needs at least one in-scope host.", hint: "Tick a host under “Packet capture on this device”, or untick the capture." });
      return;
    }
    setBusy(true); setErr(null);
    try {
      for (const op of sel) {
        if (!caps.has(op) || op === "net.latency" || op === "capture.packets") continue;
        await api.post(`/api/agents/${agent.id}/jobs`, { op, params: op === "net.dns" ? { hosts: targetHosts.slice(0, 10) } : {} });
      }
      if (sel.has("net.latency") && caps.has("net.latency") && latencyUrl)
        await api.post(`/api/agents/${agent.id}/jobs`, { op: "net.latency", params: { url: latencyUrl, samples: 5 } });
      if (sel.has("capture.packets") && caps.has("capture.packets") && chosenHosts.length)
        await api.post(`/api/agents/${agent.id}/jobs`, { op: "capture.packets", params: { hosts: chosenHosts, duration_s: capSecs, max_kb: 5000, include_stun: capStun } });
      jobs.refetch();
    } catch (x) { setErr(x as ApiError); }
    finally { setBusy(false); }
  };

  return (
    <Drawer open={open} onClose={onClose} label="Device details" title={<div><div className="small muted">Device</div><strong>{endpoint?.label}</strong> <AgentStatus agent={agent} /></div>}>
      {!agent ? (
        <p className="muted">No agent is paired with this device. Create an enrollment under “Pair an endpoint agent”.</p>
      ) : (
        <>
          <dl className="kv">
            <dt>Agent</dt><dd className="mono">{agent.id}</dd>
            <dt>Device key</dt><dd className="mono">{agent.fingerprint.slice(0, 32)}…</dd>
            <dt>System</dt><dd>{agent.os_version ?? "—"} · {agent.hostname ?? "—"} · agent {agent.agent_version ?? "?"}</dd>
            <dt>Last address</dt><dd className="mono">{agent.last_ip ?? "—"}</dd>
            <dt>Paired</dt><dd>{fmtTime(agent.paired_at)}{agent.revoked_at ? ` · ${agent.status} ${fmtTime(agent.revoked_at)}` : ""}</dd>
            <dt>Owner consent</dt><dd className="small">{agent.consent.statement ?? "—"} <span className="muted">({agent.consent.accepted_at ?? "?"})</span></dd>
          </dl>

          <h3 className="sub-h">Run diagnostics</h3>
          <Async q={ops}>
            {(os) => (
              <div className="ops-list">
                {os.map((o) => {
                  const enabled = caps.has(o.name);
                  return (
                    <label key={o.name} className={`check op ${enabled ? "" : "disabled"}`} title={o.collects}>
                      <input type="checkbox" disabled={!enabled || !usable} checked={enabled && sel.has(o.name)}
                        onChange={(e) => { const n = new Set(sel); if (e.target.checked) n.add(o.name); else n.delete(o.name); setSel(n); }} />
                      <span><strong>{o.title}</strong> <span className="mono small muted">{o.name}</span>
                        <div className="small muted">{enabled ? o.description : "Disabled by the device owner."}{o.network !== "none" && enabled ? ` Network: ${o.network}.` : ""}</div>
                      </span>
                    </label>
                  );
                })}
              </div>
            )}
          </Async>
          {sel.has("net.latency") && caps.has("net.latency") && (
            <label className="field" style={{ marginTop: 6 }}>Latency target (in-scope)
              <select value={latencyUrl} onChange={(e) => setLatencyUrl(e.target.value)}>
                <option value="">— choose a project target —</option>
                {(targets.data ?? []).map((t) => <option key={t.id} value={t.base_url}>{t.name} · {t.base_url}</option>)}
              </select>
            </label>
          )}
          {sel.has("capture.packets") && caps.has("capture.packets") && (
            <div className="notice small" style={{ marginTop: 6 }}>
              <div><strong>Packet capture on this device</strong> — records only traffic to/from these in-scope hosts (resolved on the device); the device shows it while it runs. The controller re-checks the file against the scope before storing it as encrypted evidence.</div>
              {targetHosts.length === 0 ? <div className="warn">No project targets: add one to choose hosts.</div> : (
                <div className="row-flex wrap" style={{ marginTop: 4 }}>{targetHosts.map((h) => (
                  <label key={h} className="check"><input type="checkbox" checked={chosenHosts.includes(h)}
                    onChange={(e) => { const n = new Set(chosenHosts); if (e.target.checked) n.add(h); else n.delete(h); setCapHosts(n); }} /> <span className="mono">{h}</span></label>))}</div>)}
              <div className="row-flex" style={{ marginTop: 4 }}>
                <label className="field inline">Duration (s)
                  <input type="number" min={1} max={120} value={capSecs} onChange={(e) => setCapSecs(Math.max(1, Math.min(120, Number(e.target.value) || 1)))} style={{ width: 70 }} /></label>
                <label className="check"><input type="checkbox" checked={capStun} onChange={(e) => setCapStun(e.target.checked)} /> also STUN/TURN messages (any server)</label>
              </div>
              <div className="muted">Limits: ≤120 s, 5 MB for this request. Encrypted payloads stay encrypted; only metadata is analysed.</div>
            </div>
          )}
          {sel.has("net.dns") && caps.has("net.dns") && <div className="small muted" style={{ marginTop: 4 }}>DNS lookups: {targetHosts.join(", ") || "none (no project targets) — resolvers only"}</div>}
          {err && <ErrorState error={err} />}
          <div className="row-flex" style={{ marginTop: 8 }}>
            <button className="btn primary" disabled={!usable || busy || sel.size === 0} onClick={run}>{busy ? "Requesting…" : agent.connected ? "Run selected" : "Queue selected (agent offline, 10 min)"}</button>
            {usable && <button className="btn ghost" onClick={async () => {
              if (!confirm(`Revoke the agent on "${endpoint?.label}"? It is disconnected now and can never authenticate again.`)) return;
              await api.post(`/api/agents/${agent.id}/revoke`); onChanged();
            }}>Revoke agent</button>}
          </div>

          <h3 className="sub-h">Requests</h3>
          <Async q={jobs} empty={(d) => d.length === 0} emptyText="Nothing requested yet.">
            {(js) => (
              <table className="data"><tbody>{js.map((j) => (
                <tr key={j.id}>
                  <td className="mono small">{j.op}</td>
                  <td><span className={`badge ${JOB_TONE[j.status] ?? ""}`}>{j.status}</span>{j.error && <div className="small muted">{j.error.code}: {j.error.message}</div>}
                    {typeof j.result?.capture_id === "string" && <div className="small"><Link to={`/network?capture=${j.result.capture_id}`}>Open capture →</Link></div>}</td>
                  <td className="small muted">{fmtTime(j.finished_at ?? j.created_at)}</td>
                </tr>))}</tbody></table>
            )}
          </Async>
        </>
      )}

      <Async q={diag}>{(d) => <DiagnosticsView d={d} />}</Async>
    </Drawer>
  );
}

function DiagnosticsView({ d }: { d: Diagnostics }) {
  const L = d.device_local, O = d.observable_by_others;
  const sys = L.system.data;
  return (
    <div className="grid g2 diag" style={{ marginTop: 16 }}>
      <section className="diag-col">
        <h3 className="sub-h">On this device only</h3>
        <p className="small muted">{L.note}</p>
        <div className="diag-item"><div className="row-flex"><strong>System</strong><Seen at={L.system.observed_at} /></div>
          {sys.os ? <div className="small">{sys.os} {sys.os_version} · {sys.arch} · {sys.hostname}</div> : null}</div>
        <div className="diag-item"><div className="row-flex"><strong>Addresses</strong><Seen at={L.addresses.observed_at} /></div>
          <table className="data compact"><tbody>{L.addresses.data.filter((a) => a.class !== "loopback").map((a, i) => (
            <tr key={i}><td className="small">{a.interface}</td><td className="mono small">{a.address}</td><td><span className={`badge ${a.class === "public" ? "warn" : "muted"}`}>{a.class}</span></td></tr>))}</tbody></table></div>
        <div className="diag-item"><div className="row-flex"><strong>Default gateway</strong><Seen at={L.default_routes.observed_at} /></div>
          {L.default_routes.data.map((r, i) => <div key={i} className="small mono">{r.family} {r.gateway} ({r.interface})</div>)}</div>
        <div className="diag-item"><div className="row-flex"><strong>DNS resolvers</strong><Seen at={L.dns_resolvers.observed_at} /></div>
          {L.dns_resolvers.data.map((r, i) => <div key={i} className="small"><span className="mono">{r.address}</span> <span className="muted">{r.class}{r.note ? ` · ${r.note}` : ""}</span></div>)}</div>
        <div className="diag-item"><div className="row-flex"><strong>Interface counters</strong><Seen at={L.interface_stats.observed_at} /></div>
          {L.interface_stats.data.filter((s) => s.bytes_recv > 0).slice(0, 6).map((s) => (
            <div key={s.name} className="small"><span className="mono">{s.name}</span> ↓{fmtBytes(s.bytes_recv)} ↑{fmtBytes(s.bytes_sent)}{s.errin + s.errout + s.dropin + s.dropout ? <span className="warn"> · {s.errin + s.errout} err, {s.dropin + s.dropout} drop</span> : null}</div>))}</div>
      </section>
      <section className="diag-col observable">
        <h3 className="sub-h">Visible to others</h3>
        <p className="small muted">{O.note}</p>
        <div className="diag-item"><div className="row-flex"><strong>Public address</strong><Seen at={O.public_addresses.observed_at} /></div>
          {O.public_addresses.data.map((p, i) => (
            <div key={i} className="small"><span className="mono">{p.ip}</span> <span className="muted">via {p.source}{p.asn ? ` · ${p.asn}` : ""}{p.org ? ` ${p.org}` : ""}{p.country ? ` · ${p.country} (registry estimate)` : ""}</span>{p.note ? <div className="muted">{p.note}</div> : null}</div>))}
          <div className="small muted">Seen by: {(O.public_addresses.visible_to ?? []).map((w) => WHO[w] ?? w).join(", ")}</div></div>
        <div className="diag-item"><div className="row-flex"><strong>NAT</strong><Seen at={O.nat_mappings.observed_at} /></div>
          {O.nat_mappings.verdict ? <div className="small">NAT {O.nat_mappings.verdict.nat} · mapping {O.nat_mappings.verdict.mapping.replace(/_/g, " ")}{O.nat_mappings.verdict.cgnat ? " · carrier-grade NAT" : ""}</div> : null}
          {O.nat_mappings.data.map((m, i) => <div key={i} className="small mono">{m.server} → {m.mapped_address}:{m.mapped_port}</div>)}
          {O.nat_mappings.verdict?.notes.map((n, i) => <div key={i} className="small muted">{n}</div>)}</div>
        <div className="diag-item"><div className="row-flex"><strong>DNS lookups</strong><Seen at={O.dns_lookups.observed_at} /></div>
          {O.dns_lookups.data.map((l) => <div key={l.host} className="small"><span className="mono">{l.host}</span> → {l.error ? <span className="warn">{l.error}</span> : <span className="mono">{l.addresses.join(", ")}</span>} <span className="muted">{l.ms} ms</span></div>)}
          <div className="small muted">Seen by: the resolver operator and network path.</div></div>
        <div className="diag-item"><div className="row-flex"><strong>Latency</strong><Seen at={O.latency.observed_at} /></div>
          {O.latency.data.target ? <div className="small">{O.latency.data.target}: avg {O.latency.data.avg_ms ?? "—"} ms (min {O.latency.data.min_ms ?? "—"}, max {O.latency.data.max_ms ?? "—"}), loss {O.latency.data.loss_pct}%</div> : null}</div>
      </section>
    </div>
  );
}
