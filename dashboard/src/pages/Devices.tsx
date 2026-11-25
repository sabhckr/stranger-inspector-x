import { useMemo, useState } from "react";
import { api, type Agent, type ApiError, type Endpoint } from "../lib/api";
import { fmtTime, useQuery } from "../lib/hooks";
import { useProject } from "../lib/project";
import { Async, ErrorState, Panel } from "../components/ui";
import { ExtensionPairing } from "../components/ExtensionPairing";
import { AgentPairing } from "../components/AgentPairing";
import { AgentStatus, DeviceDrawer } from "../components/DeviceDrawer";

export function Devices() {
  const { projectId } = useProject();
  const q = useQuery<Endpoint[]>("/api/endpoints", { live: true });
  const agents = useQuery<Agent[]>(projectId ? `/api/agents?project_id=${projectId}` : "/api/agents", { live: true });
  const [label, setLabel] = useState("");
  const [os, setOs] = useState("");
  const [consent, setConsent] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);

  // The current agent of each device (newest pairing wins; revoked/replaced ones are history).
  const byEndpoint = useMemo(() => {
    const m = new Map<string, Agent>();
    for (const a of agents.data ?? []) {
      const cur = m.get(a.endpoint_id);
      if (!cur || (cur.status !== "paired" && a.status === "paired") || (cur.status === a.status && a.paired_at > cur.paired_at)) m.set(a.endpoint_id, a);
    }
    return m;
  }, [agents.data]);
  const paired = useMemo(() => new Set([...byEndpoint.values()].filter((a) => a.status === "paired").map((a) => a.endpoint_id)), [byEndpoint]);
  const devices = (q.data ?? []).filter((d) => !projectId || d.project_id === projectId || d.project_id === null);
  const open = devices.find((d) => d.id === openId) ?? null;

  return (
    <>
      <div className="page-head"><div><h1>Devices</h1><p>Physical test endpoints (Device A, Device B, …), their agents and paired browsers. Each device has its own independently authenticated agent.</p></div></div>
      <div className="grid g2">
        <Panel title="Devices" bodyClass="">
          <Async q={q} empty={() => devices.length === 0} emptyText="No devices yet. Pair an agent or register a device.">
            {() => (
              <table className="data clickable"><thead><tr><th>Device</th><th>Agent</th><th>Consent</th></tr></thead><tbody>{devices.map((d) => {
                const a = byEndpoint.get(d.id);
                return (
                  <tr key={d.id} onClick={() => setOpenId(d.id)} tabIndex={0} onKeyDown={(e) => e.key === "Enter" && setOpenId(d.id)} aria-label={`Open ${d.label}`}>
                    <td><strong>{d.label}</strong><div className="mono small muted">{d.id}{d.os ? ` · ${d.os}` : ""}</div></td>
                    <td><AgentStatus agent={a} />{a?.status === "paired" ? <div className="small muted">{a.capabilities.length} operation(s) enabled</div> : null}</td>
                    <td className="small">{fmtTime(d.consent_recorded_at)}</td>
                  </tr>
                );
              })}</tbody></table>
            )}
          </Async>
        </Panel>
        {projectId ? <AgentPairing projectId={projectId} endpoints={devices} pairedEndpointIds={paired} /> : <Panel title="Pair an endpoint agent"><p className="muted">Select a project first.</p></Panel>}
      </div>
      <div className="grid g2" style={{ marginTop: 12 }}>
        <Panel title="Register a device without an agent">
          <form className="form" onSubmit={async (e) => {
            e.preventDefault();
            try { await api.post("/api/endpoints", { label, os: os || null, consent, project_id: projectId }); setLabel(""); setOs(""); setConsent(false); setErr(null); q.refetch(); }
            catch (x) { setErr(x as ApiError); }
          }}>
            <p className="small muted">For devices whose data you import manually (WebRTC exports) or record with the browser extension.</p>
            <div className="grid g2">
              <label className="field">Label<input required value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Device A — laptop, home ISP" /></label>
              <label className="field">OS / browser (optional)<input value={os} onChange={(e) => setOs(e.target.value)} /></label>
            </div>
            <label className="check"><input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} />The owner of this device consents to diagnostics being collected from it.</label>
            {err && <ErrorState error={err} />}
            <div><button className="btn primary" disabled={!consent}>Register</button></div>
          </form>
        </Panel>
      </div>
      <div style={{ marginTop: 12 }}>
        <ExtensionPairing projectId={projectId} endpoints={q.data ?? []} />
      </div>
      {projectId && (
        <DeviceDrawer endpoint={open} agent={open ? byEndpoint.get(open.id) : undefined} projectId={projectId}
          onClose={() => setOpenId(null)} onChanged={() => { agents.refetch(); q.refetch(); }} />
      )}
    </>
  );
}
