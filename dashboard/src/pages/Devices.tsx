import { useState } from "react";
import { api, type ApiError, type Endpoint } from "../lib/api";
import { fmtTime, useQuery } from "../lib/hooks";
import { useProject } from "../lib/project";
import { Async, ErrorState, Panel, PhaseNotice } from "../components/ui";
import { ExtensionPairing } from "../components/ExtensionPairing";

export function Devices() {
  const { projectId } = useProject();
  const q = useQuery<Endpoint[]>("/api/endpoints");
  const [label, setLabel] = useState("");
  const [os, setOs] = useState("");
  const [consent, setConsent] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  return (
    <>
      <div className="page-head"><div><h1>Devices</h1><p>Physical test endpoints (Device A, Device B, …). Imported WebRTC stats are attributed to the device they were collected on.</p></div></div>
      <div className="grid g2">
        <Panel title="Register device">
          <form className="form" onSubmit={async (e) => {
            e.preventDefault();
            try { await api.post("/api/endpoints", { label, os: os || null, consent, project_id: projectId }); setLabel(""); setOs(""); setConsent(false); setErr(null); q.refetch(); }
            catch (x) { setErr(x as ApiError); }
          }}>
            <div className="grid g2">
              <label className="field">Label<input required value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Device A — laptop, home ISP" /></label>
              <label className="field">OS / browser (optional)<input value={os} onChange={(e) => setOs(e.target.value)} /></label>
            </div>
            <label className="check"><input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} />The owner of this device consents to diagnostics being collected from it.</label>
            {err && <ErrorState error={err} />}
            <div><button className="btn primary" disabled={!consent}>Register</button></div>
          </form>
        </Panel>
        <Panel title="Registered devices" bodyClass="">
          <Async q={q} empty={(d) => d.length === 0} emptyText="No devices registered.">
            {(ds) => <table className="data"><thead><tr><th>Device</th><th>Agent</th><th>Consent</th></tr></thead><tbody>{ds.map((d) => (
              <tr key={d.id}><td><strong>{d.label}</strong><div className="mono small muted">{d.id}{d.os ? ` · ${d.os}` : ""}</div></td>
                <td><span className="badge muted">not paired</span></td><td className="small">{fmtTime(d.consent_recorded_at)}</td></tr>))}</tbody></table>}
          </Async>
        </Panel>
      </div>
      <div style={{ marginTop: 12 }}>
        <ExtensionPairing projectId={projectId} endpoints={q.data ?? []} />
      </div>
      <div style={{ marginTop: 12 }}>
        <PhaseNotice phase={4} title="Endpoint agents & authenticated pairing">
          Agents will pair with a single-use, 10-minute enrollment code, receive a per-device credential over TLS with a pinned controller certificate, and expose only documented diagnostics (interfaces, public IP via an approved echo endpoint, DNS resolver, latency, authorized captures). There is no remote shell.
        </PhaseNotice>
      </div>
    </>
  );
}
