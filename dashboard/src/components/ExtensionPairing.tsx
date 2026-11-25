import { useState } from "react";
import { api, type ApiError, type BrowserSession, type Endpoint, type ExtensionToken, type ExtensionTokenCreated } from "../lib/api";
import { fmtTime, useQuery } from "../lib/hooks";
import { Async, ErrorState, Panel } from "./ui";

/** Pair the browser extension with this controller and see what it recorded. */
export function ExtensionPairing({ projectId, endpoints }: { projectId: string | null; endpoints: Endpoint[] }) {
  const tokens = useQuery<ExtensionToken[]>(projectId ? `/api/extension/tokens?project_id=${projectId}` : null);
  const sessions = useQuery<BrowserSession[]>(projectId ? `/api/browser/sessions?project_id=${projectId}` : null, { live: true });
  const [label, setLabel] = useState("");
  const [endpointId, setEndpointId] = useState("");
  const [created, setCreated] = useState<ExtensionTokenCreated | null>(null);
  const [copied, setCopied] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const devName = (id: string | null) => endpoints.find((e) => e.id === id)?.label ?? "—";

  if (!projectId) return <Panel title="Browser extension"><p className="muted">Select a project first.</p></Panel>;

  return (
    <div className="grid g2">
      <Panel title="Pair browser extension">
        <form className="form" onSubmit={async (e) => {
          e.preventDefault();
          try {
            const t = await api.post<ExtensionTokenCreated>("/api/extension/tokens", { project_id: projectId, label, endpoint_id: endpointId || null });
            setCreated(t); setCopied(false); setLabel(""); setErr(null); tokens.refetch();
          } catch (x) { setErr(x as ApiError); }
        }}>
          <p className="small muted">The extension records only a tab you start it on, only for hosts covered by this project's scope authorizations, and shows a visible indicator while recording.</p>
          <div className="grid g2">
            <label className="field">Label<input required maxLength={100} value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Chrome on Device A" /></label>
            <label className="field">Device (optional)
              <select value={endpointId} onChange={(e) => setEndpointId(e.target.value)}>
                <option value="">— none —</option>
                {endpoints.map((d) => <option key={d.id} value={d.id}>{d.label}</option>)}
              </select>
            </label>
          </div>
          {err && <ErrorState error={err} />}
          <div><button className="btn primary">Create pairing token</button></div>
          {created && (
            <div className="token-once" role="status">
              <div className="small"><strong>Copy this token now — it will not be shown again.</strong> Paste it in the extension's options page.</div>
              <div className="row-flex">
                <code className="mono">{created.token}</code>
                <button type="button" className="btn" onClick={async () => { await navigator.clipboard.writeText(created.token); setCopied(true); }}>{copied ? "Copied" : "Copy"}</button>
                <button type="button" className="btn ghost" onClick={() => setCreated(null)}>Done</button>
              </div>
            </div>
          )}
        </form>
        <h3 className="sub-h">Tokens</h3>
        <Async q={tokens} empty={(d) => d.length === 0} emptyText="No pairing tokens yet.">
          {(ts) => (
            <table className="data"><thead><tr><th>Label</th><th>Device</th><th>Last used</th><th /></tr></thead><tbody>
              {ts.map((t) => (
                <tr key={t.id}>
                  <td><strong>{t.label}</strong><div className="mono small muted">{t.id}</div></td>
                  <td className="small">{devName(t.endpoint_id)}</td>
                  <td className="small">{t.last_used_at ? fmtTime(t.last_used_at) : <span className="muted">never</span>}</td>
                  <td style={{ textAlign: "right" }}>
                    {t.revoked_at ? <span className="badge muted">revoked</span> : (
                      <button className="btn ghost small" onClick={async () => {
                        if (!confirm(`Revoke "${t.label}"? The extension using it stops immediately and any active recording ends.`)) return;
                        try { await api.post(`/api/extension/tokens/${t.id}/revoke`); tokens.refetch(); sessions.refetch(); } catch (x) { setErr(x as ApiError); }
                      }}>Revoke</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody></table>
          )}
        </Async>
      </Panel>
      <Panel title="Browser recordings" bodyClass="">
        <Async q={sessions} empty={(d) => d.length === 0} emptyText="No recordings yet. Start one from the extension popup on an in-scope tab.">
          {(ss) => (
            <table className="data"><thead><tr><th>Origin</th><th>Status</th><th>Events</th><th>Started</th></tr></thead><tbody>
              {ss.map((s) => {
                const rejected = (s.counters.rejected_out_of_scope ?? 0) + (s.counters.rejected_invalid ?? 0);
                return (
                  <tr key={s.id}>
                    <td><span className="mono">{s.origin}</span><div className="small muted">{s.browser ?? "browser"} {s.browser_version ?? ""} · {devName(s.endpoint_id)}</div></td>
                    <td>{s.status === "active" ? <span className="badge rec">● recording</span> : <span className="badge muted">{s.counters.end_reason ?? "ended"}</span>}</td>
                    <td className="small"><span className="tabular">{s.counters.accepted ?? 0}</span> in {s.counters.batches ?? 0} batch(es){rejected ? <div className="muted">{rejected} rejected</div> : null}</td>
                    <td className="small">{fmtTime(s.started_at)}{s.ended_at ? <div className="muted">ended {fmtTime(s.ended_at)}</div> : null}</td>
                  </tr>
                );
              })}
            </tbody></table>
          )}
        </Async>
      </Panel>
    </div>
  );
}
