import { useEffect, useState } from "react";
import { api, type AgentGateway, type ApiError, type Endpoint, type Enrollment, type EnrollmentCreated } from "../lib/api";
import { useQuery } from "../lib/hooks";
import { Async, ErrorState, Panel } from "./ui";

function useCountdown(until: string | null) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!until) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [until]);
  if (!until) return null;
  const s = Math.max(0, Math.floor((Date.parse(until) - now) / 1000));
  return { expired: s === 0, text: `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}` };
}

/** Create a single-use, 10-minute enrollment for a device and show it exactly once. */
export function AgentPairing({ projectId, endpoints, pairedEndpointIds }: { projectId: string; endpoints: Endpoint[]; pairedEndpointIds: Set<string> }) {
  const gw = useQuery<AgentGateway>("/api/agents/gateway", { live: true });
  const pending = useQuery<Enrollment[]>(`/api/agents/enrollments?project_id=${projectId}`, { live: true });
  const [target, setTarget] = useState("new");
  const [label, setLabel] = useState("");
  const [created, setCreated] = useState<EnrollmentCreated | null>(null);
  const [copied, setCopied] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const cd = useCountdown(created?.expires_at ?? null);
  const used = created && !(pending.data ?? []).some((e) => e.id === created.id) && pending.data !== undefined;

  return (
    <Panel title="Pair an endpoint agent">
      <Async q={gw}>
        {(g) =>
          !g.running ? (
            <div className="notice warn small">
              The agent gateway is not running. Start the controller with <code>strangerx serve</code>; for other devices on your network add <code>--agent-host 0.0.0.0</code>.
            </div>
          ) : (
            <form
              className="form"
              onSubmit={async (e) => {
                e.preventDefault();
                try {
                  const body = target === "new" ? { project_id: projectId, label } : { project_id: projectId, endpoint_id: target };
                  setCreated(await api.post<EnrollmentCreated>("/api/agents/enrollments", body));
                  setCopied(false); setLabel(""); setErr(null); pending.refetch();
                } catch (x) { setErr(x as ApiError); }
              }}
            >
              <p className="small muted">
                Run the agent on the device itself. The device owner sees every operation it can perform and must type their consent; they can disable any operation. Gateway: <span className="mono">{g.urls.join(", ")}</span> · certificate <span className="mono">{g.fingerprint?.slice(0, 16)}…</span>
              </p>
              <div className="grid g2">
                <label className="field">Device
                  <select value={target} onChange={(e) => setTarget(e.target.value)}>
                    <option value="new">New device…</option>
                    {endpoints.map((d) => <option key={d.id} value={d.id}>{d.label}{pairedEndpointIds.has(d.id) ? " (re-pair: replaces current agent)" : ""}</option>)}
                  </select>
                </label>
                {target === "new" && <label className="field">Label<input required maxLength={100} value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Device B — remote laptop, mobile ISP" /></label>}
              </div>
              {err && <ErrorState error={err} />}
              <div><button className="btn primary">Create enrollment</button></div>
            </form>
          )
        }
      </Async>
      {created && (
        <div className="token-once" role="status" style={{ marginTop: 12 }}>
          {used ? (
            <div className="small"><strong>Enrollment used.</strong> The device should now appear below as connected once <code>six-agent run</code> is started.</div>
          ) : cd?.expired ? (
            <div className="small"><strong>Expired.</strong> Create a new enrollment.</div>
          ) : (
            <>
              <div className="small"><strong>Single use, expires in {cd?.text}.</strong> Shown once — on <b>{created.endpoint_label}</b>, install the agent (<code>pip install ./agent</code>) and run:</div>
              <div className="row-flex">
                <code className="mono">{created.command}</code>
                <button type="button" className="btn" onClick={async () => { await navigator.clipboard.writeText(created.command); setCopied(true); }}>{copied ? "Copied" : "Copy"}</button>
              </div>
              <div className="small muted">Then <code>six-agent run</code>. The agent pins certificate {created.fingerprint.slice(0, 16)}… and refuses any other.</div>
            </>
          )}
          <div><button type="button" className="btn ghost small" onClick={() => setCreated(null)}>Done</button></div>
        </div>
      )}
      <Async q={pending} empty={(d) => d.length === 0} emptyText="No pending enrollments.">
        {(ps) => (
          <>
            <h3 className="sub-h">Pending enrollments</h3>
            <table className="data"><tbody>{ps.map((p) => (
              <tr key={p.id}>
                <td><strong>{p.endpoint_label}</strong><div className="small muted">expires {new Date(p.expires_at).toLocaleTimeString()}</div></td>
                <td style={{ textAlign: "right" }}><button className="btn ghost small" onClick={async () => { await api.post(`/api/agents/enrollments/${p.id}/cancel`); pending.refetch(); }}>Cancel</button></td>
              </tr>))}</tbody></table>
          </>
        )}
      </Async>
    </Panel>
  );
}
