import { Link } from "react-router-dom";
import type { Diagnostics, Finding, Overview as OverviewT } from "../lib/api";
import { fmtTime, useQuery } from "../lib/hooks";
import { useLive } from "../lib/live";
import { useProject } from "../lib/project";
import { Async, Empty, Panel, SeverityBadge, Stat, StatusBadge } from "../components/ui";

const SEVS = ["critical", "high", "medium", "low", "info"] as const;

export function Overview({ onOpenFinding }: { onOpenFinding: (id: string) => void }) {
  const { projectId } = useProject();
  const pq = projectId ? `?project_id=${projectId}` : "";
  const ov = useQuery<OverviewT>(`/api/overview${pq}`, { live: true });
  const diag = useQuery<Diagnostics>("/api/diagnostics");
  const recent = useQuery<Finding[]>(`/api/findings${pq ? pq + "&" : "?"}limit=8`, { live: true });
  const { events, conn } = useLive();

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Overview</h1>
          <p>Every number on this screen is read from the controller database. Nothing is simulated.</p>
        </div>
      </div>
      <Async q={ov}>
        {(o) => (
          <>
            <div className="grid g4" style={{ marginBottom: 12 }}>
              <Stat label="Active assessments" value={o.active_assessments.length} sub={`${o.assessments_total} total`} tone={o.active_assessments.length ? "ok" : ""} />
              <Stat label="Confirmed findings" value={o.confirmed_findings} tone={o.confirmed_findings ? "crit" : ""} sub="verified or directly observed" />
              <Stat label="Potential findings" value={o.potential_findings} tone={o.potential_findings ? "warn" : ""} sub="need verification" />
              <Stat label="Privacy observations" value={o.privacy_observations} tone={o.privacy_observations ? "privacy" : ""} sub="exposure-class observations" />
              <Stat label="Evidence items" value={o.evidence_count} sub="SHA-256 hashed, immutable" />
              <Stat label="Devices / live browser recordings" value={`${o.endpoints} / ${o.browser_sessions_active}`} tone={o.browser_sessions_active || o.connected_agents ? "ok" : ""} sub={`${o.connected_agents} agent(s) connected`} />
              <Stat label="Packet capture" value={o.capture_status.running ? `${o.capture_status.running} running` : o.capture_status.available ? "ready" : "unavailable"} tone={o.capture_status.running ? "ok" : o.capture_status.available ? "" : "muted"} sub={o.capture_status.available ? `${o.capture_status.captures} capture(s)${o.capture_status.live_available ? "" : " · live capture unavailable"}` : "TShark not installed"} />
              <Stat label="WebRTC sessions" value={o.webrtc_sessions} sub="imports and extension captures" />
            </div>
            <div className="grid g3">
              <Panel title="Open findings by severity">
                {Object.values(o.open_findings_by_severity).reduce((a, b) => a + b, 0) === 0 ? (
                  <Empty>No open findings.</Empty>
                ) : (
                  <SeverityBars counts={o.open_findings_by_severity} />
                )}
              </Panel>
              <Panel title="Active assessments">
                {o.active_assessments.length === 0 ? (
                  <Empty hint={<Link to="/assessments">Start one</Link>}>Nothing running.</Empty>
                ) : (
                  o.active_assessments.map((a) => (
                    <div key={a.id} className="row" style={{ marginBottom: 6 }}>
                      <span className="dot on" /> <strong>{a.name}</strong> <span className="muted small">since {fmtTime(a.started_at)}</span>
                    </div>
                  ))
                )}
                <div className="small muted" style={{ marginTop: 10 }}>
                  Module tasks: {Object.entries(o.task_health).map(([k, v]) => `${k} ${v}`).join(" · ") || "none yet"}
                </div>
              </Panel>
              <Panel title="Analysis engine health">
                <Async q={diag}>
                  {(d) => (
                    <div className="grid" style={{ gap: 4 }}>
                      {d.checks.map((c) => (
                        <div key={c.name} className="row small">
                          <span className={`dot ${c.ok ? "on" : c.name === "tshark" ? "warn" : "off"}`} />
                          <span>{c.name}</span>
                        </div>
                      ))}
                      <div className="row small">
                        <span className={`dot ${conn === "open" ? "on" : "off"}`} /> live event stream ({conn})
                      </div>
                    </div>
                  )}
                </Async>
              </Panel>
            </div>
          </>
        )}
      </Async>
      <div className="grid g2" style={{ marginTop: 12 }}>
        <Panel title="Recent findings" actions={<Link to="/findings" className="small">All findings →</Link>} bodyClass="">
          <Async q={recent} empty={(d) => d.length === 0} emptyText="No findings yet." emptyHint="Run an assessment or import WebRTC stats.">
            {(fs) => (
              <table className="data">
                <tbody>
                  {fs.map((f) => (
                    <tr key={f.id} className="clickable" onClick={() => onOpenFinding(f.id)} tabIndex={0} onKeyDown={(e) => e.key === "Enter" && onOpenFinding(f.id)}>
                      <td style={{ width: 80 }}><SeverityBadge severity={f.severity} /></td>
                      <td><div>{f.title}</div><div className="muted small trunc" style={{ maxWidth: 380 }}>{f.affected_asset}</div></td>
                      <td style={{ width: 130 }}><StatusBadge status={f.status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Async>
        </Panel>
        <Panel title="Live event stream" actions={<Link to="/monitor" className="small">Open monitor →</Link>}>
          {events.length === 0 ? (
            <Empty>No events received yet.</Empty>
          ) : (
            events.slice(0, 12).map((e) => (
              <div key={e.id} className="row small" style={{ marginBottom: 4, flexWrap: "nowrap" }}>
                <span className="mono muted" style={{ flex: "none" }}>{new Date(e.ts).toLocaleTimeString(undefined, { hour12: false })}</span>
                <span className={`mono ${e.channel === "finding" ? "warn" : "muted"}`} style={{ flex: "none", width: 150 }}>{e.kind}</span>
                <span className="trunc">{e.summary}</span>
              </div>
            ))
          )}
        </Panel>
      </div>
    </>
  );
}

function SeverityBars({ counts }: { counts: Record<string, number> }) {
  const max = Math.max(1, ...Object.values(counts));
  return (
    <div className="grid" style={{ gap: 8 }}>
      {SEVS.map((s) => (
        <div key={s} className="row" style={{ flexWrap: "nowrap" }}>
          <span style={{ width: 70 }}><SeverityBadge severity={s} /></span>
          <div className="bar" style={{ flex: 1 }} role="img" aria-label={`${s}: ${counts[s] ?? 0}`}>
            <span style={{ width: `${((counts[s] ?? 0) / max) * 100}%`, background: `var(--${s === "critical" ? "crit" : s})`, transition: "width .4s" }} />
          </div>
          <span className="mono" style={{ width: 30, textAlign: "right" }}>{counts[s] ?? 0}</span>
        </div>
      ))}
    </div>
  );
}
