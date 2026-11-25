import { useState } from "react";
import { api, type Diagnostics } from "../lib/api";
import { usePersistentState, useQuery } from "../lib/hooks";
import { Async, Panel } from "../components/ui";

export function SettingsPage() {
  const diag = useQuery<Diagnostics>("/api/diagnostics");
  const [sound, setSound] = usePersistentState("sound", false);
  const [desktop, setDesktop] = usePersistentState("desktopNotify", false);
  const [audit, setAudit] = useState<{ ok: boolean; entries_checked: number; broken_at_seq?: number } | null>(null);
  return (
    <>
      <div className="page-head"><div><h1>Settings & Diagnostics</h1></div></div>
      <div className="grid g2">
        <Panel title="Health checks" actions={<button className="btn sm" onClick={diag.refetch}>Re-run</button>}>
          <Async q={diag}>
            {(d) => (
              <>
                <div className="small muted" style={{ marginBottom: 8 }}>SIX {d.version} · Python {d.python} · {d.platform}</div>
                <table className="data"><tbody>{d.checks.map((c) => (
                  <tr key={c.name}><td style={{ width: 24 }}><span className={`dot ${c.ok ? "on" : c.name === "tshark" ? "warn" : "off"}`} /></td>
                    <td>{c.name}</td><td className="mono small">{typeof c.detail === "object" ? JSON.stringify(c.detail) : String(c.detail)}</td></tr>))}</tbody></table>
              </>
            )}
          </Async>
          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn" onClick={async () => setAudit(await api.get("/api/audit/verify"))}>Verify audit chain</button>
            {audit && <span className={audit.ok ? "ok" : "crit"} role="status">{audit.ok ? `✓ ${audit.entries_checked} entries intact` : `✗ chain broken at #${audit.broken_at_seq}`}</span>}
          </div>
        </Panel>
        <Panel title="Notifications">
          <div className="form">
            <label className="check"><input type="checkbox" checked={desktop} onChange={async (e) => {
              if (e.target.checked && "Notification" in window && Notification.permission !== "granted") await Notification.requestPermission();
              setDesktop(e.target.checked);
            }} />Desktop notifications for new findings</label>
            <label className="check"><input type="checkbox" checked={sound} onChange={(e) => setSound(e.target.checked)} />Sound for critical notifications (off by default)</label>
            <div className="small muted">Critical notifications (confirmed high/critical findings) stay on screen until acknowledged. Animations follow your OS reduced-motion setting.</div>
          </div>
        </Panel>
      </div>
    </>
  );
}
