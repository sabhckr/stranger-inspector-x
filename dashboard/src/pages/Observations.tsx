import { useMemo, useState } from "react";
import type { Observation } from "../lib/api";
import { useQuery } from "../lib/hooks";
import { Async, ObsStatus, Panel } from "../components/ui";

export function ObservationsView({ title, category, intro }: { title: string; category: string; intro: string }) {
  const q = useQuery<Observation[]>(`/api/observations?category=${category}&limit=2000`, { live: true });
  const tls = useQuery<Observation[]>(category === "http_security" ? "/api/observations?category=tls&limit=500" : null);
  const [status, setStatus] = useState("");
  const all = useMemo(() => [...(q.data ?? []), ...(tls.data ?? [])], [q.data, tls.data]);
  const rows = all.filter((o) => !status || o.status === status);
  const counts = all.reduce<Record<string, number>>((m, o) => ({ ...m, [o.status]: (m[o.status] ?? 0) + 1 }), {});
  return (
    <>
      <div className="page-head"><div><h1>{title}</h1><p>{intro}</p></div></div>
      <Panel title={<div className="row">
        <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)} style={{ width: 160 }}>
          <option value="">all ({all.length})</option>
          {Object.entries(counts).map(([k, v]) => <option key={k} value={k}>{k} ({v})</option>)}
        </select></div>} bodyClass="">
        <Async q={q} empty={() => all.length === 0} emptyText="No observations in this category yet.">
          {() => (
            <table className="data">
              <thead><tr><th>Status</th><th>Check</th><th>Detail</th><th>Visible to</th><th>Observed by</th></tr></thead>
              <tbody>{rows.map((o) => (
                <tr key={o.id}>
                  <td><ObsStatus status={o.status} /></td>
                  <td className="mono small">{o.key}<div className="muted trunc" style={{ maxWidth: 240 }} title={o.asset}>{o.asset}</div></td>
                  <td>{o.detail}</td>
                  <td className="small">{o.visibility.join(", ") || "—"}</td>
                  <td className="small mono">{o.observed_by ?? "controller"}</td>
                </tr>))}</tbody>
            </table>
          )}
        </Async>
      </Panel>
    </>
  );
}
