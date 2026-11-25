import { useMemo, useState } from "react";
import type { Finding } from "../lib/api";
import { fmtTime, useQuery } from "../lib/hooks";
import { useProject } from "../lib/project";
import { Async, Panel, SeverityBadge, StatusBadge } from "../components/ui";

const ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export function Findings({ onOpen }: { onOpen: (id: string) => void }) {
  const { projectId } = useProject();
  const q = useQuery<Finding[]>(projectId ? `/api/findings?project_id=${projectId}` : "/api/findings", { live: true });
  const [status, setStatus] = useState("");
  const [sev, setSev] = useState("");
  const [cat, setCat] = useState("");
  const [text, setText] = useState("");
  const rows = useMemo(() => (q.data ?? [])
    .filter((f) => (!status || f.status === status) && (!sev || f.severity === sev) && (!cat || f.category === cat) &&
      (!text || (f.title + f.affected_asset + f.rule_id).toLowerCase().includes(text.toLowerCase())))
    .sort((a, b) => ORDER[a.severity] - ORDER[b.severity] || b.updated_at.localeCompare(a.updated_at)), [q.data, status, sev, cat, text]);
  const cats = useMemo(() => Array.from(new Set((q.data ?? []).map((f) => f.category))).sort(), [q.data]);
  return (
    <>
      <div className="page-head"><div><h1>Vulnerabilities</h1><p>Findings carry their verification status. “Confirmed” means directly observed or verified — everything else is a lead.</p></div></div>
      <Panel title={<div className="row">
        <input aria-label="Search findings" placeholder="Search…" value={text} onChange={(e) => setText(e.target.value)} style={{ width: 220 }} />
        <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)} style={{ width: 170 }}><option value="">all statuses</option>
          {["confirmed", "needs_verification", "potential", "false_positive", "accepted_risk"].map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}</select>
        <select aria-label="Severity" value={sev} onChange={(e) => setSev(e.target.value)} style={{ width: 130 }}><option value="">all severities</option>
          {Object.keys(ORDER).map((s) => <option key={s}>{s}</option>)}</select>
        <select aria-label="Category" value={cat} onChange={(e) => setCat(e.target.value)} style={{ width: 150 }}><option value="">all categories</option>{cats.map((c) => <option key={c}>{c}</option>)}</select>
      </div>} actions={<span className="muted small">{rows.length} shown</span>} bodyClass="">
        <Async q={q} empty={(d) => d.length === 0} emptyText="No findings yet.">
          {() => (
            <table className="data">
              <thead><tr><th>Severity</th><th>Finding</th><th>Status</th><th>Confidence</th><th>Rule</th><th>Last seen</th></tr></thead>
              <tbody>{rows.map((f) => (
                <tr key={f.id} className="clickable" tabIndex={0} onClick={() => onOpen(f.id)} onKeyDown={(e) => e.key === "Enter" && onOpen(f.id)}>
                  <td><SeverityBadge severity={f.severity} /></td>
                  <td><div>{f.title}</div><div className="muted small mono trunc" style={{ maxWidth: 520 }}>{f.affected_asset}</div></td>
                  <td><StatusBadge status={f.status} /></td><td>{f.confidence}</td>
                  <td className="mono small">{f.rule_id}</td><td className="small muted">{fmtTime(f.updated_at)}</td>
                </tr>))}</tbody>
            </table>
          )}
        </Async>
      </Panel>
    </>
  );
}
