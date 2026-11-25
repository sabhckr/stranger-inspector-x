import { useState } from "react";
import type { Evidence } from "../lib/api";
import { fmtBytes, fmtTime, useQuery } from "../lib/hooks";
import { useProject } from "../lib/project";
import { EvidencePreview } from "../components/FindingDrawer";
import { Async, Panel } from "../components/ui";

export function EvidencePage() {
  const { projectId } = useProject();
  const q = useQuery<Evidence[]>(`/api/evidence${projectId ? `?project_id=${projectId}` : ""}`, { live: true });
  const [sel, setSel] = useState<Evidence | null>(null);
  return (
    <>
      <div className="page-head"><div><h1>Evidence</h1><p>Immutable, content-addressed (SHA-256) artifacts. Previews are rendered as plain text, never as HTML.</p></div></div>
      <div className="grid" style={{ gridTemplateColumns: "1.3fr 1fr" }}>
        <Panel title="Evidence store" bodyClass="">
          <Async q={q} empty={(d) => d.length === 0} emptyText="No evidence collected yet.">
            {(evs) => (
              <div style={{ maxHeight: "calc(100vh - 220px)", overflow: "auto" }}>
                <table className="data"><thead><tr><th>Kind</th><th>Description</th><th>Size</th><th>Captured</th></tr></thead>
                  <tbody>{evs.map((e) => (
                    <tr key={e.id} className={`clickable ${sel?.id === e.id ? "selected" : ""}`} onClick={() => setSel(e)} tabIndex={0} onKeyDown={(k) => k.key === "Enter" && setSel(e)}>
                      <td><span className="badge muted">{e.kind}</span>{e.encrypted && <span className="badge privacy" style={{ marginLeft: 4 }}>enc</span>}</td>
                      <td className="trunc" style={{ maxWidth: 360 }}>{e.description}</td>
                      <td className="mono small">{fmtBytes(e.size)}</td><td className="small muted">{fmtTime(e.captured_at)}</td>
                    </tr>))}</tbody></table>
              </div>
            )}
          </Async>
        </Panel>
        <div>{sel ? <EvidencePreview key={sel.id} ev={sel} /> : <Panel title="Preview"><div className="state">Select an evidence item.</div></Panel>}</div>
      </div>
    </>
  );
}
