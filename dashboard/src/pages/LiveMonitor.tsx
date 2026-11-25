import { useVirtualizer } from "@tanstack/react-virtual";
import { useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { live, useLive } from "../lib/live";
import { Empty, Panel } from "../components/ui";
import type { SixEvent } from "../lib/api";

export function LiveMonitor({ onOpenFinding }: { onOpenFinding: (id: string) => void }) {
  const { events, paused } = useLive();
  const [params] = useSearchParams();
  const [q, setQ] = useState("");
  const [kind, setKind] = useState("");
  const [channel, setChannel] = useState("");
  const [assessment, setAssessment] = useState(params.get("assessment") ?? "");
  const [endpoint, setEndpoint] = useState("");
  const [sel, setSel] = useState<SixEvent | null>(null);
  const kinds = useMemo(() => Array.from(new Set(events.map((e) => e.kind.split(".")[0]))).sort(), [events]);
  const filtered = useMemo(
    () => events.filter((e) =>
      (!q || e.summary.toLowerCase().includes(q.toLowerCase())) && (!kind || e.kind.startsWith(kind)) &&
      (!channel || e.channel === channel) && (!assessment || e.assessment_id === assessment) &&
      (!endpoint || e.endpoint_id === endpoint)),
    [events, q, kind, channel, assessment, endpoint],
  );
  const parent = useRef<HTMLDivElement>(null);
  const v = useVirtualizer({ count: filtered.length, getScrollElement: () => parent.current, estimateSize: () => 30, overscan: 20 });

  return (
    <>
      <div className="page-head"><div><h1>Live Monitor</h1><p>Normalized events as the controller publishes them. Pausing buffers new events; none are discarded.</p></div></div>
      <Panel title={<div className="row">
        <input aria-label="Search events" placeholder="Search…" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 200 }} />
        <select aria-label="Event kind" value={kind} onChange={(e) => setKind(e.target.value)} style={{ width: 140 }}><option value="">all kinds</option>{kinds.map((k) => <option key={k}>{k}</option>)}</select>
        <select aria-label="Channel" value={channel} onChange={(e) => setChannel(e.target.value)} style={{ width: 130 }}><option value="">all channels</option><option value="finding">findings</option><option value="telemetry">telemetry</option></select>
        <input aria-label="Assessment id" placeholder="assessment id" value={assessment} onChange={(e) => setAssessment(e.target.value)} style={{ width: 200 }} />
        <input aria-label="Endpoint id" placeholder="endpoint id" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} style={{ width: 160 }} />
      </div>} actions={<>
        <span className="muted small">{filtered.length} / {events.length}</span>
        <button className="btn sm" onClick={() => live.setPaused(!paused)}>{paused ? `Resume (${live.pausedCount()} buffered)` : "Pause"}</button>
      </>} bodyClass="">
        {filtered.length === 0 ? <Empty>No events match.</Empty> : (
          <div ref={parent} style={{ height: "calc(100vh - 260px)", overflow: "auto" }}>
            <div style={{ height: v.getTotalSize(), position: "relative" }}>
              {v.getVirtualItems().map((row) => {
                const e = filtered[row.index];
                return (
                  <div key={e.id} className={`timeline-row ${e.channel === "finding" ? "finding" : ""}`} tabIndex={0} role="button"
                    style={{ position: "absolute", top: 0, left: 0, right: 0, transform: `translateY(${row.start}px)`, cursor: "pointer" }}
                    onClick={() => setSel(e)} onKeyDown={(k) => k.key === "Enter" && setSel(e)}>
                    <span className="mono muted">{new Date(e.ts).toLocaleTimeString(undefined, { hour12: false, fractionalSecondDigits: 3 } as Intl.DateTimeFormatOptions)}</span>
                    <span className={`mono ${e.channel === "finding" ? "warn" : "muted"}`}>{e.kind}</span>
                    <span className="trunc">{e.summary}</span>
                    <span className="muted small">{e.evidence_ids.length ? `⎘ ${e.evidence_ids.length}` : ""}</span>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </Panel>
      {sel && (
        <Panel title="Event detail" className="" actions={<button className="btn sm ghost" onClick={() => setSel(null)}>Close</button>}>
          <dl className="kv">
            <dt>id</dt><dd className="mono">{sel.id}</dd><dt>time</dt><dd>{sel.ts}</dd><dt>kind</dt><dd className="mono">{sel.kind}</dd>
            <dt>assessment</dt><dd className="mono">{sel.assessment_id ?? "—"}</dd><dt>endpoint</dt><dd className="mono">{sel.endpoint_id ?? "—"}</dd>
            <dt>evidence</dt><dd className="mono">{sel.evidence_ids.join(", ") || "—"}</dd>
          </dl>
          {typeof sel.data.finding_id === "string" && <button className="btn sm primary" style={{ marginTop: 8 }} onClick={() => onOpenFinding(sel.data.finding_id as string)}>Open finding</button>}
          <pre className="evidence" style={{ marginTop: 8 }}>{JSON.stringify(sel.data, null, 2)}</pre>
        </Panel>
      )}
    </>
  );
}
