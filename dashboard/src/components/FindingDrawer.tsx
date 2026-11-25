import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, type ApiError, type Evidence, type FindingDetail } from "../lib/api";
import { fmtBytes, fmtTime, useQuery } from "../lib/hooks";
import { Async, Drawer, ErrorState, ObsStatus, SeverityBadge, StatusBadge } from "./ui";

export function EvidencePreview({ ev }: { ev: Evidence }) {
  const [text, setText] = useState<{ text: string; truncated: boolean } | null>(null);
  const [verify, setVerify] = useState<{ ok: boolean; actual_sha256?: string } | null>(null);
  const [err, setErr] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  return (
    <div className="panel" style={{ marginBottom: 8 }}>
      <div className="panel-head">
        <span className="mono trunc" title={ev.id}>{ev.id}</span>
        <span className="badge muted">{ev.kind}</span>
        {ev.encrypted && <span className="badge privacy">encrypted at rest</span>}
        <span className="spacer" />
        <button className="btn sm" disabled={busy} onClick={async () => {
          setBusy(true);
          try { setText(await api.evidenceText(ev.id)); setErr(null); } catch (e) { setErr(e as ApiError); } finally { setBusy(false); }
        }}>Preview</button>
        <button className="btn sm" onClick={async () => {
          try { setVerify(await api.post(`/api/evidence/${ev.id}/verify`)); } catch (e) { setErr(e as ApiError); }
        }}>Verify hash</button>
      </div>
      <div className="panel-body small">
        <div className="muted">{ev.description}</div>
        <div className="mono muted trunc" title={ev.sha256}>sha256 {ev.sha256} · {fmtBytes(ev.size)} · {fmtTime(ev.captured_at)}</div>
        {verify && (
          <div className={verify.ok ? "ok" : "crit"} role="status">
            {verify.ok ? "✓ Stored bytes match the recorded SHA-256." : "✗ Integrity check FAILED — evidence was modified or is missing."}
          </div>
        )}
        {err && <ErrorState error={err} />}
        {text && (
          <pre className="evidence" style={{ marginTop: 8 }}>
            {text.text}
            {text.truncated && "\n… (preview truncated)"}
          </pre>
        )}
      </div>
    </div>
  );
}

export function FindingDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const q = useQuery<FindingDetail>(id ? `/api/findings/${id}` : null, { live: true });
  const nav = useNavigate();
  const [verifyOpen, setVerifyOpen] = useState(false);
  return (
    <Drawer open={Boolean(id)} onClose={onClose} label="Finding details"
      title={q.data ? (
        <>
          <div className="row"><SeverityBadge severity={q.data.severity} /><StatusBadge status={q.data.status} />
            <span className="badge muted">confidence {q.data.confidence}</span><span className="mono muted small">{q.data.rule_id}</span></div>
          <h1 style={{ marginTop: 6 }}>{q.data.title}</h1>
        </>
      ) : <h1>Finding</h1>}>
      <Async q={q}>
        {(f) => (
          <>
            {f.status !== "confirmed" && (
              <div className="small warn" style={{ marginBottom: 12 }}>
                This finding is <strong>not confirmed</strong>. Treat it as a lead until a verification record confirms it.
              </div>
            )}
            <div className="row" style={{ marginBottom: 14 }}>
              <a className="btn sm" href="#evidence">View evidence ({f.evidence.length})</a>
              <button className="btn sm" onClick={() => { onClose(); nav(`/monitor?assessment=${f.assessment_id ?? ""}`); }} disabled={!f.assessment_id}>Open timeline</button>
              <button className="btn sm" onClick={() => { onClose(); nav("/webrtc"); }} disabled={f.category !== "privacy" && f.category !== "webrtc"}>Compare endpoints</button>
              <button className="btn sm primary" onClick={() => setVerifyOpen(!verifyOpen)}>Record verification</button>
              <button className="btn sm" onClick={() => {
                const blob = new Blob([JSON.stringify(f, null, 2)], { type: "application/json" });
                const a = document.createElement("a");
                a.href = URL.createObjectURL(blob);
                a.download = `${f.id}.json`;
                a.click();
                URL.revokeObjectURL(a.href);
              }}>Export finding</button>
            </div>
            {verifyOpen && <VerifyForm finding={f} onDone={() => { setVerifyOpen(false); q.refetch(); }} />}
            <Section t="What happened" v={f.observed} />
            <Section t="What was expected" v={f.expected} />
            <Section t="Affected component" v={<span className="mono">{f.affected_asset}</span>} />
            <Section t="Why it matters" v={f.impact} />
            <Section t="Reproduction conditions" v={f.reproduction} />
            <Section t="Recommended remediation" v={f.remediation} />
            <Section t="False-positive considerations" v={f.false_positive_notes || "—"} />
            <Section t="Discovery" v={`${f.discovery_method} · first seen ${fmtTime(f.created_at)} · last seen ${fmtTime(f.updated_at)}${f.endpoint_id ? ` · endpoint ${f.endpoint_id}` : ""}`} />
            {f.references.length > 0 && <Section t="References" v={f.references.map((r) => <div key={r}><a href={r} target="_blank" rel="noreferrer noopener">{r}</a></div>)} />}
            <div className="section">
              <h4>Observations ({f.observations.length})</h4>
              {f.observations.map((o) => (
                <div key={o.id} className="small" style={{ marginBottom: 6 }}>
                  <ObsStatus status={o.status} /> <span className="mono">{o.key}</span> — {o.detail}
                  {o.visibility.length > 0 && <div className="muted">Visible to: {o.visibility.join(", ")}</div>}
                </div>
              ))}
            </div>
            <div className="section">
              <h4>Verification history</h4>
              {f.verifications.length === 0 ? <p className="muted">No verification recorded.</p> : f.verifications.map((v) => (
                <div key={v.id} className="small"><strong>{v.result}</strong> via {v.method} by {v.actor} · {fmtTime(v.created_at)}<div className="muted">{v.notes}</div></div>
              ))}
            </div>
            <div className="section" id="evidence">
              <h4>Evidence</h4>
              {f.evidence.map((e) => <EvidencePreview key={e.id} ev={e} />)}
            </div>
          </>
        )}
      </Async>
    </Drawer>
  );
}

function Section({ t, v }: { t: string; v: React.ReactNode }) {
  return (
    <div className="section">
      <h4>{t}</h4>
      <p>{v}</p>
    </div>
  );
}

function VerifyForm({ finding, onDone }: { finding: FindingDetail; onDone: () => void }) {
  const [method, setMethod] = useState("manual_review");
  const [result, setResult] = useState("inconclusive");
  const [actor, setActor] = useState("");
  const [notes, setNotes] = useState("");
  const [err, setErr] = useState<ApiError | null>(null);
  return (
    <form className="panel panel-body form" style={{ marginBottom: 14 }} onSubmit={async (e) => {
      e.preventDefault();
      try {
        await api.post(`/api/findings/${finding.id}/verifications`, { method, result, actor, notes, evidence_ids: [] });
        onDone();
      } catch (x) { setErr(x as ApiError); }
    }}>
      <div className="small muted">Records the outcome of a verification you performed. SIX never runs an intrusive verification step automatically.</div>
      <div className="grid g3">
        <label className="field">Method<select value={method} onChange={(e) => setMethod(e.target.value)}>
          <option value="manual_review">manual review</option><option value="re_observation">re-observation</option>
          <option value="controlled_test">controlled test</option><option value="cross_device">cross-device</option></select></label>
        <label className="field">Result<select value={result} onChange={(e) => setResult(e.target.value)}>
          <option value="inconclusive">inconclusive</option><option value="confirmed">confirmed</option><option value="false_positive">false positive</option></select></label>
        <label className="field">Verified by<input required value={actor} onChange={(e) => setActor(e.target.value)} /></label>
      </div>
      <label className="field">Notes (what you did and observed)<textarea required value={notes} onChange={(e) => setNotes(e.target.value)} /></label>
      {err && <ErrorState error={err} />}
      <div><button className="btn primary" type="submit">Save verification</button></div>
    </form>
  );
}
