import { useState } from "react";
import { motion } from "motion/react";
import { api, type ApiError, type Assessment, type ModuleInfo, type Target } from "../lib/api";
import { fmtTime, useQuery } from "../lib/hooks";
import { useProject } from "../lib/project";
import { Async, Empty, ErrorState, Panel } from "../components/ui";

const STATUS_TONE: Record<string, string> = {
  running: "ok", completed: "ok", completed_with_errors: "warn", failed: "crit", cancelled: "muted", created: "muted",
  ok: "ok", pending: "muted",
};

export function Assessments() {
  const { projectId } = useProject();
  const modules = useQuery<ModuleInfo[]>("/api/modules");
  const targets = useQuery<Target[]>(projectId ? `/api/projects/${projectId}/targets` : null);
  const list = useQuery<Assessment[]>(projectId ? `/api/assessments?project_id=${projectId}` : null, { live: true });
  const [name, setName] = useState("");
  const [mods, setMods] = useState<string[]>(["http_surface"]);
  const [tids, setTids] = useState<string[]>([]);
  const [err, setErr] = useState<ApiError | null>(null);
  if (!projectId) return <Empty>Create a project first.</Empty>;

  const toggle = (arr: string[], v: string) => (arr.includes(v) ? arr.filter((x) => x !== v) : [...arr, v]);
  return (
    <>
      <div className="page-head"><div><h1>Assessments</h1><p>Each run is pre-flighted against scope: if any target/module pair is not authorized, nothing is sent.</p></div></div>
      <div className="grid g2">
        <Panel title="New assessment">
          <form className="form" onSubmit={async (e) => {
            e.preventDefault();
            try {
              const a = await api.post<Assessment>(`/api/projects/${projectId}/assessments`, { name, modules: mods, target_ids: tids });
              await api.post(`/api/assessments/${a.id}/start`);
              setErr(null); setName(""); list.refetch();
            } catch (x) { setErr(x as ApiError); list.refetch(); }
          }}>
            <label className="field">Name<input required value={name} onChange={(e) => setName(e.target.value)} placeholder="Baseline surface scan" /></label>
            <fieldset className="panel panel-body"><legend className="small muted">Modules</legend>
              <Async q={modules}>{(ms) => ms.map((m) => (
                <label key={m.name} className="check" style={{ marginBottom: 6, alignItems: "flex-start" }}>
                  <input type="checkbox" checked={mods.includes(m.name)} onChange={() => setMods(toggle(mods, m.name))} />
                  <span><strong>{m.title}</strong> <span className={`badge ${m.intrusiveness === "safe" ? "ok" : "warn"}`}>{m.intrusiveness}</span>
                    <div className="muted small">{m.description}</div></span>
                </label>
              ))}</Async>
            </fieldset>
            <fieldset className="panel panel-body"><legend className="small muted">Targets</legend>
              <Async q={targets} empty={(d) => d.length === 0} emptyText="No targets in this project.">{(ts) => ts.map((t) => (
                <label key={t.id} className="check"><input type="checkbox" checked={tids.includes(t.id)} onChange={() => setTids(toggle(tids, t.id))} />
                  <span>{t.name} <span className="mono small muted">{t.base_url}</span></span></label>
              ))}</Async>
            </fieldset>
            {err && <ErrorState error={err} />}
            {err?.details?.problems ? (
              <ul className="small crit">{(err.details.problems as { target?: string; module?: string; reason?: string }[]).map((p, i) => <li key={i}>{p.module} → {p.target}: {p.reason}</li>)}</ul>
            ) : null}
            <div><button className="btn primary" disabled={!mods.length || !tids.length}>Create & start</button></div>
          </form>
        </Panel>
        <Panel title="Runs" bodyClass="">
          <Async q={list} empty={(d) => d.length === 0} emptyText="No assessments yet.">
            {(as) => as.map((a) => <AssessmentCard key={a.id} a={a} onChange={list.refetch} />)}
          </Async>
        </Panel>
      </div>
    </>
  );
}

function AssessmentCard({ a, onChange }: { a: Assessment; onChange: () => void }) {
  const done = a.tasks.filter((t) => !["pending", "running"].includes(t.status)).length;
  const pct = a.tasks.length ? (done / a.tasks.length) * 100 : 0;
  return (
    <div style={{ padding: 12, borderBottom: "1px solid var(--line)" }}>
      <div className="row">
        <strong>{a.name}</strong>
        <span className={`badge ${STATUS_TONE[a.status] ?? "muted"}`}>{a.status.replace(/_/g, " ")}</span>
        <span className="muted small">{fmtTime(a.started_at ?? a.created_at)}</span>
        <span style={{ flex: 1 }} />
        {a.status === "running" && <button className="btn sm danger" onClick={async () => { await api.post(`/api/assessments/${a.id}/cancel`); onChange(); }}>Cancel</button>}
      </div>
      {a.tasks.length > 0 && (
        <div className="bar" style={{ margin: "8px 0" }} role="progressbar" aria-valuenow={Math.round(pct)} aria-valuemin={0} aria-valuemax={100}>
          <motion.span style={{ background: "var(--accent)" }} initial={false} animate={{ width: `${pct}%` }} transition={{ duration: 0.3 }} />
        </div>
      )}
      {a.tasks.map((t) => (
        <div key={t.id} className="small" style={{ marginTop: 4 }}>
          <span className={`badge ${STATUS_TONE[t.status] ?? "muted"}`}>{t.status}</span> <span className="mono">{t.module}</span>
          {t.summary && <span className="muted"> · {String(t.summary.new_findings ?? 0)} new findings · {String(t.summary.evidence ?? 0)} evidence</span>}
          {t.error && <div className="crit">{t.error.code}: {t.error.message}{t.error.hint && <div className="muted">{t.error.hint}</div>}</div>}
          {Array.isArray(t.summary?.step_errors) && (t.summary!.step_errors as unknown[]).length > 0 && (
            <div className="warn">{(t.summary!.step_errors as Record<string, unknown>[]).map((s, i) => <div key={i}>step {String(s.step)}: {String(s.reason ?? s.error ?? "")}</div>)}</div>
          )}
        </div>
      ))}
    </div>
  );
}
