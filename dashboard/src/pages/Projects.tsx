import { useState } from "react";
import { api, type ApiError, type Authorization, type Target } from "../lib/api";
import { fmtTime, useQuery } from "../lib/hooks";
import { useProject } from "../lib/project";
import { Async, Empty, ErrorState, Panel } from "../components/ui";

export function Projects() {
  const { projectId, projects, setProjectId, refetchProjects } = useProject();
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [err, setErr] = useState<ApiError | null>(null);
  const project = projects?.find((p) => p.id === projectId);
  return (
    <>
      <div className="page-head"><div><h1>Projects</h1><p>Targets and the scope authorizations that permit testing them.</p></div></div>
      <div className="grid g2">
        <Panel title="New project">
          <form className="form" onSubmit={async (e) => {
            e.preventDefault();
            try {
              const p = await api.post<{ id: string }>("/api/projects", { name, description: desc });
              setName(""); setDesc(""); setErr(null); refetchProjects(); setProjectId(p.id);
            } catch (x) { setErr(x as ApiError); }
          }}>
            <label className="field">Name<input required value={name} onChange={(e) => setName(e.target.value)} placeholder="StrangerTalk production" /></label>
            <label className="field">Description<input value={desc} onChange={(e) => setDesc(e.target.value)} /></label>
            {err && <ErrorState error={err} />}
            <div><button className="btn primary">Create project</button></div>
          </form>
        </Panel>
        <Panel title="All projects" bodyClass="">
          {projects === undefined ? null : projects.length === 0 ? <Empty>No projects yet.</Empty> : (
            <table className="data"><tbody>
              {projects.map((p) => (
                <tr key={p.id} className={`clickable ${p.id === projectId ? "selected" : ""}`} onClick={() => setProjectId(p.id)}>
                  <td><strong>{p.name}</strong><div className="muted small">{p.description}</div></td>
                  <td className="muted small">{fmtTime(p.created_at)}</td>
                </tr>
              ))}
            </tbody></table>
          )}
        </Panel>
      </div>
      {project && (
        <div className="grid g2" style={{ marginTop: 12 }}>
          <Authorizations projectId={project.id} />
          <Targets projectId={project.id} />
        </div>
      )}
    </>
  );
}

function Authorizations({ projectId }: { projectId: string }) {
  const q = useQuery<Authorization[]>(`/api/projects/${projectId}/authorizations`);
  const [hosts, setHosts] = useState("");
  const [schemes, setSchemes] = useState("https, http, wss");
  const [env, setEnv] = useState("production");
  const [level, setLevel] = useState("safe");
  const [by, setBy] = useState("");
  const [stmt, setStmt] = useState("");
  const [until, setUntil] = useState("");
  const [err, setErr] = useState<ApiError | null>(null);
  const [check, setCheck] = useState("");
  const [checkRes, setCheckRes] = useState<{ allowed: boolean; reason: string } | null>(null);
  return (
    <Panel title="Scope authorizations">
      <form className="form" onSubmit={async (e) => {
        e.preventDefault();
        try {
          await api.post(`/api/projects/${projectId}/authorizations`, {
            host_patterns: hosts.split(/[\s,]+/).filter(Boolean), schemes: schemes.split(/[\s,]+/).filter(Boolean),
            environment: env, max_intrusiveness: level, authorized_by: by, statement: stmt,
            valid_until: until ? new Date(until).toISOString() : null,
          });
          setErr(null); setHosts(""); setStmt(""); q.refetch();
        } catch (x) { setErr(x as ApiError); }
      }}>
        <label className="field">Host patterns (exact host or *.domain)<input required value={hosts} onChange={(e) => setHosts(e.target.value)} placeholder="strangertalk.example.com, *.strangertalk.example.com" /></label>
        <div className="grid g3">
          <label className="field">Schemes<input value={schemes} onChange={(e) => setSchemes(e.target.value)} /></label>
          <label className="field">Environment<select value={env} onChange={(e) => setEnv(e.target.value)}><option>production</option><option>staging</option><option>lab</option></select></label>
          <label className="field">Max intrusiveness<select value={level} onChange={(e) => setLevel(e.target.value)}>
            <option value="passive">passive — no traffic</option><option value="safe">safe — browser-like requests</option>
            <option value="active">active — unusual, non-destructive</option>
            <option value="intrusive" disabled={env === "production"}>intrusive — staging/lab only</option></select></label>
        </div>
        <div className="grid g2">
          <label className="field">Authorized by<input required value={by} onChange={(e) => setBy(e.target.value)} /></label>
          <label className="field">Valid until (optional)<input type="datetime-local" value={until} onChange={(e) => setUntil(e.target.value)} /></label>
        </div>
        <label className="field">Authorization statement<textarea required minLength={10} value={stmt} onChange={(e) => setStmt(e.target.value)} placeholder="I own and operate this deployment and authorize non-destructive testing from my own devices." /></label>
        {err && <ErrorState error={err} />}
        <div><button className="btn primary">Add authorization</button></div>
      </form>
      <div className="row" style={{ marginTop: 14 }}>
        <input placeholder="Check a URL against scope…" value={check} onChange={(e) => setCheck(e.target.value)} style={{ flex: 1 }} />
        <button className="btn" onClick={async () => setCheckRes(await api.post(`/api/projects/${projectId}/scope/evaluate`, { url: check }))} disabled={!check}>Check</button>
      </div>
      {checkRes && <div className={`small ${checkRes.allowed ? "ok" : "crit"}`} role="status">{checkRes.allowed ? "✓ in scope" : "✗ " + checkRes.reason}</div>}
      <div style={{ marginTop: 12 }}>
        <Async q={q} empty={(d) => d.length === 0} emptyText="No authorizations — nothing in this project may be contacted.">
          {(list) => list.map((a) => (
            <div key={a.id} className="panel panel-body" style={{ marginBottom: 8, opacity: a.revoked_at ? 0.5 : 1 }}>
              <div className="row">
                <span className="mono">{a.host_patterns.join(", ")}</span>
                <span className="badge muted">{a.environment}</span><span className="badge warn">≤ {a.max_intrusiveness}</span>
                <span className="muted small">{a.schemes.join("/")}</span>
                <span className="spacer" style={{ flex: 1 }} />
                {a.revoked_at ? <span className="badge crit">revoked</span> : (
                  <button className="btn sm danger" onClick={async () => { await api.post(`/api/authorizations/${a.id}/revoke`); q.refetch(); }}>Revoke</button>
                )}
              </div>
              <div className="small muted" style={{ marginTop: 4 }}>“{a.statement}” — {a.authorized_by}, {fmtTime(a.created_at)}{a.valid_until ? `, until ${fmtTime(a.valid_until)}` : ""}</div>
            </div>
          ))}
        </Async>
      </div>
    </Panel>
  );
}

function Targets({ projectId }: { projectId: string }) {
  const q = useQuery<Target[]>(`/api/projects/${projectId}/targets`);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [kind, setKind] = useState("web_app");
  const [err, setErr] = useState<ApiError | null>(null);
  return (
    <Panel title="Targets">
      <form className="form" onSubmit={async (e) => {
        e.preventDefault();
        try { await api.post(`/api/projects/${projectId}/targets`, { name, base_url: url, kind }); setErr(null); setName(""); setUrl(""); q.refetch(); }
        catch (x) { setErr(x as ApiError); }
      }}>
        <div className="grid g3">
          <label className="field">Name<input required value={name} onChange={(e) => setName(e.target.value)} /></label>
          <label className="field">Base URL<input required type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://…" /></label>
          <label className="field">Kind<select value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="web_app">web app</option><option value="api">API</option><option value="signaling">signaling</option></select></label>
        </div>
        {err && <ErrorState error={err} />}
        <div><button className="btn primary">Add target</button></div>
      </form>
      <div style={{ marginTop: 12 }}>
        <Async q={q} empty={(d) => d.length === 0} emptyText="No targets.">
          {(ts) => <table className="data"><tbody>{ts.map((t) => (
            <tr key={t.id}><td><strong>{t.name}</strong><div className="mono small muted">{t.base_url}</div></td><td><span className="badge muted">{t.kind}</span></td></tr>
          ))}</tbody></table>}
        </Async>
      </div>
    </Panel>
  );
}
