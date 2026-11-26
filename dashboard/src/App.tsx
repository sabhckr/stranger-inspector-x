import { AnimatePresence, MotionConfig, motion } from "motion/react";
import { useState } from "react";
import { NavLink, Route, Routes, useLocation } from "react-router-dom";
import { FindingDrawer } from "./components/FindingDrawer";
import { NotificationCenter, Toasts } from "./components/Notifications";
import { usePersistentState } from "./lib/hooks";
import { useLive } from "./lib/live";
import { ProjectProvider, useProject } from "./lib/project";
import { Assessments } from "./pages/Assessments";
import { Devices } from "./pages/Devices";
import { EvidencePage } from "./pages/Evidence";
import { Findings } from "./pages/Findings";
import { LiveMonitor } from "./pages/LiveMonitor";
import { ObservationsView } from "./pages/Observations";
import { Overview } from "./pages/Overview";
import { Planned } from "./pages/Planned";
import { Projects } from "./pages/Projects";
import { SettingsPage } from "./pages/Settings";
import { WebRTCAnalyzer } from "./pages/WebRTC";
import { NetworkPage } from "./pages/Network";

const NAV: { to: string; label: string; ico: string; phase?: number }[] = [
  { to: "/", label: "Overview", ico: "◎" },
  { to: "/projects", label: "Projects", ico: "▤" },
  { to: "/assessments", label: "Assessments", ico: "▶" },
  { to: "/devices", label: "Devices", ico: "⌘" },
  { to: "/monitor", label: "Live Monitor", ico: "≋" },
  { to: "/network", label: "Network Intelligence", ico: "⇄" },
  { to: "/webrtc", label: "WebRTC Analyzer", ico: "⟁" },
  { to: "/privacy", label: "Privacy Analysis", ico: "◐" },
  { to: "/appsec", label: "Application Security", ico: "⛨" },
  { to: "/findings", label: "Vulnerabilities", ico: "⚑" },
  { to: "/evidence", label: "Evidence", ico: "⎘" },
  { to: "/ai", label: "AI Investigator", ico: "✦", phase: 10 },
  { to: "/reports", label: "Reports", ico: "⎙", phase: 11 },
  { to: "/settings", label: "Settings", ico: "⚙" },
];

function ProjectPicker() {
  const { projects, projectId, setProjectId } = useProject();
  if (!projects?.length) return <span className="muted small">No project yet</span>;
  return (
    <select aria-label="Active project" value={projectId ?? ""} onChange={(e) => setProjectId(e.target.value)} style={{ width: 220 }}>
      {projects.map((p) => (
        <option key={p.id} value={p.id}>{p.name}</option>
      ))}
    </select>
  );
}

function ConnIndicator() {
  const { conn, dropped } = useLive();
  const cls = conn === "open" ? "on" : conn === "connecting" ? "warn" : "off";
  return (
    <span className="row small muted" title={dropped ? `${dropped} telemetry events dropped by a slow connection` : undefined}>
      <span className={`dot ${cls}`} aria-hidden /> Live stream {conn}
      {dropped > 0 && <span className="warn">({dropped} dropped)</span>}
    </span>
  );
}

export function App() {
  const [collapsed, setCollapsed] = usePersistentState("navCollapsed", false);
  const [findingId, setFindingId] = useState<string | null>(null);
  const loc = useLocation();
  return (
    <MotionConfig reducedMotion="user">
      <ProjectProvider>
        <div className="shell">
          <motion.nav className="sidebar" aria-label="Main" animate={{ width: collapsed ? 54 : 228 }} transition={{ duration: 0.18 }}>
            <div className="brand">
              <div className="brand-mark">SIX</div>
              {!collapsed && <div className="brand-name">STRANGER INSPECTOR X<small>authorized assessment workstation</small></div>}
            </div>
            <div className="nav">
              {NAV.map((n) => (
                <NavLink key={n.to} to={n.to} end={n.to === "/"} title={n.label}>
                  <span className="ico" aria-hidden>{n.ico}</span>
                  {!collapsed && <span>{n.label}</span>}
                  {!collapsed && n.phase && <span className="phase">P{n.phase}</span>}
                </NavLink>
              ))}
            </div>
            <div className="sidebar-foot">
              {!collapsed && <ConnIndicator />}
              <button className="btn sm ghost collapse-btn" onClick={() => setCollapsed(!collapsed)} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}>
                {collapsed ? "»" : "«"}
              </button>
            </div>
          </motion.nav>
          <div className="main">
            <header className="topbar">
              <ProjectPicker />
              <span className="spacer" />
              {collapsed && <ConnIndicator />}
              <NotificationCenter onOpenFinding={setFindingId} />
            </header>
            <main className="content">
              <AnimatePresence mode="wait">
                <motion.div key={loc.pathname} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.12 }}>
                  <Routes location={loc}>
                    <Route path="/" element={<Overview onOpenFinding={setFindingId} />} />
                    <Route path="/projects" element={<Projects />} />
                    <Route path="/assessments" element={<Assessments />} />
                    <Route path="/devices" element={<Devices />} />
                    <Route path="/monitor" element={<LiveMonitor onOpenFinding={setFindingId} />} />
                    <Route path="/network" element={<NetworkPage />} />
                    <Route path="/webrtc" element={<WebRTCAnalyzer />} />
                    <Route path="/privacy" element={<ObservationsView title="Privacy Analysis" category="privacy"
                      intro="Who can see what: every observation lists the parties it is visible to. An IP address is never treated as an exact physical location." />} />
                    <Route path="/appsec" element={<ObservationsView title="Application Security" category="http_security"
                      intro="Deterministic analyzer output for HTTP, browser security policies, cookies and TLS. Passing checks are shown too, so coverage is visible." />} />
                    <Route path="/findings" element={<Findings onOpen={setFindingId} />} />
                    <Route path="/evidence" element={<EvidencePage />} />
                    <Route path="/ai" element={<Planned which="ai" />} />
                    <Route path="/reports" element={<Planned which="reports" />} />
                    <Route path="/settings" element={<SettingsPage />} />
                  </Routes>
                </motion.div>
              </AnimatePresence>
            </main>
          </div>
        </div>
        <FindingDrawer id={findingId} onClose={() => setFindingId(null)} />
        <Toasts onOpenFinding={setFindingId} />
      </ProjectProvider>
    </MotionConfig>
  );
}
