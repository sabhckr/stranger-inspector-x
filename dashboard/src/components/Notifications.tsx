import { AnimatePresence, motion } from "motion/react";
import { useEffect, useMemo, useRef, useState } from "react";
import { live, useLive, type Notice } from "../lib/live";
import { fmtTime, usePersistentState } from "../lib/hooks";

const TOAST_MS = 7000;

function NoticeBody({ n }: { n: Notice }) {
  return (
    <>
      <div className="row" style={{ gap: 6 }}>
        {n.severity !== "info" && <span className={`badge sev-${n.severity}`}>{n.severity}</span>}
        {n.confidence && <span className="badge muted">confidence {n.confidence}</span>}
        <span className="badge muted">{n.hasEvidence ? "evidence ✓" : "no evidence"}</span>
      </div>
      <div className="t-title" style={{ marginTop: 4 }}>
        {n.title}
      </div>
      <div className="t-meta trunc">
        {n.component ?? "—"} · {n.endpoint ?? "controller"} · {fmtTime(n.ts)}
      </div>
    </>
  );
}

/** Toasts for new notices; critical ones stay until acknowledged. */
export function Toasts({ onOpenFinding }: { onOpenFinding: (id: string) => void }) {
  const { notices } = useLive();
  const [active, setActive] = useState<string[]>([]);
  const [sound] = usePersistentState("sound", false);
  const [desktop] = usePersistentState("desktopNotify", false);
  // Notices that existed before this component mounted are not re-toasted.
  const seen = useRef<Set<string>>(new Set(notices.map((n) => n.id)));
  const hide = (id: string) => setActive((a) => a.filter((x) => x !== id));

  useEffect(() => {
    const fresh = notices.filter((n) => !seen.current.has(n.id));
    if (!fresh.length) return;
    fresh.forEach((n) => {
      seen.current.add(n.id);
      if (n.kind !== "critical") setTimeout(() => hide(n.id), TOAST_MS);
      if (desktop && "Notification" in window && Notification.permission === "granted") {
        new Notification("Stranger Inspector X", { body: n.title });
      }
      if (sound && n.kind === "critical") {
        try {
          const ctx = new AudioContext();
          const o = ctx.createOscillator();
          o.frequency.value = 660;
          o.connect(ctx.destination);
          o.start();
          o.stop(ctx.currentTime + 0.15);
        } catch {
          /* audio unavailable */
        }
      }
    });
    setActive((a) => [...fresh.map((n) => n.id), ...a]);
  }, [notices, sound, desktop]);

  const visible = useMemo(() => {
    const byId = new Map(notices.map((n) => [n.id, n]));
    const list = active.map((id) => byId.get(id)).filter((n): n is Notice => Boolean(n));
    // Critical notices stay until acknowledged and are always shown first.
    const crit = list.filter((n) => n.kind === "critical" && !n.acknowledged);
    const rest = list.filter((n) => n.kind !== "critical");
    return [...crit, ...rest].slice(0, 4);
  }, [notices, active]);

  return (
    <div className="toasts" aria-live="polite">
      <AnimatePresence initial={false}>
        {visible.map((n) => (
          <motion.div
            key={n.id}
            className={`toast k-${n.kind}`}
            role={n.kind === "critical" ? "alert" : "status"}
            layout
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, x: 30 }}
            transition={{ duration: 0.16 }}
          >
            <NoticeBody n={n} />
            <div className="row" style={{ marginTop: 8 }}>
              {n.findingId && (
                <button className="btn sm primary" onClick={() => onOpenFinding(n.findingId!)}>
                  View details
                </button>
              )}
              {n.kind === "critical" ? (
                <button className="btn sm" onClick={() => { live.acknowledge(n.id); hide(n.id); }}>
                  Acknowledge
                </button>
              ) : (
                <button className="btn sm ghost" onClick={() => hide(n.id)}>
                  Dismiss
                </button>
              )}
            </div>
          </motion.div>
        ))}
      </AnimatePresence>
    </div>
  );
}

export function NotificationCenter({ onOpenFinding }: { onOpenFinding: (id: string) => void }) {
  const { notices } = useLive();
  const [open, setOpen] = useState(false);
  const unread = notices.filter((n) => !n.acknowledged).length;
  return (
    <div style={{ position: "relative" }}>
      <button className="btn" onClick={() => setOpen(!open)} aria-expanded={open} aria-label={`Notifications, ${unread} unacknowledged`}>
        ◔ Notifications {unread > 0 && <span className="badge sev-medium">{unread}</span>}
      </button>
      {open && (
        <div className="panel popover" role="dialog" aria-label="Notification center">
          <div className="panel-head">
            <h2>Notification center</h2>
            <span className="spacer" />
            <button className="btn sm" onClick={() => live.acknowledgeAll()} disabled={!unread}>
              Acknowledge all
            </button>
          </div>
          {notices.length === 0 ? (
            <div className="state">No notifications in this session.</div>
          ) : (
            notices.slice(0, 100).map((n) => (
              <div key={n.id} className={`toast k-${n.kind}`} style={{ margin: 8, boxShadow: "none", opacity: n.acknowledged ? 0.6 : 1 }}>
                <NoticeBody n={n} />
                <div className="row" style={{ marginTop: 6 }}>
                  {n.findingId && (
                    <button className="btn sm" onClick={() => { setOpen(false); onOpenFinding(n.findingId!); }}>
                      View details
                    </button>
                  )}
                  {!n.acknowledged && (
                    <button className="btn sm ghost" onClick={() => live.acknowledge(n.id)}>
                      Acknowledge
                    </button>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}
