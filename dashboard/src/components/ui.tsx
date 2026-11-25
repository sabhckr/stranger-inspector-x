import { AnimatePresence, motion } from "motion/react";
import { useEffect, useRef, type ReactNode } from "react";
import type { ApiError } from "../lib/api";

export function Panel(props: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClass?: string }) {
  return (
    <section className={`panel ${props.className ?? ""}`}>
      {(props.title || props.actions) && (
        <div className="panel-head">
          {typeof props.title === "string" ? <h2>{props.title}</h2> : props.title}
          <span className="spacer" />
          {props.actions}
        </div>
      )}
      <div className={props.bodyClass ?? "panel-body"}>{props.children}</div>
    </section>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={`badge sev-${severity}`}>{severity}</span>;
}

const STATUS_LABEL: Record<string, string> = {
  confirmed: "confirmed",
  needs_verification: "needs verification",
  potential: "potential",
  false_positive: "false positive",
  accepted_risk: "accepted risk",
};
export function StatusBadge({ status }: { status: string }) {
  return <span className={`badge st-${status}`}>{STATUS_LABEL[status] ?? status}</span>;
}

export function ObsStatus({ status }: { status: string }) {
  const cls = { pass: "ok", weak: "warn", missing: "warn", fail: "crit", exposure: "privacy", info: "muted" }[status] ?? "muted";
  return <span className={`badge ${cls}`}>{status}</span>;
}

export function Loading({ rows = 3 }: { rows?: number }) {
  return (
    <div aria-busy="true" aria-label="Loading" style={{ display: "grid", gap: 8, padding: 8 }}>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton" style={{ width: `${90 - i * 12}%` }} />
      ))}
    </div>
  );
}

export function Empty({ children, hint }: { children: ReactNode; hint?: ReactNode }) {
  return (
    <div className="state" role="status">
      <div>{children}</div>
      {hint && <div className="hint">{hint}</div>}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: ApiError; onRetry?: () => void }) {
  return (
    <div className="state error" role="alert">
      <div>
        <strong>{error.code}</strong>: {error.message}
      </div>
      {error.hint && <div className="hint">{error.hint}</div>}
      {onRetry && (
        <button className="btn sm" style={{ marginTop: 8 }} onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

/** Renders loading / error / empty / content consistently. */
export function Async<T>(props: {
  q: { data: T | undefined; error: ApiError | undefined; loading: boolean; refetch: () => void };
  empty?: (d: T) => boolean;
  emptyText?: ReactNode;
  emptyHint?: ReactNode;
  children: (d: T) => ReactNode;
}) {
  const { q } = props;
  if (q.error && q.data === undefined) return <ErrorState error={q.error} onRetry={q.refetch} />;
  if (q.data === undefined) return <Loading />;
  if (props.empty?.(q.data)) return <Empty hint={props.emptyHint}>{props.emptyText ?? "No data yet."}</Empty>;
  return <>{props.children(q.data)}</>;
}

export function Drawer(props: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode; label: string }) {
  const ref = useRef<HTMLDivElement>(null);
  const prevFocus = useRef<Element | null>(null);
  useEffect(() => {
    if (!props.open) return;
    prevFocus.current = document.activeElement;
    const t = setTimeout(() => ref.current?.focus(), 0);
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && props.onClose();
    window.addEventListener("keydown", onKey);
    return () => {
      clearTimeout(t);
      window.removeEventListener("keydown", onKey);
      (prevFocus.current as HTMLElement | null)?.focus?.();
    };
  }, [props.open, props.onClose]);
  return (
    <AnimatePresence>
      {props.open && (
        <>
          <motion.div className="drawer-backdrop" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={props.onClose} />
          <motion.aside
            className="drawer"
            role="dialog"
            aria-modal="true"
            aria-label={props.label}
            ref={ref}
            tabIndex={-1}
            initial={{ x: 40, opacity: 0 }}
            animate={{ x: 0, opacity: 1 }}
            exit={{ x: 40, opacity: 0 }}
            transition={{ type: "tween", duration: 0.18 }}
          >
            <div className="drawer-head">
              <div style={{ flex: 1, minWidth: 0 }}>{props.title}</div>
              <button className="btn ghost" onClick={props.onClose} aria-label="Close">
                ✕
              </button>
            </div>
            <div className="drawer-body">{props.children}</div>
          </motion.aside>
        </>
      )}
    </AnimatePresence>
  );
}

export function Stat(props: { label: string; value: ReactNode; sub?: ReactNode; tone?: string }) {
  return (
    <div className="panel stat">
      <div className="label">{props.label}</div>
      <div className={`value ${props.tone ?? ""}`}>{props.value}</div>
      {props.sub && <div className="sub">{props.sub}</div>}
    </div>
  );
}

export function PhaseNotice({ phase, title, children }: { phase: number; title: string; children: ReactNode }) {
  return (
    <div className="notice-phase">
      <h3>
        {title} — planned for phase {phase}
      </h3>
      <div className="muted">{children}</div>
      <div className="small muted" style={{ marginTop: 8 }}>
        This view intentionally shows no sample or simulated data.
      </div>
    </div>
  );
}
