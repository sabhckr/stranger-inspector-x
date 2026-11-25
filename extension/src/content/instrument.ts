// Runs in the page's MAIN world at document_start, only on the single origin the user started
// recording for. It observes; it never changes what the page sends or receives.
//
// Collected: RTCPeerConnection lifecycle, redacted SDP, getStats() (selected-pair related reports
// only), WebSocket open/close/error + message counts (never content), CSP violations, page errors,
// getUserMedia / geolocation requests (never the position), resource URLs (redacted), and the
// *names* of localStorage/sessionStorage keys (never values).
//
// Limitation: anything in the MAIN world can be seen and spoofed by the page itself. Events are
// therefore labelled "page_instrumentation" server-side and never treated as stronger evidence
// than the page could forge.

import { redactSdp, redactText, redactUrl } from "../shared/redact";
import { CAPTURE_EVENT } from "../shared/types";

declare global {
  interface Window {
    __sixInstrumented?: boolean;
  }
}

(() => {
  if (window.__sixInstrumented) return;
  Object.defineProperty(window, "__sixInstrumented", { value: true });

  // The relay (isolated world) may attach after this script runs, so events are held until it
  // answers the handshake (bounded, oldest dropped).
  let relayReady = false;
  const early: string[] = [];
  const send = (detail: string) => document.dispatchEvent(new CustomEvent(CAPTURE_EVENT, { detail }));
  document.addEventListener(`${CAPTURE_EVENT}ready`, () => {
    if (relayReady) return;
    relayReady = true;
    for (const d of early.splice(0)) send(d);
  });
  const emit = (kind: string, data: Record<string, unknown>) => {
    try {
      const detail = JSON.stringify({ t: new Date().toISOString(), kind, data });
      if (relayReady) send(detail);
      else if (early.push(detail) > 500) early.shift();
    } catch {
      /* never break the page */
    }
  };
  document.dispatchEvent(new CustomEvent(`${CAPTURE_EVENT}hello`));

  emit("nav.committed", { url: redactUrl(location.href) });

  // ---------------------------------------------------------------- WebRTC
  const STATS_TYPES = new Set([
    "transport", "candidate-pair", "local-candidate", "remote-candidate", "inbound-rtp", "outbound-rtp",
    "remote-inbound-rtp",
  ]);
  const STRIP_FIELDS = new Set(["usernameFragment", "password"]);
  const pcs = new Map<RTCPeerConnection, string>();
  let pcCounter = 0;

  const summarizeConfig = (cfg?: RTCConfiguration) => ({
    iceTransportPolicy: cfg?.iceTransportPolicy ?? "all",
    bundlePolicy: cfg?.bundlePolicy ?? "balanced",
    ice_servers: (cfg?.iceServers ?? []).map((s) => ({
      urls: (Array.isArray(s.urls) ? s.urls : [s.urls]).map((u) => String(u).slice(0, 300)),
      has_credential: Boolean(s.credential), // never the credential or username itself
    })),
  });

  const pollStats = async (pc: RTCPeerConnection, id: string) => {
    try {
      const report = await pc.getStats();
      const stats: Record<string, unknown>[] = [];
      report.forEach((r: Record<string, unknown>) => {
        if (!STATS_TYPES.has(String(r.type))) return;
        const o: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(r)) if (!STRIP_FIELDS.has(k)) o[k] = v;
        stats.push(o);
      });
      if (stats.length) emit("rtc.stats", { pc_id: id, stats });
    } catch {
      /* closed */
    }
  };

  const track = (pc: RTCPeerConnection, cfg?: RTCConfiguration) => {
    const id = `pc${++pcCounter}`;
    pcs.set(pc, id);
    emit("rtc.created", { pc_id: id, config: summarizeConfig(cfg) });
    const watch = (which: string, prop: keyof RTCPeerConnection) =>
      pc.addEventListener(`${which}change` as "connectionstatechange", () =>
        emit("rtc.state", { pc_id: id, which, state: String(pc[prop]) }),
      );
    watch("connectionstate", "connectionState");
    watch("iceconnectionstate", "iceConnectionState");
    watch("icegatheringstate", "iceGatheringState");
    watch("signalingstate", "signalingState");
    pc.addEventListener("icecandidate", (e) => {
      if (e.candidate) emit("rtc.candidate", { pc_id: id, side: "local", candidate: e.candidate.candidate });
    });
    let timer: number | undefined = window.setInterval(() => {
      if (pc.connectionState === "closed" || pc.signalingState === "closed") {
        window.clearInterval(timer);
        timer = undefined;
        return;
      }
      void pollStats(pc, id);
    }, 3000);
    pc.addEventListener("connectionstatechange", () => {
      if (pc.connectionState === "connected") void pollStats(pc, id);
    });
  };

  const NativePC = window.RTCPeerConnection;
  if (NativePC) {
    const proto = NativePC.prototype;
    const wrapDesc = (name: "setLocalDescription" | "setRemoteDescription", side: string) => {
      const orig = proto[name] as (...a: unknown[]) => Promise<void>;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      (proto as any)[name] = function (this: RTCPeerConnection, ...args: unknown[]) {
        const p = orig.apply(this, args);
        const id = pcs.get(this);
        if (id)
          p.then(() => {
            const d = side === "local" ? this.localDescription : this.remoteDescription;
            if (d?.sdp) emit("rtc.sdp", { pc_id: id, side, type: d.type, sdp: redactSdp(d.sdp) });
          }).catch(() => {});
        return p;
      };
    };
    wrapDesc("setLocalDescription", "local");
    wrapDesc("setRemoteDescription", "remote");
    const origAdd = proto.addIceCandidate as (...a: unknown[]) => Promise<void>;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (proto as any).addIceCandidate = function (this: RTCPeerConnection, ...args: unknown[]) {
      const id = pcs.get(this);
      const c = args[0] as RTCIceCandidateInit | undefined;
      if (id && c?.candidate) emit("rtc.candidate", { pc_id: id, side: "remote", candidate: c.candidate });
      return origAdd.apply(this, args);
    };
    const origClose = proto.close;
    proto.close = function (this: RTCPeerConnection) {
      const id = pcs.get(this);
      if (id) {
        void pollStats(this, id).finally(() => emit("rtc.closed", { pc_id: id }));
      }
      return origClose.call(this);
    };
    const Wrapped = new Proxy(NativePC, {
      construct(target, args, newTarget) {
        const pc = Reflect.construct(target, args, newTarget) as RTCPeerConnection;
        track(pc, args[0] as RTCConfiguration | undefined);
        return pc;
      },
    });
    window.RTCPeerConnection = Wrapped;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    if ((window as any).webkitRTCPeerConnection) (window as any).webkitRTCPeerConnection = Wrapped;
  }

  // ---------------------------------------------------------------- WebSocket (metadata only)
  const NativeWS = window.WebSocket;
  if (NativeWS) {
    const counts = new WeakMap<WebSocket, { sent: number; received: number; sentBytes: number; recvBytes: number }>();
    const size = (d: unknown) =>
      typeof d === "string" ? d.length : d instanceof Blob ? d.size : d instanceof ArrayBuffer ? d.byteLength : ArrayBuffer.isView(d) ? d.byteLength : 0;
    const origSend = NativeWS.prototype.send;
    NativeWS.prototype.send = function (this: WebSocket, data) {
      const c = counts.get(this);
      if (c) {
        c.sent++;
        c.sentBytes += size(data);
      }
      return origSend.call(this, data);
    };
    window.WebSocket = new Proxy(NativeWS, {
      construct(target, args, newTarget) {
        const ws = Reflect.construct(target, args, newTarget) as WebSocket;
        const url = redactUrl(String(args[0]));
        const c = { sent: 0, received: 0, sentBytes: 0, recvBytes: 0 };
        counts.set(ws, c);
        ws.addEventListener("open", () => emit("ws.open", { url, protocol: ws.protocol }));
        ws.addEventListener("message", (e) => {
          c.received++;
          c.recvBytes += size(e.data);
        });
        ws.addEventListener("error", () => emit("ws.error", { url }));
        ws.addEventListener("close", (e) =>
          emit("ws.close", { url, code: e.code, clean: e.wasClean, messages_sent: c.sent, messages_received: c.received, bytes_sent: c.sentBytes, bytes_received: c.recvBytes }),
        );
        return ws;
      },
    });
  }

  // ---------------------------------------------------------------- page diagnostics
  window.addEventListener("securitypolicyviolation", (e) =>
    emit("page.csp_violation", {
      violated_directive: e.violatedDirective,
      effective_directive: e.effectiveDirective,
      blocked_uri: redactUrl(e.blockedURI || ""),
      source: e.sourceFile ? redactUrl(e.sourceFile) : "",
      disposition: e.disposition,
    }),
  );
  window.addEventListener("error", (e) => {
    if (e instanceof ErrorEvent)
      emit("page.error", { message: redactText(String(e.message)).slice(0, 500), source: e.filename ? redactUrl(e.filename) : "", line: e.lineno });
  });
  window.addEventListener("unhandledrejection", (e) =>
    emit("page.error", { message: redactText(`Unhandled rejection: ${String(e.reason)}`).slice(0, 500) }),
  );
  const origConsoleError = console.error;
  console.error = function (...args: unknown[]) {
    try {
      emit("page.console_error", { message: redactText(args.map((a) => (a instanceof Error ? a.message : String(a))).join(" ")).slice(0, 500) });
    } catch {
      /* ignore */
    }
    return origConsoleError.apply(this, args);
  };

  const md = navigator.mediaDevices;
  if (md?.getUserMedia) {
    const origGUM = md.getUserMedia.bind(md);
    md.getUserMedia = (c?: MediaStreamConstraints) => {
      const base = { audio: Boolean(c?.audio), video: Boolean(c?.video) };
      return origGUM(c).then(
        (s) => {
          emit("page.media_request", { ...base, outcome: "granted" });
          return s;
        },
        (err: unknown) => {
          emit("page.media_request", { ...base, outcome: `denied:${(err as Error)?.name ?? "error"}` });
          throw err;
        },
      );
    };
  }

  const geo = navigator.geolocation;
  if (geo) {
    const wrap = (name: "getCurrentPosition" | "watchPosition") => {
      const orig = geo[name].bind(geo) as (...a: unknown[]) => number | void;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      (geo as any)[name] = (...args: unknown[]) => {
        const opts = args[2] as PositionOptions | undefined;
        emit("page.geolocation_request", { method: name, high_accuracy: Boolean(opts?.enableHighAccuracy) });
        return orig(...args); // the position itself is never read by SIX
      };
    };
    wrap("getCurrentPosition");
    wrap("watchPosition");
  }

  // Resource URLs (redacted), batched.
  const seen = new Set<string>();
  let pending: Record<string, string>[] = [];
  const flushResources = () => {
    if (!pending.length) return;
    emit("page.resources", { page_url: redactUrl(location.href), entries: pending.slice(0, 500) });
    pending = [];
  };
  try {
    new PerformanceObserver((list) => {
      for (const e of list.getEntries() as PerformanceResourceTiming[]) {
        const url = redactUrl(e.name);
        const key = url.split("?")[0];
        if (seen.has(key) || seen.size > 5000) continue;
        seen.add(key);
        pending.push({ url, initiator_type: e.initiatorType, protocol: e.nextHopProtocol });
      }
    }).observe({ type: "resource", buffered: true });
  } catch {
    /* unsupported */
  }
  window.setInterval(flushResources, 2000);

  // Storage key *names* only.
  let lastKeys = "";
  const snapshotStorage = () => {
    try {
      const keys = (s: Storage) => Array.from({ length: Math.min(s.length, 500) }, (_, i) => s.key(i) ?? "");
      const data = { local_keys: keys(localStorage), session_keys: keys(sessionStorage) };
      const sig = JSON.stringify(data);
      if (sig !== lastKeys) {
        lastKeys = sig;
        emit("page.storage", data);
      }
    } catch {
      /* storage blocked */
    }
  };
  window.addEventListener("load", () => setTimeout(snapshotStorage, 500));
  window.setInterval(snapshotStorage, 10000);
})();
