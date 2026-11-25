// End-to-end test: real Chromium + the built extension + a real controller + a local lab page
// that uses cookies, localStorage, a WebSocket, geolocation and a loopback WebRTC call.
//
// Nothing here touches a third-party site. Run with `npm run e2e`.
// Env: SIX_E2E_CHROME (Chromium/Chrome for Testing binary; defaults to Playwright's),
//      SIX_E2E_HEADED=1 to watch it.

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { WebSocketServer } from "ws";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const repo = resolve(root, "..");
const ARTIFACTS = join(here, "artifacts");
const CTRL_PORT = 8766;
const LAB_PORT = 8822;
const CTRL = `http://127.0.0.1:${CTRL_PORT}`;
const LAB = `http://127.0.0.1:${LAB_PORT}`;

const SECRETS = {
  cookie: "COOKIE-SECRET-VALUE-9f3a",
  storage: "STORAGE-TOKEN-VALUE-77c1",
  turn: "TURN-SECRET-PASSWORD-51b2",
  wsMessage: "ws-message-content-should-never-leave",
  query: "QUERY-SECRET-0d1e",
};

const results = [];
function check(name, ok, detail = "") {
  results.push({ name, ok: Boolean(ok), detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- lab target
const LAB_HTML = `<!doctype html><html><head><meta charset="utf-8"><title>SIX e2e lab</title></head>
<body><h1>SIX e2e lab</h1><p id="status">starting</p><script>
localStorage.setItem("authToken", "${SECRETS.storage}");
localStorage.setItem("theme", "dark");
window.__ws = new WebSocket("ws://127.0.0.1:${LAB_PORT}/ws?access_token=${SECRETS.query}");
__ws.onopen = () => __ws.send("${SECRETS.wsMessage}");
try { navigator.geolocation.getCurrentPosition(() => {}, () => {}); } catch (e) {}
fetch("http://localhost:${LAB_PORT}/api/other").catch(() => {});
(async () => {
  const cfg = { iceServers: [{ urls: "stun:127.0.0.1:3478" }, { urls: "turn:127.0.0.1:3479", username: "u", credential: "${SECRETS.turn}" }] };
  const a = new RTCPeerConnection(cfg), b = new RTCPeerConnection();
  a.onicecandidate = (e) => e.candidate && b.addIceCandidate(e.candidate);
  b.onicecandidate = (e) => e.candidate && a.addIceCandidate(e.candidate);
  const dc = a.createDataChannel("chat");
  dc.onopen = () => { window.__dcOpen = true; dc.send("hello"); document.getElementById("status").textContent = "data channel open"; };
  b.ondatachannel = () => {};
  await a.setLocalDescription(await a.createOffer());
  await b.setRemoteDescription(a.localDescription);
  await b.setLocalDescription(await b.createAnswer());
  await a.setRemoteDescription(b.localDescription);
  window.__pcs = [a, b];
})();
</script></body></html>`;

function startLab() {
  const server = createServer((req, res) => {
    if (req.url === "/" || req.url?.startsWith("/?")) {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "set-cookie": `sid=${SECRETS.cookie}; Path=/` });
      return res.end(LAB_HTML);
    }
    if (req.url === "/api/other") {
      res.writeHead(200, { "content-type": "application/json", "set-cookie": "other=1; Path=/" });
      return res.end("{}");
    }
    if (req.url === "/other-site") {
      res.writeHead(200, { "content-type": "text/html" });
      return res.end("<title>not in scope</title><p>another site</p>");
    }
    res.writeHead(404).end();
  });
  const wss = new WebSocketServer({ server, path: "/ws" });
  wss.on("connection", (ws) => ws.on("message", () => ws.send("ack")));
  return new Promise((r) => server.listen(LAB_PORT, "127.0.0.1", () => r(server)));
}

// ---------------------------------------------------------------- controller
async function startController(dataDir) {
  const bin = join(repo, "backend", ".venv", "bin", "strangerx");
  const proc = spawn(bin, ["serve", "--no-agent-gateway"], {
    env: { ...process.env, SIX_DATA_DIR: dataDir, SIX_BIND_PORT: String(CTRL_PORT) },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let log = "";
  proc.stdout.on("data", (d) => (log += d));
  proc.stderr.on("data", (d) => (log += d));
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(`${CTRL}/api/health`)).ok) return proc;
    } catch {
      /* not up yet */
    }
    await sleep(150);
  }
  proc.kill();
  throw new Error(`controller did not start:\n${log}`);
}

async function call(method, path, body) {
  const res = await fetch(CTRL + path, {
    method,
    headers: { "content-type": "application/json", "x-six-client": "1" },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw new Error(`${method} ${path} → ${res.status} ${await res.text()}`);
  const ct = res.headers.get("content-type") ?? "";
  return ct.includes("json") ? res.json() : res.text();
}

function chromeBinary() {
  if (process.env.SIX_E2E_CHROME) return process.env.SIX_E2E_CHROME;
  const def = chromium.executablePath();
  if (existsSync(def)) return def;
  // Fall back to any Chrome for Testing build Playwright already downloaded.
  const cache = join(homedir(), "Library", "Caches", "ms-playwright");
  const dirs = existsSync(cache) ? readdirSync(cache).filter((d) => /^chromium-\d+$/.test(d)).sort().reverse() : [];
  for (const d of dirs) {
    const p = join(cache, d, "chrome-mac-arm64", "Google Chrome for Testing.app", "Contents", "MacOS", "Google Chrome for Testing");
    if (existsSync(p)) return p;
  }
  throw new Error("No Chromium found. Run `npx playwright install chromium` or set SIX_E2E_CHROME.");
}

// ---------------------------------------------------------------- main
async function main() {
  mkdirSync(ARTIFACTS, { recursive: true });
  const dataDir = mkdtempSync(join(tmpdir(), "six-e2e-"));
  const userDir = mkdtempSync(join(tmpdir(), "six-e2e-profile-"));
  const lab = await startLab();
  const ctrl = await startController(dataDir);
  let ctx;
  try {
    // Controller setup, exactly as an operator would do it in the dashboard.
    const project = await call("POST", "/api/projects", { name: "E2E lab", description: "extension e2e" });
    await call("POST", `/api/projects/${project.id}/authorizations`, {
      host_patterns: ["127.0.0.1"], schemes: ["http"], environment: "lab", max_intrusiveness: "safe",
      authorized_by: "e2e", statement: "Local lab page served by the test itself.",
    });
    const device = await call("POST", "/api/endpoints", { label: "E2E Chromium", os: "test", consent: true, project_id: project.id });
    const tok = await call("POST", "/api/extension/tokens", { project_id: project.id, label: "e2e", endpoint_id: device.id });

    const exe = chromeBinary();
    ctx = await chromium.launchPersistentContext(userDir, {
      executablePath: exe,
      headless: false,
      viewport: { width: 1100, height: 720 },
      args: [
        ...(process.env.SIX_E2E_HEADED ? [] : ["--headless=new"]),
        `--disable-extensions-except=${join(root, "dist")}`,
        `--load-extension=${join(root, "dist")}`,
        "--disable-features=WebRtcHideLocalIpsWithMdns",
      ],
    });
    let [sw] = ctx.serviceWorkers();
    sw ??= await ctx.waitForEvent("serviceworker", { timeout: 15000 });
    const extId = new URL(sw.url()).host;
    check("extension service worker loaded", Boolean(extId), extId);

    // Pair (what the options page stores).
    await sw.evaluate(
      (cfg) => chrome.storage.local.set({ config: cfg }),
      { controllerUrl: CTRL, token: tok.token, collect: { http: true, websocket: true, webrtc: true, page: true }, maxQueue: 5000 },
    );
    const hello = await sw.evaluate(() => globalThis.six.hello());
    check("hello returns project + scope", hello.project?.name === "E2E lab" && hello.scope.length === 1);

    // Out-of-scope page: start must be refused, and nothing collected.
    const other = await ctx.newPage();
    await other.goto(`http://localhost:${LAB_PORT}/other-site`);
    const otherTab = await sw.evaluate(async () => (await chrome.tabs.query({ url: "http://localhost/*" }))[0]?.id);
    const refused = await sw.evaluate(({ tabId, url }) => globalThis.six.start(tabId, url).then(() => "started", (e) => e.message), { tabId: otherTab, url: `http://localhost:${LAB_PORT}/other-site` });
    check("start refused for out-of-scope host", /not covered/.test(refused), refused);

    // Before recording: the page is not instrumented.
    const page = await ctx.newPage();
    page.on("console", (m) => m.type() === "error" && !m.text().includes("during-pause") && console.log("  [page]", m.text()));
    await page.goto(LAB);
    check("page not instrumented before start", !(await page.evaluate(() => Boolean(window.__sixInstrumented))));

    const tabId = await sw.evaluate(async () => (await chrome.tabs.query({ url: "http://127.0.0.1/*" }))[0]?.id);
    const rec = await sw.evaluate(({ tabId, url }) => globalThis.six.start(tabId, url), { tabId, url: `${LAB}/` });
    check("recording started", rec?.sessionId?.startsWith("bs_"), rec?.sessionId);

    await sleep(800);
    await page.waitForLoadState("load");
    check("page instrumented after start (tab reloaded)", await page.waitForFunction(() => window.__sixInstrumented === true, null, { timeout: 10000 }).then(() => true, () => false));
    const dcOpen = await page.waitForFunction(() => window.__dcOpen === true, null, { timeout: 20000 }).then(() => true, () => false);
    check("loopback WebRTC data channel opened", dcOpen);
    check("on-page recording indicator visible", (await page.locator("six-recording-indicator").count()) === 1);
    await sleep(7000); // two getStats polls
    await page.screenshot({ path: join(ARTIFACTS, "lab-page-recording.png") });

    const badge = await sw.evaluate(() => chrome.action.getBadgeText({}));
    check("toolbar badge shows REC", badge === "REC", badge);

    // Popup (rendered as a page, pointed at the recorded tab).
    const popup = await ctx.newPage();
    await popup.setViewportSize({ width: 360, height: 620 });
    await popup.goto(`chrome-extension://${extId}/popup.html?tab=${tabId}`);
    await popup.waitForSelector("#stop", { timeout: 5000 }).catch(() => {});
    await sleep(1200);
    await popup.screenshot({ path: join(ARTIFACTS, "popup-recording.png") });
    check("popup shows recording controls", (await popup.locator("#stop").count()) === 1 && (await popup.locator("#pause").count()) === 1);

    // Pause: nothing is captured while paused.
    await sw.evaluate(() => globalThis.six.setPaused(true));
    const before = (await sw.evaluate(() => globalThis.six.status())).recording.counts.captured;
    await page.evaluate(() => { console.error("during-pause"); localStorage.setItem("x_during_pause", "1"); });
    await page.reload();
    await sleep(2500);
    const during = await sw.evaluate(() => globalThis.six.status());
    check("pause stops collection", during.recording.counts.captured === before && during.recording.paused, `${before} → ${during.recording.counts.captured}`);
    await sleep(300);
    await popup.reload();
    await sleep(1000);
    await popup.screenshot({ path: join(ARTIFACTS, "popup-paused.png") });
    await sw.evaluate(() => globalThis.six.setPaused(false));
    await page.reload();
    await page.waitForFunction(() => window.__dcOpen === true, null, { timeout: 20000 }).catch(() => {});
    await sleep(4000);
    await page.evaluate(() => window.__ws.close(1000));
    await sleep(1500);

    await sw.evaluate(() => globalThis.six.flush());
    const st = await sw.evaluate(() => globalThis.six.status());
    check("events uploaded", st.recording.counts.sent > 0 && st.queued === 0, JSON.stringify(st.recording.counts));
    await sw.evaluate(() => globalThis.six.stop());
    const after = await sw.evaluate(() => globalThis.six.status());
    check("stop clears recording and leaves nothing pending", after.recording === null && after.pending === null);
    check("badge cleared after stop", (await sw.evaluate(() => chrome.action.getBadgeText({}))) === "");
    await sleep(500);
    check("indicator removed after stop", (await page.locator("six-recording-indicator").count()) === 0);

    // ---------------------------------------------------------------- controller side
    const sessions = await call("GET", `/api/browser/sessions?project_id=${project.id}`);
    const bs = sessions.find((s) => s.id === rec.sessionId);
    check("controller session ended with reason 'stopped'", bs?.status === "ended" && bs.counters.end_reason === "stopped", JSON.stringify(bs?.counters));
    check("out-of-scope request (localhost) rejected by controller", (bs?.counters.rejected_out_of_scope ?? 0) > 0);
    check("session attributed to the paired device", bs?.endpoint_id === device.id);

    const findings = await call("GET", `/api/findings?project_id=${project.id}`);
    const rules = [...new Set(findings.map((f) => f.rule_id))].sort();
    console.log("  findings:", rules.join(", "));
    check("missing security headers found from real response", rules.some((r) => r.startsWith("SIX-HTTP-0")));
    check("cookie attribute finding", rules.some((r) => r.startsWith("SIX-COOK-")));
    check("geolocation request finding (PRIV-010)", rules.includes("SIX-PRIV-010"));
    check("token-like localStorage key finding (APP-001)", rules.includes("SIX-APP-001"));
    check("no finding auto-confirmed unless its rule is direct", findings.every((f) => f.status !== "confirmed" || f.evidence_ids.length > 0));

    const rtc = (await call("GET", "/api/webrtc/sessions")).filter((s) => s.source === "extension");
    check("WebRTC sessions created from live getStats", rtc.length >= 1, `${rtc.length} session(s)`);
    if (rtc.length) {
      const det = await Promise.all(rtc.map((s) => call("GET", `/api/webrtc/sessions/${s.id}`)));
      const withPair = det.find((d) => d.pairs.some((p) => p.selected));
      check("selected candidate pair identified from transport stats", Boolean(withPair), withPair ? `${withPair.candidates.length} candidates` : "none");
      check("ICE config recorded without credentials", det.some((d) => d.summary?.ice_config?.ice_servers?.some((s) => s.has_credential === true)));
    }

    const evs = await call("GET", `/api/evidence?project_id=${project.id}&kind=browser_capture`);
    check("capture batches stored as evidence", evs.length > 0, `${evs.length} batch(es)`);
    let all = "";
    for (const e of evs) all += await call("GET", `/api/evidence/${e.id}/content`);
    for (const [k, v] of Object.entries(SECRETS)) check(`secret never stored: ${k}`, !all.includes(v));
    check("SDP ice-pwd redacted", all.includes("a=ice-pwd:[REDACTED") && !/a=ice-pwd:(?!\[REDACTED)/.test(all));
    const stored = evs.length ? JSON.parse(await call("GET", `/api/evidence/${evs[0].id}/content`)) : null;
    const batches = [];
    for (const e of evs) batches.push(JSON.parse(await call("GET", `/api/evidence/${e.id}/content`)));
    const storedEvents = batches.flatMap((b) => b.events);
    const offTab = storedEvents.filter((e) => !e.tab_url.startsWith(`${LAB}/`));
    check("every stored event came from the recorded in-scope tab", stored && offTab.length === 0, offTab.map((e) => e.kind).join(","));
    const offHttp = storedEvents.filter((e) => e.kind.startsWith("http.") && !String(e.data.url).startsWith(`${LAB}/`));
    check("no out-of-scope HTTP response details stored", offHttp.length === 0, offHttp.map((e) => e.data.url).join(","));
    const mentions = storedEvents.filter((e) => JSON.stringify(e).includes("localhost")).map((e) => e.kind);
    console.log("  events that mention the out-of-scope host (page-side references only):", [...new Set(mentions)].join(", ") || "none");
    check("pause marker recorded", all.includes("session.paused") && all.includes("session.resumed"));
    check("nothing captured while paused", !all.includes("during-pause"));

    const events = await call("GET", "/api/events?limit=500");
    const kinds = new Set(events.map((e) => e.kind));
    check("live events published (browser.*)", ["browser.batch", "browser.rtc.created", "browser.ws.open"].every((k) => kinds.has(k)), [...kinds].filter((k) => k.startsWith("browser.")).join(", "));
    const audit = await call("GET", "/api/audit/verify");
    check("audit chain intact", audit.ok === true);
  } finally {
    await ctx?.close().catch(() => {});
    ctrl.kill();
    lab.close();
    rmSync(dataDir, { recursive: true, force: true });
    rmSync(userDir, { recursive: true, force: true });
  }
  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed. Screenshots in e2e/artifacts/.`);
  process.exit(failed.length ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
