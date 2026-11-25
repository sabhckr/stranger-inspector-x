import { loadConfig, saveConfig, validControllerUrl } from "../shared/config";
import type { Category } from "../shared/types";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const cats: Category[] = ["http", "websocket", "webrtc", "page"];
const msg = $("msg");
const say = (text: string, cls = "") => {
  msg.className = cls;
  msg.textContent = text;
};

async function fill() {
  const c = await loadConfig();
  $<HTMLInputElement>("controllerUrl").value = c.controllerUrl;
  $<HTMLInputElement>("token").value = c.token;
  $<HTMLInputElement>("maxQueue").value = String(c.maxQueue);
  for (const k of cats) $<HTMLInputElement>(`c-${k}`).checked = c.collect[k];
}

async function save(): Promise<boolean> {
  const url = validControllerUrl($<HTMLInputElement>("controllerUrl").value.trim());
  if (!url) {
    say("The controller URL must be http(s)://127.0.0.1, localhost or [::1].", "err");
    return false;
  }
  const token = $<HTMLInputElement>("token").value.trim();
  if (token && !token.startsWith("sixext_")) {
    say("That does not look like a SIX pairing token (sixext_…).", "err");
    return false;
  }
  const maxQueue = Math.min(50000, Math.max(100, Number($<HTMLInputElement>("maxQueue").value) || 5000));
  const collect = Object.fromEntries(cats.map((k) => [k, $<HTMLInputElement>(`c-${k}`).checked])) as Record<Category, boolean>;
  await saveConfig({ controllerUrl: url, token, maxQueue, collect });
  return true;
}

$("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (await save()) say("Saved.", "ok");
});
$("test").addEventListener("click", async () => {
  if (!(await save())) return;
  say("Testing…");
  const r = (await chrome.runtime.sendMessage({ type: "hello" })) as {
    ok: boolean; error?: string; hint?: string; hello?: { project: { name: string } | null; token_label: string; scope: unknown[] };
  };
  if (r.ok && r.hello)
    say(`Connected. Project “${r.hello.project?.name ?? "?"}”, token “${r.hello.token_label}”, ${r.hello.scope.length} active authorization(s).`, "ok");
  else say(`${r.error ?? "Failed"}${r.hint ? ` — ${r.hint}` : ""}`, "err");
});
$("forget").addEventListener("click", async () => {
  if (!confirm("Remove the token, settings and unsent events from this browser? This cannot be undone.")) return;
  await chrome.storage.local.clear();
  await fill();
  say("Local data removed.", "ok");
});

void fill();
