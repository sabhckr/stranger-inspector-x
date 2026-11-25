import { DEFAULT_CONFIG, type Config } from "./types";

export async function loadConfig(): Promise<Config> {
  const { config } = await chrome.storage.local.get("config");
  const c = (config ?? {}) as Partial<Config>;
  return { ...DEFAULT_CONFIG, ...c, collect: { ...DEFAULT_CONFIG.collect, ...(c.collect ?? {}) } };
}

export async function saveConfig(patch: Partial<Config>): Promise<Config> {
  const next = { ...(await loadConfig()), ...patch };
  await chrome.storage.local.set({ config: next });
  return next;
}

/** Only loopback controllers are accepted: the token must never be sent anywhere else. */
export function validControllerUrl(raw: string): string | null {
  try {
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    if (!["127.0.0.1", "localhost", "[::1]"].includes(u.hostname)) return null;
    return `${u.protocol}//${u.host}`;
  } catch {
    return null;
  }
}
