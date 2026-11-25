// Client-side redaction. The controller redacts again; this layer makes sure secrets never leave
// the browser in the first place. Keep in sync with backend/src/strangerx/core/redact.py.

const SENSITIVE_WORDS = new Set([
  "pass", "password", "passwd", "pwd", "secret", "token", "apikey", "session", "sid", "auth",
  "authorization", "credential", "credentials", "csrf", "xsrf", "ufrag", "cookie", "jwt",
  "bearer", "otp", "pin",
]);
const SENSITIVE_PAIRS = new Set(["api key", "access key", "private key", "client secret"]);
const SENSITIVE_HEADERS = new Set([
  "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
  "x-csrf-token", "x-xsrf-token",
]);
const JWT = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const BEARER = /\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi;

export function isSensitiveKey(key: string): boolean {
  const words = key
    .split(/[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])/)
    .filter(Boolean)
    .map((w) => w.toLowerCase());
  if (words.some((w) => SENSITIVE_WORDS.has(w))) return true;
  for (let i = 0; i + 1 < words.length; i++) if (SENSITIVE_PAIRS.has(`${words[i]} ${words[i + 1]}`)) return true;
  return false;
}

export function redactText(text: string): string {
  return text.replace(JWT, "[REDACTED:jwt]").replace(BEARER, (_m, kind: string) => `${kind} [REDACTED]`);
}

export function redactUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return redactText(raw).slice(0, 2000);
  }
  u.username = "";
  u.password = "";
  u.hash = "";
  const params = [...u.searchParams.entries()];
  if (params.length) {
    const out = new URLSearchParams();
    for (const [k, v] of params) out.append(k, isSensitiveKey(k) || JWT.test(v) ? "[REDACTED]" : v);
    JWT.lastIndex = 0;
    u.search = out.toString().replace(/%5BREDACTED%5D/g, "[REDACTED]");
  }
  return u.toString().slice(0, 2000);
}

export function redactSetCookie(value: string): string {
  const semi = value.indexOf(";");
  const first = semi === -1 ? value : value.slice(0, semi);
  const rest = semi === -1 ? "" : value.slice(semi);
  const eq = first.indexOf("=");
  if (eq === -1) return value;
  return `${first.slice(0, eq).trim()}=[REDACTED:len=${first.slice(eq + 1).trim().length}]${rest}`;
}

export function redactHeader(name: string, value: string): string {
  const low = name.toLowerCase();
  if (low === "set-cookie") return value.split("\n").map(redactSetCookie).join("\n");
  if (low === "cookie")
    return value
      .split(";")
      .map((p) => {
        const [k, ...v] = p.trim().split("=");
        return v.length ? `${k}=[REDACTED:len=${v.join("=").length}]` : k;
      })
      .join("; ");
  if (SENSITIVE_HEADERS.has(low)) return `[REDACTED:len=${value.length}]`;
  return redactText(value);
}

export function redactSdp(sdp: string): string {
  return sdp
    .split(/\r?\n/)
    .map((line) => {
      const m = /^(a=(?:ice-pwd|ice-ufrag|crypto|key):)(.*)$/i.exec(line.trim());
      return m ? `${m[1]}[REDACTED:len=${m[2].length}]` : line;
    })
    .join("\n");
}
