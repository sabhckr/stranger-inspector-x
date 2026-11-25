// Host-pattern matching identical to the controller's ScopeGuard (exact host or *.domain).

export interface ScopeEntry {
  authorization_id: string;
  host_patterns: string[];
  environment: string;
  valid_until: string | null;
}

export function hostMatches(pattern: string, host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  const p = pattern.toLowerCase();
  if (p.startsWith("*.")) return h.endsWith(p.slice(1)) && h !== p.slice(2);
  return h === p;
}

export function inScope(scope: ScopeEntry[], url: string): boolean {
  let host: string;
  try {
    const u = new URL(url);
    if (u.protocol !== "https:" && u.protocol !== "http:") return false;
    host = u.hostname;
  } catch {
    return false;
  }
  const now = Date.now();
  return scope.some(
    (s) => (!s.valid_until || Date.parse(s.valid_until) > now) && s.host_patterns.some((p) => hostMatches(p, host)),
  );
}

/** Match pattern for chrome.permissions / registerContentScripts covering exactly one origin. */
export function originPattern(url: string): string {
  const u = new URL(url);
  return `${u.protocol}//${u.hostname}/*`;
}
