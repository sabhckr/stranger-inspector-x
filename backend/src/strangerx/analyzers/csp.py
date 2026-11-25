"""Content-Security-Policy parsing and evaluation (CSP Level 3 semantics)."""

from __future__ import annotations

from dataclasses import dataclass, field

FETCH_FALLBACK = {
    "script-src-elem": ["script-src", "default-src"],
    "script-src-attr": ["script-src", "default-src"],
    "script-src": ["default-src"],
    "object-src": ["default-src"],
    "style-src": ["default-src"],
    "img-src": ["default-src"],
    "connect-src": ["default-src"],
    "frame-src": ["child-src", "default-src"],
}


def parse_csp(header: str) -> dict[str, list[str]]:
    """Parse one serialized policy. The first occurrence of a directive wins (per spec)."""
    directives: dict[str, list[str]] = {}
    for raw in header.split(";"):
        tokens = raw.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in directives:
            directives[name] = tokens[1:]
    return directives


def effective(directives: dict[str, list[str]], name: str) -> tuple[str | None, list[str] | None]:
    if name in directives:
        return name, directives[name]
    for fb in FETCH_FALLBACK.get(name, []):
        if fb in directives:
            return fb, directives[fb]
    return None, None


@dataclass
class CspIssue:
    key: str
    status: str  # weak | missing | fail
    detail: str


@dataclass
class CspReport:
    directives: dict[str, list[str]]
    issues: list[CspIssue] = field(default_factory=list)


def evaluate_csp(header: str) -> CspReport:
    d = parse_csp(header)
    report = CspReport(d)
    src_name, script = effective(d, "script-src")
    if script is None:
        report.issues.append(CspIssue(
            "csp.script_src_unrestricted", "fail",
            "Neither script-src nor default-src is set, so scripts may load from anywhere."))
    else:
        lowered = [s.lower() for s in script]
        has_nonce_or_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
                                for s in lowered)
        strict_dynamic = "'strict-dynamic'" in lowered
        if "'unsafe-inline'" in lowered and not has_nonce_or_hash:
            report.issues.append(CspIssue(
                "csp.unsafe_inline", "weak",
                f"{src_name} allows 'unsafe-inline' without a nonce or hash, so injected inline "
                "scripts would execute."))
        if "'unsafe-eval'" in lowered:
            report.issues.append(CspIssue(
                "csp.unsafe_eval", "weak", f"{src_name} allows 'unsafe-eval'."))
        broad = [s for s in lowered if s in ("*", "http:", "https:", "data:", "blob:")]
        if broad and not strict_dynamic:
            report.issues.append(CspIssue(
                "csp.broad_script_source", "weak",
                f"{src_name} allows broad sources {', '.join(broad)}."))
    _, obj = effective(d, "object-src")
    if obj is None or (obj != ["'none'"] and "*" in obj):
        report.issues.append(CspIssue(
            "csp.object_src", "weak", "object-src is not restricted to 'none'."))
    if "base-uri" not in d:
        report.issues.append(CspIssue(
            "csp.base_uri", "weak",
            "base-uri is not set; an injected <base> tag could redirect relative script URLs."))
    if "frame-ancestors" not in d:
        report.issues.append(CspIssue(
            "csp.frame_ancestors", "missing", "frame-ancestors is not set."))
    return report
