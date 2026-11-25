import { noticeFromEvent } from "./live";
import type { SixEvent } from "./api";

const ev = (over: Partial<SixEvent> & { data: Record<string, unknown> }): SixEvent => ({
  id: "evt_1", ts: "2026-11-25T10:00:00+00:00", assessment_id: "asm", endpoint_id: null, channel: "finding",
  kind: "finding.created", severity: "high", summary: "s", evidence_ids: ["ev_1"], ...over,
});

describe("noticeFromEvent", () => {
  it("never labels an unverified finding as confirmed", () => {
    const n = noticeFromEvent(ev({ data: { status: "needs_verification", title: "CORS reflects", category: "http_security" } }))!;
    expect(n.title).toMatch(/^Needs verification:/);
    expect(n.kind).toBe("security");
    const p = noticeFromEvent(ev({ data: { status: "potential", title: "x", category: "http_security" } }))!;
    expect(p.title).toMatch(/^Potential:/);
  });

  it("marks confirmed high findings as critical (persistent)", () => {
    const n = noticeFromEvent(ev({ data: { status: "confirmed", title: "Cert invalid", category: "tls" } }))!;
    expect(n.kind).toBe("critical");
    expect(n.title).toMatch(/^Confirmed:/);
    expect(n.hasEvidence).toBe(true);
  });

  it("confirmed low findings are not critical", () => {
    expect(noticeFromEvent(ev({ severity: "low", data: { status: "confirmed", title: "x" } }))!.kind).toBe("security");
  });

  it("routes privacy findings to the privacy category", () => {
    expect(noticeFromEvent(ev({ severity: "medium", data: { status: "needs_verification", category: "privacy", title: "IP" } }))!.kind).toBe("privacy");
  });

  it("creates completion notices and ignores telemetry", () => {
    expect(noticeFromEvent(ev({ kind: "assessment.finished", channel: "telemetry", data: { status: "completed" } }))!.kind).toBe("completion");
    expect(noticeFromEvent(ev({ kind: "http.response", channel: "telemetry", data: {} }))).toBeNull();
  });
});
