import { buildTopology } from "./WebRTC";
import type { IceCandidate, WebRTCSessionDetail } from "../lib/api";

const cand = (stats_id: string, side: "local" | "remote", candidate_type: string): IceCandidate => ({
  id: stats_id, stats_id, side, candidate_type, protocol: "udp", address: "198.51.100.1", address_class: "public",
  port: 1, relay_protocol: null, network_type: null, visible_to: [],
});
const session = (cands: IceCandidate[], selected: [string, string] | null): WebRTCSessionDetail => ({
  id: "rtc", assessment_id: null, endpoint_id: null, source: "getstats_import", label: "x", selected_pair_id: null,
  summary: {}, evidence_id: null, created_at: "", candidates: cands,
  pairs: selected ? [{ id: "p", stats_id: "p", local_candidate_stats_id: selected[0], remote_candidate_stats_id: selected[1],
    state: "succeeded", nominated: true, selected: true, current_rtt: null, bytes_sent: null, bytes_received: null }] : [],
});

describe("buildTopology", () => {
  it("draws a direct media edge only for a selected non-relay pair", () => {
    const { edges } = buildTopology(session([cand("L", "local", "srflx"), cand("R", "remote", "srflx")], ["L", "R"]));
    const media = edges.find((e) => e.id === "m")!;
    expect(media.animated).toBe(true);
    expect(String(media.label)).toContain("direct");
  });

  it("routes media through TURN when the selected pair is relayed", () => {
    const { nodes, edges } = buildTopology(session([cand("L", "local", "relay"), cand("R", "remote", "relay")], ["L", "R"]));
    expect(nodes.some((n) => n.id === "turn")).toBe(true);
    expect(edges.map((e) => e.id)).toEqual(expect.arrayContaining(["m1", "m2"]));
    expect(edges.some((e) => e.id === "m")).toBe(false);
  });

  it("does not invent a media path without a selected pair", () => {
    const { edges } = buildTopology(session([cand("L", "local", "host"), cand("R", "remote", "srflx")], null));
    expect(edges.some((e) => e.animated)).toBe(false);
    expect(edges.find((e) => e.id === "u")?.label).toBe("media path unknown");
  });

  it("marks the signaling server as inferred, not observed", () => {
    const { nodes, edges } = buildTopology(session([cand("R", "remote", "host")], null));
    expect(String(nodes.find((n) => n.id === "signal")?.data.label)).toContain("inferred");
    expect(edges.find((e) => e.id === "s1")?.style?.strokeDasharray).toBeTruthy();
  });
});
