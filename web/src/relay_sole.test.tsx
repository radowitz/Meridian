import { describe, expect, it } from "vitest";
import { relayStatusView, soleCarrier } from "./RelaySharing";
import type { SharingRelay } from "./types";

const relay = (id: string, over: Partial<SharingRelay> = {}): SharingRelay =>
  ({ id, name: id, status: "active", in_set: true, weight: 0, drain: false, grade: "good", traffic: {}, ...over }) as SharingRelay;

describe("relay sharing: a relay alone in its group", () => {
  const lone = relay("relay", { status: "reduced", reason: "retained_best", weight: 1000, group: "main" });
  const backups = [relay("ali", { group: "backup" }), relay("ali2", { group: "backup" })];

  it("shows a healthy retained relay with no peer in its group as carrying alone, not as a problem", () => {
    expect(soleCarrier(lone, [lone, ...backups])).toBe(true);
    expect(relayStatusView(lone, [lone, ...backups])).toMatchObject({ kind: "ok", label: "独自承载" });
  });

  it("keeps the reduced status with a peer in the group, when unhealthy or throttled", () => {
    expect(soleCarrier(lone, [lone, relay("peer", { group: "main" })])).toBe(false);
    expect(soleCarrier(lone, [lone, relay("off", { group: "main", status: "disabled" })])).toBe(true);
    const poor = { ...lone, grade: "poor" as const };
    expect(soleCarrier(poor, [poor])).toBe(false);
    const thr = { ...lone, speed: { qos: "throttled" } as SharingRelay["speed"] };
    expect(soleCarrier(thr, [thr])).toBe(false);
    expect(relayStatusView(poor, [poor]).label).toBe("已降权");
  });
});
