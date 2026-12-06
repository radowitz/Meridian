import { describe, expect, it } from "vitest";
import { outerText } from "./RelaySharing";
import type { SharingRelay } from "./types";

const relay = (over: Partial<SharingRelay>): SharingRelay =>
  ({ id: "relay", name: "深圳电信", status: "active", in_set: true, weight: 1000, drain: false, grade: "good", traffic: {}, ...over }) as SharingRelay;

describe("relay sharing: the address family a relay is reached on", () => {
  it("names the family, and for a dual leg the rule, the last switch and its reason", () => {
    expect(outerText(relay({}))).toBeNull();
    expect(outerText(relay({ outer: "v4" }))).toMatchObject({ label: "IPv4" });
    expect(outerText(relay({ outer: "v4" }))!.tip).not.toContain("IPv4 优先");
    const v6 = outerText(relay({ outer: "v6", outer_since: new Date(Date.now() - 120_000).toISOString(), outer_reason: "v4_down" }))!;
    expect(v6.label).toBe("IPv6");
    expect(v6.tip).toContain("IPv4 优先：IPv4 不通时自动切 IPv6");
    expect(v6.tip).toContain("上次切换");
    expect(v6.tip).toContain("IPv4 连续两轮没有应答");
  });
});
