import { describe, expect, it } from "vitest";
import { dialV6Listener } from "./TopologyPage";
import type { Node, Topology } from "./types";

const node = (id: string, role: Node["role"], extra: Partial<Node> = {}): Node => ({ id, name: id, role, managed: true, nat_dial_out: false, ...extra }) as Node;
const topo = (nodes: Node[]) => ({ nodes, links: [] }) as unknown as Topology;

describe("topology: 经 IPv6 拨号", () => {
  const t = topo([node("gw", "gateway"), node("relay", "relay", { endpoint_v6: "2001:db8::10" }), node("hub", "hub"), node("exit", "exit", { endpoint_v6: "2001:db8::20" })]);

  it("is offered on a UDP link to an end with an IPv6 endpoint", () => {
    expect(dialV6Listener({ from: "gw", to: "relay", transport: "udp_wss_failover" }, t)?.id).toBe("relay");
    expect(dialV6Listener({ from: "gw", to: "exit", transport: "direct_wg" }, t)?.id).toBe("exit");
  });

  it("is not offered without a UDP leg, without an IPv6 endpoint, or when a hub dials", () => {
    expect(dialV6Listener({ from: "gw", to: "relay", transport: "wg_over_wss" }, t)).toBeUndefined();
    expect(dialV6Listener({ from: "relay", to: "hub", transport: "direct_wg" }, t)).toBeUndefined();
    expect(dialV6Listener({ from: "hub", to: "exit", transport: "direct_wg" }, t)).toBeUndefined();
    // Not routed by the gateway yet; exclusive with 连 IX 出口地址.
    expect(dialV6Listener({ from: "gw", to: "relay", transport: "direct_wg" }, t)).toBeUndefined();
    expect(dialV6Listener({ from: "gw", to: "relay", transport: "udp_wss_failover", dial_egress: true }, t)).toBeUndefined();
  });
});
