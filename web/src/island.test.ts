import { describe, expect, it } from "vitest";
import { islandFactFor, nextIslandFact } from "./island";

describe("island fact", () => {
  it("is shown only on the page that reported it", () => {
    const topo = nextIslandFact(null, "topology", "14 个节点 · 21 条链路");
    // The next page is shown while the previous one is still mounted (lazy load): no stale numbers.
    expect(islandFactFor(topo, "keys")).toBeNull();
    expect(islandFactFor(topo, "topology")).toBe("14 个节点 · 21 条链路");
  });
  it("an unmounting page clears only its own fact", () => {
    const servers = nextIslandFact(nextIslandFact(null, "topology", "x"), "servers", "12 台就绪");
    // The topology page unmounts after the servers page reported: servers keeps its line.
    expect(islandFactFor(nextIslandFact(servers, "topology", null), "servers")).toBe("12 台就绪");
    expect(nextIslandFact(servers, "servers", null)).toBeNull();
  });
});
