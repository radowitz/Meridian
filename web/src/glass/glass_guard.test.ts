// The panel's switches and deploy actions are the liquid glass controls:
// antd's Switch is not imported anywhere (use glass/LiquidSwitch, which takes
// the same props).

import { describe, expect, it } from "vitest";

const sources = import.meta.glob("../**/*.tsx", { query: "?raw", import: "default", eager: true }) as Record<string, string>;

describe("liquid glass controls", () => {
  it("no page imports antd's Switch", () => {
    const offenders = Object.entries(sources)
      .filter(([path]) => !path.endsWith(".test.tsx"))
      .filter(([, src]) => /import\s*\{[^}]*\bSwitch\b[^}]*\}\s*from\s*"antd"/.test(src))
      .map(([path]) => path);
    expect(offenders, "use LiquidSwitch from glass/LiquidSwitch.tsx instead of antd's Switch").toEqual([]);
  });
});
