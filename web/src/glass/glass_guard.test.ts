// The panel's controls are the liquid glass kit's (components/liquid-glass,
// behind glass_ui.tsx and glass/LiquidSwitch.tsx): pages do not import antd's
// versions of them, and do not open antd's confirm or message.

import { describe, expect, it } from "vitest";

const sources = import.meta.glob("../**/*.tsx", { query: "?raw", import: "default", eager: true }) as Record<string, string>;
const pages = Object.entries(sources).filter(([path]) => !path.endsWith(".test.tsx") && !path.includes("/components/liquid-glass/") && !path.endsWith("/glass_ui.tsx"));

const ANTD_IMPORT = /import\s*\{([^}]*)\}\s*from\s*"antd"/g;
const REPLACED: Record<string, string> = {
  Switch: "LiquidSwitch from glass/LiquidSwitch.tsx",
  Button: "Button from glass_ui.tsx",
  Dropdown: "Dropdown from glass_ui.tsx",
  Segmented: "Segmented from glass_ui.tsx",
  Popconfirm: "a Button whose onClick calls confirmAction from glass_ui.tsx",
  Popover: "Popover from glass_ui.tsx",
};

describe("liquid glass controls", () => {
  it("no page imports antd's Switch, Button, Dropdown, Segmented or Popconfirm", () => {
    const offenders: string[] = [];
    for (const [path, src] of pages) {
      for (const m of src.matchAll(ANTD_IMPORT)) {
        for (const name of m[1].split(",").map((s) => s.trim().split(/\s+as\s+/)[0])) {
          if (REPLACED[name]) offenders.push(`${path}: ${name} → use ${REPLACED[name]}`);
        }
      }
    }
    expect(offenders).toEqual([]);
  });

  it("no page opens antd's confirm or message", () => {
    const offenders = pages
      .filter(([, src]) => /\bmodal\.confirm\(|\bModal\.confirm\(|const \{[^}]*\bmessage\b[^}]*\} = (?:AntApp|App)\.useApp\(\)/.test(src))
      .map(([path]) => `${path} → use confirmAction / message from glass_ui.tsx`);
    expect(offenders).toEqual([]);
  });
});
