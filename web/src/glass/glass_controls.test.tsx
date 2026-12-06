// The glass controls keep the behaviour of what they replace (jsdom has no
// WebGL2, so these run the plain fallback; the logic is the same).

import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it } from "vitest";
import { fakeApi, renderAt } from "../testing";
import { LiquidSwitch } from "./LiquidSwitch";

function Controlled({ loading }: { loading?: boolean }) {
  const [on, setOn] = useState(false);
  return <LiquidSwitch aria-label="开关" checked={on} loading={loading} onChange={setOn} />;
}

describe("liquid switch", () => {
  it("toggles on click and sets its side with the arrow keys, as rc-switch", async () => {
    render(<Controlled />);
    const sw = screen.getByRole("switch", { name: "开关" });
    await userEvent.click(sw);
    expect(sw).toBeChecked();
    sw.focus();
    await userEvent.keyboard("{ArrowLeft}");
    expect(sw).not.toBeChecked();
    await userEvent.keyboard("{ArrowRight}");
    expect(sw).toBeChecked();
  });

  it("says it is busy and unavailable while loading, and ignores input", async () => {
    render(<Controlled loading />);
    const sw = screen.getByRole("switch", { name: "开关" });
    expect(sw).toHaveAttribute("aria-busy", "true");
    expect(sw).toHaveAttribute("aria-disabled", "true");
    await userEvent.click(sw);
    expect(sw).not.toBeChecked();
  });
});

describe("full menu", () => {
  it("opens from 全部页面, takes focus into its search field and gives it back on Esc", async () => {
    fakeApi();
    renderAt("#/");
    const button = await screen.findByRole("button", { name: "全部页面" });
    await userEvent.click(button);
    expect(button).toHaveAttribute("aria-expanded", "true");
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("combobox", { name: "搜索页面" })));
    await userEvent.keyboard("出口");
    expect(screen.getByRole("option", { name: /出口/ })).toHaveAttribute("aria-selected", "true");
    await userEvent.keyboard("{Escape}");
    expect(button).toHaveAttribute("aria-expanded", "false");
    expect(document.getElementById("nav-sheet")).toHaveAttribute("inert");
    expect(document.activeElement).toBe(button);
  });

  it("stays open on the first-run page, and choosing an entry hands focus to the page", async () => {
    fakeApi();
    renderAt("#/setup");
    const button = await screen.findByRole("button", { name: "全部页面" });
    await userEvent.click(button);
    await new Promise((r) => setTimeout(r, 50));
    expect(button).toHaveAttribute("aria-expanded", "true");
    const nav = screen.getByRole("navigation", { name: "主导航" });
    await userEvent.click(within(nav).getByText("出口"));
    expect(await screen.findByRole("heading", { level: 1, name: "出口" })).toBeInTheDocument();
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("main")));
  });
});
