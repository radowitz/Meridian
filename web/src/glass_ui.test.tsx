// The glass wrappers keep antd's behaviour where a slip would run an action
// twice or answer the wrong question (glass_ui.tsx).

import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Form } from "antd";
import { describe, expect, it, vi } from "vitest";
import { Button, Dropdown, Segmented, confirmAction } from "./glass_ui";

describe("glass wrappers", () => {
  it("a busy menu button does not open its menu, by pointer or keyboard", async () => {
    const onClick = vi.fn();
    render(
      <Dropdown menu={{ items: [{ key: "join", label: "加入" }], onClick }}>
        <Button size="small" loading>加入组…</Button>
      </Dropdown>,
    );
    const trigger = screen.getByRole("button", { name: /加入组/ });
    await userEvent.click(trigger);
    trigger.focus();
    await userEvent.keyboard("{ArrowDown}{Enter}");
    expect(screen.queryByRole("menuitem", { name: "加入" })).toBeNull();
    expect(onClick).not.toHaveBeenCalled();
  });

  it("a second question waits until the first has closed, and the first's action cannot close it", async () => {
    let finish: () => void = () => {};
    const first = vi.fn(() => new Promise<void>((r) => (finish = r)));
    const second = vi.fn();
    act(() => confirmAction({ title: "保存并部署？", okText: "保存", onOk: first }));
    const dlg = await screen.findByRole("alertdialog");
    await userEvent.click(within(dlg).getByRole("button", { name: "保存" }));
    act(() => confirmAction({ title: "离开这个页面？", okText: "离开", onOk: second }));
    expect(screen.getByRole("alertdialog")).toHaveTextContent("保存并部署？");
    await act(async () => finish());
    const next = await screen.findByRole("alertdialog", { name: "离开这个页面？" });
    expect(first).toHaveBeenCalledTimes(1);
    expect(second).not.toHaveBeenCalled();
    await userEvent.click(within(next).getByRole("button", { name: "取消" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(second).not.toHaveBeenCalled();
  });

  it("a question that is closing (its way out still playing) does not open again, so its action runs once", async () => {
    // A real way out: the dialog's animations finish only when this test says so.
    let finishOut: () => void = () => {};
    const out = new Promise<void>((r) => (finishOut = r));
    const spy = vi.spyOn(Element.prototype, "getAnimations").mockImplementation(() => [{ finished: out } as unknown as Animation]);
    const onOk = vi.fn();
    act(() => confirmAction({ title: "清空日志？", okText: "清空", onOk }));
    const dlg = await screen.findByRole("alertdialog");
    await userEvent.click(within(dlg).getByRole("button", { name: "清空" }));
    // Still on the page while it goes; a second press must not run the action again.
    const again = screen.queryByRole("button", { name: "清空" });
    if (again) await userEvent.click(again).catch(() => undefined);
    await act(async () => {
      finishOut();
      await out;
    });
    spy.mockRestore();
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(onOk).toHaveBeenCalledTimes(1);
  });

  it("the same question asked twice is asked twice", async () => {
    const onOk = vi.fn();
    const q = { title: "删除？", okText: "删除", onOk };
    act(() => {
      confirmAction(q);
      confirmAction(q);
    });
    for (let i = 0; i < 2; i++) {
      const dlg = await screen.findByRole("alertdialog");
      await userEvent.click(within(dlg).getByRole("button", { name: "删除" }));
      await waitFor(() => expect(onOk).toHaveBeenCalledTimes(i + 1));
    }
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
  });

  it("a failed action keeps the question open and says why", async () => {
    act(() => confirmAction({ title: "删除？", okText: "删除", onOk: () => Promise.reject(new Error("网关没有响应")) }));
    const dlg = await screen.findByRole("alertdialog");
    await userEvent.click(within(dlg).getByRole("button", { name: "删除" }));
    expect(await within(dlg).findByRole("alert")).toHaveTextContent("网关没有响应");
    expect(screen.getByRole("alertdialog")).toBeInTheDocument();
  });

  it("a disabled form disables its glass buttons", () => {
    render(
      <Form disabled>
        <Button type="primary">保存</Button>
      </Form>,
    );
    expect(screen.getByRole("button", { name: "保存" })).toBeDisabled();
  });

  it("keeps the current choice visible when it cannot be chosen again", () => {
    render(<Segmented aria-label="方式" value="password" options={[{ value: "key", label: "密钥" }, { value: "password", label: "密码", disabled: true }]} />);
    expect(screen.getByRole("radio", { name: "密码" })).toBeChecked();
  });
});
