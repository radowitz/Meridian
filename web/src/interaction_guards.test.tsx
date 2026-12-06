import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App as AntApp, Button, Form, Input } from "antd";
import { describe, expect, it, vi } from "vitest";
import { newRuleHref, testRuleHref } from "./log_common";
import { useGuardedClose } from "./ui";

describe("log → new rule link", () => {
  it("carries the name, and is absent for the root name", () => {
    expect(newRuleHref("www.example.com.")).toBe("#/rules?new=1&domain=www.example.com");
    expect(newRuleHref(".")).toBeNull();
  });
  it("tests the name for the same device (its MAC goes along)", () => {
    expect(testRuleHref("a.example.", "aa:bb:cc:dd:ee:ff")).toBe("#/rules?test=a.example&mac=aa%3Abb%3Acc%3Add%3Aee%3Aff");
    expect(testRuleHref("a.example")).toBe("#/rules?test=a.example");
  });
});

function Editor({ onClose }: { onClose: () => void }) {
  const [form] = Form.useForm();
  const close = useGuardedClose(form, onClose);
  return (
    <Form form={form}>
      <Form.Item name="name">
        <Input aria-label="名称" />
      </Form.Item>
      <Button onClick={close}>关闭面板</Button>
    </Form>
  );
}

describe("edit drawer close", () => {
  it("closes at once when nothing was changed, asks first after a change", async () => {
    const onClose = vi.fn();
    render(
      <AntApp>
        <Editor onClose={onClose} />
      </AntApp>,
    );
    await userEvent.click(screen.getByRole("button", { name: "关闭面板" }));
    expect(onClose).toHaveBeenCalledTimes(1);
    await userEvent.type(screen.getByLabelText("名称"), "x");
    await userEvent.click(screen.getByRole("button", { name: "关闭面板" }));
    expect((await screen.findAllByText("放弃没保存的修改？")).length).toBeGreaterThan(0);
    expect(onClose).toHaveBeenCalledTimes(1);
    await userEvent.click(screen.getByRole("button", { name: "放弃修改" }));
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(2));
  });
});

describe("server → new exit endpoint", () => {
  it("takes the SSH address as endpoint only when it is a public IPv4", async () => {
    const { isPublicIPv4 } = await import("./TopologyPage");
    expect(isPublicIPv4("45.32.18.9")).toBe(true);
    const { isPublicIPv6 } = await import("./TopologyPage");
    expect(isPublicIPv6("2400:8902::f03c:91ff:fe00:1")).toBe(true);
    for (const a of ["2001:db8::1", "fd00::1", "fe80::1", "::1", "10.0.0.1"]) expect(isPublicIPv6(a)).toBe(false);
    for (const a of ["203.0.113.9", "198.18.0.8", "192.0.2.1", "10.0.0.8", "172.16.1.1", "192.168.1.2", "100.64.0.1", "127.0.0.1", "169.254.1.1", "vps.example.com", "2001:db8::1", "300.1.1.1"]) expect(isPublicIPv4(a)).toBe(false);
  });
});

describe("status tags inside tooltips", () => {
  it("pass a tap through (a wrapping Tip opens on a phone)", async () => {
    const { StatusTag } = await import("./ui");
    const onClick = vi.fn();
    render(
      <>
        <StatusTag kind="failed" onClick={onClick}>2 个错误</StatusTag>
        <StatusTag kind="ok" onClick={onClick}>正常</StatusTag>
      </>,
    );
    await userEvent.click(screen.getByText("2 个错误"));
    await userEvent.click(screen.getByText("正常"));
    expect(onClick).toHaveBeenCalledTimes(2);
  });
});
