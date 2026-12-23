// 名单强制更新与双栈独立来源: 仅信服务端 shrink、确认与防重、轮询与已强制更新态、错误/过期提示、演示拒绝、双栈默认源文案与手机布局。

import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DEMO_REFUSAL_CODE, makeDemoApi } from "./demo/api";
import styles from "./panel_secondary.css?raw";
import { fakeApi, panelStatus, renderAt, reply } from "./testing";
import { STACK_QUERY } from "./ui";
import type { ListResult, ListsJob, ListsView } from "./types";

const NOW = "2026-12-21T08:00:00Z";
const PREV = "2026-12-10T08:00:00Z";
const DOM_V4 = "https://cdn.jsdelivr.net/gh/misakaio/chnroutes2@master/chnroutes.txt";
const DOM_V6 = "https://cdn.jsdelivr.net/gh/mayaxcn/china-ip-list@master/chnroute_v6.txt";
const OVS_V4 = "https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt";
const OVS_V6 = "https://raw.githubusercontent.com/mayaxcn/china-ip-list/master/chnroute_v6.txt";
const SHRINK_ERR = "only 1302 entries where the published list has 3444: refusing a shrink by more than half";

function makeJob(lists: ListResult[], over: Partial<ListsJob> = {}): ListsJob {
  return {
    id: "lists-shrink-1",
    state: "done",
    policy: "automatic",
    lists: ["geosite", "chnroute"],
    started_at: NOW,
    finished_at: NOW,
    report: {
      policy: "automatic",
      sources: ["domestic", "overseas"],
      started_at: NOW,
      finished_at: NOW,
      ok: lists.every((l) => l.updated),
      partial: lists.some((l) => l.updated) && lists.some((l) => !l.updated),
      dns_changed: false,
      lists,
    },
    ...over,
  };
}

function makeView(lists: ListResult[], over: Partial<ListsView> = {}, jobOver: Partial<ListsJob> = {}): ListsView {
  return {
    policy: "automatic",
    saved: true,
    policies: ["domestic", "overseas", "automatic"],
    order: ["domestic", "overseas"],
    sources: [
      {
        name: "domestic",
        geosite_base: "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data",
        chnroute4_url: DOM_V4,
        chnroute6_url: DOM_V6,
      },
      {
        name: "overseas",
        geosite_base: "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data",
        chnroute4_url: OVS_V4,
        chnroute6_url: OVS_V6,
      },
    ],
    lists: { geosite: ["cn", "netflix"], keywords: [], chnroute: ["chnroute4", "chnroute6"] },
    host_available: true,
    job: makeJob(lists, jobOver),
    ...over,
  };
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("lists force update eligibility and guards", () => {
  it("trusts only server shrink on eligible kept failed attempts and blocks all non-eligible cases", async () => {
    fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () =>
        makeView([
          // Eligible: chnroute6 kept + current + domestic has server shrink, overseas has TLS timeout
          {
            list: "chnroute6",
            kind: "chnroute",
            updated: false,
            kept: true,
            current: { source: "domestic", url: DOM_V6, updated_at: PREV, count: 3444 },
            attempts: [
              { source: "domestic", url: DOM_V6, ok: false, error: SHRINK_ERR, duration_ms: 900, shrink: { previous: 3444, candidate: 1302 } },
              { source: "overseas", url: OVS_V6, ok: false, error: `Get "${OVS_V6}": net/http: TLS handshake timeout`, duration_ms: 15000 },
            ],
            error: `domestic: ${SHRINK_ERR}`,
          },
          // NOT eligible: error text mentions shrink, but server did NOT provide attempt.shrink
          {
            list: "chnroute4",
            kind: "chnroute",
            updated: false,
            kept: true,
            current: { source: "domestic", url: DOM_V4, updated_at: PREV, count: 5000 },
            attempts: [{ source: "domestic", url: DOM_V4, ok: false, error: SHRINK_ERR, duration_ms: 800 }],
            error: SHRINK_ERR,
          },
          // NOT eligible: fallback succeeded even though domestic had shrink
          {
            list: "geosite:netflix",
            kind: "geosite",
            updated: true,
            kept: false,
            source: "overseas",
            count: 150,
            current: { source: "overseas", url: "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/netflix", updated_at: NOW, count: 150 },
            attempts: [
              { source: "domestic", url: "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data/netflix", ok: false, error: SHRINK_ERR, duration_ms: 700, shrink: { previous: 300, candidate: 100 } },
              { source: "overseas", url: "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/netflix", ok: true, duration_ms: 1200 },
            ],
          },
          // NOT eligible: no history (kept: false, no current)
          {
            list: "geosite:cn",
            kind: "geosite",
            updated: false,
            kept: false,
            attempts: [
              { source: "domestic", url: "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data/cn", ok: false, error: SHRINK_ERR, duration_ms: 500, shrink: { previous: 8000, candidate: 2000 } },
            ],
          },
          // NOT eligible: keyword list even if shrink present
          {
            list: "keyword:kw1",
            kind: "keyword",
            updated: false,
            kept: true,
            current: { source: "derived", url: "", updated_at: PREV, count: 50 },
            attempts: [{ source: "domestic", url: "", ok: false, error: SHRINK_ERR, duration_ms: 100, shrink: { previous: 50, candidate: 10 } }],
          },
          // NOT eligible: custom source even if shrink present
          {
            list: "geosite:apple",
            kind: "geosite",
            updated: false,
            kept: true,
            current: { source: "domestic", url: "https://mirror.example/apple", updated_at: PREV, count: 500 },
            attempts: [{ source: "custom_mirror", url: "https://mirror.example/apple", ok: false, error: SHRINK_ERR, duration_ms: 200, shrink: { previous: 500, candidate: 100 } }],
          },
        ]),
    });

    renderAt("#/lists");
    const job = await screen.findByTestId("lists-job");

    // Only chnroute6 domestic attempt gets the button.
    const forceButtons = within(job).getAllByRole("button", { name: "强制更新" });
    expect(forceButtons).toHaveLength(1);
    expect(forceButtons[0]).toHaveAttribute("data-testid", "list-force-chnroute6-domestic");
    expect(forceButtons[0]).toBeEnabled();

    // Verify none of the non-eligible rows have the button.
    for (const label of ["China IPv4", "netflix", "cn", "kw1", "apple"]) {
      const row = within(job).getByText(label).closest("tr")!;
      expect(within(row).queryByRole("button", { name: "强制更新" })).toBeNull();
    }
  });

  it("disables force update when host is unavailable and sends zero requests", async () => {
    const api = fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: false, error: "agent down" }, lists_available: false }),
      "GET /api/lists": () =>
        makeView(
          [
            {
              list: "chnroute6",
              kind: "chnroute",
              updated: false,
              kept: true,
              current: { source: "domestic", url: DOM_V6, updated_at: PREV, count: 3444 },
              attempts: [{ source: "domestic", url: DOM_V6, ok: false, error: SHRINK_ERR, duration_ms: 800, shrink: { previous: 3444, candidate: 1302 } }],
            },
          ],
          { host_available: false },
        ),
      "POST /api/lists/force-update": () => reply(202, { job: makeJob([]) }),
    });

    renderAt("#/lists");
    const btn = await screen.findByTestId("list-force-chnroute6-domestic");
    expect(btn).toBeDisabled();
    fireEvent.click(btn);
    expect(document.querySelector(".ant-modal-confirm")).toBeNull();
    expect(api.find("POST /api/lists/force-update")).toHaveLength(0);
  });

  it("hides force update when job is not done (running or failed)", async () => {
    fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () =>
        makeView(
          [
            {
              list: "chnroute6",
              kind: "chnroute",
              updated: false,
              kept: true,
              current: { source: "domestic", url: DOM_V6, updated_at: PREV, count: 3444 },
              attempts: [{ source: "domestic", url: DOM_V6, ok: false, error: SHRINK_ERR, duration_ms: 800, shrink: { previous: 3444, candidate: 1302 } }],
            },
          ],
          {},
          { state: "failed", error: "host refused" },
        ),
    });

    renderAt("#/lists");
    const job = await screen.findByTestId("lists-job");
    expect(within(job).queryByRole("button", { name: "强制更新" })).toBeNull();
  });
});

describe("lists force update confirmation, submission, polling and errors", () => {
  it("confirms with Chinese risk/scope details, cancel sends zero requests, confirm submits once without duplicates and polls to 已强制更新", async () => {
    let releaseForce!: (v: unknown) => void;
    let pollCount = 0;
    let statusReads = 0;
    const runningJob: ListsJob = {
      id: "lists-force-2",
      state: "running",
      policy: "automatic",
      lists: ["chnroute"],
      started_at: NOW,
    };
    const forcedDoneJob: ListsJob = makeJob(
      [
        {
          list: "chnroute6",
          kind: "chnroute",
          updated: true,
          kept: false,
          forced: true,
          source: "domestic",
          url: DOM_V6,
          count: 1302,
          current: { source: "domestic", url: DOM_V6, updated_at: NOW, count: 1302 },
          attempts: [{ source: "domestic", url: DOM_V6, ok: true, duration_ms: 700 }],
        },
        {
          list: "chnroute4",
          kind: "chnroute",
          updated: true,
          kept: false,
          source: "domestic",
          url: DOM_V4,
          count: 4200,
          current: { source: "domestic", url: DOM_V4, updated_at: NOW, count: 4200 },
          attempts: [{ source: "domestic", url: DOM_V4, ok: true, duration_ms: 600 }],
        },
      ],
      { id: "lists-force-2" },
    );

    const api = fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () =>
        makeView([
          {
            list: "chnroute6",
            kind: "chnroute",
            updated: false,
            kept: true,
            current: { source: "domestic", url: DOM_V6, updated_at: PREV, count: 3444 },
            attempts: [{ source: "domestic", url: DOM_V6, ok: false, error: SHRINK_ERR, duration_ms: 900, shrink: { previous: 3444, candidate: 1302 } }],
          },
        ]),
      "GET /api/lists/status": () => {
        statusReads++;
        return {
          status: {
            published: {
              chnroute6: { source: "domestic", url: DOM_V6, updated_at: statusReads > 1 ? NOW : PREV, count: statusReads > 1 ? 1302 : 3444 },
            },
          },
        };
      },
      "POST /api/lists/force-update": () => new Promise((r) => (releaseForce = r)),
      "GET /api/lists/job": () => {
        pollCount++;
        return { job: pollCount >= 1 ? forcedDoneJob : runningJob };
      },
    });

    renderAt("#/lists");
    const forceBtn = await screen.findByTestId("list-force-chnroute6-domestic");
    await userEvent.click(forceBtn);

    const confirmBody = await screen.findByTestId("list-force-confirm");
    const modalEl = confirmBody.closest<HTMLElement>(".ant-modal-confirm")!;
    expect(modalEl).toHaveTextContent("China IPv6");
    expect(modalEl).toHaveTextContent("国内源");
    expect(modalEl).toHaveTextContent("3,444");
    expect(modalEl).toHaveTextContent("1,302");
    expect(modalEl).toHaveTextContent("覆盖风险");
    expect(modalEl).toHaveTextContent("仅本次");

    // Default focus on 取消; cancel sends zero requests.
    const cancelBtn = within(modalEl).getByRole("button", { name: "取消" });
    const okBtn = within(modalEl).getByRole("button", { name: "确认覆盖" });
    expect(okBtn).toHaveClass("ant-btn-dangerous");
    await waitFor(() => expect(cancelBtn).toHaveFocus());
    await userEvent.click(cancelBtn);
    await waitFor(() => expect(screen.queryByTestId("list-force-confirm")).toBeNull());
    expect(api.find("POST /api/lists/force-update")).toHaveLength(0);

    // Re-open and double-click 确认覆盖 while request is in flight: only 1 request is sent.
    await userEvent.click(forceBtn);
    const confirmBody2 = await screen.findByTestId("list-force-confirm");
    const modalEl2 = confirmBody2.closest<HTMLElement>(".ant-modal-confirm")!;
    const okBtn2 = within(modalEl2).getByRole("button", { name: "确认覆盖" });
    fireEvent.click(okBtn2);
    fireEvent.click(okBtn2);

    await waitFor(() => expect(api.find("POST /api/lists/force-update")).toHaveLength(1));
    expect(api.find("POST /api/lists/force-update")[0].body).toEqual({
      job_id: "lists-shrink-1",
      list: "chnroute6",
      source: "domestic",
      previous: 3444,
      candidate: 1302,
    });

    // Resolve 202 running job and let existing polling refresh to done + forced result.
    await act(async () => {
      releaseForce(reply(202, { job: runningJob }));
    });
    expect(await screen.findByText("更新中")).toBeInTheDocument();

    const job = await screen.findByTestId("lists-job");
    await within(job).findByText("已强制更新", {}, { timeout: 6000 });
    expect(within(job).getByText("已更新")).toBeInTheDocument();
    expect(statusReads).toBeGreaterThanOrEqual(2);

    // Expanding the forced row shows the forced-overwrite note.
    const v6Row = within(job).getByText("China IPv6").closest("tr")!;
    await userEvent.click(v6Row.querySelector<HTMLButtonElement>("button.ant-table-row-expand-icon")!);
    expect(await within(job).findByText(/手动强制更新（仅本次忽略骤减保护）/)).toBeInTheDocument();
  });

  it("shows clear errors on 409 stale job (and reloads view) and on 422 mismatch", async () => {
    let listsReads = 0;
    let nextStatus = 409;
    fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => {
        listsReads++;
        return makeView([
          {
            list: "geosite:cn",
            kind: "geosite",
            updated: false,
            kept: true,
            current: { source: "overseas", url: "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/cn", updated_at: PREV, count: 9000 },
            attempts: [
              {
                source: "overseas",
                url: "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/cn",
                ok: false,
                error: "only 3000 entries where the published list has 9000: refusing a shrink by more than half",
                duration_ms: 1100,
                shrink: { previous: 9000, candidate: 3000 },
              },
            ],
          },
        ]);
      },
      "POST /api/lists/force-update": () =>
        nextStatus === 409
          ? reply(409, { code: "conflict", error: "更新记录已过期，请刷新后重试" })
          : reply(422, { code: "invalid_field", error: "重下后条数已变为 2,100，与确认时的 3,000 不一致，已拒绝覆盖" }),
    });

    renderAt("#/lists");
    const forceBtn = await screen.findByTestId("list-force-geosite:cn-overseas");
    expect(listsReads).toBe(1);

    // 409 stale job -> error shown + background reload of GET /api/lists.
    await userEvent.click(forceBtn);
    const modal1 = (await screen.findByTestId("list-force-confirm")).closest<HTMLElement>(".ant-modal-confirm")!;
    await userEvent.click(within(modal1).getByRole("button", { name: "确认覆盖" }));
    expect(await screen.findByText("更新记录已过期，请刷新后重试")).toBeInTheDocument();
    await waitFor(() => expect(listsReads).toBeGreaterThanOrEqual(2));

    // 422 redownload mismatch -> Chinese error shown clearly.
    nextStatus = 422;
    await userEvent.click(forceBtn);
    const modal2 = (await screen.findByTestId("list-force-confirm")).closest<HTMLElement>(".ant-modal-confirm")!;
    await userEvent.click(within(modal2).getByRole("button", { name: "确认覆盖" }));
    expect(await screen.findByText("重下后条数已变为 2,100，与确认时的 3,000 不一致，已拒绝覆盖")).toBeInTheDocument();
  });

  it("refuses POST /api/lists/force-update in demo mode", () => {
    const answer = makeDemoApi({});
    const res = answer("POST", "/api/lists/force-update", {
      job_id: "lists-1",
      list: "chnroute6",
      source: "domestic",
      previous: 3444,
      candidate: 1302,
    });
    expect(res.status).toBe(403);
    expect(res.body).toMatchObject({ code: DEMO_REFUSAL_CODE, not_executed: true });
    expect(String((res.body as { error: string }).error)).toContain("演示模式下不执行");
  });
});

describe("lists dual-stack default sources and phone layout", () => {
  it("shows IPv4 chnroutes2 and IPv6 mayaxcn as current defaults without switches or duplicate card copy", async () => {
    fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => makeView([]),
    });

    renderAt("#/lists");
    const defaults = await screen.findByTestId("lists-default-sources");
    expect(defaults).toHaveTextContent("当前默认上游");
    expect(defaults).toHaveTextContent("China IPv4");
    expect(defaults).toHaveTextContent("misakaio/chnroutes2");
    expect(defaults).toHaveTextContent("China IPv6");
    expect(defaults).toHaveTextContent("mayaxcn/china-ip-list");
    expect(defaults).toHaveTextContent("v2fly/domain-list-community");
    expect(defaults).toHaveTextContent("宿主覆盖");
    expect(defaults).toHaveTextContent("历史记录");

    // Not repeated inside the 3 policy cards, and no extra switch added.
    const radiogroup = screen.getByRole("radiogroup", { name: "下载来源" });
    expect(radiogroup).not.toHaveTextContent("chnroutes2");
    expect(radiogroup).not.toHaveTextContent("mayaxcn");
    expect(screen.queryAllByRole("switch")).toHaveLength(0);
  });

  it("keeps phone stacked card alignment with the lightweight force button and nowrap protection", async () => {
    expect(styles).toMatch(/\.list-force-btn\.ant-btn\s*\{[^}]*white-space:\s*nowrap/);
    expect(styles).toMatch(/\.list-force-btn\.ant-btn\s*\{[^}]*word-break:\s*keep-all/);
    expect(styles).toMatch(/\.list-attempt-summary\.has-action\s*\{[^}]*flex-wrap:\s*wrap/);

    const origMatchMedia = window.matchMedia;
    vi.spyOn(window, "matchMedia").mockImplementation((query: string) => ({
      matches: query === STACK_QUERY,
      media: query,
      onchange: null,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
      addListener: () => undefined,
      removeListener: () => undefined,
      dispatchEvent: () => false,
    }));

    try {
      fakeApi({
        "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
        "GET /api/lists": () =>
          makeView([
            {
              list: "chnroute6",
              kind: "chnroute",
              updated: false,
              kept: true,
              current: { source: "domestic", url: DOM_V6, updated_at: PREV, count: 3444 },
              attempts: [
                { source: "domestic", url: DOM_V6, ok: false, error: SHRINK_ERR, duration_ms: 1000, shrink: { previous: 3444, candidate: 1302 } },
                { source: "overseas", url: OVS_V6, ok: false, error: `Get "${OVS_V6}": net/http: TLS handshake timeout`, duration_ms: 23300 },
              ],
            },
          ]),
      });

      renderAt("#/lists");
      const job = await screen.findByTestId("lists-job");
      const card = within(job).getByText("China IPv6").closest(".data-card") as HTMLElement;
      expect(card).not.toBeNull();
      expect(card.querySelectorAll(".list-attempts > .list-attempt")).toHaveLength(2);
      const btn = within(card).getByRole("button", { name: "强制更新" });
      await userEvent.click(btn);
      expect(await screen.findByTestId("list-force-confirm")).toHaveTextContent("China IPv6");
    } finally {
      window.matchMedia = origMatchMedia;
    }
  });
});
