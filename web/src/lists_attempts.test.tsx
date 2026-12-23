// 名单更新结果表: 尝试摘要、展开详情、旧版生效提示与多状态不误报回归。

import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { summarizeAttemptError } from "./ListsPage";
import styles from "./panel_secondary.css?raw";
import { fakeApi, panelStatus, renderAt } from "./testing";
import { STACK_QUERY } from "./ui";
import type { ListResult, ListsView } from "./types";

const NOW = "2026-12-21T08:00:00Z";
const PREV = "2026-12-10T08:00:00Z";

function viewWithResults(lists: ListResult[]): ListsView {
  return {
    policy: "automatic",
    saved: true,
    policies: ["domestic", "overseas", "automatic"],
    order: ["domestic", "overseas"],
    sources: [
      {
        name: "domestic",
        geosite_base: "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data",
        chnroute4_url: "https://cdn.jsdelivr.net/gh/misakaio/chnroutes2@master/chnroutes.txt",
        chnroute6_url: "https://cdn.jsdelivr.net/gh/mayaxcn/china-ip-list@master/chnroute_v6.txt",
      },
      {
        name: "overseas",
        geosite_base: "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data",
        chnroute4_url: "https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt",
        chnroute6_url: "https://raw.githubusercontent.com/mayaxcn/china-ip-list/master/chnroute_v6.txt",
      },
    ],
    lists: { geosite: ["cn", "netflix"], keywords: [], chnroute: ["chnroute4", "chnroute6"] },
    host_available: true,
    job: {
      id: "lists-test-1",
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
    },
  };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("summarizeAttemptError", () => {
  it("formats shrink refusal with actual entry counts", () => {
    expect(
      summarizeAttemptError("only 1302 entries where the published list has 3444: refusing a shrink by more than half"),
    ).toBe("条目从 3,444 减至 1,302，已拦截");
    expect(
      summarizeAttemptError("only 42 entries where the published list has 500: refusing a shrink by more than half"),
    ).toBe("条目从 500 减至 42，已拦截");
  });

  it("classifies TLS and other timeouts accurately without confusing them with missing data", () => {
    const tls = summarizeAttemptError(
      'Get "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt": net/http: TLS handshake timeout',
    );
    expect(tls).toBe("安全连接超时");
    expect(tls).not.toContain("raw.githubusercontent.com");
    expect(tls).not.toContain("缺");

    const dial = summarizeAttemptError('Get "https://raw.githubusercontent.com/x/china6.txt": dial tcp 1.2.3.4:443: i/o timeout');
    expect(dial).toBe("连接超时");
    expect(dial).not.toContain("缺");

    const deadline = summarizeAttemptError('Get "https://raw.githubusercontent.com/not-found.txt": context deadline exceeded');
    expect(deadline).toBe("请求超时");
    expect(deadline).not.toContain("缺");

    expect(summarizeAttemptError("timed out after 1m0s")).toBe("请求超时");
    expect(summarizeAttemptError("timeout")).toBe("请求超时");
  });

  it("keeps short HTTP errors, strips URL prefixes before classifying, handles true not-found and falls back cleanly on unknown errors", () => {
    expect(summarizeAttemptError("HTTP 503")).toBe("HTTP 503");
    expect(summarizeAttemptError("HTTP 503 Service Unavailable from the mirror")).toBe("HTTP 503");
    expect(summarizeAttemptError("https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data/netflix: HTTP 502")).toBe("HTTP 502");
    // URL paths containing "timeout" must not be misclassified as timeouts once URL prefix is stripped.
    expect(summarizeAttemptError("https://mirror.example/timeout/list: HTTP 503")).toBe("HTTP 503");
    expect(summarizeAttemptError("https://mirror.example:8443/timeout/list: HTTP 503")).toBe("HTTP 503");
    expect(summarizeAttemptError('Get "https://mirror.example/timeout/list": HTTP 503')).toBe("HTTP 503");
    expect(summarizeAttemptError("list custom-cat not found at https://mirror.example/timeout/x")).toBe("源缺少该名单");
    expect(summarizeAttemptError("list custom-cat not found at https://cdn.jsdelivr.net/gh/x")).toBe("源缺少该名单");
    expect(summarizeAttemptError("条数骤减")).toBe("条数骤减");

    const unknown = summarizeAttemptError('Get "https://mirror.example.org/very/long/path/list.txt": unexpected upstream proxy failure 999');
    expect(unknown).toBe("下载或校验失败");
    expect(unknown).not.toContain("mirror.example.org");
    expect(unknown).not.toContain("999");
  });
});

describe("lists report attempts and details", () => {
  it("shows concise summaries and active old version in collapsed row, and reveals copyable raw details on expand", async () => {
    const domesticUrl = "https://cdn.jsdelivr.net/gh/gaoyifan/china-operator-ip@ip-lists/china6.txt";
    const overseasUrl = "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt";
    const domesticErr = "only 1302 entries where the published list has 3444: refusing a shrink by more than half";
    const overseasErr = `Get "${overseasUrl}": net/http: TLS handshake timeout`;

    fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () =>
        viewWithResults([
          {
            list: "chnroute6",
            kind: "chnroute",
            updated: false,
            kept: true,
            current: { source: "domestic", url: domesticUrl, updated_at: PREV, count: 3444 },
            attempts: [
              { source: "domestic", url: domesticUrl, ok: false, error: domesticErr, duration_ms: 1000 },
              { source: "overseas", url: overseasUrl, ok: false, error: overseasErr, duration_ms: 23300 },
            ],
            error: `domestic: ${domesticErr}; overseas: ${overseasErr}`,
          },
        ]),
    });

    renderAt("#/lists");
    const job = await screen.findByTestId("lists-job");
    const row = within(job).getByText("China IPv6").closest("tr")!;

    // Status keeps original tag without duplicate subtext; entry count lives in summary & expanded details.
    expect(within(row).getByText("失败，保留上一版")).toBeInTheDocument();
    expect(within(row).queryByText(/旧版继续生效/)).toBeNull();

    // Aligned source rows with concise Chinese summaries and unbroken durations.
    expect(within(row).getByText("国内源")).toBeInTheDocument();
    expect(within(row).getByText("海外源")).toBeInTheDocument();
    expect(within(row).getByText("1.0 s")).toBeInTheDocument();
    expect(within(row).getByText("23.3 s")).toBeInTheDocument();
    expect(within(row).getByText("条目从 3,444 减至 1,302，已拦截")).toBeInTheDocument();
    expect(within(row).getByText("安全连接超时")).toBeInTheDocument();

    // No nested StatusTag pills inside attempts (avoids squished tags and repeated red capsules).
    expect(row.querySelectorAll(".list-attempts .status-tag, .list-attempts .ant-tag")).toHaveLength(0);

    // Raw URLs and raw English error strings stay out of the collapsed row.
    expect(within(job).queryByText(/raw\.githubusercontent\.com/)).toBeNull();
    expect(within(job).queryByText(/refusing a shrink/)).toBeNull();
    expect(within(job).queryByText(/TLS handshake timeout/)).toBeNull();

    // Expanding the existing row reveals count, attempt URLs and raw errors with copy controls.
    const expandBtn = row.querySelector<HTMLButtonElement>("button.ant-table-row-expand-icon");
    expect(expandBtn).not.toBeNull();
    await userEvent.click(expandBtn!);

    const detail = await within(job).findByTestId("list-attempt-details");
    const expandedRow = detail.closest("tr")!;
    expect(within(expandedRow).getByText("3,444")).toBeInTheDocument();
    expect(within(detail).getByText(domesticUrl)).toBeInTheDocument();
    expect(within(detail).getByText(overseasUrl)).toBeInTheDocument();
    expect(within(detail).getByText(domesticErr)).toBeInTheDocument();
    expect(within(detail).getByText(overseasErr)).toBeInTheDocument();
    expect(detail.querySelectorAll("button.ant-typography-copy, .ant-typography-copy").length).toBeGreaterThanOrEqual(4);
  });

  it("does not misreport kept old version on updated, fallback-updated, or never-published rows, and supports unknown errors and custom sources", async () => {
    const customUrl = "https://mirror.example.org/lists/chnroute4.txt";
    const unknownErr = `Get "${customUrl}": unexpected custom proxy reset 999`;

    fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () =>
        viewWithResults([
          {
            list: "geosite:cn",
            kind: "geosite",
            updated: true,
            kept: false,
            source: "domestic",
            url: "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data/cn",
            count: 9000,
            files: 4,
            current: { source: "domestic", url: "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data/cn", updated_at: NOW, count: 9000, files: 4 },
            attempts: [{ source: "domestic", url: "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data/cn", ok: true, duration_ms: 600 }],
          },
          {
            list: "geosite:netflix",
            kind: "geosite",
            updated: true,
            kept: false,
            source: "overseas",
            url: "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/netflix",
            count: 120,
            files: 2,
            current: { source: "overseas", url: "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/netflix", updated_at: NOW, count: 120, files: 2 },
            attempts: [
              { source: "domestic", url: "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data/netflix", ok: false, error: "HTTP 503", duration_ms: 900 },
              { source: "overseas", url: "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/netflix", ok: true, duration_ms: 1500 },
            ],
          },
          {
            list: "chnroute4",
            kind: "chnroute",
            updated: false,
            kept: false,
            attempts: [{ source: "custom_mirror", url: customUrl, ok: false, error: unknownErr, duration_ms: 4200 }],
            error: `custom_mirror: ${unknownErr}`,
          },
          {
            list: "keyword:kw1",
            kind: "keyword",
            updated: false,
            kept: false,
            error: "no published geosite domain contains kw1",
          },
          {
            list: "keyword:kw2",
            kind: "keyword",
            updated: false,
            kept: true,
            current: { source: "derived", url: "", updated_at: PREV, count: 12 },
            error: "no published geosite domain contains kw2",
          },
        ]),
    });

    renderAt("#/lists");
    const job = await screen.findByTestId("lists-job");

    // 1. Direct success: no kept-old-version text.
    const cnRow = within(job).getByText("cn").closest("tr")!;
    expect(within(cnRow).getByText("已更新")).toBeInTheDocument();
    expect(within(cnRow).getByText("0.6 s")).toBeInTheDocument();
    expect(within(cnRow).queryByText(/旧版继续生效/)).toBeNull();

    // 2. Fallback success: shows HTTP 503 for domestic + ok for overseas, no kept-old-version text.
    const nfRow = within(job).getByText("netflix").closest("tr")!;
    expect(within(nfRow).getByText("已更新（换源后）")).toBeInTheDocument();
    expect(within(nfRow).getByText("HTTP 503")).toBeInTheDocument();
    expect(within(nfRow).getByText("成功")).toBeInTheDocument();
    expect(within(nfRow).queryByText(/旧版继续生效/)).toBeNull();

    // 3. Failed without history version: shows custom source + fallback summary, never claims old version active.
    const v4Row = within(job).getByText("China IPv4").closest("tr")!;
    expect(within(v4Row).getByText("失败，没有可用版本")).toBeInTheDocument();
    expect(within(v4Row).getByText("custom_mirror")).toBeInTheDocument();
    expect(within(v4Row).getByText("4.2 s")).toBeInTheDocument();
    expect(within(v4Row).getByText("下载或校验失败")).toBeInTheDocument();
    expect(within(v4Row).queryByText(/旧版继续生效/)).toBeNull();
    expect(within(job).queryByText(/mirror\.example\.org/)).toBeNull();

    // Expand failed row to verify unknown error and custom URL are visible and copyable.
    await userEvent.click(v4Row.querySelector<HTMLButtonElement>("button.ant-table-row-expand-icon")!);
    await waitFor(() => expect(within(job).getByText(unknownErr)).toBeInTheDocument());
    expect(within(job).getByText(customUrl)).toBeInTheDocument();

    // 4. Unmatched keywords (with or without current): original status only, never falsely claiming active.
    const kw1Row = within(job).getByText("kw1").closest("tr")!;
    expect(within(kw1Row).getByText("无匹配")).toBeInTheDocument();
    expect(within(kw1Row).queryByText(/旧版继续生效/)).toBeNull();

    const kw2Row = within(job).getByText("kw2").closest("tr")!;
    expect(within(kw2Row).getByText("无匹配，保留上一版")).toBeInTheDocument();
    expect(within(kw2Row).queryByText(/旧版继续生效/)).toBeNull();
  });

  it("guards phone card flex-stretch alignment, full-width attempt rows, summary wrapping and removal of duplicate status styles", () => {
    expect(styles).toMatch(/\.list-attempt-dur\s*\{[^}]*white-space:\s*nowrap/);
    expect(styles).toMatch(/\.list-attempt-state\s*\{[^}]*white-space:\s*nowrap/);
    expect(styles).toMatch(/\.list-attempt-summary\s*\{[^}]*overflow-wrap:\s*anywhere/);
    expect(styles).toMatch(/\.list-detail-val\s+\.mono\s*\{[^}]*word-break:\s*break-all/);

    // Phone stacked cards override desktop grid align-items: baseline so every attempt stretches to full width
    // and durations align on the same right edge while summaries still wrap across the full card width.
    const cardListBlock = styles.match(/\.data-card\s+\.list-attempts\s*\{([^}]*)\}/)?.[1] ?? "";
    expect(cardListBlock).toMatch(/display:\s*flex/);
    expect(cardListBlock).toMatch(/flex-direction:\s*column/);
    expect(cardListBlock).toMatch(/align-items:\s*stretch/);
    expect(cardListBlock).toMatch(/width:\s*100%/);

    const cardItemBlock = styles.match(/\.data-card\s+\.list-attempt\s*\{([^}]*)\}/)?.[1] ?? "";
    expect(cardItemBlock).toMatch(/display:\s*grid/);
    expect(cardItemBlock).toMatch(/grid-template-columns:\s*minmax\(4\.5em,\s*max-content\)\s+max-content\s+minmax\(0,\s*1fr\)/);
    expect(cardItemBlock).toMatch(/width:\s*100%/);
    expect(cardItemBlock).toMatch(/min-width:\s*0/);

    expect(styles).toMatch(/\.data-card\s+\.list-attempt-dur\s*\{[^}]*justify-self:\s*end/);
    expect(styles).toMatch(/\.data-card\s+\.list-attempt-summary\s*\{[^}]*grid-column:\s*1\s*\/\s*-1/);

    // Duplicate status subtext styles removed.
    expect(styles).not.toContain(".list-result-kept");
    expect(styles).not.toContain(".list-result-cell");
  });

  it("renders stacked phone cards with full attempt structure and expandable copyable details", async () => {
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
    const domesticUrl = "https://cdn.jsdelivr.net/gh/gaoyifan/china-operator-ip@ip-lists/china6.txt";
    const overseasUrl = "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt";
    const domesticErr = "only 1302 entries where the published list has 3444: refusing a shrink by more than half";
    const overseasErr = `Get "${overseasUrl}": net/http: TLS handshake timeout`;

    try {
      fakeApi({
        "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
        "GET /api/lists": () =>
          viewWithResults([
            {
              list: "chnroute6",
              kind: "chnroute",
              updated: false,
              kept: true,
              current: { source: "domestic", url: domesticUrl, updated_at: PREV, count: 3444 },
              attempts: [
                { source: "domestic", url: domesticUrl, ok: false, error: domesticErr, duration_ms: 1000 },
                { source: "overseas", url: overseasUrl, ok: false, error: overseasErr, duration_ms: 23300 },
              ],
              error: `domestic: ${domesticErr}; overseas: ${overseasErr}`,
            },
          ]),
      });

      renderAt("#/lists");
      const job = await screen.findByTestId("lists-job");
      const card = within(job).getByText("China IPv6").closest(".data-card")!;
      expect(card).not.toBeNull();
      expect(within(card as HTMLElement).getByText("失败，保留上一版")).toBeInTheDocument();
      expect(within(card as HTMLElement).queryByText(/旧版继续生效/)).toBeNull();
      expect(card.querySelectorAll(".list-attempts > .list-attempt")).toHaveLength(2);
      expect(within(card as HTMLElement).getByText("1.0 s")).toBeInTheDocument();
      expect(within(card as HTMLElement).getByText("23.3 s")).toBeInTheDocument();

      await userEvent.click(within(card as HTMLElement).getByRole("button", { name: "更多信息" }));
      const detail = await within(card as HTMLElement).findByTestId("list-attempt-details");
      expect(within(detail).getByText(overseasErr)).toBeInTheDocument();
      expect(within(card as HTMLElement).getByText("3,444")).toBeInTheDocument();
    } finally {
      window.matchMedia = origMatchMedia;
    }
  });
});
