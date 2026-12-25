// 广告拦截紧凑面板 UI 回归：统计排行、preview→allow（上级后缀/精确 + 4 档 TTL + 范围声明）、
// 手动输入、撤销、PCDN 独立开关、写后重读（待安装/失败/自动生效）、不可用折叠降级、旧面板 404 静默、
// 演示无写、Authorization 鉴权、桌面/手机布局与深浅色主题令牌及 prose/tag 预算。

import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ADBLOCK_EXPIRY_BUFFER_MS } from "./AdBlockPanel";
import { clearToken, getAdBlock, getAdBlockStats, mutateAdBlock, onUnauthorized, previewAdBlock, setToken } from "./api";
import { DEMO_REFUSAL_CODE, makeDemoApi } from "./demo/api";
import styles from "./panel_secondary.css?raw";
import { healthyTags, proseSentences } from "./prose_check";
import { fakeApi, panelStatus, phoneWidth, renderAt, reply } from "./testing";
import type { AdBlockStatsView, AdBlockView, ListsView } from "./types";

const NOW = "2026-12-25T10:00:00Z";
const LATER = "2026-12-25T11:00:00Z";

function listsView(): ListsView {
  return {
    policy: "automatic",
    saved: true,
    policies: ["domestic", "overseas", "automatic"],
    order: ["domestic", "overseas"],
    sources: [],
    lists: { geosite: ["cn"], keywords: [], chnroute: ["chnroute4"] },
    host_available: true,
    job: null,
  };
}

function makeAdBlock(over: Partial<AdBlockView> = {}): AdBlockView {
  return {
    available: true,
    rule_set_id: "adblock-main",
    rule_id: "rule-adblock",
    pcdn_enabled: false,
    pcdn_count: 142,
    exceptions: [
      { domain: "keep.example.com", scope: "exact", expires_at: LATER },
      { domain: "perm.example.org", scope: "suffix" },
    ],
    apply_pending: false,
    ...over,
  };
}

function makeStats(over: Partial<AdBlockStatsView> = {}): AdBlockStatsView {
  return {
    available: true,
    since: "2026-12-24T10:00:00Z",
    until: NOW,
    total: 1280,
    unique_domains: 18,
    unattributed: 7,
    domains: [
      { domain: "ad.tracker.example.com", count: 420, last_at: NOW },
      { domain: "pixel.metrics.example.net", count: 95, last_at: NOW },
    ],
    ...over,
  };
}

afterEach(() => {
  vi.useRealTimers();
  clearToken();
  vi.restoreAllMocks();
});

describe("AdBlockPanel on ListsPage", () => {
  it("renders compact stats, ranking, exceptions, PCDN toggle and passes prose & tag budgets", async () => {
    const api = fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => listsView(),
      "GET /api/rule-sets": () => ({ formats: [], rule_sets: [] }),
      "GET /api/rule-sets/update-all": () => ({ job: null }),
      "GET /api/adblock": () => makeAdBlock(),
      "GET /api/adblock/stats": () => makeStats(),
    });

    renderAt("#/lists");
    const panel = await screen.findByTestId("adblock-panel");
    expect(panel).toHaveAttribute("id", "adblock");
    expect(panel).toHaveTextContent("广告拦截");
    expect(panel).toHaveTextContent("adblock-main");
    expect(within(panel).getByTestId("adblock-pcdn")).toHaveTextContent("142 条");
    expect(within(panel).getByTestId("adblock-pcdn-switch")).toHaveAttribute("aria-checked", "false");

    const statsCard = await within(panel).findByTestId("adblock-stats");
    await waitFor(() => expect(within(statsCard).getByTestId("adblock-stats-summary")).toHaveTextContent("1,280"));
    expect(within(statsCard).getByTestId("adblock-stats-summary")).toHaveTextContent("18");
    expect(within(statsCard).getByTestId("adblock-stats-summary")).toHaveTextContent("未归因");
    expect(within(statsCard).getByTestId("adblock-stats-caveat")).toHaveTextContent("可能不全");
    expect(within(statsCard).getByTestId("adblock-rank-ad.tracker.example.com")).toHaveTextContent("420 次");

    const exCard = within(panel).getByTestId("adblock-exceptions");
    expect(within(exCard).getByTestId("adblock-ex-keep.example.com")).toHaveTextContent("精确");
    expect(within(exCard).getByTestId("adblock-ex-perm.example.org")).toHaveTextContent("后缀");
    expect(within(exCard).getByTestId("adblock-ex-perm.example.org")).toHaveTextContent("永久");

    const statsCalls = api.find("GET /api/adblock/stats");
    expect(statsCalls).toHaveLength(1);
    expect(statsCalls[0].query.get("window")).toBe("24h");

    // Prose & healthy-tag budget inside the panel.
    expect(proseSentences(panel)).toEqual([]);
    expect(healthyTags(panel)).toEqual([]);
  });

  it("runs preview -> confirm (parent suffix & permanent TTL 0) -> allow, reloads without touching topology", async () => {
    let current = makeAdBlock();
    const api = fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => listsView(),
      "GET /api/rule-sets": () => ({ formats: [], rule_sets: [] }),
      "GET /api/rule-sets/update-all": () => ({ job: null }),
      "GET /api/adblock": () => current,
      "GET /api/adblock/stats": () => makeStats(),
      "POST /api/adblock": (req) => {
        const b = req.body as Record<string, unknown>;
        if (b.action === "preview") {
          return { domain: "tracker.example.com", scope: "suffix" };
        }
        if (b.action === "allow") {
          current = {
            ...current,
            exceptions: [...current.exceptions, { domain: String(b.domain), scope: b.scope as "exact" | "suffix" }],
          };
          return { fast_apply: { status: "applied", version: 12 }, apply_required: false };
        }
        return reply(400, { error: "unexpected action" });
      },
    });

    renderAt("#/lists");
    const panel = await screen.findByTestId("adblock-panel");
    const rankRow = await within(panel).findByTestId("adblock-rank-ad.tracker.example.com");
    await userEvent.click(within(rankRow).getByRole("button", { name: "放行 ad.tracker.example.com" }));

    const modal = await screen.findByTestId("adblock-allow-modal");
    expect(within(modal).getByText("ad.tracker.example.com")).toBeInTheDocument();
    expect(within(modal).getByTestId("adblock-preview-domain")).toHaveTextContent("tracker.example.com");
    expect(within(modal).getByTestId("adblock-preview-scope")).toHaveTextContent("含本域 tracker.example.com 和所有子域");
    expect(within(modal).getByTestId("adblock-allow-scope-note")).toHaveTextContent("仅排除此广告拦截订阅条目");
    expect(within(modal).getByTestId("adblock-allow-scope-note")).toHaveTextContent("继续后续规则");
    expect(within(modal).getByTestId("adblock-allow-scope-note")).toHaveTextContent("本域和所有子域");
    expect(within(modal).getByTestId("adblock-allow-scope-note")).toHaveTextContent("面板到期发起回收");
    expect(within(modal).getByTestId("adblock-allow-scope-note")).toHaveTextContent("网关异常时可能延后");

    // Cancel sends zero allow requests.
    const dialog = modal.closest<HTMLElement>(".ant-modal-content")!;
    await userEvent.click(within(dialog).getByRole("button", { name: /取\s*消/ }));
    await waitFor(() => expect(screen.queryByTestId("adblock-allow-modal")).toBeNull());
    expect(api.find("POST /api/adblock").map((c) => (c.body as { action: string }).action)).toEqual(["preview"]);

    // Re-open, select 永久 (0), confirm -> sends confirmed domain & scope.
    await userEvent.click(within(rankRow).getByRole("button", { name: "放行 ad.tracker.example.com" }));
    const modal2 = await screen.findByTestId("adblock-allow-modal");
    await userEvent.click(within(modal2).getByRole("radio", { name: "永久" }));
    const dialog2 = modal2.closest<HTMLElement>(".ant-modal-content")!;
    await userEvent.click(within(dialog2).getByRole("button", { name: "确认放行" }));

    await waitFor(() => expect(screen.queryByTestId("adblock-allow-modal")).toBeNull());
    const posts = api.find("POST /api/adblock");
    expect(posts.at(-1)?.body).toEqual({
      action: "allow",
      domain: "tracker.example.com",
      scope: "suffix",
      ttl_seconds: 0,
      rule_set_id: "adblock-main",
    });

    // Re-read updated exceptions and status; topology was never written.
    await waitFor(() => expect(within(panel).getByTestId("adblock-ex-tracker.example.com")).toBeInTheDocument());
    expect(within(panel).getByTestId("adblock-apply-status")).toHaveTextContent("已生效（v12）");
    expect(api.find("PUT /api/topology")).toHaveLength(0);
    expect(api.find("GET /api/adblock").length).toBeGreaterThanOrEqual(2);
  });

  it("handles manual domain allow with exact scope, 900s TTL, and reflects apply_required / apply_pending", async () => {
    let current = makeAdBlock();
    const api = fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => listsView(),
      "GET /api/rule-sets": () => ({ formats: [], rule_sets: [] }),
      "GET /api/rule-sets/update-all": () => ({ job: null }),
      "GET /api/adblock": () => current,
      "GET /api/adblock/stats": () => makeStats(),
      "POST /api/adblock": (req) => {
        const b = req.body as Record<string, unknown>;
        if (b.action === "preview") {
          return { domain: "banner.example.com", scope: "exact" };
        }
        if (b.action === "allow") {
          current = {
            ...current,
            apply_pending: true,
            exceptions: [...current.exceptions, { domain: "banner.example.com", scope: "exact", expires_at: LATER }],
          };
          return { fast_apply: { status: "required", reason: "自动生效已关闭" }, apply_required: true };
        }
        return reply(400, { error: "unexpected" });
      },
    });

    renderAt("#/lists");
    const panel = await screen.findByTestId("adblock-panel");
    const input = within(panel).getByTestId("adblock-manual-input");
    await userEvent.type(input, "  banner.example.com  ");
    await userEvent.click(within(panel).getByTestId("adblock-manual-submit"));

    const modal = await screen.findByTestId("adblock-allow-modal");
    expect(within(modal).getByTestId("adblock-preview-scope")).toHaveTextContent("精确域名");
    await userEvent.click(within(modal).getByRole("radio", { name: "15 分钟" }));
    const dialog = modal.closest<HTMLElement>(".ant-modal-content")!;
    await userEvent.click(within(dialog).getByRole("button", { name: "确认放行" }));

    await waitFor(() => expect(screen.queryByTestId("adblock-allow-modal")).toBeNull());
    expect(api.find("POST /api/adblock").at(-1)?.body).toEqual({
      action: "allow",
      domain: "banner.example.com",
      scope: "exact",
      ttl_seconds: 900,
      rule_set_id: "adblock-main",
    });

    await waitFor(() => expect(within(panel).getByTestId("adblock-apply-pending")).toHaveTextContent("待安装"));
    expect(within(panel).getByTestId("adblock-apply-status")).toHaveTextContent("未自动生效：自动生效已关闭");
    expect(within(panel).getByRole("link", { name: "去部署" })).toBeInTheDocument();
    expect((input as HTMLInputElement).value).toBe("");
    // Toast matches saved-pending state and never claims 已生效.
    expect(await screen.findByText("放行设置已保存，待安装生效")).toBeInTheDocument();
    expect(screen.queryByText("已放行 banner.example.com")).toBeNull();
  });

  it("handles revoke (failed fast_apply), PCDN toggle (scheduled -> settled re-read), and manual panel refresh clearing stale prompts", async () => {
    let current = makeAdBlock();
    let autoApplyPending = true;
    const api = fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => listsView(),
      "GET /api/rule-sets": () => ({ formats: [], rule_sets: [] }),
      "GET /api/rule-sets/update-all": () => ({ job: null }),
      "GET /api/rules/auto-apply": () =>
        autoApplyPending
          ? { enabled: true, pending: true, last: { status: "scheduled", at: NOW, trigger: "adblock" } }
          : { enabled: true, pending: false, last: { status: "applied", version: 21, at: NOW, trigger: "adblock" } },
      "GET /api/adblock": () => current,
      "GET /api/adblock/stats": () => makeStats(),
      "POST /api/adblock": (req) => {
        const b = req.body as Record<string, unknown>;
        if (b.action === "revoke") {
          current = {
            ...current,
            apply_pending: true,
            exceptions: current.exceptions.filter((x) => x.domain !== b.domain),
          };
          return { fast_apply: { status: "failed", reason: "网关热重载失败" }, apply_required: true };
        }
        if (b.action === "pcdn") {
          current = { ...current, pcdn_enabled: Boolean(b.enabled), apply_pending: false };
          return { fast_apply: { status: "scheduled" }, apply_required: false };
        }
        return reply(400, { error: "unexpected" });
      },
    });

    renderAt("#/lists");
    const panel = await screen.findByTestId("adblock-panel");
    const exRow = within(panel).getByTestId("adblock-ex-keep.example.com");
    await userEvent.click(within(exRow).getByRole("button", { name: "撤销 keep.example.com" }));

    await waitFor(() => expect(within(panel).queryByTestId("adblock-ex-keep.example.com")).toBeNull());
    expect(api.find("POST /api/adblock")[0].body).toEqual({
      action: "revoke",
      domain: "keep.example.com",
      scope: "exact",
      rule_set_id: "adblock-main",
    });
    const statusBar = within(panel).getByTestId("adblock-apply-status");
    expect(statusBar).toHaveTextContent("自动生效失败");
    expect(statusBar).toHaveTextContent("网关热重载失败");
    expect(within(statusBar).getByRole("link", { name: "去部署" })).toBeInTheDocument();
    expect(await screen.findByText("撤销设置已保存，自动生效失败")).toBeInTheDocument();

    // Toggle PCDN switch on -> scheduled -> settles -> re-reads /api/adblock (including expired exceptions).
    const pcdnSwitch = within(panel).getByTestId("adblock-pcdn-switch");
    await userEvent.click(pcdnSwitch);
    await waitFor(() => expect(pcdnSwitch).toHaveAttribute("aria-checked", "true"));
    expect(api.find("POST /api/adblock")[1].body).toEqual({
      action: "pcdn",
      enabled: true,
      rule_set_id: "adblock-main",
    });
    expect(within(panel).getByTestId("adblock-apply-status")).toHaveTextContent("将自动生效");
    expect(await screen.findByText("PCDN 设置已保存，将自动生效")).toBeInTheDocument();

    const readsBeforeSettle = api.find("GET /api/adblock").length;
    autoApplyPending = false;
    current = { ...current, exceptions: [] }; // simulate expired exception removed on settle re-read
    await waitFor(
      () => expect(within(panel).getByTestId("adblock-apply-status")).toHaveTextContent("已生效（v21）"),
      { timeout: 6000 },
    );
    expect(api.find("GET /api/adblock").length).toBeGreaterThan(readsBeforeSettle);
    expect(within(panel).queryByTestId("adblock-ex-perm.example.org")).toBeNull();

    // User clicks panel 刷新: re-reads /api/adblock + /api/adblock/stats and clears stale write prompt.
    const readsBeforeRefresh = api.find("GET /api/adblock").length;
    const statsBeforeRefresh = api.find("GET /api/adblock/stats").length;
    await userEvent.click(within(panel).getByTestId("adblock-refresh"));
    await waitFor(() => expect(api.find("GET /api/adblock").length).toBeGreaterThan(readsBeforeRefresh));
    await waitFor(() => expect(api.find("GET /api/adblock/stats").length).toBeGreaterThan(statsBeforeRefresh));
    expect(within(panel).queryByTestId("adblock-apply-status")).toBeNull();
  });

  it("folds and degrades with zero write controls when unavailable, and stays silent on 404 old panels", async () => {
    const api = fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => listsView(),
      "GET /api/rule-sets": () => ({ formats: [], rule_sets: [] }),
      "GET /api/rule-sets/update-all": () => ({ job: null }),
      "GET /api/adblock": () => makeAdBlock({ available: false, reason: "尚未添加广告拦截订阅规则集" }),
    });

    const v1 = renderAt("#/lists");
    const fold = await screen.findByTestId("adblock-panel");
    expect(fold).toHaveAttribute("data-open", "false");
    expect(fold).toHaveTextContent("不可用");
    expect(api.find("GET /api/adblock/stats")).toHaveLength(0);
    expect(within(fold).queryByRole("switch")).toBeNull();
    expect(within(fold).queryByTestId("adblock-manual-input")).toBeNull();
    expect(proseSentences(fold)).toEqual([]);

    // Opening the collapsed fold reveals only the reason, still no write controls.
    await userEvent.click(within(fold).getByRole("button", { name: "广告拦截" }));
    expect(fold).toHaveAttribute("data-open", "true");
    expect(within(fold).getByTestId("adblock-unavailable-reason")).toHaveTextContent("尚未添加广告拦截订阅规则集");
    expect(within(fold).queryByRole("switch")).toBeNull();
    v1.unmount();

    // Old panel: 404 not_found -> renders nothing, zero stats calls, zero errors.
    const api404 = fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => listsView(),
      "GET /api/rule-sets": () => ({ formats: [], rule_sets: [] }),
      "GET /api/rule-sets/update-all": () => ({ job: null }),
      "GET /api/adblock": () => reply(404, { error: "not found", code: "not_found" }),
    });
    renderAt("#/lists");
    await screen.findByText("下载来源");
    await waitFor(() => expect(api404.find("GET /api/adblock")).toHaveLength(1));
    expect(screen.queryByTestId("adblock-panel")).toBeNull();
    expect(api404.find("GET /api/adblock/stats")).toHaveLength(0);
  });

  it("keeps manual allow, revoke and PCDN functional when stats are unavailable", async () => {
    fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => listsView(),
      "GET /api/rule-sets": () => ({ formats: [], rule_sets: [] }),
      "GET /api/rule-sets/update-all": () => ({ job: null }),
      "GET /api/adblock": () => makeAdBlock(),
      "GET /api/adblock/stats": () => makeStats({ available: false, reason: "网关嗅探连接日志未开启", domains: [] }),
    });

    renderAt("#/lists");
    const panel = await screen.findByTestId("adblock-panel");
    expect(await within(panel).findByTestId("adblock-stats-unavailable")).toHaveTextContent("网关嗅探连接日志未开启");
    expect(within(panel).getByTestId("adblock-manual-input")).toBeEnabled();
    expect(within(panel).getByTestId("adblock-pcdn-switch")).toBeEnabled();
  });

  it("refuses POST /api/adblock in demo mode and returns read-only unavailable reads", () => {
    const answer = makeDemoApi({});
    const view = answer("GET", "/api/adblock");
    expect(view.status).toBe(200);
    expect((view.body as AdBlockView).available).toBe(false);

    const stats = answer("GET", "/api/adblock/stats?window=24h");
    expect(stats.status).toBe(200);
    expect((stats.body as AdBlockStatsView).available).toBe(false);

    const write = answer("POST", "/api/adblock", { action: "pcdn", enabled: true, rule_set_id: "adblock-main" });
    expect(write.status).toBe(403);
    expect(write.body).toMatchObject({ code: DEMO_REFUSAL_CODE, not_executed: true });
  });

  it("uses the existing Authorization Bearer header and forbids anonymous access on 401", async () => {
    const seenAuth: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const headers = (init?.headers ?? {}) as Record<string, string>;
      seenAuth.push(headers.Authorization ?? "");
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (headers.Authorization !== "Bearer adblock-secret") {
        return new Response(JSON.stringify({ error: "unauthorized", code: "unauthorized" }), { status: 401 });
      }
      if (url.includes("/api/adblock/stats")) {
        return new Response(JSON.stringify(makeStats()), { status: 200 });
      }
      if (init?.method === "POST") {
        return new Response(JSON.stringify({ domain: "x.example.com", scope: "exact" }), { status: 200 });
      }
      return new Response(JSON.stringify(makeAdBlock()), { status: 200 });
    });

    setToken("adblock-secret");
    await getAdBlock();
    await getAdBlockStats("24h");
    await previewAdBlock({ action: "preview", domain: "x.example.com", rule_set_id: "adblock-main" });
    await mutateAdBlock({ action: "pcdn", enabled: true, rule_set_id: "adblock-main" });
    expect(seenAuth).toEqual([
      "Bearer adblock-secret",
      "Bearer adblock-secret",
      "Bearer adblock-secret",
      "Bearer adblock-secret",
    ]);

    const locked = vi.fn();
    const off = onUnauthorized(locked);
    try {
      setToken("wrong-token");
      await expect(getAdBlock()).rejects.toMatchObject({ status: 401 });
      expect(locked).toHaveBeenCalledTimes(1);
    } finally {
      off();
    }
  });

  it("supports phone width and uses light/dark CSS tokens with no hardcoded colors", async () => {
    // Verify CSS uses design tokens and has mobile breakpoint rules.
    const adblockCss = styles.slice(styles.indexOf(".adblock-head"));
    expect(adblockCss).toContain("var(--m-surface");
    expect(adblockCss).toContain("var(--m-text");
    expect(adblockCss).toContain("var(--m-accent");
    expect(adblockCss).toContain("var(--m-bad-");
    expect(adblockCss).toContain("@media (max-width: 767px)");
    expect(adblockCss).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);

    phoneWidth();
    fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => listsView(),
      "GET /api/rule-sets": () => ({ formats: [], rule_sets: [] }),
      "GET /api/rule-sets/update-all": () => ({ job: null }),
      "GET /api/adblock": () => makeAdBlock({ apply_pending: true }),
      "GET /api/adblock/stats": () => makeStats(),
    });
    renderAt("#/lists");
    const panel = await screen.findByTestId("adblock-panel");
    expect(within(panel).getByTestId("adblock-apply-pending")).toHaveTextContent("待安装");
    expect(within(panel).getByTestId("adblock-pcdn-switch")).toBeInTheDocument();
    expect(within(panel).getByTestId("adblock-manual-input")).toBeInTheDocument();
  });

  it("shows stats.reason or 无可用域名 instead of 暂无拦截记录 when total > 0 with empty domains (e.g. names recording off)", async () => {
    // Case 1: total > 0, domains empty, server supplies reason.
    fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => listsView(),
      "GET /api/rule-sets": () => ({ formats: [], rule_sets: [] }),
      "GET /api/rule-sets/update-all": () => ({ job: null }),
      "GET /api/adblock": () => makeAdBlock(),
      "GET /api/adblock/stats": () =>
        makeStats({ total: 45, unique_domains: 0, unattributed: 45, domains: [], reason: "未开启连接域名记录，仅统计拒绝总数" }),
    });
    const r1 = renderAt("#/lists");
    const panel1 = await screen.findByTestId("adblock-panel");
    const empty1 = await within(panel1).findByTestId("adblock-domains-empty");
    expect(empty1).toHaveTextContent("未开启连接域名记录，仅统计拒绝总数");
    expect(empty1).not.toHaveTextContent("暂无拦截记录");
    expect(proseSentences(panel1)).toEqual([]);
    r1.unmount();

    // Case 2: total > 0, domains empty, no reason -> falls back to 无可用域名.
    fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => listsView(),
      "GET /api/rule-sets": () => ({ formats: [], rule_sets: [] }),
      "GET /api/rule-sets/update-all": () => ({ job: null }),
      "GET /api/adblock": () => makeAdBlock(),
      "GET /api/adblock/stats": () =>
        makeStats({ total: 12, unique_domains: 0, unattributed: 12, domains: [], reason: undefined }),
    });
    const r2 = renderAt("#/lists");
    const panel2 = await screen.findByTestId("adblock-panel");
    const empty2 = await within(panel2).findByTestId("adblock-domains-empty");
    expect(empty2).toHaveTextContent("无可用域名");
    expect(empty2).not.toHaveTextContent("暂无拦截记录");
    r2.unmount();
  });

  it("schedules a single re-read after the earliest temporary exception expires to reflect automatic reclamation without looping", async () => {
    await Promise.all([import("./PanelShell"), import("./ListsPage")]);
    vi.useFakeTimers();
    const base = Date.parse("2026-12-25T10:00:00Z");
    vi.setSystemTime(base);
    const expIso = new Date(base + 10_000).toISOString();
    let reclaimed = false;
    const api = fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => listsView(),
      "GET /api/rule-sets": () => ({ formats: [], rule_sets: [] }),
      "GET /api/rule-sets/update-all": () => ({ job: null }),
      "GET /api/adblock": () =>
        makeAdBlock({
          exceptions: reclaimed
            ? [{ domain: "perm.example.org", scope: "suffix" }]
            : [
                { domain: "temp.example.com", scope: "exact", expires_at: expIso },
                { domain: "perm.example.org", scope: "suffix" },
              ],
        }),
      "GET /api/adblock/stats": () => makeStats(),
    });

    const flush = async (ms: number) => {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(ms);
      });
    };

    renderAt("#/lists");
    await flush(500);
    const panel = screen.getByTestId("adblock-panel");
    expect(within(panel).getByTestId("adblock-ex-temp.example.com")).toBeInTheDocument();
    const initialReads = api.find("GET /api/adblock").length;
    expect(initialReads).toBe(1);

    // Before expiry + buffer: no extra read.
    await flush(9_000);
    expect(api.find("GET /api/adblock").length).toBe(initialReads);

    // At expiry + buffer: one re-read runs and picks up the reclaimed exception list.
    reclaimed = true;
    await flush(1_000 + ADBLOCK_EXPIRY_BUFFER_MS + 100);
    expect(api.find("GET /api/adblock").length).toBe(initialReads + 1);
    expect(within(panel).queryByTestId("adblock-ex-temp.example.com")).toBeNull();
    expect(within(panel).getByTestId("adblock-ex-perm.example.org")).toBeInTheDocument();

    // Only permanent exception remains -> no further timers fire.
    await flush(60_000);
    expect(api.find("GET /api/adblock").length).toBe(initialReads + 1);
  });

  it("does not loop after expiry re-read when server still holds the expired exception (delayed reclamation)", async () => {
    await Promise.all([import("./PanelShell"), import("./ListsPage")]);
    vi.useFakeTimers();
    const base = Date.parse("2026-12-25T10:00:00Z");
    vi.setSystemTime(base);
    const expIso = new Date(base + 5_000).toISOString();
    const api = fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => listsView(),
      "GET /api/rule-sets": () => ({ formats: [], rule_sets: [] }),
      "GET /api/rule-sets/update-all": () => ({ job: null }),
      "GET /api/adblock": () =>
        makeAdBlock({
          exceptions: [{ domain: "delayed.example.com", scope: "exact", expires_at: expIso }],
        }),
      "GET /api/adblock/stats": () => makeStats(),
    });

    const flush = async (ms: number) => {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(ms);
      });
    };

    renderAt("#/lists");
    await flush(500);
    const initialReads = api.find("GET /api/adblock").length;
    await flush(5_000 + ADBLOCK_EXPIRY_BUFFER_MS + 100);
    expect(api.find("GET /api/adblock").length).toBe(initialReads + 1);
    // Still returned by server -> must not spin in a loop.
    await flush(60_000);
    expect(api.find("GET /api/adblock").length).toBe(initialReads + 1);
  });

  it("renders retiring exceptions as 待撤销 without a clickable revoke button, alongside 待安装 and 刷新, and drops them once applied", async () => {
    let settled = false;
    const api = fakeApi({
      "GET /api/status": () => panelStatus({ agent: { configured: true, ok: true }, lists_available: true }),
      "GET /api/lists": () => listsView(),
      "GET /api/rule-sets": () => ({ formats: [], rule_sets: [] }),
      "GET /api/rule-sets/update-all": () => ({ job: null }),
      "GET /api/adblock": () =>
        makeAdBlock({
          apply_pending: !settled,
          exceptions: settled
            ? [{ domain: "perm.example.org", scope: "suffix" }]
            : [
                { domain: "retiring.example.com", scope: "exact", expires_at: LATER, retiring: true },
                { domain: "perm.example.org", scope: "suffix" },
              ],
        }),
      "GET /api/adblock/stats": () => makeStats(),
    });

    renderAt("#/lists");
    const panel = await screen.findByTestId("adblock-panel");
    const retiringRow = within(panel).getByTestId("adblock-ex-retiring.example.com");
    expect(retiringRow).toHaveAttribute("data-retiring", "true");
    expect(within(retiringRow).getByTestId("adblock-retiring-retiring.example.com")).toHaveTextContent("待撤销");
    expect(within(retiringRow).queryByRole("button", { name: /撤销/ })).toBeNull();
    expect(within(panel).getByTestId("adblock-apply-pending")).toHaveTextContent("待安装");
    expect(within(panel).getByTestId("adblock-refresh")).toBeInTheDocument();
    // Non-retiring row still keeps its revoke button.
    const normalRow = within(panel).getByTestId("adblock-ex-perm.example.org");
    expect(within(normalRow).getByRole("button", { name: "撤销 perm.example.org" })).toBeEnabled();
    expect(proseSentences(panel)).toEqual([]);
    expect(healthyTags(panel)).toEqual([]);

    // After install takes effect and user refreshes, the retiring entry is gone.
    settled = true;
    await userEvent.click(within(panel).getByTestId("adblock-refresh"));
    await waitFor(() => expect(within(panel).queryByTestId("adblock-ex-retiring.example.com")).toBeNull());
    expect(within(panel).queryByTestId("adblock-apply-pending")).toBeNull();
    expect(api.find("POST /api/adblock")).toHaveLength(0);
  });
});
