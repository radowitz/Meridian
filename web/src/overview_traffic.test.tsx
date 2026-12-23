// The overview's live stats panel (rates from counter samples, resets, gaps,
// window, freshness, polling only while visible) and the one-screen layout.

import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import TrafficChart, {
  POLL_MS,
  STALE_MS,
  TrafficStats,
  computeProtoShare,
  fmtCount,
  fmtDuration,
  fmtRate,
  fmtTrafficUsage,
  freshness,
  rateBetween,
  sampleOf,
  windowCoverage,
} from "./TrafficChart";
import { fakeApi, panelStatus, renderAt } from "./testing";
import type { TrafficView } from "./types";
import { THRESHOLDS, actualOK, group, hubState, topology } from "./pages_fixtures";

const T0 = Date.parse("2026-11-17T01:00:00Z");
const view = (sec: number, bytes: Partial<Record<string, number>>, over: Partial<TrafficView> = {}): TrafficView => ({
  available: true,
  read_at: new Date(T0 + sec * 1000).toISOString(),
  reset: false,
  counters: Object.fromEntries(Object.entries(bytes).map(([k, b]) => [k, { bytes: b!, packets: 1 }])),
  ...over,
});

describe("traffic rates", () => {
  it("bit/s from two samples, per counter", () => {
    const a = sampleOf(view(0, { down_domestic: 0, down_foreign: 1000, up_domestic: 0, up_foreign: 0 }));
    const p = rateBetween(a, view(2, { down_domestic: 2_500_000, down_foreign: 1000, up_domestic: 250_000, up_foreign: 0 }))!;
    expect(p.v.down_domestic).toBe(10_000_000);
    expect(p.v.up_domestic).toBe(1_000_000);
    expect(p.v.down_foreign).toBe(0);
    expect(fmtRate(p.v.down_domestic)).toEqual({ n: "10.0", unit: "Mbit/s" });
  });

  it("a reset sample is a new baseline, never a rate; backwards or missing counters give no value", () => {
    const a = sampleOf(view(0, { down_domestic: 9_000_000, down_foreign: 100 }));
    expect(rateBetween(a, view(2, { down_domestic: 10, down_foreign: 200 }, { reset: true }))).toBeNull();
    expect(rateBetween(null, view(2, { down_domestic: 10 }))).toBeNull();
    const p = rateBetween(a, view(2, { down_domestic: 10, down_foreign: 300 }))!;
    expect(p.v.down_domestic).toBeNull();
    expect(p.v.down_foreign).toBe(800);
    expect(p.v.up_foreign).toBeNull();
    // Unavailable or no time progress: nothing.
    expect(rateBetween(a, { available: false, reset: false, counters: {}, code: "agent_unavailable" })).toBeNull();
    expect(rateBetween(a, view(0, { down_domestic: 9_000_001 }))).toBeNull();
  });

  it("auto units, unknown is a dash, and freshness", () => {
    expect(fmtRate(800)).toEqual({ n: "0.80", unit: "kbit/s" });
    expect(fmtRate(512_000)).toEqual({ n: "512", unit: "kbit/s" });
    expect(fmtRate(2_500_000_000)).toEqual({ n: "2.50", unit: "Gbit/s" });
    expect(fmtRate(null).n).toBe("—");
    expect(fmtCount(null)).toBe("—");
    expect(fmtCount(0)).toBe("0");
    expect(freshness(null, T0, false)).toBe("waiting");
    expect(freshness(T0, T0 + POLL_MS, false)).toBe("live");
    expect(freshness(T0, T0 + STALE_MS + 1, false)).toBe("stale");
    expect(freshness(T0, T0, true)).toBe("paused");
  });

  it("three columns: rates split 国内/国外, connections split with total; no chart", () => {
    const rate = { t: T0, v: { down_domestic: 4e6, down_foreign: 12e6, up_domestic: 3e5, up_foreign: null } };
    const { container } = render(
      <TrafficStats rate={rate} conns={{ available: true, scope: "lan_and_remote_access", split: true, domestic: 12, foreign: 30, redirected: 4, total: 46 }} />,
    );
    expect(container.querySelector("svg")).toBeNull();
    expect(screen.getByTestId("traffic-down-dom")).toHaveTextContent("4.00Mbit/s");
    expect(screen.getByTestId("traffic-down-for")).toHaveTextContent("12.0Mbit/s");
    expect(screen.getByTestId("traffic-up-dom")).toHaveTextContent("300kbit/s");
    expect(screen.getByTestId("traffic-up-for")).toHaveTextContent("—");
    expect(screen.getByTestId("traffic-conn-dom")).toHaveTextContent("12");
    expect(screen.getByTestId("traffic-conn-for")).toHaveTextContent("30");
    expect(screen.getByTestId("traffic-conn-total")).toHaveTextContent("46");
    expect(screen.getByTestId("ts-conns")).not.toHaveTextContent(/重定向|嗅探/);
  });

  it("connections: total only without split, dash (never 0) when unknown", () => {
    const { rerender } = render(<TrafficStats rate={null} conns={{ available: true, scope: "lan_and_remote_access", split: false, domestic: null, foreign: null, redirected: 2, total: 9 }} />);
    expect(screen.queryByTestId("traffic-conn-dom")).toBeNull();
    expect(screen.getByTestId("traffic-conn-total")).toHaveTextContent("9");
    rerender(<TrafficStats rate={null} conns={{ available: false, scope: "lan_and_remote_access", split: false, domestic: null, foreign: null, redirected: null, total: null }} />);
    expect(screen.getByTestId("traffic-conn-total")).toHaveTextContent("—");
    rerender(<TrafficStats rate={null} conns={null} />);
    expect(screen.getByTestId("traffic-conn-total")).toHaveTextContent("—");
    expect(screen.getByTestId("traffic-down-dom")).toHaveTextContent("—");
  });
});

describe("overview", () => {
  afterEach(() => {
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
  });

  it("one status line, the live stats and the compact cards", async () => {
    let n = 0;
    const api = fakeApi({
      "GET /api/status": () => panelStatus({ installOver: { installed_version: 7 } }),
      "GET /api/topology": () => topology(),
      "GET /api/traffic": () =>
        view(n++, { down_domestic: n * 500_000, down_foreign: n * 1_000_000, up_domestic: n, up_foreign: n }, {
          connections: { available: true, scope: "lan_and_remote_access", split: true, domestic: 3, foreign: 5, redirected: 1, total: 9 },
          usage_bytes: { domestic: 12_500_000_000, foreign: 1_250_000_000_000 },
        }),
      "GET /api/region-groups": () => ({
        groups: [group({ id: "g0", name: "组0", actual: actualOK("hk-2") })],
        default_group: "g0",
        thresholds: THRESHOLDS,
        hub_state: hubState({ mesh_legs: [{ plan: "p", exit: "hk-2", beat: 1, active: "direct", reason: "stable", switched: 0, direct_loss: 0, direct_rtt: 38, mesh_loss: 0, mesh_rtt: 0, result: "ok" }] }),
      }),
      "GET /api/link-log/current": () => ({ available: true, summary: { at: "2026-11-17T01:00:00Z", abnormal: [], unknown: [], flapping: [], objects: 6 } }),
      // The exits card shows the gateway's measured latency of the exit in use, like 出口.
      "GET /api/exits/latency": () => ({ available: true, running: false, rows: [{ exit_id: "hk-2", name: "香港二号", scope: "exit_resolver", state: "ok", rtt_ms: 38, sent: 3, received: 3, measured_at: new Date().toISOString(), stale: false }] }),
      "GET /api/remote-access": () => ({ settings: { enabled: false }, devices: [] }),
      "GET /api/leakcheck": () => ({ items: [] }),
    });
    renderAt("#/");
    // The path and 防泄露 are in the island at the top (no repeated status row on the page).
    await waitFor(() => expect(screen.getByTestId("island")).toHaveTextContent("主链路"));
    expect(screen.queryByTestId("overview-status")).toBeNull();
    expect(screen.queryByText(/下一步该做什么/)).toBeNull();
    expect(await screen.findByTestId("leak-pill")).toHaveTextContent("防泄露正常");
    expect(await screen.findByTestId("groups-tile-actual-g0")).toHaveTextContent("香港二号");
    expect(await within(screen.getByTestId("groups-tile-row-g0")).findByText(/38\.0 ms/)).toBeInTheDocument();
    expect(await screen.findByTestId("ov-tunnels")).toHaveTextContent("全部正常 · 6 条");
    expect(screen.queryByTestId("ov-remote")).toBeNull();
    // Second sample gives the first rate: the chart is live with current values.
    await waitFor(() => expect(screen.getByTestId("traffic-chart")).toHaveAttribute("data-state", "live"), { timeout: 5000 });
    await waitFor(() => expect(screen.getByTestId("traffic-down-dom")).toHaveTextContent("4.00Mbit/s"), { timeout: 5000 });
    expect(screen.getByTestId("traffic-conn-total")).toHaveTextContent("9");
    expect(screen.getByTestId("traffic-used-domestic")).toHaveTextContent("12.50 GB");
    expect(screen.getByTestId("traffic-used-foreign")).toHaveTextContent("1.25 TB");
    expect(screen.getByTestId("traffic-freshness")).toHaveTextContent("实时");

    // Hidden page: polling stops and the chart says so.
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" });
    act(() => void document.dispatchEvent(new Event("visibilitychange")));
    expect(screen.getByTestId("traffic-chart")).toHaveAttribute("data-state", "paused");
    const calls = api.find("GET /api/traffic").length;
    await new Promise((r) => setTimeout(r, POLL_MS + 300));
    expect(api.find("GET /api/traffic")).toHaveLength(calls);
  }, 15000);

  it("unknown never reads as normal: tunnels, counters and remote online count", async () => {
    fakeApi({
      "GET /api/topology": () => topology(),
      "GET /api/traffic": () => ({ available: false, reset: false, counters: {}, code: "not_installed" }),
      "GET /api/link-log/current": () => ({
        available: true,
        summary: {
          at: "2026-11-17T01:00:00Z",
          abnormal: [{ class: "tunnel", kind: "wg", id: "wg-us", label: "美国隧道", state: "down", level: "abnormal", reason: "握手超时", since: "", for_s: 0, last_seen: "" }],
          unknown: [{ class: "tunnel", kind: "wg", id: "wg-jp", label: "日本隧道", state: "up", stale: true, level: "ok", since: "", for_s: 0, last_seen: "" }],
          flapping: [],
          objects: 4,
        },
      }),
      "GET /api/remote-access": () => ({ settings: { enabled: true }, devices: [{ id: "d" }], runtime: { available: false, state: "agent_unavailable" } }),
    });
    renderAt("#/");
    await waitFor(() => expect(screen.getByTestId("traffic-chart")).toHaveAttribute("data-state", "unavailable"));
    expect(screen.getByTestId("traffic-chart")).toHaveTextContent("网速：数据面还没装计数器");
    const tunnels = await screen.findByTestId("ov-tunnels");
    expect(tunnels).toHaveAttribute("data-state", "abnormal");
    expect(tunnels).toHaveTextContent("美国隧道握手超时");
    expect(tunnels).toHaveTextContent("日本隧道未知");
    expect(tunnels).not.toHaveTextContent("全部正常");
    expect(await screen.findByTestId("ov-remote")).toHaveTextContent("在线数未知");
  });

  it("link log unreadable: tunnels are unknown, the logs stay one click away", async () => {
    fakeApi({ "GET /api/topology": () => topology(), "GET /api/link-log/current": () => ({ available: false, code: "agent_unavailable" }) });
    renderAt("#/");
    expect(await screen.findByTestId("ov-tunnels")).toHaveTextContent("状态未知 · 宿主通道不可用");
    expect(screen.getByRole("link", { name: "隧道" })).toHaveAttribute("href", "#/link-log");
  });
});

describe("traffic chart freshness", () => {
  afterEach(() => {
    vi.useRealTimers();
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
  });
  const flush = async (ms: number) => act(async () => void (await vi.advanceTimersByTimeAsync(ms)));
  const down = () => screen.getByTestId("traffic-down-dom");

  it("a reset sample clears the shown rate instead of keeping the old one as 实时", async () => {
    vi.useFakeTimers();
    const seq = [view(0, { down_domestic: 0 }), view(2, { down_domestic: 1_000_000 }), view(4, { down_domestic: 5 }, { reset: true }), view(6, { down_domestic: 10 }, { reset: true })];
    let i = 0;
    fakeApi({ "GET /api/traffic": () => seq[Math.min(i++, seq.length - 1)] });
    render(<TrafficChart />);
    await flush(0);
    await flush(POLL_MS);
    expect(down()).toHaveTextContent("4.00Mbit/s");
    await flush(POLL_MS);
    expect(screen.getByTestId("traffic-chart")).toHaveAttribute("data-state", "live");
    expect(down()).toHaveTextContent("—");
    await flush(POLL_MS);
    expect(down()).toHaveTextContent("—");
  });

  it("returning to the foreground drops the old rate until a new one exists", async () => {
    vi.useFakeTimers();
    let i = 0;
    fakeApi({ "GET /api/traffic": () => view(i * 2, { down_domestic: 1_000_000 * i++ }) });
    render(<TrafficChart />);
    await flush(0);
    await flush(POLL_MS);
    expect(down()).toHaveTextContent("4.00Mbit/s");
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" });
    act(() => void document.dispatchEvent(new Event("visibilitychange")));
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    act(() => void document.dispatchEvent(new Event("visibilitychange")));
    await flush(0);
    expect(screen.getByTestId("traffic-chart")).toHaveAttribute("data-state", "live");
    expect(down()).toHaveTextContent("—");
  });

  it("shows upload and download together and keeps the chart during a read outage", async () => {
    vi.useFakeTimers();
    let i = 0;
    fakeApi({ "GET /api/traffic": () => {
      const n = i++;
      if (n >= 3) return { available: false, reset: false, counters: {}, code: "read_failed" };
      return view(n, {
        down_domestic: n * 1_000_000, down_foreign: 0, up_domestic: n * 125_000, up_foreign: 0,
      }, { usage_bytes: { domestic: 10 }, usage_since: { domestic: new Date(T0).toISOString() } });
    } });
    render(<TrafficChart />);
    await flush(0);
    await flush(POLL_MS);
    await flush(POLL_MS);
    const chart = screen.getByRole("img", { name: /上传下载图/ });
    fireEvent.keyDown(chart, { key: "ArrowLeft" });
    expect(screen.getByText(/下载 8.00 Mbit\/s · 上传 1.00 Mbit\/s/)).toBeVisible();
    expect(screen.getByText(/起始采样/)).toBeVisible();
    await flush(POLL_MS);
    expect(screen.getByTestId("traffic-freshness")).toHaveTextContent("数据暂停");
    expect(chart).toBeInTheDocument();
    expect(down()).toHaveTextContent("—");
  });

  it("a hanging request goes 过期 on time and hides the numbers", async () => {
    vi.useFakeTimers();
    let i = 0;
    fakeApi({ "GET /api/traffic": () => (i < 2 ? view(i * 2, { down_domestic: 1_000_000 * i++ }) : new Promise(() => {})) });
    render(<TrafficChart />);
    await flush(0);
    await flush(POLL_MS);
    expect(down()).toHaveTextContent("4.00Mbit/s");
    i = 2;
    await flush(POLL_MS + STALE_MS + 1000);
    expect(screen.getByTestId("traffic-chart")).toHaveAttribute("data-state", "stale");
    expect(screen.getByTestId("traffic-freshness")).toHaveTextContent("过期");
    expect(down()).toHaveTextContent("—");
  });

  it("reads an old hub state once and ignores a self-check target that left the rules", async () => {
    const stale = { groups: [group({ id: "g0", name: "组0", actual: { state: "stale", code: "read_old", active: "", alert: false } as never })], default_group: "g0", thresholds: THRESHOLDS, hub_state: hubState() };
    const fresh = { ...stale, groups: [group({ id: "g0", name: "组0", actual: actualOK("hk-2") })], hub_state: hubState({ last_read: { read_at: new Date().toISOString(), ok: true, clock_skew_sec: 0, ignored: [] } }) };
    const api = fakeApi({
      "GET /api/status": () => panelStatus({ installOver: { installed_version: 7 } }),
      "GET /api/topology": () => topology(),
      "GET /api/region-groups": () => stale,
      "POST /api/region-groups/runtime/refresh": () => fresh,
      "GET /api/link-log/current": () => ({ available: true, summary: { at: "2026-11-17T01:00:00Z", abnormal: [], flapping: [], objects: 6,
        unknown: [{ class: "sniff_target", kind: "sniff_target", id: "group:old", label: "自检目标：地区组 old", state: "check_ok", stale: true, level: "ok" }] } }),
      "GET /api/link-log": () => ({ scope: { unobserved: [{ class: "sniff_target", kind: "sniff_target", id: "group:old" }] } }),
    });
    renderAt("#/");
    expect(await screen.findByTestId("groups-tile-actual-g0")).toHaveTextContent("香港二号");
    expect(api.find("POST /api/region-groups/runtime/refresh")).toHaveLength(1);
    // The old target is history (链路日志 says so), not an unknown tunnel, and not counted.
    expect(await screen.findByTestId("ov-tunnels")).toHaveTextContent("全部正常 · 5 条");
  });
});

describe("traffic windows and IPv4/IPv6 share", () => {
  afterEach(() => {
    vi.useRealTimers();
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
  });
  const flush = async (ms: number) => act(async () => void (await vi.advanceTimersByTimeAsync(ms)));

  it("formats small and large byte units and covered durations", () => {
    expect(fmtTrafficUsage(undefined)).toBe("—");
    expect(fmtTrafficUsage(-1)).toBe("—");
    expect(fmtTrafficUsage(Number.NaN)).toBe("—");
    expect(fmtTrafficUsage(0)).toBe("0 B");
    expect(fmtTrafficUsage(512)).toBe("512 B");
    expect(fmtTrafficUsage(1_536)).toBe("1.54 KB");
    expect(fmtTrafficUsage(256_400)).toBe("256.4 KB");
    expect(fmtTrafficUsage(12_500_000)).toBe("12.50 MB");
    expect(fmtTrafficUsage(12_500_000_000)).toBe("12.50 GB");
    expect(fmtTrafficUsage(136_400_000_000)).toBe("136.4 GB");
    expect(fmtTrafficUsage(1_250_000_000_000)).toBe("1.25 TB");

    expect(fmtDuration(18)).toBe("18 秒");
    expect(fmtDuration(95)).toBe("1 分 35 秒");
    expect(fmtDuration(15 * 60)).toBe("15 分钟");
    expect(fmtDuration(3 * 3600 + 25 * 60)).toBe("3 小时 25 分");
    expect(fmtDuration(4 * 86400 + 6 * 3600)).toBe("4 天 6 小时");
  });

  it("computes IPv4/IPv6 share without dividing by zero or hiding tiny traffic", () => {
    expect(computeProtoShare(0, 0)).toEqual({ zero: true, v4Label: "—", v6Label: "—", v4Bar: 0, v6Bar: 0 });
    expect(computeProtoShare(1000, 0)).toEqual({ zero: false, v4Label: "100%", v6Label: "0%", v4Bar: 100, v6Bar: 0 });
    expect(computeProtoShare(0, 1000)).toEqual({ zero: false, v4Label: "0%", v6Label: "100%", v4Bar: 0, v6Bar: 100 });
    expect(computeProtoShare(1, 10_000)).toMatchObject({ zero: false, v4Label: "<0.1%", v6Label: ">99.9%" });
    expect(computeProtoShare(9_999, 1)).toMatchObject({ zero: false, v4Label: ">99.9%", v6Label: "<0.1%" });
    expect(computeProtoShare(1, 2)).toMatchObject({ zero: false, v4Label: "33.3%", v6Label: "66.7%" });
  });

  it("excludes counters.ipv4 and counters.ipv6 from download/upload rate totals", () => {
    const a = sampleOf(view(0, { down_domestic: 0, down_foreign: 0, up_domestic: 0, up_foreign: 0, ipv4: 0, ipv6: 0 }));
    const p = rateBetween(
      a,
      view(1, { down_domestic: 125_000, down_foreign: 250_000, up_domestic: 12_500, up_foreign: 12_500, ipv4: 50_000_000, ipv6: 50_000_000 }),
    )!;
    expect(p.v.down_domestic).toBe(1_000_000);
    expect(p.v.down_foreign).toBe(2_000_000);
    expect(p.v.up_domestic).toBe(100_000);
    expect(p.v.up_foreign).toBe(100_000);
    expect(Object.keys(p.v).sort()).toEqual(["down_domestic", "down_foreign", "up_domestic", "up_foreign"]);
  });

  it("formats complete, startup-partial and gapped window coverage visibly", () => {
    const now = Date.parse("2026-12-21T15:00:00Z");
    const liveFull = windowCoverage("live", { since: "2026-12-21T14:59:00Z", until: "2026-12-21T15:00:00Z", covered_sec: 60, complete: true }, now);
    expect(liveFull.text).toContain("最近 60 秒");
    expect(liveFull.text).toContain("自 ");
    expect(liveFull.partial).toBe(false);

    const startup = windowCoverage("24h", { since: "2026-12-21T12:45:00Z", until: "2026-12-21T15:00:00Z", covered_sec: 8100, complete: false }, now);
    expect(startup.text).toContain("未满 24 小时");
    expect(startup.text).toContain("2 小时 15 分");
    expect(startup.partial).toBe(true);

    const gapped = windowCoverage("24h", { since: "2026-12-20T15:00:00Z", until: "2026-12-21T15:00:00Z", covered_sec: 14 * 3600, complete: false }, now);
    expect(gapped.text).toContain("含断档");
    expect(gapped.text).toContain("14 小时");
    expect(gapped.partial).toBe(true);
  });

  it("defaults to 24h, switches live/24h/7d without extra requests, and shows 最近 60 秒 on live", async () => {
    vi.useFakeTimers();
    let n = 0;
    const until = "2026-12-21T15:00:00Z";
    const api = fakeApi({
      "GET /api/traffic": () =>
        view(n++, { down_domestic: n * 100_000, down_foreign: n * 200_000, up_domestic: n * 10_000, up_foreign: n * 10_000, ipv4: n * 200_000, ipv6: n * 120_000 }, {
          windows: {
            live: {
              since: "2026-12-21T14:59:00Z",
              until,
              covered_sec: 60,
              complete: true,
              domestic_bytes: 512,
              foreign_bytes: 1_536,
              proto: { available: true, since: "2026-12-21T14:59:00Z", covered_sec: 60, complete: true, ipv4_bytes: 1_400, ipv6_bytes: 648 },
            },
            "24h": {
              since: "2026-12-20T15:00:00Z",
              until,
              covered_sec: 86400,
              complete: true,
              domestic_bytes: 20_000_000_000,
              foreign_bytes: 60_000_000_000,
              proto: { available: true, since: "2026-12-20T15:00:00Z", covered_sec: 86400, complete: true, ipv4_bytes: 60_000_000_000, ipv6_bytes: 20_000_000_000 },
            },
            "7d": {
              since: "2026-12-14T15:00:00Z",
              until,
              covered_sec: 7 * 86400,
              complete: true,
              domestic_bytes: 250_000_000_000,
              foreign_bytes: 1_000_000_000_000,
              proto: { available: true, since: "2026-12-21T13:00:00Z", covered_sec: 7200, complete: false, ipv4_bytes: 8_000_000_000, ipv6_bytes: 2_000_000_000 },
            },
          },
        }),
    });
    render(<TrafficChart />);
    await flush(0);

    // Default is 24h.
    expect(screen.getByTestId("traffic-win-24h")).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByTestId("traffic-used-total")).toHaveTextContent("80.00 GB");
    expect(screen.getByTestId("traffic-used-domestic")).toHaveTextContent("20.00 GB");
    expect(screen.getByTestId("traffic-used-foreign")).toHaveTextContent("60.00 GB");
    expect(screen.getByTestId("traffic-proto-v4")).toHaveTextContent("75.0%");
    expect(screen.getByTestId("traffic-proto-v4")).toHaveTextContent("60.00 GB");
    expect(screen.getByTestId("traffic-proto-v6")).toHaveTextContent("25.0%");
    expect(screen.getByTestId("traffic-proto-v6")).toHaveTextContent("20.00 GB");
    expect(screen.getByTestId("traffic-proto-bar-v4")).toHaveStyle({ width: "75%" });
    expect(screen.getByTestId("traffic-proto-bar-v6")).toHaveStyle({ width: "25%" });
    expect(screen.getByTestId("traffic-window-meta")).toHaveTextContent(/自 /);

    const callsBeforeSwitch = api.find("GET /api/traffic").length;
    fireEvent.click(screen.getByTestId("traffic-win-live"));
    expect(screen.getByTestId("traffic-win-live")).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByTestId("traffic-window-meta")).toHaveTextContent("最近 60 秒");
    expect(screen.getByTestId("traffic-used-domestic")).toHaveTextContent("512 B");
    expect(screen.getByTestId("traffic-used-foreign")).toHaveTextContent("1.54 KB");
    expect(screen.getByTestId("traffic-used-total")).toHaveTextContent("2.05 KB");

    // 7d has complete usage but partial proto coverage: proto shows its own visible coverage.
    fireEvent.click(screen.getByTestId("traffic-win-7d"));
    expect(screen.getByTestId("traffic-used-total")).toHaveTextContent("1.25 TB");
    expect(screen.getByTestId("traffic-proto-meta")).toHaveTextContent("未满 7 天");
    expect(screen.getByTestId("traffic-proto-meta")).toHaveTextContent("2 小时");
    expect(screen.getByTestId("traffic-proto-v4")).toHaveTextContent("80.0%");
    expect(screen.getByTestId("traffic-proto-v6")).toHaveTextContent("20.0%");

    // Switching windows never issues extra GET /api/traffic requests.
    expect(api.find("GET /api/traffic")).toHaveLength(callsBeforeSwitch);
  });

  it("never masquerades legacy usage_bytes as 24h", async () => {
    vi.useFakeTimers();
    fakeApi({
      "GET /api/traffic": () =>
        view(0, { down_domestic: 100 }, {
          usage_bytes: { domestic: 12_500_000_000, foreign: 25_000_000_000 },
          usage_since: { domestic: "2026-11-01T00:00:00Z" },
        }),
    });
    render(<TrafficChart />);
    await flush(0);
    expect(screen.getByTestId("traffic-summary")).toHaveAttribute("data-mode", "legacy");
    expect(screen.queryByTestId("traffic-window-selector")).toBeNull();
    expect(screen.getByTestId("traffic-window-meta")).toHaveTextContent("旧版接口");
    expect(screen.getByTestId("traffic-used-total")).toHaveTextContent("37.50 GB");
    expect(screen.getByTestId("traffic-used-domestic")).toHaveTextContent("12.50 GB");
    expect(screen.getByTestId("traffic-used-foreign")).toHaveTextContent("25.00 GB");
    expect(screen.getByText(/起始采样/)).toBeVisible();
    expect(screen.getByText("历史累计 · 起点未知")).toBeVisible();
  });

  it("handles zero traffic, missing partial bytes, and proto not_installed / warming_up honestly", async () => {
    vi.useFakeTimers();
    fakeApi({
      "GET /api/traffic": () =>
        view(0, { down_domestic: 0 }, {
          windows: {
            live: {
              since: "2026-12-21T14:59:40Z",
              until: "2026-12-21T15:00:00Z",
              covered_sec: 20,
              complete: false,
              domestic_bytes: 0,
              foreign_bytes: 0,
              proto: { available: true, since: "2026-12-21T14:59:40Z", covered_sec: 20, complete: false, ipv4_bytes: 0, ipv6_bytes: 0 },
            },
            "24h": {
              since: "2026-12-20T15:00:00Z",
              until: "2026-12-21T15:00:00Z",
              covered_sec: 86400,
              complete: true,
              domestic_bytes: 5_000_000,
              // foreign_bytes intentionally omitted: must not fabricate 0 or fake total.
              proto: { available: false, code: "not_installed", covered_sec: 0, complete: false },
            },
            "7d": {
              covered_sec: 0,
              complete: false,
              proto: { available: false, code: "warming_up", covered_sec: 0, complete: false },
            },
          },
        }),
    });
    render(<TrafficChart />);
    await flush(0);

    // 24h: missing foreign_bytes -> foreign & total are dashes, proto says not_installed.
    expect(screen.getByTestId("traffic-used-domestic")).toHaveTextContent("5.00 MB");
    expect(screen.getByTestId("traffic-used-foreign")).toHaveTextContent("—");
    expect(screen.getByTestId("traffic-used-total")).toHaveTextContent("—");
    expect(screen.getByTestId("traffic-usage-partial")).toBeVisible();
    expect(screen.getByTestId("traffic-proto-status")).toHaveTextContent("未安装 IPv4/IPv6 计数器");

    // live: real zero bytes, no NaN%, empty neutral bar.
    fireEvent.click(screen.getByTestId("traffic-win-live"));
    expect(screen.getByTestId("traffic-used-total")).toHaveTextContent("0 B");
    expect(screen.getByTestId("traffic-proto-v4")).toHaveTextContent("—");
    expect(screen.getByTestId("traffic-proto-v4")).toHaveTextContent("0 B");
    expect(screen.getByTestId("traffic-proto-v6")).toHaveTextContent("0 B");
    expect(screen.getByTestId("traffic-proto-meta")).toHaveTextContent("此时段无流量");
    expect(screen.queryByTestId("traffic-proto-bar-v4")).toBeNull();
    expect(screen.queryByTestId("traffic-proto-bar-v6")).toBeNull();

    // 7d: both usage bytes omitted and proto warming up.
    fireEvent.click(screen.getByTestId("traffic-win-7d"));
    expect(screen.getByTestId("traffic-usage-empty")).toHaveTextContent("暂无用量数据");
    expect(screen.getByTestId("traffic-proto-status")).toHaveTextContent("等待下一次采样");
  });

  it("shows waiting state before first response, and marks stale on live vs 24h when requests hang", async () => {
    vi.useFakeTimers();
    let resolveFirst!: (v: TrafficView) => void;
    let call = 0;
    fakeApi({
      "GET /api/traffic": () => {
        call++;
        if (call === 1) return new Promise<TrafficView>((r) => { resolveFirst = r; });
        return new Promise<TrafficView>(() => {});
      },
    });
    render(<TrafficChart />);
    // Waiting state before first response.
    expect(screen.getByTestId("traffic-summary")).toHaveAttribute("data-mode", "waiting");
    expect(screen.getByTestId("traffic-window-meta")).toHaveTextContent("等待数据");
    expect(screen.getByTestId("traffic-proto-status")).toHaveTextContent("等待数据");

    // Resolve first response with valid live + 24h windows.
    await act(async () => {
      resolveFirst(
        view(0, { down_domestic: 1000 }, {
          windows: {
            live: {
              since: "2026-12-21T14:59:00Z",
              until: "2026-12-21T15:00:00Z",
              covered_sec: 60,
              complete: true,
              domestic_bytes: 1_000_000,
              foreign_bytes: 2_000_000,
              proto: { available: true, since: "2026-12-21T14:59:00Z", covered_sec: 60, complete: true, ipv4_bytes: 2_000_000, ipv6_bytes: 1_000_000 },
            },
            "24h": {
              since: "2026-12-20T15:00:00Z",
              until: "2026-12-21T15:00:00Z",
              covered_sec: 86400,
              complete: true,
              domestic_bytes: 10_000_000_000,
              foreign_bytes: 20_000_000_000,
              proto: { available: true, since: "2026-12-20T15:00:00Z", covered_sec: 86400, complete: true, ipv4_bytes: 20_000_000_000, ipv6_bytes: 10_000_000_000 },
            },
          },
        }),
      );
      await Promise.resolve();
    });
    expect(screen.getByTestId("traffic-used-total")).toHaveTextContent("30.00 GB");

    // Second request hangs -> becomes stale.
    await flush(POLL_MS + STALE_MS + 1000);
    expect(screen.getByTestId("traffic-summary")).toHaveAttribute("data-stale", "true");
    expect(screen.getByTestId("traffic-window-meta")).toHaveTextContent("数据已过期");

    // Switching to live while stale dashes live bytes instead of pretending stale 60s is live.
    fireEvent.click(screen.getByTestId("traffic-win-live"));
    expect(screen.getByTestId("traffic-used-total")).toHaveTextContent("—");
    expect(screen.getByTestId("traffic-proto-status")).toHaveTextContent("数据已过期");
  });

  it("handles counter reset and transient read error with windows", async () => {
    vi.useFakeTimers();
    let step = 0;
    fakeApi({
      "GET /api/traffic": () => {
        const cur = step++;
        if (cur === 0) {
          return view(0, { down_domestic: 0 }, {
            windows: {
              live: {
                since: "2026-12-21T14:59:00Z",
                until: "2026-12-21T15:00:00Z",
                covered_sec: 60,
                complete: true,
                domestic_bytes: 500_000,
                foreign_bytes: 500_000,
                proto: { available: true, since: "2026-12-21T14:59:00Z", covered_sec: 60, complete: true, ipv4_bytes: 700_000, ipv6_bytes: 300_000 },
              },
              "24h": {
                since: "2026-12-20T15:00:00Z",
                until: "2026-12-21T15:00:00Z",
                covered_sec: 86400,
                complete: true,
                domestic_bytes: 10_000_000_000,
                foreign_bytes: 15_000_000_000,
                proto: { available: true, since: "2026-12-20T15:00:00Z", covered_sec: 86400, complete: true, ipv4_bytes: 15_000_000_000, ipv6_bytes: 10_000_000_000 },
              },
            },
          });
        }
        if (cur === 1) {
          return view(1, { down_domestic: 10 }, {
            reset: true,
            windows: {
              live: {
                since: "2026-12-21T15:00:01Z",
                until: "2026-12-21T15:00:01Z",
                covered_sec: 0,
                complete: false,
                proto: { available: false, code: "warming_up", covered_sec: 0, complete: false },
              },
              "24h": {
                since: "2026-12-20T15:00:01Z",
                until: "2026-12-21T15:00:01Z",
                covered_sec: 86399,
                complete: false,
                domestic_bytes: 10_000_000_000,
                foreign_bytes: 15_000_000_000,
                proto: { available: true, since: "2026-12-20T15:00:01Z", covered_sec: 86399, complete: false, ipv4_bytes: 15_000_000_000, ipv6_bytes: 10_000_000_000 },
              },
            },
          });
        }
        return { available: false, reset: false, counters: {}, code: "read_failed" };
      },
    });
    render(<TrafficChart />);
    await flush(0);
    expect(screen.getByTestId("traffic-used-total")).toHaveTextContent("25.00 GB");

    // Reset sample updates windows honestly: live is warming up, 24h reflects incomplete coverage.
    await flush(POLL_MS);
    expect(screen.getByTestId("traffic-window-meta")).toHaveTextContent("未满 24 小时");
    fireEvent.click(screen.getByTestId("traffic-win-live"));
    expect(screen.getByTestId("traffic-window-meta")).toHaveTextContent("刚开始统计");
    expect(screen.getByTestId("traffic-proto-status")).toHaveTextContent("等待下一次采样");

    // Transient read error pauses updates and dashes live instead of faking fresh 60s data.
    await flush(POLL_MS);
    expect(screen.getByTestId("traffic-used-total")).toHaveTextContent("—");
    expect(screen.getByTestId("traffic-proto-status")).toHaveTextContent("暂停更新");
    fireEvent.click(screen.getByTestId("traffic-win-24h"));
    expect(screen.getByTestId("traffic-window-meta")).toHaveTextContent("更新暂停");
    expect(screen.getByTestId("traffic-used-total")).toHaveTextContent("25.00 GB");
  });
});
