import { formatAbsolute } from "./ui";
// Real-time throughput on the overview: polls GET /api/traffic every second
// while the page is visible, turns consecutive counter samples into rates
// (a reset sample is a new baseline, never a rate) and shows the current
// download / upload rates (domestic / foreign), active connections, and
// rolling window usage + IPv4/IPv6 protocol share (live 60s / 24h / 7d).

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { trafficReader } from "./traffic_poll";
import type { TrafficConnections, TrafficKey, TrafficProtoWindow, TrafficView, TrafficWindow, TrafficWindowKey } from "./types";

export const POLL_MS = 1000;
const HISTORY_MS = 60_000;
/** No successful sample for this long: the panel says 过期 instead of 实时. */
export const STALE_MS = 3 * POLL_MS + 1000;

const KEYS: TrafficKey[] = ["down_domestic", "down_foreign", "up_domestic", "up_foreign"];

/** Rates in bit/s; null where the counter is missing in either sample. */
export interface RatePoint {
  t: number;
  v: Record<TrafficKey, number | null>;
}

export interface Sample {
  t: number;
  epoch?: number;
  counters: TrafficView["counters"];
}

/** The sample to keep as baseline, or null when the answer carries no counters. */
export function sampleOf(v: TrafficView): Sample | null {
  if (!v.available || !v.read_at) return null;
  const t = Date.parse(v.read_at);
  return Number.isFinite(t) ? { t, epoch: v.counter_epoch, counters: v.counters } : null;
}

/**
 * The rate between the previous sample and this answer. Null when there is
 * no previous sample, the answer is a reset (new baseline), time did not
 * advance, or every counter went backwards.
 */
export function rateBetween(prev: Sample | null, cur: TrafficView): RatePoint | null {
  const s = sampleOf(cur);
  if (!prev || !s || cur.reset || prev.epoch !== s.epoch) return null;
  const dt = (s.t - prev.t) / 1000;
  if (dt <= 0) return null;
  const v = {} as RatePoint["v"];
  let any = false;
  for (const k of KEYS) {
    const a = prev.counters[k]?.bytes;
    const b = s.counters[k]?.bytes;
    if (a === undefined || b === undefined || b < a) {
      v[k] = null;
      continue;
    }
    v[k] = ((b - a) * 8) / dt;
    any = true;
  }
  return any ? { t: s.t, v } : null;
}

export type Freshness = "live" | "stale" | "paused" | "waiting";
export function freshness(lastOk: number | null, now: number, hidden: boolean): Freshness {
  if (hidden) return "paused";
  if (lastOk === null) return "waiting";
  return now - lastOk > STALE_MS ? "stale" : "live";
}

/** A rate with its unit: kbit/s below 1 Mbit/s, Gbit/s from 1 Gbit/s; null → "—". */
export function fmtRate(bps: number | null | undefined): { n: string; unit: string } {
  if (bps === null || bps === undefined || !Number.isFinite(bps)) return { n: "—", unit: "" };
  const [d, unit] = bps >= 1e9 ? [1e9, "Gbit/s"] : bps >= 1e6 ? [1e6, "Mbit/s"] : [1e3, "kbit/s"];
  const m = bps / d;
  return { n: m >= 100 ? m.toFixed(0) : m >= 10 ? m.toFixed(1) : m.toFixed(2), unit };
}

/** A connection count; unknown (null/absent) is "—", never 0. */
export const fmtCount = (n: number | null | undefined) => (typeof n === "number" ? String(n) : "—");

const clock = (t: number) => formatAbsolute(new Date(t)).slice(11);

function Rate({ id, bps }: { id: string; bps: number | null | undefined }) {
  const r = fmtRate(bps);
  return (
    <span className="ts-val" data-testid={id}>
      <span className="num">{r.n}</span>
      {r.unit ? <span className="ts-unit">{r.unit}</span> : null}
    </span>
  );
}

function Row({ label, kind, children }: { label: string; kind?: "dom" | "for"; children: ReactNode }) {
  return (
    <div className={`ts-row${kind ? ` ${kind}` : ""}`}>
      <span className="ts-label">{label}</span>
      {children}
    </div>
  );
}

export function TrafficStats({ rate, conns }: { rate: RatePoint | null | undefined; conns: TrafficConnections | null | undefined }) {
  const v = rate?.v;
  const ok = !!conns?.available;
  const count = (id: string, n: number | null | undefined) => (
    <span className="ts-val" data-testid={id}>
      <span className="num">{fmtCount(ok ? n : null)}</span>
    </span>
  );
  const sum = (a: number | null | undefined, b: number | null | undefined) => (typeof a === "number" && typeof b === "number" ? a + b : null);
  // Design B: one large reading per box (the total), the split small underneath.
  return (
    <div className="traffic-stats" data-testid="traffic-stats">
      <div className="ts-col" data-testid="ts-down">
        <div className="ts-head">下载</div>
        <div className="ts-main"><Rate id="traffic-down-total" bps={sum(v?.down_domestic, v?.down_foreign)} /></div>
        <div className="ts-sub">
          <Row label="国内" kind="dom"><Rate id="traffic-down-dom" bps={v?.down_domestic} /></Row>
          <Row label="国外" kind="for"><Rate id="traffic-down-for" bps={v?.down_foreign} /></Row>
        </div>
      </div>
      <div className="ts-col" data-testid="ts-up">
        <div className="ts-head">上传</div>
        <div className="ts-main"><Rate id="traffic-up-total" bps={sum(v?.up_domestic, v?.up_foreign)} /></div>
        <div className="ts-sub">
          <Row label="国内" kind="dom"><Rate id="traffic-up-dom" bps={v?.up_domestic} /></Row>
          <Row label="国外" kind="for"><Rate id="traffic-up-for" bps={v?.up_foreign} /></Row>
        </div>
      </div>
      <div className="ts-col" data-testid="ts-conns">
        <div className="ts-head">连接</div>
        <div className="ts-main">{count("traffic-conn-total", conns?.total)}</div>
        {ok && conns!.split ? (
          <div className="ts-sub">
            <Row label="国内" kind="dom">{count("traffic-conn-dom", conns!.domestic)}</Row>
            <Row label="国外" kind="for">{count("traffic-conn-for", conns!.foreign)}</Row>
          </div>
        ) : null}
      </div>
    </div>
  );
}

type TrendPoint = { t: number; down: number | null; up: number | null };
type TrendFrame = { points: TrendPoint[]; now: number; selected: TrendPoint | undefined; step: number };
const EMPTY_TREND: TrendPoint[] = [];

function TrafficTrend({ points, now, sampling = true }: { points: TrendPoint[]; now: number; sampling?: boolean }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const frame = useRef<TrendFrame>();
  const scheduleDraw = useRef<() => void>();
  const max = Math.max(1_000, ...points.flatMap(p => [p.down ?? 0, p.up ?? 0]));
  const magnitude = 10 ** Math.floor(Math.log10(max));
  const step = (max / magnitude <= 2 ? 2 : max / magnitude <= 5 ? 5 : 10) * magnitude;
  const [selectedTime, setSelectedTime] = useState<number>();
  const samples = points.filter(point => point.down !== null || point.up !== null);
  const selected = samples.find(point => point.t === selectedTime);
  const selectAt = (ratio: number) => {
    const target = now - HISTORY_MS * (1 - Math.max(0, Math.min(1, ratio)));
    const point = samples.reduce<TrendPoint | undefined>((best, item) =>
      !best || Math.abs(item.t - target) < Math.abs(best.t - target) ? item : best, undefined);
    setSelectedTime(point && Math.abs(point.t - target) <= POLL_MS * 1.5 ? point.t : undefined);
  };
  useEffect(() => {
    const el = canvas.current;
    if (!el || typeof CanvasRenderingContext2D === "undefined") return;
    const ctx = el.getContext("2d");
    if (!ctx) return;
    let width = 0;
    let height = 0;
    let dpr = window.devicePixelRatio || 1;
    let raf: number | undefined;
    const readColors = () => {
      const css = getComputedStyle(el);
      return {
        border: css.getPropertyValue("--m-border").trim(),
        down: css.getPropertyValue("--m-ice").trim(),
        area: css.getPropertyValue("--m-ice-line").trim(),
        up: css.getPropertyValue("--m-text-2").trim(),
      };
    };
    let colors: ReturnType<typeof readColors> | undefined;
    const draw = () => {
      raf = undefined;
      if (!frame.current || !width || !height) return;
      const { points, now, selected, step } = frame.current;
      const pixelWidth = Math.round(width * dpr);
      const pixelHeight = Math.round(height * dpr);
      if (el.width !== pixelWidth) el.width = pixelWidth;
      if (el.height !== pixelHeight) el.height = pixelHeight;
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, pixelWidth, pixelHeight);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      colors ??= readColors();
      if (selected) {
        const x = 2 + (width - 4) * (1 - (now - selected.t) / HISTORY_MS);
        ctx.fillStyle = colors.border;
        ctx.fillRect(x, 0, 1, height);
      }
      // Design B: download in cold blue with a soft area under it, upload in grey.
      for (const key of ["down", "up"] as const) {
        if (key === "down") {
          const pts = points.filter((p) => p.down !== null);
          if (pts.length > 1) {
            ctx.beginPath();
            pts.forEach((p, i) => {
              const x = 2 + (width - 4) * (1 - (now - p.t) / HISTORY_MS);
              const y = height - 2 - (height - 4) * (p.down as number) / step;
              if (i === 0) ctx.moveTo(x, height - 2);
              ctx.lineTo(x, y);
              if (i === pts.length - 1) ctx.lineTo(x, height - 2);
            });
            ctx.closePath();
            const g = ctx.createLinearGradient(0, 0, 0, height);
            g.addColorStop(0, colors.area);
            g.addColorStop(1, "transparent");
            ctx.fillStyle = g;
            ctx.fill();
          }
        }
        ctx.beginPath();
        ctx.strokeStyle = colors[key];
        ctx.lineWidth = key === "down" ? 2 : 1.5;
        ctx.lineJoin = "round";
        let previousTime: number | undefined;
        for (const point of points) {
          const value = point[key];
          if (value === null) {
            previousTime = undefined;
            continue;
          }
          const x = 2 + (width - 4) * (1 - (now - point.t) / HISTORY_MS);
          const y = height - 2 - (height - 4) * value / step;
          if (previousTime === undefined || point.t - previousTime > 2.5 * POLL_MS) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
          previousTime = point.t;
        }
        ctx.stroke();
      }
    };
    const schedule = () => {
      raf ??= window.requestAnimationFrame(draw);
    };
    scheduleDraw.current = schedule;
    const updateSize = (size: { width: number; height: number }) => {
      if (width === size.width && height === size.height) return;
      ({ width, height } = size);
      schedule();
    };
    const observer = typeof ResizeObserver === "undefined" ? undefined
      : new ResizeObserver(([entry]) => updateSize(entry.contentRect));
    observer?.observe(el);

    let resolution: MediaQueryList | undefined;
    const onResize = () => {
      if (!observer) updateSize(el.getBoundingClientRect());
      const nextDpr = window.devicePixelRatio || 1;
      if (nextDpr === dpr) return;
      dpr = nextDpr;
      watchResolution();
      schedule();
    };
    const watchResolution = () => {
      resolution?.removeEventListener?.("change", onResize);
      resolution = window.matchMedia?.(`(resolution: ${dpr}dppx)`);
      resolution?.addEventListener?.("change", onResize);
    };
    watchResolution();
    window.addEventListener("resize", onResize);
    if (!observer) onResize();

    const theme = new MutationObserver(() => {
      colors = undefined;
      schedule();
    });
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => {
      observer?.disconnect();
      theme.disconnect();
      window.removeEventListener("resize", onResize);
      resolution?.removeEventListener?.("change", onResize);
      if (raf !== undefined) window.cancelAnimationFrame(raf);
      scheduleDraw.current = undefined;
    };
  }, []);

  const drawPoints = samples.length ? points : EMPTY_TREND;
  const drawTime = samples.length ? now : 0;
  useEffect(() => {
    frame.current = { points: drawPoints, now: drawTime, selected, step };
    scheduleDraw.current?.();
  }, [drawPoints, drawTime, selected, step]);

  const top = fmtRate(step);
  return <figure className="traffic-trend" aria-label="最近 60 秒上传和下载速率">
    <div className="traffic-chart-grid">
      <span className="traffic-axis-max">{top.n} {top.unit}</span>
      {sampling && samples.length < 2 ? <span className="traffic-sampling">正在采样最近 60 秒…</span> : null}
      <canvas ref={canvas} tabIndex={0} role="img" aria-label="上传下载图，左右方向键查看采样"
        onPointerMove={event => {
          if (event.pointerType === "touch" && event.buttons === 0) return;
          const rect = event.currentTarget.getBoundingClientRect();
          if (rect.width) selectAt((event.clientX - rect.left) / rect.width);
        }}
        onPointerDown={event => {
          const rect = event.currentTarget.getBoundingClientRect();
          if (rect.width) selectAt((event.clientX - rect.left) / rect.width);
        }}
        onPointerLeave={event => { if (event.pointerType !== "touch") setSelectedTime(undefined); }}
        onKeyDown={event => {
          if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
          event.preventDefault();
          const index = selected ? samples.indexOf(selected) : samples.length;
          const next = Math.max(0, Math.min(samples.length - 1, index + (event.key === "ArrowLeft" ? -1 : 1)));
          setSelectedTime(samples[next]?.t);
        }} />
    </div>
    <figcaption>
      <span>60 秒前</span>
      <span className="traffic-legend"><span className="traffic-down-key">下载</span><span className="traffic-up-key">上传</span></span>
      <span>现在</span>
    </figcaption>
    <div className="traffic-inspect" aria-live="polite">{selected ?
      `${clock(selected.t)} · 下载 ${rateText(selected.down)} · 上传 ${rateText(selected.up)}` : null}</div>
  </figure>;
}

const BYTE_UNITS: [number, string][] = [
  [1e15, "PB"],
  [1e12, "TB"],
  [1e9, "GB"],
  [1e6, "MB"],
  [1e3, "KB"],
];

function isByteCount(n: number | undefined): n is number {
  return typeof n === "number" && Number.isFinite(n) && n >= 0;
}

/** Auto-scaled byte usage (B / KB / MB / GB / TB); absent or invalid → "—". */
export function fmtTrafficUsage(bytes: number | undefined) {
  if (!isByteCount(bytes)) return "—";
  if (bytes === 0) return "0 B";
  if (bytes < 1e3) return `${Math.round(bytes)} B`;
  for (let i = BYTE_UNITS.length - 1; i >= 0; i--) {
    const [scale, unit] = BYTE_UNITS[i];
    const value = bytes / scale;
    if (i === 0 || value < 999.95) {
      return `${value >= 100 ? value.toFixed(1) : value.toFixed(2)} ${unit}`;
    }
  }
  return "—";
}

/** Human-readable covered duration for partial or gapped windows. */
export function fmtDuration(sec: number): string {
  const s = Math.max(0, Math.floor(Number.isFinite(sec) ? sec : 0));
  if (s < 60) return `${s} 秒`;
  if (s < 3600) {
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return m < 10 && rem > 0 ? `${m} 分 ${rem} 秒` : `${m} 分钟`;
  }
  if (s < 86400) {
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    return m > 0 ? `${h} 小时 ${m} 分` : `${h} 小时`;
  }
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  return h > 0 ? `${d} 天 ${h} 小时` : `${d} 天`;
}

export interface ProtoShare {
  zero: boolean;
  v4Label: string;
  v6Label: string;
  v4Bar: number;
  v6Bar: number;
}

/** IPv4 / IPv6 percentage split; denominator is ipv4 + ipv6, never divides by 0. */
export function computeProtoShare(ipv4: number, ipv6: number): ProtoShare {
  const total = ipv4 + ipv6;
  if (!Number.isFinite(total) || total <= 0) {
    return { zero: true, v4Label: "—", v6Label: "—", v4Bar: 0, v6Bar: 0 };
  }
  if (ipv4 === 0) return { zero: false, v4Label: "0%", v6Label: "100%", v4Bar: 0, v6Bar: 100 };
  if (ipv6 === 0) return { zero: false, v4Label: "100%", v6Label: "0%", v4Bar: 100, v6Bar: 0 };
  const raw4 = (ipv4 / total) * 100;
  const raw6 = (ipv6 / total) * 100;
  if (raw4 < 0.1) return { zero: false, v4Label: "<0.1%", v6Label: ">99.9%", v4Bar: raw4, v6Bar: raw6 };
  if (raw6 < 0.1) return { zero: false, v4Label: ">99.9%", v6Label: "<0.1%", v4Bar: raw4, v6Bar: raw6 };
  const r4 = Math.round(raw4 * 10) / 10;
  const r6 = Math.round((100 - r4) * 10) / 10;
  return { zero: false, v4Label: `${r4.toFixed(1)}%`, v6Label: `${r6.toFixed(1)}%`, v4Bar: raw4, v6Bar: raw6 };
}

const WINDOW_TABS: { key: TrafficWindowKey; label: string; target: string; gapTolerance: number }[] = [
  { key: "live", label: "实时", target: "60 秒", gapTolerance: 10 },
  { key: "24h", label: "24 小时", target: "24 小时", gapTolerance: 120 },
  { key: "7d", label: "7 天", target: "7 天", gapTolerance: 300 },
];

const PROTO_CODE_TEXT: Record<string, string> = {
  not_installed: "未安装 IPv4/IPv6 计数器",
  warming_up: "等待下一次采样",
  agent_unavailable: "宿主通道不可用",
  read_failed: "读取失败",
};

function protoCodeText(code?: string): string {
  return (code && PROTO_CODE_TEXT[code]) || "暂不可用";
}

function fmtSinceShort(iso: string | undefined, key: TrafficWindowKey, nowMs: number): { short: string; full: string } | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return null;
  const d = new Date(t);
  const full = formatAbsolute(d);
  const ref = new Date(nowMs);
  if (key === "live") {
    const sameDay = d.getFullYear() === ref.getFullYear() && d.getMonth() === ref.getMonth() && d.getDate() === ref.getDate();
    return { short: sameDay ? full.slice(11) : full.slice(5), full };
  }
  const sameYear = d.getFullYear() === ref.getFullYear();
  return { short: sameYear ? full.slice(5, 16) : full.slice(0, 16), full };
}

export function windowCoverage(
  key: TrafficWindowKey,
  info: { since?: string; until?: string; covered_sec: number; complete: boolean },
  nowMs: number,
  opts?: { omitLivePrefix?: boolean },
): { text: string; partial: boolean; title?: string } {
  const meta = WINDOW_TABS.find((item) => item.key === key)!;
  const sinceFmt = fmtSinceShort(info.since, key, nowMs);
  const sinceMs = info.since ? Date.parse(info.since) : Number.NaN;
  const untilMs = info.until ? Date.parse(info.until) : Number.NaN;
  const spanSec = Number.isFinite(sinceMs) && Number.isFinite(untilMs) && untilMs >= sinceMs ? (untilMs - sinceMs) / 1000 : Number.NaN;
  const covered = Number.isFinite(info.covered_sec) && info.covered_sec >= 0 ? info.covered_sec : 0;
  const hasGap = !info.complete && Number.isFinite(spanSec) && spanSec - covered >= meta.gapTolerance;
  const prefix = key === "live" && !opts?.omitLivePrefix ? "最近 60 秒 · " : "";
  const title = sinceFmt
    ? `起始 ${sinceFmt.full}${Number.isFinite(untilMs) ? ` · 截至 ${formatAbsolute(new Date(untilMs))}` : ""}`
    : undefined;

  if (info.complete) {
    const text = sinceFmt ? `${prefix}自 ${sinceFmt.short} 起` : key === "live" ? "最近 60 秒" : `完整 ${meta.target}`;
    return { text, partial: false, title };
  }
  if (covered <= 0) {
    return { text: `${prefix}未满 ${meta.target} · 刚开始统计${sinceFmt ? `（自 ${sinceFmt.short}）` : ""}`, partial: true, title };
  }
  if (hasGap) {
    return { text: `${prefix}含断档 · 已覆盖 ${fmtDuration(covered)}${sinceFmt ? `（自 ${sinceFmt.short}）` : ""}`, partial: true, title };
  }
  return { text: `${prefix}未满 ${meta.target} · 已覆盖 ${fmtDuration(covered)}${sinceFmt ? `（自 ${sinceFmt.short}）` : ""}`, partial: true, title };
}

function protoCoverageDiffers(win: TrafficWindow, proto: TrafficProtoWindow): boolean {
  if (proto.complete !== win.complete) return true;
  if (!proto.complete && Math.abs((proto.covered_sec ?? 0) - (win.covered_sec ?? 0)) >= 5) return true;
  if (proto.since && proto.since !== win.since) return true;
  return false;
}

function rateText(value: number | null) {
  const { n, unit } = fmtRate(value);
  return unit ? `${n} ${unit}` : n;
}

function WindowSelector({ value, onChange }: { value: TrafficWindowKey; onChange: (k: TrafficWindowKey) => void }) {
  return (
    <div className="seg traffic-window-seg" role="group" aria-label="统计时段" data-testid="traffic-window-selector">
      {WINDOW_TABS.map((tab) => (
        <button
          key={tab.key}
          type="button"
          className="seg-item"
          aria-pressed={value === tab.key}
          data-testid={`traffic-win-${tab.key}`}
          onClick={() => onChange(tab.key)}
        >
          {tab.label}
        </button>
      ))}
    </div>
  );
}

interface TrafficSummaryProps {
  windowKey: TrafficWindowKey;
  onWindowKey: (k: TrafficWindowKey) => void;
  windows: TrafficView["windows"] | undefined;
  hasResponse: boolean;
  usage: TrafficView["usage_bytes"];
  since?: TrafficView["usage_since"];
  fresh: Freshness;
  down: { code: string; message?: string } | null;
  lastOk: number | null;
  now: number;
}

function TrafficSummary({ windowKey, onWindowKey, windows, hasResponse, usage, since, fresh, down, lastOk, now }: TrafficSummaryProps) {
  const hasLegacyUsage = isByteCount(usage?.domestic) || isByteCount(usage?.foreign);
  const staleOrDown = fresh === "stale" || !!down;

  // Legacy backend without `windows`: never masquerade cumulative totals as 24h.
  if (hasResponse && windows === undefined) {
    if (!hasLegacyUsage) {
      return (
        <div className="traffic-summary" data-testid="traffic-summary" data-mode="legacy-empty">
          <div className="traffic-empty-note" data-testid="traffic-usage-empty">
            暂无时段用量与 IPv4/IPv6 占比
          </div>
        </div>
      );
    }
    const legacyTotal = isByteCount(usage?.domestic) && isByteCount(usage?.foreign) ? usage!.domestic! + usage!.foreign! : undefined;
    const statusSuffix = fresh === "stale" ? " · 数据已过期" : down ? " · 更新暂停" : "";
    return (
      <div className={`traffic-summary${staleOrDown ? " is-stale" : ""}`} data-testid="traffic-summary" data-mode="legacy">
        <div className="traffic-summary-head">
          <span className="traffic-summary-title">累计已用</span>
        </div>
        <span className="traffic-window-meta" data-testid="traffic-window-meta">
          {`旧版接口 · 暂无分时段与 IPv4/IPv6 占比${statusSuffix}`}
        </span>
        <dl className="traffic-usage" aria-label="累计已用流量">
          <div>
            <dt>总用量</dt>
            <dd className="num" data-testid="traffic-used-total">{fmtTrafficUsage(legacyTotal)}</dd>
          </div>
          {(["domestic", "foreign"] as const).map((region) => (
            <div key={region}>
              <dt>{region === "domestic" ? "国内已用" : "国外已用"}</dt>
              <dd className="num" data-testid={`traffic-used-${region}`}>{fmtTrafficUsage(usage?.[region])}</dd>
              {isByteCount(usage?.[region]) ? (
                <small>{since?.[region] ? `起始采样 ${formatAbsolute(new Date(since[region]!))}` : "历史累计 · 起点未知"}</small>
              ) : null}
            </div>
          ))}
        </dl>
      </div>
    );
  }

  // Initial waiting state before first response.
  if (!hasResponse && !down) {
    return (
      <div className="traffic-summary" data-testid="traffic-summary" data-mode="waiting">
        <div className="traffic-summary-head">
          <span className="traffic-summary-title">已用流量与协议占比</span>
          <WindowSelector value={windowKey} onChange={onWindowKey} />
        </div>
        <span className="traffic-window-meta" data-testid="traffic-window-meta">
          {windowKey === "live" ? "最近 60 秒 · 等待数据" : "等待数据"}
        </span>
        <dl className="traffic-usage" aria-label="时段已用流量">
          <div><dt>总用量</dt><dd className="num" data-testid="traffic-used-total">—</dd></div>
          <div><dt>国内</dt><dd className="num" data-testid="traffic-used-domestic">—</dd></div>
          <div><dt>国外</dt><dd className="num" data-testid="traffic-used-foreign">—</dd></div>
        </dl>
        <div className="traffic-proto" data-testid="traffic-proto">
          <div className="traffic-proto-head"><span className="traffic-proto-title">IPv4 / IPv6 占比</span></div>
          <div className="traffic-proto-bar" data-testid="traffic-proto-bar" aria-hidden="true" />
          <span className="traffic-proto-status" data-testid="traffic-proto-status">等待数据</span>
        </div>
      </div>
    );
  }

  const win = windows?.[windowKey];
  const liveInvalid = windowKey === "live" && staleOrDown;
  const cov = win ? windowCoverage(windowKey, win, now) : null;
  const stalePrefix = fresh === "stale"
    ? `数据已过期${lastOk ? `（更新于 ${clock(lastOk)}）` : ""}`
    : down
      ? `${down.code === "not_installed" ? "计数器未安装" : "更新暂停"}${lastOk ? `（更新于 ${clock(lastOk)}）` : ""}`
      : "";

  let metaText: string;
  let metaPartial = false;
  if (liveInvalid) {
    metaText = `最近 60 秒 · ${stalePrefix}`;
    metaPartial = true;
  } else if (!win) {
    metaText = windowKey === "live" ? "最近 60 秒 · 等待下一次采样" : "暂无该时段数据";
  } else if (stalePrefix) {
    metaText = `${stalePrefix} · ${cov!.text}`;
    metaPartial = cov!.partial;
  } else {
    metaText = cov!.text;
    metaPartial = cov!.partial;
  }

  const hasDom = !liveInvalid && isByteCount(win?.domestic_bytes);
  const hasFor = !liveInvalid && isByteCount(win?.foreign_bytes);
  const totalBytes = hasDom && hasFor ? win!.domestic_bytes! + win!.foreign_bytes! : undefined;
  const usageMissingAll = !liveInvalid && !!win && !hasDom && !hasFor;
  const usagePartial = !liveInvalid && !!win && hasDom !== hasFor;

  const proto = win?.proto;
  const protoHasBytes = !liveInvalid && !!proto?.available && isByteCount(proto.ipv4_bytes) && isByteCount(proto.ipv6_bytes);
  const share = protoHasBytes ? computeProtoShare(proto!.ipv4_bytes!, proto!.ipv6_bytes!) : null;
  const protoNeedsOwnMeta = !liveInvalid && !!win && !!proto?.available && (protoCoverageDiffers(win, proto) || usageMissingAll);
  const protoCov = protoNeedsOwnMeta
    ? windowCoverage(windowKey, { since: proto!.since, until: win!.until, covered_sec: proto!.covered_sec, complete: proto!.complete }, now, { omitLivePrefix: true })
    : null;

  let protoStatus: string | null = null;
  if (liveInvalid) {
    protoStatus = fresh === "stale" ? "数据已过期" : "暂停更新";
  } else if (!win) {
    protoStatus = windowKey === "live" ? "等待下一次采样" : "暂无该时段数据";
  } else if (!proto || !proto.available) {
    protoStatus = protoCodeText(proto?.code);
  } else if (!protoHasBytes) {
    protoStatus = "协议字节数据不完整";
  }

  return (
    <div
      className={`traffic-summary${staleOrDown ? " is-stale" : ""}`}
      data-testid="traffic-summary"
      data-mode="windows"
      data-window={windowKey}
      data-stale={staleOrDown ? "true" : "false"}
    >
      <div className="traffic-summary-head">
        <span className="traffic-summary-title">已用流量与协议占比</span>
        <WindowSelector value={windowKey} onChange={onWindowKey} />
      </div>
      <span
        className={`traffic-window-meta${metaPartial ? " is-partial" : ""}${staleOrDown ? " is-stale" : ""}`}
        data-testid="traffic-window-meta"
        title={cov?.title}
      >
        {metaText}
      </span>

      {usageMissingAll ? (
        <div className="traffic-empty-note" data-testid="traffic-usage-empty">
          该时段暂无用量数据
        </div>
      ) : (
        <>
          <dl className="traffic-usage" aria-label="时段已用流量">
            <div>
              <dt>总用量</dt>
              <dd className="num" data-testid="traffic-used-total">{fmtTrafficUsage(totalBytes)}</dd>
            </div>
            <div>
              <dt>国内</dt>
              <dd className="num" data-testid="traffic-used-domestic">{fmtTrafficUsage(hasDom ? win!.domestic_bytes : undefined)}</dd>
            </div>
            <div>
              <dt>国外</dt>
              <dd className="num" data-testid="traffic-used-foreign">{fmtTrafficUsage(hasFor ? win!.foreign_bytes : undefined)}</dd>
            </div>
          </dl>
          {usagePartial ? (
            <span className="traffic-usage-note" data-testid="traffic-usage-partial">
              部分方向缺失，总用量暂不可用
            </span>
          ) : null}
        </>
      )}

      <div className="traffic-proto" data-testid="traffic-proto">
        <div className="traffic-proto-head">
          <span className="traffic-proto-title">IPv4 / IPv6 占比</span>
          {protoCov ? (
            <span className={`traffic-proto-meta${protoCov.partial ? " is-partial" : ""}`} data-testid="traffic-proto-meta" title={protoCov.title}>
              {`协议：${protoCov.text}`}
            </span>
          ) : share?.zero ? (
            <span className="traffic-proto-meta" data-testid="traffic-proto-meta">此时段无流量</span>
          ) : null}
        </div>

        {share ? (
          <>
            <div
              className="traffic-proto-bar"
              data-testid="traffic-proto-bar"
              role="img"
              aria-label={share.zero ? "此时段无 IPv4 与 IPv6 流量" : `IPv4 ${share.v4Label}，IPv6 ${share.v6Label}`}
            >
              {!share.zero && proto!.ipv4_bytes! > 0 ? (
                <span className="traffic-proto-seg is-v4" data-testid="traffic-proto-bar-v4" style={{ width: `${share.v4Bar}%` }} />
              ) : null}
              {!share.zero && proto!.ipv6_bytes! > 0 ? (
                <span className="traffic-proto-seg is-v6" data-testid="traffic-proto-bar-v6" style={{ width: `${share.v6Bar}%` }} />
              ) : null}
            </div>
            <div className="traffic-proto-split">
              <span className="traffic-proto-item" data-testid="traffic-proto-v4">
                <span className="traffic-proto-dot is-v4" aria-hidden="true" />
                <span className="traffic-proto-label">IPv4</span>
                <span className="traffic-proto-pct num">{share.v4Label}</span>
                <span className="traffic-proto-bytes num">{fmtTrafficUsage(proto!.ipv4_bytes)}</span>
              </span>
              <span className="traffic-proto-item" data-testid="traffic-proto-v6">
                <span className="traffic-proto-dot is-v6" aria-hidden="true" />
                <span className="traffic-proto-label">IPv6</span>
                <span className="traffic-proto-pct num">{share.v6Label}</span>
                <span className="traffic-proto-bytes num">{fmtTrafficUsage(proto!.ipv6_bytes)}</span>
              </span>
            </div>
            {share.zero && protoCov ? (
              <span className="traffic-proto-status" data-testid="traffic-proto-status">此时段无流量</span>
            ) : null}
          </>
        ) : (
          <>
            <div className="traffic-proto-bar" data-testid="traffic-proto-bar" aria-hidden="true" />
            <span className="traffic-proto-status" data-testid="traffic-proto-status">{protoStatus}</span>
          </>
        )}
      </div>
    </div>
  );
}

const QUIET: Record<string, string> = {
  not_installed: "网速：数据面还没装计数器",
  agent_unavailable: "网速：宿主通道不可用",
  read_failed: "网速：读取失败",
};

export default function TrafficChart() {
  const [last, setLast] = useState<RatePoint | null>(null);
  const [history, setHistory] = useState<RatePoint[]>([]);
  const [usage, setUsage] = useState<TrafficView["usage_bytes"]>();
  const [since, setSince] = useState<TrafficView["usage_since"]>();
  const [windows, setWindows] = useState<TrafficView["windows"] | undefined>(undefined);
  const [hasResponse, setHasResponse] = useState(false);
  const [windowKey, setWindowKey] = useState<TrafficWindowKey>("24h");
  const [conns, setConns] = useState<TrafficConnections | null>(null);
  const [down, setDown] = useState<{ code: string; message?: string } | null>(null);
  const [lastOk, setLastOk] = useState<number | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [hidden, setHidden] = useState(() => typeof document !== "undefined" && document.visibilityState === "hidden");
  const prev = useRef<Sample | null>(null);

  useEffect(() => {
    const onVis = () => {
      const paused = document.visibilityState === "hidden";
      if (!paused) setNow(Date.now());
      setHidden(paused);
    };
    document.addEventListener("visibilitychange", onVis);
    return () => document.removeEventListener("visibilitychange", onVis);
  }, []);

  useEffect(() => {
    if (hidden) return;
    // After a pause the old baseline would average over the hidden time: start over.
    prev.current = null;
    setLast(null);
    let stop = false;
    // Poll results advance the timeline. The backup clock takes over if a result
    // misses the normal cadence, so stalled requests still age and go 过期.
    const advanceClock = () => {
      setNow(Date.now());
      clockTimer = setTimeout(advanceClock, POLL_MS);
    };
    let clockTimer = setTimeout(advanceClock, 2 * POLL_MS);
    const recordResponseTime = (t: number) => {
      setNow(t);
      clearTimeout(clockTimer);
      clockTimer = setTimeout(advanceClock, 2 * POLL_MS);
    };
    let timer: ReturnType<typeof setTimeout> | undefined;
    const ctl = new AbortController();
    const read = trafficReader(ctl.signal);
    const tick = async () => {
      const startedAt = Date.now();
      try {
        const v = await read();
        if (stop) return;
        const t = Date.now();
        recordResponseTime(t);
        setHasResponse(true);
        setConns(v.connections ?? null);
        if (v.windows !== undefined) setWindows(v.windows);
        else if (v.available) setWindows(undefined);
        if (v.usage_bytes) { setUsage(v.usage_bytes); setSince(v.usage_since); }
        if (!v.available) {
          setDown({ code: v.code ?? "read_failed", message: v.message });
          prev.current = null;
          setLast(null);
          if (v.connections?.available) setLastOk(t);
        } else {
          setDown(null);
          const sample = sampleOf(v);
          if (sample && prev.current && sample.t === prev.current.t) return;
          const p = rateBetween(prev.current, v);
          prev.current = sample;
          // Rates use the gateway's read_at; freshness uses this browser's clock (no skew).
          // No valid rate (reset, missing counters, first sample): show —, never an old rate.
          setLast(p);
          setHistory(points => {
            const recent = points.filter(point => t - point.t <= HISTORY_MS).slice(-60);
            if (p) return [...recent, { ...p, t }];
            if (recent.length) return [...recent, { t, v: { down_domestic: null, down_foreign: null, up_domestic: null, up_foreign: null } }];
            return recent;
          });
          setLastOk(t);
        }
      } catch {
        if (stop) return;
        setDown({ code: "read_failed" });
        setConns(null);
        prev.current = null;
        setLast(null);
        recordResponseTime(Date.now());
      } finally {
        if (!stop) timer = setTimeout(() => void tick(), Math.max(0, POLL_MS - (Date.now() - startedAt)));
      }
    };
    void tick();
    return () => {
      stop = true;
      ctl.abort();
      clearTimeout(clockTimer);
      if (timer) clearTimeout(timer);
    };
  }, [hidden]);

  const trend = useMemo(() => history.filter(point => now - point.t <= HISTORY_MS).map(({ t, v }) => {
    const total = (a: number | null, b: number | null) => a === null || b === null ? null : a + b;
    return { t, down: total(v.down_domestic, v.down_foreign), up: total(v.up_domestic, v.up_foreign) };
  }), [history, now]);
  const f = freshness(lastOk, now, hidden);
  const hasAnySummary = windows !== undefined || isByteCount(usage?.domestic) || isByteCount(usage?.foreign);
  if (down && !last && !conns?.available && !trend.length) {
    return (
      <div className="traffic-quiet" data-testid="traffic-chart" data-state="unavailable" title={down.message}>
        {QUIET[down.code] ?? "网速：读不到"}
        {hasAnySummary ? (
          <TrafficSummary
            windowKey={windowKey}
            onWindowKey={setWindowKey}
            windows={windows}
            hasResponse={hasResponse}
            usage={usage}
            since={since}
            fresh={f}
            down={down}
            lastOk={lastOk}
            now={now}
          />
        ) : null}
      </div>
    );
  }
  const cur = f === "live" ? last : null;
  const status =
    f === "live" ? `实时 · ${clock(lastOk!)}` : f === "paused" ? "数据暂停" : f === "stale" ? `数据暂停 · 数据已过期 · 更新于 ${clock(lastOk!)}` : "等待数据";
  return (
    <section className="traffic" data-testid="traffic-chart" data-state={down ? "unavailable" : f} aria-label="网速">
      <div className="traffic-head">
        <span className="traffic-title">网速</span>
        <span className="muted" data-testid="traffic-freshness">
          {down ? "数据暂停" : status}
          {down ? ` · ${QUIET[down.code] ?? "读不到"}` : ""}
        </span>
      </div>
      {/* Always drawn (grid and baseline while the first samples come in). */}
      <TrafficTrend points={trend} now={now} sampling={!down && (f === "live" || f === "waiting")} />
      <TrafficSummary
        windowKey={windowKey}
        onWindowKey={setWindowKey}
        windows={windows}
        hasResponse={hasResponse}
        usage={usage}
        since={since}
        fresh={f}
        down={down}
        lastOk={lastOk}
        now={now}
      />
      <TrafficStats rate={cur} conns={f === "live" ? conns : null} />
    </section>
  );
}
