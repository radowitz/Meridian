import { ClockCircleOutlined } from "@ant-design/icons";
import { Tooltip, Typography, type TooltipProps } from "antd";
import { useEffect, useState, useSyncExternalStore, type ReactNode } from "react";

function pad(n: number) {
  return n < 10 ? `0${n}` : String(n);
}

export function formatAbsolute(d: Date) {
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatRelative(d: Date, now = new Date()) {
  const s = Math.round((now.getTime() - d.getTime()) / 1000);
  const future = s < 0;
  const a = Math.abs(s);
  let t: string;
  if (a < 45) t = "刚刚";
  else if (a < 3600) t = `${Math.round(a / 60)} 分钟`;
  else if (a < 86400) t = `${Math.round(a / 3600)} 小时`;
  else if (a < 86400 * 30) t = `${Math.round(a / 86400)} 天`;
  else return formatAbsolute(d).slice(0, 10);
  if (t === "刚刚") return t;
  return future ? `${t}后` : `${t}前`;
}

// One shared 30-second clock for every relative time on screen, so "刚刚"
// becomes "5 分钟前" while the page stays open. Runs only while something shows a time.
const clockSubs = new Set<() => void>();
let clockTimer: ReturnType<typeof setInterval> | undefined;
let clockNow = /* @__PURE__ */ Date.now();
function subscribeClock(cb: () => void) {
  clockSubs.add(cb);
  if (!clockTimer)
    clockTimer = setInterval(() => {
      clockNow = Date.now();
      clockSubs.forEach((f) => f());
    }, 30_000);
  return () => {
    clockSubs.delete(cb);
    if (clockSubs.size === 0 && clockTimer) {
      clearInterval(clockTimer);
      clockTimer = undefined;
    }
  };
}
function useClock() {
  return useSyncExternalStore(subscribeClock, () => clockNow);
}

/** Relative time, absolute time on hover. Empty / zero times render "—". */
export function TimeText({ value, empty = "—" }: { value: string | null | undefined; empty?: ReactNode }) {
  useClock();
  if (!value || value.startsWith("0001-")) return <Typography.Text type="secondary">{empty}</Typography.Text>;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return <span>{value}</span>;
  return (
    // The exact time on tap too (a phone checks a log time against an incident).
    <Tip title={formatAbsolute(d)}>
      <span className="time-text">
        <ClockCircleOutlined style={{ marginRight: 4, opacity: 0.6 }} />
        {formatRelative(d)}
      </span>
    </Tip>
  );
}

/**
 * Tooltip that a phone can open: hover with a mouse, a tap on a touch screen
 * (no hover there; a reason must stay reachable). Same props as antd Tooltip.
 */
export function Tip(props: TooltipProps) {
  const touch = useMediaQuery("(hover: none)");
  return <Tooltip trigger={touch ? ["click"] : ["hover"]} {...props} />;
}

/** Whether a media query matches now; follows changes. False where matchMedia is missing. */
export function useMediaQuery(query: string): boolean {
  const get = () => (typeof window !== "undefined" && typeof window.matchMedia === "function" ? !!window.matchMedia(query)?.matches : false);
  const [match, setMatch] = useState(get);
  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia(query);
    if (!mq) return;
    const on = () => setMatch(!!mq.matches);
    on();
    mq.addEventListener?.("change", on);
    return () => mq.removeEventListener?.("change", on);
  }, [query]);
  return match;
}

export const BREAKPOINTS = { desktopXL: 1440, desktop: 1280, laptop: 1024, tablet: 768, phone: 390 } as const;
