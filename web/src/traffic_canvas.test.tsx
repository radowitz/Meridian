import { act, createEvent, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import TrafficChart, { POLL_MS, STALE_MS } from "./TrafficChart";
import { fakeApi } from "./testing";
import type { TrafficView } from "./types";
import { formatAbsolute } from "./ui";

const START = Date.parse("2026-11-17T01:00:00Z");
const LATENCY = 180;
const advance = async (ms: number) => act(async () => void (await vi.advanceTimersByTimeAsync(ms)));

function sample(n: number): TrafficView {
  return {
    available: true, reset: false, read_at: new Date(START + n * POLL_MS).toISOString(),
    counters: {
      down_domestic: { bytes: n * 1_000_000, packets: n },
      down_foreign: { bytes: 0, packets: 0 },
      up_domestic: { bytes: n * 125_000, packets: n },
      up_foreign: { bytes: 0, packets: 0 },
    },
  };
}

function mockCanvas() {
  let rect = new DOMRect(20, 0, 300, 88);
  const bounds = vi.spyOn(HTMLCanvasElement.prototype, "getBoundingClientRect").mockImplementation(() => rect);
  const widthWrites = vi.spyOn(HTMLCanvasElement.prototype, "width", "set");
  const heightWrites = vi.spyOn(HTMLCanvasElement.prototype, "height", "set");
  const palette = {
    light: { "--m-border": "#bbb", "--m-ice": "#258", "--m-ice-line": "#def", "--m-text-2": "#333" },
    dark: { "--m-border": "#333", "--m-ice": "#acf", "--m-ice-line": "#124", "--m-text-2": "#ddd" },
  };
  const computedStyle = window.getComputedStyle;
  const colors = vi.fn((name: keyof typeof palette.light) =>
    palette[document.documentElement.dataset.theme === "dark" ? "dark" : "light"][name]);
  vi.spyOn(window, "getComputedStyle").mockImplementation(el =>
    el instanceof HTMLCanvasElement ? { getPropertyValue: colors } as unknown as CSSStyleDeclaration : computedStyle(el));
  const context = {
    strokeStyle: "",
    beginPath: vi.fn(), clearRect: vi.fn(), closePath: vi.fn(),
    fill: vi.fn(), fillRect: vi.fn(), lineTo: vi.fn(), moveTo: vi.fn(), scale: vi.fn(), setTransform: vi.fn(),
    createLinearGradient: vi.fn(() => ({ addColorStop: vi.fn() })),
    stroke: vi.fn(function (this: { strokeStyle: string }) { strokes.push(this.strokeStyle); }),
  };
  const strokes: string[] = [];
  vi.stubGlobal("CanvasRenderingContext2D", class {});
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(context as unknown as CanvasRenderingContext2D);
  const observers: { disconnect: ReturnType<typeof vi.fn> }[] = [];
  let resize: ResizeObserverCallback;
  vi.stubGlobal("ResizeObserver", class {
    observe() {}
    disconnect = vi.fn();
    constructor(callback: ResizeObserverCallback) {
      resize = callback;
      observers.push(this);
    }
  });
  let resolution = new EventTarget();
  vi.spyOn(window, "matchMedia").mockImplementation(() => {
    resolution = new EventTarget();
    return resolution as MediaQueryList;
  });
  vi.stubGlobal("devicePixelRatio", 1);
  return {
    bounds, widthWrites, heightWrites, strokes, observers, context, colors,
    resize: (el: Element, w: number, h: number) => {
      rect = new DOMRect(rect.x, rect.y, w, h);
      act(() => resize([{ target: el, contentRect: rect } as ResizeObserverEntry], {} as ResizeObserver));
    },
    zoom: (dpr: number) => {
      vi.stubGlobal("devicePixelRatio", dpr);
      act(() => void resolution.dispatchEvent(new Event("change")));
    },
  };
}

function startClock() {
  vi.useFakeTimers();
  vi.setSystemTime(START);
}

function setHidden(hidden: boolean) {
  Object.defineProperty(document, "visibilityState", { configurable: true, value: hidden ? "hidden" : "visible" });
  act(() => void document.dispatchEvent(new Event("visibilitychange")));
}

function pointer(canvas: HTMLElement, event: "pointerMove" | "pointerDown" | "pointerOut", pointerType: string, clientX: number, buttons: number) {
  const pointerEvent = createEvent[event](canvas, { bubbles: true });
  Object.assign(pointerEvent, { pointerType, clientX, buttons });
  fireEvent(canvas, pointerEvent);
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  delete document.documentElement.dataset.theme;
  Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
});

it("draws once per delayed sample without reading or rewriting the canvas size", async () => {
  startClock();
  const chart = mockCanvas();
  let n = 0;
  fakeApi({ "GET /api/traffic": () => new Promise(resolve => setTimeout(() => resolve(sample(n++)), LATENCY)) });
  const { unmount } = render(<TrafficChart />);
  const el = screen.getByRole<HTMLCanvasElement>("img", { name: /上传下载图/ });
  chart.resize(el, 300, 88);
  await advance(POLL_MS * 2 + LATENCY + 30);
  const before = {
    draws: chart.strokes.length / 2, bounds: chart.bounds.mock.calls.length,
    width: chart.widthWrites.mock.calls.length, height: chart.heightWrites.mock.calls.length,
    colors: chart.colors.mock.calls.length,
  };
  for (const poll of [3, 4]) {
    await advance(START + poll * POLL_MS + 40 - Date.now());
    await advance(LATENCY + 30);
  }
  expect({
    draws: chart.strokes.length / 2 - before.draws, bounds: chart.bounds.mock.calls.length - before.bounds,
    width: chart.widthWrites.mock.calls.length - before.width, height: chart.heightWrites.mock.calls.length - before.height,
    observers: chart.observers.length, colors: chart.colors.mock.calls.length - before.colors,
  }).toEqual({ draws: 2, bounds: 0, width: 0, height: 0, observers: 1, colors: 0 });
  const drawn = chart.strokes.length;
  chart.resize(el, 240, 90);
  unmount();
  await advance(30);
  expect(chart.observers[0].disconnect).toHaveBeenCalledTimes(1);
  expect(chart.strokes).toHaveLength(drawn);
});

it("redraws on theme, resize and DPR changes and keeps pointer and keyboard inspection", async () => {
  startClock();
  const chart = mockCanvas();
  let n = 0;
  fakeApi({ "GET /api/traffic": () => sample(n++) });
  render(<TrafficChart />);
  const el = screen.getByRole<HTMLCanvasElement>("img", { name: /上传下载图/ });
  chart.resize(el, 300, 88);
  await advance(0);
  await advance(POLL_MS);
  await advance(POLL_MS);
  await advance(30);
  expect(chart.strokes.slice(-2)).toEqual(["#258", "#333"]);
  expect(chart.context.createLinearGradient).toHaveBeenLastCalledWith(0, 0, 0, 88);

  pointer(el, "pointerMove", "mouse", 320, 0);
  expect(screen.getByText(/下载 8.00 Mbit\/s · 上传 1.00 Mbit\/s/)).toBeVisible();
  pointer(el, "pointerOut", "mouse", 321, 0);
  expect(screen.queryByText(/下载 8.00 Mbit\/s · 上传 1.00 Mbit\/s/)).toBeNull();
  pointer(el, "pointerMove", "touch", 320, 0);
  expect(screen.queryByText(/下载 8.00 Mbit\/s · 上传 1.00 Mbit\/s/)).toBeNull();
  pointer(el, "pointerDown", "touch", 320, 1);
  const inspection = (n: number) => `${formatAbsolute(new Date(START + n * POLL_MS)).slice(11)} · 下载 8.00 Mbit/s · 上传 1.00 Mbit/s`;
  expect(screen.getByText(inspection(2))).toBeVisible();
  fireEvent.keyDown(el, { key: "ArrowLeft" });
  expect(screen.getByText(inspection(1))).toBeVisible();

  document.documentElement.dataset.theme = "dark";
  await act(async () => {});
  await advance(30);
  expect(chart.strokes.slice(-2)).toEqual(["#acf", "#ddd"]);
  expect(chart.context.fillRect).toHaveBeenCalled();

  chart.resize(el, 240, 90);
  chart.zoom(1.5);
  await advance(30);
  expect([el.width, el.height]).toEqual([360, 135]);
  expect(chart.context.clearRect).toHaveBeenLastCalledWith(0, 0, 360, 135);
  expect(chart.context.setTransform).toHaveBeenLastCalledWith(1.5, 0, 0, 1.5, 0, 0);
  expect(chart.context.createLinearGradient).toHaveBeenLastCalledWith(0, 0, 0, 90);
  const draws = chart.strokes.length;
  chart.resize(el, 240, 90);
  await advance(30);
  expect(chart.strokes).toHaveLength(draws);
  chart.zoom(2);
  await advance(30);
  expect([el.width, el.height]).toEqual([480, 180]);
});

it("keeps aging a pending sample, pauses while hidden and resumes with a new baseline", async () => {
  startClock();
  const chart = mockCanvas();
  let n = 0;
  const api = fakeApi({ "GET /api/traffic": () => n < 2 ? sample(n++) : new Promise(() => {}) });
  render(<TrafficChart />);
  const el = screen.getByRole("img", { name: /上传下载图/ });
  chart.resize(el, 300, 88);
  await advance(0);
  await advance(POLL_MS);
  await advance(30);
  const drawn = chart.strokes.length;
  await advance(STALE_MS - 30);
  expect(screen.getByTestId("traffic-chart")).toHaveAttribute("data-state", "live");
  await advance(POLL_MS);
  await advance(30);
  expect(screen.getByTestId("traffic-chart")).toHaveAttribute("data-state", "stale");
  expect(screen.getByTestId("traffic-down-total")).toHaveTextContent("—");
  expect(chart.strokes.length).toBeGreaterThan(drawn);

  setHidden(true);
  await advance(30);
  const paused = chart.strokes.length;
  await advance(STALE_MS + POLL_MS);
  expect(chart.strokes).toHaveLength(paused);
  expect(api.find("GET /api/traffic")).toHaveLength(3);
  expect(screen.getByTestId("traffic-chart")).toHaveAttribute("data-state", "paused");

  api.on("GET /api/traffic", () => sample(n++));
  setHidden(false);
  await advance(0);
  expect(screen.getByTestId("traffic-chart")).toHaveAttribute("data-state", "live");
  expect(screen.getByTestId("traffic-down-total")).toHaveTextContent("—");
  await advance(POLL_MS);
  expect(screen.getByTestId("traffic-down-total")).toHaveTextContent("8.00Mbit/s");
  expect(chart.observers).toHaveLength(1);
});

it("expires the old sample immediately when resuming into a stalled request", async () => {
  startClock();
  mockCanvas();
  const api = fakeApi({ "GET /api/traffic": () => sample(0) });
  render(<TrafficChart />);
  await advance(0);
  expect(screen.getByTestId("traffic-chart")).toHaveAttribute("data-state", "live");
  setHidden(true);
  await advance(STALE_MS + POLL_MS);
  api.on("GET /api/traffic", () => new Promise(() => {}));
  setHidden(false);
  expect(screen.getByTestId("traffic-chart")).toHaveAttribute("data-state", "stale");
});
