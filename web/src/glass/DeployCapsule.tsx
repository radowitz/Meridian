// The deploy action as dinggao-ui's liquid glass morphing capsule (MIT,
// (c) 2026 Vane): a glass capsule over its own label that snaps between
// three states with a springy overshoot: 部署 (compact, up arrow), 同步中
// (expanded, a liquid wave filling 0–100 % with the automatic deployment's
// finished steps) and 完成 (compact, a check drawn in and a ring spreading
// out); each morph lifts the capsule and sweeps a specular band across it.
// It is a native button: its accessible name is the action, the state is
// announced in a live region.

import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useOptionalAutoDeployProgress } from "../AutoDeployProgress";
import { MONO_FONT, SANS, animate, clamp, devicePixelRatioCapped, glass, useGlassAvailable, isDark, lerp, onSchemeChange, reducedMotion, roundRect, smootherstep, springQuint, stop } from "./engine";

type Phase = "idle" | "sync" | "done";

export interface DeployCapsuleProps {
  /** The action, e.g. 自动部署. */
  label: string;
  onClick?: () => void;
  disabled?: boolean;
  /** The action is starting or running (shown as syncing even before steps report). */
  loading?: boolean;
  "data-testid"?: string;
}

const H = 38;
const PAD = 22; // below and above: the shadow and the completion ring
const PADX = 10; // sideways: inside the page margin on a phone (12 px)
const MORPH = 0.42; // seconds
const DONE_HOLD = 2.6;

export function DeployCapsule({ label, onClick, disabled, loading, ...rest }: DeployCapsuleProps) {
  const auto = useOptionalAutoDeployProgress();
  const progress = auto?.progress;
  const run = progress?.view?.run;
  const total = run?.steps.length ?? 0;
  const finished = run?.steps.filter((s) => s.phase === "done").length ?? 0;
  const running = progress?.phase === "running" || !!loading;
  const pct = total > 0 ? finished / total : 0;

  // The phase shown: syncing while running, then 完成 for a moment once a run finishes.
  const [phase, setPhase] = useState<Phase>(running ? "sync" : "idle");
  const prevRunning = useRef(running);
  useEffect(() => {
    if (running) setPhase("sync");
    else if (prevRunning.current) {
      setPhase(progress?.phase === "done" ? "done" : "idle");
    }
    prevRunning.current = running;
  }, [running, progress?.phase]);
  useEffect(() => {
    if (phase !== "done") return;
    const t = setTimeout(() => setPhase("idle"), DONE_HOLD * 1000);
    return () => clearTimeout(t);
  }, [phase]);

  const canvas = useRef<HTMLCanvasElement>(null);
  const scene = useRef<HTMLCanvasElement | null>(null);
  const gl = useGlassAvailable();
  const measure = useRef<CanvasRenderingContext2D | null>(null);
  const textW = useCallback((text: string, font: string) => {
    const m = (measure.current ??= document.createElement("canvas").getContext("2d"));
    if (!m) return text.length * 14;
    m.font = font;
    return m.measureText(text).width;
  }, []);
  const labelFont = `600 14px ${SANS}`;
  const compactW = Math.ceil(textW(label, labelFont) + 58);
  const doneW = Math.ceil(textW("完成", labelFont) + 62);
  const syncW = Math.max(compactW + 64, 200);
  const widthOf = (p: Phase) => (p === "sync" ? syncW : p === "done" ? doneW : compactW);

  // Animation state: the width morphs from → to; t since the phase began.
  const a = useRef({ phase, from: widthOf(phase), to: widthOf(phase), t: 99, wave: 0, shown: pct });
  const [boxW, setBoxW] = useState(widthOf(phase));

  const draw = useCallback(() => {
    const c = canvas.current;
    const e = glass();
    if (!c || !e) return;
    const s = a.current;
    const dpr = devicePixelRatioCapped();
    const maxW = Math.max(syncW, compactW, doneW);
    const W = Math.round((maxW + PADX * 2) * dpr);
    const Hh = Math.round((H + PAD * 2) * dpr);
    if (c.width !== W || c.height !== Hh) {
      c.width = W;
      c.height = Hh;
    }
    const sc = (scene.current ??= document.createElement("canvas"));
    if (sc.width !== W || sc.height !== Hh) {
      sc.width = W;
      sc.height = Hh;
    }
    const ctx = sc.getContext("2d")!;
    const dark = isDark();
    const ink = dark ? "#e6edf6" : "#0b0c10";
    const blue = dark ? "#38bdf8" : "#1d4ed8"; // readable over the light wave too
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, Hh);
    // Faded only when it cannot be used; a running deployment stays fully readable.
    const faded = !!disabled && a.current.phase === "idle";
    ctx.globalAlpha = faded ? 0.45 : 1;

    const morph = clamp(s.t / MORPH, 0, 1);
    const halfW = lerp(s.from, s.to, s.t >= MORPH ? 1 : springQuint(morph, 0.08)) / 2;
    const lift = s.t < MORPH ? Math.sin(morph * Math.PI) : 0;
    const sheen = s.t < MORPH ? morph : 0;
    const cx = PADX + halfW; // anchored at the left edge
    const cy = PAD + H / 2;
    const r = H / 2;

    // Spreading ring on completion.
    if (s.phase === "done") {
      const pr = clamp(s.t / 1.1, 0, 1);
      if (pr < 1) {
        const ex = pr * 16;
        roundRect(ctx, cx - halfW - ex, cy - r - ex * 0.55, (halfW + ex) * 2, (r + ex * 0.55) * 2, r + ex * 0.55);
        ctx.strokeStyle = `rgba(56, 189, 248, ${((1 - pr) * 0.55).toFixed(3)})`;
        ctx.lineWidth = 2 * (1 - pr) + 0.5;
        ctx.stroke();
      }
    }

    ctx.save();
    roundRect(ctx, cx - halfW, cy - r, halfW * 2, H, r);
    ctx.fillStyle = dark ? "rgba(17, 22, 34, 0.92)" : "rgba(255, 255, 255, 0.88)";
    ctx.fill();
    ctx.clip();
    if (s.phase === "sync") {
      const fillW = halfW * 2 * s.shown;
      const wg = ctx.createLinearGradient(cx - halfW, 0, cx + halfW, 0);
      wg.addColorStop(0, "rgba(37, 99, 235, 0.20)");
      wg.addColorStop(0.6, "rgba(56, 189, 248, 0.34)");
      wg.addColorStop(1, "rgba(125, 211, 252, 0.48)");
      ctx.beginPath();
      ctx.moveTo(cx - halfW, cy + r);
      ctx.lineTo(cx - halfW, cy - r);
      const edge = cx - halfW + fillW;
      for (let y = cy - r; y <= cy + r; y += 1.5) {
        ctx.lineTo(edge + Math.sin(y / 4 + s.wave * Math.PI * 2 * 4) * 2.2 * Math.sin(clamp(s.shown, 0.04, 0.96) * Math.PI), y);
      }
      ctx.lineTo(cx - halfW, cy + r);
      ctx.closePath();
      ctx.fillStyle = wg;
      ctx.fill();
    }
    ctx.textBaseline = "middle";
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    if (s.phase === "idle") {
      const ix = cx - halfW + 22;
      // The arrow in cobalt: the primary action reads as one on the light stage too.
      ctx.strokeStyle = blue;
      ctx.lineWidth = 1.7;
      ctx.beginPath();
      ctx.moveTo(ix, cy + 5);
      ctx.lineTo(ix, cy - 5);
      ctx.moveTo(ix - 4, cy - 1);
      ctx.lineTo(ix, cy - 5);
      ctx.lineTo(ix + 4, cy - 1);
      ctx.stroke();
      ctx.font = labelFont;
      ctx.fillStyle = ink;
      ctx.textAlign = "left";
      ctx.fillText(label, ix + 12, cy + 0.5);
    } else if (s.phase === "sync") {
      ctx.font = labelFont;
      ctx.fillStyle = ink;
      ctx.textAlign = "left";
      ctx.fillText("同步中", cx - halfW + 20, cy + 0.5);
      ctx.font = `600 13px ${MONO_FONT}`;
      ctx.fillStyle = blue;
      ctx.textAlign = "right";
      ctx.fillText(total > 0 ? `${Math.round(s.shown * 100)}%` : "…", cx + halfW - 18, cy + 0.5);
    } else {
      const k = smootherstep(s.t / 0.5);
      const ix = cx - halfW + 24;
      ctx.strokeStyle = blue;
      ctx.lineWidth = 2;
      ctx.beginPath();
      const p1 = clamp(k * 2, 0, 1);
      const p2 = clamp(k * 2 - 1, 0, 1);
      ctx.moveTo(ix - 5, cy + 0.5);
      ctx.lineTo(lerp(ix - 5, ix - 1, p1), lerp(cy + 0.5, cy + 4.5, p1));
      if (p2 > 0) ctx.lineTo(lerp(ix - 1, ix + 6.5, p2), lerp(cy + 4.5, cy - 4.5, p2));
      ctx.stroke();
      ctx.font = labelFont;
      ctx.fillStyle = ink;
      ctx.textAlign = "left";
      ctx.fillText("完成", ix + 14, cy + 0.5);
    }
    ctx.restore();

    e.render(s, c, sc, true, {
      x: cx,
      y: cy,
      halfW,
      halfH: r,
      scale: (H / 68) * dpr,
      lift,
      sheen,
      // Refraction only in a thin outer band: the label stays sharp.
      rim: 7,
      core: 0,
      spread: 0.02,
      bezel: 0.28,
      fill: dark ? [0.067, 0.086, 0.133] : [1, 1, 1],
      dark,
      shadow: faded ? 0.4 : 1,
    }, dpr);
  }, [syncW, compactW, doneW, disabled, label, labelFont, total]);

  const step = useCallback((dt: number) => {
    const s = a.current;
    s.t += dt;
    s.wave = (s.wave + dt / 6) % 1;
    const target = s.phase === "sync" ? pct : 0;
    s.shown = lerp(s.shown, target, 1 - Math.exp(-6 * dt));
    const w = lerp(s.from, s.to, s.t >= MORPH ? 1 : springQuint(clamp(s.t / MORPH, 0, 1), 0.08));
    setBoxW(Math.round(w));
    draw();
    // Keep running while morphing, while the wave moves and while the ring spreads.
    return s.t < MORPH || s.phase === "sync" || (s.phase === "done" && s.t < 1.2);
  }, [draw, pct]);

  useLayoutEffect(() => {
    const s = a.current;
    if (s.phase !== phase) {
      const w = lerp(s.from, s.to, s.t >= MORPH ? 1 : springQuint(clamp(s.t / MORPH, 0, 1), 0.08));
      s.from = w;
      s.phase = phase;
      s.t = reducedMotion() ? 99 : 0;
    }
    s.to = widthOf(phase);
    if (!gl) {
      setBoxW(s.to);
      return;
    }
    if (reducedMotion()) {
      s.from = s.to;
      s.shown = phase === "sync" ? pct : 0;
      setBoxW(s.to);
      draw();
      return;
    }
    animate(step);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase, pct, gl, step, draw, compactW, syncW, doneW]);

  useEffect(() => {
    if (!gl) return;
    const off = onSchemeChange(draw);
    const s = a.current;
    return () => {
      off();
      stop(step);
      glass()?.forget(s);
    };
  }, [gl, draw, step]);

  const status = phase === "sync" ? (total > 0 ? `同步中 ${Math.round(pct * 100)}%` : "同步中") : phase === "done" ? "完成" : "";
  return (
    <>
    <button
      type="button"
      className={`deploy-capsule deploy-capsule-${phase}${gl ? " has-glass" : ""}`}
      style={{ width: gl ? boxW : undefined, height: H }}
      disabled={disabled || running}
      aria-busy={running || undefined}
      aria-label={label}
      data-testid={rest["data-testid"]}
      onClick={() => onClick?.()}
    >
      {gl ? (
        // Clipped to the capsule's current width (plus its shadow): the canvas is as wide as the widest state.
        <span className="deploy-capsule-glass" style={{ left: -PADX, top: -PAD, width: boxW + PADX * 2, height: H + PAD * 2 }}>
          <canvas ref={canvas} aria-hidden="true" style={{ left: 0, top: 0, width: Math.max(syncW, compactW, doneW) + PADX * 2, height: H + PAD * 2 }} />
        </span>
      ) : (
        <span className="deploy-capsule-text">{phase === "idle" ? label : status}</span>
      )}
    </button>
    {/* Outside the busy button: a live region inside aria-busy may be held back until it clears. */}
    <span className="sr-only" role="status" aria-live="polite">{status}</span>
    </>
  );
}
