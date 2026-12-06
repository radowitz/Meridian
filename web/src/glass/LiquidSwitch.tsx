// The panel's switch: a native switch button drawn as dinggao-ui's liquid
// glass fluid toggle (MIT, (c) 2026 Vane): a recessed ceramic track with
// hairline ticks and a cobalt-to-sky fill, under a glass thumb that
// stretches with its speed (+24 %) and lifts while it travels. Same props as
// the antd Switch it replaces (checked / defaultChecked / onChange(checked,
// event) / disabled / loading / size / id / aria-label), so a Form.Item with
// valuePropName="checked" drives it unchanged.

import { useCallback, useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type MouseEvent } from "react";
import { animate, clamp, damp, devicePixelRatioCapped, glass, useGlassAvailable, isDark, lerp, onSchemeChange, reducedMotion, roundRect, stop } from "./engine";

export interface LiquidSwitchProps {
  checked?: boolean;
  defaultChecked?: boolean;
  onChange?: (checked: boolean, event: MouseEvent<HTMLButtonElement>) => void;
  onClick?: (checked: boolean, event: MouseEvent<HTMLButtonElement>) => void;
  disabled?: boolean;
  loading?: boolean;
  size?: "small" | "default";
  id?: string;
  className?: string;
  title?: string;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  "data-testid"?: string;
}

const SIZES = { default: { w: 46, h: 26 }, small: { w: 36, h: 20 } } as const;
const PAD = 6; // room for the thumb's shadow

export function LiquidSwitch(props: LiquidSwitchProps) {
  const { checked: controlled, defaultChecked, onChange, onClick, disabled, loading, size = "default", id, className, title } = props;
  const [own, setOwn] = useState(!!defaultChecked);
  const checked = controlled ?? own;
  const { w, h } = SIZES[size];
  const canvas = useRef<HTMLCanvasElement>(null);
  const anim = useRef({ val: checked ? 1 : 0, vel: 0, target: checked ? 1 : 0 });
  const scene = useRef<HTMLCanvasElement | null>(null);
  const gl = useGlassAvailable();

  const draw = useCallback(() => {
    const c = canvas.current;
    const e = glass();
    if (!c || !e) return;
    const dpr = devicePixelRatioCapped();
    const W = Math.round((w + PAD * 2) * dpr);
    const H = Math.round((h + PAD * 2) * dpr);
    if (c.width !== W || c.height !== H) {
      c.width = W;
      c.height = H;
    }
    const s = (scene.current ??= document.createElement("canvas"));
    if (s.width !== W || s.height !== H) {
      s.width = W;
      s.height = H;
    }
    const ctx = s.getContext("2d")!;
    const dark = isDark();
    const { val, vel } = anim.current;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    ctx.globalAlpha = disabled ? 0.45 : 1;
    const x = PAD;
    const y = PAD;
    const r = h / 2;
    // Recessed track.
    ctx.save();
    roundRect(ctx, x, y, w, h, r);
    const tg = ctx.createLinearGradient(0, y, 0, y + h);
    if (dark) {
      tg.addColorStop(0, "#141a26");
      tg.addColorStop(1, "#1b2231");
    } else {
      // Darker than a white card so an off switch still reads as a control.
      tg.addColorStop(0, "#d6dde8");
      tg.addColorStop(0.45, "#dfe5ee");
      tg.addColorStop(1, "#e6ebf3");
    }
    ctx.fillStyle = tg;
    ctx.fill();
    ctx.clip();
    if (val > 0.005) {
      roundRect(ctx, x, y, lerp(h, w, val), h, r);
      const ag = ctx.createLinearGradient(x, 0, x + w, 0);
      if (size === "small") {
        // Row switches (a column of them in a list): a quieter cold blue.
        ag.addColorStop(0, dark ? "#1f5a86" : "#7eaef0");
        ag.addColorStop(1, dark ? "#2a7bb0" : "#9cc5f6");
      } else {
        ag.addColorStop(0, "#2563eb");
        ag.addColorStop(0.58, "#3b82f6");
        ag.addColorStop(1, "#38bdf8");
      }
      ctx.globalAlpha = (disabled ? 0.45 : 1) * clamp(val * 1.4, 0, 1);
      ctx.fillStyle = ag;
      ctx.fill();
      ctx.globalAlpha = disabled ? 0.45 : 1;
    }
    // Hairline ticks.
    const ticks = size === "small" ? 5 : 7;
    const t0 = x + h * 0.55;
    const t1 = x + w - h * 0.55;
    const edge = x + lerp(h / 2, w - 3, val);
    ctx.lineCap = "round";
    for (let i = 0; i < ticks; i++) {
      const tx = lerp(t0, t1, i / (ticks - 1));
      const th = h * (i % 3 === 0 ? 0.3 : 0.19);
      ctx.beginPath();
      ctx.moveTo(tx, y + h / 2 - th / 2);
      ctx.lineTo(tx, y + h / 2 + th / 2);
      ctx.lineWidth = i % 3 === 0 ? 0.9 : 0.7;
      ctx.strokeStyle = val > 0.04 && tx <= edge ? "rgba(255, 255, 255, 0.5)" : dark ? "rgba(230, 237, 246, 0.16)" : "rgba(15, 23, 42, 0.17)";
      ctx.stroke();
    }
    roundRect(ctx, x + 0.25, y + 0.25, w - 0.5, h - 0.5, r);
    ctx.strokeStyle = dark ? "rgba(0, 0, 0, 0.35)" : "rgba(15, 23, 42, 0.08)";
    ctx.lineWidth = 1;
    ctx.stroke();
    ctx.restore();
    roundRect(ctx, x, y, w, h, r);
    ctx.strokeStyle = dark ? "rgba(230, 237, 246, 0.08)" : "rgba(15, 23, 42, 0.18)";
    ctx.lineWidth = dark ? 0.6 : 0.8;
    ctx.stroke();

    const margin = Math.max(2, h * 0.08);
    const tr = r - margin;
    const tx = lerp(x + margin + tr, x + w - margin - tr, val);
    const speed = clamp(Math.abs(vel), 0, 1);
    e.render(anim.current, c, s, true, {
      x: tx,
      y: y + h / 2,
      halfW: tr * (1 + 0.24 * speed),
      halfH: tr * (1 - 0.04 * speed),
      scale: (h / 74) * dpr,
      lift: speed,
      rim: 18,
      core: 0.12,
      spread: 0.05,
      bezel: 0.78,
      top: 0.24,
      veil: 0.12,
      fill: dark ? [0.1, 0.12, 0.16] : [0.97, 0.98, 0.99],
      dark,
      alpha: disabled ? 0.6 : 1,
    }, dpr);
  }, [w, h, size, disabled]);

  // Moves the thumb toward the current value, frame by frame.
  const step = useCallback((dt: number) => {
    const a = anim.current;
    const prev = a.val;
    a.val = lerp(a.val, a.target, damp(12.5, dt));
    a.vel = lerp(a.vel, clamp(((a.val - prev) / Math.max(dt, 0.004)) * 0.45, -1, 1), damp(13, dt));
    const done = Math.abs(a.val - a.target) < 0.002 && Math.abs(a.vel) < 0.01;
    if (done) {
      a.val = a.target;
      a.vel = 0;
    }
    draw();
    return !done;
  }, [draw]);

  useLayoutEffect(() => {
    const a = anim.current;
    a.target = checked ? 1 : 0;
    if (!gl) return;
    if (reducedMotion() || a.val === a.target) {
      a.val = a.target;
      a.vel = 0;
      draw();
      return;
    }
    animate(step);
  }, [checked, gl, draw, step]);

  useEffect(() => {
    if (!gl) return;
    const off = onSchemeChange(draw);
    const a = anim.current;
    return () => {
      off();
      stop(step);
      glass()?.forget(a);
    };
  }, [gl, draw, step]);

  const set = (next: boolean, event: MouseEvent<HTMLButtonElement> | KeyboardEvent<HTMLButtonElement>) => {
    if (disabled || loading || next === checked) return;
    if (controlled === undefined) setOwn(next);
    onChange?.(next, event as MouseEvent<HTMLButtonElement>);
  };
  const toggle = (event: MouseEvent<HTMLButtonElement>) => {
    if (disabled || loading) return;
    const next = !checked;
    if (controlled === undefined) setOwn(next);
    onChange?.(next, event);
    onClick?.(next, event);
  };

  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={props["aria-label"]}
      aria-labelledby={props["aria-labelledby"]}
      aria-busy={loading || undefined}
      aria-disabled={loading || undefined}
      data-testid={props["data-testid"]}
      id={id}
      title={title}
      disabled={disabled}
      className={`liquid-switch liquid-switch-${size}${checked ? " is-on" : ""}${loading ? " is-loading" : ""}${gl ? " has-glass" : ""}${className ? ` ${className}` : ""}`}
      style={{ width: w, height: h }}
      onClick={toggle}
      onKeyDown={(e) => {
        // As rc-switch: arrows set the side.
        if (e.key === "ArrowLeft") set(false, e);
        else if (e.key === "ArrowRight") set(true, e);
      }}
    >
      {gl ? <canvas ref={canvas} aria-hidden="true" style={{ width: w + PAD * 2, height: h + PAD * 2, left: -PAD, top: -PAD }} /> : <span className="liquid-switch-thumb" aria-hidden="true" />}
      {loading ? <span className="liquid-switch-spin" aria-hidden="true" /> : null}
    </button>
  );
}
