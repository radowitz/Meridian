// The main navigation dock, after dinggao-ui's liquid glass floating dock
// (MIT, (c) 2026 Vane). No flat blur: a minimal capsule tray with four fine
// line icons is drawn once into a static HiDPI backdrop (uploaded again only
// when the size or the scheme changes); a transparent magnifying capsule is
// computed in WebGL2 from the capsule's distance field and edge gradient. It
// glides between icons on a crisp quintic ease, stretches sideways with its
// speed (up to 22 %), magnifies the icons under its rim with 1.12 / 1.00 /
// 0.88 RGB dispersion, with dual Fresnel rims and a soft shadow. It follows
// the pointer while hovered and rests on the current page's icon (it fades
// out on a page that has no icon here). Each icon is a real link underneath.

import { useCallback, useEffect, useLayoutEffect, useRef, useState, type MouseEvent } from "react";
import { SANS, animate, clamp, createEngine, damp, devicePixelRatioCapped, isDark, whenIdle, type Engine, lerp, onSchemeChange, reducedMotion, roundRect, smootherstepDeriv, springQuint, stop } from "./engine";

export interface DockItem {
  key: string;
  label: string;
  href: string;
  /** SVG path data in a 24×24 box, stroked. */
  icon: string;
}

const TRAY_H = 64;
const SIDE = 16;
const PAD = 18; // shadow room around the tray
const GLIDE = 0.38; // seconds

/** `slot`: the width per icon (narrower on a small phone). */
export function LiquidDock({ items, active, onSelect, slot: SLOT = 62 }: { items: DockItem[]; active: string | null; onSelect: (key: string, e?: MouseEvent) => void; slot?: number }) {
  const trayW = items.length * SLOT + SIDE * 2;
  const canvas = useRef<HTMLCanvasElement>(null);
  const backdrop = useRef<{ canvas: HTMLCanvasElement; key: string; fresh: boolean } | null>(null);
  // Its own WebGL context, drawing straight into the visible canvas: no copy
  // between canvases per frame (that copy stalls on Safari while dragging).
  const [engine, setEngine] = useState<Engine | null>(null);
  const engineRef = useRef<Engine | null>(null);
  const gl = engine !== null;
  useEffect(() => {
    let live = true;
    whenIdle(() => {
      const c = canvas.current;
      if (!live || !c) return;
      const e = createEngine(c, () => {
        engineRef.current = null;
        setEngine(null);
      });
      engineRef.current = e;
      setEngine(e);
    });
    return () => {
      live = false;
      engineRef.current?.dispose();
      engineRef.current = null;
    };
  }, []);
  const activeIndex = items.findIndex((i) => i.key === active);
  const slotX = (i: number) => SIDE + SLOT * (i + 0.5);
  const st = useRef({
    pos: slotX(Math.max(0, activeIndex)),
    vel: 0,
    alpha: activeIndex >= 0 ? 1 : 0,
    // A scripted glide (route change) or pointer following.
    glide: null as null | { from: number; to: number; t: number },
    hover: null as null | number,
  });

  const draw = useCallback(() => {
    const c = canvas.current;
    const e = engineRef.current;
    if (!c || !e) return;
    const dpr = devicePixelRatioCapped();
    const W = Math.round((trayW + PAD * 2) * dpr);
    const H = Math.round((TRAY_H + PAD * 2) * dpr);
    if (c.width !== W || c.height !== H) {
      c.width = W;
      c.height = H;
    }
    const dark = isDark();
    const key = `${W}x${H}:${dark}:${items.map((i) => i.key).join(",")}:${activeIndex}`;
    let b = backdrop.current;
    if (!b || b.key !== key) {
      const bc = b?.canvas ?? document.createElement("canvas");
      bc.width = W;
      bc.height = H;
      const ctx = bc.getContext("2d")!;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);
      roundRect(ctx, PAD, PAD, trayW, TRAY_H, TRAY_H / 2);
      ctx.fillStyle = dark ? "#0b0e14" : "#ffffff";
      ctx.fill();
      const aura = ctx.createRadialGradient(PAD + trayW / 2, PAD + TRAY_H / 2, 0, PAD + trayW / 2, PAD + TRAY_H / 2, trayW * 0.6);
      aura.addColorStop(0, dark ? "rgba(56, 189, 248, 0.07)" : "rgba(56, 189, 248, 0.06)");
      aura.addColorStop(1, "rgba(56, 189, 248, 0)");
      ctx.fillStyle = aura;
      ctx.fill();
      ctx.lineWidth = 1;
      ctx.strokeStyle = dark ? "rgba(230, 237, 246, 0.10)" : "rgba(11, 12, 16, 0.08)";
      ctx.stroke();
      ctx.strokeStyle = dark ? "#e6edf6" : "#0b0c10";
      ctx.lineWidth = 1.8;
      ctx.lineCap = "round";
      ctx.lineJoin = "round";
      // Icon above, its name below (both pass under the lens).
      const mid = PAD + TRAY_H / 2;
      const ink = dark ? "#e6edf6" : "#0b0c10";
      const ice = dark ? "#38bdf8" : "#1d5fd6";
      items.forEach((it, i) => {
        ctx.save();
        // The current page in cold blue (clear under the lens in both schemes).
        ctx.strokeStyle = i === activeIndex ? ice : ink;
        ctx.translate(PAD + slotX(i) - 9, mid - 16);
        ctx.scale(18 / 24, 18 / 24);
        ctx.stroke(new Path2D(it.icon));
        ctx.restore();
      });
      ctx.font = `500 10.5px ${SANS}`;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillStyle = dark ? "#aab4c3" : "#3f4754";
      items.forEach((it, i) => {
        ctx.fillStyle = i === activeIndex ? ice : dark ? "#aab4c3" : "#3f4754";
        ctx.fillText(it.label, PAD + slotX(i), mid + 11);
      });
      b = backdrop.current = { canvas: bc, key, fresh: true };
    }
    const s = st.current;
    const speed = clamp(Math.abs(s.vel), 0, 1);
    e.render(st.current, c, b.canvas, b.fresh, {
      x: PAD + s.pos,
      y: PAD + TRAY_H / 2,
      // A wide capsule like Apple's tab selection: it covers the icon and its name.
      halfW: SLOT * 0.6 * (1 + 0.22 * speed),
      halfH: TRAY_H * 0.46 * (1 - 0.07 * speed),
      scale: (TRAY_H / 102) * dpr,
      lift: speed,
      // Refraction only in a thin outer band and no magnification in the middle:
      // the icon and its name under the lens keep their shape.
      rim: 8,
      core: 0,
      spread: 0.03,
      bezel: 0.3,
      top: dark ? 0.17 : 0.06,
      fill: dark ? [0.043, 0.055, 0.078] : [1, 1, 1],
      dark,
      alpha: s.alpha,
    }, dpr);
    b.fresh = false;
  }, [items, trayW, activeIndex]);

  const step = useCallback((dt: number) => {
    const s = st.current;
    const prev = s.pos;
    let moving = false;
    if (s.hover !== null) {
      s.glide = null;
      // Close behind the pointer or finger (a looser follow reads as lag).
      s.pos = lerp(s.pos, s.hover, damp(26, dt));
      s.vel = lerp(s.vel, clamp(((s.pos - prev) / Math.max(dt, 0.004) / trayW) * 0.45, -1, 1), damp(20, dt));
      moving = Math.abs(s.pos - s.hover) > 0.2 || Math.abs(s.vel) > 0.01;
    } else if (s.glide) {
      const g = s.glide;
      g.t += dt;
      const u = clamp(g.t / GLIDE, 0, 1);
      s.pos = lerp(g.from, g.to, springQuint(u, 0.055));
      s.vel = clamp(((g.to - g.from) / trayW) * smootherstepDeriv(u) * 1.15 * 2.2, -1, 1);
      if (u >= 1) {
        s.glide = null;
        s.vel = 0;
      } else moving = true;
    } else if (Math.abs(s.vel) > 0.005) {
      s.vel = lerp(s.vel, 0, damp(14, dt));
      moving = true;
    }
    const wantAlpha = s.hover !== null || activeIndex >= 0 ? 1 : 0;
    s.alpha = lerp(s.alpha, wantAlpha, damp(10, dt));
    if (Math.abs(s.alpha - wantAlpha) < 0.01) s.alpha = wantAlpha;
    else moving = true;
    draw();
    return moving;
  }, [draw, trayW, activeIndex]);

  // The current page changed: glide to its icon.
  useLayoutEffect(() => {
    const s = st.current;
    if (!gl) return;
    if (activeIndex >= 0 && s.hover === null) {
      const to = slotX(activeIndex);
      if (reducedMotion()) {
        s.pos = to;
        s.glide = null;
      } else if (Math.abs(s.pos - to) > 0.5) s.glide = { from: s.pos, to, t: 0 };
    }
    if (reducedMotion()) {
      s.alpha = activeIndex >= 0 ? 1 : 0;
      draw();
      return;
    }
    animate(step);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeIndex, gl, step]);

  useEffect(() => {
    if (!gl) return;
    const off = onSchemeChange(draw);
    return () => {
      off();
      stop(step);
    };
  }, [gl, draw, step]);

  const pointer = (clientX: number | null, el: HTMLElement) => {
    const s = st.current;
    if (clientX === null) s.hover = null;
    else {
      const rect = el.getBoundingClientRect();
      s.hover = clamp(clientX - rect.left, slotX(0), slotX(items.length - 1));
    }
    if (s.hover === null && activeIndex >= 0) s.glide = { from: s.pos, to: slotX(activeIndex), t: 0 };
    if (!reducedMotion()) animate(step);
    else {
      s.pos = s.hover ?? (activeIndex >= 0 ? slotX(activeIndex) : s.pos);
      draw();
    }
  };

  // Touch and pen drag the lens like the mouse moves it; letting go over an
  // icon opens its page (a plain tap stays a tap on the link).
  const drag = useRef<{ id: number; x0: number; moved: boolean } | null>(null);
  const suppressClick = useRef(false);
  // The icon under the finger (the lens may still be catching up with it).
  const nearest = () => clamp(Math.round(((st.current.hover ?? st.current.pos) - SIDE - SLOT / 2) / SLOT), 0, items.length - 1);

  return (
    <div
      className={`liquid-dock${gl ? " has-glass" : ""}`}
      style={{ width: trayW, height: TRAY_H }}
      onPointerDown={
        gl
          ? (e) => {
              // One finger drives the lens; a second one is ignored.
              if (e.pointerType === "mouse" || drag.current) return;
              suppressClick.current = false;
              drag.current = { id: e.pointerId, x0: e.clientX, moved: false };
              // No capture yet: a tap stays a tap on the link underneath.
              pointer(e.clientX, e.currentTarget);
            }
          : undefined
      }
      onPointerMove={
        gl
          ? (e) => {
              const d = drag.current;
              if (d && d.id === e.pointerId) {
                if (!d.moved && Math.abs(e.clientX - d.x0) > 6) {
                  // A drag from here on: keep the moves when the finger leaves the dock.
                  d.moved = true;
                  try {
                    e.currentTarget.setPointerCapture(e.pointerId);
                  } catch {
                    /* moves still arrive while the finger stays on the dock */
                  }
                }
                pointer(e.clientX, e.currentTarget);
              } else if (e.pointerType === "mouse") pointer(e.clientX, e.currentTarget);
            }
          : undefined
      }
      onPointerUp={
        gl
          ? (e) => {
              const d = drag.current;
              if (!d || d.id !== e.pointerId) return;
              drag.current = null;
              if (!d.moved) {
                pointer(null, e.currentTarget);
                return;
              }
              // Where the finger lifted, not the last move.
              pointer(e.clientX, e.currentTarget);
              const i = nearest();
              // The click a browser may synthesise after the drag is not a tap.
              suppressClick.current = true;
              setTimeout(() => {
                suppressClick.current = false;
              }, 400);
              // Settle on the chosen icon; it is the page's icon right after.
              const s = st.current;
              s.hover = null;
              s.glide = { from: s.pos, to: slotX(i), t: 0 };
              animate(step);
              if (items[i].key !== active) onSelect(items[i].key);
            }
          : undefined
      }
      onPointerCancel={
        gl
          ? (e) => {
              if (drag.current?.id !== e.pointerId) return;
              drag.current = null;
              pointer(null, e.currentTarget);
            }
          : undefined
      }
      onClickCapture={(e) => {
        if (suppressClick.current) {
          suppressClick.current = false;
          e.preventDefault();
          e.stopPropagation();
        }
      }}
      onPointerLeave={gl ? (e) => e.pointerType === "mouse" && pointer(null, e.currentTarget) : undefined}
    >
      {/* Always there (its context is made once the page is idle); hidden until it draws. */}
      <canvas ref={canvas} aria-hidden="true" style={{ left: -PAD, top: -PAD, width: trayW + PAD * 2, height: TRAY_H + PAD * 2, visibility: gl ? "visible" : "hidden" }} />
      {items.map((it, i) => (
        <a
          key={it.key}
          href={it.href}
          className={`liquid-dock-item${i === activeIndex ? " is-active" : ""}`}
          style={{ left: SIDE + SLOT * i, width: SLOT }}
          aria-label={it.label}
          aria-current={i === activeIndex ? "page" : undefined}
          title={it.label}
          onClick={(e) => onSelect(it.key, e)}
        >
          {gl ? null : (
            <svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
              <path d={it.icon} />
            </svg>
          )}
          <span className="liquid-dock-label">{it.label}</span>
        </a>
      ))}
    </div>
  );
}

/** Line icons (24×24, stroked). */
/** A dock icon as a page icon elsewhere (the full menu), so one page has one picture. */
export function LineIcon({ d }: { d: string }) {
  return (
    <span role="img" aria-hidden="true" className="anticon line-icon">
      <svg viewBox="0 0 24 24" width="1em" height="1em" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <path d={d} />
      </svg>
    </span>
  );
}

export const DOCK_ICONS = {
  // A gauge (the 全部 button is the four-square grid).
  overview: "M4.5 16.5a7.5 7.5 0 1 1 15 0 M12 16.5l3.6-4.6 M12 16.5h.01 M7 19.5h10",
  topology: "M12 3.5a2.5 2.5 0 1 0 0 5a2.5 2.5 0 1 0 0-5z M5 15.5a2.5 2.5 0 1 0 0 5a2.5 2.5 0 1 0 0-5z M19 15.5a2.5 2.5 0 1 0 0 5a2.5 2.5 0 1 0 0-5z M10.8 8.2 6.3 15.8 M13.2 8.2l4.5 7.6 M7.5 18h9",
  exits: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z M3.5 12h17 M12 3c-2.6 2.6-3.8 5.6-3.8 9s1.2 6.4 3.8 9 M12 3c2.6 2.6 3.8 5.6 3.8 9s-1.2 6.4-3.8 9",
  logs: "M7 3.5h7.5L19 8v12.5H7z M14.5 3.5V8H19 M9.5 12h7 M9.5 15.5h7 M9.5 19h4",
} as const;
