// Liquid glass: one shared WebGL2 renderer for every glass control on the
// page (browsers cap live WebGL contexts at about 16, and a page can hold
// many switches). Each control keeps its own 2D canvas: it draws its scene
// (track, tray, label) there, the renderer lenses that scene into its own
// offscreen GL canvas and the control copies the result back. Frames run
// only while something moves.
//
// The lens shader and its constants follow dinggao-ui (MIT, (c) 2026 Vane,
// https://github.com/VaneAi888/dinggao-ui): rounded-capsule signed distance
// field and edge gradient, convex-lens UV magnification at the rim with
// 1.12 / 1.00 / 0.88 RGB dispersion, dual-direction Fresnel rims and a soft
// lifted shadow. Changed here: the scene may be transparent (the control
// sits on any surface), so the shadow and the glass are composited with
// alpha; a dark-scheme factor tones the white rim down.

import { useEffect, useState } from "react";

const VS = `#version 300 es
const vec2 POS[3] = vec2[3](vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));
out vec2 v_uv;
void main() {
  vec2 p = POS[gl_VertexID];
  v_uv = p * 0.5 + 0.5;
  gl_Position = vec4(p, 0.0, 1.0);
}`;

const FS = `#version 300 es
precision highp float;
in vec2 v_uv;
out vec4 o;
uniform sampler2D u_tex;
uniform vec2 u_res;
uniform vec2 u_center;
uniform vec2 u_half;
uniform vec2 u_light;
uniform vec3 u_fill;
uniform float u_lift;
uniform float u_sheen;
uniform float u_scale;
uniform float u_rim;
uniform float u_core;
uniform float u_bezel;
uniform float u_top;
uniform float u_veil;
uniform float u_dark;
uniform float u_alpha;
uniform float u_shadow;
uniform float u_spread;

const vec3 SKY = vec3(0.220, 0.741, 0.973);

float sdBox(vec2 p, vec2 b, float r) {
  vec2 q = abs(p) - b + vec2(r);
  return min(max(q.x, q.y), 0.0) + length(max(q, 0.0)) - r;
}

vec2 gradCapsule(vec2 p, float halfLen) {
  vec2 q = p;
  q.x -= clamp(q.x, -halfLen, halfLen);
  float len = length(q);
  return len > 1e-4 ? q / len : vec2(0.0, 1.0);
}

vec3 seen(vec2 uv) {
  vec4 t = texture(u_tex, clamp(uv, 0.001, 0.999));
  return mix(u_fill, t.rgb, t.a);
}

void main() {
  vec2 px = v_uv * u_res;
  vec2 p = px - u_center;
  float r = min(u_half.x, u_half.y);
  float halfLen = max(0.0, u_half.x - r);
  float d = sdBox(p, u_half, r);
  float sc = u_scale;

  vec4 bg = texture(u_tex, v_uv);
  float lift = clamp(u_lift, 0.0, 1.0);
  vec2 shift = vec2(2.5, -10.0 - lift * 5.5) * sc;
  float dS = sdBox(p - shift, u_half * vec2(0.97, 0.95), r * 0.95);
  float soft = 1.0 - smoothstep(-5.0 * sc, (26.0 + lift * 11.0) * sc, dS);
  float contact = 1.0 - smoothstep(-2.0 * sc, 9.0 * sc, dS + 3.0 * sc);
  float sh = (soft * 0.34 + contact * 0.14) * u_shadow * u_alpha;
  vec3 tint = mix(vec3(0.75, 0.82, 0.92), vec3(0.45), u_dark);
  vec4 under = vec4(bg.rgb * bg.a * mix(vec3(1.0), tint, sh), bg.a + (1.0 - bg.a) * sh * 0.55);

  float aa = 1.15 * sc;
  float inside = (1.0 - smoothstep(-aa, aa, d)) * u_alpha;
  if (inside <= 0.001) { o = under; return; }

  vec2 grad = gradCapsule(p, halfLen);
  float edgeT = clamp(1.0 + d / (r * u_bezel), 0.0, 1.0);
  vec2 disp = -grad * pow(edgeT, 2.05) * (u_rim * sc) / u_res - p * u_core / u_res;
  vec3 glass;
  glass.r = seen(v_uv + disp * (1.0 + u_spread)).r;
  glass.g = seen(v_uv + disp).g;
  glass.b = seen(v_uv + disp * (1.0 - u_spread)).b;

  vec2 n = p / max(u_half, vec2(1.0));
  glass = mix(glass, vec3(0.97, 0.99, 1.0), u_veil * (1.0 - u_dark * 0.6));
  glass += SKY * pow(edgeT, 2.4) * max(0.0, -grad.y) * 0.16;
  float topSheen = (1.0 - smoothstep(-0.55, 0.82, n.x * 0.45 - n.y * 0.95)) * (1.0 - edgeT * 0.42);
  glass = mix(glass, vec3(1.0), topSheen * u_top * (1.0 - u_dark * 0.55));
  float sweepPos = mix(-1.4, 1.4, u_sheen);
  float sw = (n.x - n.y * 0.35 - sweepPos) * 3.2;
  float sweep = exp(-sw * sw) * sin(u_sheen * 3.14159);
  glass = mix(glass, vec3(1.0), clamp(sweep * 0.38, 0.0, 0.4));

  vec2 dirA = normalize(u_light);
  float rimBand = pow(edgeT, 3.3);
  float fA = pow(max(0.0, dot(grad, dirA)), 1.5) * rimBand;
  float fB = pow(max(0.0, dot(grad, -dirA)), 1.9) * rimBand;
  glass = mix(glass, vec3(0.99, 0.995, 1.0), clamp(fA * 0.95 * (1.0 - u_dark * 0.4), 0.0, 1.0));
  glass += SKY * fB * 0.56;
  float stroke = smoothstep(0.91, 0.99, edgeT);
  float bias = clamp(dot(grad, dirA) * 0.5 + 0.5, 0.0, 1.0);
  glass = mix(glass, mix(vec3(0.56, 0.65, 0.78), vec3(1.0), bias), stroke * 0.56);
  glass = clamp(glass, 0.0, 1.0);

  o = vec4(glass * inside + under.rgb * (1.0 - inside), inside + under.a * (1.0 - inside));
}`;

/** One lens over a scene. Lengths in CSS pixels, y from the top. */
export interface Lens {
  x: number;
  y: number;
  halfW: number;
  halfH: number;
  /** Device pixels per reference unit (the dinggao constants are in it). */
  scale: number;
  lift?: number;
  sheen?: number;
  light?: [number, number];
  rim: number;
  core: number;
  bezel: number;
  top?: number;
  veil?: number;
  alpha?: number;
  shadow?: number;
  /**
   * RGB dispersion around the green channel (dinggao: 0.12, i.e. 1.12 /
   * 1.00 / 0.88). Kept below the stroke width of what the lens sits over:
   * on thin 1.6 px icons the full 0.12 splits the channels apart.
   */
  spread?: number;
  /** What the lens shows where the scene is transparent (0–1 RGB). */
  fill: [number, number, number];
  dark: boolean;
}

const UNIFORMS = ["u_tex", "u_res", "u_center", "u_half", "u_light", "u_fill", "u_lift", "u_sheen", "u_scale", "u_rim", "u_core", "u_bezel", "u_top", "u_veil", "u_dark", "u_alpha", "u_shadow", "u_spread"] as const;

export class Engine {
  readonly canvas: HTMLCanvasElement;
  private readonly gl: WebGL2RenderingContext;
  private readonly prog: WebGLProgram;
  private readonly vao: WebGLVertexArrayObject;
  private readonly u: Record<(typeof UNIFORMS)[number], WebGLUniformLocation | null>;
  private readonly textures = new WeakMap<object, WebGLTexture>();

  constructor(canvas: HTMLCanvasElement, gl: WebGL2RenderingContext, prog: WebGLProgram) {
    this.canvas = canvas;
    this.gl = gl;
    this.prog = prog;
    this.vao = gl.createVertexArray()!;
    this.u = Object.fromEntries(UNIFORMS.map((n) => [n, gl.getUniformLocation(prog, n)])) as Engine["u"];
  }

  /**
   * Lenses `scene` (same pixel size as `target`) into `target`. The scene is
   * uploaded again only when `sceneChanged` (a static backdrop goes up once).
   */
  render(owner: object, target: HTMLCanvasElement, scene: HTMLCanvasElement, sceneChanged: boolean, l: Lens, dpr: number) {
    const { gl } = this;
    const w = target.width;
    const h = target.height;
    if (w < 2 || h < 2) return;
    if (target !== this.canvas && (this.canvas.width < w || this.canvas.height < h)) {
      this.canvas.width = Math.max(this.canvas.width, w);
      this.canvas.height = Math.max(this.canvas.height, h);
    }
    let tex = this.textures.get(owner);
    if (!tex || sceneChanged) {
      if (!tex) {
        tex = gl.createTexture()!;
        this.textures.set(owner, tex);
      }
      gl.bindTexture(gl.TEXTURE_2D, tex);
      gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, true);
      gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, false);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, scene);
    }
    gl.viewport(0, 0, w, h);
    gl.disable(gl.BLEND);
    gl.useProgram(this.prog);
    gl.bindVertexArray(this.vao);
    gl.activeTexture(gl.TEXTURE0);
    gl.bindTexture(gl.TEXTURE_2D, tex);
    const u = this.u;
    gl.uniform1i(u.u_tex, 0);
    gl.uniform2f(u.u_res, w, h);
    gl.uniform2f(u.u_center, l.x * dpr, h - l.y * dpr);
    gl.uniform2f(u.u_half, l.halfW * dpr, l.halfH * dpr);
    gl.uniform2f(u.u_light, ...(l.light ?? [-0.62, 0.78]));
    gl.uniform3f(u.u_fill, ...l.fill);
    gl.uniform1f(u.u_lift, l.lift ?? 0);
    gl.uniform1f(u.u_sheen, l.sheen ?? 0);
    gl.uniform1f(u.u_scale, l.scale);
    gl.uniform1f(u.u_rim, l.rim);
    gl.uniform1f(u.u_core, l.core);
    gl.uniform1f(u.u_bezel, l.bezel);
    gl.uniform1f(u.u_top, l.top ?? 0);
    gl.uniform1f(u.u_veil, l.veil ?? 0);
    gl.uniform1f(u.u_dark, l.dark ? 1 : 0);
    gl.uniform1f(u.u_alpha, l.alpha ?? 1);
    gl.uniform1f(u.u_shadow, l.shadow ?? 1);
    gl.uniform1f(u.u_spread, l.spread ?? 0.12);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    // A control with its own context draws straight into its canvas (no copy).
    if (target === this.canvas) return;
    const ctx = target.getContext("2d");
    if (!ctx) return;
    ctx.clearRect(0, 0, w, h);
    // The viewport is the bottom-left w×h of the GL canvas.
    ctx.drawImage(this.canvas, 0, this.canvas.height - h, w, h, 0, 0, w, h);
  }

  /** Frees the context of a control that owned it. */
  dispose() {
    this.gl.getExtension("WEBGL_lose_context")?.loseContext();
  }

  forget(owner: object) {
    const tex = this.textures.get(owner);
    if (tex) this.gl.deleteTexture(tex);
    this.textures.delete(owner);
  }
}

let engine: Engine | null | undefined;
const lost = new Set<() => void>();
const ready = new Set<() => void>();

/** Calls `fn` if the shared context is lost; returns the unsubscribe. */
export function onGlassLost(fn: () => void): () => void {
  lost.add(fn);
  return () => lost.delete(fn);
}

const supported = () => typeof document !== "undefined" && !/jsdom/i.test(navigator.userAgent);

/**
 * A renderer on `canvas`: an offscreen one (shared) or a control's own
 * visible canvas (drawn into directly). Null where WebGL2 is not available.
 */
export function createEngine(canvas: HTMLCanvasElement, onLost?: () => void): Engine | null {
  if (!supported()) return null;
  try {
    const own = canvas.isConnected;
    const gl = canvas.getContext("webgl2", { alpha: true, premultipliedAlpha: true, antialias: true, preserveDrawingBuffer: !own });
    if (!gl) return null;
    const shader = (type: number, src: string) => {
      const sh = gl.createShader(type)!;
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(sh) ?? "shader");
      return sh;
    };
    const prog = gl.createProgram()!;
    gl.attachShader(prog, shader(gl.VERTEX_SHADER, VS));
    gl.attachShader(prog, shader(gl.FRAGMENT_SHADER, FS));
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(prog) ?? "link");
    if (onLost) canvas.addEventListener("webglcontextlost", onLost);
    return new Engine(canvas, gl, prog);
  } catch (e) {
    console.warn("liquid glass unavailable:", e);
    return null;
  }
}

/**
 * The shared renderer, or null while it is not built yet or where WebGL2 is
 * not available (controls then draw their plain style). It is built when the
 * browser is idle after the first paint (compiling the shader would hold up
 * the page); then every control switches to glass (useGlassAvailable).
 */
export function glass(): Engine | null {
  return engine ?? null;
}

function build() {
  if (engine !== undefined) return;
  const canvas = document.createElement("canvas");
  canvas.width = 256;
  canvas.height = 128;
  engine = createEngine(canvas, () => {
    engine = null;
    for (const fn of [...lost]) fn();
  });
  if (engine) for (const fn of [...ready]) fn();
}

/** Runs `fn` once the browser is idle after the first paint. */
export function whenIdle(fn: () => void) {
  const later = () => ("requestIdleCallback" in window ? window.requestIdleCallback(fn, { timeout: 1200 }) : setTimeout(fn, 300));
  requestAnimationFrame(later);
}

if (supported()) whenIdle(build);

/** Whether the glass renders here: false until the shared renderer is built, and for good if it is lost. */
export function useGlassAvailable(): boolean {
  const [ok, setOk] = useState(() => !!engine);
  useEffect(() => {
    if (!ok) {
      if (engine) {
        setOk(true);
        return;
      }
      if (engine === null) return;
      const on = () => setOk(true);
      ready.add(on);
      return () => {
        ready.delete(on);
      };
    }
    // Lost between the first render and this subscription: no event will come.
    if (!engine) {
      setOk(false);
      return;
    }
    return onGlassLost(() => setOk(false));
  }, [ok]);
  return ok;
}

// ------------------------------------------------------------ frame loop ---

type Step = (dt: number) => boolean;
const steps = new Set<Step>();
let raf = 0;
let last = 0;

function loop(now: number) {
  const dt = Math.min(0.05, Math.max(0.001, (now - last) / 1000));
  last = now;
  for (const s of [...steps]) if (!s(dt)) steps.delete(s);
  raf = steps.size ? requestAnimationFrame(loop) : 0;
}

/** Runs `step` every frame until it returns false. */
export function animate(step: Step) {
  steps.add(step);
  if (!raf) {
    last = performance.now();
    raf = requestAnimationFrame(loop);
  }
}

export function stop(step: Step) {
  steps.delete(step);
}

// ------------------------------------------------------------- utilities ---

export const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));
export const lerp = (a: number, b: number, t: number) => a + (b - a) * t;
export const smootherstep = (t: number) => {
  t = clamp(t, 0, 1);
  return t * t * t * (t * (t * 6 - 15) + 10);
};
export const smootherstepDeriv = (t: number) => {
  t = clamp(t, 0, 1);
  return 30 * t * t * (t - 1) * (t - 1);
};
/** Quintic ease with a small controlled overshoot (dinggao springQuint). */
export const springQuint = (t: number, overshoot = 0.065) => {
  t = clamp(t, 0, 1);
  return smootherstep(t) + Math.sin(t * Math.PI) * Math.sin(t * Math.PI * 2) * overshoot * (1 - t);
};
/** Frame-rate independent exponential damping. */
export const damp = (k: number, dt: number) => 1 - Math.exp(-k * Math.min(dt, 0.05));

export function reducedMotion(): boolean {
  return typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function devicePixelRatioCapped(): number {
  return Math.min(typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1, 2);
}

export function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
  const rad = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + rad, y);
  ctx.arcTo(x + w, y, x + w, y + h, rad);
  ctx.arcTo(x + w, y + h, x, y + h, rad);
  ctx.arcTo(x, y + h, x, y, rad);
  ctx.arcTo(x, y, x + w, y, rad);
  ctx.closePath();
}

/** The current scheme as the shell set it on <html>. */
export function isDark(): boolean {
  return typeof document !== "undefined" && document.documentElement.dataset.theme === "dark";
}

/** Re-renders when the scheme changes (App sets data-theme on <html>). */
export function onSchemeChange(fn: () => void): () => void {
  if (typeof MutationObserver === "undefined") return () => {};
  const mo = new MutationObserver(fn);
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  return () => mo.disconnect();
}

export const SANS = '-apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Segoe UI", sans-serif';
export const MONO_FONT = 'ui-monospace, "SF Mono", SFMono-Regular, Menlo, monospace';
