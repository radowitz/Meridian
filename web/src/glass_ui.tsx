// The panel's glass controls: the liquid glass kit (components/liquid-glass,
// MIT, bilalgursen/liquid-glass; copied verbatim, never edited) behind the
// props the pages already use.
//
// Button: page-level buttons (default and primary, normal or large) are
// GlassButton; small, link and text buttons stay antd's (table rows and
// inline actions: dense, and glass closer than 6px melts together).

import { CheckOutlined, LoadingOutlined } from "@ant-design/icons";
import { Button as AntButton, ConfigProvider, type ButtonProps } from "antd";
import { createContext, useCallback, useContext, useEffect, useRef, useState, type HTMLAttributes, type Ref, type CSSProperties, type MouseEvent, type ReactElement, type ReactNode } from "react";
import { flushSync } from "react-dom";
import { createRoot, type Root } from "react-dom/client";
import { GlassButton } from "./components/liquid-glass/glass-button";
import { GlassLayer, type GlassOptics } from "./components/liquid-glass/glass-layer";
import { GlassDropdownMenu, GlassDropdownMenuContent, GlassDropdownMenuItem, GlassDropdownMenuSeparator, GlassDropdownMenuTrigger } from "./components/liquid-glass/glass-dropdown-menu";
import { GlassPopover, GlassPopoverContent, GlassPopoverTitle, GlassPopoverTrigger } from "./components/liquid-glass/glass-popover";
import { GlassTabs } from "./components/liquid-glass/glass-tabs";
import { GlassToaster, toast } from "./components/liquid-glass/glass-toast";
import { GlassDialog, GlassDialogClose, GlassDialogContent, GlassDialogDescription, GlassDialogFooter, GlassDialogTitle } from "./components/liquid-glass/glass-dialog";

const coarse = typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(pointer: coarse)").matches;

export function Button(props: ButtonProps) {
  const { type = "default", size, danger, ghost, href, loading, icon, iconPosition, disabled, block, htmlType, onClick, className, children, shape, ...rest } = props;
  if (size === "small" || type === "link" || type === "text" || type === "dashed" || ghost || href || shape === "circle") return <AntButton {...props} />;
  const busy = !!loading;
  const primary = type === "primary";
  // A disabled antd Form (or ConfigProvider) disables its buttons, as it does antd's.
  const formDisabled = ConfigProvider.useConfig().componentDisabled;
  const colour = primary
    ? danger ? "bg-(--m-bad) text-(--m-on-accent)!" : "bg-(--m-accent) text-(--m-on-accent)!"
    : danger ? "text-(--m-bad)!" : "";
  const classes = ["m-glass-btn", "max-md:h-9", block ? "w-full" : "", colour, className ?? ""].filter(Boolean).join(" ");
  const shownIcon = busy ? <LoadingOutlined spin /> : icon;
  return (
    <GlassButton
      {...(rest as Record<string, unknown>)}
      material={primary ? "tinted" : "clear"}
      size={size === "large" ? "md" : "sm"}
      icon={shownIcon}
      iconPosition={iconPosition === "end" ? "end" : "start"}
      pull={!coarse}
      disabled={disabled ?? formDisabled}
      aria-busy={busy || undefined}
      type={htmlType ?? "button"}
      className={classes}
      onClick={(e: MouseEvent<HTMLElement>) => {
        if (busy) {
          e.preventDefault();
          return;
        }
        return (onClick as ((e: MouseEvent<HTMLElement>) => unknown) | undefined)?.(e);
      }}
    >
      {children}
    </GlassButton>
  );
}

// ============================================================== confirm ===
// A question before something is changed or removed: the kit's alert dialog
// (GlassDialog alert). 取消 comes first and holds the focus, so a habitual
// Enter never runs the action; the action may return a Promise, and the
// dialog stays open (its button busy) until it settles, as antd's did. The
// dialog has its own root, made on first use, so any page (and any test)
// can ask without a provider.

export interface ConfirmOptions {
  title: ReactNode;
  content?: ReactNode;
  okText?: string;
  cancelText?: string;
  /** The action destroys or discards something (default true): its answer is red. */
  danger?: boolean;
  onOk: () => unknown;
}

let ask: ((o: ConfirmOptions) => void) | null = null;
let root: Root | null = null;

function ConfirmHost() {
  // Questions wait their turn: a second one (a back-navigation while a save is being confirmed)
  // is shown after the first has closed, never in its place, so no answer goes to the wrong question.
  const [queue, setQueue] = useState<{ id: number; o: ConfirmOptions }[]>([]);
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    ask = (o) => setQueue((q) => [...q, { id: ++nextId, o }]);
    return () => {
      ask = null;
    };
  }, []);
  const entry = queue[0] ?? null;
  const question = entry?.o ?? null;
  // Each question opens once. While it closes (its way out still playing) it stays first in the
  // queue; it must not open again then, or a second press would answer it twice.
  const shown = useRef<number | null>(null);
  useEffect(() => {
    if (entry && entry.id !== shown.current) {
      shown.current = entry.id;
      setError(null);
      setOpen(true);
    }
  }, [entry]);
  if (!entry || !question) return null;
  const danger = question.danger ?? true;
  const content = question.content;
  return (
    <GlassDialog
      key={entry.id}
      alert
      open={open}
      onOpenChange={(next: boolean) => setOpen(next)}
      onOpenChangeComplete={(now: boolean) => {
        if (!now) setQueue((q) => q.slice(1));
      }}
      pendingAnnouncement="正在处理…"
    >
      <GlassDialogContent data-testid="glass-confirm">
        <GlassDialogTitle>{question.title}</GlassDialogTitle>
        {content === undefined || content === null || content === "" ? null : typeof content === "string" || typeof content === "number" ? (
          <GlassDialogDescription className="max-h-[50vh] overflow-y-auto">{content}</GlassDialogDescription>
        ) : (
          <div className="-mt-2.5 max-h-[50vh] overflow-y-auto text-[15px] leading-5 opacity-80">{content}</div>
        )}
        {error ? <div role="alert" className="-mt-1 text-[14px] leading-5 text-red-600 dark:text-red-400">没有完成：{error}</div> : null}
        <GlassDialogFooter>
          <GlassDialogClose>{question.cancelText ?? "取消"}</GlassDialogClose>
          <GlassDialogClose
            variant={danger ? "destructive" : "solid"}
            value="confirm"
            action={async () => {
              setError(null);
              try {
                await question.onOk();
              } catch (e) {
                // The dialog stays open (as antd's did), saying why.
                setError(e instanceof Error ? e.message : String(e));
                throw e;
              }
            }}
          >
            {question.okText ?? "确定"}
          </GlassDialogClose>
        </GlassDialogFooter>
      </GlassDialogContent>
    </GlassDialog>
  );
}

let nextId = 0;

/** Takes the dialog's root off the page (tests, between cases). */
export function unmountConfirm() {
  root?.unmount();
  root = null;
  ask = null;
  document.querySelectorAll("[data-glass-confirm-root]").forEach((el) => el.remove());
}

/** Ask before an action (see above). */
export function confirmAction(o: ConfirmOptions) {
  if (!ask) {
    const el = document.createElement("div");
    el.setAttribute("data-glass-confirm-root", "");
    el.setAttribute("data-glass-skip", "");
    document.body.appendChild(el);
    root = createRoot(el);
    flushSync(() => root!.render(<ConfirmHost />));
  }
  ask?.(o);
}

// =============================================================== toasts ===
// Short news after an action (saved, copied, removed): the kit's toasts, top
// right, in place of antd's message. The page leans towards a toast as it
// arrives on a computer; on a touch screen it stays still (battery). The
// toaster has its own root, made on first use, like the confirm above.

let toasterRoot: Root | null = null;

function ensureToaster() {
  if (toasterRoot) return;
  const el = document.createElement("div");
  el.setAttribute("data-glass-toaster-root", "");
  el.setAttribute("data-glass-skip", "");
  document.body.appendChild(el);
  toasterRoot = createRoot(el);
  // A computer: bottom right, clear of the island and the dock. A phone: the dock fills the bottom, so the top.
  const narrow = window.matchMedia?.("(max-width: 767px)").matches ?? false;
  flushSync(() => toasterRoot!.render(<GlassToaster gather={!coarse} side={narrow ? "top" : "bottom"} align={narrow ? "center" : "end"} labels={{ less: "收起", clear: "全部清除" }} aria-label="通知" />));
}

type ToastKind = "success" | "error" | "info" | "warning";
const show = (kind: ToastKind) => (content: ReactNode, seconds?: number) => {
  ensureToaster();
  const duration = (seconds ?? (kind === "error" || kind === "warning" ? 5 : 3)) * 1000;
  toast[kind](content, { duration });
};

/** antd's message, as the pages call it. */
export const message = { success: show("success"), error: show("error"), info: show("info"), warning: show("warning") };

/** Takes the toaster off the page (tests, between cases). */
export function unmountToaster() {
  toast.dismiss();
  toasterRoot?.unmount();
  toasterRoot = null;
  document.querySelectorAll("[data-glass-toaster-root]").forEach((el) => el.remove());
}

// ============================================================ dropdowns ===
// A few actions out of a button: the kit's dropdown menu, with antd's
// Dropdown props (menu.items, menu.onClick, selectable / selectedKeys). A
// page-level button opens it as one body of glass (the list swells out of the
// button); a small or text button (table rows, toolbars) keeps its look and
// the list opens below it.

type DropdownItem = { key: string; label?: ReactNode; icon?: ReactNode; danger?: boolean; disabled?: boolean; type?: undefined } | { type: "divider"; key?: string } | null | false | undefined;

export interface DropdownProps {
  menu: { items?: DropdownItem[]; onClick?: (info: { key: string }) => void; selectable?: boolean; selectedKeys?: string[] };
  trigger?: string[];
  disabled?: boolean;
  children: ReactElement;
}

export function Dropdown({ menu, disabled, children }: DropdownProps) {
  const items = (menu.items ?? []).filter(Boolean) as Exclude<DropdownItem, null | false | undefined>[];
  const selected = new Set(menu.selectable ? menu.selectedKeys ?? [] : []);
  const child = children as ReactElement<ButtonProps & { "data-testid"?: string }>;
  const p = child.props;
  // Our Button renders glass for a page-level button: the kit's trigger is that glass, with the list melted into it.
  const glass = child.type === Button && p.size !== "small" && p.type !== "text" && p.type !== "link";
  // A trigger that is busy or disabled does not open (by pointer or keyboard): its action is still running.
  const blocked = !!disabled || !!p.disabled || !!p.loading;
  const content = (
    <GlassDropdownMenuContent align="end">
      {items.map((it, i) =>
        it.type === "divider" ? (
          <GlassDropdownMenuSeparator key={it.key ?? `d${i}`} />
        ) : (
          <GlassDropdownMenuItem key={it.key} className="dark:data-[destructive]:text-red-400" destructive={it.danger} disabled={it.disabled} onSelect={() => { menu.onClick?.({ key: it.key }); }}>
            {selected.has(it.key) ? <CheckOutlined /> : it.icon}
            <span>{it.label}</span>
          </GlassDropdownMenuItem>
        ),
      )}
    </GlassDropdownMenuContent>
  );
  if (glass) {
    return (
      <GlassDropdownMenu>
        <GlassDropdownMenuTrigger
          className={`h-8 gap-1.5 px-4 text-[13px] max-md:h-9 [&_svg]:size-3.5 ${p.className ?? ""}`}
          disabled={blocked}
          aria-label={p["aria-label"]}
          data-testid={p["data-testid"]}
        >
          {p.icon}
          {p.children}
        </GlassDropdownMenuTrigger>
        {content}
      </GlassDropdownMenu>
    );
  }
  return (
    <GlassDropdownMenu>
      <GlassDropdownMenuTrigger asChild disabled={blocked}>
        {child}
      </GlassDropdownMenuTrigger>
      {content}
    </GlassDropdownMenu>
  );
}

// ========================================================= segmented ===
// A choice between two to four views or modes: the kit's tabs, whose
// selection travels as a lens. antd Segmented's props (options, value,
// onChange, block), plus `disabled` for the whole control.

type SegOption = string | { value: string; label: ReactNode; disabled?: boolean };

export function Segmented({ options, value, onChange, block, size, disabled, className, style, ...aria }: {
  options: SegOption[];
  /** Left out inside a Form.Item, which supplies value and onChange. */
  value?: string;
  onChange?: (v: string) => void;
  block?: boolean;
  size?: "small" | "middle" | "large";
  disabled?: boolean;
  className?: string;
  style?: CSSProperties;
  "aria-label"?: string;
}) {
  // An option that cannot be chosen is left out (the kit's tabs have no disabled option).
  const opts = options.map((o) => (typeof o === "string" ? { value: o, label: o } : o)).filter((o) => !("disabled" in o && o.disabled) || o.value === value).map(({ value, label }) => ({ value, label }));
  return (
    <span className={`m-seg inline-flex${block ? " flex w-full" : ""}${disabled ? " pointer-events-none opacity-50" : ""}`} style={style} inert={disabled || undefined}>
      <GlassTabs
        aria-label={aria["aria-label"] ?? "选择"}
        options={opts}
        value={value ?? null}
        onValueChange={(v) => onChange?.(v)}
        size={size === "small" ? "sm" : size === "large" ? "lg" : "md"}
        className={`${block ? "w-full *:flex-1" : ""} ${className ?? ""}`}
      />
    </span>
  );
}

// ============================================================== popover ===
// A little more about one thing, out of the small glass button that names
// it: the kit's popover, which unfolds out of its button.

export function Popover({ label, title, content, "aria-label": ariaLabel, className }: { label: ReactNode; title?: ReactNode; content: ReactNode; "aria-label"?: string; className?: string }) {
  return (
    <GlassPopover>
      <GlassPopoverTrigger aria-label={ariaLabel} className={`h-7 gap-1 px-3 text-[12px] [&_svg]:size-3.5 ${className ?? ""}`}>
        {label}
      </GlassPopoverTrigger>
      <GlassPopoverContent className="w-80 text-[13px] leading-relaxed">
        {title ? <GlassPopoverTitle className="text-[14px]">{title}</GlassPopoverTitle> : null}
        <div>{content}</div>
      </GlassPopoverContent>
    </GlassPopover>
  );
}

// ================================================================= cards ===
// The panel's cards (Section, Fold, Tile, the traffic card, an exit group)
// are the kit's card glass: frosted glass whose rim bends the page behind
// it. A card inside a card stays a plain group (one layer of glass).
//
// Built from the kit's GlassLayer with GlassCard's own glass (its optics,
// tint, frost, line and shadow, copied from components/liquid-glass/
// glass-card.tsx, MIT), because a card may be very tall (a long log page)
// and the engine draws a card into one canvas as tall as the card: past the
// GPU's texture limit (8192 CSS px on a 2x screen) that glass breaks, and
// long before it the canvas costs tens of megabytes. A card taller than
// GLASS_MAX_H keeps the same frosted look in CSS (GlassLayer `disabled`);
// its content is never remounted when it crosses the line.

const InCard = createContext(false);
const GLASS_MAX_H = 1600;
const CARD_OPTICS: GlassOptics = {
  bendMode: "radial",
  borderColor: "#000000",
  borderAlpha: 0,
  borderWidth: 0.95,
  outlineColor: "#000000",
  outlineAlpha: 0,
  outlineWidth: 0.1,
  frostMix: 1,
  frostEdge: 1,
  saturation: 1.5,
  refraction: 1,
  bendDepth: 0.7,
  bendCurve: 12,
  dispersion: 0,
  magnify: 0,
  light: 0,
  cursorLight: false,
  shadow: 0,
  dark: { tintColor: "#282828", tint: 0.62, borderColor: "#ffffff", borderAlpha: 0.45, outlineColor: "#000000", outlineAlpha: 0.17 },
};
const CARD_SHADOW = "0 16.5px 36px rgba(0, 0, 0, 0.08), 0 26.4px 55.9px rgba(0, 0, 0, 0.08)";
const CARD_LOOK = { "--glass-card-tint": "85%", "--glass-card-tint-dark": "62%", "--glass-card-blur": "3px" } as CSSProperties;
const CARD_FALLBACK =
  "border border-transparent bg-white/(--glass-card-tint) backdrop-blur-(--glass-card-blur) backdrop-saturate-150 dark:border-white/45 dark:bg-[#282828]/(--glass-card-tint-dark)";

export function Card({ as = "div", className = "", children, style, ref, ...rest }: { as?: "div" | "section"; className?: string; children?: ReactNode; ref?: Ref<HTMLDivElement> } & Omit<HTMLAttributes<HTMLElement>, "className" | "children">) {
  const nested = useContext(InCard);
  const [host, setHost] = useState<HTMLElement | null>(null);
  const [tall, setTall] = useState(false);
  useEffect(() => {
    if (!host || nested || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => setTall(host.offsetHeight > GLASS_MAX_H));
    ro.observe(host);
    return () => ro.disconnect();
  }, [host, nested]);
  const setRefs = useCallback(
    (el: HTMLDivElement | null) => {
      setHost(el);
      if (typeof ref === "function") ref(el);
      else if (ref) ref.current = el;
    },
    [ref],
  );
  // (A section and a div take the same props here.)
  const El = as as "div";
  if (nested) {
    return (
      <El ref={ref} className={className} style={style} {...(rest as HTMLAttributes<HTMLElement>)}>
        {children}
      </El>
    );
  }
  return (
    <InCard.Provider value>
      <El
        ref={setRefs}
        data-glass-host=""
        {...(as === "section" ? { role: rest.role ?? "region" } : null)}
        {...(rest as HTMLAttributes<HTMLElement>)}
        className={`m-card rounded-[16px] ${CARD_FALLBACK} ${className}`}
        style={{ ...CARD_LOOK, ...style }}
      >
        {/* The glass layer must be the host's first child. */}
        <GlassLayer material="clear" tint={0.85} blur={3} swell={false} optics={CARD_OPTICS} disabled={tall} />
        <span aria-hidden className="pointer-events-none absolute inset-0 rounded-[inherit]" style={{ zIndex: -2, boxShadow: CARD_SHADOW }} />
        {children}
      </El>
    </InCard.Provider>
  );
}
