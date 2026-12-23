// Shared building blocks for every page. See web/README.md「面板约定」.
// The shell-level part (status tags, errors, links, monospace text, the
// pending-install indicator) is in ui_base.tsx and re-exported here.

import {
  EllipsisOutlined,
} from "@ant-design/icons";
import {
  Button,
  Dropdown,
  Empty,
  Input,
  Skeleton,
  Space,
  type InputProps,
} from "antd";
import {
  createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { ApiError, isApiError } from "./api";
import { href, useOptionalRouter } from "./state";
import { tabGroupOf } from "./page_tabs";
import {
  STATUS,
  StatusTag,
  EllipsisText,
  ApiErrorAlert,
  Link,
  type StatusKind,
} from "./ui_base";

import { Tip } from "./ui_display";
import { HelpSlotContext, Note, PageHelpContext } from "./ui_help";

// ============================================================== page layout ===

/**
 * Header of every page: the title (the page's one h1) and its actions. No
 * subtitle and no 「说明」 on the page: explanations live in the one usage
 * guide (使用说明, the header's question-mark button). The action area
 * wraps, so it can never widen the page. `menu` puts the secondary actions
 * behind a 「…」 dropdown; keep the one primary action in `extra`.
 */
export function PageHeader({
  title,
  extra,
  menu,
}: {
  title: ReactNode;
  extra?: ReactNode;
  menu?: MoreAction[];
}) {
  const items = (menu ?? []).filter(Boolean);
  return (
    <div className="page-header">
      <div className="page-header-text">
        <h1 className="page-title" data-testid="page-title">
          {title}
        </h1>
      </div>
      {extra || items.length > 0 ? (
        <div className="page-header-extra" data-testid="page-header-actions">
          {extra}
          {items.length > 0 ? (
            <Dropdown
              trigger={["click"]}
              menu={{
                items: items.map((m) => ({ key: m.key, label: m.label, icon: m.icon, danger: m.danger, disabled: m.disabled })),
                onClick: ({ key }) => items.find((m) => m.key === key)?.onClick(),
              }}
            >
              <Button icon={<EllipsisOutlined />} aria-label="更多操作" data-testid="page-more" />
            </Dropdown>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export function Page({
  title,
  extra,
  menu,
  children,
}: {
  title: ReactNode;
  extra?: ReactNode;
  menu?: MoreAction[];
  children: ReactNode;
}) {
  const shellSlot = useContext(HelpSlotContext);
  // Outside the shell (a page mounted alone) the explanations go to a hidden
  // store of the page's own, so the page still shows none.
  const [own, setOwn] = useState<HTMLElement | null>(null);
  const slot = shellSlot ?? own;
  const add = useCallback(() => () => undefined, []);
  const ctx = useMemo(() => ({ target: slot, add }), [slot, add]);
  const router = useOptionalRouter();
  const group = router ? tabGroupOf(router.route.page) : undefined;
  return (
    <div className="page" data-testid="page">
      <PageHeader title={title} extra={extra} menu={menu} />
      {group && router ? (
        <nav className="page-tabs" aria-label={`${group.title}的标签`}>
          {group.tabs.map((t) => (
            <a
              key={t.key}
              href={href(t.key)}
              aria-current={t.key === router.route.page ? "page" : undefined}
              onClick={(e) => {
                e.preventDefault();
                // The current tab keeps its address (?section= and the like).
                if (t.key !== router.route.page) router.navigate(href(t.key));
              }}
            >
              {t.label}
            </a>
          ))}
        </nav>
      ) : null}
      {shellSlot ? null : <div ref={setOwn} hidden data-testid="page-help" />}
      <PageHelpContext.Provider value={ctx}>{children}</PageHelpContext.Provider>
    </div>
  );
}

/** A titled block inside a page. */
export function Section({ title, extra, help, children, id }: { title: ReactNode; extra?: ReactNode; help?: ReactNode; children: ReactNode; id?: string }) {
  const headId = useId();
  return (
    <section className="section" id={id} aria-labelledby={headId}>
      <div className="section-head">
        <h2 className="section-title" id={headId}>
          {title}
        </h2>
        {extra ? <div>{extra}</div> : null}
      </div>
      {help ? <Note title={title}>{help}</Note> : null}
      {children}
    </section>
  );
}

/**
 * A collapsible section: the title and a one-line summary are always
 * visible; the details open on click. Children stay mounted (hidden), so
 * anchors, forms and their state survive collapsing. Problems belong in the
 * summary (coloured); everything else stays muted.
 */
/** Whether folds start open (a test or an embedding can open every fold; the panel starts them closed). */
export const FoldsOpenContext = /* @__PURE__ */ createContext(false);

export function Fold({
  title,
  summary,
  extra,
  defaultOpen = false,
  openSignal,
  id,
  testId,
  children,
}: {
  title: ReactNode;
  summary?: ReactNode;
  extra?: ReactNode;
  defaultOpen?: boolean;
  /** Changes on every link to this fold: opens it again even if it was closed by hand. */
  openSignal?: number;
  id?: string;
  testId?: string;
  children: ReactNode;
}) {
  const allOpen = useContext(FoldsOpenContext);
  const [open, setOpen] = useState(defaultOpen || allOpen);
  useEffect(() => {
    if (defaultOpen) setOpen(true);
  }, [defaultOpen, openSignal]);
  const headId = useId();
  const bodyId = useId();
  return (
    <section className="section fold" id={id} aria-labelledby={headId} data-testid={testId} data-open={open ? "true" : "false"}>
      <div className="section-head fold-head">
        <h2 className="section-title" id={headId}>
          <button type="button" className="fold-toggle" aria-expanded={open} aria-controls={bodyId} onClick={() => setOpen((o) => !o)}>
            {title}
          </button>
        </h2>
        {summary ? <span className="fold-summary">{summary}</span> : null}
        {extra ? <div className="fold-extra">{extra}</div> : null}
      </div>
      <div id={bodyId} className="fold-body" hidden={!open}>
        {children}
      </div>
    </section>
  );
}

// =============================================================== data hooks ===

export interface ApiState<T> {
  data: T | undefined;
  error: ApiError | null;
  loading: boolean;
  /** Re-run the loader; keeps the old data while loading. */
  reload: (background?: boolean) => Promise<void>;
  /** Replace the data locally (after a mutation returned the new object). */
  setData: (fn: T | ((old: T | undefined) => T | undefined)) => void;
}

function toApiError(e: unknown): ApiError {
  if (isApiError(e)) return e;
  return new ApiError(0, { error: e instanceof Error ? e.message : String(e) }, "client");
}

/** `const servers = useApi(() => api.listServers(), [])`. */
export function useApi<T>(loader: () => Promise<T>, deps: unknown[] = []): ApiState<T> {
  const [data, setDataState] = useState<T | undefined>(undefined);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const seq = useRef(0);
  const loaderRef = useRef(loader);
  loaderRef.current = loader;

  const reload = useCallback(async (background = false) => {
    const my = ++seq.current;
    if (!background) setLoading(true);
    try {
      const d = await loaderRef.current();
      if (my !== seq.current) return;
      setDataState(d);
      setError(null);
    } catch (e) {
      if (my !== seq.current) return;
      setError(toApiError(e));
    } finally {
      if (my === seq.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  const setData = useCallback((fn: T | ((old: T | undefined) => T | undefined)) => {
    setDataState((old) => (typeof fn === "function" ? (fn as (o: T | undefined) => T | undefined)(old) : fn));
  }, []);

  return { data, error, loading, reload, setData };
}

/**
 * Runs mutations: `busy` disables the buttons while one is in flight, `error`
 * holds the last failure (show it with <ApiErrorAlert>); `onError` gets it
 * right away (e.g. to put a `field` error on a form field).
 * `const act = useAction(); act.run(() => api.deleteServer(id))`.
 */
export function useAction() {
  const [busy, setBusy] = useState<string | false>(false);
  const [error, setError] = useState<ApiError | null>(null);
  const run = useCallback(
    async <R,>(fn: () => Promise<R>, key = "default", onError?: (e: ApiError) => void): Promise<R | undefined> => {
      setBusy(key);
      setError(null);
      try {
        return await fn();
      } catch (e) {
        const ae = toApiError(e);
        setError(ae);
        onError?.(ae);
        return undefined;
      } finally {
        setBusy(false);
      }
    },
    [],
  );
  return { run, busy, error, setError, clear: () => setError(null) };
}

// =============================================================== data view ===

/**
 * Loading (skeleton), error (message + retry), empty (what it is + primary
 * action) and data, in one place:
 * `<DataView state={servers} isEmpty={d => d.servers.length === 0} empty={…}>{d => …}</DataView>`.
 */
export function DataView<T>({
  state,
  isEmpty,
  empty,
  children,
  rows = 4,
}: {
  state: ApiState<T>;
  isEmpty?: (d: T) => boolean;
  empty?: ReactNode;
  children: (d: T) => ReactNode;
  rows?: number;
}) {
  if (state.data === undefined) {
    if (state.error) return <ApiErrorAlert error={state.error} onRetry={() => void state.reload()} />;
    return <Skeleton active paragraph={{ rows }} />;
  }
  return (
    <>
      {state.error ? <ApiErrorAlert error={state.error} onRetry={() => void state.reload()} /> : null}
      {isEmpty && isEmpty(state.data) && empty ? empty : children(state.data)}
    </>
  );
}

/** Empty state: what this is, and the primary action. */
export function EmptyState({ title, description, action }: { title: ReactNode; description?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty-state">
      <Empty
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        description={
          <div>
            <div className="empty-title">{title}</div>
            {description ? <Note>{description}</Note> : null}
          </div>
        }
      >
        {action}
      </Empty>
    </div>
  );
}

/**
 * Offers text as a file download, built in the browser (no network, no
 * storage). The object URL is revoked right away.
 */
export function downloadText(filename: string, text: string) {
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

// =================================================================== tables ===

/**
 * LEGACY (kept so pages not yet migrated behave as before; new work uses
 * <DataTable>, see docs/ui-layout.md). Table props: the table is as wide as its
 * content and scrolls sideways inside its own box when the page is narrower
 * (never clipping columns). Give the name column `className: "cell-name"`
 * (no wrapping), long free text `className: "cell-text"` with a width, and
 * the action column `fixed: "right"` with `className: "cell-actions"`.
 */
export const TABLE_SCROLL = { x: "max-content" } as const;

export interface MoreAction {
  key: string;
  label: ReactNode;
  icon?: ReactNode;
  danger?: boolean;
  disabled?: boolean;
  onClick: () => void;
}

/**
 * Row actions in a table: the one or two actions used most stay as buttons,
 * the rest go into a "…" menu, so the column stays narrow and nothing is cut.
 * `label` names the row for the menu button ("<name> 的更多操作").
 */
export function RowActions({ children, more, label }: { children?: ReactNode; more?: MoreAction[]; label: string }) {
  const items = (more ?? []).filter(Boolean);
  return (
    <Space size={2} className="table-actions">
      {children}
      {items.length > 0 ? (
        <Dropdown
          trigger={["click"]}
          menu={{
            items: items.map((m) => ({ key: m.key, label: m.label, icon: m.icon, danger: m.danger, disabled: m.disabled })),
            onClick: ({ key }) => items.find((m) => m.key === key)?.onClick(),
          }}
        >
          <Button type="text" size="small" icon={<EllipsisOutlined />} aria-label={`${label} 的更多操作`} />
        </Dropdown>
      ) : null}
    </Space>
  );
}

// ================================================================ misc bits ===

/** One Facts row: [label, value] or [label, value, "stacked"] to put a long value on its own line. */
export type FactItem = [ReactNode, ReactNode] | [ReactNode, ReactNode, "stacked"];

/**
 * Key/value rows. The label column is at least `labelMin` px wide and never
 * wraps; the value cell may shrink to nothing and breaks long text inside
 * itself, so a long value can no longer squeeze the label. A row marked
 * "stacked" (or all rows with `stacked`) puts the value on its own line
 * under the label.
 */
export function Facts({ items, stacked, labelMin }: { items: FactItem[]; stacked?: boolean; labelMin?: number }) {
  return (
    <dl className={stacked ? "facts facts-stacked" : "facts"} style={labelMin ? ({ "--m-fact-label": `${labelMin}px` } as CSSProperties) : undefined}>
      {items.map(([k, v, mode], i) => (
        <div key={i} className={mode === "stacked" ? "fact fact-stacked" : "fact"}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * One "label: value" row for tiles and cards (what the overview's local Row
 * was). Same rules as Facts: the label never wraps and keeps its width, the
 * value wraps inside its own cell. `stacked` puts the value under the label.
 */
export function KV({ label, children, stacked }: { label: ReactNode; children: ReactNode; stacked?: boolean }) {
  return (
    <div className={stacked ? "kv kv-stacked" : "kv"}>
      <span className="kv-label">{label}</span>
      <span className="kv-value">{children}</span>
    </div>
  );
}

/** Small tile used on the overview and summary rows. */
export function Tile({ title, extra, children, to }: { title: ReactNode; extra?: ReactNode; children: ReactNode; to?: string }) {
  return (
    <div className="tile">
      <div className="tile-head">
        <span className="tile-title">{to ? <Link to={to}>{title}</Link> : title}</span>
        {extra}
      </div>
      <div className="tile-body">{children}</div>
    </div>
  );
}

export function bytes(n: number) {
  if (n < 1024) return `${n} B`;
  const u = ["KiB", "MiB", "GiB", "TiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${u[i]}`;
}

// ===================================================== layout primitives ===
// The global layout rules live in styles.css and here; docs/ui-layout.md is
// the reference (rules, recipes, migration notes, browser-only checks).

/**
 * The breakpoints of the panel, stated once. CSS cannot read these, so the
 * media queries in styles.css repeat them as max-width values (marked
 * "BREAKPOINT" there): desktop-xl >= 1440, desktop >= 1280 (every table shows
 * its key columns without sideways scrolling from here up), laptop 1024
 * (max-width 1279 and down: secondary columns move into the expandable row),
 * tablet 768 (max-width 1023 / 767: one-column grids, header actions fill
 * the row), phone 390 (max-width 479: tables scroll in their box or become
 * cards, buttons keep a 32 px touch height).
 */

/**
 * A toolbar that sticks under the top bar as ONE continuous opaque area: its
 * top is the top bar's height (--m-topbar-h) minus the border pixel, and its
 * background is opaque, so no table row shows through between the two.
 */
export function StickyBar({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={["sticky-bar", className ?? ""].filter(Boolean).join(" ")}>{children}</div>;
}

export type SafetyKind = "unverified" | "failclosed" | "signoff";

const SAFETY: Record<SafetyKind, { status: StatusKind; label: string }> = {
  unverified: { status: "unverified", label: "未验证" },
  failclosed: { status: "attention", label: "失败关闭" },
  signoff: { status: "signoff", label: "待人工签收" },
};

/**
 * A safety-relevant notice: not verified, fail-closed, needs a human
 * sign-off. Always fully visible; there is deliberately no collapse, summary
 * or popover prop. Keep the wording short, but do not drop it.
 */
export function SafetyNotice({ kind, title, children }: { kind: SafetyKind; title?: ReactNode; children?: ReactNode }) {
  const k = SAFETY[kind];
  // "未验证" stays visible as a tag (plus its short title); the explanation of
  // what is not verified is behind 「说明」. Fail-closed and sign-off notices are
  // blocking statements and stay fully visible.
  const collapse = kind === "unverified";
  return (
    <div className={`safety-notice safety-${kind}`} role="note" data-safety={kind}>
      <StatusTag kind={k.status}>{k.label}</StatusTag>
      <div className="safety-text">
        {title ? <div className="safety-title">{title}</div> : null}
        {children ? collapse ? <Note>{children}</Note> : <div>{children}</div> : null}
      </div>
    </div>
  );
}

/**
 * A short status tag plus ONE line of reason. The reason is not part of the
 * tag and repeats nothing: empty, duplicate and already-contained reasons
 * (also when equal to the label) are dropped, the rest joined with "；".
 * One line, cut with "…" with the full text on hover/focus; `wrap` lets it
 * wrap (use it where the reason is itself safety-relevant).
 */
export function StatusReason({
  kind,
  label,
  reason,
  wrap,
}: {
  kind: StatusKind;
  label?: ReactNode;
  reason?: string | (string | null | undefined)[] | null;
  wrap?: boolean;
}) {
  const text = joinReasons(reason, typeof label === "string" ? label : STATUS[kind].label);
  return (
    <div className="status-reason" data-status={kind}>
      <StatusTag kind={kind}>{label}</StatusTag>
      {text ? wrap ? <span className="status-reason-text wrap">{text}</span> : <EllipsisText className="status-reason-text" text={text} /> : null}
    </div>
  );
}

/**
 * A status label made of several dot-separated facts ("未验证 · 状态过期"):
 * the tag holds only the first, short part; the rest follows as one line of
 * muted text (`detail="inline"`, cut with "…") or only in the tooltip and for
 * screen readers (`detail="hidden"`, for tight rows such as overview tiles).
 * The wrapper carries `data-status` and the whole label as its text.
 */
export function SplitStatus({
  kind,
  label,
  title,
  detail = "inline",
  testId,
}: {
  kind: StatusKind;
  label: string;
  title?: ReactNode;
  detail?: "inline" | "hidden";
  testId?: string;
}) {
  const [head, ...rest] = label.split(" · ");
  const tail = rest.join(" · ");
  const tag = <StatusTag kind={kind}>{head}</StatusTag>;
  return (
    <span className={`split-status split-${detail}`} data-status={kind} data-testid={testId}>
      {title || (detail === "hidden" && tail) ? (
        <Tip title={title ?? label}>
          <span className="split-status-tag" tabIndex={detail === "hidden" ? 0 : undefined}>
            {tag}
          </span>
        </Tip>
      ) : (
        tag
      )}
      {tail ? (
        detail === "hidden" ? (
          <span className="sr-only"> · {tail}</span>
        ) : (
          <span className="split-status-detail">
            <span className="split-status-sep"> · </span>
            {tail}
          </span>
        )
      ) : null}
    </span>
  );
}

/** Reasons without blanks, duplicates, parts of a longer reason, or the label itself; joined with "；". */
export function joinReasons(reason: string | (string | null | undefined)[] | null | undefined, label?: string): string {
  const list = (Array.isArray(reason) ? reason : [reason]).map((r) => (r ?? "").trim()).filter((r) => r !== "" && r !== label);
  const uniq = list.filter((r, i) => list.indexOf(r) === i);
  return uniq.filter((r) => !uniq.some((o) => o !== r && o.includes(r))).join("；");
}

// ================================================================ regions ===

const REGION_NAMES: Record<string, string> = {
  hk: "香港",
  tw: "台湾",
  mo: "澳门",
  cn: "中国大陆",
  jp: "日本",
  kr: "韩国",
  sg: "新加坡",
  my: "马来西亚",
  th: "泰国",
  vn: "越南",
  ph: "菲律宾",
  id: "印度尼西亚",
  in: "印度",
  au: "澳大利亚",
  us: "美国",
  ca: "加拿大",
  gb: "英国",
  uk: "英国",
  de: "德国",
  fr: "法国",
  nl: "荷兰",
  tr: "土耳其",
  ru: "俄罗斯",
  br: "巴西",
};

/** "hk" → "香港 · HK"; unknown codes stay as typed; empty → "未设地区". */
export function regionLabel(code: string | undefined | null): string {
  const c = (code ?? "").trim();
  if (!c) return "未设地区";
  const name = REGION_NAMES[c.toLowerCase()];
  return name ? `${name} · ${c.toUpperCase()}` : c.toUpperCase();
}

export const REGION_CODES = /* @__PURE__ */ Object.keys(REGION_NAMES).filter((c) => c !== "uk");

/** The fields a group label needs (RegionGroup, RegionGroupView, unlock rows …). */
export interface GroupNameLike {
  id: string;
  name: string;
  region?: string;
}

const groupNameKey = (name: string) => name.trim().toLocaleLowerCase();

/**
 * Display name of a region group that stays unambiguous: the plain name
 * when no other group in `all` has the same name (trimmed, case-insensitive),
 * otherwise the name with its region and its stable ID, e.g.
 * "香港（香港 · HK · hk-home）". Pickers, lists and messages all use it so
 * two groups called the same can always be told apart.
 */
export function groupLabel(g: GroupNameLike, all: readonly GroupNameLike[] | null | undefined): string {
  const name = g.name?.trim() || g.id;
  if (!all || !isDuplicateGroupName(g, all)) return name;
  return `${name}（${regionLabel(g.region)} · ${g.id}）`;
}

/** Another group in `all` has the same display name. */
export function isDuplicateGroupName(g: GroupNameLike, all: readonly GroupNameLike[]): boolean {
  const k = groupNameKey(g.name?.trim() || g.id);
  return all.some((o) => o.id !== g.id && groupNameKey(o.name?.trim() || o.id) === k);
}

/**
 * A search box that keeps what is typed in its own state, so a keystroke
 * re-renders only the box, and reports the text after `delay` ms of no
 * typing (clearing reports at once). A change of `value` from outside (a
 * reset) replaces the box's text.
 */
export function SearchInput({ value, onSearch, delay = 250, ...rest }: Omit<InputProps, "value" | "onChange"> & {
  value: string;
  onSearch: (text: string) => void;
  delay?: number;
}) {
  const [draft, setDraft] = useState(value);
  const latest = useRef(onSearch);
  latest.current = onSearch;
  const sent = useRef(value);
  useEffect(() => {
    if (value !== sent.current) {
      sent.current = value;
      setDraft(value);
    }
  }, [value]);
  useEffect(() => {
    if (draft === sent.current) return;
    const send = () => {
      sent.current = draft;
      latest.current(draft);
    };
    if (draft === "") {
      send();
      return;
    }
    const t = window.setTimeout(send, delay);
    return () => window.clearTimeout(t);
  }, [draft, delay]);
  return <Input {...rest} value={draft} onChange={(e) => setDraft(e.target.value)} />;
}
