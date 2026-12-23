import { Empty, Pagination, Skeleton, Table, type TableColumnType, type TableProps } from "antd";
import { isValidElement, useEffect, useMemo, useRef, useState, type HTMLAttributes, type Key, type ReactNode } from "react";
import { BREAKPOINTS, useMediaQuery } from "./ui_display";
import { EllipsisText } from "./ui_base";

// -------------------------------------------------------------------- tables

/**
 * How a column takes width (docs/ui-layout.md):
 * - fixed: exactly `width` px, never wraps (ids, counts, times, tags)
 * - flex: takes the remaining width, at least `width` px (default 160), wraps normally
 * - ellipsis: `width` px, one line cut with "…"; the full text is a
 *   keyboard-reachable tooltip
 * - actions: `width` px, pinned right with an opaque background
 */
export type ColKind = "fixed" | "flex" | "ellipsis" | "actions";

/**
 * Where a column goes when the table is shown as stacked cards (phone width,
 * see DataTable `stack`):
 * - title: the card's heading (one per table; the row's identity). Without
 *   one, the first column that declares no place is the heading.
 * - key: label + value, always visible (default)
 * - detail: label + value under the card's 「详情」 toggle, with `secondary`
 * - hidden: not shown in the card (its content is already in another field)
 * The `actions` column is always the card's top-right corner.
 */
export type CardRole = "title" | "key" | "detail" | "hidden";

export interface DataColumn<T> extends Omit<TableColumnType<T>, "width" | "fixed" | "ellipsis"> {
  kind?: ColKind;
  width?: number;
  /** Render the value in monospace with fixed-width digits (addresses, versions, rates, latencies). */
  mono?: boolean;
  /** Place of the column in the stacked cards (default "key"; the actions column is always the card's corner). */
  card?: CardRole;
}

const FLEX_MIN = 160;

/** Width antd gives the expand-icon column of a table with an expandable row. */
export const EXPAND_COL = 48;

/**
 * Width a table really has at a 1280 px viewport with the sidebar expanded
 * (216 px) and the content padding (24 px each side), measured in a real
 * browser on the local panel: the content column is 1016 px; a table directly
 * in the page gets all of it; a Section card takes 2 × 20 px padding + 2 × 1 px
 * border (974 px inside). Drawers and dialogs: their width minus 2 × 24 px body
 * padding. Smaller insets: a bordered card inside a section (WSS listener,
 * 2 × 12 + 2), a Collapse panel body (2 × 16 + 2) and an expanded table row
 * (2 × 16). The sum of a DataTable's declared minimum column widths (see
 * tableMinWidth) must not exceed the width of its container, or the table
 * scrolls at 1280 (docs/ui-layout.md, "Table width budget").
 */
export const TABLE_BUDGET = {
  viewport: 1280,
  page: 1016,
  section: 974,
  sectionInset: 42,
  drawerPadding: 48,
  modalPadding: 48,
  cardInset: 26,
  collapseInset: 34,
  expandedRowInset: 32,
} as const;

/**
 * The unlock matrix's column widths (rendered as a <colgroup> with
 * table-layout: fixed, so the browser uses exactly these; cell padding and
 * borders are inside them, box-sizing is border-box). `box` is the grid's
 * scroll box at 1280 (a Section's 974 px minus the box's 2 px border):
 * the service column plus 9 exit columns fit it without scrolling.
 */
export const MATRIX_LAYOUT = { box: TABLE_BUDGET.section - 2, firstCol: 180, exitCol: 86, fitExits: 9 } as const;

/**
 * The minimum width a DataTable forces: fixed / ellipsis / actions widths,
 * flex minimums (default 160) and the expand column when rows expand. This is
 * the table's `scroll.x`, so it is what has to fit its container.
 */
export function tableMinWidth<T>(columns: DataColumn<T>[], expandable: boolean): number {
  return columns.reduce((n, c) => n + (c.width ?? ((c.kind ?? "flex") === "flex" ? FLEX_MIN : 120)), 0) + (expandable ? EXPAND_COL : 0);
}

function prepareColumns<T extends object>(columns: DataColumn<T>[]): { cols: TableColumnType<T>[]; minWidth: number } {
  let minWidth = 0;
  const cols = columns.map((c): TableColumnType<T> => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { kind = "flex", width, mono, render, className, card, ...rest } = c;
    const cls = (extra: string) => [className, extra, mono && kind !== "ellipsis" ? "num" : ""].filter(Boolean).join(" ");
    if (kind === "flex") {
      const min = width ?? FLEX_MIN;
      minWidth += min;
      return { ...rest, render, className: cls("col-flex"), onCell: (r, i) => ({ ...(rest.onCell?.(r, i) ?? {}), style: { minWidth: min } }) };
    }
    const w = width ?? 120;
    minWidth += w;
    if (kind === "fixed") return { ...rest, render, width: w, className: cls("col-fixed") };
    // An actions column always has a header name (visually hidden when the page gave none).
    if (kind === "actions") return { ...rest, title: rest.title || <span className="sr-only">操作</span>, render, width: w, fixed: "right", className: cls("col-actions") };
    return {
      ...rest,
      width: w,
      ellipsis: { showTitle: false },
      className: cls("col-ellipsis"),
      render: (value, record, index) => {
        const node = render ? render(value, record, index) : value;
        return typeof node === "string" || typeof node === "number" ? <EllipsisText text={node} mono={mono} /> : (node as ReactNode);
      },
    };
  });
  return { cols, minWidth };
}

/**
 * Whether the scroll container `selector` (inside `ref`; omit it to measure the
 * ref itself) scrolls sideways and whether it is at its end, for the hint.
 */
export function useScrollHint(ref: { current: HTMLElement | null }, selector?: string) {
  const [state, setState] = useState({ overflow: false, atEnd: false });
  // The scrolled element can be replaced by a re-render (antd recreates the
  // table body), so look it up after each commit, but bind and measure only
  // when it is a different element: a keystroke elsewhere costs no layout.
  const bound = useRef<{ el: HTMLElement; inner: Element | null; off: () => void } | null>(null);
  useEffect(() => {
    const root = ref.current;
    const el = (selector ? root?.querySelector<HTMLElement>(selector) : root) ?? null;
    if (bound.current?.el === el && bound.current?.inner === (el?.firstElementChild ?? null)) return;
    bound.current?.off();
    bound.current = null;
    if (!el) return;
    const measure = () => {
      const overflow = el.scrollWidth > el.clientWidth + 2;
      const atEnd = el.scrollLeft + el.clientWidth >= el.scrollWidth - 2;
      setState((o) => (o.overflow === overflow && o.atEnd === atEnd ? o : { overflow, atEnd }));
    };
    measure();
    el.addEventListener("scroll", measure, { passive: true });
    window.addEventListener("resize", measure);
    const ro = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(measure);
    ro?.observe(el);
    // Content changes inside the same element (rows added) resize its scroll width only.
    const inner = el.firstElementChild;
    if (inner) ro?.observe(inner);
    bound.current = {
      el,
      inner,
      off: () => {
        el.removeEventListener("scroll", measure);
        window.removeEventListener("resize", measure);
        ro?.disconnect();
      },
    };
  });
  useEffect(() => () => bound.current?.off(), []);
  return state;
}

function ScrollHint({ overflow, atEnd }: { overflow: boolean; atEnd: boolean }) {
  if (!overflow) return null;
  return (
    <div className={atEnd ? "scroll-hint at-end" : "scroll-hint"} role="note">
      {atEnd ? "已到最右" : "还有更多列，可左右滚动 →"}
    </div>
  );
}

/**
 * The panel's table: antd Table with explicit column width classes (see
 * ColKind), an expandable row for secondary fields, pagination past
 * `pageSize` rows, and a visible hint when it scrolls inside its box.
 * Replaces `scroll={TABLE_SCROLL}`: the table is as wide as the sum of its
 * column widths (at least its container) instead of "max-content".
 */
export function DataTable<T extends object>({
  columns,
  secondary,
  pageSize = 20,
  pagination,
  expandable,
  stack = true,
  cardCap = true,
  ...rest
}: Omit<TableProps<T>, "columns" | "scroll"> & {
  columns: DataColumn<T>[];
  /** Secondary fields, shown in an expandable row. */
  secondary?: (record: T) => ReactNode;
  pageSize?: number;
  /**
   * Below the tablet breakpoint (phone width) show the rows as stacked cards
   * (label + value, actions in the card's corner, no sideways scrolling, no
   * pinned column). Default true; `false` keeps the scrolling table (wide
   * matrix-like tables).
   */
  stack?: boolean;
  /**
   * A phone shows ten cards first and grows on request. False when the page
   * pages the list itself (logs: one paging, so no record is skipped).
   */
  cardCap?: boolean;
}) {
  const wrap = useRef<HTMLDivElement>(null);
  const { cols, minWidth } = useMemo(() => prepareColumns(columns), [columns]);
  const hint = useScrollHint(wrap, ".ant-table-content");
  const phone = useMediaQuery(STACK_QUERY);
  const rows = (rest.dataSource ?? []).length;
  if (stack && phone) {
    return <DataCards<T> columns={columns} prepared={cols} secondary={secondary} pageSize={pageSize} pagination={pagination} expandable={expandable} cardCap={cardCap} {...rest} />;
  }
  return (
    <div className="data-table-wrap" ref={wrap} data-overflow={hint.overflow ? "true" : "false"}>
      <Table<T>
        size="middle"
        {...rest}
        className={["data-table", rest.className ?? ""].filter(Boolean).join(" ")}
        columns={cols}
        scroll={{ x: minWidth + (secondary || expandable?.expandedRowRender ? EXPAND_COL : 0) }}
        pagination={pagination ?? (rows > pageSize ? { pageSize, showSizeChanger: true, hideOnSinglePage: true } : false)}
        expandable={secondary ? { expandedRowRender: (r) => <div className="row-secondary">{secondary(r)}</div>, ...expandable } : expandable}
      />
      <ScrollHint {...hint} />
    </div>
  );
}

/** Media query of the stacked (card) table layout: below the tablet breakpoint. */
export const STACK_QUERY = `(max-width: ${BREAKPOINTS.tablet - 1}px)`;

function cellValue<T>(record: T, dataIndex: unknown): unknown {
  if (dataIndex === undefined || dataIndex === null) return undefined;
  const path = Array.isArray(dataIndex) ? dataIndex : [dataIndex];
  let v: unknown = record;
  for (const k of path) v = v == null ? undefined : (v as Record<string, unknown>)[k as string];
  return v;
}

function titleText(t: unknown): ReactNode {
  return typeof t === "function" ? null : (t as ReactNode);
}

/**
 * DataTable's stacked mode (phone width): one card per row. The column with
 * `card: "title"` is the heading, the actions column sits in the card's top
 * right, `key` columns are label + value rows, `detail` columns and
 * `secondary` / `expandable` go under a 「详情」 toggle. Same pagination,
 * row attributes (onRow, rowClassName) and expansion state as the table.
 */
/** Cards at a time on a phone: a page (paged lists) or a step (lists without paging). */
const CARD_STEP = 10;
/** (For tests: cards per page / step on a phone.) */
export const PHONE_CARDS = CARD_STEP;

function DataCards<T extends object>({
  columns,
  prepared,
  secondary,
  pageSize,
  pagination,
  expandable,
  dataSource,
  rowKey,
  onRow,
  rowClassName,
  locale,
  loading,
  className,
  cardCap = true,
  ...rest
}: Omit<TableProps<T>, "columns" | "scroll"> & {
  columns: DataColumn<T>[];
  prepared: TableColumnType<T>[];
  secondary?: (record: T) => ReactNode;
  cardCap?: boolean;
  pageSize: number;
}) {
  const data = (dataSource ?? []) as readonly T[];
  const pg = pagination === false ? null : pagination ?? (data.length > pageSize ? { pageSize, showSizeChanger: true, hideOnSinglePage: true } : null);
  const [ownPage, setOwnPage] = useState(1);
  const [ownSize, setOwnSize] = useState(pg?.pageSize ?? pageSize);
  const [ownOpen, setOwnOpen] = useState<readonly Key[]>(expandable?.defaultExpandedRowKeys ?? []);
  // Capped on a phone, unless the page controls its paging (its page numbers follow its own size).
  const size = pg?.current !== undefined || !cardCap ? pg?.pageSize ?? ownSize : Math.min(pg?.pageSize ?? ownSize, CARD_STEP);
  const pages = Math.max(1, Math.ceil(data.length / size));
  const current = pg ? Math.min(Math.max(1, pg.current ?? ownPage), pages) : 1;
  // A list without paging grows in steps on a phone instead of all at once.
  const [limit, setLimit] = useState(CARD_STEP);
  const shown = pg ? data.slice((current - 1) * size, current * size) : cardCap ? data.slice(0, limit) : data;
  const open = expandable?.expandedRowKeys ?? ownOpen;
  const keyOf = (r: T, i: number): Key =>
    typeof rowKey === "function" ? (rowKey as (r: T, i?: number) => Key)(r, i) : ((r as Record<string, unknown>)[(rowKey as string) ?? "key"] as Key) ?? i;
  const toggle = (r: T, k: Key) => {
    const was = open.includes(k);
    const next = was ? open.filter((x) => x !== k) : [...open, k];
    if (!expandable?.expandedRowKeys) setOwnOpen(next);
    expandable?.onExpandedRowsChange?.(next);
    expandable?.onExpand?.(!was, r);
  };
  const render = (c: TableColumnType<T>, r: T, i: number): ReactNode => {
    const v = cellValue(r, (c as { dataIndex?: unknown }).dataIndex);
    const out = c.render ? c.render(v, r, i) : v;
    return (out ?? null) as ReactNode;
  };
  // Without an explicit "title" column, the first column that declares no place is the card's heading.
  const implicitTitle = columns.some((c) => c.card === "title") ? -1 : columns.findIndex((c) => c.kind !== "actions" && c.card === undefined);
  const cols = columns.map((c, i) => ({
    def: c,
    col: prepared[i],
    role: (c.kind === "actions" ? "actions" : i === implicitTitle ? "title" : (c.card ?? "key")) as CardRole | "actions",
  }));
  const titleCol = cols.find((c) => c.role === "title");
  const actionCols = cols.filter((c) => c.role === "actions");
  const keyCols = cols.filter((c) => c.role === "key");
  const detailCols = cols.filter((c) => c.role === "detail");
  const expandRender = secondary ? (r: T) => <div className="row-secondary">{secondary(r)}</div> : expandable?.expandedRowRender;
  // A field with nothing in it ("—" or empty) is left out of the card.
  const field = (c: (typeof cols)[number], r: T, i: number, j: number) => {
    const v = render(c.col, r, i);
    const dash = (x: unknown) => x === "—" || x === "" || (isValidElement(x) && (x.props as { children?: unknown }).children === "—");
    if (v === null || v === undefined || dash(v)) return null;
    return (
      <div className="data-card-field" key={j}>
        <dt>{titleText(c.def.title)}</dt>
        <dd>{v}</dd>
      </div>
    );
  };
  if (loading && data.length === 0) {
    return (
      <div className="data-table-wrap data-cards-wrap" data-stacked="true">
        <Skeleton active paragraph={{ rows: 3 }} />
      </div>
    );
  }
  return (
    <div className="data-table-wrap data-cards-wrap" data-stacked="true" data-overflow="false" {...pickData(rest)}>
      {data.length === 0 ? (
        <div className="data-cards-empty">{(locale?.emptyText as ReactNode) ?? <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无数据" />}</div>
      ) : (
        <ul className={["data-cards", className ?? ""].filter(Boolean).join(" ")}>
          {shown.map((r, i) => {
            const k = keyOf(r, i);
            const attrs = (onRow?.(r, i) ?? {}) as HTMLAttributes<HTMLElement> & Record<string, unknown>;
            const extraCls = typeof rowClassName === "function" ? rowClassName(r, i, 0) : rowClassName ?? "";
            const canExpand = !!expandRender && (expandable?.rowExpandable ? expandable.rowExpandable(r) : true);
            const hasMore = canExpand || detailCols.length > 0;
            const isOpen = open.includes(k);
            const moreId = `card-more-${String(k)}`;
            return (
              <li {...attrs} key={k} data-row-key={String(k)} className={["data-card", extraCls, attrs.className ?? ""].filter(Boolean).join(" ")}>
                <div className="data-card-head">
                  <div className="data-card-title">{titleCol ? render(titleCol.col, r, i) : null}</div>
                  {actionCols.length > 0 ? (
                    <div className="data-card-actions" data-card-actions="">
                      {actionCols.map((c, j) => (
                        <span key={j}>{render(c.col, r, i)}</span>
                      ))}
                    </div>
                  ) : null}
                </div>
                {keyCols.length > 0 ? <dl className="data-card-fields">{keyCols.map((c, j) => field(c, r, i, j))}</dl> : null}
                {hasMore ? (
                  <>
                    <button type="button" className="data-card-toggle explain-toggle" aria-expanded={isOpen} aria-controls={moreId} onClick={() => toggle(r, k)}>
                      {isOpen ? "收起" : "更多信息"}
                    </button>
                    <div id={moreId} className="data-card-more" hidden={!isOpen}>
                      {isOpen ? (
                        <>
                          {detailCols.length > 0 ? <dl className="data-card-fields">{detailCols.map((c, j) => field(c, r, i, j))}</dl> : null}
                          {canExpand && expandRender ? expandRender(r, i, 0, true) : null}
                        </>
                      ) : null}
                    </div>
                  </>
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
      {!pg && cardCap && data.length > limit ? (
        <button type="button" className="ghost-btn data-cards-more" onClick={() => setLimit((n) => n + CARD_STEP)}>
          再显示 {Math.min(CARD_STEP, data.length - limit)} 条（共 {data.length} 条）
        </button>
      ) : null}
      {pg && !(pg.hideOnSinglePage && pages <= 1) ? (
        <Pagination
          className="data-cards-pagination"
          size="small"
          current={current}
          pageSize={size}
          total={data.length}
          showSizeChanger={pg.showSizeChanger}
          pageSizeOptions={pg.pageSizeOptions}
          showTotal={pg.showTotal}
          onChange={(p, s) => {
            setOwnPage(s !== size ? 1 : p);
            setOwnSize(s);
            pg.onChange?.(p, s);
          }}
        />
      ) : null}
    </div>
  );
}

/** data-* attributes passed to a DataTable (e.g. data-testid) go onto the card list's wrapper. */
function pickData(o: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(o).filter(([k]) => k.startsWith("data-") || k.startsWith("aria-")));
}

/**
 * Wrapper for wide grids (unlock matrix, coverage table): the grid scrolls
 * inside this box, its first column stays frozen (opaque), and a hint says
 * there is more to the right. Put a `<table>` inside; cells hold <GridCell>.
 * The box is focusable so the keyboard can scroll it.
 */
export function WideGrid({ children, label }: { children: ReactNode; label: string }) {
  const box = useRef<HTMLDivElement>(null);
  const hint = useScrollHint(box);
  return (
    <div className="wide-grid" data-overflow={hint.overflow ? "true" : "false"}>
      <div className="wide-grid-scroll" ref={box} tabIndex={0} role="region" aria-label={label}>
        {children}
      </div>
      <ScrollHint {...hint} />
    </div>
  );
}

/**
 * A compact grid cell: the result on one line (chips never wrap), an optional
 * one-line note under it, cut with "…" and readable on hover/focus.
 */
export function GridCell({ children, note }: { children: ReactNode; note?: string | null }) {
  return (
    <div className="grid-cell">
      <div className="grid-cell-main">{children}</div>
      {note ? <EllipsisText className="grid-cell-note" text={note} /> : null}
    </div>
  );
}
