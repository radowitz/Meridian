import { QuestionCircleOutlined } from "@ant-design/icons";
import { Popover } from "antd";
import { createContext, useContext, useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";

/**
 * Where a page's explanations go: every Note/Help rendered in the page body
 * (outside drawers, dialogs, popovers, alerts and data tables) is moved
 * through a portal into the current page's section of the usage guide
 * (HelpGuide). The shell provides the target node; it is attached to the
 * guide while the guide is open and detached otherwise, so the page itself
 * shows no explanation.
 */
interface PageHelpCtx {
  target: HTMLElement | null;
  add: () => () => void;
}
export const PageHelpContext = createContext<PageHelpCtx | null>(null);

/** The shell's guide slot for the current page (HelpGuide). */
export const HelpSlotContext = createContext<HTMLElement | null>(null);

/** Where a Note/Help stays in place instead of moving into the usage guide: dialogs and drawers (their own panel), table rows, and the explanation of a state (alerts, empty states, safety notices) next to that state. */
const NOTE_LOCAL = ".ant-drawer, .ant-modal, .ant-popover, .ant-alert, .empty-state, .safety-notice, .ant-table-wrapper, .data-cards, .page-header, .help-guide, [data-note-local]";

function useHoist(ref: { current: HTMLElement | null }): HTMLElement | null {
  const ctx = useContext(PageHelpContext);
  const [hoist, setHoist] = useState(false);
  useLayoutEffect(() => {
    if (!ctx || hoist) return;
    const el = ref.current;
    if (el && el.isConnected && !el.closest(NOTE_LOCAL)) setHoist(true);
  }, [ctx, hoist, ref]);
  const add = ctx?.add;
  useEffect(() => (hoist && add ? add() : undefined), [hoist, add]);
  return hoist && ctx?.target ? ctx.target : null;
}

function HoistedHelp({ target, title, children, testId }: { target: HTMLElement; title?: ReactNode; children: ReactNode; testId?: string }) {
  return createPortal(
    <div className="page-help-item" data-testid={testId}>
      {title ? <h3 className="page-help-title">{title}</h3> : null}
      <div>{children}</div>
    </div>,
    target,
  );
}

/**
 * Collapsed explanation: a small 「? 说明」 toggle; the text only renders
 * (inline below, or in a popover) after it is opened. The default state of
 * every page shows no explanatory prose beyond its one-sentence header.
 */
export function Note({
  children,
  label = "说明",
  mode = "inline",
  defaultOpen = false,
  inline,
  testId,
  title,
}: {
  children: ReactNode;
  testId?: string;
  /** Heading of this piece once it is moved into the page's 「说明」. */
  title?: ReactNode;
  label?: string;
  mode?: "inline" | "popover";
  defaultOpen?: boolean;
  /** Render as an inline-level element (inside a line of text). */
  inline?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const id = useId();
  const probe = useRef<HTMLElement | null>(null);
  const target = useHoist(probe);
  const Box = inline ? "span" : "div";
  if (target) return <HoistedHelp target={target} title={title} testId={testId}>{children}</HoistedHelp>;
  if (mode === "popover") {
    return (
      <Box ref={probe as never} className="explain explain-popover note" data-testid={testId}>
        <Popover trigger="click" content={<div className="explain-pop">{children}</div>}>
          <button type="button" className="explain-toggle" aria-label={label}>
            <QuestionCircleOutlined aria-hidden="true" /> {label}
          </button>
        </Popover>
      </Box>
    );
  }
  return (
    <Box ref={probe as never} className="explain note" data-testid={testId}>
      <button type="button" className="explain-toggle" aria-expanded={open} aria-controls={id} onClick={() => setOpen((o) => !o)}>
        <QuestionCircleOutlined aria-hidden="true" /> {open ? "收起" : label}
      </button>
      <div id={id} className="explain-more" hidden={!open}>
        {children}
      </div>
    </Box>
  );
}

/** Field/title help. Native button supports Enter/Space; Escape closes and
 * returns focus. Never put errors, blocking reasons or consequences here. */
export function Help({ title, children, testId }: { title: string; children: ReactNode; testId?: string }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const button = useRef<HTMLButtonElement>(null);
  const probe = useRef<HTMLDivElement>(null);
  const target = useHoist(probe);
  if (target) {
    // Moved into the page's single 说明: nothing is left in place.
    return <HoistedHelp target={target} title={title} testId={testId}>{children}</HoistedHelp>;
  }
  return (
    <div ref={probe} className="field-help" data-testid={testId} onKeyDown={(e) => {
      if (e.key === "Escape" && open) {
        e.stopPropagation();
        setOpen(false);
        button.current?.focus();
      }
    }}>
      <span>{title}</span>{" "}
      <button ref={button} type="button" className="help-button" aria-label={`${title}：帮助`} aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
        <QuestionCircleOutlined aria-hidden="true" />
      </button>
      <div id={id} className="field-help-content" hidden={!open}>{children}</div>
    </div>
  );
}
