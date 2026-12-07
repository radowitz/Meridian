// The main navigation dock: a tray of the liquid glass kit's card glass
// (GlassCard, components/liquid-glass) holding the most used pages, whose
// current page is marked by the kit's travelling lens (GlassLens): it slides
// from page to page, swells into clear glass on the way, and a press and drag
// takes it along. Each page is a real link underneath.

import type { MouseEvent } from "react";
import { GlassCard } from "../components/liquid-glass/glass-card";
import { GlassLens } from "../components/liquid-glass/glass-lens";

export interface DockItem {
  key: string;
  label: string;
  /** Read by screen readers and shown on hover, when the label is a short form. */
  title?: string;
  href: string;
  /** SVG path data in a 24×24 box, stroked. */
  icon: string;
}

export function GlassDock({ items, active, onSelect, compact = false }: { items: DockItem[]; active: string | null; onSelect: (key: string, e: MouseEvent) => void; compact?: boolean }) {
  return (
    <GlassCard className="glass-dock rounded-full p-1.5" tint={0.55} blur={6}>
      <div data-glass-host="" className="relative isolate flex items-center gap-0.5">
        <GlassLens value={active} />
        {items.map((it) => {
          const current = it.key === active;
          return (
            <a
              key={it.key}
              href={it.href}
              aria-current={current ? "page" : undefined}
              aria-label={it.title}
              title={it.title}
              className="glass-dock-item rounded-full no-underline outline-none focus-visible:ring-2 focus-visible:ring-(--m-ice)"
              onClick={(e) => onSelect(it.key, e)}
            >
              <span className={`relative flex ${compact ? "h-12 w-[52px]" : "h-[52px] w-[60px]"} flex-col items-center justify-center gap-0.5 rounded-full text-[11px] font-semibold whitespace-nowrap transition-colors duration-200 select-none [[data-glass-moving]_&]:transition-none ${
                  current
                    ? "text-(--m-accent) [[data-glass-traveling]_&]:text-neutral-500 dark:[[data-glass-traveling]_&]:text-neutral-400"
                    : "text-neutral-600 hover:text-neutral-900 dark:text-neutral-400 dark:hover:text-white"
                }`}
              >
                {/* The lens's option (GlassLens finds options by role), under the icon and the name, which let presses through to it; hidden from screen readers, which read the link. */}
                <span role="tab" aria-hidden="true" aria-selected={current} className="absolute inset-0 rounded-full">
                  {current ? <span data-glass-highlight="" className="absolute inset-0 rounded-full bg-white/90 shadow-sm [[data-glass-moving]_&]:opacity-0 dark:bg-white/12" /> : null}
                </span>
                <svg aria-hidden className="pointer-events-none relative z-20 size-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                  <path d={it.icon} />
                </svg>
                <span className="pointer-events-none relative z-20 leading-none">{it.label}</span>
              </span>
            </a>
          );
        })}
      </div>
    </GlassCard>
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
  // A list with a magnifier: name resolution and the name lists.
  dns: "M4 6.5h14 M4 11h7 M4 15.5h5 M15.5 11a3.5 3.5 0 1 0 0 7a3.5 3.5 0 1 0 0-7z M18 17l2.5 2.5",
} as const;
