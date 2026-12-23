import "./panel.css";
import {
  AppstoreOutlined,
  DesktopOutlined,
  LockOutlined,
  MoonOutlined,
  SearchOutlined,
  SunOutlined,
  UserOutlined,
} from "@ant-design/icons";
import { Dropdown, Menu, Result, Tooltip, type MenuProps } from "antd";
import { Suspense, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import * as api from "./api";
import { AutoDeployProvider, useOptionalAutoDeployProgress } from "./AutoDeployProgress";
import { DOCK_ICONS, LiquidDock, type DockItem } from "./glass/LiquidDock";
import { HelpGuide, HelpIcon } from "./HelpGuide";
import { IslandFactContext, islandFactFor, nextIslandFact, type IslandFact } from "./island";
import { LeakStatusLine } from "./leak_status";
import { lazyPage, PageBoundary, PageSlot } from "./PageLoad";
import { NAV, REDIRECTS, loadWithPageStyles } from "./PanelRoutes";
import { menuKeyOf, tabGroupOf } from "./page_tabs";
import { CarryingProvider, useCarrying, RouteOverride, RouterProvider, StatusProvider, TopologyProvider, href, parseHash, useRouter, useStatus, type Route } from "./state";
import type { Carrying } from "./types";
import { HelpSlotContext, formatAbsolute, formatRelative, Tip } from "./ui";
import { Link, PendingInstallIndicator, errorTitle } from "./ui_base";
import { wizardEvents } from "./wizard_events";

type ThemePref = "system" | "light" | "dark";
interface ShellProps {
  themePref: ThemePref;
  setThemePref: (p: ThemePref) => void;
  lock: () => void;
}

/** The first-run wizard (#/setup): not in the sidebar; shown while GET /api/setup/wizard says active. */
const SetupWizardPage = lazyPage(loadWithPageStyles(() => import("./SetupWizard")));

const GUIDE_GROUPS = NAV.map((g) => ({ label: g.label, routes: g.routes.map((r) => ({ key: r.key, label: r.label })) }));

/** The hash of a parsed route (path and query). */
function rawHash(r: Route) {
  const q = r.query.toString();
  return href(r.page, ...r.params) + (q ? `?${q}` : "");
}

const ROUTES = new Map(NAV.flatMap((g) => g.routes).map((r) => [r.key, r]));
const PAGE_SHORTCUTS = NAV.flatMap(group => group.routes.map(page => ({ page, group: group.label })));

/** Pages matching a query (name, key, group), for the command palette. */
function searchPages(query: string) {
  const q = query.trim().toLowerCase();
  return PAGE_SHORTCUTS.filter(({ page, group }) => `${page.label} ${page.key || "overview"} ${group ?? ""} ${tabGroupOf(page.key)?.title ?? ""}`.toLowerCase().includes(q));
}

/** `pendingDeploy`: the 部署 entry carries the same dot as 全部 (what the dot is about). */
function menuItems(pendingDeploy = false): MenuProps["items"] {
  return NAV.map((g, i) => {
    // A tab group has one entry: its first tab, named after the group.
    const children = g.routes
      .filter((r) => menuKeyOf(r.key) === r.key)
      .map((r) => ({
        key: r.key || "overview",
        icon: r.icon,
        label: (
          <a href={href(r.key)} onClick={(e) => e.preventDefault()}>
            {tabGroupOf(r.key)?.title ?? r.label}
            {pendingDeploy && r.key === "deploy" ? <span className="menu-dot" aria-hidden="true" title="有改动待部署" /> : null}
          </a>
        ),
      }));
    if (!g.label) return children[0];
    return { type: "group" as const, key: `g${i}`, label: g.label, children };
  });
}

/** The carrying path in a few words, for the island (主链路 · hub-a / 备用 · hub-b). */
function carryingWords(c: Carrying | undefined, failed: boolean): string {
  if (failed) return "未知";
  if (!c) return "读取中";
  const s = c.sharing;
  if (s?.known && s.path === "backup") return `备用 · ${s.backup?.name ?? s.backup_group?.name ?? "枢纽"}`;
  // Hub failover without relay sharing: the gateway's record says which hub carries.
  if (c.known && (c.tier === "backup" || c.path === "backup")) return `备用 · ${c.hub_name ?? "枢纽"}`;
  if (!c.known && c.source === "gateway") return "未知";
  return c.known && c.hub_name ? `主链路 · ${c.hub_name}` : "主链路";
}

/**
 * The top of every page (design B, after dinggao-ui's dynamic island): one
 * centered island with the state that matters at a glance (the gateway
 * alive, the carrying path, the installed version) and satellite capsules
 * beside it for 防泄露 and for anything that needs a look (host channel down,
 * an unfinished install transaction, pending changes, running jobs).
 */
function IslandHeader({ page, label, fact }: { page: string; label?: string; fact: string | null }) {
  const { status, statusError, jobs, install } = useStatus();
  const { navigate } = useRouter();
  const [carrying, carryingFailed] = useCarrying();
  const go = (to: string) => (e: React.MouseEvent) => {
    e.preventDefault();
    navigate(to);
  };
  const agentOk = !!status?.agent.ok && !statusError;
  // The version number means nothing to the owner: say whether the gateway runs
  // the saved configuration, and since when (the version stays in the tooltip).
  const version = status?.install.installed_version;
  const installedAt = status?.install.installed_at;
  const gateway = !status
    ? "读取中"
    : install.kind === "in_sync"
      ? `已同步${installedAt ? ` · ${formatRelative(new Date(installedAt))}安装` : ""}`
      : install.kind === "changed"
        ? "有改动待安装"
        : install.kind === "not_installed"
          ? install.withdrawn
            ? "已撤回"
            : "未安装"
          : install.kind === "error"
            ? "配置有误"
            : "状态未知";
  const warn = !!statusError || (status && !status.agent.ok) || !!status?.pending;
  const pills: ReactNode[] = [];
  if (statusError) {
    pills.push(
      <Tooltip key="status" title={statusError.message} trigger={["hover", "click"]}>
        <span className="sat-pill is-bad" tabIndex={0}>
          <span className="sat-dot" aria-hidden="true" />
          {errorTitle(statusError)}
        </span>
      </Tooltip>,
    );
  } else if (status && !status.agent.ok) {
    pills.push(
      <Tooltip key="agent" title={status.agent.error || "meridian-host 不可达"} trigger={["hover", "click"]}>
        <span className="sat-pill is-warn" tabIndex={0}>
          <span className="sat-dot" aria-hidden="true" />
          宿主通道不可用
        </span>
      </Tooltip>,
    );
  }
  if (status?.pending) {
    const p = status.pending;
    const to = `${href("deploy")}?section=gateway-install`;
    pills.push(
      <a key="txn" className="sat-pill is-bad" href={to} onClick={go(to)} title={`事务 ${p.id}：${p.phase}${p.error ? `，${p.error}` : ""}。在部署页恢复。`}>
        <span className="sat-dot" aria-hidden="true" />
        安装事务未完成
      </a>,
    );
  }
  const running: [boolean, string, string][] = [
    [jobs.lists, "名单更新中", href("lists")],
    [jobs.unlock, "解锁探测中", href("unlock")],
    [jobs.mesh, "Mesh 部署进行中", href("cloudflare") + "?section=mesh"],
  ];
  // A deployment keeps running when the page changes: say so on every page.
  const auto = useOptionalAutoDeployProgress()?.progress;
  const run = status?.deploy_run;
  const guide = `${href("deploy")}?section=guide`;
  // A paused automatic run counts only while the server still has the run (cancelled: gone).
  const runOpen = !!run && (run.state === "active" || run.state === "stopped");
  // …and only the same run (a new run started by hand after a cancel is not the paused one).
  const sameRun = !auto?.view?.run?.id || auto.view.run.id === run?.id;
  if (auto && (auto.phase === "running" || (auto.phase === "stopped" && runOpen && sameRun))) {
    const steps = auto.view?.run?.steps ?? [];
    const done = steps.filter((x) => x.phase === "done").length;
    pills.push(
      <a key="auto" className={`sat-pill ${auto.phase === "running" ? "is-run" : "is-warn"}`} href={guide} onClick={go(guide)}>
        <span className="sat-dot" aria-hidden="true" />
        {auto.phase === "running" ? `自动部署中${steps.length ? ` ${done}/${steps.length}` : ""}` : "部署已暂停"}
      </a>,
    );
  } else if (run && runOpen) {
    pills.push(
      <a key="run" className={`sat-pill ${run.state === "active" ? "is-run" : "is-warn"}`} href={guide} onClick={go(guide)}>
        <span className="sat-dot" aria-hidden="true" />
        {run.state === "active" ? `部署进行中 ${run.done}/${run.total}` : `部署已暂停 ${run.done}/${run.total}`}
      </a>,
    );
  }
  for (const [on, label, to] of running) {
    if (on)
      pills.push(
        <a key={label} className="sat-pill is-run" href={to} onClick={go(to)}>
          <span className="sat-dot" aria-hidden="true" />
          {label}
        </a>,
      );
  }
  return (
    <header className="island-bar">
      <div className="island-group" data-testid="global-status">
        <div className={`dynamic-island${page ? " is-paged" : ""}${page && fact ? " has-fact" : ""}`} data-testid="island">
          <a className="island-brand" href={href("")} aria-label="Meridian 首页" onClick={go(href(""))}>
            <span className={`pulse-dot${warn ? " warn" : ""}`} aria-hidden="true" />
            <span className="island-brand-name">Meridian</span>
          </a>
          {page && label ? (
            <span key={`p-${page}`} className="island-page island-swap">
              {label}
            </span>
          ) : null}
          <span className="sr-only">{!status && !statusError ? "宿主通道读取中" : agentOk ? "宿主通道正常" : statusError ? "宿主通道状态读取失败" : "宿主通道不可用"}</span>
          <span className="island-sep island-carry" aria-hidden="true" />
          <a className="island-stat island-carry island-link" href={href("exits")} onClick={go(href("exits"))} title="出口与承载路径">
            承载 <strong>{carryingWords(carrying, carryingFailed)}</strong>
          </a>
          <span className="island-sep hide-sm" aria-hidden="true" />
          {page && fact ? (
            <span key={`f-${page}`} className="island-stat island-swap hide-sm" data-testid="island-fact">
              <strong>{fact}</strong>
            </span>
          ) : (
          <a key="gateway" className="island-stat island-swap island-link hide-sm" href={`${href("deploy")}?section=gateway-install`} onClick={go(`${href("deploy")}?section=gateway-install`)}>
            {installedAt ? (
              <Tip title={`配置版本 v${version}，安装于 ${formatAbsolute(new Date(installedAt))}`}>
                <span>
                  网关 <strong>{gateway}</strong>
                </span>
              </Tip>
            ) : (
              <>
                网关 <strong>{gateway}</strong>
              </>
            )}
          </a>
          )}
          <span className={`eq-bars hide-sm${agentOk && !warn ? "" : " is-quiet"}`} aria-hidden="true">
            <i /><i /><i /><i /><i /><i /><i />
          </span>
        </div>
        {/* Problems first: on a narrow screen they stay in view, 防泄露 scrolls. */}
        {pills}
        <PendingInstallIndicator compact />
        <LeakStatusLine pill />
      </div>
    </header>
  );
}

function ThemeMenu({ pref, setPref }: { pref: ThemePref; setPref: (p: ThemePref) => void }) {
  const labels: Record<ThemePref, string> = { system: "跟随系统", light: "浅色", dark: "深色" };
  return (
    <Dropdown
      trigger={["click"]}
      menu={{
        selectable: true,
        selectedKeys: [pref],
        items: (Object.keys(labels) as ThemePref[]).map((k) => ({ key: k, label: labels[k] })),
        onClick: ({ key }) => setPref(key as ThemePref),
      }}
    >
      <button type="button" className="ghost-btn" aria-label="外观">
        {pref === "dark" ? <MoonOutlined /> : pref === "light" ? <SunOutlined /> : <DesktopOutlined />}
        <span>{labels[pref]}</span>
      </button>
    </Dropdown>
  );
}

const AccountDialog = lazyPage(() => import("./AccountDialog"));

function AccountButton() {
  const [open, setOpen] = useState<boolean | null>(null);
  return (
    <>
      <button type="button" className="ghost-btn" aria-label="管理员账户" onClick={() => setOpen(true)}>
        <UserOutlined />
        <span>管理员账户</span>
      </button>
      {open !== null ? (
        <Suspense fallback={<span role="status">正在加载账户设置…</span>}>
          <PageBoundary><AccountDialog open={open} onClose={() => setOpen(false)} /></PageBoundary>
        </Suspense>
      ) : null}
    </>
  );
}

/** Whether the first-run wizard applies (fresh install). Any failure: no wizard. */
function useWizardActive(): [boolean | null, () => void] {
  const [active, setActive] = useState<boolean | null>(null);
  useEffect(() => {
    let live = true;
    api.getWizard().then(
      (v) => live && setActive(!!v?.active),
      () => live && setActive(false),
    );
    return () => {
      live = false;
    };
  }, []);
  return [active, useCallback(() => setActive(false), [])];
}

// ==================================================================== shell ===

function Shell({ themePref, setThemePref, lock }: ShellProps) {
  const { route: address, navigate, guarded } = useRouter();
  // #/help/<page>: the usage guide over that page. The page underneath keeps
  // the address it was opened from (or its bare address on a deep link).
  const helpOpen = address.page === "help";
  const lastPage = useRef<Route>(address);
  if (!helpOpen) lastPage.current = address;
  const helpFor = helpOpen ? (address.params[0] === "overview" ? "" : address.params[0] ?? lastPage.current.page) : "";
  const [wizardActive, endWizard] = useWizardActive();
  useEffect(() => {
    wizardEvents.onFinish = endWizard;
  }, [endWizard]);
  useEffect(() => {
    if (wizardActive && address.page === "") navigate(href("setup"), { replace: true });
  }, [wizardActive, address.page, navigate]);
  const route = useMemo<Route>(
    () => (helpOpen ? (lastPage.current.page === helpFor ? lastPage.current : parseHash(href(helpFor))) : address),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [helpOpen, helpFor, address],
  );
  // The current page's explanations (ui.tsx Note/Help) live in this node:
  // inside the guide while it is open, in a hidden store otherwise.
  const [slot] = useState(() => {
    const d = document.createElement("div");
    d.dataset.testid = "page-help";
    return d;
  });
  const store = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!helpOpen && store.current && slot.parentNode !== store.current) store.current.appendChild(slot);
  });
  const closeHelp = () => navigate(lastPage.current.page === helpFor ? rawHash(lastPage.current) : href(helpFor));
  const [sheet, setSheet] = useState(false);
  const sheetRef = useRef<HTMLElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  // Closing from the keyboard or outside puts focus back on the button.
  const opener = useRef<HTMLElement | null>(null);
  const closeSheet = useCallback(() => {
    setSheet(false);
    (opener.current && opener.current.isConnected ? opener.current : trigger.current)?.focus();
  }, []);
  const closeSheetRef = useRef(closeSheet);
  closeSheetRef.current = closeSheet;
  useEffect(() => {
    if (!sheet) return;
    // Into the search field (type to filter, or Tab on into the menu).
    const id = requestAnimationFrame(() => document.getElementById("meridian-page-search")?.focus());
    return () => cancelAnimationFrame(id);
  }, [sheet]);
  const narrow = useNarrow(380);
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const results = query.trim() ? searchPages(query) : [];
  // The highlighted result stays in view.
  useEffect(() => {
    document.getElementById(`page-search-result-${cursor}`)?.scrollIntoView?.({ block: "nearest" });
  }, [cursor]);
  const openSheet = useCallback(() => {
    // Focus goes back where it was when the palette closes.
    if (!document.getElementById("nav-sheet")?.contains(document.activeElement)) opener.current = document.activeElement as HTMLElement | null;
    setQuery("");
    setCursor(0);
    setSheet(true);
  }, []);
  // ⌘K / Ctrl+K anywhere: the command palette (design B's 全部 ⌘K).
  useEffect(() => {
    const shortcut = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === "k") {
        event.preventDefault();
        if (event.repeat) return;
        // Pressed again while the palette is open: it closes (a toggle, like the 全部 button).
        if (document.getElementById("nav-sheet")?.classList.contains("is-open")) closeSheetRef.current();
        else openSheet();
      }
    };
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, [openSheet]);
  const goPage = (key: string) => {
    setSheet(false);
    navigate(href(key === "overview" ? "" : key));
    // Off the closing menu: to the page (also when an unsaved-changes guard keeps this page).
    requestAnimationFrame(() => mainRef.current?.focus({ preventScroll: true }));
  };
  const mainRef = useRef<HTMLElement>(null);
  const wizardPage = route.page === "setup";
  const current = wizardPage ? { key: "setup", label: "首次配置", component: SetupWizardPage } : ROUTES.get(route.page);
  const Component = current?.component;
  const guideGroups = useMemo(() => (helpFor === "setup" ? [{ label: null, routes: [{ key: "setup", label: "首次配置" }] }, ...GUIDE_GROUPS] : GUIDE_GROUPS), [helpFor]);
  const selected = [menuKeyOf(route.page) || "overview"];
  const redirect = Object.prototype.hasOwnProperty.call(REDIRECTS, route.page) ? REDIRECTS[route.page] : undefined;
  useEffect(() => {
    if (redirect !== undefined) navigate(href(redirect), { replace: true });
  }, [redirect, navigate]);

  useEffect(() => {
    document.title = current ? `${current.label} · Meridian` : "Meridian";
    // (A tab keeps its own name in the document title: 解析日志 · Meridian.)
    setSheet(false);
    // (Keyed on the label: the setup page's entry is a new object every render.)
  }, [current?.label, route.page]);
  useEffect(() => {
    if (!sheet) return;
    const esc = (e: KeyboardEvent) => e.key === "Escape" && closeSheet();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [sheet, closeSheet]);

  const [islandFacts, setIslandFacts] = useState<IslandFact | null>(null);
  // Only the current page's own fact is shown; a cleared fact only clears its own page.
  const setIslandFact = useCallback(
    (page: string, fact: string | null) => setIslandFacts((cur) => nextIslandFact(cur, page, fact)),
    [],
  );
  const islandFact = islandFactFor(islandFacts, route.page);
  // A dot on 全部 while something waits for deployment (部署 lives in that menu).
  const { install: shellInstall, status: shellStatus } = useStatus();
  const pendingAny = shellInstall.kind === "changed" || shellInstall.kind === "not_installed" || shellInstall.kind === "error" || (shellStatus?.pending_nodes ?? 0) > 0;
  const items = useMemo(() => menuItems(pendingAny), [pendingAny]);
  const dockActive = DOCK.find((d) => d.key === (menuKeyOf(route.page) || "overview"))?.key ?? null;

  return (
    <div className="shell">
      <div className="stage-aura" aria-hidden="true" />
      <IslandHeader page={route.page} label={current?.label} fact={islandFact} />
      <main className="content" ref={mainRef} tabIndex={-1} {...{ inert: sheet || helpOpen ? "" : undefined }}>
          {redirect !== undefined ? null : Component ? (
            <HelpSlotContext.Provider value={slot}>
              <IslandFactContext.Provider value={setIslandFact}>
                <RouteOverride route={route}>
                  <PageSlot page={route.page} component={Component} />
                </RouteOverride>
              </IslandFactContext.Provider>
            </HelpSlotContext.Provider>
          ) : (
            <Result
              status="404"
              title="没有这个页面"
              subTitle={<span>地址 <code>{window.location.hash}</code> 不对应任何页面。</span>}
              extra={<Link to={href("")}>回到概览</Link>}
            />
          )}
      </main>
      <div ref={store} hidden data-testid="page-help-store" />
      {helpOpen ? <HelpGuide groups={guideGroups} page={helpFor} slot={slot} onClose={closeHelp} /> : null}
      {sheet ? <div className="nav-sheet-scrim" onClick={closeSheet} aria-hidden="true" /> : null}
      <div id="nav-sheet" className={`nav-sheet${sheet ? " is-open" : ""}`} {...{ inert: sheet ? undefined : "" }}>
        <div className="cmd-input-row">
          <SearchOutlined aria-hidden="true" />
          <input
            id="meridian-page-search"
            value={query}
            aria-label="搜索页面"
            role="combobox"
            aria-expanded={!!query.trim()}
            aria-controls="page-search-results"
            aria-activedescendant={query.trim() && results.length ? `page-search-result-${cursor}` : undefined}
            placeholder="搜索页面，例如出口、部署"
            autoComplete="off"
            onChange={(e) => {
              setQuery(e.target.value);
              setCursor(0);
            }}
            onKeyDown={(e) => {
              // Not while an input method is composing (its arrows and Enter are its own).
              if (e.nativeEvent.isComposing) return;
              // Nothing typed: ↓ goes into the page menu (it moves with the arrow keys itself).
              if (!results.length) {
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  document.querySelector<HTMLElement>('#nav-sheet .nav-menu [role="menuitem"]')?.focus();
                }
                return;
              }
              if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                e.preventDefault();
                setCursor((c) => (c + (e.key === "ArrowDown" ? 1 : -1) + results.length) % results.length);
              } else if (e.key === "Enter") {
                e.preventDefault();
                goPage(results[cursor].page.key);
              }
            }}
          />
          <kbd className="dock-kbd">esc</kbd>
        </div>
        {query.trim() ? (
          <ul className="page-search-results" id="page-search-results" role="listbox" aria-label="匹配的页面">
            {results.map(({ page, group }, index) => (
              <li key={page.key} role="presentation">
                <button
                  type="button"
                  role="option"
                  id={`page-search-result-${index}`}
                  aria-selected={index === cursor}
                  tabIndex={-1}
                  className={index === cursor ? "page-search-selected" : undefined}
                  aria-current={page.key === route.page ? "page" : undefined}
                  onClick={() => goPage(page.key)}
                >
                  {page.icon}
                  <span>{page.label}</span>
                  <small>{group}</small>
                </button>
              </li>
            ))}
            {results.length === 0 ? <li className="page-search-empty">没有匹配的页面</li> : null}
          </ul>
        ) : null}
        <nav aria-label="主导航" data-testid="main-nav" ref={sheetRef} hidden={!!query.trim()}>
          <Menu mode="inline" selectedKeys={selected} items={items} onClick={({ key }) => goPage(key)} className="nav-menu" />
        </nav>
        <div className="cmd-foot">
          <button
            type="button"
            className="ghost-btn help-button"
            aria-label="使用说明"
            data-testid="help-button"
            aria-pressed={helpOpen}
            onClick={() => {
              setSheet(false);
              if (helpOpen) closeHelp();
              else navigate(href("help", route.page || "overview"));
            }}
          >
            <HelpIcon />
            <span>使用说明</span>
          </button>
          <ThemeMenu pref={themePref} setPref={setThemePref} />
          <span className="cmd-foot-gap" />
          <AccountButton />
          <button type="button" className="ghost-btn" aria-label="锁定" title="锁定：清除这个标签页里的面板口令" onClick={() => guarded(lock, "放弃修改并锁定")}>
            <LockOutlined />
            <span>锁定</span>
          </button>
        </div>
      </div>
      <div className="dock-bar">
        <nav aria-label="常用页面">
          <LiquidDock
            items={DOCK}
            slot={narrow ? 54 : 62}
            active={dockActive}
            onSelect={(key, e) => {
              e?.preventDefault();
              navigate(href(key === "overview" ? "" : key));
            }}
          />
        </nav>
        <button
          ref={trigger}
          type="button"
          className={`dock-all${sheet ? " is-open" : ""}`}
          aria-label="全部页面"
          aria-expanded={sheet}
          aria-controls="nav-sheet"
          title="全部页面（⌘K）"
          onClick={() => (sheet ? closeSheet() : openSheet())}
        >
          <AppstoreOutlined />
          <span className="dock-all-label">全部</span>
          {pendingAny ? <span className="dock-all-dot" aria-label="有改动待部署" /> : null}
          <kbd className="dock-kbd hide-sm">⌘K</kbd>
        </button>
      </div>
    </div>
  );
}

/** Whether the window is narrower than `px` (follows resizes). */
function useNarrow(px: number): boolean {
  const [narrow, setNarrow] = useState(() => typeof window !== "undefined" && window.innerWidth < px);
  useEffect(() => {
    const on = () => setNarrow(window.innerWidth < px);
    window.addEventListener("resize", on);
    return () => window.removeEventListener("resize", on);
  }, [px]);
  return narrow;
}

/** The four pages in the dock; every page is in the full menu. */
const DOCK: DockItem[] = [
  { key: "overview", label: "概览", href: href(""), icon: DOCK_ICONS.overview },
  { key: "topology", label: "拓扑", href: href("topology"), icon: DOCK_ICONS.topology },
  { key: "exits", label: "出口", href: href("exits"), icon: DOCK_ICONS.exits },
  // The log pages are tabs of one entry (page_tabs.ts): lit on all three.
  { key: "conn-log", label: "日志", href: href("conn-log"), icon: DOCK_ICONS.logs },
];

export default function PanelShell(props: ShellProps) {
  return (
    <RouterProvider>
      <StatusProvider>
        <TopologyProvider>
          <CarryingProvider>
            <AutoDeployProvider>
              <Shell {...props} />
            </AutoDeployProvider>
          </CarryingProvider>
        </TopologyProvider>
      </StatusProvider>
    </RouterProvider>
  );
}
