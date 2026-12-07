import { IslandFactContext, islandFactFor, nextIslandFact, type IslandFact } from "./island";
import { AutoDeployProvider, useOptionalAutoDeployProgress } from "./AutoDeployProgress";
import { DOCK_ICONS, GlassDock, LineIcon, type DockItem } from "./glass/GlassDock";
import { GlassButton } from "./components/liquid-glass/glass-button";
// Application shell: theme, panel token gate, sidebar + top bar, hash routes.

import {
  BranchesOutlined,
  CloudOutlined,
  CloudServerOutlined,
  CloudUploadOutlined,
  FileSearchOutlined,
  HistoryOutlined,
  KeyOutlined,
  LockOutlined,
  UserOutlined,
  AppstoreOutlined,
  MoonOutlined,
  SunOutlined,
  UnorderedListOutlined,
  WifiOutlined,
  DesktopOutlined,
  PlayCircleOutlined,
  SearchOutlined,
} from "@ant-design/icons";
import { App as AntApp, ConfigProvider, Form, Input, Menu, Modal, Result, Skeleton, Space, Tooltip, Typography, type MenuProps } from "antd";
import { Button, message, Dropdown } from "./glass_ui";
import zhCN from "antd/locale/zh_CN";
import {
  Component,
  createContext,
  lazy,
  Suspense,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ComponentType,
  type ReactNode,
} from "react";
import { menuKeyOf, tabGroupOf } from "./page_tabs";
import * as api from "./api";
import { PanelUpdate } from "./PanelUpdate";
import { RouteOverride, RouterProvider, StatusProvider, TopologyProvider, href, parseHash, useRouter, useStatus, type Route } from "./state";
import { HelpGuide, HelpIcon } from "./HelpGuide";
import { HelpSlotContext, formatAbsolute, formatRelative, Tip } from "./ui";
import { LeakStatusLine } from "./leak_status";
import type { Carrying } from "./types";
import { Logo } from "./Logo";
import { themeConfig } from "./theme";
import { wizardEvents } from "./wizard_events";
// The shell imports only ui_base (not ui.tsx): the table, dialog and pagination
// code every page shares stays out of the entry chunk (web/README.md「首屏与拆包」).
import { ApiErrorAlert, CommandBlock, Link, PendingInstallIndicator, errorTitle } from "./ui_base";

// ==================================================================== theme ===

type ThemePref = "system" | "light" | "dark";
const THEME_KEY = "meridian.theme"; // the only thing the panel keeps in localStorage

function readThemePref(): ThemePref {
  try {
    const v = localStorage.getItem(THEME_KEY);
    return v === "light" || v === "dark" ? v : "system";
  } catch {
    return "system";
  }
}

function useSystemDark() {
  const query = "(prefers-color-scheme: dark)";
  const [dark, setDark] = useState(() => (typeof window.matchMedia === "function" ? window.matchMedia(query).matches : false));
  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia(query);
    const on = () => setDark(mq.matches);
    mq.addEventListener?.("change", on);
    return () => mq.removeEventListener?.("change", on);
  }, []);
  return dark;
}

// =================================================================== routes ===

/**
 * A page module that could not be loaded: the network to the gateway
 * dropped, or the panel was upgraded while this tab stayed open and the
 * file it asks for no longer exists. Shown with a reload action
 * (PageLoadFailed) instead of the generic page error.
 */
export class PageLoadError extends Error {
  constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : String(cause));
    this.name = "PageLoadError";
    this.cause = cause;
  }
}

type PageModule = { default: ComponentType };

/** React.lazy for a route; a failed import becomes a PageLoadError. */
export function lazyPage(load: () => Promise<PageModule>) {
  return lazy(() =>
    load().catch((e: unknown) => {
      throw new PageLoadError(e);
    }),
  );
}

/** Reloads the whole panel (a stale tab picks up the current files). Replaceable in tests. */
export const panelReload = { run: () => window.location.reload() };

interface RouteDef {
  key: string;
  label: string;
  icon: ReactNode;
  /** The page module, loaded on first visit (one chunk per page). */
  load: () => Promise<PageModule>;
  component: ComponentType;
}

function route(key: string, label: string, icon: ReactNode, load: () => Promise<PageModule>): RouteDef {
  return { key, label, icon, load, component: lazyPage(load) };
}

interface RouteGroup {
  label: string | null;
  routes: RouteDef[];
}

/** The information architecture. Keys are the first hash segment. */
export const NAV: RouteGroup[] = [
  { label: null, routes: [route("", "概览", <LineIcon d={DOCK_ICONS.overview} />, () => import("./OverviewPage"))] },
  {
    // Everything that decides where traffic goes, the resolution settings included.
    label: "网络",
    routes: [
      route("topology", "拓扑", <LineIcon d={DOCK_ICONS.topology} />, () => import("./TopologyPage")),
      route("exits", "出口", <LineIcon d={DOCK_ICONS.exits} />, () => import("./ExitsPage")),
      route("rules", "分流规则", <BranchesOutlined />, () => import("./RulesPage")),
      // A bare `#dns` (the old anchor of the resolution section on the lists page) parses to the page "dns".
      route("dns", "解析设置", <LineIcon d={DOCK_ICONS.dns} />, () => import("./DNSView")),
      route("lists", "名单", <UnorderedListOutlined />, () => import("./ListsPage")),
    ],
  },
  {
    label: "运维",
    routes: [
      route("conn-log", "连接日志", <LineIcon d={DOCK_ICONS.logs} />, () => import("./ConnectionLogsPage")),
      route("dns-log", "解析日志", <FileSearchOutlined />, () => import("./DNSLogsPage")),
      route("link-log", "链路日志", <HistoryOutlined />, () => import("./LinkLogsPage")),
      route("deploy", "部署", <CloudUploadOutlined />, () => import("./DeployPage")),
      route("unlock", "解锁", <PlayCircleOutlined />, () => import("./UnlockPage")),
    ],
  },
  {
    label: "资源",
    routes: [
      route("servers", "服务器", <CloudServerOutlined />, () => import("./ServersPage")),
      route("keys", "密钥", <KeyOutlined />, () => import("./CredentialsPage")),
      route("cloudflare", "Cloudflare", <CloudOutlined />, () => import("./CloudflarePage")),
      route("remote", "远程接入", <WifiOutlined />, () => import("./RemotePage")),
    ],
  },
];

/** The first-run wizard (#/setup): not in the sidebar; shown while GET /api/setup/wizard says active. */
const SetupWizardPage = lazyPage(() => import("./SetupWizard"));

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

/** Removed pages: their old addresses open the overview (service groups: the rules, which now target region groups). */
export const REDIRECTS: Record<string, string> = { leak: "", acceptance: "", "service-groups": "rules" };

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

// ============================================================== token gate ===

function GateCard({ subtitle, children }: { subtitle: string; children: ReactNode }) {
  return (
    <div className="token-screen">
      <div className="token-card">
        <Space align="center" style={{ marginBottom: 8 }}>
          <Logo className="brand-mark" />
          <Typography.Title level={4} style={{ margin: 0 }}>
            Meridian 控制面板
          </Typography.Title>
        </Space>
        <Typography.Paragraph type="secondary">{subtitle}</Typography.Paragraph>
        {children}
      </div>
    </div>
  );
}

// First start of a fresh install: create the administrator with the
// one-time code printed on the gateway (meridian setup-code).
function SetupScreen({ onDone }: { onDone: () => void }) {
  const [form] = Form.useForm<{ code: string; username: string; password: string; confirm: string }>();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<api.ApiError | null>(null);
  return (
    <GateCard subtitle="首次使用：创建管理员账户">
      {err ? <ApiErrorAlert error={err} /> : null}
      <Form
        form={form}
        layout="vertical"
        onFinish={async ({ code, username, password }) => {
          setBusy(true);
          try {
            const r = await api.postSetup({ code, username, password });
            api.setToken(r.token);
            setErr(null);
            onDone();
          } catch (e) {
            setErr(e instanceof api.ApiError ? e : new api.ApiError(0, {}));
          } finally {
            setBusy(false);
          }
        }}
      >
        <Form.Item name="code" label="初始化码" rules={[{ required: true, message: "请输入初始化码" }]}>
          <Input autoComplete="off" autoFocus aria-label="初始化码" />
        </Form.Item>
        <div className="token-hint">
          <CommandBlock label="在网关上生成初始化码的命令，可左右滚动">docker compose exec meridian meridian setup-code</CommandBlock>
        </div>
        <Form.Item name="username" label="用户名" initialValue="admin" rules={[{ required: true, message: "请输入用户名" }]}>
          <Input autoComplete="username" aria-label="用户名" />
        </Form.Item>
        <Form.Item name="password" label="密码" rules={[{ required: true, min: 12, message: "至少 12 个字符" }]}>
          <Input.Password autoComplete="new-password" aria-label="密码" />
        </Form.Item>
        <Form.Item
          name="confirm"
          label="再输一次"
          dependencies={["password"]}
          rules={[
            { required: true, message: "请再输一次密码" },
            ({ getFieldValue }) => ({
              validator: (_, v) => (v === getFieldValue("password") ? Promise.resolve() : Promise.reject(new Error("两次输入不一致"))),
            }),
          ]}
        >
          <Input.Password autoComplete="new-password" aria-label="再输一次" />
        </Form.Item>
        <Button type="primary" htmlType="submit" loading={busy} block>
          创建并进入
        </Button>
      </Form>
    </GateCard>
  );
}

function TokenScreen({ onUnlocked, error }: { onUnlocked: () => void; error: api.ApiError | null }) {
  const [form] = Form.useForm<{ token: string; username: string; password: string }>();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<api.ApiError | null>(error);
  // An administrator password exists: log in with it; the token stays a fallback.
  const [admin, setAdmin] = useState(false);
  const [useToken, setUseToken] = useState(false);
  // Which form applies is known only after the setup status: until then no field (it would switch under the typing).
  const [known, setKnown] = useState(false);
  const shown = useRef(false);
  useEffect(() => {
    let live = true;
    api.getSetupStatus().then(
      (s) => {
        // Late (after the form was shown): do not switch the form under the typing.
        if (!live || shown.current) return;
        setAdmin(Boolean(s && s.admin));
        setKnown(true);
      },
      () => live && setKnown(true),
    );
    // A hanging answer must not keep the form away: after 4 s show the password form (口令 stays one tap away).
    const t = window.setTimeout(() => {
      if (!live) return;
      shown.current = true;
      setKnown((k) => {
        if (!k) setAdmin(true);
        return true;
      });
    }, 4000);
    return () => {
      live = false;
      window.clearTimeout(t);
    };
  }, []);
  const passwordMode = admin && !useToken;
  if (!known)
    return (
      <GateCard subtitle="正在读取登录方式…">
        <Skeleton active title={false} paragraph={{ rows: 2 }} />
      </GateCard>
    );
  return (
    <GateCard subtitle={passwordMode ? "管理员登录（只存在本标签页，关闭即清除）" : "输入面板口令（只存在本标签页，关闭即清除）"}>
      {err ? <ApiErrorAlert error={err} /> : null}
      <Form
        form={form}
        layout="vertical"
        onFinish={async ({ token, username, password }) => {
          setBusy(true);
          try {
            if (passwordMode) {
              const r = await api.postLogin({ username, password });
              api.setToken(r.token);
            } else {
              api.setToken(token || "");
            }
            await api.getMeta();
            setErr(null);
            onUnlocked();
          } catch (e) {
            api.clearToken();
            setErr(e instanceof api.ApiError ? e : new api.ApiError(0, {}));
          } finally {
            // Keep the user name; the secret is typed again.
            form.resetFields(["password", "token"]);
            setBusy(false);
          }
        }}
      >
        {passwordMode ? (
          <>
            <Form.Item name="username" label="用户名" rules={[{ required: true, message: "请输入用户名" }]}>
              <Input autoComplete="username" autoFocus aria-label="用户名" />
            </Form.Item>
            <Form.Item name="password" label="密码" rules={[{ required: true, message: "请输入密码" }]}>
              <Input.Password autoComplete="current-password" aria-label="密码" />
            </Form.Item>
          </>
        ) : (
          <>
            <Form.Item name="token" label="面板口令" rules={[{ required: true, message: "请输入面板口令" }]}>
              <Input.Password autoComplete="off" autoFocus aria-label="面板口令" />
            </Form.Item>
            <div className="token-hint">
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                口令在网关的数据目录里：
              </Typography.Text>
              <CommandBlock label="读取面板口令的命令，可左右滚动">docker compose exec meridian cat /var/lib/meridian/panel.token</CommandBlock>
            </div>
          </>
        )}
        <Button type="primary" htmlType="submit" loading={busy} block>
          进入
        </Button>
        {admin ? (
          <Button type="link" block onClick={() => setUseToken((v) => !v)}>
            {useToken ? "用管理员密码登录" : "改用面板口令"}
          </Button>
        ) : null}
      </Form>
    </GateCard>
  );
}

function AuthGate({ children }: { children: ReactNode }) {
  const [state, setState] = useState<"checking" | "setup" | "locked" | "open">("checking");
  const [err, setErr] = useState<api.ApiError | null>(null);
  const [generation, setGeneration] = useState(0);

  const check = useCallback(async () => {
    try {
      await api.getMeta();
      setState("open");
      setErr(null);
    } catch (e) {
      const ae = e instanceof api.ApiError ? e : new api.ApiError(0, {});
      if (ae.status === 403 && ae.code === "setup_required") {
        setState("setup");
        setErr(null);
      } else if (ae.status === 401) {
        setState("locked");
        setErr(api.getToken() ? ae : null);
      } else {
        setState("locked");
        setErr(ae);
      }
    }
  }, []);

  useEffect(() => {
    void check();
    return api.onUnauthorized(() => setState("locked"));
  }, [check]);

  if (state === "checking") return <div className="token-screen"><Skeleton active style={{ maxWidth: 420 }} /></div>;
  if (state === "setup")
    return (
      <SetupScreen
        onDone={() => {
          setGeneration((g) => g + 1);
          setState("open");
        }}
      />
    );
  if (state === "locked")
    return (
      <TokenScreen
        error={err}
        onUnlocked={() => {
          setGeneration((g) => g + 1);
          setState("open");
        }}
      />
    );
  return <LockContext.Provider value={() => { api.clearToken(); setState("locked"); setErr(null); }} key={generation}>{children}</LockContext.Provider>;
}

const LockContext = createContext<() => void>(() => {});

// =========================================================== error boundary ===

/**
 * A page module that did not load: say so and offer a reload, which fetches
 * the panel's current files (the old ones may be gone after an upgrade).
 */
function PageLoadFailed() {
  // Only a click reloads: an automatic reload could loop if the file stays
  // unreachable. A tab still running a build from before this state existed
  // shows whatever that build had; see docs/architecture.md「静态文件缓存与升级提示」.
  return (
    <div data-testid="page-load-failed">
      <Result
        status="warning"
        title="面板已更新，请刷新"
        subTitle="这个页面的文件没有下载成功：面板多半刚升级过，这个标签页还是旧版本（也可能是与网关的连接断了）。刷新即可。"
        extra={
          <Button type="primary" onClick={() => panelReload.run()}>
            刷新
          </Button>
        }
      />
    </div>
  );
}

/** A page that throws while rendering shows this instead of a blank panel. */
class PageBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    if (this.state.error instanceof PageLoadError) return <PageLoadFailed />;
    if (this.state.error)
      return (
        <Result
          status="error"
          title="这个页面出错了"
          subTitle={this.state.error.message}
          extra={<Button onClick={() => this.setState({ error: null })}>重试</Button>}
        />
      );
    return this.props.children;
  }
}

/** While a page module loads. */
function PageLoading() {
  return (
    <div role="status" aria-label="页面加载中" data-testid="page-loading">
      <Skeleton active paragraph={{ rows: 8 }} />
    </div>
  );
}

/**
 * Where a route's page renders: its loading state while the module
 * downloads, the load-failure state when it cannot, and the page error
 * boundary. Keyed by the page so leaving a failed page clears the failure.
 */
export function PageSlot({ page, component: Page }: { page: string; component: ComponentType }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <PageBoundary key={page}>
        <Page />
      </PageBoundary>
    </Suspense>
  );
}

// ================================================================== top bar ===

/** The carrying path in a few words, for the island (主链路 · hk10 / 备用 · hk5). */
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

/** The carrying path, read with the status poll's rhythm (20 s). */
function useCarrying(): [Carrying | undefined, boolean] {
  const [c, setC] = useState<Carrying>();
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let live = true;
    let busy = false;
    const read = () => {
      // One read at a time, none while the tab is in the background.
      if (busy || document.visibilityState === "hidden") return;
      busy = true;
      api.getUpstream().then(
        (v) => {
          if (!live) return;
          setC(v);
          setFailed(false);
        },
        () => live && setFailed(true),
      ).finally(() => {
        busy = false;
      });
    };
    read();
    const t = setInterval(read, 20_000);
    document.addEventListener("visibilitychange", read);
    return () => {
      live = false;
      clearInterval(t);
      document.removeEventListener("visibilitychange", read);
    };
  }, []);
  return [c, failed];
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
    <header className="island-bar" data-glass-skip="">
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

// ================================================================== account ===

/** Changes the administrator's password (PUT /api/auth/admin). */
function AccountButton() {
  const [open, setOpen] = useState(false);
  const [form] = Form.useForm<{ current_password: string; username: string; password: string; confirm: string }>();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<api.ApiError | null>(null);
  const submit = async (v: { current_password: string; username: string; password: string }) => {
    setBusy(true);
    setErr(null);
    try {
      await api.putAdmin({ current_password: v.current_password, username: v.username, password: v.password });
      form.resetFields();
      setOpen(false);
      message.success("管理员账户已更新");
    } catch (e) {
      setErr(e as api.ApiError);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <button type="button" className="ghost-btn" aria-label="管理员账户" onClick={() => { setOpen(true); setErr(null); }}>
        <UserOutlined />
        <span>管理员账户</span>
      </button>
      <Modal open={open} title="管理员账户" onCancel={() => setOpen(false)} footer={null} destroyOnClose>
        {err ? <ApiErrorAlert error={err} /> : null}
        <Form form={form} layout="vertical" onFinish={(v) => void submit(v)} initialValues={{ username: "admin" }}>
          <Form.Item name="username" label="用户名" rules={[{ required: true, message: "必填" }]}>
            <Input autoComplete="username" />
          </Form.Item>
          <Form.Item name="current_password" label="当前密码">
            <Input.Password autoComplete="current-password" />
          </Form.Item>
          <Form.Item name="password" label="新密码" rules={[{ required: true, min: 12, message: "至少 12 个字符" }]}>
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          <Form.Item
            name="confirm"
            label="再输一次"
            dependencies={["password"]}
            rules={[{ required: true, message: "必填" }, ({ getFieldValue }) => ({ validator: (_, v) => (v === getFieldValue("password") ? Promise.resolve() : Promise.reject(new Error("两次不一致"))) })]}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          <Button type="primary" htmlType="submit" loading={busy}>
            保存
          </Button>
        </Form>
      </Modal>
    </>
  );
}

// ================================================================== wizard ===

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

function Shell({ themePref, setThemePref }: { themePref: ThemePref; setThemePref: (p: ThemePref) => void }) {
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
  const lock = useContext(LockContext);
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
      <main className="content" ref={mainRef} tabIndex={-1} inert={sheet || helpOpen}>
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
      {sheet ? <div className="nav-sheet-scrim" data-glass-skip="" onClick={closeSheet} aria-hidden="true" /> : null}
      <div id="nav-sheet" data-glass-skip="" className={`nav-sheet${sheet ? " is-open" : ""}`} inert={!sheet}>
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
      {/* Floating layers (island, sheet, dock) carry data-glass-skip: a glass card never pictures them as part of the page behind it. */}
      <div className="dock-bar" data-glass-skip="">
        <nav aria-label="常用页面">
          <GlassDock
            items={DOCK}
            compact={narrow}
            active={dockActive}
            onSelect={(key, e) => {
              e.preventDefault();
              // The page already open is not opened again (a drag of the lens that ends where it began).
              if (key === dockActive) return;
              navigate(href(key === "overview" ? "" : key));
            }}
          />
        </nav>
        {/* The dot sits over the button, not in it: the glass button's labels animate (and would carry it along). */}
        <span className="dock-all-wrap">
          <GlassButton
            ref={trigger}
            className={`dock-all${sheet ? " is-open" : ""}`}
            aria-label="全部页面"
            aria-expanded={sheet}
            aria-controls="nav-sheet"
            title="全部页面（⌘K）"
            onClick={() => (sheet ? closeSheet() : openSheet())}
          >
            <AppstoreOutlined />
            <span className="dock-all-label">全部</span>
            <kbd className="dock-kbd hide-sm">⌘K</kbd>
          </GlassButton>
          {pendingAny ? <span className="dock-all-dot" role="img" aria-label="有改动待部署" /> : null}
        </span>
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

/** The pages in the dock; every page is in the full menu. */
const DOCK: DockItem[] = [
  { key: "overview", label: "概览", href: href(""), icon: DOCK_ICONS.overview },
  { key: "topology", label: "拓扑", href: href("topology"), icon: DOCK_ICONS.topology },
  { key: "exits", label: "出口", href: href("exits"), icon: DOCK_ICONS.exits },
  // Tab groups (page_tabs.ts) are one entry each, lit on every tab of the group.
  { key: "dns", label: "解析", title: "解析与名单", href: href("dns"), icon: DOCK_ICONS.dns },
  { key: "conn-log", label: "日志", href: href("conn-log"), icon: DOCK_ICONS.logs },
];

// ===================================================================== root ===

export default function App() {
  const [themePref, setThemePrefState] = useState<ThemePref>(readThemePref);
  const systemDark = useSystemDark();
  const dark = themePref === "dark" || (themePref === "system" && systemDark);
  const setThemePref = useCallback((p: ThemePref) => {
    setThemePrefState(p);
    try {
      if (p === "system") localStorage.removeItem(THEME_KEY);
      else localStorage.setItem(THEME_KEY, p);
    } catch {
      /* preference not remembered */
    }
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    document.documentElement.style.colorScheme = dark ? "dark" : "light";
  }, [dark]);

  const config = useMemo(() => themeConfig(dark), [dark]);

  return (
    <ConfigProvider locale={zhCN} theme={config} button={{ autoInsertSpace: false }}>
      <AntApp>
        {/* Outside AuthGate: the login page also learns about an upgrade. */}
        <PanelUpdate />
        <AuthGate>
          <RouterProvider>
            <StatusProvider>
              <TopologyProvider>
                <AutoDeployProvider><Shell themePref={themePref} setThemePref={setThemePref} /></AutoDeployProvider>
              </TopologyProvider>
            </StatusProvider>
          </RouterProvider>
        </AuthGate>
      </AntApp>
    </ConfigProvider>
  );
}
