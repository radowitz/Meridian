import {
  BranchesOutlined,
  CloudOutlined,
  CloudServerOutlined,
  CompassOutlined,
  CloudUploadOutlined,
  FileSearchOutlined,
  HistoryOutlined,
  KeyOutlined,
  PlayCircleOutlined,
  UnorderedListOutlined,
  WifiOutlined,
} from "@ant-design/icons";
import type { ComponentType, ReactNode } from "react";
import { DOCK_ICONS, LineIcon } from "./glass/LiquidDock";
import { lazyPage, type PageModule } from "./PageLoad";

interface RouteDef {
  key: string;
  label: string;
  icon: ReactNode;
  /** The page module, loaded on first visit (one chunk per page). */
  load: () => Promise<PageModule>;
  component: ComponentType;
}

export function loadWithPageStyles(load: () => Promise<PageModule>) {
  // Request the shared rules first so the route's own stylesheet still wins
  // at equal specificity. Both downloads can run in parallel.
  return () => Promise.all([import("./panel_secondary.css"), load()]).then(([, page]) => page);
}

function route(key: string, label: string, icon: ReactNode, loadPage: () => Promise<PageModule>): RouteDef {
  const load = key ? loadWithPageStyles(loadPage) : loadPage;
  return { key, label, icon, load, component: lazyPage(load) };
}

interface RouteGroup {
  label: string | null;
  routes: RouteDef[];
}

/** The information architecture. Keys are the first hash segment. */
export const NAV = /* @__PURE__ */ makeRoutes();

function makeRoutes(): RouteGroup[] {
  return [
    { label: null, routes: [route("", "概览", <LineIcon d={DOCK_ICONS.overview} />, () => import("./OverviewPage"))] },
    {
      // Everything that decides where traffic goes, the resolution settings included.
      label: "网络",
      routes: [
        route("topology", "拓扑", <LineIcon d={DOCK_ICONS.topology} />, () => import("./TopologyPage")),
        route("exits", "出口", <LineIcon d={DOCK_ICONS.exits} />, () => import("./ExitsPage")),
        route("rules", "分流规则", <BranchesOutlined />, () => import("./RulesPage")),
        // A bare `#dns` (the old anchor of the resolution section on the lists page) parses to the page "dns".
        route("dns", "解析设置", <CompassOutlined />, () => import("./DNSView")),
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
}

/** Removed pages: their old addresses open the overview (service groups: the rules, which now target region groups). */
export const REDIRECTS: Record<string, string> = { leak: "", acceptance: "", "service-groups": "rules" };
