import { useIslandFact } from "./island";
import { AutoDeployProgress, useAutoDeployProgress } from "./AutoDeployProgress";
import { newWireGuardPort } from "./wireguard_ports";
import { applyDeployLinkChanges, deployTopology } from "./automatic_deploy";
import { NodeHostMesh } from "./host_mesh";
import { Help, Note, Tip } from "./ui";
import { MeshLegQuality, linkCarrier, type HubLegReport } from "./MeshLegQuality";
// 拓扑: the visual editor of nodes and links. The canvas is the map; a node
// or link opens in a side drawer. Managed nodes pick a server from the
// server list (address, login and host key live there, never in the
// topology). Edits change the working copy; the document bar saves it.

import {
  LinkOutlined,
  ApartmentOutlined,
  DeleteOutlined,
  ExpandOutlined,
  PlusOutlined,
  SettingOutlined,
} from "@ant-design/icons";
import {
  Background,
  BaseEdge,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  getBezierPath,
  getSmoothStepPath,
  useEdgesState,
  useNodesState,
  useReactFlow,
  type Connection,
  type Edge,
  type EdgeProps,
  type NodeChange,
  type NodeProps,
  type Node as RFNode,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Alert,
  AutoComplete,
  Button,
  Checkbox,
  Collapse,
  Divider,
  Drawer,
  Dropdown,
  Form,
  Input,
  InputNumber,
  Modal,
  Radio,
  Select,
  Space,
  Typography,
  App as AntApp,
} from "antd";
import { LiquidSwitch as Switch } from "./glass/LiquidSwitch";
import { memo, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import * as api from "./api";
import { WSSLinkStatus } from "./WSS";
import { UplinkMTUCard } from "./Preflight";
import { PathQualitySettings } from "./RelaySharing";
import { serverReadiness } from "./status_words";
import { href, useRouter, useTopologyDoc } from "./state";
import type {
  AllocationChange,
  AllocationView,
  DeploymentView,
  Issue,
  LinkAllocation,
  Link as TLink,
  Node,
  Role,
  ServerView,
  Settings,
  Topology,
  Transport,
} from "./types";
import { DEPLOYMENT_STATUS, WithdrawDialog, withdrawSucceeded } from "./Withdraw";
import { roleLabel, transportLabel } from "./types";
import {
  ApiErrorAlert,
  Facts,
  Link,
  Mono,
  Page,
  REGION_CODES,
  Fold,
  Section,
  StatusTag,
  TopologyDocBar,
  STACK_QUERY,
  useMediaQuery,
  groupLabel,
  regionLabel,
  useApi,
  useConfirmDanger,
} from "./ui";

/** True when the topology has an IX (an unmanaged ix node or an IX primary hub). */
export function hasIX(t: Topology): boolean {
  return t.nodes.some((n) => n.role === "ix" || isIXHub(n));
}

/** The main path as this topology runs it; without an IX the relays go to the primary hub. */
export function mainPathText(t: Topology): string {
  if (hasIX(t)) return "网关 → 中继 → IX → 主枢纽";
  const primary = t.nodes.find((n) => n.role === "hub" && hubTierOf(n, t) === "primary");
  return `网关 → 中继 → ${primary ? primary.name || primary.id : "主枢纽"}`;
}

/** Relays tunnelled to the backup hub (the backup group): the backup hub is reached through them. */
export function backupGroupRelays(t: Topology): Node[] {
  const backup = t.nodes.find((n) => n.role === "hub" && hubTierOf(n, t) === "backup");
  if (!backup) return [];
  const ends = (l: Topology["links"][number], a: string, b: string) => (l.from === a && l.to === b) || (l.from === b && l.to === a);
  return t.nodes.filter(
    (r) => r.role === "relay" && t.links.some((l) => l.enabled && !l.standby && l.transport !== "ix_replacement_wss" && ends(l, r.id, backup.id)),
  );
}

function roleHelp(r: Role, t: Topology): string {
  if (r === "relay" && !hasIX(t)) return "国内中继，把流量送到主枢纽。";
  return ROLE_HELP[r];
}

function transportHelp(tr: Transport, t: Topology): string {
  if (tr === "ix_replacement_wss" && !hasIX(t)) return "网关到备用枢纽的 WSS 路线，平时待命，不进默认路由（端口是备用枢纽的 WSS 监听端口）。";
  return TRANSPORT_HELP[tr];
}

const ROLE_HELP: Record<Role, string> = {
  gateway: "本机：家里的网关，LAN 流量从这里进入。",
  relay: "国内中继，把流量送进 IX 专线。",
  ix: "IX 专线的一段，不需要下发，也没有服务器。",
  hub: "境外枢纽，按地区组把流量分给各个出口。",
  exit: "出口：流量在这里离开到公网。",
};

const TRANSPORT_HELP: Record<Transport, string> = {
  direct_wg: "普通 WireGuard（UDP）。",
  wg_over_wss: "WireGuard 套在 WebSocket over TLS 里，用于 UDP 被限制的线路。",
  udp_wss_failover: "平时 UDP，UDP 不通时改走 WSS。",
  ix_replacement_wss: "IX 故障时的替代路线，平时待命，不进默认路由；网关到备用枢纽也用它（端口是备用枢纽的 WSS 监听端口）。",
  dedicated_line: "IX 专线本身（不是 WireGuard 隧道）。",
  cf_mesh: "架在 Cloudflare Mesh 上的 WireGuard 腿：枢纽到同一个出口的备用承载，流量仍从该出口自己的公网地址出去；平时待命（数据面未验证）。",
};

const WORKAROUND: Record<string, string> = {
  dualstack_relay: "双栈中继",
  mesh: "Mesh",
  v4_front: "v4 前置",
};

type Selection = { kind: "node" | "link"; id: string } | null;

// ----------------------------------------------------------------- canvas ---

function nodeLabel(n: Node, server: ServerView | undefined, dots?: HubDot[], onDot?: (link: string) => void) {
  const flags = [
    n.role === "hub" && n.hub_tier === "backup" ? "备用" : null,
    n.role === "hub" && n.ix_line && n.hub_tier !== "backup" ? "IX 即主枢纽" : null,
    n.residential ? "住宅" : null,
    n.ix_bound ? "IX 绑定" : null,
    n.nat_dial_out ? "拨出" : null,
    n.role === "exit" && n.via_exit ? `经 ${n.via_exit} 中继` : null,
    n.role === "exit" && n.external ? "外部 SOCKS · 仅 TCP" : null,
  ]
    .filter(Boolean)
    .join(" · ");
  const needsServer = n.managed && n.role !== "gateway";
  const meta = `${roleLabel[n.role]}${n.region ? ` · ${n.region.toUpperCase()}` : ""}${flags ? ` · ${flags}` : ""}`;
  // A server named after its node ("机器 <node>") says nothing new on the card: show only that it is bound.
  const sameName = !!server && (server.name === (n.name || n.id) || server.name === `机器 ${n.name || n.id}`);
  const serverText = needsServer ? (server ? `${sameName ? "已绑定服务器" : server.name}${server.ready ? "" : " · 未就绪"}` : "未选服务器") : "";
  // One line each, cut with "…"; the whole text is the card's title (hover).
  return (
    <div className={`node-card${dots?.length ? " has-dots" : ""}`} title={[n.name || n.id, meta, serverText].filter(Boolean).join("\n")}>
      {dots?.length ? (
        <span className="hub-dots nodrag">
          {dots.map((d) => (
            <Tip key={d.link} title={d.text}>
              <button
                type="button"
                className={`hub-dot ${d.state}`}
                aria-label={d.text}
                onClick={(e) => {
                  e.stopPropagation();
                  onDot?.(d.link);
                }}
              />
            </Tip>
          ))}
        </span>
      ) : null}
      <strong><span className="node-name">{n.name || n.id}</span></strong>
      <em>{meta}</em>
      {needsServer ? <span className={`node-server ${server ? (server.ready ? "ok" : "warn") : "missing"}`}>{serverText}</span> : null}
    </div>
  );
}

/** JSON with object keys in order: the same content compares equal whichever side added a field first. */
export function stableJSON(v: unknown): string {
  return JSON.stringify(v, (_k, x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) : x));
}

/** A public IPv4 (not private, CGNAT, loopback or link-local): usable as a node's endpoint. */
export function isPublicIPv4(a: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(a);
  if (!m) return false;
  const [p, q] = [Number(m[1]), Number(m[2])];
  if (m.slice(1).some((x) => Number(x) > 255)) return false;
  const r = Number(m[3]);
  return !(
    p === 10 || p === 127 || p === 0 || p >= 224 ||
    (p === 172 && q >= 16 && q <= 31) || (p === 192 && q === 168) || (p === 100 && q >= 64 && q <= 127) || (p === 169 && q === 254) ||
    (p === 198 && (q === 18 || q === 19)) || // benchmarking
    (p === 192 && q === 0 && (r === 0 || r === 2)) || (p === 198 && q === 51 && r === 100) || (p === 203 && q === 0 && r === 113) // special / documentation
  );
}

/** A global unicast IPv6 (2000::/3, not documentation 2001:db8::/32): usable as a node's endpoint. */
export function isPublicIPv6(a: string): boolean {
  if (!a.includes(":") || !/^[0-9a-fA-F:]+$/.test(a)) return false;
  const first = parseInt(a.split(":")[0] || "0", 16);
  return first >= 0x2000 && first <= 0x3fff && !/^2001:0?db8:/i.test(a);
}

/** Spacing of the automatic layout: a node card is 200 px wide; the gap leaves room for the link labels. */
export const LAYOUT = { colWidth: 300, rowHeight: 130, rowsPerColumn: 5 } as const;
const ROLE_ORDER: Role[] = ["gateway", "relay", "ix", "hub", "exit"];

/**
 * Positions for a left-to-right layered layout (gateway → relay → IX → hub →
 * exit). A layer with more than LAYOUT.rowsPerColumn nodes wraps into further
 * columns, so many exits do not make one tall column. Display only: used for
 * nodes without a saved position, and by「自动排列」on request.
 */
export function autoLayout(nodes: Node[], groups?: readonly { members: string[] }[]): Map<string, { x: number; y: number }> {
  const out = new Map<string, { x: number; y: number }>();
  // Exits of one region group next to each other (fewer crossing links);
  // an exit reached through another exit goes into a layer to the right,
  // in the order of its carrier.
  const groupOf = (id: string) => {
    const i = (groups ?? []).findIndex((g) => g.members.includes(id));
    return i < 0 ? Number.MAX_SAFE_INTEGER : i;
  };
  const isNested = (n: Node) => n.role === "exit" && !!n.via_exit;
  const layers: Node[][] = [];
  const roles = [...ROLE_ORDER, ...new Set(nodes.map((n) => n.role).filter((r) => !ROLE_ORDER.includes(r)))];
  for (const role of roles) {
    let layer = nodes.filter((n) => n.role === role && !isNested(n));
    if (role === "exit") layer = [...layer].sort((a, b) => groupOf(a.id) - groupOf(b.id));
    // The primary hub above the backup (the order of the dots on the exits).
    if (role === "hub") layer = [...layer].sort((a, b) => (a.hub_tier === "backup" ? 1 : 0) - (b.hub_tier === "backup" ? 1 : 0));
    layers.push(layer);
    if (role === "exit") {
      const order = new Map(layer.map((n, i) => [n.id, i]));
      layers.push(nodes.filter(isNested).sort((a, b) => (order.get(a.via_exit!) ?? 99) - (order.get(b.via_exit!) ?? 99)));
    }
  }
  const bundledExits = nodes.filter((n) => n.role === "hub").length > 1;
  const tallest = Math.max(LAYOUT.rowsPerColumn, bundledExits ? nodes.filter((n) => n.role === "exit" && !n.via_exit).length : 0);
  let col = 0;
  for (const layer of layers) {
    if (layer.length === 0) continue;
    // With two or more hubs the exits' hub links are one line each (hubBundle):
    // the exits stay in one column, in region order.
    const perColumn = bundledExits && layer[0]?.role === "exit" && !layer[0].via_exit ? Math.max(layer.length, LAYOUT.rowsPerColumn) : LAYOUT.rowsPerColumn;
    const cols = Math.ceil(layer.length / perColumn);
    const rows = Math.min(layer.length, perColumn);
    layer.forEach((n, i) => {
      const c = Math.floor(i / perColumn);
      const r = i % perColumn;
      // Centre short layers against the tallest layer.
      const offset = ((tallest - rows) * LAYOUT.rowHeight) / 2;
      // A wrapped layer's later columns are shifted down by a fraction of a
      // row (brick pattern): a link to a card in column c then crosses the
      // columns before it at the height of a gap between their cards, not
      // through a card (see RoutedEdge).
      const brick = Math.round((c * LAYOUT.rowHeight) / cols);
      out.set(n.id, { x: (col + c) * LAYOUT.colWidth, y: offset + brick + r * LAYOUT.rowHeight });
    });
    col += cols;
  }
  return out;
}

/** Width of a node card on the canvas (styles.css .react-flow__node.topo-node). */
export const NODE_WIDTH = 200;

/**
 * Geometry of a link drawn left to right (source's right side to target's
 * left side). A link that skips a column is drawn as right angles: across the
 * gap next to its source, down or up in that gap (no card stands there), then
 * straight into the target at the target's height, which the brick layout
 * puts between the cards of the columns it crosses. Its label sits just
 * before the target. Other links are the usual curve. Exported for tests.
 */
export function edgeRoute(sx: number, sy: number, tx: number, ty: number): { routed: boolean; centerX: number; labelX: number; labelY: number } {
  const gap = LAYOUT.colWidth - NODE_WIDTH;
  const routed = tx - sx > LAYOUT.colWidth;
  return routed ? { routed, centerX: sx + gap / 2, labelX: tx - gap / 2, labelY: ty } : { routed, centerX: (sx + tx) / 2, labelX: (sx + tx) / 2, labelY: (sy + ty) / 2 };
}

/** A curve bowed downwards by n steps: a second line between the same two cards, not on top of the first. Exported for tests. */
export function bentPath(sx: number, sy: number, tx: number, ty: number, n: number): [string, number, number] {
  const dx = Math.max(40, Math.abs(tx - sx) / 2);
  const off = 28 * n;
  return [`M${sx},${sy} C${sx + dx},${sy + off} ${tx - dx},${ty + off} ${tx},${ty}`, (sx + tx) / 2, (sy + ty) / 2 + off * 0.75];
}

/** The canvas's only edge type: a curve between neighbouring columns, right angles around the cards otherwise. */
function RoutedEdge(p: EdgeProps) {
  const r = edgeRoute(p.sourceX, p.sourceY, p.targetX, p.targetY);
  // A second link between the same two cards bends further out.
  const alt = Number((p.data as { alt?: number } | undefined)?.alt ?? 0);
  const [path, lx, ly] = alt
    ? bentPath(p.sourceX, p.sourceY, p.targetX, p.targetY, alt)
    : r.routed
      ? getSmoothStepPath({ ...p, borderRadius: 10, centerX: r.centerX })
      : getBezierPath({ sourceX: p.sourceX, sourceY: p.sourceY, sourcePosition: p.sourcePosition, targetX: p.targetX, targetY: p.targetY, targetPosition: p.targetPosition });
  return (
    <BaseEdge
      id={p.id}
      path={path}
      markerEnd={p.markerEnd}
      style={p.style}
      interactionWidth={p.interactionWidth}
      label={p.label}
      labelX={r.routed ? r.labelX : lx}
      labelY={r.routed ? r.labelY : ly}
      labelStyle={p.labelStyle}
      labelShowBg={p.labelShowBg}
      labelBgStyle={p.labelBgStyle}
      labelBgPadding={p.labelBgPadding}
      labelBgBorderRadius={p.labelBgBorderRadius}
    />
  );
}

const EDGE_TYPES = { routed: RoutedEdge };

export function edgeLabel(l: TLink, topo: Topology, legs: HubLegReport[] | null): string {
  const c = linkCarrier(l, topo, legs);
  return c.label + (l.standby && c.state === "plain" ? " · 待命" : "") + (l.enabled ? "" : " · 停用");
}

/** Id of the drawn hub group: a frame around the hubs, not a topology node. */
export const HUB_GROUP_ID = "__hub_group";

/** One hub's link to an exit, as a dot on the exit's card. */
export type HubDot = { hub: string; link: string; state: "ok" | "mesh" | "idle" | "bad"; text: string };

/** A standby link not carrying traffic now: drawn only when 「显示 Mesh 备用」 is on (or its exit is in focus). */
export function quietStandby(l: TLink, topo: Topology, legs: HubLegReport[] | null): boolean {
  // Only the standby half of a direct + Mesh pair whose direct leg carries (or
  // is assumed to): a lone standby link may be the one that carries.
  if (!l.standby) return false;
  const st = linkCarrier(l, topo, legs).state;
  return st === "direct" || st === "unknown";
}

/**
 * With two or more hubs, every hub ↔ exit link is drawn once per exit, from
 * a frame around the hubs; the exit's card carries one dot per hub with that
 * hub's link state. Null with fewer hubs (links drawn as they are).
 */
export function hubBundle(topo: Topology, legs: HubLegReport[] | null, bad: Set<string>): { links: Set<string>; dots: Map<string, HubDot[]> } | null {
  const hubs = orderedHubs(topo);
  if (hubs.length < 2) return null;
  const role = new Map(topo.nodes.map((n) => [n.id, n.role]));
  const links = new Set<string>();
  const per = new Map<string, Map<string, TLink[]>>();
  for (const l of topo.links) {
    const hub = role.get(l.from) === "hub" ? l.from : role.get(l.to) === "hub" ? l.to : undefined;
    const exit = hub === l.from ? l.to : l.from;
    if (!hub || role.get(exit) !== "exit") continue;
    links.add(l.id);
    const m = per.get(exit) ?? new Map<string, TLink[]>();
    m.set(hub, [...(m.get(hub) ?? []), l]);
    per.set(exit, m);
  }
  const dots = new Map<string, HubDot[]>();
  for (const [exit, m] of per) {
    const row: HubDot[] = [];
    for (const h of hubs) {
      const ls = m.get(h.id);
      if (!ls) continue;
      // The dot speaks for the hub's main link (the direct one when both legs exist).
      // An enabled link before a disabled one; the direct one before Mesh.
      const pick = (en: boolean) => ls.find((l) => l.enabled === en && l.transport !== "cf_mesh") ?? ls.find((l) => l.enabled === en);
      const main = pick(true) ?? pick(false) ?? ls[0];
      const c = linkCarrier(main, topo, legs);
      const state: HubDot["state"] =
        ls.some((l) => bad.has(l.id)) || c.state === "blackhole" ? "bad" : c.state === "mesh" ? "mesh" : !main.enabled || main.standby ? "idle" : "ok";
      const word = { ok: "已启用", mesh: "走 Mesh", idle: main.enabled ? "待命" : "停用", bad: "异常" }[state];
      row.push({ hub: h.id, link: main.id, state, text: `${h.name || h.id}：${word}（${edgeLabel(main, topo, legs)}）${ls.some((l) => bad.has(l.id)) ? " · 有错误" : ""}` });
    }
    dots.set(exit, row);
  }
  return { links, dots };
}

/** Hubs, the primary ones first (the order of the dots on an exit's card). */
export function orderedHubs(topo: Topology): Node[] {
  const rank = (n: Node) => (hubTierOf(n, topo) === "backup" ? 1 : 0);
  return topo.nodes.filter((n) => n.role === "hub").sort((a, b) => rank(a) - rank(b));
}

export type FlowView = { showStandby: boolean; focus: string | null; selectedLink?: string | null; onDot?: (link: string) => void };

export function toFlow(topo: Topology, servers: Map<string, ServerView>, issues: Issue[], legs: HubLegReport[] | null, view: FlowView = { showStandby: true, focus: null }): { nodes: RFNode[]; edges: Edge[] } {
  const bad = new Set(issues.filter((i) => i.severity === "error").flatMap((i) => [i.node_id, i.link_id]).filter(Boolean) as string[]);
  const bundle = hubBundle(topo, legs, bad);
  // Drawn left to right whichever end dials: the end nearer the gateway (or
  // an exit's carrier) on the left, so a line never loops back over the cards.
  const rank = new Map(topo.nodes.map((n) => [n.id, ROLE_ORDER.indexOf(n.role) + (n.role === "exit" && n.via_exit ? 1 : 0)]));
  const flip = (l: TLink) => (rank.get(l.from) ?? 0) > (rank.get(l.to) ?? 0);
  const carrying = (l: TLink) => {
    if (!l.enabled) return false;
    const st = linkCarrier(l, topo, legs).state;
    if (st === "blackhole") return false;
    if (st === "mesh") return l.transport === "cf_mesh";
    return !l.standby;
  };
  const linkEdge = (l: TLink, extra = ""): Edge => ({
    id: l.id,
    source: flip(l) ? l.to : l.from,
    target: flip(l) ? l.from : l.to,
    type: "routed",
    label: edgeLabel(l, topo, legs),
    labelBgPadding: [6, 3] as [number, number],
    labelBgBorderRadius: 4,
    // Flows when it carries: the Mesh leg after a switch, not the direct one it replaced.
    animated: carrying(l),
    selected: view.selectedLink === l.id,
    className: `topo-edge${l.standby ? " standby" : ""}${l.enabled ? "" : " disabled"}${bad.has(l.id) || linkCarrier(l, topo, legs).state === "blackhole" ? " has-error" : ""}${linkCarrier(l, topo, legs).state === "mesh" ? " mesh-active" : ""}${extra}`,
  });
  const edges: Edge[] = [];
  // The open link is always drawn, folded or not.
  const keep = (l: TLink) => view.selectedLink === l.id;
  for (const l of topo.links) {
    if (bundle?.links.has(l.id)) continue;
    if (!view.showStandby && quietStandby(l, topo, legs) && !keep(l)) continue;
    edges.push(linkEdge(l));
  }
  if (bundle) {
    for (const [exit, dots] of bundle.dots) {
      const cls = dots.some((d) => d.state === "bad") ? " has-error" : dots.some((d) => d.state === "mesh") ? " mesh-active" : dots.every((d) => d.state === "idle") ? " standby" : "";
      const note = dots.some((d) => d.state === "bad") ? "异常" : dots.some((d) => d.state === "mesh") ? "走 Mesh" : undefined;
      edges.push({
        ...(note ? { label: note, labelBgPadding: [6, 3] as [number, number], labelBgBorderRadius: 4 } : {}),
        id: `${HUB_GROUP_ID}>${exit}`,
        source: HUB_GROUP_ID,
        target: exit,
        type: "routed",
        animated: dots.some((d) => d.state === "ok" || d.state === "mesh"),
        className: `topo-edge bundle${cls}${view.focus === exit ? " dim" : ""}`,
      });
    }
    // Real hub links drawn besides the bundled lines: all of the exit in focus
    // (pointer on it, or selected), and with 「显示待命」 the quiet standby ones.
    // A second link between the same two nodes bends further out (not drawn on top).
    for (const l of topo.links) {
      if (!bundle.links.has(l.id)) continue;
      const inFocus = !!view.focus && (l.from === view.focus || l.to === view.focus);
      if (!inFocus && !keep(l) && !(view.showStandby && quietStandby(l, topo, legs))) continue;
      edges.push(linkEdge(l, inFocus ? " focus" : ""));
    }
  }
  // A second (third…) link drawn between the same two nodes bends further out, never on top.
  const pairs = new Map<string, number>();
  for (const e of edges) {
    if (e.source === HUB_GROUP_ID) continue;
    const key = [e.source, e.target].sort().join(">");
    const n = pairs.get(key) ?? 0;
    pairs.set(key, n + 1);
    e.data = { ...e.data, alt: n };
  }
  // Nodes that were never placed get a layered position instead of all sitting at 0,0.
  const auto = topo.nodes.some((n) => n.x === undefined && n.y === undefined) ? autoLayout(topo.nodes, topo.region_groups) : null;
  return {
    nodes: topo.nodes.map((n) => ({
      id: n.id,
      position: n.x === undefined && n.y === undefined && auto ? auto.get(n.id)! : { x: n.x ?? 0, y: n.y ?? 0 },
      data: { label: nodeLabel(n, n.server_id ? servers.get(n.server_id) : undefined, bundle?.dots.get(n.id), view.onDot) },
      // The layout runs left to right, so links leave a card on its right and enter on its left.
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
      className: `topo-node role-${n.role}${n.residential ? " residential" : ""}${n.role === "exit" && n.external ? " external" : ""}${n.role === "exit" && n.via_exit ? " nested" : ""}${bad.has(n.id) ? " has-error" : ""}`,
    })),
    edges,
  };
}

/** The frame around the hubs; links of the bundled exits leave from its right side. */
function HubGroupNode({ data }: NodeProps) {
  return (
    <div className="hub-group">
      <span className="hub-group-title">{String(data.title)}</span>
      <Handle type="source" position={Position.Right} isConnectable={false} className="hub-group-handle" />
    </div>
  );
}
const NODE_TYPES = { hubgroup: HubGroupNode };

/**
 * Splits React Flow's node changes: the hub frame's measured size (kept by the
 * canvas) and the changes of the topology's cards. An empty card batch must
 * not reach the nodes state (it would rebuild the frame unmeasured, again).
 */
export function splitFrameChanges(ch: NodeChange[]): { nodes: NodeChange[]; frame: { width: number; height: number } | null } {
  let frame: { width: number; height: number } | null = null;
  const nodes: NodeChange[] = [];
  for (const c of ch) {
    if ("id" in c && c.id === HUB_GROUP_ID) {
      if (c.type === "dimensions" && c.dimensions) frame = { width: c.dimensions.width, height: c.dimensions.height };
    } else nodes.push(c);
  }
  return { nodes, frame };
}

/** Bounds of the hub frame around the drawn hub cards (null without two hubs). */
export function hubGroupNode(nodes: RFNode[], hubs: Node[]): RFNode | null {
  const ids = new Set(hubs.map((h) => h.id));
  const cards = nodes.filter((n) => ids.has(n.id));
  if (cards.length < 2) return null;
  const pad = 14;
  const top = 26;
  const x0 = Math.min(...cards.map((n) => n.position.x)) - pad;
  const y0 = Math.min(...cards.map((n) => n.position.y)) - top;
  const x1 = Math.max(...cards.map((n) => n.position.x + (n.measured?.width ?? NODE_WIDTH))) + pad;
  const y1 = Math.max(...cards.map((n) => n.position.y + (n.measured?.height ?? 74))) + pad;
  const regions = [...new Set(hubs.map((h) => h.region).filter(Boolean))];
  return {
    id: HUB_GROUP_ID,
    type: "hubgroup",
    position: { x: x0, y: y0 },
    data: { title: regions.length === 1 ? `${regionLabel(regions[0]!).split(" · ")[0]}枢纽组` : "枢纽组" },
    // Clicks inside the frame reach the canvas (and the cards on top of it).
    style: { width: x1 - x0, height: y1 - y0, pointerEvents: "none" },
    draggable: false,
    selectable: false,
    connectable: false,
    focusable: false,
    zIndex: -1,
  };
}


const Canvas = memo(function Canvas({
  topo,
  live,
  servers,
  issues,
  legs,
  selected,
  onSelect,
  onChange,
}: {
  /** The document as drawn: may lag the live one while typing elsewhere. */
  topo: Topology;
  /** The live document: edits from the canvas start from it. */
  live: { current: Topology };
  servers: Map<string, ServerView>;
  issues: Issue[];
  legs: HubLegReport[] | null;
  /** The open drawer's node or link: its exit stays in focus. */
  selected: Selection;
  onSelect: (s: Selection) => void;
  onChange: (t: Topology) => void;
}) {
  const [showStandby, setShowStandby] = useState(false);
  const [hovered, setHoveredNow] = useState<string | null>(null);
  // Leaving a card clears the focus a moment later: the pointer can reach the lines it showed.
  const leave = useRef<number | undefined>(undefined);
  const setHovered = useCallback((id: string | null) => {
    window.clearTimeout(leave.current);
    if (id) setHoveredNow(id);
    else leave.current = window.setTimeout(() => setHoveredNow(null), 200);
  }, []);
  useEffect(() => () => window.clearTimeout(leave.current), []);
  const picked = useMemo(() => {
    if (!selected) return null;
    const role = (id: string) => topo.nodes.find((n) => n.id === id)?.role;
    if (selected.kind === "node") return role(selected.id) === "exit" ? selected.id : null;
    const l = topo.links.find((x) => x.id === selected.id);
    if (!l) return null;
    const hubEnd = role(l.from) === "hub" || role(l.to) === "hub";
    return hubEnd ? (role(l.from) === "exit" ? l.from : role(l.to) === "exit" ? l.to : null) : null;
  }, [selected, topo]);
  const focus = hovered ?? picked;
  const onDot = useCallback((link: string) => onSelect({ kind: "link", id: link }), [onSelect]);
  const selectedLink = selected?.kind === "link" ? selected.id : null;
  const initial = useMemo(
    () => toFlow(topo, servers, issues, legs, { showStandby, focus, selectedLink, onDot }),
    [topo, servers, issues, legs, showStandby, focus, selectedLink, onDot],
  );
  const quietCount = useMemo(() => topo.links.filter((l) => quietStandby(l, topo, legs)).length, [topo, legs]);
  const [nodes, setNodes, onNodesChange] = useNodesState(initial.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initial.edges);
  const flow = useReactFlow();
  const exitIds = useMemo(() => new Set(topo.nodes.filter((n) => n.role === "exit").map((n) => n.id)), [topo]);
  const bundled = useMemo(() => hubBundle(topo, legs, new Set()) !== null, [topo, legs]);
  // The frame is rebuilt only when its bounds change, and keeps its measured
  // size (kept here, not in the nodes state): otherwise every node update
  // would hand React Flow an unmeasured frame to observe again.
  const [groupSize, setGroupSize] = useState<{ width: number; height: number } | null>(null);
  const groupBase = bundled ? hubGroupNode(nodes, topo.nodes.filter((n) => n.role === "hub")) : null;
  const groupKey = groupBase ? JSON.stringify([groupBase.position, groupBase.style, groupBase.data]) : "";
  // eslint-disable-next-line react-hooks/exhaustive-deps -- rebuilt by its bounds (groupKey)
  const group = useMemo(() => (groupBase ? { ...groupBase, ...(groupSize ? { measured: groupSize } : {}) } : null), [groupKey, groupSize]);
  const shownNodes = useMemo(() => (group ? [group, ...nodes] : nodes), [group, nodes]);
  const onNodesChangeTopo = useCallback(
    (ch: NodeChange[]) => {
      const { nodes: mine, frame } = splitFrameChanges(ch);
      if (frame) setGroupSize((cur) => (cur && cur.width === frame.width && cur.height === frame.height ? cur : frame));
      if (mine.length > 0) onNodesChange(mine);
    },
    [onNodesChange],
  );

  useEffect(() => {
    // Keep positions the user is dragging; take everything else from the document.
    setNodes((cur) => {
      const pos = new Map(cur.map((n) => [n.id, n.position]));
      return initial.nodes.map((n) => ({ ...n, position: pos.get(n.id) ?? n.position }));
    });
    setEdges(initial.edges);
  }, [initial, setNodes, setEdges]);

  const onConnect = useCallback(
    (conn: Connection) => {
      if (!conn.source || !conn.target || conn.source === conn.target) return;
      const cur = live.current;
      const link = newLink(cur, conn.source, conn.target);
      onChange({ ...cur, links: [...cur.links, link] });
      onSelect({ kind: "link", id: link.id });
    },
    [onChange, onSelect, live],
  );

  return (
    <div className="canvas-wrap" data-testid="topology-canvas">
      <ReactFlow
        nodes={shownNodes}
        edges={edges}
        nodeTypes={NODE_TYPES}
        onNodesChange={onNodesChangeTopo}
        onEdgesChange={onEdgesChange}
        onConnect={onConnect}
        edgeTypes={EDGE_TYPES}
        deleteKeyCode={null}
        onNodeDragStop={(_, node) =>
          onChange({ ...live.current, nodes: live.current.nodes.map((n) => (n.id === node.id ? { ...n, x: Math.round(node.position.x), y: Math.round(node.position.y) } : n)) })
        }
        onNodeClick={(_, n) => {
          if (n.id !== HUB_GROUP_ID) onSelect({ kind: "node", id: n.id });
        }}
        onNodeMouseEnter={(_, n) => setHovered(exitIds.has(n.id) ? n.id : null)}
        onNodeMouseLeave={() => setHovered(null)}
        onEdgeMouseEnter={(_, e) => {
          if (focus && (e.source === focus || e.target === focus)) setHovered(focus);
        }}
        onEdgeMouseLeave={() => setHovered(null)}
        onEdgeClick={(_, e) =>
          // A bundled line stands for the exit's hub links: it opens the exit (its links are listed there).
          onSelect(e.source === HUB_GROUP_ID ? { kind: "node", id: e.target } : { kind: "link", id: e.id })
        }
        onPaneClick={() => onSelect(null)}
        fitView
        fitViewOptions={{ padding: 0.12, maxZoom: 1.1 }}
        minZoom={0.3}
        proOptions={{ hideAttribution: true }}
      >
        <Background gap={18} />
        <MiniMap pannable zoomable />
        <Controls showInteractive={false} />
      </ReactFlow>
      <Space size={4} className="canvas-fit">
        {quietCount > 0 ? (
          <Tip title="平时隐藏未走流量的备用链路（如 Mesh 备用）；正在使用时照常显示。">
            <Button
              size="small"
              type={showStandby ? "primary" : "default"}
              onClick={() => setShowStandby((v) => !v)}
            >
              {showStandby ? `隐藏待命 ${quietCount}` : `显示待命 ${quietCount}`}
            </Button>
          </Tip>
        ) : null}
        <Tip title={`按 网关 → 中继 → ${hasIX(topo) ? "IX → " : ""}枢纽 → 出口 重新排列全部节点；改的只是画布位置，保存后记住`}>
          <Button
            size="small"
            onClick={() => {
              const cur = live.current;
              const pos = autoLayout(cur.nodes, cur.region_groups);
              onChange({ ...cur, nodes: cur.nodes.map((n) => ({ ...n, ...(pos.get(n.id) ?? {}) })) });
              setNodes((cur) => cur.map((n) => ({ ...n, position: pos.get(n.id) ?? n.position })));
              window.setTimeout(() => flow.fitView({ duration: 200 }), 0);
            }}
          >
            自动排列
          </Button>
        </Tip>
        <Button size="small" icon={<ExpandOutlined />} onClick={() => flow.fitView({ duration: 200 })}>
          适应画布
        </Button>
      </Space>
    </div>
  );
});

// ------------------------------------------------------------ node drawer ---

function Row({ label, help, children }: { label: ReactNode; help?: ReactNode; children: ReactNode }) {
  // Field help is collapsed behind 「说明」; errors and blocking reasons are never passed as help.
  return (
    <Form.Item label={label} extra={help ? <Note>{help}</Note> : undefined} style={{ marginBottom: 12 }}>
      {children}
    </Form.Item>
  );
}

function Flag({ label, help, warn, checked, onChange, disabled }: { label: string; help: string; warn?: string; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return (
    <div className="flag-row">
      <div>
        <div>{label}</div>
        {warn ? <div className="flag-warn" data-prose-exempt>{warn}</div> : null}
        <Note>{help}</Note>
      </div>
      <Switch size="small" checked={checked} onChange={onChange} disabled={disabled} aria-label={label} />
    </div>
  );
}

// ------------------------------------------------------------- hub roles ---

/** A hub's tier as the backend reads it: empty on a lone hub means primary. */
export function hubTierOf(n: Node, topo: Topology): "primary" | "backup" | "" {
  if (n.hub_tier) return n.hub_tier;
  return topo.nodes.filter((x) => x.role === "hub").length === 1 ? "primary" : "";
}

function isIXHub(n: Node): boolean {
  return n.role === "hub" && !!n.ix_line && n.hub_tier !== "backup";
}

/** Transports a link only takes as a standby, and only when the user ticks it. */
export function standbyOnly(t: Transport): boolean {
  return t === "cf_mesh" || t === "ix_replacement_wss";
}

/** The IX hub of a relay ↔ IX-hub link whose IX has both ingress_v4 and endpoint_v4, else undefined. */
export function dialEgressIX(l: Pick<TLink, "from" | "to">, topo: Topology): Node | undefined {
  const a = topo.nodes.find((n) => n.id === l.from);
  const b = topo.nodes.find((n) => n.id === l.to);
  if (!a || !b) return undefined;
  const ix = a.role === "relay" && isIXHub(b) ? b : b.role === "relay" && isIXHub(a) ? a : undefined;
  return ix && ix.ingress_v4?.trim() && ix.endpoint_v4?.trim() ? ix : undefined;
}

/** A new link with the editor's defaults; standby stays false unless asked for. */
const DIAL_ORDER: Role[] = ["gateway", "relay", "ix", "hub", "exit"];

/**
 * The end a link's dialer reaches (the one further from the gateway, or the
 * near one when the far one dials out from behind NAT), and whether
 * 「经 IPv6 拨号」 applies: a UDP leg, a dialer that is not a hub, a listener
 * with an IPv6 endpoint (internal/validate checkDialV6).
 */
export function dialV6Listener(l: Pick<TLink, "from" | "to" | "transport" | "dial_egress">, topo: Topology): Node | undefined {
  if (l.dial_egress || (l.transport !== "direct_wg" && l.transport !== "udp_wss_failover")) return undefined;
  const a = topo.nodes.find((n) => n.id === l.from);
  const b = topo.nodes.find((n) => n.id === l.to);
  // Not offered where the panel would have to mirror more of the backend's
  // end resolution (IX nodes, exit behind exit); the backend validates anyway.
  if (!a || !b || a.role === "ix" || b.role === "ix" || (a.role === "exit" && b.role === "exit")) return undefined;
  let [dialer, listener] = DIAL_ORDER.indexOf(a.role) <= DIAL_ORDER.indexOf(b.role) ? [a, b] : [b, a];
  if (listener.nat_dial_out) [dialer, listener] = [listener, dialer];
  if (dialer.role === "hub" || !listener.endpoint_v6) return undefined;
  // A plain direct_wg gateway → relay link is not routed by the gateway yet.
  if (dialer.role === "gateway" && listener.role === "relay" && l.transport !== "udp_wss_failover") return undefined;
  return listener;
}

export function newLink(topo: Topology, from: string, to: string, transport: Transport = "direct_wg", standby = false): TLink {
  let id = `${from}-${to}`;
  for (let i = 2; topo.links.some((l) => l.id === id); i++) id = `${from}-${to}-${i}`;
  const wgPort = transport === "dedicated_line" ? undefined : newWireGuardPort(topo, from, to);
  return { id, from, to, transport, enabled: true, standby, mtu: 1420, keepalive: 25, ...(wgPort ? { wg_port: wgPort, auto_wg_port: true } : {}) };
}

const TRANSPORT_OPTIONS = (Object.keys(transportLabel) as Transport[]).map((t) => ({ value: t, label: transportLabel[t] }));

/** 添加链路 / 连接到…: 起点, 终点, 承载方式, 待命. */
function AddLinkDialog({
  open,
  topo,
  from: fixedFrom,
  onCancel,
  onAdd,
}: {
  open: boolean;
  topo: Topology;
  from?: string;
  onCancel: () => void;
  onAdd: (l: TLink) => void;
}) {
  const [from, setFrom] = useState<string | undefined>(fixedFrom);
  const [to, setTo] = useState<string | undefined>();
  const [transport, setTransport] = useState<Transport>("direct_wg");
  const [standby, setStandby] = useState(false);
  useEffect(() => {
    if (open) {
      setFrom(fixedFrom);
      setTo(undefined);
      setTransport("direct_wg");
      setStandby(false);
    }
  }, [open, fixedFrom]);
  const opts = topo.nodes.filter((n) => !(n.role === "exit" && n.external)).map((n) => ({ value: n.id, label: n.name || n.id }));
  // A standby-only transport is standby by itself (no greyed-out 添加 without a reason).
  const ok = !!from && !!to && from !== to;
  return (
    <Modal
      title={fixedFrom ? "连接到…" : "添加链路"}
      open={open}
      onCancel={onCancel}
      okText="添加"
      okButtonProps={{ disabled: !ok }}
      onOk={() => ok && onAdd(newLink(topo, from!, to!, transport, standby || standbyOnly(transport)))}
      destroyOnHidden
    >
      <Form layout="vertical" size="small" data-testid="add-link-form">
        <Form.Item label="起点">
          <Select aria-label="起点" value={from} options={opts} onChange={setFrom} disabled={!!fixedFrom} />
        </Form.Item>
        <Form.Item label="终点">
          <Select aria-label="终点" value={to} options={opts.filter((o) => o.value !== from)} onChange={setTo} />
        </Form.Item>
        <Form.Item label="承载方式">
          <Select aria-label="承载方式" value={transport} options={TRANSPORT_OPTIONS} onChange={setTransport} />
        </Form.Item>
        <Checkbox checked={standby || standbyOnly(transport)} disabled={standbyOnly(transport)} onChange={(e) => setStandby(e.target.checked)}>
          待命
        </Checkbox>
        {standbyOnly(transport) ? <Typography.Text type="secondary" style={{ display: "block", fontSize: 12 }}>这种承载方式只能作待命链路，已自动勾选。</Typography.Text> : null}
      </Form>
    </Modal>
  );
}

/** Old single-hub topology with an unmanaged ix node: the IX can now be the managed primary hub. */
export function needsIXHubMigrationNotice(t: Topology): boolean {
  return t.nodes.some((n) => n.role === "ix") && t.nodes.filter((n) => n.role === "hub").length === 1;
}

function HubRoleFields({ node, topo, patch }: { node: Node; topo: Topology; patch: (p: Partial<Node>) => void }) {
  const tier = hubTierOf(node, topo);
  const hubs = topo.nodes.filter((n) => n.role === "hub");
  return (
    <div data-testid="hub-role">
      <Row
        label="枢纽角色"
        help={
          tier === ""
            ? "有多个枢纽时每个都要指定角色：最多一个主枢纽、一个备用枢纽。"
            : tier === "backup" && backupGroupRelays(topo).length > 0
              ? `备用枢纽：主组中继全部不通时，由备用组（${backupGroupRelays(topo).map((n) => n.name || n.id).join("、")}）经中继承载。每个出口都要同时有到两个枢纽的隧道（非待命）。`
              : tier === "backup"
              ? "备用枢纽：只有主路径整条不通时，网关才经 WSS 上的 WireGuard 拨它（链路传输方式选「IX 替换 WSS」、待命，端口是备用枢纽的 WSS 监听端口）。每个出口都要同时有到两个枢纽的隧道（非待命）。"
              : hubs.length > 1
                ? `主枢纽：平时承载流量（${mainPathText(topo)}）。每个出口都要同时有到两个枢纽的隧道（非待命）。`
                : `主枢纽：平时承载流量（${mainPathText(topo)}）。可以再加一个备用枢纽，主路径整条不通时由它承载。`
        }
      >
        <Select
          value={tier || undefined}
          placeholder="选择角色"
          aria-label="枢纽角色"
          options={[
            { value: "primary", label: "主枢纽" },
            { value: "backup", label: "备用枢纽" },
          ]}
          onChange={(v: "primary" | "backup") =>
            patch(v === "backup" ? { hub_tier: v, ix_line: undefined, ingress_v4: undefined, ingress_interface: undefined } : { hub_tier: v })
          }
        />
      </Row>
      {tier !== "backup" ? (
        <Flag
          label="IX 即主枢纽"
          help="这台主枢纽就是 IX：专线上一台能登录、受管的服务器。它通过所选的服务器记录下发配置（可以是中继上的端口转发，只用密码登录也可以）。中继用普通 WireGuard 拨它的国内入口地址，出口拨它的境外出口地址。"
          checked={!!node.ix_line}
          onChange={(v) => patch(v ? { ix_line: true, hub_tier: node.hub_tier ?? (hubs.length > 1 ? "primary" : undefined) } : { ix_line: undefined, ingress_v4: undefined, ingress_interface: undefined })}
        />
      ) : null}
    </div>
  );
}

/** How an exit is reached (nested, external SOCKS, dynamic DNS endpoint); edited on the exits page. */
function ExitReachFacts({ node, topo }: { node: Node; topo: Topology }) {
  const nm = (id: string) => topo.nodes.find((n) => n.id === id)?.name || id;
  const ext = node.external;
  return (
    <Alert
      type={ext ? "warning" : "info"}
      showIcon
      style={{ marginBottom: 12 }}
      data-testid="exit-reach"
      message={ext ? "外部 SOCKS 出口 · 仅 TCP · 仅 IPv4" : node.via_exit ? `嵌套出口：经 ${nm(node.via_exit)} 中继` : "动态域名端点"}
      description={
        <>
          {ext ? (
            <Facts
              items={[
                ["承载出口", nm(ext.carrier)],
                ["SOCKS 代理", <Mono key="s">{`${ext.socks_address}:${ext.socks_port}`}</Mono>],
                ["承载出口上的接口", <Mono key="i">{ext.interface}</Mono>],
                ["SOCKS 凭据", <Mono key="c">{ext.credential_id}</Mono>],
              ]}
            />
          ) : null}
          {ext ? <div>经承载出口上的 SOCKS 代理到达：只承载 IPv4 TCP，UDP 被拒绝。</div> : null}
          {node.via_exit ? <div>唯一的隧道是到 {nm(node.via_exit)} 的直连 WG 链路，不直接连枢纽。</div> : null}
          {node.endpoint_host ? (
            <div>
              动态域名端点 <Mono>{node.endpoint_host}</Mono>：拨它的节点按域名解析。
            </div>
          ) : null}
          <div>
            在 <Link to={href("exits")}>出口</Link> 页的「出口节点」里修改（未在真实设备上验证）。
          </div>
        </>
      }
    />
  );
}

function NodeDetail({
  node,
  topo,
  servers,
  serversError,
  onChange,
  onDelete,
  onConnect,
  onOpenLink,
  isNew,
  onCancelNew,
}: {
  node: Node;
  topo: Topology;
  servers: ServerView[] | undefined;
  serversError: api.ApiError | null;
  onChange: (t: Topology) => void;
  onDelete: () => void;
  onConnect?: () => void;
  onOpenLink?: (id: string) => void;
  /** Just added here (from 添加 or a link to it): 取消新增 takes it out again. */
  isNew?: boolean;
  onCancelNew?: () => void;
}) {
  const patch = (p: Partial<Node>) => onChange({ ...topo, nodes: topo.nodes.map((n) => (n.id === node.id ? { ...n, ...p } : n)) });
  const server = servers?.find((s) => s.id === node.server_id);
  const usedBy = new Map(topo.nodes.filter((n) => n.server_id && n.id !== node.id).map((n) => [n.server_id!, n]));
  const needsServer = node.managed && node.role !== "gateway";
  const groups = (topo.region_groups ?? []).filter((g) => g.members.includes(node.id));
  const legacySSH = !node.server_id && (node.ssh_host || node.ssh_user || node.ssh_port);
  const regionOptions = useMemo(() => REGION_CODES.map((c) => ({ value: c, label: regionLabel(c) })), []);
  const { message: nodeMessage } = AntApp.useApp();
  // Unsaved here: leaving for the exits page would ask to drop the new node; say to save first.
  const nodeDoc = useTopologyDoc();
  const unlinkedHubs = topo.nodes.filter((h) => h.role === "hub" && !topo.links.some((l) => (l.from === h.id && l.to === node.id) || (l.from === node.id && l.to === h.id)));

  const selectServer = (id: string | undefined) => {
    // The server carries the SSH target: the node's own ssh_* fields go.
    onChange({
      ...topo,
      nodes: topo.nodes.map((n) => {
        if (n.id !== node.id) return n;
        const next: Node = { ...n, server_id: id || undefined };
        delete next.ssh_host;
        delete next.ssh_port;
        delete next.ssh_user;
        delete next.pool;
        delete next.pool_priority;
        if (!id) delete next.server_id;
        return next;
      }),
    });
  };

  return (
    <Form layout="vertical" size="small" data-testid="node-detail">
      {isNew ? (
        // Just added: undo it in one tap, or connect a managed exit to every hub at once (and stay here).
        <Space wrap style={{ marginBottom: 12 }} data-testid="node-new-actions">
          {node.role === "exit" && node.managed && !node.external && unlinkedHubs.length > 0 ? (
            <Button
              size="small"
              type="primary"
              ghost
              onClick={() => {
                onChange({ ...topo, links: [...topo.links, ...unlinkedHubs.reduce<TLink[]>((acc, h) => [...acc, newLink({ ...topo, links: [...topo.links, ...acc] }, h.id, node.id)], [])] });
                nodeMessage.success(`已连到 ${unlinkedHubs.length} 个枢纽，保存拓扑后生效`);
              }}
            >
              连到所有枢纽（{unlinkedHubs.length}）
            </Button>
          ) : null}
          {onCancelNew ? <Button size="small" onClick={onCancelNew}>取消新增</Button> : null}
        </Space>
      ) : null}
      <Row label="名称">
        <Input value={node.name} onChange={(e) => patch({ name: e.target.value })} aria-label="节点名称" />
      </Row>
      <Facts items={[["ID", <Mono key="id">{node.id}</Mono>]]} />
      <Row label="角色" help={roleHelp(node.role, topo)}>
        <Select
          value={node.role}
          options={(Object.keys(roleLabel) as Role[]).map((r) => ({ value: r, label: roleLabel[r] }))}
          onChange={(role: Role) => patch({ role, managed: role !== "ix", ...(role === "gateway" ? { server_id: undefined } : {}) })}
          aria-label="角色"
        />
      </Row>
      {node.role === "hub" ? <HubRoleFields node={node} topo={topo} patch={patch} /> : null}
      {node.role === "exit" && (node.external || node.via_exit || node.endpoint_host) ? <ExitReachFacts node={node} topo={topo} /> : null}
      <Row label="国家或地区" help="出口按它在出口页分区；解锁探测用它确认实际出口地区。">
        <AutoComplete value={node.region ?? ""} options={regionOptions} onChange={(v) => patch({ region: v.trim().toLowerCase() || undefined })} placeholder="例如 hk" />
      </Row>

      <Divider orientation="left" plain>
        服务器
      </Divider>
      {node.role === "gateway" ? (
        <Note>网关是运行面板的这台机器，不关联远端服务器；在「部署」页安装到本机。</Note>
      ) : node.role === "exit" && node.external ? (
        <Note>外部 SOCKS 出口不下发，没有服务器：面板从不登录那台代理设备。</Note>
      ) : !node.managed ? (
        <Note>这个节点不需要下发（例如 IX 专线），没有服务器。</Note>
      ) : (
        <>
          {serversError ? <ApiErrorAlert error={serversError} /> : null}
          <Row
            label="运行在哪台服务器上"
            help={
              <span>
                地址、登录方式和主机指纹在 <Link to={href("servers")}>服务器</Link> 页管理。一台服务器只能给一个节点用。
              </span>
            }
          >
            <Select
              allowClear
              value={node.server_id || undefined}
              placeholder={servers?.length === 0 ? "还没有服务器，先去服务器页添加" : "选择服务器"}
              onChange={(v: string | undefined) => selectServer(v)}
              loading={!servers && !serversError}
              aria-label="服务器"
              options={(servers ?? []).map((s) => {
                const other = usedBy.get(s.id);
                const r = serverReadiness(s);
                return {
                  value: s.id,
                  disabled: !!other,
                  label: (
                    <Space size={4}>
                      <span>{s.name}</span>
                      <span className="mono-small muted">{s.address}</span>
                      {other ? <span className="muted">已被 {other.name || other.id} 使用</span> : <StatusTag kind={r.kind}>{r.label}</StatusTag>}
                    </Space>
                  ),
                };
              })}
            />
          </Row>
          {node.role === "exit" && !node.external ? (
            <Row label="服务器系统" help="Alpine 只能用作直连枢纽的出口：不支持 Mesh、WSS 和外部 SOCKS 承载。预检会核对和实际系统是否一致。">
              <Select
                aria-label="服务器系统"
                value={node.os || ""}
                onChange={(v: string) => patch({ os: v || undefined })}
                options={[
                  { value: "", label: "Debian / Ubuntu" },
                  { value: "alpine", label: "Alpine 3.19 及更新" },
                ]}
              />
            </Row>
          ) : null}
          {node.server_id && !server && servers ? (
            <Alert type="error" showIcon style={{ marginBottom: 12 }} message={`引用的服务器 ${node.server_id} 不存在`} />
          ) : null}
          {server ? (
            <div className="server-summary">
              <Space size={6} wrap>
                <StatusTag kind={serverReadiness(server).kind}>{serverReadiness(server).label}</StatusTag>
                <Mono>{`${server.user}@${server.address}:${server.port}`}</Mono>
                <Link to={href("servers", server.id)}>打开服务器</Link>
              </Space>
              {node.role === "hub" || node.role === "exit" ? <div><NodeHostMesh nodeId={node.id} /></div> : null}
              {!server.ready ? (
                <Note>
                  下发和 Mesh 部署前要先在服务器页完成：选择密钥、确认主机指纹、通过连接测试。
                </Note>
              ) : null}
            </div>
          ) : needsServer && !node.server_id ? (
            <Alert type="warning" showIcon style={{ marginBottom: 12 }} message="还没有选择服务器：这个节点不能下发，也不能参与 Mesh 部署。" />
          ) : null}
          {legacySSH ? (
            <Alert
              type="info"
              showIcon
              style={{ marginTop: 8 }}
              message={`旧的 SSH 地址 ${node.ssh_user ?? "root"}@${node.ssh_host ?? ""}${node.ssh_port ? `:${node.ssh_port}` : ""} 会在保存时转成一台服务器；选择已有服务器会替换它。`}
            />
          ) : null}
        </>
      )}

      <Divider orientation="left" plain>
        地址
      </Divider>
      {node.role === "gateway" ? (
        <Row label="局域网接口" help="网关上连接家里局域网的网卡；全局只有这一处，改它也会改网关设置。">
          <Input
            className="mono"
            value={topo.settings.lan_interface || ""}
            placeholder="eth0"
            onChange={(e) => {
              const v = e.target.value.trim();
              onChange({
                ...topo,
                settings: { ...topo.settings, lan_interface: v },
                nodes: topo.nodes.map((n) => (n.role === "gateway" ? { ...n, lan_interface: v || undefined } : n)),
              });
            }}
            aria-label="局域网接口"
          />
        </Row>
      ) : null}
      {isIXHub(node) ? (
        <>
          <Row label="境外出口地址（出口拨入）" help="IX 枢纽在境外一侧的地址：拨入的出口连它，它到出口的隧道也从这里出去。">
            <Input
              className="mono"
              value={node.endpoint_v4 ?? ""}
              onChange={(e) => patch({ endpoint_v4: e.target.value.trim() || undefined })}
              aria-label="境外出口地址（出口拨入）"
            />
          </Row>
          <Row label="国内入口地址（中继拨入）" help="IX 国内一侧的 IPv4，中继用普通 WireGuard 拨它；必填，只接受中继。">
            <Input
              className="mono"
              value={node.ingress_v4 ?? ""}
              status={node.ingress_v4 ? undefined : "warning"}
              placeholder="例如 198.51.100.10"
              onChange={(e) => patch({ ingress_v4: e.target.value.trim() || undefined })}
              aria-label="国内入口地址（中继拨入）"
            />
          </Row>
          <Row label="国内入口接口（可选）" help="承载国内入口地址的网卡；填了会在预检里核对，并像外网网卡一样加固。">
            <Input
              className="mono"
              value={node.ingress_interface ?? ""}
              placeholder="例如 eth1"
              onChange={(e) => patch({ ingress_interface: e.target.value.trim() || undefined })}
              aria-label="国内入口接口（可选）"
            />
          </Row>
        </>
      ) : (
        <Row label="公网 IPv4" help={node.nat_dial_out ? "NAT 拨出的节点必须留空：对端不应知道它的公网地址。" : "对端拨这个地址；没有公网地址的节点留空。"}>
          <Input className="mono" value={node.endpoint_v4 ?? ""} onChange={(e) => patch({ endpoint_v4: e.target.value.trim() || undefined })} disabled={node.nat_dial_out && !node.endpoint_v4} />
        </Row>
      )}
      <Row label="公网 IPv6" help="双栈中继或纯 IPv6 出口的公网地址。">
        <Input className="mono" value={node.endpoint_v6 ?? ""} onChange={(e) => patch({ endpoint_v6: e.target.value.trim() || undefined })} />
      </Row>
      <Space.Compact block>
        <Row label="WireGuard 监听端口" help="这个节点只监听一条没有单独设端口的链路时用它；监听多条时在每条链路上填「WireGuard 端口」。端口被占用时改这里或链路上的端口。">
          <InputNumber
            min={1}
            max={65534}
            value={node.listen_port}
            onChange={(v) => patch({ listen_port: v ?? undefined })}
            style={{ width: "100%" }}
            aria-label="WireGuard 监听端口"
          />
        </Row>
        <Row label="外网网卡">
          <Input className="mono" value={node.wan_interface ?? ""} onChange={(e) => patch({ wan_interface: e.target.value.trim() || undefined })} placeholder="eth0" />
        </Row>
      </Space.Compact>

      <Divider orientation="left" plain>
        能力
      </Divider>
      <Flag label="承载 IPv4 路径" help="这个节点转发 IPv4 流量。" checked={node.path_v4} onChange={(v) => patch({ path_v4: v })} />
      <Flag label="承载 IPv6 路径" help="这个节点转发 IPv6 流量。" checked={node.path_v6} onChange={(v) => patch({ path_v6: v })} />
      {node.role === "exit" ? (
        <>
          <Flag label="IPv4 出口" help="流量可以在这里以 IPv4 离开。" checked={node.egress_v4} onChange={(v) => patch({ egress_v4: v })} />
          <Flag label="IPv6 出口" help="流量可以在这里以 IPv6 离开；没有时不返回 AAAA，回落 IPv4。" checked={node.egress_v6} onChange={(v) => patch({ egress_v6: v })} />
          <Flag label="住宅（家宽）" help="家宽出口；Netflix、Disney+ 这类规则要求住宅出口。" checked={node.residential} onChange={(v) => patch({ residential: v })} />
          <Flag label="IX 绑定" help="出口直接挂在 IX 专线后面；在地区组里自动排在最前。" checked={node.ix_bound} onChange={(v) => patch({ ix_bound: v })} />
          <Row label="纯 IPv6 出口的绕行方式" help="出口没有 IPv4 时，枢纽怎么到达它。">
            <Select
              allowClear
              value={node.v6_workaround || undefined}
              options={Object.entries(WORKAROUND).map(([value, label]) => ({ value, label }))}
              onChange={(v?: string) => patch({ v6_workaround: v || undefined })}
              placeholder="不需要"
            />
          </Row>
          <Flag label="双栈中继" help="IX 之后的双栈跳板：枢纽用 IPv4 到它，纯 IPv6 出口用 IPv6 拨它。" checked={!!node.dualstack_relay} onChange={(v) => patch({ dualstack_relay: v })} />
          <Typography.Paragraph style={{ marginTop: 8 }}>
            <Typography.Text type="secondary">所在地区组：</Typography.Text>
            {groups.length > 0 ? (
              groups.map((g) => (
                <Link key={g.id} to={href("exits", g.id)}>
                  <span className="muted">{groupLabel(g, topo.region_groups)}</span>
                </Link>
              ))
            ) : (
              <span>
                不在任何组里（{nodeDoc.dirty ? "先保存拓扑，再到出口页加入组" : <Link to={`${href("exits")}?section=exit-nodes`}>去出口页加入</Link>}）
              </span>
            )}
          </Typography.Paragraph>
        </>
      ) : null}
      <Flag label="NAT 拨出" help="节点在 NAT 后面，由它主动拨枢纽；对端不配置它的地址。" checked={node.nat_dial_out} onChange={(v) => patch({ nat_dial_out: v })} />

      {node.role === "hub" || node.role === "relay" || node.role === "exit" ? (
        <Collapse
          ghost
          style={{ marginTop: 8 }}
          items={[
            {
              key: "wss",
              label: "WSS 入口（高级）",
              children: (
                <>
                  <Row label="WSS 监听端口" help="默认 443。443 已被 nginx 或别的 wstunnel 占用时换一个端口（TCP）。">
                    <InputNumber
                      min={1}
                      max={65535}
                      value={node.wss_listen_port}
                      onChange={(v) => patch({ wss_listen_port: v ?? undefined })}
                      style={{ width: "100%" }}
                      placeholder="443"
                      aria-label="WSS 监听端口"
                    />
                  </Row>
                  <Help title="WSS 路径与证书" testId="wss-node-note">
                    WSS 路径和证书由面板自动生成：每条 WSS 链路一个随机路径，每个监听一张自签证书，客户端只信任这张证书并校验合成名称；不需要域名、证书文件，也没有 ACME。状态、指纹和重新生成在「部署」页的「WSS 承载」里。
                  </Help>
                </>
              ),
            },
          ]}
        />
      ) : null}

      <Divider orientation="left" plain>
        密钥
      </Divider>
      <Facts
        items={[
          [
            "WireGuard 公钥",
            node.public_key ? (
              <Mono copy>{node.public_key}</Mono>
            ) : (
              <Note inline>还没有：网关在首次安装时生成，远端节点在「部署」页下发时生成</Note>
            ),
          ],
        ]}
      />
      {onOpenLink && topo.links.some((l) => l.from === node.id || l.to === node.id) ? (
        <Row label="关联链路">
          <div className="node-links">
            {topo.links
              .filter((l) => l.from === node.id || l.to === node.id)
              .map((l) => {
                const peer = topo.nodes.find((n) => n.id === (l.from === node.id ? l.to : l.from));
                const state = [l.standby ? "待命" : null, l.enabled ? null : "停用"].filter(Boolean).join(" · ");
                return (
                  <Button key={l.id} type="link" size="small" className="node-link" onClick={() => onOpenLink(l.id)}>
                    {peer?.name || peer?.id || "?"} · {transportLabel[l.transport] ?? l.transport}
                    {state ? `（${state}）` : ""}
                  </Button>
                );
              })}
          </div>
        </Row>
      ) : null}
      <Space style={{ marginTop: 16 }}>
        {onConnect && !(node.role === "exit" && node.external) ? (
          <Button icon={<PlusOutlined />} onClick={onConnect}>
            连接到…
          </Button>
        ) : null}
        <Button danger icon={<DeleteOutlined />} onClick={onDelete}>
          删除节点
        </Button>
      </Space>
    </Form>
  );
}

// ------------------------------------------------------- link allocation ---

/**
 * What each link holds in the working copy (POST /api/topology/allocations),
 * re-read 300 ms after the last edit. null until the first answer; failed
 * when the panel cannot answer (an older backend): the editor then simply
 * does not show the allocation.
 */
function useAllocationView(topo: Topology | null): { view: AllocationView | null; failed: boolean } {
  const [view, setView] = useState<AllocationView | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!topo) return;
    const ctl = new AbortController();
    const timer = window.setTimeout(() => {
      api
        .allocations(topo, ctl.signal)
        .then((v) => {
          if (!ctl.signal.aborted) {
            setView(v);
            setFailed(false);
          }
        })
        .catch(() => {
          if (!ctl.signal.aborted) setFailed(true);
        });
    }, 300);
    return () => {
      window.clearTimeout(timer);
      ctl.abort();
    };
  }, [topo]);
  return { view, failed };
}

const CHANGE_LABEL: Record<AllocationChange["what"], string> = {
  interface: "接口",
  listener: "监听端",
  wg_port: "WireGuard 端口",
  wss_leg_port: "WSS 腿端口",
  local_port: "wstunnel 本地端口",
  tunnel_v4: "隧道 IPv4",
  tunnel_ula: "隧道 ULA",
  enabled: "启用",
  state: "状态",
};

const WG_FROM: Record<string, string> = { link: "链路上填写", node: "监听节点的监听端口", default: "按分配序号" };

function changeText(c: AllocationChange) {
  return `${CHANGE_LABEL[c.what] ?? c.what}：${c.before || "（无）"} → ${c.after || "（无）"}`;
}

/** Read-only: the interface, ports and subnets the link's slot (or an override) gives it. */
function LinkAllocationFacts({ alloc, changes, failed, nm }: { alloc?: LinkAllocation; changes: AllocationChange[]; failed: boolean; nm: (id: string) => string }) {
  if (!alloc) {
    return <Typography.Text type="secondary">{failed ? "读不到分配信息。" : "读取中…"}</Typography.Text>;
  }
  if (alloc.state === "not_tunnel") {
    return <Note inline>这种传输方式不建 WireGuard 接口，不占分配序号。</Note>;
  }
  if (alloc.state === "unallocated") {
    return (
      <Alert
        type="error"
        showIcon
        data-testid="link-allocation-exhausted"
        message="分不到接口序号"
        description="所有接口序号都已占用，或剩下的与手工填写的地址、端口冲突；已删除链路的序号在下一次保存之后才会复用。删掉不用的链路后保存，或改掉冲突的手工值。"
      />
    );
  }
  if (alloc.state === "unresolved") {
    return <Note inline>链路的一端还不完整，补齐后显示接口和地址。</Note>;
  }
  const legs = alloc.legs ?? [];
  const items: [ReactNode, ReactNode][] = [
    [
      "分配序号",
      <span key="slot">
        <Mono>{String(alloc.slot)}</Mono>
        {alloc.new ? <span className="muted">保存后分配</span> : null}
        {!alloc.enabled ? <span className="muted">停用：保留序号</span> : null}
      </span>,
    ],
    ["接口", <Mono key="if">{legs.map((l) => l.iface).join("  ")}</Mono>],
    [
      "WireGuard 端口",
      <span key="wg">
        <Mono>{String(alloc.wg_port)}</Mono>
        {alloc.wss_leg_port ? (
          <>
            {" "}
            + WSS 腿 <Mono>{String(alloc.wss_leg_port)}</Mono>
          </>
        ) : null}
        <Typography.Text type="secondary">
          {" "}
          · 在 {nm(alloc.listener ?? "")} 上监听 · {WG_FROM[alloc.wg_from ?? "default"] ?? alloc.wg_from}
        </Typography.Text>
      </span>,
    ],
  ];
  if (alloc.local_port) {
    items.push([
      "wstunnel 本地端口",
      <span key="local">
        <Mono>{String(alloc.local_port)}</Mono>
        <Typography.Text type="secondary"> · {nm(alloc.dialer ?? "")} 的 127.0.0.1</Typography.Text>
      </span>,
    ]);
  }
  for (const l of legs) {
    items.push([
      `隧道地址（${l.iface}）`,
      <span key={`addr-${l.iface}`} className="mono-small">
        {nm(l.west)} {l.west_v4} · {l.west_ula}
        <br />
        {nm(l.east)} {l.east_v4} · {l.east_ula}
      </span>,
    ]);
  }
  return (
    <div data-testid="link-allocation">
      <Facts items={items} />
      {changes.length > 0 ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginTop: 8 }}
          data-testid="link-allocation-changes"
          message="保存后这条已保存链路的接口/端口/地址会改变"
          description={
            <>
              {changes.map((c) => (
                <div key={c.what}>{changeText(c)}</div>
              ))}
              <div>两端节点都要重新下发；隧道会短暂中断。</div>
            </>
          }
        />
      ) : null}
    </div>
  );
}

function LinkDetail({
  link,
  topo,
  onChange,
  onDelete,
  alloc,
  allocChanges = [],
  allocFailed = false,
}: {
  link: TLink;
  topo: Topology;
  onChange: (t: Topology) => void;
  onDelete: () => void;
  alloc?: LinkAllocation;
  allocChanges?: AllocationChange[];
  allocFailed?: boolean;
}) {
  const patch = (p: Partial<TLink>) => {
    const next = { ...link, ...p };
    if (next.dial_egress && !dialEgressIX(next, topo)) delete next.dial_egress;
    if (next.dial_v6 && !dialV6Listener(next, topo)) delete next.dial_v6;
    // Turned on: an MTU that is only the IPv4 default (prefilled by new
    // links) gives way to the IPv6 default (1408).
    if (p.dial_v6 && (next.mtu === 1420 || next.mtu === 1412)) delete next.mtu;
    onChange({ ...topo, links: topo.links.map((l) => (l.id === link.id ? next : l)) });
  };
  const nm = (id: string) => topo.nodes.find((n) => n.id === id)?.name ?? id;
  const dialIX = dialEgressIX(link, topo);
  const v6To = dialV6Listener(link, topo);
  return (
    <Form layout="vertical" size="small" data-testid="link-detail">
      <Facts
        items={[
          ["ID", <Mono key="id">{link.id}</Mono>],
          [
            "两端",
            <span key="ends">
              <Link to={href("topology", link.from)}>{nm(link.from)}</Link> → <Link to={href("topology", link.to)}>{nm(link.to)}</Link>
            </span>,
          ],
        ]}
      />
      <Row label="名称">
        <Input value={link.name ?? ""} onChange={(e) => patch({ name: e.target.value || undefined })} placeholder="可选" />
      </Row>
      <Row label="传输方式" help={transportHelp(link.transport, topo)}>
        <Select
          value={link.transport}
          options={TRANSPORT_OPTIONS}
          onChange={(transport: Transport) => patch({ transport })}
          aria-label="传输方式"
        />
      </Row>
      <Flag label="启用" help="停用的链路不生成配置。" checked={link.enabled} onChange={(v) => patch({ enabled: v })} />
      <Flag
        label="待命"
        help={standbyOnly(link.transport) ? "这种传输方式只能待命：建好并做健康检查，但不进默认路由。" : "建好并做健康检查，但不进默认路由。"}
        checked={link.standby}
        onChange={(v) => patch({ standby: v })}
      />
      {dialIX ? (
        <Row label="连 IX 出口地址">
          <Switch
            aria-label="连 IX 出口地址"
            checked={!!link.dial_egress}
            onChange={(v) => patch({ dial_egress: v || undefined })}
          />
        </Row>
      ) : null}
      {v6To ? (
        <Row
          label="经 IPv6 拨号"
          help={
            v6To.endpoint_v4 && v6To.role === "relay"
              ? `${v6To.name || v6To.id} 的 IPv4 从外面连不上时改连它的 IPv6 ${v6To.endpoint_v6}。多台中继分担时 IPv4 优先：IPv4 不通自动切 IPv6，恢复后自动切回，两个都不通才按中继不通处理；只有一台中继时固定走 IPv6。${link.transport === "udp_wss_failover" ? "WSS 备用腿固定走 IPv6；" : ""}不填 MTU 时用 1408（IPv6 外层更长）。`
              : `连 ${v6To.name || v6To.id} 的 IPv6 地址 ${v6To.endpoint_v6}（它没有 IPv4 地址）${link.transport === "udp_wss_failover" ? "，WSS 备用腿也走 IPv6" : ""}。不填 MTU 时用 1408（IPv6 外层更长）。`
          }
        >
          <Switch aria-label="经 IPv6 拨号" checked={!!link.dial_v6} onChange={(v) => patch({ dial_v6: v || undefined })} />
        </Row>
      ) : null}
      <Space.Compact block>
        <Row label="MTU">
          <InputNumber min={1280} max={9000} value={link.mtu} onChange={(v) => patch({ mtu: v ?? undefined })} style={{ width: "100%" }} />
        </Row>
        <Row label="WSS MTU">
          <InputNumber min={1280} max={9000} value={link.wss_mtu} onChange={(v) => patch({ wss_mtu: v ?? undefined })} style={{ width: "100%" }} />
        </Row>
      </Space.Compact>
      <Space.Compact block>
        <Row label="Keepalive（秒）" help="NAT 拨出的一端需要 > 0。">
          <InputNumber min={0} max={600} value={link.keepalive} onChange={(v) => patch({ keepalive: v ?? undefined })} style={{ width: "100%" }} />
        </Row>
        <Row label="WireGuard 端口" help="监听端的 UDP 端口；不填时用监听节点的监听端口或 51820+分配序号。UDP+WSS 故障切换还占用下一个端口。">
          <InputNumber min={1} max={65534} value={link.wg_port} onChange={(v) => patch({ wg_port: v ?? undefined, auto_wg_port: undefined })} style={{ width: "100%" }} aria-label="WireGuard 端口" />
        </Row>
      </Space.Compact>
      {link.transport === "wg_over_wss" || link.transport === "udp_wss_failover" || link.transport === "ix_replacement_wss" ? (
        <Row label="wstunnel 本地端口" help="拨号端 wstunnel 客户端在 127.0.0.1 上的 UDP 端口；不填时 52000+分配序号。被占用时改这里。">
          <InputNumber
            min={1}
            max={65535}
            value={link.wss_local_port}
            onChange={(v) => patch({ wss_local_port: v ?? undefined })}
            style={{ width: "100%" }}
            aria-label="wstunnel 本地端口"
          />
        </Row>
      ) : null}
      {link.transport === "wg_over_wss" || link.transport === "udp_wss_failover" || link.transport === "ix_replacement_wss" ? (
        <Row label="WSS 路径与证书" help="面板自动生成：随机路径（只显示已设置）和监听的自签证书（客户端固定校验）。">
          <WSSLinkStatus linkId={link.id} />
        </Row>
      ) : null}
      <Row
        label="接口与地址（只读）"
        help="链路第一次保存时按链路 ID 分配一个序号并存进拓扑：接口名、默认端口和隧道网段都由它决定。增删、重排别的链路不会改变它；要换端口填上面的覆盖项。"
      >
        <LinkAllocationFacts alloc={alloc} changes={allocChanges} failed={allocFailed} nm={nm} />
      </Row>
      {link.transport === "cf_mesh" ? (
        <Row
          label="出口发布的 Mesh 地址（只读）"
          help="出口的 Mesh 节点只发布面板分配的这一个专用地址（/32），枢纽到这个出口的 WireGuard 腿以它为端点；不发布别的网段，也不发布默认路由。在 Cloudflare 页部署时发布、失败时撤回。"
        >
          {alloc?.mesh ? (
            <span data-testid="link-mesh-underlay">
              <Mono>{alloc.mesh.route}</Mono>
              <Typography.Text type="secondary">
                {" "}
                · 由 {nm(alloc.mesh.exit)} 发布 · Mesh 路径 MTU {alloc.mesh.path_mtu}，腿内可用 {alloc.mesh.payload_mtu}（接口 {alloc.mesh.device_mtu}）
              </Typography.Text>
            </span>
          ) : (
            <Typography.Text type="secondary">保存后分配。</Typography.Text>
          )}
        </Row>
      ) : null}
      {link.transport === "cf_mesh" && (link.mesh_routes ?? []).length > 0 ? (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 12 }}
          data-testid="link-mesh-legacy-routes"
          message="这条 Mesh 边还带着旧结构的发布网段"
          description={
            <>
              <div>
                <Mono>{(link.mesh_routes ?? []).join("  ")}</Mono>
              </div>
              旧结构里出口发布这些网段、流量从 Cloudflare 出去；现在 Mesh 只承载到出口的 WireGuard，出口只发布上面那一个地址。带着它们保存会被拒绝。清空后保存，重新下发枢纽和这个出口，再到 Cloudflare 页重新部署 Mesh。
              <div style={{ marginTop: 8 }}>
                <Button size="small" onClick={() => patch({ mesh_routes: [] })}>
                  清空旧的发布网段
                </Button>
              </div>
            </>
          }
        />
      ) : null}
      <Button danger icon={<DeleteOutlined />} style={{ marginTop: 8 }} onClick={onDelete}>
        删除链路
      </Button>
    </Form>
  );
}

// ------------------------------------------------------- gateway settings ---

// Appended to the help of the two resolver settings in every state: who
// else gets this policy, and what the unlisted-name check never touches.
const V6_SHARED_NOTE =
  "远程接入的设备用同一个解析器、同一个设置：全隧道模式的设备 IPv6 本来就经过网关，设置关闭时它们只拿走隧道域名的 IPv4，照常能用；仅家里网段模式的设备其余流量不经网关。外部 SOCKS 出口（只有 IPv4 TCP）以及会切到它的地区组，无论怎样都不返回 AAAA。";
const SPLIT_RULES_NOTE =
  "命中名单或规则的域名（包括指向默认组的规则）只问自己目标的解析器：打开这个设置也不会发给国内解析器，目标的解析器不通时解析失败、不改问国内。";

function SettingsDrawer({ open, topo, onClose, onChange }: { open: boolean; topo: Topology; onClose: () => void; onChange: (t: Topology) => void }) {
  // A phone: with a mask (a tap beside it closes it, like every other drawer).
  const phoneDrawer = useMediaQuery(STACK_QUERY);
  const s = topo.settings;
  const set = (p: Partial<Settings>) => onChange({ ...topo, settings: { ...s, ...p } });
  const nat = s.nat64 ?? { reserved: true, enabled: false, prefix: "" };
  const text = (k: keyof Settings, label: string, help?: string, placeholder?: string) => (
    <Row label={label} help={help}>
      <Input className="mono" value={(s[k] as string) ?? ""} placeholder={placeholder} onChange={(e) => set({ [k]: e.target.value.trim() } as Partial<Settings>)} aria-label={label} />
    </Row>
  );
  return (
    <Drawer title="网关设置" open={open} onClose={onClose} width={480} mask={phoneDrawer}>
      <Alert type="info" showIcon style={{ marginBottom: 16 }} message="全网关共用；保存并安装后生效" />
      <Form layout="vertical" size="small">
        <Divider orientation="left" plain>
          局域网
        </Divider>
        {text("lan_interface", "局域网接口", "网关连接家里局域网的网卡。", "eth0")}
        {text("gateway_lan_ipv4", "网关局域网地址", "带前缀长度。", "192.0.2.88/24")}
        {text("ros_ipv4", "主路由器 IPv4", "家里的主路由（例如 RouterOS）。", "192.0.2.1")}
        {text("ros_v6_lla", "主路由器 IPv6 链路本地地址", undefined, "fe80::1")}
        {text("lan_ipv6_prefix", "局域网 IPv6 前缀", undefined, "2001:db8:100::/64")}
        <Flag
          label="动态局域网 IPv6"
          help="由主路由通告运营商委派的前缀。清空静态局域网 IPv6 前缀并填写主路由的实际链路本地地址。客户端默认路由须另行配置。"
          checked={!!s.dynamic_lan_ipv6}
          onChange={(v) => set({ dynamic_lan_ipv6: v })}
        />
        {text("ula_prefix", "ULA 前缀", "隧道内部地址。", "fd66::/48")}
        <Row label="国内 DoT 解析器" help="国内域名用的上游解析器。">
          <Select mode="tags" tokenSeparators={[",", " "]} value={s.domestic_dot ?? []} onChange={(v: string[]) => set({ domestic_dot: v })} />
        </Row>
        <Divider orientation="left" plain>
          解析（DNS）
        </Divider>
        <Flag
          label="客户端 IPv6 经本网关"
          help={
            s.clients_ipv6_via_gateway
              ? "已打开：出口（或地区组）能端到端承载 IPv6 时，走隧道的域名也返回 AAAA。前提是每台客户端的 IPv6 默认路由都指向本网关（见 docs/test-device.md）；手机只能手填 IPv4 网关和 DNS、IPv6 仍走家里路由器时不要打开，否则这些 IPv6 地址会从家宽直接出去、绕过隧道。" + V6_SHARED_NOTE
              : "关闭（默认）：除国内域名外，所有域名都不返回 AAAA。手机等客户端的 IPv6 来自家里路由器，拿不到国外域名的 IPv6 地址，只用 IPv4 经本网关进隧道，不会从家宽 IPv6 绕过隧道；国内域名照常返回 AAAA，经家里路由器直连。" + V6_SHARED_NOTE
          }
          warn="客户端 IPv6 不经本网关时打开，IPv6 会从家宽绕过隧道。"
          checked={!!s.clients_ipv6_via_gateway}
          onChange={(v) => set({ clients_ipv6_via_gateway: v })}
        />
        <Flag
          label="未列名单的域名也问国内 DNS"
          help={
            s.unlisted_domestic_dns
              ? "已打开：不在任何名单、也没有命中规则的域名同时发给国内解析器和出口解析器，只有国内返回的地址全是中国地址时才采用并直连，否则（国外地址、CNAME 指向国外、混合或被污染的结果）用出口解析器的结果走隧道。代价：国内解析器能看到这些域名（包括国外的），查询经家宽直接发出；DNS 泄漏测试里会出现国内解析器。需要网关上的 meridian-dns-split 服务（安装时自动启用）。" + SPLIT_RULES_NOTE
              : "关闭（默认，严格）：不在名单里的域名只经隧道由出口解析器解析，国外域名的查询不经家宽发出。名单外的国内网站可能拿到面向海外的节点（走隧道或绕远）。打开后国内解析器会看到所有名单外的域名。" + SPLIT_RULES_NOTE
          }
          warn={s.unlisted_domestic_dns ? "国内解析器能看到所有名单外的域名。" : undefined}
          checked={!!s.unlisted_domestic_dns}
          onChange={(v) => set({ unlisted_domestic_dns: v })}
        />
        <Note testId="settings-dns-link">
          出口向哪个上游解析在 <Link to={href("dns")}>解析设置</Link> 配置；设备查询见 <Link to={href("dns-log")}>解析日志</Link>。
        </Note>
        <Divider orientation="left" plain>
          隧道
        </Divider>
        {text("transit_v4_prefix", "IPv4 转运前缀", "网关把局域网源地址换成每个出口一个的转运地址，跨跳保持出口选择。", "10.66.200.0/24")}
        {text("transit_v6_prefix", "IPv6 转运前缀", undefined, "fd66:0:0:ff::/64")}
        <Flag
          label="IX 替换模式"
          help="把流量切到预先建好的 WSS 替代路线（IX 故障时）；不会临时新建隧道。"
          checked={!!s.ix_replacement_mode}
          onChange={(v) => set({ ix_replacement_mode: v })}
        />
        <Divider orientation="left" plain>
          多中继分担与路径质量
        </Divider>
        <PathQualitySettings topo={topo} onChange={(pq) => set({ path_quality: pq })} />
        <Divider orientation="left" plain>
          其他
        </Divider>
        <Flag
          label="规则改动自动生效"
          help="只改网关规则文件时，保存后自动预检并安装；关闭后要在部署页安装。"
          checked={s.rules_auto_apply !== false}
          onChange={(v) => set({ rules_auto_apply: v ? undefined : false })}
        />
        <Row label="定时解锁探测间隔（秒）" help="0 或留空表示 6 小时。">
          <InputNumber min={0} value={s.unlock_interval_sec} onChange={(v) => set({ unlock_interval_sec: v ?? undefined })} style={{ width: "100%" }} />
        </Row>
        <Flag
          label="NAT64 预留"
          help="打开只是记下前缀：这一版不会把 NAT64 装进路由表，现有 IPv4 路径不变。"
          checked={nat.enabled}
          onChange={(v) => set({ nat64: { ...nat, reserved: true, enabled: v } })}
        />
        <Row label="NAT64 前缀">
          <Input className="mono" value={nat.prefix ?? ""} placeholder="64:ff9b::/96" onChange={(e) => set({ nat64: { ...nat, reserved: true, prefix: e.target.value.trim() } })} />
        </Row>
        <Note>
          面板监听地址（{s.panel_bind || "—"}）由启动参数决定，这里不能改。
        </Note>
      </Form>
    </Drawer>
  );
}

// ------------------------------------------------------------------ page ---

function issueTarget(i: Issue): string | null {
  if (i.node_id) return href("topology", i.node_id);
  if (i.link_id) return href("topology", i.link_id);
  if (i.exit_id) return href("topology", i.exit_id);
  if (i.rule_id) return href("rules", i.rule_id);
  if (i.group_id) return href("exits", i.group_id);
  if (i.device_id) return href("remote", i.device_id);
  return null;
}

function ClickableIssues({ issues }: { issues: Issue[] }) {
  const { navigate } = useRouter();
  if (issues.length === 0) return null;
  const errors = issues.filter((i) => i.severity === "error").length;
  return (
    <Section title={`校验问题（${errors} 个错误，${issues.length - errors} 个提示）`}>
      <ul className="issue-links" data-testid="topology-issues">
        {issues.map((i, n) => {
          const to = issueTarget(i);
          return (
            <li key={n} className={i.severity === "error" ? "error" : "warning"}>
              <StatusTag kind={i.severity === "error" ? "failed" : "attention"}>{i.severity === "error" ? "错误" : "提示"}</StatusTag>
              {to ? (
                <a
                  href={to}
                  onClick={(e) => {
                    e.preventDefault();
                    navigate(to, { replace: to.startsWith("#/topology") });
                  }}
                >
                  {i.message}
                </a>
              ) : (
                <span>{i.message}</span>
              )}
            </li>
          );
        })}
      </ul>
    </Section>
  );
}

// ------------------------------------------------------------ node delete ---

type RuleFix = "" | "delete" | `exit:${string}` | `group:${string}`;

/** Everything in the document that refers to node `id`. */
export function nodeReferences(t: Topology, id: string) {
  const links = t.links.filter((l) => l.from === id || l.to === id);
  const groups = (t.region_groups ?? []).filter((g) => g.members.includes(id));
  const rules = t.rules.filter((r) => r.target_exit === id);
  return { links, groups, rules };
}

/**
 * Removes node `id` with the clean-up the operator chose: its links go, it
 * leaves every region group (a manual choice of it is cleared), and each rule
 * pinned to it is retargeted or deleted as `fixes` says. Rules are never
 * changed without an entry in `fixes`.
 */
export function deleteNode(t: Topology, id: string, fixes: Record<string, RuleFix>): Topology {
  const rules = t.rules.flatMap((r) => {
    if (r.target_exit !== id) return [r];
    const fix = fixes[r.id];
    if (fix === "delete") return [];
    const ov = r.manual ? r.overridden : true;
    if (fix?.startsWith("exit:")) return [{ ...r, target_exit: fix.slice(5), overridden: ov }];
    if (fix?.startsWith("group:")) {
      const { target_exit: _e, ...rest } = r;
      void _e;
      return [{ ...rest, target_group: fix.slice(6), overridden: ov }];
    }
    return [r];
  });
  return {
    ...t,
    nodes: t.nodes.filter((n) => n.id !== id),
    links: t.links.filter((l) => l.from !== id && l.to !== id),
    rules,
    region_groups: (t.region_groups ?? []).map((g) => {
      if (!g.members.includes(id)) return g;
      const next = { ...g, members: g.members.filter((m) => m !== id) };
      if (next.chosen === id) delete next.chosen;
      return next;
    }),
  };
}

function NodeDeleteDialog({
  node,
  topo,
  servers,
  onCancel,
  onDelete,
}: {
  node: Node | null;
  topo: Topology;
  servers: ServerView[] | undefined;
  onCancel: () => void;
  onDelete: (t: Topology) => void;
}) {
  const [fixes, setFixes] = useState<Record<string, RuleFix>>({});
  // What is installed on the node's server is a separate question from the
  // topology: its deployment record decides whether there is anything to
  // withdraw. Deleting from the topology never withdraws by itself.
  const [dep, setDep] = useState<{ rec?: DeploymentView; loaded: boolean; error?: string }>({ loaded: false });
  const [choice, setChoice] = useState<"keep" | "withdraw" | null>(null);
  const [withdrawing, setWithdrawing] = useState(false);
  const [withdrawnOK, setWithdrawnOK] = useState(false);
  useEffect(() => {
    setFixes({});
    setChoice(null);
    setWithdrawing(false);
    setWithdrawnOK(false);
    setDep({ loaded: false });
    if (!node) return;
    let live = true;
    api
      .getDeployments()
      .then((d) => live && setDep({ rec: d.nodes.find((x) => x.node_id === node.id), loaded: true }))
      .catch((e: Error) => live && setDep({ loaded: true, error: e.message }));
    return () => {
      live = false;
    };
  }, [node?.id]);
  if (!node) return null;
  const onHost = !!dep.rec?.on_host && !withdrawnOK;
  const refs = nodeReferences(topo, node.id);
  const name = (id: string) => topo.nodes.find((n) => n.id === id)?.name || id;
  const server = node.server_id ? servers?.find((s) => s.id === node.server_id) : undefined;
  const targets = [
    ...(topo.region_groups ?? []).map((g) => ({ value: `group:${g.id}`, label: `地区组：${groupLabel(g, topo.region_groups)}` })),
    ...topo.nodes.filter((n) => n.role === "exit" && n.id !== node.id).map((n) => ({ value: `exit:${n.id}`, label: `固定出口：${n.name || n.id}` })),
  ];
  const undecided = refs.rules.filter((r) => !fixes[r.id]);
  const nothing = refs.links.length + refs.groups.length + refs.rules.length === 0 && !node.server_id;
  return (
    <Modal
      open
      title={`删除节点「${node.name || node.id}」`}
      onCancel={onCancel}
      width={620}
      destroyOnHidden
      okText={onHost && choice === "withdraw" ? "先撤回…" : "删除并清理引用"}
      okButtonProps={{ danger: true, disabled: undecided.length > 0 || (onHost && !choice) }}
      cancelText="取消"
      onOk={() => {
        if (onHost && choice === "withdraw") {
          setWithdrawing(true);
          return;
        }
        onDelete(deleteNode(topo, node.id, fixes));
      }}
    >
      <div data-testid="node-delete">
        <Typography.Paragraph>
          {nothing ? "没有别的东西引用这个节点。" : "下面这些地方引用了这个节点，会在同一步里处理："}
          只改工作副本，保存并安装之前网关不变。
        </Typography.Paragraph>
        {refs.links.length > 0 ? (
          <div className="delete-ref">
            <Typography.Text strong>链路 {refs.links.length} 条：一起删除</Typography.Text>
            <ul className="ref-list">
              {refs.links.map((l) => (
                <li key={l.id}>
                  {l.name || l.id} <span className="muted">（{name(l.from)} → {name(l.to)}）</span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {refs.groups.length > 0 ? (
          <div className="delete-ref" data-testid="node-delete-groups">
            <Typography.Text strong>地区组 {refs.groups.length} 个：把它移出成员</Typography.Text>
            <ul className="ref-list">
              {refs.groups.map((g) => {
                const left = g.members.filter((m) => m !== node.id).length;
                return (
                  <li key={g.id}>
                    <Link to={href("exits", g.id)}>{groupLabel(g, topo.region_groups)}</Link>
                    <span className="muted">（剩 {left} 个成员）</span>
                    {left === 0 ? (
                      <div className="consequence">这个组会变成空组：用它的规则（和默认组，如果是）将没有出口可走，校验会报错，保存只能存为草稿，直到你给它加成员。</div>
                    ) : null}
                    {g.chosen === node.id ? (
                      <div className="consequence">
                        这个组手动指定的就是这个节点：指定会被清除，{g.mode === "manual" ? "手动组没有指定成员时校验会报错，要在「出口」页重新指定一个。" : "组按自动顺序选成员。"}
                      </div>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          </div>
        ) : null}
        {refs.rules.length > 0 ? (
          <div className="delete-ref" data-testid="node-delete-rules">
            <Typography.Text strong>固定到它的规则 {refs.rules.length} 条：逐条选择改指向哪里，或删除</Typography.Text>
            {refs.rules.map((r) => (
              <div key={r.id} className="delete-rule-row">
                <span>
                  <Link to={href("rules", r.id)}>{r.name}</Link> {r.manual ? null : <span className="muted">内置</span>}
                </span>
                <Select<RuleFix>
                  aria-label={`规则 ${r.name} 的处理`}
                  placeholder="选择…"
                  style={{ minWidth: 220 }}
                  value={fixes[r.id] || undefined}
                  onChange={(v) => setFixes((f) => ({ ...f, [r.id]: v }))}
                  options={[{ value: "delete", label: "删除这条规则" }, ...targets]}
                />
              </div>
            ))}
            {undecided.length > 0 ? <Typography.Text type="warning">还有 {undecided.length} 条规则没有选择处理方式。</Typography.Text> : null}
          </div>
        ) : null}
        {node.server_id ? (
          <div className="delete-ref">
            <Typography.Text strong>关联的服务器：</Typography.Text>{" "}
            <Link to={href("servers", node.server_id)}>{server?.name ?? node.server_id}</Link>
            <span className="muted"> 不会被删除，只是不再被这个节点使用；服务器上已经下发的 Meridian 文件和服务不会被自动清理。</span>
          </div>
        ) : null}
        {dep.error ? (
          <Alert
            type="warning"
            showIcon
            style={{ marginTop: 8 }}
            data-testid="node-delete-deploy-unknown"
            message="读不到部署记录，无法判断服务器上是否还有这个节点的安装"
            description={`${dep.error}。删除只改拓扑；服务器上的安装（如果有）会保留，之后可以在部署页的「部署记录与撤回」里撤回。`}
          />
        ) : null}
        {dep.rec && withdrawnOK ? (
          <Alert type="success" showIcon style={{ marginTop: 8 }} data-testid="node-delete-withdrawn" message="服务器上的安装已撤回，现在可以从拓扑删除。" />
        ) : null}
        {onHost && dep.rec ? (
          <div className="delete-ref" data-testid="node-delete-deployment">
            <Typography.Text strong>服务器上的安装：</Typography.Text>{" "}
            <StatusTag kind={DEPLOYMENT_STATUS[dep.rec.status]?.kind ?? "neutral"}>{DEPLOYMENT_STATUS[dep.rec.status]?.label ?? dep.rec.status}</StatusTag>
            <span className="mono-small"> {`${dep.rec.server_name || dep.rec.server_id} · ${dep.rec.address}:${dep.rec.port}`}</span>
            <Note>
              从拓扑删除节点和撤回服务器上的安装是两件事。撤回只移除 Meridian 受管清单列出的服务、接口、路由、nft 表和文件；下发时安装的软件包（wireguard-tools、nftables、smartdns 等）按设计保留。
            </Note>
            <Radio.Group value={choice} onChange={(e) => setChoice(e.target.value)} style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <Radio value="keep">仅从拓扑删除（保留服务器上的安装，之后仍可在部署页撤回）</Radio>
              <Radio value="withdraw">先撤回再删除</Radio>
            </Radio.Group>
            {choice === "keep" ? (
              <Typography.Text type="warning" style={{ display: "block", marginTop: 4 }}>
                服务器上的 Meridian 服务、接口和文件会继续运行；部署记录保留，这台服务器和它的凭据在撤回前不能删除。
              </Typography.Text>
            ) : null}
          </div>
        ) : null}
      </div>
      {withdrawing ? (
        <WithdrawDialog
          nodeId={node.id}
          nodeName={node.name}
          mode="manifest"
          onClose={() => setWithdrawing(false)}
          onDone={(outcome) => {
            if (withdrawSucceeded(outcome) && outcome !== "recovered") {
              setWithdrawnOK(true);
              setChoice(null);
            }
          }}
        />
      ) : null}
    </Modal>
  );
}

export default function TopologyPage() {
  const doc = useTopologyDoc();
  const { route, navigate } = useRouter();
  const { message } = AntApp.useApp();
  const confirm = useConfirmDanger();
  const { progress, track } = useAutoDeployProgress();
  const autoDeploying = progress?.phase === "running";
  const phone = useMediaQuery(STACK_QUERY);

  const servers = useApi(() => api.listServers(), []);
  const [deleting, setDeleting] = useState<Node | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [adding, setAdding] = useState<{ from?: string } | null>(null);
  const [migrationDismissed, setMigrationDismissed] = useState(false);
  const topo = doc.topo;
  const topoErrors = (doc.issues ?? []).filter((i) => i.severity === "error").length;
  useIslandFact(topo ? `${topo.nodes.length} 个节点 · ${topo.links.length} 条链路${topoErrors ? ` · ${topoErrors} 处错误` : ""}` : null);
  // The canvas redraws from a deferred copy, so typing in a drawer is not held up by the layout.
  const canvasTopo = useDeferredValue(topo);
  const liveTopo = useRef(topo as Topology);
  liveTopo.current = topo as Topology;
  const allocation = useAllocationView(topo);

  const selected: Selection = useMemo(() => {
    const id = route.params[0];
    if (!id || !topo) return null;
    if (topo.nodes.some((n) => n.id === id)) return { kind: "node", id };
    if (topo.links.some((l) => l.id === id)) return { kind: "link", id };
    return null;
  }, [route.params, topo]);
  // `push`: a step from one object to a related one (back returns to the first); otherwise the address is replaced.
  const select = useCallback((s: Selection, push = false) => navigate(s ? href("topology", s.id) : href("topology"), { replace: !push }), [navigate]);
  const serverMap = useMemo(() => new Map((servers.data?.servers ?? []).map((s) => [s.id, s])), [servers.data]);
  // The hubs' same-exit leg reports (mesh_legs): which leg carries a hop that has a Mesh standby.
  const hasMesh = !!topo?.links.some((l) => l.enabled && l.transport === "cf_mesh");
  const groupsRt = useApi(() => (hasMesh ? api.listGroups() : Promise.resolve(null)), [hasMesh]);
  const legs = useMemo<HubLegReport[] | null>(() => {
    const d = groupsRt.data;
    if (!d) return null;
    const hubs = d.hub_states ?? (d.hub_state ? [d.hub_state] : []);
    return hubs.flatMap((h) => (h.mesh_legs ?? []).map((r) => ({ ...r, hub: h.hub_node })));
  }, [groupsRt.data]);

  const [justAdded, setJustAdded] = useState<string | null>(null);
  // Saved (or discarded): the node is no longer "just added" — taking it out is a delete then, with its confirmation.
  useEffect(() => {
    if (!doc.dirty) setJustAdded(null);
  }, [doc.dirty]);
  const addNode = useCallback((role: Role, server?: ServerView) => {
    if (!topo) return;
    let id = role === "gateway" ? "gw" : role;
    for (let i = 2; topo.nodes.some((n) => n.id === id); i++) id = `${role}-${i}`;
    const node: Node = {
      id,
      name: `${roleLabel[role]} ${id}`,
      role,
      managed: role !== "ix",
      x: 80 + (topo.nodes.length % 6) * 40,
      y: 80 + (topo.nodes.length % 6) * 30,
      path_v4: true,
      path_v6: role === "exit",
      egress_v4: role === "exit",
      egress_v6: false,
      nat_dial_out: false,
      residential: false,
      ix_bound: false,
      // From a server ("作为新出口加入拓扑"): bound to it, named after it, its IPv4 as the endpoint.
      // The SSH address is the endpoint only when it is a public IPv4 reached directly (not through a jump host).
      ...(server
        ? {
            name: server.name,
            server_id: server.id,
            ...(!server.channel && isPublicIPv4(server.address) ? { endpoint_v4: server.address } : {}),
            ...(!server.channel && isPublicIPv6(server.address) ? { endpoint_v6: server.address } : {}),
          }
        : {}),
    };
    doc.setTopo({ ...topo, nodes: [...topo.nodes, node] });
    setJustAdded(id);
    select({ kind: "node", id });
  }, [topo, doc.setTopo, select]);

  // ?add=exit (from the exits page) adds one exit, once: the topology changes
  // with the new node before the address drops the query.
  const addExit = route.query.get("add") === "exit";
  const fromServer = route.query.get("server");
  const addedExit = useRef(false);
  // A link from a server: read the latest server list and topology for comparison only (the working
  // copy is never replaced here, so nothing typed anywhere is lost). The exit is added only on a copy
  // that is the latest one, with nothing unsaved.
  const [fresh, setFresh] = useState<{ for: string; servers?: ServerView[]; latest?: Topology; failed?: boolean } | null>(null);
  useEffect(() => {
    if (!addExit || !fromServer || fresh?.for === fromServer) return;
    let live = true;
    Promise.all([api.listServers(), api.getTopology()]).then(
      ([sl, latest]) => live && setFresh({ for: fromServer, servers: sl.servers, latest }),
      () => live && setFresh({ for: fromServer, failed: true }),
    );
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [addExit, fromServer]);
  useEffect(() => {
    if (!addExit) {
      addedExit.current = false;
      return;
    }
    if (fromServer && fresh?.for !== fromServer) return;
    if (topo && !addedExit.current) {
      addedExit.current = true;
      if (fromServer && fresh) {
        const sv = fresh.servers?.find((x) => x.id === fromServer);
        const used = sv && topo.nodes.find((n) => n.server_id === sv.id);
        if (used) return select({ kind: "node", id: used.id });
        const stop = (text: string) => {
          message.warning(text);
          navigate(href("topology"), { replace: true });
        };
        if (fresh.failed || !fresh.latest) return stop("读不到最新的服务器列表或拓扑，没有添加出口；稍后从服务器页再试。");
        if (doc.dirty) return stop("拓扑这里有未保存的修改：先保存或放弃，再从服务器页添加。没有添加出口。");
        if (stableJSON(fresh.latest) !== stableJSON(topo)) return stop("拓扑在别的页面改过：刷新这一页后再从服务器页添加。没有添加出口。");
        if (!sv) return stop("这台服务器已不存在，没有添加出口。");
        if (sv.node) return stop("这台服务器已被拓扑里的节点使用，没有添加新出口。");
        if (!sv.ready) return stop("这台服务器还没就绪，没有添加出口；先在服务器页确认指纹并测试连接。");
        return addNode("exit", sv);
      }
      addNode("exit");
    }
  }, [addExit, fromServer, fresh, topo, addNode, select]);

  // From a server: nothing to edit until the latest copy is read (an edit made meanwhile would be replaced).
  if (topo && addExit && fromServer && fresh?.for !== fromServer) {
    return (
      <Page title="拓扑">
        <Typography.Text type="secondary">正在读取最新的拓扑和服务器…</Typography.Text>
      </Page>
    );
  }
  if (!topo) {
    return (
      <Page title="拓扑">
        {doc.error ? <ApiErrorAlert error={doc.error} onRetry={() => void doc.reload()} /> : <Typography.Text type="secondary">读取中…</Typography.Text>}
      </Page>
    );
  }

  const node = selected?.kind === "node" ? topo.nodes.find((n) => n.id === selected.id) : undefined;
  const link = selected?.kind === "link" ? topo.links.find((l) => l.id === selected.id) : undefined;
  const managedWithout = topo.nodes.filter((n) => n.managed && n.role !== "gateway" && !n.server_id);

  const runDeployment = () => track(async (onUpdate, onRepair, onSaved) => {
    const saved = doc.dirty ? await doc.save(false) : null;
    if (saved === false) throw new Error("拓扑未保存");
    onSaved();
    await deployTopology((saved?.topology ?? topo).links.some(l => l.enabled && l.transport === "cf_mesh"), onUpdate,
      changes => {
        onRepair(changes);
        doc.applyServerChange(t => applyDeployLinkChanges(t, changes));
      });
  }, !doc.dirty);
  const confirmDeployment = () => confirm({
    title: "保存并自动部署当前拓扑？",
    consequence: "按部署计划预检并下发待变更节点，必要时会修复端口或降低 MTU。部署可能短暂中断相关路径。",
    okText: "保存并部署",
    mobileFull: phone,
    onOk: () => { void runDeployment(); },
  });

  return (
    <Page
      title="拓扑"
      extra={
        <Space wrap>
          <Button icon={<SettingOutlined />} onClick={() => setSettingsOpen(true)}>
            网关设置
          </Button>
          <Button icon={<LinkOutlined />} onClick={() => setAdding({})}>
            添加链路
          </Button>
          <Dropdown
            trigger={["click"]}
            menu={{
              items: (Object.keys(roleLabel) as Role[]).map((r) => ({ key: r, label: `${roleLabel[r]} — ${roleHelp(r, topo)}` })),
              onClick: ({ key }) => addNode(key as Role),
            }}
          >
            {/* The page's one primary action is deploying (the capsule in the save bar). */}
            <Button icon={<PlusOutlined />}>
              添加节点
            </Button>
          </Dropdown>
        </Space>
      }
    >
      <TopologyDocBar onDeploy={confirmDeployment} deploying={autoDeploying} />
      <MeshLegQuality topo={topo} />
      <AutoDeployProgress onResume={!doc.dirty ? () => void runDeployment() : undefined} />

      {needsIXHubMigrationNotice(topo) && !migrationDismissed ? (
        <Alert
          type="info"
          showIcon
          closable
          onClose={() => setMigrationDismissed(true)}
          style={{ marginBottom: 12 }}
          data-testid="ix-hub-migration"
          message="IX 现在可以作为受管的主枢纽建模"
          description={<Note>{<>
              如果 IX 本身是一台能登录的服务器：在枢纽节点上选这台 IX 服务器、打开「IX 即主枢纽」并填国内入口地址，删除不受管的 IX 节点，再把中继 → 枢纽的链路设为普通 WireGuard。之后还可以加一个备用枢纽，主路径整条不通时由网关经 WSS 拨它。
              面板不会自动转换：现在的拓扑保持原样，照旧编译。
            </>}</Note>}
        />
      ) : null}
      {managedWithout.length > 0 ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          message={`${managedWithout.length} 个受管节点还没有选择服务器：${managedWithout.map((n) => n.name || n.id).join("、")}`}
          description="点节点，在右侧选择它运行的服务器。没有服务器的节点不能下发，也不能参与 Mesh 部署。"
        />
      ) : null}
      {doc.dirty && (allocation.view?.changes ?? []).length > 0 ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          data-testid="allocation-changes"
          message="这次保存会改变已保存链路的接口、端口或地址"
          description={
            <>
              {(allocation.view?.changes ?? []).map((c) => (
                <div key={`${c.link_id}-${c.what}`}>
                  <Link to={href("topology", c.link_id)}>{c.link_id}</Link> {changeText(c)}
                </div>
              ))}
              <div>变化的链路两端都要重新下发。</div>
            </>
          }
        />
      ) : null}
      <details className="topo-legend-fold">
        <summary>图例</summary>
        <div className="topo-legend">
          {(Object.keys(roleLabel) as Role[]).map((r) => (
            <span key={r} className={`legend-dot role-${r}`}>
              {roleLabel[r]}
            </span>
          ))}
          <span className="legend-dot residential">住宅出口</span>
          {topo.nodes.some((n) => n.role === "exit" && n.external) ? <span className="legend-dot external">外部 SOCKS 出口（无链路）</span> : null}
          <span className="legend-line standby">待命链路</span>
          <span className="legend-line error">有错误</span>
          {orderedHubs(topo).length > 1 ? (
            <span className="legend-hub-dots">
              出口圆点（{orderedHubs(topo).length === 2 ? orderedHubs(topo).map((h, i) => `${i ? "右" : "左"} ${(h.name || h.id).split("（")[0]}`).join(" · ") : "从左到右：主枢纽在前"}）：<i className="hub-dot ok" />已启用 <i className="hub-dot mesh" />走 Mesh <i className="hub-dot idle" />待命/停用 <i className="hub-dot bad" />异常
            </span>
          ) : null}
        </div>
      </details>
      {/* On a phone the readable list comes before the (small) canvas. */}
      <PhoneNodeList topo={topo} issues={doc.issues} servers={serverMap} serversLoaded={!!servers.data} onOpen={(id) => select({ kind: "node", id })} />
      <PhoneLinkList topo={topo} issues={doc.issues} onOpen={(id) => select({ kind: "link", id })} />
      <ReactFlowProvider>
        <Canvas topo={canvasTopo ?? topo} live={liveTopo} servers={serverMap} issues={doc.issues} legs={legs} selected={selected} onSelect={select} onChange={doc.setTopo} />
      </ReactFlowProvider>
      <ClickableIssues issues={doc.issues} />
      {doc.paths.length > 0 ? (
        <Fold title="各出口的路径" summary={`${doc.paths.length} 条 · 最近一次校验`} testId="fold-paths">
          <div className="paths">
            {doc.paths.map((p) => (
              <div key={p.exit_id} className="path-row">
                <ApartmentOutlined />
                <span>{p.nodes.map((id) => topo.nodes.find((n) => n.id === id)?.name ?? id).join(" → ")}</span>
                <Typography.Text type="secondary" className="mono-small">
                  MTU {p.mtu} · MSS {p.mss4}/{p.mss6}
                </Typography.Text>
              </div>
            ))}
          </div>
        </Fold>
      ) : null}
      <Fold title="上联 MTU" summary="两端预检" testId="fold-uplink-mtu">
        <UplinkMTUCard dirty={doc.dirty} onAdopted={() => void doc.reload()} />
      </Fold>
      <Drawer
        title={node ? `节点 · ${node.name || node.id}` : link ? `链路 · ${link.name || link.id}` : ""}
        open={!!node || !!link}
        onClose={() => select(null)}
        width={phone ? "100%" : 440}
        footer={phone ? <Button block onClick={() => select(null)}>完成编辑</Button> : undefined}
        mask={phone}
        destroyOnHidden
        extra={
          node ? (
            <Tip title={roleHelp(node.role, topo)}>
              <span className="muted">{roleLabel[node.role]}</span>
            </Tip>
          ) : link ? (
            <span className="muted" data-testid="link-carrier">{linkCarrier(link, topo, legs).label}</span>
          ) : null
        }
      >
        {node ? (
          <NodeDetail
            node={node}
            topo={topo}
            servers={servers.data?.servers}
            serversError={servers.error}
            onChange={doc.setTopo}
            onDelete={() => setDeleting(node)}
            onConnect={() => setAdding({ from: node.id })}
            onOpenLink={(id) => select({ kind: "link", id }, true)}
            isNew={justAdded === node.id}
            onCancelNew={() => {
              // Out again with its links: the draft is as before (clean when nothing else changed).
              doc.setTopo({ ...topo, nodes: topo.nodes.filter((n) => n.id !== node.id), links: topo.links.filter((l) => l.from !== node.id && l.to !== node.id) });
              setJustAdded(null);
              select(null);
            }}
          />
        ) : link ? (
          <LinkDetail
            link={link}
            topo={topo}
            alloc={allocation.view?.links.find((l) => l.link_id === link.id)}
            allocChanges={(allocation.view?.changes ?? []).filter((c) => c.link_id === link.id)}
            allocFailed={allocation.failed}
            onChange={doc.setTopo}
            onDelete={() =>
              confirm({
                title: `删除链路「${link.name || link.id}」？`,
                consequence: "链路从工作副本里移除；保存并安装后这段隧道不再生成。",
                okText: "删除",
                onOk: () => {
                  doc.setTopo({ ...topo, links: topo.links.filter((l) => l.id !== link.id) });
                  select(null);
                },
              })
            }
          />
        ) : null}
      </Drawer>
      <AddLinkDialog
        open={!!adding}
        topo={topo}
        from={adding?.from}
        onCancel={() => setAdding(null)}
        onAdd={(l) => {
          doc.setTopo({ ...topo, links: [...topo.links, l] });
          setAdding(null);
          select({ kind: "link", id: l.id });
        }}
      />

      <SettingsDrawer open={settingsOpen} topo={topo} onClose={() => setSettingsOpen(false)} onChange={doc.setTopo} />
      <NodeDeleteDialog
        node={deleting}
        topo={topo}
        servers={servers.data?.servers}
        onCancel={() => setDeleting(null)}
        onDelete={(t) => {
          doc.setTopo(t);
          setDeleting(null);
          select(null);
        }}
      />
    </Page>
  );
}

/**
 * On a phone the canvas is small: the links as a list under it, each with its
 * state; tapping one opens the same link details as tapping its line.
 */
/**
 * Phone: the nodes as a list (the small canvas is hard to tap): problems
 * first, then by role; a tap opens the node like a tap on its card.
 */
function PhoneNodeList({ topo, issues, servers, serversLoaded, onOpen }: { topo: Topology; issues: Issue[]; servers: Map<string, ServerView>; serversLoaded: boolean; onOpen: (id: string) => void }) {
  const [limit, setLimit] = useState(8);
  if (topo.nodes.length === 0) return null;
  const bad = (n: Node) => issues.some((i) => i.node_id === n.id && i.severity === "error");
  // Unknown until the server list is read: only a node without any server is flagged then.
  const noServer = (n: Node) => n.managed && n.role !== "gateway" && (!n.server_id || (serversLoaded && !servers.get(n.server_id)));
  const rank = (n: Node) => (bad(n) ? 0 : noServer(n) ? 1 : 2) * 10 + ROLE_ORDER.indexOf(n.role as Role);
  const all = [...topo.nodes].sort((a, b) => rank(a) - rank(b));
  const nodes = all.slice(0, limit);
  return (
    <section className="phone-links section" aria-label="节点">
      <div className="section-head">
        <h2 className="section-title">节点</h2>
        <span className="muted">{all.length} 个</span>
      </div>
      <ul className="phone-link-rows">
        {nodes.map((n) => (
          <li key={n.id}>
            <button type="button" className="phone-link" onClick={() => onOpen(n.id)}>
              <span className="phone-link-ends">
                {n.name || n.id}
                <span className="muted">{` · ${roleLabel[n.role as Role] ?? n.role}${n.region ? ` · ${n.region.toUpperCase()}` : ""}`}</span>
              </span>
              <span className="phone-link-meta">
                {bad(n) ? <StatusTag kind="failed">有错误</StatusTag> : noServer(n) ? <StatusTag kind="attention">未选服务器</StatusTag> : null}
              </span>
            </button>
          </li>
        ))}
      </ul>
      {all.length > limit ? (
        <button type="button" className="ghost-btn data-cards-more" onClick={() => setLimit((k) => k + 8)}>
          再显示 {Math.min(8, all.length - limit)} 个（共 {all.length} 个）
        </button>
      ) : null}
    </section>
  );
}

function PhoneLinkList({ topo, issues, onOpen }: { topo: Topology; issues: Issue[]; onOpen: (id: string) => void }) {
  const name = (id: string) => topo.nodes.find((n) => n.id === id)?.name || id;
  const order = (l: TLink) => (issues.some((i) => i.link_id === l.id && i.severity === "error") ? 0 : !l.enabled ? 3 : l.standby ? 2 : 1);
  const all = [...topo.links].sort((a, b) => order(a) - order(b));
  const [limit, setLimit] = useState(8);
  const links = all.slice(0, limit);
  if (all.length === 0) return null;
  return (
    <section className="phone-links section" aria-label="关键链路">
      <div className="section-head">
        <h2 className="section-title">关键链路</h2>
        <span className="muted">{all.length} 条</span>
      </div>
      <ul className="phone-link-rows">
        {links.map((l) => {
          const bad = issues.some((i) => i.link_id === l.id && i.severity === "error");
          return (
            <li key={l.id}>
              <button type="button" className="phone-link" title={transportLabel[l.transport] ?? l.transport} onClick={() => onOpen(l.id)}>
                <span className="phone-link-ends">
                  {name(l.from)} <span className="muted">→</span> {name(l.to)}
                </span>
                <span className="phone-link-meta">
                  {bad ? <StatusTag kind="failed">有错误</StatusTag> : !l.enabled ? <StatusTag kind="neutral">停用</StatusTag> : l.standby ? <StatusTag kind="unverified">待命</StatusTag> : <StatusTag kind="ok">启用</StatusTag>}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
      {all.length > limit ? (
        <button type="button" className="ghost-btn data-cards-more" onClick={() => setLimit((n) => n + 8)}>
          再显示 {Math.min(8, all.length - limit)} 条（共 {all.length} 条）
        </button>
      ) : null}
    </section>
  );
}
