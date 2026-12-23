// 概览, one screen: a status line (gateway version, carrying path, leak
// check), the real-time throughput chart, then four compact cards — exits,
// domestic relays, tunnels (only abnormal ones), remote access. Every fact
// is real data or an explicit unknown; unknown never reads as normal.

import { Button, Space, Typography } from "antd";
import { useEffect, type ReactNode } from "react";
import type { LinkLogOverview, OverviewGroup, OverviewView, RegionGroupsView, Node, Sharing, SharingRelay } from "./types";
import { ExitLatencyValue, useExitLatency } from "./ExitLatency";
import { hubsOf, useHubAutoRead } from "./hub_read";
import { inactiveObjects, isCurrent } from "./link_scope";
import * as api from "./api";
import { ACTUAL_CODE, actualTag } from "./status_words";
import { SpeedLine, relayStatusView } from "./RelaySummary";
import TrafficChart from "./TrafficChart";
import { href, useCarrying, useStatus, useTopologyDoc } from "./state";
import {
  ApiErrorAlert,
  EllipsisText,
  Link,
  Page,
  Section,
  SplitStatus,
  StatusTag,
  Tile,
  EllipsisLink,
  errorTitle,
  groupLabel,
  joinReasons,
  useApi,
  type ApiState,
  PROBLEM,
  Fold, Tip,
} from "./ui";

/** Tile body for one API: skeleton text, error or the content. */
function TileData<T>({ state, children }: { state: ApiState<T>; children: (d: T) => ReactNode }) {
  if (state.data === undefined) {
    if (state.error)
      return (
        <Space size={8} wrap>
          <Typography.Text type="danger">{errorTitle(state.error)}</Typography.Text>
          <Button size="small" onClick={() => void state.reload()}>重试</Button>
        </Space>
      );
    return <Typography.Text type="secondary">读取中…</Typography.Text>;
  }
  return <>{children(state.data)}</>;
}

type Done = boolean | null; // null: unknown (data unavailable)

/** The member in use only from the hub's report; otherwise unknown with the reason on hover. */
function GroupActualCell({ g, nodeName }: { g: OverviewGroup; nodeName: (id: string) => string }) {
  const a = g.actual;
  const model = g.model.observed ? `面板推算：${g.model.active ? nodeName(g.model.active) : "无可用成员"}` : `按配置应使用：${g.target ? nodeName(g.target) : "无目标"}（面板推算，无健康样本）`;
  if (a.state === "ok") {
    const who = a.active === "mmesh" ? "Mesh 备路" : a.active ? nodeName(a.active) : "无（黑洞）";
    return a.alert ? (
      <StatusTag kind="attention" title={`${who}：${a.alert_message ?? ""}`}>
        {who}
      </StatusTag>
    ) : (
      <span data-testid={`groups-tile-actual-${g.id}`} className="group-row-actual">
        <EllipsisText text={who} />
      </span>
    );
  }
  const t = actualTag(a);
  const label = a.state === "not_switchable" ? "枢纽不切换" : `实际未知 · ${t.label}`;
  return (
    <SplitStatus
      kind={t.kind}
      label={label}
      detail="hidden"
      testId={`groups-tile-status-${g.id}`}
      title={
        <span>
          {label}
          <br />
          {joinReasons([ACTUAL_CODE[a.code ?? ""] ?? a.code, a.message])}
          <br />
          {model}
        </span>
      }
    />
  );
}



/** Every group fits next to the chart; more than this links to 出口. */
const EXIT_ROWS = 8;
const TUNNEL_ROWS = 4;

/** Groups that need attention first (alert, switch failed), the rest in their order. */
function attentionFirst(groups: OverviewGroup[]): OverviewGroup[] {
  const bad = (g: OverviewGroup) => (g.actual.state === "switch_failed" || (g.actual.state === "ok" && g.actual.alert) ? 0 : 1);
  return groups.map((g, i) => ({ g, i })).sort((a, b) => bad(a.g) - bad(b.g) || a.i - b.i).map((x) => x.g);
}

/** A relay's share of new connections (per mille): small shares keep a decimal, never "0%". */
function shareText(w: number) {
  return w < 100 ? `${(w / 10).toFixed(1)}%` : `${Math.round(w / 10)}%`;
}

function RelayCard({ s }: { s: Sharing }) {
  if (!s.known) return <StatusTag kind="unverified">中继状态未知</StatusTag>;
  const row = (r: SharingRelay) => {
    const st = relayStatusView(r, s.relays);
    return (
      <li key={r.id} data-testid={`ov-relay-${r.id}`}>
        <EllipsisText text={r.name} />
        <span>
          {PROBLEM.has(st.kind) ? <StatusTag kind={st.kind}>{st.label}</StatusTag> : null}
          {r.weight > 0 ? <span className="muted">{`份额 ${shareText(r.weight)} · `}</span> : null}
          <SpeedLine sp={r.speed} />
        </span>
      </li>
    );
  };
  if (s.backup_group) {
    // Two groups: the carrying one is marked; each lists its relays.
    return (
      <div data-testid="relay-sharing">
        {(["main", "backup"] as const).map((g) => {
          const label = g === "main" ? "主组" : `备用组 · ${s.backup_group?.name ?? ""}`;
          const carrying = (s.path ?? "main") === g;
          return (
            <ul key={g} className="ov-list" aria-label={label} data-testid={`ov-group-${g}`}>
              <li className="ov-group-head">
                <span>{label}</span>
                {carrying ? <StatusTag kind={g === "main" ? "ok" : "attention"}>承载中</StatusTag> : null}
              </li>
              {s.relays.filter((r) => (r.group ?? "main") === g).map(row)}
            </ul>
          );
        })}
      </div>
    );
  }
  return (
    <ul className="ov-list" data-testid="relay-sharing">
      {s.relays.map((r) => {
        const st = relayStatusView(r, s.relays);
        return (
          <li key={r.id} data-testid={`ov-relay-${r.id}`}>
            <EllipsisText text={r.name} />
            <span>
              {PROBLEM.has(st.kind) ? <StatusTag kind={st.kind}>{st.label}</StatusTag> : null}
              {r.weight > 0 ? <span className="muted">{`份额 ${shareText(r.weight)} · `}</span> : null}
              <SpeedLine sp={r.speed} />
            </span>
          </li>
        );
      })}
    </ul>
  );
}

const LINK_LOG_DOWN: Record<string, string> = { agent_unavailable: "宿主通道不可用", agent_old: "宿主代理版本过旧", not_running: "链路日志未运行" };

function TunnelCard({ d, inactive }: { d: LinkLogOverview; inactive: string[] }) {
  const sum = d.summary;
  if (!d.available || !sum) {
    return (
      <Typography.Text type="secondary" data-testid="ov-tunnels" data-state="unknown">
        状态未知 · {LINK_LOG_DOWN[d.code ?? ""] ?? d.message ?? "读不到"}
      </Typography.Text>
    );
  }
  // A self-check target removed from the rules keeps its last reading in the
  // journal: history, not a current unknown (same as 链路日志).
  const abnormal = sum.abnormal.filter((o) => isCurrent(o, inactive));
  const bad = [...abnormal, ...sum.unknown.filter((u) => isCurrent(u, inactive) && !abnormal.some((a) => a.id === u.id))];
  const history = new Set([...sum.abnormal, ...sum.unknown].filter((o) => !isCurrent(o, inactive)).map((o) => `${o.kind}|${o.id}`)).size;
  if (bad.length === 0) {
    return (
      <span data-testid="ov-tunnels" data-state="ok" className="ov-status-value">
        <StatusTag kind="ok">全部正常</StatusTag>
        <span className="ov-status-count">
          <span className="sr-only"> · </span>
          {sum.objects - history} 条
        </span>
      </span>
    );
  }
  return (
    <ul className="ov-list" data-testid="ov-tunnels" data-state="abnormal">
      {bad.slice(0, TUNNEL_ROWS).map((o) => (
        <li key={`${o.class}-${o.kind}-${o.id}`}>
          <EllipsisText text={o.label || o.id} />
          {o.stale || !abnormal.includes(o) ? (
            <StatusTag kind="unverified">未知</StatusTag>
          ) : (
            <StatusTag kind="failed" title={o.evidence}>
              {o.reason || o.state}
            </StatusTag>
          )}
        </li>
      ))}
      {bad.length > TUNNEL_ROWS ? (
        <li>
          <Link to={href("link-log")}>还有 {bad.length - TUNNEL_ROWS} 条</Link>
        </li>
      ) : null}
    </ul>
  );
}

function projectNode(n: Node) {
  return { id: n.id, name: n.name, role: n.role, managed: n.managed, has_server: !!n.server_id, has_key: !!n.public_key, external: !!n.external };
}

// During an image rollback only a missing endpoint warrants legacy reads.
// An unavailable detail service must never imply zero missing prerequisites.
async function overview(): Promise<OverviewView> {
  try {
    return await api.getOverview();
  } catch (e) {
    if (!(e instanceof api.ApiError) || e.status !== 404) throw e;
  }
  const [groups, topology, servers, creds, unlock, scope] = await Promise.all([
    api.listGroups(), api.getTopology(), api.listServers().catch(() => null), api.listCredentials().catch(() => null),
    api.getUnlockJobs().catch(() => null), api.getLinkLog().catch(() => null),
  ]);
  return {
    nodes: topology.nodes.map(projectNode), groups: groups.groups, hubs: hubsOf(groups),
    resources: servers && creds ? { servers: servers.servers.length, unready: servers.servers.filter(s => !s.ready).length, credentials: creds.credentials.length } : null,
    inactive: inactiveObjects(scope?.scope), legacyDone: unlock?.jobs.some(j => j.state === "done"),
  };
}

export default function OverviewPage() {
  const { install, status } = useStatus();
  const doc = useTopologyDoc();
  const summary = useApi(overview, []);
  const [upstream, upstreamFailed] = useCarrying();
  const remote = useApi(api.getRemoteAccessOverview, []);
  // Who is online changes: read it again every minute while the page is visible.
  useEffect(() => {
    const iv = setInterval(() => {
      if (!document.hidden) void remote.reload();
    }, 60_000);
    const back = () => {
      if (!document.hidden) void remote.reload();
    };
    document.addEventListener("visibilitychange", back);
    return () => {
      clearInterval(iv);
      document.removeEventListener("visibilitychange", back);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const tunnels = useApi(api.getLinkLogOverview, []);
  const latency = useExitLatency();
  // 测延迟 runs on the gateway: offered only while the host channel answers.
  const hostOk = !!status?.agent.ok;
  const latencies = new Map((latency.view.data?.rows ?? []).map((r) => [r.exit_id, r]));
  // The exits card shows what the hub reports: read it once if the last read is old.
  useHubAutoRead(summary.data?.hubs, () => {
    api.refreshGroupRuntime().then(
      (d: RegionGroupsView) => summary.setData(prev => prev && ({ ...prev, groups: d.groups, hubs: hubsOf(d) })),
      () => void summary.reload(),
    );
  });

  const nodes = doc.dirty && doc.topo ? doc.topo.nodes.map(projectNode) : summary.data?.nodes;
  const nodeName = (id: string) => nodes?.find(n => n.id === id)?.name ?? id;
  const resources = summary.data?.resources;
  const hasDone = status?.jobs.unlock.has_done ?? summary.data?.legacyDone;
  const managed = nodes?.filter(n => n.role !== "gateway" && n.managed) ?? null;
  const keyless = managed?.filter(n => !n.has_key) ?? null;
  const keylessUnmanaged = nodes?.filter(n => n.role !== "gateway" && !n.managed && !n.external && !n.has_key) ?? [];
  const steps: { title: string; done: Done; text: ReactNode; to: string }[] = [
    {
      title: "添加 SSH 密钥",
      done: resources ? resources.credentials > 0 : null,
      text: resources ? (resources.credentials > 0 ? `已有 ${resources.credentials} 把` : "生成或导入一把用于登录服务器") : "读不到密钥",
      to: href("keys"),
    },
    {
      title: "添加服务器",
      done: resources ? resources.servers > 0 : null,
      text: resources ? (resources.servers > 0 ? `已有 ${resources.servers} 台` : "添加中继、枢纽和出口所在的主机") : "读不到服务器",
      to: href("servers"),
    },
    {
      title: "确认主机指纹并测试连接",
      done: resources ? resources.servers > 0 && resources.unready === 0 : null,
      text: resources
        ? resources.servers === 0
          ? "添加服务器之后进行"
          : resources.unready === 0
            ? "全部就绪"
            : `${resources.unready} 台还没就绪`
        : "读不到服务器",
      to: href("servers"),
    },
    {
      title: "在拓扑里为节点选择服务器",
      done: managed ? managed.length > 0 && managed.every((n) => n.has_server) : null,
      text: managed
        ? managed.length === 0
          ? "拓扑里还没有受管的远端节点"
          : managed.every((n) => n.has_server)
            ? "每个受管节点都关联了服务器"
            : `${managed.filter((n) => !n.has_server).length} 个节点还没关联服务器`
        : "读不到拓扑",
      to: href("topology"),
    },
    {
      title: "远端节点第一次下发",
      done: keyless && managed ? managed.length > 0 && keyless.length === 0 && keylessUnmanaged.length === 0 : null,
      text: keyless
        ? managed!.length === 0
          ? "拓扑里还没有受管的远端节点"
          : keyless.length === 0 && keylessUnmanaged.length === 0
            ? "每个远端节点都有密钥"
            : [
                keyless.length > 0 ? `${keyless.length} 个远端节点还没有密钥：在「部署 → 远端节点」对它们执行「生成密钥并下发」` : "",
                keylessUnmanaged.length > 0 ? `${keylessUnmanaged.length} 个不受管的节点要在拓扑里填入公钥` : "",
              ]
                .filter(Boolean)
                .join("；") + "。之后才能安装到网关。"
        : "读不到拓扑",
      to: keyless && keyless.length === 0 && keylessUnmanaged.length > 0 ? href("topology", keylessUnmanaged[0].id) : `${href("deploy")}?section=remote`,
    },
    {
      title: "设置出口地区组",
      done: summary.data ? summary.data.groups.length > 0 : null,
      text: summary.data ? (summary.data.groups.length > 0 ? `${summary.data.groups.length} 个地区组` : "按国家或地区把出口分组") : "读不到地区组",
      to: href("exits"),
    },
    {
      title: "安装到网关",
      done: install.kind === "loading" ? null : install.kind === "in_sync",
      text:
        install.kind === "changed"
          ? install.appliedOnly
            ? "已应用，尚未安装"
            : "有改动尚未安装"
          : install.kind === "not_installed"
            ? "还没有安装过"
            : install.kind === "error"
              ? "拓扑无法编译"
              : install.kind === "in_sync"
                ? `已安装 v${install.version}`
                : install.kind === "unknown"
                  ? "无法判断是否与网关一致"
                  : "读取中",
      to: href("deploy"),
    },
    {
      title: "运行验证",
      done: hasDone ?? null,
      text: hasDone === undefined ? "读不到解锁探测记录" : hasDone ? "已跑过解锁探测" : "跑一轮解锁探测",
      to: href("unlock"),
    },
  ];
  const firstOpen = steps.findIndex((s) => s.done !== true);

  // Open steps come first (what to do now); once all are done they fold away.
  const nextSteps = (
    <>
        {doc.error ? <ApiErrorAlert error={doc.error} onRetry={() => void doc.reload()} /> : null}
        {/* Only the steps still open: finished ones add nothing to read. */}
        <ul className="ov-next">
          {steps.map((s, i) =>
            s.done === true ? null : (
              <li key={i}>
                <Link to={s.to}>{s.title}</Link>
                <span data-testid={`next-step-${i}`}>
                  {s.done === null ? <Typography.Text type="secondary">{s.text}</Typography.Text> : s.text}
                </span>
              </li>
            ),
          )}
        </ul>
    </>
  );

  return (
    <Page title="概览">
      {firstOpen === -1 ? null : steps.find((s) => s.title === "安装到网关")?.done === true ? (
        // Installed and running: the optional rest (an idle server, a first unlock probe) folds into one line.
        <Fold title="下一步" summary={`${steps.filter((s) => s.done !== true).length} 项可选`} testId="ov-next-fold">
          {nextSteps}
        </Fold>
      ) : (
        <Section title="下一步">{nextSteps}</Section>
      )}
      <div className="overview-workspace">
        <TrafficChart />
        <Tile
          title="出口"
          to={href("exits")}
          extra={
            <Space size={12}>
              {/* No latency read yet: measure from here (once; the gateway answers in seconds). */}
              {latency.view.data?.available && hostOk && !latency.view.data.rows.some((r) => r.state === "ok" || r.state === "partial") ? (
                <Button size="small" type="link" className="tile-link" loading={latency.busy} onClick={() => void latency.refresh()}>
                  测延迟
                </Button>
              ) : null}
              {latency.error ? <Typography.Text type="danger" style={{ fontSize: 12 }}>{`测延迟失败：${errorTitle(latency.error)}`}</Typography.Text> : null}
              <Link className="tile-link" to={href("exits")}>全部 →</Link>
            </Space>
          }
        >
          <TileData state={summary}>
            {(d) =>
              d.groups.length === 0 ? (
                <Typography.Text type="secondary">还没有地区组</Typography.Text>
              ) : (
                <>
                  <ul className="group-rows" aria-label="地区组">
                    {attentionFirst(d.groups).slice(0, EXIT_ROWS).map((g) => {
                      const lat = g.actual.state === "ok" && g.actual.active ? latencies.get(g.actual.active) : undefined;
                      return (
                        <li key={g.id} className="group-row" data-testid={`groups-tile-row-${g.id}`}>
                          <EllipsisLink className="group-row-name" to={href("exits", g.id)} text={groupLabel(g, d.groups)} />
                          <span className="group-row-mode muted"><ExitLatencyValue row={lat} compact /></span>
                          <span className="group-row-state">
                            <GroupActualCell g={g} nodeName={nodeName} />
                          </span>
                        </li>
                      );
                    })}
                  </ul>
                  {d.groups.length > EXIT_ROWS ? (
                    <div className="tile-more" data-testid="groups-tile-more">
                      <Link to={href("exits")}>还有 {d.groups.length - EXIT_ROWS} 个</Link>
                    </div>
                  ) : null}
                </>
              )
            }
          </TileData>
        </Tile>
      </div>
      {/* Second row on the same two columns as the first: relays under the traffic,
          the tunnels and remote access as two rows of one card under the exits. */}
      <div className={`overview-workspace ov-bottom${upstream?.sharing || upstreamFailed ? "" : " no-relay"}`}>
        {upstreamFailed ? (
          <Tile title="国内中继" to={href("exits")}><StatusTag kind="unverified">中继状态未知</StatusTag></Tile>
        ) : upstream?.sharing ? (
          <Tile title="国内中继" to={href("exits")}>
            <RelayCard s={upstream.sharing} />
          </Tile>
        ) : null}

        <Tile title="连接状态">
          <div className="ov-status">
            <div className="ov-status-row">
              <Link className="ov-status-name" to={href("link-log")}>隧道</Link>
              <TileData state={tunnels}>{(d) => (summary.data || summary.error ? <TunnelCard d={d} inactive={summary.data?.inactive ?? []} /> : <Typography.Text type="secondary">读取中…</Typography.Text>)}</TileData>
            </div>
            {remote.data?.enabled ? (
              <div className="ov-status-row">
                <Link className="ov-status-name" to={href("remote")}>远程接入</Link>
                <span data-testid="ov-remote" className="ov-status-value">
                  {remote.data.runtime?.available && !remote.error ? (
                    <>
                      <span className="ov-status-num">{`${remote.data.online_names.length} / ${remote.data.device_count} 台在线`}</span>
                      <span className="ov-status-sub">
                        {remote.data.online_names.join("、") || "暂无设备在线"}
                      </span>
                    </>
                  ) : (
                    <Tip title={remote.data.runtime?.reason}><Typography.Text type="secondary" tabIndex={0}>在线数未知</Typography.Text></Tip>
                  )}
                </span>
              </div>
            ) : null}
          </div>
        </Tile>
      </div>
    </Page>
  );
}
