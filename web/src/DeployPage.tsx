import { useIslandFact } from "./island";
import { applyDeployLinkChanges } from "./automatic_deploy";
// 部署: the operations centre. What an install would change, installing to
// this gateway (one transaction, compensated on failure), rolling back,
// pushing configuration to remote nodes over SSH, and what is installed now.
// Nothing here calls anything verified: an install proves activation and
// health checks, not routing, leak protection or unlocking.

import "./layout_c.css";
import {
  CloudUploadOutlined,
  EllipsisOutlined,
  EyeOutlined,
  KeyOutlined,
  ReloadOutlined,
  RollbackOutlined,
  SendOutlined,
} from "@ant-design/icons";
import { Alert, App as AntApp, Button, Collapse, Dropdown, Empty, Modal, Space, Tag, Typography } from "antd";
import { DeployCapsule } from "./glass/DeployCapsule";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import * as api from "./api";
import type { ApiError } from "./api";
import { SOCKS_UNRECORDED_LABEL, serverReadiness, socksStateLines } from "./status_words";
import { href, useRouter, useStatus, useTopologyDoc } from "./state";
import { endpointAccessText, endpointAccessTitle } from "./leak_status";
import { LoginHelpView, PreflightReport, loginHelpOf, normalizePreflight, preflightBlockedReason, preflightOf } from "./Preflight";
import { ErrorBoundary } from "./ErrorBoundary";
import type {
  ArtifactView,
  ApplyResult,
  HostReport,
  HostStatus,
  InstalledDiff,
  Issue,
  Node,
  NodeInstallState,
  PreflightRecord,
  ProvisionResult,
  ServerView,
  SysctlReport,
  SysctlState,
  WithdrawMode,
} from "./types";
import { DeploymentRecords, GatewayWithdraw, WithdrawDialog } from "./Withdraw";
import { DeploymentGuide, type AutoDeployControl } from "./DeploymentGuide";
import { useOptionalAutoDeployProgress } from "./AutoDeployProgress";
import { roleLabel } from "./types";
import { WSSPanel } from "./WSS";
import { type ApiState, formatAbsolute,
  DataTable,
  EllipsisLink,
  SplitStatus,
  ApiErrorAlert,
  CopyButton,
  DataView,
  Facts,
  Fold,
  IssueList,
  Link,
  Mono,
  Page,
  Section,
  StatusTag,
  TimeText,
  useAction,
  useApi,
  errorTitle,
  useConfirmDanger,
  type StatusKind,
  noteRateLimited,
  retryAfterOf,
  useCooldowns,
  Note, Tip,
} from "./ui";

// -------------------------------------------------------------- the diff ---

interface FileDiff {
  path: string;
  node: string;
  file: string;
  status: "added" | "removed" | "changed";
  lines: string[];
  plus: number;
  minus: number;
}

const NO_CHANGE = "（没有变化）";

export function parseDiff(text: string): FileDiff[] {
  if (text.trim() === NO_CHANGE || !text.trim()) return [];
  const out: FileDiff[] = [];
  let cur: FileDiff | null = null;
  for (const line of text.split("\n")) {
    const m = line.match(/^===== (.+) \((added|removed|changed)\) =====$/);
    if (m) {
      const path = m[1];
      const seg = path.split("/");
      const node = seg[0] === "nodes" && seg.length > 2 ? seg[1] : "";
      cur = { path, node, file: node ? seg.slice(2).join("/") : path, status: m[2] as FileDiff["status"], lines: [], plus: 0, minus: 0 };
      out.push(cur);
      continue;
    }
    if (!cur) continue;
    cur.lines.push(line);
    if (line.startsWith("+")) cur.plus++;
    else if (line.startsWith("-")) cur.minus++;
  }
  return out;
}

/** Changed lines with 3 lines of context; long unchanged runs collapse. */
function DiffBody({ lines }: { lines: string[] }) {
  const ctx = 3;
  const keep = lines.map((l) => l.startsWith("+") || l.startsWith("-"));
  const show = lines.map((_, i) => {
    for (let k = Math.max(0, i - ctx); k <= Math.min(lines.length - 1, i + ctx); k++) if (keep[k]) return true;
    return false;
  });
  const rows: ReactNode[] = [];
  let skipped = 0;
  lines.forEach((l, i) => {
    if (!show[i]) {
      skipped++;
      return;
    }
    if (skipped) {
      rows.push(
        <div key={`s${i}`} className="diff-skip">
          … {skipped} 行未改动
        </div>,
      );
      skipped = 0;
    }
    rows.push(
      <div key={i} className={l.startsWith("+") ? "diff-add" : l.startsWith("-") ? "diff-del" : "diff-ctx"}>
        {l || " "}
      </div>,
    );
  });
  if (skipped) rows.push(<div key="end" className="diff-skip">… {skipped} 行未改动</div>);
  return <div className="diff diff-lines">{rows}</div>;
}

const FILE_STATUS: Record<FileDiff["status"], { label: string; color: string }> = {
  added: { label: "新增", color: "green" },
  removed: { label: "删除", color: "red" },
  changed: { label: "修改", color: "blue" },
};

/** `listed`: the deployment guide below lists the nodes in order already (no second list here). */
function PendingChanges({ nodeName, listed = false }: { nodeName: (id: string) => string; listed?: boolean }) {
  const { install, status } = useStatus();
  const diff = useApi(() => api.diff(), [install.kind]);
  const files = useMemo(() => (diff.data ? parseDiff(diff.data.diff) : []), [diff.data]);
  const byNode = useMemo(() => {
    const m = new Map<string, FileDiff[]>();
    for (const f of files) m.set(f.node, [...(m.get(f.node) ?? []), f]);
    return [...m.entries()].sort(([a], [b]) => (a === "gw" ? -1 : b === "gw" ? 1 : a.localeCompare(b)));
  }, [files]);

  if (install.kind === "error") {
    const issues: Issue[] = status?.install.issues ?? [];
    const lan = issues.find((i) => i.code === "lan_interface_mismatch");
    return (
      <div data-testid="pending-changes">
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 12 }}
          message="拓扑现在无法编译，不能安装"
          description={
            <span>
              存储的拓扑带着错误（保存为草稿）。在 <Link to={href("topology")}>拓扑</Link> 或 <Link to={href("rules")}>分流规则</Link> 页改正后保存，再回来安装。
            </span>
          }
        />
        {lan ? (
          <Alert
            type="warning"
            showIcon
            style={{ marginBottom: 12 }}
            message="网关的局域网接口不一致"
            description={
              <span>
                {lan.message} 在 <Link to={href("topology", lan.node_id)}>网关节点</Link> 上改，或者在拓扑页的「网关设置」里改。
              </span>
            }
          />
        ) : null}
        <IssueList issues={issues.filter((i) => i !== lan)} />
      </div>
    );
  }

  const pending = (status?.nodes ?? []).filter(node => node.pending);
  const gatewayPending = install.kind === "changed" || install.kind === "not_installed";
  return (
    <>
      <div data-testid="pending-changes">
        {pending.length && listed ? (
          // The guide below lists them in order (it may still show the last run): their names here, in one line.
          <div style={{ color: "var(--m-text-2)" }} data-testid="pending-deploy-nodes" data-prose-exempt>{`待安装：${pending.map((n) => `${n.node_name || n.node_id}${n.reason ? `（${n.reason}）` : ""}`).join("、")}`}</div>
        ) : pending.length ? (
          <ul className="plain-list" data-testid="pending-deploy-nodes">
            {pending.map(node => <li key={node.node_id}>
              <strong>{node.node_name || node.node_id}</strong>{node.reason ? ` · ${node.reason}` : ""}
            </li>)}
          </ul>
        ) : null}
        {gatewayPending && !pending.some(node => node.role === "gateway") ? <div>网关等待安装</div> : null}
        {!pending.length && !gatewayPending ? (
          <Typography.Text type="secondary">
            {install.kind === "in_sync" && status?.nodes ? "没有待安装的改动" : "暂无可确认的待安装节点"}
          </Typography.Text>
        ) : null}
        {install.kind === "changed" && diff.data?.installed && installedCount(diff.data.installed) > 0 ? (
          <Fold title="网关待安装文件" summary={`${installedCount(diff.data.installed)} 个文件`}>
            <InstalledChanges diff={diff.data.installed} version={install.version} />
          </Fold>
        ) : null}
      </div>
      <Fold title="与上次应用快照比较" summary={diff.data ? `${files.length} 个文件` : undefined}
        extra={<Button size="small" icon={<ReloadOutlined />} loading={diff.loading} onClick={() => void diff.reload()}>重新比较</Button>}>
        <Typography.Text type="secondary">当前编译文件与上次应用快照的差异。各节点的待安装状态见上方。</Typography.Text>
        <DataView state={diff} rows={3}>
          {() => files.length === 0 ? (
            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="与上次应用快照相比没有文件变化" />
          ) : (
            <div data-testid="applied-snapshot-diff">
              <Typography.Paragraph>
                {files.length} 个文件 · {byNode.length} 个节点
              </Typography.Paragraph>
              <Collapse
                size="small"
                items={byNode.map(([node, list]) => ({
                  key: node || "_",
                  label: (
                    <Space size={6} wrap>
                      <Typography.Text strong>{node ? nodeName(node) : "其他"}</Typography.Text>
                      {node ? <span className="mono-small muted">{node}</span> : null}
                      <Typography.Text type="secondary">{list.length} 个文件</Typography.Text>
                    </Space>
                  ),
                  children: (
                    <Collapse
                      size="small"
                      ghost
                      items={list.map((f) => ({
                        key: f.path,
                        label: (
                          <Space size={6} wrap>
                            <Tag color={FILE_STATUS[f.status].color}>{FILE_STATUS[f.status].label}</Tag>
                            <span className="mono">{f.file}</span>
                            <span className="diff-count">
                              <span className="add">+{f.plus}</span> <span className="del">−{f.minus}</span>
                            </span>
                          </Space>
                        ),
                        children: <DiffBody lines={f.lines} />,
                      }))}
                    />
                  ),
                }))}
              />
            </div>
          )
        }
        </DataView>
      </Fold>
    </>
  );
}

/** Files and resources an install would change, by the installed manifest's hashes. */
function installedCount(d: InstalledDiff) {
  return (d.files_added?.length ?? 0) + (d.files_changed?.length ?? 0) + (d.files_removed?.length ?? 0);
}

function InstalledChanges({ diff, version }: { diff: InstalledDiff; version: number | null }) {
  const rows: { path: string; status: FileDiff["status"] }[] = [
    ...(diff.files_added ?? []).map((path) => ({ path, status: "added" as const })),
    ...(diff.files_changed ?? []).map((path) => ({ path, status: "changed" as const })),
    ...(diff.files_removed ?? []).map((path) => ({ path, status: "removed" as const })),
  ].sort((a, b) => a.path.localeCompare(b.path));
  const res = DIFF_LABEL.filter(([k]) => !k.startsWith("files_"))
    .map(([k, label]) => [label, (diff[k as keyof InstalledDiff] ?? []) as (string | number)[]] as const)
    .filter(([, v]) => v.length > 0);
  return (
    <div data-testid="installed-diff">
      <Typography.Paragraph>
        安装会改动网关上的 {rows.length} 个文件（与已安装的 v{version ?? "?"} 按文件哈希比较，没有逐行内容）：
      </Typography.Paragraph>
      <ul className="installed-files">
        {rows.map((r) => (
          <li key={r.path}>
            <Tag color={FILE_STATUS[r.status]?.color}>{FILE_STATUS[r.status]?.label ?? r.status}</Tag>
            <span className="mono-small">/{r.path}</span>
          </li>
        ))}
      </ul>
      {res.length > 0 ? <Facts items={res.map(([label, v]) => [label, <span key={label} className="mono-small">{v.join("  ")}</span>])} /> : null}
    </div>
  );
}

// ------------------------------------------------------------ host report ---

const DIFF_LABEL: [string, string][] = [
  ["files_added", "新增文件"],
  ["files_changed", "修改文件"],
  ["files_removed", "删除文件"],
  ["interfaces_added", "新增接口"],
  ["interfaces_removed", "删除接口"],
  ["units_added", "新增服务"],
  ["units_removed", "删除服务"],
  ["nft_tables_added", "新增 nft 表"],
  ["nft_tables_removed", "删除 nft 表"],
  ["route_tables_added", "新增路由表"],
  ["route_tables_removed", "删除路由表"],
];

const SYSCTL_STATE: Record<SysctlState, { label: string; kind: StatusKind }> = {
  in_effect: { label: "已生效", kind: "ok" },
  differs: { label: "未生效：值不同", kind: "failed" },
  missing: { label: "内核没有这个参数", kind: "failed" },
  boot_only: { label: "开机值（运行时由 forwarding.conf 打开）", kind: "neutral" },
  stale: { label: "已从文件删除，内核保留到重启", kind: "attention" },
  not_checked: { label: "没有读取内核", kind: "neutral" },
};

/**
 * The managed sysctl files after an install: what was written (the whole
 * file, every install), what the kernel has now, and lines of the previous
 * file that are gone from the file but still in the running kernel.
 */
function SysctlView({ rep }: { rep: SysctlReport }) {
  const written = rep.written ?? [];
  const count = (st: SysctlState) => written.filter((e) => e.state === st).length;
  const shown = [...written.filter((e) => e.state === "differs" || e.state === "missing"), ...(rep.removed ?? [])];
  return (
    <div style={{ marginTop: 12 }} data-testid="sysctl-report">
      <Typography.Text type="secondary">内核参数（/etc/sysctl.d/99-meridian.conf 与 /etc/meridian/forwarding.conf，每次安装整份重写）</Typography.Text>
      <div>
        {rep.checked ? (
          <Space size={6} wrap>
            <span>写入 {written.length} 项</span>
            <StatusTag kind="ok">已生效 {count("in_effect")}</StatusTag>
            {rep.problems > 0 ? <StatusTag kind="failed">未生效 {rep.problems}</StatusTag> : null}
            {count("boot_only") > 0 ? <StatusTag kind="neutral">开机值 {count("boot_only")}</StatusTag> : null}
            {(rep.removed ?? []).length > 0 ? <StatusTag kind="attention">旧文件遗留 {rep.removed!.length}</StatusTag> : null}
          </Space>
        ) : (
          <Note inline>文件已写入 {written.length} 项；没有读取运行中的内核{rep.reason ? `（${rep.reason}）` : ""}，不判断是否生效。</Note>
        )}
      </div>
      {shown.length > 0 ? (
        <ul className="ref-list" data-testid="sysctl-problems">
          {shown.map((e) => (
            <li key={`${e.state}|${e.file}|${e.key}`}>
              <span className="mono-small">{e.key}</span> <StatusTag kind={SYSCTL_STATE[e.state]?.kind ?? "neutral"}>{SYSCTL_STATE[e.state]?.label ?? e.state}</StatusTag>{" "}
              <Typography.Text type="secondary">
                {e.state === "stale" ? `旧文件写的是 ${e.want ?? "?"}，内核现在 ${e.got ?? "读不到"}` : `文件 ${e.want ?? "?"}，内核 ${e.got ?? "读不到"}`}
              </Typography.Text>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

export function HostReportView({ report, failed }: { report: HostReport; failed?: boolean }) {
  const diffs = DIFF_LABEL.map(([k, label]) => [label, (report.diff?.[k] ?? []) as (string | number)[]] as const).filter(([, v]) => v.length > 0);
  const firstFail = report.steps?.findIndex((s) => !s.ok) ?? -1;
  return (
    <div className="host-report" data-testid="host-report">
      <Space size={6} wrap style={{ marginBottom: 8 }}>
        <Typography.Text type="secondary">事务</Typography.Text>
        <Mono>{report.transaction}</Mono>
        <Typography.Text type="secondary">
          v{report.from_version} → v{report.to_version}
        </Typography.Text>
        {report.committed ? (
          <StatusTag kind="ok">已提交</StatusTag>
        ) : report.compensated ? (
          <StatusTag kind="attention">已补偿回安装前</StatusTag>
        ) : failed ? (
          <StatusTag kind="failed">未完成</StatusTag>
        ) : null}
      </Space>
      {report.steps && report.steps.length > 0 ? (
        <ol className="txn-steps" data-testid="txn-steps">
          {report.steps.map((s, i) => (
            <li key={i} className={!s.ok ? "failed" : s.skipped ? "skipped" : "ok"} data-step-status={!s.ok ? "failed" : s.skipped ? "skipped" : "ok"}>
              <StatusTag kind={!s.ok ? "failed" : s.skipped ? "neutral" : "ok"}>{!s.ok ? "失败" : s.skipped ? "跳过" : "完成"}</StatusTag>
              <span className="mono">{s.name}</span>
              {s.detail ? <div className="muted step-detail">{s.detail}</div> : null}
              {i === firstFail ? <div className="step-first-fail">从这一步开始失败</div> : null}
            </li>
          ))}
        </ol>
      ) : (
        <Typography.Text type="secondary">宿主没有返回步骤。</Typography.Text>
      )}
      {(report.warnings ?? []).map((w) => (
        <Alert key={w} type="warning" showIcon style={{ marginTop: 8 }} message={w} />
      ))}
      {report.sysctl ? <SysctlView rep={report.sysctl} /> : null}
      {diffs.length > 0 ? (
        <div style={{ marginTop: 12 }}>
          <Typography.Text type="secondary">{report.committed ? "这次改变的资源" : "这次本来要改变的资源"}</Typography.Text>
          <Facts items={diffs.map(([label, v]) => [label, <span key={label} className="mono-small">{v.join("  ")}</span>])} />
        </div>
      ) : null}
    </div>
  );
}

// ------------------------------------------------------------- install ---

interface PeerKeyProblem {
  peer: string;
  file?: string;
  problem?: string;
}

/** Where a peer without a public key is fixed: its row in 远端节点 (managed) or the topology. */
function scrollToRemote(id: string) {
  const find = () => document.querySelector(`[data-testid="remote-node-${CSS.escape(id)}"]`) as HTMLElement | null;
  const go = (row: HTMLElement | null) => {
    if (!row) return;
    row.scrollIntoView?.({ behavior: "smooth", block: "center" });
    row.classList.add("row-flash");
    window.setTimeout(() => row.classList.remove("row-flash"), 2000);
  };
  // The 远端节点 fold may be closed (its rows hidden, still in the page): open it first.
  const toggle = document.querySelector<HTMLButtonElement>('#remote .fold-toggle[aria-expanded="false"]');
  toggle?.click();
  // A phone shows the first cards only: show more until the row is there (bounded).
  let tries = 0;
  const seek = () => {
    const row = find();
    const more = document.querySelector<HTMLButtonElement>("#remote .data-cards-more");
    if (!row && more && tries++ < 20) {
      more.click();
      requestAnimationFrame(seek);
      return;
    }
    go(row ?? document.getElementById("remote"));
  };
  requestAnimationFrame(() => requestAnimationFrame(seek));
}

/**
 * Explains an install/rollback refusal or failure in operator terms. It
 * decides on the API's machine code (internal/api/server.go), never on the
 * message text.
 */
function TxnFailure({
  error,
  nodes,
  onRecover,
  recovering,
}: {
  error: ApiError;
  nodes: Node[];
  onRecover: () => void;
  recovering: boolean;
}) {
  const body = (error.body ?? {}) as { host?: HostReport | null; compensated?: boolean; peer_key_problems?: PeerKeyProblem[]; issues?: Issue[] };
  const node = (id: string) => nodes.find((n) => n.id === id);
  const pf = preflightOf(error);
  switch (error.code) {
    case "preflight_required":
    case "preflight_blocked":
    case "preflight_changed":
    case "preflight_stale":
    case "bundle_changed":
    case "node_busy":
      return (
        <div data-testid="txn-refused">
          <Alert
            type="warning"
            showIcon
            message={`没有安装：${errorTitle(error)}`}
            description={
              <span>
                网关、快照和数据目录都没有改动。{error.message ? <span className="muted">{error.message}</span> : null}
              </span>
            }
          />
          {pf ? (
            <Note>
              最新的预检结果显示在上面「安装前预检」处。
            </Note>
          ) : null}
        </div>
      );
    case "host_unavailable":
      return (
        <Alert
          type="warning"
          showIcon
          data-testid="txn-refused"
          message="没有宿主执行通道，什么都没改"
          description={
            <span>
              安装和回滚必须经由网关上的 meridian-host 启动服务。它没有运行或面板连不上它（例如面板不在网关上运行）。宿主、快照和数据目录都没有改动。
              <div className="muted">{error.message}</div>
            </span>
          }
        />
      );
    case "peer_keys_missing": {
      const peers = [...new Set((body.peer_key_problems ?? []).map((p) => p.peer))];
      return (
        <Alert
          type="warning"
          showIcon
          data-testid="txn-refused"
          message="拒绝安装：这些对端节点还没有可用的公钥"
          description={
            <div>
              <ul className="ref-list" data-testid="peer-key-list">
                {peers.map((p) => {
                  const n = node(p);
                  const remote = !!n && n.managed && n.role !== "gateway";
                  return (
                    <li key={p}>
                      <Link to={href("topology", p)}>{n?.name || p}</Link> <span className="mono-small muted">{p}</span>
                      {" — "}
                      {remote ? (
                        <Button type="link" size="small" style={{ padding: 0 }} onClick={() => scrollToRemote(p)}>
                          在下面「远端节点」里生成密钥并下发
                        </Button>
                      ) : (
                        <Link to={href("topology", p)}>在拓扑里填入它的公钥</Link>
                      )}
                    </li>
                  );
                })}
              </ul>
              受管的远端节点第一次下发时生成密钥；不受管的节点（例如专线）在拓扑里填入 44 字符的公钥。网关上没有写入任何文件。
            </div>
          }
        />
      );
    }
    case "legacy_install_refused":
      return (
        <Alert
          type="error"
          showIcon
          data-testid="txn-refused"
          message="网关上有旧版 Meridian 的安装，无法可靠接管"
          description={<span>{error.message} 需要先在网关上手动清理旧版本（见 docs/install-debian13.md 的升级说明），再回来安装。</span>}
        />
      );
    case "transaction_pending":
      return (
        <Alert
          type="error"
          showIcon
          data-testid="txn-refused"
          message="上一次宿主事务没有完成，先恢复"
          description={error.message}
          action={
            <Button danger size="small" loading={recovering} onClick={onRecover}>
              恢复
            </Button>
          }
        />
      );
    case "topology_invalid":
    case "lan_interface_mismatch":
      return (
        <Alert
          type="error"
          showIcon
          data-testid="txn-refused"
          message={error.code === "lan_interface_mismatch" ? "拒绝安装：网关的局域网接口不一致" : "拒绝安装：拓扑校验没有通过"}
          description={
            <div>
              <Typography.Paragraph style={{ marginBottom: 8 }}>
                在 <Link to={href("topology")}>拓扑</Link> 或 <Link to={href("rules")}>分流规则</Link> 页改正后保存，再回来安装。网关上没有写入任何文件。
              </Typography.Paragraph>
              <IssueList issues={(body.issues ?? []).filter((i) => i.severity === "error")} />
            </div>
          }
        />
      );
    case "nothing_to_rollback":
      return <Alert type="info" showIcon data-testid="txn-refused" message="没有上一份配置可以回滚" description={<Note>{"回滚要在至少两次安装或应用之后才有东西可回。什么都没有改。"}</Note>} />;
    case "activation_failed_compensated":
    case "activation_failed_uncompensated":
    case "commit_failed": {
      const compensated = error.code === "activation_failed_compensated";
      return (
        <Alert
          type="error"
          showIcon
          data-testid="txn-failed"
          message={
            compensated ? "失败，已补偿回事务前的状态" : error.code === "commit_failed" ? "网关已生效，但提交记录失败" : "失败，补偿也失败了"
          }
          description={
            <div>
              <Typography.Paragraph style={{ marginBottom: 8 }}>{error.message}</Typography.Paragraph>
              {compensated ? (
                <Note>网关和数据目录都回到了事务前；可以修正问题后再试。</Note>
              ) : (
                <Typography.Paragraph>
                  {error.code === "commit_failed"
                    ? "事务日志已保留，新的安装和回滚都会被拒绝；「恢复」会完成这次提交。"
                    : "宿主处于未知状态，事务日志已保留，新的安装和回滚都会被拒绝。修好原因后点「恢复」。"}
                  <Button danger size="small" style={{ marginLeft: 8 }} loading={recovering} onClick={onRecover}>
                    恢复
                  </Button>
                </Typography.Paragraph>
              )}
              {body.host ? <HostReportView report={body.host} failed /> : null}
            </div>
          }
        />
      );
    }
    default:
      return <ApiErrorAlert error={error} />;
  }
}

function InstallSection({ host, reloadHost, nodes }: { host: HostStatus | undefined; reloadHost: () => void; nodes: Node[] }) {
  const { install, status, refresh } = useStatus();
  const confirm = useConfirmDanger();
  const act = useAction();
  const { message } = AntApp.useApp();
  const [result, setResult] = useState<{ kind: "install" | "apply" | "rollback" | "recover"; res: ApplyResult | { host?: HostReport | null; mode?: string } } | null>(null);
  // A withdrawn gateway keeps only the LAN guard: a reinstall is a first
  // install again (pre-check required) and there is nothing to roll back.
  const withdrawn = !!host?.installed?.withdrawn || status?.install.state === "withdrawn";
  const installed = withdrawn ? null : host?.installed ?? null;
  const pending = status?.pending ?? host?.pending ?? null;
  const agentOK = status?.agent.ok ?? host?.agent.ok ?? false;
  const blocked = install.kind === "error";
  // The install pre-check (read-only, through meridian-host). A first
  // install needs a reviewed, fresh result without blocking findings; every
  // install re-runs it on the server right before executing.
  const [hostPf, setHostPf] = useState<{ rec?: PreflightRecord; error?: ApiError; running?: boolean } | null>(null);
  const runHostPf = () => {
    setHostPf({ running: true });
    api
      .hostPreflight()
      .then((r) => setHostPf(r?.preflight ? { rec: normalizePreflight(r.preflight) } : { error: new api.ApiError(502, { error: "预检的回答里没有预检结果" }) }))
      .catch((e: ApiError) => setHostPf({ error: e }));
  };
  const pfReason = preflightBlockedReason(hostPf?.rec);
  const pfBlocks = !!hostPf?.rec?.blocking || (!installed && !!pfReason);
  const usablePf = hostPf?.rec && !pfReason ? hostPf.rec.id : undefined;

  const after = () => {
    refresh();
    reloadHost();
  };
  const recover = () =>
    act.run(async () => {
      const r = await api.recoverHost();
      setResult({ kind: "recover", res: r });
      message.success("已处理未完成的事务");
    }, "recover").finally(after);

  const doInstall = () =>
    confirm({
      title: "安装到网关？",
      consequence:
        "把存储的拓扑编译后写入这台网关：写入 Meridian 自己的文件，经 meridian-host 重新加载并启动服务、做健康检查。任何一步失败都会把网关和数据目录补偿回安装前。远端节点不受影响。",
      okText: "安装",
      danger: false,
      onOk: () =>
        act.run(
          async () => {
            setResult(null);
            const r = await api.apply(false, true, usablePf);
            setResult({ kind: "install", res: r });
            message.success("已安装并通过健康检查");
          },
          "install",
          (e) => {
            const rec = preflightOf(e);
            if (rec) setHostPf({ rec });
          },
        ).finally(after),
    });

  const doApplyOnly = () =>
    confirm({
      title: "只写入数据目录？",
      consequence:
        "把编译结果存成数据目录里的新快照，网关上的服务、接口和防火墙一样都不动。用于没有宿主执行通道的场合（开发，或面板不在网关上）：之后可以在下面看编译结果、把快照拿去手动部署。之后能安装时，仍要点「安装到网关」才生效；顶栏会显示「已应用，尚未安装」。",
      okText: "只写入",
      danger: false,
      onOk: () =>
        act.run(async () => {
          setResult(null);
          const r = await api.apply(false, false);
          setResult({ kind: "apply", res: r });
        }, "apply").finally(after),
    });

  const mode: "runtime" | "snapshot" = installed ? "runtime" : "snapshot";
  // Older panels' status has no previous_available: assume there may be one.
  const canRollBack = status?.previous_available !== false;
  // The target is named and sent: a rollback from another tab in between is refused, not reversed.
  const target = status?.previous;
  // Version 0: an old snapshot without a version record (still confirmed against: the request carries 0).
  const targetName = target && target.version > 0 ? `v${target.version}` : "上一份";
  const targetText = target && target.version > 0 ? `v${target.version}${target.created_at ? `（${formatAbsolute(new Date(target.created_at))} 的快照）` : ""}` : "上一份快照";
  const doRollback = () =>
    confirm({
      title: mode === "runtime" ? `把网关回滚到 ${targetName}？` : "只回滚数据目录快照？",
      consequence:
        mode === "runtime"
          ? `网关上的文件、接口、服务和防火墙表恢复到 ${targetText}，数据目录快照一起交换；当前版本新加的资源会被移除。失败会补偿。再回滚一次会换回来。只回滚这台网关，远端节点不变。`
          : "只交换数据目录里的两份快照，网关上什么都不动。只在网关上还没有安装 Meridian 时可用。",
      okText: "回滚",
      onOk: () =>
        act.run(async () => {
          setResult(null);
          // Always sent (0: an old snapshot without a version record, checked as the version the lock gives it).
          const r = await api.rollback(mode, target?.version);
          setResult({ kind: "rollback", res: r });
          message.success("已回滚");
        }, "rollback").finally(after),
    });

  const report = result && result.res && typeof result.res === "object" && "host" in result.res ? result.res.host ?? null : null;

  return (
    <>
      <Section title="安装到本机">
        {pending ? (
          <Alert
            type="error"
            showIcon
            style={{ marginBottom: 12 }}
            data-testid="pending-txn"
            message={`有未完成的宿主事务 ${pending.id}（${pending.kind}，阶段 ${pending.phase}）`}
            description={
              <span>
                {pending.error ? <div>{pending.error}</div> : null}
                在恢复之前不会接受新的安装或回滚。「恢复」会完成已经生效的提交，或者把网关补偿回事务前的状态。
              </span>
            }
            action={
              <Button danger loading={act.busy === "recover"} onClick={() => void recover()}>
                恢复
              </Button>
            }
          />
        ) : null}
        {!agentOK ? (
          <Alert
            type="warning"
            showIcon
            style={{ marginBottom: 12 }}
            message="宿主执行通道不可用，现在不能安装"
            description={status?.agent.error || "面板连不上网关上的 meridian-host。安装必须经由它启动服务；在它恢复之前，安装会被拒绝且什么都不改。"}
          />
        ) : null}
        <div className="install-row">
          <div>
            <Note>
              写入 Meridian 的文件，经 meridian-host 启动服务并做健康检查，失败自动补偿回安装前。成功不代表分流、防泄露或解锁已验证（看顶栏的防泄露状态，或去「解锁」页确认）。
            </Note>
            {(() => {
              const ea = (status as unknown as Record<string, unknown> | null)?.endpoint_access;
              const text = endpointAccessText(ea);
              return text ? (
                <Tip title={endpointAccessTitle(ea)}>
                  <p className="endpoint-access" data-testid="deploy-endpoint-access" tabIndex={0}>
                    <span className="status-text">局域网到隧道端点：{text}</span>
                  </p>
                </Tip>
              ) : null;
            })()}
          </div>
          <Space wrap>
            <Button disabled={!agentOK || !!pending} loading={!!hostPf?.running} onClick={runHostPf} data-testid="host-preflight-run">
              安装前预检
            </Button>
            <Tip title={agentOK && pfBlocks ? pfReason ?? "预检有阻断项" : undefined}>
              <Button
                type="primary"
                icon={<CloudUploadOutlined />}
                disabled={blocked || !!pending || !agentOK || install.kind === "in_sync" || pfBlocks}
                loading={act.busy === "install"}
                onClick={doInstall}
              >
                安装到网关
              </Button>
            </Tip>
            {!agentOK ? (
              <Tip title="没有宿主执行通道时可用：只把编译结果存成快照，不碰网关">
                <Button disabled={blocked || !!pending} loading={act.busy === "apply"} onClick={doApplyOnly} data-testid="apply-only">
                  只写入数据目录
                </Button>
              </Tip>
            ) : null}
          </Space>
        </div>
        {!agentOK ? (
          <Note>
            「只写入数据目录」：没有宿主执行通道时（开发，或面板不在网关上）把编译结果存成快照，不安装、不改网关。有宿主执行通道时不提供，直接安装即可。
          </Note>
        ) : null}
        {agentOK && pfBlocks ? (
          <Typography.Paragraph type="warning" style={{ marginTop: 8, marginBottom: 0 }} data-testid="install-preflight-reason">
            {!installed && !hostPf?.rec ? "第一次安装到网关前，先点「安装前预检」看清要做什么、和网关上已有的服务有没有冲突。" : pfReason ?? "预检有阻断项"}
          </Typography.Paragraph>
        ) : null}
        {hostPf?.error ? (
          <div style={{ marginTop: 12 }}>
            <ApiErrorAlert error={hostPf.error} />
          </div>
        ) : null}
        {hostPf?.rec ? (
          <div style={{ marginTop: 12 }} data-testid="host-preflight">
            <ErrorBoundary testId="host-preflight-error">
              <PreflightReport rec={hostPf.rec} />
            </ErrorBoundary>
          </div>
        ) : null}
        {install.kind === "in_sync" ? (
          <Note>
            网关上的 v{install.version} 和存储的拓扑一致，没有需要安装的。
          </Note>
        ) : null}
        {act.error ? (
          <div style={{ marginTop: 12 }}>
            <ErrorBoundary>
              <TxnFailure error={act.error} nodes={nodes} onRecover={() => void recover()} recovering={act.busy === "recover"} />
            </ErrorBoundary>
          </div>
        ) : null}
        {result ? (
          <div style={{ marginTop: 12 }} data-testid="txn-result">
            <Alert
              type="success"
              showIcon
              message={
                result.kind === "install"
                  ? "已安装：服务已启动，健康检查通过"
                  : result.kind === "apply"
                    ? `已写入数据目录（${(result.res as ApplyResult).wrote?.length ?? 0} 个文件），网关未改变`
                    : result.kind === "rollback"
                      ? (result.res as { mode?: string }).mode === "runtime"
                        ? "已回滚：网关和数据目录恢复到上一份"
                        : "已回滚数据目录快照，网关未改变"
                      : "事务已处理"
              }
              description={<Note>{result.kind === "install" ? "这不代表分流、防泄露或解锁已经验证。" : undefined}</Note>}
              style={{ marginBottom: report ? 12 : 0 }}
            />
            {report ? (
              <ErrorBoundary>
                <HostReportView report={report} />
              </ErrorBoundary>
            ) : null}
          </div>
        ) : null}
      </Section>

      <Section title="版本">
        <ul className="version-list" data-testid="version-list">
          {installed ? (
            <li className="version-row" data-testid="version-current">
              <span className="mono">v{installed.version}</span>
              <TimeText value={installed.created_at} />
              <span className="version-summary">{installed.files} 个文件</span>
              <StatusTag kind="ok">当前</StatusTag>
            </li>
          ) : null}
          {withdrawn || !canRollBack ? null : (
            <li className="version-row" data-testid="version-previous">
              <span className="mono">{status?.previous && status.previous.version > 0 ? `v${status.previous.version}` : "上一份"}</span>
              {status?.previous?.created_at ? <span className="muted">快照于 <TimeText value={status.previous.created_at} /></span> : <span className="muted">—</span>}
              <span className="version-summary">{installed ? "只回滚这台网关（网关与数据目录），远端节点不变" : "数据目录快照"}</span>
              <Button
                size="small"
                icon={<RollbackOutlined />}
                danger
                // Not before the status names the target (the request carries it).
                // The status must name the target (absent while another rollback swaps the snapshots: refresh).
                disabled={!!pending || !status || !status.previous || (installed ? !agentOK : false)}
                loading={act.busy === "rollback"}
                onClick={doRollback}
                data-testid="rollback"
              >
                回滚
              </Button>
            </li>
          )}
        </ul>
      </Section>
    </>
  );
}

// ---------------------------------------------------------- remote nodes ---

type RemoteMode = "push" | "rotate";

/** Preflight findings that have a panel-driven recovery (withdraw script modes). */
const RECOVERY: Record<string, { mode: WithdrawMode; label: string }> = {
  previous_run_incomplete: { mode: "journal", label: "恢复中断的下发" },
  legacy_install: { mode: "legacy", label: "旧版清理（先列清单再确认）" },
  withdraw_incomplete: { mode: "manifest", label: "继续撤回" },
};

const NODE_STATE: Record<string, { kind: StatusKind; label: string }> = {
  in_sync: { kind: "ok", label: "已是最新" },
  changed: { kind: "pending", label: "有待下发的变更" },
  not_installed: { kind: "neutral", label: "未安装" },
  unknown: { kind: "attention", label: "状态不明" },
  target_changed: { kind: "attention", label: "服务器变了" },
};

/**
 * One node's own install state: compared with what was last installed on
 * that node (never with the gateway's snapshot or another node's install).
 */
export function NodeInstallTag({ st }: { st: NodeInstallState | undefined }) {
  if (!st) return <Typography.Text type="secondary">—</Typography.Text>;
  const v = NODE_STATE[st.state] ?? { kind: "neutral" as StatusKind, label: st.state };
  const lines = [
    st.reason,
    st.installed_at ? `上次成功安装：${formatAbsolute(new Date(st.installed_at))}` : "",
    st.installed_target ? `装到：${st.installed_target.address}:${st.installed_target.port}（${st.installed_target.fingerprint}）` : "",
    st.verify
      ? `核对服务器上的记录（${st.verify.source === "post_install" ? "装完后" : "预检时"}）：${st.verify.state === "verified" ? "一致" : st.verify.state === "mismatch" ? "不一致" : "没读到"}${st.verify.detail ? "，" + st.verify.detail : ""}`
      : "",
    st.last_outcome && st.last_outcome !== "installed" ? `最近一次下发：${OUTCOME_TEXT[st.last_outcome] ?? st.last_outcome}${st.evidence === "host_journal" ? "（来自服务器 journal）" : ""}` : "",
    // A carrier of external SOCKS exits: the credential versions, and what
    // an install from before versions were recorded cannot prove.
    ...socksStateLines(st),
  ].filter(Boolean);
  // In sync by content, but which version of a SOCKS credential is on the
  // node was never recorded: said next to the state, not counted as pending.
  const unrecorded = st.state === "in_sync" && (st.socks_unrecorded?.length ?? 0) > 0;
  return (
    <Tip title={lines.length ? <div>{lines.map((l, i) => <div key={i}>{l}</div>)}</div> : undefined}>
      <span data-testid={`node-state-${st.node_id}`}>
        <StatusTag kind={v.kind}>{v.label}</StatusTag>
        {st.verify?.state === "mismatch" ? <StatusTag kind="attention">记录不一致</StatusTag> : null}
        {unrecorded ? <StatusTag kind="unverified">{SOCKS_UNRECORDED_LABEL}</StatusTag> : null}
      </span>
    </Tip>
  );
}

const OUTCOME_TEXT: Record<string, string> = {
  installed: "已安装",
  refused: "被服务器上的复核拒绝，没有改动",
  compensated: "失败并已补偿",
  left_behind: "失败，补偿有残留",
  unknown: "结果不明",
};

function RemoteNodes({ nodes, servers, onWithdrawn, summary, open, openSignal }: { nodes: Node[]; servers: ServerView[] | undefined; onWithdrawn: () => void; summary?: ReactNode; open?: boolean; openSignal?: number }) {
  const doc = useTopologyDoc();
  const [wd, setWd] = useState<{ node: Node; mode: WithdrawMode } | null>(null);
  const { markApplyRequired, status, refresh } = useStatus();
  const nodeState = (id: string) => status?.nodes?.find((x) => x.node_id === id);
  const act = useAction();
  const [out, setOut] = useState<{ node: Node; title: string; res?: ProvisionResult; error?: ApiError } | null>(null);
  // The preflight dialog: every real run starts here. It shows the target,
  // the planned changes and the findings; execution is possible only with
  // a fresh result without blocking findings.
  const [pf, setPf] = useState<{ node: Node; mode: RemoteMode; rec?: PreflightRecord; error?: ApiError; running: boolean } | null>(null);
  const server = (n: Node) => servers?.find((s) => s.id === n.server_id);
  // Servers that refused the panel's source address: their buttons stay
  // disabled for the retry_after the panel was given.
  const cooldownOf = useCooldowns();

  const runPreflight = (n: Node, mode: RemoteMode) => {
    setPf({ node: n, mode, running: true });
    api
      .provisionPreflight(n.id)
      .then((r) => setPf((p) => (p && p.node.id === n.id ? { ...p, rec: r?.preflight ? normalizePreflight(r.preflight) : undefined, error: undefined, running: false } : p)))
      .catch((e: ApiError) => {
        noteRateLimited(n.server_id, retryAfterOf(e));
        setPf((p) => (p && p.node.id === n.id ? { ...p, rec: undefined, error: e, running: false } : p));
      });
  };

  const execute = () => {
    if (!pf?.rec) return;
    const { node: n, mode, rec } = pf;
    void act.run(
      async () => {
        const res = await api.provision(n.id, { dryRun: false, generateKeys: mode === "rotate", preflightId: rec.id });
        setPf(null);
        refresh();
        setOut({ node: n, title: mode === "rotate" ? "已生成密钥并下发" : "已下发", res });
        if (mode === "rotate" && typeof res.public_key === "string" && res.public_key) {
          const pub = res.public_key;
          doc.applyServerChange((t) => ({ ...t, nodes: t.nodes.map((x) => (x.id === n.id ? { ...x, public_key: pub } : x)) }));
          markApplyRequired();
        }
      },
      `${mode}:${n.id}`,
      (e) => {
        noteRateLimited(n.server_id, retryAfterOf(e));
        const fresh = preflightOf(e);
        if (fresh) {
          // Refused before anything ran: show the new result in the dialog.
          setPf((p) => (p ? { ...p, rec: fresh, error: e } : p));
          return;
        }
        setPf(null);
        refresh();
        setOut({ node: n, title: "下发失败", error: e });
      },
    );
  };

  const preview = (n: Node) =>
    act.run(
      async () => {
        const res = await api.provision(n.id, { dryRun: true });
        setOut({ node: n, title: "预览脚本（没有连接服务器）", res });
      },
      `preview:${n.id}`,
      (e) => setOut({ node: n, title: "预览失败", error: e }),
    );

  const keyless = nodes.filter((n) => !n.public_key);

  if (nodes.length === 0)
    return (
      <Fold title="远端节点" id="remote" summary="没有" defaultOpen={open} openSignal={openSignal}>
        <Typography.Text>拓扑里没有需要下发的远端节点。</Typography.Text>
      </Fold>
    );

  const pfReason = pf && !pf.running ? preflightBlockedReason(pf.rec) : null;
  const sv = pf ? server(pf.node) : undefined;
  const first = pf ? !pf.node.public_key : false;
  const execLabel = !pf ? "" : pf.mode === "push" ? "下发" : first ? "生成密钥并下发" : "生成新密钥并下发";
  const outBody = (out?.error?.body ?? {}) as { output?: string; leftovers?: string[]; kept?: string[]; outcome?: string; evidence?: string };

  return (
    <Fold title="远端节点" id="remote" summary={summary} defaultOpen={open} openSignal={openSignal}>
      <Note>
        批量处理用页面右上角的「自动部署」。单独处理时先「生成密钥并下发」到远端节点，再「安装到网关」：网关配置要用各对端公钥；改了拓扑也先下发再安装，否则可切换地区组的名字在出口更新前解析不了。
      </Note>
      {keyless.length > 0 ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          data-testid="keyless-nodes"
          message={`${keyless.length} 个节点还没有密钥，还没有第一次下发：${keyless
            .slice(0, 5)
            .map((n) => n.name || n.id)
            .join("、")}${keyless.length > 5 ? ` 等 ${keyless.length} 个` : ""}`}
          description="在它们那一行点「生成密钥并下发」。服务器要先在「服务器」页确认指纹并测试连接。"
        />
      ) : null}
      <Note>{"「下发」先做只读预检，有阻断项就不能执行；确认后才会真的在服务器上执行，执行前面板还会再预检一次。"}{" "}
        「预览脚本」不连接服务器，密钥显示为占位符。预检列出要做的变更和与服务器上已有服务的冲突。「生成密钥并下发」也一样先预检。
      </Note>
      <DataTable<Node>
        rowKey="id"
        dataSource={nodes}
        pageSize={50}
        size="middle"
        onRow={(n) => ({ "data-testid": `remote-node-${n.id}` }) as React.HTMLAttributes<HTMLElement>}
        columns={[
          {
            title: "节点",
            kind: "flex",
            width: 170,
            render: (_, n) => (
              <span className="inline-status">
                <EllipsisLink to={href("topology", n.id)} text={n.name || n.id} />
                <span className="muted">{roleLabel[n.role]}</span>
              </span>
            ),
          },
          {
            title: "服务器",
            kind: "flex",
            width: 190,
            render: (_, n) => {
              const sv = server(n);
              if (!n.server_id) return <StatusTag kind="attention">未选服务器</StatusTag>;
              if (!sv) return servers ? <StatusTag kind="failed">服务器不存在</StatusTag> : <Typography.Text type="secondary">…</Typography.Text>;
              const r = serverReadiness(sv);
              return (
                <span className="inline-status">
                  <EllipsisLink to={href("servers", sv.id)} text={sv.name} />
                  <StatusTag kind={r.kind}>{r.label}</StatusTag>
                </span>
              );
            },
          },
          {
            title: "安装状态",
            kind: "flex",
            width: 150,
            render: (_, n) => <NodeInstallTag st={nodeState(n.id)} />,
          },
          {
            title: "密钥",
            kind: "fixed",
            width: 132,
            render: (_, n) =>
              n.public_key ? (
                <Tip title={n.public_key}>
                  <span className="state-word" tabIndex={0}>已有</span>
                </Tip>
              ) : (
                <span data-testid={`keyless-${n.id}`}>
                  <SplitStatus kind="attention" label="还没有 · 第一次下发" detail="hidden" title="还没有密钥：第一次下发时生成" />
                </span>
              ),
          },
          {
            title: "操作",
            kind: "actions",
            width: 180,
            render: (_, n) => {
              const sv = server(n);
              const ready = !!sv?.ready;
              const notReady = !n.server_id ? "节点还没有选择服务器" : !sv ? "服务器不存在" : !ready ? "服务器还没就绪：先确认指纹并测试连接" : undefined;
              const first = !n.public_key;
              const more = [
                { key: "preview", icon: <EyeOutlined />, label: "预览脚本（不连接服务器）" },
                ...(first ? [] : [{ key: "rotate", icon: <KeyOutlined />, label: "生成新密钥并下发…", danger: true, disabled: !ready }]),
              ];
              return (
                <Space size={4} className="table-actions">
                  <Tip title={cooldownOf(n.server_id) > 0 ? `服务器暂时拒绝面板的来源地址（限速）：${cooldownOf(n.server_id)} 秒后再试` : notReady}>
                    {first ? (
                      <Button type="primary" size="small" icon={<KeyOutlined />} disabled={!ready || cooldownOf(n.server_id) > 0} loading={pf?.node.id === n.id && pf.running} onClick={() => runPreflight(n, "rotate")}>
                        生成密钥并下发
                      </Button>
                    ) : (
                      <Button size="small" icon={<SendOutlined />} disabled={!ready || cooldownOf(n.server_id) > 0} loading={pf?.node.id === n.id && pf.running && pf.mode === "push"} onClick={() => runPreflight(n, "push")}>
                        下发
                      </Button>
                    )}
                  </Tip>
                  {/* A disabled button cannot be tapped for its tooltip: the reason in words, beside it. */}
                  {cooldownOf(n.server_id) > 0 ? (
                    <span className="muted table-action-why">{`限速，${cooldownOf(n.server_id)} 秒后再试`}</span>
                  ) : !ready && notReady ? (
                    <span className="muted table-action-why">{notReady}</span>
                  ) : null}
                  <Dropdown
                    trigger={["click"]}
                    menu={{
                      items: more,
                      onClick: ({ key }) => (key === "preview" ? void preview(n) : runPreflight(n, "rotate")),
                    }}
                  >
                    <Button size="small" icon={<EllipsisOutlined />} aria-label={`${n.name || n.id} 的更多操作`} loading={act.busy === `preview:${n.id}`} />
                  </Dropdown>
                </Space>
              );
            },
          },
        ]}
      />
      <Modal
        open={!!pf}
        title={pf ? `${pf.node.name || pf.node.id} · 下发前预检` : ""}
        width={900}
        onCancel={() => setPf(null)}
        destroyOnHidden
        footer={
          pf ? (
            <Space wrap style={{ justifyContent: "flex-end", width: "100%" }}>
              {pfReason ? (
                <Typography.Text type="danger" data-testid="preflight-disabled-reason">
                  {pfReason}
                </Typography.Text>
              ) : null}
              <Button onClick={() => setPf(null)}>取消</Button>
              <Button
                onClick={() => runPreflight(pf.node, pf.mode)}
                loading={pf.running}
                disabled={!!act.busy || cooldownOf(pf.node.server_id) > 0}
                data-testid="preflight-rerun"
              >
                {cooldownOf(pf.node.server_id) > 0 ? `${cooldownOf(pf.node.server_id)} 秒后可重新预检` : "重新预检"}
              </Button>
              <Button
                type="primary"
                danger={pf.mode === "rotate" && !first}
                disabled={pf.running || !!pfReason || cooldownOf(pf.node.server_id) > 0}
                loading={act.busy === `${pf.mode}:${pf.node.id}`}
                onClick={execute}
                data-testid="preflight-execute"
              >
                {execLabel}
              </Button>
            </Space>
          ) : null
        }
      >
        {pf ? (
          <>
            <Note>
              {pf.mode === "push"
                ? `用节点已有的密钥生成配置，经 SSH 登录 ${sv ? `${sv.name}（${sv.address}）` : "它的服务器"} 执行：写入 Meridian 的文件并重启它的服务。`
                : first
                  ? `生成这个节点的 WireGuard 密钥（私钥只保存在面板里），然后经 SSH 在 ${sv ? `${sv.name}（${sv.address}）` : "它的服务器"} 上执行：写入 Meridian 的文件并启动它的服务。`
                  : "这会轮换这个节点的 WireGuard 私钥：旧密钥立即作废，在网关重新安装、相邻节点重新下发之前，经过这个节点的隧道会断开。只在怀疑私钥泄露时使用。"}
              失败时脚本会补偿（撤掉这次新建的、恢复被替换的），撤不掉的会逐项列出。
            </Note>
            {pf.running && !pf.rec ? (
              <Typography.Paragraph data-testid="preflight-running">正在预检（只读，不改动服务器）…</Typography.Paragraph>
            ) : null}
            {pf.error ? (
              <ApiErrorAlert error={pf.error}>
                {loginHelpOf(pf.error) ? <LoginHelpView help={loginHelpOf(pf.error)!} /> : null}
                {pf.error.code === "deployed_elsewhere" ? (
                  <div data-testid="deployed-elsewhere">
                    这个节点之前装在另一台服务器上，还没有撤回。先在下面「部署记录与撤回」里撤回那台服务器上的安装（服务器确实已不存在时选「放弃」），再装到新服务器。
                  </div>
                ) : null}
              </ApiErrorAlert>
            ) : null}
            {pf.rec
              ? (() => {
                  const fixes = [...new Set(pf.rec.findings.map((f) => f.code))].filter((c) => RECOVERY[c]);
                  return fixes.length > 0 ? (
                    <Alert
                      type="warning"
                      showIcon
                      style={{ marginBottom: 12 }}
                      data-testid="preflight-recovery"
                      message="面板可以处理这个阻断项"
                      description={
                        <Space wrap>
                          {fixes.map((c) => (
                            <Button key={c} size="small" onClick={() => setWd({ node: pf.node, mode: RECOVERY[c].mode })}>
                              {RECOVERY[c].label}
                            </Button>
                          ))}
                        </Space>
                      }
                    />
                  ) : null;
                })()
              : null}
            {pf.rec ? (
              <ErrorBoundary>
                <PreflightReport rec={pf.rec} />
              </ErrorBoundary>
            ) : null}
          </>
        ) : null}
      </Modal>
      {wd ? (
        <WithdrawDialog
          nodeId={wd.node.id}
          nodeName={wd.node.name}
          mode={wd.mode}
          onClose={() => {
            setWd(null);
            onWithdrawn();
          }}
          onDone={() => onWithdrawn()}
        />
      ) : null}
      <Modal
        open={!!out}
        title={out ? `${out.node.name} · ${out.title}` : ""}
        width={860}
        onCancel={() => setOut(null)}
        footer={<Button onClick={() => setOut(null)}>关闭</Button>}
        destroyOnHidden
      >
        {out?.error ? (
          <>
            <ApiErrorAlert error={out.error}>{loginHelpOf(out.error) ? <LoginHelpView help={loginHelpOf(out.error)!} /> : null}</ApiErrorAlert>
            {outBody.outcome === "compensated" ? (
              <Alert
                type="info"
                showIcon
                style={{ marginBottom: 12 }}
                data-testid="provision-compensated"
                message="失败并已补偿"
                description={<Note>{outBody.evidence === "host_journal"
                    ? "面板没有收到脚本的补偿标记；这个结论来自脚本结束后在同一登录里读取的服务器 journal（这次运行的状态是已补偿）。服务器回到了这次下发之前的状态。"
                    : "服务器回到了这次下发之前的状态。"}</Note>}
              />
            ) : null}
            {outBody.outcome === "unknown" ? (
              <Alert type="warning" showIcon style={{ marginBottom: 12 }} data-testid="provision-unknown" message="结果不明，不当作成功" description="重新预检会显示服务器上这次下发的 journal 状态。" />
            ) : null}
            {outBody.leftovers && outBody.leftovers.length > 0 ? (
              <Alert
                type="error"
                showIcon
                style={{ marginBottom: 12 }}
                data-testid="provision-leftovers"
                message="留在服务器上、没有撤掉的东西"
                description={
                  <ul style={{ margin: 0, paddingLeft: 18 }}>
                    {outBody.leftovers.map((l) => (
                      <li key={l} className="mono-small">
                        {l}
                      </li>
                    ))}
                  </ul>
                }
              />
            ) : null}
            {outBody.kept && outBody.kept.length > 0 ? (
              <Alert
                type="info"
                showIcon
                style={{ marginBottom: 12 }}
                data-testid="provision-kept"
                message="按设计保留的（不会自动卸载）"
                description={
                  <ul style={{ margin: 0, paddingLeft: 18 }}>
                    {outBody.kept.map((l) => (
                      <li key={l} className="mono-small">
                        {l}
                      </li>
                    ))}
                  </ul>
                }
              />
            ) : null}
            {typeof outBody.output === "string" && outBody.output ? <pre className="diff">{outBody.output}</pre> : null}
          </>
        ) : out?.res ? (
          <>
            {out.res.dry_run ? (
              <Alert type="info" showIcon style={{ marginBottom: 12 }} message="这是预览：私钥是占位符，复制到服务器上执行会被拒绝。" />
            ) : (
              <Alert
                type="success"
                showIcon
                style={{ marginBottom: 12 }}
                message="脚本已在服务器上执行完毕"
                description={<Note>{"这只说明脚本跑完了；隧道是否通、流量是否正确要在网关安装后再看健康状态。"}</Note>}
              />
            )}
            {out.res.script ? (
              <>
                <Space style={{ marginBottom: 8 }}>
                  <CopyButton text={String(out.res.script)} label="复制脚本" />
                </Space>
                <pre className="diff">{String(out.res.script)}</pre>
              </>
            ) : null}
            {typeof out.res.output === "string" ? <pre className="diff">{out.res.output || "（没有输出）"}</pre> : null}
          </>
        ) : null}
      </Modal>
    </Fold>
  );
}

// ---------------------------------------------------------- installed now ---

/** The binaries the panel delivers itself: pinned version and digest per
 * architecture, and whether the panel holds a verified copy. */
/** A pinned binary without a verified copy blocks preflights: said at the top of 部署, not inside a fold. */
function ArtifactsMissing({ arts }: { arts: ApiState<{ artifacts: ArtifactView[] }> }) {
  const missing = (arts.data?.artifacts ?? []).filter((a) => !a.available);
  if (missing.length === 0) return null;
  return (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 8 }}
          data-testid="artifacts-missing"
          message={`${missing.length} 个二进制没有可用的已校验副本：需要它们的节点会在预检里被阻断`}
          description={missing.map((a) => `${a.name} ${a.version}（${a.arch}）：${a.error ?? "不可用"}`).join("；")}
        />
  );
}

function ArtifactsCard({ arts }: { arts: ApiState<{ artifacts: ArtifactView[] }> }) {
  const list = arts.data?.artifacts ?? [];
  const versions = [...new Map(list.map((a) => [a.name, `${a.name} ${a.version}`])).values()].join("、");
  return (
    <Section title="面板下发的二进制">
      <DataView state={arts} rows={2}>
        {() => (
          <Collapse
            size="small"
            items={[
              {
                key: "list",
                label: versions ? `固定版本：${versions}` : "固定版本",
                children: (
                  <DataTable
                    size="small"
                    rowKey={(a) => `${a.name}-${a.arch}`}
                    dataSource={list}
                    data-testid="artifacts-table"
                    columns={[
                      { title: "名称", dataIndex: "name", kind: "fixed", width: 110 },
                      { title: "版本", dataIndex: "version", kind: "ellipsis", width: 100 },
                      { title: "架构", dataIndex: "arch", kind: "fixed", width: 90 },
                      { title: "SHA-256", dataIndex: "sha256", kind: "ellipsis", width: 180, mono: true },
                      { title: "主机路径", dataIndex: "host_path", kind: "ellipsis", width: 220, mono: true },
                      {
                        title: "面板副本",
                        kind: "fixed",
                        width: 100,
                        dataIndex: "available",
                        render: (v: boolean, a) => (v ? <StatusTag kind="ok">已校验</StatusTag> : <StatusTag kind="failed" title={a.error}>不可用</StatusTag>),
                      },
                    ]}
                  />
                ),
              },
            ]}
          />
        )}
      </DataView>
    </Section>
  );
}

function CurrentInstall({ host }: { host: HostStatus }) {
  const { status } = useStatus();
  const m = host.installed;
  return (
    <>
      <Facts
      items={[
        [
          "宿主执行通道",
          host.agent.ok ? <StatusTag kind="ok">可用</StatusTag> : <StatusTag kind="attention" title={host.agent.error}>不可用</StatusTag>,
        ],
        ...(!host.agent.ok && host.agent.error ? ([["原因", <span key="e" className="muted">{host.agent.error}</span>]] as [ReactNode, ReactNode][]) : []),
        [
          "已安装",
          m ? (
            <Space key="v" size={6} wrap>
              <span className="mono">v{m.version}</span>
              <TimeText value={m.created_at} />
              {m.origin === "legacy" ? <StatusTag kind="attention">从旧版本接管</StatusTag> : null}
              {m.withdrawn ? <StatusTag kind="attention">已撤回：只保留局域网兜底表</StatusTag> : null}
            </Space>
          ) : (
            <StatusTag kind="neutral">未安装</StatusTag>
          ),
        ],
        [
          "与存储的拓扑",
          !status ? (
            "—"
          ) : status.install.state === "in_sync" ? (
            <StatusTag kind="ok">一致</StatusTag>
          ) : status.install.state === "changed" ? (
            <StatusTag kind="pending">{status.install.applied_matches ? "已应用，尚未安装" : "有改动尚未安装"}</StatusTag>
          ) : status.install.state === "invalid" ? (
            <StatusTag kind="attention">拓扑无法编译</StatusTag>
          ) : status.install.state === "unknown" ? (
            <StatusTag kind="unverified">无法判断</StatusTag>
          ) : status.install.state === "withdrawn" ? (
            <StatusTag kind="neutral">网关已撤回</StatusTag>
          ) : (
            <StatusTag kind="neutral">网关上未安装</StatusTag>
          ),
        ],
        [
          "未完成的事务",
          host.pending ? (
            <StatusTag kind="failed" title={host.pending.error}>
              {host.pending.id} · {host.pending.phase}
            </StatusTag>
          ) : (
            "无"
          ),
        ],
      ]}
      />
      {m ? (
        <details className="lc-more" data-testid="current-install-resources">
          <summary>受管资源（{m.files} 个文件）</summary>
          <Facts
            items={[
              ["接口", <span key="i" className="mono-small">{(m.interfaces ?? []).join("  ") || "—"}</span>],
              ["服务", <span key="u" className="mono-small">{(m.units ?? []).join("  ") || "—"}</span>],
              ["nft 表", <span key="n" className="mono-small">{(m.nft_tables ?? []).join("  ") || "—"}</span>],
              ["路由表", <span key="r" className="mono-small">{(m.route_tables ?? []).join("  ") || "—"}</span>],
              ["DNS", m.dns ? "由 Meridian 管理" : "不管理"],
            ]}
          />
        </details>
      ) : null}
    </>
  );
}

// ------------------------------------------------------------------ page ---

/** One status card at the top of 部署; a click opens the part it sums up. */
function StatCard({ label, children, to, testId }: { label: string; children: ReactNode; to: string; testId: string }) {
  return (
    <div className="deploy-stat" data-testid={testId}>
      <Link to={to} className="deploy-stat-label">{label}</Link>
      <span className="deploy-stat-value">{children}</span>
    </div>
  );
}

function GatewayStat() {
  const { install } = useStatus();
  switch (install.kind) {
    case "in_sync":
      return <span className="deploy-stat-ok">已同步</span>;
    case "changed":
      return <span className="deploy-stat-pending">{install.version != null ? `v${install.version} → ` : ""}{install.appliedOnly ? "已应用，未安装" : "有改动待安装"}</span>;
    case "not_installed":
      return <span className="deploy-stat-pending">还没有安装</span>;
    case "error":
      return <span className="deploy-stat-bad">拓扑无法编译</span>;
    case "loading":
      return <Typography.Text type="secondary">读取中</Typography.Text>;
    default:
      return <Typography.Text type="secondary">无法判断</Typography.Text>;
  }
}

export default function DeployPage() {
  const doc = useTopologyDoc();
  const { route, navigate } = useRouter();
  const section = route.query.get("section");
  // Every link to a part (a card, a deep link, the same one again) opens its fold, then scrolls to it.
  const [signal, setSignal] = useState(0);
  useEffect(() => {
    setSignal((n) => n + 1);
    if (section === "remote" || section === "deployments" || section === "guide" || section === "gateway-install" || section === "wss" || section === "pending") {
      const t = window.setTimeout(() => document.getElementById(section)?.scrollIntoView?.({ behavior: "smooth" }), 200);
      return () => window.clearTimeout(t);
    }
  }, [route.query]); // a new object on every navigation, the same address included
  const host = useApi(() => api.hostStatus(), []);
  const deployments = useApi(() => api.getDeployments(), []);
  const servers = useApi(() => api.listServers(), []);
  const arts = useApi(() => api.listArtifacts(), []);
  const nodeName = (id: string) => doc.topo?.nodes.find((n) => n.id === id)?.name ?? id;
  const remote = (doc.topo?.nodes ?? []).filter((n) => n.managed && n.role !== "gateway");
  const { refresh, status, install } = useStatus();
  const progress = useOptionalAutoDeployProgress();
  const [auto, setAuto] = useState<AutoDeployControl | null>(null);

  // What the cards and the header button say, from the panel's status.
  const nodes = status?.nodes ?? [];
  const pendingNodes = nodes.filter((n) => n.pending);
  const remoteStates = nodes.filter((n) => n.role !== "gateway");
  const remoteFresh = remoteStates.filter((n) => !n.pending).length;
  useIslandFact(status && remoteStates.length ? `远端节点 ${remoteFresh}/${remoteStates.length} 已是最新` : null);
  const run = status?.deploy_run;
  const lastInstalled = nodes.map((n) => n.installed_at).filter((t): t is string => !!t).sort().at(-1);
  // The guide lives in the 待安装的改动 fold: it opens while a deployment runs or one just failed.
  const deploying = !!run || progress?.progress?.phase === "running" || progress?.progress?.phase === "stopped" || !!auto?.loading || !!auto?.failed;
  // The count is what the deployment will install (its plan or open run), not the panel's pending flags.
  const installCount = auto?.installs.length ?? 0;
  const verifyCount = auto?.verifies.length ?? 0;
  const deployLabel = installCount > 0 ? `自动部署 ${installCount} 个节点` : verifyCount > 0 ? `核对 ${verifyCount} 个节点` : "自动部署";
  // An interrupted host transaction is recovered in the gateway part: keep it open.
  const hostTxn = !!status?.pending || !!host.data?.pending;
  // A deployment that starts, stops or fails, and a host transaction that appears, open their part again
  // even if it was closed by hand (the same as a link to it).
  const failedNow = !!auto?.failed;
  useEffect(() => {
    if (deploying || hostTxn || failedNow) setSignal((n) => n + 1);
  }, [deploying, hostTxn, failedNow, progress?.progress?.phase, run?.state]);
  const pendingSummary =
    install.kind === "error" ? "拓扑无法编译" : pendingNodes.length > 0 ? pendingNodes.map((n) => n.node_name || n.node_id).join("、") : install.kind === "changed" || install.kind === "not_installed" ? "网关等待安装" : "没有";

  return (
    <Page
      title="部署"
      // An urgent rollback one tap away: opens 网关安装与回滚 at its rollback row.
      menu={
        status?.previous && status.install.installed_version != null && status.install.state !== "withdrawn"
          ? [{ key: "rollback", label: `回滚到 ${status.previous.version > 0 ? `v${status.previous.version}` : "上一份"}…`, onClick: () => navigate(`${href("deploy")}?section=gateway-install`) }]
          : undefined
      }
      extra={
        <Space wrap>
          <Button
            icon={<ReloadOutlined />}
            onClick={() => {
              auto?.reload();
              void Promise.all([host.reload(), deployments.reload(), servers.reload(), arts.reload(), refresh()]);
            }}
            loading={host.loading || deployments.loading || servers.loading}
          >
            刷新状态
          </Button>
          {auto?.ready ? (
            <DeployCapsule data-testid="deploy-auto" label={deployLabel} disabled={auto.disabled} loading={auto.loading} onClick={auto.start} />
          ) : null}
        </Space>
      }
    >
      {doc.dirty ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          message="拓扑有未保存的修改"
          description={
            <span>
              安装用的是已保存的拓扑，不包括这些修改。先到 <Link to={href("topology")}>拓扑</Link> 或 <Link to={href("rules")}>分流规则</Link> 页保存。
            </span>
          }
        />
      ) : null}
      <ArtifactsMissing arts={arts} />
      <div className="deploy-stats" data-testid="deploy-stats">
        <StatCard label="网关" to={`${href("deploy")}?section=gateway-install`} testId="deploy-stat-gateway">
          <GatewayStat />
        </StatCard>
        <StatCard label="远端节点" to={`${href("deploy")}?section=remote`} testId="deploy-stat-remote">
          {remoteStates.length === 0 ? (
            <Typography.Text type="secondary">{status?.nodes ? "没有" : "读取中"}</Typography.Text>
          ) : (
            <span>
              {remoteFresh} / {remoteStates.length} 已是最新
            </span>
          )}
        </StatCard>
        <StatCard label="上次部署" to={`${href("deploy")}?section=deployments`} testId="deploy-stat-last">
          {run ? (
            <span className={run.state === "stopped" ? "deploy-stat-bad" : "deploy-stat-pending"}>
              {run.state === "stopped" ? "已停下" : "进行中"} · {run.done} / {run.total}
            </span>
          ) : lastInstalled ? (
            <TimeText value={lastInstalled} />
          ) : (
            <Typography.Text type="secondary">还没有</Typography.Text>
          )}
        </StatCard>
      </div>
      <Fold
        title="待安装的改动"
        id="pending"
        summary={pendingSummary}
        // Open when something is waiting to be installed: that is why one comes here.
        defaultOpen={deploying || installCount > 0 || section === "guide" || section === "pending"}
        openSignal={signal}
        testId="fold-deploy-pending"
      >
        <ErrorBoundary>
          <PendingChanges nodeName={nodeName} listed={installCount > 0} />
        </ErrorBoundary>
        <ErrorBoundary>
          <DeploymentGuide
            onAuto={setAuto}
            onLinkChanged={doc.dirty ? undefined : (changes) => doc.applyServerChange((t) => applyDeployLinkChanges(t, changes))}
            onChanged={() => {
              refresh();
              void host.reload();
              void deployments.reload();
            }}
          />
        </ErrorBoundary>
      </Fold>
      <Fold
        title="网关安装与回滚"
        id="gateway-install"
        summary={
          status?.install.installed_version != null && status.install.state !== "withdrawn"
            ? `已安装 v${status.install.installed_version}${status.previous ? ` · 可回滚到 ${status.previous.version > 0 ? `v${status.previous.version}` : "上一份"}` : ""}`
            : undefined
        }
        defaultOpen={hostTxn || section === "gateway-install"}
        openSignal={signal}
        testId="fold-deploy-gateway"
      >
        <ErrorBoundary>
          <InstallSection host={host.data} reloadHost={() => void host.reload()} nodes={doc.topo?.nodes ?? []} />
        </ErrorBoundary>
      </Fold>
      <ErrorBoundary>
        <RemoteNodes
          nodes={remote}
          servers={servers.data?.servers}
          onWithdrawn={() => void deployments.reload()}
          summary={remoteStates.length ? `${remoteStates.length} 台${remoteStates.length > remoteFresh ? ` · ${remoteStates.length - remoteFresh} 台待下发` : ""}` : undefined}
          open={section === "remote"}
          openSignal={signal}
        />
      </ErrorBoundary>
      {/* Seldom needed: records and withdrawing nodes, WSS certificates, the shipped binaries, the installed files, withdrawing the gateway. */}
      <Fold
        title="记录、证书与撤回"
        id="records"
        summary="部署记录 · WSS 证书 · 二进制 · 当前安装 · 撤回"
        defaultOpen={section === "deployments" || section === "wss"}
        openSignal={signal}
        testId="fold-deploy-more"
      >
        <ErrorBoundary>
          <DeploymentRecords state={deployments} onChanged={() => void deployments.reload()} />
        </ErrorBoundary>
        <ErrorBoundary>
          <WSSPanel nodeName={nodeName} />
        </ErrorBoundary>
        <ErrorBoundary>
          <ArtifactsCard arts={arts} />
        </ErrorBoundary>
        <Section title="当前安装">
          <ErrorBoundary>
            <DataView state={host} rows={4}>
              {(h) => <CurrentInstall host={h} />}
            </DataView>
          </ErrorBoundary>
        </Section>
        <ErrorBoundary>
          <GatewayWithdraw
            gw={deployments.data?.gateway}
            onChanged={() => {
              void deployments.reload();
              void host.reload();
            }}
            hostReport={(r, failed) => <HostReportView report={r} failed={failed} />}
          />
        </ErrorBoundary>
      </Fold>
      <Note>
        Mesh 备路的部署和撤回在 <Link to={href("cloudflare") + "?section=mesh"}>Cloudflare</Link> 页。
      </Note>
    </Page>
  );
}
