import { useIslandFact } from "./island";
import {
  Help,
  Note,
} from "./ui";
// 名单: where geosite / China IP lists are downloaded from, a manual update,
// and per-list results (actual source, fallback, kept previous version).
// The resolution settings that used to be the last section of this page
// have their own page (#/dns); the section stays as a short pointer, and
// `#/lists/dns` / `#/lists?section=dns` scroll to it.

import { CloudDownloadOutlined } from "@ant-design/icons";
import { Alert, App as AntApp, Button, Select, Space, Typography } from "antd";
import { useEffect, useMemo, useRef, useState } from "react";
import * as api from "./api";
import ListsRuleSets from "./ListsRuleSets";
import AdBlockPanel from "./AdBlockPanel";
import type { ApiError } from "./api";
import { href, useRouter, useStatus, useTopologyDoc } from "./state";
import type {
  ListAttempt,
  ListForceUpdateRequest,
  ListKind,
  ListResult,
  ListShrinkInfo,
  ListSourceInfo,
  ListsJob,
  ListsPolicy,
  ListsReport,
  ListsView,
} from "./types";
import {
  DataTable,
  ApiErrorAlert,
  DataView,
  Facts,
  Link,
  Mono,
  Page,
  Section,
  StatusTag,
  TimeText,
  useAction,
  useApi,
  type FactItem,
  type StatusKind,
} from "./ui";

const SOURCE_LABEL: Record<string, string> = { domestic: "国内源", overseas: "海外源", derived: "由 geosite 派生" };

function hostOf(url: string) {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

function sourceHostOf(sources: ListSourceInfo[], name: string): string {
  const s = sources.find((x) => x.name === name);
  return hostOf(s?.geosite_base || s?.chnroute4_url || s?.chnroute6_url || "");
}

function sourceUpstreamLabel(url: string | undefined): string {
  if (!url) return "";
  try {
    const u = new URL(url);
    if (u.host === "cdn.jsdelivr.net") {
      const m = u.pathname.match(/^\/gh\/([^/@]+)\/([^/@]+)(?:@[^/]+)?/);
      if (m) return `${m[1]}/${m[2]}`;
    }
    if (u.host === "raw.githubusercontent.com") {
      const m = u.pathname.match(/^\/([^/]+)\/([^/]+)\//);
      if (m) return `${m[1]}/${m[2]}`;
    }
    return u.host || url;
  } catch {
    return url;
  }
}

function defaultUpstreamItems(sources: ListSourceInfo[] | undefined): Array<{ label: string; value: string }> {
  const uniq = (pick: (s: ListSourceInfo) => string | undefined) => [
    ...new Set((sources ?? []).map((s) => sourceUpstreamLabel(pick(s))).filter(Boolean)),
  ];
  const items: Array<{ label: string; value: string }> = [];
  const v4 = uniq((s) => s.chnroute4_url);
  if (v4.length > 0) items.push({ label: "China IPv4", value: v4.join(" / ") });
  const v6 = uniq((s) => s.chnroute6_url);
  if (v6.length > 0) items.push({ label: "China IPv6", value: v6.join(" / ") });
  const gs = uniq((s) => s.geosite_base);
  if (gs.length > 0) items.push({ label: "geosite", value: gs.join(" / ") });
  return items;
}

const POLICY: Record<ListsPolicy, { title: string; desc: (v: ListsView) => string }> = {
  domestic: {
    title: "国内源",
    desc: (v) => `只从 ${sourceHostOf(v.sources, "domestic")}（GitHub 内容的国内可达镜像）下载，失败就保留上一版。`,
  },
  overseas: {
    title: "海外源",
    desc: (v) => `只从 ${sourceHostOf(v.sources, "overseas")} 下载；国内直连常超时。`,
  },
  automatic: {
    title: "全自动",
    desc: () => "每个名单先试国内源，失败再试海外源；两个都失败就保留上一版。",
  },
};

const KIND_LABEL: Record<string, string> = { geosite: "geosite", keyword: "关键词", chnroute: "China IP" };

function listName(l: string) {
  if (l.startsWith("geosite:")) return l.slice(8);
  if (l.startsWith("keyword:")) return l.slice(8);
  if (l === "chnroute4") return "China IPv4";
  if (l === "chnroute6") return "China IPv6";
  return l;
}

function listDisplayName(l: string) {
  if (l === "chnroute4") return "China IPv4";
  if (l === "chnroute6") return "China IPv6";
  if (l.startsWith("geosite:")) return `geosite ${l.slice(8)}`;
  if (l.startsWith("keyword:")) return `关键词 ${l.slice(8)}`;
  return l;
}

function isForceableList(list: string): boolean {
  return list === "chnroute4" || list === "chnroute6" || (list.startsWith("geosite:") && list.length > "geosite:".length);
}

function isValidShrink(s: ListShrinkInfo | undefined): s is ListShrinkInfo {
  return (
    !!s &&
    typeof s.previous === "number" &&
    typeof s.candidate === "number" &&
    Number.isSafeInteger(s.previous) &&
    Number.isSafeInteger(s.candidate) &&
    s.previous > 0 &&
    s.candidate >= 0
  );
}

function canForceUpdateAttempt(job: ListsJob, r: ListResult, a: ListAttempt): a is ListAttempt & { shrink: ListShrinkInfo } {
  if (job.state !== "done" || !job.id) return false;
  if (r.updated || !r.kept || !r.current) return false;
  if (!isForceableList(r.list)) return false;
  if (a.ok) return false;
  if (a.source !== "domestic" && a.source !== "overseas") return false;
  return isValidShrink(a.shrink);
}

function resultStatus(r: ListResult): { kind: StatusKind; label: string } {
  if (r.updated) {
    if (r.forced) return { kind: "ok", label: "已强制更新" };
    const fellBack = (r.attempts ?? []).some((a) => !a.ok);
    return fellBack ? { kind: "ok", label: "已更新（换源后）" } : { kind: "ok", label: "已更新" };
  }
  if (noKeywordMatch(r)) return { kind: "unverified", label: r.current ? "无匹配，保留上一版" : "无匹配" };
  if (r.kept && r.current) return { kind: "attention", label: "失败，保留上一版" };
  return { kind: "failed", label: "失败，没有可用版本" };
}

function noKeywordMatch(r: ListResult) {
  return r.kind === "keyword" && !r.updated && !!r.error?.startsWith("no published geosite domain contains ");
}

function formatCount(n: number) {
  return n.toLocaleString("en-US");
}

function formatDuration(ms: number | undefined): string {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return "—";
  return `${(ms / 1000).toFixed(1)} s`;
}

function stripUrlPrefix(raw: string): string {
  return raw
    .trim()
    .replace(/^(?:Get|Head|Post)\s+"https?:\/\/[^"]+"\s*:\s*/i, "")
    .replace(/^https?:\/\/\S+?:\s+/i, "")
    .replace(/^https?:\/\/\S+?\s*:\s*/i, "")
    .trim();
}

export function summarizeAttemptError(raw: string | undefined): string {
  const text = (raw ?? "").trim();
  if (!text) return "";

  const cleaned = stripUrlPrefix(text);
  const target = cleaned.replace(/https?:\/\/\S+/gi, "").trim();

  const shrink = target.match(/only\s+(\d+)\s+entries\s+where\s+the\s+published\s+list\s+has\s+(\d+)\s*:\s*refusing a shrink by more than half/i);
  if (shrink) {
    return `条目从 ${formatCount(Number(shrink[2]))} 减至 ${formatCount(Number(shrink[1]))}，已拦截`;
  }

  const tooFew = target.match(/only\s+(\d+)\s+entries\s*\(\s*at least\s+(\d+)\s+expected\s*\)/i);
  if (tooFew) {
    return `条目仅 ${formatCount(Number(tooFew[1]))} 条（至少需 ${formatCount(Number(tooFew[2]))} 条），已拦截`;
  }

  if (/more than mainland China holds/i.test(target)) return "覆盖 IPv4 地址过多，已拦截";

  if (/TLS handshake timeout/i.test(target)) return "安全连接超时";

  if (/incomplete download/i.test(target)) {
    return /timeout|timed out|deadline exceeded/i.test(target) ? "下载超时" : "下载中断";
  }

  if (/dial\b[^:]*:\s*.*i\/o timeout/i.test(target)) return "连接超时";
  if (/timed out after\b|context deadline exceeded|Client\.Timeout|i\/o timeout|\btimeout\b/i.test(target)) return "请求超时";

  const http = target.match(/\bHTTP\s+(\d{3})\b/i);
  if (http) return `HTTP ${http[1]}`;

  if (/\b(?:x509:|tls:)/i.test(target)) return "安全连接校验失败";
  if (/no such host/i.test(target)) return "域名解析失败";
  if (/connection refused/i.test(target)) return "连接被拒绝";
  if (/connection reset by peer/i.test(target)) return "连接被重置";
  if (/network is unreachable|no route to host/i.test(target)) return "网络不可达";
  if (/unexpected EOF|\bEOF\b/.test(target)) return "连接意外断开";
  if (/too many redirects/i.test(target)) return "重定向次数过多";
  if (/redirect leaves https/i.test(target)) return "重定向跳出 HTTPS，已拦截";

  if (/\blist\s+\S+\s+not found\b|^not found$/i.test(target)) return "源缺少该名单";
  if (/\bmissing include\b/i.test(target)) return "缺少引用文件";
  if (/content type\b.*is not a list/i.test(target)) return "返回内容不是名单";
  if (/not a text file/i.test(target)) return "返回内容不是文本";
  if (/larger than \d+ bytes/i.test(target)) return "文件超过大小限制";
  if (/more than \d+ entries/i.test(target)) return "条目超过上限，已拦截";
  if (/more than \d+ files/i.test(target)) return "引用文件过多，已拦截";
  if (/include depth over/i.test(target)) return "引用层级过深，已拦截";
  if (/include cycle/i.test(target)) return "存在循环引用，已拦截";
  if (/not a v2fly list/i.test(target)) return "名单格式无效";
  if (/line \d+:\s*(?:not an address or prefix|wrong address family|host bits set|prefix \/\d+ is implausibly large|overlaps reserved)/i.test(target)) {
    return "地址格式校验未通过";
  }
  if (/no domain a SmartDNS domain-set can hold/i.test(target)) return "无可用域名条目";
  if (/no published geosite domain contains/i.test(target)) return "未匹配到域名";

  if (cleaned && !/https?:\/\//i.test(cleaned) && /[\u4e00-\u9fff]/.test(cleaned) && cleaned.length <= 24) {
    return cleaned;
  }

  return "下载或校验失败";
}

function isAttemptsErrorJoin(r: ListResult): boolean {
  if (!r.error || !r.attempts || r.attempts.length === 0) return false;
  const joined = r.attempts
    .filter((a) => a.error)
    .map((a) => `${a.source}: ${a.error}`)
    .join("; ");
  return r.error === joined;
}

function Attempts({
  job,
  result,
  attempts,
  fallbackError,
  forceDisabled,
  onForceUpdate,
}: {
  job: ListsJob;
  result: ListResult;
  attempts: ListAttempt[] | undefined;
  fallbackError?: string;
  forceDisabled: boolean;
  onForceUpdate?: (req: ListForceUpdateRequest, displayName: string) => void;
}) {
  if (!attempts || attempts.length === 0) {
    if (fallbackError) {
      return <span className="list-attempt-summary">{summarizeAttemptError(fallbackError)}</span>;
    }
    return <Typography.Text type="secondary">—</Typography.Text>;
  }
  return (
    <ul className="list-attempts">
      {attempts.map((a, i) => {
        const forceable = canForceUpdateAttempt(job, result, a);
        const summary = !a.ok
          ? summarizeAttemptError(a.error) || (forceable ? `条目从 ${formatCount(a.shrink.previous)} 减至 ${formatCount(a.shrink.candidate)}，已拦截` : "")
          : "";
        return (
          <li key={`${a.source}-${i}`} className={`list-attempt ${a.ok ? "is-ok" : "is-failed"}`}>
            <span className="list-attempt-source">
              <span className="list-attempt-dot" aria-hidden="true" />
              {SOURCE_LABEL[a.source] ?? a.source}
            </span>
            <span className="list-attempt-state">{a.ok ? "成功" : "失败"}</span>
            <span className="list-attempt-dur num">{formatDuration(a.duration_ms)}</span>
            <span className={`list-attempt-summary${forceable ? " has-action" : ""}`}>
              {forceable ? (
                <>
                  {summary ? <span className="list-attempt-summary-text">{summary}</span> : null}
                  <Button
                    size="small"
                    type="link"
                    className="list-force-btn"
                    disabled={forceDisabled}
                    data-testid={`list-force-${result.list}-${a.source}`}
                    onClick={() =>
                      onForceUpdate?.(
                        {
                          job_id: job.id,
                          list: result.list,
                          source: a.source,
                          previous: a.shrink.previous,
                          candidate: a.shrink.candidate,
                        },
                        listDisplayName(result.list),
                      )
                    }
                  >
                    强制更新
                  </Button>
                </>
              ) : (
                summary
              )}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

function ListRowDetail({ r }: { r: ListResult }) {
  const src = r.updated ? r.source : r.current?.source;
  const url = r.updated ? r.url : r.current?.url;
  const count = r.current?.count ?? r.count;
  const attempts = r.attempts ?? [];
  const showRowError = !!r.error && !isAttemptsErrorJoin(r);
  const items: FactItem[] = [
    [
      "生效来源",
      src ? (
        <span key="s" className="list-detail-effective">
          <span className="nowrap">{SOURCE_LABEL[src] ?? src}</span>
          {url ? <Mono copy>{url}</Mono> : null}
        </span>
      ) : (
        "—"
      ),
    ],
    ["版本时间", <TimeText key="t" value={r.current?.updated_at} />],
    ["条数", typeof count === "number" ? formatCount(count) : "—"],
    ...(r.updated && r.forced ? ([["覆盖方式", "手动强制更新（仅本次忽略骤减保护）"]] as FactItem[]) : []),
    ["文件", String(r.current?.files ?? r.files ?? "—")],
    [
      "丢弃",
      r.dropped && Object.keys(r.dropped).length > 0
        ? `${Object.entries(r.dropped)
            .map(([k, n]) => `${k} ${n}`)
            .join("，")}（domain-set 表达不了 keyword: 和 regexp: 条目，丢弃并计数）`
        : "—",
    ],
  ];
  if (showRowError) {
    items.push(["原始错误", <Mono key="err" copy>{r.error}</Mono>, "stacked"]);
  }
  return (
    <div className="list-row-detail">
      <Facts items={items} />
      {attempts.length > 0 ? (
        <div className="list-detail-attempts" data-testid="list-attempt-details">
          <div className="list-detail-heading">尝试详情</div>
          <ul className="list-detail-list">
            {attempts.map((a, i) => (
              <li key={`${a.source}-${i}`} className={`list-detail-item ${a.ok ? "is-ok" : "is-failed"}`}>
                <div className="list-detail-head">
                  <span className="list-attempt-source">
                    <span className="list-attempt-dot" aria-hidden="true" />
                    {SOURCE_LABEL[a.source] ?? a.source}
                  </span>
                  <span className="list-attempt-state">{a.ok ? "成功" : "失败"}</span>
                  <span className="list-attempt-dur num">{formatDuration(a.duration_ms)}</span>
                </div>
                {a.url ? (
                  <div className="list-detail-row">
                    <span className="list-detail-label">尝试地址</span>
                    <div className="list-detail-val">
                      <Mono copy>{a.url}</Mono>
                    </div>
                  </div>
                ) : null}
                {a.error ? (
                  <div className="list-detail-row">
                    <span className="list-detail-label">原始错误</span>
                    <div className="list-detail-val list-detail-raw">
                      <Mono copy>{a.error}</Mono>
                    </div>
                  </div>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

function ReportTable({
  job,
  report,
  forceDisabled,
  onForceUpdate,
}: {
  job: ListsJob;
  report: ListsReport;
  forceDisabled: boolean;
  onForceUpdate?: (req: ListForceUpdateRequest, displayName: string) => void;
}) {
  return (
    <DataTable
      size="small"
      className="lists-report-table"
      rowKey="list"
      pageSize={50}
      dataSource={report.lists ?? []}
      secondary={(r) => <ListRowDetail r={r} />}
      columns={[
        {
          title: "名单",
          kind: "flex",
          width: 160,
          render: (_, r) => (
            <Space size={4} wrap>
              {r.kind === "chnroute" ? null : <span className="muted">{KIND_LABEL[r.kind] ?? r.kind}</span>}
              <Mono>{listName(r.list)}</Mono>
            </Space>
          ),
        },
        {
          title: "结果",
          kind: "fixed",
          width: 164,
          render: (_, r) => {
            const s = resultStatus(r);
            return <StatusTag kind={s.kind}>{s.label}</StatusTag>;
          },
        },
        {
          title: "尝试",
          kind: "flex",
          width: 280,
          render: (_, r) => (
            <Attempts
              job={job}
              result={r}
              attempts={r.attempts}
              fallbackError={!r.updated && !noKeywordMatch(r) ? r.error : undefined}
              forceDisabled={forceDisabled}
              onForceUpdate={onForceUpdate}
            />
          ),
        },
      ]}
    />
  );
}

function JobView({
  job,
  forceDisabled,
  onForceUpdate,
}: {
  job: ListsJob;
  forceDisabled: boolean;
  onForceUpdate?: (req: ListForceUpdateRequest, displayName: string) => void;
}) {
  const rep = job.report;
  const results = rep?.lists ?? [];
  const unmatched = results.filter(noKeywordMatch).length;
  const onlyUnmatched = unmatched > 0 && !job.error && !rep?.error && results.every(r => r.updated || noKeywordMatch(r));
  const head: { kind: StatusKind; label: string } =
    job.state === "running"
      ? { kind: "running", label: "更新中" }
      : job.state === "failed"
        ? { kind: "failed", label: "没有执行" }
        : rep?.ok
          ? { kind: "ok", label: "全部更新" }
          : onlyUnmatched
            ? { kind: "ok", label: "更新完成" }
          : rep?.partial
            ? { kind: "attention", label: "部分更新" }
            : { kind: "failed", label: "全部失败" };
  const kept = results.filter(l => !l.updated && l.kept && l.current && !noKeywordMatch(l)).length;
  return (
    <Space direction="vertical" size={12} style={{ width: "100%" }} data-testid="lists-job">
      <Facts
        items={[
          ["状态", <StatusTag kind={head.kind}>{head.label}</StatusTag>],
          ["来源策略", POLICY[job.policy]?.title ?? job.policy],
          ["触发方式", job.scheduled ? "定时" : "手动"],
          ["时间", <TimeText value={job.finished_at || job.started_at} />],
        ]}
      />
      {job.state === "failed" ? (
        <Alert type="error" showIcon message="宿主没有执行这次更新，名单都没有改动" description={job.error} />
      ) : null}
      {job.state === "done" && job.error ? <Alert type="warning" showIcon message={job.error} /> : null}
      {kept > 0 ? (
        <Alert type="warning" showIcon message={`${kept} 个名单下载或校验失败，网关上继续使用上一版。`} />
      ) : null}
      {unmatched > 0 ? <Typography.Text type="secondary">{unmatched} 个关键词在 geosite 中没有匹配域名。</Typography.Text> : null}
      {rep?.error ? <Alert type="error" showIcon message={rep.error} /> : null}
      {(rep?.warnings ?? []).map((w) => (
        <Alert key={w} type="warning" showIcon message={w} />
      ))}
      {rep ? <ReportTable job={job} report={rep} forceDisabled={forceDisabled} onForceUpdate={onForceUpdate} /> : null}
    </Space>
  );
}

/** How often the host lists status is re-read while a SmartDNS reload is pending. */
export const RELOAD_POLL_MS = 3000;

export default function ListsPage() {
  const view = useApi(() => api.getLists(), []);
  const doc = useTopologyDoc();
  useIslandFact(doc.topo ? `${(doc.topo.rule_sets ?? []).length} 个规则集` : null);
  const { message, modal } = AntApp.useApp();
  const act = useAction();
  const [job, setJob] = useState<ListsJob | null>(null);
  const confirmOpenRef = useRef(false);
  const forceSubmittingRef = useRef(false);
  const hostStatus = useApi(() => api.getListsStatus(), []);
  const { status, refresh: refreshStatus } = useStatus();
  const { route } = useRouter();
  const v = view.data;
  const scheduled = (v?.schedule?.interval_hours ?? 0) > 0;
  useEffect(() => {
    if (!scheduled || job?.state === "running") return;
    const timer = window.setInterval(() => {
      if (!document.hidden) void view.reload();
    }, 60_000);
    return () => window.clearInterval(timer);
  }, [scheduled, job?.state, view.reload]);
  const wantsDNS = route.params[0] === "dns" || route.query.get("section") === "dns";

  // The old way in to the resolution settings: bring its pointer into view.
  useEffect(() => {
    if (!wantsDNS) return;
    const t = window.setTimeout(() => document.getElementById("dns")?.scrollIntoView?.({ behavior: "smooth" }), 200);
    return () => window.clearTimeout(t);
  }, [wantsDNS, !!v]);

  useEffect(() => {
    if (v?.job) setJob((j) => (j && j.id === v.job!.id && j.state !== "running" ? j : v.job));
  }, [v?.job]);

  // SmartDNS reloads the lists ≥10 s after publish: while a reload is pending
  // (or due), keep re-reading the host status until the final result lands.
  const reloadState = hostStatus.data?.status.dns_reload;
  const reloadPending = !!reloadState && (reloadState.pending || (!!reloadState.due_at && Date.parse(reloadState.due_at) > Date.now()));
  useEffect(() => {
    if (!reloadPending) return;
    let t: number | undefined;
    const start = () => {
      if (t === undefined && document.visibilityState !== "hidden") t = window.setInterval(() => void hostStatus.reload(), RELOAD_POLL_MS);
    };
    const stop = () => {
      if (t !== undefined) window.clearInterval(t);
      t = undefined;
    };
    const onVis = () => (document.visibilityState === "hidden" ? stop() : (start(), void hostStatus.reload()));
    start();
    document.addEventListener("visibilitychange", onVis);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", onVis);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reloadPending]);

  // Poll the job while it runs: one read at a time, the next one after the
  // answer; leaving the page or the end of the job cancels the read in
  // flight, so a late "running" answer cannot overwrite the finished job.
  useEffect(() => {
    if (job?.state !== "running") return;
    const ctl = new AbortController();
    let t: number | undefined;
    const tick = async () => {
      try {
        const r = await api.getListsJob(ctl.signal);
        if (ctl.signal.aborted) return;
        if (r.job) setJob(r.job);
        if (r.job && r.job.state !== "running") {
          void hostStatus.reload();
          if (r.job.scheduled) void view.reload();
          refreshStatus();
          return;
        }
      } catch {
        /* keep the last state */
      }
      if (!ctl.signal.aborted) t = window.setTimeout(tick, 2000);
    };
    t = window.setTimeout(tick, 2000);
    return () => {
      ctl.abort();
      if (t !== undefined) window.clearTimeout(t);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [job?.id, job?.state]);

  const setPolicy = (p: ListsPolicy) =>
    act.run(async () => {
      const r = await api.setListsPolicy(p);
      view.setData(r);
      // list_source lives in the topology settings: keep the editors' copy in step.
      doc.applyServerChange((t) => ({ ...t, settings: { ...t.settings, list_source: p } }));
      message.success(`来源改为「${POLICY[p].title}」，下次更新起生效`);
    }, `policy:${p}`);

  const update = (lists?: ListKind[]) =>
    act.run(async () => {
      try {
        const r = await api.updateLists(lists ? { lists } : {});
        setJob(r.job);
        refreshStatus();
      } catch (e) {
        const ae = e as ApiError;
        if (ae.code === "update_running" && (ae.body as { job?: ListsJob }).job) setJob((ae.body as { job: ListsJob }).job);
        throw e;
      }
    }, "update");

  const published = hostStatus.data?.status.published;
  const configured = useMemo(() => {
    if (!v) return [];
    return [
      ...(v.lists.geosite ?? []).map((n) => ({ key: `geosite:${n}`, kind: "geosite", name: n })),
      ...(v.lists.keywords ?? []).map((k) => ({ key: `keyword:${k.id}`, kind: "keyword", name: `${k.id}（${k.keyword}）` })),
      ...(v.lists.chnroute ?? []).map((n) => ({ key: n, kind: "chnroute", name: listName(n) })),
    ];
  }, [v]);

  const running = job?.state === "running";
  // host_available only says a lists action is configured; /api/status
  // says whether the agent answers right now.
  const hostDown = v ? !v.host_available || (status ? !status.lists_available : false) : false;
  const forceDisabled = !v || hostDown || running || !!act.busy;

  const openForceConfirm = (req: ListForceUpdateRequest, displayName: string) => {
    if (forceDisabled || forceSubmittingRef.current || confirmOpenRef.current) return;
    confirmOpenRef.current = true;
    const sourceLabel = SOURCE_LABEL[req.source] ?? req.source;
    modal.confirm({
      title: `确认强制更新「${displayName}」？`,
      content: (
        <div className="list-force-confirm" data-testid="list-force-confirm">
          <Facts
            labelMin={72}
            items={[
              ["名单", displayName],
              ["来源", sourceLabel],
              ["条数变化", `当前 ${formatCount(req.previous)} 条 → 本次 ${formatCount(req.candidate)} 条`],
            ]}
          />
          <p className="list-force-confirm-risk">
            覆盖风险：条目大幅减少后，原本命中的流量或解析会回落到默认分流；若上游列表异常或残缺，可能导致分流不准确。
          </p>
          <p className="list-force-confirm-scope">
            仅本次生效：只对该名单的「{sourceLabel}」一次性忽略骤减保护并重新下载校验，不改来源配置、其它校验或自动更新任务；若重下后条数变化或校验不符，仍会拒绝覆盖。
          </p>
        </div>
      ),
      okText: "确认覆盖",
      okButtonProps: { danger: true },
      cancelText: "取消",
      autoFocusButton: "cancel",
      onCancel: () => {
        confirmOpenRef.current = false;
      },
      afterClose: () => {
        confirmOpenRef.current = false;
      },
      onOk: async () => {
        if (forceSubmittingRef.current) return;
        forceSubmittingRef.current = true;
        try {
          await act.run(async () => {
            try {
              const r = await api.forceUpdateList(req);
              setJob(r.job);
              if (r.job.state !== "running") void hostStatus.reload();
              refreshStatus();
            } catch (e) {
              const ae = e as ApiError;
              if (ae.code === "update_running" && (ae.body as { job?: ListsJob }).job) {
                setJob((ae.body as { job: ListsJob }).job);
              } else if (ae.status === 409) {
                void view.reload(true);
              }
              throw e;
            }
          }, `force:${req.list}:${req.source}`);
        } finally {
          forceSubmittingRef.current = false;
          confirmOpenRef.current = false;
        }
      },
    });
  };

  return (
    <Page
      title="名单"

      extra={
        <Button type="primary" icon={<CloudDownloadOutlined />} disabled={!v || hostDown || running} loading={act.busy === "update"} onClick={() => void update()}>
          立即更新
        </Button>
      }
      menu={[
        { key: "geosite", label: "只更新 geosite 和关键词", disabled: !v || hostDown || running, onClick: () => void update(["geosite"]) },
        { key: "chnroute", label: "只更新 China IP", disabled: !v || hostDown || running, onClick: () => void update(["chnroute"]) },
      ]}
    >
      {act.error ? <ApiErrorAlert error={act.error} onClose={act.clear} /> : null}
      <DataView state={view} rows={6}>
        {(v) => (
          <>
            {hostDown ? (
              <Alert
                type="warning"
                showIcon
                style={{ marginBottom: 16 }}
                message="宿主执行通道不可用，现在不能更新名单"
                description={
                  <>
                    下载、校验和发布都由网关上的 meridian-host 执行。面板现在连不上它（例如面板不在网关上运行，或 meridian-host 没有启动），所以只能修改来源策略。
                    {status?.agent.error ? <div className="muted">{status.agent.error}</div> : null}
                  </>
                }
              />
            ) : null}
            <Section title="定时更新">
              <Space wrap>
                <Select
                  aria-label="名单自动更新间隔"
                  value={v.schedule?.interval_hours ?? 0}
                  loading={act.busy === "schedule"}
                  disabled={!!act.busy}
                  options={[...new Set([0, 6, 12, 24, 48, 168, v.schedule?.interval_hours ?? 0])].sort((a, b) => a - b)
                    .map(hours => ({ value: hours, label: hours ? `每 ${hours} 小时` : "关闭" }))}
                  style={{ minWidth: 140 }}
                  onChange={hours => void act.run(async () => {
                    const { schedule } = await api.setListsSchedule(hours);
                    view.setData({ ...v, schedule });
                    message.success("定时更新设置已保存");
                  }, "schedule")}
                />
                {v.schedule?.next_at ? <Typography.Text type="secondary">下次更新 <TimeText value={v.schedule.next_at} /></Typography.Text> : null}
              </Space>
            </Section>
            <Section title="下载来源">
              <div className="option-cards" role="radiogroup" aria-label="下载来源">
                {(v.policies ?? (["automatic", "domestic", "overseas"] as ListsPolicy[])).map((p) => (
                  <button
                    key={p}
                    type="button"
                    role="radio"
                    aria-checked={v.policy === p}
                    className={`option-card${v.policy === p ? " selected" : ""}`}
                    disabled={!!act.busy || running}
                    onClick={() => v.policy !== p && void setPolicy(p)}
                  >
                    <div className="option-card-title">
                      {POLICY[p]?.title ?? p}
                      {v.policy === p ? <span className="muted">{v.saved ? "当前" : "当前（默认）"}</span> : null}
                    </div>
                    <div className="option-card-desc">{POLICY[p]?.desc(v)}</div>
                  </button>
                ))}
              </div>
              {(() => {
                const upstreamItems = defaultUpstreamItems(v.sources);
                if (upstreamItems.length === 0) return null;
                return (
                  <div className="list-source-defaults" data-testid="lists-default-sources">
                    <span>当前默认上游：</span>
                    {upstreamItems.map((item, idx) => (
                      <span key={item.label} className="list-source-default-item">
                        {idx > 0 ? (
                          <span className="list-source-sep" aria-hidden="true">
                            ·
                          </span>
                        ) : null}
                        <span>{item.label}</span>
                        <Mono>{item.value}</Mono>
                      </span>
                    ))}
                    <span className="list-source-default-note">（若宿主覆盖了来源或查看历史记录，实际来源以更新记录详情为准）</span>
                  </div>
                );
              })()}
              <Note>
                镜像是第三方。下载后的检查只能证明名单「形状对」（不是错误页、没被截断、数量没骤减），证明不了内容是真的；报告里写的是来源，不是「已验证」。
              </Note>
            </Section>

            <Section title="最近一次更新">
              {job ? (
                <JobView job={job} forceDisabled={forceDisabled} onForceUpdate={openForceConfirm} />
              ) : (
                <Typography.Text type="secondary">
                  还没有更新记录。
                </Typography.Text>
              )}
            </Section>

            <Section title="名单与网关上的版本">
              {hostStatus.error ? (
                <Note>
                  {hostStatus.error.code === "host_unavailable"
                    ? "读不到网关上的版本：宿主执行通道不可用。"
                    : `读不到网关上的版本：${hostStatus.error.message}`}
                </Note>
              ) : null}
              {hostStatus.data?.status.dns_reload?.last?.ok === false ? (
                <Alert type="error" showIcon data-testid="lists-dns-reload-failed" message={`SmartDNS 未读入新名单：${hostStatus.data.status.dns_reload.last.error ?? ""}`} />
              ) : null}
              <DataTable
                size="small"
                rowKey="key"
                pageSize={50}
                dataSource={configured}
                loading={hostStatus.loading && !hostStatus.data && !hostStatus.error}
                columns={[
                  { title: "名单", kind: "flex", width: 220, render: (_, r) => <Space size={4} wrap>{r.kind === "chnroute" ? null : <span className="muted">{KIND_LABEL[r.kind]}</span>}<Mono>{r.name}</Mono></Space> },
                  {
                    title: "网关上的版本",
                    kind: "flex",
                    width: 260,
                    render: (_, r) => {
                      const p = published?.[r.key];
                      if (!published) return <Typography.Text type="secondary">未知</Typography.Text>;
                      return p ? (
                        <Space size={6} wrap>
                          <span>{SOURCE_LABEL[p.source] ?? p.source}</span>
                          <TimeText value={p.updated_at} />
                          <Typography.Text type="secondary">{p.count.toLocaleString()} 条</Typography.Text>
                        </Space>
                      ) : (
                        <StatusTag kind="attention">没有</StatusTag>
                      );
                    },
                  },
                ]}
              />
              <Help title="名单包含哪些分类">
                名单来自分流规则里引用的 geosite 分类和关键词，以及固定的 China IP 两族。GeoIP、ASN 规则目前不写进数据面，不需要下载。
              </Help>
            </Section>
          </>
        )}
      </DataView>
      <ListsRuleSets />
      <AdBlockPanel />
      <Section title="解析配置" id="dns">
        <Typography.Paragraph data-testid="lists-dns-pointer">
          已移到 <Link to={href("dns")}>解析设置</Link>
        </Typography.Paragraph>
      </Section>
    </Page>
  );
}
