// 名单 → 规则集区: 紧凑广告拦截面板（近 24h 嗅探拒绝排行、preview→allow 确认放行、
// 放行例外撤销、PCDN 独立开关）。不可用时折叠降级；旧面板（404）不打扰页面且不产生写操作。
// 规则集是独立字段，写后直接重读 /api/adblock，不同步拓扑工作副本。

import { ReloadOutlined } from "@ant-design/icons";
import { App as AntApp, Button, Input, Modal, Typography } from "antd";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import * as api from "./api";
import { ApiError } from "./api";
import { LiquidSwitch as Switch } from "./glass/LiquidSwitch";
import { href } from "./state";
import type {
  AdBlockException,
  AdBlockFastApply,
  AdBlockScope,
  AdBlockStatsView,
  AdBlockTTL,
  AdBlockView,
  AdBlockWriteResult,
  RulesFastApply,
} from "./types";
import {
  ApiErrorAlert,
  EllipsisText,
  Facts,
  Fold,
  Link,
  Mono,
  Note,
  RULES_APPLY_POLL_MAX,
  RULES_APPLY_POLL_MS,
  RulesApplyLine,
  StatusReason,
  StatusTag,
  TimeText,
  Tip,
  useAction,
  useApi,
  useRulesApplied,
} from "./ui";

const TTL_OPTIONS: readonly { value: AdBlockTTL; label: string }[] = [
  { value: 900, label: "15 分钟" },
  { value: 3600, label: "1 小时" },
  { value: 86400, label: "24 小时" },
  { value: 0, label: "永久" },
];

/** Buffer past a temporary exception's expires_at before re-reading /api/adblock. */
export const ADBLOCK_EXPIRY_BUFFER_MS = 2000;
const MAX_TIMEOUT_MS = 2_147_483_647;

const KNOWN_RULES_APPLY: ReadonlySet<string> = new Set(["applied", "none", "failed", "required", "scheduled"]);

function isKnownRulesApply(fa: AdBlockFastApply | undefined): fa is RulesFastApply {
  return !!fa && KNOWN_RULES_APPLY.has(fa.status);
}

interface PendingAllow {
  input: string;
  domain: string;
  scope: AdBlockScope;
  fromManual: boolean;
}

function ApplyFeedback({
  write,
  applyPending,
  scheduledLost,
  onRecheckScheduled,
}: {
  write: AdBlockWriteResult | null;
  applyPending: boolean;
  scheduledLost: boolean;
  onRecheckScheduled: () => void;
}) {
  if (!write && !applyPending) return null;
  const fa = write?.fast_apply;
  if (fa?.status === "failed") {
    return (
      <div className="adblock-apply-bar is-failed" data-testid="adblock-apply-status">
        <StatusTag kind="failed">自动生效失败</StatusTag>
        {fa.reason ? <span className="adblock-apply-reason">{fa.reason}</span> : null}
        <Link to={href("deploy")}>去部署</Link>
      </div>
    );
  }
  if (fa?.status === "scheduled") {
    if (scheduledLost) {
      return (
        <div className="adblock-apply-bar" data-testid="adblock-apply-status">
          <Typography.Text type="warning">结果待确认</Typography.Text>
          <Button type="link" size="small" className="adblock-row-btn" onClick={onRecheckScheduled}>
            重新查看
          </Button>
          <Link to={href("deploy")}>去部署</Link>
        </div>
      );
    }
    return (
      <div className="adblock-apply-bar" data-testid="adblock-apply-status">
        <Typography.Text type="secondary">将自动生效</Typography.Text>
      </div>
    );
  }
  if (write && fa && !isKnownRulesApply(fa)) {
    return (
      <div className="adblock-apply-bar" data-testid="adblock-apply-status">
        <StatusTag kind="attention">待安装</StatusTag>
        {fa.reason ? <span className="adblock-apply-reason">{fa.reason}</span> : null}
        <Link to={href("deploy")}>去部署</Link>
      </div>
    );
  }
  if (write) {
    if (applyPending && fa?.status === "applied") {
      return (
        <div className="adblock-apply-bar" data-testid="adblock-apply-status">
          <StatusTag kind="attention">待安装</StatusTag>
          <Link to={href("deploy")}>去部署</Link>
        </div>
      );
    }
    return (
      <div className="adblock-apply-bar" data-testid="adblock-apply-status">
        <RulesApplyLine fa={fa as RulesFastApply | undefined} applyRequired={write.apply_required || applyPending} />
      </div>
    );
  }
  return null;
}

export default function AdBlockPanel() {
  const { message } = AntApp.useApp();
  const state = useApi(() => api.getAdBlock(), []);
  const act = useAction();
  const rulesApplied = useRulesApplied();

  const [stats, setStats] = useState<AdBlockStatsView | null>(null);
  const [statsError, setStatsError] = useState<ApiError | null>(null);
  const [statsLoading, setStatsLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const statsSeq = useRef(0);
  const statsAbort = useRef<AbortController | null>(null);

  const [manualDomain, setManualDomain] = useState("");
  const [pendingAllow, setPendingAllow] = useState<PendingAllow | null>(null);
  const [allowTtl, setAllowTtl] = useState<AdBlockTTL>(3600);
  const [modalError, setModalError] = useState<ApiError | null>(null);
  const [allowBusy, setAllowBusy] = useState(false);
  const [lastWrite, setLastWrite] = useState<AdBlockWriteResult | null>(null);
  const [scheduledLost, setScheduledLost] = useState(false);
  const [scheduledRound, setScheduledRound] = useState(0);
  const expiryCheckedKey = useRef<string | null>(null);

  const loadStats = useCallback(async (background = false) => {
    statsAbort.current?.abort();
    const ctl = new AbortController();
    statsAbort.current = ctl;
    const my = ++statsSeq.current;
    if (!background) setStatsLoading(true);
    try {
      const r = await api.getAdBlockStats("24h", ctl.signal);
      if (ctl.signal.aborted || my !== statsSeq.current) return;
      setStats(r);
      setStatsError(null);
    } catch (e) {
      if (ctl.signal.aborted || my !== statsSeq.current) return;
      setStatsError(e instanceof ApiError ? e : new ApiError(0, { error: e instanceof Error ? e.message : String(e) }, "client"));
    } finally {
      if (!ctl.signal.aborted && my === statsSeq.current) setStatsLoading(false);
    }
  }, []);

  const reloadAdBlockState = useCallback(async (): Promise<AdBlockView | undefined> => {
    try {
      const fresh = await api.getAdBlock();
      state.setData(fresh);
      return fresh;
    } catch {
      await state.reload(true);
      return undefined;
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const available = state.data?.available === true;
  useEffect(() => {
    if (!available) return;
    void loadStats();
    return () => {
      statsAbort.current?.abort();
    };
  }, [available, loadStats]);

  // Schedule one re-read after the earliest non-retiring temporary exception
  // expires so panel-driven reclamation is reflected without tight polling.
  const exceptionsKey = available
    ? (state.data?.exceptions ?? [])
        .map((ex) => `${ex.scope}:${ex.domain}:${ex.expires_at ?? ""}:${ex.retiring ? "1" : "0"}`)
        .sort()
        .join("|")
    : "";
  useEffect(() => {
    if (!available) return;
    const list = state.data?.exceptions ?? [];
    let earliest = Number.POSITIVE_INFINITY;
    for (const ex of list) {
      if (!ex.expires_at || ex.retiring) continue;
      const ms = Date.parse(ex.expires_at);
      if (Number.isFinite(ms) && ms < earliest) earliest = ms;
    }
    if (!Number.isFinite(earliest)) {
      expiryCheckedKey.current = null;
      return;
    }
    const sig = `${earliest}|${exceptionsKey}`;
    if (expiryCheckedKey.current === sig) return;
    const delay = Math.min(Math.max(0, earliest - Date.now()) + ADBLOCK_EXPIRY_BUFFER_MS, MAX_TIMEOUT_MS);
    const timer = window.setTimeout(() => {
      expiryCheckedKey.current = sig;
      void reloadAdBlockState();
      void loadStats(true);
    }, delay);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [available, exceptionsKey]);

  // Follow a coalesced/scheduled automatic install to completion, then re-read
  // /api/adblock (including expired exceptions & apply_pending) and stats,
  // replacing or clearing stale scheduled prompts.
  const isScheduled = lastWrite?.fast_apply?.status === "scheduled";
  useEffect(() => {
    setScheduledLost(false);
    if (!isScheduled) return;
    const ctl = new AbortController();
    let n = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      n++;
      try {
        const v = await api.getRulesAutoApply(ctl.signal);
        if (ctl.signal.aborted) return;
        if (!v.pending && v.last && v.last.status !== "scheduled") {
          const settledFa: AdBlockFastApply = {
            status: v.last.status,
            reason: v.last.reason,
            version: v.last.version,
          };
          const settledReq = v.last.status === "failed" || v.last.status === "required";
          const fresh = await reloadAdBlockState();
          if (ctl.signal.aborted) return;
          void loadStats(true);
          if (v.last.status === "none" && !fresh?.apply_pending) {
            setLastWrite(null);
          } else {
            setLastWrite({ fast_apply: settledFa, apply_required: settledReq });
          }
          rulesApplied({
            apply_required: settledReq || !!fresh?.apply_pending,
            fast_apply: isKnownRulesApply(settledFa) ? settledFa : undefined,
          });
          return;
        }
      } catch {
        if (ctl.signal.aborted) return;
      }
      if (ctl.signal.aborted) return;
      if (n < RULES_APPLY_POLL_MAX) timer = setTimeout(tick, RULES_APPLY_POLL_MS);
      else setScheduledLost(true);
    };
    timer = setTimeout(tick, scheduledRound > 0 ? 0 : RULES_APPLY_POLL_MS);
    return () => {
      ctl.abort();
      if (timer) clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isScheduled, lastWrite, scheduledRound]);

  // Old panel: endpoint absent — stay out of the way and never attempt writes or stats reads.
  if (state.error && (state.error.status === 404 || state.error.code === "not_found")) return null;
  if (state.loading && !state.data && !state.error) return null;

  // Transport or server error before any data arrived: fold closed, no write controls.
  if (state.error && !state.data) {
    return (
      <Fold
        title="广告拦截"
        id="adblock"
        testId="adblock-panel"
        summary={<StatusTag kind="failed">读取失败</StatusTag>}
        defaultOpen={false}
      >
        <ApiErrorAlert error={state.error} onRetry={() => void state.reload()} />
      </Fold>
    );
  }

  const data = state.data;
  if (!data) return null;

  // Unavailable (including demo read-only fallback): collapsed degraded fold, zero write controls.
  if (!data.available) {
    return (
      <Fold
        title="广告拦截"
        id="adblock"
        testId="adblock-panel"
        summary={<StatusTag kind="neutral">不可用</StatusTag>}
        defaultOpen={false}
      >
        <div className="adblock-unavail" data-testid="adblock-unavailable-reason">
          {data.reason || "当前未启用广告拦截规则集"}
        </div>
      </Fold>
    );
  }

  const exceptions = data.exceptions ?? [];
  const domains = stats?.domains ?? [];
  const anyBusy = !!act.busy || allowBusy;

  const notifyWrite = (label: string, res: AdBlockWriteResult, fresh: AdBlockView | undefined) => {
    const fa = res.fast_apply;
    const pending = res.apply_required || fa?.status === "required" || fresh?.apply_pending === true;
    if (fa?.status === "failed") {
      message.warning(`${label}已保存，自动生效失败`);
    } else if (fa?.status === "scheduled") {
      message.info(`${label}已保存，将自动生效`);
    } else if (pending) {
      message.info(`${label}已保存，待安装生效`);
    } else if (fa?.status === "applied") {
      message.success(`${label}已保存并生效`);
    } else {
      message.success(`${label}已保存`);
    }
  };

  const afterWrite = async (label: string, res: AdBlockWriteResult) => {
    setLastWrite(res);
    setScheduledLost(false);
    const fresh = await reloadAdBlockState();
    void loadStats(true);
    rulesApplied({
      apply_required: res.apply_required || !!fresh?.apply_pending,
      fast_apply: isKnownRulesApply(res.fast_apply)
        ? res.fast_apply
        : res.fast_apply
          ? { status: "required", reason: res.fast_apply.reason }
          : undefined,
    });
    notifyWrite(label, res, fresh);
  };

  const refreshPanel = async () => {
    if (refreshing) return;
    setRefreshing(true);
    setLastWrite(null);
    setScheduledLost(false);
    expiryCheckedKey.current = null;
    act.clear();
    try {
      await Promise.all([state.reload(true), loadStats(true)]);
    } finally {
      setRefreshing(false);
    }
  };

  const openPreview = (rawDomain: string, fromManual: boolean) => {
    const cleaned = rawDomain.trim();
    if (!cleaned || anyBusy) return;
    void act.run(async () => {
      const res = await api.previewAdBlock({
        action: "preview",
        domain: cleaned,
        rule_set_id: data.rule_set_id,
      });
      setPendingAllow({ input: cleaned, domain: res.domain, scope: res.scope, fromManual });
      setAllowTtl(3600);
      setModalError(null);
    }, fromManual ? "preview:manual" : `preview:${cleaned}`);
  };

  const handleManualSubmit = (e: FormEvent) => {
    e.preventDefault();
    openPreview(manualDomain, true);
  };

  const confirmAllow = async () => {
    if (!pendingAllow || allowBusy) return;
    setAllowBusy(true);
    setModalError(null);
    try {
      const target = pendingAllow;
      const res = await api.mutateAdBlock({
        action: "allow",
        domain: target.domain,
        scope: target.scope,
        ttl_seconds: allowTtl,
        rule_set_id: data.rule_set_id,
      });
      setPendingAllow(null);
      if (target.fromManual) setManualDomain("");
      await afterWrite("放行设置", res);
    } catch (e) {
      setModalError(e instanceof ApiError ? e : new ApiError(0, { error: e instanceof Error ? e.message : String(e) }, "client"));
    } finally {
      setAllowBusy(false);
    }
  };

  const revokeException = (ex: AdBlockException) => {
    if (anyBusy) return;
    void act.run(async () => {
      const res = await api.mutateAdBlock({
        action: "revoke",
        domain: ex.domain,
        scope: ex.scope,
        rule_set_id: data.rule_set_id,
      });
      await afterWrite("撤销设置", res);
    }, `revoke:${ex.scope}:${ex.domain}`);
  };

  const togglePcdn = (enabled: boolean) => {
    if (anyBusy) return;
    void act.run(async () => {
      const res = await api.mutateAdBlock({
        action: "pcdn",
        enabled,
        rule_set_id: data.rule_set_id,
      });
      await afterWrite("PCDN 设置", res);
    }, "pcdn");
  };

  const scopeMismatch = pendingAllow ? pendingAllow.input.toLowerCase() !== pendingAllow.domain.toLowerCase() : false;
  const showHeaderDeployLink =
    data.apply_pending &&
    !(lastWrite && (lastWrite.apply_required || lastWrite.fast_apply?.status === "failed" || lastWrite.fast_apply?.status === "required"));

  return (
    <section className="section adblock-section" id="adblock" aria-labelledby="adblock-heading" data-testid="adblock-panel">
      <div className="section-head adblock-head">
        <div className="adblock-head-title">
          <h2 className="section-title" id="adblock-heading">
            广告拦截
          </h2>
          {data.rule_set_id ? (
            <span className="adblock-meta-id">
              <Mono>{data.rule_set_id}</Mono>
            </span>
          ) : null}
          {data.apply_pending ? (
            <span className="adblock-pending-wrap" data-testid="adblock-apply-pending">
              <StatusTag kind="attention">待安装</StatusTag>
              {showHeaderDeployLink ? <Link to={href("deploy")}>去部署</Link> : null}
            </span>
          ) : null}
        </div>
        <div className="adblock-head-controls">
          <div className="adblock-pcdn-ctl" data-testid="adblock-pcdn">
            <span className="adblock-pcdn-label">PCDN 拦截</span>
            <span className="adblock-pcdn-count num">{data.pcdn_count.toLocaleString()} 条</span>
            <Switch
              size="small"
              checked={data.pcdn_enabled}
              loading={act.busy === "pcdn"}
              disabled={anyBusy}
              aria-label="PCDN 拦截"
              data-testid="adblock-pcdn-switch"
              onChange={(checked) => togglePcdn(checked)}
            />
          </div>
          <Button
            size="small"
            icon={<ReloadOutlined />}
            loading={refreshing || statsLoading}
            aria-label="刷新广告拦截状态"
            data-testid="adblock-refresh"
            onClick={() => void refreshPanel()}
          >
            刷新
          </Button>
        </div>
      </div>

      <Note title="广告拦截">
        统计仅基于近 24 小时保留的嗅探拒绝记录，不含 DNS 直接拦截或已轮转清理的记录，结果可能不全。放行仅排除此广告拦截订阅条目，命中的流量将继续按后续分流规则处理；后缀匹配包含本域和所有子域，临时放行由面板到期发起回收，网关异常时可能延后。PCDN 拦截为独立开关，规则集相关改动无需保存整份拓扑。
      </Note>

      {act.error ? <ApiErrorAlert error={act.error} onClose={act.clear} /> : state.error ? <ApiErrorAlert error={state.error} onRetry={() => void state.reload()} /> : null}
      <ApplyFeedback
        write={lastWrite}
        applyPending={data.apply_pending}
        scheduledLost={scheduledLost}
        onRecheckScheduled={() => setScheduledRound((r) => r + 1)}
      />

      <div className="adblock-grid">
        <div className="adblock-card" data-testid="adblock-stats">
          <div className="adblock-card-head">
            <div className="adblock-card-title-group">
              <h3 className="adblock-card-title">近 24h 拦截排行</h3>
              <Tip title="仅统计近 24 小时保留的嗅探拒绝记录，可能不全">
                <span className="adblock-hint" tabIndex={0} data-testid="adblock-stats-caveat">
                  嗅探拒绝 · 可能不全
                </span>
              </Tip>
            </div>
          </div>

          {statsError ? (
            <div className="adblock-stats-state" data-testid="adblock-stats-error">
              <StatusReason kind="failed" label="统计读取失败" reason={statsError.message} />
              <Button size="small" onClick={() => void loadStats()}>
                重试
              </Button>
            </div>
          ) : stats && !stats.available ? (
            <div className="adblock-stats-state" data-testid="adblock-stats-unavailable">
              <StatusReason kind="neutral" label="统计不可用" reason={stats.reason} />
            </div>
          ) : stats ? (
            <>
              <div className="adblock-metrics" data-testid="adblock-stats-summary">
                <span className="adblock-metric">
                  拒绝 <strong className="num">{stats.total.toLocaleString()}</strong>
                </span>
                <span className="adblock-metric">
                  域名 <strong className="num">{stats.unique_domains.toLocaleString()}</strong>
                </span>
                {stats.unattributed > 0 ? (
                  <span className="adblock-metric">
                    未归因 <strong className="num">{stats.unattributed.toLocaleString()}</strong>
                  </span>
                ) : null}
              </div>
              {domains.length === 0 ? (
                <div className="adblock-empty" data-testid="adblock-domains-empty">
                  {stats.total > 0 || stats.unattributed > 0 || stats.reason
                    ? stats.reason || "无可用域名"
                    : "暂无拦截记录"}
                </div>
              ) : (
                <ul className="adblock-list" data-testid="adblock-top-domains">
                  {domains.map((d) => (
                    <li key={d.domain} className="adblock-row" data-testid={`adblock-rank-${d.domain}`}>
                      <span className="adblock-row-domain">
                        <EllipsisText text={d.domain} mono />
                      </span>
                      <span className="adblock-row-meta">
                        <span className="adblock-row-count num">{d.count.toLocaleString()} 次</span>
                        <span className="adblock-row-time">
                          <TimeText value={d.last_at} />
                        </span>
                      </span>
                      <span className="adblock-row-action">
                        <Button
                          size="small"
                          type="link"
                          className="adblock-row-btn"
                          disabled={anyBusy}
                          loading={act.busy === `preview:${d.domain}`}
                          aria-label={`放行 ${d.domain}`}
                          onClick={() => openPreview(d.domain, false)}
                        >
                          放行
                        </Button>
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </>
          ) : (
            <div className="adblock-empty">加载统计中…</div>
          )}
        </div>

        <div className="adblock-card" data-testid="adblock-exceptions">
          <div className="adblock-card-head">
            <div className="adblock-card-title-group">
              <h3 className="adblock-card-title">放行例外</h3>
              <span className="adblock-card-count num">{exceptions.length} 条</span>
            </div>
          </div>

          <form className="adblock-manual-form" onSubmit={handleManualSubmit}>
            <Input
              size="small"
              value={manualDomain}
              onChange={(e) => setManualDomain(e.target.value)}
              placeholder="输入域名，如 ads.example.com"
              autoComplete="off"
              allowClear
              disabled={anyBusy}
              aria-label="手动放行域名"
              data-testid="adblock-manual-input"
            />
            <Button
              size="small"
              type="primary"
              htmlType="submit"
              disabled={!manualDomain.trim() || anyBusy}
              loading={act.busy === "preview:manual"}
              data-testid="adblock-manual-submit"
            >
              放行
            </Button>
          </form>

          {exceptions.length === 0 ? (
            <div className="adblock-empty">暂无放行例外</div>
          ) : (
            <ul className="adblock-list" data-testid="adblock-exception-list">
              {exceptions.map((ex) => {
                const key = `${ex.scope}:${ex.domain}`;
                return (
                  <li
                    key={key}
                    className={`adblock-row adblock-ex-row${ex.retiring ? " is-retiring" : ""}`}
                    data-testid={`adblock-ex-${ex.domain}`}
                    data-retiring={ex.retiring ? "true" : undefined}
                  >
                    <span className="adblock-row-domain">
                      <EllipsisText text={ex.domain} mono />
                    </span>
                    <span className="adblock-row-meta">
                      <span className="adblock-scope-word">{ex.scope === "suffix" ? "后缀" : "精确"}</span>
                      <span className="adblock-row-time">{ex.expires_at ? <TimeText value={ex.expires_at} /> : "永久"}</span>
                    </span>
                    <span className="adblock-row-action">
                      {ex.retiring ? (
                        <StatusTag kind="attention" data-testid={`adblock-retiring-${ex.domain}`}>
                          待撤销
                        </StatusTag>
                      ) : (
                        <Button
                          size="small"
                          type="link"
                          danger
                          className="adblock-row-btn"
                          disabled={anyBusy}
                          loading={act.busy === `revoke:${key}`}
                          aria-label={`撤销 ${ex.domain}`}
                          onClick={() => revokeException(ex)}
                        >
                          撤销
                        </Button>
                      )}
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </div>

      <Modal
        open={!!pendingAllow}
        title="确认放行域名"
        okText="确认放行"
        cancelText="取消"
        confirmLoading={allowBusy}
        maskClosable={!allowBusy}
        onCancel={() => {
          if (allowBusy) return;
          setPendingAllow(null);
          setModalError(null);
        }}
        onOk={() => void confirmAllow()}
        destroyOnHidden
      >
        {pendingAllow ? (
          <div className="adblock-modal-body" data-testid="adblock-allow-modal">
            {modalError ? <ApiErrorAlert error={modalError} onClose={() => setModalError(null)} /> : null}
            <Facts
              labelMin={72}
              items={[
                ...(scopeMismatch ? ([["请求域名", <Mono key="req">{pendingAllow.input}</Mono>]] as [string, JSX.Element][]) : []),
                [
                  "放行目标",
                  <span key="dom" data-testid="adblock-preview-domain">
                    <Mono>{pendingAllow.domain}</Mono>
                  </span>,
                ],
                [
                  "匹配范围",
                  <span key="scope" data-testid="adblock-preview-scope">
                    {pendingAllow.scope === "suffix"
                      ? `后缀（含本域 ${pendingAllow.domain} 和所有子域）`
                      : `精确域名（仅 ${pendingAllow.domain}）`}
                  </span>,
                ],
              ]}
            />
            <div className="adblock-ttl-block">
              <div className="adblock-ttl-label" id="adblock-ttl-heading">
                放行时长
              </div>
              <div className="adblock-ttl-group" role="radiogroup" aria-labelledby="adblock-ttl-heading" data-testid="adblock-ttl-group">
                {TTL_OPTIONS.map((opt) => (
                  <button
                    key={opt.value}
                    type="button"
                    role="radio"
                    aria-checked={allowTtl === opt.value}
                    className={`adblock-ttl-btn${allowTtl === opt.value ? " selected" : ""}`}
                    disabled={allowBusy}
                    onClick={() => setAllowTtl(opt.value)}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
            <div className="adblock-modal-note" data-testid="adblock-allow-scope-note">
              仅排除此广告拦截订阅条目并继续后续规则，后缀匹配含本域和所有子域，临时放行由面板到期发起回收（网关异常时可能延后）。
            </div>
          </div>
        ) : null}
      </Modal>
    </section>
  );
}
