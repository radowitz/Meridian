// Domestic relay sharing, as measured and decided by the gateway.
import { Alert, Typography } from "antd";
import type { ReactNode } from "react";
import { LatencyBadge } from "./LatencyBadge";
import { SpeedLine, relayStatusView, soleCarrier } from "./RelaySummary";
import type { PathGrade, PathMeasured, Sharing, SharingRelay } from "./types";
import { DataTable, EllipsisText, KV, Note, StatusTag, TimeText, Tip, bytes, formatRelative, type StatusKind } from "./ui";

export { PathQualitySettings, sharingRelays } from "./PathQualitySettings";
export { RELAY_STATUS, relayStatusView, soleCarrier, SpeedLine } from "./RelaySummary";

export const GRADE: Record<PathGrade, { kind: StatusKind; label: string }> = {
  good: { kind: "ok", label: "良好" },
  mild: { kind: "attention", label: "轻度劣化" },
  poor: { kind: "failed", label: "低于下限" },
  down: { kind: "failed", label: "不通" },
  none: { kind: "unverified", label: "未测量" },
};

export const REASON: Record<string, string> = {
  down: "完全不通（含经它到主枢纽不通）",
  poor_loss: "丢包高于可用下限",
  poor_rtt: "时延高于可用下限",
  no_throughput: "吞吐探测不达标（小包通、没有速率）",
  no_delivery: "TCP 发出去收不到回包（有业务时）",
  mild_loss: "丢包轻度升高",
  mild_rtt: "时延轻度升高",
  rtt_inflation: "有负载时时延膨胀",
  low_delivery: "单位权重的下行量远低于其他中继",
  relapse: "加回过程中再次变差",
  qos_throttled: "测速连续两次低于限速阈值",
  qos_recovered: "测速回到恢复阈值以上",
  retained_best: "全部低于下限，保留最好的一台独占承载（不切备线）",
  recovered: "已恢复",
  manual: "手动覆盖",
};

const OUTER_REASON: Record<string, string> = {
  v4_down: "IPv4 连续两轮没有应答，切到 IPv6",
  v4_recovered: "IPv4 恢复，切回 IPv4",
  v4_probe_failed: "试切 IPv4 没有应答，回到 IPv6，稍后再试",
  v6_down: "IPv6 没有应答，改试 IPv4",
  kernel_drift: "安装后接口回到了文件里的地址，已恢复控制器选择的地址",
  v4_trying: "正在验证 IPv4（这一轮没有应答就回到 IPv6）",
};

/** The address family a relay is reached on, with the last automatic switch (a dual leg). */
export function outerText(r: SharingRelay): { label: string; tip: string } | null {
  if (!r.outer) return null;
  const label = r.outer === "v6" ? "IPv6" : "IPv4";
  const dual = !!r.outer_since || !!r.outer_reason;
  const tip = [
    `经 ${label} 连到这台中继`,
    dual ? "IPv4 优先：IPv4 不通时自动切 IPv6，恢复后自动切回；两个都不通时按中继不通处理" : "",
    r.outer_since ? `上次切换 ${formatRelative(new Date(r.outer_since))}` : "",
    r.outer_reason ? OUTER_REASON[r.outer_reason] ?? r.outer_reason : "",
  ]
    .filter(Boolean)
    .join("\n");
  return { label, tip };
}

/** The family next to the relay's interface: IPv4 plain, IPv6 (a fallback or a fixed IPv6 dial) marked. */
function OuterTag({ r }: { r: SharingRelay }) {
  const o = outerText(r);
  if (!o) return null;
  return (
    <Tip title={<span style={{ whiteSpace: "pre-line" }}>{o.tip}</span>}>
      <span data-testid={`relay-outer-${r.id}`} tabIndex={0}>
        {r.outer === "v6" ? <StatusTag kind="attention">{o.label}</StatusTag> : <span className="muted">{o.label}</span>}
      </span>
    </Tip>
  );
}

function rate(bps: number) {
  return `${bytes(bps)}/s`;
}

function Measured({ m }: { m?: PathMeasured }) {
  if (!m || !m.at) return <Typography.Text type="secondary">未测量</Typography.Text>;
  const v = (x: number | undefined, unit: string, digits = 0) => (x === undefined ? "—" : `${x.toFixed(digits)}${unit}`);
  return (
    <Tip title={`本轮：时延 ${v(m.last_rtt_ms, " ms", 1)}，丢包 ${v(m.last_loss_pct, "%", 0)}；左侧为多轮平滑值`}>
      <span data-testid="measured">
        <LatencyBadge ms={m.rtt_ms} /> · 丢包 {v(m.loss_pct, "%", 1)}{" "}
        <Typography.Text type="secondary">
          （网关测量，<TimeText value={m.at} />）
        </Typography.Text>
      </span>
    </Tip>
  );
}

/** "45 ms · 0.0%" for compact rows; the smoothed and last values with the time on hover. */
function MeasuredShort({ m }: { m?: PathMeasured }) {
  if (!m || !m.at) return <Typography.Text type="secondary">未测量</Typography.Text>;
  const v = (x: number | undefined, unit: string, digits = 0) => (x === undefined ? "—" : `${x.toFixed(digits)}${unit}`);
  return (
    <Tip
      title={
        <span>
          时延 {v(m.rtt_ms, " ms")} · 丢包 {v(m.loss_pct, "%", 1)}（多轮平滑，网关测量，<TimeText value={m.at} />）；本轮：时延 {v(m.last_rtt_ms, " ms", 1)}，丢包 {v(m.last_loss_pct, "%", 0)}
        </span>
      }
    >
      <span data-testid="measured" className="nowrap" tabIndex={0}>
        <LatencyBadge ms={m.rtt_ms} /> · {v(m.loss_pct, "%", 1)}
      </span>
    </Tip>
  );
}

function ProbeCell({ r }: { r: SharingRelay }) {
  const p = r.probe;
  if (!p || !p.at) return <Typography.Text type="secondary">{p && p.bytes_today ? `今日 ${bytes(p.bytes_today)}` : "未探测"}</Typography.Text>;
  const speed = `${p.kbps !== undefined ? `${(p.kbps / 1000).toFixed(1)} Mbit/s` : "—"}${p.loss_pct !== undefined ? ` · 丢 ${p.loss_pct.toFixed(0)}%` : ""}`;
  // Two lines: verdict + speed, then when and today's bytes.
  return (
    <span data-testid={`probe-${r.id}`} className="cell-stack">
      <span className="cell-line" title={speed}>
        {p.ok === false ? <StatusTag kind="failed">不达标</StatusTag> : p.ok ? <span className="muted">达标</span> : null}
        {p.ok !== undefined ? " " : null}
        {speed}
      </span>
      <Typography.Text type="secondary" className="cell-line">
        <TimeText value={p.at} /> · 今日 {bytes(p.bytes_today)}
      </Typography.Text>
    </span>
  );
}

/** The relays as the gateway recorded them, the backup path, and the costs. */
export function RelaySharingView({ s, compact }: { s: Sharing; compact?: boolean }) {
  const total = s.relays.reduce((n, r) => n + r.weight, 0);
  const head: ReactNode[] = [];
  if (!s.known) {
    head.push(
      <Alert
        key="unknown"
        type="warning"
        showIcon
        message="网关的中继状态未知"
        description={s.message || s.code}
        style={{ marginBottom: 8 }}
        data-testid="sharing-unknown"
      />,
    );
  }
  if (s.controller === "shell") {
    head.push(
      <Alert key="fb" type="warning" showIcon style={{ marginBottom: 8 }} message="应急规则在运行" description="网关上的控制程序不可用：可达的中继平均分担，只按通断剔除，不做质量测量。" data-testid="sharing-fallback" />,
    );
  }
  if (s.alert && s.alert !== "on_backup" && s.alert !== "on_backup_returning") {
    head.push(<Alert key="alert" type="error" showIcon style={{ marginBottom: 8 }} message={s.alert_text || s.alert} data-testid="sharing-alert" />);
  }
  const grouped = !!s.backup_group;
  const share = (r: SharingRelay) =>
    s.path === "backup" && !grouped ? "0%（备用枢纽承载）" : total > 0 ? `${((r.weight / 10) | 0).toString()}%` : "—";
  const groupName = (r: SharingRelay) => (r.group === "backup" ? `备用组 · ${s.backup_group?.name ?? ""}` : "主组");
  const facts = (
    <div className="kv-list">
      <KV label="承载">
        <span data-testid="sharing-path">
          {s.path === "backup" ? (
            <StatusTag kind="attention">
              {grouped ? `备用组 · ${s.backup_group?.name ?? ""}` : `备用枢纽 ${s.backup?.name ?? ""}`}
            </StatusTag>
          ) : s.path === "main" ? (
            <span className="muted">{grouped ? "主组" : "主链路（多中继分担）"}</span>
          ) : (
            <Typography.Text type="secondary">未知</Typography.Text>
          )}
        </span>
      </KV>
      <KV label="上次切换枢纽">
        <TimeText value={s.switched} empty="从未" />
      </KV>
      {s.beat ? (
        <KV label="记录于">
          <TimeText value={s.beat} />
        </KV>
      ) : null}
      {s.backup ? (
        <KV label="备用枢纽">
          <span data-testid="sharing-backup" className="inline-status">
            <span className="sr-only">备用枢纽 </span>
            <EllipsisText text={`${s.backup.name}（WG over WSS，${s.backup.iface}）`} />
            <StatusTag kind={GRADE[s.backup.grade]?.kind ?? "unverified"}>{GRADE[s.backup.grade]?.label ?? s.backup.grade}</StatusTag>
            {compact ? <MeasuredShort m={s.backup.measured} /> : <Measured m={s.backup.measured} />}
          </span>
        </KV>
      ) : null}
    </div>
  );
  if (compact) {
    // In a tile: one compact row per relay; details on hover and on the exits page.
    return (
      <div data-testid="relay-sharing">
        {head}
        {facts}
        <ul className="relay-rows" aria-label="中继">
          {s.relays.map((r) => {
            const st = relayStatusView(r, s.relays);
            const tip = [
              r.name,
              r.iface ? `接口 ${r.iface}` : "",
              outerText(r)?.tip ?? "",
              `${st.label}：${st.help}`,
              r.reason && r.status !== "active" && !soleCarrier(r, s.relays) ? REASON[r.reason] ?? r.reason : "",
              r.drain ? "已有连接正被清理" : "",
            ]
              .filter(Boolean)
              .join("\n");
            return (
              <li key={r.id} className="relay-row">
                <Tip title={<span style={{ whiteSpace: "pre-line" }}>{tip}</span>}>
                  <span className="relay-row-name" tabIndex={0}>
                    {r.name}
                    {grouped ? <span className="muted"> · {r.group === "backup" ? "备用组" : "主组"}</span> : null}
                    {s.designated === r.id ? <span className="muted">· 指定</span> : null}
                    {r.outer === "v6" ? <span className="muted"> · IPv6</span> : null}
                  </span>
                </Tip>
                <span data-testid={`relay-status-${r.id}`}>
                  <StatusTag kind={st.kind} title={st.help}>
                    {st.label}
                  </StatusTag>
                </span>
                <span className="relay-row-share" data-testid={`relay-weight-${r.id}`}>
                  {s.path === "backup" && !grouped ? (
                    <Tip title="0%（备用枢纽承载）">
                      <span>
                        0%<span className="sr-only">（备用枢纽承载）</span>
                      </span>
                    </Tip>
                  ) : (
                    share(r)
                  )}
                </span>
                <span className="relay-row-q">
                  <SpeedLine sp={r.speed} testId={`relay-speed-${r.id}`} />
                </span>
                {r.drain ? (
                  <span className="sr-only" data-testid={`relay-drain-${r.id}`}>
                    已有连接正被清理
                  </span>
                ) : null}
              </li>
            );
          })}
        </ul>
      </div>
    );
  }
  return (
    <div data-testid="relay-sharing">
      {head}
      {facts}
      {/* Fixed layout: the declared widths (940 px) are what the browser uses, and the
          one-line cells are cut inside them instead of widening the table (974 px at 1280). */}
      <DataTable<SharingRelay>
        size="small"
        rowKey="id"
        dataSource={s.relays}
        tableLayout="fixed"
        columns={[
          {
            title: "中继",
            kind: "flex",
            width: 150,
            render: (_, r) => (
              <div className="cell-stack">
                <span className="inline-status">
                  <EllipsisText text={r.name} />
                  {s.designated === r.id ? <span className="muted relay-designated" title="本机自己的组解析等无中继标记的流量走它">· 指定</span> : null}
                </span>
                {r.iface ? (
                  <span className="inline-status">
                    <EllipsisText className="muted" mono text={r.iface} />
                    <OuterTag r={r} />
                  </span>
                ) : null}
              </div>
            ),
          },
          ...(grouped
            ? [
                {
                  title: "组",
                  kind: "fixed" as const,
                  width: 110,
                  render: (_: unknown, r: SharingRelay) => (
                    <span data-testid={`relay-group-${r.id}`} className="cell-line">
                      <EllipsisText text={groupName(r)} />
                    </span>
                  ),
                },
              ]
            : []),
          {
            title: "状态",
            kind: "flex",
            width: 170,
            render: (_, r) => {
              const st = relayStatusView(r, s.relays);
              // At most two lines: the tag (and a short "清理中" tag), then the reason with its time on one cut line.
              const why = r.reason && r.status !== "active" && !soleCarrier(r, s.relays) ? REASON[r.reason] ?? r.reason : "";
              const since = r.status_since && !r.status_since.startsWith("0001-") ? formatRelative(new Date(r.status_since)) : "";
              return (
                <div className="cell-stack">
                  <span className="inline-status">
                    <span data-testid={`relay-status-${r.id}`}>
                      <StatusTag kind={st.kind} title={st.help}>
                        {st.label}
                      </StatusTag>
                    </span>
                    {r.drain ? (
                      <Tip title="已有连接正被清理">
                        <StatusTag kind="failed" data-testid={`relay-drain-${r.id}`}>
                          清理中<span className="sr-only">：已有连接正被清理</span>
                        </StatusTag>
                      </Tip>
                    ) : null}
                  </span>
                  {why ? <EllipsisText className="cell-small muted" text={since ? `${why}，${since}` : why} /> : null}
                </div>
              );
            },
          },
          {
            title: "新连接份额",
            kind: "fixed",
            align: "right",
            width: 100,
            render: (_, r) => (
              <span data-testid={`relay-weight-${r.id}`} className="cell-line">
                <EllipsisText text={share(r)} />
              </span>
            ),
          },
          {
            title: "测速",
            kind: "flex",
            width: 180,
            render: (_, r) => (
              <div className="cell-stack">
                <SpeedLine sp={r.speed} testId={`relay-speed-${r.id}`} />
                <span className="cell-line cell-small muted">
                  <MeasuredShort m={r.measured} />
                </span>
              </div>
            ),
          },
          {
            title: "流量",
            kind: "flex",
            width: 170,
            render: (_: unknown, r: SharingRelay) => (
              <span className="cell-stack cell-small">
                <span className="cell-line">
                  ↓ {rate(r.traffic.rx_bps)} ↑ {rate(r.traffic.tx_bps)}
                </span>
                <EllipsisText className="muted" text={`累计 ↓ ${bytes(r.traffic.rx_bytes)} ↑ ${bytes(r.traffic.tx_bytes)} · 新连接 ${r.traffic.new_conns}`} />
              </span>
            ),
          },
          { title: "吞吐探测", kind: "flex", width: 170, render: (_: unknown, r: SharingRelay) => <ProbeCell r={r} /> },
        ]}
      />
      <Note title="中继分担的代价">
        <div>
            <span data-testid="sharing-impact">断连影响：{s.eviction_impact}</span>
        </div>
        <div>
            <span data-testid="sharing-probe-cost">
              {s.probe_cost.enabled ? (
                <>
                  吞吐探测会消耗中继的计费流量（面板估算）：每次约 {bytes(s.probe_cost.bytes_per_probe)}（上下行合计），每台中继每天最多 {s.probe_cost.max_probes_per_day} 次、约 {bytes(s.probe_cost.max_bytes_per_day)}（预算 {bytes(s.probe_cost.daily_budget_bytes)}）。{s.probe_cost.trigger}
                </>
              ) : (
                "吞吐探测已关闭：没有探测流量；“小包通、没有速率”只能靠被动信号（有业务时 TCP 收不到回包、负载下时延膨胀等）发现。"
              )}
            </span>
        </div>
        {s.speed_test_cost ? (
          <div>
            <span data-testid="sharing-speed-cost">{speedCostText(s.speed_test_cost)}</span>
          </div>
        ) : null}
      </Note>
    </div>
  );
}

function speedCostText(c: NonNullable<Sharing["speed_test_cost"]>) {
  return c.enabled ? `测速约 ${bytes(c.bytes_per_day)}/天/中继（${c.tests_per_day} 次 × ${bytes(c.bytes_per_test)}，估算）` : "测速已关闭";
}
