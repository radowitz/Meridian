import { Typography } from "antd";
import type { RelaySpeed, RelayStatus, SharingRelay } from "./types";
import { StatusTag, type StatusKind } from "./ui_base";
import { formatRelative, Tip } from "./ui_display";

export const RELAY_STATUS: Record<RelayStatus, { kind: StatusKind; label: string; help: string }> = {
  active: { kind: "ok", label: "分担中", help: "按质量权重接收新连接" },
  reduced: { kind: "attention", label: "已降权", help: "新连接的份额被压低" },
  standby: { kind: "attention", label: "暂停分配", help: "不再分配新连接，已有连接保留" },
  evicted: { kind: "failed", label: "已剔除", help: "不通或测速判定限速：不再分配新连接，继续测速" },
  recovering: { kind: "running", label: "逐步加回", help: "测速恢复：从小份额起逐步加回" },
  disabled: { kind: "neutral", label: "手动停用", help: "手动覆盖：不分配新连接" },
  unknown: { kind: "unverified", label: "未知", help: "网关还没有报告" },
};

const SOLE = { kind: "ok" as StatusKind, label: "独自承载", help: "组内只有这一台中继，由它承载全部新连接" };

/**
 * Retained only because it is alone in its group (no other relay there can
 * carry, so the gateway never releases it), answering well and not
 * throttled: it carries as it should, nothing to handle.
 */
export function soleCarrier(r: SharingRelay, all: SharingRelay[]): boolean {
  if (r.status !== "reduced" || r.reason !== "retained_best" || r.grade !== "good" || r.speed?.qos === "throttled") return false;
  return !all.some((o) => o.id !== r.id && (o.group ?? "main") === (r.group ?? "main") && o.status !== "disabled");
}

/** The status shown for a relay (see soleCarrier). */
export function relayStatusView(r: SharingRelay, all: SharingRelay[]): { kind: StatusKind; label: string; help: string } {
  return soleCarrier(r, all) ? SOLE : RELAY_STATUS[r.status] ?? RELAY_STATUS.unknown;
}

/** One line per relay: "186 Mbit/s · 12 分钟前"; only a throttled relay is colored. */
export function SpeedLine({ sp, testId }: { sp?: RelaySpeed; testId?: string }) {
  if (!sp || sp.qos === "off") return <Typography.Text type="secondary" data-testid={testId}>{sp ? "测速关闭" : "未测速"}</Typography.Text>;
  const mbps = sp.mbps !== undefined ? `${Math.round(sp.mbps)} Mbit/s` : "";
  const ago = sp.at ? formatRelative(new Date(sp.at)) : "";
  const tip = `基准 ${Math.round(sp.baseline_mbps)} Mbit/s（${sp.baseline_src === "p90" ? "近期 P90" : "标称"}）· 限速 < ${Math.round(sp.threshold_mbps)} · 恢复 ≥ ${Math.round(sp.recover_mbps)}`;
  return (
    <Tip title={tip}>
      <span className="nowrap" data-testid={testId} tabIndex={0}>
        {sp.qos === "throttled" ? (
          <StatusTag kind="failed">限速 {mbps || "—"}</StatusTag>
        ) : mbps ? (
          mbps
        ) : (
          <Typography.Text type="secondary">未测速</Typography.Text>
        )}
        {ago ? <Typography.Text type="secondary"> · {ago}</Typography.Text> : null}
      </span>
    </Tip>
  );
}
