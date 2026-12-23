// Probe traffic and cost in this form are estimates based on the policy settings.
import { Checkbox, Divider, Form, InputNumber, Select, Space, Typography } from "antd";
import type { PathQuality, RelayOverride, Topology } from "./types";
import { PATH_QUALITY_DEFAULTS, probeCostBytes } from "./types";
import { Help, Note, bytes } from "./ui";

type NumKey = keyof typeof PATH_QUALITY_DEFAULTS;

const FIELDS: { key: NumKey; label: string; unit: string; min: number; max: number; help?: string }[] = [
  { key: "mild_loss_permille", label: "轻度劣化：丢包", unit: "‰", min: 1, max: 999 },
  { key: "mild_rtt_ms", label: "轻度劣化：时延", unit: "ms", min: 10, max: 5000 },
  { key: "poor_loss_permille", label: "可用下限：丢包", unit: "‰", min: 1, max: 1000 },
  { key: "poor_rtt_ms", label: "可用下限：时延", unit: "ms", min: 10, max: 10000 },
  { key: "reduce_after_sec", label: "轻度劣化多久降权", unit: "秒", min: 5, max: 3600 },
  { key: "standby_after_sec", label: "轻度劣化多久停止分配", unit: "秒", min: 5, max: 3600 },
  { key: "evict_after_sec", label: "低于下限多久剔除", unit: "秒", min: 5, max: 3600 },
  { key: "down_after_sec", label: "完全不通多久剔除", unit: "秒", min: 5, max: 600 },
  { key: "recover_after_sec", label: "良好多久开始加回", unit: "秒", min: 10, max: 7200 },
  { key: "ramp_step_sec", label: "加回每步（25%→50%→100%）", unit: "秒", min: 5, max: 600 },
  { key: "backup_after_sec", label: "全部剔除多久改走备用枢纽", unit: "秒", min: 5, max: 3600 },
  { key: "return_after_sec", label: "主链路良好多久切回", unit: "秒", min: 10, max: 7200 },
  { key: "min_dwell_sec", label: "两次切换枢纽最短间隔", unit: "秒", min: 10, max: 7200 },
  { key: "switch_advantage_pct", label: "按质量切换所需优势", unit: "%", min: 5, max: 200 },
];

const PROBE_FIELDS: { key: NumKey; label: string; unit: string; min: number; max: number }[] = [
  { key: "probe_bytes", label: "每次探测大小（单向）", unit: "字节", min: 16384, max: 16777216 },
  { key: "probe_rate_kbps", label: "探测速率", unit: "kbit/s", min: 100, max: 1000000 },
  { key: "probe_min_interval_sec", label: "同一中继最短间隔", unit: "秒", min: 60, max: 86400 },
  { key: "probe_daily_budget_mb", label: "每台中继每天预算", unit: "MB", min: 1, max: 10240 },
  { key: "probe_floor_kbps", label: "吞吐下限", unit: "kbit/s", min: 32, max: 1000000 },
  { key: "probe_loss_permille", label: "探测丢包上限", unit: "‰", min: 10, max: 990 },
];

const SPEED_FIELDS: { key: NumKey; label: string; unit: string; min: number; max: number }[] = [
  { key: "speed_test_interval_sec", label: "测速间隔", unit: "秒", min: 300, max: 86400 },
  { key: "qos_throttle_pct", label: "限速阈值（基准的）", unit: "%", min: 5, max: 90 },
  { key: "qos_recover_pct", label: "恢复阈值（基准的）", unit: "%", min: 10, max: 100 },
  { key: "qos_baseline_days", label: "基准窗口", unit: "天", min: 1, max: 30 },
  { key: "nominal_mbps", label: "标称带宽", unit: "Mbit/s", min: 1, max: 100000 },
];

/** Relays the gateway shares across (role relay with an enabled, non-standby link from the gateway). */
export function sharingRelays(t: Topology) {
  const gw = t.nodes.find((n) => n.role === "gateway")?.id;
  const linked = new Set<string>();
  for (const l of t.links) {
    if (!l.enabled || l.standby || !["direct_wg", "wg_over_wss", "udp_wss_failover"].includes(l.transport)) continue;
    if (l.from === gw) linked.add(l.to);
    if (l.to === gw) linked.add(l.from);
  }
  return t.nodes.filter((n) => n.role === "relay" && linked.has(n.id)).sort((a, b) => (a.id < b.id ? -1 : 1));
}

/** The relay-sharing settings inside the gateway settings drawer. */
export function PathQualitySettings({ topo, onChange }: { topo: Topology; onChange: (pq: PathQuality | undefined) => void }) {
  const pq: PathQuality = topo.settings.path_quality ?? {};
  const relays = sharingRelays(topo);
  const set = (p: Partial<PathQuality>) => {
    const next: PathQuality = { ...pq, ...p };
    for (const k of Object.keys(next) as (keyof PathQuality)[]) {
      const v = next[k];
      if (v === undefined || v === null || v === 0 || v === false || (Array.isArray(v) && v.length === 0)) delete next[k];
    }
    onChange(Object.keys(next).length ? next : undefined);
  };
  const num = (f: { key: NumKey; label: string; unit: string; min: number; max: number }) => (
    <Form.Item key={f.key} label={`${f.label}（${f.unit}）`} style={{ marginBottom: 8 }}>
      <InputNumber
        aria-label={f.label}
        min={f.min}
        max={f.max}
        placeholder={`默认 ${PATH_QUALITY_DEFAULTS[f.key]}`}
        value={pq[f.key] || null}
        onChange={(v) => set({ [f.key]: typeof v === "number" ? v : undefined } as Partial<PathQuality>)}
        style={{ width: "100%" }}
      />
    </Form.Item>
  );
  const eff = (k: NumKey) => pq[k] || PATH_QUALITY_DEFAULTS[k];
  const per = probeCostBytes(eff("probe_bytes"));
  const budget = eff("probe_daily_budget_mb") * 1024 * 1024;
  const perDay = Math.min(Math.floor(86400 / eff("probe_min_interval_sec")), Math.floor(budget / per));
  const overrides = pq.overrides ?? [];
  const ov = (id: string) => overrides.find((o) => o.relay === id);
  // An override that is only a nominal bandwidth keeps the relay automatic.
  const setOv = (id: string, o: RelayOverride | null) => {
    const rest = overrides.filter((x) => x.relay !== id);
    const nominal = ov(id)?.nominal_mbps;
    const next: RelayOverride | null = o ? { ...o, ...(nominal && o.nominal_mbps === undefined ? { nominal_mbps: nominal } : {}) } : nominal ? { relay: id, nominal_mbps: nominal } : null;
    set({ overrides: next ? [...rest, next] : rest });
  };
  const setNominal = (id: string, v: number | undefined) => {
    const rest = overrides.filter((x) => x.relay !== id);
    const { nominal_mbps: _, ...cur } = ov(id) ?? { relay: id };
    const next: RelayOverride = v ? { ...cur, relay: id, nominal_mbps: v } : { ...cur, relay: id };
    const empty = !next.disabled && !next.weight && !next.nominal_mbps;
    set({ overrides: empty ? rest : [...rest, next] });
  };
  const sizeMB = pq.speed_test_mb || PATH_QUALITY_DEFAULTS.speed_test_mb;
  const speedPerDay = Math.floor(86400 / eff("speed_test_interval_sec")) * sizeMB * 1024 * 1024;
  return (
    <div data-testid="path-quality-settings">
      <Help title="链路质量设置说明">
        {relays.length >= 2
          ? `网关连着 ${relays.length} 台中继：新连接等权分担（同一连接始终走同一台中继）；定时测速低于基准的限速阈值两次即暂停分配，回到恢复阈值再加回；时延和丢包只显示。留空即默认值；修改要安装到网关后才生效。`
          : "只有一台中继时不做分担；有 Mesh 腿时，共用的质量阈值与冷却设置仍对枢纽的双腿选择生效。"}
      </Help>
      {topo.links.some((l) => l.enabled && l.transport === "cf_mesh") ? <>
        <Note>同出口双腿使用下方「可用下限」丢包 / 时延、切换优势、主链路良好多久切回与最短切换间隔。完全无响应一轮即切换；双断黑洞。修改须重新下发枢纽。</Note>
        <Form.Item label="Mesh 双腿采样窗口（每轮 5 个探测包，默认 6 轮）">
          <InputNumber aria-label="Mesh 双腿采样窗口" min={1} max={60} value={pq.mesh_window_samples ?? null} placeholder="默认 6" onChange={(v) => set({ mesh_window_samples: typeof v === "number" ? v : undefined })} />
        </Form.Item>
      </> : null}
      {FIELDS.map(num)}
      <Form.Item style={{ marginBottom: 8 }}>
        <Checkbox checked={!!pq.keep_connections_on_evict} onChange={(e) => set({ keep_connections_on_evict: e.target.checked })}>
          剔除时保留已有连接
        </Checkbox>
        <Note inline>默认关闭：剔除时重置该中继上的 TCP 连接，让应用在健康的中继上重连。</Note>
      </Form.Item>
      <Divider orientation="left" plain style={{ margin: "8px 0" }}>
        测速（消耗中继计费流量）
      </Divider>
      <Form.Item style={{ marginBottom: 8 }}>
        <Checkbox checked={!pq.speed_test_off} onChange={(e) => set({ speed_test_off: !e.target.checked })} aria-label="启用测速">
          启用
        </Checkbox>
      </Form.Item>
      {!pq.speed_test_off ? (
        <>
          <Form.Item label="每次测速大小（MB）" style={{ marginBottom: 8 }}>
            <Select
              aria-label="每次测速大小"
              value={pq.speed_test_mb || null}
              placeholder={`默认 ${PATH_QUALITY_DEFAULTS.speed_test_mb}`}
              allowClear
              onChange={(v: number | undefined) => set({ speed_test_mb: v })}
              options={[5, 10, 20, 50].map((n) => ({ value: n, label: `${n} MB` }))}
              style={{ width: "100%" }}
            />
          </Form.Item>
          {SPEED_FIELDS.map(num)}
        </>
      ) : null}
      <Note testId="speed-cost-estimate">{pq.speed_test_off ? "测速已关闭" : `约 ${bytes(speedPerDay)}/天/中继（估算）`}</Note>
      {(pq.qos_throttle_pct || PATH_QUALITY_DEFAULTS.qos_throttle_pct) >= (pq.qos_recover_pct || PATH_QUALITY_DEFAULTS.qos_recover_pct) ? (
        <Typography.Text type="danger" data-testid="qos-pct-invalid">限速阈值须低于恢复阈值</Typography.Text>
      ) : null}
      <Divider orientation="left" plain style={{ margin: "8px 0" }}>
        吞吐探测（消耗中继计费流量）
      </Divider>
      <Form.Item style={{ marginBottom: 8 }}>
        <Checkbox checked={!pq.probe_off} onChange={(e) => set({ probe_off: !e.target.checked })} aria-label="启用吞吐探测">
          启用（被动信号可疑时触发）
        </Checkbox>
      </Form.Item>
      {PROBE_FIELDS.map(num)}
      <Note testId="probe-cost-estimate">
        {pq.probe_off
          ? "已关闭：不产生探测流量。"
          : `估算：每次约 ${bytes(per)}（上下行合计，含包头），每台中继每天最多 ${perDay} 次、约 ${bytes(perDay * per)}。`}
      </Note>
      {relays.length >= 1 ? (
        <>
          <Divider orientation="left" plain style={{ margin: "8px 0" }}>
            {relays.length >= 2 ? "手动覆盖（默认全自动）" : "标称带宽"}
          </Divider>
          {relays.map((r) => {
            const o = ov(r.id);
            const mode = o?.disabled ? "disabled" : o?.weight ? "fixed" : "auto";
            return (
              <Form.Item key={r.id} label={r.name || r.id} style={{ marginBottom: 8 }}>
                <Space wrap>
                  {relays.length >= 2 ? <Select
                    aria-label={`覆盖 ${r.id}`}
                    value={mode}
                    style={{ width: 120 }}
                    onChange={(m: string) => setOv(r.id, m === "auto" ? null : m === "disabled" ? { relay: r.id, disabled: true } : { relay: r.id, weight: o?.weight || 50 })}
                    options={[
                      { value: "auto", label: "自动" },
                      { value: "disabled", label: "停用" },
                      { value: "fixed", label: "固定权重" },
                    ]}
                  /> : null}
                  {mode === "fixed" ? (
                    <InputNumber aria-label={`权重 ${r.id}`} min={1} max={100} value={o?.weight} onChange={(v) => setOv(r.id, { relay: r.id, weight: typeof v === "number" ? v : 50 })} />
                  ) : null}
                  <InputNumber
                    aria-label={`标称带宽 ${r.id}`}
                    min={1}
                    max={100000}
                    addonAfter="Mbit/s"
                    placeholder={`默认 ${eff("nominal_mbps")}`}
                    value={o?.nominal_mbps ?? null}
                    onChange={(v) => setNominal(r.id, typeof v === "number" ? v : undefined)}
                    style={{ width: 170 }}
                  />
                </Space>
              </Form.Item>
            );
          })}
        </>
      ) : null}
    </div>
  );
}
