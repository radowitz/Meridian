// The ordered rule list's companions on the rules page: import from mihomo
// (paste → mapping → ordered preview → confirm), service groups (switchable
// targets), subscribed rule-sets, and the "which rule matches" tester.
//
// The pasted config stays in this component's state only; it is sent to the
// panel for preview / confirm and never stored in web storage. The panel
// keeps only the rule part (docs/architecture.md「从 mihomo 导入」).

import { UploadOutlined } from "@ant-design/icons";

import { Alert, Checkbox, Drawer, Form, Input, InputNumber, Modal, Radio, Select, Space, Tag, Typography, Upload } from "antd";
import { Button, Segmented } from "./glass_ui";
import { LiquidSwitch as Switch } from "./glass/LiquidSwitch";
import { useEffect, useMemo, useRef, useState, type HTMLAttributes } from "react";
import * as api from "./api";
import { href, useRouter, useTopologyDocIfLoaded } from "./state";
import { targetText } from "./Sniff";
import type { RulesFastApply, ExclusionLineError, ImportPreview, ImportRequest, ImportRow, RuleSetAuthInput, RuleSetView, RuleTestResult, Topology } from "./types";
import {
  ApiErrorAlert,
  RulesApplyLine,
  useRulesApplied,
  DataTable,
  RowActions,
  Fold,
  Section,
  StatusTag,
  TimeText,
  groupLabel,
  useConfirmDanger,
  Note, Tip, Link,
} from "./ui";

type RulesApplied = { apply_required?: boolean; fast_apply?: RulesFastApply };
/** The automatic-install outcome of a rules save answer (null when it carries none). */
function rulesApplyOf(res: unknown): RulesApplied | null {
  if (!res || typeof res !== "object") return null;
  const r = res as RulesApplied;
  return r.fast_apply || r.apply_required !== undefined ? { fast_apply: r.fast_apply, apply_required: r.apply_required } : null;
}

/** Panel targets a service group or a mapping can point at. */
export function targetOptions(topo: Topology): { value: string; label: string }[] {
  const out: { value: string; label: string }[] = [];
  for (const g of topo.region_groups ?? []) out.push({ value: `group:${g.id}`, label: `地区组 ${groupLabel(g, topo.region_groups)}${g.require_residential ? "（住宅）" : ""}` });
  for (const n of topo.nodes.filter((x) => x.role === "exit")) out.push({ value: `exit:${n.id}`, label: `出口 ${n.name}` });
  out.push({ value: "direct", label: "直连（国内解析器，直连出去）" }, { value: "reject", label: "拒绝（连接被网关立即拒绝）" });
  return out;
}

export function specLabel(topo: Topology, spec: string | undefined): string {
  if (!spec) return "未指定";
  return targetOptions(topo).find((o) => o.value === spec)?.label ?? spec;
}

const STATUS_TAG: Record<ImportRow["status"], { kind: "ok" | "failed" | "attention" | "neutral"; text: string }> = {
  ok: { kind: "ok", text: "可写入" },
  accepted: { kind: "attention", text: "已接受替代" },
  blocked: { kind: "failed", text: "阻止确认" },
  dropped: { kind: "neutral", text: "已删除" },
  info: { kind: "neutral", text: "不写入" },
};

const ACTION_LABEL: Record<ImportRow["action"], string> = {
  rule: "规则",
  quic: "QUIC 开关",
  match: "MATCH → 默认组",
  tail: "内置中国地址直连",
  after_match: "MATCH 之后",
  unsupported: "不支持",
};

type Filter = "all" | "blocked" | "unsupported" | "shadowed" | "changed";

/** What accepting each accept code means (the import's stated alternatives). */
export const ACCEPT_LABEL: Record<string, string> = {
  keyword_expanded: "关键词：用已下载名单里含这个词的名字代替",
  ruleset_keywords: "规则集里的关键词条目：只在嗅探生效时执行",
  ruleset_partial: "规则集只部分生效（不能执行的条目跳过）",
  ruleset_unavailable: "规则集还没下载：先写入但停用",
  quic_semantics: "QUIC 开关按「走隧道」而不是「不是国内」判断",
  quic_direct_below: "QUIC 开关之下的直连规则不拒绝 UDP 443",
};

/** A real multi-line example (not an escaped "\n") for the config box. */
export const CONFIG_PLACEHOLDER = ["rules:", "  - DOMAIN-SUFFIX,example.com,Proxy", "  - MATCH,Proxy"].join("\n");

/** Paste / upload a mihomo config, map its lines, preview in order, confirm. */
export function ImportDrawer({ open, topo, onClose, onDone }: { open: boolean; topo: Topology; onClose: () => void; onDone: () => void }) {
  const [config, setConfig] = useState("");
  const [fileName, setFileName] = useState("");
  const [selection, setSelection] = useState("");
  const [mapping, setMapping] = useState<Record<string, string>>({});
  const [drop, setDrop] = useState<number[]>([]);
  const [accept, setAccept] = useState<Record<string, string[]>>({});
  const [acceptCodes, setAcceptCodes] = useState<string[]>([]);
  const [disableBuiltin, setDisableBuiltin] = useState(true);
  const [atStart, setAtStart] = useState(false);
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [error, setError] = useState<api.ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState<Filter>("all");
  const [done, setDone] = useState<string | null>(null);
  const [doneApply, setDoneApply] = useState<RulesApplied | null>(null);
  const applied = useRulesApplied();

  useEffect(() => {
    if (!open) {
      // Nothing of the pasted text outlives the drawer.
      setConfig("");
      setSelection("");
      setPreview(null);
      setDone(null);
    }
  }, [open]);

  const body = (extra: Partial<ImportRequest> = {}): ImportRequest => ({
    config,
    selection: selection || undefined,
    mapping,
    drop,
    accept,
    accept_codes: acceptCodes.length ? acceptCodes : undefined,
    disable_builtin: disableBuiltin,
    at_start: atStart,
    ...extra,
  });

  async function runPreview(fetch = false) {
    setBusy(true);
    setError(null);
    try {
      setPreview(await api.importPreview(body({ fetch_rule_sets: fetch })));
    } catch (e) {
      setError(e instanceof api.ApiError ? e : new api.ApiError(0, {}));
    } finally {
      setBusy(false);
    }
  }

  async function confirmImport() {
    if (!preview) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.importConfirm(body({ digest: preview.digest }));
      setDone(`已写入 ${res.imported} 条规则、${res.rule_sets} 个规则集；默认组 ${res.default_group || "不变"}。`);
      const a = rulesApplyOf(res);
      setDoneApply(a);
      if (a) applied(a);
      onDone();
    } catch (e) {
      setError(e instanceof api.ApiError ? e : new api.ApiError(0, {}));
    } finally {
      setBusy(false);
    }
  }

  const toggleAccept = (line: number, code: string, on: boolean) =>
    setAccept((a) => {
      const cur = new Set(a[String(line)] ?? []);
      if (on) cur.add(code);
      else cur.delete(code);
      return { ...a, [String(line)]: [...cur] };
    });

  const rows = useMemo(() => {
    if (!preview) return [];
    return preview.rows.filter((r) => {
      switch (filter) {
        case "blocked":
          return r.status === "blocked";
        case "unsupported":
          return r.action === "unsupported";
        case "shadowed":
          return (r.flags ?? []).some((f) => f.code === "shadowed" || f.code === "partly_shadowed");
        case "changed":
          return r.diff === "new" || r.diff === "changed";
      }
      return true;
    });
  }, [preview, filter]);

  const opts = targetOptions(topo);

  return (
    <Drawer title="从 mihomo 导入分流规则" open={open} onClose={onClose} width={1100} destroyOnHidden>
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 12 }}
        message="只读取 rules、rule-providers、proxy-groups 三段"
        description={<Note>{"可以粘贴整份配置：proxies、proxy-providers 等其它内容在面板解析后立即丢弃，不保存、不记录、不返回。确认之前不写入任何东西；手工规则不会被改动。"}</Note>}
      />
      {done ? (
        <Alert
          type="success"
          showIcon
          message={done}
          description={doneApply ? <RulesApplyLine fa={doneApply.fast_apply} applyRequired={doneApply.apply_required} /> : "安装后在网关生效。"}
          style={{ marginBottom: 12 }}
          data-testid="import-done"
        />
      ) : null}
      {error ? <ApiErrorAlert error={error} /> : null}
      <Form layout="vertical">
        <Form.Item label="mihomo 配置（YAML）">
          <Input.TextArea rows={8} className="mono" value={config} onChange={(e) => setConfig(e.target.value)} aria-label="mihomo 配置" placeholder={CONFIG_PLACEHOLDER} />
          {/* Read in the browser only: nothing is uploaded anywhere (beforeUpload returns false). */}
          <div className="file-pick" data-testid="import-file-pick">
            <Upload
              accept=".yaml,.yml,.txt"
              showUploadList={false}
              maxCount={1}
              beforeUpload={(f) => {
                setFileName(f.name);
                const reader = new FileReader();
                reader.onload = () => setConfig(String(reader.result ?? ""));
                reader.readAsText(f);
                return false;
              }}
            >
              <Button icon={<UploadOutlined />} aria-label="上传配置文件">
                选择配置文件
              </Button>
            </Upload>
            <Typography.Text type="secondary" className="file-pick-name" data-testid="import-file-name">
              {fileName ? `已读入 ${fileName}` : "未选择文件（.yaml / .yml / .txt），也可以直接粘贴"}
            </Typography.Text>
          </div>
        </Form.Item>
        <Form.Item
          label="当前选中状态（可选）"
          extra={<Note>{"在 mihomo 网关上执行 curl -s -H 'Authorization: Bearer <secret>' http://127.0.0.1:9090/proxies，把输出粘贴到这里；只用到各 Selector 的 now。没有时按每个组的第一个成员映射，可以在映射表里改。"}</Note>}
        >
          <Input.TextArea rows={3} className="mono" value={selection} onChange={(e) => setSelection(e.target.value)} aria-label="选中状态" />
        </Form.Item>
        <Space wrap>
          <Checkbox checked={disableBuiltin} onChange={(e) => setDisableBuiltin(e.target.checked)}>
            停用面板内置的默认规则（以 mihomo 的规则为准）
          </Checkbox>
          <Checkbox checked={atStart} onChange={(e) => setAtStart(e.target.checked)}>
            导入的规则放在手工规则之前
          </Checkbox>
        </Space>
        <div style={{ marginTop: 12 }}>
          <Space>
            <Button type="primary" loading={busy} disabled={!config.trim()} onClick={() => void runPreview(true)}>
              预览
            </Button>
            {preview ? (
              <Button loading={busy} onClick={() => void runPreview(false)}>
                刷新预览
              </Button>
            ) : null}
          </Space>
        </div>
      </Form>

      {preview ? (
        <div data-testid="import-preview" style={{ marginTop: 16 }}>
          <Space wrap style={{ marginBottom: 8 }}>
            {preview.can_confirm ? <StatusTag kind="ok">可以确认</StatusTag> : <StatusTag kind="failed">{preview.blocking} 条阻止确认</StatusTag>}
            {Object.entries(preview.summary).map(([k, v]) => (
              <span className="muted" key={k}>
                {STATUS_TAG[k as ImportRow["status"]]?.text ?? k} {v}
              </span>
            ))}
            {preview.quic ? <span className="muted">QUIC 开关（{preview.quic}）</span> : null}
          </Space>
          {preview.notes.length > 0 ? (
            <Note label={preview.notes.length > 1 ? `其余 ${preview.notes.length - 1} 条说明` : "了解更多"}>{preview.notes[0]}{" "}
              {preview.notes.length > 1 ? (
                <ul className="plain-list">
                  {preview.notes.slice(1).map((n) => (
                    <li key={n}>{n}</li>
                  ))}
                </ul>
              ) : null}
            </Note>
          ) : null}

          {preview.mapping.length > 0 ? (
            <Section title="线路映射：mihomo 的线路 / 地区 → 面板的地区组或出口">
              <DataTable
                size="small"
                rowKey="name"
                pageSize={50}
                dataSource={preview.mapping}
                columns={[
                  { title: "mihomo 名字", kind: "flex", width: 200, dataIndex: "name", render: (v: string, m) => <span>{v} <span className="muted">{m.kind === "line" ? "线路组" : m.kind === "selector" ? "选择组" : "节点"}</span></span> },
                  { title: "用到的行", kind: "ellipsis", width: 160, render: (_, m) => (m.used_by ?? []).join("、") || "—" },
                  {
                    title: "对应到",
                    kind: "fixed",
                    width: 300,
                    render: (_, m) => (
                      <Select
                        style={{ width: "100%" }}
                        aria-label={`映射 ${m.name}`}
                        value={mapping[m.name] ?? m.mapped}
                        placeholder="选择地区组或出口"
                        options={[...(m.suggestions ?? []).map((s) => ({ value: s.value, label: `建议：${s.label}` })), ...opts.filter((o) => !(m.suggestions ?? []).some((s) => s.value === o.value))]}
                        onChange={(v) => setMapping((x) => ({ ...x, [m.name]: v }))}
                      />
                    ),
                  },
                ]}
              />
            </Section>
          ) : null}

          {(preview.accept_summary ?? []).length > 0 ? (
            <Section title="需要接受的替代（按类型）">
              <Note>{"同一类可以一次全部接受；每一行仍在下面逐条列出。"}{" "}接受的类型会记在每条规则上，确认时和预览一起核对。</Note>
              <Space direction="vertical" size={4} data-testid="accept-codes">
                {preview.accept_summary!.map((c) => (
                  <Checkbox
                    key={c.code}
                    checked={acceptCodes.includes(c.code)}
                    aria-label={`全部接受 ${c.code}`}
                    onChange={(e) => setAcceptCodes((x) => (e.target.checked ? [...x.filter((y) => y !== c.code), c.code] : x.filter((y) => y !== c.code)))}
                  >
                    全部接受：{ACCEPT_LABEL[c.code] ?? c.code}（{c.lines.length} 行：第 {c.lines.join("、")} 行；已接受 {c.accepted}）
                  </Checkbox>
                ))}
              </Space>
            </Section>
          ) : null}

          {preview.rule_sets.length > 0 ? (
            <Section title="规则集">
              <DataTable
                size="small"
                rowKey="name"
                pageSize={50}
                dataSource={preview.rule_sets}
                columns={[
                  { title: "名称", kind: "flex", width: 200, render: (_, r) => <span>{r.name}{r.auth ? <Tip title="URL 里带的认证信息确认后存入凭据存储，不显示、不导出；面板只在下载这个规则集时附加。"><span className="muted">订阅认证 {r.auth}</span></Tip> : null}</span> },
                  { title: "状态", kind: "fixed", width: 110, render: (_, r) => <Tip title={r.error}>{r.state === "available" ? <StatusTag kind="ok">已下载</StatusTag> : r.state === "pending" ? <StatusTag kind="running">下载中</StatusTag> : <StatusTag kind="failed">{r.state}</StatusTag>}</Tip> },
                  { title: "格式", kind: "fixed", width: 110, render: (_, r) => r.format ?? "—" },
                  { title: "条目", kind: "ellipsis", width: 160, render: (_, r) => (r.counts ? Object.entries(r.counts).map(([k, v]) => `${k} ${v}`).join("，") : "—") },
                  { title: "不能执行", kind: "ellipsis", width: 160, render: (_, r) => (r.unsupported ? Object.entries(r.unsupported).map(([k, v]) => `${k} ${v}`).join("，") : "—") },
                ]}
              />
            </Section>
          ) : null}

          <Section title="逐条预览（原顺序）">
            <Segmented
              aria-label="预览筛选"
              value={filter}
              onChange={(v) => setFilter(v as typeof filter)}
              style={{ marginBottom: 8 }}
              options={[
                { value: "all", label: "全部" },
                { value: "blocked", label: "阻止" },
                { value: "unsupported", label: "不支持" },
                { value: "shadowed", label: "遮蔽" },
                { value: "changed", label: "变化" },
              ]}
            />
            <DataTable<ImportRow>
              size="small"
              rowKey={(r) => String(r.line)}
              pageSize={50}
              dataSource={rows}
              onRow={(r) => ({ "data-testid": `import-row-${r.line}` }) as HTMLAttributes<HTMLElement>}
              columns={[
                { title: "行", dataIndex: "line", kind: "fixed", width: 56 },
                { title: "原文", kind: "ellipsis", width: 240, mono: true, card: "title", render: (_, r) => r.text },
                { title: "映射为", kind: "flex", width: 220, render: (_, r) => <span>{ACTION_LABEL[r.action]}{r.match ? `：${r.match}` : ""}{r.target ? ` → ${specLabel(topo, r.target.resolved ?? r.target.kind)}` : ""}{r.mihomo_group ? <span className="muted">（{r.mihomo_group}）</span> : null}</span> },
                {
                  title: "状态",
                  kind: "fixed",
                  width: 112,
                  render: (_, r) => (
                    <Space size={2} direction="vertical">
                      <StatusTag kind={STATUS_TAG[r.status].kind}>{STATUS_TAG[r.status].text}</StatusTag>
                      {r.diff && r.diff !== "same" ? <Tag color={r.diff === "new" ? "green" : "orange"}>{r.diff === "new" ? "新增" : "变化"}</Tag> : null}
                      {r.position ? <Typography.Text type="secondary" style={{ fontSize: 12 }}>列表第 {r.position} 条</Typography.Text> : null}
                    </Space>
                  ),
                },
                {
                  title: "说明",
                  kind: "flex",
                  width: 240,
                  render: (_, r) => (
                    <Space direction="vertical" size={2}>
                      {(r.flags ?? []).map((f) => (
                        <div key={f.code} style={{ fontSize: 12 }}>
                          {f.severity === "accept" ? (
                            <Checkbox
                              checked={acceptCodes.includes(f.code) || (accept[String(r.line)] ?? []).includes(f.code)}
                              disabled={acceptCodes.includes(f.code)}
                              onChange={(e) => toggleAccept(r.line, f.code, e.target.checked)}
                              aria-label={`接受 第${r.line}行 ${f.code}`}
                            >
                              接受：
                            </Checkbox>
                          ) : f.severity === "block" ? (
                            <StatusTag kind="failed">阻止</StatusTag>
                          ) : null}
                          {f.name_covered ? <span className="muted">嗅探按名字执行</span> : null}
                          {f.message}
                          {f.by?.length ? `（${f.by.join("、")}）` : ""}
                        </div>
                      ))}
                    </Space>
                  ),
                },
                {
                  title: "删除",
                  kind: "fixed",
                  width: 64,
                  render: (_, r) =>
                    r.action === "match" || r.action === "tail" || r.action === "after_match" ? null : (
                      <Switch
                        size="small"
                        aria-label={`删除 第${r.line}行`}
                        checked={drop.includes(r.line)}
                        onChange={(on) => setDrop((d) => (on ? [...d, r.line] : d.filter((x) => x !== r.line)))}
                      />
                    ),
                },
              ]}
            />
            {(preview.removed ?? []).length > 0 ? (
              <Alert
                type="warning"
                showIcon
                style={{ marginTop: 8 }}
                message={`上次导入的 ${preview.removed!.length} 条规则这次没有，确认后会移除`}
                description={preview.removed!.map((r) => `第 ${r.line} 行 ${r.text}`).join("；")}
              />
            ) : null}
            {(preview.builtin_disabled ?? []).length > 0 ? (
              <Note>
                确认后停用的内置规则：{preview.builtin_disabled!.join("、")}
              </Note>
            ) : null}
          </Section>
          <Space style={{ marginTop: 12 }} wrap>
            <Note inline>改了映射、删除或接受后请先「刷新预览」，确认的是最后一次预览的内容。</Note>
            <Button type="primary" disabled={!preview.can_confirm} loading={busy} onClick={() => void confirmImport()}>
              确认导入
            </Button>
          </Space>
        </div>
      ) : null}
    </Drawer>
  );
}

/**
 * The row a link asked for (`#/rules?rule_set=<id>`, e.g. from a region group's referrers): marked and
 * scrolled to once the list is loaded.
 */
function useFocusRow(param: "rule_set", loaded: boolean) {
  const { route } = useRouter();
  const id = route.page === "rules" ? route.query.get(param) : null;
  useEffect(() => {
    if (!id || !loaded) return;
    const row = document.querySelector(`[data-focus-row="${param}:${id.replace(/["\\]/g, "\\$&")}"]`);
    row?.scrollIntoView?.({ block: "center" });
  }, [id, loaded, param]);
  return id;
}

function counts(m?: Record<string, number>) {
  return m && Object.keys(m).length ? Object.entries(m).map(([k, v]) => `${k} ${v}`).join("，") : "—";
}

/** The exclusion textarea's lines (blank lines are dropped by the panel too). */
function exclusionLines(text?: string): string[] {
  return (text ?? "").split("\n").map((l) => l.trim()).filter((l) => l !== "");
}

/** The per-line errors of a refused exclusion list (422 "bad_exclude"), else null. */
export function exclusionErrors(e: unknown): string[] | null {
  if (!(e instanceof api.ApiError) || e.code !== "bad_exclude") return null;
  const lines = (e.body as { lines?: ExclusionLineError[] }).lines;
  if (!Array.isArray(lines) || lines.length === 0) return [e.message];
  return lines.map((l) => (l.text ? `第 ${l.line} 行「${l.text}」：${l.error}` : `第 ${l.line} 行：${l.error}`));
}

const EXCLUDE_HELP =
  "一行一条，写法与规则集条目相同：DOMAIN-SUFFIX,example.com、DOMAIN,a.example.com、DOMAIN-KEYWORD,词、IP-CIDR,198.51.100.0/24；域名或地址列表格式的规则集也可以写它自己的写法（+.example.com、.example.com、地址段）。被排除的条目不参与这条规则的匹配，落到后面的规则。";

/** The exclusion summary of a rule-set (status column and expanded row). */
function exclusionSummary(r: RuleSetView): string {
  const ex = r.exclusions;
  const n = r.rule_set.exclude?.length ?? 0;
  if (!ex || !n) return "";
  if (!ex.checked) return `排除 ${n} 条（还没有下载，生效数量未知）`;
  return `排除 ${n} 条：下载 ${ex.fetched ?? 0} 条，生效 ${ex.effective ?? 0} 条`;
}

/** Subscribed rule-sets: add by URL, status, update now, used-by. */
export function RuleSetsSection({ dirty, onChanged }: { dirty: boolean; onChanged: () => void }) {
  const [data, setData] = useState<RuleSetView[] | null>(null);
  const [formats, setFormats] = useState<string[]>([]);
  const [error, setError] = useState<api.ApiError | null>(null);
  const [adding, setAdding] = useState(false);
  const [form] = Form.useForm<{ name: string; url: string; format?: string; source: "url" | "policy"; interval_h?: number; allow_lan?: boolean; exclude_text?: string } & AuthFields>();
  const [authFor, setAuthFor] = useState<RuleSetView | null>(null);
  const [authForm] = Form.useForm<AuthFields>();
  const [exclFor, setExclFor] = useState<RuleSetView | null>(null);
  const [exclText, setExclText] = useState("");
  const [exclErrors, setExclErrors] = useState<string[] | null>(null);
  const [addExclErrors, setAddExclErrors] = useState<string[] | null>(null);
  const openExclusions = (r: RuleSetView) => {
    setExclFor(r);
    setExclText((r.rule_set.exclude ?? []).join("\n"));
    setExclErrors(null);
  };
  const confirm = useConfirmDanger();
  const focus = useFocusRow("rule_set", data !== null);
  const [last, setLast] = useState<RulesApplied | null>(null);
  const applied = useRulesApplied();
  const load = () =>
    api
      .listRuleSets()
      .then((r) => {
        setData(r.rule_sets);
        setFormats(r.formats);
      })
      .catch((e) => setError(e instanceof api.ApiError ? e : new api.ApiError(0, {})));
  useEffect(() => {
    void load();
    const t = setInterval(() => {
      if (data?.some((x) => x.status.state === "fetching")) void load();
    }, 2000);
    return () => clearInterval(t);
  }, [data?.some((x) => x.status.state === "fetching")]); // eslint-disable-line react-hooks/exhaustive-deps
  const act = async (fn: () => Promise<unknown>) => {
    setError(null);
    try {
      const a = rulesApplyOf(await fn());
      if (a) {
        setLast(a);
        applied(a);
      }
      await load();
      onChanged();
    } catch (e) {
      setError(e instanceof api.ApiError ? e : new api.ApiError(0, {}));
    }
  };
  return (
    <Fold
      title="规则集"
      testId="fold-rule-sets"
      summary={`${data?.length ?? 0} 个`}
      defaultOpen={!!focus}
      extra={
        <Button size="small" disabled={dirty} onClick={() => setAdding(true)}>
          按 URL 添加
        </Button>
      }
    >
      <Note>{"支持 Clash/mihomo 规则集（yaml 或 text；classical、domain、ipcidr）和 Surge 的 .list 与 DOMAIN-SET；规则集在列表里占一条规则的位置。"}{" "}
        下载沿用名单的国内源 / 海外源 / 全自动（GitHub 原始文件经镜像），也可只用填写的 URL；失败时保留旧版本；新版本里网关执行不了的条目变多时暂缓，等你确认。不能执行的条目（进程、UA、端口、逻辑规则、关键词等）按类型计数，这样的规则集标为「部分生效」。
      </Note>
      {last ? <div className="status-line"><RulesApplyLine fa={last.fast_apply} applyRequired={last.apply_required} /></div> : null}
      {error ? <ApiErrorAlert error={error} /> : null}
      <DataTable<RuleSetView>
        size="small"
        rowKey={(r) => r.rule_set.id}
        onRow={(r) => ({ "data-focus-row": `rule_set:${r.rule_set.id}`, className: r.rule_set.id === focus ? "row-focus" : undefined }) as HTMLAttributes<HTMLElement>}
        pageSize={20}
        dataSource={data ?? []}
        locale={{ emptyText: "还没有规则集" }}
        secondary={(r) => (
          <>
            <div className="kv-line"><span className="muted">URL</span> <span className="mono">{r.rule_set.url}</span></div>
            <div className="kv-line"><span className="muted">格式</span> {r.status.format ?? (r.rule_set.format || "自动识别")}</div>
            <div className="kv-line"><span className="muted">条目</span> {counts(r.status.counts)}</div>
            <div className="kv-line"><span className="muted">不能执行</span> {counts(r.status.unsupported)}</div>
            {r.exclusions ? (
              <div className="kv-line" data-testid={`rs-excl-detail-${r.rule_set.id}`}>
                <span className="muted">排除</span> {exclusionSummary(r)}
                {r.exclusions.removed ? `，去掉 ${r.exclusions.removed} 条` : ""}
                <ul className="cell-small" style={{ margin: "2px 0 0", paddingLeft: 18 }}>
                  {r.exclusions.items.map((it) => (
                    <li key={it.line}>
                      <span className="mono">{it.line}</span>
                      {r.exclusions!.checked ? ` — 去掉 ${it.removed} 条${it.trimmed ? `，切开 ${it.trimmed} 条地址段` : ""}` : ""}
                      {it.notice ? <Typography.Text type="warning" className="cell-small">{`（${it.notice}）`}</Typography.Text> : null}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            <div className="kv-line"><span className="muted">使用</span> {r.used_by.length ? r.used_by.map((u) => `第 ${u.position} 条 ${u.name}`).join("、") : "—"}</div>
            {r.status.applied ? <div className="kv-line"><span className="muted">生效</span> {r.status.applied}</div> : null}
          </>
        )}
        columns={[
          {
            title: "名称",
            kind: "flex",
            width: 180,
            render: (_, r) => (
              <span>
                {r.rule_set.name}
                {r.auth ? (
                  <Tip title="只写：面板不显示、不导出；只在下载这个规则集时发给 URL 的同一来源（仅 https）">
                    <span className="muted" data-testid={`rs-auth-${r.rule_set.id}`}>
                      {AUTH_LABEL[r.auth.kind] ?? r.auth.kind}（已设置）
                    </span>
                  </Tip>
                ) : null}
              </span>
            ),
          },
          { title: "URL", kind: "ellipsis", width: 200, mono: true, render: (_, r) => r.rule_set.url },
          {
            title: "状态",
            kind: "flex",
            width: 170,
            render: (_, r) => (
              <div className="cell-stack">
                <span className="cell-tags">
                  {r.status.state === "ok" ? <StatusTag kind="ok">可用</StatusTag> : r.status.state === "fetching" ? <StatusTag kind="running">下载中</StatusTag> : r.status.state === "held" ? <StatusTag kind="attention">新版本暂缓</StatusTag> : r.status.state === "failed" ? <StatusTag kind="failed">下载失败</StatusTag> : <StatusTag kind="neutral">未下载</StatusTag>}
                  {r.status.unsupported && Object.keys(r.status.unsupported).length ? (
                    <Tip title={`不能执行的条目：${counts(r.status.unsupported)}`}>
                      <StatusTag kind="attention">部分生效</StatusTag>
                    </Tip>
                  ) : null}
                </span>
                {r.exclusions ? (
                  <span className="cell-tags">
                    <Tip title={`${exclusionSummary(r)}。规则测试立即按新的排除计算。`}>
                      <span className="muted" data-testid={`rs-excl-${r.rule_set.id}`}>
                        {r.exclusions.checked ? `生效 ${r.exclusions.effective ?? 0}/${r.exclusions.fetched ?? 0}` : `排除 ${r.rule_set.exclude?.length ?? 0} 条`}
                      </span>
                    </Tip>
                    {(r.exclusions.stale ?? 0) + (r.exclusions.inside ?? 0) > 0 ? (
                      <Tip title={r.exclusions.items.filter((it) => it.notice).map((it) => `${it.line}：${it.notice}`).join("；")}>
                        <StatusTag kind="attention" data-testid={`rs-excl-notice-${r.rule_set.id}`}>
                          {(r.exclusions.stale ?? 0) + (r.exclusions.inside ?? 0)} 条排除需留意
                        </StatusTag>
                      </Tip>
                    ) : null}
                  </span>
                ) : null}
                {r.status.fetched_at ? <TimeText value={r.status.fetched_at} /> : null}
                {r.status.last_error ? <Typography.Text type="danger" className="cell-small">{r.status.last_error}</Typography.Text> : null}
                {r.status.held ? <Typography.Text type="warning" className="cell-small">{r.status.held.reason}</Typography.Text> : null}
              </div>
            ),
          },
          { title: "使用", kind: "ellipsis", width: 130, render: (_, r) => (r.used_by.length ? r.used_by.map((u) => `第 ${u.position} 条 ${u.name}`).join("、") : "—") },
          {
            title: "操作",
            kind: "actions",
            width: 120,
            render: (_, r) => (
              <RowActions
                label={r.rule_set.name}
                more={[
                  { key: "exclude", label: r.rule_set.exclude?.length ? `排除条目（${r.rule_set.exclude.length}）` : "排除条目", disabled: dirty, onClick: () => openExclusions(r) },
                  { key: "auth", label: r.auth ? "更换认证" : "设置认证", onClick: () => setAuthFor(r) },
                  ...(r.auth ? [{ key: "clear", label: "清除认证", onClick: () => void act(() => api.clearRuleSetAuth(r.rule_set.id)) }] : []),
                  ...(r.status.held ? [{ key: "held", label: "启用暂缓的版本", onClick: () => void act(() => api.activateHeldRuleSet(r.rule_set.id)) }] : []),
                  {
                    key: "delete",
                    label: "删除",
                    danger: true,
                    disabled: dirty,
                    onClick: () =>
                      confirm({
                        title: `删除规则集「${r.rule_set.name}」？`,
                        consequence: r.used_by.length ? "还有规则在用它，面板会拒绝删除。" : "定义和已下载的内容一起删除。",
                        okText: "删除",
                        onOk: () => void act(() => api.deleteRuleSet(r.rule_set.id)),
                      }),
                  },
                ]}
              >
                <Button type="link" size="small" onClick={() => void act(() => api.fetchRuleSet(r.rule_set.id))}>
                  立即更新
                </Button>
              </RowActions>
            ),
          },
        ]}
      />
      <Modal
        title="按 URL 添加规则集"
        open={adding}
        onCancel={() => setAdding(false)}
        onOk={async () => {
          const v = await form.validateFields();
          const exclude = exclusionLines(v.exclude_text);
          setAddExclErrors(null);
          let created: unknown;
          try {
            created = await api.createRuleSet({
              name: v.name,
              url: v.url,
              format: v.format || "",
              source: v.source,
              interval_sec: v.interval_h ? v.interval_h * 3600 : 0,
              allow_lan: !!v.allow_lan,
              auth: authInput(v),
              ...(exclude.length ? { exclude } : {}),
            });
          } catch (e) {
            const lines = exclusionErrors(e);
            if (lines) {
              // Keep the dialog open with the refused lines under the field.
              setAddExclErrors(lines);
              return;
            }
            await act(() => Promise.reject(e));
            setAdding(false);
            return;
          }
          await act(() => Promise.resolve(created));
          setAdding(false);
          form.resetFields();
        }}
        okText="添加并下载"
      >
        <Form form={form} layout="vertical" initialValues={{ source: "policy" }}>
          <Form.Item name="name" label="名称" rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Form.Item name="url" label="URL" rules={[{ required: true }]} extra={<Note>{"只填公开部分：用户名密码和 token、key 之类的参数放到下面的「订阅认证」，带着它们的 URL 会被拒绝。"}</Note>}>
            <Input className="mono" placeholder="https://raw.githubusercontent.com/org/repo/main/rules/Example.list" />
          </Form.Item>
          <AuthFormItems />
          <Form.Item name="format" label="格式" extra={<Note>{"默认按内容自动识别（再看扩展名）"}</Note>}>
            <Select allowClear options={formats.map((f) => ({ value: f, label: f }))} placeholder="自动识别" />
          </Form.Item>
          <Form.Item name="source" label="下载方式">
            <Radio.Group
              options={[
                { value: "policy", label: "按名单的下载源（GitHub 文件走国内镜像 / 海外源），最后用原 URL" },
                { value: "url", label: "只用填写的 URL（例如已经是加速地址）" },
              ]}
            />
          </Form.Item>
          <Form.Item name="interval_h" label="更新间隔（小时，默认 24）">
            <InputNumber min={1} max={720} />
          </Form.Item>
          <Form.Item name="allow_lan" valuePropName="checked" extra={<Note>{"默认拒绝解析到局域网、回环、链路本地或本机地址的 URL（包括重定向后的）。"}</Note>}>
            <Checkbox>允许局域网地址的下载源</Checkbox>
          </Form.Item>
          <Form.Item
            name="exclude_text"
            label="排除条目（可选）"
            extra={EXCLUDE_HELP}
            validateStatus={addExclErrors ? "error" : undefined}
            help={addExclErrors ? <ExclusionErrorList lines={addExclErrors} /> : undefined}
          >
            <Input.TextArea aria-label="排除条目" className="mono" autoSize={{ minRows: 2, maxRows: 8 }} placeholder="DOMAIN-SUFFIX,example.com" />
          </Form.Item>
        </Form>
      </Modal>
      <Modal
        title={`排除条目：${exclFor?.rule_set.name ?? ""}`}
        open={exclFor !== null}
        destroyOnHidden
        onCancel={() => setExclFor(null)}
        okText="保存"
        onOk={async () => {
          if (!exclFor) return;
          setExclErrors(null);
          let patched: unknown;
          try {
            patched = await api.updateRuleSetDef(exclFor.rule_set.id, { exclude: exclusionLines(exclText) });
          } catch (e) {
            const lines = exclusionErrors(e);
            if (lines) {
              setExclErrors(lines);
              return;
            }
            await act(() => Promise.reject(e));
            setExclFor(null);
            return;
          }
          await act(() => Promise.resolve(patched));
          setExclFor(null);
        }}
      >
        <Note>
          {EXCLUDE_HELP} 排除一个后缀会去掉规则集里它下面的全部条目；更新规则集时排除保留，已不存在的排除只作提示。
        </Note>
        <Form layout="vertical">
          <Form.Item label="排除条目" validateStatus={exclErrors ? "error" : undefined} help={exclErrors ? <ExclusionErrorList lines={exclErrors} /> : undefined}>
            <Input.TextArea
              aria-label="排除条目"
              className="mono"
              autoSize={{ minRows: 4, maxRows: 14 }}
              value={exclText}
              onChange={(e) => setExclText(e.target.value)}
              placeholder="DOMAIN-SUFFIX,example.com"
            />
          </Form.Item>
        </Form>
        {exclFor?.exclusions?.checked ? (
          <Note>
            当前：{exclusionSummary(exclFor)}。
          </Note>
        ) : null}
      </Modal>
      <Modal
        title={`订阅认证：${authFor?.rule_set.name ?? ""}`}
        open={authFor !== null}
        destroyOnHidden
        onCancel={() => setAuthFor(null)}
        okText="保存"
        onOk={async () => {
          const v = await authForm.validateFields();
          const a = authInput(v);
          if (!authFor || !a) return;
          await act(() => api.setRuleSetAuth(authFor.rule_set.id, a));
          setAuthFor(null);
          authForm.resetFields();
        }}
      >
        <Note>
          只写：保存后面板不再显示它。改 URL 到另一个主机时，已保存的认证会被清除。
        </Note>
        <Form form={authForm} layout="vertical" initialValues={{ auth_kind: authFor?.auth?.kind ?? "bearer" }}>
          <AuthFormItems required />
        </Form>
      </Modal>
    </Fold>
  );
}

/** The refused exclusion lines, one per line (shown under the field). */
function ExclusionErrorList({ lines }: { lines: string[] }) {
  return (
    <ul data-testid="exclusion-errors" style={{ margin: 0, paddingLeft: 18 }}>
      {lines.map((l) => (
        <li key={l}>{l}</li>
      ))}
    </ul>
  );
}

const AUTH_LABEL: Record<string, string> = { bearer: "Bearer 令牌", basic: "用户名密码", query: "查询参数" };

type AuthFields = { auth_kind?: "" | "bearer" | "basic" | "query"; auth_token?: string; auth_username?: string; auth_password?: string; auth_query?: string };

/** The write-only credential from the form (undefined: none). */
export function authInput(v: AuthFields): RuleSetAuthInput | undefined {
  switch (v.auth_kind) {
    case "bearer":
      return { kind: "bearer", token: v.auth_token ?? "" };
    case "basic":
      return { kind: "basic", username: v.auth_username ?? "", password: v.auth_password ?? "" };
    case "query":
      return { kind: "query", query: v.auth_query ?? "" };
  }
  return undefined;
}

function AuthFormItems({ required = false }: { required?: boolean }) {
  return (
    <>
      <Form.Item
        name="auth_kind"
        label="订阅认证（可选）"
        extra={<Note>{"存进受限的凭据存储，只写：不显示、不导出、不进日志；只通过 https 发给这个 URL 的同一主机，不发给镜像源，跳转到别的主机时不带。"}</Note>}
      >
        <Select
          aria-label="订阅认证方式"
          options={[
            ...(required ? [] : [{ value: "", label: "不需要" }]),
            { value: "bearer", label: "Bearer 令牌（Authorization 头）" },
            { value: "basic", label: "用户名密码（HTTP Basic）" },
            { value: "query", label: "查询参数（例如 token=…，附加到 URL）" },
          ]}
          placeholder="不需要"
        />
      </Form.Item>
      <Form.Item noStyle shouldUpdate={(a, b) => a.auth_kind !== b.auth_kind}>
        {({ getFieldValue }) => {
          const k = getFieldValue("auth_kind");
          if (k === "bearer")
            return (
              <Form.Item name="auth_token" label="令牌" rules={[{ required: true }]}>
                <Input.Password autoComplete="off" aria-label="订阅令牌" />
              </Form.Item>
            );
          if (k === "basic")
            return (
              <>
                <Form.Item name="auth_username" label="用户名" rules={[{ required: true }]}>
                  <Input autoComplete="off" aria-label="订阅用户名" />
                </Form.Item>
                <Form.Item name="auth_password" label="密码" rules={[{ required: true }]}>
                  <Input.Password autoComplete="off" aria-label="订阅密码" />
                </Form.Item>
              </>
            );
          if (k === "query")
            return (
              <Form.Item name="auth_query" label="查询参数" rules={[{ required: true }]} extra={<Note>{"k=v&k2=v2，不带 ?"}</Note>}>
                <Input.Password autoComplete="off" aria-label="订阅查询参数" />
              </Form.Item>
            );
          return null;
        }}
      </Form.Item>
    </>
  );
}

/** Which rule matches a name / address (the reference interpreter). */
export function RuleTester() {
  const { route } = useRouter();
  // ?test=<name> (a log line's 测命中): filled in and run once.
  const asked = route.query.get("test") ?? "";
  const askedMac = route.query.get("mac") ?? "";
  const [name, setName] = useState(asked);
  const [addr, setAddr] = useState("");
  const [mac, setMac] = useState("");
  const [res, setRes] = useState<RuleTestResult | null>(null);
  const [error, setError] = useState<api.ApiError | null>(null);
  // Only the latest test's answer is shown (an earlier one may come back later).
  const seq = useRef(0);
  const [busy, setBusy] = useState(false);
  const run = async (domain = name, withMac = mac) => {
    setError(null);
    setRes(null);
    const my = ++seq.current;
    setBusy(true);
    try {
      const r = await api.testRule(domain.trim(), addr.trim(), withMac.trim());
      if (my === seq.current) setRes(r);
    } catch (e) {
      if (my === seq.current) setError(e instanceof api.ApiError ? e : new api.ApiError(0, {}));
    } finally {
      if (my === seq.current) setBusy(false);
    }
  };
  useEffect(() => {
    if (!asked) return;
    setName(asked);
    setMac(askedMac);
    void run(asked, askedMac);
    requestAnimationFrame(() => document.getElementById("rule-tester")?.scrollIntoView({ behavior: "smooth", block: "start" }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [asked, askedMac]);
  // Readable target ("direct:" as the server writes it is 直连) and the hit rule as a link to edit it.
  const topo = useTopologyDocIfLoaded()?.topo;
  // The rule, keeping the list's search / group filter in the address (closing the editor returns to it).
  const ruleHref = (id: string) => {
    const keep = new URLSearchParams();
    for (const k of ["q", "group"]) {
      const v = route.query.get(k);
      if (v) keep.set(k, v);
    }
    return href("rules", id) + (keep.toString() ? `?${keep}` : "");
  };
  const target = (t: string) =>
    targetText(t.replace(/:$/, ""), (kind, id) => (kind === "group" ? topo?.region_groups?.find((g) => g.id === id)?.name : topo?.nodes.find((n) => n.id === id)?.name));
  return (
    <Section title="哪条规则会命中？" id="rule-tester">
      <Note>{"按已保存的列表从上到下判断（和 Clash / Surge 一样，第一条命中生效），之后是内置国内名单、中国地址直连和默认组。"}</Note>
      {/* A form: Enter in any field runs the test. */}
      <form onSubmit={(e) => e.preventDefault()}>
      <Space wrap>
        <Input placeholder="域名，例如 www.example.com" value={name} onChange={(e) => setName(e.target.value)} aria-label="测试域名" className="input-w260" />
        <Input placeholder="地址（可选）" value={addr} onChange={(e) => setAddr(e.target.value)} aria-label="测试地址" className="input-w200" />
        <Input placeholder="设备 MAC（可选，按设备的规则）" value={mac} onChange={(e) => setMac(e.target.value)} aria-label="测试设备 MAC" className="input-w240" />
        <Button
          htmlType="submit"
          loading={busy}
          onClick={() => void run()}
        >
          判断
        </Button>
      </Space>
      </form>
      {error ? <ApiErrorAlert error={error} /> : null}
      {res ? (
        <div data-testid="rule-test-result" className="wrap-text" style={{ marginTop: 8 }}>
          {res.rule ? (
            <Typography.Text>
              第 {res.rule.position} 条「<Link to={ruleHref(res.rule.id)}>{res.rule.name}</Link>」{res.rule.source_line ? `（mihomo 第 ${res.rule.source_line} 行）` : ""}：{res.reason} → {target(res.target)}
            </Typography.Text>
          ) : (
            <Typography.Text>没有规则命中：{res.reason} → {target(res.target)}</Typography.Text>
          )}
          {(res.notes ?? []).map((n) => (
            <div key={n} className="muted" style={{ fontSize: 12 }}>
              {n}
            </div>
          ))}
          {res.note_address ? <div className="muted" style={{ fontSize: 12 }}>{res.note_address}</div> : null}
        </div>
      ) : null}
    </Section>
  );
}
