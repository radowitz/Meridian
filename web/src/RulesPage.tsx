// 分流规则: which traffic goes where, in priority order. A rule points at
// exactly one target: a region group (switching behaviour lives on the
// group) or one pinned exit. Rules are part of the topology document, so the
// page edits the working copy and saves through the document bar.

import { useIslandFact } from "./island";
import {
  ArrowDownOutlined,
  ArrowUpOutlined,
  DeleteOutlined,
  EditOutlined,
  EllipsisOutlined,
  PlusOutlined,
  SearchOutlined,
  VerticalAlignBottomOutlined,
  VerticalAlignTopOutlined,
} from "@ant-design/icons";
import {
  Alert,
  Button,
  Checkbox,
  Collapse,
  Drawer,
  Dropdown,
  Form,
  Input,
  InputNumber,
  Modal,
  App as AntApp,
  Radio,
  Select,
  Space,
  Tooltip,
  Typography,
  type FormInstance,
} from "antd";
import { LiquidSwitch as Switch } from "./glass/LiquidSwitch";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import * as api from "./api";
import { ImportDrawer, RuleSetsSection, RuleTester } from "./RulesImport";
import { SniffSection } from "./Sniff";
import { href, useRouter, useTopologyDoc } from "./state";
import type { Issue, Rule, RuleAnalysis, Topology } from "./types";
import {
  ApiErrorAlert,
  DataTable,
  EllipsisText,
  EmptyState,
  IssueList,
  Link,
  Page,
  SafetyNotice,
  StatusTag,
  TopologyDocBar,
  groupLabel,
  isDuplicateGroupName,
  regionLabel,
  useConfirmDanger,
  type DataColumn,
  type MoreAction,
  Note,
  SearchInput, useGuardedClose, Tip,
} from "./ui";

export const MATCH_TYPES: { value: string; label: string; help: string; placeholder: string }[] = [
  { value: "domain", label: "完整域名", help: "只匹配这个域名本身。", placeholder: "api.example.com" },
  { value: "suffix", label: "域名后缀", help: "匹配这个域名和它的所有子域名。", placeholder: "example.com" },
  // The help is the gateway's capability text (analysis.keyword_note, one source on the backend: it follows the sniff state); see helpOf.
  { value: "keyword", label: "域名关键词", help: "", placeholder: "netflix" },
  { value: "geosite", label: "geosite 名单", help: "使用「名单」页下载的 geosite 分类；下载之前只用下面的显式域名。", placeholder: "netflix" },
  { value: "cidr", label: "IP / CIDR", help: "目的地址或网段。", placeholder: "203.0.113.0/24" },
  { value: "geoip", label: "geoip", help: "只有 CN 会写入数据面（中国地址名单 chnroute）；其它国家没有数据源，这一期不会写入数据面，流量会落到后面的策略。", placeholder: "cn" },
  { value: "asn", label: "ASN", help: "这一期不会写入数据面：不按 ASN 分流，流量会落到后面的策略。", placeholder: "AS13335" },
  { value: "ruleset", label: "规则集", help: "使用下面「规则集」里订阅的规则集；它的全部条目都在这一条的位置匹配（和 Clash 的 RULE-SET 一样）。", placeholder: "" },
  { value: "quic_reject", label: "QUIC 开关", help: "这一行之下的规则和默认组：走隧道的 UDP 443 被拒绝（客户端立即改用 TCP）；之上的规则豁免；直连不受影响。", placeholder: "" },
];
/** Shown while the capability text could not be read: only the conservative claim. */
export const KEYWORD_HELP_UNREAD = "读不到网关的嗅探状态：先按近似匹配理解，只匹配已下载名单里含这个词的域名";

/** The help of a match type; the keyword type's comes from the backend. */
function helpOf(m: { value: string; help: string } | undefined, keywordNote?: string): string | undefined {
  if (m?.value === "keyword") return keywordNote || KEYWORD_HELP_UNREAD;
  return m?.help;
}
const MATCH_LABEL = Object.fromEntries(MATCH_TYPES.map((m) => [m.value, m.label]));

/** Where a validation issue of a rule belongs in the form. */
const ISSUE_FIELD: Record<string, string> = {
  residential_required: "require_residential",
  constraint_conflict: "require_v6",
  rule_target_conflict: "target",
  group_not_found: "target",
  exit_not_found: "target",
  bad_domain: "match_value",
  bad_keyword: "match_value",
  bad_address: "match_value",
  rule_mode_removed: "target",
  legacy_pool_target: "target",
};

function cleanRule(r: Rule): Rule {
  // No per-rule mode exists any more, and a rule has exactly one target.
  const { mode: _m, target_pool: _p, ...rest } = r;
  void _m;
  void _p;
  const out: Rule = { ...rest };
  if (out.target_group) delete out.target_exit;
  else delete out.target_group;
  return out;
}

function targetOf(t: Topology, r: Rule) {
  if (r.match_type === "quic_reject") return { kind: "quic" as const, id: "", name: "UDP 443 拒绝开关", missing: false };
  if (r.target_action) return { kind: r.target_action, id: "", name: r.target_action === "direct" ? "直连" : "拒绝", missing: false };
  if (r.target_exit) {
    const n = t.nodes.find((x) => x.id === r.target_exit);
    return { kind: "exit" as const, id: r.target_exit, name: n?.name ?? r.target_exit, missing: !n };
  }
  const g = (t.region_groups ?? []).find((x) => x.id === r.target_group);
  return { kind: "group" as const, id: r.target_group ?? "", name: g ? groupLabel(g, t.region_groups) : r.target_group ?? "—", missing: !g, mode: g?.mode };
}

// ------------------------------------------------------------- ordering ---

/**
 * The order the compiler matches rules in (internal/compile planRules):
 * every manual rule before every built-in rule, then ascending priority,
 * then ID. The page shows exactly this order.
 */
export function effectiveOrder(rules: Rule[]): Rule[] {
  return [...rules].sort((a, b) => (a.manual === b.manual ? 0 : a.manual ? -1 : 1) || a.priority - b.priority || a.id.localeCompare(b.id));
}

/** Moves rule id to position to in an explicit (ordered) list. */
export function moveInList(rules: Rule[], id: string, to: number): Rule[] {
  const from = rules.findIndex((r) => r.id === id);
  if (from < 0) return rules;
  const dest = Math.max(0, Math.min(rules.length - 1, to));
  const out = rules.filter((r) => r.id !== id);
  out.splice(dest, 0, rules[from]);
  return out;
}

/** Lowest priority number a rule of this class may get: manual ≥ 1, built-in above every manual one. */
function classFloor(rules: Rule[], manual: boolean) {
  if (manual) return 1;
  return Math.max(1, ...rules.filter((r) => r.manual).map((r) => r.priority + 1));
}

/**
 * Moves rule `id` to position `to` within its own class (manual or
 * built-in: the compiler always puts manual rules first, so a rule cannot
 * cross into the other class). Only the moved rule gets a new priority when
 * its new neighbours leave room for one; otherwise the whole class is
 * renumbered in the shown order, in steps of 10 from the class's base (10
 * for manual, the lowest built-in number for built-in). Built-in rules whose
 * number changed are marked 已改默认. The array order is kept.
 */
export function moveRule(rules: Rule[], id: string, to: number): Rule[] {
  const r = rules.find((x) => x.id === id);
  if (!r) return rules;
  const cls = effectiveOrder(rules).filter((x) => x.manual === r.manual);
  const from = cls.findIndex((x) => x.id === id);
  const dest = Math.max(0, Math.min(cls.length - 1, to));
  if (dest === from) return rules;
  const order = cls.filter((x) => x.id !== id);
  order.splice(dest, 0, r);
  const floor = classFloor(rules, r.manual);
  const prev = order[dest - 1]?.priority;
  const next = order[dest + 1]?.priority;
  let p: number | null = null;
  if (prev === undefined && next !== undefined) p = next - floor >= 1 ? Math.max(floor, next - 10) : null;
  else if (next === undefined && prev !== undefined) p = prev + 10;
  else if (prev !== undefined && next !== undefined) p = next - prev >= 2 ? prev + Math.floor((next - prev) / 2) : null;
  const want = new Map<string, number>();
  const strictly = (ps: number[]) => ps.every((v, i) => i === 0 || v > ps[i - 1]);
  if (p !== null && strictly(order.map((x) => (x.id === id ? p! : x.priority)))) {
    want.set(id, p);
  } else {
    const base = r.manual ? 10 : Math.max(floor, Math.min(...cls.map((x) => x.priority)));
    const start = Math.ceil(base / 10) * 10;
    order.forEach((x, i) => want.set(x.id, start + i * 10));
  }
  return rules.map((x) => {
    const np = want.get(x.id);
    if (np === undefined || np === x.priority) return x;
    return { ...x, priority: np, overridden: x.manual ? x.overridden : true };
  });
}

/** Priority for a new manual rule: at the top of the manual rules. */
function topManualPriority(rules: Rule[]) {
  const manual = rules.filter((r) => r.manual).map((r) => r.priority);
  if (manual.length === 0) return 10;
  const min = Math.min(...manual);
  return min > 1 ? Math.max(1, min - 10) : null;
}

// --------------------------------------------------------------- drawer ---

function initialTarget(rule: Rule | null): "group" | "exit" | "direct" | "reject" {
  if (!rule) return "group";
  if (rule.target_action) return rule.target_action;
  return rule.target_exit ? "exit" : "group";
}

interface FormValues {
  name: string;
  match_type: string;
  match_value: string;
  domains: string[];
  target: "group" | "exit" | "direct" | "reject";
  target_group?: string;
  target_exit?: string;
  rule_set?: string;
  insert_at?: number;
  require_residential: boolean;
  require_v6: boolean;
  source_mac?: string;
  source_ipv4?: string;
  source_ipv6?: string;
  notes?: string;
}

export function RuleDrawer({
  open,
  rule,
  topo,
  keywordNote,
  onClose,
  onApply,
  preset,
  formRef,
}: {
  open: boolean;
  rule: Rule | null;
  topo: Topology;
  /** The page reads whether the form was changed (back to the list closes an untouched editor). */
  formRef?: { current: FormInstance | null };
  /** A new rule's match, filled in from a link (a log line's name: ?new=1&domain=). */
  preset?: { match_type: string; match_value: string };
  /** The keyword capability text of the analysis (follows the sniff state). */
  keywordNote?: string;
  onClose: () => void;
  onApply: (r: Rule, insertAt?: number) => void;
}) {
  const [form] = Form.useForm<FormValues>();
  if (formRef) formRef.current = form;
  const [checking, setChecking] = useState(false);
  const [problems, setProblems] = useState<Issue[] | null>(null);
  const [checkError, setCheckError] = useState<api.ApiError | null>(null);
  const target = Form.useWatch("target", form) ?? initialTarget(rule);
  const matchType = Form.useWatch("match_type", form) ?? rule?.match_type ?? "domain";
  const mt = MATCH_TYPES.find((m) => m.value === matchType);
  const groups = topo.region_groups ?? [];
  const exits = topo.nodes.filter((n) => n.role === "exit");

  useEffect(() => {
    if (open) {
      setProblems(null);
      setCheckError(null);
    }
  }, [open]);

  const initial: FormValues = rule
    ? {
        name: rule.name,
        match_type: rule.match_type,
        match_value: rule.match_value,
        domains: rule.domains ?? [],
        target: initialTarget(rule),
        target_group: rule.target_group,
        target_exit: rule.target_exit,
        rule_set: rule.rule_set,
        require_residential: rule.require_residential,
        require_v6: rule.require_v6,
        source_mac: rule.source_mac,
        source_ipv4: rule.source_ipv4,
        source_ipv6: rule.source_ipv6,
        notes: rule.notes,
      }
    : {
        name: preset?.match_value ?? "",
        match_type: preset?.match_type ?? "domain",
        match_value: preset?.match_value ?? "",
        domains: [],
        target: "group",
        target_group: topo.settings.default_group || groups[0]?.id,
        require_residential: false,
        require_v6: false,
        insert_at: 1,
      };

  function build(v: FormValues): Rule {
    const manualIDs = new Set(topo.rules.map((r) => r.id));
    let id = rule?.id;
    if (!id) {
      const base = `manual-${(v.match_value || v.name).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 32) || "rule"}`;
      id = base;
      for (let i = 2; manualIDs.has(id); i++) id = `${base}-${i}`;
    }
    const value = v.match_value.trim();
    let domains = (v.domains ?? []).map((d) => d.trim().replace(/^\./, "")).filter(Boolean);
    // Explicit names match the name and everything under it; in an explicit
    // (ordered) list a "完整域名" rule stays exact, so its value is not added.
    if ((v.match_type === "suffix" || (v.match_type === "domain" && !topo.rules_ordered)) && value && !domains.includes(value.replace(/^\./, ""))) {
      domains = [value.replace(/^\./, ""), ...domains];
    }
    const base: Rule = rule ?? {
      id,
      name: "",
      manual: true,
      // Placed at the top of the manual rules; RulesPage renumbers when there is no room.
      priority: topManualPriority(topo.rules) ?? 0,
      enabled: true,
      overridden: false,
      match_type: "domain",
      match_value: "",
      require_residential: false,
      require_v6: false,
    };
    const out: Rule = {
      ...base,
      name: v.name.trim(),
      match_type: v.match_type,
      match_value: v.match_type === "geosite" ? value.replace(/^geosite:/, "") : value,
      domains,
      geosite: v.match_type === "geosite" ? value.replace(/^geosite:/, "") : undefined,
      require_residential: !!v.require_residential,
      require_v6: !!v.require_v6,
      source_mac: v.source_mac?.trim() || undefined,
      source_ipv4: v.source_ipv4?.trim() || undefined,
      source_ipv6: v.source_ipv6?.trim() || undefined,
      notes: v.notes?.trim() || undefined,
      target_group: v.target === "group" ? v.target_group : undefined,
      target_exit: v.target === "exit" ? v.target_exit : undefined,
      target_action: v.target === "direct" || v.target === "reject" ? v.target : undefined,
      rule_set: v.match_type === "ruleset" ? v.rule_set : undefined,
      overridden: base.manual ? base.overridden : true,
    };
    if (v.match_type === "ruleset" || v.match_type === "quic_reject") out.match_value = "";
    if (v.match_type === "quic_reject") {
      delete out.target_group;
      delete out.target_exit;
      delete out.target_action;
    }
    for (const k of ["target_action", "rule_set"] as const) if (!out[k]) delete out[k];
    if (!out.geosite) delete out.geosite;
    return cleanRule(out);
  }

  // A check still running when the drawer is closed (discarded) must not apply the rule.
  const openRef = useRef(open);
  openRef.current = open;
  // Unmounted (closed by back): a check still running must not apply over later edits.
  useEffect(() => () => {
    openRef.current = false;
  }, []);
  async function submit(force: boolean) {
    let v: FormValues;
    try {
      v = await form.validateFields();
    } catch {
      return;
    }
    const r = build(v);
    if (force) {
      if (!openRef.current) return;
      onApply(r, v.insert_at);
      return;
    }
    // Check the candidate document; put this rule's errors on its fields.
    const candidate: Topology = { ...topo, rules: rule ? topo.rules.map((x) => (x.id === rule.id ? r : x)) : [...topo.rules, r] };
    setChecking(true);
    setCheckError(null);
    try {
      const res = await api.validate(candidate);
      const mine = (res.issues ?? []).filter((i) => i.rule_id === r.id);
      const errors = mine.filter((i) => i.severity === "error");
      if (errors.length === 0) {
        if (!openRef.current) return;
      onApply(r, v.insert_at);
        return;
      }
      setProblems(mine);
      form.setFields(
        errors.map((i) => {
          const f = ISSUE_FIELD[i.code] ?? "match_value";
          const name = (f === "target" ? (v.target === "exit" ? "target_exit" : "target_group") : f) as keyof FormValues;
          return { name, errors: [i.message] };
        }),
      );
    } catch (e) {
      setCheckError(e instanceof api.ApiError ? e : new api.ApiError(0, {}));
    } finally {
      setChecking(false);
    }
  }

  const errors = problems?.filter((i) => i.severity === "error") ?? [];
  const warnings = problems?.filter((i) => i.severity !== "error") ?? [];

  const guardedClose = useGuardedClose(form, onClose, open);
  return (
    <Drawer
      title={rule ? `编辑规则「${rule.name}」` : "添加规则"}
      open={open}
      onClose={guardedClose}
      width={560}
      destroyOnHidden
      footer={
        <Space wrap>
          <Button onClick={guardedClose}>取消</Button>
          {errors.length > 0 ? (
            <Tip title="规则先放进工作副本；拓扑有错误时只能保存为草稿，不能安装。">
              <Button onClick={() => void submit(true)}>仍然放入（草稿）</Button>
            </Tip>
          ) : null}
          <Button type="primary" loading={checking} onClick={() => void submit(false)}>
            {rule ? "确定修改" : "添加"}
          </Button>
        </Space>
      }
    >
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message={topo.settings.rules_auto_apply === false ? "改动保存并安装后生效" : "改动保存后自动生效"}
      />
      {checkError ? <ApiErrorAlert error={checkError} /> : null}
      {errors.length > 0 ? (
        <Alert type="error" showIcon style={{ marginBottom: 16 }} message={`这条规则有 ${errors.length} 个问题，已标在对应字段上`} />
      ) : null}
      {warnings.length > 0 ? <IssueList issues={warnings} /> : null}
      <Form form={form} layout="vertical" initialValues={initial} requiredMark="optional" autoComplete="off" style={{ marginTop: warnings.length ? 12 : 0 }} onFinish={() => void submit(false)}>
        <button type="submit" hidden aria-hidden tabIndex={-1} />
        <Form.Item name="name" label="名称" rules={[{ required: true, message: "请填写名称" }]}>
          <Input placeholder="例如 公司 API" />
        </Form.Item>
        <Space.Compact block>
          <Form.Item name="match_type" label="匹配方式" style={{ width: 170 }}>
            <Select options={MATCH_TYPES.map((m) => ({ value: m.value, label: m.label }))} aria-label="匹配方式" />
          </Form.Item>
          {matchType === "ruleset" ? (
            <Form.Item name="rule_set" label="规则集" style={{ flex: 1 }} rules={[{ required: true, message: "选择一个规则集" }]} extra={helpOf(mt, keywordNote)}>
              <Select aria-label="规则集" options={(topo.rule_sets ?? []).map((x) => ({ value: x.id, label: x.name }))} placeholder="先在下方「规则集」里按 URL 添加" />
            </Form.Item>
          ) : matchType === "quic_reject" ? (
            <Form.Item label=" " style={{ flex: 1 }} extra={helpOf(mt, keywordNote)}>
              <Note inline>没有匹配值，也没有去向。</Note>
            </Form.Item>
          ) : (
            <Form.Item name="match_value" label="匹配值" style={{ flex: 1 }} rules={[{ required: true, message: "请填写匹配值" }]} extra={helpOf(mt, keywordNote)}>
              <Input className="mono" placeholder={mt?.placeholder} aria-label="匹配值" />
            </Form.Item>
          )}
        </Space.Compact>
        {!rule && topo.rules_ordered ? (
          <Form.Item name="insert_at" label="放在第几条" extra={<Note>{"列表从上到下匹配，第一条命中生效。"}</Note>}>
            <InputNumber min={1} max={topo.rules.length + 1} aria-label="放在第几条" />
          </Form.Item>
        ) : null}
        <Form.Item
          name="domains"
          label="显式域名"
          extra={<Note>{"总是写入解析器的域名（名单还没下载时也生效）。完整域名和后缀会自动加入。"}</Note>}
        >
          <Select mode="tags" tokenSeparators={[",", " "]} placeholder="例如 example.com" aria-label="显式域名" />
        </Form.Item>

        <Form.Item name="target" label="去向" extra={<Note>切换方式（自动 / 手动、失败时怎么办）在 <Link to={href("exits")}>地区组</Link> 上设置。</Note>}>
          <Radio.Group>
            <Space direction="vertical">
              <Radio value="group">
                <Tip title="跟随组的模式、顺序和故障切换">地区组</Tip>
              </Radio>
              <Radio value="exit">
                <Tip title="只用这一个出口，不受健康状态或解锁结果影响">固定出口</Tip>
              </Radio>
              {topo.rules_ordered ? (
                <>
                  <Radio value="direct">
                    <Tip title="国内解析器解析，直连出去">直连</Tip>
                  </Radio>
                  <Radio value="reject">
                    <Tip title="照常解析（只给 IPv4），连接被网关立即拒绝：TCP 复位，其它返回 ICMP 端口不可达">拒绝</Tip>
                  </Radio>
                </>
              ) : null}
            </Space>
          </Radio.Group>
        </Form.Item>
        {target === "direct" || target === "reject" || matchType === "quic_reject" ? null : target === "group" ? (
          <Form.Item name="target_group" label="地区组" rules={[{ required: true, message: "选择一个地区组" }]}>
            <Select
              aria-label="地区组"
              options={groups.map((g) => ({
                value: g.id,
                label: `${g.name}（${regionLabel(g.region)}${isDuplicateGroupName(g, groups) ? ` · ${g.id}` : ""} · ${g.mode === "manual" ? "手动" : "自动"}${g.require_residential ? " · 住宅" : ""}${g.require_v6 ? " · IPv6" : ""}）`,
              }))}
            />
          </Form.Item>
        ) : (
          <Form.Item name="target_exit" label="出口" rules={[{ required: true, message: "选择一个出口" }]}>
            <Select
              aria-label="出口"
              showSearch
              optionFilterProp="label"
              options={exits.map((n) => ({
                value: n.id,
                label: `${n.name}（${n.id} · ${regionLabel(n.region)}${n.residential ? " · 住宅" : ""}${n.egress_v6 ? " · IPv6" : ""}）`,
              }))}
            />
          </Form.Item>
        )}
        <Typography.Text>要求</Typography.Text>
        <Note>
          这是对去向的断言，不是第二处配置：指向的组必须带有相同约束，固定的出口必须满足它，否则校验不通过。
        </Note>
        <Form.Item name="require_residential" valuePropName="checked" style={{ marginBottom: 4 }}>
          <Checkbox>必须走住宅（家宽）出口</Checkbox>
        </Form.Item>
        <Form.Item name="require_v6" valuePropName="checked">
          <Checkbox>必须有 IPv6 出口</Checkbox>
        </Form.Item>
        <Collapse
          ghost
          items={[
            {
              key: "src",
              label: "只对某台设备生效（可选）",
              children: (
                <>
                  <Note>
                    按设备匹配和目的地址同时生效；其他设备访问同一地址时不套用这条规则。
                  </Note>
                  <Form.Item name="source_mac" label="源 MAC">
                    <Input className="mono" placeholder="aa:bb:cc:dd:ee:ff" />
                  </Form.Item>
                  <Form.Item name="source_ipv4" label="源 IPv4">
                    <Input className="mono" placeholder="192.0.2.20" />
                  </Form.Item>
                  <Form.Item name="source_ipv6" label="源 IPv6">
                    <Input className="mono" />
                  </Form.Item>
                </>
              ),
            },
          ]}
        />
        <Form.Item name="notes" label="备注">
          <Input.TextArea rows={2} />
        </Form.Item>
      </Form>
    </Drawer>
  );
}

// ------------------------------------------------------------------ page ---

/** Rows per page of the rules table (the order numbers stay global across pages). */
export const RULES_PAGE_SIZE = 20;

export default function RulesPage() {
  const { message } = AntApp.useApp();
  const doc = useTopologyDoc();
  const { route, navigate } = useRouter();
  const confirm = useConfirmDanger();
  const [editing, setEditing] = useState<Rule | "new" | null>(null);
  useIslandFact(doc.topo ? `${doc.topo.rules.length} 条规则` : null);
  // The search and the group filter live in the address (back and reload keep them).
  const [q, setQ] = useState(() => route.query.get("q") ?? "");
  const [mgroup, setMgroup] = useState<string | undefined>(() => route.query.get("group") || undefined);
  const [kind, setKind] = useState<"all" | "manual" | "auto">(() => {
    const k = route.query.get("kind");
    return k === "manual" || k === "auto" ? k : "all";
  });
  const [page, setPage] = useState(() => Math.max(1, Number(route.query.get("page")) || 1));
  const filterSynced = useRef(false);
  // Back / forward to an address with another filter: the list follows it.
  const routeQ = route.query.get("q") ?? "";
  const routeGroup = route.query.get("group") || undefined;
  const routeKind = route.query.get("kind");
  const routePage = Math.max(1, Number(route.query.get("page")) || 1);
  useEffect(() => {
    // A rule's address (#/rules/<id>?...) keeps the list as it was; only the list's own address moves it.
    if (route.params[0]) return;
    setQ((cur) => (cur === routeQ ? cur : routeQ));
    setMgroup((cur) => (cur === routeGroup ? cur : routeGroup));
    setKind(routeKind === "manual" || routeKind === "auto" ? routeKind : "all");
    setPage(routePage);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [routeQ, routeGroup, routeKind, routePage]);
  useEffect(() => {
    // Not on the first render (an address with ?section= or a rule id is kept as it came).
    if (!filterSynced.current) {
      filterSynced.current = true;
      return;
    }
    if (route.params[0] || route.query.get("new")) return;
    // Same page: the router does not ask to leave (unsaved rules stay guarded), and its route follows.
    const to = listHref();
    if (window.location.hash !== to) navigate(to, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q, mgroup, kind, page]);
  /** The list's address with the current filter (closing a rule returns to it). */
  function listHref() {
    const p = new URLSearchParams();
    if (q) p.set("q", q);
    if (mgroup) p.set("group", mgroup);
    if (kind !== "all") p.set("kind", kind);
    if (page > 1) p.set("page", String(page));
    return href("rules") + (p.toString() ? `?${p}` : "");
  }
  const [retargetErr, setRetargetErr] = useState<api.ApiError | null>(null);
  const [importing, setImporting] = useState(false);
  const [analysis, setAnalysis] = useState<Map<string, RuleAnalysis>>(new Map());
  const [sharedNote, setSharedNote] = useState("");
  const [keywordNote, setKeywordNote] = useState("");
  const [upgradeNotes, setUpgradeNotes] = useState<string[]>([]);
  const [moveTo, setMoveTo] = useState<{ rule: Rule; to: number } | null>(null);
  const [pageSize, setPageSize] = useState(RULES_PAGE_SIZE);
  /** Rules whose requirement / shadow detail is open (row expansion; the indicator toggles it too). */
  const [expanded, setExpanded] = useState<string[]>([]);
  const topo = doc.topo;
  const focus = route.params[0];
  // Back from a rule's address to the list: an untouched editor closes with it; one with
  // changes stays open (nothing typed is dropped) and still asks on its own close.
  const drawerForm = useRef<FormInstance | null>(null);
  useEffect(() => {
    if (!focus) setEditing((cur) => (cur && cur !== "new" && !drawerForm.current?.isFieldsTouched() ? null : cur));
  }, [focus]);
  // ?new=1&domain=<name> (from a log line): open a new rule for that name.
  const newDomain = route.query.get("new") ? (route.query.get("domain") ?? "").trim().replace(/\.$/, "") : null;
  const hasTopo = !!topo;
  useEffect(() => {
    if (newDomain !== null && hasTopo) setEditing("new");
  }, [newDomain, hasTopo]);
  const ordered = !!topo?.rules_ordered;

  // The static ordering analysis of the saved list (shadowing, keyword and
  // rule-set notes); only for the explicit list and a saved document.
  useEffect(() => {
    if (!ordered || doc.dirty) return;
    let live = true;
    api
      .ruleAnalysis()
      .then((r) => {
        if (!live) return;
        setAnalysis(new Map(r.rules.map((a) => [a.rule_id, a])));
        setSharedNote(r.shared_address);
        setKeywordNote(r.keyword_note ?? "");
        setUpgradeNotes(r.upgrade_notes ?? []);
      })
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [ordered, doc.dirty, topo]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!topo || !focus) return;
    const r = topo.rules.find((x) => x.id === focus);
    if (r) {
      setEditing(r);
      const list = topo.rules_ordered ? topo.rules : effectiveOrder(topo.rules);
      const i = list.findIndex((x) => x.id === r.id);
      if (i >= 0) setPage(Math.floor(i / pageSize) + 1);
    }
  }, [focus, topo === null]); // eslint-disable-line react-hooks/exhaustive-deps

  const issuesByRule = useMemo(() => {
    const m = new Map<string, Issue[]>();
    for (const i of doc.issues) if (i.rule_id) m.set(i.rule_id, [...(m.get(i.rule_id) ?? []), i]);
    return m;
  }, [doc.issues]);

  if (!topo) {
    return (
      <Page title="分流规则">
        {doc.error ? <ApiErrorAlert error={doc.error} onRetry={() => void doc.reload()} /> : <Typography.Text type="secondary">读取中…</Typography.Text>}
      </Page>
    );
  }

  const sorted = ordered ? topo.rules : effectiveOrder(topo.rules);
  const manualCount = topo.rules.filter((r) => r.manual).length;
  const matches = (r: Rule) => {
    if (kind === "manual" && !r.manual) return false;
    if (kind === "auto" && r.manual) return false;
    if (mgroup && r.mihomo_group !== mgroup) return false;
    if (!q) return true;
    // The target as shown (group / exit names, 直连, 拒绝): the box promises 「去向」.
    const shownTarget =
      r.target_action === "direct" ? "直连" : r.target_action === "reject" ? "拒绝" : r.target_exit ? topo?.nodes.find((n) => n.id === r.target_exit)?.name : topo?.region_groups?.find((g) => g.id === r.target_group)?.name;
    const hay = [r.name, r.id, r.match_value, r.geosite, ...(r.domains ?? []), r.target_group, r.target_exit, shownTarget, r.mihomo_group].join(" ").toLowerCase();
    return hay.includes(q.toLowerCase());
  };
  const shown = sorted.filter(matches);
  const mihomoGroups = [...new Set(topo.rules.map((r) => r.mihomo_group).filter((g): g is string => !!g))].sort();
  const retarget = async (target: string) => {
    if (!mgroup) return;
    setRetargetErr(null);
    try {
      await api.retargetRules(mgroup, target);
      await doc.reload();
      message.success("已改好这组规则的去向");
    } catch (e) {
      setRetargetErr(e instanceof api.ApiError ? e : new api.ApiError(0, {}));
    }
  };

  const setRules = (rules: Rule[]) => doc.setTopo({ ...topo, rules: rules.map(cleanRule) });
  const patch = (id: string, p: Partial<Rule>) =>
    setRules(topo.rules.map((r) => (r.id === id ? { ...r, ...p, overridden: r.manual ? r.overridden : true } : r)));
  /** Position of r within its class (manual rules, then built-in rules); the whole list once it is explicit. */
  const classIndex = (r: Rule) => (ordered ? sorted.findIndex((x) => x.id === r.id) : sorted.filter((x) => x.manual === r.manual).findIndex((x) => x.id === r.id));
  const classSize = (r: Rule) => (ordered ? topo.rules.length : r.manual ? manualCount : topo.rules.length - manualCount);
  /** Shows the page of the filtered list that holds rule `id` (after a move, or a link to a rule). */
  const followRow = (rules: Rule[], id: string) => {
    const list = (ordered ? rules : effectiveOrder(rules)).filter((r) => matches(r));
    const i = list.findIndex((r) => r.id === id);
    if (i >= 0) setPage(Math.floor(i / pageSize) + 1);
  };
  const move = (r: Rule, to: number) => {
    const next = ordered ? moveInList(topo.rules, r.id, to) : moveRule(topo.rules, r.id, to);
    setRules(next);
    followRow(next, r.id);
  };
  const byID = new Map(sorted.map((r, i) => [r.id, i + 1]));
  const defaultGroup = topo.settings.default_group ? (topo.region_groups ?? []).find((x) => x.id === topo.settings.default_group) : undefined;
  const addRow = (r: Rule) => {
    const next = [...topo.rules, r];
    setRules(next);
    followRow(next, r.id);
  };

  /**
   * Requirement and shadow notes of a rule: compact tags for the row (the
   * indicator stays visible) and the full text for the expandable detail.
   * Null when the rule has none (most rules).
   */
  const notesOf = (r: Rule): { tags: ReactNode; summary: string; detail: ReactNode } | null => {
    const reqTags = [r.require_residential ? <span key="res">住宅</span> : null, r.require_v6 ? <span key="v6">IPv6</span> : null].filter(Boolean);
    const reqText = [r.require_residential ? "必须走住宅" : "", r.require_v6 ? "必须有 IPv6" : ""].filter(Boolean);
    const req = reqTags.length > 0 ? <div className="rule-req">{reqTags}</div> : null;
    const a = ordered ? analysis.get(r.id) : undefined;
    if (!a)
      return reqTags.length > 0
        ? { tags: <>{reqTags[0]}{reqTags.length > 1 ? <span className="rule-hint-more">+{reqTags.length - 1}</span> : null}</>, summary: reqText.join("；"), detail: <div className="rule-notes" data-testid={`rule-shadow-${r.id}`}>{req}</div> } : null;
    const ref = (ids?: string[] | null) => (ids ?? []).map((id) => `第 ${byID.get(id) ?? "?"} 条`).join("、");
    const notes: string[] = [];
    if (a.keyword_note) notes.push(a.keyword_note);
    if (a.keywords_note) notes.push(a.keywords_note);
    if (a.rule_set?.unsupported && Object.keys(a.rule_set.unsupported).length) notes.push("规则集只部分生效：" + Object.entries(a.rule_set.unsupported).map(([k, v]) => `${k} ${v}`).join("，"));
    if (a.rule_set?.held) notes.push("规则集有被暂缓的新版本");
    if (a.legacy_lost) notes.push(`升级后变化：${a.legacy_lost} 个名字以前按更长的名字归本条，现在被 ${ref(a.legacy_lost_to)} 先命中`);
    const partly = (a.partly_by ?? []).length > 0;
    if (!a.fully_shadowed && !(a.shadowed > 0) && !partly && notes.length === 0 && reqTags.length === 0) return null;
    const shadowText = a.fully_shadowed
      ? `永远不会命中（被 ${ref(a.shadowed_by)} 遮蔽）`
      : a.shadowed > 0
        ? `${a.shadowed}/${a.entries} 个条目被 ${ref(a.shadowed_by)} 遮蔽`
        : "";
    // One compact tag for the strongest hint, then "+N" for the rest (the
    // indicator stays one line in its 100 px column; the tooltip and the
    // aria-label carry the whole summary).
    const all = [
      a.fully_shadowed ? (
        <StatusTag key="full" kind="attention">
          不会命中
        </StatusTag>
      ) : a.shadowed > 0 || partly ? (
        <StatusTag key="part" kind="attention">
          部分遮蔽
        </StatusTag>
      ) : null,
      ...reqTags,
      notes.length > 0 ? <span key="notes">说明 {notes.length}</span> : null,
    ].filter(Boolean);
    const tags = (
      <>
        {all[0]}
        {all.length > 1 ? <span className="rule-hint-more">+{all.length - 1}</span> : null}
      </>
    );
    const summary = [...reqText, shadowText, partly ? `部分名字先被 ${ref(a.partly_by)} 接走` : "", ...notes].filter(Boolean).join("；");
    const detail = (
      <div className="rule-notes" data-testid={`rule-shadow-${r.id}`}>
        {req}
        {a.fully_shadowed ? (
          <span className="rule-note-status">
            <StatusTag kind="attention">永远不会命中</StatusTag>
            <span className="rule-note">（被 {ref(a.shadowed_by)} 遮蔽）</span>
          </span>
        ) : a.shadowed > 0 ? (
          <Typography.Text type="warning" className="rule-note">
            {a.shadowed}/{a.entries} 个条目被 {ref(a.shadowed_by)} 遮蔽
          </Typography.Text>
        ) : null}
        {partly ? (
          <Typography.Text type="secondary" className="rule-note">
            部分名字先被 {ref(a.partly_by)} 接走
          </Typography.Text>
        ) : null}
        {notes.map((n) => (
          <Typography.Text key={n} type="secondary" className="rule-note">
            {n}
          </Typography.Text>
        ))}
      </div>
    );
    return { tags, summary, detail };
  };

  const columns: DataColumn<Rule>[] = [
    {
      title: "顺序",
      kind: "fixed",
      width: 124,
      render: (_, r) => {
        const i = sorted.findIndex((x) => x.id === r.id);
        const ci = classIndex(r);
        const last = classSize(r) - 1;
        return (
          <span className="rule-order">
            <Tip title={`第 ${i + 1} 条（全部 ${sorted.length} 条中）· 优先级数值 ${r.priority}`}>
              <span className="rule-pos" data-testid={`rule-pos-${r.id}`}>
                {i + 1}
              </span>
            </Tip>
            <Button type="text" size="small" icon={<ArrowUpOutlined />} aria-label={`提前 ${r.name}`} disabled={ci === 0} onClick={() => move(r, ci - 1)} />
            <Button type="text" size="small" icon={<ArrowDownOutlined />} aria-label={`推后 ${r.name}`} disabled={ci === last} onClick={() => move(r, ci + 1)} />
            <Dropdown
              trigger={["click"]}
              menu={{
                items: [
                  { key: "top", icon: <VerticalAlignTopOutlined />, label: ordered || r.manual ? "移到最前" : "移到内置规则的最前", disabled: ci === 0 },
                  { key: "bottom", icon: <VerticalAlignBottomOutlined />, label: ordered ? "移到最后" : r.manual ? "移到手动规则的最后" : "移到最后", disabled: ci === last },
                  ...(ordered ? [{ key: "to", label: "移到第 N 条…" }] : []),
                ],
                onClick: ({ key }) => (key === "to" ? setMoveTo({ rule: r, to: ci + 1 }) : move(r, key === "top" ? 0 : last)),
              }}
            >
              <Button type="text" size="small" icon={<EllipsisOutlined />} aria-label={`移动 ${r.name}`} />
            </Dropdown>
          </span>
        );
      },
    },
    {
      title: "规则",
      kind: "flex",
      width: 280,
      card: "title",
      render: (_, r) => {
        const value =
          r.match_type === "geosite"
            ? `geosite:${r.geosite || r.match_value}`
            : r.match_type === "ruleset"
              ? ((topo.rule_sets ?? []).find((x) => x.id === r.rule_set)?.name ?? r.rule_set ?? "")
              : r.match_value;
        const extra = [
          (r.domains?.length ?? 0) > 0 ? `显式域名 ${r.domains!.length} 个：${r.domains!.join("、")}` : "",
          r.source_mac || r.source_ipv4 || r.source_ipv6 ? `仅限设备 ${r.source_mac || r.source_ipv4 || r.source_ipv6}` : "",
        ].filter(Boolean);
        return (
          <div className="rule-cell">
            <div className="rule-cell-head">
              <EllipsisText className="rule-name" text={r.name} />
              {r.origin === "mihomo" ? (
                <Tip title={r.source_text}>
                  <span className="state-word" tabIndex={0}>导入 · 第 {r.source_line} 行</span>
                </Tip>
              ) : r.manual ? (
                <span className="state-word">手动</span>
              ) : (
                <Tip title="内置的自动规则；改动后标为「已改默认」">
                  <span className="state-word" tabIndex={0}>内置</span>
                </Tip>
              )}
              {!r.manual && r.overridden ? <span className="state-word state-on">已改默认</span> : null}
            </div>
            <EllipsisText
              className="rule-cell-match"
              text={`${MATCH_LABEL[r.match_type] ?? r.match_type}${value ? `：${value}` : ""}${extra.length ? ` · ${extra.join(" · ")}` : ""}`}
            />
          </div>
        );
      },
    },
    {
      title: "去向",
      kind: "fixed",
      width: 200,
      render: (_, r) => {
        const t = targetOf(topo, r);
        if (t.kind === "quic" || t.kind === "direct" || t.kind === "reject") {
          return <Typography.Text type={t.kind === "reject" ? "danger" : undefined}>{t.name}</Typography.Text>;
        }
        return (
          <div className="rule-target">
            <span className="state-word">{t.kind === "group" ? (t.mode === "manual" ? "地区组 · 手动" : t.mode ? "地区组 · 自动" : "地区组") : "固定出口"}</span>
            {t.missing ? <StatusTag kind="failed">不存在</StatusTag> : null}
            {t.missing ? (
              <EllipsisText className="rule-target-name" text={t.id || "未设置"} />
            ) : (
              <Tooltip title={t.name} trigger={["hover", "focus"]} mouseEnterDelay={0.3}>
                <span className="rule-target-name ellipsis-text">
                  <Link to={t.kind === "group" ? href("exits", t.id) : href("topology", t.id)}>{t.name}</Link>
                </span>
              </Tooltip>
            )}
          </div>
        );
      },
    },
    {
      title: ordered ? "要求与遮蔽" : "要求",
      kind: "fixed",
      width: 100,
      render: (_, r) => {
        const n = notesOf(r);
        if (!n) return <Typography.Text type="secondary">—</Typography.Text>;
        const open = expanded.includes(r.id);
        return (
          <Tip title={n.summary} mouseEnterDelay={0.3}>
            <button
              type="button"
              className="rule-hint-btn"
              data-testid={`rule-hints-${r.id}`}
              aria-expanded={open}
              aria-label={`${ordered ? "要求与遮蔽" : "要求"}：${n.summary}（${open ? "收起" : "展开"}详情）`}
              onClick={() => setExpanded((k) => (k.includes(r.id) ? k.filter((x) => x !== r.id) : [...k, r.id]))}
            >
              {n.tags}
            </button>
          </Tip>
        );
      },
    },
    {
      title: "校验",
      kind: "fixed",
      width: 92,
      render: (_, r) => {
        const iss = issuesByRule.get(r.id) ?? [];
        const err = iss.filter((i) => i.severity === "error");
        if (iss.length === 0) return <Typography.Text type="secondary">—</Typography.Text>;
        return (
          <Tip title={iss.map((i) => i.message).join("\n")}>
            {err.length > 0 ? <StatusTag kind="failed">{err.length} 个错误</StatusTag> : <StatusTag kind="attention">{iss.length} 个提示</StatusTag>}
          </Tip>
        );
      },
    },
    {
      title: "启用",
      kind: "fixed",
      width: 60,
      render: (_, r) => <Switch size="small" checked={r.enabled} onChange={(enabled) => patch(r.id, { enabled })} aria-label={`启用 ${r.name}`} />,
    },
    {
      title: "操作",
      kind: "actions",
      width: 104,
      render: (_, r) => (
        <Space size={0} className="table-actions">
          <Button
            type="link"
            size="small"
            icon={<EditOutlined />}
            onClick={() => {
              setEditing(r);
              navigate(href("rules", r.id) + listHref().slice(href("rules").length), { replace: true });
            }}
          >
            编辑
          </Button>
          {r.manual || (ordered && r.origin === "mihomo") ? (
            <Button
              type="link"
              size="small"
              danger
              icon={<DeleteOutlined />}
              aria-label={`删除 ${r.name}`}
              onClick={() =>
                confirm({
                  title: `删除规则「${r.name}」？`,
                  consequence: "规则从工作副本里移除；保存并安装后，命中它的流量改走后面的规则或默认组。",
                  okText: "删除",
                  onOk: () => setRules(topo.rules.filter((x) => x.id !== r.id)),
                })
              }
            />
          ) : null}
        </Space>
      ),
    },
  ];

  const menu: MoreAction[] = [];
  if (ordered) {
    menu.push({ key: "import", label: doc.dirty ? "从 mihomo 导入（先保存或放弃当前修改）" : "从 mihomo 导入", disabled: doc.dirty, onClick: () => setImporting(true) });
  }
  if (ordered && !topo.rules.some((r) => r.match_type === "quic_reject")) {
    menu.push({
      key: "quic",
      label: "添加 QUIC 开关（加在末尾，之上的规则豁免）",
      onClick: () =>
        addRow({ id: "quic-switch", name: "QUIC 开关", manual: true, priority: 0, enabled: true, overridden: false, match_type: "quic_reject", match_value: "", require_residential: false, require_v6: false }),
    });
  }
  if (ordered && !topo.rules.some((r) => r.id === "template-apple-direct")) {
    menu.push({
      key: "apple",
      label: "Apple 直连模板（默认不启用）",
      onClick: () =>
        addRow({ id: "template-apple-direct", name: "模板：Apple 直连（未启用）", manual: true, priority: 0, enabled: false, overridden: false, match_type: "geosite", match_value: "apple", geosite: "apple", target_action: "direct", require_residential: false, require_v6: false }),
    });
  }

  return (
    <Page
      title="分流规则"
      extra={
        <Button type="primary" icon={<PlusOutlined />} onClick={() => setEditing("new")}>
          添加规则
        </Button>
      }
      menu={menu}
    >
      <TopologyDocBar />
      <div className="toolbar-row">
        {ordered ? (
          // To the tester, with the cursor in its name field.
          <Button
            size="small"
            onClick={() => {
              document.getElementById("rule-tester")?.scrollIntoView({ behavior: "smooth", block: "start" });
              document.querySelector<HTMLInputElement>('#rule-tester input[aria-label="测试域名"]')?.focus({ preventScroll: true });
            }}
          >
            测命中
          </Button>
        ) : null}
        <SearchInput
          allowClear
          prefix={<SearchOutlined />}
          placeholder="搜索名称、域名或去向"
          value={q}
          delay={120}
          onSearch={(t) => {
            setQ(t);
            setPage(1);
          }}
          className="toolbar-search"
          aria-label="搜索规则"
        />
        <Radio.Group
          optionType="button"
          value={kind}
          onChange={(e) => {
            setKind(e.target.value);
            setPage(1);
          }}
          options={[
            { value: "all", label: `全部 ${topo.rules.length}` },
            { value: "manual", label: `手动 ${topo.rules.filter((r) => r.manual).length}` },
            { value: "auto", label: `内置 ${topo.rules.filter((r) => !r.manual).length}` },
          ]}
        />
        {mihomoGroups.length > 0 ? (
          <Select
            allowClear
            showSearch
            aria-label="策略组"
            placeholder="策略组"
            style={{ minWidth: 140 }}
            value={mgroup}
            onChange={(v) => {
              setMgroup(v);
              setPage(1);
            }}
            options={mihomoGroups.map((g) => ({ value: g, label: g }))}
          />
        ) : null}
        {mgroup ? (
          <Select
            aria-label="改为地区组"
            placeholder="改为地区组"
            style={{ minWidth: 160 }}
            disabled={doc.dirty}
            value={null}
            onChange={(v: string) => void retarget(v)}
            options={(topo.region_groups ?? []).map((g) => ({ value: `group:${g.id}`, label: groupLabel(g, topo.region_groups) }))}
          />
        ) : null}
        <Typography.Text type="secondary" className="toolbar-fact">
          默认组：
          {topo.settings.default_group ? (
            <Link to={href("exits", topo.settings.default_group)}>{defaultGroup ? groupLabel(defaultGroup, topo.region_groups) : topo.settings.default_group}</Link>
          ) : (
            "未设置"
          )}
        </Typography.Text>
      </div>
      {retargetErr ? <ApiErrorAlert error={retargetErr} /> : null}
      <div className="page-notes">
        {topo.rules.length > 0 && ordered ? (
          <div data-testid="rules-order-note">
            <Note>{"表格就是匹配顺序：和 Clash / Surge 一样从上到下，第一条命中生效；编号是全表的顺序，翻页不重新编号。"}{" "}
              手动、导入、内置规则在同一个列表里，可以任意上下移动（上下箭头和「…」里的移到最前 / 最后 / 第 N 条按全表位置移动，跨页也一样）。所有规则之后依次是：内置国内名单（geosite cn，国内解析、直连）、中国地址直连（chnroute）、默认组。网关按解析出的目的地址分流：两个指向不同目标的名字解析到同一个地址时，该地址按更靠前的规则走。
            </Note>
          </div>
        ) : null}
        {topo.rules.length > 0 && !ordered ? (
          <Note>{"表格就是匹配顺序：手动规则总是排在内置规则前面，各自按优先级排。"}{" "}
            上下箭头和「…」里的移到最前 / 最后只在同一类里移动；移动后需要时会把这一类重新编号（步长 10），保存后按这个顺序生效。编号是全表的顺序，翻页不重新编号。
          </Note>
        ) : null}
        <div data-testid="rules-dns-note">
          <SafetyNotice kind="failclosed" title="规则命中的域名不会改问国内解析器">
            解析：规则命中的域名只由规则目标（地区组或出口）的解析器解析，经同一条隧道；目标的解析器不通时解析失败，不会改问国内解析器。
          </SafetyNotice>
          <Note>{`未列名单的域名与 AAAA 的处理${topo.settings.unlisted_domestic_dns ? "（「未列名单的域名也问国内 DNS」当前已打开）" : ""}`}{" "}
            网关设置「未列名单的域名也问国内 DNS」只作用于没有命中任何名单和规则的域名
            {topo.settings.unlisted_domestic_dns ? "（当前已打开）" : "（当前关闭）"}。走隧道的规则默认不返回 AAAA；只有「客户端 IPv6 经本网关」打开且目标的每个可切换成员都有 IPv6 时才返回，指向外部 SOCKS 出口（只有 IPv4 TCP）的规则永远不返回。
          </Note>
        </div>
      </div>
      {topo.rules.length === 0 ? (
        <EmptyState
          title="还没有规则"
          description="规则决定哪些域名或地址走哪个地区组或出口。"
          action={
            <Button type="primary" icon={<PlusOutlined />} onClick={() => setEditing("new")}>
              添加规则
            </Button>
          }
        />
      ) : (
        <DataTable<Rule>
          rowKey="id"
          className="rules-table"
          dataSource={shown}
          onRow={(r) => ({ "data-testid": `rule-row-${r.id}` }) as React.HTMLAttributes<HTMLElement>}
          rowClassName={(r) => (r.enabled ? "" : "row-disabled")}
          columns={columns}
          secondary={(r) => notesOf(r)?.detail ?? null}
          expandable={{
            rowExpandable: (r) => notesOf(r) !== null,
            expandedRowKeys: expanded,
            onExpandedRowsChange: (keys) => setExpanded(keys as string[]),
          }}
          pagination={{
            current: Math.min(page, Math.max(1, Math.ceil(shown.length / pageSize))),
            pageSize,
            showSizeChanger: true,
            pageSizeOptions: [20, 50, 100],
            hideOnSinglePage: true,
            showTotal: (total, [from, to]) => `第 ${from}–${to} 条，共 ${total} 条`,
            onChange: (p, size) => {
              setPage(size !== pageSize ? 1 : p);
              setPageSize(size);
            },
          }}
        />
      )}
      <IssueList issues={doc.issues.filter((i) => !i.rule_id && (i.group_id || i.code === "no_default_exit"))} />
      {ordered && upgradeNotes.length > 0 ? (
        <details className="inline-fold">
          <summary data-testid="rules-upgrade-notes">升级后的解析变化（{upgradeNotes.length} 条）</summary>
          <Note title="升级后的解析变化" testId="rules-upgrade-notes-detail">
            <ul className="plain-list">
              {upgradeNotes.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          </Note>
        </details>
      ) : null}
      <Modal
        title={moveTo ? `把「${moveTo.rule.name}」移到第几条？` : ""}
        open={moveTo !== null}
        onCancel={() => setMoveTo(null)}
        okText="移动"
        onOk={() => {
          if (moveTo) move(moveTo.rule, moveTo.to - 1);
          setMoveTo(null);
        }}
      >
        <InputNumber
          aria-label="目标位置"
          min={1}
          max={topo.rules.length}
          value={moveTo?.to}
          onChange={(v) => setMoveTo((m) => (m && v ? { ...m, to: Number(v) } : m))}
        />
        <Note inline>共 {topo.rules.length} 条；从上到下第一条命中生效。</Note>
      </Modal>
      {ordered && sharedNote ? (
        <div className="page-notes" style={{ marginTop: 12 }}>
          <Note>{sharedNote}</Note>
        </div>
      ) : null}
      {ordered ? (
        <>
          <RuleTester />
          <SniffSection />
          <RuleSetsSection dirty={doc.dirty} onChanged={() => void doc.reload()} />
          <ImportDrawer open={importing} topo={topo} onClose={() => setImporting(false)} onDone={() => void doc.reload()} />
        </>
      ) : null}
      <RuleDrawer
        formRef={drawerForm}
        key={editing === "new" ? `new:${newDomain ?? ""}` : editing?.id ?? "none"}
        open={editing !== null}
        rule={editing === "new" ? null : editing}
        topo={topo}
        keywordNote={keywordNote}
        preset={editing === "new" && newDomain ? { match_type: "suffix", match_value: newDomain } : undefined}
        onClose={() => {
          setEditing(null);
          if (focus || newDomain !== null) navigate(listHref(), { replace: true });
        }}
        onApply={(r, insertAt) => {
          const exists = topo.rules.some((x) => x.id === r.id);
          message.success(exists ? "规则已修改，点「保存」后生效" : "规则已加入列表，点「保存」后生效");
          if (!exists && ordered) {
            const next = [...topo.rules];
            next.splice(Math.max(0, Math.min(next.length, (insertAt ?? 1) - 1)), 0, r);
            setRules(next);
            followRow(next, r.id);
            setEditing(null);
            if (focus || newDomain !== null) navigate(listHref(), { replace: true });
            return;
          }
          let next = exists ? topo.rules.map((x) => (x.id === r.id ? r : x)) : [...topo.rules, r];
          // A new manual rule goes to the top; with no room above the first one, renumber the manual rules.
          if (!exists && r.manual && r.priority < 1) next = moveRule(next.map((x) => (x.id === r.id ? { ...x, priority: Number.MAX_SAFE_INTEGER } : x)), r.id, 0);
          setRules(next);
          if (!exists) followRow(next, r.id);
          setEditing(null);
          if (focus || newDomain !== null) navigate(listHref(), { replace: true });
        }}
      />
    </Page>
  );
}
