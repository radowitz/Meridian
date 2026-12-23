import { EyeInvisibleOutlined } from "@ant-design/icons";
import { Alert, App as AntApp, Button, Form, Input, Modal, Space, Typography, type FormInstance, type InputRef } from "antd";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import type { ApiError } from "./api";
import { DeployCapsule } from "./glass/DeployCapsule";
import { useOptionalStatus, useTopologyDoc, useUnsavedGuard } from "./state";
import type { Issue } from "./types";
import { useAction } from "./ui_core";
import { ApiErrorAlert, RefList, RulesApplyLine, StatusTag, errorTitle } from "./ui_base";

/**
 * A refused change or delete (409 in_use, account_locked …) as a dialog
 * listing the referrers as links. Render it in the page:
 * `<RefusedDialog error={refused} onClose={() => setRefused(null)} />`.
 */
export function RefusedDialog({ error, title, onClose }: { error: ApiError | null; title?: ReactNode; onClose: () => void }) {
  return (
    <Modal open={!!error} title={title ?? (error ? errorTitle(error) : "")} onCancel={onClose} footer={<Button onClick={onClose}>知道了</Button>} destroyOnHidden>
      {error ? (
        <div data-testid="refused-dialog">
          {error.message && error.message !== errorTitle(error) ? <Typography.Paragraph>{error.message}</Typography.Paragraph> : null}
          {error.inUseBy.length > 0 ? (
            <>
              <Typography.Text type="secondary">先处理这些引用：</Typography.Text>
              <RefList refs={error.inUseBy} onNavigate={onClose} />
            </>
          ) : null}
        </div>
      ) : null}
    </Modal>
  );
}

/**
 * Puts an API error with a `field` onto the matching form field (one of
 * `fields`; `map` translates API names to form names). Returns true when it did.
 */
export function showFieldError(
  form: FormInstance,
  err: ApiError | null | undefined,
  fields: string[],
  map: Record<string, string> = {},
): boolean {
  if (!err?.field) return false;
  const name = map[err.field] ?? err.field;
  if (!fields.includes(name)) return false;
  form.setFields([{ name, errors: [err.message || errorTitle(err)] }]);
  return true;
}

// ============================================================== SecretField ===

/**
 * Write-only secret input for antd Form (`<Form.Item name="password"><SecretField …/></Form.Item>`).
 *
 * - Never prefilled; autocomplete off; not spell-checked.
 * - With `isSet`, shows「已设置 · 替换」until the user chooses to replace it.
 * - The parent clears the field after every request, success or failure
 *   (`form.setFieldValue(name, undefined)`, or unmount the form).
 */
export function SecretField({
  value,
  onChange,
  isSet,
  multiline,
  placeholder,
  rows = 6,
  id,
  "aria-label": ariaLabel,
}: {
  value?: string;
  onChange?: (v: string | undefined) => void;
  isSet?: boolean;
  multiline?: boolean;
  placeholder?: string;
  rows?: number;
  id?: string;
  "aria-label"?: string;
}) {
  const [replacing, setReplacing] = useState(!isSet);
  const inputRef = useRef<InputRef>(null);
  useEffect(() => {
    if (!isSet) setReplacing(true);
  }, [isSet]);
  if (isSet && !replacing) {
    return (
      <Space>
        <StatusTag kind="ok">已设置</StatusTag>
        <Typography.Text type="secondary">
          <EyeInvisibleOutlined /> 不可查看
        </Typography.Text>
        <Button size="small" onClick={() => setReplacing(true)}>
          替换
        </Button>
      </Space>
    );
  }
  const common = {
    id,
    "aria-label": ariaLabel,
    value: value ?? "",
    placeholder,
    autoComplete: "off",
    spellCheck: false,
    "data-secret": "true",
    "data-1p-ignore": "true",
    "data-lpignore": "true",
  } as const;
  return (
    <Space direction="vertical" style={{ width: "100%" }}>
      {multiline ? (
        <Input.TextArea
          {...common}
          rows={rows}
          className="mono secret-textarea"
          onChange={(e) => onChange?.(e.target.value || undefined)}
        />
      ) : (
        <Input.Password
          {...common}
          ref={inputRef}
          autoComplete="new-password"
          visibilityToggle={false}
          onChange={(e) => onChange?.(e.target.value || undefined)}
        />
      )}
      {isSet ? (
        <Button
          size="small"
          type="link"
          style={{ padding: 0 }}
          onClick={() => {
            onChange?.(undefined);
            setReplacing(false);
          }}
        >
          不替换，保留已设置的值
        </Button>
      ) : null}
    </Space>
  );
}

// ============================================================ danger confirm ===

/**
 * Destructive actions: one sentence stating the consequence.
 * `const confirm = useConfirmDanger(); confirm({title, consequence, okText, onOk})`.
 * onOk may return a promise; the dialog stays open (button loading) until it settles.
 */
/**
 * An edit drawer's close (×, the mask, Esc): with fields changed it asks
 * before the typed values are dropped (取消 too).
 */
export function useGuardedClose(form: FormInstance, onClose: () => void, open = true) {
  const { modal } = AntApp.useApp();
  // Leaving the page (back, the dock, a link) with a changed field asks too: the drawer's input is not in
  // the working copy yet, so the page's own guard does not see it. useWatch re-renders on every change.
  Form.useWatch([], form);
  useUnsavedGuard(open && form.isFieldsTouched(), "编辑中的内容还没保存，离开后会丢失。");
  return useCallback(() => {
    if (!form.isFieldsTouched()) return onClose();
    modal.confirm({
      title: "放弃没保存的修改？",
      content: "这里填写的内容还没有保存，关闭后会丢失。",
      okText: "放弃修改",
      okButtonProps: { danger: true },
      cancelText: "继续编辑",
      autoFocusButton: "cancel",
      onOk: onClose,
    });
  }, [form, onClose, modal]);
}

export function useConfirmDanger() {
  const { modal } = AntApp.useApp();
  return useCallback(
    (o: { title: ReactNode; consequence: ReactNode; okText?: string; danger?: boolean; mobileFull?: boolean; onOk: () => unknown }) => {
      modal.confirm({
        title: o.title,
        rootClassName: o.mobileFull ? "mobile-full-confirm" : undefined,
        content: o.consequence,
        okText: o.okText ?? "确定",
        okButtonProps: { danger: o.danger ?? true },
        cancelText: "取消",
        // A habitual Enter must not run a destructive action: focus starts on 取消.
        autoFocusButton: (o.danger ?? true) ? "cancel" : "ok",
        onOk: async () => {
          await o.onOk();
        },
      });
    },
    [modal],
  );
}

// ======================================================== topology doc bar ===

/** Validation issues of the topology document. */
export function IssueList({ issues }: { issues: Issue[] }) {
  if (issues.length === 0) return null;
  return (
    <div className="issues">
      {issues.map((iss, i) => (
        <Alert
          key={i}
          type={iss.severity === "error" ? "error" : "warning"}
          showIcon
          message={iss.message}
          description={
            [iss.node_id && `节点 ${iss.node_id}`, iss.link_id && `链路 ${iss.link_id}`, iss.rule_id && `规则 ${iss.rule_id}`, iss.group_id && `地区组 ${iss.group_id}`]
              .filter(Boolean)
              .join(" · ") || undefined
          }
        />
      ))}
    </div>
  );
}

/**
 * Save bar for pages that edit the whole topology document (topology,
 * rules, leak settings). Registers the unsaved-changes guard while dirty.
 */
/**
 * The save bar of the topology document, at the top of 分流规则 and 拓扑
 * alike. Nothing unsaved: one quiet line (state, 校验, and on 拓扑 the
 * deployment). Unsaved changes: the full bar with 放弃 / 草稿 / 保存.
 */
export function TopologyDocBar({ onDeploy, deploying }: { onDeploy?: () => void; deploying?: boolean } = {}) {
  const doc = useTopologyDoc();
  const status = useOptionalStatus();
  const pending = status?.install.kind === "changed" || status?.status?.nodes?.some(node => node.pending);
  const act = useAction();
  const { message } = AntApp.useApp();
  const confirmDanger = useConfirmDanger();
  useUnsavedGuard(doc.dirty, "拓扑有未保存的修改，离开后会丢失。");
  const errors = doc.issues.filter((i) => i.severity === "error");
  const quiet = !doc.dirty;
  const validate = (
    <Button
      size={quiet ? "small" : undefined}
      onClick={() =>
        act.run(async () => {
          // Say the result where the button was pressed; with errors, go to their list.
          const found = await doc.validate();
          const n = found.filter((i) => i.severity === "error").length;
          if (n === 0) message.success(found.length ? `校验通过，有 ${found.length} 个提示` : "校验通过");
          else {
            // The full list is on the topology page (rendered after this update); elsewhere point there.
            requestAnimationFrame(() =>
              requestAnimationFrame(() => {
                const list = document.querySelector('[data-testid="topology-issues"]');
                message.error(list ? `有 ${n} 个错误，已列在下方` : `有 ${n} 个错误，到「拓扑」页查看`);
                list?.scrollIntoView({ behavior: "smooth", block: "center" });
              }),
            );
          }
        }, "validate")
      }
      loading={act.busy === "validate"}
    >
      校验
    </Button>
  );
  return (
    <div className={`doc-bar sticky-bar${quiet ? " doc-bar-quiet" : ""}`} data-testid="doc-bar" data-dirty={doc.dirty ? "true" : "false"}>
      <Space wrap>
        {doc.dirty ? (
          <StatusTag kind="attention">有未保存的修改</StatusTag>
        ) : onDeploy && pending ? (
          <StatusTag kind="pending">已保存，待安装</StatusTag>
        ) : doc.rulesApply ? (
          <RulesApplyLine fa={doc.rulesApply.fast_apply} applyRequired={doc.rulesApply.apply_required} />
        ) : (
          <Typography.Text type="secondary">拓扑已保存</Typography.Text>
        )}
        {doc.dirty && errors.length > 0 ? <StatusTag kind="failed">{errors.length} 个错误，改正后才能保存</StatusTag> : null}
      </Space>
      {quiet ? (
        <Space wrap>
          {validate}
          {onDeploy && pending ? (
            <DeployCapsule label="自动部署" disabled={doc.saving} loading={deploying} onClick={onDeploy} />
          ) : null}
        </Space>
      ) : (
        <Space wrap>
          <Button
            disabled={deploying}
            onClick={() =>
              confirmDanger({
                title: "放弃未保存的修改？",
                consequence: "拓扑、规则和地区组里还没保存的改动都会丢掉，恢复成上次保存的样子。",
                okText: "放弃修改",
                onOk: () => doc.reload(),
              })
            }
          >
            放弃修改
          </Button>
          {validate}
          <Button
            disabled={deploying}
            loading={act.busy === "draft"}
            onClick={() => act.run(async () => (await doc.save(true)) && message.success("已保存为草稿"), "draft")}
          >
            保存草稿
          </Button>
          <Button
            type={onDeploy ? "default" : "primary"}
            disabled={errors.length > 0 || deploying}
            loading={act.busy === "save" || doc.saving}
            onClick={() =>
              act.run(async () => {
                const res = await doc.save(false);
                if (res) message.success(res.fast_apply ? "已保存" : "已保存；安装后在网关生效");
              }, "save")
            }
          >
            {onDeploy ? "仅保存" : "保存"}
          </Button>
          {onDeploy ? (
            <Button type="primary" disabled={doc.saving || deploying || errors.length > 0} loading={deploying} onClick={onDeploy}>
              保存并部署
            </Button>
          ) : null}
        </Space>
      )}
      {act.error ? <ApiErrorAlert error={act.error} onClose={act.clear} style={{ width: "100%", marginTop: 12, marginBottom: 0 }} /> : null}
    </div>
  );
}
