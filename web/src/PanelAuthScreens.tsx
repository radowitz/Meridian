import { Button, Form, Input, Skeleton, Space, Typography } from "antd";
import { useEffect, useRef, useState, type ReactNode } from "react";
import * as api from "./api";
import { Logo } from "./Logo";
import { ApiErrorAlert, CommandBlock } from "./ui_base";

function GateCard({ subtitle, children }: { subtitle: string; children: ReactNode }) {
  return (
    <div className="token-screen">
      <div className="token-card">
        <Space align="center" style={{ marginBottom: 8 }}>
          <Logo className="brand-mark" />
          <Typography.Title level={4} style={{ margin: 0 }}>
            Meridian 控制面板
          </Typography.Title>
        </Space>
        <Typography.Paragraph type="secondary">{subtitle}</Typography.Paragraph>
        {children}
      </div>
    </div>
  );
}

// First start of a fresh install: create the administrator with the
// one-time code printed on the gateway (meridian setup-code).
export function SetupScreen({ onDone }: { onDone: () => void }) {
  const [form] = Form.useForm<{ code: string; username: string; password: string; confirm: string }>();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<api.ApiError | null>(null);
  return (
    <GateCard subtitle="首次使用：创建管理员账户">
      {err ? <ApiErrorAlert error={err} /> : null}
      <Form
        form={form}
        layout="vertical"
        onFinish={async ({ code, username, password }) => {
          setBusy(true);
          try {
            const r = await api.postSetup({ code, username, password });
            api.setToken(r.token);
            setErr(null);
            onDone();
          } catch (e) {
            setErr(e instanceof api.ApiError ? e : new api.ApiError(0, {}));
          } finally {
            setBusy(false);
          }
        }}
      >
        <Form.Item name="code" label="初始化码" rules={[{ required: true, message: "请输入初始化码" }]}>
          <Input autoComplete="off" autoFocus aria-label="初始化码" />
        </Form.Item>
        <div className="token-hint">
          <CommandBlock label="在网关上生成初始化码的命令，可左右滚动">docker compose exec meridian meridian setup-code</CommandBlock>
        </div>
        <Form.Item name="username" label="用户名" initialValue="admin" rules={[{ required: true, message: "请输入用户名" }]}>
          <Input autoComplete="username" aria-label="用户名" />
        </Form.Item>
        <Form.Item name="password" label="密码" rules={[{ required: true, min: 12, message: "至少 12 个字符" }]}>
          <Input.Password autoComplete="new-password" aria-label="密码" />
        </Form.Item>
        <Form.Item
          name="confirm"
          label="再输一次"
          dependencies={["password"]}
          rules={[
            { required: true, message: "请再输一次密码" },
            ({ getFieldValue }) => ({
              validator: (_, v) => (v === getFieldValue("password") ? Promise.resolve() : Promise.reject(new Error("两次输入不一致"))),
            }),
          ]}
        >
          <Input.Password autoComplete="new-password" aria-label="再输一次" />
        </Form.Item>
        <Button type="primary" htmlType="submit" loading={busy} block>
          创建并进入
        </Button>
      </Form>
    </GateCard>
  );
}

export function TokenScreen({ onUnlocked, error }: { onUnlocked: () => void; error: api.ApiError | null }) {
  const [form] = Form.useForm<{ token: string; username: string; password: string }>();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<api.ApiError | null>(error);
  // An administrator password exists: log in with it; the token stays a fallback.
  const [admin, setAdmin] = useState(false);
  const [useToken, setUseToken] = useState(false);
  // Which form applies is known only after the setup status: until then no field (it would switch under the typing).
  const [known, setKnown] = useState(false);
  const shown = useRef(false);
  useEffect(() => {
    let live = true;
    api.getSetupStatus().then(
      (s) => {
        // Late (after the form was shown): do not switch the form under the typing.
        if (!live || shown.current) return;
        setAdmin(Boolean(s && s.admin));
        setKnown(true);
      },
      () => live && setKnown(true),
    );
    // A hanging answer must not keep the form away: after 4 s show the password form (口令 stays one tap away).
    const t = window.setTimeout(() => {
      if (!live) return;
      shown.current = true;
      setKnown((k) => {
        if (!k) setAdmin(true);
        return true;
      });
    }, 4000);
    return () => {
      live = false;
      window.clearTimeout(t);
    };
  }, []);
  const passwordMode = admin && !useToken;
  if (!known)
    return (
      <GateCard subtitle="正在读取登录方式…">
        <Skeleton active title={false} paragraph={{ rows: 2 }} />
      </GateCard>
    );
  return (
    <GateCard subtitle={passwordMode ? "管理员登录（只存在本标签页，关闭即清除）" : "输入面板口令（只存在本标签页，关闭即清除）"}>
      {err ? <ApiErrorAlert error={err} /> : null}
      <Form
        form={form}
        layout="vertical"
        onFinish={async ({ token, username, password }) => {
          setBusy(true);
          try {
            if (passwordMode) {
              const r = await api.postLogin({ username, password });
              api.setToken(r.token);
            } else {
              api.setToken(token || "");
            }
            await api.getMeta();
            setErr(null);
            onUnlocked();
          } catch (e) {
            api.clearToken();
            setErr(e instanceof api.ApiError ? e : new api.ApiError(0, {}));
          } finally {
            // Keep the user name; the secret is typed again.
            form.resetFields(["password", "token"]);
            setBusy(false);
          }
        }}
      >
        {passwordMode ? (
          <>
            <Form.Item name="username" label="用户名" rules={[{ required: true, message: "请输入用户名" }]}>
              <Input autoComplete="username" autoFocus aria-label="用户名" />
            </Form.Item>
            <Form.Item name="password" label="密码" rules={[{ required: true, message: "请输入密码" }]}>
              <Input.Password autoComplete="current-password" aria-label="密码" />
            </Form.Item>
          </>
        ) : (
          <>
            <Form.Item name="token" label="面板口令" rules={[{ required: true, message: "请输入面板口令" }]}>
              <Input.Password autoComplete="off" autoFocus aria-label="面板口令" />
            </Form.Item>
            <div className="token-hint">
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                口令在网关的数据目录里：
              </Typography.Text>
              <CommandBlock label="读取面板口令的命令，可左右滚动">docker compose exec meridian cat /var/lib/meridian/panel.token</CommandBlock>
            </div>
          </>
        )}
        <Button type="primary" htmlType="submit" loading={busy} block>
          进入
        </Button>
        {admin ? (
          <Button type="link" block onClick={() => setUseToken((v) => !v)}>
            {useToken ? "用管理员密码登录" : "改用面板口令"}
          </Button>
        ) : null}
      </Form>
    </GateCard>
  );
}
