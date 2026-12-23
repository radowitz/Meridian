import { App as AntApp, Button, Form, Input, Modal } from "antd";
import { useEffect, useState } from "react";
import * as api from "./api";
import { ApiErrorAlert } from "./ui_base";

/** Changes the administrator's password (PUT /api/auth/admin). */
export default function AccountDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { message } = AntApp.useApp();
  const [form] = Form.useForm<{ current_password: string; username: string; password: string; confirm: string }>();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<api.ApiError | null>(null);
  useEffect(() => {
    if (open) setErr(null);
  }, [open]);
  const submit = async (v: { current_password: string; username: string; password: string }) => {
    setBusy(true);
    setErr(null);
    try {
      await api.putAdmin({ current_password: v.current_password, username: v.username, password: v.password });
      form.resetFields();
      onClose();
      message.success("管理员账户已更新");
    } catch (e) {
      setErr(e as api.ApiError);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} title="管理员账户" onCancel={onClose} footer={null} destroyOnClose>
      {err ? <ApiErrorAlert error={err} /> : null}
      <Form form={form} layout="vertical" onFinish={(v) => void submit(v)} initialValues={{ username: "admin" }}>
        <Form.Item name="username" label="用户名" rules={[{ required: true, message: "必填" }]}>
          <Input autoComplete="username" />
        </Form.Item>
        <Form.Item name="current_password" label="当前密码">
          <Input.Password autoComplete="current-password" />
        </Form.Item>
        <Form.Item name="password" label="新密码" rules={[{ required: true, min: 12, message: "至少 12 个字符" }]}>
          <Input.Password autoComplete="new-password" />
        </Form.Item>
        <Form.Item
          name="confirm"
          label="再输一次"
          dependencies={["password"]}
          rules={[{ required: true, message: "必填" }, ({ getFieldValue }) => ({ validator: (_, v) => (v === getFieldValue("password") ? Promise.resolve() : Promise.reject(new Error("两次不一致"))) })]}
        >
          <Input.Password autoComplete="new-password" />
        </Form.Item>
        <Button type="primary" htmlType="submit" loading={busy}>
          保存
        </Button>
      </Form>
    </Modal>
  );
}
