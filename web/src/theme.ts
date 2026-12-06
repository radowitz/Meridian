// Panel theme: one palette per scheme, shared by the antd ConfigProvider
// (App.tsx) and the CSS custom properties in styles.css (`--m-*`). The two
// are kept in step by theme.test.ts. Monochrome with one cold-blue accent
// (after dinggao-ui): light is a ceramic-white stage with white surfaces and
// cobalt; dark is an obsidian stage (graded greys, not pure black) with sky
// blue. Status colours
// (ok / warn / bad) are for status only. Every text colour meets 4.5:1 on
// the backgrounds it sits on (checked in theme.test.ts). System fonts only.

import { theme as antdTheme, type ThemeConfig } from "antd";

export const FONT =
  '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans SC", "Source Han Sans SC", sans-serif';
export const MONO = 'ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace';

export interface Palette {
  bg: string; // page
  surface: string; // cards, header, sider
  surface2: string; // table head, subtle fills
  border: string;
  borderStrong: string;
  text: string;
  text2: string;
  accent: string;
  onAccent: string; // text on accent / status fills
  ok: string;
  warn: string;
  bad: string;
}

export const PALETTE: Record<"light" | "dark", Palette> = {
  light: {
    bg: "#f8f9fb",
    surface: "#ffffff",
    surface2: "#f1f3f7",
    border: "#e6e9ef",
    borderStrong: "#cfd5de",
    text: "#0b0c10",
    text2: "#475161",
    accent: "#1d5fd6",
    onAccent: "#ffffff",
    ok: "#137a37",
    warn: "#a94f08",
    bad: "#b91c1c",
  },
  dark: {
    bg: "#050608",
    surface: "#0b0e14",
    surface2: "#111622",
    border: "#1a2030",
    borderStrong: "#2a3345",
    text: "#e6edf6",
    text2: "#9aa6b8",
    accent: "#38bdf8",
    onAccent: "#050608",
    ok: "#4ade80",
    warn: "#fbbf24",
    bad: "#f87171",
  },

};

/**
 * Status fills and borders (the --m-ok-bg … values in styles.css). antd's
 * generated tints of the dark status colours are a muddy grey, so they are
 * set explicitly.
 */
export const STATUS_FILLS: Record<"light" | "dark", Record<"ok" | "warn" | "bad" | "info", { bg: string; border: string }>> = {
  light: {
    ok: { bg: "#f0fdf4", border: "#bbf7d0" },
    warn: { bg: "#fffbeb", border: "#fde68a" },
    bad: { bg: "#fef2f2", border: "#fecaca" },
    info: { bg: "#f0f9ff", border: "#bae6fd" },
  },
  dark: {
    ok: { bg: "#0f2318", border: "#1d4a2e" },
    warn: { bg: "#261d0b", border: "#5a4012" },
    bad: { bg: "#2a1215", border: "#5c2223" },
    info: { bg: "#0c1d2e", border: "#1e3a52" },
  },
};

export function themeConfig(dark: boolean): ThemeConfig {
  const p = PALETTE[dark ? "dark" : "light"];
  const f = STATUS_FILLS[dark ? "dark" : "light"];
  return {
    algorithm: dark ? antdTheme.darkAlgorithm : antdTheme.defaultAlgorithm,
    token: {
      colorPrimary: p.accent,
      colorInfo: p.accent,
      colorLink: p.accent,
      colorSuccess: p.ok,
      colorWarning: p.warn,
      colorError: p.bad,
      colorSuccessBg: f.ok.bg,
      colorSuccessBorder: f.ok.border,
      colorWarningBg: f.warn.bg,
      colorWarningBorder: f.warn.border,
      colorErrorBg: f.bad.bg,
      colorErrorBorder: f.bad.border,
      colorInfoBg: f.info.bg,
      colorInfoBorder: f.info.border,
      colorTextLightSolid: p.onAccent,
      colorText: p.text,
      colorTextSecondary: p.text2,
      colorTextDescription: p.text2,
      colorTextPlaceholder: dark ? "#78869c" : "#616b7c",
      colorTextDisabled: dark ? "#78869c" : "#616b7c",
      colorBgLayout: p.bg,
      colorBgContainer: p.surface,
      colorBgElevated: p.surface,
      colorBorder: p.borderStrong,
      colorBorderSecondary: p.border,
      borderRadius: 8,
      borderRadiusLG: 12,
      borderRadiusSM: 6,
      fontSize: 14,
      fontSizeSM: 12,
      fontFamily: FONT,
      fontFamilyCode: MONO,
      boxShadow: "none",
      boxShadowSecondary: dark ? "0 4px 16px rgba(0, 0, 0, 0.5)" : "0 4px 16px rgba(15, 23, 42, 0.08)",
      motionDurationMid: "0.15s",
      motionDurationSlow: "0.2s",
    },
    components: {
      Layout: {
        headerBg: p.surface,
        siderBg: p.surface,
        bodyBg: p.bg,
        headerHeight: 56,
        headerPadding: "0 16px",
      },
      Menu: { itemBg: "transparent", subMenuItemBg: "transparent", itemBorderRadius: 8, itemHeight: 36, itemMarginBlock: 2 },
      Table: { cellPaddingBlock: 10, cellPaddingInline: 12, headerBg: p.surface, borderColor: p.border, headerSplitColor: "transparent" },
      Card: { colorBorderSecondary: p.border },
      Drawer: { footerPaddingBlock: 12 },
      // Fields a little rounder than the 8 px base (design B); the group seams stay square.
      Input: { borderRadius: 10 },
      InputNumber: { borderRadius: 10 },
      Select: { borderRadius: 10 },
      DatePicker: { borderRadius: 10 },
    },
  };
}

/** WCAG relative-luminance contrast ratio of two #rrggbb colours. */
export function contrast(a: string, b: string): number {
  const lum = (hex: string) => {
    const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
  };
  const [x, y] = [lum(a), lum(b)].sort((m, n) => n - m);
  return (x + 0.05) / (y + 0.05);
}
