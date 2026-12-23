// Application shell: theme, authentication and the authenticated panel.
import { App as AntApp, ConfigProvider, Skeleton } from "antd";
import zhCN from "antd/locale/zh_CN";
import { Fragment, Suspense, useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import * as api from "./api";
import { lazyPage, PageBoundary } from "./PageLoad";
import { PanelUpdate } from "./PanelUpdate";
import { themeConfig } from "./theme";

export { NAV, REDIRECTS } from "./PanelRoutes";
export { PageLoadError, PageSlot, lazyPage, panelReload } from "./PageLoad";

const PanelShell = lazyPage(() => import("./PanelShell"));
const SetupScreen = lazyPage<{ onDone: () => void }>(() => import("./PanelAuthScreens").then(({ SetupScreen }) => ({ default: SetupScreen })));
const TokenScreen = lazyPage<{ onUnlocked: () => void; error: api.ApiError | null }>(() => import("./PanelAuthScreens").then(({ TokenScreen }) => ({ default: TokenScreen })));

type ThemePref = "system" | "light" | "dark";
const THEME_KEY = "meridian.theme"; // the only thing the panel keeps in localStorage

function readThemePref(): ThemePref {
  try {
    const v = localStorage.getItem(THEME_KEY);
    return v === "light" || v === "dark" ? v : "system";
  } catch {
    return "system";
  }
}

function useSystemDark() {
  const query = "(prefers-color-scheme: dark)";
  const [dark, setDark] = useState(() => (typeof window.matchMedia === "function" ? window.matchMedia(query).matches : false));
  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia(query);
    const on = () => setDark(mq.matches);
    mq.addEventListener?.("change", on);
    return () => mq.removeEventListener?.("change", on);
  }, []);
  return dark;
}

function GateLoading() {
  return <div className="token-screen"><Skeleton active style={{ maxWidth: 420 }} /></div>;
}

function AuthGate({ children }: { children: (lock: () => void) => ReactNode }) {
  const [state, setState] = useState<"checking" | "setup" | "locked" | "open">("checking");
  const [err, setErr] = useState<api.ApiError | null>(null);
  const [generation, setGeneration] = useState(0);

  const check = useCallback(async () => {
    try {
      await api.getMeta();
      setState("open");
      setErr(null);
    } catch (e) {
      const ae = e instanceof api.ApiError ? e : new api.ApiError(0, {});
      if (ae.status === 403 && ae.code === "setup_required") {
        setState("setup");
        setErr(null);
      } else if (ae.status === 401) {
        setState("locked");
        setErr(api.getToken() ? ae : null);
      } else {
        setState("locked");
        setErr(ae);
      }
    }
  }, []);

  useEffect(() => {
    void check();
    return api.onUnauthorized(() => setState("locked"));
  }, [check]);

  if (state === "checking") return <GateLoading />;
  if (state === "setup")
    return (
      <SetupScreen
        onDone={() => {
          setGeneration((g) => g + 1);
          setState("open");
        }}
      />
    );
  if (state === "locked")
    return (
      <TokenScreen
        error={err}
        onUnlocked={() => {
          setGeneration((g) => g + 1);
          setState("open");
        }}
      />
    );
  return <Fragment key={generation}>{children(() => { api.clearToken(); setState("locked"); setErr(null); })}</Fragment>;
}

export default function App() {
  const [themePref, setThemePrefState] = useState<ThemePref>(readThemePref);
  const systemDark = useSystemDark();
  const dark = themePref === "dark" || (themePref === "system" && systemDark);
  const setThemePref = useCallback((p: ThemePref) => {
    setThemePrefState(p);
    try {
      if (p === "system") localStorage.removeItem(THEME_KEY);
      else localStorage.setItem(THEME_KEY, p);
    } catch {
      /* preference not remembered */
    }
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    document.documentElement.style.colorScheme = dark ? "dark" : "light";
  }, [dark]);

  const config = useMemo(() => themeConfig(dark), [dark]);

  return (
    <ConfigProvider locale={zhCN} theme={config} button={{ autoInsertSpace: false }}>
      <AntApp>
        {/* Outside AuthGate: the login page also learns about an upgrade. */}
        <PanelUpdate />
        <Suspense fallback={<GateLoading />}>
          <PageBoundary>
            <AuthGate>
              {(lock) => <PanelShell themePref={themePref} setThemePref={setThemePref} lock={lock} />}
            </AuthGate>
          </PageBoundary>
        </Suspense>
      </AntApp>
    </ConfigProvider>
  );
}
