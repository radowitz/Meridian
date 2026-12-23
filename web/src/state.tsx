// App-wide state: hash router with an unsaved-changes guard, the global
// status (host agent, installed version, pending install, running jobs) and
// the shared topology document used by the editors.

import { App as AntApp } from "antd";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import * as api from "./api";
import type { Carrying, Issue, PanelStatus, PathReport, RulesFastApply, Topology, TopologySaveResult } from "./types";

// =================================================================== router ===

export interface Route {
  /** First path segment: "" (overview), "servers", "keys", … */
  page: string;
  /** Remaining segments, decoded: `#/servers/srv-1` → ["srv-1"]. */
  params: string[];
  /** Query after "?", e.g. `#/keys?new=1`. */
  query: URLSearchParams;
}

export function parseHash(hash: string): Route {
  const raw = hash.replace(/^#/, "");
  const [pathPart, queryPart = ""] = raw.split("?");
  const segs = pathPart
    .split("/")
    .filter(Boolean)
    .map((s) => {
      try {
        return decodeURIComponent(s);
      } catch {
        return s;
      }
    });
  return { page: segs[0] || "", params: segs.slice(1), query: new URLSearchParams(queryPart) };
}

/** Builds `#/page/param…` with encoded segments. */
export function href(page: string, ...params: (string | undefined)[]) {
  const segs = [page, ...params.filter((p): p is string => !!p)].map(encodeURIComponent);
  return `#/${segs.filter(Boolean).join("/")}`;
}

type Guard = () => string | null;

interface RouterCtx {
  route: Route;
  /** Navigate to a hash (e.g. href("servers", id)); asks first when a guard is active. */
  navigate: (to: string, opts?: { replace?: boolean }) => void;
  registerGuard: (g: Guard) => () => void;
  /** Runs `action` at once, or after the operator confirms leaving unsaved changes. */
  guarded: (action: () => void, okText?: string) => void;
}

const RouterContext = createContext<RouterCtx | null>(null);

export function RouterProvider({ children }: { children: ReactNode }) {
  const { modal } = AntApp.useApp();
  const [route, setRoute] = useState<Route>(() => parseHash(window.location.hash));
  const guards = useRef(new Set<Guard>());
  const current = useRef(window.location.hash);
  const reverting = useRef(false);

  const activeGuard = useCallback((): string | null => {
    for (const g of guards.current) {
      const msg = g();
      if (msg) return msg;
    }
    return null;
  }, []);

  // Another page starts at its top, unless the link names a section to show.
  const page = useRef(route.page);
  const show = useCallback((hash: string) => {
    const next = parseHash(hash);
    // 使用说明 opens over the page it explains: keep that page where it was.
    const helpToggle = next.page === "help" || page.current === "help";
    if (next.page !== page.current && !helpToggle && !next.query.has("section")) window.scrollTo?.(0, 0);
    page.current = next.page;
    setRoute(next);
  }, []);

  const go = useCallback((to: string, replace?: boolean) => {
    const target = to.startsWith("#") ? to : `#${to}`;
    current.current = target;
    if (replace) window.history.replaceState(null, "", target);
    else if (window.location.hash !== target) window.history.pushState(null, "", target);
    show(target);
  }, [show]);

  const navigate = useCallback(
    (to: string, opts?: { replace?: boolean }) => {
      // Within the same page (a list ↔ one of its items, a filter) nothing is left behind: no guard.
      const pageOf = (h: string) => /^#\/([^/?]*)/.exec(h)?.[1] ?? "";
      const msg = pageOf(to) === pageOf(current.current || window.location.hash) ? "" : activeGuard();
      if (!msg) {
        go(to, opts?.replace);
        return;
      }
      modal.confirm({
        title: "离开这个页面？",
        content: msg,
        okText: "放弃修改并离开",
        okButtonProps: { danger: true },
        cancelText: "留在这里",
        onOk: () => {
          guards.current.clear();
          go(to, opts?.replace);
        },
      });
    },
    [activeGuard, go, modal],
  );

  useEffect(() => {
    // Back/forward and typed URLs arrive as hashchange/popstate.
    const onChange = () => {
      const next = window.location.hash;
      if (reverting.current) {
        reverting.current = false;
        return;
      }
      if (next === current.current) return;
      // Back/forward within the same page leaves nothing behind (as navigate): no guard.
      const pageOf = (h: string) => /^#\/([^/?]*)/.exec(h)?.[1] ?? "";
      const msg = pageOf(next) === pageOf(current.current || "#/") ? "" : activeGuard();
      if (!msg) {
        current.current = next;
        show(next);
        return;
      }
      const target = next;
      // Back to where we were by adding an entry, not by rewriting this one: the entry the back
      // landed on (the page before) stays in the history.
      reverting.current = true;
      window.history.pushState(null, "", current.current || "#/");
      reverting.current = false;
      modal.confirm({
        title: "离开这个页面？",
        content: msg,
        okText: "放弃修改并离开",
        okButtonProps: { danger: true },
        cancelText: "留在这里",
        onOk: () => {
          guards.current.clear();
          go(target, false);
        },
      });
    };
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (activeGuard()) {
        e.preventDefault();
        e.returnValue = "";
      }
    };
    window.addEventListener("hashchange", onChange);
    window.addEventListener("popstate", onChange);
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => {
      window.removeEventListener("hashchange", onChange);
      window.removeEventListener("popstate", onChange);
      window.removeEventListener("beforeunload", onBeforeUnload);
    };
  }, [activeGuard, go, modal, show]);

  const guarded = useCallback(
    (action: () => void, okText = "放弃修改并继续") => {
      const msg = activeGuard();
      if (!msg) return action();
      modal.confirm({
        title: "有未保存的修改",
        content: msg,
        okText,
        okButtonProps: { danger: true },
        cancelText: "取消",
        onOk: () => {
          guards.current.clear();
          action();
        },
      });
    },
    [activeGuard, modal],
  );

  const registerGuard = useCallback((g: Guard) => {
    guards.current.add(g);
    return () => {
      guards.current.delete(g);
    };
  }, []);

  const value = useMemo(() => ({ route, navigate, registerGuard, guarded }), [route, navigate, registerGuard, guarded]);
  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>;
}

/** Router or null (outside the provider, e.g. inside antd's static modal holder). */
export function useOptionalRouter(): RouterCtx | null {
  return useContext(RouterContext);
}

/** Children see `route` instead of the address (the page under the usage guide, #/help/<page>). */
export function RouteOverride({ route, children }: { route: Route; children: ReactNode }) {
  const ctx = useRouter();
  const value = useMemo(() => ({ ...ctx, route }), [ctx, route]);
  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>;
}

export function useRouter(): RouterCtx {
  const ctx = useContext(RouterContext);
  if (!ctx) throw new Error("useRouter outside RouterProvider");
  return ctx;
}

/**
 * Asks before navigating away (in-app links, back button, closing the tab)
 * while `dirty` is true.
 */
/**
 * A filter kept in the address (?key=value): back, a reload and a link keep it.
 * Writing replaces the address on the same page (no history step, no leave guard);
 * the default value is left out of the address.
 */
export function useQueryState(key: string, def = ""): [string, (v: string) => void] {
  const { route, navigate } = useRouter();
  const value = route.query.get(key) ?? def;
  const set = useCallback(
    (v: string) => {
      const h = window.location.hash || "#/";
      const i = h.indexOf("?");
      const p = new URLSearchParams(i < 0 ? "" : h.slice(i + 1));
      if (!v || v === def) p.delete(key);
      else p.set(key, v);
      const path = i < 0 ? h : h.slice(0, i);
      navigate(path + (p.toString() ? `?${p}` : ""), { replace: true });
    },
    [key, def, navigate],
  );
  return [value, set];
}

export function useUnsavedGuard(dirty: boolean, message = "有未保存的修改，离开后会丢失。") {
  // Outside a router (a component shown on its own) there is nothing to leave.
  const registerGuard = useContext(RouterContext)?.registerGuard;
  const ref = useRef({ dirty, message });
  ref.current = { dirty, message };
  useEffect(() => registerGuard?.(() => (ref.current.dirty ? ref.current.message : null)), [registerGuard]);
}

// ============================================================ global status ===

export type InstallState =
  /** Not read yet. */
  | { kind: "loading" }
  /** The stored topology compiles to exactly what is installed on the gateway. */
  | { kind: "in_sync"; version: number }
  /**
   * The stored topology differs from what is installed. `appliedOnly`: it
   * was written to the data directory (apply without install) but the host
   * still runs the older installed version.
   */
  | { kind: "changed"; version: number | null; appliedOnly: boolean }
  /** Nothing installed on the gateway yet (withdrawn: withdrawn down to the LAN guard). */
  | { kind: "not_installed"; withdrawn?: boolean }
  /** The stored topology does not compile (draft with errors). */
  | { kind: "error"; message: string }
  /** Installed by an adopted legacy install without a hash: cannot compare. */
  | { kind: "unknown"; version: number | null };

export interface RunningJobs {
  lists: boolean;
  unlock: boolean;
  mesh: boolean;
}

interface StatusCtx {
  /** GET /api/status (null until the first answer). */
  status: PanelStatus | null;
  statusError: api.ApiError | null;
  install: InstallState;
  jobs: RunningJobs;
  /** Re-read the status now. */
  refresh: () => void;
  /** Call after a mutation answered `apply_required: true`. */
  markApplyRequired: () => void;
}

/** The carrying path, read with the status poll's rhythm (20 s). */
type CarryingState = [Carrying | undefined, boolean];
const CarryingContext = createContext<CarryingState>([undefined, false]);
export const useCarrying = () => useContext(CarryingContext);

export function CarryingProvider({ children }: { children: ReactNode }) {
  const { status, statusError } = useStatus();
  const bundled = (status as (PanelStatus & { carrying?: Carrying }) | null)?.carrying;
  const fallback = !!statusError || (!!status && !bundled);
  const [c, setC] = useState<Carrying>();
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!fallback) {
      setC(undefined);
      setFailed(false);
      return;
    }
    let live = true;
    let busy = false;
    const read = () => {
      // One read at a time, none while the tab is in the background.
      if (busy || document.visibilityState === "hidden") return;
      busy = true;
      api.getUpstream().then(
        (v) => {
          if (!live) return;
          setC(old => sameJSON(old, v) ? old : v);
          setFailed(false);
        },
        () => live && setFailed(true),
      ).finally(() => {
        busy = false;
      });
    };
    read();
    const t = setInterval(read, 20_000);
    document.addEventListener("visibilitychange", read);
    return () => {
      live = false;
      clearInterval(t);
      document.removeEventListener("visibilitychange", read);
    };
  }, [fallback]);
  const value = useMemo<CarryingState>(() => fallback ? [failed ? undefined : c, failed] : [bundled, false], [fallback, bundled, c, failed]);
  return <CarryingContext.Provider value={value}>{children}</CarryingContext.Provider>;
}

const StatusContext = createContext<StatusCtx | null>(null);

const POLL_MS = 20000;
const POLL_BUSY_MS = 5000;

export function installStateOf(s: PanelStatus): InstallState {
  const i = s.install;
  switch (i.state) {
    case "in_sync":
      return { kind: "in_sync", version: i.installed_version ?? 0 };
    case "changed":
      return { kind: "changed", version: i.installed_version, appliedOnly: i.applied && i.applied_matches };
    case "not_installed":
      return { kind: "not_installed" };
    case "withdrawn":
      return { kind: "not_installed", withdrawn: true };
    case "invalid":
      return { kind: "error", message: i.error || "拓扑无法编译" };
    default:
      return { kind: "unknown", version: i.installed_version };
  }
}

export function StatusProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<PanelStatus | null>(null);
  const [statusError, setStatusError] = useState<api.ApiError | null>(null);
  const [assumeChanged, setAssumeChanged] = useState(false);
  const seq = useRef(0);

  const refresh = useCallback(() => {
    const my = ++seq.current;
    api
      .getStatus()
      .then((s) => {
        if (my !== seq.current) return;
        setStatus(old => sameJSON(old, s) ? old : s);
        setStatusError(null);
        setAssumeChanged(false);
      })
      .catch((e) => my === seq.current && setStatusError(e instanceof api.ApiError ? e : new api.ApiError(0, {})));
  }, []);

  const jobs: RunningJobs = useMemo(
    () => ({
      lists: !!status?.jobs?.lists?.running,
      unlock: !!status?.jobs?.unlock?.running,
      mesh: !!status?.jobs?.mesh?.running,
    }),
    [status],
  );
  const busy = jobs.lists || jobs.unlock || jobs.mesh;

  useEffect(() => {
    refresh();
    const t = window.setInterval(
      () => {
        if (document.visibilityState !== "hidden") refresh();
      },
      busy ? POLL_BUSY_MS : POLL_MS,
    );
    const resume = () => { if (!document.hidden) refresh(); };
    document.addEventListener("visibilitychange", resume);
    return () => {
      window.clearInterval(t);
      document.removeEventListener("visibilitychange", resume);
    };
  }, [refresh, busy]);

  const markApplyRequired = useCallback(() => {
    setAssumeChanged(true);
    refresh();
  }, [refresh]);

  const install: InstallState = useMemo(() => {
    if (!status) return { kind: "loading" };
    const st = installStateOf(status);
    if (assumeChanged && st.kind === "in_sync") return { kind: "changed", version: st.version, appliedOnly: false };
    return st;
  }, [status, assumeChanged]);

  const value = useMemo(
    () => ({ status, statusError, install, jobs, refresh, markApplyRequired }),
    [status, statusError, install, jobs, refresh, markApplyRequired],
  );
  return <StatusContext.Provider value={value}>{children}</StatusContext.Provider>;
}

/** The status context, or null outside StatusProvider (sections rendered alone in tests). */
export function useOptionalStatus(): StatusCtx | null {
  return useContext(StatusContext);
}

export function useStatus(): StatusCtx {
  const ctx = useContext(StatusContext);
  if (!ctx) throw new Error("useStatus outside StatusProvider");
  return ctx;
}

// ======================================================== topology document ===

type TopologyMerge = (local: Topology, fresh: Topology) => Topology;

interface TopologyCtx {
  /** The working copy (local edits included); null while loading. */
  topo: Topology | null;
  error: api.ApiError | null;
  /** Local edits not yet saved. */
  dirty: boolean;
  saving: boolean;
  issues: Issue[];
  paths: PathReport[];
  /** Replace the working copy (editors call this on every change). */
  setTopo: (t: Topology) => void;
  /** The last save's automatic rules install (absent when the rules did not change). */
  rulesApply: { fast_apply?: RulesFastApply; apply_required?: boolean } | null;
  /** PUT the working copy; draft skips the validation gate. */
  save: (draft: boolean) => Promise<false | TopologySaveResult>;
  /** Validates the working copy; resolves with its issues. */
  validate: () => Promise<Issue[]>;
  /** Drop local edits and re-read the stored document. */
  reload: () => Promise<void>;
  /**
   * Another API changed the stored document (lists policy, region groups,
   * remote access…): apply the same change to the saved base and the
   * working copy so a later save does not write the old value back.
   */
  applyServerChange: (fn: (t: Topology) => Topology) => void;
  /** A confirmed edit requires reading the saved values before the next PUT. */
  syncServerChange: (merge: TopologyMerge) => Promise<void>;
  /** Shared by the document editor and the exit drawer (including delayed confirmation). */
  putWorkingCopy: (next: Topology, draft: boolean) => Promise<TopologySaveResult>;
}

const TopologyContext = createContext<TopologyCtx | null>(null);

/**
 * Whether two JSON-shaped values serialize alike (JSON.stringify(a) ===
 * JSON.stringify(b)), checking shared references first: keys whose value is
 * undefined count as absent, and key order matters as it does there.
 */
export function sameJSON(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  // JSON.stringify writes NaN and ±Infinity as null.
  if (typeof a === "number" && !Number.isFinite(a)) a = null;
  if (typeof b === "number" && !Number.isFinite(b)) b = null;
  if (a === b) return true;
  if (typeof a !== "object" || typeof b !== "object" || a === null || b === null) return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    const y = b as unknown[];
    if (a.length !== y.length) return false;
    for (let i = 0; i < a.length; i++) {
      // JSON.stringify writes undefined array entries as null.
      if (!sameJSON(a[i] === undefined ? null : a[i], y[i] === undefined ? null : y[i])) return false;
    }
    return true;
  }
  const ka = Object.keys(a).filter((k) => (a as Record<string, unknown>)[k] !== undefined);
  const kb = Object.keys(b).filter((k) => (b as Record<string, unknown>)[k] !== undefined);
  if (ka.length !== kb.length) return false;
  for (let i = 0; i < ka.length; i++) {
    if (ka[i] !== kb[i] || !sameJSON((a as Record<string, unknown>)[ka[i]], (b as Record<string, unknown>)[kb[i]])) return false;
  }
  return true;
}

export function TopologyProvider({ children }: { children: ReactNode }) {
  const { markApplyRequired, refresh } = useStatus();
  const [base, setBase] = useState<Topology | null>(null);
  const [topo, setTopoState] = useState<Topology | null>(null);
  const [error, setError] = useState<api.ApiError | null>(null);
  const [saving, setSaving] = useState(false);
  const [issues, setIssues] = useState<Issue[]>([]);
  const [paths, setPaths] = useState<PathReport[]>([]);
  const [rulesApply, setRulesApply] = useState<TopologyCtx["rulesApply"]>(null);

  // A policy or unlock write may finish while the first editable document
  // is still in flight. Its response can predate that write. Only install a
  // snapshot taken after the last confirmed change, from the latest reload.
  const serverRevision = useRef(0);
  const loadSeq = useRef(0);
  const pendingMerges = useRef(new Set<TopologyMerge>());
  const syncSeq = useRef(0);
  const syncPending = useCallback(async () => {
    const seq = ++syncSeq.current;
    let fresh: Topology;
    let revision: number;
    do {
      revision = serverRevision.current;
      fresh = await api.getTopology();
      if (seq !== syncSeq.current || !pendingMerges.current.size) return;
    } while (revision !== serverRevision.current);
    serverRevision.current++;
    const edits = Array.from(pendingMerges.current);
    pendingMerges.current.clear();
    const merge = (t: Topology | null) => t && edits.reduce((v, edit) => edit(v, fresh), t);
    setBase(merge);
    setTopoState(merge);
  }, []);

  const syncServerChange = useCallback((merge: TopologyMerge) => {
    serverRevision.current++;
    pendingMerges.current.add(merge);
    return syncPending();
  }, [syncPending]);

  const reload = useCallback(async () => {
    const seq = ++loadSeq.current;
    try {
      let t: Topology;
      let revision: number;
      do {
        revision = serverRevision.current;
        t = await api.getTopology();
        if (seq !== loadSeq.current) return;
      } while (revision !== serverRevision.current);
      pendingMerges.current.clear();
      syncSeq.current++;
      serverRevision.current++;
      setBase(t);
      setTopoState(t);
      setError(null);
    } catch (e) {
      if (seq !== loadSeq.current) return;
      setError(e instanceof api.ApiError ? e : new api.ApiError(0, {}));
    }
  }, []);

  // The cold landing page has its own projection. Fetch the editable
  // document once on first use and never reload a draft on route changes.
  const onOverview = useContext(RouterContext)?.route.page === "";
  const requested = useRef(false);
  useEffect(() => {
    if (onOverview || requested.current) return;
    requested.current = true;
    void reload();
  }, [reload, onOverview]);

  // Edits replace only the changed branch, so the shared subtrees (the rule
  // list, untouched nodes) compare by reference instead of a full stringify.
  const dirty = useMemo(() => !!base && !!topo && !sameJSON(base, topo), [base, topo]);

  const renderedRevision = serverRevision.current;
  const putWorkingCopy = useCallback(async (next: Topology, draft: boolean) => {
    // A retry can refresh the editor, but the payload that opened this
    // confirmation still contains the old targets. Require a fresh submit.
    if (pendingMerges.current.size || renderedRevision !== serverRevision.current) {
      if (pendingMerges.current.size) await syncPending();
      throw new api.ApiError(409, { error: "出口设置已变更，请核对最新规则后再次保存。" });
    }
    return api.putTopology(next, draft);
  }, [renderedRevision, syncPending]);

  const save = useCallback(
    async (draft: boolean) => {
      if (!topo) return false;
      setSaving(true);
      try {
        const res = await putWorkingCopy({ ...topo, settings: { ...topo.settings, draft } }, draft);
        serverRevision.current++;
        setBase(res.topology);
        setTopoState(res.topology);
        setIssues(res.issues || []);
        setPaths(res.paths || []);
        setError(null);
        setRulesApply(res.fast_apply ? { fast_apply: res.fast_apply, apply_required: res.apply_required } : null);
        if (res.fast_apply?.status === "applied") refresh();
        else markApplyRequired();
        return res;
      } catch (e) {
        if (e instanceof api.ApiError) {
          setIssues(e.issues || []);
          throw e;
        }
        throw e;
      } finally {
        setSaving(false);
      }
    },
    [topo, markApplyRequired, refresh, putWorkingCopy],
  );

  const validate = useCallback(async () => {
    if (!topo) return [];
    const res = await api.validate(topo);
    setIssues(res.issues || []);
    setPaths(res.paths || []);
    return res.issues || [];
  }, [topo]);

  const applyServerChange = useCallback((fn: (t: Topology) => Topology) => {
    serverRevision.current++;
    setBase((b) => (b ? fn(b) : b));
    setTopoState((t) => (t ? fn(t) : t));
  }, []);

  const value = useMemo(
    () => ({
      topo,
      error,
      dirty,
      saving,
      issues,
      paths,
      rulesApply,
      setTopo: setTopoState,
      save,
      validate,
      reload,
      applyServerChange,
      syncServerChange,
      putWorkingCopy,
    }),
    [topo, error, dirty, saving, issues, paths, rulesApply, save, validate, reload, applyServerChange, syncServerChange, putWorkingCopy],
  );
  return <TopologyContext.Provider value={value}>{children}</TopologyContext.Provider>;
}

/** The topology document when a provider is mounted (names for display only), else null. */
export function useTopologyDocIfLoaded(): TopologyCtx | null {
  return useContext(TopologyContext);
}

export function useTopologyDoc(): TopologyCtx {
  const ctx = useContext(TopologyContext);
  if (!ctx) throw new Error("useTopologyDoc outside TopologyProvider");
  return ctx;
}
