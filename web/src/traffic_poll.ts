import * as api from "./api";
import type { TrafficView } from "./types";

declare const __MERIDIAN_BUILD__: string | undefined;

// A production build talks to the gateway. The offline demo and dev server
// keep using the page's own fetch, as do browsers that disallow SharedWorker.
export function trafficReader(signal: AbortSignal) {
  const direct = () => api.getTraffic(signal);
  if (typeof __MERIDIAN_BUILD__ !== "string" || typeof SharedWorker === "undefined" || !api.getToken()) return direct;
  let worker: SharedWorker;
  try {
    worker = new SharedWorker(new URL("./traffic.worker.ts", import.meta.url), { type: "module" });
  } catch {
    return direct;
  }
  let disabled = false;
  let pending: ((value: TrafficView | 401 | null) => void) | undefined;
  const stop = () => {
    if (disabled) return;
    disabled = true;
    // Cancellation is explicit: closing a port alone does not notify its peer.
    worker.port.postMessage(null);
    worker.port.close();
    pending?.(null);
  };
  signal.addEventListener("abort", stop, { once: true });
  worker.onerror = stop;
  worker.port.onmessageerror = stop;
  worker.port.onmessage = event => pending?.(event.data);
  return async () => {
    if (disabled || !api.getToken()) return direct();
    const token = api.getToken();
    const result = await new Promise<TrafficView | 401 | null>(resolve => {
      const timeout = setTimeout(stop, 5500);
      pending = value => { clearTimeout(timeout); pending = undefined; resolve(value); };
      try { worker.port.postMessage(token); } catch { stop(); }
    });
    if (signal.aborted || token !== api.getToken()) throw new DOMException("Cancelled", "AbortError");
    if (result === 401) {
      api.rejectCredential(token);
      throw new api.ApiError(401, {}, "unauthorized");
    }
    return result ?? direct();
  };
}
