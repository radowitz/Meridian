// Ports make one request at a time. Group only identical credentials; do
// not broadcast, persist results or poll after the last subscriber leaves.
import type { TrafficView } from "./types";

type Batch = {
  ports: Set<MessagePort>;
  next: number;
  timer?: ReturnType<typeof setTimeout>;
  ctl?: AbortController;
};
const batches = new Map<string, Batch>();

function drop(token: string, batch: Batch) {
  clearTimeout(batch.timer);
  batch.ctl?.abort();
  batches.delete(token);
}

async function deliver(token: string, batch: Batch) {
  if (batches.get(token) !== batch || !batch.ports.size) return;
  batch.next = performance.now() + 980;
  const ctl = batch.ctl = new AbortController();
  const timeout = setTimeout(() => ctl.abort(), 4000);
  let result: TrafficView | 401 | null = null;
  try {
    const res = await fetch("/api/traffic", {
      headers: { Authorization: "Bearer " + token }, signal: ctl.signal,
      cache: "no-store", redirect: "error", credentials: "same-origin",
    });
    if (res.status === 401) result = 401;
    else if (res.ok) result = await res.json() as TrafficView;
  } catch {
    // Transport errors use the page's direct client.
  } finally {
    clearTimeout(timeout);
  }
  if (batches.get(token) !== batch) return;
  batch.ctl = undefined;
  for (const port of batch.ports) port.postMessage(result);
  batch.ports.clear();
  if (result === 401 || result === null) drop(token, batch);
  else batch.timer = setTimeout(() => drop(token, batch), 1050);
}

(self as unknown as { onconnect: (event: MessageEvent) => void }).onconnect = event => {
  const port = event.ports[0];
  let cancel: (() => void) | undefined;
  port.onmessage = ({ data }) => {
    cancel?.();
    if (typeof data !== "string" || !data) {
      port.close();
      return;
    }
    const token = data;
    const batch: Batch = batches.get(token) ?? { next: 0, ports: new Set() };
    batches.set(token, batch);
    if (!batch.ports.size) {
      clearTimeout(batch.timer);
      batch.timer = setTimeout(() => void deliver(token, batch), Math.max(0, batch.next - performance.now()));
    }
    batch.ports.add(port);
    cancel = () => {
      if (batch.ports.delete(port) && !batch.ports.size) drop(token, batch);
    };
  };
};
