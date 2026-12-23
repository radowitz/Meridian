import { afterEach, expect, it, vi } from "vitest";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.resetModules();
  Reflect.deleteProperty(self, "onconnect");
});

async function connect() {
  await import("./traffic.worker");
  const port = { onmessage: (_: { data: string | null }) => {}, postMessage: vi.fn(), close: vi.fn() };
  (self as unknown as { onconnect: Function }).onconnect({ ports: [port] });
  return { send: (data: string | null) => port.onmessage({ data }), port };
}

it("does not send a scheduled read after the last subscriber cancels", async () => {
  vi.useFakeTimers();
  const fetch = vi.fn(async () => new Response("{}"));
  vi.stubGlobal("fetch", fetch);
  const a = await connect();
  a.send("test-token");
  await vi.advanceTimersByTimeAsync(2);
  expect(fetch).toHaveBeenCalledTimes(1);
  a.send("test-token");
  a.send(null);
  await vi.advanceTimersByTimeAsync(2000);
  expect(fetch).toHaveBeenCalledTimes(1);
});

it("cancels an in-flight read only after both ports leave, and relays 401 on the other session", async () => {
  vi.useFakeTimers();
  const signals: AbortSignal[] = [];
  vi.stubGlobal("fetch", vi.fn((_: string, opts: RequestInit) => {
    signals.push(opts.signal!);
    return signals.length === 1 ? new Promise(() => {}) : Promise.resolve(new Response("",{status:401}));
  }));
  const a = await connect(), b = await connect(), c = await connect();
  a.send("one"); b.send("one"); c.send("two");
  await vi.advanceTimersByTimeAsync(2);
  expect(signals).toHaveLength(2);
  expect(c.port.postMessage).toHaveBeenCalledWith(401);
  expect(a.port.postMessage).not.toHaveBeenCalled();
  a.send(null);
  expect(signals[0].aborted).toBe(false);
  b.send(null);
  expect(signals[0].aborted).toBe(true);
});
