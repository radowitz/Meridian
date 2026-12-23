import { afterEach, expect, it, vi } from "vitest";
import { clearToken, getToken, getTraffic, onUnauthorized, setToken } from "./api";
import { fakeApi, reply } from "./testing";

afterEach(() => { clearToken(); vi.restoreAllMocks(); });

it("forgets a refused traffic credential, without locking a newer login for an older 401", async () => {
  let release!: () => void;
  const wait = new Promise<void>(resolve => { release = resolve; });
  fakeApi({ "GET /api/traffic": async () => { await wait; return reply(401, {}); } });
  const locked = vi.fn();
  const unsubscribe = onUnauthorized(locked);
  try {
    setToken("test-old");
    const late = getTraffic();
    setToken("test-new");
    release();
    await expect(late).rejects.toMatchObject({ status: 401 });
    expect(getToken()).toBe("test-new");
    expect(locked).not.toHaveBeenCalled();
    await expect(getTraffic()).rejects.toMatchObject({ status: 401 });
    expect(locked).toHaveBeenCalledTimes(1);
    expect(getToken()).toBe("");
    expect(sessionStorage.getItem("meridian.token")).toBeNull();
  } finally { unsubscribe(); }
});
