import { fireEvent, screen, within } from "@testing-library/react";
import { expect, it } from "vitest";
import { getLinkLogOverview } from "./api";
import { makeDemoApi } from "./demo/api";
import { responsesOf } from "./demo/testkit";
import { fakeApi, renderAt, reply } from "./testing";
import type { LinkLogAnswer, RemoteAccessView } from "./types";

const remotePath = "/api/remote-access";
const linkPath = "/api/link-log/current";
const oldTarget = { class: "sniff_target", kind: "sniff_target", id: "old", label: "历史目标", stale: true };
const alarm = { class: "tunnel", kind: "tunnel", id: "m01", label: "备用隧道", state: "down", reason: "握手超时", evidence: "来自网关" };
const overview = { nodes: [], groups: [], hubs: [], resources: null, inactive: ["sniff_target|old", "tunnel|m01"] };

it("reads only overview projections and renders alarms, stale exclusions and online names", async () => {
  const api = fakeApi({
    "GET /api/overview": () => overview,
    [`GET ${remotePath}`]: () => ({ enabled: true, device_count: 4, online_names: ["手机", "平板"], runtime: { available: true, state: "ok" } }),
    [`GET ${linkPath}`]: () => ({ available: true, summary: { objects: 4, abnormal: [alarm], unknown: [oldTarget] } }),
  });
  renderAt("#/");
  expect(await screen.findByTestId("ov-remote")).toHaveTextContent("2 / 4 台在线手机、平板");
  const tunnels = await screen.findByTestId("ov-tunnels");
  expect(tunnels).toHaveTextContent("备用隧道握手超时");
  expect(tunnels).not.toHaveTextContent("历史目标");
  for (const path of [remotePath, linkPath]) {
    expect(api.find(`GET ${path}`).map(({ query }) => query.toString())).toEqual(["view=overview"]);
  }
});

it("renders the same overview with an older panel and keeps link failures retryable", async () => {
  let failed = true;
  const api = fakeApi({
    "GET /api/overview": () => overview,
    [`GET ${remotePath}`]: () => ({
      settings: { enabled: true },
      devices: [{ name: "手机", runtime: { online: true } }, { name: "平板", runtime: { online: false } }],
      runtime: { available: true, state: "ok" },
    }),
    [`GET ${linkPath}`]: ({ query }) => {
      if (failed) return reply(503, { error: "链路读取失败" });
      if (query.has("view")) return reply(400, { error: "这个请求不接受参数" });
      return { available: true, summary: { objects: 4, abnormal: [], unknown: [oldTarget] }, current: { objects: [oldTarget] } };
    },
  });
  renderAt("#/");
  expect(await screen.findByTestId("ov-remote")).toHaveTextContent("1 / 2 台在线手机");
  const tunnelRow = (await screen.findByRole("link", { name: "隧道" })).parentElement!;
  await within(tunnelRow).findByText("服务端出错");
  expect(api.find(`GET ${linkPath}`)).toHaveLength(1);
  failed = false;
  fireEvent.click(within(tunnelRow).getByRole("button", { name: "重试" }));
  expect(await screen.findByTestId("ov-tunnels")).toHaveTextContent("全部正常 · 3 条");
  expect(api.find(`GET ${linkPath}`).map(({ query }) => query.toString())).toEqual(["view=overview", "view=overview", ""]);
  expect(api.find(`GET ${remotePath}`)).toHaveLength(1);
});

it("keeps an ordinary bad request visible without a detail request", async () => {
  const api = fakeApi({ [`GET ${linkPath}`]: () => reply(400, { error: "查询无效" }) });
  await expect(getLinkLogOverview()).rejects.toMatchObject({ status: 400, message: "查询无效" });
  expect(api.find(`GET ${linkPath}`)).toHaveLength(1);
});

it.each(["healthy", "degraded", "unavailable"])("projects %s demo fixtures without changing detail reads", async (scenario) => {
  const responses = await responsesOf(scenario);
  const answer = makeDemoApi(responses);
  const remote = answer("GET", remotePath);
  const link = answer("GET", linkPath);
  expect(remote).toEqual(responses[`GET ${remotePath}`]);
  expect(link).toEqual(responses[`GET ${linkPath}`]);
  const r = remote.body as RemoteAccessView;
  const rSlim = answer("GET", remotePath + "?view=overview");
  expect(rSlim.body).toEqual({
    enabled: r.settings.enabled, device_count: r.devices.length,
    online_names: r.runtime?.available ? r.devices.filter((d) => d.runtime?.online).map((d) => d.name) : [],
    runtime: r.runtime && { available: r.runtime.available, state: r.runtime.state, reason: r.runtime.reason },
  });
  const l = link.body as LinkLogAnswer;
  const lSlim = answer("GET", linkPath + "?view=overview");
  expect(lSlim.body).toMatchObject({ available: l.available, code: l.code, message: l.message });
  if (l.summary) {
    expect(lSlim.body).toMatchObject({ summary: { objects: l.summary.objects, abnormal: expect.any(Array), unknown: expect.any(Array) } });
    expect(lSlim.body).not.toHaveProperty("current");
    expect(JSON.stringify(lSlim.body).length).toBeLessThan(JSON.stringify(link.body).length);
  }
});
