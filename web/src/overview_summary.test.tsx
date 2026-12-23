import { RouterProvider, StatusProvider, TopologyProvider, useTopologyDoc } from "./state";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it } from "vitest";
import { fakeApi, panelStatus, renderAt, reply } from "./testing";
import { group, actualOK } from "./pages_fixtures";

const summary = {
  nodes: [{ id: "hk2", name: "测试出口", role: "exit", managed: true, has_key: true, has_server: true }],
  resources: { credentials: 1, servers: 2, unready: 1 },
  inactive: ["sniff_target|old"], hubs: [],
  groups: [group({id:"demo",actual:actualOK("hk2")})],
};
const status = panelStatus();
status.jobs.unlock = {state:"failed",running:false,has_done:true};

it("loads only projections and one carrying observation, defers the editor document and never treats stale removed targets as faults", async () => {
  const api = fakeApi({
    "GET /api/status": () => status,
    "GET /api/overview": () => summary,
    "GET /api/leakcheck": () => ({items:[]}),
    "GET /api/link-log/current": () => ({ available:true,summary:{objects:5,abnormal:[],unknown:[{kind:"sniff_target",id:"old",stale:true}]} }),
  });
  renderAt("#/");
  expect(await screen.findByTestId("groups-tile-actual-demo")).toHaveTextContent("测试出口");
  expect(await screen.findByTestId("ov-tunnels")).toHaveTextContent("全部正常 · 4 条");
  expect(await screen.findByTestId("next-step-2")).toHaveTextContent("1 台还没就绪");
  await waitFor(() => expect(screen.queryByTestId("next-step-7")).toBeNull());
  for(const path of ["topology","servers","ssh-credentials","region-groups","unlock/jobs","link-log"]) expect(api.find("GET /api/"+path)).toHaveLength(0);
  for(const path of ["overview","leakcheck","upstream"]) expect(api.find("GET /api/"+path)).toHaveLength(1);
  act(()=>{window.location.hash="#/topology";});
  await waitFor(()=>expect(api.find("GET /api/topology")).toHaveLength(1));
  act(()=>{window.location.hash="#/";});
  await screen.findByTestId("groups-tile-actual-demo");
  expect(api.find("GET /api/topology")).toHaveLength(1);
});

it("retries a failed overview without falling back to credentials or treating unknown counts as zero", async()=>{
  let reads=0;
  const api=fakeApi({"GET /api/overview":()=> ++reads===1?reply(503,{error:"暂不可用"}):{...summary,resources:null}});
  renderAt("#/");
  const retry=await screen.findAllByRole("button",{name:"重试"});
  fireEvent.click(retry[0]);
  await screen.findByTestId("groups-tile-actual-demo");
  expect(screen.getByTestId("next-step-1")).toHaveTextContent("读不到服务器");
  expect(api.find("GET /api/servers")).toHaveLength(0);
});


it("keeps a confirmed list source when a first editor read arrives late and unrelated settings are saved", async () => {
  const snapshot = (list_source: string) => ({ settings: { draft: false, list_source }, nodes: [], links: [], rules: [] });
  let deliver!: (v: unknown) => void;
  const pending = new Promise(resolve => { deliver = resolve; });
  let reads = 0;
  const api = fakeApi({
    "GET /api/topology": () => ++reads === 1 ? pending : snapshot("overseas"),
    "PUT /api/topology": ({ body }) => ({ topology: body }),
  });
  function Editor() {
    const doc = useTopologyDoc();
    return <>
      <button onClick={() => doc.applyServerChange(t => ({ ...t, settings: { ...t.settings, list_source: "overseas" } }))}>来源保存成功</button>
      {doc.topo && <button onClick={() => void doc.save(true)}>另存草稿</button>}
    </>;
  }
  window.location.hash = "#/";
  render(<RouterProvider><StatusProvider><TopologyProvider><Editor /></TopologyProvider></StatusProvider></RouterProvider>);
  expect(reads).toBe(0);
  act(() => { window.location.hash = "#/lists?section=sources"; });
  await waitFor(() => expect(reads).toBe(1));
  fireEvent.click(screen.getByText("来源保存成功"));
  await act(async () => deliver(snapshot("automatic")));
  fireEvent.click(await screen.findByText("另存草稿"));
  await waitFor(() => expect(api.find("PUT /api/topology")[0]?.body).toMatchObject({ settings: { draft: true, list_source: "overseas" } }));
});

it("retries failed editor synchronization before allowing PUT and preserves unrelated edits", async () => {
  let reads = 0;
  const api = fakeApi({
    "GET /api/topology": () => ++reads === 2 ? reply(503, { error: "重试" }) : {
      settings: { list_source: "automatic" }, nodes: [], links: [], rules: [{ id: "r", target_exit: reads === 1 ? "old" : "new" }],
    },
    "PUT /api/topology": ({ body }) => ({ topology: body }),
  });
  function Editor() {
    const doc = useTopologyDoc();
    const t = doc.topo;
    if (!t) return null;
    return <>
      <button onClick={() => doc.setTopo({ ...t, settings: { ...t.settings, list_source: "domestic" } })}>修改来源</button>
      <button onClick={() => void doc.syncServerChange((local, fresh) => ({ ...local, rules: fresh.rules })).catch(() => {})}>采纳出口</button>
      <button onClick={() => void doc.save(false).catch(() => {})}>提交</button>
      <span>{t.rules[0].target_exit} {t.settings.list_source}</span>
    </>;
  }
  render(<StatusProvider><TopologyProvider><Editor /></TopologyProvider></StatusProvider>);
  fireEvent.click(await screen.findByText("修改来源"));
  await act(async () => { fireEvent.click(screen.getByText("采纳出口")); });
  await act(async () => { fireEvent.click(screen.getByText("提交")); });
  expect(api.find("PUT /api/topology")).toHaveLength(0);
  expect(screen.getByText("new domestic")).toBeVisible();
  await act(async () => { fireEvent.click(screen.getByText("提交")); });
  expect(api.find("PUT /api/topology")[0].body).toMatchObject({ rules: [{ target_exit: "new" }], settings: { list_source: "domestic" } });
});

it("discards a late synchronization when a later group edit has already succeeded", async () => {
  let finish!: (t: unknown) => void;
  const delayed = new Promise(resolve => { finish = resolve; });
  const snapshot = (name: string) => ({ settings: {}, nodes: [], links: [], rules: [], region_groups: [{ id: "a", name }] });
  let reads = 0;
  fakeApi({ "GET /api/topology": () => ++reads === 1 ? snapshot("initial") : reads === 2 ? delayed : snapshot("latest") });
  function Editor() {
    const doc = useTopologyDoc();
    if (!doc.topo) return null;
    return <>
      <button onClick={() => void doc.syncServerChange((t, fresh) => ({ ...t, region_groups: fresh.region_groups }))}>采纳</button>
      <button onClick={() => doc.applyServerChange(t => ({ ...t, region_groups: t.region_groups?.map(g => ({ ...g, name: "latest" })) }))}>改名</button>
      <span>{doc.topo.region_groups?.[0].name}</span>
    </>;
  }
  render(<StatusProvider><TopologyProvider><Editor /></TopologyProvider></StatusProvider>);
  fireEvent.click(await screen.findByText("采纳"));
  fireEvent.click(screen.getByText("改名"));
  await act(async () => finish(snapshot("obsolete")));
  expect(screen.getByText("latest")).toBeVisible();
});
