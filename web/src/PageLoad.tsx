import { Button, Result, Skeleton } from "antd";
import { Component, lazy, Suspense, type ComponentType, type ReactNode } from "react";

/**
 * A page module that could not be loaded: the network to the gateway
 * dropped, or the panel was upgraded while this tab stayed open and the
 * file it asks for no longer exists. Shown with a reload action
 * (PageLoadFailed) instead of the generic page error.
 */
export class PageLoadError extends Error {
  constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : String(cause));
    this.name = "PageLoadError";
    this.cause = cause;
  }
}

export type PageModule<Props = {}> = { default: ComponentType<Props> };

/** React.lazy for a route; a failed import becomes a PageLoadError. */
export function lazyPage(load: () => Promise<PageModule>): ComponentType;
export function lazyPage<Props>(load: () => Promise<PageModule<Props>>): ComponentType<Props>;
export function lazyPage<Props>(load: () => Promise<PageModule<Props>>) {
  return lazy(() =>
    load().catch((e: unknown) => {
      throw new PageLoadError(e);
    }),
  );
}

/** Reloads the whole panel (a stale tab picks up the current files). Replaceable in tests. */
export const panelReload = { run: () => window.location.reload() };

/**
 * A page module that did not load: say so and offer a reload, which fetches
 * the panel's current files (the old ones may be gone after an upgrade).
 */
function PageLoadFailed() {
  // Only a click reloads: an automatic reload could loop if the file stays
  // unreachable. A tab still running a build from before this state existed
  // shows whatever that build had; see docs/architecture.md「静态文件缓存与升级提示」.
  return (
    <div data-testid="page-load-failed">
      <Result
        status="warning"
        title="面板已更新，请刷新"
        subTitle="这个页面的文件没有下载成功：面板多半刚升级过，这个标签页还是旧版本（也可能是与网关的连接断了）。刷新即可。"
        extra={
          <Button type="primary" onClick={() => panelReload.run()}>
            刷新
          </Button>
        }
      />
    </div>
  );
}

/** A page that throws while rendering shows this instead of a blank panel. */
export class PageBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    if (this.state.error instanceof PageLoadError) return <PageLoadFailed />;
    if (this.state.error)
      return (
        <Result
          status="error"
          title="这个页面出错了"
          subTitle={this.state.error.message}
          extra={<Button onClick={() => this.setState({ error: null })}>重试</Button>}
        />
      );
    return this.props.children;
  }
}

/** While a page module loads. */
function PageLoading() {
  return (
    <div role="status" aria-label="页面加载中" data-testid="page-loading">
      <Skeleton active paragraph={{ rows: 8 }} />
    </div>
  );
}

/**
 * Where a route's page renders: its loading state while the module
 * downloads, the load-failure state when it cannot, and the page error
 * boundary. Keyed by the page so leaving a failed page clears the failure.
 */
export function PageSlot({ page, component: Page }: { page: string; component: ComponentType }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <PageBoundary key={page}>
        <Page />
      </PageBoundary>
    </Suspense>
  );
}
