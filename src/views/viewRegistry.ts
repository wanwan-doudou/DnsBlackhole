import { lazy, type ComponentType, type LazyExoticComponent } from "react";
import type { ViewName } from "../types";

export type SecondaryViewName = Exclude<ViewName, "overview">;

type ViewModule = { default: ComponentType };

const defaultViewLoaders: Record<SecondaryViewName, () => Promise<ViewModule>> = {
  logs: () => import("./QueryLogsView").then((m) => ({ default: m.QueryLogsView })),
  clients: () => import("./ClientsView").then((m) => ({ default: m.ClientsView })),
  filtering: () => import("./FilteringView").then((m) => ({ default: m.FilteringView })),
  dns: () => import("./DnsEngineView").then((m) => ({ default: m.DnsEngineView })),
  diagnostics: () =>
    import("./DiagnosticsSecurityView").then((m) => ({ default: m.DiagnosticsSecurityView })),
  settings: () => import("./SettingsAboutView").then((m) => ({ default: m.SettingsAboutView })),
};

const rawViewLoaders: Record<SecondaryViewName, () => Promise<ViewModule>> = {
  ...defaultViewLoaders,
};

const SECONDARY_VIEWS: SecondaryViewName[] = [
  "logs",
  "clients",
  "filtering",
  "dns",
  "diagnostics",
  "settings",
];

const inflightLoads = new Map<SecondaryViewName, Promise<ViewModule>>();
const lazyViewCache = new Map<SecondaryViewName, LazyExoticComponent<ComponentType>>();
// 记录已拒绝过的 lazy 包装器：单次导航期间保持该实例稳定，让错误边界直接捕获异常而不触发
// React Suspense 自动重试循环；仅在用户显式重试或发起新一轮导航时重建。
const rejectedLazyViews = new Set<SecondaryViewName>();

function loadSecondaryView(view: SecondaryViewName): Promise<ViewModule> {
  const existing = inflightLoads.get(view);
  if (existing) {
    return existing;
  }
  const promise = rawViewLoaders[view]().catch((error) => {
    if (inflightLoads.get(view) === promise) {
      inflightLoads.delete(view);
      if (lazyViewCache.has(view)) {
        rejectedLazyViews.add(view);
      }
    }
    throw error;
  });
  inflightLoads.set(view, promise);
  return promise;
}

export function getSecondaryViewComponent(view: SecondaryViewName): LazyExoticComponent<ComponentType> {
  let cached = lazyViewCache.get(view);
  if (!cached) {
    cached = lazy(() => loadSecondaryView(view));
    lazyViewCache.set(view, cached);
  }
  return cached;
}

/** 分包加载失败重试时重建 React.lazy 实例，避免沿用旧的 rejected 缓存。 */
export function resetSecondaryViewComponent(view: SecondaryViewName): void {
  inflightLoads.delete(view);
  lazyViewCache.delete(view);
  rejectedLazyViews.delete(view);
}

/** 发起新一轮导航前清理先前已拒绝的 lazy 包装器并预热目标分包。 */
export function prepareViewForNavigation(view: ViewName): void {
  if (!isSecondaryView(view)) {
    return;
  }
  if (rejectedLazyViews.has(view)) {
    lazyViewCache.delete(view);
    rejectedLazyViews.delete(view);
  }
  preloadView(view);
}

export function isSecondaryView(view: ViewName): view is SecondaryViewName {
  return view !== "overview";
}

export function preloadView(view: ViewName): void {
  if (!isSecondaryView(view)) {
    return;
  }
  void loadSecondaryView(view).catch(() => {});
}

/** 仅供单元测试注入受控动态分包加载器。 */
export function setSecondaryViewLoaderForTest(
  view: SecondaryViewName,
  loader: (() => Promise<ViewModule>) | null,
): void {
  rawViewLoaders[view] = loader ?? defaultViewLoaders[view];
  resetSecondaryViewComponent(view);
}

/** 首屏渲染完成后在浏览器空闲期静默预热次级视图，消除首次切换空白闪屏。 */
export function scheduleSecondaryViewsPreload(): () => void {
  if (typeof window === "undefined" || import.meta.env.MODE === "test") {
    return () => {};
  }
  let cancelled = false;
  const run = () => {
    if (cancelled) return;
    for (const view of SECONDARY_VIEWS) {
      preloadView(view);
    }
  };

  if (typeof window.requestIdleCallback === "function") {
    const id = window.requestIdleCallback(run, { timeout: 1200 });
    return () => {
      cancelled = true;
      window.cancelIdleCallback?.(id);
    };
  }
  const timer = window.setTimeout(run, 160);
  return () => {
    cancelled = true;
    window.clearTimeout(timer);
  };
}
