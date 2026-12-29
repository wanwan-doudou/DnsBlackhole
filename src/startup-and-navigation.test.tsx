/**
 * @vitest-environment happy-dom
 * @vitest-environment-options { "url": "http://localhost/" }
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { advanceWebAuthGeneration, getConfig, loginWebAdmin, logoutWebAdmin, setWebAuthRejectionHandler } from "./api";
import { App } from "./App";
import { ViewErrorBoundary } from "./components/ViewState";
import { setLocalePreference } from "./i18n";
import { collectQueryLogExportRecords } from "./query-log-export";
import { DEFAULT_QUERY_LOG_QUERY } from "./query-log-query";
import { AppProvider, useApp } from "./store/AppContext";
import { tryDemoInvoke } from "./demo-bridge";
import type { AppConfig, FilterSubscription, FilterUpdateProgress, FilterUpdateResult, PlatformInfo, RuntimeStatus } from "./types";
import { setSecondaryViewLoaderForTest } from "./views/viewRegistry";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
}));

vi.mock("@tauri-apps/api/event", () => ({
  emit: vi.fn().mockResolvedValue(undefined),
  listen: vi.fn().mockResolvedValue(() => {}),
}));

vi.mock("@tauri-apps/api/app", () => ({
  getVersion: vi.fn().mockResolvedValue("0.3.2"),
}));

vi.mock("@tauri-apps/api/window", () => ({
  getCurrentWindow: () => ({
    setTheme: vi.fn().mockResolvedValue(undefined),
  }),
}));

const mockedInvoke = vi.mocked(invoke);
const mockedListen = vi.mocked(listen);

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function installEnvironmentStubs() {
  Object.defineProperty(window, "__TAURI_INTERNALS__", {
    configurable: true,
    value: {},
  });
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    value: vi.fn().mockImplementation((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      addListener: vi.fn(),
      removeListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
}

const SAMPLE_PLATFORM: PlatformInfo = {
  os: "windows",
  arch: "x86_64",
  app_version: "0.3.2",
  runtime_kind: "desktop",
  lan_ipv4: ["192.168.1.12"],
  lan_ipv6: [],
  interfaces: [],
  capabilities: {
    background_service: true,
    system_dns: true,
    autostart: true,
    storage_migration: true,
    updater: true,
    web_auth: false,
  },
};

const SAMPLE_CONFIG: AppConfig = {
  schema_version: 19,
  enabled: true,
  use_filters: true,
  listen_host: "0.0.0.0",
  listen_port: 53,
  listen_ipv6: true,
  listen_ipv6_host: "::",
  upstream_dns: "https://dns.alidns.com/dns-query",
  fallback_dns: "",
  bootstrap_dns: "223.5.5.5",
  upstream_mode: "load_balance",
  dnssec_enabled: false,
  domain_upstream_rules: "",
  client_upstream_rules: "",
  client_filtering_rules: "",
  client_policy_groups: "",
  family_safe_search: false,
  family_blocked_services: "",
  allowed_clients: "",
  blocked_clients: "",
  rate_limit_per_second: 2000,
  refuse_any: true,
  filter_update_interval_hours: 24,
  filter_max_size_mb: 32,
  filter_proxy_mode: "system",
  filter_proxy_url: "",
  filter_system_proxy_url: "",
  allow_insecure_http: false,
  query_log_enabled: true,
  anonymize_client_ip: false,
  launch_at_startup: false,
  query_log_retention_hours: 720,
  statistics_enabled: true,
  statistics_retention_hours: 720,
  security_event_retention_hours: 720,
  dns_cache_enabled: true,
  dns_cache_size: 4 * 1024 * 1024,
  dns_cache_min_ttl: 60,
  dns_cache_max_ttl: 3600,
  dns_cache_optimistic: true,
  dns_cache_optimistic_max_stale_seconds: 86400,
  dns_cache_prefetch_enabled: true,
  dns_cache_prefetch_hit_threshold: 5,
  runtime_watchdog_enabled: true,
  runtime_watchdog_interval_seconds: 30,
  web_admin_session_idle_minutes: 60,
  web_admin_secure_cookie: false,
  monitoring_api_enabled: false,
  monitoring_api_listen_host: "127.0.0.1",
  monitoring_api_port: 9153,
  monitoring_api_token: "",
  blocking_mode: "null_ip",
  blocking_response_ttl: 60,
  blocking_custom_ipv4: "",
  blocking_custom_ipv6: "",
  rebinding_protection_enabled: true,
  rebinding_allowed_domains: "",
  cname_cloaking_enabled: true,
  private_reverse_dns_enabled: true,
  dns_rewrites: "",
  system_hosts_enabled: false,
  client_names: "",
  query_log_ignored_domains: "",
  statistics_ignored_domains: "",
  filters: [],
  blacklist: "",
};

const SAMPLE_STATUS: RuntimeStatus = {
  running: true,
  listen_addr: "0.0.0.0:53",
  upstream_dns: "https://dns.alidns.com/dns-query",
  error: null,
  protection_paused: false,
  protection_paused_until: null,
  summary: {
    block_rules: 1200,
    allow_rules: 10,
    ignored_rules: 0,
    ignored_comment_rules: 0,
    ignored_regex_rules: 0,
    ignored_unsupported_rules: 0,
    ignored_invalid_rules: 0,
  },
  stats: {
    started_at: 1700000000,
    queries: 42,
    blocked: 5,
    forwarded: 30,
    failed: 0,
    cache_hits: 12,
    cache_misses: 30,
    cache_entries: 10,
    cache_bytes: 1024,
    cache_prefetch_completed: 0,
    cache_evictions: 0,
    query_domains: {},
    blocked_domains: {},
    client_requests: {},
    client_blocked: {},
    blocklist_hits: {},
    traffic: [],
    traffic_totals: {
      client_bytes_in: 0,
      client_bytes_out: 0,
      upstream_bytes_out: 0,
      upstream_bytes_in: 0,
      cache_saved_bytes: 0,
    },
    domain_traffic: {},
    client_traffic: {},
    upstream_requests: [],
    upstream_avg_latency: [],
    access_denied_total: 0,
    rate_limited_total: 0,
    refused_any_total: 0,
    dropped_udp_total: 0,
    rebinding_blocked_total: 0,
    cname_cloaking_blocked_total: 0,
    worker_queue_dropped_total: 0,
    persistence_queue_dropped_total: 0,
    upstream_task_queue_rejected_total: 0,
    tcp_connection_rejected_total: 0,
    security_events: [],
    last_query: null,
    last_blocked: null,
    last_error: null,
    dashboard_started_at: null,
    dashboard_ended_at: null,
  },
};

const SAMPLE_HEALTH = {
  observed_at: 1700000000,
  service_installed: true,
  service_running: true,
  service_ready: true,
  service_needs_repair: false,
  service_requires_approval: false,
  service_version: "0.3.2",
  expected_version: "0.3.2",
  dns_running: true,
  protection_paused: false,
  protection_paused_until: null,
  filters_enabled: true,
  active_block_rules: 1200,
  active_allow_rules: 10,
  listen_addr: "0.0.0.0:53",
  system_dns_supported: true,
  system_dns_managed: true,
  system_dns_in_effect: true,
  system_dns_conflict: false,
  system_dns_observed: true,
  system_dns_pending: false,
  last_error: null as string | null,
};

describe("首屏并行加载与模块防白屏回归测试", () => {
  beforeAll(() => {
    // 慢速共享 CI 机上首次懒加载与转译次级视图模块可能超过默认 1000ms。
    configure({ asyncUtilTimeout: 5000 });
  });

  beforeEach(() => {
    installEnvironmentStubs();
    window.localStorage.clear();
    setLocalePreference("zh-CN");
    mockedInvoke.mockReset();
    mockedListen.mockReset();
    mockedListen.mockResolvedValue(() => {});
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    setWebAuthRejectionHandler(null);
    delete (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    vi.restoreAllMocks();
  });

  it("首屏并发拉取核心数据，不被慢平台/系统 DNS 探测阻塞，且健康事件不误报未接管也不淘汰在途状态", async () => {
    const platformGate = deferred<typeof SAMPLE_PLATFORM>();
    const winDnsGate = deferred<unknown>();
    const statusGate = deferred<typeof SAMPLE_STATUS>();
    const statusCalls: Array<Record<string, unknown> | undefined> = [];
    let configCalledBeforePlatform = false;
    let healthHandler: ((event: { payload: typeof SAMPLE_HEALTH }) => void) | null = null;

    mockedListen.mockImplementation(((event: string, cb: (payload: never) => void) => {
      if (event === "protection-health-changed") {
        healthHandler = cb as unknown as typeof healthHandler;
      }
      return Promise.resolve(() => {});
    }) as typeof listen);

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return platformGate.promise;
        case "get_config":
          configCalledBeforePlatform = true;
          return Promise.resolve(SAMPLE_CONFIG);
        case "get_status":
          statusCalls.push(args as Record<string, unknown> | undefined);
          return statusCalls.length === 1 ? statusGate.promise : Promise.resolve(SAMPLE_STATUS);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_windows_service_status":
          return Promise.resolve({
            state: "running",
            installed: true,
            running: true,
            ready: true,
            ipcReady: true,
            expectedVersion: "0.3.2",
            serviceVersion: "0.3.2",
            needsRepair: false,
            diagnostic: null,
          });
        case "get_windows_system_dns_status":
          return winDnsGate.promise;
        case "get_preset_catalog":
          return Promise.resolve({ filters: [], upstreams: [] });
        case "get_storage_info":
          return Promise.resolve({
            current_path: "C:\\ProgramData\\DnsBlackhole",
            default_path: "C:\\ProgramData\\DnsBlackhole",
            pending_path: null,
            migration_error: null,
            is_default: true,
            database_bytes: 1024,
            filter_cache_bytes: 0,
            total_bytes: 1024,
          });
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
      </AppProvider>,
    );

    // 平台未返回前，get_config 和 get_status 已并行发出
    await waitFor(() => {
      expect(configCalledBeforePlatform).toBe(true);
      expect(statusCalls).toHaveLength(1);
    });
    expect(statusCalls[0]?.force).toBe(false);

    // 健康事件在 get_status 在途期间到达，不打断首屏请求，且概览基于 health 识别为“已接管”而非误报“未接管”
    platformGate.resolve(SAMPLE_PLATFORM);
    await screen.findByText("192.168.1.12");
    expect(screen.getByText("已接管")).toBeTruthy();
    expect(screen.queryByText("未接管")).toBeNull();

    act(() => {
      healthHandler?.({ payload: { ...SAMPLE_HEALTH, observed_at: 1700000005 } });
    });
    // 仍处于首次在途，未强行重发第二个覆盖请求
    expect(statusCalls).toHaveLength(1);

    statusGate.resolve(SAMPLE_STATUS);
    await screen.findByText("42");
    // 首个状态返回结果与健康事件一致，不应再补发第二次冗余 get_status
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(statusCalls).toHaveLength(1);

    winDnsGate.resolve({
      managed: true,
      inEffect: true,
      adapters: ["以太网"],
      activeAdapters: [],
      backupAdapters: [],
      restoreIpv4Automatic: true,
    });
    await screen.findByText("已接管：以太网");
  });

  it("后台服务未就绪导致 get_config 失败时，设置与关于（含英文）和诊断安全不白屏，且平台未识别时不暴露错误平台按钮", async () => {
    const platformGate = deferred<typeof SAMPLE_PLATFORM>();
    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_platform_info":
          return platformGate.promise;
        case "get_protection_health":
          return Promise.resolve({
            ...SAMPLE_HEALTH,
            service_installed: false,
            service_running: false,
            service_ready: false,
            dns_running: false,
          });
        case "get_windows_service_status":
          return Promise.resolve({
            state: "not_installed",
            installed: false,
            running: false,
            ready: false,
            ipcReady: false,
            expectedVersion: "0.3.2",
            serviceVersion: null,
            needsRepair: true,
            diagnostic: null,
          });
        case "get_config":
          return Promise.reject(new Error("Windows DNS 后台服务尚未就绪"));
        case "get_status":
          return Promise.reject(new Error("Windows DNS 后台服务尚未就绪"));
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
      </AppProvider>,
    );

    await screen.findByText("守护概览");

    // 概览在服务未安装时不提供必然失败的“启动 DNS”和“一键接管 DNS”操作
    expect(screen.queryByRole("button", { name: "启动 DNS" })).toBeNull();
    expect(screen.queryByRole("button", { name: "一键接管 DNS" })).toBeNull();

    // 平台尚未识别前切到设置与关于：不暴露错误平台“安装或修复”按钮
    fireEvent.click(screen.getByRole("button", { name: "设置与关于" }));
    expect(await screen.findByText("外观与语言")).toBeTruthy();
    expect(await screen.findByText("正在识别运行平台与系统集成能力…")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "安装或修复" })).toBeNull();

    // 平台识别后展示 Windows 安装入口，未安装时禁用卸载与接管按钮
    platformGate.resolve(SAMPLE_PLATFORM);
    const installBtn = (await screen.findByRole("button", { name: "安装或修复" })) as HTMLButtonElement;
    const uninstallBtn = screen.getByRole("button", { name: "卸载服务" }) as HTMLButtonElement;
    const takeoverBtn = screen.getByRole("button", { name: "接管 DNS" }) as HTMLButtonElement;
    expect(installBtn.disabled).toBe(false);
    expect(uninstallBtn.disabled).toBe(true);
    expect(takeoverBtn.disabled).toBe(true);
    expect(await screen.findByText("暂时无法读取后台配置")).toBeTruthy();

    // 切换英文时仍保留本地化恢复引导正文
    act(() => {
      setLocalePreference("en-US");
    });
    expect(await screen.findByText("Unable to load configuration")).toBeTruthy();
    expect(
      screen.getByText(
        "The background DNS service may not be installed yet or is still starting. Finish setup and try again.",
      ),
    ).toBeTruthy();

    // 切到“诊断与安全 -> 安全防护与事件”也不白屏
    act(() => {
      setLocalePreference("zh-CN");
    });
    fireEvent.click(screen.getByRole("button", { name: "诊断与安全" }));
    fireEvent.click(await screen.findByRole("tab", { name: /安全防护与事件/ }));
    expect(await screen.findByText("暂时无法读取后台配置")).toBeTruthy();
  });

  it("并发 refreshAll 中较旧 get_config 迟到时不会回退最新基线", async () => {
    const firstConfig = deferred<typeof SAMPLE_CONFIG>();
    const secondConfig = deferred<typeof SAMPLE_CONFIG>();
    let configFetchCount = 0;

    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "get_config":
          configFetchCount += 1;
          return configFetchCount === 1 ? firstConfig.promise : secondConfig.promise;
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
      </AppProvider>,
    );

    await screen.findByText("守护概览");
    // 发起第二次刷新
    fireEvent.click(screen.getByRole("button", { name: "刷新" }));
    await waitFor(() => {
      expect(configFetchCount).toBe(2);
    });

    // 第二次（较新）先返回端口 5353，第一次（较旧）后返回端口 53
    secondConfig.resolve({ ...SAMPLE_CONFIG, listen_port: 5353 });
    await act(async () => {
      await Promise.resolve();
    });
    firstConfig.resolve({ ...SAMPLE_CONFIG, listen_port: 53 });
    await act(async () => {
      await Promise.resolve();
    });

    // 切到 DNS 引擎确认配置保持 5353 且无虚假未保存保存条
    fireEvent.click(screen.getByRole("button", { name: "DNS 引擎" }));
    const portInput = (await screen.findByLabelText("监听端口")) as HTMLInputElement;
    expect(portInput.value).toBe("5353");
    expect(screen.queryByRole("region", { name: "未保存的配置更改" })).toBeNull();
  });

  it("首次进入查询日志仅发一次请求且不闪空态；客户端与策略等待配置就绪后按真实保留窗口查询", async () => {
    const configGate = deferred<typeof SAMPLE_CONFIG>();
    const logsGate = deferred<{
      records: [];
      total: number;
      page: number;
      page_size: number;
      next_cursor: null;
    }>();
    const insightsGate = deferred<{
      window_hours: number;
      total_clients: number;
      anonymized: boolean;
      clients: [];
    }>();
    let queryLogCalls = 0;
    const insightHoursCalls: Array<number | null> = [];

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_config":
          return configGate.promise;
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_query_logs":
          queryLogCalls += 1;
          return logsGate.promise;
        case "get_client_insights":
          insightHoursCalls.push(((args as { hours?: number | null })?.hours ?? null) as number | null);
          return insightsGate.promise;
        case "get_preset_catalog":
          return Promise.resolve({ filters: [], upstreams: [] });
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
      </AppProvider>,
    );

    await screen.findByText("守护概览");

    // 首次进入查询日志：展示加载态不闪“0 条记录”或“暂无查询记录”，且超过防抖窗口也只发 1 次请求
    fireEvent.click(screen.getByRole("button", { name: "查询日志" }));
    expect(await screen.findByText("正在读取查询日志…")).toBeTruthy();
    expect(screen.getByText("正在加载记录…")).toBeTruthy();
    expect(screen.queryByText("当前筛选条件下暂无查询记录")).toBeNull();
    await new Promise((r) => setTimeout(r, 300));
    expect(queryLogCalls).toBe(1);

    // 配置尚未返回时进入客户端与策略：不提前以默认 720h 发起洞察查询
    fireEvent.click(screen.getByRole("button", { name: "客户端与策略" }));
    expect(insightHoursCalls).toHaveLength(0);

    // 放行配置（保留窗口为 0 = 全部历史），客户端洞察以 0 小时精确发起且先展示加载态
    configGate.resolve({ ...SAMPLE_CONFIG, statistics_retention_hours: 0 });
    expect(await screen.findByText("正在读取活跃设备洞察…")).toBeTruthy();
    expect(insightHoursCalls).toEqual([0]);

    logsGate.resolve({ records: [], total: 0, page: 1, page_size: 50, next_cursor: null });
    insightsGate.resolve({ window_hours: 0, total_clients: 0, anonymized: false, clients: [] });
    expect(await screen.findByText("暂无活跃客户端数据")).toBeTruthy();
  });

  it("Web 模式下旧会话迟到的 401 响应不会误踢当前新登录会话", async () => {
    delete (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    const staleResponse = deferred<Response>();
    const onUnauthorized = vi.fn();
    setWebAuthRejectionHandler(onUnauthorized);

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(() => staleResponse.promise);
    try {
      const pendingOldRequest = getConfig();
      // 模拟旧会话失效后用户已重新登录成功，认证代次递增
      advanceWebAuthGeneration();

      staleResponse.resolve(
        new Response(JSON.stringify({ code: "unauthenticated", error: "会话已过期" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        }),
      );

      await expect(pendingOldRequest).rejects.toThrow("会话已过期");
      expect(onUnauthorized).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("ViewErrorBoundary 捕获模块异常并支持点击重新加载恢复", () => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    let shouldThrow = true;

    function FlakyModule(): ReactNode {
      if (shouldThrow) {
        throw new Error("模拟分包加载失败");
      }
      return <div>模块已恢复</div>;
    }

    try {
      render(
        <ViewErrorBoundary
          resetKey="logs-0"
          onRetry={() => {
            shouldThrow = false;
          }}
        >
          <FlakyModule />
        </ViewErrorBoundary>,
      );

      expect(screen.getByText("页面模块加载失败")).toBeTruthy();
      expect(screen.getByText("模拟分包加载失败")).toBeTruthy();

      fireEvent.click(screen.getByRole("button", { name: "重新加载" }));
      expect(screen.getByText("模块已恢复")).toBeTruthy();
    } finally {
      consoleError.mockRestore();
    }
  });

  it("动态分包持续异步失败仅尝试一次即进入错误恢复卡，不触发自动重试循环", async () => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    let loadCalls = 0;
    let shouldFail = true;

    setSecondaryViewLoaderForTest("settings", () => {
      loadCalls += 1;
      return new Promise((resolve, reject) => {
        window.setTimeout(() => {
          if (shouldFail) {
            reject(new Error("异步分包加载失败"));
          } else {
            resolve({ default: () => <div>设置模块恢复成功</div> });
          }
        }, 10);
      });
    });

    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_config":
          return Promise.resolve(SAMPLE_CONFIG);
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        default:
          return Promise.resolve(null);
      }
    });

    try {
      render(
        <AppProvider>
          <App />
        </AppProvider>,
      );

      await screen.findByText("守护概览");
      fireEvent.click(screen.getByRole("button", { name: "设置与关于" }));

      expect(await screen.findByText("页面模块加载失败")).toBeTruthy();
      expect(screen.getByText("异步分包加载失败")).toBeTruthy();
      await new Promise((r) => setTimeout(r, 60));
      expect(loadCalls).toBe(1);

      shouldFail = false;
      fireEvent.click(screen.getByRole("button", { name: "重新加载" }));
      expect(await screen.findByText("设置模块恢复成功")).toBeTruthy();
      expect(loadCalls).toBe(2);
    } finally {
      setSecondaryViewLoaderForTest("settings", null);
      consoleError.mockRestore();
    }
  });

  it("保存配置在系统代理探测前即获取保存锁，防止并发保存逆序提交或提交已放弃草稿", async () => {
    const proxyGate = deferred<string | null>();
    const savedPorts: number[] = [];
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    // 精确控制保存阶段的 detect_system_proxy 阻塞
    let detectCount = 0;
    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_config":
          return Promise.resolve({ ...SAMPLE_CONFIG, filter_proxy_mode: "system" });
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "detect_system_proxy":
          detectCount += 1;
          return detectCount === 1 ? Promise.resolve(null) : proxyGate.promise;
        case "save_config": {
          const cfg = (args as { config: typeof SAMPLE_CONFIG }).config;
          savedPorts.push(cfg.listen_port);
          return Promise.resolve(SAMPLE_STATUS);
        }
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(appApi?.config).not.toBeNull());

    act(() => {
      appApi!.updateConfig((prev) => ({ ...prev, listen_port: 5353 }));
    });
    await waitFor(() => expect(appApi?.config?.listen_port).toBe(5353));

    let firstSavePromise!: Promise<boolean>;
    act(() => {
      firstSavePromise = appApi!.saveConfig();
    });

    // 代理探测尚未返回时保存锁已生效：第二次保存与放弃更改均被阻止
    expect(appApi!.configSaving).toBe(true);
    let secondSaveResult = true;
    await act(async () => {
      appApi!.updateConfig((prev) => ({ ...prev, listen_port: 5454 }));
      secondSaveResult = await appApi!.saveConfig();
      appApi!.discardConfig();
    });
    expect(secondSaveResult).toBe(false);
    expect(savedPorts).toEqual([]);

    proxyGate.resolve("http://127.0.0.1:7897");
    await act(async () => {
      expect(await firstSavePromise).toBe(true);
    });
    expect(savedPorts).toEqual([5353]);
  });

  it("启停后迟到的权威字段同步不会覆盖更新的保存结果", async () => {
    const delayedSyncGetConfig = deferred<typeof SAMPLE_CONFIG>();
    let getConfigCalls = 0;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_config":
          getConfigCalls += 1;
          return getConfigCalls === 1
            ? Promise.resolve({ ...SAMPLE_CONFIG, enabled: true })
            : delayedSyncGetConfig.promise;
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "stop_dns":
          return Promise.resolve({ ...SAMPLE_STATUS, running: false });
        case "save_config":
          return Promise.resolve({ ...SAMPLE_STATUS, running: true });
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(appApi?.savedConfig?.enabled).toBe(true));

    // 停止 DNS：stop_dns 返回后立即将本地基线/草稿 enabled 更新为 false，同时挂起后续 get_config 回读
    let stopPromise!: Promise<void>;
    act(() => {
      stopPromise = appApi!.handleStopDns();
    });
    await waitFor(() => expect(getConfigCalls).toBe(2));
    expect(appApi!.savedConfig?.enabled).toBe(false);
    expect(appApi!.config?.enabled).toBe(false);

    // 用户随后重新开启并保存
    act(() => {
      appApi!.updateConfig((prev) => ({ ...prev, enabled: true }));
    });
    await act(async () => {
      expect(await appApi!.saveConfig()).toBe(true);
    });
    expect(appApi!.savedConfig?.enabled).toBe(true);
    expect(appApi!.config?.enabled).toBe(true);
    expect(appApi!.configDirty).toBe(false);

    // 之前 stop_dns 触发的迟到 get_config(enabled=false) 返回，不得回退更新后的保存结果
    delayedSyncGetConfig.resolve({ ...SAMPLE_CONFIG, enabled: false });
    await act(async () => {
      await stopPromise;
    });

    expect(appApi!.savedConfig?.enabled).toBe(true);
    expect(appApi!.config?.enabled).toBe(true);
    expect(appApi!.configDirty).toBe(false);
  });

  it("Web 模式下旧规则写操作、旧确认框和旧注销响应跨越重新登录后均不污染新会话", async () => {
    delete (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    const oldRuleGate = deferred<Response>();
    const newConfigGate = deferred<Response>();
    const oldLogoutGate = deferred<Response>();
    let configCalls = 0;
    let clearStatsCalls = 0;
    let triggerUnauthorized = false;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    const jsonResponse = (data: unknown, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { "content-type": "application/json" },
      });

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/api/v1/admin/auth/state")) {
        return Promise.resolve(jsonResponse({ passwordConfigured: true, authenticated: true }));
      }
      if (url.endsWith("/api/v1/admin/platform")) {
        return Promise.resolve(
          jsonResponse({ ...SAMPLE_PLATFORM, os: "linux", runtime_kind: "web_admin" }),
        );
      }
      if (url.endsWith("/api/v1/admin/health/protection")) {
        return Promise.resolve(jsonResponse(SAMPLE_HEALTH));
      }
      if (url.endsWith("/api/v1/admin/status/query")) {
        if (triggerUnauthorized) {
          triggerUnauthorized = false;
          return Promise.resolve(jsonResponse({ code: "unauthenticated", error: "会话已过期" }, 401));
        }
        return Promise.resolve(jsonResponse(SAMPLE_STATUS));
      }
      if (url.endsWith("/api/v1/admin/config")) {
        configCalls += 1;
        return configCalls === 1
          ? Promise.resolve(jsonResponse({ ...SAMPLE_CONFIG, listen_port: 5300 }))
          : newConfigGate.promise;
      }
      if (url.endsWith("/api/v1/admin/query-logs/search")) {
        return Promise.resolve(
          jsonResponse({
            records: [
              {
                id: 1,
                timestamp: 1700000000,
                domain: "ads.example.com",
                query_type: "A",
                transport: "udp",
                client_ip: "192.168.1.2",
                blocked: false,
                failed: false,
                response_source: "upstream",
                response: {
                  response_code: 0,
                  answer_count: 1,
                  answers: [{ name: "ads.example.com", record_type: "A", ttl: 60, value: "1.2.3.4" }],
                },
                rule_source: null,
                matched_rule: null,
                upstream_server: "1.1.1.1",
                processing_duration_ms: 4,
                upstream_duration_ms: 4,
              },
            ],
            total: 1,
            page: 1,
            page_size: 50,
            next_cursor: null,
          }),
        );
      }
      if (url.endsWith("/api/v1/admin/query-logs/rule")) {
        return oldRuleGate.promise;
      }
      if (url.endsWith("/api/v1/admin/auth/logout")) {
        return oldLogoutGate.promise;
      }
      if (url.endsWith("/api/v1/admin/statistics")) {
        clearStatsCalls += 1;
        return Promise.resolve(jsonResponse(SAMPLE_STATUS));
      }
      return Promise.resolve(jsonResponse(null));
    });

    try {
      render(
        <AppProvider>
          <App />
          <Harness />
        </AppProvider>,
      );

      await waitFor(() => expect(appApi?.savedConfig?.listen_port).toBe(5300));

      // 1. 旧会话触发查询日志一键拦截（在途）与旧注销请求（确认后进入在途），并打开新的“清除统计数据”确认框
      fireEvent.click(screen.getByRole("button", { name: "查询日志" }));
      fireEvent.click(await screen.findByText("ads.example.com"));
      fireEvent.click(await screen.findByRole("button", { name: /一键拦截/ }));

      let oldLogoutPromise!: Promise<void>;
      act(() => {
        oldLogoutPromise = appApi!.logoutWeb();
      });
      act(() => {
        appApi!.resolveConfirm(true);
      });

      let oldConfirmPromise!: Promise<boolean>;
      act(() => {
        oldConfirmPromise = appApi!.confirmAction({
          title: "清除统计数据",
          message: "确认清除",
          confirmLabel: "确认清除",
        });
      });
      expect(appApi!.confirmRequest?.title).toBe("清除统计数据");

      // 2. 另一请求触发真实 401 锁屏：旧确认框必须立即关闭并以 false 结束，受保护配置清空
      triggerUnauthorized = true;
      await act(async () => {
        await appApi!.refreshStatusOnly(true);
      });
      expect(await oldConfirmPromise).toBe(false);
      expect(appApi!.confirmRequest).toBeNull();
      expect(appApi!.webAuthState?.authenticated).toBe(false);
      expect(appApi!.savedConfig).toBeNull();

      // 3. 用户重新登录进入新会话，新配置（5400）仍在途
      let reloginPromise!: Promise<void>;
      act(() => {
        reloginPromise = appApi!.onWebAuthenticated();
      });
      await waitFor(() => expect(configCalls).toBe(2));
      expect(appApi!.webAuthState?.authenticated).toBe(true);
      expect(appApi!.confirmRequest).toBeNull();

      // 4. 旧会话的一键拦截与旧注销此时先后成功返回，均不得污染或锁定新会话
      oldRuleGate.resolve(
        jsonResponse({
          status: SAMPLE_STATUS,
          config: { ...SAMPLE_CONFIG, listen_port: 5300, blacklist: "||ads.example.com^" },
          changed: true,
          message: "ok",
        }),
      );
      oldLogoutGate.resolve(jsonResponse({}));
      await act(async () => {
        await oldLogoutPromise;
        await Promise.resolve();
      });
      expect(appApi!.webAuthState?.authenticated).toBe(true);
      expect(appApi!.savedConfig).toBeNull();

      // 5. 新会话的正确配置（端口 5400）随后返回并生效
      newConfigGate.resolve(jsonResponse({ ...SAMPLE_CONFIG, listen_port: 5400 }));
      await act(async () => {
        await reloginPromise;
      });
      await waitFor(() => expect(appApi?.savedConfig?.listen_port).toBe(5400));
      expect(clearStatsCalls).toBe(0);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("统计窗口切换与清缓存重叠且补拉失败时不错显旧窗口数值；慢状态期间重试不闪停止态", async () => {
    const initialStatusGate = deferred<typeof SAMPLE_STATUS>();
    let statusCalls = 0;
    let configCalls = 0;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_protection_health":
          return Promise.reject(new Error("health unavailable"));
        case "get_config":
          configCalls += 1;
          return configCalls === 1
            ? Promise.reject(new Error("config temp fail"))
            : Promise.resolve(SAMPLE_CONFIG);
        case "get_status": {
          statusCalls += 1;
          const hours = (args as { statisticsHours?: number | null })?.statisticsHours;
          if (statusCalls === 1) return initialStatusGate.promise;
          if (hours === 24) return Promise.reject(new Error("24h stats timeout"));
          return Promise.resolve(SAMPLE_STATUS);
        }
        case "clear_dns_cache":
          return Promise.resolve(SAMPLE_STATUS);
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    // 首次 config 失败而首次 status 仍在途：点击重试触发 refreshAll(false) 应等待在途 status，侧栏不闪“DNS 服务已停止”
    await waitFor(() => expect(configCalls).toBe(1));
    const retryPromise = appApi!.refreshAll(false);
    await waitFor(() => expect(configCalls).toBe(2));
    expect(screen.getByText("正在连接…")).toBeTruthy();
    expect(screen.queryByText("DNS 服务已停止")).toBeNull();

    initialStatusGate.resolve(SAMPLE_STATUS);
    await act(async () => {
      await retryPromise;
    });
    expect(await screen.findByText("42")).toBeTruthy();

    // 切换到 24 小时并立即触发清缓存，24 小时补拉失败时不得把默认窗口的 42 标成 24 小时
    act(() => {
      appApi!.setStatisticsHours(24);
    });
    await act(async () => {
      await appApi!.handleClearDnsCache();
    });
    expect(await screen.findByText(/读取所选统计范围的数据失败/)).toBeTruthy();
    expect(screen.queryByText("42")).toBeNull();
  });

  it("特殊跳转互切清理旧预填、查询日志带预填首进仅查一次、隐藏重写框可校验聚焦且客户端洞察按已保存窗口查询", async () => {
    const queryLogArgs: Array<Record<string, unknown>> = [];
    const diagCalls: Array<Record<string, unknown>> = [];
    const insightHours: Array<number | null> = [];
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_config":
          return Promise.resolve({ ...SAMPLE_CONFIG, statistics_retention_hours: 720 });
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "get_query_logs":
          queryLogArgs.push(args as Record<string, unknown>);
          return Promise.resolve({ records: [], total: 0, page: 1, page_size: 50, next_cursor: null });
        case "diagnose_dns":
          diagCalls.push(args as Record<string, unknown>);
          return Promise.resolve(null);
        case "get_client_insights":
          insightHours.push(((args as { hours?: number | null })?.hours ?? null) as number | null);
          return Promise.resolve({ window_hours: 720, total_clients: 0, anonymized: false, clients: [] });
        case "save_config":
          return Promise.reject(new Error("DNS 重写规则格式无效"));
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(appApi?.savedConfig).not.toBeNull());

    // 1. 先触发诊断预填，紧接着改跳带预填的查询日志：仅发 1 次带预填条件的日志查询，且旧诊断预填被清除
    act(() => {
      appApi!.openDiagnosticsFor("demo.invalid");
      appApi!.openQueryLogsFor({ domain: "a.test", search: "123", filter: "blocked" });
    });

    await waitFor(() => expect(queryLogArgs).toHaveLength(1));
    expect(queryLogArgs[0]?.domain).toBe("a.test");
    expect(queryLogArgs[0]?.search).toBe("123");
    expect(queryLogArgs[0]?.filter).toBe("blocked");

    // 随后普通进入诊断页，不得再自动诊断已放弃的 demo.invalid
    fireEvent.click(screen.getByRole("button", { name: "诊断与安全" }));
    await screen.findByText("全链路 DNS 诊断器");
    expect(diagCalls).toHaveLength(0);

    // 2. 修改草稿统计保留期为 24（未保存），进入客户端页应仍按已保存的 720h 查询洞察
    act(() => {
      appApi!.updateConfig((prev) => ({ ...prev, statistics_retention_hours: 24 }));
    });
    fireEvent.click(screen.getByRole("button", { name: "客户端与策略" }));
    await waitFor(() => expect(insightHours).toEqual([720]));

    // 3. 后端返回 DNS 重写格式错误时自动展开原始文本编辑器并聚焦 #dns_rewrites
    await act(async () => {
      expect(await appApi!.saveConfig()).toBe(false);
    });
    const rewriteTextarea = await screen.findByLabelText("DNS 重写原始配置");
    await waitFor(() => expect(document.activeElement).toBe(rewriteTextarea));
  });

  it("更新的健康快照优先于旧系统 DNS 状态，且后台慢探测不会被轮询序号淘汰", async () => {
    let winDnsCalls = 0;
    let healthCalls = 0;
    const slowBackgroundWinDns = deferred<unknown>();
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_config":
          return Promise.resolve(SAMPLE_CONFIG);
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "get_windows_service_status":
          return Promise.resolve({
            state: "running",
            installed: true,
            running: true,
            ready: true,
            ipcReady: true,
            expectedVersion: "0.3.2",
            serviceVersion: "0.3.2",
            needsRepair: false,
            diagnostic: null,
          });
        case "get_protection_health":
          healthCalls += 1;
          return Promise.resolve({
            ...SAMPLE_HEALTH,
            observed_at: 1700000000 + healthCalls * 10,
            system_dns_managed: healthCalls > 1,
            system_dns_in_effect: healthCalls > 1,
          });
        case "get_windows_system_dns_status":
          winDnsCalls += 1;
          if (winDnsCalls === 1) {
            return Promise.resolve({
              managed: false,
              inEffect: false,
              adapters: [],
              activeAdapters: [],
              backupAdapters: [],
              restoreIpv4Automatic: false,
            });
          }
          if (winDnsCalls === 2) {
            return Promise.reject(new Error("transient probe error"));
          }
          return slowBackgroundWinDns.promise;
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    expect(await screen.findByText("未接管")).toBeTruthy();

    // 第二次刷新：health 已更新为 system_dns_in_effect=true，而独立 Windows DNS 探测暂时失败
    await act(async () => {
      await appApi!.refreshPlatformAndHealth(false);
    });
    expect(await screen.findByText("已接管")).toBeTruthy();
    expect(screen.queryByText("未接管")).toBeNull();

    // 连续多次后台轮询复用同一在途慢探测，不会淘汰慢响应
    let bg1!: Promise<void>;
    let bg2!: Promise<void>;
    act(() => {
      bg1 = appApi!.refreshPlatformAndHealth(true);
      bg2 = appApi!.refreshPlatformAndHealth(true);
    });
    await waitFor(() => expect(winDnsCalls).toBe(3));
    slowBackgroundWinDns.resolve({
      managed: true,
      inEffect: true,
      adapters: ["Wi-Fi"],
      activeAdapters: [],
      backupAdapters: [],
      restoreIpv4Automatic: true,
    });
    await act(async () => {
      await Promise.all([bg1, bg2]);
    });
    expect(winDnsCalls).toBe(3);
    expect(await screen.findByText("已接管：Wi-Fi")).toBeTruthy();
  });

  it("旧停止任务的 finally 不释放新启动任务的互斥锁，且停止回读期间用户新勾选的 enabled 不会被覆盖", async () => {
    const delayedStopSync = deferred<typeof SAMPLE_CONFIG>();
    const startDnsGate = deferred<typeof SAMPLE_STATUS>();
    let getConfigCalls = 0;
    let saveConfigCalls = 0;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_config":
          getConfigCalls += 1;
          return getConfigCalls === 1
            ? Promise.resolve({ ...SAMPLE_CONFIG, enabled: true })
            : getConfigCalls === 2
              ? delayedStopSync.promise
              : Promise.resolve({ ...SAMPLE_CONFIG, enabled: true });
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "stop_dns":
          return Promise.resolve({ ...SAMPLE_STATUS, running: false });
        case "start_dns":
          return startDnsGate.promise;
        case "save_config":
          saveConfigCalls += 1;
          return Promise.resolve(SAMPLE_STATUS);
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(appApi?.savedConfig?.enabled).toBe(true));

    // 1. 停止 DNS：stop_dns 返回后进入延迟的 get_config 回读
    let stopPromise!: Promise<void>;
    act(() => {
      stopPromise = appApi!.handleStopDns();
    });
    await waitFor(() => expect(getConfigCalls).toBe(2));
    expect(appApi!.savedConfig?.enabled).toBe(false);

    // 2. 回读仍在等待时用户发起新的启动 DNS（start_dns 在途）
    let startPromise!: Promise<void>;
    act(() => {
      startPromise = appApi!.handleStartDns();
    });
    expect(appApi!.configMutationBusy).toBe(true);
    expect(appApi!.busyAction).toBe(true);

    // 3. 旧停止任务的 get_config 此时返回并走完 finally，不得误释新启动任务的锁与 busyAction
    delayedStopSync.resolve({ ...SAMPLE_CONFIG, enabled: false });
    await act(async () => {
      await stopPromise;
    });
    expect(appApi!.configMutationBusy).toBe(true);
    expect(appApi!.busyAction).toBe(true);

    // 此时保存配置应被互斥拦截，防止用旧 enabled=false 覆盖刚启动的服务
    await act(async () => {
      expect(await appApi!.saveConfig()).toBe(false);
    });
    expect(saveConfigCalls).toBe(0);

    // 4. 放行 start_dns 后锁正常释放，再测停止回读期间用户新编辑 enabled 不会被覆盖
    startDnsGate.resolve({ ...SAMPLE_STATUS, running: true });
    await act(async () => {
      await startPromise;
    });
    expect(appApi!.configMutationBusy).toBe(false);
    expect(appApi!.busyAction).toBe(false);

    const secondStopSync = deferred<typeof SAMPLE_CONFIG>();
    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_config":
          return secondStopSync.promise;
        case "stop_dns":
          return Promise.resolve({ ...SAMPLE_STATUS, running: false });
        case "get_protection_health":
          return Promise.resolve({ ...SAMPLE_HEALTH, dns_running: false });
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_status":
          return Promise.resolve({ ...SAMPLE_STATUS, running: false });
        default:
          return Promise.resolve(null);
      }
    });

    let stop2!: Promise<void>;
    act(() => {
      stop2 = appApi!.handleStopDns();
    });
    await waitFor(() => expect(appApi?.savedConfig?.enabled).toBe(false));
    // 用户在停止回读在途期间手动重新勾选 enabled=true
    act(() => {
      appApi!.updateConfig((prev) => ({ ...prev, enabled: true }));
    });
    expect(appApi!.configDirty).toBe(true);

    secondStopSync.resolve({ ...SAMPLE_CONFIG, enabled: false });
    await act(async () => {
      await stop2;
    });
    expect(appApi!.config?.enabled).toBe(true);
    expect(appApi!.configDirty).toBe(true);
  });

  it("查询日志快捷规则和 Linux 恢复系统 DNS 期间阻止并发全量保存，避免覆盖服务端配置", async () => {
    const ruleGate = deferred<unknown>();
    const restoreSyncGate = deferred<typeof SAMPLE_CONFIG>();
    let saveCalls = 0;
    let configCalls = 0;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve({ ...SAMPLE_PLATFORM, os: "linux" });
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_config":
          configCalls += 1;
          return configCalls === 1
            ? Promise.resolve({ ...SAMPLE_CONFIG, enabled: true })
            : restoreSyncGate.promise;
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "apply_query_log_rule":
          return ruleGate.promise;
        case "restore_linux_system_dns":
          return Promise.resolve({
            supported: true,
            desired: false,
            effective: false,
            pending: false,
            conflict: false,
            message: "ok",
            resolvConfTarget: null,
            resolvedActive: true,
          });
        case "save_config":
          saveCalls += 1;
          return Promise.resolve(SAMPLE_STATUS);
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(appApi?.savedConfig).not.toBeNull());
    act(() => {
      appApi!.updateConfig((prev) => ({ ...prev, listen_port: 5353 }));
    });

    // 1. 快捷规则写操作在途时，Ctrl+S 与 saveConfig 必须被互斥拦截
    let rulePromise!: Promise<unknown>;
    act(() => {
      rulePromise = appApi!.applyQueryLogRuleAction("ads.test", "block");
    });
    expect(appApi!.configMutationBusy).toBe(true);
    await act(async () => {
      expect(await appApi!.saveConfig()).toBe(false);
    });
    expect(saveCalls).toBe(0);

    ruleGate.resolve({
      status: SAMPLE_STATUS,
      config: { ...SAMPLE_CONFIG, blacklist: "||ads.test^" },
      changed: true,
      message: "ok",
    });
    await act(async () => {
      await rulePromise;
    });
    expect(appApi!.configMutationBusy).toBe(false);
    expect(appApi!.config?.blacklist).toContain("ads.test");

    // 2. Linux 恢复系统 DNS 在权威字段回读完成前保持互斥，阻止提交旧 enabled=true
    let restorePromise!: Promise<unknown>;
    act(() => {
      restorePromise = appApi!.restoreLinuxSystemDnsAction();
    });
    await waitFor(() => expect(configCalls).toBe(2));
    expect(appApi!.configMutationBusy).toBe(true);
    await act(async () => {
      expect(await appApi!.saveConfig()).toBe(false);
    });
    expect(saveCalls).toBe(0);

    restoreSyncGate.resolve({ ...SAMPLE_CONFIG, enabled: false });
    await act(async () => {
      await restorePromise;
    });
    expect(appApi!.configMutationBusy).toBe(false);
    expect(appApi!.savedConfig?.enabled).toBe(false);
  });

  it("多页日志导出随会话失效立即中止且登录前中止在途旧注销以防 Set-Cookie 清除新会话", async () => {
    // 1. 多页导出在第一页返回时会话失效：绝不拉取第二页
    const page1Gate = deferred<{
      records: [];
      total: number;
      page: number;
      page_size: number;
      next_cursor: string | null;
    }>();
    const exportController = new AbortController();
    let sessionValid = true;
    const loadedPages: number[] = [];

    const exportPromise = collectQueryLogExportRecords(
      DEFAULT_QUERY_LOG_QUERY,
      async (req) => {
        loadedPages.push(req.page);
        return page1Gate.promise;
      },
      undefined,
      {
        signal: exportController.signal,
        isSessionValid: () => sessionValid,
      },
    );

    sessionValid = false;
    exportController.abort();
    page1Gate.resolve({ records: [], total: 400, page: 1, page_size: 200, next_cursor: "cursor-2" });
    await expect(exportPromise).rejects.toThrow(/AbortError|中止/);
    expect(loadedPages).toEqual([1]);

    // 2. 在途旧注销请求的 signal 在重新登录前即被中止，阻止迟到 Set-Cookie(Max-Age=0) 删除新会话 Cookie
    delete (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    let logoutSignal: AbortSignal | undefined;
    let logoutAbortedBeforeLogin = false;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/api/v1/admin/auth/logout")) {
        logoutSignal = init?.signal ?? undefined;
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new DOMException("Aborted", "AbortError"));
          });
        });
      }
      if (url.endsWith("/api/v1/admin/auth/login")) {
        logoutAbortedBeforeLogin = Boolean(logoutSignal?.aborted);
        return Promise.resolve(
          new Response(JSON.stringify({ ok: true }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response("{}", { status: 200 }));
    });
    try {
      const pendingLogout = logoutWebAdmin().catch(() => {});
      await loginWebAdmin("Secret123!");
      await pendingLogout;
      expect(logoutAbortedBeforeLogin).toBe(true);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("后端日志统计聚合失败不误标窗口、健康轮询复用且同秒逆序不回退、同 ID 跨页聚焦不误消费且配置迟到不重查日志", async () => {
    const configGate = deferred<typeof SAMPLE_CONFIG>();
    const healthGate1 = deferred<typeof SAMPLE_HEALTH>();
    const healthGate2 = deferred<typeof SAMPLE_HEALTH>();
    let healthCalls = 0;
    let queryLogCalls = 0;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_config":
          return configGate.promise;
        case "get_windows_service_status":
          return Promise.resolve({
            state: "running",
            installed: true,
            running: true,
            ready: true,
            ipcReady: true,
            expectedVersion: "0.3.2",
            serviceVersion: "0.3.2",
            needsRepair: false,
            diagnostic: null,
          });
        case "get_windows_system_dns_status":
          return Promise.resolve({
            managed: true,
            inEffect: true,
            adapters: ["以太网"],
            activeAdapters: [],
            backupAdapters: [],
            restoreIpv4Automatic: true,
          });
        case "get_protection_health":
          healthCalls += 1;
          if (healthCalls === 1) return healthGate1.promise;
          if (healthCalls === 2) return healthGate2.promise;
          return Promise.resolve({
            ...SAMPLE_HEALTH,
            observed_at: 1700000050,
            system_dns_observed: false,
            system_dns_in_effect: false,
            last_error: "probe failed",
          });
        case "get_status": {
          const hours = (args as { statisticsHours?: number | null })?.statisticsHours;
          if (hours === 24) {
            return Promise.resolve({
              ...SAMPLE_STATUS,
              log_stats_window_hours: null,
              log_stats_error: "sqlite busy",
            });
          }
          return Promise.resolve({ ...SAMPLE_STATUS, log_stats_window_hours: 720, log_stats_error: null });
        }
        case "get_query_logs":
          queryLogCalls += 1;
          return Promise.resolve({ records: [], total: 0, page: 1, page_size: 50, next_cursor: null });
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    // 1. 连续后台轮询复用在途健康请求（总计仍仅 1 次）
    await waitFor(() => expect(healthCalls).toBe(1));
    act(() => {
      void appApi!.refreshPlatformAndHealth(true);
      void appApi!.refreshPlatformAndHealth(true);
    });
    expect(healthCalls).toBe(1);

    // 前台发起第二次健康请求（同秒 observed_at=1700000010），第二次先返回 dns_running=false，第一次迟到返回 dns_running=true 不得回退
    let fgHealth!: Promise<void>;
    act(() => {
      fgHealth = appApi!.refreshPlatformAndHealth(false);
    });
    await waitFor(() => expect(healthCalls).toBe(2));
    healthGate2.resolve({
      ...SAMPLE_HEALTH,
      observed_at: 1700000010,
      dns_running: false,
      system_dns_observed: true,
      system_dns_in_effect: true,
    });
    await act(async () => {
      await fgHealth;
    });
    expect(appApi!.health?.dns_running).toBe(false);

    healthGate1.resolve({
      ...SAMPLE_HEALTH,
      observed_at: 1700000010,
      dns_running: true,
      system_dns_observed: true,
      system_dns_in_effect: true,
    });
    await act(async () => {
      await Promise.resolve();
    });
    expect(appApi!.health?.dns_running).toBe(false);

    // 2. 第三次健康返回 system_dns_observed=false 时，不得覆盖已知的“已接管”状态
    await act(async () => {
      await appApi!.refreshPlatformAndHealth(false);
    });
    expect(screen.getByText("已接管：以太网")).toBeTruthy();

    // 3. 后端聚合失败返回 log_stats_error 时，不得将内存计数 42 标成 24 小时
    act(() => {
      appApi!.setStatisticsHours(24);
    });
    expect(await screen.findByText(/sqlite busy/)).toBeTruthy();
    expect(screen.queryByText("42")).toBeNull();

    // 4. 配置迟到返回（client_names 为空）时，查询日志不重复查询
    fireEvent.click(screen.getByRole("button", { name: "查询日志" }));
    await waitFor(() => expect(queryLogCalls).toBe(1));
    configGate.resolve({ ...SAMPLE_CONFIG, filter_proxy_mode: "custom", filter_proxy_url: "invalid-url" });
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30));
    });
    expect(queryLogCalls).toBe(1);

    // 5. 在同样包含 #filter_proxy_url 的诊断安全页保存无效代理：焦点必须落到过滤页而非旧页面
    fireEvent.click(screen.getByRole("button", { name: "诊断与安全" }));
    fireEvent.click(await screen.findByRole("tab", { name: /安全防护与事件/ }));
    expect(await screen.findByLabelText("自定义代理地址")).toBeTruthy();

    await act(async () => {
      expect(await appApi!.saveConfig()).toBe(false);
    });
    await screen.findByRole("heading", { name: "过滤与重写" });
    const filteringProxyInput = await screen.findByLabelText("自定义代理地址");
    await waitFor(() => expect(document.activeElement).toBe(filteringProxyInput));
  });

  it("手动更新清单接入写锁、Linux 恢复不受 filters 同步淘汰、回读失败阻断保存并保留新编辑端口", async () => {
    const ruleGate = deferred<unknown>();
    const restoreGetConfigGate = deferred<typeof SAMPLE_CONFIG>();
    let updateFilterCalls = 0;
    let saveCalls = 0;
    let getConfigCalls = 0;
    let failNextConfig = false;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve({ ...SAMPLE_PLATFORM, os: "linux" });
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_config":
          getConfigCalls += 1;
          if (failNextConfig) {
            failNextConfig = false;
            return Promise.reject(new Error("get_config timeout"));
          }
          if (getConfigCalls === 1) {
            return Promise.resolve({ ...SAMPLE_CONFIG, enabled: true, listen_port: 53 });
          }
          if (getConfigCalls === 2) {
            return restoreGetConfigGate.promise;
          }
          // 第 3 次为并发 filters 同步，先于 restoreGetConfigGate 返回
          return Promise.resolve({ ...SAMPLE_CONFIG, enabled: true, listen_port: 53 });
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "apply_query_log_rule":
          return ruleGate.promise;
        case "prepare_filter_update":
          return Promise.resolve("test-ticket");
        case "update_filters":
          updateFilterCalls += 1;
          return Promise.resolve({ status: SAMPLE_STATUS, config_committed: true, updated: 1, failed: 0, cancelled: 0, message: "ok" });
        case "restore_linux_system_dns":
          return Promise.resolve({
            supported: true,
            desired: false,
            effective: false,
            pending: false,
            conflict: false,
            message: "ok",
            resolvConfTarget: null,
            resolvedActive: true,
          });
        case "save_config":
          saveCalls += 1;
          return Promise.resolve(SAMPLE_STATUS);
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(appApi?.savedConfig).not.toBeNull());

    // 1. 快捷规则持锁期间，手动更新清单被阻止，Ctrl+S 也拦截默认保存行为
    act(() => {
      appApi!.updateConfig((prev) => ({ ...prev, listen_port: 5432 }));
    });
    let rulePromise!: Promise<unknown>;
    act(() => {
      rulePromise = appApi!.applyQueryLogRuleAction("ads.test", "block");
    });
    const ctrlSEvent = new KeyboardEvent("keydown", { key: "s", ctrlKey: true, cancelable: true });
    window.dispatchEvent(ctrlSEvent);
    expect(ctrlSEvent.defaultPrevented).toBe(true);
    await act(async () => {
      expect(await appApi!.runManualFilterUpdateAction()).toBeNull();
    });
    expect(updateFilterCalls).toBe(0);

    ruleGate.resolve({
      status: SAMPLE_STATUS,
      config: { ...SAMPLE_CONFIG, blacklist: "||ads.test^" },
      changed: true,
      message: "ok",
    });
    await act(async () => {
      await rulePromise;
    });

    // 2. Linux 恢复期间并发触发 filters 同步先返回：不淘汰 enabled/listen_port 回读，且保留用户草稿端口 5432
    let restorePromise!: Promise<unknown>;
    act(() => {
      restorePromise = appApi!.restoreLinuxSystemDnsAction();
    });
    await waitFor(() => expect(getConfigCalls).toBe(2));
    await act(async () => {
      expect(await appApi!.syncAuthoritativeConfigFields(["filters"])).toBe("applied");
    });
    restoreGetConfigGate.resolve({ ...SAMPLE_CONFIG, enabled: false, listen_port: 53 });
    await act(async () => {
      await restorePromise;
    });
    expect(appApi!.savedConfig?.enabled).toBe(false);
    expect(appApi!.config?.listen_port).toBe(5432);
    expect(appApi!.configSyncRequired).toBe(false);

    // 3. Linux 恢复后回读 get_config 失败：标记 configSyncRequired 并阻断普通保存，重新同步后恢复
    failNextConfig = true;
    await act(async () => {
      await appApi!.restoreLinuxSystemDnsAction();
    });
    expect(appApi!.configSyncRequired).toBe(true);
    await act(async () => {
      expect(await appApi!.saveConfig()).toBe(false);
    });
    expect(saveCalls).toBe(0);

    await act(async () => {
      await appApi!.refreshAll(false);
    });
    expect(appApi!.configSyncRequired).toBe(false);
  });

  it("写操作统计聚合失败不误显运行计数、保留期截断显示实际值、连续健康失效不冲掉待恢复态且新健康覆盖旧服务就绪态", async () => {
    let healthRound = 0;
    let winSvcRound = 0;
    let winDnsRound = 0;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_config":
          return Promise.resolve({ ...SAMPLE_CONFIG, statistics_retention_hours: 24 });
        case "get_windows_service_status":
          winSvcRound += 1;
          if (winSvcRound >= 4) {
            return Promise.reject(new Error("service query unavailable"));
          }
          return Promise.resolve({
            state: "running",
            installed: true,
            running: true,
            ready: true,
            ipcReady: true,
            expectedVersion: "0.3.2",
            serviceVersion: "0.3.2",
            needsRepair: false,
            diagnostic: null,
          });
        case "get_windows_system_dns_status":
          winDnsRound += 1;
          if (winDnsRound === 1) {
            return Promise.resolve({
              managed: false,
              inEffect: false,
              adapters: [],
              activeAdapters: [],
              backupAdapters: [],
              restoreIpv4Automatic: false,
            });
          }
          return Promise.reject(new Error("dns probe unavailable"));
        case "get_protection_health":
          healthRound += 1;
          if (healthRound === 1) {
            return Promise.resolve({
              ...SAMPLE_HEALTH,
              observed_at: 1700000100,
              system_dns_observed: true,
              system_dns_managed: false,
              system_dns_in_effect: false,
              system_dns_pending: false,
            });
          }
          if (healthRound === 2) {
            return Promise.resolve({
              ...SAMPLE_HEALTH,
              observed_at: 1700000110,
              system_dns_observed: true,
              system_dns_managed: false,
              system_dns_in_effect: false,
              system_dns_pending: true,
            });
          }
          if (healthRound === 3) {
            return Promise.resolve({
              ...SAMPLE_HEALTH,
              observed_at: 1700000120,
              system_dns_observed: false,
              system_dns_managed: false,
              system_dns_in_effect: false,
              system_dns_pending: false,
              last_error: "probe failed",
            });
          }
          return Promise.resolve({
            ...SAMPLE_HEALTH,
            observed_at: 1700000130,
            service_installed: false,
            service_running: false,
            service_ready: false,
            dns_running: false,
            system_dns_observed: false,
          });
        case "get_status": {
          const hours = (args as { statisticsHours?: number | null })?.statisticsHours;
          if (hours === 168) {
            // 保留期 24h，后端截断后返回 24h 窗口的 26 次查询
            return Promise.resolve({
              ...SAMPLE_STATUS,
              stats: { ...SAMPLE_STATUS.stats, queries: 26 },
              log_stats_window_hours: 24,
              log_stats_error: null,
            });
          }
          return Promise.resolve({
            ...SAMPLE_STATUS,
            stats: { ...SAMPLE_STATUS.stats, queries: 26 },
            log_stats_window_hours: 24,
            log_stats_error: null,
          });
        }
        case "clear_dns_cache":
          return Promise.resolve({
            ...SAMPLE_STATUS,
            stats: { ...SAMPLE_STATUS.stats, queries: 98765 },
            log_stats_window_hours: null,
            log_stats_error: "disk I/O error",
          });
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    expect(await screen.findByText("26")).toBeTruthy();
    expect(screen.getByText("未接管")).toBeTruthy();

    // 1. 保留期 24h 下选择 168h（7天）：展示实际聚合值 26 及截断说明，不显示假 0
    act(() => {
      appApi!.setStatisticsHours(168);
    });
    expect(await screen.findByText(/当前统计保留期为 24 小时/)).toBeTruthy();
    expect(screen.getByText("26")).toBeTruthy();

    // 2. 切回默认窗口后清缓存返回 log_stats_error：不得显示运行期内存计数 98,765
    act(() => {
      appApi!.setStatisticsHours(undefined);
    });
    await act(async () => {
      await appApi!.handleClearDnsCache();
    });
    expect(await screen.findByText(/disk I\/O error/)).toBeTruthy();
    expect(screen.queryByText("98,765")).toBeNull();

    // 3. 第 2 轮健康有效报告 pending=true -> 第 3 轮健康探测失败 observed=false：仍保持“待恢复接管”不回退“未接管”
    await act(async () => {
      await appApi!.refreshPlatformAndHealth(false);
    });
    expect(await screen.findByText("待恢复接管")).toBeTruthy();
    await act(async () => {
      await appApi!.refreshPlatformAndHealth(false);
    });
    expect(screen.getByText("待恢复接管")).toBeTruthy();
    expect(screen.queryByText("未接管")).toBeNull();

    // 4. 第 4 轮更新的健康事件报告服务已卸载：立即压过旧的 windowsService 就绪快照
    await act(async () => {
      await appApi!.refreshPlatformAndHealth(false);
    });
    expect(await screen.findByText("未安装")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "启动 DNS" })).toBeNull();
  });

  it("重复触发注销复用在途请求不互相中止，跨标签页登录事件中止旧标签页在途注销", async () => {
    delete (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    const logoutGate = deferred<Response>();
    let fetchCalls = 0;
    let capturedSignal: AbortSignal | undefined;

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((_input, init) => {
      fetchCalls += 1;
      capturedSignal = init?.signal ?? undefined;
      return new Promise<Response>((resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(new DOMException("Aborted", "AbortError"));
        });
        void logoutGate.promise.then(resolve, reject);
      });
    });

    try {
      const p1 = logoutWebAdmin();
      const p2 = logoutWebAdmin();
      expect(fetchCalls).toBe(1);
      expect(capturedSignal?.aborted).toBe(false);

      // 模拟同源另一标签页完成登录广播 storage 事件，立即中止本页在途注销
      window.dispatchEvent(
        new StorageEvent("storage", {
          key: "dnsblackhole_web_auth_login_nonce",
          newValue: "tab-b-login",
        }),
      );
      expect(capturedSignal?.aborted).toBe(true);
      await expect(p1).rejects.toThrow(/Aborted|AbortError/);
      await expect(p2).rejects.toThrow(/Aborted|AbortError/);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("H1+H2：Linux 恢复回读失败后重同步按字段合并 enabled=false，且前后并发普通刷新无法干扰事务或错误解除同步保护", async () => {
    const linuxPlatform: PlatformInfo = {
      ...SAMPLE_PLATFORM,
      os: "linux",
      capabilities: { ...SAMPLE_PLATFORM.capabilities, background_service: false },
    };
    const submittedConfigs: AppConfig[] = [];
    const staleRefreshBeforeRestoreGate = deferred<AppConfig>();
    const restoreReadbackGate = deferred<AppConfig>();
    let refreshSeqA = false;
    let restorePhase = 0;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(linuxPlatform);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_linux_system_dns_status":
          return Promise.resolve({
            supported: true,
            desired: true,
            effective: true,
            pending: false,
            conflict: false,
            message: "ok",
            resolvConfTarget: null,
            resolvedActive: true,
          });
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "get_config": {
          if (refreshSeqA) {
            refreshSeqA = false;
            return staleRefreshBeforeRestoreGate.promise;
          }
          if (restorePhase === 1) {
            restorePhase = 2;
            return Promise.reject(new Error("readback failed"));
          }
          if (restorePhase === 2) {
            return Promise.resolve({ ...SAMPLE_CONFIG, enabled: false, listen_port: 5353 });
          }
          if (restorePhase === 3) {
            // 时序 B：先触发恢复回读（挂起），期间普通刷新先返回 enabled=false
            restorePhase = 4;
            return restoreReadbackGate.promise;
          }
          if (restorePhase === 4) {
            return Promise.resolve({ ...SAMPLE_CONFIG, enabled: false, listen_port: 5353 });
          }
          return Promise.resolve({ ...SAMPLE_CONFIG, enabled: true, listen_port: 53, use_filters: true });
        }
        case "restore_linux_system_dns":
          return Promise.resolve({
            supported: true,
            desired: false,
            effective: false,
            pending: false,
            conflict: false,
            message: "restored",
            resolvConfTarget: null,
            resolvedActive: true,
          });
        case "save_config":
          submittedConfigs.push(structuredClone((args as { config: AppConfig }).config));
          return Promise.resolve(SAMPLE_STATUS);
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(appApi?.savedConfig?.enabled).toBe(true));

    // 用户仅改动无关字段 use_filters，产生草稿
    act(() => {
      appApi!.updateConfig((prev) => ({ ...prev, use_filters: false }));
    });
    expect(appApi!.configDirty).toBe(true);

    // 时序 A：先发起普通刷新挂起 -> 执行 Linux 恢复且回读失败 -> 旧普通刷新迟到返回
    refreshSeqA = true;
    let staleRefreshPromise!: Promise<void>;
    act(() => {
      staleRefreshPromise = appApi!.refreshAll(false);
    });

    restorePhase = 1;
    await act(async () => {
      await appApi!.restoreLinuxSystemDnsAction();
    });
    expect(appApi!.configSyncRequired).toBe(true);

    // 旧刷新返回旧的 enabled=true：绝不能解除 configSyncRequired 或覆盖状态
    staleRefreshBeforeRestoreGate.resolve({ ...SAMPLE_CONFIG, enabled: true, listen_port: 53, use_filters: true });
    await act(async () => {
      await staleRefreshPromise;
    });
    expect(appApi!.configSyncRequired).toBe(true);

    // H1：用户主动点击「重新同步配置」成功，enabled=false 必须合并进草稿与基线，仅保留 use_filters=false
    await act(async () => {
      await appApi!.refreshAll(false);
    });
    expect(appApi!.configSyncRequired).toBe(false);
    expect(appApi!.savedConfig?.enabled).toBe(false);
    expect(appApi!.config?.enabled).toBe(false);
    expect(appApi!.config?.use_filters).toBe(false);

    // 随后保存：实际提交的 config 必须是 enabled=false 且保留 use_filters=false
    await act(async () => {
      expect(await appApi!.saveConfig()).toBe(true);
    });
    expect(submittedConfigs).toHaveLength(1);
    expect(submittedConfigs[0].enabled).toBe(false);
    expect(submittedConfigs[0].use_filters).toBe(false);

    // 时序 B：重新把基线置为 enabled=true 并产生草稿 -> 恢复回读挂起 -> 并发普通刷新先返回 enabled=false -> 恢复回读后返回
    act(() => {
      appApi!.replaceAuthoritativeConfig({ ...SAMPLE_CONFIG, enabled: true, listen_port: 53, use_filters: true });
      appApi!.updateConfig((prev) => ({ ...prev, use_filters: false }));
    });
    restorePhase = 3;
    let restoreSeqB!: Promise<unknown>;
    act(() => {
      restoreSeqB = appApi!.restoreLinuxSystemDnsAction();
    });
    await waitFor(() => expect(restorePhase).toBe(4));

    // 事务期间并发普通刷新先返回，不能污染事务前基线
    await act(async () => {
      await appApi!.refreshAll(false);
    });
    expect(appApi!.savedConfig?.enabled).toBe(true);

    restoreReadbackGate.resolve({ ...SAMPLE_CONFIG, enabled: false, listen_port: 5353, use_filters: true });
    await act(async () => {
      await restoreSeqB;
    });
    expect(appApi!.savedConfig?.enabled).toBe(false);
    expect(appApi!.config?.enabled).toBe(false);
    expect(appApi!.config?.use_filters).toBe(false);
  });

  it("M1+M2：手动更新清单后草稿保留最新规则元数据与在途新编辑；Linux 接管期间不覆盖新端口且回读失败会锁定保存", async () => {
    const linuxPlatform: PlatformInfo = {
      ...SAMPLE_PLATFORM,
      os: "linux",
      capabilities: { ...SAMPLE_PLATFORM.capabilities, background_service: false },
    };
    const baseFilter: FilterSubscription = {
      id: "easylist",
      name: "EasyList",
      url: "https://filters.example/easylist.txt",
      enabled: false,
      rule_count: 0,
      block_rule_count: 0,
      allow_rule_count: 0,
      ignored_rule_count: 0,
      ignored_comment_count: 0,
      ignored_regex_count: 0,
      ignored_unsupported_count: 0,
      ignored_invalid_count: 0,
      last_updated: null,
      last_error: null,
    };
    const updatedFilter: FilterSubscription = {
      ...baseFilter,
      enabled: true,
      rule_count: 123,
      block_rule_count: 120,
      allow_rule_count: 3,
      last_updated: 1735360000,
      last_error: null,
    };

    const filterUpdateGate = deferred<FilterUpdateResult>();
    const takeoverGate = deferred<{
      supported: boolean;
      desired: boolean;
      effective: boolean;
      pending: boolean;
      conflict: boolean;
      message: string;
      resolvConfTarget: string | null;
      resolvedActive: boolean;
    }>();
    const savedPayloads: AppConfig[] = [];
    let phase: "initial" | "after_filter_update" | "after_takeover" | "takeover_readback_fail" = "initial";
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(linuxPlatform);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_linux_system_dns_status":
          return Promise.resolve({
            supported: true,
            desired: false,
            effective: false,
            pending: false,
            conflict: false,
            message: "ok",
            resolvConfTarget: null,
            resolvedActive: true,
          });
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "get_config":
          if (phase === "after_filter_update") {
            return Promise.resolve({
              ...SAMPLE_CONFIG,
              use_filters: false,
              filters: [updatedFilter],
            });
          }
          if (phase === "after_takeover") {
            return Promise.resolve({
              ...SAMPLE_CONFIG,
              enabled: true,
              listen_port: 53,
              filters: [updatedFilter],
            });
          }
          if (phase === "takeover_readback_fail") {
            return Promise.reject(new Error("takeover readback failed"));
          }
          return Promise.resolve({
            ...SAMPLE_CONFIG,
            use_filters: true,
            listen_port: 5353,
            filters: [baseFilter],
          });
        case "prepare_filter_update":
          return Promise.resolve("test-ticket");
        case "update_filters":
          phase = "after_filter_update";
          return filterUpdateGate.promise;
        case "take_over_linux_system_dns":
          return takeoverGate.promise;
        case "save_config":
          savedPayloads.push(structuredClone((args as { config: AppConfig }).config));
          return Promise.resolve(SAMPLE_STATUS);
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(appApi?.savedConfig?.filters).toHaveLength(1));

    // M1：用户启用订阅并关闭 use_filters，点击手动更新；更新在途时又把 use_filters 改回旧基线 true
    act(() => {
      appApi!.updateConfig((prev) => ({
        ...prev,
        use_filters: false,
        filters: prev.filters.map((f) => ({ ...f, enabled: true })),
      }));
    });
    let updatePromise!: Promise<unknown>;
    act(() => {
      updatePromise = appApi!.runManualFilterUpdateAction(["easylist"]);
    });
    // 更新在途期间用户把 use_filters 改回旧基线 true（虽然等于旧基线，但相对本次提交 false 是新编辑）
    act(() => {
      appApi!.updateConfig((prev) => ({ ...prev, use_filters: true }));
    });
    filterUpdateGate.resolve({
      config_committed: true,
      status: SAMPLE_STATUS,
      updated: 1,
      failed: 0,
      cancelled: 0,
      message: "ok",
    });
    await act(async () => {
      await updatePromise;
    });

    expect(appApi!.savedConfig?.filters[0].rule_count).toBe(123);
    expect(appApi!.config?.filters[0].rule_count).toBe(123);
    expect(appApi!.config?.filters[0].last_updated).toBe(1735360000);
    // 在途改回 true 的新编辑必须被保留，而不是被吞掉
    expect(appApi!.savedConfig?.use_filters).toBe(false);
    expect(appApi!.config?.use_filters).toBe(true);
    expect(appApi!.configDirty).toBe(true);

    // 再次保存时携带的一定是最新的 rule_count=123 与 last_updated，不会覆盖回 0
    await act(async () => {
      expect(await appApi!.saveConfig()).toBe(true);
    });
    expect(savedPayloads[0].filters[0].rule_count).toBe(123);
    expect(savedPayloads[0].filters[0].last_updated).toBe(1735360000);

    // M2：Linux 接管在途期间用户输入新端口 5432，接管成功后不静默覆盖用户输入
    act(() => {
      appApi!.replaceAuthoritativeConfig({
        ...SAMPLE_CONFIG,
        enabled: false,
        listen_port: 5353,
        filters: [updatedFilter],
      });
    });
    phase = "after_takeover";
    let takeoverPromise!: Promise<unknown>;
    act(() => {
      takeoverPromise = appApi!.takeOverLinuxSystemDnsAction();
    });
    act(() => {
      appApi!.updateConfig((prev) => ({ ...prev, listen_port: 5432 }));
    });
    takeoverGate.resolve({
      supported: true,
      desired: true,
      effective: true,
      pending: false,
      conflict: false,
      message: "effective",
      resolvConfTarget: null,
      resolvedActive: true,
    });
    await act(async () => {
      await takeoverPromise;
    });
    expect(appApi!.savedConfig?.listen_port).toBe(53);
    expect(appApi!.config?.listen_port).toBe(5432);
    expect(appApi!.configDirty).toBe(true);

    // M2：接管返回 effective=true 但回读 get_config 失败时，同样必须进入 configSyncRequired
    phase = "takeover_readback_fail";
    await act(async () => {
      await appApi!.takeOverLinuxSystemDnsAction();
    });
    expect(appApi!.configSyncRequired).toBe(true);
  });

  it("M4：统计开关关闭再重新开启后指定窗口补拉超时，不得把运行期计数错显为 24 小时数据", async () => {
    let statsEnabledOnServer = true;
    let fail24hAfterReenable = false;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_windows_service_status":
          return Promise.resolve({
            state: "running",
            installed: true,
            running: true,
            ready: true,
            ipcReady: true,
            expectedVersion: "0.3.2",
            serviceVersion: "0.3.2",
            needsRepair: false,
            diagnostic: null,
          });
        case "get_windows_system_dns_status":
          return Promise.resolve({
            managed: false,
            inEffect: false,
            adapters: [],
            activeAdapters: [],
            backupAdapters: [],
            restoreIpv4Automatic: false,
          });
        case "get_config":
          return Promise.resolve({ ...SAMPLE_CONFIG, statistics_enabled: statsEnabledOnServer });
        case "save_config": {
          const nextCfg = (args as { config: AppConfig }).config;
          statsEnabledOnServer = nextCfg.statistics_enabled;
          return Promise.resolve({
            ...SAMPLE_STATUS,
            stats: { ...SAMPLE_STATUS.stats, queries: statsEnabledOnServer ? 26 : 7890 },
            log_stats_window_hours: statsEnabledOnServer ? 720 : null,
            log_stats_error: null,
          });
        }
        case "get_status": {
          const hours = (args as { statisticsHours?: number | null })?.statisticsHours;
          if (!statsEnabledOnServer) {
            return Promise.resolve({
              ...SAMPLE_STATUS,
              stats: { ...SAMPLE_STATUS.stats, queries: 7890 },
              log_stats_window_hours: null,
              log_stats_error: null,
            });
          }
          if (hours === 24 && fail24hAfterReenable) {
            return Promise.reject(new Error("24h aggregation timeout"));
          }
          return Promise.resolve({
            ...SAMPLE_STATUS,
            stats: { ...SAMPLE_STATUS.stats, queries: 26 },
            log_stats_window_hours: hours ?? 720,
            log_stats_error: null,
          });
        }
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(appApi?.savedConfig).not.toBeNull());

    // 1. 选择最近 24 小时：显示 26
    act(() => {
      appApi!.setStatisticsHours(24);
    });
    expect(await screen.findByText("26")).toBeTruthy();

    // 2. 关闭统计聚合：展示运行期内存计数 7,890 且提示运行期计数
    await act(async () => {
      expect(await appApi!.saveConfig({ ...SAMPLE_CONFIG, statistics_enabled: false })).toBe(true);
    });
    expect(await screen.findByText("7,890")).toBeTruthy();

    // 3. 重新开启统计聚合，且 24h 补拉超时失败：绝不能把 7,890 错显为 24 小时聚合，必须显示重试提示
    fail24hAfterReenable = true;
    await act(async () => {
      expect(await appApi!.saveConfig({ ...SAMPLE_CONFIG, statistics_enabled: true })).toBe(true);
    });
    expect(await screen.findByText(/24h aggregation timeout/)).toBeTruthy();
    expect(screen.queryByText("7,890")).toBeNull();
    expect(screen.getByRole("button", { name: "重试" })).toBeTruthy();
  });

  it("M5：清单更新准备阶段超过 600ms 尚未进入 running 时，取消按钮保持可见且后续下载仍可取消", async () => {
    vi.useFakeTimers();
    const updateGate = deferred<FilterUpdateResult>();
    let backendRunning = false;
    let taskId: string | undefined;
    let cancelCalls = 0;

    const filterItem: FilterSubscription = {
      id: "easylist",
      name: "EasyList",
      url: "https://filters.example/easylist.txt",
      enabled: true,
      rule_count: 10,
      block_rule_count: 10,
      allow_rule_count: 0,
      ignored_rule_count: 0,
      ignored_comment_count: 0,
      ignored_regex_count: 0,
      ignored_unsupported_count: 0,
      ignored_invalid_count: 0,
      last_updated: 1700000000,
      last_error: null,
    };

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_windows_service_status":
          return Promise.resolve({
            state: "running",
            installed: true,
            running: true,
            ready: true,
            ipcReady: true,
            expectedVersion: "0.3.2",
            serviceVersion: "0.3.2",
            needsRepair: false,
            diagnostic: null,
          });
        case "get_windows_system_dns_status":
          return Promise.resolve({
            managed: false,
            inEffect: false,
            adapters: [],
            activeAdapters: [],
            backupAdapters: [],
            restoreIpv4Automatic: false,
          });
        case "get_config":
          return Promise.resolve({ ...SAMPLE_CONFIG, filters: [filterItem] });
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "get_filter_update_progress":
          return Promise.resolve({
            task_id: backendRunning ? taskId : null,
            running: backendRunning,
            total: 1,
            completed: 0,
            updated: 0,
            failed: 0,
            cancel_requested: false,
          });
        case "prepare_filter_update":
          return Promise.resolve("test-ticket");
        case "update_filters":
          taskId = (args as { taskId: string }).taskId;
          return updateGate.promise;
        case "cancel_filter_update":
          cancelCalls += 1;
          return Promise.resolve({
            task_id: backendRunning ? taskId : null,
            running: backendRunning,
            total: 1,
            completed: 0,
            updated: 0,
            failed: 0,
            cancel_requested: true,
          });
        default:
          return Promise.resolve(null);
      }
    });

    try {
      render(
        <AppProvider>
          <App />
        </AppProvider>,
      );

      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });

      fireEvent.click(screen.getByRole("button", { name: "过滤与重写" }));
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });

      const updateBtn = screen.getByRole("button", { name: "立即更新全部" });
      fireEvent.click(updateBtn);
      expect(screen.getByRole("button", { name: "取消更新" })).toBeTruthy();

      // 准备阶段持续超过 600ms，服务端轮询仍返回 running=false：取消按钮不得提前消失
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1300);
      });
      expect(screen.getByRole("button", { name: "取消更新" })).toBeTruthy();

      // 准备阶段点击取消，随后后端进入 running=true：应继续传递取消意图
      fireEvent.click(screen.getByRole("button", { name: "取消更新" }));
      await act(async () => {
        await Promise.resolve();
      });
      backendRunning = true;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(650);
      });
      expect(cancelCalls).toBeGreaterThanOrEqual(2);

      // 完成更新后取消按钮收起
      backendRunning = false;
      updateGate.resolve({
        config_committed: true,
        status: SAMPLE_STATUS,
        updated: 0,
        failed: 0,
        cancelled: 1,
        message: "cancelled",
      });
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(screen.getByRole("button", { name: "立即更新全部" })).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });

  it("M6+L1：服务状态新鲜度在概览/侧栏/设置页双向一致，且 Windows 新网卡快照重新计算冲突标志", async () => {
    let round = 1;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_config":
          return Promise.resolve(SAMPLE_CONFIG);
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "get_windows_service_status":
          if (round === 1) {
            return Promise.resolve({
              state: "not_installed",
              installed: false,
              running: false,
              ready: false,
              ipcReady: false,
              expectedVersion: "0.3.2",
              serviceVersion: null,
              needsRepair: false,
              diagnostic: null,
            });
          }
          // 第 2、3、4 轮独立服务探测失败，保留旧快照
          return Promise.reject(new Error("service query failed"));
        case "get_windows_system_dns_status":
          if (round === 1 || round === 2) {
            return Promise.resolve({
              managed: true,
              inEffect: false,
              adapters: ["Ethernet"],
              activeAdapters: [
                {
                  name: "Ethernet",
                  ipv4Servers: ["8.8.8.8"],
                  ipv6Servers: null,
                  backedUp: true,
                  inEffect: false,
                  usesLocalDns: false,
                },
              ],
              backupAdapters: [{ name: "Ethernet", ipv4Servers: ["192.168.1.1"], ipv6Servers: null }],
              restoreIpv4Automatic: false,
            });
          }
          // 第 3 轮独立网卡探测确认所有受管网卡均正常生效（无冲突）
          return Promise.resolve({
            managed: true,
            inEffect: true,
            adapters: ["Ethernet"],
            activeAdapters: [
              {
                name: "Ethernet",
                ipv4Servers: ["127.0.0.1"],
                ipv6Servers: null,
                backedUp: true,
                inEffect: true,
                usesLocalDns: true,
              },
            ],
            backupAdapters: [{ name: "Ethernet", ipv4Servers: ["192.168.1.1"], ipv6Servers: null }],
            restoreIpv4Automatic: false,
          });
        case "get_protection_health":
          if (round === 1) {
            return Promise.resolve({
              ...SAMPLE_HEALTH,
              observed_at: 1700000200,
              service_installed: false,
              service_running: false,
              service_ready: false,
              dns_running: false,
              system_dns_observed: true,
              system_dns_managed: true,
              system_dns_in_effect: false,
              system_dns_conflict: true,
            });
          }
          if (round === 2) {
            // M6 未安装 -> 就绪：新健康明确报告服务已就绪且存在旧冲突
            return Promise.resolve({
              ...SAMPLE_HEALTH,
              observed_at: 1700000210,
              service_installed: true,
              service_running: true,
              service_ready: true,
              service_needs_repair: false,
              dns_running: true,
              system_dns_observed: true,
              system_dns_managed: true,
              system_dns_in_effect: false,
              system_dns_conflict: true,
            });
          }
          if (round === 3) {
            // L1：健康包 system_dns_observed=false，但本批独立网卡快照已确认正常生效
            return Promise.resolve({
              ...SAMPLE_HEALTH,
              observed_at: 1700000220,
              service_installed: true,
              service_running: true,
              service_ready: true,
              service_needs_repair: false,
              dns_running: true,
              system_dns_observed: false,
              system_dns_managed: false,
              system_dns_in_effect: false,
              system_dns_conflict: false,
            });
          }
          // 第 4 轮（反向）：新健康报告服务已卸载，设置页卸载和接管按钮必须同步禁用
          return Promise.resolve({
            ...SAMPLE_HEALTH,
            observed_at: 1700000230,
            service_installed: false,
            service_running: false,
            service_ready: false,
            service_needs_repair: false,
            dns_running: false,
            system_dns_observed: false,
          });
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    expect(await screen.findByText("未安装")).toBeTruthy();

    // 第 2 轮（M6 未安装 -> 就绪）：虽然 windowsService 仍停留在旧的未安装快照，概览与侧栏均更新为运行正常
    round = 2;
    await act(async () => {
      await appApi!.refreshPlatformAndHealth(false);
    });
    expect(await screen.findByText("运行正常")).toBeTruthy();
    expect(screen.getByText("DNS 保护运行中")).toBeTruthy();
    expect(screen.getByText("检测到外部变更")).toBeTruthy();

    // 第 3 轮（L1）：新独立网卡快照已确认 backedUp=true && inEffect=true，不再沿用旧冲突标志
    round = 3;
    await act(async () => {
      await appApi!.refreshPlatformAndHealth(false);
    });
    expect(await screen.findByText("已接管")).toBeTruthy();
    expect(screen.queryByText("检测到外部变更")).toBeNull();

    // 进入设置页，验证服务就绪时卸载与接管按钮可用
    fireEvent.click(screen.getByRole("button", { name: "设置与关于" }));
    const uninstallBtn = await screen.findByRole("button", { name: "卸载服务" });
    const takeoverBtn = screen.getByRole("button", { name: "接管 DNS" });
    expect((uninstallBtn as HTMLButtonElement).disabled).toBe(false);
    expect((takeoverBtn as HTMLButtonElement).disabled).toBe(false);

    // 第 4 轮（M6 反向就绪 -> 卸载）：设置页同步识别卸载，禁用卸载与接管按钮
    round = 4;
    await act(async () => {
      await appApi!.refreshPlatformAndHealth(false);
    });
    await waitFor(() => {
      expect((screen.getByRole("button", { name: "卸载服务" }) as HTMLButtonElement).disabled).toBe(true);
      expect((screen.getByRole("button", { name: "接管 DNS" }) as HTMLButtonElement).disabled).toBe(true);
    });
  });

  it("R6-H1+M1+M2：清单更新回读失败后禁止用旧基线放弃、Linux 恢复不误解除清单待同步，且 updateFilters 异常后做恢复性回读", async () => {
    const linuxPlatform: PlatformInfo = {
      ...SAMPLE_PLATFORM,
      os: "linux",
      capabilities: { ...SAMPLE_PLATFORM.capabilities, background_service: false },
    };
    const initialFilter: FilterSubscription = {
      id: "easylist",
      name: "EasyList",
      url: "https://filters.example/easylist.txt",
      enabled: false,
      rule_count: 0,
      block_rule_count: 0,
      allow_rule_count: 0,
      ignored_rule_count: 0,
      ignored_comment_count: 0,
      ignored_regex_count: 0,
      ignored_unsupported_count: 0,
      ignored_invalid_count: 0,
      last_updated: null,
      last_error: null,
    };
    const updatedFilter: FilterSubscription = {
      ...initialFilter,
      enabled: true,
      rule_count: 123,
      block_rule_count: 120,
      allow_rule_count: 3,
      last_updated: 1735360000,
    };
    const savedPayloads: AppConfig[] = [];
    let backendConfig: AppConfig = {
      ...SAMPLE_CONFIG,
      enabled: true,
      listen_port: 53,
      filters: [initialFilter],
    };
    let failGetConfig = false;
    let updateFiltersShouldThrowAfterCommit = false;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(linuxPlatform);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_linux_system_dns_status":
          return Promise.resolve({
            supported: true,
            desired: false,
            effective: false,
            pending: false,
            conflict: false,
            message: "ok",
            resolvConfTarget: null,
            resolvedActive: true,
          });
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "get_config":
          if (failGetConfig) {
            return Promise.reject(new Error("get_config temporary failure"));
          }
          return Promise.resolve(structuredClone(backendConfig));
        case "prepare_filter_update":
          return Promise.resolve("test-ticket");
        case "update_filters": {
          const submitted = (args as { config: AppConfig }).config;
          backendConfig = {
            ...structuredClone(submitted),
            filters: [updatedFilter],
          };
          if (updateFiltersShouldThrowAfterCommit) {
            return Promise.reject(new Error("secondary get_config failed"));
          }
          return Promise.resolve({
            status: SAMPLE_STATUS,
            config_committed: true,
            updated: 1,
            failed: 0,
            cancelled: 0,
            message: "ok",
          });
        }
        case "restore_linux_system_dns":
          backendConfig = { ...backendConfig, enabled: false, listen_port: 5353 };
          return Promise.resolve({
            supported: true,
            desired: false,
            effective: false,
            pending: false,
            conflict: false,
            message: "restored",
            resolvConfTarget: null,
            resolvedActive: true,
          });
        case "save_config": {
          const next = structuredClone((args as { config: AppConfig }).config);
          savedPayloads.push(next);
          backendConfig = next;
          return Promise.resolve(SAMPLE_STATUS);
        }
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(appApi?.savedConfig?.enabled).toBe(true));

    // H1：用户关闭 enabled=false 并启用订阅后手动更新清单，服务端已保存但后续回读失败
    act(() => {
      appApi!.updateConfig((prev) => ({
        ...prev,
        enabled: false,
        filters: prev.filters.map((f) => ({ ...f, enabled: true })),
      }));
    });
    failGetConfig = true;
    await act(async () => {
      await appApi!.runManualFilterUpdateAction(["easylist"]);
    });
    expect(appApi!.configSyncRequired).toBe(true);

    // 待同步期间「放弃更改」按钮必须禁用且 discardConfig 为空操作，绝不把草稿回退成旧基线 enabled=true
    const discardBtn = screen.getByRole("button", { name: "放弃更改" }) as HTMLButtonElement;
    expect(discardBtn.disabled).toBe(true);
    act(() => {
      appApi!.discardConfig();
    });
    expect(appApi!.config?.enabled).toBe(false);

    // M1：此时执行 Linux 恢复且字段回读成功，不能错误清除手动清单更新的待同步保护
    failGetConfig = false;
    await act(async () => {
      await appApi!.restoreLinuxSystemDnsAction();
    });
    expect(appApi!.configSyncRequired).toBe(true);
    await act(async () => {
      expect(await appApi!.saveConfig()).toBe(false);
    });
    expect(savedPayloads).toHaveLength(0);

    // 点击「重新同步配置」后，合并 123 条规则与 enabled=false，随后保存不得重新启用 DNS 或提交 rule_count=0
    await act(async () => {
      await appApi!.refreshAll(false);
    });
    expect(appApi!.configSyncRequired).toBe(false);
    expect(appApi!.config?.enabled).toBe(false);
    expect(appApi!.config?.filters[0].rule_count).toBe(123);

    act(() => {
      appApi!.updateConfig((prev) => ({ ...prev, use_filters: false }));
    });
    await act(async () => {
      expect(await appApi!.saveConfig()).toBe(true);
    });
    expect(savedPayloads).toHaveLength(1);
    expect(savedPayloads[0].enabled).toBe(false);
    expect(savedPayloads[0].filters[0].rule_count).toBe(123);

    // M2：updateFilters 在后端已提交后抛异常，且恢复性 get_config 也失败时，进入 configSyncRequired 保护
    backendConfig = { ...SAMPLE_CONFIG, filters: [initialFilter] };
    act(() => {
      appApi!.replaceAuthoritativeConfig(backendConfig);
      appApi!.updateConfig((prev) => ({
        ...prev,
        filters: prev.filters.map((f) => ({ ...f, enabled: true })),
      }));
    });
    updateFiltersShouldThrowAfterCommit = true;
    failGetConfig = true;
    await act(async () => {
      await expect(appApi!.runManualFilterUpdateAction(["easylist"])).rejects.toThrow(/secondary/);
    });
    expect(appApi!.configSyncRequired).toBe(true);
  });

  it("R6-H2：首屏 get_config 挂起期间停止 DNS 失败，淘汰旧读取后自动补拉配置不永久卡骨架", async () => {
    const initialConfigGate = deferred<AppConfig>();
    let configCalls = 0;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve({ ...SAMPLE_PLATFORM, os: "linux" });
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_linux_system_dns_status":
          return Promise.resolve({
            supported: true,
            desired: true,
            effective: true,
            pending: false,
            conflict: false,
            message: "managed",
            resolvConfTarget: null,
            resolvedActive: true,
          });
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "get_config":
          configCalls += 1;
          if (configCalls === 1) {
            return initialConfigGate.promise;
          }
          return Promise.resolve(SAMPLE_CONFIG);
        case "stop_dns":
          return Promise.reject(new Error("Linux 系统 DNS 接管中，禁止直接停止 DNS"));
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(configCalls).toBe(1));
    await waitFor(() => expect(appApi?.status).not.toBeNull());

    // 首屏 get_config 尚未返回时触发停止 DNS 并失败：淘汰了第 1 次读取，finally 自动补拉第 2 次读取
    await act(async () => {
      await appApi!.handleStopDns();
    });
    // 第 1 次旧请求迟到返回
    initialConfigGate.resolve({ ...SAMPLE_CONFIG, listen_port: 9999 });

    await waitFor(() => {
      expect(appApi!.configLoading).toBe(false);
      expect(appApi!.savedConfig?.listen_port).toBe(53);
      expect(appApi!.config?.listen_port).toBe(53);
    });
  });

  it("R6-H3：桌面 filters-updated 事件在手动更新事务期间不触发并发回读，保留更新期间改回旧值的订阅编辑", async () => {
    const listeners = new Map<string, (event: { payload: unknown }) => void>();
    mockedListen.mockImplementation((eventName, handler) => {
      listeners.set(eventName, handler as (event: { payload: unknown }) => void);
      return Promise.resolve(() => {
        listeners.delete(eventName);
      });
    });

    const disabledFilter: FilterSubscription = {
      id: "easylist",
      name: "EasyList",
      url: "https://filters.example/easylist.txt",
      enabled: false,
      rule_count: 0,
      block_rule_count: 0,
      allow_rule_count: 0,
      ignored_rule_count: 0,
      ignored_comment_count: 0,
      ignored_regex_count: 0,
      ignored_unsupported_count: 0,
      ignored_invalid_count: 0,
      last_updated: null,
      last_error: null,
    };
    const enabledUpdatedFilter: FilterSubscription = {
      ...disabledFilter,
      enabled: true,
      rule_count: 123,
      block_rule_count: 120,
      allow_rule_count: 3,
      last_updated: 1735360000,
    };
    const updateGate = deferred<FilterUpdateResult>();
    let phase: "before" | "after" = "before";
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_windows_service_status":
          return Promise.resolve({
            state: "running",
            installed: true,
            running: true,
            ready: true,
            ipcReady: true,
            expectedVersion: "0.3.2",
            serviceVersion: "0.3.2",
            needsRepair: false,
            diagnostic: null,
          });
        case "get_windows_system_dns_status":
          return Promise.resolve({
            managed: false,
            inEffect: false,
            adapters: [],
            activeAdapters: [],
            backupAdapters: [],
            restoreIpv4Automatic: false,
          });
        case "get_config":
          return Promise.resolve({
            ...SAMPLE_CONFIG,
            filters: [phase === "before" ? disabledFilter : enabledUpdatedFilter],
          });
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "prepare_filter_update":
          return Promise.resolve("test-ticket");
        case "update_filters":
          phase = "after";
          return updateGate.promise;
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(appApi?.savedConfig?.filters).toHaveLength(1));

    // 用户启用订阅并点击手动更新，下载期间又将订阅关回 false
    act(() => {
      appApi!.updateConfig((prev) => ({
        ...prev,
        filters: prev.filters.map((f) => ({ ...f, enabled: true })),
      }));
    });
    let updatePromise!: Promise<unknown>;
    act(() => {
      updatePromise = appApi!.runManualFilterUpdateAction(["easylist"]);
    });
    act(() => {
      appApi!.updateConfig((prev) => ({
        ...prev,
        filters: prev.filters.map((f) => ({ ...f, enabled: false })),
      }));
    });

    // 桌面后端在返回 update_filters 前发出 filters-updated 事件
    await act(async () => {
      listeners.get("filters-updated")?.({ payload: [enabledUpdatedFilter] });
      await Promise.resolve();
    });

    updateGate.resolve({
      config_committed: true,
      status: SAMPLE_STATUS,
      updated: 1,
      failed: 0,
      cancelled: 0,
      message: "ok",
    });
    await act(async () => {
      await updatePromise;
    });

    // 事件不得覆盖用户改回的 enabled=false，且最新 rule_count=123 同步进草稿
    expect(appApi!.savedConfig?.filters[0].enabled).toBe(true);
    expect(appApi!.config?.filters[0].enabled).toBe(false);
    expect(appApi!.config?.filters[0].rule_count).toBe(123);
    expect(appApi!.configDirty).toBe(true);
  });

  it("R6-M4+M5：关闭统计时状态先于配置返回不闪 0；保留期缩短后直接采用新有效窗口，加宽后补拉超时不复用旧窗口", async () => {
    const configGate = deferred<AppConfig>();
    let retentionOnServer = 720;
    let fail168hFetch = false;
    let configCalls = 0;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_windows_service_status":
          return Promise.resolve({
            state: "running",
            installed: true,
            running: true,
            ready: true,
            ipcReady: true,
            expectedVersion: "0.3.2",
            serviceVersion: "0.3.2",
            needsRepair: false,
            diagnostic: null,
          });
        case "get_windows_system_dns_status":
          return Promise.resolve({
            managed: false,
            inEffect: false,
            adapters: [],
            activeAdapters: [],
            backupAdapters: [],
            restoreIpv4Automatic: false,
          });
        case "get_config":
          configCalls += 1;
          if (configCalls === 1) {
            return configGate.promise;
          }
          return Promise.resolve({
            ...SAMPLE_CONFIG,
            statistics_enabled: true,
            statistics_retention_hours: retentionOnServer,
          });
        case "get_status": {
          const hours = (args as { statisticsHours?: number | null })?.statisticsHours;
          if (configCalls === 1 && appApi?.savedConfig === null) {
            // M4：模拟关闭统计且状态先于配置返回（显式省略 log_stats_window_hours）
            return Promise.resolve({
              ...SAMPLE_STATUS,
              stats: { ...SAMPLE_STATUS.stats, queries: 7890 },
              stats_source: "runtime",
            });
          }
          if (hours === 168 && fail168hFetch) {
            return Promise.reject(new Error("168h stats timeout"));
          }
          const effective = Math.min(hours ?? retentionOnServer, retentionOnServer);
          return Promise.resolve({
            ...SAMPLE_STATUS,
            stats: { ...SAMPLE_STATUS.stats, queries: effective === 24 ? 26 : 42 },
            stats_source: "persisted",
            log_stats_window_hours: effective,
            log_stats_error: null,
          });
        }
        case "save_config": {
          const next = (args as { config: AppConfig }).config;
          retentionOnServer = next.statistics_retention_hours;
          return Promise.resolve({
            ...SAMPLE_STATUS,
            stats: { ...SAMPLE_STATUS.stats, queries: retentionOnServer === 24 ? 26 : 88 },
            stats_source: "persisted",
            log_stats_window_hours: retentionOnServer,
            log_stats_error: null,
          });
        }
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    // M4：配置未返回前已通过 stats_source="runtime" 正确展示 7,890 与运行期提示，配置到达后保持 7,890 不闪 0
    expect(await screen.findByText("7,890")).toBeTruthy();
    configGate.resolve({ ...SAMPLE_CONFIG, statistics_enabled: false, statistics_retention_hours: 720 });
    await waitFor(() => expect(appApi?.savedConfig?.statistics_enabled).toBe(false));
    expect(screen.getByText("7,890")).toBeTruthy();

    // M5：开启统计并选中最近 7 天（168h，显示 42）-> 将保留期从 720h 缩短为 24h -> 直接采用 24h 新聚合值 26
    await act(async () => {
      await appApi!.saveConfig({ ...SAMPLE_CONFIG, statistics_enabled: true, statistics_retention_hours: 720 });
    });
    act(() => {
      appApi!.setStatisticsHours(168);
    });
    expect(await screen.findByText("42")).toBeTruthy();

    await act(async () => {
      await appApi!.saveConfig({ ...SAMPLE_CONFIG, statistics_enabled: true, statistics_retention_hours: 24 });
    });
    expect(await screen.findByText("26")).toBeTruthy();
    expect(screen.queryByText("42")).toBeNull();

    // 保留期再从 24h 扩回 720h，且 168h 补拉超时：不得复用旧 24h 的 26，必须显示错误与重试按钮
    fail168hFetch = true;
    await act(async () => {
      await appApi!.saveConfig({ ...SAMPLE_CONFIG, statistics_enabled: true, statistics_retention_hours: 720 });
    });
    expect(await screen.findByText(/168h stats timeout/)).toBeTruthy();
    expect(screen.queryByText("26")).toBeNull();
    expect(screen.getByRole("button", { name: "重试" })).toBeTruthy();
  });

  it("R6-M6+M7：准备阶段取消并切页不会再发 update_filters；侧栏在首屏未知运行态显示连接中且服务不可用时禁用全部控制按钮", async () => {
    const proxyGate = deferred<string | null>();
    const healthGate = deferred<typeof SAMPLE_HEALTH>();
    const statusGate = deferred<RuntimeStatus>();
    let updateFilterCalls = 0;
    let stopCalls = 0;
    let winSvcInstalled = true;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_windows_service_status":
          return Promise.resolve({
            state: winSvcInstalled ? "running" : "not_installed",
            installed: winSvcInstalled,
            running: winSvcInstalled,
            ready: winSvcInstalled,
            ipcReady: winSvcInstalled,
            expectedVersion: "0.3.2",
            serviceVersion: winSvcInstalled ? "0.3.2" : null,
            needsRepair: false,
            diagnostic: null,
          });
        case "get_windows_system_dns_status":
          return Promise.resolve({
            managed: false,
            inEffect: false,
            adapters: [],
            activeAdapters: [],
            backupAdapters: [],
            restoreIpv4Automatic: false,
          });
        case "get_protection_health":
          return healthGate.promise;
        case "get_status":
          return statusGate.promise;
        case "get_config":
          return Promise.resolve({ ...SAMPLE_CONFIG, filter_proxy_mode: "system" });
        case "detect_system_proxy":
          return proxyGate.promise;
        case "prepare_filter_update":
          return Promise.resolve("test-ticket");
        case "update_filters":
          updateFilterCalls += 1;
          return Promise.resolve({ status: SAMPLE_STATUS, config_committed: true, updated: 0, failed: 0, cancelled: 0, message: "ok" });
        case "stop_dns":
          stopCalls += 1;
          return Promise.reject(new Error("service unavailable"));
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    // M7：Windows 服务快照已返回就绪，但 health 与 status 仍在读取：侧栏必须显示“正在连接…”而非“DNS 服务已停止”
    await waitFor(() => expect(appApi?.windowsService?.ready).toBe(true));
    expect(screen.getByText("正在连接…")).toBeTruthy();
    expect(screen.queryByText("DNS 服务已停止")).toBeNull();
    expect((screen.getByRole("button", { name: "启动" }) as HTMLButtonElement).disabled).toBe(true);

    // 完成首屏加载
    healthGate.resolve(SAMPLE_HEALTH);
    statusGate.resolve(SAMPLE_STATUS);
    await waitFor(() => expect(screen.getByText("DNS 保护运行中")).toBeTruthy());

    // M6：过滤页发起手动更新，在 detect_system_proxy 挂起期间点击取消并立刻切走视图 -> 绝不发出 update_filters
    fireEvent.click(screen.getByRole("button", { name: "过滤与重写" }));
    const updateAllBtn = await screen.findByRole("button", { name: "立即更新全部" });
    fireEvent.click(updateAllBtn);
    const cancelBtn = await screen.findByRole("button", { name: "取消更新" });
    fireEvent.click(cancelBtn);
    fireEvent.click(screen.getByRole("button", { name: "概览" }));
    proxyGate.resolve("http://127.0.0.1:7890");
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(updateFilterCalls).toBe(0);

    // M7：服务卸载但旧健康包仍显示 dns_running=true -> 侧栏“暂停”和“停止”按钮必须禁用，无法发出停止 RPC
    winSvcInstalled = false;
    await act(async () => {
      await appApi!.refreshPlatformAndHealth(false);
    });
    await waitFor(() => expect(screen.getByText("后台服务待就绪")).toBeTruthy());
    const stopBtn = screen.getByRole("button", { name: "停止" }) as HTMLButtonElement;
    const pauseBtn = screen.getByRole("button", { name: "暂停" }) as HTMLButtonElement;
    expect(stopBtn.disabled).toBe(true);
    expect(pauseBtn.disabled).toBe(true);
    fireEvent.click(stopBtn);
    expect(stopCalls).toBe(0);
  });

  it("R7-H1+H2+M1：清单更新未提交重同步保留用户草稿、超时任务在途维持写保护、待同步期间接管 Linux DNS 不残留旧端口", async () => {
    const linuxPlatform: PlatformInfo = {
      ...SAMPLE_PLATFORM,
      os: "linux",
      capabilities: { ...SAMPLE_PLATFORM.capabilities, background_service: false },
    };
    const disabledFilter: FilterSubscription = {
      id: "easylist",
      name: "EasyList",
      url: "https://filters.example/easylist.txt",
      enabled: false,
      rule_count: 0,
      block_rule_count: 0,
      allow_rule_count: 0,
      ignored_rule_count: 0,
      ignored_comment_count: 0,
      ignored_regex_count: 0,
      ignored_unsupported_count: 0,
      ignored_invalid_count: 0,
      last_updated: null,
      last_error: null,
    };
    const updatedFilter: FilterSubscription = {
      ...disabledFilter,
      enabled: true,
      rule_count: 123,
      block_rule_count: 120,
      allow_rule_count: 3,
      last_updated: 1735360000,
    };
    let serverConfig: AppConfig = {
      ...SAMPLE_CONFIG,
      enabled: false,
      use_filters: true,
      listen_port: 53,
      filters: [disabledFilter],
    };
    let mode: "disconnect" | "timeout_running" | "commit_readback_fail" | "normal" = "normal";
    let runningTaskId: string | null = null;
    let lastFinishedTaskId: string | null = null;
    let lastFinishedCommitted = false;
    let backendRunning = false;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(linuxPlatform);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_linux_system_dns_status":
          return Promise.resolve({
            supported: true,
            desired: false,
            effective: false,
            pending: false,
            conflict: false,
            message: "ok",
            resolvConfTarget: null,
            resolvedActive: true,
          });
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "cancel_filter_update": {
          const payload = args as { taskId: string; closeTicket: string };
          expect(payload.closeTicket).toBe("test-ticket");
          return Promise.resolve({ running: false, recent_tasks: [], closed_task_id: payload.taskId });
        }
        case "get_filter_update_progress":
          if (mode === "disconnect") {
            return Promise.reject(new Error("service disconnected"));
          }
          return Promise.resolve({
            running: backendRunning,
            total: 1,
            completed: backendRunning ? 0 : 1,
            updated: backendRunning ? 0 : 1,
            failed: 0,
            cancel_requested: false,
            task_id: runningTaskId,
            recent_tasks: [],
            config_committed: lastFinishedCommitted,
            last_finished_task_id: lastFinishedTaskId,
            last_finished_config_committed: lastFinishedCommitted,
            last_finished_succeeded: true,
          });
        case "get_config":
          if (mode === "disconnect" || mode === "commit_readback_fail") {
            return Promise.reject(new Error("get_config failed"));
          }
          return Promise.resolve(structuredClone(serverConfig));
        case "prepare_filter_update":
          return Promise.resolve("test-ticket");
        case "update_filters": {
          const payload = args as { config: AppConfig; taskId?: string };
          if (mode === "disconnect") {
            return Promise.reject(new Error("service disconnected"));
          }
          if (mode === "timeout_running") {
            runningTaskId = payload.taskId ?? null;
            backendRunning = true;
            return Promise.reject(new Error("请求超时（180s）"));
          }
          if (mode === "commit_readback_fail") {
            serverConfig = {
              ...structuredClone(payload.config),
              filters: [updatedFilter],
            };
            return Promise.resolve({
              status: SAMPLE_STATUS,
              config_committed: true,
              updated: 1,
              failed: 0,
              cancelled: 0,
              message: "ok",
            });
          }
          return Promise.resolve({
            status: SAMPLE_STATUS,
            config_committed: true,
            updated: 1,
            failed: 0,
            cancelled: 0,
            message: "ok",
          });
        }
        case "take_over_linux_system_dns":
          serverConfig = { ...serverConfig, enabled: true, listen_port: 53 };
          return Promise.resolve({
            supported: true,
            desired: true,
            effective: true,
            pending: false,
            conflict: false,
            message: "effective",
            resolvConfTarget: null,
            resolvedActive: true,
          });
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(appApi?.savedConfig?.filters).toHaveLength(1));

    // H1：用户编辑 use_filters=false 并启用订阅 -> 服务断连导致未提交且回读失败 -> 恢复后重同步必须保留用户草稿
    act(() => {
      appApi!.updateConfig((prev) => ({
        ...prev,
        use_filters: false,
        filters: prev.filters.map((f) => ({ ...f, enabled: true })),
      }));
    });
    mode = "disconnect";
    await act(async () => {
      await expect(appApi!.runManualFilterUpdateAction(["easylist"])).rejects.toThrow(/disconnected/);
    });
    expect(appApi!.configSyncRequired).toBe(true);

    mode = "normal";
    await act(async () => {
      await appApi!.refreshAll(false);
    });
    expect(appApi!.configSyncRequired).toBe(false);
    expect(appApi!.config?.use_filters).toBe(false);
    expect(appApi!.config?.filters[0].enabled).toBe(true);
    expect(appApi!.configDirty).toBe(true);

    // H2：更新请求超时而后台任务仍在运行 -> 维持待同步保护，任务未结束前重同步不得解锁，结束后重同步合并最新 123 规则
    mode = "timeout_running";
    await act(async () => {
      await expect(appApi!.runManualFilterUpdateAction(["easylist"])).rejects.toThrow(/超时/);
    });
    expect(appApi!.configSyncRequired).toBe(true);
    await act(async () => {
      await appApi!.refreshAll(false);
    });
    // 后台任务仍在 running，绝不提前解除 configSyncRequired
    expect(appApi!.configSyncRequired).toBe(true);

    // 后台任务真正完成并提交了 123 条规则
    serverConfig = { ...serverConfig, use_filters: false, filters: [updatedFilter] };
    backendRunning = false;
    lastFinishedTaskId = runningTaskId;
    runningTaskId = null;
    lastFinishedCommitted = true;
    mode = "normal";
    await act(async () => {
      await appApi!.refreshAll(false);
    });
    expect(appApi!.configSyncRequired).toBe(false);
    expect(appApi!.config?.filters[0].rule_count).toBe(123);

    // M1：原端口 53 -> 改为 5353 并通过清单更新提交但回读失败 -> 执行 Linux 接管强制 53 -> 草稿端口同步为 53
    serverConfig = { ...SAMPLE_CONFIG, enabled: false, listen_port: 53, filters: [disabledFilter] };
    act(() => {
      appApi!.replaceAuthoritativeConfig(serverConfig);
      appApi!.updateConfig((prev) => ({ ...prev, listen_port: 5353 }));
    });
    mode = "commit_readback_fail";
    await act(async () => {
      await appApi!.runManualFilterUpdateAction(["easylist"]);
    });
    expect(appApi!.configSyncRequired).toBe(true);

    mode = "normal";
    await act(async () => {
      await appApi!.takeOverLinuxSystemDnsAction();
    });
    expect(appApi!.config?.listen_port).toBe(53);
    expect(appApi!.configSyncRequired).toBe(true);
    await act(async () => {
      await appApi!.refreshAll(false);
    });
    expect(appApi!.configSyncRequired).toBe(false);
    expect(appApi!.config?.listen_port).toBe(53);
  });

  it("R7-M3+M4：取消确认轮询严格串行不并发泛洪，且主更新返回后的回读阶段取消不再向服务端发 cancel", async () => {
    vi.useFakeTimers();
    const updateGate = deferred<FilterUpdateResult>();
    const postReadbackGate = deferred<AppConfig>();
    const slowProgressGate = deferred<{
      running: boolean;
      total: number;
      completed: number;
      updated: number;
      failed: number;
      cancel_requested: boolean;
    }>();
    let inflightProgress = 0;
    let maxConcurrentProgress = 0;
    let cancelCalls = 0;
    let lastCancelTaskId: string | undefined;
    let configCalls = 0;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_windows_service_status":
          return Promise.resolve({
            state: "running",
            installed: true,
            running: true,
            ready: true,
            ipcReady: true,
            expectedVersion: "0.3.2",
            serviceVersion: "0.3.2",
            needsRepair: false,
            diagnostic: null,
          });
        case "get_windows_system_dns_status":
          return Promise.resolve({
            managed: false,
            inEffect: false,
            adapters: [],
            activeAdapters: [],
            backupAdapters: [],
            restoreIpv4Automatic: false,
          });
        case "get_config":
          configCalls += 1;
          return configCalls === 1 ? Promise.resolve(SAMPLE_CONFIG) : postReadbackGate.promise;
        case "get_status":
          return Promise.resolve(SAMPLE_STATUS);
        case "prepare_filter_update":
          return Promise.resolve("test-ticket");
        case "update_filters":
          return updateGate.promise;
        case "cancel_filter_update":
          cancelCalls += 1;
          lastCancelTaskId = (args as { taskId?: string } | undefined)?.taskId;
          return Promise.resolve({
            running: false,
            total: 1,
            completed: 0,
            updated: 0,
            failed: 0,
            cancel_requested: false,
          });
        case "get_filter_update_progress":
          inflightProgress += 1;
          maxConcurrentProgress = Math.max(maxConcurrentProgress, inflightProgress);
          return slowProgressGate.promise.finally(() => {
            inflightProgress -= 1;
          });
        default:
          return Promise.resolve(null);
      }
    });

    try {
      render(
        <AppProvider>
          <App />
          <Harness />
        </AppProvider>,
      );

      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });

      let updatePromise!: Promise<unknown>;
      act(() => {
        updatePromise = appApi!.runManualFilterUpdateAction();
      });
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });

      // 点击取消，进入顺序确认循环；慢进度查询持续 1.5 秒期间最多只有 1 个在途请求
      await act(async () => {
        await appApi!.cancelManualFilterUpdateAction();
      });
      expect(lastCancelTaskId).toMatch(/^fu-/);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1500);
      });
      expect(maxConcurrentProgress).toBeLessThanOrEqual(1);

      // 主 update_filters 返回，进入 post-update getConfig 回读阶段：再次调用 cancel 绝不能发出新 cancel RPC
      const cancelsBeforeSettle = cancelCalls;
      updateGate.resolve({ status: SAMPLE_STATUS, config_committed: true, updated: 0, failed: 0, cancelled: 1, message: "ok" });
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });
      await act(async () => {
        expect(await appApi!.cancelManualFilterUpdateAction()).toBeNull();
      });
      expect(cancelCalls).toBe(cancelsBeforeSettle);

      slowProgressGate.resolve({
        running: false,
        total: 1,
        completed: 0,
        updated: 0,
        failed: 0,
        cancel_requested: true,
      });
      postReadbackGate.resolve(SAMPLE_CONFIG);
      await act(async () => {
        await updatePromise;
      });
    } finally {
      vi.useRealTimers();
    }
  });

  it("R7-M5+M6：显式全部历史(0)在缩短保留期后保持契约一致；迟到清缓存持久化响应不覆盖已切换的运行期计数", async () => {
    const clearCacheGate = deferred<RuntimeStatus>();
    let retention = 0;
    let statsEnabled = true;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command, args) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_protection_health":
          return Promise.resolve(SAMPLE_HEALTH);
        case "get_windows_service_status":
          return Promise.resolve({
            state: "running",
            installed: true,
            running: true,
            ready: true,
            ipcReady: true,
            expectedVersion: "0.3.2",
            serviceVersion: "0.3.2",
            needsRepair: false,
            diagnostic: null,
          });
        case "get_windows_system_dns_status":
          return Promise.resolve({
            managed: false,
            inEffect: false,
            adapters: [],
            activeAdapters: [],
            backupAdapters: [],
            restoreIpv4Automatic: false,
          });
        case "get_config":
          return Promise.resolve({
            ...SAMPLE_CONFIG,
            statistics_enabled: statsEnabled,
            statistics_retention_hours: retention,
          });
        case "get_status": {
          const hours = (args as { statisticsHours?: number | null })?.statisticsHours;
          if (!statsEnabled) {
            return Promise.resolve({
              ...SAMPLE_STATUS,
              stats: { ...SAMPLE_STATUS.stats, queries: 7890 },
              stats_source: "runtime",
              log_stats_window_hours: null,
            });
          }
          const actualWindow = hours === 0 ? 0 : hours ?? retention;
          return Promise.resolve({
            ...SAMPLE_STATUS,
            stats: { ...SAMPLE_STATUS.stats, queries: actualWindow === 0 ? 555 : 26 },
            stats_source: "persisted",
            log_stats_window_hours: actualWindow,
          });
        }
        case "save_config": {
          const nextCfg = (args as { config: AppConfig }).config;
          retention = nextCfg.statistics_retention_hours;
          statsEnabled = nextCfg.statistics_enabled;
          return Promise.resolve({
            ...SAMPLE_STATUS,
            stats: { ...SAMPLE_STATUS.stats, queries: statsEnabled ? 26 : 7890 },
            stats_source: statsEnabled ? "persisted" : "runtime",
            log_stats_window_hours: statsEnabled ? retention : null,
          });
        }
        case "clear_dns_cache":
          return clearCacheGate.promise;
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    await waitFor(() => expect(appApi?.savedConfig).not.toBeNull());

    // M5：选中「全部历史」(0)，将保留期从 0 缩短到 24 -> 补拉窗口 0，显示 555（与 Rust Some(0)=>0 一致，不变成 —）
    act(() => {
      appApi!.setStatisticsHours(0);
    });
    expect(await screen.findByText("555")).toBeTruthy();

    await act(async () => {
      await appApi!.saveConfig({ ...SAMPLE_CONFIG, statistics_enabled: true, statistics_retention_hours: 24 });
    });
    expect(await screen.findByText("555")).toBeTruthy();

    // M6：先发起清缓存（挂起） -> 随后关闭统计并保存成功（展示 7,890） -> 旧清缓存返回 persisted(22,222)
    let clearPromise!: Promise<void>;
    act(() => {
      clearPromise = appApi!.handleClearDnsCache();
    });
    await act(async () => {
      await appApi!.saveConfig({ ...SAMPLE_CONFIG, statistics_enabled: false, statistics_retention_hours: 24 });
    });
    expect(await screen.findByText("7,890")).toBeTruthy();

    clearCacheGate.resolve({
      ...SAMPLE_STATUS,
      stats: { ...SAMPLE_STATUS.stats, queries: 22222 },
      stats_source: "persisted",
      log_stats_window_hours: 24,
    });
    await act(async () => {
      await clearPromise;
    });
    expect(screen.getByText("7,890")).toBeTruthy();
    expect(screen.queryByText("22,222")).toBeNull();
  });

  it("R7-M7+L1+L2：双状态探测失败侧栏显示状态未知且禁用启动；服务卸载后命令面板与入口均阻断暂停；演示桥按窗口返回统计", async () => {
    let pauseCalls = 0;
    let startCalls = 0;
    let serviceInstalled = true;
    let failStatusAndHealth = true;
    let appApi: ReturnType<typeof useApp> | null = null;
    function Harness() {
      appApi = useApp();
      return null;
    }

    mockedInvoke.mockImplementation((command) => {
      switch (command) {
        case "get_platform_info":
          return Promise.resolve(SAMPLE_PLATFORM);
        case "get_windows_service_status":
          return Promise.resolve({
            state: serviceInstalled ? "running" : "not_installed",
            installed: serviceInstalled,
            running: serviceInstalled,
            ready: serviceInstalled,
            ipcReady: serviceInstalled,
            expectedVersion: "0.3.2",
            serviceVersion: serviceInstalled ? "0.3.2" : null,
            needsRepair: false,
            diagnostic: null,
          });
        case "get_windows_system_dns_status":
          return Promise.resolve({
            managed: false,
            inEffect: false,
            adapters: [],
            activeAdapters: [],
            backupAdapters: [],
            restoreIpv4Automatic: false,
          });
        case "get_config":
          return Promise.resolve(SAMPLE_CONFIG);
        case "get_status":
          return failStatusAndHealth
            ? Promise.reject(new Error("status failed"))
            : Promise.resolve(SAMPLE_STATUS);
        case "get_protection_health":
          return failStatusAndHealth
            ? Promise.reject(new Error("health failed"))
            : Promise.resolve(SAMPLE_HEALTH);
        case "start_dns":
          startCalls += 1;
          return Promise.resolve(SAMPLE_STATUS);
        case "pause_protection":
          pauseCalls += 1;
          return Promise.resolve(SAMPLE_STATUS);
        default:
          return Promise.resolve(null);
      }
    });

    render(
      <AppProvider>
        <App />
        <Harness />
      </AppProvider>,
    );

    // M7：服务就绪但 health 和 status 同时失败 -> 侧栏显示“状态未知”而非“DNS 服务已停止”，启动按钮禁用
    expect((await screen.findAllByText("状态未知")).length).toBeGreaterThanOrEqual(3);
    expect(screen.queryByText("DNS 服务已停止")).toBeNull();
    const startBtn = screen.getByRole("button", { name: "启动" }) as HTMLButtonElement;
    expect(startBtn.disabled).toBe(true);
    fireEvent.click(startBtn);
    expect(startCalls).toBe(0);

    expect(appApi!.runtimeStatusUnknown).toBe(true);
    expect(appApi!.canControlRuntime).toBe(false);
    expect(screen.queryByText("待更新清单")).toBeNull();
    expect(screen.queryByText("正在读取 DNS 核心状态…")).toBeNull();
    act(() => appApi!.setCommandPaletteOpen(true));
    expect(screen.queryByText("清除 DNS 内存缓存")).toBeNull();
    act(() => {
      appApi!.setCommandPaletteOpen(false);
      appApi!.navigate("settings", { settingsTab: "about" });
    });
    const coreLabel = await screen.findByText("DNS 核心");
    expect(coreLabel.nextElementSibling?.textContent).toBe("状态未知");
    act(() => appApi!.navigate("dns"));
    const cache = await screen.findByRole("button", { name: "清除内存缓存" }) as HTMLButtonElement;
    expect(cache.disabled).toBe(true);
    await act(async () => { await appApi!.handleClearDnsCache(); });
    expect(mockedInvoke.mock.calls.some(([name]) => name === "clear_dns_cache")).toBe(false);

    // 恢复健康与状态，然后模拟独立服务探测发现服务已卸载（旧健康仍 dns_running=true）
    failStatusAndHealth = false;
    await act(async () => {
      await appApi!.refreshAll(false);
    });
    expect(await screen.findByText("DNS 保护运行中")).toBeTruthy();

    expect(cache.disabled).toBe(false);
    serviceInstalled = false;
    failStatusAndHealth = true;
    await act(async () => {
      await appApi!.refreshPlatformAndHealth(false);
    });
    await waitFor(() => expect(screen.getByText("后台服务待就绪")).toBeTruthy());

    // L2：打开命令面板不含“暂停过滤 5 分钟”，且直接调用 handlePauseProtection 也被入口守卫拦截
    act(() => {
      appApi!.setCommandPaletteOpen(true);
    });
    expect(screen.queryByText("暂停过滤 5 分钟")).toBeNull();
    expect(screen.queryByText("清除 DNS 内存缓存")).toBeNull();
    expect(cache.disabled).toBe(true);
    await act(async () => {
      await appApi!.handleClearDnsCache();
      await appApi!.handlePauseProtection(300);
    });
    expect(pauseCalls).toBe(0);
    expect(mockedInvoke.mock.calls.some(([name]) => name === "clear_dns_cache")).toBe(false);

    // L1：演示桥按请求 statisticsHours 返回一致的 log_stats_window_hours
    window.history.replaceState({}, "", "/?preview=windows");
    try {
      const demo24 = await tryDemoInvoke<RuntimeStatus>("get_status", { statisticsHours: 24 });
      expect(demo24?.log_stats_window_hours).toBe(24);
      expect(demo24?.stats_source).toBe("persisted");
      const demoAll = await tryDemoInvoke<RuntimeStatus>("get_status", { statisticsHours: 0 });
      expect(demoAll?.log_stats_window_hours).toBe(0);
    } finally {
      window.history.replaceState({}, "", "/");
    }
  });

  const idleProgress: FilterUpdateProgress = {
    running: false, total: 0, completed: 0, updated: 0, failed: 0, cancel_requested: false,
  };
  const completedUpdate: FilterUpdateResult = {
    status: SAMPLE_STATUS, updated: 0, failed: 0, cancelled: 0, message: "ok", config_committed: true,
  };

  async function mountRegressionApp(
    respond: (command: string, args: Record<string, unknown>) => unknown,
    withUi = true,
  ) {
    let app!: ReturnType<typeof useApp>;
    function Harness() {
      app = useApp();
      return null;
    }
    mockedInvoke.mockImplementation(async (command, args) => {
      const override = respond(command, (args ?? {}) as Record<string, unknown>);
      if (override !== undefined) return override;
      switch (command) {
        case "get_platform_info": return { ...SAMPLE_PLATFORM, os: "linux" };
        case "get_config": return structuredClone(SAMPLE_CONFIG);
        case "get_status": return SAMPLE_STATUS;
        case "get_protection_health": return SAMPLE_HEALTH;
        case "get_filter_update_progress": return idleProgress;
        case "prepare_filter_update": return "one-use-ticket";
        case "get_linux_system_dns_status":
          return { supported: true, effective: false, desired: false, pending: false, conflict: false };
        default: return null;
      }
    });
    const view = render(<AppProvider>{withUi && <App />}<Harness /></AppProvider>);
    await act(async () => { await Promise.resolve(); });
    expect(app.initialLoading).toBe(false);
    return { get api() { return app; }, unmount: view.unmount };
  }

  it("R8-H1：预取消的正常返回保留全部未提交编辑，回读失败后也按未提交合并", async () => {
    let rejectRead = false;
    const app = await mountRegressionApp((command, args) => {
      if (command === "get_config" && rejectRead) throw new Error("配置回读断连");
      if (command === "update_filters") {
        return { ...completedUpdate, task_id: args.taskId, config_committed: false };
      }
    });
    act(() => app.api.updateConfig((prev) => ({
      ...prev, listen_port: 5353, launch_at_startup: true, use_filters: false, blacklist: "||draft.example^",
    })));
    for (const readFails of [false, true]) {
      rejectRead = readFails;
      await act(async () => {
        const result = await app.api.runManualFilterUpdateAction();
        expect(result?.config_committed).toBe(false);
      });
      expect(app.api.configSyncRequired).toBe(readFails);
      if (readFails) {
        rejectRead = false;
        await act(async () => { await app.api.refreshAll(); });
      }
      expect(app.api.configSyncRequired).toBe(false);
      expect(app.api.configDirty).toBe(true);
      expect(app.api.savedConfig).toMatchObject({ listen_port: 53, launch_at_startup: false });
      expect(app.api.config).toMatchObject({
        listen_port: 5353, launch_at_startup: true, use_filters: false, blacklist: "||draft.example^",
      });
    }
  });

  it("R8-H2/H3/H4：进度失败、其他任务间隙和排队均不能解锁，超时后只能取消自己的任务", async () => {
    let taskId = "";
    let progress: FilterUpdateProgress | null = null;
    let saved = { ...SAMPLE_CONFIG };
    const writes: string[] = [];
    const cancelled: string[] = [];
    const app = await mountRegressionApp((command, args) => {
      if (command === "get_config") return structuredClone(saved);
      if (command === "update_filters") {
        taskId = String(args.taskId);
        throw new Error("请求超时");
      }
      if (command === "get_filter_update_progress") {
        if (!progress) throw new Error("进度暂不可读");
        return progress;
      }
      if (command === "cancel_filter_update") {
        if (args.closeTicket) return progress;
        cancelled.push(String(args.taskId));
        return progress;
      }
      if (["save_config", "start_dns", "stop_dns", "apply_query_log_rule", "take_over_linux_system_dns",
           "restore_linux_system_dns"].includes(command)) {
        writes.push(command);
        return SAMPLE_STATUS;
      }
    });
    act(() => app.api.updateConfig((cfg) => ({ ...cfg, listen_port: 5353 })));
    await act(async () => { await expect(app.api.runManualFilterUpdateAction()).rejects.toThrow("超时"); });
    expect(app.api.filterUpdateTaskId).toBe(taskId);
    expect(app.api.configWriteProtected).toBe(true);
    expect((screen.getByRole("button", { name: "重新同步配置" }) as HTMLButtonElement).disabled).toBe(false);
    expect((screen.getByRole("button", { name: "停止" }) as HTMLButtonElement).disabled).toBe(true);
    const queued = {
      task_id: taskId, phase: "queued" as const, config_committed: false, succeeded: false, cancel_requested: false,
    };
    for (const snapshot of [
      null,
      { ...idleProgress, last_finished_task_id: "unrelated" },
      { ...idleProgress, recent_tasks: [] },
      { ...idleProgress, last_finished_task_id: "other", recent_tasks: [queued] },
    ]) {
      progress = snapshot;
      await act(async () => { await app.api.refreshAll(); });
      expect(app.api.configSyncRequired).toBe(true);
      expect(app.api.configWriteProtected).toBe(true);
      expect(app.api.config?.listen_port).toBe(5353);
    }
    await act(async () => {
      expect(await app.api.saveConfig({ ...SAMPLE_CONFIG, listen_port: 8053 })).toBe(false);
      expect(await app.api.saveConfig()).toBe(false);
      await app.api.handleStartDns();
      await app.api.handleStopDns();
      expect(await app.api.applyQueryLogRuleAction("example.net", "block")).toBeNull();
      expect(await app.api.takeOverLinuxSystemDnsAction()).toBeNull();
      expect(await app.api.restoreLinuxSystemDnsAction()).toBeNull();
    });
    expect(writes).toEqual([]);
    act(() => app.api.navigate("settings"));
    const restore = await screen.findByRole("button", { name: "恢复配置" });
    expect((restore as HTMLButtonElement).disabled).toBe(true);
    progress = { ...idleProgress, running: true, task_id: "other", recent_tasks: [queued] };
    act(() => app.api.navigate("filtering"));
    const cancel = await screen.findByRole("button", { name: "取消更新" });
    await act(async () => { fireEvent.click(cancel); });
    expect(cancelled).toEqual([taskId]);
    expect(screen.queryByText(/正在更新过滤清单/)).toBeNull();
    // B 先结束，最后完成记录随后又被 C 覆盖；仍能从历史表确认 A。
    saved = { ...saved, listen_port: 5353 };
    progress = {
      ...idleProgress, running: true, task_id: "third", last_finished_task_id: "other",
      recent_tasks: [{ ...queued, phase: "finished", config_committed: true, succeeded: true }],
    };
    await act(async () => { await app.api.refreshAll(); });
    expect(app.api.configSyncRequired).toBe(false);
    expect(app.api.configMutationBusy).toBe(false);
    expect(app.api.savedConfig?.listen_port).toBe(5353);
    expect(await app.api.cancelManualFilterUpdateAction()).toBeNull();
    expect(cancelled).toEqual([taskId]);
  });

  it("R8-H2：必须收到精确的作废回执才能释放未送达或服务重启后的写保护", async () => {
    let id = "";
    let closeId = "different";
    const closes: unknown[] = [];
    const app = await mountRegressionApp((command, args) => {
      if (command === "update_filters") {
        id = String(args.taskId);
        expect(args.ticket).toBe("one-use-ticket");
        throw new Error("服务断连");
      }
      if (command === "get_filter_update_progress") return { ...idleProgress, recent_tasks: [] };
      if (command === "cancel_filter_update") {
        closes.push(args);
        return { ...idleProgress, closed_task_id: closeId };
      }
    }, false);
    act(() => app.api.updateConfig((prev) => ({ ...prev, launch_at_startup: true })));
    await act(async () => { await expect(app.api.runManualFilterUpdateAction()).rejects.toThrow("服务断连"); });
    await act(async () => { await app.api.refreshAll(); });
    expect(app.api.configWriteProtected).toBe(true);
    expect(closes).toEqual([{ taskId: id, closeTicket: "one-use-ticket" }]);
    closeId = id;
    await act(async () => { await Promise.all([app.api.refreshAll(), app.api.refreshAll()]); });
    expect(closes).toHaveLength(2);
    expect(app.api.configSyncRequired).toBe(false);
    expect(app.api.config?.launch_at_startup).toBe(true);
    expect(app.api.configDirty).toBe(true);
  });

  it("R8-M2：超时任务已确认提交或在接管前才确认提交，Linux 接管和恢复均使用已提交端口", async () => {
    for (const committedAtTimeout of [true, false]) {
      let id = "";
      let committed = committedAtTimeout;
      let finished = false;
      let server = { ...SAMPLE_CONFIG, enabled: false, listen_port: 53 };
      const app = await mountRegressionApp((command, args) => {
        if (command === "get_config") return structuredClone(server);
        if (command === "update_filters") {
          id = String(args.taskId);
          server = structuredClone(args.config as AppConfig);
          throw new Error("请求超时");
        }
        if (command === "get_filter_update_progress") {
          return finished
            ? { ...idleProgress, last_finished_task_id: id, last_finished_config_committed: true }
            : { ...idleProgress, running: true, task_id: id, config_committed: committed };
        }
        if (command === "take_over_linux_system_dns" || command === "restore_linux_system_dns") {
          server = { ...server, enabled: command === "take_over_linux_system_dns", listen_port: 53 };
          return { supported: true, effective: server.enabled, pending: false, conflict: false };
        }
      }, false);
      act(() => app.api.updateConfig((prev) => ({ ...prev, listen_port: 5353 })));
      await act(async () => { await expect(app.api.runManualFilterUpdateAction()).rejects.toThrow("超时"); });
      expect(app.api.configWriteProtected).toBe(!committedAtTimeout);
      committed = true;
      await act(async () => {
        const result = committedAtTimeout
          ? await app.api.takeOverLinuxSystemDnsAction()
          : await app.api.restoreLinuxSystemDnsAction();
        expect(result).not.toBeNull();
      });
      expect(app.api.configSyncRequired).toBe(true);
      expect(app.api.filterUpdateTaskId).toBe(id);
      expect(app.api.config?.listen_port).toBe(53);
      finished = true;
      await act(async () => { await app.api.refreshAll(); });
      expect(app.api.config?.listen_port).toBe(53);
      expect(app.api.configSyncRequired).toBe(false);
      app.unmount();
    }
  });

  it("R8-M3：实际过滤页连点取消与慢轮询共享在途请求，切页后仍保留取消身份", async () => {
    const update = deferred<FilterUpdateResult>();
    const slowProgress = deferred<FilterUpdateProgress>();
    const slowCancel = deferred<FilterUpdateProgress>();
    let stall = false;
    let id = "";
    let progressCalls = 0;
    const cancelIds: string[] = [];
    const app = await mountRegressionApp((command, args) => {
      if (command === "update_filters") {
        id = String(args.taskId);
        return update.promise;
      }
      if (command === "get_filter_update_progress" && stall) {
        progressCalls += 1;
        return slowProgress.promise;
      }
      if (command === "cancel_filter_update") {
        cancelIds.push(String(args.taskId));
        return slowCancel.promise;
      }
    });
    act(() => app.api.navigate("filtering"));
    const start = await screen.findByRole("button", { name: "立即更新全部" });
    await act(async () => { await Promise.resolve(); });
    vi.useFakeTimers();
    try {
      stall = true;
      await act(async () => { fireEvent.click(start); });
      expect(id).toMatch(/^fu-/);
      const cancel = screen.getByRole("button", { name: "取消更新" }) as HTMLButtonElement;
      let repeated!: Promise<unknown>;
      act(() => {
        fireEvent.click(cancel);
        fireEvent.click(cancel);
        repeated = app.api.cancelManualFilterUpdateAction();
      });
      expect(cancel.disabled).toBe(true);
      await act(async () => { await vi.advanceTimersByTimeAsync(2100); });
      expect(cancelIds).toEqual([id]);
      expect(progressCalls).toBe(1);
      await act(async () => {
        slowCancel.resolve(idleProgress);
        await repeated;
        await vi.advanceTimersByTimeAsync(1500);
      });
      expect(progressCalls).toBe(1);
      act(() => app.api.navigate("overview"));
      await act(async () => { app.api.navigate("filtering"); });
      expect(screen.getByRole("button", { name: "取消更新" })).toBeTruthy();
      expect(progressCalls).toBe(1);
      await act(async () => {
        stall = false;
        slowProgress.resolve({ ...idleProgress, task_id: id, running: true, cancel_requested: true });
        update.resolve({ ...completedUpdate, task_id: id });
        await vi.advanceTimersByTimeAsync(800);
      });
      expect(cancelIds).toEqual([id]);
      expect(screen.getByRole("button", { name: "立即更新全部" })).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });

  it("R8-H4：请求超时后等待进度确认期间仍能定向取消原任务", async () => {
    const slowProgress = deferred<FilterUpdateProgress>();
    let id = "";
    const cancellations: string[] = [];
    const app = await mountRegressionApp((command, args) => {
      if (command === "update_filters") {
        id = String(args.taskId);
        throw new Error("请求超时");
      }
      if (command === "get_filter_update_progress") return slowProgress.promise;
      if (command === "cancel_filter_update") {
        cancellations.push(String(args.taskId));
        return { ...idleProgress, task_id: id, running: true, cancel_requested: true };
      }
    }, false);
    let update!: Promise<unknown>;
    await act(async () => {
      update = expect(app.api.runManualFilterUpdateAction()).rejects.toThrow("超时");
    });
    expect(id).toMatch(/^fu-/);
    await act(async () => { await app.api.cancelManualFilterUpdateAction(); });
    expect(cancellations).toEqual([id]);
    await act(async () => {
      slowProgress.resolve({ ...idleProgress, running: true, task_id: "other" });
      await update;
    });
    expect(app.api.filterUpdateTaskId).toBe(id);
    expect(app.api.configWriteProtected).toBe(true);
  });

  it("R8-H4：只允许用明确绑定的运行任务取消，匿名自动更新不会触发全局取消", async () => {
    let id: string | null = null;
    const cancels: unknown[] = [];
    const app = await mountRegressionApp((command, args) => {
      if (command === "get_filter_update_progress") return { ...idleProgress, running: true, task_id: id };
      if (command === "cancel_filter_update") {
        cancels.push(args);
        return idleProgress;
      }
    });
    act(() => app.api.navigate("filtering"));
    const anonymous = await screen.findByRole("button", { name: "取消更新" }) as HTMLButtonElement;
    expect(anonymous.disabled).toBe(true);
    fireEvent.click(anonymous);
    expect(await app.api.cancelManualFilterUpdateAction()).toBeNull();
    expect(cancels).toHaveLength(0);
    id = "bound-task";
    act(() => app.api.navigate("overview"));
    act(() => app.api.navigate("filtering"));
    await waitFor(() => expect((screen.getByRole("button", { name: "取消更新" }) as HTMLButtonElement).disabled).toBe(false));
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "取消更新" })); });
    expect(cancels).toEqual([{ taskId: id }]);
  });

  it("R8-M4：旧清缓存响应与补拉失败不能回退完整运行快照、统计来源或托盘", async () => {
    const clear = deferred<RuntimeStatus>();
    const fresh: RuntimeStatus = {
      ...SAMPLE_STATUS, running: false, listen_addr: "127.0.0.1:5353",
      protection_paused: true, protection_paused_until: 2000000000,
      stats_source: "runtime", log_stats_window_hours: null, log_stats_error: null,
      stats: { ...SAMPLE_STATUS.stats, queries: 7654 },
    };
    let fail = false;
    const app = await mountRegressionApp((command) => {
      if (command === "get_protection_health") throw new Error("无健康快照");
      if (command === "get_status" && fail) throw new Error("补拉失败");
      if (command === "save_config") return fresh;
      if (command === "clear_dns_cache") return clear.promise;
    });
    let old!: Promise<void>;
    act(() => { old = app.api.handleClearDnsCache(); });
    await act(async () => {
      expect(await app.api.saveConfig({ ...SAMPLE_CONFIG, statistics_enabled: false, listen_port: 5353 })).toBe(true);
    });
    fail = true;
    await act(async () => {
      clear.resolve({ ...SAMPLE_STATUS, stats_source: "persisted", log_stats_window_hours: 720, log_stats_error: "stale" });
      await old;
    });
    expect(app.api.status).toEqual(fresh);
    expect(app.api.statusStatsMode).toBe("runtime");
    expect(app.api.statusActualWindowHours).toBeNull();
    expect(screen.getByText("DNS 服务已停止")).toBeTruthy();
    expect(screen.getByText("7,654")).toBeTruthy();
    const tray = mockedInvoke.mock.calls.filter(([command]) => command === "set_tray_runtime_status");
    expect(tray.at(-1)?.[1]).toMatchObject({ running: false, protectionPaused: true });
  });

  it("R8-M4：同一统计代次内的旧操作也不能覆盖更新的运行快照", async () => {
    const clear = deferred<RuntimeStatus>();
    const latest = { ...SAMPLE_STATUS, running: false, listen_addr: "127.0.0.1:5555" };
    let calls = 0;
    const app = await mountRegressionApp((command) => {
      if (command === "clear_dns_cache") return clear.promise;
      if (command === "get_status") {
        calls += 1;
        if (calls > 2) throw new Error("补拉失败");
        return calls === 1 ? SAMPLE_STATUS : latest;
      }
    }, false);
    let old!: Promise<void>;
    act(() => { old = app.api.handleClearDnsCache(); });
    await act(async () => { await app.api.refreshStatusOnly(true); });
    await act(async () => {
      clear.resolve(SAMPLE_STATUS);
      await old;
    });
    expect(app.api.status).toEqual(latest);
  });

  it("R8-M4/M5：非默认窗口原子保留来源和时间范围，聚合与补拉均失败后可在概览重试", async () => {
    const stats24: RuntimeStatus = {
      ...SAMPLE_STATUS, stats_source: "persisted", log_stats_window_hours: 24, log_stats_error: null,
      stats: { ...SAMPLE_STATUS.stats, queries: 2468 },
    };
    const followUp = deferred<RuntimeStatus>();
    let mode: "ready" | "pending" | "failed" = "ready";
    const app = await mountRegressionApp((command, args) => {
      if (command === "get_status" && args.statisticsHours === 24) {
        if (mode === "failed") throw new Error("窗口补拉失败");
        return mode === "pending" ? followUp.promise : stats24;
      }
      if (command === "clear_dns_cache") {
        return {
          ...SAMPLE_STATUS, stats_source: "persisted", log_stats_window_hours: 720,
          log_stats_error: mode === "failed" ? "聚合失败" : null,
        };
      }
    });
    await act(async () => { app.api.setStatisticsHours(24); });
    expect(screen.getByText("2,468")).toBeTruthy();
    mode = "pending";
    await act(async () => { await app.api.handleClearDnsCache(); });
    expect(app.api.status).toMatchObject({
      stats_source: "persisted", log_stats_window_hours: 24, log_stats_error: null, stats: { queries: 2468 },
    });
    await act(async () => { followUp.resolve(stats24); });
    mode = "failed";
    await act(async () => { await app.api.handleClearDnsCache(); });
    expect(app.api.statusStatsMode).toBeNull();
    expect(screen.queryByText("2,468")).toBeNull();
    expect(screen.getByText(/窗口补拉失败/)).toBeTruthy();
    mode = "ready";
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "重试" })); });
    expect(screen.getByText("2,468")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "重试" })).toBeNull();
  });

  it("R8-M6：真实周期轮询识别跨标签页统计开关和保留期变化，只补拉一次并保留草稿", async () => {
    vi.useFakeTimers();
    let saved = { ...SAMPLE_CONFIG };
    const gate = deferred<AppConfig>();
    let calls = 0;
    const app = await mountRegressionApp((command) => {
      if (command === "get_config") return ++calls === 2 ? gate.promise : structuredClone(saved);
      if (command === "get_status") {
        return {
          ...SAMPLE_STATUS, stats_source: saved.statistics_enabled ? "persisted" : "runtime",
          log_stats_window_hours: saved.statistics_enabled ? saved.statistics_retention_hours : null,
          stats: { ...SAMPLE_STATUS.stats, queries: saved.statistics_enabled ? 12345 : 9876 },
        };
      }
    });
    act(() => app.api.updateConfig((prev) => ({ ...prev, blacklist: "||draft.test^", statistics_retention_hours: 168 })));
    saved = { ...saved, statistics_enabled: false };
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(calls).toBe(2);
    act(() => app.api.updateConfig((prev) => ({ ...prev, listen_port: 5353 })));
    await act(async () => { gate.resolve(saved); });
    expect(app.api.savedConfig?.statistics_enabled).toBe(false);
    expect(app.api.config?.statistics_enabled).toBe(false);
    expect(screen.getByText("9,876")).toBeTruthy();
    saved = { ...saved, statistics_enabled: true };
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(calls).toBe(3);
    saved = { ...saved, statistics_retention_hours: 24 };
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(calls).toBe(4);
    expect(app.api.savedConfig?.statistics_retention_hours).toBe(24);
    expect(screen.getByText("12,345")).toBeTruthy();
    expect(app.api.config).toMatchObject({ statistics_retention_hours: 168, listen_port: 5353, blacklist: "||draft.test^" });
    expect(app.api.configDirty).toBe(true);
  });

  it("R8-M6：慢补读期间冲突消失又切换时不重叠读取，也不采纳已过期的配置", async () => {
    const slowConfig = deferred<AppConfig>();
    let saved = { ...SAMPLE_CONFIG };
    let calls = 0;
    const app = await mountRegressionApp((command) => {
      if (command === "get_config") return ++calls === 2 ? slowConfig.promise : structuredClone(saved);
      if (command === "get_status") {
        return {
          ...SAMPLE_STATUS, stats_source: saved.statistics_enabled ? "persisted" : "runtime",
          log_stats_window_hours: saved.statistics_enabled ? saved.statistics_retention_hours : null,
        };
      }
    }, false);
    const poll = async () => {
      await act(async () => { await app.api.refreshStatusOnly(false, undefined, true); });
    };
    const obsolete = { ...saved, statistics_enabled: false };
    saved = obsolete;
    await poll();
    saved = { ...SAMPLE_CONFIG };
    await act(async () => { await app.api.refreshStatusOnly(true); });
    saved = { ...saved, statistics_retention_hours: 24 };
    await poll();
    expect(calls).toBe(2);
    await act(async () => { slowConfig.resolve(obsolete); });
    expect(app.api.savedConfig?.statistics_enabled).toBe(true);
    await poll();
    expect(calls).toBe(3);
    expect(app.api.savedConfig?.statistics_retention_hours).toBe(24);
  });

  it("R8-M7：同一毫秒不同页面发起更新时，随机任务 ID 和回退路径均隔离", async () => {
    const ids: string[] = [];
    const submit = async () => {
      const app = await mountRegressionApp((command, args) => {
        if (command === "update_filters") {
          ids.push(String(args.taskId));
          return { ...completedUpdate, task_id: args.taskId };
        }
      }, false);
      await act(async () => { await app.api.runManualFilterUpdateAction(); });
      app.unmount();
    };
    vi.spyOn(Date, "now").mockReturnValue(1735360000000);
    await submit();
    await submit();
    let seed = 0;
    try {
      vi.stubGlobal("crypto", { getRandomValues: (bytes: Uint8Array) => bytes.fill(++seed) });
      await submit();
      await submit();
      vi.stubGlobal("crypto", undefined);
      await submit();
      await submit();
    } finally {
      vi.unstubAllGlobals();
    }
    expect(seed).toBe(2);
    expect(new Set(ids).size).toBe(6);
    for (const id of ids) expect(id).toMatch(/^fu-[a-f0-9-]{32,36}$/);
  });

  it("概览展示持久化窗口缓存命中统计，DNS 引擎页独立展示当前内存实时缓存指标", async () => {
    const dualStatus: RuntimeStatus = {
      ...SAMPLE_STATUS,
      stats_source: "persisted",
      log_stats_window_hours: SAMPLE_CONFIG.statistics_retention_hours,
      stats: {
        ...SAMPLE_STATUS.stats,
        cache_hits: 600,
        cache_misses: 400,
        runtime_cache_hits: 12,
        runtime_cache_misses: 28,
      },
    };
    mockedInvoke.mockImplementation(async (cmd: string) => {
      switch (cmd) {
        case "get_platform_info":
          return SAMPLE_PLATFORM;
        case "get_protection_health":
          return SAMPLE_HEALTH;
        case "get_config":
          return SAMPLE_CONFIG;
        case "get_status":
          return dualStatus;
        case "get_preset_catalog":
          return { filters: [], upstreams: [] };
        default:
          return null;
      }
    });

    render(
      <AppProvider>
        <App />
      </AppProvider>,
    );

    // 概览页展示持久化窗口的缓存命中率（600 / 1000 = 60%）与累计命中数 600
    expect(await screen.findByText("60%")).toBeTruthy();
    expect(screen.getByText(/命中 600/)).toBeTruthy();

    // 切到 DNS 引擎页，展示进程重启后的实时内存缓存指标（12 / 40 = 30%，12 / 28）
    fireEvent.click(screen.getByRole("button", { name: "DNS 引擎" }));
    expect(await screen.findByText("12 / 28")).toBeTruthy();
    expect(screen.getByText("30%")).toBeTruthy();
  });

  it("M3：跨标签页失败登录不会中止另一标签页正在进行的注销，仅成功登录才广播中止", async () => {
    delete (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    const failedLoginGate = deferred<Response>();
    const successLoginGate = deferred<Response>();
    const logoutGate = deferred<Response>();
    let loginAttempt = 0;
    let logoutSignal: AbortSignal | undefined;
    const postedBroadcasts: unknown[] = [];

    const origBC = globalThis.BroadcastChannel;
    const channels = new Set<FakeBroadcastChannel>();
    class FakeBroadcastChannel {
      name: string;
      private listeners = new Set<(event: MessageEvent) => void>();
      constructor(name: string) {
        this.name = name;
        channels.add(this);
      }
      addEventListener(_type: string, listener: (event: MessageEvent) => void) {
        this.listeners.add(listener);
      }
      postMessage(data: unknown) {
        postedBroadcasts.push(data);
        for (const ch of channels) {
          if (ch !== this && ch.name === this.name) {
            for (const listener of ch.listeners) {
              listener({ data } as MessageEvent);
            }
          }
        }
      }
      close() {
        channels.delete(this);
      }
    }
    Object.defineProperty(globalThis, "BroadcastChannel", {
      configurable: true,
      writable: true,
      value: FakeBroadcastChannel,
    });

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/auth/login")) {
        loginAttempt += 1;
        return loginAttempt === 1 ? failedLoginGate.promise : successLoginGate.promise;
      }
      if (url.includes("/auth/logout")) {
        logoutSignal = init?.signal ?? undefined;
        return new Promise<Response>((resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new DOMException("Aborted", "AbortError"));
          });
          void logoutGate.promise.then(resolve, reject);
        });
      }
      return Promise.resolve(new Response(JSON.stringify({ ok: true }), { status: 200 }));
    });

    try {
      // 模拟两个独立标签页各自持有独立的 api 模块实例
      vi.resetModules();
      const tabA = await import("./api");
      vi.resetModules();
      const tabB = await import("./api");

      // 1. 标签页 A 发起注销，标签页 B 发起密码错误的登录 -> 不广播且不中止标签页 A 的正常注销
      const logoutPromise = tabA.logoutWebAdmin();
      const wrongLoginPromise = tabB.loginWebAdmin("wrong-password");
      expect(postedBroadcasts).toHaveLength(0);
      expect(logoutSignal?.aborted).toBe(false);

      failedLoginGate.resolve(
        new Response(JSON.stringify({ error: "密码错误" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        }),
      );
      await expect(wrongLoginPromise).rejects.toThrow(/密码错误/);
      expect(postedBroadcasts).toHaveLength(0);
      expect(logoutSignal?.aborted).toBe(false);

      // 2. 标签页 B 用正确密码登录成功 -> 广播跨标签登录事件 -> 立即中止标签页 A 仍在途的注销
      const okLoginPromise = tabB.loginWebAdmin("fixture-password");
      expect(logoutSignal?.aborted).toBe(false);
      successLoginGate.resolve(new Response(JSON.stringify({ ok: true }), { status: 200 }));
      await okLoginPromise;

      expect(postedBroadcasts.filter((msg) => msg === "login").length).toBeGreaterThanOrEqual(1);
      expect(logoutSignal?.aborted).toBe(true);
      await expect(logoutPromise).rejects.toThrow(/Aborted|AbortError/);
    } finally {
      fetchSpy.mockRestore();
      Object.defineProperty(globalThis, "BroadcastChannel", {
        configurable: true,
        writable: true,
        value: origBC,
      });
    }
  });
});
