import { invoke } from "@tauri-apps/api/core";
import { t } from "./i18n";
import type {
  AppConfig,
  ClientInsightsResponse,
  DnsDiagnosticReport,
  EnhancedDnsDiagnosticReport,
  FilterCacheClearResult,
  FilterUpdateProgress,
  FilterUpdateResult,
  LinuxSystemDnsStatus,
  MacosServiceStatus,
  MacosSystemDnsStatus,
  PlatformInfo,
  PresetCatalog,
  ProtectionHealth,
  QueryLogPage,
  QueryLogQuery,
  QueryLogRuleAction,
  QueryLogRuleActionResult,
  RuleAnalysis,
  RuntimeStatus,
  StorageInfo,
  StorageTargetInfo,
  WebAuthState,
  WindowsServiceStatus,
  WindowsSystemDnsFallbackSelection,
  WindowsSystemDnsStatus,
} from "./types";

export type QueryLogRequest = QueryLogQuery & {
  page: number;
  pageSize: number;
  cursor: string | null;
};

export type DiagnoseDnsRequest = {
  domain: string;
  queryType: string;
  clientIp?: string | null;
  mode?: "preview" | "resolve";
  probeAllUpstreams?: boolean;
};

type WebRoute = {
  method: "GET" | "POST" | "PUT" | "DELETE";
  path: string;
  body?: (args: Record<string, unknown>) => unknown;
  contentType?: "application/json" | "text/plain";
  timeoutMs?: number;
};

const DEFAULT_WEB_READ_TIMEOUT_MS = 15_000;
const DEFAULT_WEB_WRITE_TIMEOUT_MS = 30_000;
const FILTER_UPDATE_TIMEOUT_MS = 180_000;

export const WEB_ROUTES: Record<string, WebRoute> = {
  get_web_version: { method: "GET", path: "/api/v1/admin/version" },
  get_web_auth_state: { method: "GET", path: "/api/v1/admin/auth/state" },
  web_auth_setup: { method: "POST", path: "/api/v1/admin/auth/setup" },
  web_auth_login: { method: "POST", path: "/api/v1/admin/auth/login" },
  web_auth_logout: { method: "POST", path: "/api/v1/admin/auth/logout" },
  web_auth_change_password: { method: "POST", path: "/api/v1/admin/auth/password" },
  get_platform_info: { method: "GET", path: "/api/v1/admin/platform" },
  get_protection_health: { method: "GET", path: "/api/v1/admin/health/protection" },
  get_preset_catalog: { method: "GET", path: "/api/v1/admin/presets" },
  get_client_insights: { method: "POST", path: "/api/v1/admin/clients/insights" },
  diagnose_dns: { method: "POST", path: "/api/v1/admin/diagnostics/trace" },
  analyze_custom_rules: { method: "POST", path: "/api/v1/admin/rules/analyze" },
  get_config: { method: "GET", path: "/api/v1/admin/config" },
  save_config: {
    method: "PUT",
    path: "/api/v1/admin/config",
    body: (args) => args.config,
  },
  import_config_content: {
    method: "POST",
    path: "/api/v1/admin/config/import",
    body: (args) => args.content,
    contentType: "text/plain",
  },
  get_status: { method: "POST", path: "/api/v1/admin/status/query" },
  get_query_logs: { method: "POST", path: "/api/v1/admin/query-logs/search" },
  clear_query_logs: { method: "DELETE", path: "/api/v1/admin/query-logs" },
  apply_query_log_rule: { method: "POST", path: "/api/v1/admin/query-logs/rule" },
  run_dns_diagnostic: { method: "POST", path: "/api/v1/admin/diagnostics/query" },
  export_diagnostic_report: { method: "POST", path: "/api/v1/admin/diagnostics/export" },
  clear_statistics: { method: "DELETE", path: "/api/v1/admin/statistics" },
  clear_security_events: { method: "DELETE", path: "/api/v1/admin/security-events" },
  prepare_filter_update: {
    method: "POST",
    path: "/api/v1/admin/filters/prepare",
    body: (args) => ({ task_id: args.taskId }),
  },
  update_filters: {
    method: "POST",
    path: "/api/v1/admin/filters/update",
    body: (args) => ({
      config: args.config,
      filter_ids: args.filterIds ?? null,
      task_id: args.taskId ?? null,
      ticket: args.ticket,
    }),
    timeoutMs: FILTER_UPDATE_TIMEOUT_MS,
  },
  get_filter_update_progress: { method: "GET", path: "/api/v1/admin/filters/progress" },
  cancel_filter_update: {
    method: "POST",
    path: "/api/v1/admin/filters/cancel",
    body: (args) => ({ task_id: args.taskId, close_ticket: args.closeTicket }),
  },
  start_dns: { method: "POST", path: "/api/v1/admin/dns/start" },
  stop_dns: { method: "POST", path: "/api/v1/admin/dns/stop" },
  pause_protection: { method: "POST", path: "/api/v1/admin/dns/pause" },
  resume_protection: { method: "POST", path: "/api/v1/admin/dns/resume" },
  clear_dns_cache: { method: "DELETE", path: "/api/v1/admin/dns/cache" },
  clear_filter_cache: { method: "DELETE", path: "/api/v1/admin/filters/cache" },
  get_storage_info: { method: "GET", path: "/api/v1/admin/storage" },
  get_linux_system_dns_status: { method: "GET", path: "/api/v1/admin/system-dns" },
  take_over_linux_system_dns: { method: "POST", path: "/api/v1/admin/system-dns/takeover" },
  restore_linux_system_dns: { method: "POST", path: "/api/v1/admin/system-dns/restore" },
};

export function isPreviewMode(): boolean {
  if (!import.meta.env.DEV || typeof window === "undefined") {
    return false;
  }
  return new URLSearchParams(window.location.search).has("preview");
}

export function isTauriRuntime(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  if ("__TAURI_INTERNALS__" in window) {
    return true;
  }
  if (isPreviewMode()) {
    const mode = new URLSearchParams(window.location.search).get("preview");
    return mode !== "web";
  }
  return false;
}

export type WebAuthRejection = "setup_required" | "unauthenticated" | "already_configured";

export class WebAuthError extends Error {
  constructor(
    readonly reason: WebAuthRejection,
    message: string,
  ) {
    super(message);
    this.name = "WebAuthError";
  }
}

type UnauthorizedHandler = (error: WebAuthError) => void;
let unauthorizedHandler: UnauthorizedHandler | null = null;
// 每次登录成功或登出/锁定都会推进代次，阻止旧会话迟到的 401/403 误踢当前新会话。
let webAuthGeneration = 0;
// 跟踪在途的 Web 注销请求，确保重新登录或 401 锁定前立即中止旧注销，防止迟到的 Set-Cookie(Max-Age=0) 删除新会话 Cookie。
let activeLogoutController: AbortController | null = null;
let activeLogoutPromise: Promise<void> | null = null;

const WEB_AUTH_SYNC_KEY = "dnsblackhole_web_auth_login_nonce";
let crossTabChannel: BroadcastChannel | null = null;
let crossTabListenersInstalled = false;

function ensureCrossTabAuthListeners(): void {
  if (crossTabListenersInstalled || typeof window === "undefined") {
    return;
  }
  crossTabListenersInstalled = true;
  if (typeof BroadcastChannel === "function") {
    try {
      crossTabChannel = new BroadcastChannel("dnsblackhole_web_auth");
      crossTabChannel.addEventListener("message", (event) => {
        if (event.data === "login") {
          abortPendingLogout();
        }
      });
    } catch {
      crossTabChannel = null;
    }
  }
  window.addEventListener("storage", (event) => {
    if (event.key === WEB_AUTH_SYNC_KEY && event.newValue) {
      abortPendingLogout();
    }
  });
}

function broadcastCrossTabLogin(): void {
  ensureCrossTabAuthListeners();
  try {
    crossTabChannel?.postMessage("login");
  } catch {
    // 忽略跨标签广播异常
  }
  try {
    window.localStorage?.setItem(WEB_AUTH_SYNC_KEY, `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`);
  } catch {
    // 忽略受限存储环境
  }
}

export function abortPendingLogout(): void {
  const controller = activeLogoutController;
  activeLogoutController = null;
  activeLogoutPromise = null;
  if (controller) {
    controller.abort();
  }
}

export function advanceWebAuthGeneration(): number {
  abortPendingLogout();
  webAuthGeneration += 1;
  return webAuthGeneration;
}

export function setWebAuthRejectionHandler(handler: UnauthorizedHandler | null): void {
  unauthorizedHandler = handler;
}

type InvokeOptions = {
  signal?: AbortSignal;
  background?: boolean;
};

async function timedInvoke<T>(
  command: string,
  args?: Record<string, unknown>,
  options?: AbortSignal | InvokeOptions,
): Promise<T> {
  const normalized: InvokeOptions =
    options instanceof AbortSignal ? { signal: options } : (options ?? {});

  // 仅开发模式且显式携带 ?preview= 参数时动态加载演示桥，确保生产构建彻底剔除 demo-bridge。
  if (import.meta.env.DEV && isPreviewMode()) {
    const { tryDemoInvoke } = await import("./demo-bridge");
    const demoResult = tryDemoInvoke<T>(command, args ?? {});
    if (demoResult !== null) {
      return demoResult;
    }
  }
  const hasRealTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
  return hasRealTauri
    ? invoke<T>(command, args)
    : webInvoke<T>(command, args ?? {}, normalized);
}

async function webInvoke<T>(
  command: string,
  args: Record<string, unknown>,
  options: InvokeOptions = {},
): Promise<T> {
  const { signal: externalSignal, background = false } = options;
  if (["record_frontend_timing", "set_tray_locale", "set_tray_runtime_status"].includes(command)) {
    return undefined as T;
  }
  if (command === "detect_system_proxy") {
    return null as T;
  }
  const route = WEB_ROUTES[command];
  if (!route) {
    throw new Error(`Web 管理后台不支持桌面专属操作：${command}`);
  }
  const headers = new Headers({ Accept: "application/json" });
  if (background) {
    // 告知 Web 服务端本次为定时后台刷新：仍须严格鉴权，但不得续期用户空闲超时。
    headers.set("X-DnsBlackhole-Background", "1");
  }
  const mutation = route.method !== "GET";
  if (mutation) {
    headers.set("Content-Type", route.contentType ?? "application/json");
  }
  const requestBody = route.body ? route.body(args) : args;
  const body = mutation
    ? route.contentType === "text/plain"
      ? String(requestBody ?? "")
      : JSON.stringify(requestBody)
    : undefined;

  const authGenAtStart = webAuthGeneration;
  const controller = new AbortController();
  const timeoutMs = route.timeoutMs ?? (mutation ? DEFAULT_WEB_WRITE_TIMEOUT_MS : DEFAULT_WEB_READ_TIMEOUT_MS);
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  const onExternalAbort = () => controller.abort();
  externalSignal?.addEventListener("abort", onExternalAbort, { once: true });

  try {
    const response = await fetch(route.path, {
      method: route.method,
      headers,
      body,
      signal: controller.signal,
    });
    const payload = await readWebResponse(response);
    if (!response.ok) {
      const rejection = webAuthRejection(payload, response.status);
      if (rejection) {
        const error = new WebAuthError(rejection, webErrorMessage(payload, response.status));
        if (!AUTH_ENDPOINT_COMMANDS.has(command) && authGenAtStart === webAuthGeneration) {
          unauthorizedHandler?.(error);
        }
        throw error;
      }
      throw new Error(webErrorMessage(payload, response.status));
    }
    return payload as T;
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") {
      if (externalSignal?.aborted) {
        throw error;
      }
      throw new Error("请求超时，请检查服务状态后重试");
    }
    throw error;
  } finally {
    window.clearTimeout(timer);
    externalSignal?.removeEventListener("abort", onExternalAbort);
  }
}

const AUTH_ENDPOINT_COMMANDS = new Set([
  "get_web_auth_state",
  "web_auth_setup",
  "web_auth_login",
  "web_auth_logout",
]);

function webAuthRejection(payload: unknown, status: number): WebAuthRejection | null {
  if (status !== 401 && status !== 403 && status !== 409) {
    return null;
  }
  const code =
    payload && typeof payload === "object" && "code" in payload
      ? String((payload as { code: unknown }).code)
      : "";
  if (code === "setup_required" || code === "unauthenticated" || code === "already_configured") {
    return code;
  }
  return null;
}

async function readWebResponse(response: Response): Promise<unknown> {
  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    return response.json();
  }
  return response.text();
}

function webErrorMessage(payload: unknown, status: number): string {
  if (payload && typeof payload === "object" && "error" in payload) {
    return String((payload as { error: unknown }).error);
  }
  return `Web 管理请求失败（HTTP ${status}）`;
}

export function getWebVersion(): Promise<string> {
  return timedInvoke<string>("get_web_version", {});
}

export function getWebAuthState(): Promise<WebAuthState> {
  return timedInvoke<WebAuthState>("get_web_auth_state", {});
}

export function setupWebAdminPassword(password: string): Promise<void> {
  abortPendingLogout();
  return timedInvoke<void>("web_auth_setup", { password }).then((res) => {
    // 仅在设置密码成功后再广播跨标签登录事件，避免失败尝试误中止其他标签页正在进行的正常注销。
    abortPendingLogout();
    broadcastCrossTabLogin();
    return res;
  });
}

export function loginWebAdmin(password: string): Promise<void> {
  abortPendingLogout();
  return timedInvoke<void>("web_auth_login", { password }).then((res) => {
    // 仅在登录验证成功后再广播跨标签登录事件，避免密码错误误中止其他标签页的正常注销。
    abortPendingLogout();
    broadcastCrossTabLogin();
    return res;
  });
}

export function logoutWebAdmin(): Promise<void> {
  ensureCrossTabAuthListeners();
  // 同一会话重复触发注销时复用在途请求，避免第二次注销中止第一次、再被锁定反杀第二次。
  if (activeLogoutPromise) {
    return activeLogoutPromise;
  }
  const controller = new AbortController();
  activeLogoutController = controller;
  const promise = timedInvoke<void>("web_auth_logout", {}, controller.signal).finally(() => {
    if (activeLogoutController === controller) {
      activeLogoutController = null;
      activeLogoutPromise = null;
    }
  });
  activeLogoutPromise = promise;
  return promise;
}

export function changeWebAdminPassword(currentPassword: string, newPassword: string): Promise<void> {
  return timedInvoke<void>("web_auth_change_password", { currentPassword, newPassword });
}

export function getPlatformInfo(background = false): Promise<PlatformInfo> {
  return timedInvoke<PlatformInfo>("get_platform_info", undefined, { background });
}

export function getProtectionHealth(background = false): Promise<ProtectionHealth> {
  return timedInvoke<ProtectionHealth>("get_protection_health", undefined, { background });
}

export function getPresetCatalog(): Promise<PresetCatalog> {
  return timedInvoke<PresetCatalog>("get_preset_catalog");
}

export function getClientInsights(hours?: number | null, limit = 200): Promise<ClientInsightsResponse> {
  return timedInvoke<ClientInsightsResponse>("get_client_insights", {
    hours: hours ?? null,
    limit,
  });
}

export function diagnoseDns(request: DiagnoseDnsRequest): Promise<EnhancedDnsDiagnosticReport> {
  return timedInvoke<EnhancedDnsDiagnosticReport>("diagnose_dns", {
    domain: request.domain,
    queryType: request.queryType,
    clientIp: request.clientIp || null,
    mode: request.mode ?? "resolve",
    probeAllUpstreams: request.probeAllUpstreams ?? false,
  });
}

export function analyzeCustomRules(rules: string): Promise<RuleAnalysis> {
  return timedInvoke<RuleAnalysis>("analyze_custom_rules", { rules });
}

export function getConfig(background = false): Promise<AppConfig> {
  return timedInvoke<AppConfig>("get_config", undefined, { background });
}

export function saveConfig(config: AppConfig): Promise<RuntimeStatus> {
  return timedInvoke<RuntimeStatus>("save_config", { config });
}

export function getStatus(
  force: boolean,
  includeLogStats = true,
  statisticsHours?: number,
  background = false,
): Promise<RuntimeStatus> {
  return timedInvoke<RuntimeStatus>(
    "get_status",
    {
      force,
      includeLogStats,
      statisticsHours: statisticsHours ?? null,
    },
    { background },
  );
}

export function getQueryLogs(
  request: QueryLogRequest,
  signal?: AbortSignal,
  background = false,
): Promise<QueryLogPage> {
  return timedInvoke<QueryLogPage>("get_query_logs", request, { signal, background });
}

export function clearQueryLogs(): Promise<RuntimeStatus> {
  return timedInvoke<RuntimeStatus>("clear_query_logs");
}

export function applyQueryLogRule(
  domain: string,
  action: QueryLogRuleAction,
  target?: string,
): Promise<QueryLogRuleActionResult> {
  return timedInvoke<QueryLogRuleActionResult>("apply_query_log_rule", { domain, action, target });
}

export function runDnsDiagnostic(
  domain: string,
  queryType: string,
  clientIp?: string,
): Promise<DnsDiagnosticReport> {
  return timedInvoke<DnsDiagnosticReport>("run_dns_diagnostic", {
    domain,
    queryType,
    clientIp: clientIp || null,
  });
}

export function exportConfigFile(path: string, config: AppConfig): Promise<void> {
  return timedInvoke<void>("export_config_file", { path, config });
}

export function importConfigFile(path: string): Promise<AppConfig> {
  return timedInvoke<AppConfig>("import_config_file", { path });
}

export function importConfigContent(content: string): Promise<AppConfig> {
  return timedInvoke<AppConfig>("import_config_content", { content });
}

export function exportDiagnosticFile(
  path: string,
  config: AppConfig,
  status: RuntimeStatus | null,
): Promise<void> {
  return timedInvoke<void>("export_diagnostic_file", { path, config, status });
}

export function exportDiagnosticReport(
  config: AppConfig,
  status: RuntimeStatus | null,
  signal?: AbortSignal,
): Promise<unknown> {
  return timedInvoke<unknown>("export_diagnostic_report", { config, status }, signal);
}

export function exportQueryLogFile(path: string, content: string): Promise<void> {
  return timedInvoke<void>("export_query_log_file", { path, content });
}

export function clearStatistics(): Promise<RuntimeStatus> {
  return timedInvoke<RuntimeStatus>("clear_statistics");
}

export function setTrayLocale(locale: string): Promise<void> {
  return timedInvoke<void>("set_tray_locale", { locale });
}

export function clearSecurityEvents(): Promise<RuntimeStatus> {
  return timedInvoke<RuntimeStatus>("clear_security_events");
}

export function prepareFilterUpdate(taskId: string): Promise<string> {
  return timedInvoke<string>("prepare_filter_update", { taskId });
}

export function updateFilters(
  config: AppConfig,
  filterIds?: string[],
  taskId?: string,
  ticket?: string,
): Promise<FilterUpdateResult> {
  return timedInvoke<FilterUpdateResult>(
    "update_filters",
    taskId !== undefined ? { config, filterIds, taskId, ticket } : { config, filterIds },
  );
}

export function getFilterUpdateProgress(background = false): Promise<FilterUpdateProgress> {
  return timedInvoke<FilterUpdateProgress>("get_filter_update_progress", undefined, { background });
}

export function cancelFilterUpdate(taskId: string, closeTicket?: string): Promise<FilterUpdateProgress> {
  if (!taskId?.trim()) return Promise.reject(new Error(t("无法确认过滤清单更新任务")));
  return timedInvoke<FilterUpdateProgress>(
    "cancel_filter_update",
    closeTicket === undefined ? { taskId } : { taskId, closeTicket },
  );
}

export function detectSystemProxy(): Promise<string | null> {
  return timedInvoke<string | null>("detect_system_proxy");
}

export function startDns(): Promise<RuntimeStatus> {
  return timedInvoke<RuntimeStatus>("start_dns");
}

export function stopDns(): Promise<RuntimeStatus> {
  return timedInvoke<RuntimeStatus>("stop_dns");
}

export function pauseProtection(durationSeconds: number): Promise<RuntimeStatus> {
  return timedInvoke<RuntimeStatus>("pause_protection", { durationSeconds });
}

export function resumeProtection(): Promise<RuntimeStatus> {
  return timedInvoke<RuntimeStatus>("resume_protection");
}

export function setTrayRuntimeStatus(
  running: boolean,
  protectionPaused: boolean,
  pausedUntil: number | null,
): Promise<void> {
  return timedInvoke<void>("set_tray_runtime_status", {
    running,
    protectionPaused,
    pausedUntil,
  });
}

export function clearDnsCache(): Promise<RuntimeStatus> {
  return timedInvoke<RuntimeStatus>("clear_dns_cache");
}

export function clearFilterCache(): Promise<FilterCacheClearResult> {
  return timedInvoke<FilterCacheClearResult>("clear_filter_cache");
}

export function getStorageInfo(): Promise<StorageInfo> {
  return timedInvoke<StorageInfo>("get_storage_info");
}

export function inspectDataStorageTarget(targetPath: string): Promise<StorageTargetInfo> {
  return timedInvoke<StorageTargetInfo>("inspect_data_storage_target", { targetPath });
}

export function requestDataMigration(targetPath: string): Promise<StorageInfo> {
  return timedInvoke<StorageInfo>("request_data_migration", { targetPath });
}

export function getMacosServiceStatus(): Promise<MacosServiceStatus> {
  return timedInvoke<MacosServiceStatus>("get_macos_service_status");
}

export function installMacosService(force = false): Promise<MacosServiceStatus> {
  return timedInvoke<MacosServiceStatus>("install_macos_service", { force });
}

export function uninstallMacosService(): Promise<MacosServiceStatus> {
  return timedInvoke<MacosServiceStatus>("uninstall_macos_service");
}

export function openMacosServiceSettings(): Promise<void> {
  return timedInvoke<void>("open_macos_service_settings");
}

export function getMacosSystemDnsStatus(): Promise<MacosSystemDnsStatus> {
  return timedInvoke<MacosSystemDnsStatus>("get_macos_system_dns_status");
}

export function takeOverMacosSystemDns(): Promise<MacosSystemDnsStatus> {
  return timedInvoke<MacosSystemDnsStatus>("take_over_macos_system_dns");
}

export function restoreMacosSystemDns(): Promise<MacosSystemDnsStatus> {
  return timedInvoke<MacosSystemDnsStatus>("restore_macos_system_dns");
}

export function restoreMacosSystemDnsWithFallback(
  selection: WindowsSystemDnsFallbackSelection,
): Promise<MacosSystemDnsStatus> {
  return timedInvoke<MacosSystemDnsStatus>("restore_macos_system_dns_with_fallback", {
    preset: selection.preset,
    ipv4Servers: selection.ipv4Servers ?? [],
    ipv6Servers: selection.ipv6Servers ?? [],
  });
}

export function getWindowsServiceStatus(): Promise<WindowsServiceStatus> {
  return timedInvoke<WindowsServiceStatus>("get_windows_service_status");
}

export function installWindowsService(): Promise<WindowsServiceStatus> {
  return timedInvoke<WindowsServiceStatus>("install_windows_service");
}

export function uninstallWindowsService(): Promise<WindowsServiceStatus> {
  return timedInvoke<WindowsServiceStatus>("uninstall_windows_service");
}

export function getWindowsSystemDnsStatus(): Promise<WindowsSystemDnsStatus> {
  return timedInvoke<WindowsSystemDnsStatus>("get_windows_system_dns_status");
}

export function takeOverWindowsSystemDns(): Promise<WindowsSystemDnsStatus> {
  return timedInvoke<WindowsSystemDnsStatus>("take_over_windows_system_dns");
}

export function restoreWindowsSystemDns(): Promise<WindowsSystemDnsStatus> {
  return timedInvoke<WindowsSystemDnsStatus>("restore_windows_system_dns");
}

export function replaceUnmanagedWindowsSystemDns(
  selection: WindowsSystemDnsFallbackSelection,
): Promise<WindowsSystemDnsStatus> {
  return timedInvoke<WindowsSystemDnsStatus>("replace_unmanaged_windows_system_dns", {
    preset: selection.preset,
    ipv4Servers: selection.ipv4Servers ?? [],
    ipv6Servers: selection.ipv6Servers ?? [],
  });
}

export function restoreWindowsSystemDnsWithFallback(
  selection: WindowsSystemDnsFallbackSelection,
): Promise<WindowsSystemDnsStatus> {
  return timedInvoke<WindowsSystemDnsStatus>("restore_windows_system_dns_with_fallback", {
    preset: selection.preset,
    ipv4Servers: selection.ipv4Servers ?? [],
    ipv6Servers: selection.ipv6Servers ?? [],
  });
}

export function getLinuxSystemDnsStatus(background = false): Promise<LinuxSystemDnsStatus> {
  return timedInvoke<LinuxSystemDnsStatus>("get_linux_system_dns_status", undefined, { background });
}

export function takeOverLinuxSystemDns(): Promise<LinuxSystemDnsStatus> {
  return timedInvoke<LinuxSystemDnsStatus>("take_over_linux_system_dns");
}

export function restoreLinuxSystemDns(): Promise<LinuxSystemDnsStatus> {
  return timedInvoke<LinuxSystemDnsStatus>("restore_linux_system_dns");
}

export function recordFrontendTiming(
  module: string,
  durationMs: number,
  sinceStartMs: number,
  detail?: string,
): Promise<void> {
  return timedInvoke<void>("record_frontend_timing", {
    module,
    durationMs,
    sinceStartMs,
    detail,
  });
}
