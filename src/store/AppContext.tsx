import {
  createContext,
  startTransition,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { emit, listen } from "@tauri-apps/api/event";
import {
  AUTO_UPDATE_POLL_TICK_MS,
  AUTO_UPDATE_STARTUP_DELAY_MS,
  IDLE_UPDATE_PROGRESS,
  RELEASES_URL,
  UPDATE_CHECK_TIMEOUT_MS,
  accumulateDownloadProgress,
  createPreviewUpdateHandle,
  getAutoCheckUpdatePreference,
  getLastUpdateCheckAt,
  getSkippedUpdateVersion,
  isPreviewUpdateDemoEnabled,
  setAutoCheckUpdatePreference,
  setLastUpdateCheckAt,
  setSkippedUpdateVersion,
  shouldAutoOpenUpdateDialog,
  shouldRunAutoUpdateCheck,
  type AppUpdateHandle,
  type UpdateDownloadProgress,
} from "../app-updater";
import {
  advanceWebAuthGeneration,
  applyQueryLogRule,
  cancelFilterUpdate,
  clearDnsCache,
  detectSystemProxy,
  getConfig,
  getFilterUpdateProgress,
  getLinuxSystemDnsStatus,
  getMacosServiceStatus,
  getMacosSystemDnsStatus,
  getPlatformInfo,
  getPresetCatalog,
  getProtectionHealth,
  getStatus,
  getStorageInfo,
  getWebAuthState,
  getWebVersion,
  getWindowsServiceStatus,
  getWindowsSystemDnsStatus,
  isPreviewMode,
  isTauriRuntime,
  logoutWebAdmin,
  pauseProtection,
  prepareFilterUpdate,
  restoreLinuxSystemDns,
  resumeProtection,
  saveConfig as saveConfigApi,
  setTrayLocale,
  setTrayRuntimeStatus,
  setWebAuthRejectionHandler,
  startDns,
  stopDns,
  takeOverLinuxSystemDns,
  updateFilters,
} from "../api";
import {
  configSaveCompletion,
  mergeAuthoritativeFieldSyncDraft,
  mergeFilterUpdateDraft,
  mergeQueryLogRuleIntoDraft,
  shouldPreserveConfigDraft,
} from "../config-draft-state";
import { getConfigValidationMessage, mapBackendConfigError, validateConfigDraft } from "../config-validation";
import { getLocale, setLocalePreference as setI18nLocale, t, type LocalePreference } from "../i18n";
import { clearSavedQueryLogViews } from "../query-log-saved-views";
import {
  applyTheme,
  getThemePreference,
  setThemePreference as setThemePref,
  watchSystemTheme,
  whenWindowThemeSynced,
  type ThemePreference,
} from "../theme";
import { prepareViewForNavigation } from "../views/viewRegistry";
import type {
  AppConfig,
  ConfirmDialogRequest,
  DiagnosticsTab,
  FilteringTab,
  FilterUpdateProgress,
  FilterUpdateResult,
  LinuxSystemDnsStatus,
  MacosServiceStatus,
  MacosSystemDnsStatus,
  NavigableView,
  PlatformInfo,
  PresetCatalog,
  ProtectionHealth,
  QueryLogQuery,
  QueryLogRuleAction,
  QueryLogRuleActionResult,
  RuntimeStatus,
  SettingsTab,
  StorageInfo,
  ToastMessage,
  ViewName,
  WebAuthState,
  WindowsServiceStatus,
  WindowsSystemDnsStatus,
} from "../types";

export type DiagnosticPrefill = {
  domain: string;
  queryType?: string;
  clientIp?: string | null;
  nonce: number;
};

export type QueryLogPrefill = Partial<QueryLogQuery> & {
  nonce: number;
};

export type ClientEditPrefill = {
  clientIp: string;
  nonce: number;
};

export type PendingFieldFocus = {
  fieldId: string;
  view: ViewName;
  markInvalid: boolean;
  nonce: number;
};

export type HealthSystemDnsObservation = {
  batch: number;
  supported: boolean;
  managed: boolean;
  inEffect: boolean;
  conflict: boolean;
  pending: boolean;
};

export type AuthoritativeSyncOutcome = "applied" | "stale" | "failed";

export type StatusStatsMode = "persisted" | "runtime" | null;

export type EffectivePlatformService = {
  known: boolean;
  installed: boolean;
  ready: boolean;
  needsRepair: boolean;
  requiresApproval: boolean;
  blockedByLaunchd: boolean;
  serviceVersion: string | null;
  expectedVersion: string;
  diagnostic: string | null;
  unavailable: boolean;
  canUninstall: boolean;
  canTakeOverSystemDns: boolean;
};

type PendingAuthoritativeResync = {
  fieldKeys: Array<keyof AppConfig>;
  savedBeforeOp: AppConfig | null;
  draftBeforeOp: AppConfig | null;
  submittedConfig: AppConfig | null;
  commitState: "confirmed" | "unknown";
  pendingTaskId: string | null;
  ticket: string | null;
  requiredSinceReadSeq: number;
};

type ManualFilterUpdateTask = {
  taskId: string;
  ticket: string | null;
  cancelRequested: boolean;
  rpcDispatched: boolean;
  terminal: boolean;
  cancelLoopRunning: boolean;
};

function createFilterTaskId(): string {
  const crypto = globalThis.crypto;
  if (crypto?.randomUUID) return `fu-${crypto.randomUUID()}`;
  const bytes = new Uint8Array(16);
  if (crypto?.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return "fu-" + Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function pendingFilterWrite(pending: PendingAuthoritativeResync | null): boolean {
  return Boolean(pending?.pendingTaskId && pending.commitState !== "confirmed");
}

// 只承认本次任务的记录。全局空闲、其他任务的完成或一次失败的查询都不能解除保护。
function filterTaskState(progress: FilterUpdateProgress | null, taskId: string) {
  if (!progress) return null;
  const task = progress.recent_tasks?.find((item) => item.task_id === taskId);
  if (task) {
    return {
      finished: task.phase === "finished",
      committed: task.config_committed === true,
      cancelled: task.cancel_requested,
    };
  }
  if (progress.running && progress.task_id === taskId) {
    return { finished: false, committed: progress.config_committed === true, cancelled: progress.cancel_requested };
  }
  if (progress.last_finished_task_id === taskId) {
    return { finished: true, committed: progress.last_finished_config_committed === true, cancelled: false };
  }
  return null;
}

/**
 * 与后端 resolve_statistics_hours 保持一致：计算在指定保留期下当前选择窗口的实际聚合小时数。
 * 显式请求 0（全部历史）在后端会保留为 0，不会被保留期截断。
 */
export function resolveEffectiveStatsWindow(
  selectedHours: number | undefined,
  retentionHours: number | undefined,
): number | null {
  if (selectedHours === 0) return 0;
  if (retentionHours === undefined) return selectedHours ?? null;
  if (selectedHours === undefined) return retentionHours;
  if (retentionHours === 0) return selectedHours;
  return Math.min(selectedHours, retentionHours);
}

function resolveStatusStatsMode(
  nextStatus: RuntimeStatus,
  savedConfigStatisticsEnabled: boolean | null,
): StatusStatsMode {
  if (nextStatus.log_stats_error) {
    return null;
  }
  if (nextStatus.stats_source === "persisted" || nextStatus.stats_source === "runtime") {
    return nextStatus.stats_source;
  }
  if (typeof nextStatus.log_stats_window_hours === "number") {
    return "persisted";
  }
  if (nextStatus.log_stats_window_hours === null) {
    return "runtime";
  }
  // 缺少后端 stats_source 与窗口标记且配置尚未加载时，返回 null 待配置到达后再判定，不盲目假设 persisted。
  if (savedConfigStatisticsEnabled === null) {
    return null;
  }
  return savedConfigStatisticsEnabled ? "persisted" : "runtime";
}

type AppContextValue = {
  // 路由与导航
  activeView: ViewName;
  filteringTab: FilteringTab;
  diagnosticsTab: DiagnosticsTab;
  settingsTab: SettingsTab;
  navigate: (view: NavigableView, options?: {
    filteringTab?: FilteringTab;
    diagnosticsTab?: DiagnosticsTab;
    settingsTab?: SettingsTab;
    preservePendingFocus?: boolean;
  }) => void;
  openDiagnosticsFor: (domain: string, queryType?: string, clientIp?: string | null) => void;
  openQueryLogsFor: (query: Partial<QueryLogQuery>) => void;
  openClientPolicyFor: (clientIp: string) => void;
  diagnosticPrefill: DiagnosticPrefill | null;
  queryLogPrefill: QueryLogPrefill | null;
  clientEditPrefill: ClientEditPrefill | null;
  pendingFieldFocus: PendingFieldFocus | null;
  clearDiagnosticPrefill: () => void;
  clearQueryLogPrefill: () => void;
  clearClientEditPrefill: () => void;
  clearPendingFieldFocus: () => void;

  // 命令面板
  commandPaletteOpen: boolean;
  setCommandPaletteOpen: (open: boolean) => void;

  // 平台、认证与环境
  isDesktop: boolean;
  windowVisible: boolean;
  platform: PlatformInfo | null;
  appVersion: string;
  getSessionGeneration: () => number;
  getSessionSignal: () => AbortSignal;
  webAuthState: WebAuthState | null;
  webAuthNotice: string | null;
  webAuthError: string | null;
  retryWebAuth: () => Promise<void>;
  onWebAuthenticated: () => Promise<void>;
  logoutWeb: () => Promise<void>;
  loggingOut: boolean;

  // 主题与语言
  themePreference: ThemePreference;
  changeTheme: (next: ThemePreference) => void;
  changeLocale: (next: LocalePreference) => void;

  // 核心数据与状态
  initialLoading: boolean;
  configLoading: boolean;
  configError: string | null;
  config: AppConfig | null;
  savedConfig: AppConfig | null;
  configDirty: boolean;
  changedFieldCount: number;
  configSaving: boolean;
  configMutationBusy: boolean;
  configWriteProtected: boolean;
  manualFilterUpdateActive: boolean;
  filterUpdateTaskId: string | null;
  pendingCancelIds: string[];
  readFilterUpdateProgress: () => Promise<FilterUpdateProgress>;
  runtimeStatusUnknown: boolean;
  canControlRuntime: boolean;
  configSyncRequired: boolean;
  status: RuntimeStatus | null;
  statusStatsHours: number | undefined | null;
  statusStatsMode: StatusStatsMode;
  statusActualWindowHours: number | null;
  statusStatsLoading: boolean;
  statusStatsError: string | null;
  health: ProtectionHealth | null;
  healthUpdatedBatch: number;
  serviceStatusUpdatedBatch: number;
  systemDnsUpdatedBatch: number;
  lastValidHealthSystemDns: HealthSystemDnsObservation | null;
  effectiveService: EffectivePlatformService;
  presets: PresetCatalog | null;
  storageInfo: StorageInfo | null;
  detectedSystemProxy: string | null;
  statisticsHours: number | undefined;
  setStatisticsHours: (hours: number | undefined) => void;

  // 平台服务与系统 DNS 状态
  windowsService: WindowsServiceStatus | null;
  windowsSystemDns: WindowsSystemDnsStatus | null;
  macosService: MacosServiceStatus | null;
  macosSystemDns: MacosSystemDnsStatus | null;
  linuxSystemDns: LinuxSystemDnsStatus | null;
  applyWindowsSystemDnsStatus: (next: WindowsSystemDnsStatus) => void;
  applyMacosSystemDnsStatus: (next: MacosSystemDnsStatus) => void;
  applyLinuxSystemDnsStatus: (next: LinuxSystemDnsStatus) => void;

  // 配置编辑与保存
  updateConfig: (updater: (prev: AppConfig) => AppConfig) => void;
  replaceAuthoritativeConfig: (next: AppConfig) => void;
  mergeQueryLogRuleResult: (
    authoritative: AppConfig,
    action: QueryLogRuleAction,
    changed: boolean,
    expectedSessionGen?: number,
  ) => void;
  applyQueryLogRuleAction: (
    domain: string,
    action: QueryLogRuleAction,
    target?: string,
  ) => Promise<QueryLogRuleActionResult | null>;
  runManualFilterUpdateAction: (filterIds?: string[]) => Promise<FilterUpdateResult | null>;
  cancelManualFilterUpdateAction: (boundTaskId?: string | null) => Promise<FilterUpdateProgress | null>;
  takeOverLinuxSystemDnsAction: () => Promise<LinuxSystemDnsStatus | null>;
  restoreLinuxSystemDnsAction: () => Promise<LinuxSystemDnsStatus | null>;
  syncAuthoritativeConfigFields: (
    keys: Array<keyof AppConfig>,
    options?: {
      savedSnapshotBeforeOp?: AppConfig | null;
      draftSnapshotBeforeOp?: AppConfig | null;
    },
  ) => Promise<AuthoritativeSyncOutcome>;
  discardConfig: () => void;
  saveConfig: (override?: AppConfig) => Promise<boolean>;

  // 运行控制
  busyAction: boolean;
  refreshAll: (forceStats?: boolean) => Promise<void>;
  refreshPlatformAndHealth: (background?: boolean) => Promise<void>;
  refreshStatusOnly: (force?: boolean, hours?: number, background?: boolean) => Promise<void>;
  handleStartDns: () => Promise<void>;
  handleStopDns: () => Promise<void>;
  handlePauseProtection: (durationSeconds: number) => Promise<void>;
  handleResumeProtection: () => Promise<void>;
  handleClearDnsCache: () => Promise<void>;

  // 反馈与弹窗
  toasts: ToastMessage[];
  pushToast: (text: string, tone?: ToastMessage["tone"]) => void;
  dismissToast: (id: string) => void;
  confirmRequest: ConfirmDialogRequest | null;
  confirmAction: (request: ConfirmDialogRequest) => Promise<boolean>;
  resolveConfirm: (accepted: boolean) => void;
  systemDnsFallbackOpen: boolean;
  setSystemDnsFallbackOpen: (open: boolean) => void;

  // 软件自动检查与更新弹窗
  autoCheckUpdate: boolean;
  setAutoCheckUpdate: (enabled: boolean) => void;
  skippedUpdateVersion: string | null;
  clearSkippedUpdateVersion: () => void;
  checkingUpdate: boolean;
  availableUpdate: AppUpdateHandle | null;
  hasUpdateBadge: boolean;
  updateDialogOpen: boolean;
  setUpdateDialogOpen: (open: boolean) => void;
  updateProgress: UpdateDownloadProgress;
  updateError: string | null;
  checkForAppUpdate: (mode: "auto" | "manual") => Promise<void>;
  installAvailableUpdate: () => Promise<void>;
  dismissUpdateDialog: () => void;
  skipAvailableUpdate: () => void;
  openReleasesPage: () => Promise<void>;

  // 客户端名称快速查找
  clientNameMap: Map<string, string>;
};

const AppContext = createContext<AppContextValue | null>(null);

function normalizeView(view: NavigableView): {
  view: ViewName;
  filteringTab?: FilteringTab;
  diagnosticsTab?: DiagnosticsTab;
  settingsTab?: SettingsTab;
} {
  switch (view) {
    case "dashboard":
    case "traffic":
    case "overview":
      return { view: "overview" };
    case "filters":
      return { view: "filtering", filteringTab: "blocklists" };
    case "custom":
      return { view: "filtering", filteringTab: "rules" };
    case "security":
      return { view: "diagnostics", diagnosticsTab: "security" };
    case "about":
      return { view: "settings", settingsTab: "about" };
    default:
      return { view };
  }
}

function parseClientNameMap(raw: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("!")) {
      continue;
    }
    const match = /^(\S+)\s+(.+)$/.exec(trimmed);
    if (match) {
      map.set(match[1].toLowerCase(), match[2].trim());
    }
  }
  return map;
}

function countChangedFields(saved: AppConfig | null, draft: AppConfig | null): number {
  if (!saved || !draft) return 0;
  let changed = 0;
  const keys = Object.keys(saved) as Array<keyof AppConfig>;
  for (const key of keys) {
    if (JSON.stringify(saved[key]) !== JSON.stringify(draft[key])) {
      changed += 1;
    }
  }
  return changed;
}

function fallbackPlatformInfo(isDesktop: boolean): PlatformInfo {
  const ua = typeof navigator !== "undefined" ? navigator.userAgent : "";
  const os: PlatformInfo["os"] = isDesktop
    ? ua.includes("Macintosh")
      ? "macos"
      : ua.includes("Windows")
        ? "windows"
        : "linux"
    : "linux";
  return {
    os,
    arch: "unknown",
    app_version: "0.3.3",
    runtime_kind: isDesktop ? "desktop" : "web_admin",
    lan_ipv4: [],
    lan_ipv6: [],
    interfaces: [],
    capabilities: {
      background_service: isDesktop && (os === "windows" || os === "macos"),
      system_dns: true,
      autostart: isDesktop,
      storage_migration: isDesktop,
      updater: isDesktop,
      web_auth: !isDesktop,
    },
  };
}

function inferExpectedOs(isDesktop: boolean, currentPlatform: PlatformInfo | null): PlatformInfo["os"] {
  if (currentPlatform) {
    return currentPlatform.os;
  }
  if (!isDesktop) {
    return "linux";
  }
  if (isPreviewMode() && typeof window !== "undefined") {
    const preview = new URLSearchParams(window.location.search).get("preview");
    if (preview === "macos") return "macos";
    if (preview === "windows") return "windows";
    if (preview === "web") return "linux";
  }
  return fallbackPlatformInfo(true).os;
}

export function AppProvider({ children }: { children: ReactNode }) {
  const isDesktop = isTauriRuntime();
  const [windowVisible, setWindowVisible] = useState(true);
  const [activeView, setActiveView] = useState<ViewName>("overview");
  const [filteringTab, setFilteringTab] = useState<FilteringTab>("blocklists");
  const [diagnosticsTab, setDiagnosticsTab] = useState<DiagnosticsTab>("trace");
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("general");
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);

  const [diagnosticPrefill, setDiagnosticPrefill] = useState<DiagnosticPrefill | null>(null);
  const [queryLogPrefill, setQueryLogPrefill] = useState<QueryLogPrefill | null>(null);
  const [clientEditPrefill, setClientEditPrefill] = useState<ClientEditPrefill | null>(null);
  const [pendingFieldFocus, setPendingFieldFocus] = useState<PendingFieldFocus | null>(null);

  const [platform, setPlatform] = useState<PlatformInfo | null>(null);
  const [appVersion, setAppVersion] = useState("0.3.3");
  const [webAuthState, setWebAuthState] = useState<WebAuthState | null>(isDesktop ? { passwordConfigured: true, authenticated: true } : null);
  const [webAuthNotice, setWebAuthNotice] = useState<string | null>(null);
  const [webAuthError, setWebAuthError] = useState<string | null>(null);

  const [themePreference, setThemePreferenceState] = useState<ThemePreference>(getThemePreference());

  const [initialLoading, setInitialLoading] = useState<boolean>(isDesktop);
  const [configLoading, setConfigLoading] = useState<boolean>(isDesktop);
  const [configError, setConfigError] = useState<string | null>(null);
  const [savedConfig, setSavedConfig] = useState<AppConfig | null>(null);
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [configSaving, setConfigSaving] = useState(false);
  const [configMutationInFlight, setConfigMutationBusy] = useState(false);
  const [manualTaskId, setManualTaskId] = useState<string | null>(null);
  const [pendingResync, setPendingResync] = useState<PendingAuthoritativeResync | null>(null);
  const [pendingCancelIds, setPendingCancelIds] = useState<string[]>([]);
  const configSyncRequired = pendingResync !== null;
  const configWriteProtected = pendingFilterWrite(pendingResync);
  const configMutationBusy = configMutationInFlight || configWriteProtected;
  const manualFilterUpdateActive = manualTaskId !== null;
  const filterUpdateTaskId = manualTaskId ?? pendingResync?.pendingTaskId ?? null;
  const [loggingOut, setLoggingOut] = useState(false);
  const [status, setStatus] = useState<RuntimeStatus | null>(null);
  const [statusStatsHours, setStatusStatsHours] = useState<number | undefined | null>(null);
  const [statusStatsMode, setStatusStatsMode] = useState<StatusStatsMode>(null);
  const [statusActualWindowHours, setStatusActualWindowHours] = useState<number | null>(null);
  const [statusStatsLoading, setStatusStatsLoading] = useState(false);
  const [statusStatsError, setStatusStatsError] = useState<string | null>(null);
  const [health, setHealth] = useState<ProtectionHealth | null>(null);
  const [healthUpdatedBatch, setHealthUpdatedBatch] = useState(0);
  const [serviceStatusUpdatedBatch, setServiceStatusUpdatedBatch] = useState(0);
  const [systemDnsUpdatedBatch, setSystemDnsUpdatedBatch] = useState(0);
  const [lastValidHealthSystemDns, setLastValidHealthSystemDns] =
    useState<HealthSystemDnsObservation | null>(null);
  const [presets, setPresets] = useState<PresetCatalog | null>(null);
  const [storageInfo, setStorageInfo] = useState<StorageInfo | null>(null);
  const [detectedSystemProxy, setDetectedSystemProxy] = useState<string | null>(null);
  const [statisticsHours, setStatisticsHours] = useState<number | undefined>(undefined);

  const [windowsService, setWindowsService] = useState<WindowsServiceStatus | null>(null);
  const [windowsSystemDns, setWindowsSystemDns] = useState<WindowsSystemDnsStatus | null>(null);
  const [macosService, setMacosService] = useState<MacosServiceStatus | null>(null);
  const [macosSystemDns, setMacosSystemDns] = useState<MacosSystemDnsStatus | null>(null);
  const [linuxSystemDns, setLinuxSystemDns] = useState<LinuxSystemDnsStatus | null>(null);

  const [busyAction, setBusyAction] = useState(false);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [confirmRequest, setConfirmRequest] = useState<ConfirmDialogRequest | null>(null);
  const confirmResolverRef = useRef<((accepted: boolean) => void) | null>(null);
  const [systemDnsFallbackOpen, setSystemDnsFallbackOpen] = useState(false);
  const [autoCheckUpdate, setAutoCheckUpdateState] = useState<boolean>(getAutoCheckUpdatePreference);
  const [skippedUpdateVersion, setSkippedUpdateVersionState] = useState<string | null>(
    getSkippedUpdateVersion,
  );
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [availableUpdate, setAvailableUpdate] = useState<AppUpdateHandle | null>(null);
  const [updateDialogOpen, setUpdateDialogOpen] = useState(false);
  const [updateProgress, setUpdateProgress] = useState<UpdateDownloadProgress>(IDLE_UPDATE_PROGRESS);
  const [updateError, setUpdateError] = useState<string | null>(null);

  const checkingUpdateRef = useRef(false);
  const installingUpdateRef = useRef(false);
  const availableUpdateRef = useRef<AppUpdateHandle | null>(null);
  availableUpdateRef.current = availableUpdate;
  const skippedUpdateVersionRef = useRef<string | null>(skippedUpdateVersion);
  skippedUpdateVersionRef.current = skippedUpdateVersion;
  const sessionDismissedVersionsRef = useRef<Set<string>>(new Set());
  const appVersionRef = useRef(appVersion);
  appVersionRef.current = appVersion;

  const changedFieldCount = useMemo(() => countChangedFields(savedConfig, config), [savedConfig, config]);
  const configDirty = changedFieldCount > 0;
  const configDirtyRef = useRef(configDirty);
  configDirtyRef.current = configDirty;

  const savedConfigRef = useRef(savedConfig);
  savedConfigRef.current = savedConfig;

  const configRef = useRef(config);
  configRef.current = config;

  const configSavingRef = useRef(false);
  const pendingConfigResyncRef = useRef<PendingAuthoritativeResync | null>(null);
  const publishResync = useCallback((next: PendingAuthoritativeResync | null) => {
    pendingConfigResyncRef.current = next;
    setPendingResync(next);
  }, []);
  const filterProgressRequestRef = useRef<Promise<FilterUpdateProgress> | null>(null);
  const cancelRequestsRef = useRef(new Map<string, {
    closing: boolean;
    promise: Promise<FilterUpdateProgress>;
  }>());
  const manualFilterUpdateActiveRef = useRef(false);
  const manualFilterUpdateTaskRef = useRef<ManualFilterUpdateTask | null>(null);
  const logoutInFlightRef = useRef<Promise<void> | null>(null);
  const configMutationTokenRef = useRef<number | null>(null);
  const configMutationSeqRef = useRef(0);
  const busyActionTokenRef = useRef<number | null>(null);
  const busyActionSeqRef = useRef(0);
  const configWriteGenRef = useRef(0);
  const fullConfigWriteGenRef = useRef(0);
  const configFieldWriteGenRef = useRef<Partial<Record<keyof AppConfig, number>>>({});
  const configReadSeqRef = useRef(0);
  const authFieldSyncSeqRef = useRef<Partial<Record<keyof AppConfig, number>>>({});
  const refreshAllSeqRef = useRef(0);
  const platformInfoSeqRef = useRef(0);
  const platformInfoInflightRef = useRef<Promise<PlatformInfo | null> | null>(null);
  const healthInflightRef = useRef<Promise<void> | null>(null);
  const platformIntegrationSeqRef = useRef(0);
  const osIntegrationInflightRef = useRef<{ os: PlatformInfo["os"]; promise: Promise<void> } | null>(null);
  const freshnessBatchRef = useRef(0);
  const healthUpdatedBatchRef = useRef(0);
  const sessionGenRef = useRef(0);
  const sessionAbortControllerRef = useRef<AbortController>(new AbortController());
  const statusSeqRef = useRef(0);
  const runtimeSnapshotSeqRef = useRef(0);
  const appliedSnapshotSeqRef = useRef(0);
  const statsConfigSyncRef = useRef<{ key: string | null; inflight: boolean; retryAt: number } | null>(null);
  const statsConfigGenRef = useRef(0);
  const statusStatsHoursRef = useRef<number | undefined | null>(null);
  const statusStatsModeRef = useRef<StatusStatsMode>(null);
  const statusActualWindowHoursRef = useRef<number | null>(null);
  const statusRequestedHoursRef = useRef<number | undefined>(undefined);
  const effectiveServiceUnavailableRef = useRef(false);
  const statusRequestRef = useRef<{
    seq: number;
    force: boolean;
    hours: number | undefined;
    promise: Promise<void>;
  } | null>(null);
  const statusPendingRefreshRef = useRef<{
    force: boolean;
    hours: number | undefined;
    onlyIfHealthMismatch: boolean;
  } | null>(null);
  const healthObservedAtRef = useRef(0);
  const healthRef = useRef(health);
  healthRef.current = health;
  const prevStatisticsHoursRef = useRef<number | undefined>(statisticsHours);

  const statusRef = useRef(status);
  statusRef.current = status;

  const webAuthAuthenticatedRef = useRef(isDesktop);
  webAuthAuthenticatedRef.current = isDesktop || Boolean(webAuthState?.authenticated);

  const statisticsHoursRef = useRef(statisticsHours);
  statisticsHoursRef.current = statisticsHours;

  const platformRef = useRef(platform);
  platformRef.current = platform;

  const activeViewRef = useRef(activeView);
  activeViewRef.current = activeView;

  const windowVisibleRef = useRef(windowVisible);
  windowVisibleRef.current = windowVisible;

  const getSessionGeneration = useCallback(() => sessionGenRef.current, []);
  const getSessionSignal = useCallback(() => sessionAbortControllerRef.current.signal, []);

  // 统一的配置写入互斥锁（配置保存、DNS 启停、日志快捷规则、Linux 接管/恢复共享所有权令牌），
  // 防止任意两个配置写入交叉提交或旧任务的 finally 误释新任务持有的锁。
  const acquireConfigMutation = useCallback((): number | null => {
    if (configMutationTokenRef.current !== null || pendingFilterWrite(pendingConfigResyncRef.current)) {
      return null;
    }
    const token = ++configMutationSeqRef.current;
    configMutationTokenRef.current = token;
    setConfigMutationBusy(true);
    return token;
  }, []);

  const releaseConfigMutation = useCallback((token: number) => {
    if (configMutationTokenRef.current === token) {
      configMutationTokenRef.current = null;
      setConfigMutationBusy(false);
    }
  }, []);

  const acquireBusyAction = useCallback((): number => {
    const token = ++busyActionSeqRef.current;
    busyActionTokenRef.current = token;
    setBusyAction(true);
    return token;
  }, []);

  const releaseBusyAction = useCallback((token: number) => {
    if (busyActionTokenRef.current === token) {
      busyActionTokenRef.current = null;
      setBusyAction(false);
    }
  }, []);

  const clearPendingFieldFocus = useCallback(() => {
    setPendingFieldFocus(null);
  }, []);

  const clearProtectedSessionData = useCallback(() => {
    advanceWebAuthGeneration();
    sessionAbortControllerRef.current.abort();
    sessionAbortControllerRef.current = new AbortController();
    sessionGenRef.current += 1;
    configWriteGenRef.current += 1;
    fullConfigWriteGenRef.current += 1;
    configFieldWriteGenRef.current = {};
    configReadSeqRef.current += 1;
    authFieldSyncSeqRef.current = {};
    refreshAllSeqRef.current += 1;
    platformInfoSeqRef.current += 1;
    platformInfoInflightRef.current = null;
    healthInflightRef.current = null;
    platformIntegrationSeqRef.current += 1;
    osIntegrationInflightRef.current = null;
    statusSeqRef.current += 1;
    statsConfigSyncRef.current = null;
    statsConfigGenRef.current += 1;
    statusStatsHoursRef.current = null;
    statusStatsModeRef.current = null;
    statusActualWindowHoursRef.current = null;
    statusRequestedHoursRef.current = undefined;
    statusRequestRef.current = null;
    statusPendingRefreshRef.current = null;
    configSavingRef.current = false;
    publishResync(null);
    filterProgressRequestRef.current = null;
    cancelRequestsRef.current.clear();
    setPendingCancelIds([]);
    manualFilterUpdateActiveRef.current = false;
    if (manualFilterUpdateTaskRef.current) {
      manualFilterUpdateTaskRef.current.terminal = true;
    }
    manualFilterUpdateTaskRef.current = null;
    logoutInFlightRef.current = null;
    configMutationTokenRef.current = null;
    configMutationSeqRef.current += 1;
    busyActionTokenRef.current = null;
    busyActionSeqRef.current += 1;
    healthObservedAtRef.current = 0;
    healthUpdatedBatchRef.current = 0;
    healthRef.current = null;
    savedConfigRef.current = null;
    configRef.current = null;
    statusRef.current = null;

    // 清理挂起的确认弹窗并以 false 结束等待方，防止旧会话确认框在新会话复现并执行写操作。
    const pendingConfirm = confirmResolverRef.current;
    confirmResolverRef.current = null;
    setConfirmRequest(null);
    pendingConfirm?.(false);

    setConfigSaving(false);
    setConfigMutationBusy(false);
    setManualTaskId(null);
    setLoggingOut(false);
    setBusyAction(false);
    setInitialLoading(false);
    setConfigLoading(false);
    setConfigError(null);
    setSavedConfig(null);
    setConfig(null);
    setStatus(null);
    setStatusStatsHours(null);
    setStatusStatsMode(null);
    setStatusActualWindowHours(null);
    setStatusStatsLoading(false);
    setStatusStatsError(null);
    setHealth(null);
    setHealthUpdatedBatch(0);
    setServiceStatusUpdatedBatch(0);
    setSystemDnsUpdatedBatch(0);
    setLastValidHealthSystemDns(null);
    setStorageInfo(null);
    setLinuxSystemDns(null);
    setCommandPaletteOpen(false);
    setSystemDnsFallbackOpen(false);
    setDiagnosticPrefill(null);
    setQueryLogPrefill(null);
    setClientEditPrefill(null);
    setPendingFieldFocus(null);
    if (!isDesktop) {
      webAuthAuthenticatedRef.current = false;
      clearSavedQueryLogViews();
    }
  }, [isDesktop, publishResync]);

  // 待定位校验字段：必须先确认已切至目标视图，避免旧页面中同 ID 控件（如 filter_proxy_url）提前消费焦点请求。
  useEffect(() => {
    if (!pendingFieldFocus || activeView !== pendingFieldFocus.view) return;
    const { fieldId, markInvalid, nonce } = pendingFieldFocus;
    const tryFocus = (): boolean => {
      const el = document.getElementById(fieldId);
      if (!el) return false;
      el.focus();
      if (markInvalid) {
        el.classList.add("is-invalid");
        el.addEventListener("input", () => el.classList.remove("is-invalid"), { once: true });
      }
      setPendingFieldFocus((current) => (current?.nonce === nonce ? null : current));
      return true;
    };
    if (tryFocus()) return;
    const observer = new MutationObserver(() => {
      if (tryFocus()) {
        observer.disconnect();
      }
    });
    observer.observe(document.body, { childList: true, subtree: true });
    const safetyTimer = window.setTimeout(() => {
      observer.disconnect();
      setPendingFieldFocus((current) => (current?.nonce === nonce ? null : current));
    }, 15_000);
    return () => {
      observer.disconnect();
      window.clearTimeout(safetyTimer);
    };
  }, [activeView, pendingFieldFocus]);

  const pushToast = useCallback((text: string, tone: ToastMessage["tone"] = "info") => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-3), { id, text, tone }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, tone === "error" ? 5500 : 3400);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const confirmAction = useCallback((request: ConfirmDialogRequest): Promise<boolean> => {
    const previous = confirmResolverRef.current;
    if (previous) {
      confirmResolverRef.current = null;
      previous(false);
    }
    return new Promise((resolve) => {
      confirmResolverRef.current = resolve;
      setConfirmRequest(request);
    });
  }, []);

  const resolveConfirm = useCallback((accepted: boolean) => {
    const resolver = confirmResolverRef.current;
    confirmResolverRef.current = null;
    setConfirmRequest(null);
    resolver?.(accepted);
  }, []);

  const navigate = useCallback(
    (
      target: NavigableView,
      options?: {
        filteringTab?: FilteringTab;
        diagnosticsTab?: DiagnosticsTab;
        settingsTab?: SettingsTab;
        preservePendingFocus?: boolean;
      },
    ) => {
      const normalized = normalizeView(target);
      const nextDiagnosticsTab = options?.diagnosticsTab ?? normalized.diagnosticsTab;
      if (normalized.view !== activeViewRef.current) {
        prepareViewForNavigation(normalized.view);
      }
      startTransition(() => {
        setActiveView(normalized.view);
        // 离开对应视图或直接切到诊断安全页签时清理未消费预填，避免残留参数触发非预期查询。
        if (normalized.view !== "diagnostics" || nextDiagnosticsTab === "security") {
          setDiagnosticPrefill(null);
        }
        if (normalized.view !== "logs") {
          setQueryLogPrefill(null);
        }
        if (normalized.view !== "clients") {
          setClientEditPrefill(null);
        }
        if (!options?.preservePendingFocus) {
          setPendingFieldFocus(null);
        }
        if (options?.filteringTab ?? normalized.filteringTab) {
          setFilteringTab((options?.filteringTab ?? normalized.filteringTab)!);
        }
        if (nextDiagnosticsTab) {
          setDiagnosticsTab(nextDiagnosticsTab);
        }
        if (options?.settingsTab ?? normalized.settingsTab) {
          setSettingsTab((options?.settingsTab ?? normalized.settingsTab)!);
        }
      });
    },
    [],
  );

  const openDiagnosticsFor = useCallback((domain: string, queryType = "A", clientIp?: string | null) => {
    if (activeViewRef.current !== "diagnostics") {
      prepareViewForNavigation("diagnostics");
    }
    startTransition(() => {
      setQueryLogPrefill(null);
      setClientEditPrefill(null);
      setPendingFieldFocus(null);
      setDiagnosticPrefill({ domain, queryType, clientIp: clientIp ?? null, nonce: Date.now() });
      setDiagnosticsTab("trace");
      setActiveView("diagnostics");
    });
  }, []);

  const clearDiagnosticPrefill = useCallback(() => {
    setDiagnosticPrefill(null);
  }, []);

  const openQueryLogsFor = useCallback((query: Partial<QueryLogQuery>) => {
    if (activeViewRef.current !== "logs") {
      prepareViewForNavigation("logs");
    }
    startTransition(() => {
      setDiagnosticPrefill(null);
      setClientEditPrefill(null);
      setPendingFieldFocus(null);
      setQueryLogPrefill({ ...query, nonce: Date.now() });
      setActiveView("logs");
    });
  }, []);

  const clearQueryLogPrefill = useCallback(() => {
    setQueryLogPrefill(null);
  }, []);

  const openClientPolicyFor = useCallback((clientIp: string) => {
    if (activeViewRef.current !== "clients") {
      prepareViewForNavigation("clients");
    }
    startTransition(() => {
      setDiagnosticPrefill(null);
      setQueryLogPrefill(null);
      setPendingFieldFocus(null);
      setClientEditPrefill({ clientIp, nonce: Date.now() });
      setActiveView("clients");
    });
  }, []);

  const clearClientEditPrefill = useCallback(() => {
    setClientEditPrefill(null);
  }, []);

  const changeTheme = useCallback((next: ThemePreference) => {
    setThemePref(next);
    setThemePreferenceState(next);
  }, []);

  const changeLocale = useCallback((next: LocalePreference) => {
    setI18nLocale(next, (resolved) => {
      if (isDesktop) {
        void setTrayLocale(resolved).catch(() => {});
      }
    });
  }, [isDesktop]);

  const updateConfig = useCallback((updater: (prev: AppConfig) => AppConfig) => {
    setConfig((prev) => (prev ? updater(prev) : prev));
  }, []);

  const bumpFieldWriteGen = useCallback((keys: Array<keyof AppConfig>) => {
    for (const key of keys) {
      configFieldWriteGenRef.current[key] = (configFieldWriteGenRef.current[key] ?? 0) + 1;
    }
  }, []);

  const reconcileStatusStatsModeWithConfig = useCallback((cfg: AppConfig) => {
    const curStatus = statusRef.current;
    if (!curStatus || curStatus.log_stats_error) return;
    if (statusStatsModeRef.current !== null) return;
    const mode = resolveStatusStatsMode(curStatus, cfg.statistics_enabled);
    if (mode === "runtime") {
      statusStatsModeRef.current = "runtime";
      statusStatsHoursRef.current = null;
      statusActualWindowHoursRef.current = null;
      setStatusStatsMode("runtime");
      setStatusStatsHours(null);
      setStatusActualWindowHours(null);
    } else if (mode === "persisted") {
      statusStatsModeRef.current = "persisted";
      statusStatsHoursRef.current = statusRequestedHoursRef.current;
      statusActualWindowHoursRef.current = curStatus.log_stats_window_hours ?? null;
      setStatusStatsMode("persisted");
      setStatusStatsHours(statusRequestedHoursRef.current);
      setStatusActualWindowHours(curStatus.log_stats_window_hours ?? null);
    }
  }, []);

  const markConfigSyncRequired = useCallback(
    (entry: {
      fieldKeys: Array<keyof AppConfig>;
      savedBeforeOp: AppConfig | null;
      draftBeforeOp: AppConfig | null;
      submittedConfig?: AppConfig;
      commitState?: "confirmed" | "unknown";
      pendingTaskId?: string | null;
      ticket?: string | null;
    }) => {
      configWriteGenRef.current += 1;
      const prev = pendingConfigResyncRef.current;
      publishResync({
        fieldKeys: Array.from(new Set([...(prev?.fieldKeys ?? []), ...entry.fieldKeys])),
        savedBeforeOp: prev?.savedBeforeOp ?? entry.savedBeforeOp,
        draftBeforeOp: prev?.draftBeforeOp ?? entry.draftBeforeOp,
        submittedConfig: entry.submittedConfig ?? prev?.submittedConfig ?? null,
        commitState: entry.commitState ?? prev?.commitState ?? "confirmed",
        pendingTaskId: entry.pendingTaskId ?? prev?.pendingTaskId ?? null,
        ticket: entry.ticket ?? prev?.ticket ?? null,
        requiredSinceReadSeq: ++configReadSeqRef.current,
      });
    },
    [publishResync],
  );

  /**
   * 按字段范围解除待同步保护：Linux 接管/恢复仅解除 enabled/listen_port，
   * 绝不能错误清除尚未完成的手动清单全量待同步（submittedConfig）。
   */
  const resolvePendingResyncFields = useCallback((resolvedKeys: Array<keyof AppConfig>) => {
    const prev = pendingConfigResyncRef.current;
    if (!prev) return;
    const resolvedSet = new Set<keyof AppConfig>(resolvedKeys);
    const remainingKeys = prev.fieldKeys.filter((key) => !resolvedSet.has(key));
    if (prev.submittedConfig === null && remainingKeys.length === 0) {
      publishResync(null);
      return;
    }
    // 仍有未确认的手动清单全量同步或其他待确认字段时继续保持保存保护，
    // 并将刚刚已确认的最新权威字段同步进 submittedConfig 以便后续重同步准确比较。
    let nextSubmitted = prev.submittedConfig;
    const latestSaved = savedConfigRef.current;
    if (nextSubmitted && latestSaved) {
      nextSubmitted = structuredClone(nextSubmitted);
      for (const key of resolvedKeys) {
        (nextSubmitted as Record<string, unknown>)[key] = structuredClone(latestSaved[key]);
      }
    }
    publishResync({
      ...prev,
      fieldKeys: remainingKeys,
      submittedConfig: nextSubmitted,
    });
  }, [publishResync]);

  /**
   * 写事务在首屏 get_config 尚未返回前开始会推进 configReadSeqRef 并淘汰旧读取。
   * 事务结束时若仍未建立配置基线，主动补拉一次权威配置，避免配置页永久停留在骨架状态。
   */
  const reloadInitialConfigIfMissing = useCallback(
    (expectedSessionGen: number) => {
      if (
        expectedSessionGen !== sessionGenRef.current ||
        savedConfigRef.current !== null ||
        configMutationTokenRef.current !== null
      ) {
        return;
      }
      const configReadSeq = ++configReadSeqRef.current;
      const writeGenAtStart = configWriteGenRef.current;
      setConfigError(null);
      setConfigLoading(true);
      void getConfig()
        .then((loaded) => {
          if (
            expectedSessionGen !== sessionGenRef.current ||
            configReadSeq !== configReadSeqRef.current
          ) {
            return;
          }
          if (
            configSavingRef.current ||
            configMutationTokenRef.current !== null ||
            writeGenAtStart !== configWriteGenRef.current
          ) {
            return;
          }
          setConfigError(null);
          setConfigLoading(false);
          const clonedSaved = structuredClone(loaded);
          const clonedDraft = structuredClone(loaded);
          savedConfigRef.current = clonedSaved;
          configRef.current = clonedDraft;
          setSavedConfig(clonedSaved);
          setConfig(clonedDraft);
          reconcileStatusStatsModeWithConfig(clonedSaved);
        })
        .catch((error) => {
          if (
            expectedSessionGen !== sessionGenRef.current ||
            configReadSeq !== configReadSeqRef.current
          ) {
            return;
          }
          setConfigLoading(false);
          if (savedConfigRef.current === null) {
            setConfigError(error instanceof Error ? error.message : String(error));
          }
        });
    },
    [reconcileStatusStatsModeWithConfig],
  );

  const replaceAuthoritativeConfig = useCallback(
    (next: AppConfig) => {
      if (pendingConfigResyncRef.current?.pendingTaskId) return;
      configWriteGenRef.current += 1;
      fullConfigWriteGenRef.current += 1;
      configReadSeqRef.current += 1;
      statsConfigGenRef.current += 1;
      publishResync(null);
      setConfigError(null);
      setConfigLoading(false);
      const clonedSaved = structuredClone(next);
      const clonedDraft = structuredClone(next);
      savedConfigRef.current = clonedSaved;
      configRef.current = clonedDraft;
      setSavedConfig(clonedSaved);
      setConfig(clonedDraft);
      reconcileStatusStatsModeWithConfig(clonedSaved);
    },
    [publishResync, reconcileStatusStatsModeWithConfig],
  );

  /**
   * 仅把查询日志快捷操作（拦截/放行/重写）对应的规则合并进草稿和基线，
   * 绝不覆盖用户在其他页面尚未保存的配置修改。
   */
  const mergeQueryLogRuleResult = useCallback(
    (
      authoritative: AppConfig,
      action: QueryLogRuleAction,
      changed: boolean,
      expectedSessionGen?: number,
    ) => {
      if (!webAuthAuthenticatedRef.current) {
        return;
      }
      if (expectedSessionGen !== undefined && expectedSessionGen !== sessionGenRef.current) {
        return;
      }
      configWriteGenRef.current += 1;
      bumpFieldWriteGen(["blacklist", "dns_rewrites"]);
      const currentSaved = savedConfigRef.current;
      const currentDraft = configRef.current;
      if (!currentSaved || !currentDraft) {
        const clonedSaved = structuredClone(authoritative);
        const clonedDraft = structuredClone(authoritative);
        savedConfigRef.current = clonedSaved;
        configRef.current = clonedDraft;
        setConfigError(null);
        setConfigLoading(false);
        setSavedConfig(clonedSaved);
        setConfig(clonedDraft);
        reconcileStatusStatsModeWithConfig(clonedSaved);
        return;
      }

      setSavedConfig((prev) =>
        prev
          ? {
              ...prev,
              blacklist: authoritative.blacklist,
              dns_rewrites: authoritative.dns_rewrites,
            }
          : structuredClone(authoritative),
      );

      if (!changed) {
        return;
      }

      setConfig((prev) => {
        if (!prev) return structuredClone(authoritative);
        try {
          const merged = mergeQueryLogRuleIntoDraft(
            { blacklist: prev.blacklist, dnsRewrites: prev.dns_rewrites },
            { blacklist: authoritative.blacklist, dnsRewrites: authoritative.dns_rewrites },
            action,
          );
          return {
            ...prev,
            blacklist: merged.blacklist,
            dns_rewrites: merged.dnsRewrites,
          };
        } catch {
          return {
            ...prev,
            blacklist: authoritative.blacklist,
            dns_rewrites: authoritative.dns_rewrites,
          };
        }
      });
    },
    [bumpFieldWriteGen],
  );

  /**
   * 启停等写操作成功后立即同步已知权威字段到基线与草稿（并推进字段级写代次），
   * 避免后续紧接的保存携带旧值，也防止较旧的异步回读覆盖更新结果。
   */
  const applyAuthoritativePatch = useCallback(
    (patch: Partial<AppConfig>) => {
      configWriteGenRef.current += 1;
      const keys = Object.keys(patch) as Array<keyof AppConfig>;
      bumpFieldWriteGen(keys);
      for (const key of keys) {
        authFieldSyncSeqRef.current[key] = (authFieldSyncSeqRef.current[key] ?? 0) + 1;
      }
      const prevSaved = savedConfigRef.current;
      if (prevSaved) {
        const nextSaved = { ...prevSaved, ...patch };
        savedConfigRef.current = nextSaved;
        setSavedConfig(nextSaved);
      }
      const prevDraft = configRef.current;
      if (prevDraft) {
        const nextDraft = { ...prevDraft, ...patch };
        configRef.current = nextDraft;
        setConfig(nextDraft);
      }
    },
    [bumpFieldWriteGen],
  );

  /**
   * 将服务端因启停、Linux 接管或后台自动更新修改的权威字段同步进基线和草稿：
   * - 按字段级写入版本判断有效性，避免 filters 同步误淘汰 enabled/listen_port 回读；
   * - 以事务开始时的基线与草稿快照合并，防止并发普通刷新污染比较基准，并保留用户在途编辑；
   * - 返回明确结果（applied / stale / failed），供关键事务决定是否标记基线需重同步。
   */
  const syncAuthoritativeConfigFields = useCallback(
    async (
      keys: Array<keyof AppConfig>,
      options?: {
        savedSnapshotBeforeOp?: AppConfig | null;
        draftSnapshotBeforeOp?: AppConfig | null;
      },
    ): Promise<AuthoritativeSyncOutcome> => {
      const isBackgroundFiltersSync = keys.every((key) => key === "filters");
      // 手动清单更新事务、全量保存或等待显式重同步期间，跳过后台 filters 自动回读，
      // 避免桌面 filters-updated 事件先于主回读返回吞掉用户在途编辑或淘汰显式重同步读序号。
      if (
        isBackgroundFiltersSync &&
        (pendingConfigResyncRef.current !== null ||
          manualFilterUpdateActiveRef.current ||
          configSavingRef.current)
      ) {
        return "stale";
      }
      const sessionGen = sessionGenRef.current;
      const fullWriteGenAtStart = fullConfigWriteGenRef.current;
      const fieldWriteGensAtStart: Partial<Record<keyof AppConfig, number>> = {};
      const keySeqs: Partial<Record<keyof AppConfig, number>> = {};
      const savedBeforeOp =
        options?.savedSnapshotBeforeOp !== undefined
          ? options.savedSnapshotBeforeOp
          : savedConfigRef.current
            ? structuredClone(savedConfigRef.current)
            : null;
      const baselineDraft =
        options?.draftSnapshotBeforeOp !== undefined
          ? options.draftSnapshotBeforeOp
          : configRef.current
            ? structuredClone(configRef.current)
            : null;
      for (const key of keys) {
        fieldWriteGensAtStart[key] = configFieldWriteGenRef.current[key] ?? 0;
        const nextSeq = (authFieldSyncSeqRef.current[key] ?? 0) + 1;
        authFieldSyncSeqRef.current[key] = nextSeq;
        keySeqs[key] = nextSeq;
      }
      try {
        const latest = await getConfig();
        if (
          sessionGen !== sessionGenRef.current ||
          configSavingRef.current ||
          fullWriteGenAtStart !== fullConfigWriteGenRef.current ||
          (isBackgroundFiltersSync &&
            (pendingConfigResyncRef.current !== null ||
              manualFilterUpdateActiveRef.current))
        ) {
          return "stale";
        }
        const freshKeys = keys.filter(
          (key) =>
            authFieldSyncSeqRef.current[key] === keySeqs[key] &&
            (configFieldWriteGenRef.current[key] ?? 0) === fieldWriteGensAtStart[key],
        );
        if (freshKeys.length === 0) {
          return "stale";
        }
        configWriteGenRef.current += 1;
        configReadSeqRef.current += 1;
        bumpFieldWriteGen(freshKeys);
        const currentSaved = savedConfigRef.current;
        if (!currentSaved) {
          const clonedSaved = structuredClone(latest);
          const clonedDraft = structuredClone(latest);
          savedConfigRef.current = clonedSaved;
          configRef.current = clonedDraft;
          setConfigError(null);
          setConfigLoading(false);
          setSavedConfig(clonedSaved);
          setConfig(clonedDraft);
          reconcileStatusStatsModeWithConfig(clonedSaved);
          return "applied";
        }
        const nextSaved = structuredClone(currentSaved);
        for (const key of freshKeys) {
          (nextSaved as Record<string, unknown>)[key] = structuredClone(latest[key]);
        }
        savedConfigRef.current = nextSaved;
        setSavedConfig(nextSaved);
        const compareSaved = savedBeforeOp ?? currentSaved;
        setConfig((prev) => {
          const copy = mergeAuthoritativeFieldSyncDraft({
            currentDraft: prev,
            latestConfig: latest,
            savedBeforeOp: compareSaved,
            draftBeforeOp: baselineDraft,
            keys: freshKeys,
          });
          configRef.current = copy;
          return copy;
        });
        return "applied";
      } catch {
        return "failed";
      }
    },
    [bumpFieldWriteGen, reconcileStatusStatsModeWithConfig],
  );

  const discardConfig = useCallback(() => {
    // 待重同步期间本地基线未确认，禁止直接拿旧基线覆盖草稿（避免恢复出旧的 enabled=true）。
    if (
      configSavingRef.current ||
      configMutationTokenRef.current !== null ||
      pendingConfigResyncRef.current
    ) {
      return;
    }
    if (savedConfig) {
      const next = structuredClone(savedConfig);
      configRef.current = next;
      setConfig(next);
      pushToast(t("已放弃未保存的更改"), "info");
    }
  }, [savedConfig, pushToast]);

  const syncTray = useCallback(
    (nextStatus: RuntimeStatus | null) => {
      if (!isDesktop || !nextStatus) return;
      void setTrayRuntimeStatus(
        nextStatus.running,
        nextStatus.protection_paused,
        nextStatus.protection_paused_until,
      ).catch(() => {});
    },
    [isDesktop],
  );

  const applyFreshHealth = useCallback((nextHealth: ProtectionHealth, batchOverride?: number) => {
    const batch = batchOverride ?? ++freshnessBatchRef.current;
    const isNewerTimestamp = nextHealth.observed_at > healthObservedAtRef.current;
    const isSameSecondNotOlderBatch =
      nextHealth.observed_at === healthObservedAtRef.current &&
      batch >= healthUpdatedBatchRef.current;
    if (isNewerTimestamp || isSameSecondNotOlderBatch) {
      healthObservedAtRef.current = nextHealth.observed_at;
      const acceptedBatch = Math.max(healthUpdatedBatchRef.current, batch);
      healthUpdatedBatchRef.current = acceptedBatch;
      healthRef.current = nextHealth;
      setHealth(nextHealth);
      setHealthUpdatedBatch(acceptedBatch);
      // 独立保留最近一次有效观测到系统 DNS 的健康快照，防止后续探测失败（system_dns_observed=false）将其冲回旧态。
      const dnsObserved =
        nextHealth.service_ready && (nextHealth.system_dns_observed ?? nextHealth.last_error === null);
      if (dnsObserved) {
        setLastValidHealthSystemDns({
          batch: acceptedBatch,
          supported: nextHealth.system_dns_supported,
          managed: nextHealth.system_dns_managed,
          inEffect: nextHealth.system_dns_in_effect,
          conflict: nextHealth.system_dns_conflict,
          pending: Boolean(
            nextHealth.system_dns_pending ||
              (nextHealth.system_dns_managed && !nextHealth.system_dns_in_effect),
          ),
        });
      }
    }
  }, []);

  const applyWindowsSystemDnsStatus = useCallback(
    (next: WindowsSystemDnsStatus, batchOverride?: number) => {
      const batch = batchOverride ?? ++freshnessBatchRef.current;
      setWindowsSystemDns(next);
      setSystemDnsUpdatedBatch(batch);
    },
    [],
  );

  const applyMacosSystemDnsStatus = useCallback(
    (next: MacosSystemDnsStatus, batchOverride?: number) => {
      const batch = batchOverride ?? ++freshnessBatchRef.current;
      setMacosSystemDns(next);
      setSystemDnsUpdatedBatch(batch);
    },
    [],
  );

  const applyLinuxSystemDnsStatus = useCallback(
    (next: LinuxSystemDnsStatus, batchOverride?: number) => {
      const batch = batchOverride ?? ++freshnessBatchRef.current;
      setLinuxSystemDns(next);
      setSystemDnsUpdatedBatch(batch);
    },
    [],
  );

  const refreshPlatformAndHealth = useCallback(
    async (background = false) => {
      const sessionGen = sessionGenRef.current;
      const batch = ++freshnessBatchRef.current;
      const predictedOs = inferExpectedOs(isDesktop, platformRef.current);

      const runOsIntegration = (targetOs: PlatformInfo["os"]): Promise<void> => {
        // 后台轮询发现同平台探测仍在途时直接复用，避免慢探测超过 10s 周期后被序号持续淘汰。
        if (background && osIntegrationInflightRef.current?.os === targetOs) {
          return osIntegrationInflightRef.current.promise;
        }
        const integrationSeq = ++platformIntegrationSeqRef.current;
        let jobs: Array<Promise<unknown>>;
        if (isDesktop && targetOs === "windows") {
          jobs = [
            getWindowsServiceStatus()
              .then((winSvc) => {
                if (sessionGen === sessionGenRef.current && integrationSeq === platformIntegrationSeqRef.current) {
                  setWindowsService(winSvc);
                  setServiceStatusUpdatedBatch(batch);
                }
              })
              .catch(() => {}),
            getWindowsSystemDnsStatus()
              .then((winDns) => {
                if (sessionGen === sessionGenRef.current && integrationSeq === platformIntegrationSeqRef.current) {
                  applyWindowsSystemDnsStatus(winDns, batch);
                }
              })
              .catch(() => {
                // 瞬时探测失败保留上一次已知状态，同时由 freshness batch 允许更新的健康快照优先展示。
              }),
          ];
        } else if (isDesktop && targetOs === "macos") {
          jobs = [
            getMacosServiceStatus()
              .then((macSvc) => {
                if (sessionGen === sessionGenRef.current && integrationSeq === platformIntegrationSeqRef.current) {
                  setMacosService(macSvc);
                  setServiceStatusUpdatedBatch(batch);
                }
              })
              .catch(() => {}),
            getMacosSystemDnsStatus()
              .then((macDns) => {
                if (sessionGen === sessionGenRef.current && integrationSeq === platformIntegrationSeqRef.current) {
                  applyMacosSystemDnsStatus(macDns, batch);
                }
              })
              .catch(() => {}),
          ];
        } else {
          jobs = [
            getLinuxSystemDnsStatus(background)
              .then((linuxDns) => {
                if (sessionGen === sessionGenRef.current && integrationSeq === platformIntegrationSeqRef.current) {
                  applyLinuxSystemDnsStatus(linuxDns, batch);
                }
              })
              .catch(() => {}),
          ];
        }

        const tracked: { os: PlatformInfo["os"]; promise: Promise<void> } = {
          os: targetOs,
          promise: Promise.all(jobs).then(() => {}).finally(() => {
            if (osIntegrationInflightRef.current === tracked) {
              osIntegrationInflightRef.current = null;
            }
          }),
        };
        osIntegrationInflightRef.current = tracked;
        return tracked.promise;
      };

      // 并发拉取平台信息、健康状态与本平台服务/系统 DNS，不再逐级串行阻塞。
      const platformJob: Promise<PlatformInfo | null> =
        background && platformInfoInflightRef.current
          ? platformInfoInflightRef.current
          : (() => {
              const pSeq = ++platformInfoSeqRef.current;
              const job = getPlatformInfo(background)
                .then((info) => {
                  if (sessionGen !== sessionGenRef.current || pSeq !== platformInfoSeqRef.current) {
                    return platformRef.current;
                  }
                  platformRef.current = info;
                  setPlatform(info);
                  if (info.app_version) {
                    setAppVersion(info.app_version);
                  }
                  return info;
                })
                .catch(() => {
                  if (sessionGen !== sessionGenRef.current || pSeq !== platformInfoSeqRef.current) {
                    return platformRef.current;
                  }
                  // 使用最新 platformRef.current 判断，绝不用迟到的失败回退覆盖较新请求识别出的真实平台。
                  if (!platformRef.current) {
                    const fallback = fallbackPlatformInfo(isDesktop);
                    platformRef.current = fallback;
                    setPlatform(fallback);
                  }
                  return platformRef.current;
                })
                .finally(() => {
                  if (platformInfoInflightRef.current === job) {
                    platformInfoInflightRef.current = null;
                  }
                });
              platformInfoInflightRef.current = job;
              return job;
            })();

      // 后台健康轮询同样复用在途请求，避免慢响应期间在 HEALTH 通道反复积压。
      const healthJob: Promise<void> =
        background && healthInflightRef.current
          ? healthInflightRef.current
          : (() => {
              const job = getProtectionHealth(background)
                .then((nextHealth) => {
                  if (sessionGen === sessionGenRef.current) {
                    applyFreshHealth(nextHealth, batch);
                  }
                })
                .catch(() => {})
                .finally(() => {
                  if (healthInflightRef.current === job) {
                    healthInflightRef.current = null;
                  }
                });
              healthInflightRef.current = job;
              return job;
            })();

      const integrationJob = runOsIntegration(predictedOs);
      // 极少数推断 OS 与真实平台不一致时，platformJob 返回后立即按真实平台补拉，无需等待慢 healthJob。
      const reconcileOsIntegrationJob = platformJob.then(async (actualPlatform) => {
        if (sessionGen !== sessionGenRef.current) return;
        if (actualPlatform && actualPlatform.os !== predictedOs) {
          await runOsIntegration(actualPlatform.os);
        }
      });
      await Promise.all([reconcileOsIntegrationJob, healthJob, integrationJob]);
    },
    [
      applyFreshHealth,
      applyLinuxSystemDnsStatus,
      applyMacosSystemDnsStatus,
      applyWindowsSystemDnsStatus,
      isDesktop,
    ],
  );

  // 只有权威状态明确与已保存的统计配置冲突才补读。慢请求复用，持续冲突限频，避免轮询刷新会话。
  const syncConflictingStatsConfig = useCallback((
    snapshot: RuntimeStatus, hours: number | undefined, background: boolean,
  ) => {
    const saved = savedConfigRef.current;
    if (!saved || snapshot.log_stats_error || pendingConfigResyncRef.current ||
        configMutationTokenRef.current !== null) return;
    const mode = resolveStatusStatsMode(snapshot, null);
    const actual = snapshot.log_stats_window_hours;
    const expected = resolveEffectiveStatsWindow(hours, saved.statistics_retention_hours);
    const conflict = mode !== null && (
      (mode === "persisted") !== saved.statistics_enabled ||
      (mode === "persisted" && typeof actual === "number" && actual !== expected)
    );
    const previous = statsConfigSyncRef.current;
    const key = conflict
      ? [mode, actual, hours, saved.statistics_enabled, saved.statistics_retention_hours].join("/")
      : null;
    if (previous?.inflight) {
      // 新快照已消除或改变冲突时，废弃旧响应，但在它返回前不再叠加配置读取。
      if (previous.key !== key) previous.key = null;
      return;
    }
    if (!key) {
      statsConfigSyncRef.current = null;
      return;
    }
    if (!background || (previous?.key === key && Date.now() < previous.retryAt)) return;
    const request = { key, inflight: true, retryAt: 0 };
    statsConfigSyncRef.current = request;
    const session = sessionGenRef.current;
    const readSeq = configReadSeqRef.current;
    const writeGen = configWriteGenRef.current;
    const draft = configRef.current;
    const current = () => session === sessionGenRef.current && request === statsConfigSyncRef.current &&
      request.key === key &&
      readSeq === configReadSeqRef.current && writeGen === configWriteGenRef.current &&
      !pendingConfigResyncRef.current && configMutationTokenRef.current === null;
    void getConfig(true).then((latest) => {
      if (!current()) return;
      const keys: Array<keyof AppConfig> = ["statistics_enabled", "statistics_retention_hours"];
      if (keys.every((key) => latest[key] === saved[key])) return;
      statsConfigGenRef.current += 1;
      configWriteGenRef.current += 1;
      bumpFieldWriteGen(keys);
      const nextSaved = {
        ...saved,
        statistics_enabled: latest.statistics_enabled,
        statistics_retention_hours: latest.statistics_retention_hours,
      };
      savedConfigRef.current = nextSaved;
      setSavedConfig(nextSaved);
      setConfig((prev) => {
        const next = mergeAuthoritativeFieldSyncDraft({
          currentDraft: prev, latestConfig: latest, savedBeforeOp: saved, draftBeforeOp: draft, keys,
        });
        configRef.current = next;
        return next;
      });
    }).catch((error) => {
      if (current()) setStatusStatsError(error instanceof Error ? error.message : String(error));
    }).finally(() => {
      request.inflight = false;
      request.retryAt = Date.now() + 60_000;
    });
  }, [bumpFieldWriteGen]);

  const publishStatus = useCallback((
    next: RuntimeStatus, mode: StatusStatsMode, hours: number | undefined, snapshotSeq: number,
  ) => {
    appliedSnapshotSeqRef.current = snapshotSeq;
    statusRef.current = next;
    statusRequestedHoursRef.current = hours;
    statusStatsModeRef.current = mode;
    statusStatsHoursRef.current = mode === "persisted" ? hours : null;
    statusActualWindowHoursRef.current = mode === "persisted" ? next.log_stats_window_hours ?? null : null;
    setStatus(next);
    setStatusStatsMode(mode);
    setStatusStatsHours(statusStatsHoursRef.current);
    setStatusActualWindowHours(statusActualWindowHoursRef.current);
    setStatusStatsError(next.log_stats_error ?? null);
    syncTray(next);
  }, [syncTray]);

  const refreshStatusOnly = useCallback(
    async (
      force = false,
      hoursOverride?: number,
      background = false,
      options?: { reuseInflight?: boolean; onlyIfHealthMismatch?: boolean },
    ) => {
      const sessionGen = sessionGenRef.current;
      const hours = hoursOverride !== undefined ? hoursOverride : statisticsHoursRef.current;
      const reuseInflight = options?.reuseInflight ?? false;
      const onlyIfHealthMismatch = options?.onlyIfHealthMismatch ?? false;
      const inflight = statusRequestRef.current;

      // 同统计窗口的在途请求去重与 Promise 复用：
      // - 后台轮询直接跳过不打断慢请求；
      // - refreshAll 等复用调用等待已有在途 Promise，避免首屏/重试提前结束；
      // - 健康事件等记条件补刷标记，在当前请求返回后与最新健康比对确有差异再补拉一次。
      if (inflight && inflight.hours === hours) {
        if (background && !force) {
          return;
        }
        if (!force) {
          if (!reuseInflight) {
            const prevPending = statusPendingRefreshRef.current;
            statusPendingRefreshRef.current = {
              force: Boolean(prevPending?.force),
              hours,
              onlyIfHealthMismatch:
                onlyIfHealthMismatch && (prevPending ? prevPending.onlyIfHealthMismatch : true),
            };
          }
          return inflight.promise;
        }
      }

      const seq = ++statusSeqRef.current;
      const snapshotSeq = ++runtimeSnapshotSeqRef.current;
      if (!background) {
        setStatusStatsLoading(true);
        setStatusStatsError(null);
      }

      let loadedStatus: RuntimeStatus | null = null;
      const promise = (async () => {
        try {
          const nextStatus = await getStatus(force, true, hours, background);
          if (sessionGen !== sessionGenRef.current || seq !== statusSeqRef.current) {
            return;
          }
          if (snapshotSeq < appliedSnapshotSeqRef.current) return;
          loadedStatus = nextStatus;
          const mode = resolveStatusStatsMode(nextStatus, savedConfigRef.current?.statistics_enabled ?? null);
          publishStatus(nextStatus, mode, hours, snapshotSeq);
          syncConflictingStatsConfig(nextStatus, hours, background);
        } catch (error) {
          console.warn("读取运行状态失败", error);
          if (sessionGen === sessionGenRef.current && seq === statusSeqRef.current && !background) {
            setStatusStatsError(error instanceof Error ? error.message : String(error));
          }
        } finally {
          if (sessionGen === sessionGenRef.current && seq === statusSeqRef.current) {
            setStatusStatsLoading(false);
          }
          if (statusRequestRef.current?.seq === seq) {
            statusRequestRef.current = null;
            const pending = statusPendingRefreshRef.current;
            statusPendingRefreshRef.current = null;
            if (
              pending &&
              sessionGen === sessionGenRef.current &&
              pending.hours === statisticsHoursRef.current
            ) {
              const latestHealth = healthRef.current;
              const needsFollowUp =
                !pending.onlyIfHealthMismatch ||
                !loadedStatus ||
                !latestHealth ||
                loadedStatus.running !== latestHealth.dns_running ||
                loadedStatus.protection_paused !== latestHealth.protection_paused ||
                loadedStatus.protection_paused_until !== latestHealth.protection_paused_until;
              if (needsFollowUp) {
                void refreshStatusOnly(pending.force, pending.hours, false);
              }
            }
          }
        }
      })();

      statusRequestRef.current = { seq, force, hours, promise };
      return promise;
    },
    [publishStatus, syncConflictingStatsConfig],
  );

  // 读写共用快照序号。过期写响应连同运行态、托盘和统计来源一起丢弃。
  const applyMutationStatus = useCallback((
    next: RuntimeStatus,
    options: {
      snapshotSeq: number;
      statisticsEnabled?: boolean;
      retentionHours?: number;
      expectedStatsConfigGen?: number;
    },
  ) => {
    const selected = statisticsHoursRef.current;
    const { snapshotSeq, expectedStatsConfigGen } = options;
    if (snapshotSeq < appliedSnapshotSeqRef.current ||
        (expectedStatsConfigGen !== undefined && expectedStatsConfigGen !== statsConfigGenRef.current)) {
      void refreshStatusOnly(true, selected, false);
      return;
    }
    statusSeqRef.current += 1;
    statusRequestRef.current = null;
    statusPendingRefreshRef.current = null;
    setStatusStatsLoading(false);
    // 即使旧的非默认窗口仍匹配，也不能掩盖这次聚合失败。
    if (next.log_stats_error) {
      publishStatus(next, null, selected, snapshotSeq);
      if (selected !== undefined) void refreshStatusOnly(true, selected, false);
      return;
    }
    const enabled = options.statisticsEnabled ?? savedConfigRef.current?.statistics_enabled ?? true;
    const retention = options.retentionHours ?? savedConfigRef.current?.statistics_retention_hours;
    const targetMode = enabled ? "persisted" : "runtime";
    const incoming = resolveStatusStatsMode(next, enabled);
    const expected = resolveEffectiveStatsWindow(selected, retention);
    const windowMatches = selected === undefined
      ? next.log_stats_window_hours == null || expected === null || next.log_stats_window_hours === expected
      : typeof next.log_stats_window_hours === "number" && next.log_stats_window_hours === expected;
    if (incoming === targetMode && (!enabled || windowMatches)) {
      publishStatus(next, incoming, selected, snapshotSeq);
      return;
    }

    // 写操作返回默认窗口时，仅保留同一来源、同一窗口的完整统计快照，随后补拉。
    const previous = statusRef.current;
    const canReuse = previous && statusStatsModeRef.current === targetMode && !previous.log_stats_error &&
      (!enabled || (statusStatsHoursRef.current === selected &&
        (statusActualWindowHoursRef.current === null || expected === null ||
          statusActualWindowHoursRef.current === expected)));
    if (canReuse) {
      publishStatus({
        ...next,
        stats: previous.stats,
        stats_source: previous.stats_source,
        log_stats_window_hours: previous.log_stats_window_hours,
        log_stats_error: previous.log_stats_error,
      }, targetMode, selected, snapshotSeq);
    } else {
      publishStatus(next, null, selected, snapshotSeq);
    }
    void refreshStatusOnly(true, selected, false);
  }, [publishStatus, refreshStatusOnly]);

  // 过滤页轮询、取消确认、断线重同步和 Linux 接管复核共享同一会话的在途查询。
  const readFilterUpdateProgress = useCallback((): Promise<FilterUpdateProgress> => {
    if (filterProgressRequestRef.current) return filterProgressRequestRef.current;
    const request = getFilterUpdateProgress(true).finally(() => {
      if (filterProgressRequestRef.current === request) filterProgressRequestRef.current = null;
    });
    filterProgressRequestRef.current = request;
    return request;
  }, []);

  const requestTaskCancellation = useCallback(function request(
    id: string, closeTicket?: string,
  ): Promise<FilterUpdateProgress> {
    const requests = cancelRequestsRef.current;
    const current = requests.get(id);
    if (current) {
      if (!current.closing || closeTicket !== undefined) return current.promise;
      // 用户取消与撤销未送达凭据重叠时，若服务端已接收任务，仍须传递用户的取消意图。
      const session = sessionGenRef.current;
      return current.promise.then((receipt) => {
        if (session !== sessionGenRef.current || receipt.closed_task_id === id ||
            filterTaskState(receipt, id)?.finished) return receipt;
        return request(id);
      });
    }
    const promise = cancelFilterUpdate(id, closeTicket).finally(() => {
      if (requests.get(id)?.promise === promise) {
        requests.delete(id);
        setPendingCancelIds([...requests.keys()]);
      }
    });
    requests.set(id, { closing: closeTicket !== undefined, promise });
    setPendingCancelIds([...requests.keys()]);
    return promise;
  }, []);

  const recheckFilterTask = useCallback(async (pending: PendingAuthoritativeResync, closeMissing: boolean) => {
    const id = pending.pendingTaskId;
    if (!id) return;
    const current = () => pendingConfigResyncRef.current === pending;
    const progress = await readFilterUpdateProgress().catch(() => null);
    if (!current() || !progress) return;
    let observed = filterTaskState(progress, id);
    if (!observed && closeMissing && pending.ticket && Array.isArray(progress.recent_tasks)) {
      // 查无记录本身不能证明未送达。须由服务端作废一次性凭据，或返回抢先入队的真实任务。
      const receipt = await requestTaskCancellation(id, pending.ticket).catch(() => null);
      if (!current() || !receipt) return;
      observed = filterTaskState(receipt, id);
      if (!observed && receipt.closed_task_id === id) {
        observed = { finished: true, committed: false, cancelled: false };
      }
    }
    if (!observed) return false;
    if (!observed.finished && !observed.committed) return true;
    publishResync({
      ...pending,
      commitState: observed.committed ? "confirmed" : pending.commitState,
      pendingTaskId: observed.finished ? null : id,
      ticket: observed.finished ? null : pending.ticket,
    });
    return !observed.finished;
  }, [publishResync, readFilterUpdateProgress, requestTaskCancellation]);

  const refreshAll = useCallback(
    async (forceStats = false) => {
      const sessionGen = sessionGenRef.current;
      const refreshSeq = ++refreshAllSeqRef.current;
      const configReadSeq = ++configReadSeqRef.current;
      const writeGenAtStart = configWriteGenRef.current;
      const savedBeforeRefresh = savedConfigRef.current;
      const savedAtStart = savedBeforeRefresh ? JSON.stringify(savedBeforeRefresh) : "";
      const draftAtStart = configRef.current ? JSON.stringify(configRef.current) : null;

      if (savedConfigRef.current === null) {
        setConfigError(null);
        setConfigLoading(true);
      }

      const loadConfigTask = (async () => {
        try {
          const pendingAtStart = pendingConfigResyncRef.current;
          if (pendingAtStart?.pendingTaskId) {
            const stillActive = await recheckFilterTask(pendingAtStart, true);
            if (sessionGen !== sessionGenRef.current || configReadSeq !== configReadSeqRef.current) return;
            if (pendingConfigResyncRef.current?.pendingTaskId) {
              setConfigLoading(false);
              pushToast(stillActive
                ? t("过滤清单更新任务仍在后台运行，请等待完成后再重新同步配置")
                : t("无法确认过滤清单更新任务是否结束，请稍后重新同步配置"), "warning");
              return;
            }
          }

          const loaded = await getConfig();
          if (
            sessionGen !== sessionGenRef.current ||
            configReadSeq !== configReadSeqRef.current
          ) {
            return;
          }
          // 任何配置写入事务（保存/启停/接管恢复/手动清单更新）进行中或期间发生过写入时，绝不用普通读取覆盖基线。
          if (
            configSavingRef.current ||
            configMutationTokenRef.current !== null ||
            writeGenAtStart !== configWriteGenRef.current
          ) {
            setConfigLoading(false);
            return;
          }
          const statsSettingsChanged =
            savedBeforeRefresh !== null &&
            (savedBeforeRefresh.statistics_enabled !== loaded.statistics_enabled ||
              savedBeforeRefresh.statistics_retention_hours !== loaded.statistics_retention_hours);
          if (statsSettingsChanged) {
            statsConfigGenRef.current += 1;
          }

          const pendingResync = pendingConfigResyncRef.current;
          if (pendingResync) {
            // 仅接受在待确认事务之后发出的最新读取结果，并在按字段合并权威值后再解除同步限制。
            if (configReadSeq <= pendingResync.requiredSinceReadSeq) {
              setConfigLoading(false);
              return;
            }
            setConfigError(null);
            setConfigLoading(false);
            const clonedSaved = structuredClone(loaded);
            savedConfigRef.current = clonedSaved;
            setSavedConfig(clonedSaved);
            reconcileStatusStatsModeWithConfig(clonedSaved);
            setConfig((prev) => {
              let next: AppConfig;
              if (pendingResync.submittedConfig) {
                next = mergeFilterUpdateDraft({
                  committed: pendingResync.commitState === "confirmed",
                  savedBeforeOp: pendingResync.savedBeforeOp,
                  submittedConfig: pendingResync.submittedConfig,
                  latestConfig: loaded,
                  currentDraft: prev,
                });
                const extraKeys = pendingResync.fieldKeys.filter((key) => key !== "filters");
                if (extraKeys.length > 0) {
                  next = mergeAuthoritativeFieldSyncDraft({
                    currentDraft: next,
                    latestConfig: loaded,
                    savedBeforeOp: pendingResync.savedBeforeOp,
                    draftBeforeOp: pendingResync.draftBeforeOp,
                    keys: extraKeys,
                  });
                }
              } else {
                next = mergeAuthoritativeFieldSyncDraft({
                  currentDraft: prev,
                  latestConfig: loaded,
                  savedBeforeOp: pendingResync.savedBeforeOp,
                  draftBeforeOp: pendingResync.draftBeforeOp,
                  keys: pendingResync.fieldKeys,
                  mergeUntouchedOtherFields: true,
                });
              }
              configRef.current = next;
              return next;
            });
            publishResync(null);
            configWriteGenRef.current += 1;
            if (statsSettingsChanged) {
              void refreshStatusOnly(true, statisticsHoursRef.current, false);
            }
            return;
          }
          setConfigError(null);
          setConfigLoading(false);
          const savedNow = savedConfigRef.current ? JSON.stringify(savedConfigRef.current) : "";
          const draftNow = configRef.current ? JSON.stringify(configRef.current) : null;
          const preserveDraft = shouldPreserveConfigDraft({
            loaded: savedConfigRef.current !== null,
            force: false,
            dirty: configDirtyRef.current,
            savedAtStart,
            savedNow,
            draftAtStart,
            draftNow,
          });
          const clonedSaved = structuredClone(loaded);
          savedConfigRef.current = clonedSaved;
          setSavedConfig(clonedSaved);
          reconcileStatusStatsModeWithConfig(clonedSaved);
          if (!preserveDraft) {
            const clonedDraft = structuredClone(loaded);
            configRef.current = clonedDraft;
            setConfig(clonedDraft);
          }
          if (statsSettingsChanged) {
            void refreshStatusOnly(true, statisticsHoursRef.current, false);
          }
        } catch (error) {
          console.warn("读取配置失败", error);
          if (
            sessionGen !== sessionGenRef.current ||
            configReadSeq !== configReadSeqRef.current
          ) {
            return;
          }
          setConfigLoading(false);
          if (savedConfigRef.current === null) {
            setConfigError(error instanceof Error ? error.message : String(error));
          }
        }
      })();

      // 将平台健康探测与核心配置/状态拉取并行发出，消除首屏多级串行等待。
      const tasks: Array<Promise<unknown>> = [
        refreshPlatformAndHealth(false),
        loadConfigTask,
        refreshStatusOnly(forceStats, undefined, false, { reuseInflight: !forceStats }),
        getPresetCatalog()
          .then((catalog) => {
            if (sessionGen === sessionGenRef.current) setPresets(catalog);
          })
          .catch(() => {}),
        // 桌面端和已认证 Web Admin 均读取存储容量信息（Web 端只读展示）
        getStorageInfo()
          .then((info) => {
            if (sessionGen === sessionGenRef.current) setStorageInfo(info);
          })
          .catch(() => {}),
      ];

      if (isDesktop) {
        tasks.push(
          detectSystemProxy()
            .then((proxy) => {
              if (sessionGen === sessionGenRef.current) setDetectedSystemProxy(proxy);
            })
            .catch(() => {
              if (sessionGen === sessionGenRef.current) setDetectedSystemProxy(null);
            }),
        );
      } else {
        tasks.push(
          getWebVersion()
            .then((ver) => {
              if (sessionGen === sessionGenRef.current) setAppVersion(ver);
            })
            .catch(() => {}),
        );
      }

      try {
        await Promise.all(tasks);
        // 若首屏期间用户切换统计窗口替换了旧状态请求，等待当前有效状态请求落定再结束 initialLoading。
        while (
          statusRef.current === null &&
          statusRequestRef.current !== null &&
          sessionGen === sessionGenRef.current &&
          refreshSeq === refreshAllSeqRef.current
        ) {
          await statusRequestRef.current.promise;
        }
      } finally {
        if (sessionGen === sessionGenRef.current && refreshSeq === refreshAllSeqRef.current) {
          setInitialLoading(false);
        }
      }
    },
    [isDesktop, publishResync, pushToast, recheckFilterTask, reconcileStatusStatsModeWithConfig, refreshPlatformAndHealth, refreshStatusOnly],
  );

  const saveConfig = useCallback(
    async (override?: AppConfig): Promise<boolean> => {
      const rawTarget = override ?? configRef.current;
      if (!rawTarget) return false;
      const pending = pendingConfigResyncRef.current;
      if (pending && (override === undefined || pending.pendingTaskId)) {
        pushToast(t("后台配置状态尚未确认，请先重新同步后再保存更改"), "warning");
        return false;
      }
      const mutationToken = acquireConfigMutation();
      if (mutationToken === null) {
        if (override !== undefined) {
          pushToast(t("正在提交其他配置更改，请稍候重试"), "info");
        }
        return false;
      }

      const sessionGen = sessionGenRef.current;
      const isOverrideSave = override !== undefined;
      const submittedFingerprint = JSON.stringify(rawTarget);
      let target = structuredClone(rawTarget);

      // 在任何异步等待（含系统代理探测）之前已持有配置写入互斥锁并推进全量写代次与读序号，
      // 防止并发保存逆序提交、与启停/快捷规则/接管恢复/手动更新清单互相覆盖或提交已放弃草稿。
      configWriteGenRef.current += 1;
      fullConfigWriteGenRef.current += 1;
      configReadSeqRef.current += 1;
      configSavingRef.current = true;
      setConfigSaving(true);
      try {
        // 桌面端“跟随系统代理”保存前实时同步一次系统代理（关闭代理时清空旧值），避免沿用失效地址。
        if (isDesktop && target.filter_proxy_mode === "system") {
          try {
            const proxy = await detectSystemProxy();
            if (sessionGen !== sessionGenRef.current) {
              return false;
            }
            setDetectedSystemProxy(proxy);
            target = { ...target, filter_system_proxy_url: proxy ?? "" };
          } catch {
            if (sessionGen !== sessionGenRef.current) {
              return false;
            }
            // 探测失败时保持当前字段，由后端校验兜底
          }
        }

        const issues = validateConfigDraft(target);
        if (issues.length > 0) {
          const first = issues[0];
          setPendingFieldFocus({
            fieldId: first.fieldId,
            view: first.view,
            markInvalid: true,
            nonce: Date.now(),
          });
          navigate(first.view, {
            filteringTab:
              first.view === "filtering"
                ? first.fieldId === "dns_rewrites"
                  ? "rewrites"
                  : "blocklists"
                : undefined,
            diagnosticsTab: first.view === "diagnostics" ? "security" : undefined,
            settingsTab: first.view === "settings" ? "general" : undefined,
            preservePendingFocus: true,
          });
          pushToast(getConfigValidationMessage(first.code), "error");
          return false;
        }

        const snapshotSeq = ++runtimeSnapshotSeqRef.current;
        const nextStatus = await saveConfigApi(target);
        if (sessionGen !== sessionGenRef.current) {
          return false;
        }
        configWriteGenRef.current += 1;
        fullConfigWriteGenRef.current += 1;
        configReadSeqRef.current += 1;
        statsConfigGenRef.current += 1;
        publishResync(null);
        setConfigError(null);
        setConfigLoading(false);
        const clonedSaved = structuredClone(target);
        savedConfigRef.current = clonedSaved;
        setSavedConfig(clonedSaved);

        if (isOverrideSave) {
          const clonedDraft = structuredClone(target);
          configRef.current = clonedDraft;
          setConfig(clonedDraft);
        } else {
          // 若用户在保存请求在途期间继续编辑了草稿，仅推进已保存基线，绝不丢弃用户新输入。
          const currentFingerprint = configRef.current ? JSON.stringify(configRef.current) : "";
          const completion = configSaveCompletion(submittedFingerprint, currentFingerprint);
          if (!completion.dirty) {
            const clonedDraft = structuredClone(target);
            configRef.current = clonedDraft;
            setConfig(clonedDraft);
          } else {
            setConfig((prev) => {
              const next = prev
                ? { ...prev, filter_system_proxy_url: target.filter_system_proxy_url }
                : structuredClone(target);
              configRef.current = next;
              return next;
            });
          }
        }

        applyMutationStatus(nextStatus, {
          snapshotSeq,
          statisticsEnabled: target.statistics_enabled,
          retentionHours: target.statistics_retention_hours,
        });
        void refreshPlatformAndHealth(false);
        pushToast(t("配置已保存并应用"), "success");
        return true;
      } catch (error) {
        if (sessionGen !== sessionGenRef.current) {
          return false;
        }
        const message = error instanceof Error ? error.message : String(error);
        const mapped = mapBackendConfigError(message);
        if (mapped) {
          setPendingFieldFocus({
            fieldId: mapped.fieldId,
            view: mapped.view,
            markInvalid: false,
            nonce: Date.now(),
          });
          navigate(mapped.view, {
            filteringTab:
              mapped.view === "filtering"
                ? mapped.fieldId === "dns_rewrites"
                  ? "rewrites"
                  : "blocklists"
                : undefined,
            diagnosticsTab: mapped.view === "diagnostics" ? "security" : undefined,
            settingsTab: mapped.view === "settings" ? "general" : undefined,
            preservePendingFocus: true,
          });
        }
        pushToast(message, "error");
        return false;
      } finally {
        if (sessionGen === sessionGenRef.current) {
          configSavingRef.current = false;
          setConfigSaving(false);
          releaseConfigMutation(mutationToken);
          reloadInitialConfigIfMissing(sessionGen);
        }
      }
    },
    [
      acquireConfigMutation,
      applyMutationStatus,
      isDesktop,
      navigate,
      publishResync,
      pushToast,
      refreshPlatformAndHealth,
      releaseConfigMutation,
      reloadInitialConfigIfMissing,
    ],
  );

  const applyQueryLogRuleAction = useCallback(
    async (
      domain: string,
      action: QueryLogRuleAction,
      target?: string,
    ): Promise<QueryLogRuleActionResult | null> => {
      const mutationToken = acquireConfigMutation();
      if (mutationToken === null) {
        return null;
      }
      const sessionGen = sessionGenRef.current;
      configWriteGenRef.current += 1;
      configReadSeqRef.current += 1;
      try {
        const result = await applyQueryLogRule(domain, action, target);
        if (sessionGen !== sessionGenRef.current) {
          return null;
        }
        mergeQueryLogRuleResult(result.config, action, result.changed, sessionGen);
        void refreshStatusOnly(false);
        return result;
      } finally {
        if (sessionGen === sessionGenRef.current) {
          releaseConfigMutation(mutationToken);
          reloadInitialConfigIfMissing(sessionGen);
        }
      }
    },
    [
      acquireConfigMutation,
      mergeQueryLogRuleResult,
      refreshStatusOnly,
      releaseConfigMutation,
      reloadInitialConfigIfMissing,
    ],
  );

  const cancelManualFilterUpdateAction = useCallback(async (
    boundTaskId?: string | null,
  ): Promise<FilterUpdateProgress | null> => {
    const sessionGen = sessionGenRef.current;
    const task = manualFilterUpdateTaskRef.current;
    // 任务请求已正常返回、只剩回读时，不允许取消快照中的下一项任务。
    if (task?.terminal) return null;
    const id = task?.taskId ?? pendingConfigResyncRef.current?.pendingTaskId ?? boundTaskId;
    if (!id?.trim() || (boundTaskId && boundTaskId !== id)) return null;
    if (task) {
      task.cancelRequested = true;
      if (!task.rpcDispatched) {
        return {
          running: true, task_id: id, total: 0, completed: 0, updated: 0, failed: 0,
          cancel_requested: true,
        };
      }
    }
    const next = await requestTaskCancellation(id);
    if (sessionGen !== sessionGenRef.current) return null;
    const observed = filterTaskState(next, id);
    if (!task || observed?.finished || observed?.cancelled || task.cancelLoopRunning || task.terminal) {
      return next;
    }
    const active = () => !task.terminal && task.cancelRequested &&
      sessionGen === sessionGenRef.current && manualFilterUpdateTaskRef.current === task;
    task.cancelLoopRunning = true;
    void (async () => {
      try {
        for (let attempt = 0; attempt < 20 && active(); attempt += 1) {
          await new Promise<void>((resolve) => window.setTimeout(resolve, attempt < 5 ? 150 : 300));
          if (!active()) return;
          const progress = await readFilterUpdateProgress().catch(() => null);
          if (!active()) return;
          const state = filterTaskState(progress, id);
          if (state?.finished || state?.cancelled) return;
          if (state) {
            const retry = await requestTaskCancellation(id).catch(() => null);
            const receipt = filterTaskState(retry, id);
            if (receipt?.finished || receipt?.cancelled) return;
          }
        }
      } finally {
        task.cancelLoopRunning = false;
      }
    })();
    return next;
  }, [readFilterUpdateProgress, requestTaskCancellation]);

  const runManualFilterUpdateAction = useCallback(
    async (filterIds?: string[]): Promise<FilterUpdateResult | null> => {
      const currentDraft = configRef.current;
      if (!currentDraft) return null;
      if (pendingConfigResyncRef.current) {
        pushToast(t("后台配置状态尚未确认，请先重新同步后再保存更改"), "warning");
        return null;
      }
      const mutationToken = acquireConfigMutation();
      if (mutationToken === null) {
        pushToast(t("正在提交其他配置更改，请稍候重试"), "info");
        return null;
      }
      const sessionGen = sessionGenRef.current;
      const active = () => sessionGen === sessionGenRef.current;
      const savedBeforeOp = savedConfigRef.current ? structuredClone(savedConfigRef.current) : null;
      const task: ManualFilterUpdateTask = {
        taskId: createFilterTaskId(),
        ticket: null,
        cancelRequested: false,
        rpcDispatched: false,
        terminal: false,
        cancelLoopRunning: false,
      };
      manualFilterUpdateTaskRef.current = task;
      manualFilterUpdateActiveRef.current = true;
      configWriteGenRef.current += 1;
      fullConfigWriteGenRef.current += 1;
      configReadSeqRef.current += 1;
      setManualTaskId(task.taskId);
      let submitConfig = structuredClone(currentDraft);
      const deferSync = (committed: boolean, finished: boolean) => {
        markConfigSyncRequired({
          fieldKeys: ["filters"],
          savedBeforeOp,
          draftBeforeOp: currentDraft,
          submittedConfig: submitConfig,
          commitState: committed ? "confirmed" : "unknown",
          pendingTaskId: finished ? null : task.taskId,
          ticket: finished ? null : task.ticket,
        });
      };
      const readBack = async (committed: boolean) => {
        const latest = await getConfig().catch(() => null);
        if (!active()) return null;
        if (!latest) {
          deferSync(committed, true);
          pushToast(committed
            ? t("过滤清单已更新但回读最新配置失败，请先点击“重新同步配置”后再保存更改")
            : t("清单更新未确认提交，已保留未保存的更改，请重新同步配置"), "warning");
          return null;
        }
        configWriteGenRef.current += 1;
        fullConfigWriteGenRef.current += 1;
        configReadSeqRef.current += 1;
        setConfigError(null);
        setConfigLoading(false);
        savedConfigRef.current = latest;
        setSavedConfig(latest);
        reconcileStatusStatsModeWithConfig(latest);
        setConfig((prev) => {
          const next = mergeFilterUpdateDraft({
            committed, savedBeforeOp, submittedConfig: submitConfig, latestConfig: latest, currentDraft: prev,
          });
          configRef.current = next;
          return next;
        });
        return latest;
      };
      try {
        if (isDesktop && submitConfig.filter_proxy_mode === "system") {
          try {
            const proxy = await detectSystemProxy();
            if (!active()) return null;
            setDetectedSystemProxy(proxy);
            submitConfig = { ...submitConfig, filter_system_proxy_url: proxy ?? "" };
          } catch {
            if (!active()) return null;
            // 探测失败沿用原代理，由服务端校验。
          }
        }
        // 准备请求只登记一次性凭据，不携带配置。取消或断连时即使迟到也不能写入。
        if (!task.cancelRequested) {
          task.ticket = await prepareFilterUpdate(task.taskId);
          if (!active()) return null;
        }
        if (task.cancelRequested) {
          pushToast(t("已取消过滤清单更新"), "info");
          return null;
        }
        if (!task.ticket) throw new Error(t("无法确认过滤清单更新任务"));
        const snapshotSeq = ++runtimeSnapshotSeqRef.current;
        task.rpcDispatched = true;
        let result: FilterUpdateResult;
        try {
          result = await updateFilters(submitConfig, filterIds, task.taskId, task.ticket);
          if (result.task_id != null && result.task_id !== task.taskId) {
            throw new Error(t("无法确认过滤清单更新任务"));
          }
          task.terminal = true;
        } catch (error) {
          if (active()) {
            const progress = await readFilterUpdateProgress().catch(() => null);
            if (active()) {
              const observed = filterTaskState(progress, task.taskId);
              statsConfigGenRef.current += 1;
              if (observed?.finished) {
                task.terminal = true;
                await readBack(observed.committed);
                if (active()) void refreshStatusOnly(true);
              } else {
                deferSync(observed?.committed === true, false);
              }
            }
          }
          throw error;
        }
        if (!active()) return null;
        const committed = result.config_committed === true;
        statsConfigGenRef.current += 1;
        const latest = await readBack(committed);
        if (!active()) return null;
        const baseline = latest ?? (committed ? submitConfig : savedBeforeOp);
        applyMutationStatus(result.status, {
          snapshotSeq,
          statisticsEnabled: baseline?.statistics_enabled,
          retentionHours: baseline?.statistics_retention_hours,
        });
        await Promise.all([
          refreshPlatformAndHealth(false),
          getStorageInfo()
            .then((info) => {
              if (active()) setStorageInfo(info);
            })
            .catch(() => {}),
        ]);
        return active() ? result : null;
      } finally {
        task.terminal = true;
        if (manualFilterUpdateTaskRef.current === task) manualFilterUpdateTaskRef.current = null;
        if (active()) {
          manualFilterUpdateActiveRef.current = false;
          setManualTaskId(null);
          releaseConfigMutation(mutationToken);
          reloadInitialConfigIfMissing(sessionGen);
        }
      }
    },
    [
      acquireConfigMutation,
      applyMutationStatus,
      isDesktop,
      markConfigSyncRequired,
      pushToast,
      readFilterUpdateProgress,
      reconcileStatusStatsModeWithConfig,
      refreshPlatformAndHealth,
      refreshStatusOnly,
      releaseConfigMutation,
      reloadInitialConfigIfMissing,
    ],
  );

  const takeOverLinuxSystemDnsAction = useCallback(async (): Promise<LinuxSystemDnsStatus | null> => {
    const sessionGen = sessionGenRef.current;
    const pending = pendingConfigResyncRef.current;
    if (pending?.pendingTaskId && pending.commitState !== "confirmed") {
      await recheckFilterTask(pending, false);
      if (sessionGen !== sessionGenRef.current) return null;
    }
    const mutationToken = acquireConfigMutation();
    if (mutationToken === null) return null;
    // 事务开始立即淘汰更早发出的普通配置读取，并锁定事务前基线与草稿快照；
    // 若先前存在已确认提交但回读失败的清单配置，以其 submittedConfig 作为真实服务端比较基线，避免残留旧端口。
    configWriteGenRef.current += 1;
    configReadSeqRef.current += 1;
    const pendingConfirmedSubmitted =
      pendingConfigResyncRef.current?.commitState === "confirmed"
        ? pendingConfigResyncRef.current.submittedConfig
        : null;
    const savedBeforeOp = pendingConfirmedSubmitted
      ? structuredClone(pendingConfirmedSubmitted)
      : savedConfigRef.current
        ? structuredClone(savedConfigRef.current)
        : null;
    const draftBeforeOp = configRef.current ? structuredClone(configRef.current) : null;
    try {
      const next = await takeOverLinuxSystemDns();
      if (sessionGen !== sessionGenRef.current) return null;
      applyLinuxSystemDnsStatus(next);
      const [, syncOutcome] = await Promise.all([
        refreshPlatformAndHealth(false),
        syncAuthoritativeConfigFields(["enabled", "listen_port"], {
          savedSnapshotBeforeOp: savedBeforeOp,
          draftSnapshotBeforeOp: draftBeforeOp,
        }),
        refreshStatusOnly(false),
      ]);
      if (sessionGen !== sessionGenRef.current) return null;
      if (syncOutcome !== "applied") {
        markConfigSyncRequired({
          fieldKeys: ["enabled", "listen_port"],
          savedBeforeOp,
          draftBeforeOp,
        });
        pushToast(
          t("系统 DNS 已变更但回读最新配置失败，请先点击“重新同步配置”后再保存更改"),
          "warning",
        );
      } else {
        resolvePendingResyncFields(["enabled", "listen_port"]);
      }
      return next;
    } catch (error) {
      if (sessionGen === sessionGenRef.current) {
        const [, syncOutcome] = await Promise.all([
          refreshPlatformAndHealth(false),
          syncAuthoritativeConfigFields(["enabled", "listen_port"], {
            savedSnapshotBeforeOp: savedBeforeOp,
            draftSnapshotBeforeOp: draftBeforeOp,
          }),
          refreshStatusOnly(false),
        ]);
        if (sessionGen === sessionGenRef.current && syncOutcome !== "applied") {
          markConfigSyncRequired({
            fieldKeys: ["enabled", "listen_port"],
            savedBeforeOp,
            draftBeforeOp,
          });
          pushToast(
            t("系统 DNS 已变更但回读最新配置失败，请先点击“重新同步配置”后再保存更改"),
            "warning",
          );
        }
      }
      throw error;
    } finally {
      if (sessionGen === sessionGenRef.current) {
        releaseConfigMutation(mutationToken);
        reloadInitialConfigIfMissing(sessionGen);
      }
    }
  }, [
    acquireConfigMutation,
    applyLinuxSystemDnsStatus,
    markConfigSyncRequired,
    pushToast,
    recheckFilterTask,
    refreshPlatformAndHealth,
    refreshStatusOnly,
    releaseConfigMutation,
    reloadInitialConfigIfMissing,
    resolvePendingResyncFields,
    syncAuthoritativeConfigFields,
  ]);

  const restoreLinuxSystemDnsAction = useCallback(async (): Promise<LinuxSystemDnsStatus | null> => {
    const sessionGen = sessionGenRef.current;
    const pending = pendingConfigResyncRef.current;
    if (pending?.pendingTaskId && pending.commitState !== "confirmed") {
      await recheckFilterTask(pending, false);
      if (sessionGen !== sessionGenRef.current) return null;
    }
    const mutationToken = acquireConfigMutation();
    if (mutationToken === null) return null;
    // 事务开始立即淘汰更早发出的普通配置读取，并锁定事务前基线与草稿快照。
    configWriteGenRef.current += 1;
    configReadSeqRef.current += 1;
    const pendingConfirmedSubmitted =
      pendingConfigResyncRef.current?.commitState === "confirmed"
        ? pendingConfigResyncRef.current.submittedConfig
        : null;
    const savedBeforeOp = pendingConfirmedSubmitted
      ? structuredClone(pendingConfirmedSubmitted)
      : savedConfigRef.current
        ? structuredClone(savedConfigRef.current)
        : null;
    const draftBeforeOp = configRef.current ? structuredClone(configRef.current) : null;
    try {
      const result = await restoreLinuxSystemDns();
      if (sessionGen !== sessionGenRef.current) return null;
      applyLinuxSystemDnsStatus(result);
      const [, syncOutcome] = await Promise.all([
        refreshPlatformAndHealth(false),
        syncAuthoritativeConfigFields(["enabled", "listen_port"], {
          savedSnapshotBeforeOp: savedBeforeOp,
          draftSnapshotBeforeOp: draftBeforeOp,
        }),
        refreshStatusOnly(false),
      ]);
      if (sessionGen !== sessionGenRef.current) return null;
      if (syncOutcome !== "applied") {
        markConfigSyncRequired({
          fieldKeys: ["enabled", "listen_port"],
          savedBeforeOp,
          draftBeforeOp,
        });
        pushToast(
          t("系统 DNS 已变更但回读最新配置失败，请先点击“重新同步配置”后再保存更改"),
          "warning",
        );
      } else {
        resolvePendingResyncFields(["enabled", "listen_port"]);
      }
      return result;
    } catch (error) {
      // 非回滚分支可能在恢复系统文件前已停机并提交 enabled=false，失败后同样回读最新权威配置与运行态。
      if (sessionGen === sessionGenRef.current) {
        const [, syncOutcome] = await Promise.all([
          refreshPlatformAndHealth(false),
          syncAuthoritativeConfigFields(["enabled", "listen_port"], {
            savedSnapshotBeforeOp: savedBeforeOp,
            draftSnapshotBeforeOp: draftBeforeOp,
          }),
          refreshStatusOnly(false),
        ]);
        if (sessionGen === sessionGenRef.current && syncOutcome !== "applied") {
          markConfigSyncRequired({
            fieldKeys: ["enabled", "listen_port"],
            savedBeforeOp,
            draftBeforeOp,
          });
          pushToast(
            t("系统 DNS 已变更但回读最新配置失败，请先点击“重新同步配置”后再保存更改"),
            "warning",
          );
        }
      }
      throw error;
    } finally {
      if (sessionGen === sessionGenRef.current) {
        releaseConfigMutation(mutationToken);
        reloadInitialConfigIfMissing(sessionGen);
      }
    }
  }, [
    acquireConfigMutation,
    applyLinuxSystemDnsStatus,
    markConfigSyncRequired,
    pushToast,
    recheckFilterTask,
    refreshPlatformAndHealth,
    refreshStatusOnly,
    releaseConfigMutation,
    reloadInitialConfigIfMissing,
    resolvePendingResyncFields,
    syncAuthoritativeConfigFields,
  ]);

  const handleStartDns = useCallback(async () => {
    if (effectiveServiceUnavailableRef.current) return;
    const mutationToken = acquireConfigMutation();
    if (mutationToken === null) return;
    const sessionGen = sessionGenRef.current;
    const statsConfigGenAtStart = statsConfigGenRef.current;
    const snapshotSeq = ++runtimeSnapshotSeqRef.current;
    configWriteGenRef.current += 1;
    configReadSeqRef.current += 1;
    const actionToken = acquireBusyAction();
    let mutationReleased = false;
    try {
      const next = await startDns();
      if (sessionGen !== sessionGenRef.current) return;
      applyAuthoritativePatch({ enabled: true });
      mutationReleased = true;
      releaseConfigMutation(mutationToken);
      applyMutationStatus(next, { snapshotSeq, expectedStatsConfigGen: statsConfigGenAtStart });
      await Promise.all([refreshPlatformAndHealth(false), syncAuthoritativeConfigFields(["enabled"])]);
      if (sessionGen !== sessionGenRef.current) return;
      pushToast(t("DNS 服务已启动"), "success");
    } catch (error) {
      if (sessionGen === sessionGenRef.current) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    } finally {
      if (sessionGen === sessionGenRef.current) {
        if (!mutationReleased) {
          releaseConfigMutation(mutationToken);
        }
        releaseBusyAction(actionToken);
        reloadInitialConfigIfMissing(sessionGen);
      }
    }
  }, [
    acquireBusyAction,
    acquireConfigMutation,
    applyAuthoritativePatch,
    applyMutationStatus,
    pushToast,
    refreshPlatformAndHealth,
    releaseBusyAction,
    releaseConfigMutation,
    reloadInitialConfigIfMissing,
    syncAuthoritativeConfigFields,
  ]);

  const handleStopDns = useCallback(async () => {
    if (effectiveServiceUnavailableRef.current) return;
    const mutationToken = acquireConfigMutation();
    if (mutationToken === null) return;
    const sessionGen = sessionGenRef.current;
    const statsConfigGenAtStart = statsConfigGenRef.current;
    const snapshotSeq = ++runtimeSnapshotSeqRef.current;
    configWriteGenRef.current += 1;
    configReadSeqRef.current += 1;
    const actionToken = acquireBusyAction();
    let mutationReleased = false;
    try {
      const next = await stopDns();
      if (sessionGen !== sessionGenRef.current) return;
      applyAuthoritativePatch({ enabled: false });
      mutationReleased = true;
      releaseConfigMutation(mutationToken);
      applyMutationStatus(next, { snapshotSeq, expectedStatsConfigGen: statsConfigGenAtStart });
      await Promise.all([refreshPlatformAndHealth(false), syncAuthoritativeConfigFields(["enabled"])]);
      if (sessionGen !== sessionGenRef.current) return;
      pushToast(t("DNS 服务已停止"), "info");
    } catch (error) {
      if (sessionGen === sessionGenRef.current) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    } finally {
      if (sessionGen === sessionGenRef.current) {
        if (!mutationReleased) {
          releaseConfigMutation(mutationToken);
        }
        releaseBusyAction(actionToken);
        reloadInitialConfigIfMissing(sessionGen);
      }
    }
  }, [
    acquireBusyAction,
    acquireConfigMutation,
    applyAuthoritativePatch,
    applyMutationStatus,
    pushToast,
    refreshPlatformAndHealth,
    releaseBusyAction,
    releaseConfigMutation,
    reloadInitialConfigIfMissing,
    syncAuthoritativeConfigFields,
  ]);

  const canControlRuntimeNow = useCallback(() =>
    !effectiveServiceUnavailableRef.current && Boolean(healthRef.current || statusRef.current) &&
    busyActionTokenRef.current === null && configMutationTokenRef.current === null &&
    !pendingFilterWrite(pendingConfigResyncRef.current), []);

  const handlePauseProtection = useCallback(
    async (durationSeconds: number) => {
      if (!canControlRuntimeNow()) return;
      const sessionGen = sessionGenRef.current;
      const statsConfigGenAtStart = statsConfigGenRef.current;
      const snapshotSeq = ++runtimeSnapshotSeqRef.current;
      const actionToken = acquireBusyAction();
      try {
        const next = await pauseProtection(durationSeconds);
        if (sessionGen !== sessionGenRef.current) return;
        applyMutationStatus(next, { snapshotSeq, expectedStatsConfigGen: statsConfigGenAtStart });
        await refreshPlatformAndHealth(false);
        if (sessionGen !== sessionGenRef.current) return;
        pushToast(t("已临时暂停过滤保护"), "warning");
      } catch (error) {
        if (sessionGen === sessionGenRef.current) {
          pushToast(error instanceof Error ? error.message : String(error), "error");
        }
      } finally {
        if (sessionGen === sessionGenRef.current) {
          releaseBusyAction(actionToken);
        }
      }
    },
    [acquireBusyAction, applyMutationStatus, canControlRuntimeNow, pushToast, refreshPlatformAndHealth, releaseBusyAction],
  );

  const handleResumeProtection = useCallback(async () => {
    if (!canControlRuntimeNow()) return;
    const sessionGen = sessionGenRef.current;
    const statsConfigGenAtStart = statsConfigGenRef.current;
    const snapshotSeq = ++runtimeSnapshotSeqRef.current;
    const actionToken = acquireBusyAction();
    try {
      const next = await resumeProtection();
      if (sessionGen !== sessionGenRef.current) return;
      applyMutationStatus(next, { snapshotSeq, expectedStatsConfigGen: statsConfigGenAtStart });
      await refreshPlatformAndHealth(false);
      if (sessionGen !== sessionGenRef.current) return;
      pushToast(t("过滤保护已恢复"), "success");
    } catch (error) {
      if (sessionGen === sessionGenRef.current) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    } finally {
      if (sessionGen === sessionGenRef.current) {
        releaseBusyAction(actionToken);
      }
    }
  }, [acquireBusyAction, applyMutationStatus, canControlRuntimeNow, pushToast, refreshPlatformAndHealth, releaseBusyAction]);

  const handleClearDnsCache = useCallback(async () => {
    if (!canControlRuntimeNow()) {
      pushToast(t("未能读取 DNS 运行状态，请稍后刷新重试"), "warning");
      return;
    }
    const sessionGen = sessionGenRef.current;
    const statsConfigGenAtStart = statsConfigGenRef.current;
    const snapshotSeq = ++runtimeSnapshotSeqRef.current;
    const actionToken = acquireBusyAction();
    try {
      const next = await clearDnsCache();
      if (sessionGen !== sessionGenRef.current) return;
      applyMutationStatus(next, { snapshotSeq, expectedStatsConfigGen: statsConfigGenAtStart });
      pushToast(t("DNS 缓存已清除"), "success");
    } catch (error) {
      if (sessionGen === sessionGenRef.current) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    } finally {
      if (sessionGen === sessionGenRef.current) {
        releaseBusyAction(actionToken);
      }
    }
  }, [acquireBusyAction, applyMutationStatus, canControlRuntimeNow, pushToast, releaseBusyAction]);

  const checkWebAuth = useCallback(async () => {
    if (isDesktop) {
      setInitialLoading(true);
      // 首屏使用非强制模式：缓存为空时后端仍会查询最新统计，命中 15s 缓存则免重复聚合与刷盘。
      await refreshAll(false);
      return;
    }
    setWebAuthError(null);
    try {
      const state = await getWebAuthState();
      setWebAuthState(state);
      if (state.authenticated) {
        advanceWebAuthGeneration();
        webAuthAuthenticatedRef.current = true;
        setInitialLoading(true);
        await refreshAll(false);
      } else {
        clearProtectedSessionData();
      }
    } catch (error) {
      setWebAuthError(error instanceof Error ? error.message : String(error));
    }
  }, [clearProtectedSessionData, isDesktop, refreshAll]);

  const onWebAuthenticated = useCallback(async () => {
    advanceWebAuthGeneration();
    sessionAbortControllerRef.current.abort();
    sessionAbortControllerRef.current = new AbortController();
    sessionGenRef.current += 1;
    webAuthAuthenticatedRef.current = true;
    setWebAuthNotice(null);
    setWebAuthError(null);
    setWebAuthState({ passwordConfigured: true, authenticated: true });
    setInitialLoading(true);
    await refreshAll(false);
  }, [refreshAll]);

  const logoutWeb = useCallback(async () => {
    if (logoutInFlightRef.current) {
      return logoutInFlightRef.current;
    }
    const sessionGen = sessionGenRef.current;
    const ok = await confirmAction({
      title: t("退出登录"),
      message: t("将结束当前浏览器的管理会话，需要重新输入密码才能继续管理。"),
      confirmLabel: t("退出登录"),
    });
    if (!ok || sessionGen !== sessionGenRef.current) return;
    if (logoutInFlightRef.current) {
      return logoutInFlightRef.current;
    }

    let task!: Promise<void>;
    task = (async () => {
      setLoggingOut(true);
      let serverRevoked = true;
      try {
        await logoutWebAdmin();
      } catch {
        serverRevoked = false;
      } finally {
        if (logoutInFlightRef.current === task) {
          logoutInFlightRef.current = null;
        }
        if (sessionGen === sessionGenRef.current) {
          setLoggingOut(false);
        }
      }
      // 若注销在途期间已因 401 锁定并重新登录，严禁迟到的旧注销结果锁定新会话。
      if (sessionGen !== sessionGenRef.current) return;
      clearProtectedSessionData();
      if (!serverRevoked) {
        setWebAuthNotice(t("已锁定本地界面，但未能确认服务端注销，请检查网络或重新登录。"));
      } else {
        setWebAuthNotice(null);
      }
      setWebAuthState({ passwordConfigured: true, authenticated: false });
    })();

    logoutInFlightRef.current = task;
    return task;
  }, [clearProtectedSessionData, confirmAction]);

  // 初始化主题、版本、Web 鉴权回调和启动拉取
  useEffect(() => {
    document.documentElement.dataset.runtime = isDesktop ? "desktop" : "web";
    applyTheme(getThemePreference());
    const unwatchTheme = watchSystemTheme();

    if (isDesktop && !isPreviewMode()) {
      void import("@tauri-apps/api/app")
        .then(({ getVersion }) => getVersion())
        .then((ver) => setAppVersion(ver))
        .catch(() => {});
      void setTrayLocale(getLocale()).catch(() => {});
    }

    if (!isDesktop) {
      setWebAuthRejectionHandler((error) => {
        clearProtectedSessionData();
        setWebAuthNotice(error.message);
        setWebAuthState({
          passwordConfigured: error.reason !== "setup_required",
          authenticated: false,
        });
      });
    }

    void checkWebAuth();
    return () => {
      unwatchTheme();
      setWebAuthRejectionHandler(null);
    };
  }, [checkWebAuth, clearProtectedSessionData, isDesktop]);

  // 监听桌面后端事件（过滤器自动更新、保护健康变更、托盘导航；托盘暂停/恢复由 Rust 直接执行 RPC 并推送健康事件）
  useEffect(() => {
    if (!isDesktop || isPreviewMode()) return;
    let disposed = false;
    const unlisteners: Array<() => void> = [];

    const register = (promise: Promise<() => void>, onReady?: () => void) => {
      void promise
        .then((unlisten) => {
          if (disposed) {
            unlisten();
            return;
          }
          unlisteners.push(unlisten);
          onReady?.();
        })
        .catch((error) => {
          console.warn("注册桌面事件监听失败", error);
        });
    };

    register(
      listen("filters-updated", () => {
        // 手动清单更新事务、全量保存或等待显式重同步期间不触发并发事件回读，由主事务统一合并。
        if (
          !manualFilterUpdateActiveRef.current &&
          pendingConfigResyncRef.current === null &&
          !configSavingRef.current
        ) {
          void syncAuthoritativeConfigFields(["filters"]);
        }
        void refreshStatusOnly(false, undefined, false);
      }),
    );
    register(
      listen<ProtectionHealth>("protection-health-changed", ({ payload }) => {
        applyFreshHealth(payload);
        const cur = statusRef.current;
        if (
          !cur ||
          cur.running !== payload.dns_running ||
          cur.protection_paused !== payload.protection_paused ||
          cur.protection_paused_until !== payload.protection_paused_until
        ) {
          void refreshStatusOnly(false, undefined, false, { onlyIfHealthMismatch: true });
        }
      }),
    );
    register(
      listen<boolean>("window-visibility-changed", ({ payload }) => {
        const wasVisible = windowVisibleRef.current;
        windowVisibleRef.current = payload;
        setWindowVisible(payload);
        // 窗口从托盘重新显示时立即补一次轻量同步，避免看到隐藏前的旧数据。
        if (!wasVisible && payload) {
          void refreshPlatformAndHealth(true);
          if (activeViewRef.current === "overview") {
            void refreshStatusOnly(false, undefined, true);
          }
        }
      }),
    );
    register(
      listen<NavigableView>("navigate-view", ({ payload }) => {
        navigate(payload);
      }),
      () => {
        // 等原生窗口主题同步完成（带短超时兜底）后再发 ui-ready，
        // 让 Rust 首次显示主窗口时标题栏与首屏底色已就绪，避免冷启动闪白。
        void whenWindowThemeSynced(150).finally(() => {
          if (!disposed) {
            void emit("ui-ready").catch(() => {});
          }
        });
      },
    );

    return () => {
      disposed = true;
      unlisteners.forEach((fn) => fn());
    };
  }, [
    applyFreshHealth,
    isDesktop,
    navigate,
    refreshPlatformAndHealth,
    refreshStatusOnly,
    syncAuthoritativeConfigFields,
  ]);

  // 全局快捷键：Ctrl/Cmd + K 打开命令面板，Ctrl/Cmd + S 保存配置（Web 未认证时禁用）
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (!webAuthAuthenticatedRef.current) return;
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setCommandPaletteOpen((prev) => !prev);
      } else if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "s") {
        if (configDirtyRef.current) {
          // 无论当前是否持有写入锁或需重同步，先拦截浏览器默认保存对话框。
          event.preventDefault();
          if (configMutationTokenRef.current === null) {
            void saveConfig();
          }
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [saveConfig]);

  // 仅在窗口真实可见时轻量周期同步健康状态与概览统计（隐藏到托盘时彻底停止定时器）
  useEffect(() => {
    if (!windowVisible) return;
    if (!isDesktop && !webAuthState?.authenticated) return;
    const timer = window.setInterval(() => {
      if (document.hidden || !windowVisibleRef.current) return;
      void refreshPlatformAndHealth(true);
      if (activeView === "overview") {
        void refreshStatusOnly(false, undefined, true);
      }
    }, 10_000);
    return () => window.clearInterval(timer);
  }, [
    activeView,
    isDesktop,
    refreshPlatformAndHealth,
    refreshStatusOnly,
    webAuthState?.authenticated,
    windowVisible,
  ]);

  const releaseUpdateHandle = useCallback((handle: AppUpdateHandle | null) => {
    if (!handle) return;
    void handle.close().catch(() => {});
  }, []);

  useEffect(() => {
    return () => {
      if (!installingUpdateRef.current) {
        releaseUpdateHandle(availableUpdateRef.current);
      }
    };
  }, [releaseUpdateHandle]);

  const setAutoCheckUpdate = useCallback((enabled: boolean) => {
    setAutoCheckUpdatePreference(enabled);
    setAutoCheckUpdateState(enabled);
  }, []);

  const clearSkippedUpdateVersion = useCallback(() => {
    setSkippedUpdateVersion(null);
    setSkippedUpdateVersionState(null);
  }, []);

  const openReleasesPage = useCallback(async () => {
    try {
      if (isDesktop && !isPreviewMode()) {
        const { openUrl } = await import("@tauri-apps/plugin-opener");
        await openUrl(RELEASES_URL);
      } else {
        window.open(RELEASES_URL, "_blank", "noopener,noreferrer");
      }
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    }
  }, [isDesktop, pushToast]);

  const checkForAppUpdate = useCallback(
    async (mode: "auto" | "manual") => {
      if (checkingUpdateRef.current || installingUpdateRef.current) {
        return;
      }
      const preview = isPreviewMode();
      const previewUpdateDemo = preview && isPreviewUpdateDemoEnabled();
      if (!isDesktop || (preview && !previewUpdateDemo)) {
        if (mode === "manual") {
          pushToast(t("当前版本已是最新稳定版 v{p0}", { p0: appVersionRef.current }), "info");
        }
        return;
      }

      checkingUpdateRef.current = true;
      setCheckingUpdate(true);
      try {
        let nextUpdate: AppUpdateHandle | null = null;
        if (previewUpdateDemo) {
          nextUpdate = createPreviewUpdateHandle(appVersionRef.current);
        } else {
          const { check } = await import("@tauri-apps/plugin-updater");
          nextUpdate = await check({ timeout: UPDATE_CHECK_TIMEOUT_MS });
        }
        setLastUpdateCheckAt(Date.now());

        if (nextUpdate) {
          const previous = availableUpdateRef.current;
          if (previous && previous !== nextUpdate) {
            releaseUpdateHandle(previous);
          }
          setAvailableUpdate(nextUpdate);
          setUpdateError(null);
          setUpdateProgress(IDLE_UPDATE_PROGRESS);

          if (mode === "manual") {
            sessionDismissedVersionsRef.current.delete(nextUpdate.version);
            setUpdateDialogOpen(true);
          } else if (
            shouldAutoOpenUpdateDialog({
              version: nextUpdate.version,
              skippedVersion: skippedUpdateVersionRef.current,
              dismissedVersions: sessionDismissedVersionsRef.current,
            })
          ) {
            setUpdateDialogOpen(true);
          }
        } else {
          const previous = availableUpdateRef.current;
          if (previous) {
            releaseUpdateHandle(previous);
            setAvailableUpdate(null);
          }
          if (mode === "manual") {
            pushToast(t("当前已是最新版本 v{p0}", { p0: appVersionRef.current }), "success");
          }
        }
      } catch (error) {
        // 自动检查失败静默吞掉，避免离线或代理波动时打扰用户；手动检查则明确报错。
        if (mode === "manual") {
          pushToast(error instanceof Error ? error.message : String(error), "error");
        }
      } finally {
        checkingUpdateRef.current = false;
        setCheckingUpdate(false);
      }
    },
    [isDesktop, pushToast, releaseUpdateHandle],
  );

  const dismissUpdateDialog = useCallback(() => {
    if (installingUpdateRef.current) return;
    const current = availableUpdateRef.current;
    if (current) {
      sessionDismissedVersionsRef.current.add(current.version);
    }
    setUpdateDialogOpen(false);
    setUpdateError(null);
  }, []);

  const skipAvailableUpdate = useCallback(() => {
    if (installingUpdateRef.current) return;
    const current = availableUpdateRef.current;
    if (!current) return;
    setSkippedUpdateVersion(current.version);
    setSkippedUpdateVersionState(current.version);
    sessionDismissedVersionsRef.current.add(current.version);
    setUpdateDialogOpen(false);
    setUpdateError(null);
    pushToast(t("已跳过版本 v{p0} 的自动提醒", { p0: current.version }), "info");
  }, [pushToast]);

  const installAvailableUpdate = useCallback(async () => {
    const target = availableUpdateRef.current;
    if (!target || installingUpdateRef.current) return;
    installingUpdateRef.current = true;
    setUpdateError(null);
    setUpdateProgress({
      phase: "downloading",
      downloadedBytes: 0,
      totalBytes: null,
      percent: null,
    });
    try {
      await target.downloadAndInstall((event) => {
        setUpdateProgress((prev) => accumulateDownloadProgress(prev, event));
      });
      if (isPreviewMode()) {
        setUpdateDialogOpen(false);
        setUpdateProgress(IDLE_UPDATE_PROGRESS);
        pushToast(t("发现新版本 v{p0}", { p0: target.version }), "success");
        return;
      }
      const { relaunch } = await import("@tauri-apps/plugin-process");
      await relaunch();
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setUpdateError(message);
      setUpdateProgress(IDLE_UPDATE_PROGRESS);
      pushToast(message, "error");
    } finally {
      installingUpdateRef.current = false;
    }
  }, [pushToast]);

  // 启动后延迟静默检查更新（避开首屏初始化与服务探测）
  useEffect(() => {
    const preview = isPreviewMode();
    const previewUpdateDemo = preview && isPreviewUpdateDemoEnabled();
    if (!isDesktop || !autoCheckUpdate) return;
    if (preview && !previewUpdateDemo) return;
    if (!previewUpdateDemo && import.meta.env.DEV) return;

    const delayMs = previewUpdateDemo ? 200 : AUTO_UPDATE_STARTUP_DELAY_MS;
    const timer = window.setTimeout(() => {
      if (
        previewUpdateDemo ||
        shouldRunAutoUpdateCheck({
          isDesktop,
          isPreview: preview,
          isDev: import.meta.env.DEV,
          autoCheckEnabled: autoCheckUpdate,
          lastCheckedAt: getLastUpdateCheckAt(),
        })
      ) {
        void checkForAppUpdate("auto");
      }
    }, delayMs);
    return () => window.clearTimeout(timer);
  }, [autoCheckUpdate, checkForAppUpdate, isDesktop]);

  // 托盘常驻或长时间开启窗口时，在窗口可见状态下按 6 小时节流静默补查一次
  useEffect(() => {
    const preview = isPreviewMode();
    if (!isDesktop || preview || import.meta.env.DEV || !autoCheckUpdate || !windowVisible) {
      return;
    }
    const maybeCheck = () => {
      if (document.hidden || !windowVisibleRef.current) return;
      if (
        shouldRunAutoUpdateCheck({
          isDesktop,
          isPreview: false,
          isDev: false,
          autoCheckEnabled: autoCheckUpdate,
          lastCheckedAt: getLastUpdateCheckAt(),
        })
      ) {
        void checkForAppUpdate("auto");
      }
    };
    // 从托盘唤醒窗口若已超过 6 小时未检查，立刻补查一次
    maybeCheck();
    const timer = window.setInterval(maybeCheck, AUTO_UPDATE_POLL_TICK_MS);
    return () => window.clearInterval(timer);
  }, [autoCheckUpdate, checkForAppUpdate, isDesktop, windowVisible]);

  // 仅在用户主动切换统计窗口时刷新统计，不依赖 savedConfig 是否已返回，避免丢更新或重复请求。
  useEffect(() => {
    if (prevStatisticsHoursRef.current === statisticsHours) return;
    prevStatisticsHoursRef.current = statisticsHours;
    if (!isDesktop && !webAuthAuthenticatedRef.current) return;
    void refreshStatusOnly(true, statisticsHours, false);
  }, [isDesktop, statisticsHours, refreshStatusOnly]);

  const clientNamesRaw = config?.client_names ?? "";
  const clientNameMap = useMemo(() => parseClientNameMap(clientNamesRaw), [clientNamesRaw]);

  // 统一派生当前有效的平台后台服务状态，供概览、侧栏与设置页共同消费；
  // 较新的有效健康观测可双向（未就绪 -> 就绪、就绪 -> 不可用）覆盖旧的独立服务快照。
  const effectiveService = useMemo<EffectivePlatformService>(() => {
    const os = platform?.os ?? null;
    if (!isDesktop) {
      return {
        known: true,
        installed: true,
        ready: true,
        needsRepair: false,
        requiresApproval: false,
        blockedByLaunchd: false,
        serviceVersion: appVersion,
        expectedVersion: appVersion,
        diagnostic: null,
        unavailable: false,
        canUninstall: false,
        canTakeOverSystemDns: Boolean(linuxSystemDns?.supported),
      };
    }

    const preferHealth = health !== null && healthUpdatedBatch > serviceStatusUpdatedBatch;
    if (os === "windows") {
      if (!preferHealth && windowsService === null) {
        return {
          known: false,
          installed: false,
          ready: false,
          needsRepair: false,
          requiresApproval: false,
          blockedByLaunchd: false,
          serviceVersion: null,
          expectedVersion: appVersion,
          diagnostic: null,
          unavailable: false,
          canUninstall: false,
          canTakeOverSystemDns: false,
        };
      }
      if (preferHealth && health) {
        const installed = health.service_installed;
        const needsRepair = health.service_needs_repair;
        const ready = installed && health.service_ready && !needsRepair;
        return {
          known: true,
          installed,
          ready,
          needsRepair,
          requiresApproval: false,
          blockedByLaunchd: false,
          serviceVersion: health.service_version ?? (ready ? (windowsService?.serviceVersion ?? null) : null),
          expectedVersion: health.expected_version || windowsService?.expectedVersion || appVersion,
          diagnostic: ready ? null : (health.last_error ?? null),
          unavailable: !ready,
          canUninstall: installed,
          canTakeOverSystemDns: ready,
        };
      }
      const svc = windowsService!;
      const ready = svc.installed && svc.ready && !svc.needsRepair;
      return {
        known: true,
        installed: svc.installed,
        ready,
        needsRepair: svc.needsRepair,
        requiresApproval: false,
        blockedByLaunchd: false,
        serviceVersion: svc.serviceVersion,
        expectedVersion: svc.expectedVersion,
        diagnostic: svc.diagnostic,
        unavailable: !ready,
        canUninstall: svc.installed,
        canTakeOverSystemDns: ready,
      };
    }

    if (os === "macos") {
      if (!preferHealth && macosService === null) {
        return {
          known: false,
          installed: false,
          ready: false,
          needsRepair: false,
          requiresApproval: false,
          blockedByLaunchd: false,
          serviceVersion: null,
          expectedVersion: appVersion,
          diagnostic: null,
          unavailable: false,
          canUninstall: false,
          canTakeOverSystemDns: false,
        };
      }
      if (preferHealth && health) {
        const installed = health.service_installed;
        const requiresApproval = health.service_requires_approval;
        const needsRepair = health.service_needs_repair;
        const ready = installed && health.service_ready && !needsRepair && !requiresApproval;
        return {
          known: true,
          installed,
          ready,
          needsRepair,
          requiresApproval,
          blockedByLaunchd: false,
          serviceVersion: health.service_version ?? (ready ? (macosService?.serviceVersion ?? null) : null),
          expectedVersion: health.expected_version || macosService?.expectedVersion || appVersion,
          diagnostic: ready ? null : (health.last_error ?? null),
          unavailable: !ready,
          canUninstall: installed || requiresApproval || needsRepair,
          canTakeOverSystemDns: ready,
        };
      }
      const svc = macosService!;
      const ready = svc.enabled && !svc.needsRepair && !svc.requiresApproval;
      const installed = svc.enabled || svc.requiresApproval || svc.needsRepair;
      return {
        known: true,
        installed,
        ready,
        needsRepair: svc.needsRepair,
        requiresApproval: svc.requiresApproval,
        blockedByLaunchd: svc.blockedByLaunchd,
        serviceVersion: svc.serviceVersion,
        expectedVersion: svc.expectedVersion,
        diagnostic: null,
        unavailable: !ready,
        canUninstall: installed,
        canTakeOverSystemDns: ready,
      };
    }

    if (os === "linux") {
      const ready = health !== null ? health.service_ready && !health.service_needs_repair : true;
      const unavailable = health !== null && !ready;
      return {
        known: health !== null,
        installed: health?.service_installed ?? true,
        ready,
        needsRepair: health?.service_needs_repair ?? false,
        requiresApproval: false,
        blockedByLaunchd: false,
        serviceVersion: health?.service_version ?? null,
        expectedVersion: health?.expected_version || appVersion,
        diagnostic: unavailable ? (health?.last_error ?? null) : null,
        unavailable,
        canUninstall: false,
        canTakeOverSystemDns: Boolean(linuxSystemDns?.supported) && !unavailable,
      };
    }

    if (health !== null) {
      const ready =
        health.service_installed &&
        health.service_ready &&
        !health.service_needs_repair &&
        !health.service_requires_approval;
      return {
        known: true,
        installed: health.service_installed,
        ready,
        needsRepair: health.service_needs_repair,
        requiresApproval: health.service_requires_approval,
        blockedByLaunchd: false,
        serviceVersion: health.service_version,
        expectedVersion: health.expected_version || appVersion,
        diagnostic: ready ? null : health.last_error,
        unavailable: !ready,
        canUninstall: false,
        canTakeOverSystemDns: false,
      };
    }

    return {
      known: false,
      installed: false,
      ready: false,
      needsRepair: false,
      requiresApproval: false,
      blockedByLaunchd: false,
      serviceVersion: null,
      expectedVersion: appVersion,
      diagnostic: null,
      unavailable: false,
      canUninstall: false,
      canTakeOverSystemDns: false,
    };
  }, [
    appVersion,
    health,
    healthUpdatedBatch,
    isDesktop,
    linuxSystemDns?.supported,
    macosService,
    platform?.os,
    serviceStatusUpdatedBatch,
    windowsService,
  ]);

  effectiveServiceUnavailableRef.current =
    isDesktop && effectiveService.known && effectiveService.unavailable;

  const runtimeStatusUnknown = !effectiveServiceUnavailableRef.current && !health && !status;
  const canControlRuntime = !effectiveServiceUnavailableRef.current && !runtimeStatusUnknown &&
    !busyAction && !configMutationBusy;

  const value: AppContextValue = {
    activeView,
    filteringTab,
    diagnosticsTab,
    settingsTab,
    navigate,
    openDiagnosticsFor,
    openQueryLogsFor,
    openClientPolicyFor,
    diagnosticPrefill,
    queryLogPrefill,
    clientEditPrefill,
    pendingFieldFocus,
    clearDiagnosticPrefill,
    clearQueryLogPrefill,
    clearClientEditPrefill,
    clearPendingFieldFocus,
    commandPaletteOpen,
    setCommandPaletteOpen,
    isDesktop,
    windowVisible,
    platform,
    appVersion,
    getSessionGeneration,
    getSessionSignal,
    webAuthState,
    webAuthNotice,
    webAuthError,
    retryWebAuth: checkWebAuth,
    onWebAuthenticated,
    logoutWeb,
    loggingOut,
    themePreference,
    changeTheme,
    changeLocale,
    initialLoading,
    configLoading,
    configError,
    config,
    savedConfig,
    configDirty,
    changedFieldCount,
    configSaving,
    configMutationBusy,
    configWriteProtected,
    manualFilterUpdateActive,
    filterUpdateTaskId,
    pendingCancelIds,
    readFilterUpdateProgress,
    runtimeStatusUnknown,
    canControlRuntime,
    configSyncRequired,
    status,
    statusStatsHours,
    statusStatsMode,
    statusActualWindowHours,
    statusStatsLoading,
    statusStatsError,
    health,
    healthUpdatedBatch,
    serviceStatusUpdatedBatch,
    systemDnsUpdatedBatch,
    lastValidHealthSystemDns,
    effectiveService,
    presets,
    storageInfo,
    detectedSystemProxy,
    statisticsHours,
    setStatisticsHours,
    windowsService,
    windowsSystemDns,
    macosService,
    macosSystemDns,
    linuxSystemDns,
    applyWindowsSystemDnsStatus,
    applyMacosSystemDnsStatus,
    applyLinuxSystemDnsStatus,
    updateConfig,
    replaceAuthoritativeConfig,
    mergeQueryLogRuleResult,
    applyQueryLogRuleAction,
    runManualFilterUpdateAction,
    cancelManualFilterUpdateAction,
    takeOverLinuxSystemDnsAction,
    restoreLinuxSystemDnsAction,
    syncAuthoritativeConfigFields,
    discardConfig,
    saveConfig,
    busyAction,
    refreshAll,
    refreshPlatformAndHealth,
    refreshStatusOnly,
    handleStartDns,
    handleStopDns,
    handlePauseProtection,
    handleResumeProtection,
    handleClearDnsCache,
    toasts,
    pushToast,
    dismissToast,
    confirmRequest,
    confirmAction,
    resolveConfirm,
    systemDnsFallbackOpen,
    setSystemDnsFallbackOpen,
    autoCheckUpdate,
    setAutoCheckUpdate,
    skippedUpdateVersion,
    clearSkippedUpdateVersion,
    checkingUpdate,
    availableUpdate,
    hasUpdateBadge:
      availableUpdate !== null && availableUpdate.version !== skippedUpdateVersion,
    updateDialogOpen,
    setUpdateDialogOpen,
    updateProgress,
    updateError,
    checkForAppUpdate,
    installAvailableUpdate,
    dismissUpdateDialog,
    skipAvailableUpdate,
    openReleasesPage,
    clientNameMap,
  };

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
}

export function useApp(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) {
    throw new Error("useApp 必须在 AppProvider 内部调用");
  }
  return ctx;
}
