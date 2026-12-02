import {
  createContext,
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
  clearDnsCache,
  detectSystemProxy,
  getConfig,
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
  resumeProtection,
  saveConfig as saveConfigApi,
  setTrayLocale,
  setTrayRuntimeStatus,
  setWebAuthRejectionHandler,
  startDns,
  stopDns,
} from "../api";
import {
  configSaveCompletion,
  mergeQueryLogRuleIntoDraft,
  shouldPreserveConfigDraft,
} from "../config-draft-state";
import { getConfigValidationMessage, mapBackendConfigError, validateConfigDraft } from "../config-validation";
import { getLocale, setLocalePreference as setI18nLocale, t, type LocalePreference } from "../i18n";
import { clearSavedQueryLogViews } from "../query-log-saved-views";
import { applyTheme, getThemePreference, setThemePreference as setThemePref, watchSystemTheme, type ThemePreference } from "../theme";
import type {
  AppConfig,
  ConfirmDialogRequest,
  DiagnosticsTab,
  FilteringTab,
  LinuxSystemDnsStatus,
  MacosServiceStatus,
  MacosSystemDnsStatus,
  NavigableView,
  PlatformInfo,
  PresetCatalog,
  ProtectionHealth,
  QueryLogQuery,
  QueryLogRuleAction,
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
  }) => void;
  openDiagnosticsFor: (domain: string, queryType?: string, clientIp?: string | null) => void;
  openQueryLogsFor: (query: Partial<QueryLogQuery>) => void;
  openClientPolicyFor: (clientIp: string) => void;
  diagnosticPrefill: DiagnosticPrefill | null;
  queryLogPrefill: QueryLogPrefill | null;
  clientEditPrefill: ClientEditPrefill | null;
  clearDiagnosticPrefill: () => void;
  clearQueryLogPrefill: () => void;
  clearClientEditPrefill: () => void;

  // 命令面板
  commandPaletteOpen: boolean;
  setCommandPaletteOpen: (open: boolean) => void;

  // 平台、认证与环境
  isDesktop: boolean;
  platform: PlatformInfo | null;
  appVersion: string;
  webAuthState: WebAuthState | null;
  webAuthNotice: string | null;
  webAuthError: string | null;
  retryWebAuth: () => Promise<void>;
  onWebAuthenticated: () => Promise<void>;
  logoutWeb: () => Promise<void>;

  // 主题与语言
  themePreference: ThemePreference;
  changeTheme: (next: ThemePreference) => void;
  changeLocale: (next: LocalePreference) => void;

  // 核心数据与状态
  config: AppConfig | null;
  savedConfig: AppConfig | null;
  configDirty: boolean;
  changedFieldCount: number;
  configSaving: boolean;
  status: RuntimeStatus | null;
  health: ProtectionHealth | null;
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

  // 配置编辑与保存
  updateConfig: (updater: (prev: AppConfig) => AppConfig) => void;
  replaceAuthoritativeConfig: (next: AppConfig) => void;
  mergeQueryLogRuleResult: (authoritative: AppConfig, action: QueryLogRuleAction, changed: boolean) => void;
  syncAuthoritativeConfigFields: (keys: Array<keyof AppConfig>) => Promise<void>;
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
  updateDialogOpen: boolean;
  setUpdateDialogOpen: (open: boolean) => void;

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
    app_version: "0.3.0",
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

export function AppProvider({ children }: { children: ReactNode }) {
  const isDesktop = isTauriRuntime();
  const [activeView, setActiveView] = useState<ViewName>("overview");
  const [filteringTab, setFilteringTab] = useState<FilteringTab>("blocklists");
  const [diagnosticsTab, setDiagnosticsTab] = useState<DiagnosticsTab>("trace");
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("general");
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);

  const [diagnosticPrefill, setDiagnosticPrefill] = useState<DiagnosticPrefill | null>(null);
  const [queryLogPrefill, setQueryLogPrefill] = useState<QueryLogPrefill | null>(null);
  const [clientEditPrefill, setClientEditPrefill] = useState<ClientEditPrefill | null>(null);

  const [platform, setPlatform] = useState<PlatformInfo | null>(null);
  const [appVersion, setAppVersion] = useState("0.3.0");
  const [webAuthState, setWebAuthState] = useState<WebAuthState | null>(isDesktop ? { passwordConfigured: true, authenticated: true } : null);
  const [webAuthNotice, setWebAuthNotice] = useState<string | null>(null);
  const [webAuthError, setWebAuthError] = useState<string | null>(null);

  const [themePreference, setThemePreferenceState] = useState<ThemePreference>(getThemePreference());

  const [savedConfig, setSavedConfig] = useState<AppConfig | null>(null);
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [configSaving, setConfigSaving] = useState(false);
  const [status, setStatus] = useState<RuntimeStatus | null>(null);
  const [health, setHealth] = useState<ProtectionHealth | null>(null);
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
  const [updateDialogOpen, setUpdateDialogOpen] = useState(false);

  const changedFieldCount = useMemo(() => countChangedFields(savedConfig, config), [savedConfig, config]);
  const configDirty = changedFieldCount > 0;
  const configDirtyRef = useRef(configDirty);
  configDirtyRef.current = configDirty;

  const savedConfigRef = useRef(savedConfig);
  savedConfigRef.current = savedConfig;

  const configRef = useRef(config);
  configRef.current = config;

  const configSavingRef = useRef(false);
  const configWriteGenRef = useRef(0);
  const sessionGenRef = useRef(0);
  const statusSeqRef = useRef(0);
  const healthObservedAtRef = useRef(0);

  const statusRef = useRef(status);
  statusRef.current = status;

  const webAuthAuthenticatedRef = useRef(isDesktop);
  webAuthAuthenticatedRef.current = isDesktop || Boolean(webAuthState?.authenticated);

  const statisticsHoursRef = useRef(statisticsHours);
  statisticsHoursRef.current = statisticsHours;

  const platformRef = useRef(platform);
  platformRef.current = platform;

  const clearProtectedSessionData = useCallback(() => {
    sessionGenRef.current += 1;
    configWriteGenRef.current += 1;
    statusSeqRef.current += 1;
    healthObservedAtRef.current = 0;
    setSavedConfig(null);
    setConfig(null);
    setStatus(null);
    setHealth(null);
    setStorageInfo(null);
    setLinuxSystemDns(null);
    setCommandPaletteOpen(false);
    setSystemDnsFallbackOpen(false);
    setDiagnosticPrefill(null);
    setQueryLogPrefill(null);
    setClientEditPrefill(null);
    if (!isDesktop) {
      clearSavedQueryLogViews();
    }
  }, [isDesktop]);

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
      },
    ) => {
      const normalized = normalizeView(target);
      setActiveView(normalized.view);
      if (options?.filteringTab ?? normalized.filteringTab) {
        setFilteringTab((options?.filteringTab ?? normalized.filteringTab)!);
      }
      if (options?.diagnosticsTab ?? normalized.diagnosticsTab) {
        setDiagnosticsTab((options?.diagnosticsTab ?? normalized.diagnosticsTab)!);
      }
      if (options?.settingsTab ?? normalized.settingsTab) {
        setSettingsTab((options?.settingsTab ?? normalized.settingsTab)!);
      }
    },
    [],
  );

  const openDiagnosticsFor = useCallback((domain: string, queryType = "A", clientIp?: string | null) => {
    setDiagnosticPrefill({ domain, queryType, clientIp: clientIp ?? null, nonce: Date.now() });
    setDiagnosticsTab("trace");
    setActiveView("diagnostics");
  }, []);

  const clearDiagnosticPrefill = useCallback(() => {
    setDiagnosticPrefill(null);
  }, []);

  const openQueryLogsFor = useCallback((query: Partial<QueryLogQuery>) => {
    setQueryLogPrefill({ ...query, nonce: Date.now() });
    setActiveView("logs");
  }, []);

  const clearQueryLogPrefill = useCallback(() => {
    setQueryLogPrefill(null);
  }, []);

  const openClientPolicyFor = useCallback((clientIp: string) => {
    setClientEditPrefill({ clientIp, nonce: Date.now() });
    setActiveView("clients");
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

  const replaceAuthoritativeConfig = useCallback((next: AppConfig) => {
    configWriteGenRef.current += 1;
    setSavedConfig(structuredClone(next));
    setConfig(structuredClone(next));
  }, []);

  /**
   * 仅把查询日志快捷操作（拦截/放行/重写）对应的规则合并进草稿和基线，
   * 绝不覆盖用户在其他页面尚未保存的配置修改。
   */
  const mergeQueryLogRuleResult = useCallback(
    (authoritative: AppConfig, action: QueryLogRuleAction, changed: boolean) => {
      configWriteGenRef.current += 1;
      const currentSaved = savedConfigRef.current;
      const currentDraft = configRef.current;
      if (!currentSaved || !currentDraft) {
        setSavedConfig(structuredClone(authoritative));
        setConfig(structuredClone(authoritative));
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
    [],
  );

  /**
   * 将服务端因启停、Linux 接管或后台自动更新修改的权威字段同步进基线和草稿，
   * 同时保留用户在其他字段上尚未保存的编辑。
   */
  const syncAuthoritativeConfigFields = useCallback(async (keys: Array<keyof AppConfig>) => {
    const sessionGen = sessionGenRef.current;
    try {
      const latest = await getConfig();
      if (sessionGen !== sessionGenRef.current) return;
      configWriteGenRef.current += 1;
      const prevSaved = savedConfigRef.current;
      if (!prevSaved) {
        setSavedConfig(structuredClone(latest));
        setConfig(structuredClone(latest));
        return;
      }
      setSavedConfig((prev) => {
        if (!prev) return structuredClone(latest);
        const copy = structuredClone(prev);
        for (const key of keys) {
          (copy as Record<string, unknown>)[key] = structuredClone(latest[key]);
        }
        return copy;
      });
      setConfig((prev) => {
        if (!prev) return structuredClone(latest);
        const copy = structuredClone(prev);
        for (const key of keys) {
          // 若用户未手动修改该字段，或属于服务端启停/接管强制字段，则同步权威值
          const userEditedField = JSON.stringify(prev[key]) !== JSON.stringify(prevSaved[key]);
          if (!userEditedField || key === "enabled" || key === "listen_port") {
            (copy as Record<string, unknown>)[key] = structuredClone(latest[key]);
          }
        }
        return copy;
      });
    } catch {
      // 忽略临时读取失败
    }
  }, []);

  const discardConfig = useCallback(() => {
    if (savedConfig) {
      setConfig(structuredClone(savedConfig));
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

  const applyFreshHealth = useCallback((nextHealth: ProtectionHealth) => {
    if (nextHealth.observed_at >= healthObservedAtRef.current) {
      healthObservedAtRef.current = nextHealth.observed_at;
      setHealth(nextHealth);
    }
  }, []);

  const refreshPlatformAndHealth = useCallback(
    async (background = false) => {
      const sessionGen = sessionGenRef.current;
      let resolvedPlatform = platformRef.current;
      try {
        const info = await getPlatformInfo(background);
        if (sessionGen !== sessionGenRef.current) return;
        resolvedPlatform = info;
        setPlatform(info);
        if (info.app_version) {
          setAppVersion(info.app_version);
        }
      } catch {
        if (sessionGen !== sessionGenRef.current) return;
        if (!resolvedPlatform) {
          resolvedPlatform = fallbackPlatformInfo(isDesktop);
          setPlatform(resolvedPlatform);
        }
      }

      const os = resolvedPlatform?.os ?? "windows";

      const jobs: Array<Promise<unknown>> = [
        getProtectionHealth(background)
          .then((nextHealth) => {
            if (sessionGen === sessionGenRef.current) {
              applyFreshHealth(nextHealth);
            }
          })
          .catch(() => {}),
      ];

      if (isDesktop && os === "windows") {
        jobs.push(
          getWindowsServiceStatus()
            .then((winSvc) => {
              if (sessionGen === sessionGenRef.current) setWindowsService(winSvc);
            })
            .catch(() => {}),
          getWindowsSystemDnsStatus()
            .then((winDns) => {
              if (sessionGen === sessionGenRef.current) setWindowsSystemDns(winDns);
            })
            .catch(() => {
              if (sessionGen === sessionGenRef.current) setWindowsSystemDns(null);
            }),
        );
      } else if (isDesktop && os === "macos") {
        jobs.push(
          getMacosServiceStatus()
            .then((macSvc) => {
              if (sessionGen === sessionGenRef.current) setMacosService(macSvc);
            })
            .catch(() => {}),
          getMacosSystemDnsStatus()
            .then((macDns) => {
              if (sessionGen === sessionGenRef.current) setMacosSystemDns(macDns);
            })
            .catch(() => {
              if (sessionGen === sessionGenRef.current) setMacosSystemDns(null);
            }),
        );
      } else if (!isDesktop || os === "linux") {
        jobs.push(
          getLinuxSystemDnsStatus(background)
            .then((linuxDns) => {
              if (sessionGen === sessionGenRef.current) setLinuxSystemDns(linuxDns);
            })
            .catch(() => {}),
        );
      }

      await Promise.all(jobs);
    },
    [applyFreshHealth, isDesktop],
  );

  const refreshStatusOnly = useCallback(
    async (force = false, hoursOverride?: number, background = false) => {
      const sessionGen = sessionGenRef.current;
      const seq = ++statusSeqRef.current;
      try {
        const hours = hoursOverride !== undefined ? hoursOverride : statisticsHoursRef.current;
        const nextStatus = await getStatus(force, true, hours, background);
        if (sessionGen !== sessionGenRef.current || seq !== statusSeqRef.current) {
          return;
        }
        setStatus(nextStatus);
        syncTray(nextStatus);
      } catch (error) {
        console.warn("读取运行状态失败", error);
      }
    },
    [syncTray],
  );

  const refreshAll = useCallback(
    async (forceStats = false) => {
      const sessionGen = sessionGenRef.current;
      await refreshPlatformAndHealth(false);
      if (sessionGen !== sessionGenRef.current) return;

      const writeGenAtStart = configWriteGenRef.current;
      const savedAtStart = savedConfigRef.current ? JSON.stringify(savedConfigRef.current) : "";
      const draftAtStart = configRef.current ? JSON.stringify(configRef.current) : null;

      const tasks: Array<Promise<unknown>> = [
        getConfig()
          .then((loaded) => {
            if (sessionGen !== sessionGenRef.current || writeGenAtStart !== configWriteGenRef.current) {
              return;
            }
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
            setSavedConfig(structuredClone(loaded));
            if (!preserveDraft) {
              setConfig(structuredClone(loaded));
            }
          })
          .catch((error) => {
            console.warn("读取配置失败", error);
          }),
        refreshStatusOnly(forceStats, undefined, false),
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

      await Promise.all(tasks);
    },
    [isDesktop, refreshPlatformAndHealth, refreshStatusOnly],
  );

  const saveConfig = useCallback(
    async (override?: AppConfig): Promise<boolean> => {
      if (configSavingRef.current) {
        return false;
      }
      const rawTarget = override ?? configRef.current;
      if (!rawTarget) return false;

      let target = structuredClone(rawTarget);
      const isOverrideSave = override !== undefined;

      // 桌面端“跟随系统代理”保存前实时同步一次系统代理（关闭代理时清空旧值），避免沿用失效地址。
      if (isDesktop && target.filter_proxy_mode === "system") {
        try {
          const proxy = await detectSystemProxy();
          setDetectedSystemProxy(proxy);
          target = { ...target, filter_system_proxy_url: proxy ?? "" };
        } catch {
          // 探测失败时保持当前字段，由后端校验兜底
        }
      }

      const issues = validateConfigDraft(target);
      if (issues.length > 0) {
        const first = issues[0];
        navigate(first.view, {
          diagnosticsTab: first.view === "diagnostics" ? "security" : undefined,
          settingsTab: first.view === "settings" ? "general" : undefined,
        });
        pushToast(getConfigValidationMessage(first.code), "error");
        window.setTimeout(() => {
          const el = document.getElementById(first.fieldId);
          if (el) {
            el.focus();
            el.classList.add("is-invalid");
            el.addEventListener("input", () => el.classList.remove("is-invalid"), { once: true });
          }
        }, 60);
        return false;
      }

      const sessionGen = sessionGenRef.current;
      const submittedFingerprint = JSON.stringify(rawTarget);
      configSavingRef.current = true;
      setConfigSaving(true);
      try {
        const nextStatus = await saveConfigApi(target);
        if (sessionGen !== sessionGenRef.current) {
          return false;
        }
        configWriteGenRef.current += 1;
        setSavedConfig(structuredClone(target));

        if (isOverrideSave) {
          setConfig(structuredClone(target));
        } else {
          // 若用户在保存请求在途期间继续编辑了草稿，仅推进已保存基线，绝不丢弃用户新输入。
          const currentFingerprint = configRef.current ? JSON.stringify(configRef.current) : "";
          const completion = configSaveCompletion(submittedFingerprint, currentFingerprint);
          if (!completion.dirty) {
            setConfig(structuredClone(target));
          } else {
            setConfig((prev) =>
              prev ? { ...prev, filter_system_proxy_url: target.filter_system_proxy_url } : structuredClone(target),
            );
          }
        }

        statusSeqRef.current += 1;
        setStatus(nextStatus);
        syncTray(nextStatus);
        void refreshPlatformAndHealth(false);
        pushToast(t("配置已保存并应用"), "success");
        return true;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        const mapped = mapBackendConfigError(message);
        if (mapped) {
          navigate(mapped.view, {
            diagnosticsTab: mapped.view === "diagnostics" ? "security" : undefined,
            settingsTab: mapped.view === "settings" ? "general" : undefined,
          });
          window.setTimeout(() => {
            document.getElementById(mapped.fieldId)?.focus();
          }, 60);
        }
        pushToast(message, "error");
        return false;
      } finally {
        configSavingRef.current = false;
        setConfigSaving(false);
      }
    },
    [isDesktop, navigate, pushToast, refreshPlatformAndHealth, syncTray],
  );

  const handleStartDns = useCallback(async () => {
    setBusyAction(true);
    try {
      const next = await startDns();
      statusSeqRef.current += 1;
      setStatus(next);
      syncTray(next);
      await Promise.all([refreshPlatformAndHealth(false), syncAuthoritativeConfigFields(["enabled"])]);
      pushToast(t("DNS 服务已启动"), "success");
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusyAction(false);
    }
  }, [pushToast, refreshPlatformAndHealth, syncAuthoritativeConfigFields, syncTray]);

  const handleStopDns = useCallback(async () => {
    setBusyAction(true);
    try {
      const next = await stopDns();
      statusSeqRef.current += 1;
      setStatus(next);
      syncTray(next);
      await Promise.all([refreshPlatformAndHealth(false), syncAuthoritativeConfigFields(["enabled"])]);
      pushToast(t("DNS 服务已停止"), "info");
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusyAction(false);
    }
  }, [pushToast, refreshPlatformAndHealth, syncAuthoritativeConfigFields, syncTray]);

  const handlePauseProtection = useCallback(
    async (durationSeconds: number) => {
      setBusyAction(true);
      try {
        const next = await pauseProtection(durationSeconds);
        statusSeqRef.current += 1;
        setStatus(next);
        syncTray(next);
        await refreshPlatformAndHealth(false);
        pushToast(t("已临时暂停过滤保护"), "warning");
      } catch (error) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      } finally {
        setBusyAction(false);
      }
    },
    [pushToast, refreshPlatformAndHealth, syncTray],
  );

  const handleResumeProtection = useCallback(async () => {
    setBusyAction(true);
    try {
      const next = await resumeProtection();
      statusSeqRef.current += 1;
      setStatus(next);
      syncTray(next);
      await refreshPlatformAndHealth(false);
      pushToast(t("过滤保护已恢复"), "success");
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusyAction(false);
    }
  }, [pushToast, refreshPlatformAndHealth, syncTray]);

  const handleClearDnsCache = useCallback(async () => {
    setBusyAction(true);
    try {
      const next = await clearDnsCache();
      statusSeqRef.current += 1;
      setStatus(next);
      pushToast(t("DNS 缓存已清除"), "success");
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusyAction(false);
    }
  }, [pushToast]);

  const checkWebAuth = useCallback(async () => {
    if (isDesktop) {
      await refreshAll(true);
      return;
    }
    setWebAuthError(null);
    try {
      const state = await getWebAuthState();
      setWebAuthState(state);
      if (state.authenticated) {
        await refreshAll(true);
      } else {
        clearProtectedSessionData();
      }
    } catch (error) {
      setWebAuthError(error instanceof Error ? error.message : String(error));
    }
  }, [clearProtectedSessionData, isDesktop, refreshAll]);

  const onWebAuthenticated = useCallback(async () => {
    setWebAuthNotice(null);
    setWebAuthError(null);
    setWebAuthState({ passwordConfigured: true, authenticated: true });
    await refreshAll(true);
  }, [refreshAll]);

  const logoutWeb = useCallback(async () => {
    const ok = await confirmAction({
      title: t("退出登录"),
      message: t("将结束当前浏览器的管理会话，需要重新输入密码才能继续管理。"),
      confirmLabel: t("退出登录"),
    });
    if (!ok) return;
    let serverRevoked = true;
    try {
      await logoutWebAdmin();
    } catch {
      serverRevoked = false;
    }
    clearProtectedSessionData();
    if (!serverRevoked) {
      setWebAuthNotice(t("已锁定本地界面，但未能确认服务端注销，请检查网络或重新登录。"));
    } else {
      setWebAuthNotice(null);
    }
    setWebAuthState({ passwordConfigured: true, authenticated: false });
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
        void syncAuthoritativeConfigFields(["filters"]);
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
          void refreshStatusOnly(false, undefined, false);
        }
      }),
    );
    register(
      listen<NavigableView>("navigate-view", ({ payload }) => {
        navigate(payload);
      }),
      () => {
        // 仅在导航监听器真实就绪后发出 ui-ready 握手，安全回放托盘挂起跳转。
        void emit("ui-ready").catch(() => {});
      },
    );

    return () => {
      disposed = true;
      unlisteners.forEach((fn) => fn());
    };
  }, [applyFreshHealth, isDesktop, navigate, refreshStatusOnly, syncAuthoritativeConfigFields]);

  // 全局快捷键：Ctrl/Cmd + K 打开命令面板，Ctrl/Cmd + S 保存配置（Web 未认证时禁用）
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (!webAuthAuthenticatedRef.current) return;
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setCommandPaletteOpen((prev) => !prev);
      } else if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "s") {
        if (configDirtyRef.current && !configSavingRef.current) {
          event.preventDefault();
          void saveConfig();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [saveConfig]);

  // 页面可见时轻量周期同步健康状态与概览统计（携带 background 标记，不续期 Web 空闲超时）
  useEffect(() => {
    if (!isDesktop && !webAuthState?.authenticated) return;
    const timer = window.setInterval(() => {
      if (document.hidden) return;
      void refreshPlatformAndHealth(true);
      if (activeView === "overview") {
        void refreshStatusOnly(false, undefined, true);
      }
    }, 10_000);
    return () => window.clearInterval(timer);
  }, [activeView, isDesktop, refreshPlatformAndHealth, refreshStatusOnly, webAuthState?.authenticated]);

  // 统计窗口变化时刷新状态
  useEffect(() => {
    if (!savedConfig) return;
    void refreshStatusOnly(true, statisticsHours, false);
  }, [statisticsHours, refreshStatusOnly, savedConfig]);

  const clientNameMap = useMemo(
    () => parseClientNameMap(config?.client_names ?? ""),
    [config?.client_names],
  );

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
    clearDiagnosticPrefill,
    clearQueryLogPrefill,
    clearClientEditPrefill,
    commandPaletteOpen,
    setCommandPaletteOpen,
    isDesktop,
    platform,
    appVersion,
    webAuthState,
    webAuthNotice,
    webAuthError,
    retryWebAuth: checkWebAuth,
    onWebAuthenticated,
    logoutWeb,
    themePreference,
    changeTheme,
    changeLocale,
    config,
    savedConfig,
    configDirty,
    changedFieldCount,
    configSaving,
    status,
    health,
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
    updateConfig,
    replaceAuthoritativeConfig,
    mergeQueryLogRuleResult,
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
    updateDialogOpen,
    setUpdateDialogOpen,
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
