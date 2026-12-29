import {
  Copy,
  Download,
  ExternalLink,
  FolderOpen,
  HardDrive,
  Info,
  RefreshCw,
  Settings,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import { useState } from "react";
import {
  clearFilterCache,
  clearQueryLogs,
  clearStatistics,
  inspectDataStorageTarget,
  installMacosService,
  installWindowsService,
  isPreviewMode,
  openMacosServiceSettings,
  requestDataMigration,
  takeOverMacosSystemDns,
  takeOverWindowsSystemDns,
  uninstallMacosService,
  uninstallWindowsService,
} from "../api";
import appIconUrl from "../app-icon.png";
import { CustomSelect } from "../components/CustomSelect";
import { StatusBadge } from "../components/StatusBadge";
import { SettingSwitchRow } from "../components/Switch";
import { ConfigUnavailablePanel } from "../components/ViewState";
import { chooseConfigBackup, exportConfigBackup, exportSanitizedDiagnostics } from "../config-transfer";
import { formatBytes } from "../format";
import { useI18n, type LocalePreference } from "../i18n";
import { useApp } from "../store/AppContext";
import type { ThemePreference } from "../theme";
import type { StorageTargetInfo } from "../types";

const ABOUT_LINKS = {
  docs: "https://github.com/wanwan-doudou/DnsBlackhole/blob/main/README.md",
  issues: "https://github.com/wanwan-doudou/DnsBlackhole/issues",
  repository: "https://github.com/wanwan-doudou/DnsBlackhole",
  releases: "https://github.com/wanwan-doudou/DnsBlackhole/releases",
  license: "https://github.com/wanwan-doudou/DnsBlackhole/blob/main/LICENSE",
} as const;

export function SettingsAboutView() {
  const { t, preference: localePreference } = useI18n();
  const {
    isDesktop,
    platform,
    appVersion,
    config,
    status,
    health,
    initialLoading,
    runtimeStatusUnknown,
    filterUpdateTaskId,
    storageInfo,
    windowsSystemDns,
    macosSystemDns,
    linuxSystemDns,
    effectiveService,
    applyWindowsSystemDnsStatus,
    applyMacosSystemDnsStatus,
    takeOverLinuxSystemDnsAction,
    restoreLinuxSystemDnsAction,
    configMutationBusy,
    getSessionGeneration,
    getSessionSignal,
    settingsTab,
    navigate,
    themePreference,
    changeTheme,
    changeLocale,
    updateConfig,
    saveConfig,
    refreshAll,
    refreshPlatformAndHealth,
    confirmAction,
    pushToast,
    setSystemDnsFallbackOpen,
    autoCheckUpdate,
    setAutoCheckUpdate,
    skippedUpdateVersion,
    clearSkippedUpdateVersion,
    checkingUpdate,
    availableUpdate,
    setUpdateDialogOpen,
    checkForAppUpdate,
  } = useApp();

  const [serviceBusy, setServiceBusy] = useState(false);
  const [sysDnsBusy, setSysDnsBusy] = useState(false);
  const [pendingStorageTarget, setPendingStorageTarget] = useState<StorageTargetInfo | null>(null);
  const [migratingStorage, setMigratingStorage] = useState(false);

  const os = platform?.os ?? null;
  const serviceStatusReady =
    os === "windows" || os === "macos" ? effectiveService.known : true;
  const canUninstallService = effectiveService.canUninstall;
  const dnsRunning = health?.dns_running ?? status?.running;
  const listenAddress = health?.listen_addr || status?.listen_addr || "—";
  const backupRestoreDisabled = configMutationBusy || filterUpdateTaskId !== null;
  const canTakeOverSystemDns = effectiveService.canTakeOverSystemDns;

  const openExternal = async (url: string) => {
    try {
      if (isDesktop && !isPreviewMode()) {
        const { openUrl } = await import("@tauri-apps/plugin-opener");
        await openUrl(url);
      } else {
        window.open(url, "_blank", "noopener,noreferrer");
      }
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    }
  };

  const handleInstallService = async () => {
    setServiceBusy(true);
    try {
      if (os === "windows") {
        await installWindowsService();
        pushToast(t("Windows DNS 后台服务已安装并就绪"), "success");
      } else if (os === "macos") {
        const status = await installMacosService(Boolean(effectiveService.needsRepair));
        if (status.approvalReset || status.requiresApproval) {
          pushToast(t("后台服务已重新注册，请在“登录项与扩展”中重新授权 DnsBlackhole"), "warning");
          await openMacosServiceSettings();
        } else {
          pushToast(t("macOS 后台服务已提交注册"), "success");
        }
      }
      await refreshAll(true);
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    } finally {
      setServiceBusy(false);
    }
  };

  const handleUninstallService = async () => {
    const ok = await confirmAction({
      title: t("卸载后台 DNS 服务"),
      message: t("卸载前会自动恢复已接管的系统 DNS，停止后台守护进程。确认卸载吗？"),
      confirmLabel: t("确认卸载"),
      danger: true,
    });
    if (!ok) return;
    setServiceBusy(true);
    try {
      if (os === "windows") {
        await uninstallWindowsService();
      } else if (os === "macos") {
        await uninstallMacosService();
      }
      await refreshAll(true);
      pushToast(t("后台服务已卸载"), "info");
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    } finally {
      setServiceBusy(false);
    }
  };

  const handleTakeOverSystemDns = async () => {
    const sessionGen = getSessionGeneration();
    setSysDnsBusy(true);
    try {
      if (os === "windows") {
        const next = await takeOverWindowsSystemDns();
        if (sessionGen !== getSessionGeneration()) return;
        applyWindowsSystemDnsStatus(next);
        await refreshPlatformAndHealth();
      } else if (os === "macos") {
        const next = await takeOverMacosSystemDns();
        if (sessionGen !== getSessionGeneration()) return;
        applyMacosSystemDnsStatus(next);
        await refreshPlatformAndHealth();
      } else {
        const next = await takeOverLinuxSystemDnsAction();
        if (!next) return;
      }
      if (sessionGen !== getSessionGeneration()) return;
      pushToast(t("已成功接管系统 DNS"), "success");
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    } finally {
      if (sessionGen === getSessionGeneration()) {
        setSysDnsBusy(false);
      }
    }
  };

  const handleRestoreLinuxSystemDns = async () => {
    const sessionGen = getSessionGeneration();
    setSysDnsBusy(true);
    try {
      const result = await restoreLinuxSystemDnsAction();
      if (!result || sessionGen !== getSessionGeneration()) return;
      if (result.pending || result.conflict) {
        pushToast(result.message || t("系统 DNS 恢复存在待确认项，请查看状态说明"), "warning");
      } else {
        pushToast(t("已恢复 Linux 系统 DNS"), "success");
      }
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    } finally {
      if (sessionGen === getSessionGeneration()) {
        setSysDnsBusy(false);
      }
    }
  };

  const handleChooseStorageDirectory = async () => {
    if (!isDesktop || isPreviewMode()) {
      pushToast(t("请在实际桌面应用中选择本地存储目录"), "info");
      return;
    }
    try {
      const { open } = await import("@tauri-apps/plugin-dialog");
      const picked = await open({ directory: true, multiple: false, title: t("选择数据存储目录") });
      if (!picked || Array.isArray(picked)) return;
      const targetInfo = await inspectDataStorageTarget(picked);
      setPendingStorageTarget(targetInfo);
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    }
  };

  const handleConfirmStorageMigration = async (targetPath: string) => {
    const ok = await confirmAction({
      title: t("确认数据目录迁移"),
      message: t("将把数据存储目录切换到：{p0}，后台服务随后会自动重启完成迁移。", { p0: targetPath }),
      confirmLabel: t("迁移并重启"),
    });
    if (!ok) return;
    setMigratingStorage(true);
    try {
      await requestDataMigration(targetPath);
      setPendingStorageTarget(null);
      await refreshAll(true);
      pushToast(t("数据迁移已提交，后台服务正在生效"), "success");
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    } finally {
      setMigratingStorage(false);
    }
  };

  const handleClearFilterCache = async () => {
    const sessionGen = getSessionGeneration();
    try {
      const result = await clearFilterCache();
      if (sessionGen !== getSessionGeneration()) return;
      await refreshAll(false);
      if (sessionGen !== getSessionGeneration()) return;
      pushToast(result.message, "success");
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    }
  };

  const handleImportConfig = async () => {
    if (backupRestoreDisabled) {
      pushToast(t("正在提交其他配置更改，请稍候重试"), "info");
      return;
    }
    const sessionGen = getSessionGeneration();
    try {
      const imported = await chooseConfigBackup();
      if (!imported || sessionGen !== getSessionGeneration()) return;
      const ok = await confirmAction({
        title: t("确认恢复配置备份"),
        message: t("将使用备份文件中的全部设置覆盖当前配置，确认立即保存并应用？"),
        confirmLabel: t("恢复并应用"),
      });
      if (!ok || sessionGen !== getSessionGeneration()) return;
      if (backupRestoreDisabled) {
        pushToast(t("正在提交其他配置更改，请稍候重试"), "info");
        return;
      }
      // 仅在后端保存并校验成功后由 saveConfig 提交基线，避免失败时误把导入值标为已保存。
      await saveConfig(imported);
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    }
  };

  const handleExportConfig = async () => {
    if (!config) return;
    try {
      const done = await exportConfigBackup(config);
      if (done) pushToast(t("配置已导出"), "success");
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    }
  };

  const handleExportDiagnostics = async () => {
    if (!config) return;
    const sessionGen = getSessionGeneration();
    const signal = getSessionSignal();
    try {
      const done = await exportSanitizedDiagnostics(config, status, {
        signal,
        isSessionValid: () => sessionGen === getSessionGeneration(),
      });
      if (done && sessionGen === getSessionGeneration()) {
        pushToast(t("脱敏诊断报告已导出"), "success");
      }
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    }
  };

  const handleClearQueryLogs = async () => {
    const sessionGen = getSessionGeneration();
    const ok = await confirmAction({
      title: t("清除查询日志"),
      message: t("此操作将永久删除历史 DNS 查询明细，不可撤销。"),
      confirmLabel: t("确认清除"),
      danger: true,
    });
    if (!ok || sessionGen !== getSessionGeneration()) return;
    try {
      await clearQueryLogs();
      if (sessionGen !== getSessionGeneration()) return;
      await refreshAll(true);
      if (sessionGen !== getSessionGeneration()) return;
      pushToast(t("查询日志已清除"), "success");
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    }
  };

  const handleClearStatistics = async () => {
    const sessionGen = getSessionGeneration();
    const ok = await confirmAction({
      title: t("清除统计数据"),
      message: t("此操作将清空历史趋势与排行统计，不可撤销。"),
      confirmLabel: t("确认清除"),
      danger: true,
    });
    if (!ok || sessionGen !== getSessionGeneration()) return;
    try {
      await clearStatistics();
      if (sessionGen !== getSessionGeneration()) return;
      await refreshAll(true);
      if (sessionGen !== getSessionGeneration()) return;
      pushToast(t("统计数据已清除"), "success");
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    }
  };

  const handleCopySupportInfo = async () => {
    const summary = [
      `DnsBlackhole v${appVersion}`,
      `Platform: ${platform?.os ?? "unknown"} (${platform?.arch ?? "unknown"}) · ${platform?.runtime_kind ?? "desktop"}`,
      `DNS Core: ${dnsRunning === undefined ? "unknown" : dnsRunning ? `running (${listenAddress})` : "stopped"}`,
      `Rules: ${status?.summary.block_rules ?? 0} block / ${status?.summary.allow_rules ?? 0} allow`,
    ].join("\n");
    try {
      await navigator.clipboard.writeText(summary);
      pushToast(t("已复制脱敏运行环境摘要"), "success");
    } catch {
      pushToast(t("复制失败"), "error");
    }
  };

  return (
    <div className="workspace-container">
      <header className="page-header">
        <div className="page-header-copy">
          <h1>{t("设置与关于")}</h1>
          <p>{t("管理桌面系统服务、本机 DNS 接管、外观语言、数据目录与软件更新。")}</p>
        </div>
        <div className="segmented-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={settingsTab === "general"}
            className={`segmented-tab${settingsTab === "general" ? " active" : ""}`}
            onClick={() => navigate("settings", { settingsTab: "general" })}
          >
            <Settings size={14} />
            {t("常规与系统集成")}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={settingsTab === "about"}
            className={`segmented-tab${settingsTab === "about" ? " active" : ""}`}
            onClick={() => navigate("settings", { settingsTab: "about" })}
          >
            <Info size={14} />
            {t("关于与更新")}
          </button>
        </div>
      </header>

      {/* 子页签 1：常规与系统集成 */}
      {settingsTab === "general" && (
        <div className="stack-md">
          {/* 外观与零刷新语言 + 常规启动（外观与系统服务不依赖配置，服务未安装时也不白屏） */}
          <div className="grid-2">
            <section className="surface-panel">
              <div className="panel-header">
                <div className="panel-header-copy">
                  <h2>{t("外观与语言")}</h2>
                  <p>{t("立即生效且不刷新页面，未保存的配置草稿不会丢失。")}</p>
                </div>
              </div>
              <div className="field">
                <span className="field-label">{t("主题模式")}</span>
                <CustomSelect
                  value={themePreference}
                  options={[
                    { value: "system", label: t("跟随系统") },
                    { value: "light", label: t("浅色") },
                    { value: "dark", label: t("深色") },
                  ]}
                  onChange={(val) => changeTheme(val as ThemePreference)}
                />
              </div>
              <div className="field">
                <span className="field-label">{t("界面语言")}</span>
                <CustomSelect
                  value={localePreference}
                  options={[
                    { value: "system", label: t("跟随系统") },
                    { value: "zh-CN", label: "简体中文" },
                    { value: "en-US", label: "English" },
                  ]}
                  onChange={(val) => changeLocale(val as LocalePreference)}
                />
              </div>
            </section>

            {config ? (
              <section className="surface-panel">
                <div className="panel-header">
                  <div className="panel-header-copy">
                    <h2>{t("常规与启动")}</h2>
                    <p>{t("控制过滤总开关、自动更新周期与开机启动行为。")}</p>
                  </div>
                </div>
                <SettingSwitchRow
                  id="use_filters"
                  title={t("启用过滤规则与黑名单")}
                  description={t("关闭后仅执行 DNS 转发与重写，不拦截黑名单域名。")}
                  checked={config.use_filters}
                  onChange={(checked) => updateConfig((prev) => ({ ...prev, use_filters: checked }))}
                />
                <SettingSwitchRow
                  id="enabled"
                  title={t("启动后台服务时自动运行 DNS")}
                  checked={config.enabled}
                  onChange={(checked) => updateConfig((prev) => ({ ...prev, enabled: checked }))}
                />
                {isDesktop && (
                  <SettingSwitchRow
                    id="launch_at_startup"
                    title={t("开机时启动桌面应用")}
                    checked={config.launch_at_startup}
                    onChange={(checked) => updateConfig((prev) => ({ ...prev, launch_at_startup: checked }))}
                  />
                )}
                <div className="field">
                  <span className="field-label">{t("过滤器自动更新间隔")}</span>
                  <CustomSelect
                    value={String(config.filter_update_interval_hours)}
                    options={[
                      { value: "6", label: t("6 小时") },
                      { value: "12", label: t("12 小时") },
                      { value: "24", label: t("24 小时") },
                      { value: "72", label: t("3 天") },
                      { value: "168", label: t("7 天") },
                    ]}
                    onChange={(val) =>
                      updateConfig((prev) => ({ ...prev, filter_update_interval_hours: Number(val) }))
                    }
                  />
                </div>
              </section>
            ) : (
              <ConfigUnavailablePanel compact />
            )}
          </div>

          {/* 后台服务与系统 DNS 接管 */}
          <section className="surface-panel">
            <div className="panel-header">
              <div className="panel-header-copy">
                <h2>{t("系统服务与本机 DNS 接管")}</h2>
                <p>
                  {!os
                    ? t("正在识别运行平台与系统集成能力…")
                    : os === "macos"
                      ? t("由 macOS root LaunchDaemon 统一管理 53 端口监听与网络服务 DNS 事务接管/恢复。")
                      : os === "windows"
                        ? t("由 Windows 系统服务独立运行，关闭界面也不会中断解析；接管前自动按网卡备份原 DNS。")
                        : t("由 Linux 系统服务管理宿主 DNS 事务与恢复。")}
                </p>
              </div>
            </div>

            {!os ? (
              <div className="stack-sm" aria-busy="true">
                <div className="skeleton-line" style={{ width: "36%" }} />
                <div className="skeleton-line" style={{ width: "70%" }} />
              </div>
            ) : (
              <>
                {isDesktop && (os === "windows" || os === "macos") && (
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 16,
                      flexWrap: "wrap",
                      padding: "12px 14px",
                      borderRadius: 10,
                      border: "1px solid var(--border-subtle)",
                      background: "var(--bg-surface-subtle)",
                    }}
                  >
                    <div className="stack-sm" style={{ gap: 3 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                        <strong>{os === "macos" ? t("macOS DNS 后台服务") : t("Windows DNS 系统服务")}</strong>
                        <StatusBadge
                          tone={
                            !serviceStatusReady
                              ? "neutral"
                              : effectiveService.ready
                                ? "success"
                                : "warning"
                          }
                        >
                          {!serviceStatusReady
                            ? t("读取中")
                            : os === "windows"
                              ? effectiveService.ready
                                ? t("运行就绪 v{p0}", {
                                    p0:
                                      effectiveService.serviceVersion ??
                                      effectiveService.expectedVersion,
                                  })
                                : effectiveService.installed
                                  ? t("需要修复")
                                  : t("未安装")
                              : effectiveService.requiresApproval
                                ? t("等待系统设置批准")
                                : effectiveService.blockedByLaunchd
                                  ? t("启动约束失效")
                                  : effectiveService.ready
                                    ? t("已启用 v{p0}", {
                                        p0:
                                          effectiveService.serviceVersion ??
                                          effectiveService.expectedVersion,
                                      })
                                    : effectiveService.needsRepair
                                      ? t("需要修复")
                                      : t("未注册")}
                        </StatusBadge>
                      </div>
                      <span style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                        {os === "macos"
                          ? t("通过 SMAppService 注册为系统级 LaunchDaemon，首次安装需在“登录项与扩展”中批准。")
                          : effectiveService.diagnostic || t("在系统启动阶段自动守护 53 端口，支持异常自动拉起。")}
                      </span>
                    </div>

                    <div className="btn-group">
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={serviceBusy || !serviceStatusReady}
                        onClick={() => void handleInstallService()}
                      >
                        {t("安装或修复")}
                      </button>
                      {os === "macos" && effectiveService.requiresApproval && (
                        <button
                          type="button"
                          className="btn"
                          onClick={() => void openMacosServiceSettings()}
                        >
                          {t("打开系统设置")}
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn btn-danger"
                        disabled={serviceBusy || !canUninstallService}
                        onClick={() => void handleUninstallService()}
                      >
                        {t("卸载服务")}
                      </button>
                    </div>
                  </div>
                )}

                {/* 系统 DNS 接管区（Windows / macOS / Linux 统一体验） */}
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 16,
                    flexWrap: "wrap",
                    padding: "12px 14px",
                    borderRadius: 10,
                    border: "1px solid var(--border-subtle)",
                    background: "var(--bg-surface-subtle)",
                  }}
                >
                  <div className="stack-sm" style={{ gap: 3 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <strong>{t("本机系统 DNS 接管")}</strong>
                      {os === "windows" && (
                        <StatusBadge tone={windowsSystemDns?.inEffect ? "success" : "neutral"}>
                          {windowsSystemDns === null
                            ? t("待连接")
                            : windowsSystemDns.inEffect
                              ? t("已接管")
                              : t("未接管")}
                        </StatusBadge>
                      )}
                      {os === "macos" && (
                        <StatusBadge
                          tone={
                            macosSystemDns?.conflict
                              ? "warning"
                              : macosSystemDns?.inEffect
                                ? "success"
                                : "neutral"
                          }
                        >
                          {macosSystemDns === null
                            ? t("待连接")
                            : macosSystemDns.conflict
                              ? t("存在外部冲突")
                              : macosSystemDns.inEffect
                                ? t("已接管")
                                : t("未接管")}
                        </StatusBadge>
                      )}
                      {os === "linux" && (
                        <StatusBadge tone={linuxSystemDns?.effective ? "success" : "neutral"}>
                          {linuxSystemDns === null
                            ? t("待连接")
                            : !linuxSystemDns.supported
                              ? t("容器模式不支持")
                              : linuxSystemDns.effective
                                ? t("已接管")
                                : t("未接管")}
                        </StatusBadge>
                      )}
                    </div>
                    <span style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                      {os === "macos"
                        ? macosSystemDns?.message || t("自动发现活动的 Wi-Fi/以太网网络服务并事务化备份原始 DNS 配置。")
                        : os === "windows"
                          ? windowsSystemDns?.adapters.length
                            ? t("当前受管网卡：{p0}", { p0: windowsSystemDns.adapters.join("、") })
                            : t("按物理网卡分别保存原 DNS，支持一键接管与按原配置/预设安全恢复。")
                          : linuxSystemDns?.message || t("通过事务备份管理 systemd-resolved 与 /etc/resolv.conf。")}
                    </span>
                  </div>

                  <div className="btn-group">
                    {(os !== "linux" || linuxSystemDns?.supported) && (
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={sysDnsBusy || configMutationBusy || !canTakeOverSystemDns}
                        onClick={() => void handleTakeOverSystemDns()}
                      >
                        {t("接管 DNS")}
                      </button>
                    )}
                    {(os !== "linux" ||
                      linuxSystemDns?.supported ||
                      linuxSystemDns?.desired ||
                      linuxSystemDns?.pending ||
                      linuxSystemDns?.conflict) && (
                      <button
                        type="button"
                        className="btn"
                        disabled={
                          sysDnsBusy ||
                          configMutationBusy ||
                          (os !== "linux" && !canTakeOverSystemDns && windowsSystemDns === null && macosSystemDns === null)
                        }
                        onClick={() => {
                          if (os === "linux") {
                            void handleRestoreLinuxSystemDns();
                          } else {
                            setSystemDnsFallbackOpen(true);
                          }
                        }}
                      >
                        {t("恢复 / 切换 DNS")}
                      </button>
                    )}
                  </div>
                </div>
              </>
            )}
          </section>

          {/* 数据目录、缓存、监控 API 与备份 */}
          {config && (
            <>
              <div className="grid-2">
            <section className="surface-panel">
              <div className="panel-header">
                <div className="panel-header-copy">
                  <h2>{t("运行监控与只读接口")}</h2>
                  <p>{t("自动拉起异常停止的 DNS 进程，并可选暴露 /health、/api/v1/status 与 /metrics。")}</p>
                </div>
              </div>

              <SettingSwitchRow
                id="runtime_watchdog_enabled"
                title={t("自动恢复 DNS 服务（Watchdog）")}
                description={t("检测到服务意外停止或内部线程异常时自动重启。")}
                checked={config.runtime_watchdog_enabled}
                onChange={(checked) => updateConfig((prev) => ({ ...prev, runtime_watchdog_enabled: checked }))}
              />
              <label className="field">
                <span className="field-label">{t("检查间隔（秒）")}</span>
                <input
                  id="runtime_watchdog_interval_seconds"
                  className="text-input tabular-nums"
                  type="number"
                  min={10}
                  max={3600}
                  disabled={!config.runtime_watchdog_enabled}
                  value={config.runtime_watchdog_interval_seconds}
                  onChange={(e) =>
                    updateConfig((prev) => ({
                      ...prev,
                      runtime_watchdog_interval_seconds: Number(e.target.value) || 30,
                    }))
                  }
                />
              </label>

              <hr className="panel-divider" />

              <SettingSwitchRow
                id="monitoring_api_enabled"
                title={t("启用 REST 与 Prometheus 只读监控接口")}
                description={t("默认仅监听 127.0.0.1；监听局域网地址时需设置至少 16 位访问令牌。")}
                checked={config.monitoring_api_enabled}
                onChange={(checked) => updateConfig((prev) => ({ ...prev, monitoring_api_enabled: checked }))}
              />
              {config.monitoring_api_enabled && (
                <div className="grid-3">
                  <label className="field">
                    <span className="field-label">{t("监听地址")}</span>
                    <input
                      id="monitoring_api_listen_host"
                      className="text-input mono"
                      value={config.monitoring_api_listen_host}
                      onChange={(e) =>
                        updateConfig((prev) => ({ ...prev, monitoring_api_listen_host: e.target.value }))
                      }
                    />
                  </label>
                  <label className="field">
                    <span className="field-label">{t("端口")}</span>
                    <input
                      id="monitoring_api_port"
                      className="text-input tabular-nums"
                      type="number"
                      min={1}
                      max={65535}
                      value={config.monitoring_api_port}
                      onChange={(e) =>
                        updateConfig((prev) => ({ ...prev, monitoring_api_port: Number(e.target.value) || 0 }))
                      }
                    />
                  </label>
                  <label className="field">
                    <span className="field-label">{t("访问令牌")}</span>
                    <input
                      id="monitoring_api_token"
                      className="text-input"
                      type="password"
                      value={config.monitoring_api_token}
                      placeholder={t("本机可留空")}
                      onChange={(e) =>
                        updateConfig((prev) => ({ ...prev, monitoring_api_token: e.target.value }))
                      }
                    />
                  </label>
                </div>
              )}
            </section>

            <section className="surface-panel">
              <div className="panel-header">
                <div className="panel-header-copy">
                  <h2>{t("数据存储、缓存与备份")}</h2>
                  <p>{t("管理数据库与规则缓存目录，随时导出配置备份或完全脱敏的诊断快照。")}</p>
                </div>
                <HardDrive size={16} style={{ color: "var(--text-muted)" }} />
              </div>

              {storageInfo && (
                <div className="stack-sm">
                  <div className="field">
                    <span className="field-label">{t("当前数据目录")}</span>
                    <div style={{ display: "flex", gap: 8 }}>
                      <input className="text-input mono" value={storageInfo.current_path} readOnly />
                      {platform?.capabilities.storage_migration && (
                        <button type="button" className="btn" onClick={() => void handleChooseStorageDirectory()}>
                          <FolderOpen size={14} />
                          {t("更改")}
                        </button>
                      )}
                    </div>
                    <span className="field-help tabular-nums">
                      {t("数据库 {p0} · 规则缓存 {p1} · 总计 {p2}", {
                        p0: formatBytes(storageInfo.database_bytes),
                        p1: formatBytes(storageInfo.filter_cache_bytes),
                        p2: formatBytes(storageInfo.total_bytes),
                      })}
                    </span>
                  </div>

                  {pendingStorageTarget && pendingStorageTarget.action !== "current" && (
                    <div className="notice-banner info">
                      <span>
                        {pendingStorageTarget.action === "use_existing"
                          ? t("目标目录已有现有数据，迁移将直接沿用：{p0}", { p0: pendingStorageTarget.path })
                          : t("将迁移数据至：{p0}", { p0: pendingStorageTarget.path })}
                      </span>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={migratingStorage}
                        onClick={() => void handleConfirmStorageMigration(pendingStorageTarget.path)}
                      >
                        {t("迁移并重启")}
                      </button>
                    </div>
                  )}
                </div>
              )}

              <div className="btn-group">
                <button type="button" className="btn" disabled={configMutationBusy} onClick={() => void handleClearFilterCache()}>
                  <Trash2 size={14} />
                  {t("清理规则编译缓存")}
                </button>
                <button type="button" className="btn" onClick={() => void handleExportConfig()}>
                  <Download size={14} />
                  {t("导出配置")}
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={backupRestoreDisabled}
                  onClick={() => void handleImportConfig()}
                >
                  <Upload size={14} />
                  {t("恢复配置")}
                </button>
                <button type="button" className="btn" onClick={() => void handleExportDiagnostics()}>
                  <ShieldCheck size={14} />
                  {t("导出脱敏诊断")}
                </button>
              </div>
            </section>
          </div>

          {/* 日志与统计隐私保留配置 */}
          <div className="grid-2">
            <section className="surface-panel">
              <div className="panel-header">
                <div className="panel-header-copy">
                  <h2>{t("查询日志与隐私")}</h2>
                </div>
                <button type="button" className="btn btn-danger btn-sm" onClick={() => void handleClearQueryLogs()}>
                  <Trash2 size={13} />
                  {t("清除查询日志")}
                </button>
              </div>
              <SettingSwitchRow
                id="query_log_enabled"
                title={t("记录 DNS 查询日志")}
                checked={config.query_log_enabled}
                onChange={(checked) => updateConfig((prev) => ({ ...prev, query_log_enabled: checked }))}
              />
              <SettingSwitchRow
                id="anonymize_client_ip"
                title={t("匿名化客户端 IP")}
                description={t("在持久化日志、统计和内存排行中仅保留匿名化后的网段前缀。")}
                checked={config.anonymize_client_ip}
                onChange={(checked) => updateConfig((prev) => ({ ...prev, anonymize_client_ip: checked }))}
              />
              <div className="field">
                <span className="field-label">{t("日志保留时间")}</span>
                <CustomSelect
                  value={String(config.query_log_retention_hours)}
                  options={[
                    { value: "24", label: t("24 小时") },
                    { value: "168", label: t("7 天") },
                    { value: "720", label: t("30 天") },
                    { value: "2160", label: t("90 天") },
                    { value: "4320", label: t("180 天") },
                    { value: "8640", label: t("360 天") },
                  ]}
                  onChange={(val) =>
                    updateConfig((prev) => ({ ...prev, query_log_retention_hours: Number(val) }))
                  }
                />
              </div>
              <label className="field">
                <span className="field-label">{t("日志忽略域名")}</span>
                <textarea
                  id="query_log_ignored_domains"
                  className="text-area mono"
                  value={config.query_log_ignored_domains}
                  placeholder="connectivitycheck.gstatic.com"
                  onChange={(e) => updateConfig((prev) => ({ ...prev, query_log_ignored_domains: e.target.value }))}
                />
              </label>
            </section>

            <section className="surface-panel">
              <div className="panel-header">
                <div className="panel-header-copy">
                  <h2>{t("统计数据保留")}</h2>
                </div>
                <button type="button" className="btn btn-danger btn-sm" onClick={() => void handleClearStatistics()}>
                  <Trash2 size={13} />
                  {t("清除统计数据")}
                </button>
              </div>
              <SettingSwitchRow
                id="statistics_enabled"
                title={t("启用统计数据聚合")}
                description={t("按小时聚合查询趋势、拦截率、流量与上游耗时。")}
                checked={config.statistics_enabled}
                onChange={(checked) => updateConfig((prev) => ({ ...prev, statistics_enabled: checked }))}
              />
              <div className="field">
                <span className="field-label">{t("统计保留时间")}</span>
                <CustomSelect
                  value={String(config.statistics_retention_hours)}
                  options={[
                    { value: "24", label: t("24 小时") },
                    { value: "168", label: t("7 天") },
                    { value: "720", label: t("30 天") },
                    { value: "2160", label: t("90 天") },
                    { value: "8760", label: t("365 天") },
                    { value: "0", label: t("永久保留") },
                  ]}
                  onChange={(val) =>
                    updateConfig((prev) => ({ ...prev, statistics_retention_hours: Number(val) }))
                  }
                />
              </div>
              <label className="field">
                <span className="field-label">{t("统计忽略域名")}</span>
                <textarea
                  id="statistics_ignored_domains"
                  className="text-area mono"
                  value={config.statistics_ignored_domains}
                  placeholder="example.com"
                  onChange={(e) => updateConfig((prev) => ({ ...prev, statistics_ignored_domains: e.target.value }))}
                />
              </label>
            </section>
          </div>
            </>
          )}
        </div>
      )}

      {/* 子页签 2：关于与软件更新 */}
      {settingsTab === "about" && (
        <div className="stack-md">
          <section className="surface-panel">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 16, flexWrap: "wrap" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
                <img src={appIconUrl} alt="" style={{ width: 52, height: 52, borderRadius: 12 }} />
                <div className="stack-sm" style={{ gap: 4 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <h2 style={{ fontSize: 18 }}>DnsBlackhole</h2>
                    <StatusBadge tone="success">v{appVersion}</StatusBadge>
                  </div>
                  <p style={{ fontSize: 13, color: "var(--text-secondary)" }}>
                    {t("轻量的本地加密 DNS 转发、域名过滤与隐私保护桌面平台；数据全部保存在本机，无需账号。")}
                  </p>
                </div>
              </div>

              {isDesktop && (
                <div className="btn-group">
                  {availableUpdate && (
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => setUpdateDialogOpen(true)}
                    >
                      <Download size={14} />
                      {t("立即查看并更新")}（v{availableUpdate.version}）
                    </button>
                  )}
                  <button
                    type="button"
                    className={availableUpdate ? "btn" : "btn btn-primary"}
                    disabled={checkingUpdate}
                    onClick={() => void checkForAppUpdate("manual")}
                  >
                    <RefreshCw size={14} className={checkingUpdate ? "spin" : ""} />
                    {checkingUpdate ? t("正在检查更新…") : t("检查软件更新")}
                  </button>
                </div>
              )}
            </div>

            {isDesktop && (
              <>
                <hr className="panel-divider" />
                <SettingSwitchRow
                  id="auto_check_update"
                  title={t("自动检查软件更新")}
                  description={t(
                    "启动应用或运行间隔满 6 小时后静默检查新版本并弹窗提醒；检查失败时不会打扰。",
                  )}
                  checked={autoCheckUpdate}
                  onChange={setAutoCheckUpdate}
                />
                {skippedUpdateVersion && (
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 12,
                      flexWrap: "wrap",
                      padding: "8px 12px",
                      borderRadius: 8,
                      border: "1px solid var(--border-subtle)",
                      background: "var(--bg-surface-subtle)",
                      fontSize: 12.5,
                      color: "var(--text-secondary)",
                    }}
                  >
                    <span className="mono">{t("已跳过版本 v{p0}", { p0: skippedUpdateVersion })}</span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={clearSkippedUpdateVersion}
                    >
                      {t("恢复提醒")}
                    </button>
                  </div>
                )}
              </>
            )}
          </section>

          <div className="grid-2">
            <section className="surface-panel">
              <div className="panel-header">
                <div className="panel-header-copy">
                  <h2>{t("运行环境摘要")}</h2>
                  <p>{t("不包含域名、客户端地址或规则等任何敏感数据，适合反馈问题时复制。")}</p>
                </div>
                <button type="button" className="btn btn-sm" onClick={() => void handleCopySupportInfo()}>
                  <Copy size={13} />
                  {t("复制摘要")}
                </button>
              </div>
              <dl className="kv-list">
                <div className="kv-row">
                  <dt>{t("应用版本")}</dt>
                  <dd className="mono">v{appVersion}</dd>
                </div>
                <div className="kv-row">
                  <dt>{t("运行平台")}</dt>
                  <dd className="mono">{platform ? `${platform.os} (${platform.arch})` : "-"}</dd>
                </div>
                <div className="kv-row">
                  <dt>{t("运行形态")}</dt>
                  <dd>{isDesktop ? t("桌面原生应用") : t("Web 管理后台")}</dd>
                </div>
                <div className="kv-row">
                  <dt>{t("DNS 核心")}</dt>
                  <dd className="mono">
                    {runtimeStatusUnknown
                      ? initialLoading ? t("读取中") : t("状态未知")
                      : effectiveService.unavailable
                        ? t("等待服务就绪")
                        : dnsRunning ? t("运行中 · {p0}", { p0: listenAddress }) : t("已停止")}
                  </dd>
                </div>
              </dl>
            </section>

            <section className="surface-panel">
              <div className="panel-header">
                <div className="panel-header-copy">
                  <h2>{t("文档、反馈与开源许可")}</h2>
                  <p>{t("基于 MIT License 开源发布。")}</p>
                </div>
              </div>
              <div className="stack-sm">
                {(
                  [
                    { key: "docs", label: t("使用文档"), desc: t("安装指南、局域网部署与过滤规则语法") },
                    { key: "issues", label: t("反馈问题"), desc: t("提交缺陷报告或功能建议") },
                    { key: "repository", label: t("项目源码（GitHub）"), desc: "wanwan-doudou/DnsBlackhole" },
                    { key: "releases", label: t("发布记录"), desc: t("查看各版本更新日志与安装包") },
                    { key: "license", label: t("开源许可"), desc: "MIT License" },
                  ] as const
                ).map((item) => (
                  <button
                    key={item.key}
                    type="button"
                    className="rank-row"
                    style={{ border: "1px solid var(--border-subtle)", padding: "9px 12px" }}
                    onClick={() => void openExternal(ABOUT_LINKS[item.key])}
                  >
                    <div style={{ display: "flex", flexDirection: "column", gap: 1 }}>
                      <strong style={{ fontSize: 13 }}>{item.label}</strong>
                      <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>{item.desc}</span>
                    </div>
                    <ExternalLink size={14} style={{ color: "var(--text-muted)", flexShrink: 0 }} />
                  </button>
                ))}
              </div>
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
