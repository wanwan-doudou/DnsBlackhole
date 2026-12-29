import {
  Activity,
  FileSearch,
  Filter,
  LayoutDashboard,
  LogOut,
  Pause,
  Play,
  Power,
  Search,
  Server,
  Settings,
  ShieldCheck,
  Users,
} from "lucide-react";
import { useEffect, useState } from "react";
import appIconUrl from "../app-icon.png";
import { formatPauseRemaining } from "../format";
import { useI18n } from "../i18n";
import { useApp } from "../store/AppContext";
import type { ViewName } from "../types";
import { preloadView } from "../views/viewRegistry";

export function Sidebar() {
  const { t } = useI18n();
  const {
    activeView,
    navigate,
    setCommandPaletteOpen,
    isDesktop,
    platform,
    initialLoading,
    statusStatsLoading,
    savedConfig,
    status,
    health,
    effectiveService,
    runtimeStatusUnknown,
    canControlRuntime,
    handleStartDns,
    handleStopDns,
    handlePauseProtection,
    handleResumeProtection,
    logoutWeb,
    loggingOut,
    hasUpdateBadge,
  } = useApp();
  const [pauseMenuOpen, setPauseMenuOpen] = useState(false);

  const needsSetup = isDesktop && effectiveService.known && effectiveService.unavailable;
  // 服务并非已知不可用且运行态与健康包均未拿到时，区分“连接中”与“状态未知（双探测失败）”，
  // 绝不在缺少明确停止信号时误报“DNS 服务已停止”或开放启动按钮。
  const isConnecting = runtimeStatusUnknown && (initialLoading || statusStatsLoading);
  const isRuntimeUnavailable = runtimeStatusUnknown && !isConnecting;
  const actionsDisabled = !canControlRuntime;

  useEffect(() => {
    if (actionsDisabled) {
      setPauseMenuOpen(false);
    }
  }, [actionsDisabled]);
  const isRunning = health?.dns_running ?? status?.running ?? false;
  const isPaused = health?.protection_paused ?? status?.protection_paused ?? false;
  const pausedUntil = health?.protection_paused_until ?? status?.protection_paused_until ?? null;
  const filtersEnabled = health?.filters_enabled ?? savedConfig?.use_filters ?? true;

  const navItems: Array<{
    id: ViewName;
    label: string;
    icon: typeof LayoutDashboard;
    badge?: { label: string; tone: "warning" | "accent" };
  }> = [
    {
      id: "overview",
      label: t("概览"),
      icon: LayoutDashboard,
      badge: needsSetup ? { label: "!", tone: "warning" } : undefined,
    },
    { id: "logs", label: t("查询日志"), icon: FileSearch },
    { id: "clients", label: t("客户端与策略"), icon: Users },
    { id: "filtering", label: t("过滤与重写"), icon: Filter },
    { id: "dns", label: t("DNS 引擎"), icon: Server },
    { id: "diagnostics", label: t("诊断与安全"), icon: ShieldCheck },
    {
      id: "settings",
      label: t("设置与关于"),
      icon: Settings,
      badge: hasUpdateBadge ? { label: t("新"), tone: "accent" } : undefined,
    },
  ];

  const guardDotClass = isConnecting || isRuntimeUnavailable
    ? ""
    : needsSetup
      ? "error"
      : !isRunning
        ? "stopped"
        : isPaused || !filtersEnabled
          ? "paused"
          : "active";

  const guardTitle = isConnecting
    ? t("正在连接…")
    : isRuntimeUnavailable
      ? t("状态未知")
      : needsSetup
        ? t("后台服务待就绪")
        : !isRunning
          ? t("DNS 服务已停止")
          : isPaused
            ? t("过滤保护已暂停")
            : !filtersEnabled
              ? t("DNS 转发运行中")
              : t("DNS 保护运行中");

  const guardMeta = isConnecting
    ? t("正在读取后台服务与保护状态…")
    : isRuntimeUnavailable
      ? t("未能读取 DNS 运行状态，请稍后刷新重试")
      : needsSetup
        ? t("请在概览或设置中完成安装或批准")
        : !isRunning
          ? t("点击下方按钮启动本地 DNS 解析")
          : isPaused
            ? formatPauseRemaining(pausedUntil) || t("已临时放行全部域名")
            : !filtersEnabled
              ? t("过滤规则已关闭，仅转发解析")
              : health?.system_dns_in_effect
                ? t("系统 DNS 已接管 · 实时守护")
                : health?.listen_addr || status?.listen_addr || t("等待连接");

  const shortcutHint = platform?.os === "macos" ? "⌘K" : "Ctrl K";

  return (
    <aside className="app-sidebar" aria-label={t("主导航")}>
      <div className="sidebar-brand">
        <img className="sidebar-brand-icon" src={appIconUrl} alt="" aria-hidden="true" />
        <div className="sidebar-brand-meta">
          <span className="sidebar-brand-title">DnsBlackhole</span>
          <span className="sidebar-brand-subtitle">
            {platform?.os === "macos"
              ? t("macOS 桌面守护")
              : platform?.os === "windows"
                ? t("Windows 桌面守护")
                : t("本地 DNS 防护")}
          </span>
        </div>
      </div>

      <button
        type="button"
        className="sidebar-search-trigger"
        onClick={() => setCommandPaletteOpen(true)}
        title={t("打开快捷命令面板")}
      >
        <span className="sidebar-search-trigger-left">
          <Search size={14} strokeWidth={1.8} />
          <span>{t("快速跳转或操作…")}</span>
        </span>
        <kbd>{shortcutHint}</kbd>
      </button>

      <nav className="sidebar-nav" aria-label={t("模块")}>
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              className={`sidebar-nav-item${active ? " active" : ""}`}
              aria-current={active ? "page" : undefined}
              title={item.label}
              onMouseEnter={() => preloadView(item.id)}
              onFocus={() => preloadView(item.id)}
              onClick={() => navigate(item.id)}
            >
              <Icon size={17} strokeWidth={1.8} style={{ flexShrink: 0 }} />
              <span className="sidebar-nav-label">{item.label}</span>
              {item.badge && (
                <span className={`sidebar-nav-badge${item.badge.tone === "accent" ? " accent" : ""}`}>
                  {item.badge.label}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="sidebar-footer">
        <div className="guard-widget">
          <div className="guard-widget-header">
            <div className="guard-widget-state">
              <span className={`guard-dot ${guardDotClass}`} aria-hidden="true" />
              <span className="guard-widget-title">{guardTitle}</span>
            </div>
            <Activity size={13} strokeWidth={1.8} style={{ color: "var(--text-muted)", flexShrink: 0 }} />
          </div>
          <div className="guard-widget-meta">{guardMeta}</div>
          <div className="guard-widget-actions">
            {!isRunning ? (
              <button
                type="button"
                className="btn btn-primary"
                disabled={actionsDisabled}
                onClick={() => void handleStartDns()}
              >
                <Play size={12} strokeWidth={2} />
                {t("启动")}
              </button>
            ) : isPaused ? (
              <button
                type="button"
                className="btn btn-primary"
                disabled={actionsDisabled}
                onClick={() => void handleResumeProtection()}
              >
                <Play size={12} strokeWidth={2} />
                {t("立即恢复过滤")}
              </button>
            ) : (
              <>
                <button
                  type="button"
                  className="btn"
                  disabled={actionsDisabled}
                  onClick={() => setPauseMenuOpen((prev) => !prev)}
                >
                  <Pause size={12} strokeWidth={2} />
                  {t("暂停")}
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={actionsDisabled}
                  title={t("停止 DNS 服务")}
                  onClick={() => void handleStopDns()}
                >
                  <Power size={12} strokeWidth={2} />
                  {t("停止")}
                </button>
              </>
            )}
          </div>

          {pauseMenuOpen && isRunning && !isPaused && !actionsDisabled && (
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(3, 1fr)",
                gap: 4,
                paddingTop: 4,
              }}
            >
              {[
                { label: t("5 分钟"), sec: 300 },
                { label: t("30 分钟"), sec: 1800 },
                { label: t("1 小时"), sec: 3600 },
              ].map((opt) => (
                <button
                  key={opt.sec}
                  type="button"
                  className="btn btn-sm"
                  disabled={actionsDisabled}
                  style={{ padding: "0 4px", height: 26, fontSize: 11.5 }}
                  onClick={() => {
                    setPauseMenuOpen(false);
                    void handlePauseProtection(opt.sec);
                  }}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          )}
        </div>

        {!isDesktop && (
          <button
            type="button"
            className="btn btn-ghost sidebar-logout-btn"
            disabled={loggingOut}
            onClick={() => void logoutWeb()}
          >
            <LogOut size={15} strokeWidth={1.8} />
            <span>{t("退出登录")}</span>
          </button>
        )}
      </div>
    </aside>
  );
}
